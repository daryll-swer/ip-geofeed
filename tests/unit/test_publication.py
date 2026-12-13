import json
import os
import subprocess
import sys
import unittest
from contextlib import redirect_stdout
from io import StringIO
from unittest.mock import Mock, patch
from urllib.parse import parse_qs, urlsplit

from ip_geofeed.authority.discovery import Discovery, Selection
from ip_geofeed.authority.registration import Registration
from ip_geofeed.authority.routing import Observation
from ip_geofeed.domain.networks import Span, network
from ip_geofeed.domain.observations import ObservationEvidence
from ip_geofeed.domain.policy import Policy
from ip_geofeed.domain.reports import (
    CURRENCY_CHECK_SECONDS,
    MAX_FINDINGS,
    MAX_REPORT_CHARS,
    PUBLICATION_WINDOW,
    Report,
    ReportMode,
    ReportSeverity,
    ReportStage,
    RunBinding,
    Work,
)
from ip_geofeed.geofeed.parser import parse_feed
from ip_geofeed.github.client import GitHubAPI
from ip_geofeed.github.currency import PUBLICATION_REPOSITORY, current_run
from ip_geofeed.github.issues import (
    BOT,
    MARKER,
    TITLE,
    Issues,
    TrackingIssue,
    main,
)
from ip_geofeed.github.reporting import decode_report, validate_report
from ip_geofeed.networking.addresses import Target
from ip_geofeed.networking.deadlines import Clock, Deadline, FetchError
from ip_geofeed.networking.transport import Response, Transport
from ip_geofeed.operations.audit import audit
from ip_geofeed.operations.publication import main as run_live_check
from ip_geofeed.publication.verification import _Poll, verify_publication
from ip_geofeed.runtime import ROOT, STRICT_FLAGS
from tests.support import (
    OBSERVATION_TIME,
    Timer,
    bind_fixture,
    complete_discovery,
    complete_work,
    issue_lines,
    reconcile_fixture,
    report_fixture,
    report_json,
    report_window,
    response,
    stale_currency,
)
from tests.wire import MANAGED_OBLIGATIONS

REVISION = "a" * 40
URL = "https://managed.example/feed"
NEW_URL = "https://redesign.example/pub"
DELEGATED_URL = "https://delegate.example/feed"
EXPECTED = b"8.8.8.0/24,US,,Example,0001\r\n"
STALE = b"8.8.8.0/24,US,,Example,0002\r\n"


def discover_url(url: str, report: Report) -> Discovery:
    complete_discovery(report, 2, 1)
    prefix = network("8.8.8.0/24")
    span = Span.of(prefix)
    return Discovery(
        (
            Selection(prefix, span, span, url, False),
            Selection(prefix, span, span, DELEGATED_URL, True),
        )
    )


def two_managed(_deadline: Deadline, report: Report) -> Discovery:
    complete_discovery(report, 2, 2)
    prefix = network("8.8.8.0/24")
    span = Span.of(prefix)
    return Discovery(tuple(Selection(prefix, span, span, url, False) for url in (URL, NEW_URL)))


class PublicationTests(unittest.TestCase):
    def test_optional_pre_refresh_checks_cannot_spend_the_rediscovery_reserve(self) -> None:
        for end, initial, refresh, late in ((120, 0, 90, 60), (7200, 6450, 6600, 6570)):
            with self.subTest(window=end):
                self.verify_pre_refresh_reserve(end, initial, refresh, late)

    def verify_pre_refresh_reserve(
        self, end: float, initial: float, refresh: float, late: float
    ) -> None:
        timer = Timer(end)
        discoveries: list[float] = []
        checks: list[float] = []
        report = Report("publication", REVISION)
        complete_work(report, "input")

        def discover(_budget: Deadline, status: Report) -> Discovery:
            discoveries.append(timer.tick)
            if len(discoveries) == 1:
                timer.sleep(initial)
                return discover_url(URL, status)
            return discover_url(NEW_URL, status)

        def current(budget: Deadline) -> bool:
            self.assertEqual(budget.end, end)
            checks.append(timer.tick)
            if late <= timer.tick < refresh:
                timer.sleep(44)
            return True

        def fetch(url: str, _budget: Deadline, *, fresh: bool) -> Response:
            fields = {"cache-control": "max-age=600"} if initial else {}
            return Response(200, STALE if url == URL else EXPECTED, fields, url)

        transport = Mock()
        transport.get.side_effect = fetch
        final = Mock(return_value=True)
        verify_publication(
            EXPECTED,
            discover,
            current,
            transport,
            timer.deadline,
            report,
            final_currency=final,
        )
        self.assertEqual(discoveries, [0, refresh])
        self.assertEqual(checks, [0, initial, refresh, refresh])
        self.assertEqual([call.args[0] for call in transport.get.call_args_list], [URL, NEW_URL])
        final.assert_called_once_with(timer.deadline)
        self.assertEqual(validate_report(report.serialise(), "publication", REVISION), "pass")

    def test_slow_regular_guard_still_leaves_the_full_final_guard_budget(self) -> None:
        cases: tuple[tuple[int, str], ...] = ((1, "failure"), (2, "incomplete"))
        for count, outcome in cases:
            with self.subTest(urls=count):
                self.verify_last_sweep_guard_budget(count, outcome)

    def verify_last_sweep_guard_budget(self, count: int, outcome: str) -> None:
        timer = Timer(PUBLICATION_WINDOW)
        last_starts: list[float] = []
        transport = Mock()
        transport.get.return_value = Response(200, STALE, {}, URL)
        report = Report("publication", REVISION)
        complete_work(report, "input")

        def discover(budget: Deadline, status: Report) -> Discovery:
            return two_managed(budget, status) if count == 2 else discover_url(URL, status)

        def current(budget: Deadline) -> bool:
            self.assertEqual(budget.end, PUBLICATION_WINDOW)
            if timer.tick >= 7095:
                last_starts.append(timer.tick)
                timer.sleep(min(40, budget.remaining()))
                budget.remaining()
            return True

        def final(budget: Deadline) -> bool:
            self.assertEqual(budget.end, PUBLICATION_WINDOW)
            self.assertGreaterEqual(budget.remaining(), 45)
            timer.sleep(30)
            return True

        verify_publication(
            EXPECTED,
            discover,
            current,
            transport,
            timer.deadline,
            report,
            final_currency=final,
        )
        snapshot = decode_report(report.serialise(), "publication", REVISION)
        self.assertEqual(snapshot.outcome, outcome)
        self.assertIn("publication-byte-mismatch", {item.code for item in snapshot.findings})
        self.assertEqual(last_starts, [7095])
        self.assertEqual(timer.tick, 7165)

    def test_last_post_refresh_mismatch_keeps_time_for_final_revision_confirmation(self) -> None:
        timer = Timer(PUBLICATION_WINDOW)
        downloads: list[tuple[float, float]] = []

        def fetch(url: str, budget: Deadline, *, fresh: bool) -> Response:
            downloads.append((timer.tick, budget.end))
            if timer.tick >= PUBLICATION_WINDOW - 45:
                timer.sleep(budget.remaining())
                budget.remaining()
            return Response(200, STALE, {}, url)

        self.transport.get.side_effect = fetch
        final = Mock(return_value=True)
        verify_publication(
            EXPECTED,
            lambda _, report: discover_url(URL, report),
            lambda _: True,
            self.transport,
            timer.deadline,
            self.report,
            final_currency=final,
        )
        verdict = decode_report(self.report.serialise(), "publication", REVISION)
        self.assertEqual(verdict.outcome, "failure")
        self.assertIn("publication-byte-mismatch", {finding.code for finding in verdict.findings})
        final.assert_called_once_with(timer.deadline)
        self.assertTrue(any(start >= PUBLICATION_WINDOW - 600 for start, _ in downloads))
        self.assertTrue(all(start < PUBLICATION_WINDOW - 45 for start, _ in downloads))
        self.assertTrue(all(end <= PUBLICATION_WINDOW - 45 for _, end in downloads))

    def test_an_attempted_replacement_timeout_does_not_reuse_the_previous_mismatch(self) -> None:
        timer = Timer(PUBLICATION_WINDOW)
        cutoff = PUBLICATION_WINDOW - CURRENCY_CHECK_SECONDS

        def fetch(url: str, budget: Deadline, *, fresh: bool) -> Response:
            if timer.tick >= cutoff - CURRENCY_CHECK_SECONDS - 15:
                timer.sleep(budget.remaining())
                budget.remaining()
            return Response(200, STALE, {}, url)

        self.transport.get.side_effect = fetch
        final = Mock(return_value=True)
        verify_publication(
            EXPECTED,
            lambda _, report: discover_url(URL, report),
            lambda _: True,
            self.transport,
            timer.deadline,
            self.report,
            final_currency=final,
        )
        self.assertEqual(timer.tick, cutoff)
        final.assert_called_once_with(timer.deadline)
        checked = decode_report(self.report.serialise(), "publication", REVISION)
        self.assertEqual(checked.outcome, "incomplete")
        self.assertEqual(checked.stages["publication"].work, Work(1, 1, 0))
        self.assertEqual({finding.code for finding in checked.findings}, {"deadline-exceeded"})

    def test_currency_crossing_cutoff_preserves_sweep_only_when_no_download_starts(self) -> None:
        for still_current in (True, False):
            with self.subTest(still_current=still_current):
                timer = Timer(120)
                report = Report("publication", REVISION)
                complete_work(report, "input")
                transport = Mock()
                transport.get.return_value = Response(200, STALE, {}, URL)
                checks: list[float] = []

                def current(
                    budget: Deadline, clock: Timer = timer, calls: list[float] = checks
                ) -> bool:
                    self.assertEqual(budget.end, 120)
                    calls.append(clock.tick)
                    if clock.tick >= 95:
                        clock.sleep(21)
                    return True

                def confirm(
                    budget: Deadline, clock: Timer = timer, active: bool = still_current
                ) -> bool:
                    self.assertEqual(budget.end, 120)
                    clock.sleep(5)
                    return active

                final = Mock(side_effect=confirm)
                verify_publication(
                    EXPECTED,
                    lambda _, status: discover_url(URL, status),
                    current,
                    transport,
                    timer.deadline,
                    report,
                    final_currency=final,
                )
                self.assertEqual(timer.tick, 95)
                self.assertEqual(checks[-2:], [90, 90])
                self.assertEqual(transport.get.call_count, 2)
                final.assert_called_once_with(timer.deadline)
                outcome = validate_report(report.serialise(), "publication", REVISION)
                self.assertEqual(outcome, "failure" if still_current else "superseded")

    def test_sleep_past_optional_guard_cutoff_does_not_start_a_new_sweep(self) -> None:
        timer = Timer(PUBLICATION_WINDOW)
        checks: list[float] = []

        def sleep(delay: float) -> None:
            timer.sleep(delay + (20 if timer.tick + delay == 7095 else 0))

        def current(budget: Deadline) -> bool:
            checks.append(timer.tick)
            self.assertEqual(budget.end, PUBLICATION_WINDOW)
            return True

        self.transport.get.return_value = Response(200, STALE, {}, URL)
        deadline = Deadline(Clock(timer.clock.now, sleep), PUBLICATION_WINDOW)
        final = Mock(return_value=True)
        verify_publication(
            EXPECTED,
            lambda _, report: discover_url(URL, report),
            current,
            self.transport,
            deadline,
            self.report,
            final_currency=final,
        )
        self.assertEqual(timer.tick, 7115)
        self.assertTrue(all(tick < 7110 for tick in checks))
        final.assert_called_once_with(deadline)
        self.assertEqual(
            validate_report(self.report.serialise(), "publication", REVISION), "failure"
        )

    def test_weak_revalidation_cannot_combine_old_bytes_with_a_caught_up_url(self) -> None:
        timer = Timer(240)
        seen: list[tuple[str, dict[str, str]]] = []

        def exchange(
            target: Target, _budget: Deadline, _limit: int, headers: dict[str, str]
        ) -> Response:
            seen.append((target.url, headers))
            if target.url == URL:
                if "If-None-Match" in headers or "If-Modified-Since" in headers:
                    return Response(304, b"", {}, URL)
                return Response(
                    200,
                    EXPECTED if timer.tick == 0 else STALE,
                    {"etag": 'W/"unchanged"', "last-modified": "Sun, 01 Jan 2023 00:00:00 GMT"},
                    URL,
                )
            return Response(200, STALE if timer.tick == 0 else EXPECTED, {}, target.url)

        transport = Transport()
        with patch.object(transport, "_exchange", side_effect=exchange):
            verify_publication(
                EXPECTED, two_managed, lambda _: True, transport, timer.deadline, self.report
            )
        self.assertEqual(
            validate_report(self.report.serialise(), "publication", REVISION), "failure"
        )
        self.assertIn("publication-byte-mismatch", {row["code"] for row in self.report.findings})
        self.assertTrue(seen)
        self.assertTrue(all(headers == {"Cache-Control": "no-cache"} for _, headers in seen))

    def test_two_slow_urls_cannot_spend_the_rediscovery_reserve(self) -> None:
        timer = Timer(240)
        discoveries: list[float] = []
        downloads: list[tuple[str, float, float]] = []

        def discover(budget: Deadline, report: Report) -> Discovery:
            self.assertEqual(budget.end, 240)
            discoveries.append(timer.tick)
            if len(discoveries) == 1:
                timer.sleep(160)
                return two_managed(budget, report)
            return discover_url(DELEGATED_URL, report)

        def fetch(url: str, budget: Deadline, **_kwargs: object) -> Response:
            downloads.append((url, timer.tick, budget.end))
            if url != DELEGATED_URL:
                timer.sleep(min(14, budget.remaining()))
                budget.remaining()
            return Response(200, STALE if url != DELEGATED_URL else EXPECTED, {}, url)

        def current(budget: Deadline) -> bool:
            self.assertEqual(budget.end, 240)
            return True

        self.transport.get.side_effect = fetch
        verify_publication(EXPECTED, discover, current, self.transport, timer.deadline, self.report)
        self.assertEqual(discoveries, [0, 180])
        self.assertEqual(
            downloads, [(URL, 160, 180), (NEW_URL, 174, 180), (DELEGATED_URL, 180, 220)]
        )
        self.assertEqual(validate_report(self.report.serialise(), "publication", REVISION), "pass")

    def test_currency_guard_crossing_cutoff_never_fetches_the_obsolete_next_url(self) -> None:
        for after_cutoff in ("current", "unavailable", "superseded"):
            with self.subTest(currency=after_cutoff):
                self.verify_cutoff_currency(after_cutoff)

    def verify_cutoff_currency(self, after_cutoff: str) -> None:
        timer = Timer(240)
        discoveries: list[float] = []
        checks: list[float] = []
        report = Report("publication", REVISION)
        complete_work(report, "input")

        def discover(budget: Deadline, status: Report) -> Discovery:
            discoveries.append(timer.tick)
            if len(discoveries) == 1:
                timer.sleep(170)
                return two_managed(budget, status)
            return discover_url(DELEGATED_URL, status)

        def current(budget: Deadline) -> bool:
            self.assertEqual(budget.end, 240)
            checks.append(timer.tick)
            if len(checks) == 3:
                timer.sleep(12)
            if len(checks) == 4 and after_cutoff == "unavailable":
                raise FetchError("main-reference-unavailable")
            return len(checks) != 4 or after_cutoff != "superseded"

        transport = Mock()
        transport.get.return_value = Response(200, EXPECTED, {}, URL)
        verify_publication(EXPECTED, discover, current, transport, timer.deadline, report)
        checked = validate_report(report.serialise(), "publication", REVISION)
        self.assertEqual(checks[:4], [0, 170, 170, 182])
        if after_cutoff == "current":
            self.assertEqual(discoveries, [0, 182])
            self.assertEqual(
                [call.args[0] for call in transport.get.call_args_list], [URL, DELEGATED_URL]
            )
            self.assertEqual(report.stages["publication"].work, Work(1, 1, 1))
            self.assertEqual(checked, "pass")
        else:
            self.assertEqual(discoveries, [0])
            transport.get.assert_called_once()
            self.assertEqual(report.stages["publication"].work, Work(2, 1, 0))
            self.assertEqual(
                checked, "incomplete" if after_cutoff == "unavailable" else "superseded"
            )

    def test_late_feed_oserror_returns_receiver_valid_incomplete_report(self) -> None:
        prefix = network("8.8.8.0/24")
        registration = Registration(Span.of(prefix), "ORG-OWNER", (URL,))
        with (
            patch(
                "ip_geofeed.operations.publication.load_policy",
                return_value=Policy((), frozenset()),
            ),
            patch("ip_geofeed.operations.publication.read_bounded", return_value=EXPECTED),
            patch("ip_geofeed.operations.publication.Evidence") as evidence,
            patch("ip_geofeed.networking.transport.Transport.get", side_effect=OSError) as fetch,
            redirect_stdout(StringIO()) as stdout,
        ):
            provider = evidence.return_value

            def bind(transport: object, _asn: int) -> object:
                provider.transport = transport
                return provider

            evidence.side_effect = bind
            provider.observations.return_value = Observation(
                (prefix,), ObservationEvidence(OBSERVATION_TIME, OBSERVATION_TIME, 1, 1, 1, 1)
            )
            provider.rpki.return_value = "invalid-length"
            provider.as_registrant.return_value = "ORG-OWNER"
            provider.ranges.return_value = ([registration], registration)
            self.assertEqual(run_live_check("audit", ["--revision", REVISION]), 2)
            raw = stdout.getvalue()
            decoded = decode_report(raw, "audit", REVISION)
            self.assertEqual(decoded.outcome, "incomplete")
            self.assertEqual(decoded.stages["authority"].work, Work(1, 1, 1))
            self.assertEqual(decoded.stages["feeds"].work, Work(1, 1, 0))
            self.assertIn(
                ("feeds", "incomplete", "network-io-unavailable"),
                {(row.stage, row.severity, row.code) for row in decoded.findings},
            )
            self.assertIn('"code":"rpki-invalid-length"', raw)
            self.assertNotIn("transport-initialisation-unavailable", raw)
            fetch.side_effect = RuntimeError("programming bug")
            with self.assertRaisesRegex(RuntimeError, "programming bug"):
                run_live_check("audit", ["--revision", REVISION])
            self.assertEqual(stdout.getvalue(), raw)

    def setUp(self) -> None:
        self.timer = Timer(PUBLICATION_WINDOW)
        self.report = Report("publication", REVISION)
        complete_work(self.report, "input")
        self.transport = Mock()

    def test_currency_io_error_is_incomplete_at_initial_or_final_boundary(self) -> None:
        for initial_ok in (False, True):
            with self.subTest(initial_ok=initial_ok):
                report = Report("publication", REVISION)
                complete_work(report, "input")
                self.transport.get.return_value = Response(200, EXPECTED, {}, URL)
                discover = Mock(side_effect=lambda _, status: discover_url(URL, status))
                unavailable = Mock(side_effect=OSError("unpublished text"))
                verify_publication(
                    EXPECTED,
                    discover,
                    (lambda _: True) if initial_ok else unavailable,
                    self.transport,
                    self.timer.deadline,
                    report,
                    final_currency=unavailable,
                )
                decoded = decode_report(report.serialise(), "publication", REVISION)
                self.assertEqual(decoded.outcome, "incomplete")
                self.assertEqual(decoded.stages["currency"].work, Work(1, 1, 0))
                self.assertEqual(decoded.stages["publication"].work.attempted, int(initial_ok))
                self.assertEqual(
                    [(row.stage, row.code) for row in decoded.findings],
                    [("currency", "network-io-unavailable")],
                )

    def test_publication_io_error_keeps_proven_sibling_byte_mismatch(self) -> None:
        prefix = network("8.8.8.0/24")
        span = Span.of(prefix)

        def discover(_deadline: Deadline, report: Report) -> Discovery:
            complete_discovery(report, 2, 2)
            return Discovery(
                tuple(Selection(prefix, span, span, url, False) for url in (URL, NEW_URL))
            )

        def fetch(url: str, *_args: object, **_kwargs: object) -> Response:
            if url == URL:
                raise OSError("unpublished text")
            return Response(200, STALE, {}, url)

        self.transport.get.side_effect = fetch
        verify_publication(
            EXPECTED, discover, lambda _: True, self.transport, self.timer.deadline, self.report
        )
        decoded = decode_report(self.report.serialise(), "publication", REVISION)
        self.assertEqual(decoded.outcome, "incomplete")
        self.assertEqual(decoded.stages["publication"].work, Work(2, 2, 1))
        self.assertEqual(
            {(finding.severity, finding.code) for finding in decoded.findings},
            {("failure", "publication-byte-mismatch"), ("incomplete", "network-io-unavailable")},
        )

    def test_poll_wait_uses_one_clock_sample_to_decide_and_bound_sleep(self) -> None:
        for next_sample in (60.0, 60.125):
            with self.subTest(next_sample=next_sample):
                now = Mock(side_effect=[59.75, next_sample, next_sample, next_sample])
                sleep = Mock()
                current = Mock()
                clock = Clock(now, sleep)
                poll = _Poll(
                    EXPECTED,
                    Mock(),
                    current,
                    self.transport,
                    Deadline(clock, PUBLICATION_WINDOW),
                    self.report,
                )
                self.assertTrue(poll.wait(0, 60, PUBLICATION_WINDOW))
                sleep.assert_called_once_with(0.25)
                current.assert_not_called()

    def test_poll_wait_does_not_sleep_or_check_currency_at_or_after_final_wake(self) -> None:
        for now in (30, 31):
            with self.subTest(now=now):
                sleep = Mock()
                current = Mock()
                poll = _Poll(
                    EXPECTED,
                    Mock(),
                    current,
                    self.transport,
                    Deadline(Clock(Mock(return_value=now), sleep), PUBLICATION_WINDOW),
                    self.report,
                )
                self.assertTrue(poll.wait(0, 60, 30))
                sleep.assert_not_called()
                current.assert_not_called()

    def test_exact_decoded_bytes_not_rows_and_ignore_delegated_feed(self) -> None:
        self.transport.get.side_effect = [
            Response(200, EXPECTED.replace(b"\r\n", b"\n"), {"etag": '"old"'}, URL),
            Response(200, EXPECTED, {}, URL),
        ]
        discover = Mock(side_effect=lambda _, report: discover_url(URL, report))
        current, final = Mock(return_value=True), Mock(return_value=True)
        verify_publication(
            EXPECTED,
            discover,
            current,
            self.transport,
            self.timer.deadline,
            self.report,
            final_currency=final,
        )
        self.assertEqual(self.report.outcome, "pass")
        self.assertEqual(issue_lines(self.report.serialise(), "publication", REVISION), (True, []))
        self.assertEqual(validate_report(self.report.serialise(), "publication", REVISION), "pass")
        self.assertEqual(self.transport.get.call_count, 2)
        self.assertEqual(self.report.stages["publication"].work, Work(1, 1, 1))
        self.assertTrue(
            all(call.kwargs == {"fresh": True} for call in self.transport.get.call_args_list)
        )
        discover.assert_called_once()
        self.assertEqual(self.timer.tick, 60)
        self.assertEqual(current.call_count, 3)
        final.assert_called_once_with(self.timer.deadline)

    def test_full_bounded_window_refreshes_discovery_before_final_mismatch(self) -> None:
        discovery_times: list[float] = []

        def discover(_deadline: Deadline, report: Report) -> Discovery:
            discovery_times.append(self.timer.tick)
            if len(discovery_times) != 1:
                return discover_url(NEW_URL, report)
            complete_discovery(report, 2, 2)
            prefix = network("8.8.8.0/24")
            span = Span.of(prefix)
            return Discovery(
                (
                    Selection(prefix, span, span, URL, False),
                    Selection(prefix, span, span, URL + "/extra", False),
                )
            )

        def fetch(url: str, _deadline: Deadline, *, fresh: bool) -> Response:
            return Response(
                200,
                STALE,
                {"cache-control": "max-age=240, public", "age": "30", "etag": '"stale"'},
                url,
            )

        self.transport.get.side_effect = fetch
        final = Mock(return_value=True)
        verify_publication(
            EXPECTED,
            discover,
            lambda _: True,
            self.transport,
            self.timer.deadline,
            self.report,
            final_currency=final,
        )
        self.assertEqual(self.report.outcome, "failure")
        self.assertIn("publication-byte-mismatch", {item["code"] for item in self.report.findings})
        self.assertEqual(discovery_times, [0.0, PUBLICATION_WINDOW - 600])
        self.assertGreaterEqual(
            self.timer.tick, PUBLICATION_WINDOW - 2 * CURRENCY_CHECK_SECONDS - 15
        )
        self.assertLess(self.timer.tick, PUBLICATION_WINDOW)
        self.assertTrue(
            all(
                call.args[0] in {URL, URL + "/extra", NEW_URL}
                for call in self.transport.get.call_args_list
            )
        )
        self.assertIn(URL + "/extra", {call.args[0] for call in self.transport.get.call_args_list})
        self.assertEqual(self.report.stages["publication"].work, Work(1, 1, 1))
        final.assert_called_once_with(self.timer.deadline)
        first_new = next(
            call for call in self.transport.get.call_args_list if call.args[0] == NEW_URL
        )
        self.assertEqual(first_new.kwargs, {"fresh": True})

    def test_whole_window_bounds_initial_discovery_and_final_fetch(self) -> None:
        def too_slow(deadline: Deadline, report: Report) -> Discovery:
            self.timer.sleep(PUBLICATION_WINDOW)
            deadline.remaining()
            return discover_url(URL, report)

        verify_publication(
            EXPECTED, too_slow, lambda _: True, self.transport, self.timer.deadline, self.report
        )
        self.assertEqual(self.report.outcome, "incomplete")
        self.transport.get.assert_not_called()
        self.timer = Timer(PUBLICATION_WINDOW)
        self.report = Report("publication", REVISION)
        complete_work(self.report, "input")

        def fetch(url: str, deadline: Deadline, *, fresh: bool) -> Response:
            if self.timer.tick >= PUBLICATION_WINDOW - 600:
                self.timer.sleep(deadline.remaining())
                deadline.remaining()
            return Response(200, STALE, {}, url)

        self.transport.get.side_effect = fetch
        final = Mock(return_value=True)
        verify_publication(
            EXPECTED,
            lambda _, report: discover_url(URL, report),
            lambda deadline: bool(deadline.remaining()),
            self.transport,
            self.timer.deadline,
            self.report,
            final_currency=final,
        )
        self.assertEqual(self.report.outcome, "incomplete")
        self.assertEqual(self.timer.tick, PUBLICATION_WINDOW - CURRENCY_CHECK_SECONDS)
        final.assert_called_once_with(self.timer.deadline)

    def test_superseded_during_poll_cannot_pass(self) -> None:
        self.transport.get.return_value = Response(200, STALE, {}, URL)
        verify_publication(
            EXPECTED,
            lambda _, report: discover_url(URL, report),
            lambda _: self.timer.tick < 60,
            self.transport,
            self.timer.deadline,
            self.report,
        )
        self.assertEqual(self.report.outcome, "superseded")
        self.assertEqual(self.report.stages["publication"].state, "superseded")
        self.assertEqual(self.report.stages["publication"].work, Work(1, 1, 0))
        self.assertEqual(issue_lines(self.report.serialise(), "publication", REVISION), (False, []))
        self.assertEqual(
            validate_report(self.report.serialise(), "publication", REVISION), "superseded"
        )
        self.assertEqual(self.transport.get.call_count, 1)

    def test_final_currency_timeout_cannot_turn_exact_bytes_into_pass(self) -> None:
        self.transport.get.return_value = Response(200, EXPECTED, {}, URL)
        count = 0

        def current(deadline: Deadline) -> bool:
            nonlocal count
            count += 1
            if count == 3:
                self.timer.sleep(deadline.remaining())
            return True

        verify_publication(
            EXPECTED,
            lambda _, report: discover_url(URL, report),
            current,
            self.transport,
            self.timer.deadline,
            self.report,
        )
        self.assertEqual(self.report.outcome, "incomplete")
        self.assertEqual(self.report.stages["publication"].work, Work(1, 1, 0))
        self.assertEqual(self.report.stages["currency"].work, Work(1, 1, 0))
        self.assertEqual(
            validate_report(self.report.serialise(), "publication", REVISION), "incomplete"
        )
        document = json.loads(self.report.serialise())
        document["stages"]["currency"].update(
            reason="work-unknown", work={"expected": None, "attempted": 0, "evaluated": 0}
        )
        with self.assertRaises(ValueError):
            validate_report(json.dumps(document), "publication", REVISION)

    def test_stale_final_currency_at_deadline_retains_attempted_publication(self) -> None:
        self.transport.get.return_value = Response(200, EXPECTED, {}, URL)
        checks = 0

        def current(deadline: Deadline) -> bool:
            nonlocal checks
            checks += 1
            if checks == 3:
                self.timer.sleep(deadline.remaining())
                return False
            return True

        verify_publication(
            EXPECTED,
            lambda _, report: discover_url(URL, report),
            current,
            self.transport,
            self.timer.deadline,
            self.report,
        )

        self.assertEqual(self.timer.tick, PUBLICATION_WINDOW)
        self.assertEqual(self.report.stages["currency"].work, Work(1, 1, 1))
        self.assertEqual(self.report.stages["publication"].work, Work(1, 1, 0))
        self.assertEqual(
            validate_report(self.report.serialise(), "publication", REVISION), "superseded"
        )

    def test_discovery_at_deadline_cannot_claim_no_managed_warning(self) -> None:
        def discover(deadline: Deadline, report: Report) -> Discovery:
            prefix = network("8.8.8.0/24")
            span = Span.of(prefix)
            self.timer.sleep(deadline.remaining())
            complete_discovery(report, 1, 0)
            return Discovery((Selection(prefix, span, span, DELEGATED_URL, True),))

        verify_publication(
            EXPECTED, discover, lambda _: True, self.transport, self.timer.deadline, self.report
        )

        self.transport.get.assert_not_called()
        self.assertEqual(self.report.stages["publication"].state, "incomplete")
        self.assertNotIn("no-managed-publications", {row["code"] for row in self.report.findings})
        self.assertEqual(
            validate_report(self.report.serialise(), "publication", REVISION), "incomplete"
        )

    def test_no_managed_warning_still_uses_distinct_final_guard(self) -> None:
        def discover(_deadline: Deadline, report: Report) -> Discovery:
            prefix = network("8.8.8.0/24")
            span = Span.of(prefix)
            complete_discovery(report, 1, 0)
            return Discovery((Selection(prefix, span, span, DELEGATED_URL, True),))

        current, final = Mock(return_value=True), Mock(return_value=True)
        verify_publication(
            EXPECTED,
            discover,
            current,
            self.transport,
            self.timer.deadline,
            self.report,
            final_currency=final,
        )
        current.assert_called_once_with(self.timer.deadline)
        final.assert_called_once_with(self.timer.deadline)
        self.transport.get.assert_not_called()
        self.assertEqual(
            validate_report(self.report.serialise(), "publication", REVISION), "warning"
        )


class IssuesTests(unittest.TestCase):
    def setUp(self) -> None:
        self.enterContext(
            patch("ip_geofeed.github.issues.revision_obligations", return_value=MANAGED_OBLIGATIONS)
        )
        self.audit = report_json("audit", REVISION)
        self.publication = report_json("publication", REVISION)
        self.issues = Mock()
        self.issues.find.return_value = None
        self.issues.api.pauses = 0

    def test_runtime_is_required_before_cli_parsing(self) -> None:
        with (
            patch(
                "ip_geofeed.github.issues.runtime.require_runtime",
                side_effect=SystemExit("runtime"),
            ),
            patch("ip_geofeed.github.issues.argparse.ArgumentParser") as parser,
            self.assertRaisesRegex(SystemExit, "runtime"),
        ):
            main(["--apply"])
        parser.assert_not_called()

    def test_no_apply_is_refused_before_transport(self) -> None:
        with (
            patch("sys.argv", ["ip_geofeed.github.issues.py"]),
            patch("ip_geofeed.github.issues.Transport") as network_client,
            patch("builtins.print"),
        ):
            self.assertEqual(main([]), 2)
        network_client.assert_not_called()

    def test_publisher_dispatch_without_site_packages_refuses_untrusted_context(self) -> None:
        # Start the real isolated source entrypoint, without the parent's workflow environment.
        result = subprocess.run(  # noqa: S603 - pinned interpreter and local source, no shell.
            [sys.executable, *STRICT_FLAGS, "-S", str(ROOT / "src"), "reconcile-issue", "--apply"],
            env={},
            capture_output=True,
            encoding="ascii",
            check=False,
            timeout=10,
        )
        self.assertEqual(
            (result.returncode, result.stdout, result.stderr),
            (
                2,
                "issue-publisher-not-authorised\n",
                "",
            ),
        )

    def test_apply_requires_exact_workflow_context_before_transport(self) -> None:
        for field, value in (
            ("GITHUB_ACTIONS", "True"),
            ("GITHUB_REPOSITORY", "owner/repo"),
            ("GITHUB_REPOSITORY", PUBLICATION_REPOSITORY.upper()),
            ("GITHUB_REF", "refs/heads/feature"),
            ("GITHUB_REF", "refs/tags/main"),
            ("GITHUB_EVENT_NAME", "pull_request"),
            ("GITHUB_EVENT_NAME", ""),
        ):
            env = self.workflow_env("synthetic")
            env[field] = value
            with (
                self.subTest(field=field, value=value),
                patch.dict(os.environ, env, clear=True),
                patch("ip_geofeed.github.issues.Transport") as transport,
                patch("builtins.print") as log,
            ):
                self.assertEqual(main(["--apply"]), 2)
                transport.assert_not_called()
                log.assert_called_once_with("issue-publisher-not-authorised")

    def test_abbreviated_apply_is_not_authorisation(self) -> None:
        with (
            patch.dict(os.environ, self.workflow_env("synthetic"), clear=True),
            patch("sys.stderr"),
            patch("ip_geofeed.github.issues.Transport") as transport,
            self.assertRaises(SystemExit) as error,
        ):
            main(["--app"])
        self.assertEqual(error.exception.code, 2)
        transport.assert_not_called()

    def test_help_names_the_command_without_exposing_the_launcher_path(self) -> None:
        with (
            patch("sys.argv", ["/private/synthetic/path/geofeed"]),
            redirect_stdout(StringIO()) as output,
            self.assertRaises(SystemExit) as error,
        ):
            main(["--help"])
        self.assertEqual(error.exception.code, 0)
        self.assertIn("usage: geofeed reconcile-issue", output.getvalue())
        self.assertNotIn("/private/synthetic/path", output.getvalue())

    def workflow_env(self, token: str) -> dict[str, str]:
        return {
            "GITHUB_ACTIONS": "true",
            "GITHUB_REF": "refs/heads/main",
            "GITHUB_EVENT_NAME": "push",
            "GITHUB_REPOSITORY": PUBLICATION_REPOSITORY,
            "GITHUB_SHA": REVISION,
            "GITHUB_RUN_ID": "10",
            "GITHUB_RUN_ATTEMPT": "1",
            "GH_ISSUE_TOKEN": token,
            "AUDIT_REPORT": bind_fixture(self.audit, RunBinding(10, 1)),
            "PUBLICATION_REPORT": bind_fixture(self.publication, RunBinding(10, 1)),
        }

    def test_entrypoint_accepts_legacy_and_long_stateless_tokens(self) -> None:
        run = {
            "id": 10,
            "run_number": 7,
            "run_attempt": 1,
            "event": "push",
            "head_branch": "main",
            "head_sha": REVISION,
            "created_at": "2026-11-21T16:00:00Z",
            "run_started_at": "2026-11-21T16:00:00Z",
            "head_repository": {"full_name": PUBLICATION_REPOSITORY},
        }
        for token in (
            "ghs_" + "a" * 36,
            "ghs_fixture_" + "a" * 40 + "." + "b" * 426 + "." + "c" * 40,
        ):
            replies = [
                response(run),
                response({"workflow_runs": [run], "total_count": 1}),
                response({"ref": "refs/heads/main", "object": {"type": "commit", "sha": REVISION}}),
                response([]),
            ]
            with (
                self.subTest(length=len(token)),
                patch.dict(os.environ, self.workflow_env(token), clear=True),
                patch("sys.argv", ["ip_geofeed.github.issues.py", "--apply"]),
                patch("builtins.print") as log,
                patch(
                    "ip_geofeed.networking.transport.Transport._exchange", side_effect=replies
                ) as exchange,
            ):
                self.assertEqual(main(["--apply"]), 0)
                log.assert_called_once_with("issue-unchanged")
            self.assertEqual(exchange.call_count, 4)
            for call in exchange.call_args_list:
                self.assertEqual((call.args[0].host, call.args[0].port), ("api.github.com", 443))
                self.assertEqual(call.args[4] if len(call.args) > 4 else "GET", "GET")
            self.assertEqual(
                [call.kwargs.get("github_token") for call in exchange.call_args_list], [token] * 4
            )

    def test_entrypoint_token_rejections_are_named_and_do_not_start_transport(self) -> None:
        for token, code in (
            ("", "github-token-missing"),
            ("x" * 4097, "github-token-size-limit"),
            ("synthetic\r\nInjected: secret", "github-token-unsafe-header"),
            ("synthetic\u00e9", "github-token-unsafe-header"),
        ):
            with (
                self.subTest(code=code),
                patch.dict(os.environ, self.workflow_env(token), clear=True),
                patch("sys.argv", ["ip_geofeed.github.issues.py", "--apply"]),
                patch("builtins.print") as log,
                patch("ip_geofeed.github.issues.Transport") as transport,
            ):
                self.assertEqual(main(["--apply"]), 2)
                transport.assert_not_called()
                log.assert_called_once_with(f"issue-publisher-incomplete: {code}")

    def test_entrypoint_emits_safe_fetch_error_code(self) -> None:
        with (
            patch.dict(os.environ, self.workflow_env("synthetic"), clear=True),
            patch("sys.argv", ["ip_geofeed.github.issues.py", "--apply"]),
            patch("builtins.print") as log,
            patch(
                "ip_geofeed.networking.transport.Transport._exchange",
                return_value=response({}, status=401),
            ),
        ):
            self.assertEqual(main(["--apply"]), 2)
            log.assert_called_once_with(
                "issue-publisher-incomplete: github-http-status "
                "operation=workflow-run status=401 attempt=1 throttle=none"
            )

    def test_issue_api_only_edits_marked_bot_issue(self) -> None:
        marked = {
            "number": 9,
            "title": "Previous title",
            "state": "open",
            "body": MARKER + "\nprevious",
            "user": {"login": BOT},
        }
        another = {**marked, "number": 10, "user": {"login": "human"}}
        transport = Mock()
        transport.github_exchange.side_effect = [
            response([marked, another]),
            response(dict(marked, state="closed", state_reason="completed")),
        ]
        issues = Issues(GitHubAPI(transport, "token", Timer().deadline), "owner/repo")
        self.assertEqual(
            reconcile_fixture(issues, report_window, self.audit, self.publication, REVISION),
            "closed",
        )
        operation = transport.github_exchange.call_args
        self.assertEqual(operation.args[0], "/repos/owner/repo/issues/9")
        self.assertEqual(
            operation.kwargs,
            {"method": "PATCH", "payload": {"state": "closed", "state_reason": "completed"}},
        )

    def test_only_complete_current_recovery_could_close(self) -> None:
        self.issues.find.return_value = TrackingIssue(
            123, TITLE, MARKER + "\nprevious", "open", None
        )
        self.assertEqual(
            reconcile_fixture(self.issues, report_window, self.audit, "", REVISION), "updated"
        )
        self.assertNotEqual(self.issues.write.call_args.args[1].get("state"), "closed")
        self.issues.write.reset_mock()
        current = Mock(side_effect=[report_window(), None])
        self.assertEqual(
            reconcile_fixture(self.issues, current, self.audit, self.publication, REVISION),
            "superseded",
        )
        self.issues.write.assert_not_called()
        self.assertEqual(
            reconcile_fixture(self.issues, report_window, self.audit, self.publication, REVISION),
            "closed",
        )
        self.assertEqual(self.issues.write.call_args.args[1]["state"], "closed")

    def test_null_missing_or_contradictory_report_evidence_cannot_close(self) -> None:
        self.issues.find.return_value = TrackingIssue(
            123, TITLE, MARKER + "\nprevious", "open", None
        )
        for mode in ("audit", "publication"):
            document = json.loads(report_json(mode, REVISION))
            for field in document:
                missing = {key: value for key, value in document.items() if key != field}
                for altered in (missing, dict(document, **{field: None})):
                    with self.subTest(mode=mode, field=field, altered=altered):
                        self.issues.write.reset_mock()
                        audit, publication = self.audit, self.publication
                        if mode == "audit":
                            audit = json.dumps(altered)
                        else:
                            publication = json.dumps(altered)
                        self.assertEqual(
                            reconcile_fixture(
                                self.issues, report_window, audit, publication, REVISION
                            ),
                            "updated",
                        )
                        self.assertEqual(self.issues.write.call_args.args[1]["state"], "open")
            self.assertFalse(
                issue_lines(json.dumps(dict(document, outcome="failure")), mode, REVISION)[0]
            )

    def test_superseded_and_injected_report_never_publish_unsafe_text(self) -> None:
        report = Report("publication", REVISION)
        complete_work(report, "input")
        stale_currency(report)
        current = Mock(return_value=report_window())
        self.assertEqual(
            reconcile_fixture(self.issues, current, self.audit, report.serialise(), REVISION),
            "superseded",
        )
        current.assert_not_called()
        self.issues.find.assert_not_called()
        self.issues.write.assert_not_called()
        tampered = json.loads(report_json("audit", REVISION, "warning"))
        tampered["findings"][0]["code"] = "@someone https://user:secret@example.org"
        complete, lines = issue_lines(json.dumps(tampered), "audit", REVISION)
        self.assertFalse(complete)
        self.assertNotIn("secret", lines[0])
        self.assertIn("invalid report", lines[0])
        tampered["findings"][0].update({"code": "safe", "prefix": "127.0.0.0/8"})
        self.assertIn("invalid report", issue_lines(json.dumps(tampered), "audit", REVISION)[1][0])

    def test_routing_evidence_mutations_never_allow_close(self) -> None:
        self.issues.find.return_value = TrackingIssue(123, TITLE, MARKER + "\nold", "open", None)
        base = report_fixture("audit", REVISION)
        for key, invalid_values in (
            ("scope", ("another-source", None)),
            ("snapshot_at", ("yesterday", "2026-02-30T10:00:00Z", "0001-01-01T00:00:00+23:00")),
            ("evaluated_at", (None, "2026-11-21T16:00:00+00:00", "2026-11-21T16:00Z")),
            ("snapshot_rows", (False, 2, 30001)),
            ("collectors", (False, -1, 0, "2")),
            ("matching_paths", (True, -1, 0, 1, 2.0)),
            ("prefixes", (False, -1, 0, 4)),
        ):
            for value in invalid_values:
                with self.subTest(key=key, value=value):
                    observations = base.observations | {key: value}
                    raw = json.dumps(dict(base.document(), observations=observations))
                    self.issues.write.reset_mock()
                    self.assertEqual(
                        reconcile_fixture(
                            self.issues, report_window, raw, self.publication, REVISION
                        ),
                        "updated",
                    )
                    self.assertEqual(self.issues.write.call_args.args[1]["state"], "open")
                    self.assertIn("invalid report", self.issues.write.call_args.args[1]["body"])

    def test_observation_age_at_evaluation_cannot_be_replayed_as_fresh(self) -> None:
        document = json.loads(self.audit)
        document["observations"]["snapshot_at"] = "2020-01-01T00:00:00Z"
        with self.assertRaisesRegex(ValueError, "missing or invalid report"):
            validate_report(json.dumps(document), "audit", REVISION)

    def test_positive_bgp_with_unevaluated_rpki_is_rejected_before_issue_recovery(self) -> None:
        self.issues.find.return_value = TrackingIssue(123, TITLE, MARKER + "\nold", "open", None)
        for severity in ("warning", "failure", "incomplete"):
            with self.subTest(severity=severity):
                base = report_fixture("audit", REVISION)
                base.add("authority", severity, "test-authority")
                document = json.loads(base.serialise())
                document["stages"]["rpki"]["work"]["expected"] = None
                document["stages"]["rpki"]["work"]["attempted"] = 0
                document["stages"]["rpki"]["work"]["evaluated"] = 0
                document["stages"]["rpki"].update(state="incomplete", reason="work-unknown")
                raw = json.dumps(document)
                self.assertEqual(
                    reconcile_fixture(self.issues, report_window, raw, self.publication, REVISION),
                    "updated",
                )
                payload = self.issues.write.call_args.args[1]
                self.assertEqual(payload["state"], "open")
                self.assertIn("invalid report", payload["body"])
                with self.assertRaisesRegex(ValueError, "missing or invalid report"):
                    validate_report(raw, "audit", REVISION)

    def test_positive_bgp_rejects_rpki_warnings_and_mislabelled_missing_evidence(self) -> None:
        cases: tuple[tuple[ReportStage, ReportSeverity, str, str | None], ...] = (
            ("rpki", "warning", "invented-warning", None),
            ("rpki", "warning", "rpki-evidence-missing", None),
            ("rpki", "failure", "rpki-evidence-missing", None),
            ("rpki", "incomplete", "rpki-evidence-missing", "8.8.8.0/24"),
            ("authority", "incomplete", "rpki-evidence-missing", None),
        )
        for stage, severity, code, prefix in cases:
            with self.subTest(stage=stage, severity=severity, code=code, prefix=prefix):
                base = report_fixture("audit", REVISION)
                base.add(stage, severity, "test-finding")
                finding = {"stage": stage, "severity": severity, "code": code}
                if prefix is not None:
                    finding["prefix"] = prefix
                raw = json.dumps(dict(base.document(), findings=[finding]))
                with self.assertRaisesRegex(ValueError, "missing or invalid report"):
                    validate_report(raw, "audit", REVISION)

        base = report_fixture("audit", REVISION)
        base.add("rpki", "incomplete", "deadline-exceeded")
        warning = {"stage": "rpki", "severity": "warning", "code": "invented-warning"}
        raw = json.dumps(dict(base.document(), findings=[*base.findings, warning]))
        with self.assertRaisesRegex(ValueError, "missing or invalid report"):
            validate_report(raw, "audit", REVISION)

    def test_report_schema_rejects_extra_missing_and_contradictory_fields(self) -> None:
        base = report_fixture("audit", REVISION)
        audit_document = base.document()
        for document in (
            dict(audit_document, unknown="unexpected"),
            dict(audit_document, revision="b" * 40),
            dict(audit_document, mode="publication"),
            dict(audit_document, observations={}),
            dict(audit_document, observations=base.observations | {"extra": 0}),
            dict(
                audit_document,
                observations={
                    key: value for key, value in base.observations.items() if key != "collectors"
                },
            ),
            dict(
                audit_document,
                stages=json.loads(base.serialise())["stages"] | {"bgp": "warning"},
                outcome="warning",
            ),
            dict(audit_document, findings=[{"stage": "rpki", "severity": "failure", "code": "x"}]),
            dict(
                audit_document,
                findings=[{"stage": "rpki", "severity": "info", "code": "x", "extra": 0}],
            ),
        ):
            with self.subTest(document=document):
                raw = json.dumps(document)
                with self.assertRaisesRegex(ValueError, "^missing or invalid report$"):
                    validate_report(raw, "audit", REVISION)
                complete, lines = issue_lines(raw, "audit", REVISION)
                self.assertFalse(complete)
                self.assertIn("invalid report", lines[0])
        publication = report_fixture("publication", REVISION)
        publication.observations = base.observations
        self.assertIn(
            "invalid report", issue_lines(publication.serialise(), "publication", REVISION)[1][0]
        )

    def test_reserved_finding_cannot_claim_another_stage_or_severity(self) -> None:
        cases: tuple[tuple[ReportMode, str, str, str], ...] = (
            ("audit", "authority", "warning", "rpki-invalid-length"),
            ("audit", "authority", "warning", "local-file-unavailable"),
            ("publication", "publication", "warning", "publication-byte-mismatch"),
            ("publication", "authority", "warning", "publication-http-status"),
        )
        for mode, stage, severity, code in cases:
            with self.subTest(mode=mode, stage=stage, code=code):
                document = json.loads(report_json(mode, REVISION))
                document["outcome"] = severity
                finding = {"stage": stage, "severity": severity, "code": "synthetic-warning"}
                document["findings"] = [finding]
                self.assertEqual(validate_report(json.dumps(document), mode, REVISION), severity)
                finding["code"] = code
                with self.assertRaises(ValueError):
                    validate_report(json.dumps(document), mode, REVISION)

    def test_valid_empty_observation_warns_without_rpki_and_cannot_close(self) -> None:
        self.issues.find.return_value = TrackingIssue(123, TITLE, MARKER + "\nold", "open", None)
        for collectors in (0, 2):
            report = Report("audit", REVISION)
            complete_work(report, "input")
            evidence = Mock()
            evidence.observations.return_value = Observation(
                (),
                ObservationEvidence(
                    OBSERVATION_TIME, OBSERVATION_TIME, collectors, collectors, 0, 0
                ),
            )
            evidence.transport.get.return_value = Response(200, EXPECTED, {}, URL)
            with patch(
                "ip_geofeed.operations.audit.discover",
                side_effect=lambda _feed, _policy, _evidence, _deadline, status, _origins, **_kw: (
                    discover_url(URL, status)
                ),
            ):
                audit(
                    parse_feed(EXPECTED, own=True),
                    Policy((), frozenset()),
                    evidence,
                    Timer().deadline,
                    report,
                )
            evidence.rpki.assert_not_called()
            self.assertEqual(report.stages["rpki"].reason, "no-observed-routes")
            self.issues.write.reset_mock()
            self.assertEqual(
                reconcile_fixture(
                    self.issues, report_window, report.serialise(), self.publication, REVISION
                ),
                "updated",
            )
            payload = self.issues.write.call_args.args[1]
            self.assertEqual(payload["state"], "open")
            self.assertIn("no-observed-origin-routes", payload["body"])
            self.assertIn("`audit/rpki`: **skipped** (`no-observed-routes`)", payload["body"])
            for altered in (
                dict(report.document(), findings=[]),
                dict(
                    report.document(),
                    stages=json.loads(report.serialise())["stages"]
                    | {
                        "rpki": {
                            "state": "complete",
                            "reason": None,
                            "work": {
                                "expected": 1,
                                "attempted": 1,
                                "evaluated": 1,
                            },
                        },
                    },
                ),
                dict(report.document(), observations=report.observations | {"matching_paths": 1}),
            ):
                self.assertIn(
                    "invalid report", issue_lines(json.dumps(altered), "audit", REVISION)[1][0]
                )

    def test_uncorroborated_supersession_is_invalid_not_a_noop(self) -> None:
        report = Report("publication", REVISION)
        complete_work(report, "input")
        stale_currency(report)
        document = report.document()
        for altered in (
            dict(document, findings=[]),
            dict(
                document, findings=[{"stage": "currency", "severity": "superseded", "code": "fake"}]
            ),
            dict(document, observations={"scope": "ripe-ris-bgp-state"}),
            dict(
                document,
                stages=json.loads(report.serialise())["stages"]
                | {
                    "input": {
                        "state": "incomplete",
                        "reason": "work-unknown",
                        "work": {
                            "expected": None,
                            "attempted": 0,
                            "evaluated": 0,
                        },
                    },
                },
            ),
        ):
            with self.subTest(altered=altered):
                complete, lines = issue_lines(json.dumps(altered), "publication", REVISION)
                self.assertFalse(complete)
                self.assertIn("invalid report", lines[0])

    def test_actual_input_failure_handoff_preserves_failure_and_unevaluated_checks(self) -> None:
        for mode in ("audit", "publication"):
            with (
                self.subTest(mode=mode),
                patch(
                    "ip_geofeed.operations.publication.read_bounded",
                    return_value=b"invalid-prefix,US,,,\r\n",
                ),
                patch("ip_geofeed.operations.publication.Transport") as transport,
                redirect_stdout(StringIO()) as output,
            ):
                self.assertEqual(run_live_check(mode, ["--revision", REVISION]), 1)
            transport.assert_not_called()
            complete, lines = issue_lines(output.getvalue().removesuffix("\n"), mode, REVISION)
            self.assertFalse(complete)
            self.assertIn(f"- `{mode}/input`: **failure**", lines)
            self.assertTrue(any("**skipped** (`invalid-input`)" in line for line in lines))
            self.assertTrue(all("invalid report" not in line for line in lines))

    def test_finding_overflow_handoff_remains_incomplete(self) -> None:
        report = report_fixture("audit", REVISION)
        for i in range(MAX_FINDINGS + 1):
            report.add("authority", "warning", f"fixture-warning-{i}")
        complete, lines = issue_lines(report.serialise(), "audit", REVISION)
        self.assertFalse(complete)
        self.assertIn("- `audit/authority`: `finding-limit` (incomplete)", lines)
        self.assertIn("- `audit/authority`: **incomplete**", lines)

    def test_size_fallback_handoff_is_incomplete_before_or_after_checks(self) -> None:
        for mode in ("audit", "publication"):
            for evaluated in (False, True):
                with self.subTest(mode=mode, evaluated=evaluated):
                    report = report_fixture(mode, REVISION) if evaluated else Report(mode, REVISION)
                    report.observations["oversized"] = "x" * MAX_REPORT_CHARS
                    raw = report.serialise()
                    self.assertLessEqual(len(raw), MAX_REPORT_CHARS)
                    expected = (
                        report_fixture("audit", REVISION).observations
                        if mode == "audit" and evaluated
                        else {}
                    )
                    self.assertEqual(json.loads(raw)["observations"], expected)
                    stage = ("bgp" if mode == "audit" else "publication") if evaluated else "input"
                    complete, lines = issue_lines(raw, mode, REVISION)
                    self.assertFalse(complete)
                    self.assertIn(f"- `{mode}/{stage}`: `report-size-limit` (incomplete)", lines)

    def test_size_fallback_marker_survives_a_full_set_of_actionable_findings(self) -> None:
        report = report_fixture("audit", REVISION)
        for i in range(MAX_FINDINGS):
            report.add("authority", "warning", f"fixture-incomplete-{i}")
        report.observations["oversized"] = "x" * MAX_REPORT_CHARS
        self.assertEqual(len(report.findings), MAX_FINDINGS)
        complete, lines = issue_lines(report.serialise(), "audit", REVISION)
        self.assertFalse(complete)
        self.assertIn("- `audit/bgp`: `report-size-limit` (incomplete)", lines)
        self.assertIn("- `audit/authority`: `finding-limit` (incomplete)", lines)
        self.assertIn("- `audit/bgp`: **incomplete**", lines)

    def test_publication_input_size_fallback_accepts_evaluated_later_stages(self) -> None:
        report = report_fixture("publication", REVISION)
        document = dict(
            report.document(),
            outcome="incomplete",
            findings=[{"stage": "input", "severity": "incomplete", "code": "report-size-limit"}],
        )
        complete, lines = issue_lines(json.dumps(document), "publication", REVISION)
        self.assertFalse(complete)
        self.assertIn("- `publication/input`: `report-size-limit` (incomplete)", lines)
        document["findings"] = [{"stage": "input", "severity": "incomplete", "code": "other"}]
        self.assertIn(
            "invalid report", issue_lines(json.dumps(document), "publication", REVISION)[1][0]
        )

    def test_report_reader_rejects_oversized_input(self) -> None:
        raw = self.audit + " " * (MAX_REPORT_CHARS - len(self.audit) + 1)
        with self.assertRaisesRegex(ValueError, "^missing or invalid report$"):
            validate_report(raw, "audit", REVISION)
        self.assertIn("invalid report", issue_lines(raw, "audit", REVISION)[1][0])

    def test_shared_validation_rejects_invalid_json_modes_and_duplicate_keys(self) -> None:
        for raw, mode in (
            ("{", "audit"),
            ("null", "audit"),
            ("[" * 2000 + "]" * 2000, "audit"),
            (self.audit.replace('"version":3', '"version":3,"version":3'), "audit"),
            (self.audit, "wrong-mode"),
        ):
            with (
                self.subTest(mode=mode, prefix=raw[:30]),
                self.assertRaisesRegex(ValueError, "^missing or invalid report$"),
            ):
                validate_report(raw, mode, REVISION)

    def test_actionable_findings_labelled_info_cannot_close(self) -> None:
        self.issues.find.return_value = TrackingIssue(123, TITLE, MARKER + "\nold", "open", None)
        cases: tuple[tuple[ReportStage, str], ...] = (
            ("publication", "publication-byte-mismatch"),
            ("authority", "publication-byte-mismatch"),
            ("publication", "geofeed-signature-not-verified"),
        )
        for stage, code in cases:
            with self.subTest(stage=stage, code=code):
                report = report_fixture("publication", REVISION)
                report.add(stage, "info", code)
                raw = report.serialise()
                with self.assertRaisesRegex(ValueError, "^missing or invalid report$"):
                    validate_report(raw, "publication", REVISION)
                self.issues.write.reset_mock()
                self.assertEqual(
                    reconcile_fixture(self.issues, report_window, self.audit, raw, REVISION),
                    "updated",
                )
                payload = self.issues.write.call_args.args[1]
                self.assertEqual(payload["state"], "open")
                self.assertIn("invalid report", payload["body"])

    def test_known_authority_info_does_not_prevent_recovery(self) -> None:
        report = report_fixture("audit", REVISION)
        report.add("authority", "info", "geofeed-signature-not-verified")
        for code in ("plaintext-whois-url-binding", "lease-supported-by-apnic-irr"):
            report.add("authority", "info", code, network("8.8.8.0/24"))
        raw = report.serialise()
        self.assertEqual(validate_report(raw, "audit", REVISION), "pass")
        self.assertEqual(issue_lines(raw, "audit", REVISION), (True, []))

    def test_run_currency_uses_bounded_pagination_without_ordering_assumption(self) -> None:
        repository = "owner/repo"
        run = {
            "id": 10,
            "run_number": 70,
            "run_attempt": 2,
            "event": "schedule",
            "head_branch": "main",
            "head_sha": REVISION,
            "created_at": "2026-11-21T16:00:00Z",
            "run_started_at": "2026-11-21T16:00:00Z",
            "head_repository": {"full_name": repository},
        }
        earlier = [dict(run, id=100 + i, run_number=i) for i in range(1, 51)]
        transport = Mock()
        api = GitHubAPI(transport, "token", Timer().deadline)
        transport.github_exchange.side_effect = [
            response(run),
            response({"workflow_runs": earlier, "total_count": 51}),
            response({"workflow_runs": [run], "total_count": 51}),
        ]
        self.assertTrue(current_run(api, repository, REVISION, 10, 2))
        filter_string = transport.github_exchange.call_args_list[2].args[0]
        self.assertEqual(parse_qs(urlsplit(filter_string).query)["page"], ["2"])
        self.assertIn(">=2026", parse_qs(urlsplit(filter_string).query)["created"][0])
        transport.github_exchange.side_effect = [
            response(run),
            response({"workflow_runs": [dict(run, id=11, run_number=71), run], "total_count": 2}),
        ]
        self.assertFalse(current_run(api, repository, REVISION, 10, 2))
