import json
import unittest
from contextlib import redirect_stdout
from io import StringIO
from unittest.mock import Mock, patch

from ip_geofeed.authority.discovery import Discovery, Selection
from ip_geofeed.authority.registration import Registration
from ip_geofeed.authority.routing import Observation
from ip_geofeed.domain.networks import Span, network
from ip_geofeed.domain.observations import ObservationEvidence
from ip_geofeed.domain.policy import Policy
from ip_geofeed.domain.reports import (
    CURRENCY_CHECK_SECONDS,
    PUBLICATION_WINDOW,
    Report,
    Work,
)
from ip_geofeed.evidence.decoding import decode_report
from ip_geofeed.evidence.encoding import finalise_report
from ip_geofeed.evidence.validation import validate_report
from ip_geofeed.networking.addresses import Target
from ip_geofeed.networking.deadlines import Clock, Deadline, FetchError
from ip_geofeed.networking.transport import Response, Transport
from ip_geofeed.operations.publication import main as run_live_check
from ip_geofeed.publication.schedule import (
    Confirm,
    Discover,
    Discovered,
    DiscoveryStatus,
    Fetch,
    Fetched,
    PollState,
    Revision,
    Schedule,
    Wait,
    Waited,
)
from ip_geofeed.publication.verification import verify_publication
from tests.support.fixtures import (
    OBSERVATION_TIME,
    Timer,
    complete_discovery,
    complete_work,
    issue_lines,
    serialise_fixture,
)
from tests.support.publication import DELEGATED_URL, EXPECTED, URL, discover_url

REVISION = "a" * 40
NEW_URL = "https://redesign.example/pub"
STALE = b"8.8.8.0/24,US,,Example,0002\r\n"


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
        self.assertEqual(
            validate_report(serialise_fixture(report), "publication", REVISION), "pass"
        )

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
        snapshot = decode_report(serialise_fixture(report), "publication", REVISION)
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
        verdict = decode_report(serialise_fixture(self.report), "publication", REVISION)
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
        checked = decode_report(serialise_fixture(self.report), "publication", REVISION)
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
                outcome = validate_report(serialise_fixture(report), "publication", REVISION)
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
            validate_report(serialise_fixture(self.report), "publication", REVISION), "failure"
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
            validate_report(serialise_fixture(self.report), "publication", REVISION), "failure"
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
        self.assertEqual(
            validate_report(serialise_fixture(self.report), "publication", REVISION), "pass"
        )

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
        checked = validate_report(serialise_fixture(report), "publication", REVISION)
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
                decoded = decode_report(serialise_fixture(report), "publication", REVISION)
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

        for status, code in ((200, "publication-byte-mismatch"), (404, "publication-http-status")):
            with self.subTest(status=status):
                timer = Timer(PUBLICATION_WINDOW)
                report = Report("publication", REVISION)
                complete_work(report, "input")
                transport = Mock()

                def fetch(
                    url: str, *_args: object, http_status: int = status, **_kwargs: object
                ) -> Response:
                    if url == URL:
                        raise OSError("unpublished text")
                    return Response(http_status, STALE, {}, url)

                transport.get.side_effect = fetch
                verify_publication(
                    EXPECTED, discover, lambda _: True, transport, timer.deadline, report
                )
                decoded = decode_report(serialise_fixture(report), "publication", REVISION)
                self.assertEqual(decoded.outcome, "incomplete")
                self.assertEqual(decoded.stages["publication"].work, Work(2, 2, 1))
                self.assertEqual(
                    {(finding.severity, finding.code) for finding in decoded.findings},
                    {("failure", code), ("incomplete", "network-io-unavailable")},
                )

    def test_poll_wait_uses_one_clock_sample_to_decide_and_bound_sleep(self) -> None:
        schedule, waiting = self._initial_wait(PUBLICATION_WINDOW)
        early = schedule.advance(waiting, Waited(0), 59.75)
        self.assertIsInstance(early.action, Confirm)
        resumed = schedule.advance(early, Revision.CURRENT, 59.75)
        action = resumed.action
        if not isinstance(action, Wait):
            self.fail("an early wake should wait only for the remaining quarter second")
        self.assertEqual(action.until - 59.75, 0.25)
        for next_sample in (60.0, 60.125):
            with self.subTest(next_sample=next_sample):
                retry = schedule.advance(resumed, Waited(59.75), next_sample)
                guard = retry.action
                if not isinstance(guard, Confirm):
                    self.fail("retry must check currency before fetching")
                self.assertIsInstance(guard.then, Fetch)

    def test_poll_wait_does_not_sleep_or_check_currency_at_or_after_final_wake(self) -> None:
        schedule, waiting = self._initial_wait(120)
        for now in (90, 91):
            with self.subTest(now=now):
                refresh = schedule.advance(waiting, Waited(0), now)
                self.assertEqual(refresh.action, Confirm(Discover(2)))

    def _initial_wait(self, end: float) -> tuple[Schedule, PollState]:
        schedule = Schedule.create(0, end, revision_seconds=45, backoff_cap=900)
        discovering = schedule.advance(schedule.begin(), Revision.CURRENT, 0)
        planned = schedule.advance(
            discovering, Discovered(Discover(1), DiscoveryStatus.READY, (URL,)), 0
        )
        reading = schedule.advance(planned, Revision.CURRENT, 0)
        fetch = reading.action
        if not isinstance(fetch, Fetch):
            self.fail("initial discovery should be followed by a fetch")
        waiting = schedule.advance(reading, Fetched(fetch, False, 0), 0)
        self.assertIsInstance(waiting.action, Wait)
        return schedule, waiting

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
        self.assertEqual(finalise_report(self.report.snapshot()).outcome, "pass")
        self.assertEqual(
            issue_lines(serialise_fixture(self.report), "publication", REVISION), (True, [])
        )
        self.assertEqual(
            validate_report(serialise_fixture(self.report), "publication", REVISION), "pass"
        )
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
        self.assertEqual(finalise_report(self.report.snapshot()).outcome, "failure")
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
        self.assertEqual(finalise_report(self.report.snapshot()).outcome, "incomplete")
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
        self.assertEqual(finalise_report(self.report.snapshot()).outcome, "incomplete")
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
        self.assertEqual(finalise_report(self.report.snapshot()).outcome, "superseded")
        self.assertEqual(self.report.stages["publication"].state, "superseded")
        self.assertEqual(self.report.stages["publication"].work, Work(1, 1, 0))
        self.assertEqual(
            issue_lines(serialise_fixture(self.report), "publication", REVISION), (False, [])
        )
        self.assertEqual(
            validate_report(serialise_fixture(self.report), "publication", REVISION), "superseded"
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
        self.assertEqual(finalise_report(self.report.snapshot()).outcome, "incomplete")
        self.assertEqual(self.report.stages["publication"].work, Work(1, 1, 0))
        self.assertEqual(self.report.stages["currency"].work, Work(1, 1, 0))
        self.assertEqual(
            validate_report(serialise_fixture(self.report), "publication", REVISION), "incomplete"
        )
        document = json.loads(serialise_fixture(self.report))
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
            validate_report(serialise_fixture(self.report), "publication", REVISION), "superseded"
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
            validate_report(serialise_fixture(self.report), "publication", REVISION), "incomplete"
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
            validate_report(serialise_fixture(self.report), "publication", REVISION), "warning"
        )
