import unittest
from collections.abc import Callable
from unittest.mock import Mock

from ip_geofeed.authority.discovery import Discovery
from ip_geofeed.networking.deadlines import Clock, Deadline, FetchError
from ip_geofeed.networking.transport import Response, Transport
from ip_geofeed.publication import verify_publication
from ip_geofeed.results import Check, Finding, Result

OLD = "https://a.example/feed"
NEW = "https://b.example/feed"
RAW = b"8.8.8.0/24,US,,,\r\n"
STALE = RAW.replace(b"\r\n", b"\n")


class _Timer:
    def __init__(self, end: float = 120) -> None:
        self.tick = 0.0
        self.deadline = Deadline(Clock(lambda: self.tick, self.sleep), end)

    def sleep(self, delay: float) -> None:
        self.tick += delay


def _selected(*urls: str) -> Discovery:
    return Discovery(frozenset(urls), Check("authority", 2, 2))


class PublicationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.timer = _Timer()
        self.transport = Mock(spec=Transport)
        self.discover = Mock(return_value=_selected(OLD))
        self.current = Mock(return_value=True)
        self.final = Mock(return_value=True)

    def verify(self) -> Result:
        return verify_publication(
            RAW,
            self.discover,
            self.current,
            self.transport,
            self.timer.deadline,
            final_currency=self.final,
        )

    def test_exact_bytes_finish_in_one_fresh_sweep(self) -> None:
        self.transport.get.return_value = Response(200, RAW, {}, OLD)
        result = self.verify()
        self.assertEqual(result.checks, (Check("authority", 2, 2), Check("feeds", 1, 1)))
        self.assertEqual(result.outcome, "pass")
        self.discover.assert_called_once_with(self.timer.deadline)
        self.current.assert_called_with(self.timer.deadline)
        self.final.assert_called_once_with(self.timer.deadline)
        (args, kwargs) = self.transport.get.call_args
        self.assertEqual(args[0], OLD)
        self.assertEqual(kwargs, {"fresh": True})
        self.assertEqual(self.transport.get.call_count, 1)

    def test_refresh_replaces_selection_counts_and_findings(self) -> None:
        seen: list[tuple[float, str, float]] = []
        updated = Discovery(frozenset({NEW}), Check("authority", 2, 2))
        earlier = Discovery(
            frozenset({OLD}), Check("authority", 2, 2), (Finding("owned-reference-undiscoverable"),)
        )
        self.discover.side_effect = [earlier, updated]

        def fetch(url: str, budget: Deadline, *, fresh: bool) -> Response:
            self.assertTrue(fresh)
            seen.append((self.timer.tick, url, budget.end))
            return Response(200, RAW if url == NEW else STALE, {}, url)

        self.transport.get.side_effect = fetch
        result = self.verify()
        self.assertEqual(seen, [(0, OLD, 90), (90, NEW, 110)])
        self.assertEqual(result.checks[-1], Check("feeds", 1, 1))
        self.assertEqual(result.findings, ())
        self.assertEqual(result.outcome, "pass")

    def test_initial_mismatch_is_incomplete_when_rediscovery_fails(self) -> None:
        self.discover.side_effect = [_selected(OLD), FetchError("deadline-exceeded")]
        self.transport.get.return_value = Response(200, STALE, {}, OLD)
        result = self.verify()
        self.assertEqual(result.outcome, "incomplete")
        self.assertEqual(result.checks[-1], Check("feeds", None, 0))
        self.assertEqual(
            result.findings,
            (
                Finding("publication-discovery-unavailable"),
                Finding("publication-mismatch-observed"),
            ),
        )
        self.assertEqual(self.timer.tick, 90)

    def test_unknown_authority_is_not_a_proven_empty_selection(self) -> None:
        self.discover.return_value = Discovery(frozenset(), Check("authority", 2, 1))
        result = self.verify()
        self.assertEqual(result.outcome, "incomplete")
        self.assertEqual(result.checks, (Check("authority", 2, 1), Check("feeds", None, 0)))
        self.assertNotIn(Finding("no-managed-publications"), result.findings)
        self.transport.get.assert_not_called()

    def test_empty_selection_requires_final_currency(self) -> None:
        self.discover.return_value = _selected()
        result = self.verify()
        self.assertEqual(result.outcome, "warning")
        self.assertEqual(result.checks[-1], Check("feeds", 0, 0))
        self.assertEqual(result.findings, (Finding("no-managed-publications"),))
        self.final.assert_called_once_with(self.timer.deadline)
        self.transport.get.assert_not_called()

    def test_lost_or_superseded_final_currency_cannot_pass_exact_bytes(self) -> None:
        self.transport.get.return_value = Response(200, RAW, {}, OLD)
        for reply, superseded in ((OSError(), False), (False, True)):
            with self.subTest(superseded=superseded):
                self.final.side_effect = [reply]
                result = self.verify()
                self.assertEqual(result.outcome, "superseded" if superseded else "incomplete")
                self.assertEqual(result.checks[-1], Check("feeds", 1, 0))
                self.assertEqual(result.superseded, superseded)

    def test_persistent_http_error_is_evaluated_after_rediscovery(self) -> None:
        self.transport.get.return_value = Response(404, b"", {}, OLD)
        result = verify_publication(
            RAW, self.discover, self.current, self.transport, self.timer.deadline
        )
        self.assertEqual(result.outcome, "failure")
        self.assertEqual(result.checks[-1], Check("feeds", 1, 1))
        self.assertEqual(result.findings, (Finding("publication-http-status"),))
        self.assertEqual(self.discover.call_count, 2)
        self.assertEqual(self.current.call_count, 5)

    def test_cache_age_delays_repeat_but_periodic_currency_stops_obsolete_run(self) -> None:
        self.timer = _Timer(7200)
        guards: list[float] = []
        downloads: list[float] = []

        def current(budget: Deadline) -> bool:
            self.assertEqual(budget.end, 7200)
            guards.append(self.timer.tick)
            return self.timer.tick < 240

        def fetch(url: str, _budget: Deadline, *, fresh: bool) -> Response:
            self.assertTrue(fresh)
            downloads.append(self.timer.tick)
            return Response(200, STALE, {"cache-control": "max-age=200", "age": "50"}, url)

        self.current.side_effect = current
        self.transport.get.side_effect = fetch
        result = self.verify()
        self.assertEqual(downloads, [0, 150])
        self.assertEqual(guards, [0, 0, 120, 150, 270])
        self.assertEqual(result.outcome, "superseded")
        self.final.assert_not_called()

    def test_not_modified_never_reuses_a_match_from_an_earlier_sweep(self) -> None:
        self.discover.return_value = _selected(OLD, NEW)
        self.transport.get.side_effect = [
            Response(200, RAW, {}, OLD),
            Response(200, STALE, {}, NEW),
            Response(304, b"", {}, OLD),
            Response(200, RAW, {}, NEW),
        ]
        result = self.verify()
        self.assertEqual(result.outcome, "incomplete")
        self.assertEqual(result.checks[-1], Check("feeds", 2, 1))
        self.assertEqual(
            result.findings,
            (Finding("publication-fetch-unavailable"), Finding("publication-mismatch-observed")),
        )
        self.assertEqual(self.transport.get.call_count, 4)

    def test_partial_refresh_preserves_proven_sibling_divergence(self) -> None:
        self.discover.return_value = _selected(OLD, NEW)

        def fetch(url: str, _budget: Deadline, *, fresh: bool) -> Response:
            self.assertTrue(fresh)
            if url == NEW:
                raise OSError("private transport detail")
            return Response(200, STALE, {}, url)

        self.transport.get.side_effect = fetch
        result = self.verify()
        self.assertEqual(result.outcome, "incomplete")
        self.assertEqual(result.checks[-1], Check("feeds", 2, 1))
        self.assertEqual(
            result.findings,
            (
                Finding("publication-byte-mismatch"),
                Finding("publication-fetch-unavailable"),
                Finding("publication-mismatch-observed"),
            ),
        )

    def test_last_guard_without_download_preserves_refreshed_sweep(self) -> None:
        self.verify_last_sweep(lambda budget: self.timer.sleep(budget.remaining() - 45), None)

    def test_last_attempt_replaces_refreshed_sweep_even_if_it_times_out(self) -> None:
        self.verify_last_sweep(None, lambda budget: self.timer.sleep(budget.remaining()))

    def verify_last_sweep(
        self,
        delay_guard: Callable[[Deadline], None] | None,
        delay_download: Callable[[Deadline], None] | None,
    ) -> None:
        self.timer = _Timer(7500)
        discoveries: list[float] = []
        downloads: list[tuple[float, float]] = []

        def discover(budget: Deadline) -> Discovery:
            self.assertEqual(budget.end, 7200)
            discoveries.append(self.timer.tick)
            return _selected(OLD)

        def fetch(url: str, budget: Deadline, *, fresh: bool) -> Response:
            self.assertTrue(fresh)
            downloads.append((self.timer.tick, budget.end))
            if self.timer.tick == 7095 and delay_download is not None:
                delay_download(budget)
            return Response(200, STALE, {}, url)

        def current(budget: Deadline) -> bool:
            self.assertEqual(budget.end, 7200)
            self.assertTrue(self.timer.tick < 7110)
            self.assertFalse(6510 <= self.timer.tick < 6600)
            if self.timer.tick == 7095 and delay_guard is not None:
                delay_guard(budget)
            return True

        def final(budget: Deadline) -> bool:
            self.assertEqual(self.timer.tick, 7155)
            self.assertEqual(budget.remaining(), 45)
            return True

        self.discover.side_effect = discover
        self.transport.get.side_effect = fetch
        self.current.side_effect = current
        self.final.side_effect = final
        result = self.verify()
        self.assertEqual(discoveries, [0, 6600])
        self.assertTrue(all(end <= 6600 for tick, end in downloads if tick < 6600))
        self.assertEqual(self.timer.tick, 7155)
        self.final.assert_called_once()
        if delay_guard is not None:
            self.assertNotIn((7095, 7155), downloads)
            self.assertEqual(result.outcome, "failure")
            self.assertEqual(result.checks[-1], Check("feeds", 1, 1))
            self.assertEqual(result.findings, (Finding("publication-byte-mismatch"),))
        else:
            self.assertEqual(downloads[-1], (7095, 7155))
            self.assertEqual(result.outcome, "incomplete")
            self.assertEqual(result.checks[-1], Check("feeds", 1, 0))
            self.assertEqual(
                result.findings,
                (
                    Finding("publication-fetch-unavailable"),
                    Finding("publication-mismatch-observed"),
                ),
            )

    def test_late_refresh_retains_early_observation_without_reusing_early_work(self) -> None:
        for discovery_complete in (False, True):
            with self.subTest(discovery_complete=discovery_complete):
                self.verify_late_refresh(discovery_complete)

    def verify_late_refresh(self, discovery_complete: bool) -> None:
        self.setUp()
        self.timer = _Timer(7200)
        new_reads: list[float] = []
        authority = Check("authority", 2, 2 if discovery_complete else 1)

        def refresh() -> Discovery:
            self.assertEqual(self.timer.tick, 6600)
            self.timer.sleep(485)
            return Discovery(frozenset({NEW}), authority)

        def discover(_budget: Deadline) -> Discovery:
            return _selected(OLD) if self.discover.call_count == 1 else refresh()

        def fetch(url: str, budget: Deadline, *, fresh: bool) -> Response:
            self.assertTrue(fresh)
            if url == OLD:
                return Response(200, STALE, {"cache-control": "max-age=900"}, url)
            new_reads.append(self.timer.tick)
            self.assertEqual(budget.end, 7155)
            self.timer.sleep(65)
            return Response(200, RAW, {}, url)

        def final(budget: Deadline) -> bool:
            self.assertEqual(self.timer.tick, 7150)
            self.timer.sleep(budget.remaining())
            raise FetchError("deadline-exceeded")

        self.discover.side_effect = discover
        self.transport.get.side_effect = fetch
        self.final.side_effect = final
        result = self.verify()
        self.assertEqual(result.outcome, "incomplete")
        self.assertEqual(
            result.checks, (authority, Check("feeds", 1 if discovery_complete else None, 0))
        )
        self.assertNotIn(Finding("publication-byte-mismatch"), result.findings)
        self.assertIn(Finding("publication-mismatch-observed"), result.findings)
        self.assertEqual(new_reads, [7085] if discovery_complete else [])
        self.assertEqual(self.final.call_count, int(discovery_complete))

    def test_late_wake_does_not_dispatch_an_optional_guard(self) -> None:
        def sleep(delay: float) -> None:
            self.timer.sleep(delay + (20 if self.timer.tick + delay == 7095 else 0))

        self.timer = _Timer(7200)
        self.timer.deadline = Deadline(Clock(lambda: self.timer.tick, sleep), 7200)
        guards: list[float] = []

        def current(_budget: Deadline) -> bool:
            guards.append(self.timer.tick)
            return True

        self.current.side_effect = current
        self.transport.get.return_value = Response(200, STALE, {}, OLD)
        result = self.verify()
        self.assertEqual(self.timer.tick, 7115)
        self.assertTrue(all(tick < 7110 for tick in guards))
        self.assertEqual(result.outcome, "failure")
        self.final.assert_called_once_with(self.timer.deadline)

    def test_sleep_without_progress_is_incomplete(self) -> None:
        self.timer.deadline = Deadline(Clock(lambda: 0, lambda _: None), 120)
        self.transport.get.return_value = Response(200, STALE, {}, OLD)
        result = self.verify()
        self.assertEqual(result.outcome, "incomplete")
        self.assertEqual(result.checks[-1], Check("feeds", 1, 0))
        self.transport.get.assert_called_once()
        self.final.assert_not_called()
