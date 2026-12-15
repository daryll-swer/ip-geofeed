"""Exercise report bounds, authority refresh and the publisher handoff."""

import json
import unittest
from collections.abc import Callable
from typing import Never
from unittest.mock import Mock, patch

from ip_geofeed.authority.discovery import Discovery, Selection
from ip_geofeed.domain.common import InputError
from ip_geofeed.domain.networks import Span, network
from ip_geofeed.domain.reports import (
    CURRENCY_CHECK_SECONDS,
    MAX_FINDINGS,
    MAX_REPORT_CHARS,
    PUBLICATION_WINDOW,
    REPORT_EXIT,
    Report,
    ReportMode,
    ReportStage,
    Work,
)
from ip_geofeed.github.reporting import validate_report
from ip_geofeed.networking.deadlines import Deadline, FetchError
from ip_geofeed.networking.transport import Response
from ip_geofeed.publication.verification import verify_publication
from tests.support.fixtures import (
    Timer,
    complete_discovery,
    complete_work,
    issue_lines,
    report_fixture,
    serialise_fixture,
)

REVISION = "a" * 40
PREFIX = network("8.8.8.0/24")
EXPECTED = b"8.8.8.0/24,US,,,0001\r\n"
STALE = b"8.8.8.0/24,US,,,0002\r\n"


def complete_report(mode: ReportMode = "publication") -> Report:
    return report_fixture(mode, REVISION)


def partial_work(report: Report, stage: ReportStage) -> None:
    report.start(stage, ("done", "unavailable"))
    report.attempt(stage, "done")
    report.evaluate(stage, "done")
    report.attempt(stage, "unavailable")


def selection(url: str) -> Discovery:
    span = Span.of(PREFIX)
    return Discovery((Selection(PREFIX, span, span, url, False),))


class ReportTests(unittest.TestCase):
    def test_completing_rpki_removes_snapshot_only_missing_evidence(self) -> None:
        report = report_fixture("audit", REVISION, rpki=False)
        missing = {"stage": "rpki", "severity": "incomplete", "code": "rpki-evidence-missing"}
        self.assertIn(missing, report.findings)
        self.assertEqual(report.outcome, "incomplete")
        complete_work(report, "rpki", "route-one", "route-two")
        self.assertNotIn(missing, report.findings)
        self.assertEqual(report.stages["rpki"].state, "complete")
        self.assertEqual(validate_report(serialise_fixture(report), "audit", REVISION), "pass")

    def test_missing_required_rpki_round_trips_with_other_findings_and_truncation(self) -> None:
        for severity in ("warning", "failure", "incomplete"):
            for limit in (None, "findings", "size"):
                with self.subTest(severity=severity, limit=limit):
                    report = report_fixture("audit", REVISION, rpki=False)
                    if severity == "incomplete":
                        report.reset("authority")
                        partial_work(report, "authority")
                        report.record_discovery(1, 1)
                        complete_work(report, "feeds")
                    report.add("authority", severity, "other-finding")
                    if limit == "findings":
                        for index in range(MAX_FINDINGS):
                            report.add("feeds", "warning", f"feed-warning-{index}")
                    elif limit == "size":
                        report.observations["oversized"] = "x" * MAX_REPORT_CHARS
                    raw = serialise_fixture(report)
                    self.assertEqual(report.stages["rpki"].state, "incomplete")
                    self.assertEqual(REPORT_EXIT[report.outcome], 2)
                    self.assertEqual(validate_report(raw, "audit", REVISION), "incomplete")
                    self.assertIn(
                        {"stage": "authority", "severity": severity, "code": "other-finding"},
                        report.findings,
                    )

    def test_equal_severity_overflow_retains_missing_rpki_and_proven_failures(self) -> None:
        report = report_fixture("audit", REVISION, rpki=False)
        report.reset("authority")
        partial_work(report, "authority")
        report.record_discovery(2, 1)
        partial_work(report, "feeds")
        other_stages: tuple[ReportStage, ...] = ("authority", "feeds")
        for stage in other_stages:
            report.add(stage, "failure", f"proved-{stage}")
        report.add("feeds", "incomplete", "http-timeout")
        for index in range(MAX_FINDINGS):
            report.add("authority", "incomplete", f"unavailable-{index}")

        raw = serialise_fixture(report)
        self.assertEqual(len(report.findings), MAX_FINDINGS)
        self.assertIn(
            {"stage": "rpki", "severity": "incomplete", "code": "rpki-evidence-missing"},
            report.findings,
        )
        for stage in other_stages:
            self.assertIn(
                {"stage": stage, "severity": "failure", "code": f"proved-{stage}"},
                report.findings,
            )
        self.assertEqual(validate_report(raw, "audit", REVISION), "incomplete")

    def test_count_boundaries_and_round_trip(self) -> None:
        for count in (0, 1, 99, 100, 101, 5000):
            with self.subTest(count=count):
                report = complete_report()
                for index in range(count):
                    report.add("publication", "failure", f"finding-{index}", PREFIX)
                raw = serialise_fixture(report)
                rows = json.loads(raw)["findings"]
                self.assertEqual(len(rows), min(count, MAX_FINDINGS))
                self.assertEqual(len({row["code"] for row in rows}), len(rows))
                self.assertLessEqual(len(raw), MAX_REPORT_CHARS)
                self.assertEqual(raw, serialise_fixture(report))
                self.assertNotIn("\n", raw)
                self.assertTrue(raw.isascii())
                document = json.loads(raw)
                self.assertIsInstance(document.pop("receipts"), dict)
                self.assertEqual(document, report.document())
                complete, lines = issue_lines(raw, "publication", REVISION)
                self.assertEqual(complete, count == 0)
                self.assertFalse(any("invalid report" in line for line in lines))
                markers = [row for row in rows if row["code"] == "finding-limit"]
                if count > MAX_FINDINGS:
                    self.assertEqual(report.outcome, "incomplete")
                    self.assertEqual(
                        markers,
                        [
                            {
                                "stage": "publication",
                                "severity": "incomplete",
                                "code": "finding-limit",
                            }
                        ],
                    )
                else:
                    self.assertEqual(markers, [])
                    self.assertEqual(report.outcome, "failure" if count else "pass")

    def test_actionable_evicts_information_and_snapshots_cannot_mutate_report(self) -> None:
        report = complete_report()
        for index in range(MAX_FINDINGS + 1):
            report.add(
                "authority", "info", "plaintext-whois-url-binding", network(f"2001:4860::{index:x}")
            )
        for private in ("10.0.0.0/8", "127.0.0.0/8"):
            report.add("publication", "failure", "safe-failure", network(private))
        self.assertEqual(report.outcome, "failure")
        self.assertEqual(len(report.findings), MAX_FINDINGS)
        self.assertEqual(
            report.findings[-1],
            {"stage": "publication", "severity": "failure", "code": "safe-failure"},
        )
        baseline = serialise_fixture(report)
        snapshot = report.snapshot()
        snapshot.document()["findings"] = []
        report.findings[-1]["code"] = "caller-change"
        report.stages.clear()
        self.assertEqual(serialise_fixture(snapshot), baseline)
        self.assertEqual(serialise_fixture(report), baseline)
        _, lines = issue_lines(baseline, "publication", REVISION)
        self.assertTrue(any("safe-failure" in line for line in lines))

    def test_overflow_preserves_a_proven_failure_per_stage(self) -> None:
        report = complete_report("audit")
        report.reset("authority")
        partial_work(report, "authority")
        report.record_discovery(2, 1)
        partial_work(report, "feeds")
        stages: tuple[ReportStage, ...] = ("authority", "feeds")
        for stage in stages:
            report.add(stage, "failure", f"proved-{stage}", PREFIX)
        for index in range(MAX_FINDINGS * 2):
            for stage in stages:
                report.add(stage, "incomplete", f"unavailable-{index}")
        self.assertEqual(len(report.findings), MAX_FINDINGS)
        self.assertEqual(report.outcome, "incomplete")
        for stage in stages:
            self.assertIn(
                {"stage": stage, "severity": "incomplete", "code": "finding-limit"},
                report.findings,
            )
            self.assertIn(
                {
                    "stage": stage,
                    "severity": "failure",
                    "code": f"proved-{stage}",
                    "prefix": str(PREFIX),
                },
                report.findings,
            )
        complete, lines = issue_lines(serialise_fixture(report), "audit", REVISION)
        self.assertFalse(complete)
        self.assertTrue(all(any(f"proved-{stage}" in line for line in lines) for stage in stages))

    def test_reset_recovers_findings_displaced_by_a_prior_authority_snapshot(self) -> None:
        report = complete_report()
        report.add("input", "warning", "keep-input")
        for index in range(MAX_FINDINGS):
            report.add("authority", "failure", f"prior-{index}")
        self.assertEqual(report.stages["input"].state, "complete")
        self.assertEqual(report.outcome, "incomplete")
        for index in range(3):
            report.reset("authority")
            report.add(
                "authority", "info", "plaintext-whois-url-binding", network(f"2001:4860::{index:x}")
            )
            complete_discovery(report)
            complete_work(report, "publication")
            self.assertEqual(report.stages["input"].state, "complete")
            self.assertEqual(report.outcome, "warning")
            self.assertEqual(
                [row["code"] for row in report.findings],
                ["keep-input", "plaintext-whois-url-binding"],
            )
            self.assertEqual(report.findings[-1]["prefix"], str(network(f"2001:4860::{index:x}")))

    def test_overflow_does_not_mask_superseded(self) -> None:
        report = Report("publication", REVISION)
        complete_work(report, "input")
        complete_work(report, "currency")
        partial_work(report, "authority")
        for index in range(MAX_FINDINGS + 1):
            report.add("authority", "failure", f"failure-{index}")
        report.supersede()
        self.assertEqual(report.outcome, "superseded")
        self.assertEqual(
            issue_lines(serialise_fixture(report), "publication", REVISION), (False, [])
        )

    def test_serialised_cap_is_measured_after_ascii_escaping(self) -> None:
        report = complete_report()
        report.observations = {"sample": ""}
        padding = MAX_REPORT_CHARS - len(
            json.dumps(report.document(), ensure_ascii=True, separators=(",", ":"))
        )
        report.observations["sample"] = "x" * padding
        self.assertEqual(
            len(json.dumps(report.document(), ensure_ascii=True, separators=(",", ":"))),
            MAX_REPORT_CHARS,
        )
        report.observations["sample"] = "x" * (padding - 1) + "\u2603"
        raw = serialise_fixture(report)
        self.assertLess(len(raw), MAX_REPORT_CHARS)
        self.assertEqual(report.outcome, "incomplete")
        self.assertEqual(json.loads(raw)["observations"], {})
        self.assertEqual(report.stages["input"].state, "complete")
        self.assertEqual(report.stages["publication"].state, "complete")
        self.assertIn("report-size-limit", {row["code"] for row in report.findings})

    def test_oversized_metadata_round_trips_without_wiping_other_evidence(self) -> None:
        cases: tuple[tuple[ReportMode, ReportStage], ...] = (
            ("audit", "bgp"),
            ("publication", "publication"),
        )
        for mode, stage in cases:
            with self.subTest(mode=mode):
                report = complete_report(mode)
                report.add("authority", "warning", "keep-authority", PREFIX)
                report.observations["sample"] = "x" * (MAX_REPORT_CHARS * 10)
                raw = serialise_fixture(report)
                self.assertLessEqual(len(raw), MAX_REPORT_CHARS)
                self.assertNotIn("xxxxx", raw)
                self.assertEqual(report.stages[stage].state, "complete")
                if mode == "audit":
                    self.assertEqual(report.stages["rpki"].state, "complete")
                complete, lines = issue_lines(raw, mode, REVISION)
                self.assertFalse(complete)
                self.assertTrue(any("report-size-limit" in line for line in lines))
                self.assertTrue(any("keep-authority" in line for line in lines))


class PublicationReportTests(unittest.TestCase):
    def test_real_polling_refresh_obeys_the_global_cap(self) -> None:
        first = "https://managed.example/old"
        second = "https://managed.example/new"
        visits: list[str] = []
        timer = Timer(PUBLICATION_WINDOW)
        report = Report("publication", REVISION)
        complete_work(report, "input")
        for index in range(MAX_FINDINGS - 1):
            report.add("input", "warning", f"input-context-{index}")

        def discover(_deadline: Deadline, status: Report) -> Discovery:
            url, code = (second, "new-reference") if visits else (first, "old-reference")
            visits.append(url)
            for index in range(MAX_FINDINGS + 1):
                status.add(
                    "authority",
                    "info",
                    "plaintext-whois-url-binding",
                    network(f"2001:4860::{index:x}"),
                )
            status.add("authority", "warning", code)
            complete_discovery(status)
            return selection(url)

        def fetch(url: str, _deadline: Deadline, *, fresh: bool) -> Response:
            return Response(200, EXPECTED if url == second else STALE, {}, url)

        transport = Mock()
        transport.get.side_effect = fetch
        verify_publication(EXPECTED, discover, lambda _: True, transport, timer.deadline, report)
        self.assertEqual(visits, [first, second])
        self.assertEqual(report.stages["publication"].state, "complete")
        self.assertEqual(report.stages["publication"].work, Work(1, 1, 1))
        self.assertEqual(len(report.findings), MAX_FINDINGS)
        complete, lines = issue_lines(serialise_fixture(report), "publication", REVISION)
        self.assertFalse(complete)
        self.assertTrue(any("new-reference" in line for line in lines))
        self.assertFalse(any("old-reference" in line or "invalid report" in line for line in lines))

    def test_complete_byte_mismatch_stays_a_failure_when_optional_parse_is_incomplete(self) -> None:
        timer = Timer(PUBLICATION_WINDOW)
        report = Report("publication", REVISION)
        complete_work(report, "input")
        url = "https://managed.example/feed"
        transport = Mock()
        transport.get.return_value = Response(200, STALE, {}, url)

        def discover(_deadline: Deadline, status: Report) -> Discovery:
            complete_discovery(status)
            return selection(url)

        with patch(
            "ip_geofeed.publication.verification.parse_feed",
            side_effect=InputError("synthetic-evidence-error", severity="incomplete"),
        ):
            verify_publication(
                EXPECTED, discover, lambda _: True, transport, timer.deadline, report
            )
        self.assertEqual(report.stages["publication"].state, "complete")
        self.assertEqual(report.stages["publication"].work, Work(1, 1, 1))
        self.assertEqual(report.outcome, "failure")
        self.assertEqual(REPORT_EXIT[report.outcome], 1)
        self.assertEqual(
            {(row["code"], row["severity"]) for row in report.findings},
            {
                ("publication-byte-mismatch", "failure"),
                ("managed-synthetic-evidence-error", "warning"),
            },
        )
        self.assertGreaterEqual(timer.tick, PUBLICATION_WINDOW - 600)
        self.assertEqual(
            issue_lines(serialise_fixture(report), "publication", REVISION),
            (
                False,
                [
                    "- `publication/publication`: **failure**",
                    "- `publication/publication`: `managed-synthetic-evidence-error` (warning)",
                    "- `publication/publication`: `publication-byte-mismatch` (failure)",
                ],
            ),
        )

    def test_optional_parse_exhausting_the_final_budget_cannot_report_a_mismatch(self) -> None:
        timer = Timer(PUBLICATION_WINDOW)
        report = Report("publication", REVISION)
        complete_work(report, "input")
        url = "https://managed.example/feed"
        transport = Mock()
        transport.get.return_value = Response(200, STALE, {}, url)

        def discover(_deadline: Deadline, status: Report) -> Discovery:
            complete_discovery(status)
            return selection(url)

        def parse(_body: bytes, *, own: bool, check_budget: Callable[[], float]) -> Never:
            if timer.tick >= PUBLICATION_WINDOW - 600:
                timer.sleep(check_budget())
                check_budget()
            raise InputError("synthetic-evidence-error", severity="incomplete")

        def final(budget: Deadline) -> bool:
            timer.sleep(budget.remaining())
            return True

        with patch("ip_geofeed.publication.verification.parse_feed", side_effect=parse):
            verify_publication(
                EXPECTED,
                discover,
                lambda _: True,
                transport,
                timer.deadline,
                report,
                final_currency=final,
            )
        self.assertEqual(timer.tick, PUBLICATION_WINDOW)
        self.assertEqual(report.outcome, "incomplete")
        self.assertNotIn("publication-byte-mismatch", {row["code"] for row in report.findings})

    def test_optional_parse_using_only_the_download_budget_preserves_full_body_mismatch(
        self,
    ) -> None:
        timer = Timer(PUBLICATION_WINDOW)
        report = Report("publication", REVISION)
        complete_work(report, "input")
        url = "https://managed.example/feed"
        transport = Mock()
        transport.get.return_value = Response(200, STALE, {}, url)

        def discover(_deadline: Deadline, status: Report) -> Discovery:
            complete_discovery(status)
            return selection(url)

        def parse(_body: bytes, *, own: bool, check_budget: Callable[[], float]) -> Never:
            if timer.tick >= PUBLICATION_WINDOW - 600:
                timer.sleep(check_budget())
                check_budget()
            raise InputError("synthetic-evidence-error", severity="incomplete")

        final = Mock(return_value=True)
        with patch("ip_geofeed.publication.verification.parse_feed", side_effect=parse):
            verify_publication(
                EXPECTED,
                discover,
                lambda _: True,
                transport,
                timer.deadline,
                report,
                final_currency=final,
            )
        self.assertEqual(timer.tick, PUBLICATION_WINDOW - CURRENCY_CHECK_SECONDS)
        final.assert_called_once_with(timer.deadline)
        self.assertEqual(
            validate_report(serialise_fixture(report), "publication", REVISION), "failure"
        )
        self.assertEqual(report.stages["publication"].work, Work(1, 1, 1))
        self.assertEqual(
            {(row["code"], row["severity"]) for row in report.findings},
            {("publication-byte-mismatch", "failure"), ("deadline-exceeded", "warning")},
        )

    def test_polling_without_a_body_cannot_claim_byte_mismatch(self) -> None:
        timer = Timer(PUBLICATION_WINDOW)
        report = Report("publication", REVISION)
        complete_work(report, "input")
        transport = Mock()
        transport.get.side_effect = FetchError("response-unavailable")

        def discover(_deadline: Deadline, status: Report) -> Discovery:
            complete_discovery(status)
            return selection("https://managed.example/feed")

        verify_publication(EXPECTED, discover, lambda _: True, transport, timer.deadline, report)
        self.assertEqual(report.stages["publication"].state, "incomplete")
        self.assertEqual(report.stages["publication"].work, Work(1, 1, 0))
        self.assertEqual([row["code"] for row in report.findings], ["response-unavailable"])
