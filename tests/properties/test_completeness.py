"""Independent decision table for the two live report trust boundaries."""

import json
import unittest
from collections.abc import Hashable, Sequence
from itertools import product
from unittest.mock import Mock

from ip_geofeed.domain.networks import network
from ip_geofeed.domain.observations import ObservationEvidence
from ip_geofeed.domain.reports import (
    Execution,
    Report,
    ReportMode,
    ReportStage,
    StageReason,
    StageState,
    Work,
)
from ip_geofeed.evidence.encoding import finalise_report
from ip_geofeed.evidence.validation import validate_report
from ip_geofeed.github.issues import TrackingIssue
from tests.support.fixtures import (
    complete_work,
    issue_lines,
    projectable_report,
    reconcile_fixture,
    report_window,
    serialise_fixture,
)
from tests.support.wire import OBLIGATIONS, encode
from tools import live_checks

REVISION = "c" * 40
# Deliberately not imported from production: a missing obligation must fail
# even if the producer and receiver have both forgotten about it.
REQUIRED: dict[ReportMode, dict[ReportStage, int]] = {
    "audit": {"input": 1, "bgp": 1, "rpki": 7, "authority": 9, "feeds": 3},
    "publication": {"input": 1, "currency": 1, "authority": 9, "publication": 2},
}
EMPTY: tuple[tuple[ReportMode, ReportStage, str, ReportStage, str], ...] = (
    ("audit", "rpki", "no-observed-routes", "bgp", "no-observed-origin-routes"),
    ("audit", "feeds", "no-selected-urls", "authority", "owned-reference-undiscoverable"),
    ("publication", "publication", "no-managed-urls", "publication", "no-managed-publications"),
)
OBSERVED: dict[str, int | str] = {
    "scope": "ripe-ris-bgp-state",
    "snapshot_at": "2026-11-21T15:00:00Z",
    "evaluated_at": "2026-11-21T16:00:00Z",
    "snapshot_rows": 16,
    "collectors": 4,
    "matching_paths": 12,
    "prefixes": 7,
}


def work(expected: object, attempted: object, evaluated: object) -> dict[str, object]:
    return {"expected": expected, "attempted": attempted, "evaluated": evaluated}


def complete(count: int) -> dict[str, object]:
    return {"state": "complete", "reason": None, "work": work(count, count, count)}


def skipped(reason: str) -> dict[str, object]:
    return {"state": "skipped", "reason": reason, "work": work(0, 0, 0)}


def wire(
    mode: ReportMode,
    *,
    warning: bool = False,
    version: int = 4,
    replace: tuple[ReportStage, object] | None = None,
) -> str:
    # Hand-written wire format, independent of Report, its enums and serialiser.
    stages: dict[ReportStage, object] = {s: complete(n) for s, n in REQUIRED[mode].items()}
    if replace:
        stages[replace[0]] = replace[1]
    note = {"stage": "input", "severity": "warning", "code": "input-warning"}
    return encode(
        {
            "version": version,
            "mode": mode,
            "revision": REVISION,
            "outcome": "warning" if warning else "pass",
            "stages": stages,
            "observations": OBSERVED if mode == "audit" else {},
            "discovery": {"selected_urls": 3, "managed_urls": 2},
            "findings": [note] if warning else [],
        },
    )


def produce(
    mode: ReportMode,
    interrupted: ReportStage | None = None,
    stop: int = 0,
    *,
    shrink: bool = False,
    unfinished: ReportStage | None = None,
) -> Report:
    report = Report(mode, REVISION)
    origins = tuple(network(f"11.0.{i}.0/24") for i in range(REQUIRED["audit"]["rpki"]))
    for stage, count in REQUIRED[mode].items():
        size = stop if stage == interrupted and shrink else count
        identities: Sequence[Hashable]
        if stage == "currency":
            identities = ("head",)[:size]
        elif stage == "rpki":
            identities = origins[:size]
        else:
            identities = range(size)
        report.start(stage, identities)
        for position, identity in enumerate(identities):
            report.attempt(stage, identity)
            # A lost guard can leave an attempted download, never a committed result.
            if (stage == "publication" and interrupted == "currency") or (
                stage == interrupted and position == stop
            ):
                break
            report.evaluate(stage, identity)
        if stage == unfinished:
            break
        report.finish(stage)
        if stage == "bgp" and interrupted != "bgp":
            report.record_observation(
                ObservationEvidence.from_document(dict(OBSERVED)),
                origins,
            )
        if stage == "authority":
            if interrupted == "authority":
                break
            report.record_discovery(3, 2)
    return report


class ProducerTests(unittest.TestCase):
    def test_findings_never_supply_progress_or_override_failure(self) -> None:
        for mode in REQUIRED:
            for stage in REQUIRED[mode]:
                # Currency and RPKI have no ordinary warning result.
                if stage in {"currency", "rpki"}:
                    continue
                with self.subTest(mode=mode, stage=stage):
                    waiting = Report(mode, REVISION)
                    before = waiting.execution(stage)
                    waiting.add(stage, "warning", "other-warning")
                    self.assertEqual(waiting.execution(stage), before)
                    self.assertEqual(finalise_report(waiting.snapshot()).outcome, "incomplete")
                    failed = produce(mode)
                    failed.add(
                        "feeds" if mode == "audit" else "publication",
                        "failure",
                        "feed-http-status" if mode == "audit" else "publication-http-status",
                    )
                    failed.add(stage, "warning", "other-warning")
                    self.assertTrue(
                        failed.has_failure("feeds" if mode == "audit" else "publication")
                    )
                    if stage == "bgp":
                        with self.assertRaises(ValueError):
                            validate_report(serialise_fixture(failed), mode, REVISION)
                    else:
                        self.assertEqual(
                            validate_report(serialise_fixture(failed), mode, REVISION), "failure"
                        )

    def test_equal_counts_without_finalisation_are_incomplete(self) -> None:
        for mode, required in REQUIRED.items():
            for stage in required:
                with self.subTest(mode=mode, stage=stage):
                    report = produce(mode, unfinished=stage)
                    evidence = report.execution(stage)
                    self.assertEqual(evidence.work.evaluated, required[stage])
                    self.assertEqual(evidence.reason, "work-unfinished")
                    self.assertEqual(finalise_report(report.snapshot()).outcome, "incomplete")
                    raw = serialise_fixture(report)
                    self.assertEqual(validate_report(raw, mode, REVISION), "incomplete")
                    self.assertEqual(
                        live_checks._validated_report(
                            (raw + "\n").encode("ascii"),
                            mode,
                            REVISION,
                            2,
                            obligations=OBLIGATIONS,
                            audit_window=report_window(),
                        ).line,
                        raw,
                    )
                    self.assertFalse(issue_lines(raw, mode, REVISION)[0])

    def test_empty_scope_cannot_pass_without_the_expected_warning(self) -> None:
        for mode, stage, reason, source, code in EMPTY:
            with self.subTest(stage=stage):
                report = produce(mode)
                if stage == "rpki":
                    report.reset("bgp")
                    report.record_observation(
                        ObservationEvidence.from_document(
                            {**OBSERVED, "prefixes": 0, "matching_paths": 0}
                        ),
                        (),
                    )
                    complete_work(report, "bgp")
                else:
                    report.reset("authority")
                    report.start("authority", (0,))
                    report.attempt("authority", 0)
                    report.evaluate("authority", 0)
                    report.finish("authority")
                    report.record_discovery(0 if stage == "feeds" else 3, 0)
                report.skip(stage, StageReason(reason))
                self.assertEqual(
                    report.execution(stage),
                    Execution(
                        StageState.INCOMPLETE, StageReason.WORK_SCOPE_MISMATCH, Work(None, 0, 0)
                    ),
                )
                self.assertEqual(finalise_report(report.snapshot()).outcome, "incomplete")
                report.add(source, "warning", code)
                self.assertEqual(
                    report.execution(stage),
                    Execution(StageState.SKIPPED, StageReason(reason), Work(0, 0, 0)),
                )
                self.assertEqual(
                    validate_report(serialise_fixture(report), mode, REVISION), "warning"
                )
                for index in range(105):
                    report.add("input", "warning", f"warning-{index}")
                self.assertEqual(
                    validate_report(serialise_fixture(report), mode, REVISION), "incomplete"
                )

    def test_each_interruption_survives_other_findings(self) -> None:
        for mode, required in REQUIRED.items():
            self.assertEqual(
                validate_report(serialise_fixture(produce(mode)), mode, REVISION), "pass"
            )
            for stage, count in required.items():
                for stop in range(count):
                    with self.subTest(mode=mode, stage=stage, evaluated=stop):
                        report = produce(mode, stage, stop)
                        self.assertEqual(finalise_report(report.snapshot()).outcome, "incomplete")
                        report.add("input", "warning", "input-warning")
                        self.assertEqual(finalise_report(report.snapshot()).outcome, "incomplete")
                        report.add("authority", "failure", "lease-does-not-cover-row")
                        self.assertEqual(finalise_report(report.snapshot()).outcome, "incomplete")
                        self.assertIn("lease-does-not-cover-row", serialise_fixture(report))

    def test_shrinking_scope_and_repeating_work_cannot_hide_an_omission(self) -> None:
        cases: tuple[tuple[ReportMode, ReportStage], ...] = (
            ("audit", "rpki"),
            ("audit", "feeds"),
            ("publication", "publication"),
        )
        for mode, stage in cases:
            with self.subTest(mode=mode, stage=stage):
                reduced = produce(mode, stage, 1, shrink=True)
                self.assertEqual(finalise_report(reduced.snapshot()).outcome, "incomplete")
                self.assertEqual(
                    validate_report(serialise_fixture(reduced), mode, REVISION), "incomplete"
                )
                report = produce(mode, stage, 1)
                before = report.execution(stage)
                for _ in range(10):
                    report.attempt(stage, 0)
                    report.evaluate(stage, 0)
                self.assertEqual(report.execution(stage), before)
                self.assertEqual(finalise_report(report.snapshot()).outcome, "incomplete")

    def test_snapshot_survives_later_unknown_work_and_refresh(self) -> None:
        for mode in REQUIRED:
            with self.subTest(mode=mode):
                report = projectable_report(mode, REVISION)
                snapshot = report.snapshot()
                original = finalise_report(snapshot)
                self.assertEqual(original.outcome, "pass")
                self.assertIsNotNone(original.receipts)
                with self.assertRaisesRegex(ValueError, "terminal work"):
                    report.attempt("authority", "not-in-plan")
                self.assertEqual(finalise_report(report.snapshot()), original)
                report.reset("authority")
                self.assertEqual(finalise_report(report.snapshot()).outcome, "incomplete")
                self.assertIsNone(report.snapshot().discovery)
                self.assertEqual(finalise_report(snapshot), original)
                self.assertEqual(validate_report(original.text, mode, REVISION), "pass")


class CompletenessTests(unittest.TestCase):
    def test_accepted_input_diagnostics_are_reserved_for_publication_input(self) -> None:
        def input_only(mode: ReportMode, severity: str) -> dict[str, object]:
            doc: dict[str, object] = json.loads(wire(mode))
            stages: dict[ReportStage, object] = {
                stage: {
                    "state": "skipped",
                    "reason": "invalid-input" if severity == "failure" else "unreadable-input",
                    "work": work(None, 0, 0),
                }
                for stage in REQUIRED[mode]
            }
            stages["input"] = (
                complete(1)
                if severity == "failure"
                else {
                    "state": "incomplete",
                    "reason": "work-incomplete",
                    "work": work(1, 1, 0),
                }
            )
            return doc | {
                "stages": stages,
                "observations": {},
                "discovery": None,
                "outcome": severity,
                "receipts": None,
            }

        for code, severity in (
            ("accepted-feed-unavailable", "incomplete"),
            ("accepted-policy-unavailable", "incomplete"),
            ("candidate-not-accepted-revision", "failure"),
            ("policy-not-accepted-revision", "failure"),
        ):
            finding = {"stage": "input", "severity": severity, "code": code}
            for mode in ("audit", "publication"):
                doc = input_only(mode, severity) | {"findings": [finding]}
                doc.pop("receipts")
                with self.subTest(code=code, mode=mode):
                    if mode == "publication":
                        self.assertEqual(validate_report(encode(doc), mode, REVISION), severity)
                    else:
                        self.rejected(mode, encode(doc))
            other = "failure" if severity == "incomplete" else "incomplete"
            wrong_stage = json.loads(wire("publication"))
            wrong_stage.update(outcome=severity, findings=[finding | {"stage": "publication"}])
            if severity == "incomplete":
                wrong_stage["stages"]["publication"] = {
                    "state": "incomplete",
                    "reason": "work-incomplete",
                    "work": work(2, 2, 1),
                }
            for invalid in (
                input_only("publication", other) | {"findings": [finding | {"severity": other}]},
                input_only("publication", severity)
                | {"findings": [finding | {"prefix": "8.8.8.0/24"}]},
                wrong_stage,
            ):
                with self.subTest(code=code, document=invalid):
                    self.rejected("publication", json.dumps(invalid))

    def test_recovery_requires_two_current_valid_passes(self) -> None:
        def inputs(mode: ReportMode) -> dict[str, str]:
            return {
                "pass": wire(mode),
                "warning": wire(mode, warning=True),
                "old": wire(mode, version=1),
                "v2": wire(mode, version=2),
                "wrong-commit": wire(mode).replace(REVISION, "a" * 40),
                "missing": "",
                "partial": wire(mode, replace=("authority", complete(9) | {"work": work(9, 9, 8)})),
            }

        audit, publication = inputs("audit"), inputs("publication")
        for left, right in product(audit, publication):
            with self.subTest(audit=left, publication=right):
                issues = Mock()
                issues.find.return_value = TrackingIssue(42, "Tracking", "Earlier", "open", None)
                action = reconcile_fixture(
                    issues,
                    report_window,
                    audit[left],
                    publication[right],
                    REVISION,
                    obligations=OBLIGATIONS,
                )
                expected = left == right == "pass"
                self.assertIs(action == "closed", expected)
                issues.write.assert_called_once()
                self.assertIs(issues.write.call_args.args[1]["state"] == "closed", expected)

    def rejected(self, mode: ReportMode, raw: str) -> None:
        with self.assertRaises(ValueError):
            validate_report(raw, mode, REVISION)
        with self.assertRaises(ValueError):
            live_checks._validated_report(
                (raw + "\n").encode("ascii"),
                mode,
                REVISION,
                0,
                obligations=OBLIGATIONS,
                audit_window=report_window(),
            )
        recovered, lines = issue_lines(raw, mode, REVISION)
        self.assertFalse(recovered)
        self.assertIn("invalid report", " ".join(lines))

    def test_independent_controls_and_version_boundary(self) -> None:
        for mode in REQUIRED:
            for warning in (False, True):
                raw = wire(mode, warning=warning)
                self.assertEqual(
                    validate_report(raw, mode, REVISION), "warning" if warning else "pass"
                )
                self.assertIs(issue_lines(raw, mode, REVISION)[0], not warning)
                data = (raw + "\n").encode("ascii")
                self.assertEqual(
                    live_checks._validated_report(
                        data,
                        mode,
                        REVISION,
                        0,
                        obligations=OBLIGATIONS,
                        audit_window=report_window(),
                    ).line,
                    raw,
                )
                with self.assertRaises(ValueError):
                    live_checks._validated_report(
                        data,
                        mode,
                        REVISION,
                        2,
                        obligations=OBLIGATIONS,
                        audit_window=report_window(),
                    )
                self.rejected(mode, wire(mode, warning=warning, version=1))

    def test_warning_cannot_conceal_unaccounted_stage(self) -> None:
        for mode, required in REQUIRED.items():
            for stage, count in required.items():
                interrupted = {
                    "state": "incomplete",
                    "reason": "work-incomplete",
                    "work": work(count, count, count - 1),
                }
                for value in ("unevaluated", interrupted, None):
                    with self.subTest(mode=mode, missing=stage, value=value):
                        self.rejected(mode, wire(mode, warning=True, replace=(stage, value)))

    def test_reported_completion_requires_all_work(self) -> None:
        for mode, required in REQUIRED.items():
            for stage, count in required.items():
                for missing in range(count):
                    for warning in (True, False):
                        with self.subTest(
                            mode=mode, stage=stage, evaluated=missing, warning=warning
                        ):
                            row = complete(count) | {"work": work(count, count, missing)}
                            self.rejected(mode, wire(mode, warning=warning, replace=(stage, row)))

    def test_scope_cannot_shrink_after_observation_or_discovery(self) -> None:
        cases: tuple[tuple[ReportMode, ReportStage], ...] = (
            ("audit", "rpki"),
            ("audit", "feeds"),
            ("publication", "publication"),
        )
        for mode, stage in cases:
            with self.subTest(mode=mode, stage=stage):
                self.rejected(mode, wire(mode, replace=(stage, complete(1))))

    def test_work_rejects_bad_types_and_ordering(self) -> None:
        for counts in (
            (None, 1, 1),
            (1, 2, 1),
            (1, 0, 1),
            (-1, -1, -1),
            (1, True, 1),
            (True, 1, 1),
            (1, 1, True),
            (1, 1, 1.0),
        ):
            with self.subTest(counts=counts):
                row = complete(1) | {"work": work(*counts)}
                self.rejected("audit", wire("audit", replace=("input", row)))

    def test_discovery_cannot_complete_more_work_than_the_producer_permits(self) -> None:
        for mode in REQUIRED:
            with self.subTest(mode=mode):
                boundary = wire(mode, replace=("authority", complete(1024)))
                self.assertEqual(validate_report(boundary, mode, REVISION), "pass")
                self.rejected(mode, wire(mode, replace=("authority", complete(1025))))
                stage = "feeds" if mode == "audit" else "publication"
                data = json.loads(boundary)
                del data["receipts"]
                for count in (4096, 4097):
                    data["discovery"] = {"selected_urls": count, "managed_urls": count}
                    data["stages"][stage] = complete(count)
                    raw = encode(data)
                    if count == 4096:
                        self.assertEqual(validate_report(raw, mode, REVISION), "pass")
                    else:
                        self.rejected(mode, raw)

    def test_empty_work_requires_both_a_reason_and_the_warning(self) -> None:
        for mode, stage, reason, source, code in EMPTY:
            with self.subTest(mode=mode, stage=stage):
                data = json.loads(wire(mode, replace=(stage, skipped(reason))))
                del data["receipts"]
                if stage == "rpki":
                    data["observations"].update(prefixes=0, matching_paths=0)
                else:
                    data["discovery"].update(
                        selected_urls=0 if stage == "feeds" else 3, managed_urls=0
                    )
                self.rejected(mode, json.dumps(data, separators=(",", ":")))
                data["findings"] = [{"stage": source, "code": code, "severity": "warning"}]
                data["outcome"] = "warning"
                raw = encode(data)
                self.assertEqual(validate_report(raw, mode, REVISION), "warning")
                self.assertFalse(issue_lines(raw, mode, REVISION)[0])
                data["findings"][0]["code"] = "unrelated-warning"
                self.rejected(mode, json.dumps(data, separators=(",", ":")))

    def test_skips_need_a_prerequisite(self) -> None:
        # All prerequisites succeeded and each work set is non-empty.
        reasons = (
            "invalid-input",
            "unreadable-input",
            "no-observed-routes",
            "bgp-unavailable",
            "no-selected-urls",
            "authority-blocked",
            "no-managed-urls",
            "stale-revision",
            "unknown",
        )
        for mode, required in REQUIRED.items():
            for stage, reason in product(required, reasons):
                with self.subTest(mode=mode, stage=stage, reason=reason):
                    for expected in (None, 0):
                        row = skipped(reason) | {"work": work(expected, 0, 0)}
                        self.rejected(mode, wire(mode, warning=True, replace=(stage, row)))
