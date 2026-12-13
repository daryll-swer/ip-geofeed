"""Deterministic clocks, responses and reports shared by offline suites."""

import json
from datetime import UTC, datetime, timedelta
from unittest.mock import patch

from ip_geofeed.domain.obligations import InputObligations
from ip_geofeed.domain.observations import EvaluationWindow, ObservationEvidence
from ip_geofeed.domain.reports import (
    STAGES,
    Report,
    ReportMode,
    ReportSeverity,
    ReportSnapshot,
    ReportStage,
    RunBinding,
    StageReason,
)
from ip_geofeed.evidence.encoding import serialise_report
from ip_geofeed.github.issues import Current, IssueAction, Issues, update
from ip_geofeed.github.reporting import decode_report, render_issue_lines
from ip_geofeed.networking.deadlines import Clock, Deadline
from ip_geofeed.networking.transport import Response
from tests.support.wire import MANAGED_OBLIGATIONS, encode

OBSERVATION_TIME = datetime(2026, 11, 21, 16, tzinfo=UTC)
TEST_RUN = RunBinding(10, 2)


def report_window() -> EvaluationWindow:
    return EvaluationWindow(
        OBSERVATION_TIME - timedelta(seconds=10), OBSERVATION_TIME + timedelta(minutes=2)
    )


class Timer:
    def __init__(self, seconds: float = 900) -> None:
        self.tick = 0.0
        self.clock = Clock(lambda: self.tick, self.sleep, lambda: 1795276800 + self.tick)
        self.deadline = Deadline(self.clock, seconds)

    def sleep(self, delta: float) -> None:
        self.tick += delta


def response(value: object, *, status: int = 200, url: str = "https://data.example/") -> Response:
    return Response(status, json.dumps(value).encode("utf-8"), {}, url)


def complete_work(report: Report, stage: ReportStage, *ids: str) -> None:
    work = ids or ("one",)
    report.start(stage, work)
    for item in work:
        report.attempt(stage, item)
        report.evaluate(stage, item)
    report.finish(stage)


def complete_discovery(report: Report, selected: int = 1, managed: int = 1) -> None:
    complete_work(report, "authority")
    report.record_discovery(selected, managed)


def stale_currency(report: Report) -> None:
    complete_work(report, "currency")
    report.supersede()
    report.skip("authority", StageReason.STALE_REVISION)


def report_fixture(
    mode: ReportMode, revision: str, severity: ReportSeverity | None = None, *, rpki: bool = True
) -> Report:
    report = Report(mode, revision)
    if severity == "incomplete":
        report.start("input", ("one",))
        report.attempt("input", "one")
        report.add("input", severity, "local-file-unavailable")
    else:
        complete_work(report, "input")
    if severity == "superseded":
        stale_currency(report)
        return report
    if severity in {"warning", "failure"}:
        report.add("input", severity, "input-" + severity)
    if severity in {"failure", "incomplete"}:
        reason = (
            StageReason.INVALID_INPUT if severity == "failure" else StageReason.UNREADABLE_INPUT
        )
        for stage in STAGES[mode][1:]:
            report.skip(stage, reason)
        return report  # A rejected candidate never reaches the live checks.
    complete_discovery(report)
    if mode == "audit":
        complete_work(report, "bgp")
        report.observations = ObservationEvidence(
            OBSERVATION_TIME - timedelta(hours=1), OBSERVATION_TIME, 4, 2, 3, 2
        ).document()
        if rpki:
            complete_work(report, "rpki", "route-one", "route-two")
        complete_work(report, "feeds")
    else:
        complete_work(report, "currency")
        complete_work(report, "publication")
    return report


def report_json(mode: ReportMode, revision: str, severity: ReportSeverity | None = None) -> str:
    return serialise_fixture(report_fixture(mode, revision, severity))


def serialise_fixture(report: Report | ReportSnapshot) -> str:
    """Use the producer only for real proofs; otherwise encode a synthetic wire example."""
    snapshot = report.snapshot() if isinstance(report, Report) else report
    if snapshot.source.scope is not None or snapshot.source.observed is not None:
        return serialise_report(snapshot)[0]
    document = snapshot.document()
    if (
        snapshot.outcome != "superseded"
        and snapshot.discovery is None
        and dict(snapshot.stages)["authority"].work.evaluated
    ):
        document.update(
            receipts=None,
            outcome="incomplete",
            findings=[
                *[row.document() for row in snapshot.findings],
                {
                    "stage": "authority",
                    "severity": "incomplete",
                    "code": "receipt-evidence-unavailable",
                },
            ],
        )
    return encode(document)


def bind_fixture(raw: str, run: RunBinding = TEST_RUN) -> str:
    if not raw:
        return raw
    document = json.loads(raw)
    document["run"] = {"id": run.id, "attempt": run.attempt}
    return json.dumps(document, separators=(",", ":"))


def reconcile_fixture(
    issues: Issues,
    current: Current,
    audit: str,
    publication: str,
    revision: str,
    *,
    obligations: InputObligations = MANAGED_OBLIGATIONS,
) -> IssueAction:
    with patch("ip_geofeed.github.issues.revision_obligations", return_value=obligations):
        return update(
            issues, current, bind_fixture(audit), bind_fixture(publication), revision, run=TEST_RUN
        )


def issue_lines(raw: str, mode: ReportMode, revision: str) -> tuple[bool, list[str]]:
    """Inspect schema and rendering in tests, without deciding issue recovery."""
    try:
        report = decode_report(raw, mode, revision)
    except ValueError:
        report = None
    return report is not None and report.outcome == "pass", render_issue_lines(report, mode)
