"""Deterministic clocks, responses and reports shared by offline suites."""

import json
from collections.abc import Hashable
from datetime import UTC, datetime, timedelta
from unittest.mock import patch

from ip_geofeed.domain.execution import Disposition
from ip_geofeed.domain.networks import Span, network
from ip_geofeed.domain.obligations import CellWitness, InputObligations, cover
from ip_geofeed.domain.observations import EvaluationWindow, ObservationEvidence
from ip_geofeed.domain.reports import (
    FINDING_LIMIT,
    MAX_FINDINGS,
    REPORT_VERSION,
    STAGES,
    Finding,
    Report,
    ReportDraft,
    ReportMode,
    ReportOutcome,
    ReportSeverity,
    ReportStage,
    RunBinding,
    StageReason,
    StageState,
)
from ip_geofeed.domain.retention import discard_optional
from ip_geofeed.evidence.decoding import decode_report
from ip_geofeed.evidence.encoding import finalise_report
from ip_geofeed.evidence.validation import assess_report
from ip_geofeed.github.issues import Current, IssueAction, Issues, update
from ip_geofeed.github.reporting import render_issue_lines, render_report_details
from ip_geofeed.networking.deadlines import Clock, Deadline
from ip_geofeed.networking.transport import Response
from tests.reference import execution
from tests.support.wire import MANAGED_OBLIGATIONS, encode

OBSERVATION_TIME = datetime(2026, 11, 21, 16, tzinfo=UTC)
FIXTURE_ORIGINS = (network("11.0.0.0/24"), network("11.0.1.0/24"))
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


def complete_work(report: Report, stage: ReportStage, *ids: Hashable) -> None:
    work = ids or (("head",) if stage == "currency" else ("one",))
    report.start(stage, work)
    for item in work:
        report.attempt(stage, item)
        report.evaluate(stage, item)
    report.finish(stage)


def complete_discovery(report: Report, selected: int = 1, managed: int = 1) -> None:
    complete_work(report, "authority")
    report.record_discovery(selected, managed)


def projectable_report(mode: ReportMode, revision: str, *, input_id: Hashable = "one") -> Report:
    """Build complete private work with actual origins, registration and URL identities."""
    report = Report(mode, revision)
    complete_work(report, "input", input_id)
    if mode == "audit":
        route = network("11.0.0.0/24")
        report.record_observation(
            ObservationEvidence(OBSERVATION_TIME, OBSERVATION_TIME, 1, 1, 1, 1), (route,)
        )
        complete_work(report, "bgp")
        report.start("rpki", (route,))
        report.attempt("rpki", route)
        report.evaluate("rpki", route)
        report.finish("rpki")
    else:
        complete_work(report, "currency")
    scope = MANAGED_OBLIGATIONS
    (part,) = scope.partitions
    span = Span.of(part.prefix)
    url = "https://managed.example/feed"
    report.plan_authority(frozenset(scope.required_prefixes), scope.required_prefixes, scope=scope)
    report.attempt("authority", part.prefix)
    report.record_prefix(cover(part, (CellWitness(span, False, url, span),)), Disposition.COMPLETE)
    report.finish("authority")
    report.record_discovery(1, 1)
    complete_work(report, "feeds" if mode == "audit" else "publication", url)
    return report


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
        report.record_observation(
            ObservationEvidence(
                OBSERVATION_TIME - timedelta(hours=1), OBSERVATION_TIME, 4, 2, 3, 2
            ),
            FIXTURE_ORIGINS,
        )
        if rpki:
            complete_work(report, "rpki", *FIXTURE_ORIGINS)
        complete_work(report, "feeds")
    else:
        complete_work(report, "currency")
        complete_work(report, "publication")
    return report


def report_json(mode: ReportMode, revision: str, severity: ReportSeverity | None = None) -> str:
    return serialise_fixture(report_fixture(mode, revision, severity))


def final_pair(draft: ReportDraft) -> tuple[str, ReportOutcome]:
    """Read text and verdict from the same production finalisation."""
    final = finalise_report(draft)
    return final.text, final.outcome


def fixture_document(report: Report | ReportDraft) -> dict[str, object]:
    """Build an intentionally synthetic receiver input from the test's execution data."""
    draft = report.snapshot() if isinstance(report, Report) else report
    rows = list(draft.findings)
    while len(rows) > MAX_FINDINGS:
        if (removed := discard_optional(rows)) is None:
            raise ValueError("fixture exceeds the finding limit")
        marker = Finding(removed.stage, "incomplete", FINDING_LIMIT)
        if removed.severity != "info" and marker not in rows:
            rows.append(marker)
    states = {stage: progress.state for stage, progress in draft.stages}
    verdict = execution.outcome(
        (finding.severity for finding in rows),
        unresolved=[stage for stage, state in states.items() if state == StageState.INCOMPLETE],
        stale=StageState.SUPERSEDED in states.values(),
    )
    return {
        "version": REPORT_VERSION,
        "mode": draft.mode,
        "revision": draft.revision,
        "outcome": verdict,
        "stages": {stage: progress.document() for stage, progress in draft.stages},
        "findings": [row.document() for row in rows],
        "observations": draft.observations.document() if draft.observations is not None else {},
        "discovery": draft.discovery.document() if draft.discovery is not None else None,
    }


def serialise_fixture(report: Report | ReportDraft) -> str:
    """Use the producer only for real proofs; otherwise encode a synthetic wire example."""
    snapshot = report.snapshot() if isinstance(report, Report) else report
    if snapshot.source.scope is not None:
        return finalise_report(snapshot).text
    document = fixture_document(snapshot)
    if (
        document["outcome"] != "superseded"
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
        return False, render_issue_lines(None, mode)
    return report.outcome == "pass", render_report_details(assess_report(report, None))
