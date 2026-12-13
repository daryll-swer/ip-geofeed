"""Deterministic clocks, responses and reports shared by offline suites."""

import json

from ip_geofeed.domain.reports import (
    STAGES,
    Report,
    ReportMode,
    ReportSeverity,
    ReportStage,
    StageReason,
)
from ip_geofeed.networking.deadlines import Clock, Deadline
from ip_geofeed.networking.transport import Response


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
        report.observations = {
            "scope": "ripe-ris-bgp-state",
            "timestamp": "2026-11-21T16:00:00+00:00",
            "collectors": 2,
            "matching_paths": 3,
            "prefixes": 2,
        }
        if rpki:
            complete_work(report, "rpki", "route-one", "route-two")
        complete_work(report, "feeds")
    else:
        complete_work(report, "currency")
        complete_work(report, "publication")
    return report


def report_json(mode: ReportMode, revision: str, severity: ReportSeverity | None = None) -> str:
    return report_fixture(mode, revision, severity).serialise()
