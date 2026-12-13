"""Deterministic clocks, responses and reports shared by offline suites."""

import json

from ip_geofeed.domain.reports import Report, ReportMode, ReportSeverity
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


def report_fixture(
    mode: ReportMode, revision: str, severity: ReportSeverity | None = None
) -> Report:
    report = Report(mode, revision)
    if severity:
        report.add("input", severity, "input-" + severity)
    if severity in {"failure", "incomplete"}:
        return report  # A rejected candidate never reaches the live checks.
    for stage in report.stages:
        report.done(stage)
    if mode == "audit":
        report.observations = {
            "scope": "ripe-ris-bgp-state",
            "timestamp": "2026-11-21T16:00:00+00:00",
            "collectors": 2,
            "matching_paths": 3,
            "prefixes": 2,
        }
    return report


def report_json(mode: ReportMode, revision: str, severity: ReportSeverity | None = None) -> str:
    return report_fixture(mode, revision, severity).serialise()
