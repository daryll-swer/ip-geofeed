"""Deterministic clocks, responses and reports shared by offline suites."""

import json

from ip_geofeed.domain.reports import Report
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


def report_json(mode: str, revision: str, severity: str | None = None) -> str:
    report = Report(mode, revision)
    for stage in report.stages:
        report.done(stage)
    if severity:
        report.add("input", severity, "input-warning")
    return json.dumps(report.document())
