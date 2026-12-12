import json
import sys
from pathlib import Path

# Direct execution and unittest discovery both import these flat script modules.
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))

from report import Report
from transport import Clock, Deadline, Response


class Timer:
    def __init__(self, seconds: float = 900) -> None:
        self.tick = 0.0
        self.clock = Clock(lambda: self.tick, self.sleep, lambda: 1795276800 + self.tick)
        self.deadline = Deadline(self.clock, seconds)

    def sleep(self, delta: float) -> None:
        self.tick += delta


def response(value: object, *, status: int = 200, url: str = "https://data.example/") -> Response:
    return Response(status, json.dumps(value).encode(), {}, url)


def report_json(mode: str, revision: str, severity: str | None = None) -> str:
    report = Report(mode, revision)
    for stage in report.stages:
        report.done(stage)
    if severity:
        report.add("input", severity, "input-warning")
    return json.dumps(report.document())
