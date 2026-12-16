"""Shared fake clock and HTTP responses for offline tests."""

import json
from datetime import UTC, datetime, timedelta

from ip_geofeed.domain.observations import EvaluationWindow
from ip_geofeed.networking.deadlines import Clock, Deadline
from ip_geofeed.networking.transport import Response
from ip_geofeed.results import RunBinding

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
