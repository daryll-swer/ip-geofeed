"""Monotonic operation budgets and safe network failure codes."""

from __future__ import annotations

import time
from collections.abc import Callable
from dataclasses import dataclass


class FetchError(Exception):
    """Safe diagnostic code with an explicit transient/permanent distinction."""

    def __init__(self, code: str, *, transient: bool = False) -> None:
        """Record a safe code and whether the operation may be retried."""
        super().__init__(code)
        self.code = code
        self.transient = transient


@dataclass(frozen=True)
class Clock:
    """Wall and monotonic clocks plus an injectable sleep operation."""

    now: Callable[[], float] = time.monotonic
    sleep: Callable[[float], None] = time.sleep
    wall: Callable[[], float] = time.time


@dataclass(frozen=True)
class Deadline:
    """Absolute monotonic expiry shared across all steps of one operation."""

    clock: Clock
    end: float

    def remaining(self) -> float:
        """Return seconds left or raise a transient deadline error."""
        seconds = self.end - self.clock.now()
        if seconds <= 0:
            raise FetchError("deadline-exceeded", transient=True)
        return seconds

    def child(self, seconds: float) -> Deadline:
        """Limit one attempt without extending the parent budget."""
        self.remaining()
        return Deadline(self.clock, min(self.end, self.clock.now() + seconds))

    def pause(self, seconds: float) -> None:
        """Sleep for at most the remaining budget and recheck expiry."""
        self.clock.sleep(min(seconds, self.remaining()))
        self.remaining()
