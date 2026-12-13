"""Deterministic, database-free settings for all generated verification tests."""

from collections.abc import Callable
from typing import Protocol

from hypothesis import given, settings
from hypothesis.strategies import SearchStrategy

PROFILE = settings(
    database=None, derandomize=True, deadline=None, max_examples=72, stateful_step_count=26
)


def examples[T](strategy: SearchStrategy[T], check: Callable[[T], None]) -> None:
    """Run examples inside a discovered unittest method."""
    PROFILE(given(strategy)(check))()


class _StateRule(Protocol):
    def __call__[**P](self, method: Callable[P, None], /) -> Callable[P, None]: ...


def state_rule(register: _StateRule) -> _StateRule:
    """Hypothesis registers a state rule without changing its callable parameters."""
    return register
