"""Deterministic, database-free settings for all generated verification tests."""

from collections.abc import Callable

from hypothesis import given, settings
from hypothesis.strategies import SearchStrategy

PROFILE = settings(database=None, derandomize=True, deadline=None, max_examples=72)


def examples[T](strategy: SearchStrategy[T], check: Callable[[T], None]) -> None:
    """Run examples inside a discovered unittest method."""
    PROFILE(given(strategy)(check))()
