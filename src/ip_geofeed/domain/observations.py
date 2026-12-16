"""Pure validation for routing snapshot counts and their UTC evidence."""

import re
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

SNAPSHOT_ROW_LIMIT = 30_000
_TIME = r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,6})?"
_SOURCE_TIME = re.compile(_TIME + r"(?:Z|[+-](?:[01][0-9]|2[0-3]):[0-5][0-9])?")


def source_time(value: object, *, allow_naive: bool = False) -> datetime:
    """Parse full ISO date-time with seconds; only RIS may omit its UTC offset."""
    if not isinstance(value, str) or not _SOURCE_TIME.fullmatch(value):
        raise ValueError("invalid evidence time")
    parsed = datetime.fromisoformat(value)
    if parsed.tzinfo is None:
        if not allow_naive:
            raise ValueError("missing UTC offset")
        return parsed.replace(tzinfo=UTC)
    return parsed.astimezone(UTC)


def _count(value: object) -> int:
    if type(value) is not int or value < 0:
        raise ValueError("invalid observation count")
    return value


class StaleObservation(ValueError):
    """The snapshot falls outside the allowed age at evaluation."""


@dataclass(frozen=True, slots=True)
class ObservationEvidence:
    """Bounded RIS evidence without route identities."""

    snapshot_at: datetime
    evaluated_at: datetime
    snapshot_rows: int
    collectors: int
    matching_paths: int
    prefixes: int

    def __post_init__(self) -> None:
        rows, collectors, paths, prefixes = map(
            _count, (self.snapshot_rows, self.collectors, self.matching_paths, self.prefixes)
        )
        if (
            not prefixes <= paths <= rows <= SNAPSHOT_ROW_LIMIT
            or collectors > min(1000, rows)
            or bool(collectors) != bool(rows)
            or bool(prefixes) != bool(paths)
        ):
            raise ValueError("contradictory observation counts")
        if self.snapshot_at.tzinfo != UTC or self.evaluated_at.tzinfo != UTC:
            raise ValueError("observation time must be UTC")
        if (
            not timedelta(seconds=-300)
            <= self.evaluated_at - self.snapshot_at
            <= timedelta(hours=12)
        ):
            raise StaleObservation("snapshot age outside evaluation window")


@dataclass(frozen=True, slots=True)
class EvaluationWindow:
    """Trusted wall-clock bounds for a workflow attempt."""

    start: datetime
    end: datetime
