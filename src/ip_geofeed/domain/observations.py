"""Pure validation for routing snapshot counts and their UTC evidence."""

import re
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Final, Self

SNAPSHOT_ROW_LIMIT = 30_000
_SCOPE: Final = "ripe-ris-bgp-state"
OBSERVATION_FIELDS = frozenset(
    {
        "scope",
        "snapshot_at",
        "evaluated_at",
        "snapshot_rows",
        "collectors",
        "matching_paths",
        "prefixes",
    }
)
_TIME = r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,6})?"
_UTC_TIME = re.compile(_TIME + "Z")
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


def _wire_time(value: object) -> datetime:
    if not isinstance(value, str) or not _UTC_TIME.fullmatch(value):
        raise ValueError("invalid UTC evidence time")
    return datetime.fromisoformat(value)


def _count(value: object) -> int:
    if type(value) is not int or value < 0:
        raise ValueError("invalid observation count")
    return value


class StaleObservation(ValueError):
    """The snapshot falls outside the allowed age at evaluation."""


@dataclass(frozen=True, slots=True)
class ObservationEvidence:
    """Bounded RIS evidence suitable for audit handoff, without route identities."""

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

    @classmethod
    def from_document(cls, fields: dict[str, object]) -> Self:
        """Validate all required wire fields, including strict counts and UTC spelling."""
        if set(fields) != OBSERVATION_FIELDS or fields["scope"] != _SCOPE:
            raise ValueError("invalid observation fields")
        return cls(
            _wire_time(fields["snapshot_at"]),
            _wire_time(fields["evaluated_at"]),
            _count(fields["snapshot_rows"]),
            _count(fields["collectors"]),
            _count(fields["matching_paths"]),
            _count(fields["prefixes"]),
        )

    def document(self) -> dict[str, int | str]:
        """Normalise the times to UTC Z without dropping subsecond precision."""
        return {
            "scope": _SCOPE,
            "snapshot_at": self.snapshot_at.isoformat().replace("+00:00", "Z"),
            "evaluated_at": self.evaluated_at.isoformat().replace("+00:00", "Z"),
            "snapshot_rows": self.snapshot_rows,
            "collectors": self.collectors,
            "matching_paths": self.matching_paths,
            "prefixes": self.prefixes,
        }


@dataclass(frozen=True, slots=True)
class EvaluationWindow:
    """Trusted enclosing wall-clock interval for an audit evaluation."""

    start: datetime
    end: datetime

    def includes(self, value: datetime, *, skew: timedelta = timedelta()) -> bool:
        """Check both bounds without extending a backwards or invalid clock window."""
        return (
            self.start.tzinfo == self.end.tzinfo == value.tzinfo == UTC
            and self.start <= self.end
            and self.start - value <= skew
            and value - self.end <= skew
        )
