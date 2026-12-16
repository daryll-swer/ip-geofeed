"""Typed logical work shared by the producer and independent verifier."""

from collections.abc import Hashable
from dataclasses import dataclass, field
from enum import IntEnum, StrEnum
from typing import Literal

type ReportStage = Literal["input", "bgp", "rpki", "authority", "feeds", "currency", "publication"]


class Disposition(IntEnum):
    """Conclusive negatives are evaluations; a timeout is not."""

    UNATTEMPTED = 0
    INCOMPLETE = 1
    COMPLETE = 2
    FAILURE = 3
    WARNING = 4
    EXCLUDED = 5

    @property
    def evaluated(self) -> bool:
        """Whether this row records a conclusive evaluation."""
        return self in {Disposition.COMPLETE, Disposition.FAILURE, Disposition.WARNING}


class StageState(StrEnum):
    """Execution states independent of the findings' verdicts."""

    COMPLETE = "complete"
    INCOMPLETE = "incomplete"
    SKIPPED = "skipped"
    SUPERSEDED = "superseded"


class StageReason(StrEnum):
    """Closed set of reasons for non-complete execution."""

    WORK_UNKNOWN = "work-unknown"
    WORK_INCOMPLETE = "work-incomplete"
    WORK_UNFINISHED = "work-unfinished"
    WORK_ID_UNKNOWN = "work-id-unknown"
    WORK_SCOPE_MISMATCH = "work-scope-mismatch"
    INVALID_INPUT = "invalid-input"
    UNREADABLE_INPUT = "unreadable-input"
    NO_OBSERVED_ROUTES = "no-observed-routes"
    BGP_UNAVAILABLE = "bgp-unavailable"
    NO_SELECTED_URLS = "no-selected-urls"
    AUTHORITY_BLOCKED = "authority-blocked"
    NO_MANAGED_URLS = "no-managed-urls"
    STALE_REVISION = "stale-revision"


@dataclass(frozen=True, slots=True)
class Work:
    """Counts of distinct logical work; None means the scope is unknown."""

    expected: int | None
    attempted: int
    evaluated: int

    def __post_init__(self) -> None:
        # Dataclass equality alone cannot distinguish True or 1.0 from 1.
        if (
            (self.expected is not None and type(self.expected) is not int)
            or type(self.attempted) is not int
            or type(self.evaluated) is not int
        ):
            raise ValueError("invalid work counts")

    def document(self) -> dict[str, int | None]:
        return {"expected": self.expected, "attempted": self.attempted, "evaluated": self.evaluated}


@dataclass(frozen=True, slots=True)
class Execution:
    """Immutable execution evidence for one stage."""

    state: StageState
    reason: StageReason | None
    work: Work

    def document(self) -> dict[str, object]:
        return {"state": self.state, "reason": self.reason, "work": self.work.document()}


@dataclass(frozen=True, slots=True)
class Plan:
    """The exact required identity set before work starts."""

    ids: frozenset[Hashable] = field(repr=False)


@dataclass(slots=True)
class Active:
    """In-flight work; only this state can accept attempts and evaluations."""

    plan: Plan
    attempted: set[Hashable] = field(default_factory=set, repr=False)
    results: dict[Hashable, Disposition] = field(default_factory=dict, repr=False)


@dataclass(frozen=True, slots=True)
class Terminal:
    """Detached proof. Only an explicit reset starts a fresh execution."""

    plan: Plan | None
    attempted: frozenset[Hashable] = field(repr=False)
    results: tuple[tuple[Hashable, Disposition], ...] = field(repr=False)
    state: StageState
    reason: StageReason | None


type Progress = Plan | Active | Terminal | None


@dataclass(frozen=True, slots=True)
class IdentityEvidence:
    """Detached identity evidence, without making a new stage-state claim."""

    plan: Plan | None = field(repr=False)
    attempted: frozenset[Hashable] = field(repr=False)
    results: tuple[tuple[Hashable, Disposition], ...] = field(repr=False)


INCOMPLETE_REASONS = frozenset(
    {
        StageReason.WORK_UNKNOWN,
        StageReason.WORK_INCOMPLETE,
        StageReason.WORK_UNFINISHED,
        StageReason.WORK_ID_UNKNOWN,
        StageReason.WORK_SCOPE_MISMATCH,
    }
)
EMPTY_SCOPES = frozenset(
    {
        StageReason.NO_OBSERVED_ROUTES,
        StageReason.NO_SELECTED_URLS,
        StageReason.NO_MANAGED_URLS,
    }
)


def identities(
    progress: Progress,
) -> tuple[Plan | None, frozenset[Hashable], tuple[tuple[Hashable, Disposition], ...]]:
    """Detach present identity evidence without treating it as finalised work."""
    if isinstance(progress, Active):
        return progress.plan, frozenset(progress.attempted), tuple(progress.results.items())
    if isinstance(progress, Terminal):
        return progress.plan, progress.attempted, progress.results
    return progress, frozenset(), ()


def describe(progress: Progress, corroborated: int | None = None) -> Execution:
    """Project counts and state without modifying the current proof."""
    plan, attempted, results = identities(progress)
    expected = len(plan.ids) if plan is not None else corroborated
    if isinstance(progress, Terminal):
        if progress.state == StageState.SKIPPED:
            expected = 0 if progress.reason in EMPTY_SCOPES else None
        return Execution(
            progress.state, progress.reason, Work(expected, len(attempted), len(results))
        )
    if expected is None:
        reason = StageReason.WORK_UNKNOWN
    elif expected == 0:
        reason = StageReason.WORK_SCOPE_MISMATCH
    elif plan is not None and plan.ids and plan.ids == attempted == {item for item, _ in results}:
        reason = StageReason.WORK_UNFINISHED
    else:
        reason = StageReason.WORK_INCOMPLETE
    return Execution(StageState.INCOMPLETE, reason, Work(expected, len(attempted), len(results)))


def freeze(progress: Progress) -> IdentityEvidence:
    """Copy the private proof for a frozen report."""
    return IdentityEvidence(*identities(progress))


def terminal(progress: Progress, state: StageState, reason: StageReason | None) -> Terminal:
    """Freeze the evidence at a typed, explicit transition."""
    plan, attempted, results = identities(progress)
    return Terminal(plan, attempted, results, state, reason)
