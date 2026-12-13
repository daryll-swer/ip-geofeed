"""Identity, prerequisite and outcome rules independent of the v3 counter schema."""

from collections.abc import Collection, Iterable
from dataclasses import dataclass
from datetime import datetime
from typing import Literal

type Mode = Literal["audit", "publication"]
type Outcome = Literal["pass", "warning", "failure", "incomplete", "superseded"]
type Severity = Literal["info", "warning", "failure", "incomplete", "superseded"]


@dataclass(frozen=True)
class Receipt:
    generation: int
    attempts: tuple[str, ...]
    evaluations: frozenset[str]
    finished: bool


@dataclass(frozen=True)
class Event:
    kind: Literal["attempt", "evaluate", "finish"]
    generation: int
    item: str = ""


def replay(required: frozenset[str], generation: int, events: Iterable[Event]) -> Receipt | None:
    """Project an ordered trace; impossible or post-terminal work has no receipt."""
    attempts: list[str] = []
    evaluated: set[str] = set()
    finished = False
    for event in events:
        if finished or event.generation != generation:
            return None
        if event.kind == "finish":
            if event.item:
                return None
            finished = True
        elif event.item not in required:
            return None
        elif event.kind == "attempt":
            attempts.append(event.item)
        elif event.item in attempts:
            evaluated.add(event.item)
        else:
            return None
    return Receipt(generation, tuple(attempts), frozenset(evaluated), finished)


def completed(required: frozenset[str] | None, receipt: Receipt, generation: int) -> bool:
    """Neither retries, unknown scope nor an equal count prove work."""
    return bool(
        required
        and receipt.generation == generation
        and receipt.finished
        and frozenset(receipt.attempts) == required
        and receipt.evaluations == required
    )


def work(
    mode: Mode,
    *,
    authority: frozenset[str] | None,
    observed: frozenset[str] | None = None,
    selected: frozenset[str] | None = None,
    managed: frozenset[str] | None = None,
) -> dict[str, frozenset[str] | None]:
    common = {"input": frozenset({"accepted-input"}), "authority": authority}
    if mode == "audit":
        return common | {"bgp": frozenset({"snapshot"}), "rpki": observed, "feeds": selected}
    return common | {"currency": frozenset({"accepted-revision"}), "publication": managed}


def permitted_skip(
    mode: Mode,
    stage: str,
    reason: str,
    *,
    prerequisites: Collection[str],
    required: frozenset[str] | None,
    attempts: Collection[str] = (),
) -> bool:
    if attempts or stage == "input" or (stage == "currency" and mode == "audit"):
        return False
    if stage not in work(mode, authority=None):
        return False
    if reason == "stale-revision" and mode != "publication":
        return False
    if reason in {"invalid-input", "unreadable-input"}:
        return reason in prerequisites and required is None
    empty = {
        ("rpki", "no-observed-routes"): "empty-observations",
        ("feeds", "no-selected-urls"): "discovery-complete",
        ("publication", "no-managed-urls"): "discovery-complete",
    }
    blocked = {
        ("rpki", "bgp-unavailable"): "bgp-unavailable",
        ("feeds", "authority-blocked"): "authority-blocked",
        ("publication", "authority-blocked"): "authority-blocked",
        ("authority", "stale-revision"): "not-current",
        ("publication", "stale-revision"): "not-current",
    }
    key = (stage, reason)
    empty_proof, blocked_proof = empty.get(key), blocked.get(key)
    return (
        required == frozenset() and empty_proof is not None and empty_proof in prerequisites
    ) or (required is None and blocked_proof is not None and blocked_proof in prerequisites)


def outcome(
    findings: Iterable[Severity],
    *,
    unresolved: Collection[str] = (),
    dropped_actionable: bool = False,
    stale: bool = False,
) -> Outcome:
    """Independent failures remain evidence, even when the whole run is incomplete."""
    severity = set(findings)
    if stale or "superseded" in severity:
        return "superseded"
    if unresolved or dropped_actionable or "incomplete" in severity:
        return "incomplete"
    if "failure" in severity:
        return "failure"
    return "warning" if "warning" in severity else "pass"


def routing_consistent(
    counts: tuple[int, int, int, int],
    snapshot: datetime,
    evaluation: datetime,
    attempt: tuple[datetime, datetime],
) -> bool:
    rows, collectors, paths, prefixes = counts
    return (
        all(type(count) is int for count in counts)
        and 0 <= prefixes <= paths <= rows <= 30_000
        and (paths == 0) == (prefixes == 0)
        and 0 <= collectors <= min(rows, 1_000)
        and (collectors == 0) == (rows == 0)
        and -300 <= (evaluation - snapshot).total_seconds() <= 43_200
        and attempt[0] <= evaluation <= attempt[1]
    )
