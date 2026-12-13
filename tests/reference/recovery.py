"""Model issue decisions using evidence, not the diagnostic rendering."""

from collections.abc import Iterable
from dataclasses import dataclass
from typing import Literal

from tests.reference.execution import Mode, Outcome, Receipt, completed
from tests.reference.obligations import Cell, Discovery, Scope, classify

type Decision = Literal["recover", "attention", "invalid-evidence", "superseded"]
type Issue = Literal["open", "closed"] | None
type Action = Literal["opened", "updated", "closed", "unchanged", "superseded"]


@dataclass(frozen=True)
class Evidence:
    outcome: Outcome
    generation: int
    corroborated: bool


def selection_pass_witness(
    scope: Scope,
    trusted_cells: Iterable[Cell],
    discovery: Discovery,
    authority: Receipt,
    mode: Mode,
    downstream: Receipt,
    generation: int,
) -> bool:
    """Strict authority and URL evidence for a pass; not a complete run verdict."""
    try:
        expected = classify(scope, trusted_cells)
        claimed = classify(scope, discovery.cells)
    except ValueError:
        return False
    # Private receipts carry identities as well as group incidence. Opaque
    # renumbering can preserve incidence, but does not prove those identities.
    return (
        claimed == discovery
        and frozenset(expected.cells) == frozenset(claimed.cells)
        and not scope.conflicts
        and not discovery.collisions
        and discovery.evaluated == scope.required
        and all(cell.disposition == "reference" for cell in discovery.cells)
        and completed(scope.required, authority, generation)
        and completed(
            expected.selected if mode == "audit" else expected.managed, downstream, generation
        )
    )


def decision(audit: Evidence | None, publication: Evidence | None, generation: int) -> Decision:
    reports = (audit, publication)
    if any(
        report is not None
        and report.generation == generation
        and report.corroborated
        and report.outcome == "superseded"
        for report in reports
    ):
        return "superseded"
    if (
        audit is None
        or publication is None
        or audit.generation != generation
        or publication.generation != generation
        or not (audit.corroborated and publication.corroborated)
    ):
        return "invalid-evidence"
    return "recover" if (audit.outcome, publication.outcome) == ("pass", "pass") else "attention"


def action(
    verdict: Decision, existing: Issue, *, current: bool = True, unchanged: bool = False
) -> Action:
    if not current or verdict == "superseded":
        return "superseded"
    if verdict == "recover":
        return "closed" if existing == "open" else "unchanged"
    if existing is None:
        return "opened"
    return "unchanged" if existing == "open" and unchanged else "updated"
