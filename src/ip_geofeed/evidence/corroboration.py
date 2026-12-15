"""Corroborate public selections and diagnostics against the accepted policy."""

from collections.abc import Mapping
from dataclasses import dataclass
from types import MappingProxyType
from typing import Literal, Self

from ip_geofeed.domain.execution import Disposition, Work
from ip_geofeed.domain.findings import (
    CANDIDATE_DELEGATION_CONFLICT,
    CANDIDATE_SCOPE_LIMIT,
    FINDING_LIMIT,
    OWNED_UNDISCOVERABLE,
    SIZE_LIMIT,
    Finding,
)
from ip_geofeed.domain.networks import Network, Span, public_ip
from ip_geofeed.domain.obligations import InputObligations
from ip_geofeed.domain.reports import MAX_SELECTIONS, DiscoveryCounts
from ip_geofeed.domain.retention import REFERENCE_COLLISION
from ip_geofeed.evidence.decoding import DecodedReport
from ip_geofeed.evidence.operation_findings import AuthorityQueries, AuthorityQuery, AuthoritySlot
from ip_geofeed.evidence.receipts import Receipts, absence_commitment
from ip_geofeed.evidence.terminal_findings import feed_stage_finding

type ScopeProblem = Literal["authority-scope-unavailable", "authority-scope-mismatch"]


_DELEGATED_MISSES = {"delegated-reference-missing", "delegation-inherits-external-reference"}
_MANAGED_MISSES = {
    OWNED_UNDISCOVERABLE,
    "leased-reference-missing",
    # These deny a cell conclusively; unavailable lease evidence does not.
    "lease-does-not-cover-row",
    "lease-invalid",
    "lease-no-irr",
    "lease-no-route",
}
_MANAGED_FINDINGS = _MANAGED_MISSES | {"lease-evidence-unavailable", "lease-supported-by-apnic-irr"}
_SELECTION_FINDINGS = {"plaintext-whois-url-binding", "rdap-geofeed-media-type-missing"}


def _prefix_label(prefix: Network) -> str | None:
    if public_ip(str(prefix.network_address)) and public_ip(str(prefix.broadcast_address)):
        return str(prefix)
    return None


def _needs_selection(finding: Finding) -> bool:
    return finding.code in _SELECTION_FINDINGS or (
        finding.stage == "feeds" and not feed_stage_finding(finding)
    )


@dataclass(frozen=True, slots=True)
class _MissingCells:
    managed: frozenset[str | None]
    delegated: frozenset[str | None]

    @classmethod
    def from_findings(cls, findings: tuple[Finding, ...]) -> Self:
        # Different diagnostics (or opaque prefixes) can describe the same miss.
        # Deduct at most one cell per label and policy class.
        return cls(
            frozenset(f.prefix for f in findings if f.code in _MANAGED_MISSES),
            frozenset(f.prefix for f in findings if f.code in _DELEGATED_MISSES),
        )


@dataclass(frozen=True, slots=True)
class _PolicyScope:
    cells: Mapping[str | None, tuple[int, int]]
    managed_spans: Mapping[str | None, int]
    delegated_spans: int
    conflicts: frozenset[str | None]

    @classmethod
    def derive(cls, obligations: InputObligations, labels: Mapping[Network, str | None]) -> Self:
        cells: dict[str | None, tuple[int, int]] = {}
        managed_spans: dict[str | None, int] = {}
        delegated_spans = 0
        for part in obligations.partitions:
            label = labels[part.prefix]
            managed, delegated = part.address_capacity
            old_managed, old_delegated = cells.get(label, (0, 0))
            # Queries can disagree even when prefixes nest. Only opaque labels
            # collapse together here; their address capacities still add up.
            cells[label] = old_managed + managed, old_delegated + delegated
            managed_spans[label] = managed_spans.get(label, 0) + len(part.managed)
            delegated_spans += len(part.delegated)
        return cls(
            MappingProxyType(cells),
            MappingProxyType(managed_spans),
            delegated_spans,
            frozenset(labels[prefix] for prefix in obligations.explicit_delegation_conflicts),
        )

    def minimum_selections(
        self,
        managed_urls: int,
        delegated_urls: int,
        missing: _MissingCells,
        findings: tuple[Finding, ...],
    ) -> int:
        # A URL may serve several spans, but each span still needs a selection.
        # A warning may cover multiple cells (or multiple opaque prefixes).
        managed_spans = sum(
            count for label, count in self.managed_spans.items() if label not in missing.managed
        )
        # A miss does not erase a verified selection for the same label.
        # Count it once, and only if delegated work cannot explain the detail.
        managed_spans += len(
            {
                finding.prefix
                for finding in findings
                if _needs_selection(finding)
                and finding.prefix in missing.managed
                and self.cells[finding.prefix][1] == 0
            }
        )
        return max(managed_urls, managed_spans) + max(delegated_urls, self.delegated_spans)

    def remaining_cells(self, label: str | None, missing: _MissingCells) -> tuple[int, int]:
        managed, delegated = self.cells.get(label, (0, 0))
        return (
            max(0, managed - int(label in missing.managed)),
            max(0, delegated - int(label in missing.delegated)),
        )

    def allows(self, finding: Finding, missing: _MissingCells) -> bool:
        """Rule out detail that cannot describe the accepted policy scope."""
        managed, delegated = self.cells.get(finding.prefix, (0, 0))
        if finding.code in _MANAGED_FINDINGS:
            return managed > 0
        if finding.code in _DELEGATED_MISSES:
            return delegated > 0
        if finding.code == "delegated-feed-has-no-in-scope-data":
            return self.remaining_cells(finding.prefix, missing)[1] > 0
        if finding.code == "explicit-row-in-independent-delegation":
            return finding.prefix in self.conflicts
        if finding.code == REFERENCE_COLLISION:
            return any(self.remaining_cells(label, missing)[0] for label in self.cells) and any(
                self.remaining_cells(label, missing)[1] for label in self.cells
            )
        if _needs_selection(finding):
            return any(self.remaining_cells(finding.prefix, missing))
        return (
            finding.stage not in {"authority", "feeds"}
            or finding.prefix is None
            or finding.prefix in self.cells
        )


def _policy_fits(
    counts: DiscoveryCounts,
    findings: tuple[Finding, ...],
    scope: _PolicyScope,
    obligations: InputObligations,
) -> bool:
    delegated_urls = counts.selected_urls - counts.managed_urls
    if scope.conflicts or bool(delegated_urls) != bool(obligations.delegation_prefixes):
        return False
    missing = _MissingCells.from_findings(findings)
    if not all(scope.allows(finding, missing) for finding in findings):
        return False
    # Each warning proves at least one cell lacked a reference. Multiple opaque
    # misses deduplicate on the wire, so subtract at most one for that label.
    if (
        counts.managed_urls > sum(m for m, _ in scope.cells.values()) - len(missing.managed)
        or delegated_urls > sum(d for _, d in scope.cells.values()) - len(missing.delegated)
        or scope.minimum_selections(counts.managed_urls, delegated_urls, missing, findings)
        > MAX_SELECTIONS
    ):
        return False
    if not counts.managed_urls and missing.managed != {
        label for label, (m, _) in scope.cells.items() if m
    }:
        return False
    for finding in findings:
        if _needs_selection(finding):
            managed, delegated = scope.remaining_cells(finding.prefix, missing)
            has_managed_cell = counts.managed_urls and managed > 0
            has_delegated_cell = delegated_urls and delegated > 0
            if not (has_managed_cell or has_delegated_cell):
                return False
    return True


def _input_claim_fits(finding: Finding, obligations: InputObligations) -> bool:
    # Accepted obligations can only be reconstructed for a bounded union.
    if finding.code == CANDIDATE_SCOPE_LIMIT:
        return False
    if finding.code == CANDIDATE_DELEGATION_CONFLICT:
        return bool(obligations.explicit_delegation_conflicts)
    return True


type _Partitions = tuple[tuple[tuple[Span, bool], ...], ...]


@dataclass(frozen=True, slots=True)
class _BoundSelections:
    partitions: _Partitions
    counts: Mapping[tuple[int, int], int]
    invalid: frozenset[int]
    attached: Mapping[int, frozenset[Disposition]]
    limits: Mapping[tuple[str | None, bool], tuple[int, int]]


@dataclass(frozen=True, slots=True)
class Corroboration:
    """The accepted scope and receipt incidence, independent of report verdicts."""

    obligations: InputObligations
    labels: Mapping[Network, str | None]
    indices: Mapping[str | None, int]
    policy: _PolicyScope
    bound: _BoundSelections | None

    def bound_labels(self) -> dict[str | None, int] | None:
        if self.bound is None:
            return None
        return {label: i for label, i in self.indices.items() if i not in self.bound.invalid}


def corroborate(report: DecodedReport, obligations: InputObligations) -> Corroboration:
    """Build the policy and receipt indices once for this report."""
    prefixes = obligations.required_prefixes
    # The accepted identity is separate from any untrusted receipt position.
    networks = set(prefixes) | {part.prefix for part in obligations.partitions}
    networks |= obligations.explicit_delegation_conflicts
    labels = MappingProxyType({prefix: _prefix_label(prefix) for prefix in networks})
    indices = MappingProxyType(_scope_labels(prefixes, labels))
    policy = _PolicyScope.derive(obligations, labels)
    receipts = report.receipts
    bound = None
    if (
        receipts is not None
        and (partitions := _bound_partitions(receipts, obligations)) is not None
    ):
        counts, invalid, attached = _receipt_selection_counts(receipts, partitions)
        limits = _receipt_cell_limits(receipts, prefixes, labels, partitions, counts, invalid)
        bound = _BoundSelections(partitions, counts, invalid, attached, MappingProxyType(limits))
    return Corroboration(obligations, labels, indices, policy, bound)


def authority_scope_problem(
    report: DecodedReport, scope: Corroboration | None
) -> ScopeProblem | None:
    """Corroborate positive reports without discarding proven negatives."""
    positive = report.outcome in {"pass", "warning"}
    if scope is None:
        return "authority-scope-unavailable" if positive else None
    obligations = scope.obligations
    if any(not _input_claim_fits(finding, obligations) for finding in report.findings):
        return "authority-scope-mismatch"
    if report.receipts is None:
        limits = _static_cell_limits(scope.policy)
        if positive or _disputed_missing_cells(report.findings, limits):
            return "authority-scope-mismatch"
        return None
    if not _receipt_scope_fits(report, scope):
        return "authority-scope-mismatch"
    if not positive:
        return None
    expected = len(obligations.required_prefixes)
    if (
        report.stages["authority"].work != Work(expected, expected, expected)
        or report.discovery is None
        or not _policy_fits(report.discovery, report.findings, scope.policy, obligations)
    ):
        return "authority-scope-mismatch"
    return None


def _receipt_scope_fits(report: DecodedReport, scope: Corroboration) -> bool:
    receipts, bound = report.receipts, scope.bound
    if receipts is None:
        return False
    if not receipts.authority:
        return report.stages["authority"].work.expected is None
    return (
        bound is not None
        and not bound.invalid
        and all(
            _selection_finding_fits(finding, scope.indices, receipts, bound.attached)
            for finding in report.findings
        )
        and _receipt_absence_fits(report, receipts, scope, bound)
    )


def qualify_scope(
    report: DecodedReport, findings: tuple[Finding, ...], scope: Corroboration | None
) -> frozenset[Finding]:
    """Qualify details after terminal and routing disputes have been removed."""
    if scope is None:
        # Missing obligations do not prove the union was bounded.
        return frozenset(f for f in findings if f.code != CANDIDATE_DELEGATION_CONFLICT)
    limits = _static_cell_limits(scope.policy)
    receipts, bound = report.receipts, scope.bound
    if receipts is not None and bound is not None:
        findings = tuple(
            finding
            for finding in findings
            if _selection_finding_fits(finding, scope.indices, receipts, bound.attached)
            and not (
                finding.stage in {"authority", "feeds", "publication"}
                and scope.indices.get(finding.prefix) in bound.invalid
            )
        )
        limits.update(bound.limits)
    missing_conflicts = _disputed_missing_cells(findings, limits)
    findings = tuple(f for f in findings if f not in missing_conflicts)
    # A contradicted absence cannot disqualify a sibling that used its reference.
    missing = _MissingCells.from_findings(findings)
    return frozenset(
        finding
        for finding in findings
        if _input_claim_fits(finding, scope.obligations) and scope.policy.allows(finding, missing)
    )


def authority_attribution(
    receipts: Receipts | None, scope: Corroboration | None
) -> tuple[AuthorityQueries | None, tuple[AuthoritySlot, ...] | None]:
    """Supply known query identities and keep unbound receipt slots anonymous."""
    bound = scope.bound if scope is not None else None
    invalid = bound.invalid if bound is not None else frozenset()
    slots: tuple[AuthoritySlot, ...] | None = None
    if receipts is not None:
        selected = (
            bound.attached.keys() if bound is not None else {r.prefix for r in receipts.selections}
        )
        managed = {r.prefix for r in receipts.selections if not r.delegated} - invalid
        slots = tuple(
            AuthoritySlot(state, i in selected and i not in invalid, i in managed)
            for i, state in enumerate(receipts.authority)
        )
    aggregate = slots if bound is None else None
    if scope is None:
        return None, aggregate
    named: dict[str, AuthorityQuery] = {}
    hidden: list[AuthorityQuery] = []
    conflicts = scope.obligations.explicit_delegation_conflicts
    for i, part in enumerate(scope.obligations.partitions):
        if i in invalid:
            continue
        remaining = list(part.address_capacity)
        if bound is not None:
            for j, (_, delegated) in enumerate(bound.partitions[i]):
                remaining[int(delegated)] -= bound.counts.get((i, j), 0)
        query = AuthorityQuery(
            Span.of(part.prefix),
            bool(part.managed),
            bool(part.delegated),
            part.prefix in conflicts,
            slots[i] if bound is not None and slots is not None else None,
            (remaining[0], remaining[1]),
        )
        label = scope.labels[part.prefix]
        if label is None:
            hidden.append(query)
        else:
            named[label] = query
    return AuthorityQueries(MappingProxyType(named), tuple(hidden), bound is not None), aggregate


def _bound_partitions(receipts: Receipts, obligations: InputObligations) -> _Partitions | None:
    if (
        len(receipts.authority) != len(obligations.required_prefixes)
        or tuple(part.prefix for part in obligations.partitions) != obligations.required_prefixes
    ):
        return None
    return tuple(part.ordered() for part in obligations.partitions)


def _receipt_selection_counts(
    receipts: Receipts,
    partitions: _Partitions,
) -> tuple[Mapping[tuple[int, int], int], frozenset[int], Mapping[int, frozenset[Disposition]]]:
    selected: dict[tuple[int, int], int] = {}
    invalid: set[int] = set()
    attached: dict[int, set[Disposition]] = {}
    for record in receipts.selections:
        attached.setdefault(record.prefix, set()).add(receipts.groups[record.group])
        spans = partitions[record.prefix]
        if record.partition >= len(spans):
            invalid.add(record.prefix)
            continue
        span, delegated = spans[record.partition]
        key = (record.prefix, record.partition)
        selected[key] = selected.get(key, 0) + 1
        if record.delegated != delegated or selected[key] > span.last - span.first + 1:
            invalid.add(record.prefix)
    return (
        MappingProxyType(selected),
        frozenset(invalid),
        MappingProxyType({index: frozenset(states) for index, states in attached.items()}),
    )


def _selection_finding_fits(
    finding: Finding,
    labels: Mapping[str | None, int],
    receipts: Receipts,
    attached: Mapping[int, frozenset[Disposition]],
) -> bool:
    if finding.prefix is None or finding.severity not in {"failure", "warning"}:
        return True
    index = labels.get(finding.prefix)
    if finding.stage in {"feeds", "publication"}:
        expected = (
            {Disposition.FAILURE}
            if finding.severity == "failure"
            else {Disposition.WARNING, Disposition.FAILURE, Disposition.INCOMPLETE}
        )
        return index is not None and bool(attached.get(index, frozenset()) & expected)
    if finding.stage == "authority":
        return index is not None and receipts.authority[index] in _authority_verdict_states(finding)
    return True


def _authority_verdict_states(finding: Finding) -> frozenset[Disposition]:
    states = frozenset({Disposition.FAILURE, Disposition.INCOMPLETE})
    return states | {Disposition.WARNING} if finding.severity == "warning" else states


def _scope_labels(
    prefixes: tuple[Network, ...], labels: Mapping[Network, str | None]
) -> dict[str | None, int]:
    return {label: i for i, prefix in enumerate(prefixes) if (label := labels[prefix]) is not None}


type _CellLimits = dict[tuple[str | None, bool], tuple[int, int]]


def _static_cell_limits(scope: _PolicyScope) -> _CellLimits:
    # No selection or disposition can be inferred when receipts are unavailable.
    return {
        (label, delegated): (capacity, capacity)
        for label, cells in scope.cells.items()
        for delegated, capacity in zip((False, True), cells, strict=True)
    }


def _receipt_cell_limits(
    receipts: Receipts,
    prefixes: tuple[Network, ...],
    labels: Mapping[Network, str | None],
    partitions: _Partitions,
    selected: Mapping[tuple[int, int], int],
    invalid: frozenset[int],
) -> _CellLimits:
    limits: _CellLimits = {}
    invalid_labels = {labels[prefixes[i]] for i in invalid}
    for i, (prefix, state) in enumerate(zip(prefixes, receipts.authority, strict=True)):
        label = labels[prefix]
        if label in invalid_labels:
            continue  # Keep the static bound if any contributing query is unbound.
        for j, (span, delegated) in enumerate(partitions[i]):
            key = (label, delegated)
            total, failed = limits.get(key, (0, 0))
            if state not in {Disposition.INCOMPLETE, Disposition.FAILURE, Disposition.WARNING}:
                limits[key] = total, failed
                continue
            # Each selection record consumes at least one address, not an exact cell count.
            spare = span.last - span.first + 1 - selected.get((i, j), 0)
            limits[key] = total + spare, failed + (spare if state != Disposition.WARNING else 0)
    return limits


def _disputed_missing_cells(
    findings: tuple[Finding, ...], limits: Mapping[tuple[str | None, bool], tuple[int, int]]
) -> frozenset[Finding]:
    cohorts: dict[tuple[str | None, bool], set[Finding]] = {}
    for finding in findings:
        if finding.stage == "authority" and finding.code in _MANAGED_MISSES | _DELEGATED_MISSES:
            cohorts.setdefault((finding.prefix, finding.code in _DELEGATED_MISSES), set()).add(
                finding
            )
    disputed: set[Finding] = set()
    for key, claims in cohorts.items():
        spare, failure_spare = limits.get(key, (0, 0))
        failures = {f for f in claims if f.severity == "failure"}
        if len(failures) > failure_spare:
            disputed.update(failures)
        other = claims - failures
        # Ineligible failures cannot occupy capacity needed by supported warnings.
        eligible_failures = min(len(failures), failure_spare)
        if len(other) + eligible_failures > spare:
            disputed.update(other)
            if eligible_failures:
                disputed.update(failures)
    return frozenset(disputed)


def _receipt_absence_fits(
    report: DecodedReport,
    receipts: Receipts,
    scope: Corroboration,
    bound: _BoundSelections,
) -> bool:
    absent: list[tuple[int, int]] = []
    conclusive = {
        finding.prefix
        for finding in report.findings
        if finding.code == OWNED_UNDISCOVERABLE and finding.severity == "warning"
    }
    compacted = any(
        finding.code == SIZE_LIMIT
        or (finding.stage == "authority" and finding.code == FINDING_LIMIT)
        for finding in report.findings
    )
    conflicts = scope.obligations.explicit_delegation_conflicts
    if _disputed_missing_cells(report.findings, bound.limits):
        return False
    for i, state in enumerate(receipts.authority):
        if not state.evaluated:
            continue
        prefix = scope.obligations.required_prefixes[i]
        if prefix in conflicts and state != Disposition.FAILURE:
            return False
        for j, (_, delegated) in enumerate(bound.partitions[i]):
            if (i, j) in bound.counts:
                continue
            absent.append((i, j))
            if state == Disposition.COMPLETE:
                return False
            if state == Disposition.WARNING and (
                delegated or (not compacted and scope.labels[prefix] not in conclusive)
            ):
                return False
    return receipts.absent_sha256 == absence_commitment(absent)
