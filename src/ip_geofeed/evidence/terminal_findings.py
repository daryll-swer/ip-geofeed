"""Check exclusive terminal claims against bounded public work evidence."""

from collections.abc import Callable, Iterable, Iterator, Mapping
from dataclasses import dataclass
from itertools import combinations, product, repeat
from typing import Literal

from ip_geofeed.domain.execution import Disposition, Work
from ip_geofeed.domain.findings import FINDING_LIMIT, SIZE_LIMIT, Finding
from ip_geofeed.domain.reports import MAX_FINDINGS, DiscoveryCounts
from ip_geofeed.evidence.finding_contracts import (
    FETCHED_CRLF,
    LF_WARNING,
    PARSE_WARNINGS,
    SWEEP_GUARDS,
    recognised_finding_progress,
)
from ip_geofeed.evidence.receipts import Receipts

type _Demand = tuple[frozenset[int], frozenset[Finding]]
type _OwnerChoices = tuple[_Demand, ...]
type _PublicationRole = Literal["exclusive", "mismatch", "warning", "opaque-warning"]
type _PublicationClaim = tuple[_PublicationRole, _Demand]
_MIXED_SUBSETS = 256
_MIXED_PROBES = 512
_DELEGATED_EMPTY = "delegated-feed-has-no-in-scope-data"
_BYTE_MISMATCH = "publication-byte-mismatch"
_SELECTION_MISMATCH = "authority-selection-mismatch"
_DEADLINE = "deadline-exceeded"
_RETENTION = frozenset({FINDING_LIMIT, SIZE_LIMIT})
_STAGE_INTERRUPTS = _RETENTION | {_SELECTION_MISMATCH}
_PUBLICATION_INTERRUPTS = SWEEP_GUARDS | {"publication-final-check-unavailable"}


@dataclass(frozen=True, slots=True)
class TerminalDisputes:
    """Separate impossible claims from claims whose attribution is unverified."""

    incompatible: frozenset[Finding] = frozenset()
    unverified: frozenset[Finding] = frozenset()


def input_stops(findings: Iterable[Finding]) -> frozenset[Finding]:
    """Collect distinct decisions that would have stopped sequential input work."""
    return frozenset(
        finding
        for finding in findings
        if finding.stage == "input"
        and finding.severity in {"failure", "incomplete"}
        and finding.code not in _RETENTION
    )


def disputed_input_findings(findings: tuple[Finding, ...]) -> frozenset[Finding]:
    """Qualify competing stops and parser warnings an input stop makes unreachable."""
    stops = input_stops(findings)
    if not stops:
        return frozenset()
    # The input stage emits parser warnings only after all admission checks return.
    warnings = frozenset(
        f
        for f in findings
        if f.stage == "input" and f.severity == "warning" and f.code in PARSE_WARNINGS
    )
    return stops | warnings if len(stops) > 1 else warnings


def _match(demands: tuple[_Demand, ...]) -> tuple[dict[int, int], tuple[frozenset[int], ...]]:
    """Return owners by group and deficient alternating components."""
    free = {group for groups, _ in demands for group in groups}
    owners: dict[int, int] = {}

    def assign(index: int, visited: set[int]) -> bool:
        if index in visited:
            return False
        visited.add(index)
        groups = demands[index][0]
        if available := groups & free:
            group = next(iter(available))
            free.remove(group)
            owners[group] = index
            return True
        # Every visited slot is already assigned, so recursion is bounded by
        # the number of retained findings, not by the number of URLs.
        for group in groups:
            if assign(owners[group], visited):
                owners[group] = index
                return True
        return False

    components: list[frozenset[int]] = []
    for index in range(len(demands)):
        visited: set[int] = set()
        if not assign(index, visited):
            components.append(frozenset(visited))
    return owners, tuple(components)


def _deficient(demands: tuple[_Demand, ...]) -> frozenset[Finding]:
    return frozenset(f for part in _match(demands)[1] for i in part for f in demands[i][1])


def _component_budget(limit: int, weight: int, total: int) -> Iterator[bool]:
    # Allocate before searching. Rounding down keeps aggregate work within
    # the report limit without letting one component spend another's share.
    return repeat(True, limit * weight // max(1, total))


def bounded_finding_conflicts(
    claims: tuple[frozenset[Finding], ...],
    fits: Callable[[tuple[int, ...]], bool | None],
    budget: Iterator[bool],
) -> TerminalDisputes:
    """Find participants in minimal conflicts, qualifying unresolved claims on exhaustion."""
    cache: dict[tuple[int, ...], bool] = {(): True}

    def feasible(indices: tuple[int, ...]) -> bool | None:
        if indices not in cache:
            if not next(budget, False) or (result := fits(indices)) is None:
                return None
            cache[indices] = result
        return cache[indices]

    indices = tuple(range(len(claims)))
    whole = feasible(indices)
    disputed: set[int] = set()
    if whole is not False:
        return _mixed_projection(claims, disputed, exhausted=whole is None)
    # A claim is in a minimal conflict iff adding it to some feasible
    # subset makes that subset infeasible. Visit smaller subsets first.
    for size in range(1, len(indices) + 1):
        for cohort in combinations(indices, size):
            result = feasible(cohort)
            if result is None:
                return _mixed_projection(claims, disputed, exhausted=True)
            if not result:
                disputed.update(
                    i for j, i in enumerate(cohort) if cache[cohort[:j] + cohort[j + 1 :]]
                )
                if len(disputed) == len(claims):
                    return _mixed_projection(claims, disputed, exhausted=False)
    return _mixed_projection(claims, disputed, exhausted=False)


def _mixed_projection(
    claims: tuple[frozenset[Finding], ...], disputed: set[int], *, exhausted: bool
) -> TerminalDisputes:
    return TerminalDisputes(
        frozenset(f for i in disputed for f in claims[i]),
        frozenset(f for i, rows in enumerate(claims) if i not in disputed for f in rows)
        if exhausted
        else frozenset(),
    )


def _feed_warning_demands(
    warnings: tuple[Finding, ...],
    groups: frozenset[int],
    attached: Mapping[int, frozenset[int]],
    labels: Mapping[str | None, int] | None,
) -> tuple[_Demand, ...]:
    # One lookup can emit several warnings with its one reported prefix.
    named: dict[str, set[Finding]] = {}
    for finding in warnings:
        if finding.prefix is not None:
            named.setdefault(finding.prefix, set()).add(finding)
    return tuple(
        (_eligible(prefix, groups, attached, labels), frozenset(claims))
        for prefix, claims in named.items()
    )


def _eligible(
    prefix: str | None,
    slots: frozenset[int],
    attached: Mapping[int, frozenset[int]],
    labels: Mapping[str | None, int] | None,
) -> frozenset[int]:
    if prefix is None or labels is None:
        return slots
    index = labels.get(prefix)
    return slots & attached.get(index, frozenset()) if index is not None else frozenset()


def _publication_warnings(
    warnings: tuple[Finding, ...],
    failed: frozenset[int],
    attached: Mapping[int, frozenset[int]],
    labels: Mapping[str | None, int] | None,
) -> tuple[dict[int, set[Finding]], dict[str, set[Finding]], set[Finding], set[Finding]]:
    fixed: dict[int, set[Finding]] = {}
    opaque: dict[str, set[Finding]] = {}
    incompatible: set[Finding] = set()
    unverified: set[Finding] = set()
    for warning in warnings:
        eligible = _eligible(warning.prefix, failed, attached, labels)
        if not eligible:
            incompatible.add(warning)
        elif warning.prefix is not None and labels is not None and len(eligible) == 1:
            (group,) = eligible
            fixed.setdefault(group, set()).add(warning)
        else:
            if warning.prefix is not None:
                unverified.add(warning)
            opaque.setdefault(warning.code, set()).add(warning)
    return fixed, opaque, incompatible, unverified


def _publication_fits(
    claims: tuple[_PublicationClaim, ...], count: int, probes: Iterator[bool]
) -> bool | None:
    fixed = tuple(demand for role, demand in claims if role == "warning")
    reserved = frozenset(group for slots, _ in fixed for group in slots)
    fixed_codes = {f.code for _, findings in fixed for f in findings}
    opaque = {
        f.code for role, (_, findings) in claims if role == "opaque-warning" for f in findings
    }
    exclusive = tuple(demand for role, demand in claims if role == "exclusive")
    # Named warnings reserve distinct groups. Unattributed reasons can use
    # any remaining group, or share a fixed warning of the very same reason.
    if (
        len(reserved) != len(fixed)
        or len(exclusive) + len(fixed) + len(opaque - fixed_codes) > count
    ):
        return False
    if not next(probes, False):
        return None
    terminal = (
        *((slots - reserved, findings) for slots, findings in exclusive),
        *(demand for role, demand in claims if role == "mismatch"),
    )
    return not _match(terminal)[1]


def _publication_component_disputes(
    claims: tuple[_PublicationClaim, ...],
    count: int,
    budget: Iterator[bool],
    probes: Iterator[bool],
) -> TerminalDisputes:
    demands = tuple(demand for _, demand in claims)
    terminal = tuple(demand for role, demand in claims if role in {"exclusive", "mismatch"})
    if len(demands) == len(terminal):
        return TerminalDisputes(_deficient(terminal))

    def fits(indices: tuple[int, ...]) -> bool | None:
        return _publication_fits(tuple(claims[i] for i in indices), count, probes)

    result = bounded_finding_conflicts(tuple(rows for _, rows in demands), fits, budget)
    if result.unverified:
        independently_disputed = _deficient(terminal)
        return TerminalDisputes(
            result.incompatible | independently_disputed, result.unverified - independently_disputed
        )
    return result


def _publication_disputes(
    failures: tuple[Finding, ...],
    terminal: tuple[_Demand, ...],
    warnings: tuple[Finding, ...],
    failed: frozenset[int],
    attached: Mapping[int, frozenset[int]],
    labels: Mapping[str | None, int] | None,
    *,
    detail_lost: bool,
) -> TerminalDisputes:
    # An impossible mismatch cannot support parsing warnings. A joint dispute
    # over an eligible mismatch need not invalidate unrelated groups.
    has_mismatch = any(
        f.code == _BYTE_MISMATCH and bool(slots)
        for f, (slots, _) in zip(failures, terminal, strict=True)
    )
    if warnings and not has_mismatch and not detail_lost:
        return TerminalDisputes(_deficient(terminal) | frozenset(warnings))
    fixed, opaque, incompatible, unverified = _publication_warnings(
        warnings, failed, attached, labels
    )
    claims: tuple[_PublicationClaim, ...] = (
        *(
            ("mismatch" if f.code == _BYTE_MISMATCH else "exclusive", demand)
            for f, demand in zip(failures, terminal, strict=True)
        ),
        *(
            ("warning", (frozenset({group}), frozenset({f})))
            for group, findings in fixed.items()
            for f in findings
        ),
        *(("opaque-warning", (failed, frozenset(findings))) for findings in opaque.values()),
    )
    claims = tuple(sorted(claims, key=_publication_claim_key))
    components = tuple(
        tuple(claims[i] for i in indices)
        for indices in _overlap_components(tuple((demand,) for _, demand in claims))
    )
    weights = tuple(
        len(component) if any(role in {"warning", "opaque-warning"} for role, _ in component) else 0
        for component in components
    )
    total = sum(weights)
    for component, weight in zip(components, weights, strict=True):
        result = _publication_component_disputes(
            component,
            len(failed),
            _component_budget(_MIXED_SUBSETS, weight, total),
            _component_budget(_MIXED_PROBES, weight, total),
        )
        incompatible.update(result.incompatible)
        unverified.update(result.unverified)
    return TerminalDisputes(frozenset(incompatible), frozenset(unverified - incompatible))


def _group_interruption(finding: Finding, *, feeds: bool) -> bool:
    # Apart from stage-level exceptions, the URL evaluator owns interruption
    # diagnostics even when the transport reason is unfamiliar.
    return (
        finding.severity == "incomplete"
        and finding.code not in _STAGE_INTERRUPTS
        and (feeds or finding.code not in _PUBLICATION_INTERRUPTS)
        and (finding.prefix is not None or finding.code != _DEADLINE)
    )


def feed_stage_finding(finding: Finding) -> bool:
    """Distinguish a feed-stage diagnostic from an attributed URL result."""
    return finding.stage == "feeds" and (
        finding.code in _STAGE_INTERRUPTS or (finding.prefix is None and finding.code == _DEADLINE)
    )


def _group_slots(
    work: Work, receipts: Receipts | None, *, feeds: bool
) -> tuple[frozenset[int], frozenset[int], frozenset[int]]:
    if receipts is None:
        # Virtual slots carry only upper bounds and no prefix attribution.
        evaluated = min(work.evaluated, MAX_FINDINGS)
        failed = frozenset(range(evaluated))
        pending = frozenset(
            range(evaluated, evaluated + min(work.attempted - work.evaluated, MAX_FINDINGS))
        )
        warned = failed | pending if feeds else failed
    else:
        failed = frozenset(
            i for i, state in enumerate(receipts.groups) if state == Disposition.FAILURE
        )
        pending = frozenset(
            i for i, state in enumerate(receipts.groups) if state == Disposition.INCOMPLETE
        )
        warned = (
            pending
            | frozenset(
                i for i, state in enumerate(receipts.groups) if state == Disposition.WARNING
            )
            if feeds
            else failed
        )
    return failed, warned, pending


def _feed_owners(
    warnings: tuple[_Demand, ...], deadlines: Mapping[str | None, _Demand]
) -> tuple[_OwnerChoices, ...]:
    """Represent each owner by its strongest demand and any weaker alternative."""
    remaining = dict(deadlines)
    owners: list[_OwnerChoices] = []
    for warning in warnings:
        slots, claims = warning
        label = next(iter(claims)).prefix  # Every claim in a bundle has the same label.
        if (deadline := remaining.pop(label, None)) is None:
            owners.append((warning,))
        elif slots == deadline[0]:
            owners.append(((slots, claims | deadline[1]),))
        else:
            # A deadline uses a pending slot, all of which can carry the
            # same owner's parse warning. Neither is needed to disprove the
            # other, but each can participate in a different contradiction.
            owners.append((deadline, warning))
    return (*owners, *((deadline,) for deadline in remaining.values()))


def _feed_attempts(
    failures: tuple[_Demand, ...],
    warnings: tuple[_Demand, ...],
    interruptions: tuple[Finding, ...],
    interruption_demands: tuple[_Demand, ...],
) -> tuple[tuple[_Demand, ...], tuple[_OwnerChoices, ...]]:
    early = list(failures)
    deadlines: dict[str | None, _Demand] = {}
    for finding, demand in zip(interruptions, interruption_demands, strict=True):
        if finding.code == _DEADLINE:
            deadlines[finding.prefix] = demand
        else:
            early.append(demand)
    return tuple(early), _feed_owners(warnings, deadlines)


def _demand_key(demand: _Demand) -> tuple[int, str, str]:
    label, code = min((f.prefix or "", f.code) for f in demand[1])
    return len(demand[0]), label, code


def _publication_claim_key(claim: _PublicationClaim) -> tuple[int, str, str]:
    return _demand_key(claim[1])


def _owner_choices_key(choices: _OwnerChoices) -> tuple[int, str, str]:
    return _demand_key(choices[0])


def _reservation_choices(
    reserved: frozenset[tuple[int, str | None]], candidates: frozenset[int], owner: str | None
) -> Iterator[frozenset[tuple[int, str | None]]]:
    return (reserved | {(group, owner)} for group in sorted(candidates))


def _lf_owner(demand: _Demand) -> str | None:
    return next((f.prefix for f in demand[1] if f.code == LF_WARNING), None)


def _compatible_owner(demand: _Demand, reserved: Mapping[int, str]) -> _Demand:
    slots, claims = demand
    label = next(iter(claims)).prefix  # A named owner bundle has one label.
    return slots - {group for group, owner in reserved.items() if owner != label}, claims


def _feed_fits(
    early: tuple[_Demand, ...],
    owners: tuple[_Demand, ...],
    shared: tuple[_Demand, ...],
    probes: Iterator[bool],
) -> bool | None:
    # If a matched early result blocks every option for a shared body,
    # every witness must free one of those groups. Branch only on that
    # requirement; later shared warnings can reuse the same reservation.
    restricted = tuple((d[0], label) for d in shared if (label := _lf_owner(d)) is not None)
    frontier = [iter((frozenset[tuple[int, str | None]](),))]
    seen: set[frozenset[tuple[int, str | None]]] = set()
    while frontier:
        reserved = next(frontier[-1], None)
        if reserved is None:
            frontier.pop()
            continue
        if not next(probes, False):
            return None
        if reserved in seen:
            continue
        seen.add(reserved)
        # A named LF warning needs a delegated-only body with that ordinary
        # parser owner. It may share with the same owner's deadline, but does
        # not force sharing or take a managed slot away from another owner.
        named = {group: owner for group, owner in reserved if owner is not None}
        if missing := next(
            ((slots, owner) for slots, owner in restricted if owner not in named.values()), None
        ):
            slots, owner = missing
            frontier.append(_reservation_choices(reserved, slots - named.keys(), owner))
            continue
        parsed = frozenset(group for group, _ in reserved)
        matched, deficient = _match(
            (
                *((slots - parsed, claims) for slots, claims in early),
                *(_compatible_owner(d, named) for d in owners),
            )
        )
        if deficient:
            continue
        occupied = {group for group, index in matched.items() if index < len(early)}
        blocked = next((slots for slots, _ in shared if slots <= occupied), None)
        if blocked is None:
            return True
        frontier.append(_reservation_choices(reserved, blocked, None))
    return False


def _mixed_feed_disputes(
    early: tuple[_Demand, ...],
    choices: tuple[_OwnerChoices, ...],
    shared: tuple[_Demand, ...],
    lf_capacity: int | None,
    budget: Iterator[bool],
    probes: Iterator[bool],
) -> TerminalDisputes:
    demands = (*early, *(demand for options in choices for demand in options), *shared)
    positions = {demand: i for i, demand in enumerate(demands)}

    def fits(indices: tuple[int, ...]) -> bool | None:
        included = frozenset(indices)
        owners = tuple(
            demand
            for options in choices
            if (demand := next((d for d in options if positions[d] in included), None)) is not None
        )
        bodies = tuple(d for d in shared if positions[d] in included)
        # A receiptless LF owner can use any parsed slot, but distinct
        # owners still require distinct delegated-only bodies in this subset.
        if lf_capacity is not None:
            names = {label for d in bodies if (label := _lf_owner(d)) is not None}
            if len(names) > lf_capacity:
                return False
        return _feed_fits(
            tuple(d for d in early if positions[d] in included),
            owners,
            bodies,
            probes,
        )

    return bounded_finding_conflicts(tuple(rows for _, rows in demands), fits, budget)


def _overlap_components(choices: tuple[_OwnerChoices, ...]) -> Iterator[tuple[int, ...]]:
    slots = tuple(
        frozenset(group for eligible, _ in options for group in eligible) for options in choices
    )
    remaining = set(range(len(choices)))
    while remaining:
        root = min(remaining)
        remaining.remove(root)
        component = [root]
        for index in component:
            neighbours = sorted(i for i in remaining if not slots[index].isdisjoint(slots[i]))
            remaining.difference_update(neighbours)
            component.extend(neighbours)
        yield tuple(component)


def _ordinary_feed_disputes(
    early: tuple[_Demand, ...],
    choices: tuple[_OwnerChoices, ...],
    additional: Iterator[bool],
) -> TerminalDisputes:
    representatives = product(*choices)
    incompatible = _deficient((*early, *next(representatives)))
    if incompatible:
        # A feasible stronger representative proves every weaker one fits.
        for owners in representatives:
            if not next(additional, False):
                unresolved = frozenset(
                    f for options in choices for _, rows in options for f in rows
                )
                unresolved |= frozenset(f for _, rows in early for f in rows)
                return TerminalDisputes(incompatible, unresolved - incompatible)
            incompatible |= _deficient((*early, *owners))
    return TerminalDisputes(incompatible)


def _feed_disputes(
    early: tuple[_Demand, ...],
    owners: tuple[_OwnerChoices, ...],
    shared: tuple[_Demand, ...],
    known: frozenset[Finding],
    lf_capacity: int | None,
) -> TerminalDisputes:
    early = tuple(sorted(early, key=_demand_key))
    owners = tuple(sorted(owners, key=_owner_choices_key))
    early_slots = frozenset(group for slots, _ in early for group in slots)
    # A warning with an option no early result can occupy is always
    # compatible, even when other claims in the report are contradictory.
    shared = tuple(
        sorted(
            (d for d in shared if d[0] <= early_slots or _lf_owner(d) is not None), key=_demand_key
        )
    )
    all_choices = (*((d,) for d in early), *owners, *((d,) for d in shared))
    owner_end = len(early) + len(owners)
    components = tuple(_overlap_components(all_choices))
    weights = tuple(
        sum(len(all_choices[i]) for i in indices) if any(i >= owner_end for i in indices) else 0
        for indices in components
    )
    total = sum(weights)
    total_alternatives = sum(len(options) > 1 for options in owners)
    incompatible = set(known)
    unverified: set[Finding] = set()
    for indices, weight in zip(components, weights, strict=True):
        attempts = tuple(all_choices[i][0] for i in indices if i < len(early))
        choices = tuple(all_choices[i] for i in indices if len(early) <= i < owner_end)
        bodies = tuple(all_choices[i][0] for i in indices if i >= owner_end)
        additional = _component_budget(
            MAX_FINDINGS // 2, sum(len(options) > 1 for options in choices), total_alternatives
        )
        if bodies:
            result = _mixed_feed_disputes(
                attempts,
                choices,
                bodies,
                lf_capacity,
                _component_budget(_MIXED_SUBSETS, weight, total),
                _component_budget(_MIXED_PROBES, weight, total),
            )
            if result.unverified:
                incompatible.update(
                    _ordinary_feed_disputes(attempts, choices, additional).incompatible
                )
        else:
            result = _ordinary_feed_disputes(attempts, choices, additional)
        incompatible.update(result.incompatible)
        unverified.update(result.unverified)
    return TerminalDisputes(frozenset(incompatible), frozenset(unverified - incompatible))


def disputed_group_findings(
    findings: tuple[Finding, ...],
    work: Work,
    receipts: Receipts | None,
    labels: Mapping[str | None, int] | None,
    *,
    feeds: bool,
    discovery: DiscoveryCounts | None = None,
) -> TerminalDisputes:
    """Qualify URL claims without assigning more than one terminal outcome to a group."""
    stage = "feeds" if feeds else "publication"
    disproved_guards = frozenset(
        f for f in findings if f.stage == stage and not recognised_finding_progress(f, work)
    )
    failures = tuple(f for f in findings if f.stage == stage and f.severity == "failure")
    warnings = tuple(
        f
        for f in findings
        if f.stage == stage
        and f.severity == "warning"
        and (
            f.code in PARSE_WARNINGS | {_DELEGATED_EMPTY}
            if feeds
            else f.code == "deadline-exceeded" or f.code.startswith("managed-")
        )
    )
    interruptions = tuple(
        f for f in findings if f.stage == stage and _group_interruption(f, feeds=feeds)
    )
    failed, warned, pending = _group_slots(work, receipts, feeds=feeds)
    by_prefix: dict[int, set[int]] = {}
    delegated_prefixes: dict[int, set[int]] = {}
    delegated_groups: set[int] = set()
    managed_groups: set[int] = set()
    if receipts is None:
        labels = None
    else:
        for record in receipts.selections:
            if labels is not None:
                by_prefix.setdefault(record.prefix, set()).add(record.group)
            if record.delegated:
                delegated_groups.add(record.group)
                if labels is not None:
                    delegated_prefixes.setdefault(record.prefix, set()).add(record.group)
            else:
                managed_groups.add(record.group)
    attached = {index: frozenset(groups) for index, groups in by_prefix.items()}
    managed_failed = failed & managed_groups if receipts is not None else failed
    lf_warned = warned - managed_groups if receipts is not None else warned
    lf_capacity = None
    if receipts is None and discovery is not None:
        # The virtual slots are interchangeable. Constrain managed capacity
        # inside the matching so CRLF and HTTP failures compete for the same work.
        managed_failed = frozenset(range(min(len(failed), discovery.managed_urls)))
        lf_capacity = discovery.selected_urls - discovery.managed_urls
        if not lf_capacity:
            disproved_guards |= frozenset(f for f in warnings if f.code == LF_WARNING)
        failures = tuple(f for f in failures if f not in disproved_guards)
        warnings = tuple(f for f in warnings if f not in disproved_guards)
    terminal = tuple(
        (
            _eligible(
                f.prefix, managed_failed if f.code == FETCHED_CRLF else failed, attached, labels
            ),
            frozenset({f}),
        )
        for f in failures
    )
    interruption_demands = tuple(
        (_eligible(f.prefix, pending, attached, labels), frozenset({f})) for f in interruptions
    )
    disputed_interruptions = _deficient(interruption_demands) | disproved_guards
    if feeds:
        ordinary = tuple(f for f in warnings if f.code not in {_DELEGATED_EMPTY, LF_WARNING})
        delegated = frozenset(f for f in warnings if f.code == _DELEGATED_EMPTY)
        demands = _feed_warning_demands(ordinary, warned, attached, labels)
        # This warning is emitted per selected delegated prefix, unlike parse
        # warnings attributed to the first prefix. A shared URL can support all.
        delegated_slots = warned & delegated_groups if receipts is not None else warned
        delegated_attached = {i: frozenset(groups) for i, groups in delegated_prefixes.items()}
        delegated_demands = tuple(
            (_eligible(f.prefix, delegated_slots, delegated_attached, labels), frozenset({f}))
            for f in delegated
        )
        lf_demands = tuple(
            (_eligible(f.prefix, lf_warned, attached, labels), frozenset({f}))
            for f in warnings
            if f.code == LF_WARNING
        )
        early, owners = _feed_attempts(terminal, demands, interruptions, interruption_demands)
        # Opaque warnings, like per-prefix delegated warnings, require
        # support but do not identify another distinct lookup.
        opaque = frozenset(f for f in ordinary if f.prefix is None)
        shared = (*delegated_demands, *lf_demands)
        return _feed_disputes(
            early,
            owners,
            (*shared, (warned, opaque)) if opaque else shared,
            disputed_interruptions,
            lf_capacity,
        )
    publication = _publication_disputes(
        failures,
        terminal,
        warnings,
        failed,
        attached,
        labels,
        detail_lost=any(f.stage == stage and f.code in _RETENTION for f in findings),
    )
    return TerminalDisputes(
        publication.incompatible | disputed_interruptions, publication.unverified
    )
