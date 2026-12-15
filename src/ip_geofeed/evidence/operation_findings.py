"""Qualify recognised diagnoses from one lookup or one covering lease."""

from collections import Counter
from collections.abc import Callable, Iterator, Mapping
from dataclasses import dataclass, field
from itertools import chain, combinations, repeat
from typing import Literal

from ip_geofeed.domain.execution import Disposition, ReportStage, Work
from ip_geofeed.domain.findings import FINDING_LIMIT, OWNED_UNDISCOVERABLE, SIZE_LIMIT, Finding
from ip_geofeed.domain.networks import Span, network
from ip_geofeed.evidence.finding_contracts import (
    REGISTRATION_NOTES,
    SWEEP_GUARDS,
    lookup_interruption,
    registration_interruption,
)
from ip_geofeed.evidence.route_findings import RouteEvidence
from ip_geofeed.evidence.terminal_findings import TerminalDisputes

LEASE_DENIALS = frozenset({"lease-invalid", "lease-no-route", "lease-no-irr"})
_LEASE_UNAVAILABLE = "lease-evidence-unavailable"
LEASE_STOPS = LEASE_DENIALS | {_LEASE_UNAVAILABLE}
LEASE_SUPPORT = frozenset({"lease-supported-by-apnic-irr", "leased-reference-missing"})


type QueryRole = Literal["stop", "lease-stop", "denial", "missing", "irr", "cell", "selection"]
type PartitionRole = Literal["any", "managed", "delegated", "conflict"]
_STOP_ROLES: frozenset[QueryRole] = frozenset({"stop", "lease-stop"})
_LEASE_ROLES: frozenset[QueryRole] = frozenset({"lease-stop", "denial", "missing", "irr"})
_ATTEMPTED = frozenset(
    {Disposition.INCOMPLETE, Disposition.COMPLETE, Disposition.FAILURE, Disposition.WARNING}
)
_NEGATIVE = frozenset({Disposition.INCOMPLETE, Disposition.FAILURE})
_REGISTRATION_SUBSETS = 256
_REGISTRATION_PROBES = 4096


@dataclass(frozen=True, slots=True)
class _Claim:
    finding: Finding
    role: QueryRole
    partition: PartitionRole
    states: frozenset[Disposition]


@dataclass(frozen=True, slots=True)
class AuthoritySlot:
    """A receipt contributor without any assumed prefix identity."""

    state: Disposition
    selected: bool

    def admits(self, claim: _Claim) -> bool:
        return self.state in claim.states and (
            claim.role != "selection" or self.selected or self.state == Disposition.INCOMPLETE
        )


@dataclass(frozen=True, slots=True)
class AuthorityQuery:
    """Accepted scope and, if corroborated, the receipt for that query."""

    span: Span = field(repr=False)
    managed: bool
    delegated: bool
    conflict: bool
    slot: AuthoritySlot | None

    def admits(self, claim: _Claim) -> bool:
        scope = {
            "any": True,
            "managed": self.managed,
            "delegated": self.delegated,
            "conflict": self.conflict,
        }
        return scope[claim.partition] and (self.slot is None or self.slot.admits(claim))


@dataclass(frozen=True, slots=True)
class AuthorityQueries:
    """Private receiver evidence; opaque claims never acquire a public label."""

    named: Mapping[str, AuthorityQuery]
    hidden: tuple[AuthorityQuery, ...] = field(repr=False)
    projected: bool


def _registration_claim(f: Finding, *, attempted: bool) -> _Claim | None:
    code = f.code
    if code in LEASE_DENIALS:
        return _Claim(f, "denial", "managed", _NEGATIVE)
    if code == _LEASE_UNAVAILABLE:
        return _Claim(f, "lease-stop", "managed", frozenset({Disposition.INCOMPLETE}))
    if code == "leased-reference-missing":
        return _Claim(f, "missing", "managed", _NEGATIVE)
    if code == "lease-supported-by-apnic-irr":
        return _Claim(f, "irr", "managed", _ATTEMPTED)
    if code in {OWNED_UNDISCOVERABLE, "lease-does-not-cover-row"}:
        states = _NEGATIVE | {Disposition.WARNING} if f.severity == "warning" else _NEGATIVE
        return _Claim(f, "cell", "managed", states)
    if code in {"delegated-reference-missing", "delegation-inherits-external-reference"}:
        return _Claim(f, "cell", "delegated", _NEGATIVE)
    if code == "explicit-row-in-independent-delegation":
        return _Claim(f, "cell", "conflict", _NEGATIVE)
    if code in REGISTRATION_NOTES or code == "rdap-geofeed-media-type-missing":
        states = _NEGATIVE | {Disposition.WARNING} if f.severity == "warning" else _ATTEMPTED
        return _Claim(f, "selection", "any", states)
    if registration_interruption(f) or (
        attempted and code != "deadline-exceeded" and lookup_interruption(f)
    ):
        return _Claim(f, "stop", "any", frozenset({Disposition.INCOMPLETE}))
    return None


def disputed_single_stops(findings: tuple[Finding, ...], stage: ReportStage) -> frozenset[Finding]:
    """A final currency check, BGP lookup or sweep guard can stop only once."""
    codes = SWEEP_GUARDS | {"authority-selection-mismatch", "publication-final-check-unavailable"}
    stops = frozenset(
        f
        for f in findings
        if f.stage == stage
        and lookup_interruption(f)
        and (stage != "publication" or f.code in codes)
    )
    return stops if len(stops) > 1 else frozenset()


def _compatible(left: QueryRole, right: QueryRole) -> bool:
    if left in _STOP_ROLES and right in _STOP_ROLES:
        return False
    return (
        left not in _LEASE_ROLES or right not in _LEASE_ROLES or {left, right} == {"missing", "irr"}
    )


@dataclass(frozen=True, slots=True)
class _Budget:
    attempted: int
    pending: int


_IMPOSSIBLE_BUDGET = _Budget(-1, -1)


@dataclass(frozen=True, slots=True)
class _NamedQuery:
    claims: tuple[_Claim, ...]
    ordinary: bool
    stopping: bool


@dataclass(frozen=True, slots=True)
class _NamedDemand:
    queries: tuple[_NamedQuery, ...]
    ordinary: int
    stopping: int
    local: frozenset[Finding]

    def exceeds(self, cap: _Budget) -> bool:
        return len(self.queries) > cap.attempted or self.stopping > cap.pending

    def narrows(self, before: _Budget, after: _Budget) -> bool:
        """Can a compatible named subset fit before, but not after?"""
        attempted = self.ordinary + min(len(self.queries) - self.ordinary, before.pending)
        pending = min(self.stopping, before.pending, before.attempted)
        return min(attempted, before.attempted) > after.attempted or pending > after.pending

    def competitors(
        self, cap: _Budget, *, attempts: bool = True, stops: bool = True
    ) -> frozenset[Finding]:
        """A mixed minimal conflict uses at most one claim per named query."""
        result: set[Finding] = set()
        for query in self.queries:
            ordinary = self.ordinary - int(query.ordinary)
            stop_only = len(self.queries) - 1 - ordinary
            if attempts and ordinary + min(stop_only, cap.pending) >= cap.attempted:
                result.update(c.finding for c in query.claims)
            if stops and query.stopping and cap.pending <= min(cap.attempted, self.stopping - 1):
                result.update(c.finding for c in query.claims if c.role in _STOP_ROLES)
        return frozenset(result)


def _named_demand(claims: tuple[_Claim, ...]) -> _NamedDemand:
    named: dict[str, list[_Claim]] = {}
    for claim in claims:
        if (label := claim.finding.prefix) is not None:
            named.setdefault(label, []).append(claim)
    queries = tuple(
        _NamedQuery(
            tuple(rows),
            any(c.role not in _STOP_ROLES for c in rows),
            any(c.role in _STOP_ROLES for c in rows),
        )
        for rows in named.values()
    )
    local = frozenset(
        claim.finding
        for rows in named.values()
        for a, b in combinations(rows, 2)
        if not _compatible(a.role, b.role)
        for claim in (a, b)
    )
    return _NamedDemand(
        queries, sum(q.ordinary for q in queries), sum(q.stopping for q in queries), local
    )


type _SlotPattern = frozenset[_Claim]
type _Occupant = tuple[_SlotPattern, frozenset[QueryRole], int]
type _Occupants = tuple[_Occupant, ...]


@dataclass(frozen=True, slots=True)
class _ReceiptAllocation:
    masks: Mapping[_Claim, int]
    named: tuple[int, ...]
    capacities: tuple[int, ...]

    def fits(self, occupants: _Occupants) -> bool:
        return _receipt_slots_fit(
            Counter((*self.named, *(mask for _, _, mask in occupants))), self.capacities
        )


def _slot_patterns(
    claims: tuple[_Claim, ...],
    queries: AuthorityQueries | None,
    work: Work,
    can_cover: Callable[[Span], bool],
) -> Counter[_SlotPattern]:
    opaque = tuple(c for c in claims if c.finding.prefix is None)
    if not opaque:
        return Counter()
    if queries is None:
        return Counter({frozenset(opaque): work.attempted})
    # Equal eligibility patterns are interchangeable. No assignment exposes
    # a query identity, and the work bound never grows with address counts.
    return Counter(
        options
        for query in queries.hidden
        if (
            options := frozenset(
                c
                for c in opaque
                if query.admits(c) and (c.finding.code != "lease-no-irr" or can_cover(query.span))
            )
        )
    )


def _place(
    claim: _Claim, state: _Occupants, patterns: Counter[_SlotPattern], attempted: int, receipts: int
) -> Iterator[_Occupants]:
    auxiliary = claim.role not in _STOP_ROLES | _LEASE_ROLES
    seen: set[_Occupant] = set()
    for i, occupied in enumerate(state):
        slots, roles, mask = occupied
        if (
            occupied in seen
            or claim not in slots
            or not (eligible := mask & receipts)
            or not all(_compatible(claim.role, old) for old in roles)
        ):
            continue
        if auxiliary and eligible == mask:
            # No exclusive role or receipt restriction carries forward.
            yield state
            return
        seen.add(occupied)
        yield (
            *state[:i],
            (slots, roles if auxiliary else roles | {claim.role}, eligible),
            *state[i + 1 :],
        )
    if len(state) < attempted:
        used = Counter(slots for slots, _, _ in state)
        for slots, count in patterns.items():
            if claim in slots and used[slots] < count:
                roles = frozenset() if auxiliary else frozenset({claim.role})
                yield (*state, (slots, roles, receipts))


def _opaque_fits(
    claims: tuple[_Claim, ...],
    patterns: Counter[_SlotPattern],
    attempted: int,
    pending: int,
    budget: Iterator[bool],
    *,
    accepts: Callable[[Counter[_SlotPattern]], bool] | None = None,
    receipts: _ReceiptAllocation | None = None,
) -> bool | None:
    if sum(c.role in _STOP_ROLES for c in claims) > pending or attempted < 0:
        return False

    def rank(claim: _Claim) -> tuple[int, bool, int]:
        queries = sum(count for slots, count in patterns.items() if claim in slots)
        eligible = (
            queries
            if receipts is None
            else sum(
                count
                for i, count in enumerate(receipts.capacities)
                if receipts.masks[claim] & 1 << i
            )
        )
        return (
            min(queries, eligible),
            claim.role not in _STOP_ROLES | _LEASE_ROLES,
            queries * eligible,
        )

    ordered = tuple(sorted(claims, key=rank))
    frontier: list[Iterator[_Occupants]] = [iter(((),))]
    while frontier:
        state = next(frontier[-1], None)
        if state is None:
            frontier.pop()
        elif not next(budget, False):
            return None
        elif receipts is not None and not receipts.fits(state):
            continue
        elif len(frontier) > len(ordered):
            if accepts is None or accepts(patterns - Counter(slots for slots, _, _ in state)):
                return True
        else:
            claim = ordered[len(frontier) - 1]
            frontier.append(
                _place(
                    claim,
                    state,
                    patterns,
                    attempted,
                    1 if receipts is None else receipts.masks[claim],
                )
            )
    return False


def _named_slots_fit(cohorts: tuple[_SlotPattern, ...], slots: Counter[_SlotPattern]) -> bool:
    """Apply Hall's bound to anonymous disposition/incidence classes."""
    patterns = tuple(slots)
    return _receipt_slots_fit(
        Counter(_slot_mask(cohort, patterns) for cohort in cohorts),
        tuple(slots.values()),
    )


def _slot_mask(cohort: _SlotPattern, patterns: tuple[_SlotPattern, ...]) -> int:
    return sum(1 << i for i, pool in enumerate(patterns) if cohort <= pool)


def _receipt_slots_fit(demand: Counter[int], capacities: tuple[int, ...]) -> bool:
    if 0 in demand:
        return False
    # There are at most seven attempted receipt classes: pending, and each
    # evaluated disposition with or without a committed selection.
    for subset in range(1, 1 << len(capacities)):
        required = sum(count for options, count in demand.items() if options & subset == options)
        capacity = sum(count for i, count in enumerate(capacities) if subset & 1 << i)
        if required > capacity:
            return False
    return True


def _aggregate_fits(
    claims: tuple[_Claim, ...],
    patterns: Counter[_SlotPattern],
    cap: _Budget,
    probes: Iterator[bool],
    *,
    policy: Counter[_SlotPattern] | None,
) -> bool | None:
    named = _named_demand(claims)
    if named.local or named.exceeds(cap):
        return False
    cohorts = tuple(frozenset(query.claims) for query in named.queries)
    if not _named_slots_fit(cohorts, patterns):
        return False
    opaque = tuple(c for c in claims if c.finding.prefix is None)
    if not opaque:
        return True
    if policy is not None:
        classes = tuple(patterns)
        receipts = _ReceiptAllocation(
            {c: _slot_mask(frozenset({c}), classes) for c in opaque},
            tuple(_slot_mask(cohort, classes) for cohort in cohorts),
            tuple(patterns.values()),
        )
        return _opaque_fits(
            opaque,
            policy,
            cap.attempted - len(cohorts),
            cap.pending - named.stopping,
            probes,
            receipts=receipts,
        )

    def accepts(remaining: Counter[_SlotPattern]) -> bool:
        return _named_slots_fit(cohorts, remaining)

    return _opaque_fits(
        opaque,
        patterns,
        cap.attempted - len(cohorts),
        cap.pending - named.stopping,
        probes,
        accepts=accepts,
    )


def _restrict_patterns(
    patterns: Counter[_SlotPattern], claims: frozenset[_Claim]
) -> Counter[_SlotPattern]:
    slots: Counter[_SlotPattern] = Counter()
    for pattern, count in patterns.items():
        if options := pattern & claims:
            slots[options] += count
    return slots


def _aggregate_conflicts(
    claims: tuple[_Claim, ...],
    patterns: Counter[_SlotPattern],
    cap: _Budget,
    *,
    policy: Counter[_SlotPattern] | None,
) -> TerminalDisputes:
    pattern_slots = _restrict_patterns(patterns, frozenset(claims))
    if policy is not None:
        policy = _restrict_patterns(policy, frozenset(claims))
    by_label: dict[str, set[_Claim]] = {}
    for c in claims:
        if (label := c.finding.prefix) is not None:
            by_label.setdefault(label, set()).add(c)
    components: list[frozenset[_Claim]] = []
    for edge in chain(pattern_slots, policy or (), map(frozenset, by_label.values())):
        touching = tuple(part for part in components if not part.isdisjoint(edge))
        components = [part for part in components if part not in touching]
        components.append(edge.union(*touching))

    incompatible: set[Finding] = set()
    unverified: set[Finding] = set()
    for component in components:
        ordered = tuple(c for c in claims if c in component)
        slots = _restrict_patterns(pattern_slots, component)
        result = _aggregate_component(ordered, slots, cap, len(claims), policy=policy)
        incompatible.update(result.incompatible)
        unverified.update(result.unverified)
    return TerminalDisputes(frozenset(incompatible), frozenset(unverified - incompatible))


def _aggregate_component(
    claims: tuple[_Claim, ...],
    slots: Counter[_SlotPattern],
    cap: _Budget,
    total: int,
    *,
    policy: Counter[_SlotPattern] | None,
) -> TerminalDisputes:
    known, exposed = _aggregate_pressure(claims, slots, cap, policy=policy)
    if not exposed or all(c.finding in known for c in exposed):
        return TerminalDisputes(known)
    probes = repeat(True, _REGISTRATION_PROBES * len(claims) // total)
    subset_limit = _REGISTRATION_SUBSETS * len(claims) // total
    claims = tuple(c for c in claims if c in exposed)
    slots = _restrict_patterns(slots, exposed)
    if len(slots) == 1 and all(c.finding.prefix is not None for c in claims):
        capacity = sum(slots.values())
        return TerminalDisputes(
            known | _named_demand(claims).competitors(_Budget(capacity, capacity))
        )

    if policy is not None:
        policy = _restrict_patterns(policy, exposed)
    families = _aggregate_families(claims, slots, policy=policy)
    limits, excess = _family_limits(families, slots, cap, policy=policy)
    incompatible = set(known | excess)
    return _aggregate_search(
        families, limits, slots, cap, incompatible, subset_limit, probes, policy=policy
    )


def _aggregate_search(
    families: tuple[_Family, ...],
    limits: tuple[int, ...],
    slots: Counter[_SlotPattern],
    cap: _Budget,
    incompatible: set[Finding],
    subset_limit: int,
    probes: Iterator[bool],
    *,
    policy: Counter[_SlotPattern] | None,
) -> TerminalDisputes:
    def probe(counts: tuple[int, ...]) -> bool | None:
        return _aggregate_fits(
            _representatives(families, _whole_cohort(counts)), slots, cap, probes, policy=policy
        )

    def rank(i: int) -> tuple[bool, int]:
        return families[i].role != "stop", -limits[i]

    known = frozenset(
        i
        for i, family in enumerate(families)
        if all(c.finding in incompatible for c in family.members)
    )
    fits = _cached_probe(probe, repeat(True, subset_limit), {(0,) * len(limits): True})
    order = tuple(sorted(range(len(limits)), key=rank))
    proved, pending = _conflict_regions(limits, order, fits, subset_limit, known=known)
    incompatible.update(c.finding for i in proved for c in families[i].members)
    unresolved = frozenset(c.finding for i in pending for c in families[i].members)
    return TerminalDisputes(frozenset(incompatible), unresolved - incompatible)


def _minimal_core(
    maximum: tuple[int, ...],
    order: tuple[int, ...],
    fits: Callable[[tuple[int, ...]], bool | None],
) -> tuple[int, ...] | None:
    """Shrink a known-infeasible maximum, never reporting an unfinished core."""
    counts = list(maximum)
    for i in order:
        high = counts[i]
        if not high:
            continue
        counts[i] = 0
        result = fits(tuple(counts))
        if result is None:
            return None
        if not result:
            continue
        low = 1
        while low < high:
            counts[i] = mid = (low + high) // 2
            result = fits(tuple(counts))
            if result is None:
                return None
            if result:
                low = mid + 1
            else:
                high = mid
        counts[i] = low
    # Each unsuccessful deletion stays feasible when later counts shrink.
    return tuple(counts)


def _conflict_regions(
    limits: tuple[int, ...],
    order: tuple[int, ...],
    fits: Callable[[tuple[int, ...]], bool | None],
    regions: int,
    *,
    known: frozenset[int] = frozenset(),
) -> tuple[frozenset[int], frozenset[int]]:
    """Find participants in minimal conflicts of a downward-closed predicate."""
    proved = set(known)
    covered: list[tuple[int, ...]] = []

    def is_covered(maximum: tuple[int, ...]) -> bool:
        return any(all(a <= b for a, b in zip(maximum, done, strict=True)) for done in covered)

    # A close marker is visited only after all children. A split alone does
    # not cover its region. DFS depth and sibling count are bounded by the
    # total multiplicity (at most the finding limit).
    stack = [(limits, False)]
    for _ in range(regions):
        if not stack:
            break
        maximum, closing = stack.pop()
        if closing or all(i in proved for i, n in enumerate(maximum) if n):
            covered.append(maximum)
            continue
        if is_covered(maximum):
            continue
        result = fits(maximum)
        if result is True:
            covered.append(maximum)
            continue
        core = None if result is None else _minimal_core(maximum, order, fits)
        if core is None:
            stack.append((maximum, False))
            break
        proved.update(i for i, n in enumerate(core) if n)
        stack.append((maximum, True))
        # Any other minimal core omits at least one member of this core.
        # Restore all other coordinates of the original maximum.
        stack.extend(
            ((*maximum[:i], n - 1, *maximum[i + 1 :]), False) for i, n in enumerate(core) if n
        )
    # Splits reduce only proved coordinates. All pending maxima therefore
    # agree on the unproved coordinates; one genuinely open region suffices.
    pending = next(
        (maximum for maximum, closing in stack if not closing and not is_covered(maximum)), ()
    )
    return frozenset(proved), frozenset(i for i, n in enumerate(pending) if n and i not in proved)


type _Domain = tuple[QueryRole, int]


def _alternative_domains(domains: frozenset[_Domain], full: int) -> frozenset[int]:
    """Find masks attainable by locally compatible choices on one query."""
    choices: set[tuple[int, frozenset[QueryRole]]] = {(full, frozenset())}
    for role, mask in domains:
        exclusive = role in _STOP_ROLES | _LEASE_ROLES
        choices |= {
            (common & mask, placed | {role} if exclusive else placed)
            for common, placed in choices
            if common & mask and all(_compatible(role, prior) for prior in placed)
        }
    return frozenset(mask for mask, _ in choices)


def _aggregate_pressure(
    claims: tuple[_Claim, ...],
    slots: Counter[_SlotPattern],
    cap: _Budget,
    *,
    policy: Counter[_SlotPattern] | None,
) -> tuple[frozenset[Finding], frozenset[_Claim]]:
    """Remove only claims that cannot create a new joint contradiction."""
    patterns = tuple(slots)
    masks = {c: sum(1 << i for i, options in enumerate(patterns) if c in options) for c in claims}
    capacity = tuple(
        sum(slots[options] for i, options in enumerate(patterns) if pool & 1 << i)
        for pool in range(1 << len(patterns))
    )
    # Equal receipt domains alone do not make stops interchangeable when
    # the policy restricts their possible contributors.
    known = set(_stop_pool_conflicts(claims, masks, capacity, cap) if policy is None else ())
    # For a subset without local conflicts, add certified claims back in
    # reverse removal order. Each addition has a witness.
    while claims:
        local, certified = _independent_claims(claims, slots, masks, capacity, cap, policy=policy)
        known.update(local)
        if not certified:
            break
        claims = tuple(c for c in claims if c not in certified)
    return frozenset(known), frozenset(claims)


def _stop_pool_conflicts(
    claims: tuple[_Claim, ...],
    masks: Mapping[_Claim, int],
    capacity: tuple[int, ...],
    cap: _Budget,
) -> Iterator[Finding]:
    # Each interrupted query supplies just one stop, regardless of its
    # earlier cells. Within an identical domain, any excess distinct
    # contributors form a conflict; alternatives on one name count once.
    pools: dict[int, list[_Claim]] = {}
    for claim in claims:
        if claim.role in _STOP_ROLES:
            pools.setdefault(masks[claim], []).append(claim)
    for domain, stops in pools.items():
        named = {c.finding.prefix for c in stops if c.finding.prefix is not None}
        opaque = sum(c.finding.prefix is None for c in stops)
        if len(named) + opaque > min(capacity[domain], cap.pending):
            yield from (c.finding for c in stops)


type _QueryMasks = tuple[int, int]


def _query_masks(query: _NamedQuery, masks: Mapping[_Claim, int]) -> _QueryMasks:
    ordinary, pending = 0, 0
    for c in query.claims:
        if c.role in _STOP_ROLES:
            pending |= masks[c]
        else:
            ordinary |= masks[c]
    return ordinary, pending


def _competing_occupancy(
    pool: int,
    named: Counter[_QueryMasks],
    opaque: Counter[_Domain],
    cap: _Budget,
) -> int:
    ordinary = sum(count for (normal, _), count in named.items() if normal & pool)
    pending = sum(
        count for (normal, stop), count in named.items() if stop & pool and not (normal & pool)
    )
    for (role, mask), count in opaque.items():
        if mask & pool:
            if role in _STOP_ROLES:
                pending += count
            else:
                ordinary += count
    return _bounded_occupancy(ordinary, pending, cap)


def _bounded_occupancy(ordinary: int, pending: int, cap: _Budget) -> int:
    return min(cap.attempted, ordinary + min(cap.pending, pending))


def _blocking_roles(
    occupancy: Counter[_Domain], target: _Domain | None, *, fresh: bool
) -> Counter[_Domain]:
    if target is None:
        return occupancy
    if fresh:
        return occupancy - Counter({target: 1})
    # Ordinary stops can share earlier opaque cells. Incompatible roles
    # still block a slot; do not count the claimant being tested.
    return Counter(
        {pair: count for pair, count in occupancy.items() if not _compatible(target[0], pair[0])}
    ) - Counter({target: 1})


def _independent_claims(
    claims: tuple[_Claim, ...],
    slots: Counter[_SlotPattern],
    masks: Mapping[_Claim, int],
    capacity: tuple[int, ...],
    cap: _Budget,
    *,
    policy: Counter[_SlotPattern] | None,
) -> tuple[frozenset[Finding], frozenset[_Claim]]:
    named = _named_demand(claims)
    profiles = tuple(_query_masks(query, masks) for query in named.queries)
    demand = Counter(profiles)
    opaque = _claim_families(
        tuple(c for c in claims if c.finding.prefix is None), slots, policy=policy
    )
    # Same-domain auxiliaries can be co-located on a slot already witnessing
    # one of them. Exclusive outcomes retain their full multiplicity.
    occupancy: Counter[_Domain] = Counter()
    for family in opaque:
        occupancy[family.role, masks[family.members[0]]] += family.multiplicity
    bounds: dict[tuple[int, _QueryMasks | None, _Domain | None], int] = {}

    def occupancy_in(pool: int, own: _QueryMasks | None, target: _Domain | None) -> int:
        key = pool, own, target
        if key not in bounds:
            other_names = demand if own is None else demand - Counter({own: 1})
            blockers = _blocking_roles(occupancy, target, fresh=policy is not None)
            bounds[key] = _competing_occupancy(pool, other_names, blockers, cap)
        return bounds[key]

    def has_slack(eligible: int, own: _QueryMasks | None, target: _Domain | None) -> bool:
        # With additive class capacity, a cut leaves a free witness exactly
        # when some nonempty subpool has strictly less competing occupancy.
        pool = eligible
        while pool:
            if occupancy_in(pool, own, target) < capacity[pool]:
                return True
            pool = (pool - 1) & eligible
        return False

    certified = (
        {
            c
            for f in opaque
            if has_slack(masks[f.members[0]], None, (f.role, masks[f.members[0]]))
            for c in f.members
        }
        if policy is None
        else _joint_extensions(opaque, masks, policy, cap, has_slack)
    )
    named_certified, local = _named_extensions(
        named.queries, profiles, masks, len(capacity) - 1, has_slack
    )
    return named.local | local, frozenset(certified | named_certified)


type _ReceiptSlack = Callable[[int, _QueryMasks | None, _Domain | None], bool]


def _named_extensions(
    queries: tuple[_NamedQuery, ...],
    profiles: tuple[_QueryMasks, ...],
    masks: Mapping[_Claim, int],
    full: int,
    receipt_slack: _ReceiptSlack,
) -> tuple[set[_Claim], frozenset[Finding]]:
    certified: set[_Claim] = set()
    local: set[Finding] = set()
    for query, profile in zip(queries, profiles, strict=True):
        for claim in query.claims:
            local_conflict, required = _claim_alternatives(claim, query, masks, full)
            if local_conflict:
                local.add(claim.finding)
            if all(receipt_slack(domain, profile, None) for domain in required):
                certified.add(claim)
    return certified, frozenset(local)


def _joint_extensions(
    families: tuple[_Family, ...],
    masks: Mapping[_Claim, int],
    policy: Counter[_SlotPattern],
    cap: _Budget,
    receipt_slack: _ReceiptSlack,
) -> set[_Claim]:
    """Certify only fresh query/receipt pairs; separate reuse is not a witness."""
    counts = Counter({family.members[0]: family.multiplicity for family in families})
    certified: set[_Claim] = set()
    for family in families:
        claim = family.members[0]
        shared = family.multiplicity == 1 < len(family.members)
        target = None if shared else (family.role, masks[claim])
        if not receipt_slack(masks[claim], None, target):
            continue
        others = counts if shared else counts - Counter({claim: 1})
        eligible = {pool: count for pool, count in policy.items() if claim in pool}
        pools = frozenset().union(*eligible)
        pending = sum(others[c] for c in pools if c.role in _STOP_ROLES)
        ordinary = sum(others[c] for c in pools if c.role not in _STOP_ROLES)
        if _bounded_occupancy(ordinary, pending, cap) < sum(eligible.values()):
            certified.update(family.members)
    return certified


def _claim_alternatives(
    claim: _Claim, query: _NamedQuery, masks: Mapping[_Claim, int], full: int
) -> tuple[bool, frozenset[int]]:
    own = masks[claim]
    other = frozenset(
        (c.role, masks[c]) for c in query.claims if c != claim and _compatible(c.role, claim.role)
    )
    choices = _alternative_domains(other, full)
    # If the domain narrows, the whole named cohort must be able to move.
    narrower = frozenset(after for before in choices if (after := before & own) and after != before)
    return any(not before & own for before in choices), narrower | {own}


def _opaque_residual(
    cohort: tuple[_Claim, ...],
    patterns: Counter[_SlotPattern],
    cap: _Budget,
    probes: Iterator[bool],
) -> _Budget | None:
    """Find the minimum attempts for a cohort; its number of stops is fixed."""
    stops = sum(c.role in _STOP_ROLES for c in cohort)
    low, high = max(1, stops), min(len(cohort), cap.attempted, sum(patterns.values()))
    if low > high or stops > cap.pending:
        return _IMPOSSIBLE_BUDGET
    roles = Counter(c.role for c in cohort)
    attempted = _uniform_attempts(roles, stops, roles["lease-stop"])
    if len(patterns) == 1 or _common_slots(cohort, patterns) >= attempted:
        return (
            _Budget(cap.attempted - attempted, cap.pending - stops)
            if attempted <= high
            else _IMPOSSIBLE_BUDGET
        )
    fits = _opaque_fits(cohort, patterns, high, cap.pending, probes)
    if fits is not True:
        return None if fits is None else _IMPOSSIBLE_BUDGET
    while low < high:
        mid = (low + high) // 2
        fits = _opaque_fits(cohort, patterns, mid, cap.pending, probes)
        if fits is None:
            return None
        if fits:
            high = mid
        else:
            low = mid + 1
    return _Budget(cap.attempted - low, cap.pending - stops)


def _receiptless_residual(
    cohort: tuple[_Claim, ...],
    patterns: Counter[_SlotPattern],
    cap: _Budget,
    probes: Iterator[bool],
) -> _Budget | None:
    # Ordinary opaque stops can follow any earlier result. Place constrained
    # results (including lease interruptions) first, then put the remaining
    # stops on distinct hidden queries. Attempts cost max(occupied, stops).
    fixed = tuple(c for c in cohort if c.role != "stop")
    stops = sum(c.role in _STOP_ROLES for c in cohort)
    if stops > min(cap.pending, cap.attempted, sum(patterns.values())):
        return _IMPOSSIBLE_BUDGET
    remaining = _opaque_residual(fixed, patterns, cap, probes) if fixed else cap
    if remaining is None or remaining == _IMPOSSIBLE_BUDGET:
        return remaining
    return _Budget(min(remaining.attempted, cap.attempted - stops), cap.pending - stops)


def _uniform_attempts(roles: Counter[QueryRole], stops: int, lease_stops: int) -> int:
    # Ordinary stops can share earlier outcomes. Lease unavailability uses
    # one slot in both dimensions, and IRR and missing-reference can share.
    leases = lease_stops + roles["denial"] + max(roles["irr"], roles["missing"])
    return max(leases, stops, int(bool(roles)))


def _common_slots(claims: tuple[_Claim, ...], slots: Counter[_SlotPattern]) -> int:
    required = frozenset(claims)
    return sum(count for options, count in slots.items() if required <= options)


@dataclass(frozen=True, slots=True)
class _Family:
    role: QueryRole
    members: tuple[_Claim, ...]

    @property
    def multiplicity(self) -> int:
        # Auxiliary claims with the same eligibility can share a witness.
        exclusive = (
            self.members[0].finding.prefix is not None or self.role in _STOP_ROLES | _LEASE_ROLES
        )
        return len(self.members) if exclusive else 1


def _claim_families(
    opaque: tuple[_Claim, ...],
    patterns: Counter[_SlotPattern],
    *,
    policy: Counter[_SlotPattern] | None = None,
) -> tuple[_Family, ...]:
    groups: dict[tuple[QueryRole, tuple[int, ...]], list[_Claim]] = {}
    classes = tuple(patterns) + (tuple(policy) if policy is not None else ())
    for claim in opaque:
        role: QueryRole = claim.role if claim.role in _STOP_ROLES | _LEASE_ROLES else "cell"
        eligible = tuple(i for i, pool in enumerate(classes) if claim in pool)
        groups.setdefault((role, eligible), []).append(claim)
    return tuple(_Family(role, tuple(members)) for (role, _), members in groups.items())


def _aggregate_families(
    claims: tuple[_Claim, ...],
    patterns: Counter[_SlotPattern],
    *,
    policy: Counter[_SlotPattern] | None,
) -> tuple[_Family, ...]:
    named = Counter(c.finding.prefix for c in claims)
    # Only single-claim names are interchangeable. Multi-claim names still
    # need a common contributor, even when one claim has identical eligibility.
    return (
        *_claim_families(
            tuple(c for c in claims if c.finding.prefix is None), patterns, policy=policy
        ),
        *_claim_families(
            tuple(
                c for c in claims if c.finding.prefix is not None and named[c.finding.prefix] == 1
            ),
            patterns,
        ),
        *(
            _Family(c.role, (c,))
            for c in claims
            if c.finding.prefix is not None and named[c.finding.prefix] > 1
        ),
    )


def _family_limits(
    families: tuple[_Family, ...],
    patterns: Counter[_SlotPattern],
    cap: _Budget,
    *,
    policy: Counter[_SlotPattern] | None = None,
) -> tuple[tuple[int, ...], frozenset[Finding]]:
    limits = tuple(
        min(
            family.multiplicity,
            cap.pending if family.role in _STOP_ROLES else cap.attempted,
            sum(count for slots, count in patterns.items() if family.members[0] in slots),
            cap.attempted
            if policy is None or family.members[0].finding.prefix is not None
            else sum(count for slots, count in policy.items() if family.members[0] in slots),
        )
        for family in families
    )
    # One additional interchangeable claimant establishes a conflict for the
    # whole family; no unrelated claim belongs to a superset of that conflict.
    incompatible = frozenset(
        c.finding
        for f, limit in zip(families, limits, strict=True)
        if f.multiplicity > limit
        for c in f.members
    )
    return limits, incompatible


def _parents(cohort: tuple[int, ...]) -> Iterator[tuple[int, tuple[int, ...]]]:
    for j, i in enumerate(cohort):
        if not j or cohort[j - 1] != i:
            yield i, cohort[:j] + cohort[j + 1 :]


def _whole_cohort(limits: tuple[int, ...]) -> tuple[int, ...]:
    return tuple(i for i, limit in enumerate(limits) for _ in range(limit))


def _cached_probe[T](
    probe: Callable[[tuple[int, ...]], T | None],
    budget: Iterator[bool],
    cache: dict[tuple[int, ...], T],
) -> Callable[[tuple[int, ...]], T | None]:
    def assess(cohort: tuple[int, ...]) -> T | None:
        if cohort not in cache:
            if not next(budget, False) or (result := probe(cohort)) is None:
                return None
            cache[cohort] = result
        return cache[cohort]

    return assess


def _cohorts(
    limits: tuple[int, ...], feasible: Callable[[tuple[int, ...]], bool]
) -> Iterator[tuple[int, ...]]:
    """Visit each count vector once, extending only feasible subsets."""
    level: list[tuple[int, ...]] = [(i,) for i, limit in enumerate(limits) if limit]
    while level:
        following: list[tuple[int, ...]] = []
        for cohort in level:
            if not all(feasible(parent) for _, parent in _parents(cohort)):
                continue
            yield cohort
            if feasible(cohort):
                following.extend(
                    (*cohort, i)
                    for i in range(cohort[-1], len(limits))
                    if cohort.count(i) < limits[i]
                )
        level = following


def _representatives(families: tuple[_Family, ...], cohort: tuple[int, ...]) -> tuple[_Claim, ...]:
    return tuple(c for i, count in Counter(cohort).items() for c in families[i].members[:count])


def _cohort_conflicts(
    named: _NamedDemand,
    families: tuple[_Family, ...],
    cohort: tuple[int, ...],
    cache: Mapping[tuple[int, ...], _Budget],
) -> Iterator[Finding]:
    after = cache[cohort]
    if after != _IMPOSSIBLE_BUDGET:
        yield from named.competitors(after)
    for i, parent in _parents(cohort):
        before = cache[parent]
        if before != _IMPOSSIBLE_BUDGET and (
            after == _IMPOSSIBLE_BUDGET or named.narrows(before, after)
        ):
            yield from (c.finding for c in families[i].members)


def _coupled_conflicts(
    named: _NamedDemand,
    opaque: tuple[_Claim, ...],
    families: tuple[_Family, ...],
    patterns: Counter[_SlotPattern],
    cap: _Budget,
    reserve: _Budget,
    *,
    projected: bool,
) -> TerminalDisputes:
    probes = repeat(True, _REGISTRATION_PROBES)
    subsets = repeat(True, _REGISTRATION_SUBSETS)
    cache: dict[tuple[int, ...], _Budget] = {(): cap}
    limits, excess = _family_limits(families, patterns, cap)
    incompatible = set(named.local | named.competitors(cap) | excess)
    placement = _opaque_residual if projected else _receiptless_residual

    def probe(indices: tuple[int, ...]) -> _Budget | None:
        return placement(_representatives(families, indices), patterns, cap, probes)

    residual = _cached_probe(probe, subsets, cache)

    def unresolved() -> TerminalDisputes:
        # Use the largest possible pressure along each axis separately.
        # A pending-only constraint cannot disqualify an earlier cell result.
        at_risk = (
            named.competitors(_Budget(reserve.attempted, cap.pending), stops=False)
            | named.competitors(_Budget(cap.attempted, reserve.pending), attempts=False)
            | frozenset(c.finding for c in opaque)
        )
        return TerminalDisputes(frozenset(incompatible), at_risk - incompatible)

    whole = residual(_whole_cohort(limits))
    if whole is None:
        return unresolved()
    if whole != _IMPOSSIBLE_BUDGET and not named.exceeds(whole):
        return TerminalDisputes(frozenset(incompatible))

    def feasible(cohort: tuple[int, ...]) -> bool:
        return cache.get(cohort, _IMPOSSIBLE_BUDGET) != _IMPOSSIBLE_BUDGET

    for cohort in _cohorts(limits, feasible):
        if residual(cohort) is None:
            return unresolved()
        incompatible.update(_cohort_conflicts(named, families, cohort, cache))
    return TerminalDisputes(frozenset(incompatible))


def _opaque_envelope(
    families: tuple[_Family, ...],
    slots: Counter[_SlotPattern],
    cap: _Budget,
    *,
    projected: bool,
) -> _Budget:
    roles: Counter[QueryRole] = Counter()
    for family in families:
        roles[family.role] += family.multiplicity
    stopping_slots = sum(
        count for options, count in slots.items() if any(c.role in _STOP_ROLES for c in options)
    )
    stops = min(cap.pending, cap.attempted, stopping_slots, roles["stop"] + roles["lease-stop"])
    lease_stops = min(stops, roles["lease-stop"])
    fixed_stops = stops if projected else lease_stops
    uniform = _uniform_attempts(roles, fixed_stops, lease_stops)
    representatives = tuple(
        family.members[0] for family in families if projected or family.role != "stop"
    )
    demand = (
        uniform
        if _common_slots(representatives, slots) >= uniform
        else fixed_stops + sum(count for role, count in roles.items() if role not in _STOP_ROLES)
    )
    maximum = min(cap.attempted, max(stops, demand), sum(slots.values()))
    return _Budget(maximum, stops)


def _joint_conflicts(
    named: _NamedDemand,
    opaque: tuple[_Claim, ...],
    patterns: Counter[_SlotPattern],
    cap: _Budget,
    *,
    projected: bool,
) -> TerminalDisputes:
    named_conflicts = named.local | named.competitors(cap)
    opaque = _opaque_competitors(named, opaque, patterns, cap, projected=projected)
    if not opaque:
        return TerminalDisputes(named_conflicts)
    # Remove individually excluded claims from the pattern bound as well.
    slots = _restrict_patterns(patterns, frozenset(opaque))
    families = _claim_families(opaque, slots)
    pressure = _opaque_envelope(families, slots, cap, projected=projected)
    reserve = _Budget(cap.attempted - pressure.attempted, cap.pending - pressure.pending)
    # Valid projected receipts, or non-binding aggregate bounds, let us
    # check opaque assignments without spending the named component's budget.
    competing = named if not projected and named.exceeds(reserve) else _named_demand(())
    result = _coupled_conflicts(
        competing, opaque, families, slots, cap, reserve, projected=projected
    )
    return TerminalDisputes(result.incompatible | named_conflicts, result.unverified)


def _opaque_competitors(
    named: _NamedDemand,
    claims: tuple[_Claim, ...],
    slots: Counter[_SlotPattern],
    cap: _Budget,
    *,
    projected: bool,
) -> tuple[_Claim, ...]:
    while claims:
        families = _claim_families(claims, slots)
        counts = Counter({f.members[0]: f.multiplicity for f in families})
        certified: set[_Claim] = set()
        for family in families:
            target = family.members[0]
            # Leave the representative in the bound if other auxiliaries
            # of the same family could still need a query.
            others = (
                counts
                if family.multiplicity == 1 < len(family.members)
                else counts - Counter({target: 1})
            )
            if _opaque_has_slack(target, others, slots, cap, named=None if projected else named):
                certified.update(family.members)
        if not certified:
            break
        claims = tuple(c for c in claims if c not in certified)
    return claims


def _stop_headroom(
    others: Counter[_Claim],
    slots: Counter[_SlotPattern],
    named: _NamedDemand,
    cap: _Budget,
) -> bool:
    stops = sum(count for c, count in others.items() if c.role in _STOP_ROLES)
    return stops < min(
        cap.pending - named.stopping, cap.attempted - len(named.queries), sum(slots.values())
    )


def _opaque_has_slack(
    target: _Claim,
    others: Counter[_Claim],
    slots: Counter[_SlotPattern],
    cap: _Budget,
    *,
    named: _NamedDemand | None,
) -> bool:
    if named is not None:
        if target.role in _STOP_ROLES:
            if not _stop_headroom(others, slots, named, cap):
                return False
            if target.role == "stop":
                return True
        others = Counter({c: count for c, count in others.items() if c.role != "stop"})

    eligible = {pool: count for pool, count in slots.items() if target in pool}
    blockers = Counter(
        {c: count for c, count in others.items() if not _compatible(target.role, c.role)}
    )

    def occupied(pool: _SlotPattern) -> int:
        stops = sum(blockers[c] for c in pool if c.role in _STOP_ROLES)
        ordinary = sum(blockers[c] for c in pool if c.role not in _STOP_ROLES)
        return _bounded_occupancy(ordinary, stops, cap)

    def has_slack(pools: Mapping[_SlotPattern, int]) -> bool:
        blocked = occupied(frozenset().union(*pools))
        if blocked >= sum(pools.values()):
            return False
        if named is None:
            return True
        # If this pool has a compatible occupant, reuse its attempt. If
        # not, it can only contain blockers. Bound all fixed occupancy in
        # that case, including queries outside the candidate's domain.
        outside = sum(
            min(count, sum(others[c] for c in pool))
            for pool, count in slots.items()
            if pool not in pools
        )
        return len(named.queries) + outside + blocked < cap.attempted

    # Test the whole domain and individual classes only; a saturated bound
    # still requires the bounded solver.
    return has_slack(eligible) or any(has_slack({pool: count}) for pool, count in eligible.items())


def disputed_authority_operations(
    findings: tuple[Finding, ...],
    work: Work,
    queries: AuthorityQueries | None,
    can_cover: Callable[[Span], bool],
    *,
    aggregate: tuple[AuthoritySlot, ...] | None,
) -> TerminalDisputes:
    """Jointly qualify registration claims without assigning private identities."""
    authority = sorted({f for f in findings if f.stage == "authority"}, key=_finding_key)
    claims = tuple(
        c
        for f in authority
        if (c := _registration_claim(f, attempted=bool(work.attempted))) is not None
    )
    patterns = _slot_patterns(claims, queries, work, can_cover)
    eligible_opaque = frozenset().union(*patterns)
    anonymous = (
        Counter(
            options
            for slot in aggregate
            if (options := frozenset(c for c in claims if slot.admits(c)))
        )
        if aggregate is not None
        else None
    )
    aggregate_eligible = frozenset().union(*anonymous) if anonymous is not None else None
    impossible = frozenset(
        c.finding
        for c in claims
        if (
            not work.attempted
            or (c.role in _STOP_ROLES and work.attempted == work.evaluated)
            or _scope_disproves(c, queries, eligible_opaque)
            or (aggregate_eligible is not None and c not in aggregate_eligible)
        )
    )
    viable = tuple(c for c in claims if c.finding not in impossible)
    if not work.attempted:
        stage_stops = tuple(f for f in findings if f not in impossible)
        return TerminalDisputes(impossible | disputed_single_stops(stage_stops, "authority"))
    cap = _Budget(work.attempted, work.attempted - work.evaluated)
    if anonymous is not None:
        incidence = _aggregate_conflicts(
            viable, anonymous, cap, policy=patterns if queries is not None else None
        )
        return TerminalDisputes(
            impossible | incidence.incompatible, incidence.unverified - impossible
        )
    named = _named_demand(viable)
    opaque = tuple(c for c in viable if c.finding.prefix is None)
    projected = queries is not None and queries.projected
    # A coherent named cohort using every pending slot independently rules
    # out opaque stops. Do not reserve slots for incompatible names.
    if (
        not projected
        and not named.local
        and not named.exceeds(cap)
        and named.stopping == cap.pending
    ):
        impossible |= frozenset(c.finding for c in opaque if c.role in _STOP_ROLES)
        opaque = tuple(c for c in opaque if c.finding not in impossible)
    joint = _joint_conflicts(named, opaque, patterns, cap, projected=projected)
    incompatible = impossible | joint.incompatible
    return TerminalDisputes(incompatible, joint.unverified - incompatible)


def _finding_key(f: Finding) -> tuple[str, str, str]:
    return f.prefix or "", f.code, f.severity


def _scope_disproves(
    claim: _Claim, queries: AuthorityQueries | None, eligible_opaque: frozenset[_Claim]
) -> bool:
    if claim.finding.prefix is None:
        return claim not in eligible_opaque
    if queries is None:
        return False
    query = queries.named.get(claim.finding.prefix)
    return query is None or not query.admits(claim)


def disputed_observation_claims(
    findings: tuple[Finding, ...],
    observations: int | None,
    routes: RouteEvidence,
    *,
    accounted_routes: bool,
) -> tuple[frozenset[Finding], Callable[[Span], bool]]:
    """Compare covering-lease evidence with the audit's shared RPKI cache."""
    leases = frozenset(
        f for f in findings if f.stage == "authority" and f.code in LEASE_DENIALS | LEASE_SUPPORT
    )
    if not observations:
        denies = LEASE_DENIALS if observations is None else {"lease-no-irr"}
        return frozenset(f for f in leases if f.code in denies), unconstrained_cover
    not_found = frozenset(
        f.prefix
        for f in findings
        if f.stage == "rpki" and f.code == "rpki-not-found" and f not in routes.disputed
    )
    complete_detail = accounted_routes and not any(
        f.stage == "rpki" and f.code in {FINDING_LIMIT, SIZE_LIMIT} for f in findings
    )
    evaluated = routes.evaluated or frozenset()
    invalid = {
        f.prefix
        for f in findings
        if f.stage == "rpki"
        and f.prefix is not None
        and f.prefix in evaluated
        and f.code in {"rpki-invalid-asn", "rpki-invalid-length"}
        and f not in routes.disputed
    }
    disproved = _exact_route_conflicts(
        (routes.observed or frozenset()) | evaluated, invalid, leases
    )
    observed = (
        None
        if routes.observed is None
        else tuple(Span.of(network(p)) for p in routes.observed - invalid)
    )
    possible = (
        None
        if None in not_found or not complete_detail
        else tuple(Span.of(network(p)) for p in not_found if p is not None)
    )

    # When the complete observed set is known, interruptions and lost
    # diagnostics cannot supply a missing covering identity. Otherwise only
    # complete, bound evaluations with intact detail limit NotFound.
    def can_cover(query: Span) -> bool:
        return all(
            source is None or any(span.covers(query) for span in source)
            for source in (observed, possible)
        )

    return disproved | frozenset(
        f
        for f in leases
        if f.code == "lease-no-irr"
        and (
            observed == ()
            or possible == ()
            or (f.prefix is not None and not can_cover(Span.of(network(f.prefix))))
        )
    ), can_cover


def unconstrained_cover(_query: Span) -> bool:
    """Do not apply audit route identity constraints to publication."""
    return True


def _exact_route_conflicts(
    observed: frozenset[str],
    invalid: set[str],
    leases: frozenset[Finding],
) -> frozenset[Finding]:
    # An exact route necessarily fits any covering lease. For a supernet,
    # the private lease boundary is unknown, so do not infer cached eligibility.
    return frozenset(
        f
        for f in leases
        if (f.prefix in observed and f.code == "lease-no-route")
        or (f.prefix in invalid and f.code in {"lease-no-irr", "lease-supported-by-apnic-irr"})
    )
