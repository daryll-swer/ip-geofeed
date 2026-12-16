"""Bounded allocation of eligible registration claims to public evidence."""

from collections import Counter
from collections.abc import Callable, Iterator, Mapping
from dataclasses import dataclass, replace
from itertools import chain, combinations, repeat
from typing import Literal

from ip_geofeed.domain.execution import Disposition, Work
from ip_geofeed.domain.findings import Finding
from ip_geofeed.evidence.terminal_findings import TerminalDisputes

type QueryRole = Literal["stop", "lease-stop", "denial", "missing", "irr", "cell", "selection"]
type PartitionRole = Literal["any", "managed", "delegated", "conflict"]
STOP_ROLES: frozenset[QueryRole] = frozenset({"stop", "lease-stop"})
_LEASE_ROLES: frozenset[QueryRole] = frozenset({"lease-stop", "denial", "missing", "irr"})
_REGISTRATION_SUBSETS = 256
_REGISTRATION_PROBES = 4096


@dataclass(frozen=True, slots=True)
class RegistrationClaim:
    """A classified claim consumed by the bounded query allocator."""

    finding: Finding
    role: QueryRole
    partition: PartitionRole
    states: frozenset[Disposition]


def _compatible(left: QueryRole, right: QueryRole) -> bool:
    if left in STOP_ROLES and right in STOP_ROLES:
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
    claims: tuple[RegistrationClaim, ...]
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
                result.update(c.finding for c in query.claims if c.role in STOP_ROLES)
        return frozenset(result)


def _named_demand(claims: tuple[RegistrationClaim, ...]) -> _NamedDemand:
    named: dict[str, list[RegistrationClaim]] = {}
    for claim in claims:
        if (label := claim.finding.prefix) is not None:
            named.setdefault(label, []).append(claim)
    queries = tuple(
        _NamedQuery(
            tuple(rows),
            any(c.role not in STOP_ROLES for c in rows),
            any(c.role in STOP_ROLES for c in rows),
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


type SlotPattern = frozenset[RegistrationClaim]
type _Occupant = tuple[SlotPattern, frozenset[QueryRole], int]
type _Occupants = tuple[_Occupant, ...]


@dataclass(frozen=True, slots=True)
class _ReceiptAllocation:
    masks: Mapping[RegistrationClaim, int]
    named: tuple[int, ...]
    capacities: tuple[int, ...]

    def fits(self, occupants: _Occupants) -> bool:
        return _receipt_slots_fit(
            Counter((*self.named, *(mask for _, _, mask in occupants))), self.capacities
        )


def _place(
    claim: RegistrationClaim,
    state: _Occupants,
    patterns: Counter[SlotPattern],
    attempted: int,
    receipts: int,
) -> Iterator[_Occupants]:
    auxiliary = claim.role not in STOP_ROLES | _LEASE_ROLES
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
    claims: tuple[RegistrationClaim, ...],
    patterns: Counter[SlotPattern],
    attempted: int,
    pending: int,
    budget: Iterator[bool],
    *,
    accepts: Callable[[Counter[SlotPattern]], bool] | None = None,
    receipts: _ReceiptAllocation | None = None,
) -> bool | None:
    if sum(c.role in STOP_ROLES for c in claims) > pending or attempted < 0:
        return False

    def rank(claim: RegistrationClaim) -> tuple[int, bool, int]:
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
            claim.role not in STOP_ROLES | _LEASE_ROLES,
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


def _named_slots_fit(cohorts: tuple[SlotPattern, ...], slots: Counter[SlotPattern]) -> bool:
    """Apply Hall's bound to anonymous disposition/incidence classes."""
    patterns = tuple(slots)
    return _receipt_slots_fit(
        Counter(_slot_mask(cohort, patterns) for cohort in cohorts),
        tuple(slots.values()),
    )


def _slot_mask(cohort: SlotPattern, patterns: tuple[SlotPattern, ...]) -> int:
    return sum(1 << i for i, pool in enumerate(patterns) if cohort <= pool)


def _receipt_slots_fit(demand: Counter[int], capacities: tuple[int, ...]) -> bool:
    if 0 in demand:
        return False
    # At most nine eligibility classes: pending, two failure patterns,
    # and three patterns each for complete and warning (none, delegated
    # only, managed). The subset bound never grows with the prefix count.
    for subset in range(1, 1 << len(capacities)):
        required = sum(count for options, count in demand.items() if options & subset == options)
        capacity = sum(count for i, count in enumerate(capacities) if subset & 1 << i)
        if required > capacity:
            return False
    return True


def _aggregate_fits(
    claims: tuple[RegistrationClaim, ...],
    patterns: Counter[SlotPattern],
    cap: _Budget,
    probes: Iterator[bool],
    *,
    policy: Counter[SlotPattern] | None,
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

    def accepts(remaining: Counter[SlotPattern]) -> bool:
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
    patterns: Counter[SlotPattern], claims: frozenset[RegistrationClaim]
) -> Counter[SlotPattern]:
    slots: Counter[SlotPattern] = Counter()
    for pattern, count in patterns.items():
        if options := pattern & claims:
            slots[options] += count
    return slots


def _aggregate_conflicts(
    claims: tuple[RegistrationClaim, ...],
    patterns: Counter[SlotPattern],
    cap: _Budget,
    *,
    policy: Counter[SlotPattern] | None,
) -> TerminalDisputes:
    pattern_slots = _restrict_patterns(patterns, frozenset(claims))
    if policy is not None:
        policy = _restrict_patterns(policy, frozenset(claims))
    by_label: dict[str, set[RegistrationClaim]] = {}
    for c in claims:
        if (label := c.finding.prefix) is not None:
            by_label.setdefault(label, set()).add(c)
    components: list[frozenset[RegistrationClaim]] = []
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
    claims: tuple[RegistrationClaim, ...],
    slots: Counter[SlotPattern],
    cap: _Budget,
    total: int,
    *,
    policy: Counter[SlotPattern] | None,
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
    slots: Counter[SlotPattern],
    cap: _Budget,
    incompatible: set[Finding],
    subset_limit: int,
    probes: Iterator[bool],
    *,
    policy: Counter[SlotPattern] | None,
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
        exclusive = role in STOP_ROLES | _LEASE_ROLES
        choices |= {
            (common & mask, placed | {role} if exclusive else placed)
            for common, placed in choices
            if common & mask and all(_compatible(role, prior) for prior in placed)
        }
    return frozenset(mask for mask, _ in choices)


def _aggregate_pressure(
    claims: tuple[RegistrationClaim, ...],
    slots: Counter[SlotPattern],
    cap: _Budget,
    *,
    policy: Counter[SlotPattern] | None,
) -> tuple[frozenset[Finding], frozenset[RegistrationClaim]]:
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
    claims: tuple[RegistrationClaim, ...],
    masks: Mapping[RegistrationClaim, int],
    capacity: tuple[int, ...],
    cap: _Budget,
) -> Iterator[Finding]:
    # Each interrupted query supplies just one stop, regardless of its
    # earlier cells. Within an identical domain, any excess distinct
    # contributors form a conflict; alternatives on one name count once.
    pools: dict[int, list[RegistrationClaim]] = {}
    for claim in claims:
        if claim.role in STOP_ROLES:
            pools.setdefault(masks[claim], []).append(claim)
    for domain, stops in pools.items():
        named = {c.finding.prefix for c in stops if c.finding.prefix is not None}
        opaque = sum(c.finding.prefix is None for c in stops)
        if len(named) + opaque > min(capacity[domain], cap.pending):
            yield from (c.finding for c in stops)


type _QueryMasks = tuple[int, int]


def _query_masks(query: _NamedQuery, masks: Mapping[RegistrationClaim, int]) -> _QueryMasks:
    ordinary, pending = 0, 0
    for c in query.claims:
        if c.role in STOP_ROLES:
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
            if role in STOP_ROLES:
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
    claims: tuple[RegistrationClaim, ...],
    slots: Counter[SlotPattern],
    masks: Mapping[RegistrationClaim, int],
    capacity: tuple[int, ...],
    cap: _Budget,
    *,
    policy: Counter[SlotPattern] | None,
) -> tuple[frozenset[Finding], frozenset[RegistrationClaim]]:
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
    masks: Mapping[RegistrationClaim, int],
    full: int,
    receipt_slack: _ReceiptSlack,
) -> tuple[set[RegistrationClaim], frozenset[Finding]]:
    certified: set[RegistrationClaim] = set()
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
    masks: Mapping[RegistrationClaim, int],
    policy: Counter[SlotPattern],
    cap: _Budget,
    receipt_slack: _ReceiptSlack,
) -> set[RegistrationClaim]:
    """Certify only fresh query/receipt pairs; separate reuse is not a witness."""
    counts = Counter({family.members[0]: family.multiplicity for family in families})
    certified: set[RegistrationClaim] = set()
    for family in families:
        claim = family.members[0]
        shared = family.multiplicity == 1 < len(family.members)
        target = None if shared else (family.role, masks[claim])
        if not receipt_slack(masks[claim], None, target):
            continue
        others = counts if shared else counts - Counter({claim: 1})
        eligible = {pool: count for pool, count in policy.items() if claim in pool}
        pools = frozenset().union(*eligible)
        pending = sum(others[c] for c in pools if c.role in STOP_ROLES)
        ordinary = sum(others[c] for c in pools if c.role not in STOP_ROLES)
        if _bounded_occupancy(ordinary, pending, cap) < sum(eligible.values()):
            certified.update(family.members)
    return certified


def _claim_alternatives(
    claim: RegistrationClaim, query: _NamedQuery, masks: Mapping[RegistrationClaim, int], full: int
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
    cohort: tuple[RegistrationClaim, ...],
    patterns: Counter[SlotPattern],
    cap: _Budget,
    probes: Iterator[bool],
) -> _Budget | None:
    """Find the minimum attempts for a cohort; its number of stops is fixed."""
    stops = sum(c.role in STOP_ROLES for c in cohort)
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
    cohort: tuple[RegistrationClaim, ...],
    patterns: Counter[SlotPattern],
    cap: _Budget,
    probes: Iterator[bool],
) -> _Budget | None:
    # Ordinary opaque stops can follow any earlier result. Place constrained
    # results (including lease interruptions) first, then put the remaining
    # stops on distinct hidden queries. Attempts cost max(occupied, stops).
    fixed = tuple(c for c in cohort if c.role != "stop")
    stops = sum(c.role in STOP_ROLES for c in cohort)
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


def _common_slots(claims: tuple[RegistrationClaim, ...], slots: Counter[SlotPattern]) -> int:
    required = frozenset(claims)
    return sum(count for options, count in slots.items() if required <= options)


@dataclass(frozen=True, slots=True)
class _Family:
    role: QueryRole
    members: tuple[RegistrationClaim, ...]

    @property
    def multiplicity(self) -> int:
        # Auxiliary claims with the same eligibility can share a witness.
        exclusive = (
            self.members[0].finding.prefix is not None or self.role in STOP_ROLES | _LEASE_ROLES
        )
        return len(self.members) if exclusive else 1


def _claim_families(
    opaque: tuple[RegistrationClaim, ...],
    patterns: Counter[SlotPattern],
    *,
    policy: Counter[SlotPattern] | None = None,
) -> tuple[_Family, ...]:
    groups: dict[tuple[QueryRole, tuple[int, ...]], list[RegistrationClaim]] = {}
    classes = tuple(patterns) + (tuple(policy) if policy is not None else ())
    for claim in opaque:
        role: QueryRole = claim.role if claim.role in STOP_ROLES | _LEASE_ROLES else "cell"
        eligible = tuple(i for i, pool in enumerate(classes) if claim in pool)
        groups.setdefault((role, eligible), []).append(claim)
    return tuple(_Family(role, tuple(members)) for (role, _), members in groups.items())


def _aggregate_families(
    claims: tuple[RegistrationClaim, ...],
    patterns: Counter[SlotPattern],
    *,
    policy: Counter[SlotPattern] | None,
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
    patterns: Counter[SlotPattern],
    cap: _Budget,
    *,
    policy: Counter[SlotPattern] | None = None,
) -> tuple[tuple[int, ...], frozenset[Finding]]:
    limits = tuple(
        min(
            family.multiplicity,
            cap.pending if family.role in STOP_ROLES else cap.attempted,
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


def _representatives(
    families: tuple[_Family, ...], cohort: tuple[int, ...]
) -> tuple[RegistrationClaim, ...]:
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
    opaque: tuple[RegistrationClaim, ...],
    families: tuple[_Family, ...],
    patterns: Counter[SlotPattern],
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
    slots: Counter[SlotPattern],
    cap: _Budget,
    *,
    projected: bool,
) -> _Budget:
    roles: Counter[QueryRole] = Counter()
    for family in families:
        roles[family.role] += family.multiplicity
    stopping_slots = sum(
        count for options, count in slots.items() if any(c.role in STOP_ROLES for c in options)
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
        else fixed_stops + sum(count for role, count in roles.items() if role not in STOP_ROLES)
    )
    maximum = min(cap.attempted, max(stops, demand), sum(slots.values()))
    return _Budget(maximum, stops)


def _joint_conflicts(
    named: _NamedDemand,
    opaque: tuple[RegistrationClaim, ...],
    patterns: Counter[SlotPattern],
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
    claims: tuple[RegistrationClaim, ...],
    slots: Counter[SlotPattern],
    cap: _Budget,
    *,
    projected: bool,
) -> tuple[RegistrationClaim, ...]:
    while claims:
        families = _claim_families(claims, slots)
        counts = Counter({f.members[0]: f.multiplicity for f in families})
        certified: set[RegistrationClaim] = set()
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
    others: Counter[RegistrationClaim],
    slots: Counter[SlotPattern],
    named: _NamedDemand,
    cap: _Budget,
) -> bool:
    stops = sum(count for c, count in others.items() if c.role in STOP_ROLES)
    return stops < min(
        cap.pending - named.stopping, cap.attempted - len(named.queries), sum(slots.values())
    )


def _opaque_has_slack(
    target: RegistrationClaim,
    others: Counter[RegistrationClaim],
    slots: Counter[SlotPattern],
    cap: _Budget,
    *,
    named: _NamedDemand | None,
) -> bool:
    if named is not None:
        if target.role in STOP_ROLES:
            if not _stop_headroom(others, slots, named, cap):
                return False
            if target.role == "stop":
                return True
        others = Counter({c: count for c, count in others.items() if c.role != "stop"})

    eligible = {pool: count for pool, count in slots.items() if target in pool}
    blockers = Counter(
        {c: count for c, count in others.items() if not _compatible(target.role, c.role)}
    )

    def occupied(pool: SlotPattern) -> int:
        stops = sum(blockers[c] for c in pool if c.role in STOP_ROLES)
        ordinary = sum(blockers[c] for c in pool if c.role not in STOP_ROLES)
        return _bounded_occupancy(ordinary, stops, cap)

    def has_slack(pools: Mapping[SlotPattern, int]) -> bool:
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


@dataclass(frozen=True, slots=True)
class CellReceipt:
    """An anonymous eligibility class with its actual selected-cell charges."""

    eligible: SlotPattern
    managed: int
    delegated: int


@dataclass(frozen=True, slots=True)
class CellSlot:
    """Interchangeable queries must agree on eligibility *and* remaining cells."""

    eligible: SlotPattern
    remaining: tuple[int, int] | None
    width: int | None
    selected: bool
    managed_selected: bool = False

    @property
    def label(self) -> str | None:
        # Slots are built from a non-empty cohort with one public label.
        return next(iter(self.eligible)).finding.prefix

    def fits(self, rows: SlotPattern, receipt: CellReceipt | None = None) -> bool:
        # Bound receipts were deducted by policy partition during attribution.
        # An anonymous receipt must instead pay here, on this exact assignment.
        m_used = receipt.managed if receipt else 0
        d_used = receipt.delegated if receipt else 0
        # Lease interruption consumes an address, not a conclusive absence.
        # An owned miss cannot supply evidence for a third-party lease.
        stops = [c for c in rows if c.role not in {"selection", "irr", "stop"}]
        managed = m_used + sum(c.partition == "managed" for c in stops)
        delegated = d_used + sum(c.partition == "delegated" for c in stops)
        roles = {c.role for c in rows}
        selection = "selection" in roles and not (self.selected or m_used or d_used)
        if "irr" in roles and "missing" not in roles and not (self.managed_selected or m_used):
            # An uncommitted selection can itself be the leased address.
            managed += 1
            selection = False
        if self.remaining is None:
            return self.width is None or managed + delegated + selection <= self.width
        m, d = self.remaining
        return managed <= m and delegated <= d and managed + delegated + selection <= m + d


type _CellAssignment = tuple[tuple[CellSlot, SlotPattern], ...]


def _match_receipts(occupied: _CellAssignment, receipts: Counter[CellReceipt]) -> bool:
    """Match whole cohorts to distinct receipts without enumerating count subsets."""
    edges = [
        [r for r in receipts if rows <= r.eligible and slot.fits(rows, r)]
        for slot, rows in occupied
    ]
    return _assign_edges(edges, receipts)


def _assign_edges(edges: list[list[CellReceipt]], receipts: Counter[CellReceipt]) -> bool:
    assigned: dict[CellReceipt, list[int]] = {}

    def place(index: int, visited: set[CellReceipt]) -> bool:
        # A full class can release a receipt if one occupant can move.
        for receipt in edges[index]:
            if receipt in visited:
                continue
            visited.add(receipt)
            owners = assigned.setdefault(receipt, [])
            if len(owners) < receipts[receipt]:
                owners.append(index)
                return True
            for i, owner in enumerate(owners):
                if place(owner, visited):
                    owners[i] = index
                    return True
        return False

    def choices(index: int) -> int:
        return len(edges[index])

    return all(place(index, set()) for index in sorted(range(len(edges)), key=choices))


def _cell_witness(
    claims: tuple[RegistrationClaim, ...],
    slots: Counter[CellSlot],
    attempted: int,
    probes: Iterator[bool],
    accepts: Callable[[_CellAssignment], bool],
) -> bool | None:
    """Try opaque contributors jointly. Never expand an address range into cells."""

    def place(index: int, used: _CellAssignment) -> bool | None:
        # Adding claims cannot free a receipt. Reject impossible fixed
        # names before spending the placement budget on unrelated stops.
        if not accepts(used):
            return False
        if index == len(claims):
            return True
        claim = claims[index]
        for trial in _cell_placements(claim, used, slots, attempted):
            if not next(probes, False):
                return None
            result = place(index + 1, trial)
            if result is not False:
                return result
        return False

    return place(0, ())


def _cell_placements(
    claim: RegistrationClaim,
    used: _CellAssignment,
    slots: Counter[CellSlot],
    attempted: int,
) -> Iterator[_CellAssignment]:
    for i, (slot, rows) in enumerate(used):
        if claim not in slot.eligible or not all(_compatible(c.role, claim.role) for c in rows):
            continue
        combined = rows | {claim}
        if slot.fits(combined):
            yield (*used[:i], (slot, combined), *used[i + 1 :])
    if len(used) >= attempted:
        return
    taken = Counter(slot for slot, _ in used)
    single = frozenset({claim})
    for slot, count in slots.items():
        if claim in slot.eligible and taken[slot] < count and slot.fits(single):
            yield (*used, (slot, single))


def _named_exclusions(
    named: Mapping[str, CellSlot], receipts: Counter[CellReceipt] | None
) -> frozenset[RegistrationClaim]:
    """Disprove singletons directly, without spending a subset search per name."""
    if receipts is None:
        return frozenset()
    return frozenset(
        claim
        for slot in named.values()
        for claim in slot.eligible
        if not any(claim in r.eligible and slot.fits(frozenset({claim}), r) for r in receipts)
    )


def _independent_slot(
    slot: CellSlot, receipts: Counter[CellReceipt] | None, maximum_queries: int
) -> bool:
    if not slot.fits(slot.eligible):
        return False
    if receipts is None:
        return True
    if any(not _compatible(a.role, b.role) for a, b in combinations(slot.eligible, 2)):
        return False
    # A dedicated receipt or more options than all possible competitors
    # guarantee a free witness regardless of their eventual assignment.
    available = 0
    for r, count in receipts.items():
        if slot.eligible <= r.eligible and slot.fits(slot.eligible, r):
            if r.eligible == slot.eligible:
                return True
            available += count
    return available >= maximum_queries


def _local_options(
    slot: CellSlot, receipts: Counter[CellReceipt] | None
) -> tuple[list[CellReceipt], set[Finding]]:
    """Find receipts usable for every feasible subset of one named cohort."""
    common = set(receipts or ())
    conflicts: list[SlotPattern] = []
    for size in range(1, len(slot.eligible) + 1):
        for group in combinations(slot.eligible, size):
            rows = frozenset(group)
            if any(core <= rows for core in conflicts):
                continue
            options = {r for r in receipts or () if rows <= r.eligible and slot.fits(rows, r)}
            admissible = slot.fits(rows) if receipts is None else bool(options)
            if not admissible or any(
                not _compatible(a.role, b.role) for a, b in combinations(group, 2)
            ):
                conflicts.append(rows)
            else:
                common.intersection_update(options)
    return [r for r in receipts or () if r in common], {
        c.finding for core in conflicts for c in core
    }


def _separate_names(
    named: Mapping[str, CellSlot], receipts: Counter[CellReceipt] | None, budget: Iterator[bool]
) -> frozenset[Finding] | None:
    # A fixed matching that works for every locally feasible subset proves
    # that no cross-name conflict exists. Avoid a Cartesian search through
    # unrelated conflicts. Reserve at least half the budget for fallback.
    cost = sum((1 << len(slot.eligible)) - 1 for slot in named.values())
    if cost > _REGISTRATION_SUBSETS // 2:
        return None
    for _ in range(cost):
        next(budget)
    edges: list[list[CellReceipt]] = []
    disputed: set[Finding] = set()
    for slot in named.values():
        options, local = _local_options(slot, receipts)
        edges.append(options)
        disputed.update(local)
    return frozenset(disputed) if receipts is None or _assign_edges(edges, receipts) else None


def _remaining_receipts(
    receipts: Counter[CellReceipt] | None,
    claims: tuple[RegistrationClaim, ...],
    named: Mapping[str, CellSlot],
) -> Counter[CellReceipt] | None:
    if receipts is None:
        return None
    active = frozenset(claims)
    remaining: Counter[CellReceipt] = Counter()
    for receipt, count in receipts.items():
        # Keep only real edges. A name may fit one receipt but not
        # compete for the last usable address on another.
        eligible = frozenset(
            c
            for c in receipt.eligible & active
            if (label := c.finding.prefix) is None or named[label].fits(frozenset({c}), receipt)
        )
        if eligible:
            remaining[replace(receipt, eligible=eligible)] += count
    return remaining


def allocate_cells(
    claims: tuple[RegistrationClaim, ...],
    work: Work,
    slots: Counter[CellSlot],
    receipts: Counter[CellReceipt] | None,
) -> TerminalDisputes:
    """Refine viable operations with one common witness for eligibility and capacity.

    Bound or absent receipts use the prior operation pass. Anonymous
    receipts impose stop eligibility and capacity on the same assignment.
    """
    if receipts is None and all(slot.fits(slot.eligible) for slot in slots):
        return TerminalDisputes()
    named = {slot.label: slot for slot in slots if slot.label is not None}
    excluded = _named_exclusions(named, receipts)
    # All later competition and headroom calculations must use the
    # surviving cohort, including partially disqualified names.
    claims = tuple(c for c in claims if c not in excluded)
    receipts = _remaining_receipts(receipts, claims, named)
    named = {
        name: replace(slot, eligible=remaining)
        for name, slot in named.items()
        if (remaining := slot.eligible - excluded)
    }
    hidden = Counter({s: n for s, n in slots.items() if s.label is None})
    rejected = frozenset(c.finding for c in excluded)
    budget = repeat(True, _REGISTRATION_SUBSETS)
    if (
        receipts is not None
        and not hidden
        and len(named) <= work.attempted
        and (local := _separate_names(named, receipts, budget)) is not None
    ):
        return TerminalDisputes(rejected | local)
    # With enough attempts for separate placements, a name with its
    # own uncontested receipt need not wait for unrelated hidden search.
    maximum_hidden = min(hidden.total(), sum(c.finding.prefix is None for c in claims))
    maximum_queries = len(named) + maximum_hidden
    if maximum_queries <= work.attempted:
        independent = {
            label
            for label, slot in named.items()
            if _independent_slot(slot, receipts, maximum_queries)
        }
        claims = tuple(c for c in claims if c.finding.prefix not in independent)
        # Without shared receipts or competing attempts, local address
        # conflicts cannot constrain a different name or a hidden query.
        if receipts is None:
            coupled = {k: slot for k, slot in named.items() if k not in independent}
            if (local := _separate_names(coupled, None, budget)) is not None:
                rejected |= local
                claims = tuple(c for c in claims if c.finding.prefix is None)
    result = _search_cells(claims, work, named, hidden, receipts, budget)
    return TerminalDisputes(rejected | result.incompatible, result.unverified)


def _search_cells(
    claims: tuple[RegistrationClaim, ...],
    work: Work,
    named: Mapping[str, CellSlot],
    hidden: Counter[CellSlot],
    receipts: Counter[CellReceipt] | None,
    budget: Iterator[bool],
) -> TerminalDisputes:
    """Search only coupled claims, charging the remaining subset budget."""
    probes = repeat(True, _REGISTRATION_PROBES)

    def probe(counts: tuple[int, ...]) -> bool | None:
        required: dict[str, set[RegistrationClaim]] = {}
        opaque: list[RegistrationClaim] = []
        for c, count in zip(claims, counts, strict=True):
            if not count:
                continue
            if (label := c.finding.prefix) is None:
                opaque.append(c)
            else:
                required.setdefault(label, set()).add(c)
        # An interruption ends one query. No assignment of hidden names
        # can create additional pending receipts.
        if sum(c.role in STOP_ROLES for c in opaque) > work.attempted - work.evaluated:
            return False
        if len(required) > work.attempted or any(
            not named[k].fits(frozenset(rows))
            or any(not _compatible(a.role, b.role) for a, b in combinations(rows, 2))
            for k, rows in required.items()
        ):
            return False

        def accepts(used: _CellAssignment) -> bool:
            if receipts is None:
                return True
            # Anonymous receipts constrain the same assignment, even though
            # their positions cannot be bound to particular policy queries.
            fixed = tuple((named[k], frozenset(rows)) for k, rows in required.items())
            return _match_receipts(fixed + used, receipts)

        # Place the least flexible lease claims before interchangeable stops.
        # Otherwise a late conflict can consume the budget permuting stops.
        opaque.sort(key=lambda c: (c.role not in _LEASE_ROLES, c.role == "stop"))
        return _cell_witness(tuple(opaque), hidden, work.attempted - len(required), probes, accepts)

    fits = _cached_probe(probe, budget, {})
    limits = (1,) * len(claims)
    proved, pending = _conflict_regions(
        limits, tuple(range(len(claims))), fits, _REGISTRATION_SUBSETS
    )
    return TerminalDisputes(
        frozenset(claims[i].finding for i in proved),
        frozenset(claims[i].finding for i in pending),
    )


def allocate_anonymous(
    claims: tuple[RegistrationClaim, ...],
    work: Work,
    receipts: Counter[CellReceipt],
    slots: Counter[CellSlot],
    *,
    policy: Counter[SlotPattern] | None,
) -> TerminalDisputes:
    """Find one assignment to anonymous receipts and, if given, policy queries."""
    # Never discard competitors before checking capacity. An impossible
    # singleton cannot deprive a viable sibling of the only eligible receipt.
    if any(
        not slot.fits(slot.eligible, r)
        for slot in slots
        for r in receipts
        if not slot.eligible.isdisjoint(r.eligible)
    ):
        return allocate_cells(claims, work, slots, receipts)

    # If even the union fits every relevant pairing, use the bounded
    # incidence-only solver. Its subset count must not depend on addresses.
    patterns: Counter[SlotPattern] = Counter()
    for receipt, count in receipts.items():
        patterns[receipt.eligible] += count
    cap = _Budget(work.attempted, work.attempted - work.evaluated)
    return _aggregate_conflicts(claims, patterns, cap, policy=policy)


def reserved_stops(
    claims: tuple[RegistrationClaim, ...], work: Work, slots: Counter[CellSlot]
) -> frozenset[Finding]:
    """A coherent named cohort can account for every pending attempt."""
    cap = _Budget(work.attempted, work.attempted - work.evaluated)
    named = _named_demand(claims)
    if named.local or named.exceeds(cap) or named.stopping != cap.pending:
        return frozenset()
    # Compatibility of roles alone cannot establish a reservation on a
    # singleton address. Require every fixed query to fit its own cells.
    if any(slot.label is not None and not slot.fits(slot.eligible) for slot in slots):
        return frozenset()
    return frozenset(c.finding for c in claims if c.finding.prefix is None and c.role in STOP_ROLES)


def allocate_registration(
    claims: tuple[RegistrationClaim, ...],
    work: Work,
    patterns: Counter[SlotPattern],
    *,
    projected: bool,
) -> TerminalDisputes:
    """Allocate claims with bound dispositions or only available work capacity."""
    cap = _Budget(work.attempted, work.attempted - work.evaluated)
    named = _named_demand(claims)
    opaque = tuple(c for c in claims if c.finding.prefix is None)
    return _joint_conflicts(named, opaque, patterns, cap, projected=projected)
