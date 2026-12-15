"""Classify registration and routing diagnostics against corroborated work."""

from collections import Counter
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field

from ip_geofeed.domain.execution import Disposition, ReportStage, Work
from ip_geofeed.domain.findings import FINDING_LIMIT, OWNED_UNDISCOVERABLE, SIZE_LIMIT, Finding
from ip_geofeed.domain.networks import Span, network
from ip_geofeed.evidence.finding_contracts import (
    REGISTRATION_NOTES,
    SWEEP_GUARDS,
    lookup_interruption,
    registration_interruption,
)
from ip_geofeed.evidence.registration import (
    STOP_ROLES,
    CellSlot,
    RegistrationClaim,
    SlotPattern,
    allocate_anonymous,
    allocate_cells,
    allocate_registration,
)
from ip_geofeed.evidence.route_findings import RouteEvidence
from ip_geofeed.evidence.terminal_findings import TerminalDisputes

_LEASE_DENIALS = frozenset({"lease-invalid", "lease-no-route", "lease-no-irr"})
_LEASE_UNAVAILABLE = "lease-evidence-unavailable"
_LEASE_SUPPORT = frozenset({"lease-supported-by-apnic-irr", "leased-reference-missing"})

_ATTEMPTED = frozenset(
    {Disposition.INCOMPLETE, Disposition.COMPLETE, Disposition.FAILURE, Disposition.WARNING}
)
_NEGATIVE = frozenset({Disposition.INCOMPLETE, Disposition.FAILURE})


@dataclass(frozen=True, slots=True)
class AuthoritySlot:
    """A receipt contributor without any assumed prefix identity."""

    state: Disposition
    selected: bool
    managed_selected: bool = False

    def admits(self, claim: RegistrationClaim) -> bool:
        # Without interruption or failure a leased cell must have committed
        # a managed reference. This is knowable even before policy binding.
        if claim.role == "irr" and self.state in {Disposition.WARNING, Disposition.COMPLETE}:
            return self.managed_selected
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
    remaining: tuple[int, int] | None = field(default=None, repr=False)

    def admits(self, claim: RegistrationClaim) -> bool:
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


def _registration_claim(f: Finding, *, attempted: bool) -> RegistrationClaim | None:
    code = f.code
    if code in _LEASE_DENIALS:
        return RegistrationClaim(f, "denial", "managed", _NEGATIVE)
    if code == _LEASE_UNAVAILABLE:
        return RegistrationClaim(f, "lease-stop", "managed", frozenset({Disposition.INCOMPLETE}))
    if code == "leased-reference-missing":
        return RegistrationClaim(f, "missing", "managed", _NEGATIVE)
    if code == "lease-supported-by-apnic-irr":
        return RegistrationClaim(f, "irr", "managed", _ATTEMPTED)
    if code in {OWNED_UNDISCOVERABLE, "lease-does-not-cover-row"}:
        states = _NEGATIVE | {Disposition.WARNING} if f.severity == "warning" else _NEGATIVE
        return RegistrationClaim(f, "cell", "managed", states)
    if code in {"delegated-reference-missing", "delegation-inherits-external-reference"}:
        return RegistrationClaim(f, "cell", "delegated", _NEGATIVE)
    if code == "explicit-row-in-independent-delegation":
        return RegistrationClaim(f, "cell", "conflict", _NEGATIVE)
    if code in REGISTRATION_NOTES or code == "rdap-geofeed-media-type-missing":
        states = _NEGATIVE | {Disposition.WARNING} if f.severity == "warning" else _ATTEMPTED
        return RegistrationClaim(f, "selection", "any", states)
    if registration_interruption(f) or (
        attempted and code != "deadline-exceeded" and lookup_interruption(f)
    ):
        return RegistrationClaim(f, "stop", "any", frozenset({Disposition.INCOMPLETE}))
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


def _eligible(
    claim: RegistrationClaim, query: AuthorityQuery, can_cover: Callable[[Span], bool]
) -> bool:
    # Named route coverage is already checked against the public identity.
    return query.admits(claim) and (
        claim.finding.prefix is not None
        or claim.finding.code != "lease-no-irr"
        or can_cover(query.span)
    )


def _slot_patterns(
    claims: tuple[RegistrationClaim, ...],
    queries: AuthorityQueries | None,
    work: Work,
    can_cover: Callable[[Span], bool],
) -> Counter[SlotPattern]:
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
        if (options := frozenset(c for c in opaque if _eligible(c, query, can_cover)))
    )


def _cell_slots(
    claims: tuple[RegistrationClaim, ...],
    queries: AuthorityQueries | None,
    can_cover: Callable[[Span], bool],
) -> Counter[CellSlot]:
    named = {c.finding.prefix for c in claims if c.finding.prefix is not None}
    if queries is None:
        # No policy split is known. Only the total width of a named query is binding.
        return Counter(
            CellSlot(
                frozenset(c for c in claims if c.finding.prefix == label),
                None,
                network(label).num_addresses,
                False,
            )
            for label in named
        )
    slots: Counter[CellSlot] = Counter()
    contributors: list[tuple[str | None, AuthorityQuery]] = [
        (name, queries.named[name]) for name in sorted(named)
    ]
    contributors.extend((None, query) for query in queries.hidden)
    for label, query in contributors:
        options = frozenset(
            c for c in claims if c.finding.prefix == label and _eligible(c, query, can_cover)
        )
        if options:
            size = query.span.last - query.span.first + 1
            selected = query.slot is not None and query.slot.selected
            managed = query.slot is not None and query.slot.managed_selected
            slots[CellSlot(options, query.remaining, size, selected, managed)] += 1
    return slots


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
            or (c.role in STOP_ROLES and work.attempted == work.evaluated)
            or _scope_disproves(c, queries, eligible_opaque)
            or (aggregate_eligible is not None and c not in aggregate_eligible)
        )
    )
    viable = tuple(c for c in claims if c.finding not in impossible)
    if not work.attempted:
        stage_stops = tuple(f for f in findings if f not in impossible)
        return TerminalDisputes(impossible | disputed_single_stops(stage_stops, "authority"))
    if anonymous is not None:
        incidence = allocate_anonymous(
            viable, work, anonymous, policy=patterns if queries is not None else None
        )
    else:
        incidence = allocate_registration(
            viable, work, patterns, projected=queries is not None and queries.projected
        )
    rejected = impossible | incidence.incompatible
    candidates = tuple(
        c
        for c in viable
        if c.finding not in rejected | incidence.unverified
        and (queries is not None or c.finding.prefix is not None)
    )
    cells = allocate_cells(candidates, work, _cell_slots(candidates, queries, can_cover), anonymous)
    rejected |= cells.incompatible
    return TerminalDisputes(rejected, (incidence.unverified | cells.unverified) - rejected)


def _finding_key(f: Finding) -> tuple[str, str, str]:
    return f.prefix or "", f.code, f.severity


def _scope_disproves(
    claim: RegistrationClaim,
    queries: AuthorityQueries | None,
    eligible_opaque: frozenset[RegistrationClaim],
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
        f for f in findings if f.stage == "authority" and f.code in _LEASE_DENIALS | _LEASE_SUPPORT
    )
    if not observations:
        denies = _LEASE_DENIALS if observations is None else {"lease-no-irr"}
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
