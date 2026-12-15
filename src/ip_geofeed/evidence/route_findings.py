"""Qualify public route claims against bounded execution and commitment evidence."""

from collections.abc import Iterable
from dataclasses import dataclass
from itertools import chain

from ip_geofeed.domain.execution import Work
from ip_geofeed.domain.findings import Finding
from ip_geofeed.domain.networks import network
from ip_geofeed.domain.observations import ObservationEvidence
from ip_geofeed.evidence.finding_contracts import (
    RPKI_OPAQUE_INTERRUPTS,
    lookup_interruption,
    named_stop_conflicts,
)
from ip_geofeed.evidence.receipts import EMPTY_SHA256, Receipts, prefix_commitment

_INVALID = frozenset({"rpki-invalid-asn", "rpki-invalid-length"})
_TERMINAL_CLASSES = (frozenset({"rpki-not-found"}), _INVALID)
# A stage deadline and retention markers are not claims about a lookup.
_OPAQUE_INTERRUPTS = RPKI_OPAQUE_INTERRUPTS | {"http-timeout"}  # Existing v4 extension.

type Labels = frozenset[str]


def _labels(findings: frozenset[Finding]) -> Labels:
    return frozenset(f.prefix for f in findings if f.prefix is not None)


@dataclass(frozen=True, slots=True)
class _Claims:
    failures: frozenset[Finding]
    interruptions: frozenset[Finding]
    failed: Labels
    interrupted: Labels
    intrinsic_disputes: Labels

    @classmethod
    def classify(cls, findings: tuple[Finding, ...]) -> _Claims:
        failures = frozenset(f for f in findings if f.stage == "rpki" and f.severity == "failure")
        interruptions = frozenset(
            f
            for f in findings
            if f.stage == "rpki"
            and f.severity == "incomplete"
            and (f.prefix is not None or f.code in _OPAQUE_INTERRUPTS)
        )
        failed, interrupted = _labels(failures), _labels(interruptions)
        absent = _labels(frozenset(f for f in failures if f.code == "rpki-not-found"))
        invalid = _labels(frozenset(f for f in failures if f.code in _INVALID))
        return cls(
            failures,
            interruptions,
            failed,
            interrupted,
            (absent & invalid) | (failed & interrupted) | named_stop_conflicts(interruptions),
        )


@dataclass(frozen=True, slots=True)
class _Commitments:
    observed: Labels | None = None
    evaluated: Labels | None = None
    unobserved: Labels = frozenset()
    observation_mismatch: bool = False
    scope_mismatch: bool = False


def _commitments(
    claims: _Claims,
    work: Work,
    observations: ObservationEvidence | None,
    receipts: Receipts | None,
) -> _Commitments:
    if observations is None or receipts is None:
        return _Commitments()
    declared = claims.failed | claims.interrupted
    networks = {label: network(label) for label in declared}
    cohorts = (declared, claims.failed, claims.interrupted)

    def match(digest: str | None, anchors: tuple[Labels, ...]) -> Labels | None:
        if digest == EMPTY_SHA256:
            return frozenset()
        # Probe independently of the count under test. Beyond fixed cohorts
        # and singletons, try only one reported interruption per anchor.
        probes: Iterable[Labels] = chain(
            cohorts,
            (frozenset({name}) for name in declared),
            (base | {name} for base in anchors for name in claims.interrupted - base),
        )
        return next(
            (
                names
                for names in probes
                if names and prefix_commitment(networks[name] for name in names) == digest
            ),
            None,
        )

    evaluated = match(receipts.rpki_sha256, (claims.failed,))
    anchors: tuple[Labels, ...] = (claims.failed,)
    if evaluated is not None and evaluated != claims.failed:
        anchors = (*anchors, evaluated)
    observed = (
        evaluated
        if receipts.observed_sha256 == receipts.rpki_sha256
        else match(receipts.observed_sha256, anchors)
    )
    wrong_evaluated_count = evaluated is not None and len(evaluated) != work.evaluated
    if observed is not None:
        unobserved = declared - observed
    elif (
        evaluated is not None
        and not wrong_evaluated_count
        and (len(evaluated) + 1 == observations.prefixes)
    ):
        # The complete evaluated set belongs to the observation. Each tested
        # candidate would complete it, so a mismatch disproves that candidate.
        unobserved = claims.interrupted - evaluated
    else:
        unobserved = frozenset()
    wrong_observed_scope = observed is not None and (
        len(observed) != observations.prefixes
        or (evaluated is not None and not evaluated <= observed)
    )
    return _Commitments(
        observed,
        evaluated,
        unobserved,
        observation_mismatch=observed is None and len(declared) == observations.prefixes,
        scope_mismatch=wrong_evaluated_count or wrong_observed_scope,
    )


@dataclass(frozen=True, slots=True)
class _Slots:
    capacity: int
    named: Labels
    reserved: Labels

    @property
    def supported(self) -> Labels:
        return self.named - self.reserved

    @property
    def unnamed(self) -> int:
        return self.capacity - len(self.named | self.reserved)


def _opaque_failures_without_support(claims: _Claims, slots: _Slots) -> frozenset[Finding]:
    opaque = frozenset(f for f in claims.failures if f.prefix is None)
    if not opaque:
        return frozenset()
    if slots.capacity <= len(slots.reserved):
        return opaque
    named_classes = tuple(
        _labels(frozenset(f for f in claims.failures if f.code in codes)) & slots.supported
        for codes in _TERMINAL_CLASSES
    )
    missing = tuple(
        frozenset(f for f in opaque if f.code in codes) if not named else frozenset()
        for named, codes in zip(named_classes, _TERMINAL_CLASSES, strict=True)
    )
    # A generic named failure reserves an identity but permits either class.
    flexible = slots.unnamed + len(slots.supported.difference(*named_classes))
    demand = sum(map(bool, missing))
    if demand > flexible + len(slots.reserved):
        # Even using disputed slots cannot fit these claims. No choice of which
        # competing failure to trust is justified by this report.
        return claims.failures
    if demand > flexible:
        return frozenset().union(*missing)
    return frozenset()


def _opaque_stops_without_support(claims: _Claims, slots: _Slots) -> frozenset[Finding]:
    compatible = {f.code for f in claims.interruptions if f.prefix in slots.supported}
    remaining = frozenset(
        f
        for f in claims.interruptions
        if f.prefix is None and lookup_interruption(f) and f.code not in compatible
    )
    if remaining and len(remaining) > slots.unnamed:
        return remaining
    return frozenset()


def _disputed_route_findings(
    claims: _Claims, work: Work, proof: _Commitments
) -> frozenset[Finding]:
    evaluated = proof.evaluated if proof.evaluated is not None else frozenset()
    unevaluated = frozenset() if proof.evaluated is None else claims.failed - evaluated

    eligible_failures = claims.failed - proof.unobserved - unevaluated
    eligible_pending = claims.interrupted - proof.unobserved - evaluated
    disputed_failures = claims.failed - eligible_failures | (
        claims.failed & claims.intrinsic_disputes
    )
    disputed_pending = claims.interrupted - eligible_pending | (
        claims.interrupted & claims.intrinsic_disputes
    )
    if proof.observation_mismatch:
        # A mismatching exhaustive proposal disproves the set, not each member.
        # Do not suppress a failure independently corroborated by the evaluation digest.
        disputed_failures |= claims.failed - evaluated
        disputed_pending |= claims.interrupted

    evaluation_capacity = work.evaluated
    pending_capacity = work.attempted - work.evaluated
    # Contradicted totals cannot create extra slots for redacted findings.
    if proof.evaluated is not None:
        evaluation_capacity = min(evaluation_capacity, len(evaluated - proof.unobserved))
        pending_capacity = min(pending_capacity, max(0, work.attempted - len(evaluated)))
    if proof.observed is not None:
        # Reserve known names, not an unknown evaluation count. A name
        # claimed on both sides is already disputed in each slot set.
        pending_only = eligible_pending - eligible_failures
        failures_only = eligible_failures - eligible_pending
        evaluation_capacity = min(evaluation_capacity, len(proof.observed - pending_only))
        pending_capacity = min(pending_capacity, len(proof.observed - evaluated - failures_only))
    evaluation_slots = _Slots(
        evaluation_capacity,
        eligible_failures,
        (disputed_failures & eligible_failures)
        | (disputed_pending & (evaluated - proof.unobserved)),
    )
    pending_slots = _Slots(pending_capacity, eligible_pending, eligible_pending & disputed_pending)
    excess_pending = len(pending_slots.named) > pending_slots.capacity
    opaque_pending_fits = not excess_pending and bool(
        pending_slots.supported or pending_slots.unnamed > 0
    )

    return (
        frozenset(f for f in claims.failures if f.prefix in disputed_failures)
        | _opaque_failures_without_support(claims, evaluation_slots)
        | _opaque_stops_without_support(claims, pending_slots)
        | frozenset(
            f
            for f in claims.interruptions
            if f.prefix in disputed_pending
            or (f.prefix is None and not opaque_pending_fits)
            or excess_pending
        )
    )


@dataclass(frozen=True, slots=True)
class RouteEvidence:
    """Bounded public route evidence; None means the complete set is not known."""

    observed: Labels | None = None
    evaluated: Labels | None = None
    disputed: frozenset[Finding] = frozenset()
    scope_mismatch: bool = False


def route_evidence(
    findings: tuple[Finding, ...],
    work: Work,
    observations: ObservationEvidence | None,
    receipts: Receipts | None,
) -> RouteEvidence:
    """Resolve reported route cohorts once without reconstructing hidden identities."""
    claims = _Claims.classify(findings)
    proof = _commitments(claims, work, observations, receipts)
    return RouteEvidence(
        proof.observed,
        proof.evaluated,
        _disputed_route_findings(claims, work, proof),
        proof.scope_mismatch,
    )
