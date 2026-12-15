"""Qualify public route claims against bounded execution and commitment evidence."""

from collections.abc import Iterable
from dataclasses import dataclass
from itertools import chain

from ip_geofeed.domain.execution import Work
from ip_geofeed.domain.findings import Finding
from ip_geofeed.domain.networks import network
from ip_geofeed.domain.observations import ObservationEvidence
from ip_geofeed.evidence.encoding import prefix_commitment
from ip_geofeed.evidence.finding_contracts import (
    RPKI_OPAQUE_INTERRUPTS,
    lookup_interruption,
    named_stop_conflicts,
)
from ip_geofeed.evidence.receipts import Receipts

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

    def match(size: int, digest: str | None, anchors: tuple[Labels, ...]) -> Labels | None:
        probes: Iterable[Labels]
        if size == 1:
            probes = (frozenset({name}) for name in declared)
        else:
            # Only fixed cohorts and one reported interruption per anchor.
            probes = chain(
                cohorts,
                (
                    base | {name}
                    for base in anchors
                    if len(base) + 1 == size
                    for name in claims.interrupted - base
                ),
            )
        return next(
            (
                names
                for names in probes
                if len(names) == size
                and prefix_commitment(networks[name] for name in names) == digest
            ),
            None,
        )

    evaluated = match(work.evaluated, receipts.rpki_sha256, (claims.failed,))
    anchors: tuple[Labels, ...] = (claims.failed,)
    if evaluated is not None and evaluated != claims.failed:
        anchors = (*anchors, evaluated)
    observed = (
        evaluated
        if work.evaluated == observations.prefixes and evaluated is not None
        else match(observations.prefixes, receipts.observed_sha256, anchors)
    )
    if observed is not None:
        unobserved = declared - observed
    elif evaluated is not None and len(evaluated) + 1 == observations.prefixes:
        # The complete evaluated set belongs to the observation. Each tested
        # candidate would complete it, so a mismatch disproves that candidate.
        unobserved = claims.interrupted - evaluated
    else:
        unobserved = frozenset()
    return _Commitments(
        observed, evaluated, unobserved, observed is None and len(declared) == observations.prefixes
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

    evaluation_slots = _Slots(
        work.evaluated,
        eligible_failures,
        (disputed_failures & eligible_failures) | (disputed_pending & evaluated),
    )
    pending_slots = _Slots(
        work.attempted - work.evaluated, eligible_pending, eligible_pending & disputed_pending
    )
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
        proof.observed, proof.evaluated, _disputed_route_findings(claims, work, proof)
    )
