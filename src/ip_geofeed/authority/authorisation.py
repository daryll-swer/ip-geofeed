"""Decide whether a covering route within a third-party lease supports a row."""

from collections.abc import Iterable
from dataclasses import dataclass, field
from typing import Literal

from ip_geofeed.authority.evidence import Evidence
from ip_geofeed.authority.routing import RpkiState, Vrp
from ip_geofeed.domain.networks import Network, Span, net_key
from ip_geofeed.networking.deadlines import Deadline, FetchError


@dataclass
class _RouteChecks:
    area: Span
    lease: Span
    evidence: Evidence
    deadline: Deadline
    states: dict[Network, RpkiState | None] = field(default_factory=dict)
    unavailable: bool = False
    invalid: bool = False
    vrp_cover: Span | None = None

    def eligible(self, routes: Iterable[Network]) -> list[Network]:
        candidates = set()
        for route in routes:
            block = Span.of(route)
            if block.covers(self.area) and self.lease.covers(block):
                candidates.add(route)
        return sorted(candidates, key=net_key)

    def state(self, route: Network) -> RpkiState | None:
        if route not in self.states:
            try:
                state = self.evidence.rpki(route, self.deadline)
            except FetchError:
                self.unavailable = True
                state = None
            self.states[route] = state
            self.invalid |= state is not None and state not in {"valid", "not-found"}
        return self.states[route]

    def _remember_vrps(self, vrps: tuple[Vrp, ...]) -> None:
        # All relevant covering VRPs contain the row and are nested CIDRs, so
        # the least-specific span subsumes the rest for NotFound comparisons.
        for vrp in vrps:
            span = Span.of(vrp.prefix)
            if span.covers(self.area) and (self.vrp_cover is None or span.covers(self.vrp_cover)):
                self.vrp_cover = span

    def has_valid_vrp(self, prefix: Network) -> bool:
        # The row lookup enumerates covering VRPs, not necessarily a real announcement.
        try:
            discovery = self.evidence.rpki_evidence(prefix, self.deadline)
        except FetchError:
            self.unavailable = True
            return False
        self._remember_vrps(discovery.vrps)
        blocks = self.eligible(
            vrp.prefix for vrp in discovery.vrps if vrp.origin == self.evidence.asn
        )
        for block in blocks:
            try:
                verified = self.evidence.rpki_evidence(block, self.deadline)
            except FetchError:
                self.unavailable = True
                continue
            self._remember_vrps(verified.vrps)
            # This lookup is for the potential supporting block itself, not the geographic row.
            # NotFound contradicts the matching VRP that prompted this exact re-check.
            self.unavailable |= verified.state == "not-found"
            self.invalid |= verified.state not in {"valid", "not-found"}
            if verified.state == "valid" and any(
                vrp.prefix == block and vrp.origin == self.evidence.asn for vrp in verified.vrps
            ):
                return True
        return False

    def check_irr(self, prefix: Network) -> Literal["valid", "not-found"] | None:
        not_found = False
        for route in self.eligible(self.evidence.irr_routes(prefix, self.deadline)):
            state = self.state(route)
            if state == "valid":
                return "valid"
            if state == "not-found":
                not_found = True
        return "not-found" if not_found else None

    def conflicting_not_found(self) -> bool:
        # A covering VRP contradicts NotFound for any checked route, not
        # just IRR candidates. The IRR route can be a less specific parent.
        cover = self.vrp_cover
        return cover is not None and any(
            state == "not-found" and cover.covers(Span.of(route))
            for route, state in self.states.items()
        )


def supporting_route(
    prefix: Network,
    lease: Span,
    observed: tuple[Network, ...] | None,
    evidence: Evidence,
    deadline: Deadline,
) -> str:
    """Check authorised covering routes; raise FetchError for inconclusive evidence."""
    checks = _RouteChecks(Span.of(prefix), lease, evidence, deadline)
    for route in checks.eligible(observed or ()):
        if checks.state(route) == "valid":
            return "valid"
    have_unknown = "not-found" in checks.states.values()
    if checks.has_valid_vrp(prefix):
        return "valid"

    irr = checks.check_irr(prefix)
    if irr == "valid":
        return "valid"
    conflict = checks.conflicting_not_found()
    if irr == "not-found" and not (checks.unavailable or checks.invalid or conflict):
        # A registered route cannot cure invalid or unavailable routing evidence.
        return "irr"
    if checks.unavailable or observed is None:
        raise FetchError("lease-evidence-unavailable")
    if checks.invalid:
        return "invalid"
    if conflict:
        raise FetchError("lease-evidence-unavailable")
    return "no-irr" if have_unknown else "no-route"
