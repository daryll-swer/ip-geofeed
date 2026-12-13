"""Decide whether a covering route within a third-party lease supports a row."""

from collections.abc import Iterable
from dataclasses import dataclass, field

from ip_geofeed.authority.evidence import Evidence
from ip_geofeed.domain.networks import Network, Span, net_key
from ip_geofeed.networking.deadlines import Deadline, FetchError


@dataclass
class _RouteChecks:
    area: Span
    lease: Span
    evidence: Evidence
    deadline: Deadline
    states: dict[Network, str | None] = field(default_factory=dict)
    unavailable: bool = False
    invalid: bool = False

    def eligible(self, routes: Iterable[Network]) -> list[Network]:
        candidates = set()
        for route in routes:
            block = Span.of(route)
            if block.covers(self.area) and self.lease.covers(block):
                candidates.add(route)
        return sorted(candidates, key=net_key)

    def state(self, route: Network) -> str | None:
        if route not in self.states:
            try:
                state = self.evidence.rpki(route, self.deadline)
            except FetchError:
                self.unavailable = True
                state = None
            self.states[route] = state
            self.invalid |= state is not None and state.startswith("invalid-")
        return self.states[route]

    def has_valid_vrp(self, prefix: Network) -> bool:
        # The row lookup enumerates covering VRPs, not necessarily a real announcement.
        try:
            discovery = self.evidence.rpki_evidence(prefix, self.deadline)
        except FetchError:
            self.unavailable = True
            return False
        blocks = self.eligible(
            vrp.prefix for vrp in discovery.vrps if vrp.origin == self.evidence.asn
        )
        for block in blocks:
            try:
                verified = self.evidence.rpki_evidence(block, self.deadline)
            except FetchError:
                self.unavailable = True
                continue
            if verified.state == "valid" and any(
                vrp.prefix == block and vrp.origin == self.evidence.asn for vrp in verified.vrps
            ):
                return True
        return False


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

    irr_not_found = False
    for route in checks.eligible(evidence.irr_routes(prefix, deadline)):
        state = checks.state(route)
        if state == "valid":
            return "valid"
        irr_not_found |= state == "not-found"
    if irr_not_found and not (checks.unavailable or checks.invalid):
        # A registered route cannot cure invalid or unavailable routing evidence.
        return "irr"
    if checks.unavailable or observed is None:
        raise FetchError("lease-evidence-unavailable")
    if checks.invalid:
        return "invalid"
    return "no-irr" if have_unknown else "no-route"
