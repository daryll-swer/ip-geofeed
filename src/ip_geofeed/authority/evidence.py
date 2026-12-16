"""Coordinate APNIC and RIPEstat evidence scoped to one discovery or audit."""

from ip_geofeed.authority.registration import (
    Registration,
    child_ranges,
    covering_ranges,
    fetch_as_registrant,
    fetch_rdap,
)
from ip_geofeed.authority.routing import (
    Observation,
    Rpki,
    RpkiState,
    fetch_irr_routes,
    fetch_observations,
    fetch_rpki,
)
from ip_geofeed.domain.networks import Network, Span
from ip_geofeed.networking.deadlines import Deadline, FetchError
from ip_geofeed.networking.transport import Transport


class Evidence:
    """Provide corroborated registry and routing evidence with scoped caches."""

    def __init__(self, transport: Transport, asn: int) -> None:
        """Start with empty caches for this transport and origin ASN."""
        self.transport, self._asn = transport, asn
        self.rdap_cache: dict[Network, Registration] = {}
        self.child_cache: dict[Span, list[Registration]] = {}
        self.rpki_cache: dict[Network, Rpki] = {}

    @property
    def asn(self) -> int:
        """Bind the route-only RPKI cache to its original origin."""
        return self._asn

    def rdap(self, query: Network, deadline: Deadline) -> Registration:
        """Read or reuse a successful RDAP result for this query."""
        if query not in self.rdap_cache:
            self.rdap_cache[query] = fetch_rdap(query, self.transport, deadline)
        return self.rdap_cache[query]

    def as_registrant(self, deadline: Deadline) -> str:
        """Read the authoritative ASN registrant."""
        return fetch_as_registrant(self.asn, self.transport, deadline)

    def ranges(
        self, prefix: Network, deadline: Deadline
    ) -> tuple[list[Registration], Registration]:
        """Find overlapping registrations and corroborate the closest covering range."""
        rdap = self.rdap(prefix, deadline)
        ancestors = covering_ranges(prefix, self.transport, deadline)
        envelope = min((reg.span for reg in ancestors), key=lambda span: span.last - span.first)
        if rdap.span != envelope:
            raise FetchError("rdap-whois-range-conflict")
        if envelope not in self.child_cache:
            self.child_cache[envelope] = child_ranges(envelope, self.transport, deadline)
        area = Span.of(prefix)
        return ancestors + [r for r in self.child_cache[envelope] if r.span.overlaps(area)], rdap

    def corroborate(self, span: Span, deadline: Deadline) -> Registration:
        """Require an exact RDAP range match for the WHOIS object."""
        # RDAP CIDR lookups cover whole CIDRs, not just their first address.
        for block in sorted(span.blocks(), key=lambda item: item.prefixlen)[:32]:
            result = self.rdap(block, deadline)
            if result.span == span:
                return result
            if not span.covers(result.span):
                break
        raise FetchError("rdap-whois-range-conflict")

    def irr_routes(self, prefix: Network, deadline: Deadline) -> set[Network]:
        """Return covering APNIC route objects registered to this ASN."""
        return fetch_irr_routes(prefix, self.asn, self.transport, deadline)

    def observations(self, deadline: Deadline) -> Observation:
        """Read and validate a fresh RIS snapshot."""
        return fetch_observations(self.asn, self.transport, deadline)

    def rpki_evidence(self, route: Network, deadline: Deadline) -> Rpki:
        """Read or reuse successful RPKI evidence for this actual route length."""
        if route not in self.rpki_cache:
            self.rpki_cache[route] = fetch_rpki(route, self.asn, self.transport, deadline)
        return self.rpki_cache[route]

    def rpki(self, route: Network, deadline: Deadline) -> RpkiState:
        """Return just the checked route's RPKI state."""
        return self.rpki_evidence(route, deadline).state
