"""Check literal geofeed registrations for individual IPv4 and IPv6 prefixes."""

from dataclasses import dataclass
from itertools import pairwise
from typing import Literal

from ip_geofeed.domain.networks import Network, Span
from ip_geofeed.networking.deadlines import Deadline, FetchError
from ip_geofeed.networking.transport import Transport, UnconfirmedTarget, decode_json
from ip_geofeed.registry._bootstrap import (
    IANA,
    Bootstrap,
    Service,
    parse_bootstrap,
    select_service,
)
from ip_geofeed.registry._records import InvalidRecords, Registration, parse_rdap, parse_whois

__all__ = ["Check", "Registry"]

_BOOTSTRAP_LIMIT = 64 * 1024
_RDAP_LIMIT = 2 * 1024 * 1024
_WHOIS_HOSTS = {
    "AFRINIC": "whois.afrinic.net",
    "APNIC": "whois.apnic.net",
    "ARIN": "whois.arin.net",
    "LACNIC": "whois.lacnic.net",
    "RIPE": "whois.ripe.net",
}
type _Status = Literal["match", "missing", "mismatch", "conflict", "incomplete"]


@dataclass(frozen=True)
class Check:
    """Public-safe registry decision for a single listed CIDR."""

    rir: str
    source: str
    covering: Span | None
    status: _Status
    reason: str


def _source(*, rdap: bool, whois: bool) -> str:
    if rdap == whois:
        return "RDAP+WHOIS"
    return "RDAP" if rdap else "WHOIS"


def _decide(
    rir: str, rdap: Registration | None, whois: tuple[Registration, ...], expected: str
) -> Check:
    """Choose the closest covering network before considering any URLs."""
    records = (*whois, rdap) if rdap else whois
    source = _source(rdap=rdap is not None, whois=bool(whois))
    if not records:
        return Check(rir, source, None, "incomplete", "registry-source-unavailable")

    # A span can be an irregular inclusive range. Crossing ranges are not
    # evidence of a more-specific registration, even if one is smaller.
    spans = sorted({r.span for r in records}, key=lambda s: s.last - s.first)
    if any(not larger.covers(smaller) for smaller, larger in pairwise(spans)):
        return Check(rir, source, None, "conflict", "registry-range-conflict")
    span = spans[0]
    if rir == "ARIN":
        handles = {r.handle for r in records if r.span == span and r.handle}
        if len(handles) > 1 or any(r.span != span and r.handle in handles for r in records):
            return Check(rir, source, span, "conflict", "arin-network-conflict")

    return _compare_links(rir, span, rdap, whois, expected)


def _compare_links(
    rir: str, span: Span, rdap: Registration | None, whois: tuple[Registration, ...], expected: str
) -> Check:
    """Either protocol may supply the link, but only at the selected range."""
    remote = rdap.urls if rdap and rdap.span == span else frozenset()
    local = {r.urls for r in whois if r.span == span}
    if remote is None:
        return Check(rir, "RDAP", span, "incomplete", "invalid-rdap-network")
    if len(local) > 1:
        return Check(rir, "WHOIS", span, "conflict", "registry-reference-conflict")

    links = next(iter(local), frozenset())
    if links is None:
        return Check(rir, "WHOIS", span, "incomplete", "invalid-whois-network")
    if not remote and not links:
        source = _source(rdap=rdap is not None, whois=bool(whois))
        if rdap and whois:
            return Check(rir, source, span, "missing", "registry-url-missing")
        return Check(rir, source, span, "incomplete", "registry-source-unavailable")

    source = _source(rdap=bool(remote), whois=bool(links))
    references = remote | links
    if len(references) > 1:
        return Check(rir, source, span, "conflict", "registry-reference-conflict")
    if expected in references:
        return Check(rir, source, span, "match", "registry-url-match")
    return Check(rir, source, span, "mismatch", "registry-url-mismatch")


def _whois_query(rir: str, prefix: Network) -> str:
    if rir == "ARIN":
        return f"+ r {prefix}"
    if rir == "LACNIC":
        return str(prefix)
    kind = "inetnum" if prefix.version == 4 else "inet6num"
    return f"-r -T {kind} {prefix}"


class Registry:
    """Collect bounded WHOIS and RDAP observations for one run; never fetch a geofeed."""

    def __init__(self, transport: Transport) -> None:
        self._transport = transport
        self._bootstrap: dict[int, Bootstrap | None] = {}

    def _service(self, prefix: Network, deadline: Deadline) -> Service:
        version = prefix.version
        if version not in self._bootstrap:
            try:
                response = self._transport.get(
                    f"https://{IANA}/rdap/ipv{version}.json",
                    deadline,
                    limit=_BOOTSTRAP_LIMIT,
                    fixed=True,
                )
                self._bootstrap[version] = parse_bootstrap(decode_json(response), version)
            except ValueError, FetchError:
                self._bootstrap[version] = None
        table = self._bootstrap[version]
        if table is None:
            raise FetchError("bootstrap-unavailable")
        return select_service(table, prefix)

    def _rdap(
        self, service: Service, prefix: Network, deadline: Deadline
    ) -> tuple[str, Registration | None]:
        # Transfers may change the RIR, never the query. Accept only the
        # same resource at a vetted base in this family's IANA table.
        resource = f"ip/{prefix}"
        table = self._bootstrap[prefix.version]
        if table is None:
            raise FetchError("bootstrap-unavailable")
        targets = {entry.base + resource: entry.rir for entry in table.values() if entry}
        response = self._transport.get(
            service.base + resource,
            deadline,
            limit=_RDAP_LIMIT,
            allowed_urls=frozenset(targets),
        )
        rir = targets.get(response.url)
        if rir is None:
            raise InvalidRecords("rdap-unvetted-origin")
        if response.status != 200:
            return rir, None
        try:
            fields = decode_json(response)
        except FetchError:
            raise InvalidRecords("invalid-rdap-json") from None
        return rir, parse_rdap(fields, Span.of(prefix))

    def check(self, prefix: Network, expected: str, deadline: Deadline) -> Check:
        """Query only the listed CIDR, never a parent or the observed URL."""
        deadline.remaining()
        try:
            service = self._service(prefix, deadline)
        except FetchError as exc:
            return Check("IANA", "IANA", None, "incomplete", exc.code)
        rir = service.rir
        rdap = None
        try:
            # Transfers can change authority. Compare WHOIS from the final
            # RDAP RIR rather than from the bootstrap RIR.
            # Leave time for WHOIS if the RDAP exchange times out.
            rir, rdap = self._rdap(service, prefix, deadline.child(deadline.remaining() / 2))
        except (InvalidRecords, UnconfirmedTarget) as exc:
            return Check(rir, "RDAP", None, "incomplete", exc.code)
        except FetchError:
            # No transfer was observed. The bootstrap RIR's WHOIS may
            # still provide the reference during an ordinary RDAP outage.
            pass
        try:
            text = self._transport.whois(
                _WHOIS_HOSTS[rir],
                _whois_query(rir, prefix),
                deadline.child(deadline.remaining() / 2),
            )
            whois = parse_whois(text, rir, Span.of(prefix))
        except InvalidRecords as exc:
            return Check(rir, "WHOIS", None, "incomplete", exc.code)
        except FetchError:
            whois = ()
        deadline.remaining()
        return _decide(rir, rdap, whois, expected)
