"""Read and corroborate APNIC registration and geofeed references."""

import re
from dataclasses import dataclass
from datetime import datetime

from ip_geofeed.authority.asn import as_number
from ip_geofeed.authority.rpsl import Attributes, apnic_source, rpsl_objects, scalar
from ip_geofeed.domain.common import timestamp
from ip_geofeed.domain.networks import Network, Span, network
from ip_geofeed.networking.addresses import url_target
from ip_geofeed.networking.deadlines import Deadline, FetchError
from ip_geofeed.networking.transport import Transport, decode_json

_RDAP = "https://rdap.apnic.net"
_API_LIMIT = 8 * 1024 * 1024
# Whitespace, C0/C1 controls and DEL are invalid in a relation token or URI.
_INVALID_REL = re.compile(r"[\s\x00-\x1f\x7f-\x9f]")


@dataclass(frozen=True)
class Registration:
    """Registry identity and references for one exact address range."""

    span: Span
    registrant: str | None
    urls: tuple[str, ...]
    updated: datetime | None = None
    missing_media: bool = False


def _rdap_object(value: object) -> dict[str, object]:
    if not isinstance(value, dict) or not all(isinstance(key, str) for key in value):
        raise ValueError
    return value


def _rdap_string(value: object) -> str:
    if not isinstance(value, str) or not value:
        raise ValueError
    return value


def _registrant(value: dict[str, object]) -> str | None:
    entities = value.get("entities", [])
    if not isinstance(entities, list) or len(entities) > 256:
        raise ValueError
    handles: set[str] = set()
    for item in entities:
        entity = _rdap_object(item)
        roles = entity.get("roles")
        if not isinstance(roles, list) or not all(isinstance(role, str) for role in roles):
            raise ValueError
        if "registrant" in roles:
            handle = entity["handle"]
            if not isinstance(handle, str) or not re.fullmatch(
                r"[A-Za-z0-9][A-Za-z0-9_-]{0,127}", handle
            ):
                raise ValueError
            handles.add(handle.upper())
    if len(handles) > 1:
        raise FetchError("contradictory-rdap-registrants")
    return next(iter(handles), None)


def _rdap_links(links: object) -> tuple[tuple[str, ...], bool]:
    if not isinstance(links, list) or len(links) > 128:
        raise ValueError
    urls: list[str] = []
    missing_media = False
    for item in links:
        link = _rdap_object(item)
        rel = _rdap_string(link["rel"])
        value = _rdap_string(link["value"])
        href = _rdap_string(link["href"])
        if _INVALID_REL.search(rel):
            raise ValueError
        # Registered relations compare case-insensitively; leave unrelated links opaque.
        if not rel.isascii() or rel.lower() != "geofeed":
            continue
        if len(value) > 8192 or len(href) > 8192:
            raise ValueError
        if "type" not in link:
            missing_media = True
        elif link["type"] != "application/geofeed+csv":
            raise ValueError
        urls.append(href)
    return tuple(urls), missing_media


def parse_rdap(value: object, query: Network) -> Registration:
    """Require RDAP to cover the full query; expose only classified failures."""
    try:
        fields = _rdap_object(value)
        span = Span.parse(_rdap_string(fields["startAddress"]), _rdap_string(fields["endAddress"]))
        if fields["objectClassName"] != "ip network" or not span.covers(Span.of(query)):
            raise ValueError
        urls, missing_media = _rdap_links(fields.get("links", []))
        return Registration(span, _registrant(fields), urls, missing_media=missing_media)
    except KeyError, ValueError:
        raise FetchError("malformed-rdap-network") from None


def _whois_span(obj: Attributes) -> Span:
    if "inetnum" in obj:
        first, last = re.split(r"\s*-\s*", scalar(obj, "inetnum"))
        span = Span.parse(first, last)
        if span.version != 4 or "inet6num" in obj:
            raise ValueError
    else:
        span = Span.of(network(scalar(obj, "inet6num")))
        if span.version != 6:
            raise ValueError
    return span


def whois_ranges(text: str) -> list[Registration]:
    """Parse APNIC address objects, preferring the explicit geofeed attribute."""
    result: list[Registration] = []
    try:
        for obj in rpsl_objects(text):
            if not ({"inetnum", "inet6num"} & obj.keys()) or not apnic_source(obj):
                continue
            span = _whois_span(obj)
            urls = obj.get("geofeed", []) or [
                match[1]
                for remark in obj.get("remarks", [])
                if (match := re.fullmatch(r"geofeed[ \t]+(\S+)", remark, re.IGNORECASE))
            ]
            org = scalar(obj, "org").upper() if "org" in obj else None
            updated = timestamp(scalar(obj, "last-modified")) if "last-modified" in obj else None
            result.append(Registration(span, org, tuple(urls), updated))
    except KeyError, ValueError:
        raise FetchError("malformed-whois-registration") from None
    return result


def fetch_rdap(query: Network, transport: Transport, deadline: Deadline) -> Registration:
    """Read one IP registration from the fixed APNIC endpoint."""
    response = transport.get(f"{_RDAP}/ip/{query}", deadline, limit=_API_LIMIT, fixed=True)
    return parse_rdap(decode_json(response), query)


def fetch_as_registrant(asn: int, transport: Transport, deadline: Deadline) -> str:
    """Require a single RDAP registrant whose autnum covers the ASN."""
    value: object = decode_json(
        transport.get(f"{_RDAP}/autnum/{asn}", deadline, limit=_API_LIMIT, fixed=True)
    )
    try:
        fields = _rdap_object(value)
        if fields["objectClassName"] != "autnum" or not as_number(
            fields["startAutnum"]
        ) <= asn <= as_number(fields["endAutnum"]):
            raise ValueError
        identity = _registrant(fields)
    except KeyError, ValueError:
        raise FetchError("malformed-rdap-autnum") from None
    if identity is None:
        raise FetchError("missing-as-registrant")
    return identity


def covering_ranges(
    prefix: Network, transport: Transport, deadline: Deadline
) -> list[Registration]:
    """Read WHOIS ancestors and require each to cover the entire prefix."""
    area = Span.of(prefix)
    kind = "inetnum" if prefix.version == 4 else "inet6num"
    ancestors = whois_ranges(transport.whois(f"-L -r -T {kind} {prefix}", deadline))
    if not ancestors or any(not item.span.covers(area) for item in ancestors):
        raise FetchError("missing-whois-coverage")
    return ancestors


def child_ranges(envelope: Span, transport: Transport, deadline: Deadline) -> list[Registration]:
    """Query the enclosing range, including non-CIDR children crossing a row boundary."""
    kind = "inetnum" if envelope.version == 4 else "inet6num"
    children = whois_ranges(transport.whois(f"-M -r -T {kind} {envelope.query()}", deadline))
    if any(child.span == envelope or not envelope.covers(child.span) for child in children):
        raise FetchError("whois-child-range-conflict")
    return children


def _reference(reg: Registration, transport: Transport) -> str | None:
    urls = {url_target(value, transport.ports).url for value in reg.urls}
    if len(urls) > 1:
        raise FetchError("ambiguous-registry-reference")
    return next(iter(urls), None)


def _whois_reference(local: list[Registration], transport: Transport) -> str | None:
    with_ref = [row for row in local if row.urls]
    if not with_ref:
        return None
    dates = [row.updated for row in with_ref if row.updated is not None]
    # Without an ordering timestamp, distinct equal-range records are ambiguous.
    newest = max(dates) if len(dates) == len(with_ref) else None
    applicable = [row for row in with_ref if newest is None or row.updated == newest]
    choices = {_reference(row, transport) for row in applicable}
    if len(choices) > 1:
        raise FetchError("ambiguous-registry-reference")
    return next(iter(choices))


def merge_reference(
    remote: Registration, local: list[Registration], transport: Transport
) -> str | None:
    """Select a reference only if equal-range RDAP and WHOIS evidence agrees."""
    identities = {row.registrant for row in local if row.registrant is not None}
    if len(identities) > 1 or (identities and remote.registrant not in identities):
        raise FetchError("rdap-whois-registrant-conflict")
    remote_ref = _reference(remote, transport)
    local_ref = _whois_reference(local, transport)
    if remote_ref and local_ref and remote_ref != local_ref:
        raise FetchError("rdap-whois-reference-conflict")
    if local_ref and not remote_ref and not remote.registrant:
        raise FetchError("missing-reference-registrant")
    return remote_ref or local_ref
