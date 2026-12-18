"""Parse registry network objects without treating references as destinations."""

import re
from collections.abc import Iterator
from dataclasses import dataclass, field
from urllib.parse import unquote_to_bytes, urlsplit

from ip_geofeed.domain.common import object_fields
from ip_geofeed.domain.networks import Network, Span, network
from ip_geofeed.networking.deadlines import FetchError

_RANGE_KEYS = frozenset({"inetnum", "inet6num", "netrange"})
_FIELDS = _RANGE_KEYS | {
    "source",
    "geofeed",
    "remarks",
    "comment",
    "nethandle",
}
_TOKEN = re.compile(r"[!-~]{1,8192}")
_ARIN_HANDLE = re.compile(r"NET(?:6)?-[A-Z0-9-]{1,100}")
type _Attributes = dict[str, list[str]]


class InvalidRecords(FetchError):
    """A returned record cannot be treated as evidence of absence."""


@dataclass(frozen=True)
class Registration:
    """One covering record. A malformed link is not an absent link."""

    span: Span
    # None means unusable, an empty set means no link. Decide relevance by
    # range first, so a broken link on a broader record cannot mask this one.
    urls: frozenset[str] | None = field(repr=False)
    handle: str | None = field(default=None, repr=False)


def _text(value: object) -> str:
    if not isinstance(value, str):
        raise ValueError
    return value


def _token(value: object) -> str:
    text = _text(value)
    if not _TOKEN.fullmatch(text):
        raise ValueError
    return text


def _check_context(value: object, span: Span) -> None:
    # RFC 9083 section 4.2: value is the context URI, not the feed URL.
    # An /ip/ lookup can name a smaller query than the returned network,
    # but the network must cover it. Other URI forms carry no known range.
    uri = urlsplit(_token(value))
    if uri.scheme and uri.scheme not in ("http", "https"):
        return
    # Only the IP operand needs to be ASCII, not arbitrary URI octets.
    path = unquote_to_bytes(uri.path)
    _, marker, resource = (b"/" + path.lower()).rpartition(b"/ip/")
    if not marker:
        return
    query = network(resource.removesuffix(b"/").decode("ascii"))
    if not span.covers(Span.of(query)):
        raise ValueError


def _rdap_links(links: object, span: Span) -> Iterator[str]:
    if not isinstance(links, list) or len(links) > 128:
        raise ValueError
    for item in links:
        link = object_fields(item)
        if _token(link["rel"]).lower() != "geofeed":
            continue
        _check_context(link["value"], span)
        if link.get("type", "application/geofeed+csv") != "application/geofeed+csv":
            raise ValueError
        yield _token(link["href"])


def parse_rdap(fields: dict[str, object], area: Span) -> Registration:
    """Require a top-level IP network covering the full CIDR (RFC 9082)."""
    try:
        span = Span.parse(_text(fields["startAddress"]), _text(fields["endAddress"]))
        if fields["objectClassName"] != "ip network" or not span.covers(area):
            raise ValueError
        handle = None
        if "handle" in fields:
            handle = _text(fields["handle"])
            if not handle.strip() or len(handle) > 8192 or not handle.isprintable():
                raise ValueError
    except KeyError, ValueError:
        raise InvalidRecords("invalid-rdap-network") from None
    try:
        urls = frozenset(_rdap_links(fields.get("links", []), span))
    except KeyError, ValueError:
        urls = None
    return Registration(span, urls, handle)


def _continuation(attrs: _Attributes, previous: str, row: str) -> None:
    if previous not in attrs:
        return
    attrs[previous][-1] += "\n" + row[1:].strip()
    if len(attrs[previous][-1]) > 8192:
        raise InvalidRecords("whois-attribute-limit")


def _whois_objects(text: str) -> Iterator[_Attributes]:
    # Blank lines delimit objects. Continuations cannot introduce an attribute.
    attrs: _Attributes = {}
    previous = ""
    for row in text.split("\n"):
        row = row.removesuffix("\r")
        if len(row) > 8192:
            raise InvalidRecords("whois-line-limit")
        if row.startswith(("%", "#")):
            continue
        if not row.strip():
            if attrs:
                yield attrs
            attrs, previous = {}, ""
        elif row[0].isspace() or row.startswith("+"):
            _continuation(attrs, previous, row)
        else:
            key, sep, value = row.partition(":")
            previous = key.lower() if sep else ""
            if previous in _FIELDS:
                attrs.setdefault(previous, []).append(value.strip(" \t"))
    if attrs:
        yield attrs


def _scalar(attrs: _Attributes, key: str) -> str:
    (value,) = attrs[key]
    return value


def _cidr(value: str, *, abbreviated: bool) -> Network:
    # LACNIC publishes IPv4 ranges such as 190.112.52/24.
    addr, sep, length = value.partition("/")
    if not sep:
        raise ValueError
    if abbreviated and re.fullmatch(r"[0-9]{1,3}(?:\.[0-9]{1,3}){0,2}", addr):
        addr += ".0" * (3 - addr.count("."))
    return network(f"{addr}/{length}")


def _whois_span(attrs: _Attributes, key: str, rir: str) -> Span:
    if (key == "netrange") != (rir == "ARIN"):
        raise ValueError
    value = _scalar(attrs, key).partition("#")[0].strip()
    if key == "netrange" or "-" in value:
        first, last = re.split(r"\s*-\s*", value)
        span = Span.parse(first, last)
    else:
        span = Span.of(_cidr(value, abbreviated=rir == "LACNIC"))
    if (key == "inet6num" and span.version != 6) or (
        key == "inetnum" and span.version != 4 and rir != "LACNIC"
    ):
        raise ValueError
    return span


def _whois_links(attrs: _Attributes, rir: str) -> frozenset[str]:
    # RFC 9632: prefer the explicit attribute over remarks in the same object.
    if "geofeed" in attrs:
        return frozenset(map(_token, attrs["geofeed"]))
    comments = attrs.get("comment" if rir == "ARIN" else "remarks", [])
    urls = set()
    for comment in comments:
        lines = comment.split("\n") if rir == "ARIN" else (comment,)
        for line in lines:
            if line.startswith("Geofeed "):
                urls.add(_token(line.removeprefix("Geofeed ")))
            elif re.match(r"Geofeed(?:\s|$)", line):
                # A bare or continued marker is not an unrelated remark.
                raise ValueError
            elif rir == "ARIN" and line.startswith("geofeed:"):
                urls.add(_token(line.removeprefix("geofeed:").lstrip(" ")))
    return frozenset(urls)


def _whois_record(attrs: _Attributes, span: Span, rir: str) -> Registration:
    if "source" in attrs and _scalar(attrs, "source").partition("#")[0].strip() != rir:
        raise ValueError
    handle = None
    if rir == "ARIN" and "nethandle" in attrs:
        handle = _scalar(attrs, "nethandle") or None
        if handle and not _ARIN_HANDLE.fullmatch(handle):
            raise ValueError
    try:
        urls = _whois_links(attrs, rir)
    except ValueError:
        urls = None
    return Registration(span, urls, handle)


def parse_whois(text: str, rir: str, listed: Span) -> tuple[Registration, ...]:
    """Keep only network records covering the whole CSV row."""
    records: set[Registration] = set()
    saw_network = False
    try:
        for count, attrs in enumerate(_whois_objects(text), 1):
            if count > 1024:
                raise InvalidRecords("whois-object-limit")
            keys = attrs.keys() & _RANGE_KEYS
            if not keys:
                continue
            (key,) = keys
            span = _whois_span(attrs, key, rir)
            saw_network = True
            if span.version != listed.version:
                raise InvalidRecords("whois-insufficient-coverage")
            if span.covers(listed):
                records.add(_whois_record(attrs, span, rir))
    except KeyError, ValueError:
        raise InvalidRecords("invalid-whois-network") from None
    if not saw_network:
        raise FetchError("whois-no-network")
    # An error before or after records can mean a partial reply. Treating
    # this as an outage would let RDAP silently override those records.
    if re.search(r"^%[^\S\n]*ERROR\b", text, re.MULTILINE | re.IGNORECASE):
        raise InvalidRecords("whois-service-error")
    if not records:
        raise InvalidRecords("whois-insufficient-coverage")
    return tuple(records)
