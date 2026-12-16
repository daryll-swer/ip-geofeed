"""Extract bounded APNIC WHOIS objects used by registration and IRR."""

import re

from ip_geofeed.networking.deadlines import FetchError

type Attributes = dict[str, list[str]]

_KEYS = {
    "inetnum",
    "inet6num",
    "route",
    "route6",
    "source",
    "org",
    "origin",
    "geofeed",
    "last-modified",
    "remarks",
}


class _Objects:
    def __init__(self) -> None:
        self.current: Attributes = {}
        self.objects: list[Attributes] = []
        self.known_empty = False
        self.previous: str | None = None
        self.apnic_header = False

    def finish(self) -> None:
        if self.previous is not None:
            # Keep object boundaries even when none of its attributes are
            # recognised, so a malformed object cannot simulate no entries.
            self.objects.append(self.current)
            self.current = {}
            if len(self.objects) > 1024:
                raise FetchError("whois-object-limit")

    def comment(self, row: str) -> None:
        self.apnic_header |= bool(re.search(r"\bAPNIC\b", row, re.IGNORECASE))
        if re.match(r"^%\s*ERROR\b", row, re.IGNORECASE):
            if not re.match(r"^%\s*ERROR:101:", row, re.IGNORECASE):
                raise FetchError("whois-service-error")
            self.known_empty = True

    def attribute(self, row: str) -> None:
        if row[0].isspace() or row.startswith("+"):
            if self.previous is None:
                raise FetchError("malformed-whois-response")
            if self.previous in self.current:
                self.current[self.previous][-1] += "\n" + row[1:].strip()
                if len(self.current[self.previous][-1]) > 8192:
                    raise FetchError("whois-attribute-limit")
            return
        key, sep, value = row.partition(":")
        if not sep or not re.fullmatch(r"[A-Za-z0-9-]+", key):
            raise FetchError("malformed-whois-response")
        self.previous = key.lower()
        if self.previous in _KEYS:
            self.current.setdefault(self.previous, []).append(value.strip())


def rpsl_objects(text: str) -> list[Attributes]:
    """Parse bounded objects; accept only explicit APNIC no-entry results as empty."""
    parsed = _Objects()
    for row in text.splitlines():
        if len(row) > 8192:
            raise FetchError("whois-line-limit")
        if row.startswith("%"):
            parsed.comment(row)
        elif not row.strip():
            parsed.finish()
            parsed.previous = None
        else:
            parsed.attribute(row)
    parsed.finish()
    if parsed.known_empty and not parsed.objects:
        return []
    if not parsed.objects or parsed.known_empty or not parsed.apnic_header:
        raise FetchError("malformed-whois-response")
    return parsed.objects


def scalar(attrs: Attributes, key: str) -> str:
    """Read exactly one value for a singleton attribute."""
    values = attrs[key]
    if len(values) != 1:
        raise ValueError
    return values[0]


def apnic_source(attrs: Attributes) -> bool:
    """Require an APNIC source, ignoring its trailing comment."""
    source = scalar(attrs, "source").partition("#")[0].strip()
    if not source:
        raise ValueError
    return source == "APNIC"
