"""Pure parsing of managed and independent feed bytes."""

import csv
import io
import re
import unicodedata
from collections.abc import Callable
from dataclasses import dataclass

from ip_geofeed.domain.common import BODY_LIMIT, InputError
from ip_geofeed.domain.networks import Network, network
from ip_geofeed.geofeed.geography import known_country, known_subdivision

type Location = tuple[str, str, str, str]
type _Warnings = list[tuple[str, int]]
_CSV_FIELD = re.compile(r'(?:"(?:[^"]|"")*"|[^,"]*)(?=,|$)')


@dataclass(frozen=True)
class Feed:
    """Canonical prefixes and locations, with ordered public warnings."""

    rows: dict[Network, Location]
    warnings: tuple[tuple[str, int], ...]


def _decode(raw: bytes, own: bool) -> tuple[str, bool]:
    if len(raw) > BODY_LIMIT:
        raise InputError("input-size-limit", severity="incomplete")
    if raw.startswith(b"\xef\xbb\xbf"):
        raise InputError("utf8-bom")
    try:
        content = raw.decode("utf-8")
    except UnicodeDecodeError:
        raise InputError("invalid-utf8") from None
    without_crlf = raw.replace(b"\r\n", b"")
    if b"\r" in without_crlf:
        raise InputError("bare-cr")
    lf_only = b"\n" in without_crlf
    if own and lf_only:
        raise InputError("publication-requires-crlf")
    return content, lf_only


def _fields(value: str, number: int, warnings: _Warnings) -> list[str]:
    if len(value) > 128 * 1024:
        raise InputError(f"line {number}: record-size-limit", severity="incomplete")
    if any(unicodedata.category(char) == "Cc" for char in value):
        raise InputError(f"line {number}: control-character")
    try:
        # csv.reader accepts stray quotes inside unquoted fields.
        pos = 0
        while pos < len(value):
            field = _CSV_FIELD.match(value, pos)
            if field is None:
                raise csv.Error
            pos = field.end() + 1
        fields = next(csv.reader([value], strict=True))
    except csv.Error:
        raise InputError(f"line {number}: invalid-csv") from None
    if len(fields) < 5:
        warnings.append(("omitted-fields", number))
    elif len(fields) > 5:
        # RFC 8805 requires consumers to ignore future fields.
        warnings.append(("extra-fields-ignored", number))
    return (fields + [""] * 5)[:5]


def _normalise_codes(country: str, region: str, number: int) -> tuple[str, str]:
    country, region = country.strip(), region.strip()
    if country and not re.fullmatch(r"[A-Za-z]{2}", country):
        raise InputError(f"line {number}: invalid-country")
    if region and not re.fullmatch(r"[A-Za-z]{2}-[A-Za-z0-9]{1,3}", region):
        raise InputError(f"line {number}: invalid-subdivision")
    return country.upper(), region.upper()


def _location(location: Location, number: int, warnings: _Warnings) -> Location:
    country, region, city, postal = location
    country, region = _normalise_codes(country, region, number)
    if country == "ZZ" and not (region or city or postal):
        warnings.append(("legacy-blank-country", number))
        country = ""
    elif country and not known_country(country):
        raise InputError(f"line {number}: unknown-country")
    if region and not known_subdivision(region):
        raise InputError(f"line {number}: unknown-subdivision")
    if country and region and not region.startswith(country + "-"):
        raise InputError(f"line {number}: inconsistent-subdivision")
    if "," in city or "," in postal:
        warnings.append(("comma-in-locality", number))
    return country, region, city, postal


def _prefix(
    prefix: str, number: int, rows: dict[Network, Location], warnings: _Warnings
) -> Network:
    try:
        key = network(prefix.strip())
    except ValueError:
        raise InputError(f"line {number}: invalid-prefix") from None
    if key in rows:
        raise InputError(f"line {number}: duplicate-prefix")
    if len(rows) >= 500_000:
        raise InputError("row-count-limit", severity="incomplete")
    if prefix != str(key) and key.version == 6 and "/" in prefix:
        warnings.append(("noncanonical-ipv6", number))
    return key


def parse_feed(raw: bytes, *, own: bool, check_budget: Callable[[], float] | None = None) -> Feed:
    """Parse bytes; managed feeds require CRLF and a budget callback may stop parsing."""
    content, lf_only = _decode(raw, own)
    rows: dict[Network, Location] = {}
    warnings: _Warnings = [("lf-line-ending", 0)] if lf_only else []
    for number, physical in enumerate(io.StringIO(content, newline="\n"), 1):
        if check_budget is not None and number % 128 == 1:
            check_budget()
        line = physical.removesuffix("\n").removesuffix("\r")
        value = line.partition("#")[0]
        if not value.strip():
            continue
        prefix, country, region, city, postal = _fields(value, number, warnings)
        key = _prefix(prefix, number, rows, warnings)
        rows[key] = _location((country, region, city, postal), number, warnings)
    if not rows:
        raise InputError("empty-feed")
    if check_budget is not None:
        check_budget()
    return Feed(rows, tuple(warnings))
