"""Read RFC 8805 CSV syntax and canonical prefixes without geography tables."""

import csv
import io
import re
import unicodedata
from collections.abc import Callable, Iterator

from ip_geofeed.domain.common import BODY_LIMIT, InputError
from ip_geofeed.domain.networks import Network, network

type Warnings = list[tuple[str, int]]
_CSV_FIELD = re.compile(r'(?:"(?:[^"]|"")*"|[^,"]*)(?=,|$)')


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


def _fields(value: str, number: int, warnings: Warnings) -> list[str]:
    if len(value) > 128 * 1024:
        raise InputError("record-size-limit", line=number, severity="incomplete")
    if any(unicodedata.category(char) == "Cc" for char in value):
        raise InputError("control-character", line=number)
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
        raise InputError("invalid-csv", line=number) from None
    if len(fields) < 5:
        warnings.append(("omitted-fields", number))
    elif len(fields) > 5:
        # RFC 8805 requires consumers to ignore future fields.
        warnings.append(("extra-fields-ignored", number))
    return (fields + [""] * 5)[:5]


def _prefix(prefix: str, number: int, seen: set[Network], warnings: Warnings) -> Network:
    try:
        key = network(prefix.strip())
    except ValueError:
        raise InputError("invalid-prefix", line=number) from None
    if key in seen:
        raise InputError("duplicate-prefix", line=number)
    if len(seen) >= 500_000:
        raise InputError("row-count-limit", severity="incomplete")
    if prefix != str(key) and key.version == 6 and "/" in prefix:
        warnings.append(("noncanonical-ipv6", number))
    return key


def feed_records(
    raw: bytes, *, own: bool, warnings: Warnings, check_budget: Callable[[], float] | None = None
) -> Iterator[tuple[int, Network, tuple[str, str, str, str]]]:
    """Yield checked records with distinct canonical prefixes and raw geography fields."""
    content, lf_only = _decode(raw, own)
    if lf_only:
        warnings.append(("lf-line-ending", 0))
    seen: set[Network] = set()
    for number, physical in enumerate(io.StringIO(content, newline="\n"), 1):
        if check_budget is not None and number % 128 == 1:
            check_budget()
        line = physical.removesuffix("\n").removesuffix("\r")
        value = line.partition("#")[0]
        if not value.strip():
            continue
        prefix, country, region, city, postal = _fields(value, number, warnings)
        key = _prefix(prefix, number, seen, warnings)
        seen.add(key)
        yield number, key, (country, region, city, postal)
    if not seen:
        raise InputError("empty-feed")
    if check_budget is not None:
        check_budget()
