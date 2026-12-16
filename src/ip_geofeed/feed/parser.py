"""Pure parsing of managed and independent feed bytes."""

import re
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from types import MappingProxyType

from ip_geofeed.domain.common import CANDIDATE_LIMIT, InputError
from ip_geofeed.domain.networks import Network
from ip_geofeed.feed.geography import known_country, known_subdivision
from ip_geofeed.feed.records import Warnings, feed_records

type Location = tuple[str, str, str, str]


@dataclass(frozen=True)
class Feed:
    """Canonical prefixes and locations, with ordered public warnings."""

    rows: Mapping[Network, Location]
    warnings: tuple[tuple[str, int], ...]

    def __post_init__(self) -> None:
        rows: MappingProxyType[Network, Location] = MappingProxyType(dict(self.rows))
        object.__setattr__(self, "rows", rows)


def _normalise_codes(country: str, region: str, number: int) -> tuple[str, str]:
    country, region = country.strip(), region.strip()
    if country and not re.fullmatch(r"[A-Za-z]{2}", country):
        raise InputError("invalid-country", line=number)
    if region and not re.fullmatch(r"[A-Za-z]{2}-[A-Za-z0-9]{1,3}", region):
        raise InputError("invalid-subdivision", line=number)
    return country.upper(), region.upper()


def _location(location: Location, number: int, warnings: Warnings) -> Location:
    country, region, city, postal = location
    country, region = _normalise_codes(country, region, number)
    if country == "ZZ" and not (region or city or postal):
        warnings.append(("legacy-blank-country", number))
        country = ""
    elif country and not known_country(country):
        raise InputError("unknown-country", line=number)
    if region and not known_subdivision(region):
        raise InputError("unknown-subdivision", line=number)
    if country and region and not region.startswith(country + "-"):
        raise InputError("inconsistent-subdivision", line=number)
    if "," in city or "," in postal:
        warnings.append(("comma-in-locality", number))
    return country, region, city, postal


def parse_feed(raw: bytes, *, own: bool, check_budget: Callable[[], float] | None = None) -> Feed:
    """Parse bytes; managed feeds require CRLF and a budget callback may stop parsing."""
    rows: dict[Network, Location] = {}
    warnings: Warnings = []
    for number, key, location in feed_records(
        raw, own=own, warnings=warnings, check_budget=check_budget
    ):
        rows[key] = _location(location, number, warnings)
    return Feed(rows, tuple(warnings))


def admit_candidate(feed: Feed) -> None:
    """Bound live lookups without limiting historical or remote feeds."""
    if len(feed.rows) > CANDIDATE_LIMIT:
        raise InputError("candidate-scope-limit", severity="incomplete")
