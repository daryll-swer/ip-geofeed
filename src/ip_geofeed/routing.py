"""Interpret APNIC IRR and RIPEstat BGP and RPKI responses."""

import ipaddress
import re
from dataclasses import dataclass
from datetime import UTC, datetime
from itertools import pairwise
from typing import Literal
from urllib.parse import urlencode

from ip_geofeed.authority.asn import as_number, roa_origin
from ip_geofeed.authority.rpsl import apnic_source, rpsl_objects, scalar
from ip_geofeed.domain.networks import Network, Span, net_key, network
from ip_geofeed.domain.observations import (
    SNAPSHOT_ROW_LIMIT,
    ObservationEvidence,
    StaleObservation,
    source_time,
)
from ip_geofeed.networking.deadlines import Deadline, FetchError
from ip_geofeed.networking.transport import Transport, decode_json

_RIPESTAT = "https://stat.ripe.net/data"
_API_LIMIT = 8 * 1024 * 1024

type RpkiState = Literal[
    "valid", "not-found", "invalid-asn", "invalid-length", "invalid-asn-and-length"
]

# RIPEstat has one invalid label per response, even if its VRPs prove both causes.
_RIPE_STATUS: dict[RpkiState, tuple[str, ...]] = {
    "valid": ("valid",),
    "not-found": ("unknown",),
    "invalid-asn": ("invalid_asn",),
    "invalid-length": ("invalid_length",),
    "invalid-asn-and-length": ("invalid_asn", "invalid_length"),
}


@dataclass(frozen=True)
class Observation:
    """Distinct observed origins in canonical order and the scope of the RIS snapshot."""

    prefixes: tuple[Network, ...]
    evidence: ObservationEvidence

    def __post_init__(self) -> None:
        if len(self.prefixes) != self.evidence.prefixes:
            raise ValueError("observation prefix count mismatch")
        if any(left >= right for left, right in pairwise(map(net_key, self.prefixes))):
            raise ValueError("observation prefixes out of order or duplicated")


@dataclass(frozen=True)
class Vrp:
    """A validated ROA payload and its maximum route length."""

    prefix: Network
    origin: int
    max_length: int


@dataclass(frozen=True)
class Rpki:
    """A route's corroborated RPKI state and covering payloads."""

    state: RpkiState
    vrps: tuple[Vrp, ...]


def fetch_irr_routes(
    prefix: Network, asn: int, transport: Transport, deadline: Deadline
) -> set[Network]:
    """Return covering APNIC route objects registered to the requested ASN."""
    area = Span.of(prefix)
    kind = "route" if prefix.version == 4 else "route6"
    objects = rpsl_objects(transport.whois(f"-L -r -T {kind} {prefix}", deadline))
    result: set[Network] = set()
    try:
        for obj in objects:
            if not apnic_source(obj):
                continue
            if "route" in obj and "route6" in obj:
                raise ValueError
            route = network(scalar(obj, kind))
            if not Span.of(route).covers(area):
                raise ValueError
            if as_number(scalar(obj, "origin")) == asn:
                result.add(route)
    except KeyError, ValueError:
        raise FetchError("malformed-whois-route") from None
    return result


def _ripe(
    endpoint: str, asn: int, transport: Transport, deadline: Deadline, **query: str
) -> dict[str, object]:
    params = urlencode({"resource": f"AS{asn}", **query})
    response = transport.get(
        f"{_RIPESTAT}/{endpoint}/data.json?{params}", deadline, limit=_API_LIMIT, fixed=True
    )
    value = decode_json(response)
    try:
        data = value["data"]
        status_code: object = value["status_code"]
        if (
            value["status"] != "ok"
            or type(status_code) is not int
            or status_code != 200
            or value["data_call_name"] != endpoint
            or not isinstance(data, dict)
            or as_number(data["resource"]) != asn
        ):
            raise ValueError
    except KeyError, ValueError:
        raise FetchError("malformed-ripestat-envelope") from None
    return data


def _path_origin(path: object) -> int | None:
    if not isinstance(path, list) or not 0 < len(path) <= 256:
        raise ValueError
    origin = None
    for hop in path:
        if isinstance(hop, str) and re.fullmatch(r"\{[0-9,]{1,256}\}", hop):
            for member in hop[1:-1].split(","):
                as_number(member)
            origin = None  # An unordered AS set does not establish a terminal origin.
        else:
            origin = as_number(hop)
    return origin


def _collector(source: object) -> int:
    if not isinstance(source, str) or not re.fullmatch(r"[0-9]{1,3}-[^-]{1,64}", source):
        raise ValueError
    collector, peer = source.split("-", 1)
    if "%" in peer:
        raise ValueError
    ipaddress.ip_address(peer)
    return int(collector)


def _prefix(value: object) -> Network:
    if not isinstance(value, str):
        raise ValueError
    return network(value)


def _snapshot(data: dict[str, object]) -> tuple[datetime, list[object]]:
    times: set[datetime] = set()
    for key in ("timestamp", "query_time"):
        if key in data:
            times.add(source_time(data[key], allow_naive=True))
    if len(times) != 1:
        raise ValueError
    routes = data["bgp_state"]
    if (
        not isinstance(routes, list)
        or type(data["nr_routes"]) is not int
        or data["nr_routes"] != len(routes)
        or len(routes) > SNAPSHOT_ROW_LIMIT
    ):
        raise ValueError
    return times.pop(), routes


def fetch_observations(asn: int, transport: Transport, deadline: Deadline) -> Observation:
    """Validate fresh RIS evidence and return sorted distinct prefixes ending in this ASN."""
    data = _ripe("bgp-state", asn, transport, deadline)
    try:
        when, routes = _snapshot(data)
        prefixes: set[Network] = set()
        collectors: set[int] = set()
        paths = 0
        for row in routes:
            deadline.remaining()
            if not isinstance(row, dict):
                raise ValueError
            target: object = row["target_prefix"]
            if not isinstance(target, str) or "/" not in target:
                raise ValueError
            route = _prefix(target)
            collectors.add(_collector(row["source_id"]))
            if _path_origin(row["path"]) == asn:
                prefixes.add(route)
                paths += 1
        deadline.remaining()
        evaluated = datetime.fromtimestamp(deadline.clock.wall(), UTC)
        evidence = ObservationEvidence(
            when, evaluated, len(routes), len(collectors), paths, len(prefixes)
        )
    except StaleObservation:
        raise FetchError("stale-bgp-observation") from None
    except KeyError, TypeError, ValueError, OverflowError, OSError:
        raise FetchError("malformed-bgp-observation") from None
    return Observation(tuple(sorted(prefixes, key=net_key)), evidence)


def _vrp(roa: object, route: Network) -> Vrp:
    if not isinstance(roa, dict):
        raise ValueError
    block = _prefix(roa["prefix"])
    origin = roa_origin(roa["origin"])
    maximum: object = roa["max_length"]
    if (
        not Span.of(block).covers(Span.of(route))
        or type(maximum) is not int
        or not block.prefixlen <= maximum <= route.max_prefixlen
    ):
        raise ValueError
    return Vrp(block, origin, maximum)


def _route_state(route: Network, asn: int, vrps: list[Vrp]) -> RpkiState:
    if not vrps:
        return "not-found"
    wrong_origin = too_long = False
    for vrp in vrps:
        if vrp.origin != asn:
            wrong_origin = True
        elif route.prefixlen <= vrp.max_length:
            return "valid"
        else:
            too_long = True
    if wrong_origin:
        return "invalid-asn-and-length" if too_long else "invalid-asn"
    return "invalid-length"


def fetch_rpki(route: Network, asn: int, transport: Transport, deadline: Deadline) -> Rpki:
    """Require RPKI status to agree with covering VRPs and actual route length."""
    data = _ripe("rpki-validation", asn, transport, deadline, prefix=str(route))
    try:
        status = data["status"]
        roas = data["validating_roas"]
        if (
            _prefix(data["prefix"]) != route
            or not isinstance(status, str)
            or not isinstance(roas, list)
            or len(roas) > 1024
        ):
            raise ValueError
        vrps: list[Vrp] = []
        for roa in roas:
            deadline.remaining()
            vrps.append(_vrp(roa, route))
        # Validate every payload before deciding: a matching VRP cannot excuse a malformed peer.
        state = _route_state(route, asn, vrps)
        if status not in _RIPE_STATUS[state]:
            raise ValueError
    except KeyError, TypeError, ValueError:
        raise FetchError("malformed-rpki-evidence") from None
    return Rpki(state, tuple(vrps))
