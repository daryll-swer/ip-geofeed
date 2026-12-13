"""Interpret APNIC IRR and RIPEstat BGP and RPKI responses."""

import ipaddress
import re
from dataclasses import dataclass
from datetime import datetime
from typing import Any
from urllib.parse import urlencode

from ip_geofeed.authority.asn import as_number
from ip_geofeed.authority.rpsl import apnic_source, rpsl_objects, scalar
from ip_geofeed.domain.common import timestamp
from ip_geofeed.domain.networks import Network, Span, net_key, network
from ip_geofeed.networking.deadlines import Deadline, FetchError
from ip_geofeed.networking.transport import Transport, decode_json

_RIPESTAT = "https://stat.ripe.net/data"
_API_LIMIT = 8 * 1024 * 1024
_BGP_MAX_AGE = 12 * 3600


@dataclass(frozen=True)
class Observation:
    """Observed origins and the scope of the RIS snapshot."""

    prefixes: tuple[Network, ...]
    timestamp: str
    collectors: int
    matching_paths: int


@dataclass(frozen=True)
class Vrp:
    """A validated ROA payload and its maximum route length."""

    prefix: Network
    origin: int
    max_length: int


@dataclass(frozen=True)
class Rpki:
    """A route's corroborated RPKI state and covering payloads."""

    state: str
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
            if kind not in obj or not apnic_source(obj):
                continue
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
) -> dict[str, Any]:
    params = urlencode({"resource": f"AS{asn}", **query})
    response = transport.get(
        f"{_RIPESTAT}/{endpoint}/data.json?{params}", deadline, limit=_API_LIMIT, fixed=True
    )
    value = decode_json(response)
    try:
        data = value["data"]
        if (
            value["status"] != "ok"
            or value["status_code"] != 200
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
    ipaddress.ip_address(peer)
    return int(collector)


def _snapshot(data: dict[str, Any]) -> tuple[datetime, list[Any]]:
    times = [timestamp(data[key]) for key in ("timestamp", "query_time") if key in data]
    if len(set(times)) != 1:
        raise ValueError
    routes = data["bgp_state"]
    if (
        not isinstance(routes, list)
        or type(data["nr_routes"]) is not int
        or data["nr_routes"] != len(routes)
        or len(routes) > 30_000
    ):
        raise ValueError
    return times[0], routes


def fetch_observations(asn: int, transport: Transport, deadline: Deadline) -> Observation:
    """Validate the entire fresh RIS snapshot and keep routes ending in this ASN."""
    data = _ripe("bgp-state", asn, transport, deadline)
    try:
        when, routes = _snapshot(data)
        prefixes: set[Network] = set()
        collectors: set[int] = set()
        paths = 0
        for row in routes:
            deadline.remaining()
            route = network(row["target_prefix"])
            collectors.add(_collector(row["source_id"]))
            if _path_origin(row["path"]) == asn:
                prefixes.add(route)
                paths += 1
    except KeyError, TypeError, ValueError:
        raise FetchError("malformed-bgp-observation") from None
    age = deadline.clock.wall() - when.timestamp()
    if age > _BGP_MAX_AGE or age < -300:
        raise FetchError("stale-bgp-observation")
    return Observation(
        tuple(sorted(prefixes, key=net_key)), when.isoformat(), len(collectors), paths
    )


def _vrp(roa: dict[str, Any], route: Network) -> Vrp:
    block = network(roa["prefix"])
    origin = roa["origin"]
    # AS0 is a valid ROA origin used to deny routing, not a BGP origin.
    origin = 0 if origin in (0, "0", "AS0") else as_number(origin)
    maximum = roa["max_length"]
    if (
        not Span.of(block).covers(Span.of(route))
        or type(maximum) is not int
        or not block.prefixlen <= maximum <= route.max_prefixlen
    ):
        raise ValueError
    return Vrp(block, origin, maximum)


def fetch_rpki(route: Network, asn: int, transport: Transport, deadline: Deadline) -> Rpki:
    """Require RPKI status to agree with covering VRPs and actual route length."""
    data = _ripe("rpki-validation", asn, transport, deadline, prefix=str(route))
    try:
        state = data["status"]
        roas = data["validating_roas"]
        if (
            network(data["prefix"]) != route
            or state not in {"valid", "invalid_asn", "invalid_length", "unknown"}
            or not isinstance(roas, list)
            or len(roas) > 1024
        ):
            raise ValueError
        vrps: list[Vrp] = []
        for roa in roas:
            deadline.remaining()
            vrps.append(_vrp(roa, route))
        valid = any(vrp.origin == asn and route.prefixlen <= vrp.max_length for vrp in vrps)
        if (state == "valid") != valid or (state == "unknown") != (not roas):
            raise ValueError
    except KeyError, TypeError, ValueError:
        raise FetchError("malformed-rpki-evidence") from None
    return Rpki("not-found" if state == "unknown" else state.replace("_", "-"), tuple(vrps))
