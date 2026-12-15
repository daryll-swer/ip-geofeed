"""Independent oracle for trusted network inputs and classified discovery cells."""

import csv
import io
import json
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from ipaddress import ip_network
from itertools import pairwise
from types import MappingProxyType
from typing import Literal

type Interval = tuple[int, int]  # Half-open, even at the last IPv6 address.
type Partition = tuple[tuple[Interval, ...], tuple[Interval, ...]]
type Kind = Literal["managed", "delegated"]
type Disposition = Literal["reference", "absent", "denied", "unknown"]
type Admission = Literal["admitted", "conflict", "limit"]


def admission(candidates: Iterable[str], delegations: Iterable[str]) -> Admission:
    """Classify independently after both inputs have passed their own validation."""
    rows = {ip_network(label) for label in candidates}
    policy = {ip_network(label) for label in delegations}
    if len(rows | policy) > 1024:
        return "limit"
    if any(
        row.prefixlen >= block.prefixlen and row.network_address in block
        for row in rows
        for block in policy
    ):
        return "conflict"
    return "admitted"


@dataclass(frozen=True)
class Scope:
    candidates: frozenset[str]
    delegations: frozenset[str]
    partitions: Mapping[str, Partition]
    conflicts: frozenset[str]

    @property
    def required(self) -> frozenset[str]:
        return self.candidates | self.delegations

    @property
    def ordered(self) -> tuple[str, ...]:
        return tuple(sorted(self.required, key=_query_order))


def derive(candidates: Iterable[str], delegations: Iterable[str]) -> Scope:
    """Compare intersections of accepted prefixes; never infer a scope from a plan."""
    rows = frozenset(ip_network(row) for row in candidates)
    policy_entries = tuple(ip_network(row) for row in delegations)
    policy = frozenset(policy_entries)
    if len(policy_entries) > 128 or len(policy_entries) != len(policy):
        raise ValueError("unusable delegation scope")
    if not 0 < len(rows | policy) <= 1024:
        raise ValueError("unusable authority scope")
    for left in policy:
        if any(right != left and left.overlaps(right) for right in policy):
            raise ValueError("overlapping policy")
    partitions: dict[str, Partition] = {}
    conflicts = {
        str(row)
        for row in rows
        if any(
            p.version == row.version
            and int(p.network_address) <= int(row.network_address)
            and int(row.broadcast_address) <= int(p.broadcast_address)
            for p in policy
        )
    }
    for query in rows | policy:
        start, stop = int(query.network_address), int(query.broadcast_address) + 1
        cuts = {start, stop}
        covered: set[Interval] = set()
        for permitted in policy:
            if permitted.version != query.version:
                continue
            lo = max(start, int(permitted.network_address))
            hi = min(stop, int(permitted.broadcast_address) + 1)
            if lo < hi:
                cuts.update((lo, hi))
                covered.add((lo, hi))
        spans = tuple(pairwise(sorted(cuts)))
        partitions[str(query)] = (
            tuple(span for span in spans if span not in covered),
            tuple(span for span in spans if span in covered),
        )
    return Scope(
        frozenset(map(str, rows)),
        frozenset(map(str, policy)),
        MappingProxyType(partitions),
        frozenset(conflicts),
    )


def accepted_inputs(feed: bytes, policy: bytes) -> Scope:
    """Take already-accepted event bytes; lexical and geography validation are not modelled."""
    # The source is already accepted, so only lexical extraction is needed;
    # do not constrain the spelling or encoding of unrelated locality fields.
    uncommented = (line.partition("#")[0] for line in io.StringIO(feed.decode("utf-8-sig")))
    source = (line for line in uncommented if line.strip())
    rows = csv.reader(source, strict=True)
    document: object = json.loads(policy)
    if not isinstance(document, dict) or not isinstance(
        delegations := document.get("delegations"), list
    ):
        raise ValueError("no delegation list")
    names: list[str] = []
    for row in delegations:
        if not isinstance(row, str):
            raise ValueError("non-text delegation")
        names.append(row)
    return derive((row[0].strip() for row in rows if row and any(row)), names)


@dataclass(frozen=True)
class Cell:
    prefix: str
    interval: Interval
    kind: Kind
    disposition: Disposition
    group: str | None = None


@dataclass(frozen=True)
class Discovery:
    evaluated: frozenset[str]
    selected: frozenset[str]
    managed: frozenset[str]
    delegated: frozenset[str]
    cells: tuple[Cell, ...]

    @property
    def collisions(self) -> frozenset[str]:
        return self.managed & self.delegated


type Site = tuple[str, Interval, Kind, Disposition]


def group_incidence(
    cells: Iterable[Cell],
) -> tuple[frozenset[Site], frozenset[frozenset[Site]]]:
    """Compare raw cell incidence, including provisional cells, ignoring group names."""
    sites: set[Site] = set()
    groups: dict[str, set[Site]] = {}
    for cell in cells:
        key = (cell.prefix, cell.interval, cell.kind, cell.disposition)
        sites.add(key)
        if cell.group is not None:
            groups.setdefault(cell.group, set()).add(key)
    return frozenset(sites), frozenset(map(frozenset, groups.values()))


def _query_order(label: str) -> tuple[int, int, int]:
    prefix = ip_network(label)
    return prefix.version, int(prefix.network_address), prefix.prefixlen


def classify(scope: Scope, cells: Iterable[Cell]) -> Discovery:
    """Commit a prefix only once every address in that query has conclusive evidence."""
    trace = tuple(cells)
    indexed: dict[str, list[Cell]] = {}
    for cell in trace:
        partition = scope.partitions.get(cell.prefix)
        a, b = cell.interval
        if not (
            partition is not None
            and a < b
            and any(lo <= a < b <= hi for lo, hi in partition[cell.kind == "delegated"])
            and (cell.group is not None) == (cell.disposition == "reference")
        ):
            raise ValueError("invalid selection cell")
        indexed.setdefault(cell.prefix, []).append(cell)
    evaluated: set[str] = set()
    committed = 0
    for prefix in sorted(indexed, key=_query_order):
        found = indexed[prefix]
        ordered = sorted(found, key=lambda cell: cell.interval)
        if any(x.interval[1] > y.interval[0] for x, y in pairwise(ordered)):
            raise ValueError("overlapping selection cells")
        # The registry can yield references before encountering an unavailable
        # cell. This prefix is not committed, but those yields consume slots
        # while it is being considered. Found cells retain receipt order.
        provisional = 0
        for cell in found:
            if cell.disposition == "unknown":
                break
            provisional += cell.group is not None
            if committed + provisional > 4096:
                raise ValueError("selection limit")
        if (
            sum(
                cell.interval[1] - cell.interval[0]
                for cell in found
                if cell.disposition != "unknown"
            )
            == ip_network(prefix).num_addresses
        ):
            evaluated.add(prefix)
            committed += provisional
    refs = tuple(cell for cell in trace if cell.prefix in evaluated and cell.group is not None)
    managed = frozenset(
        cell.group for cell in refs if cell.kind == "managed" and cell.group is not None
    )
    delegated = frozenset(
        cell.group for cell in refs if cell.kind == "delegated" and cell.group is not None
    )
    return Discovery(
        frozenset(evaluated),
        managed | delegated,
        managed,
        delegated,
        trace,
    )
