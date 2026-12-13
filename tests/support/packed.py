"""Synthetic v4 wire construction independent of the producer and decoder."""

from base64 import b64encode
from hashlib import sha256
from itertools import cycle
from struct import pack

from tests.reference.obligations import Scope

type Object = dict[str, object]


def fields(value: object) -> Object:
    if isinstance(value, dict):
        return {key: value for key, value in value.items() if isinstance(key, str)}
    return {}


def integer(value: object, high: int = 32768) -> int:
    return min(value, high) if type(value) is int and value > 0 else 0


def _state(row: Object, index: int) -> int:
    return (
        2 if index < integer(row.get("evaluated")) else int(index < integer(row.get("attempted")))
    )


def _b64(raw: bytes) -> str:
    return b64encode(raw).decode("ascii")


def _digest(count: int) -> str:
    return sha256(
        "".join(f"11.0.{i // 256}.{i % 256}/32\n" for i in range(count)).encode("ascii")
    ).hexdigest()


type _Cells = dict[int, set[tuple[int, int, int]]]


def _relations(
    states: list[int],
    group_count: int,
    managed: int,
    scope: Scope | None,
    omit: frozenset[tuple[str, int]],
) -> tuple[_Cells, dict[str, int], list[tuple[int, int]]]:
    pools = [list(range(managed)), list(range(managed, group_count))]
    available: list[list[tuple[tuple[int, int, int], int]]] = [[], []]
    labels: dict[str, int] = {}
    absent: list[tuple[int, int]] = []
    prefixes = () if scope is None else scope.ordered
    for i, state in enumerate(states):
        prefix = prefixes[i] if i < len(prefixes) else ""
        if scope is not None and prefix:
            labels[prefix] = i
            owned, delegated = scope.partitions[prefix]
            flags = [
                (flag, hi - lo)
                for (lo, hi), flag in sorted(
                    ((a, k) for k, part in enumerate((owned, delegated)) for a in part)
                )
            ]
        else:
            flags = (
                [(0, 4096), (1, 4096)]
                if i == 0 and managed and managed < group_count
                else [(1 if (i == 1 or not managed) and managed < group_count else 0, 4096)]
            )
        if state != 2:
            continue
        for j, (flag, capacity) in enumerate(flags):
            if pools[flag] and (prefix, j) not in omit:
                available[flag].append(((i, j, flag), capacity))
            else:
                absent.append((i, j))

    return _populate(available, pools), labels, absent


def _populate(
    available: list[list[tuple[tuple[int, int, int], int]]], pools: list[list[int]]
) -> _Cells:
    incidence: _Cells = {}
    for points, groups in zip(available, pools, strict=True):
        if not points:
            continue
        for group, (cell, _) in zip(cycle(groups), points, strict=False):
            incidence.setdefault(group, set()).add(cell)
        unused = [group for group in groups if group not in incidence]
        occupied = 0
        for cell, capacity in points:
            for group in unused[occupied : occupied + capacity - 1]:
                incidence.setdefault(group, set()).add(cell)
                occupied += 1
        for group in unused[occupied:]:
            # Intentionally impossible fixtures still present every group.
            incidence.setdefault(group, set()).add(points[0][0])
    return incidence


def _classify_findings(
    rows: list[Object],
    labels: dict[str, int],
    states: list[int],
    values: list[int],
    incidence: _Cells,
    group_stage: str,
) -> None:
    for row in rows:
        weight = {"warning": 4, "failure": 3}.get(str(row.get("severity")))
        if weight is None:
            continue
        label = row.get("prefix")
        index = labels.get(label, 0) if isinstance(label, str) else 0
        if row.get("stage") == "authority" and states and states[index] in {2, 4}:
            states[index] = weight
        if row.get("stage") == group_stage:
            choice = next(
                (
                    g
                    for g, cells in incidence.items()
                    if (
                        values[g] in {2, 4}
                        and (label is None or any(p == index for p, _, _ in cells))
                    )
                ),
                None,
            )
            if choice is not None:
                values[choice] = weight


def packed(
    document: Object, scope: Scope | None, *, omit: frozenset[tuple[str, int]] = frozenset()
) -> Object:
    """Build a receipt for a synthetic work plan; callers choose the test scope."""
    stages = fields(document.get("stages"))
    discoveries = fields(document.get("discovery"))
    authority = fields(fields(stages.get("authority")).get("work"))
    group_stage = "feeds" if document.get("mode") == "audit" else "publication"
    group_work = fields(fields(stages.get(group_stage)).get("work"))
    group_count = integer(discoveries.get("selected_urls"), 4096)
    managed = min(group_count, integer(discoveries.get("managed_urls"), 4096))
    prefix_count = integer(authority.get("expected"), 1024)
    states = [_state(authority, i) for i in range(prefix_count)]
    incidence, labels, absent = _relations(states, group_count, managed, scope, omit)
    findings = document.get("findings")
    rows = [fields(f) for f in findings] if isinstance(findings, list) else []
    values = [
        _state(group_work, g) if group_stage == "feeds" or g < managed else 5
        for g in range(group_count)
    ]
    _classify_findings(rows, labels, states, values, incidence, group_stage)
    if any(
        row.get("code") == "owned-reference-undiscoverable" and row.get("prefix") is None
        for row in rows
    ):
        for i, _ in absent:
            if states[i] == 2:
                states[i] = 4
    groups = sorted(range(group_count), key=lambda g: (sorted(incidence.get(g, ())), values[g]))
    records = sorted(
        p << 22 | j << 13 | rank << 1 | delegated
        for rank, g in enumerate(groups)
        for p, j, delegated in incidence.get(g, ())
    )
    ordered = [values[g] for g in groups]
    rpki = fields(fields(stages.get("rpki")).get("work"))
    observed = fields(document.get("observations"))
    return {
        "encoding": "packed-v1",
        "generation": int(bool(prefix_count)),
        "authority": _b64(bytes(states)),
        "selections": _b64(b"".join(pack("!I", row) for row in records)),
        "groups": _b64(
            bytes(
                high << 4 | (ordered[i + 1] if i + 1 < len(ordered) else 0)
                for i, high in enumerate(ordered)
                if i % 2 == 0
            )
        ),
        "absent_sha256": sha256(
            b"".join(pack("!HH", *cell) for cell in sorted(absent))
        ).hexdigest(),
        "observed_sha256": _digest(integer(observed.get("prefixes"))) if observed else None,
        "rpki_sha256": _digest(integer(rpki.get("evaluated"))) if observed else None,
    }
