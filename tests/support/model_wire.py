"""Translate independent scope and selected groups into packed wire receipts."""

from ip_geofeed.domain.networks import network
from ip_geofeed.domain.obligations import InputObligations
from tests.reference.obligations import Discovery, Scope
from tests.support import wire
from tests.support.packed import packed


def production_scope(model: Scope, feed: bytes = b"", policy: bytes = b"") -> InputObligations:
    return InputObligations.derive(
        frozenset(map(network, model.candidates)),
        frozenset(map(network, model.delegations)),
        feed,
        policy,
    )


def snapshot(mode: wire.Mode, scope: Scope, discovered: Discovery) -> wire.Object:
    document = wire.document(
        mode,
        observations=wire.OBSERVED if mode == "audit" else {},
        authority=len(scope.required),
        selected=len(discovered.selected),
        managed=len(discovered.managed),
    )
    # Build actual group incidence from model results; the accepted scope
    # passed to the receivers is derived separately.
    from base64 import b64encode
    from struct import pack

    positions = {label: index for index, label in enumerate(scope.ordered)}
    incidence: dict[str, set[tuple[int, int, int]]] = {}
    for cell in discovered.cells:
        if cell.group is None or cell.prefix not in discovered.evaluated:
            continue
        managed, delegated = scope.partitions[cell.prefix]
        partitions = sorted([(s, 0) for s in managed] + [(s, 1) for s in delegated])
        ordinal = next(
            j
            for j, ((lo, hi), _) in enumerate(partitions)
            if lo <= cell.interval[0] < cell.interval[1] <= hi
        )
        incidence.setdefault(cell.group, set()).add(
            (positions[cell.prefix], ordinal, int(cell.kind == "delegated"))
        )
    groups = sorted(
        (sorted(cells), 2 if mode == "audit" or group in discovered.managed else 5)
        for group, cells in incidence.items()
    )
    words = sorted(
        (i << 22) | (j << 13) | (g << 1) | kind
        for g, (cells, _) in enumerate(groups)
        for i, j, kind in cells
    )
    values = [state for _, state in groups]
    receipts = packed(document, scope)
    receipts["selections"] = b64encode(b"".join(pack("!I", word) for word in words)).decode("ascii")
    receipts["groups"] = b64encode(
        bytes(
            value << 4 | (values[i + 1] if i + 1 < len(values) else 0)
            for i, value in enumerate(values)
            if i % 2 == 0
        )
    ).decode("ascii")
    return document | {"receipts": receipts}
