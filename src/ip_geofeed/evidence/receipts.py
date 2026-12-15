"""Canonical packed-v1 receipts and commitments, without private work."""

from base64 import b64decode, b64encode
from binascii import Error
from collections.abc import Iterable
from dataclasses import dataclass
from hashlib import sha256
from struct import pack

from ip_geofeed.domain.common import object_fields
from ip_geofeed.domain.execution import Disposition
from ip_geofeed.domain.networks import Network, net_key, public_ip

MAX_PREFIXES = 1024
MAX_PARTITIONS = 257
MAX_GROUPS = 4096
MAX_RECORDS = 4096


@dataclass(frozen=True, order=True, slots=True)
class GroupSelection:
    """One opaque group in one trusted prefix and policy partition."""

    prefix: int
    partition: int
    group: int
    delegated: bool


@dataclass(frozen=True, slots=True)
class Receipts:
    """A single generation of public work and evidence commitments."""

    generation: int
    authority: tuple[Disposition, ...]
    selections: tuple[GroupSelection, ...]
    groups: tuple[Disposition, ...]
    absent_sha256: str
    observed_sha256: str | None = None
    rpki_sha256: str | None = None


EMPTY_SHA256 = sha256(b"").hexdigest()
_ALPHABET = frozenset("0123456789abcdef")
_ENCODING = "packed-v1"
_FIELDS = {
    "encoding",
    "generation",
    "authority",
    "selections",
    "groups",
    "absent_sha256",
    "observed_sha256",
    "rpki_sha256",
}


def prefix_commitment(prefixes: Iterable[Network]) -> str:
    """Hash distinct public prefix identities in canonical numeric order."""
    digest = sha256()
    for prefix in sorted(set(prefixes), key=net_key):
        if not public_ip(str(prefix.network_address)) or not public_ip(
            str(prefix.broadcast_address)
        ):
            raise ValueError("non-public routing identity")
        digest.update(str(prefix).encode("ascii") + b"\n")
    return digest.hexdigest()


def absence_commitment(partitions: Iterable[tuple[int, int]]) -> str:
    """Commit the sorted complete policy partitions with no selected reference."""
    digest = sha256()
    for prefix, partition in sorted(set(partitions)):
        digest.update(pack("!HH", prefix, partition))
    return digest.hexdigest()


def _base64(raw: bytes) -> str:
    return b64encode(raw).decode("ascii")


def _unbase64(field: object, limit: int) -> bytes:
    if not isinstance(field, str) or len(field) > 4 * ((limit + 2) // 3) or not field.isascii():
        raise ValueError("invalid receipt field")
    try:
        raw = b64decode(field, validate=True)
    except Error:
        raise ValueError("invalid receipt encoding") from None
    if len(raw) > limit or _base64(raw) != field:
        raise ValueError("noncanonical receipt encoding")
    return raw


def _selection(row: GroupSelection) -> int:
    if (
        type(row.prefix) is not int
        or not 0 <= row.prefix < MAX_PREFIXES
        or type(row.partition) is not int
        or not 0 <= row.partition < MAX_PARTITIONS
        or type(row.group) is not int
        or not 0 <= row.group < MAX_GROUPS
        or type(row.delegated) is not bool
    ):
        raise ValueError("selection record out of range")
    return row.prefix << 22 | row.partition << 13 | row.group << 1 | int(row.delegated)


def _coordinates(value: int) -> GroupSelection:
    return GroupSelection(value >> 22, (value >> 13) & 511, (value >> 1) & 4095, bool(value & 1))


def _ordered_incidence(rows: tuple[GroupSelection, ...], states: tuple[Disposition, ...]) -> bool:
    incidence: list[list[tuple[int, int, bool]]] = [[] for _ in states]
    for row in rows:
        if row.group >= len(states):
            return False
        incidence[row.group].append((row.prefix, row.partition, row.delegated))
    order = list(zip(incidence, states, strict=True))
    return all(incidence) and order == sorted(order)


def _digest(value: object) -> str:
    if not isinstance(value, str) or len(value) != 64 or not set(value) <= _ALPHABET:
        raise ValueError("invalid receipt commitment")
    return value


def encode_receipts(receipts: Receipts) -> dict[str, object]:
    """Encode already projected public evidence with no private input fields."""
    states = receipts.groups
    return {
        "encoding": _ENCODING,
        "generation": receipts.generation,
        "authority": _base64(bytes(receipts.authority)),
        "selections": _base64(b"".join(pack("!I", _selection(row)) for row in receipts.selections)),
        "groups": _base64(
            bytes(
                high << 4 | (states[i + 1] if i + 1 < len(states) else 0)
                for i, high in enumerate(states)
                if i % 2 == 0
            )
        ),
        "absent_sha256": receipts.absent_sha256,
        "observed_sha256": receipts.observed_sha256,
        "rpki_sha256": receipts.rpki_sha256,
    }


def decode_receipts(value: object, count: int) -> Receipts:
    """Check exact lengths, ordering, bounds, padding and all integer codes."""
    fields = object_fields(value)
    if (
        fields.keys() != _FIELDS
        or fields["encoding"] != _ENCODING
        or type(count) is not int
        or not 0 <= count <= MAX_GROUPS
    ):
        raise ValueError("unknown receipt encoding")
    generation = fields["generation"]
    if type(generation) is not int or not 0 <= generation <= 2**32 - 1:
        raise ValueError("invalid generation")
    authority = tuple(Disposition(item) for item in _unbase64(fields["authority"], MAX_PREFIXES))
    if Disposition.EXCLUDED in authority:
        raise ValueError("invalid authority disposition")
    packed = _unbase64(fields["selections"], 4 * MAX_RECORDS)
    if len(packed) % 4:
        raise ValueError("truncated selection record")
    encoded = tuple(int.from_bytes(packed[i : i + 4]) for i in range(0, len(packed), 4))
    selected = tuple(_coordinates(word) for word in encoded)
    if encoded != tuple(sorted(set(encoded))) or any(
        row.prefix >= len(authority) or row.partition >= MAX_PARTITIONS for row in selected
    ):
        raise ValueError("invalid selection records")
    group_bytes = _unbase64(fields["groups"], MAX_GROUPS // 2)
    if len(group_bytes) != (count + 1) // 2 or (count % 2 and group_bytes[-1] & 15):
        raise ValueError("invalid group states")
    groups = tuple(
        Disposition(group_bytes[i // 2] & 15 if i % 2 else group_bytes[i // 2] >> 4)
        for i in range(count)
    )
    if not _ordered_incidence(selected, groups):
        raise ValueError("noncanonical or orphaned groups")
    observed, rpki = fields["observed_sha256"], fields["rpki_sha256"]
    return Receipts(
        generation,
        authority,
        selected,
        groups,
        _digest(fields["absent_sha256"]),
        None if observed is None else _digest(observed),
        None if rpki is None else _digest(rpki),
    )
