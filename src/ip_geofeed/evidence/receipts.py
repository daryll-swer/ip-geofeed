"""Opaque receipt vocabulary; no network activity or private identifiers."""

from dataclasses import dataclass

from ip_geofeed.domain.execution import Disposition as Disposition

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
