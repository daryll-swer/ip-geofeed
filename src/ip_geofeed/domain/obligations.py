"""Immutable input obligations for independent live-report verification."""

from collections.abc import Iterable
from dataclasses import dataclass, field
from typing import Self

from ip_geofeed.domain.networks import Network, Span, net_key


@dataclass(frozen=True, slots=True)
class PrefixPartition:
    """Inclusive policy portions of one required prefix, without registry evidence."""

    prefix: Network
    managed: tuple[Span, ...]
    delegated: tuple[Span, ...]

    def ordered(self) -> tuple[tuple[Span, bool], ...]:
        """Index policy cells in address order, retaining adjacent delegations."""
        parts = [(span, False) for span in self.managed] + [(span, True) for span in self.delegated]

        def first(item: tuple[Span, bool]) -> int:
            return item[0].first

        return tuple(sorted(parts, key=first))

    @property
    def address_capacity(self) -> tuple[int, int]:
        """Maximum cells per class: each possible cell needs at least one address."""
        return (
            sum(span.last - span.first + 1 for span in self.managed),
            sum(span.last - span.first + 1 for span in self.delegated),
        )


def _partition(prefix: Network, delegations: tuple[Span, ...]) -> PrefixPartition:
    area = Span.of(prefix)
    cursor = area.first
    managed: list[Span] = []
    delegated: list[Span] = []
    # The policy parser rejects overlapping delegations. Preserve adjacent endpoints.
    for span in delegations:
        if not area.overlaps(span):
            continue
        first, last = max(area.first, span.first), min(area.last, span.last)
        if cursor < first:
            managed.append(Span(area.version, cursor, first - 1))
        delegated.append(Span(area.version, first, last))
        cursor = last + 1
    if cursor <= area.last:
        managed.append(Span(area.version, cursor, area.last))
    return PrefixPartition(prefix, tuple(managed), tuple(delegated))


@dataclass(frozen=True, slots=True)
class CellWitness:
    """One conclusively evaluated registration cell, including an absent reference."""

    span: Span
    delegated: bool
    reference: str | None = field(repr=False)
    registration: Span | None = None


@dataclass(frozen=True, slots=True)
class PrefixWitness:
    """Conclusive coverage and private references of a single required query."""

    prefix: Network
    references: frozenset[tuple[int, bool, str]] = field(repr=False)
    absent: frozenset[int]
    cells: tuple[CellWitness, ...]


def cover(partition: PrefixPartition, cells: Iterable[CellWitness]) -> PrefixWitness:
    """Prove that actual terminal registration cells exactly cover the policy."""
    trace = tuple(cells)
    ordered = iter(trace)
    cell = next(ordered, None)
    references: set[tuple[int, bool, str]] = set()
    absent: set[int] = set()
    for index, (span, delegated) in enumerate(partition.ordered()):
        cursor = span.first
        has_reference = False
        while cursor <= span.last:
            if (
                cell is None
                or not span.covers(cell.span)
                or cell.span.first != cursor
                or cell.span.last < cursor
                or cell.delegated != delegated
            ):
                raise ValueError("incomplete registration cell coverage")
            if cell.reference is not None:
                has_reference = True
                references.add((index, delegated, cell.reference))
            cursor = cell.span.last + 1
            cell = next(ordered, None)
        if not has_reference:
            absent.add(index)
    if cell is not None:
        raise ValueError("extra registration cells")
    return PrefixWitness(partition.prefix, frozenset(references), frozenset(absent), trace)


@dataclass(frozen=True, slots=True)
class AuthorityScope:
    """Canonical policy partitions without claiming trusted revision bytes."""

    candidate_prefixes: frozenset[Network]
    delegation_prefixes: frozenset[Network]
    required_prefixes: tuple[Network, ...]
    partitions: tuple[PrefixPartition, ...]

    @property
    def explicit_delegation_conflicts(self) -> frozenset[Network]:
        """An explicit row inside one delegation is invalid; a parent may span several."""
        return frozenset(
            part.prefix
            for part in self.partitions
            if part.prefix in self.candidate_prefixes
            and not part.managed
            and len(part.delegated) == 1
        )


def partition_scope(
    candidates: frozenset[Network], delegations: frozenset[Network]
) -> AuthorityScope:
    """Partition bounded, canonical inputs with non-overlapping delegations."""
    spans = tuple(Span.of(prefix) for prefix in sorted(delegations, key=net_key))
    required = tuple(sorted(candidates | delegations, key=net_key))
    return AuthorityScope(
        candidates, delegations, required, tuple(_partition(prefix, spans) for prefix in required)
    )


@dataclass(frozen=True, slots=True)
class InputObligations(AuthorityScope):
    """Receiver scope and exact bytes from the same accepted input revision."""

    feed_bytes: bytes = field(repr=False)
    policy_bytes: bytes = field(repr=False)

    @classmethod
    def derive(
        cls,
        candidates: frozenset[Network],
        delegations: frozenset[Network],
        feed_bytes: bytes,
        policy_bytes: bytes,
    ) -> Self:
        """Reconstruct policy partitions from trusted accepted inputs."""
        scope = partition_scope(candidates, delegations)
        return cls(
            candidates,
            delegations,
            scope.required_prefixes,
            scope.partitions,
            feed_bytes,
            policy_bytes,
        )
