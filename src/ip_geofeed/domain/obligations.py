"""Immutable input obligations for independent live-report verification."""

from dataclasses import dataclass
from typing import Self

from ip_geofeed.domain.networks import Network, Span, net_key


@dataclass(frozen=True, slots=True)
class PrefixPartition:
    """Inclusive policy portions of one required prefix, without registry evidence."""

    prefix: Network
    managed: tuple[Span, ...]
    delegated: tuple[Span, ...]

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
class InputObligations:
    """Canonical scope and exact bytes from the same accepted input revision."""

    candidate_prefixes: frozenset[Network]
    delegation_prefixes: frozenset[Network]
    required_prefixes: tuple[Network, ...]
    partitions: tuple[PrefixPartition, ...]
    feed_bytes: bytes
    policy_bytes: bytes

    @classmethod
    def derive(
        cls,
        candidates: frozenset[Network],
        delegations: frozenset[Network],
        feed_bytes: bytes,
        policy_bytes: bytes,
    ) -> Self:
        """Partition bounded, canonical inputs with non-overlapping delegations."""
        spans = tuple(Span.of(prefix) for prefix in sorted(delegations, key=net_key))
        required = tuple(sorted(candidates | delegations, key=net_key))
        return cls(
            candidates,
            delegations,
            required,
            tuple(_partition(prefix, spans) for prefix in required),
            feed_bytes,
            policy_bytes,
        )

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
