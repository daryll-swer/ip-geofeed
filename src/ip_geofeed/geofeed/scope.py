"""Derive required authority independently of registration plans and report claims."""

from collections.abc import Collection
from dataclasses import dataclass
from pathlib import Path

from ip_geofeed.domain.common import InputError
from ip_geofeed.domain.networks import Network
from ip_geofeed.domain.reports import MAX_CANDIDATES
from ip_geofeed.geofeed.files import (
    FEED_NAME,
    POLICY_LIMIT,
    POLICY_NAME,
    parse_policy,
    read_bounded,
    read_revision_inputs,
)
from ip_geofeed.geofeed.records import feed_records


def required_prefixes(
    prefixes: Collection[Network], delegations: tuple[Network, ...]
) -> frozenset[Network] | None:
    """Freeze the exact union, or reject it without copying oversized row keys."""
    if len(prefixes) > MAX_CANDIDATES:
        return None
    scope = frozenset(prefixes).union(delegations)
    return scope if len(scope) <= MAX_CANDIDATES else None


@dataclass(frozen=True, slots=True)
class RevisionAuthority:
    """Bounded input bytes and authority count obtained from one event commit."""

    feed: bytes
    policy: bytes
    count: int

    def matches(self, working_tree: Path) -> bool:
        """Compare both exact bytes, not a working-tree prefix count."""
        try:
            return self.feed == read_bounded(
                working_tree / FEED_NAME
            ) and self.policy == read_bounded(working_tree / POLICY_NAME, POLICY_LIMIT)
        except InputError, OSError:
            return False


def revision_authority(revision: str) -> RevisionAuthority | None:
    """Derive receiver work from both event blobs; do not read working-tree inputs."""
    try:
        feed, policy = read_revision_inputs(revision)
        # Do not use the producer's obligation builder to corroborate its results.
        prefixes = set(parse_policy(policy).delegations)
        for _, prefix, _ in feed_records(feed, own=True, warnings=[]):
            prefixes.add(prefix)
            if len(prefixes) > MAX_CANDIDATES:
                return None
        return RevisionAuthority(feed, policy, len(prefixes))
    except InputError:
        return None
