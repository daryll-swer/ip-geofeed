"""Admit local candidate scope and independently reconstruct accepted obligations."""

from collections.abc import Collection
from pathlib import Path

from ip_geofeed.domain.common import InputError
from ip_geofeed.domain.findings import CANDIDATE_DELEGATION_CONFLICT, CANDIDATE_SCOPE_LIMIT
from ip_geofeed.domain.networks import Network, Span
from ip_geofeed.domain.obligations import InputObligations
from ip_geofeed.domain.policy import Policy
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


def admit_candidate(prefixes: Collection[Network], policy: Policy) -> None:
    """Raise a structured input error if the parsed pair cannot enter discovery."""
    if required_prefixes(prefixes, policy.delegations) is None:
        raise InputError(CANDIDATE_SCOPE_LIMIT, severity="incomplete")
    # Bound the union before any containment work. A row covering a delegated
    # child is allowed; equality and a row inside one delegation are not.
    if policy.delegations:
        delegations = tuple(map(Span.of, policy.delegations))
        for row in map(Span.of, prefixes):
            if any(span.covers(row) for span in delegations):
                raise InputError(CANDIDATE_DELEGATION_CONFLICT)


def matches_working_inputs(obligations: InputObligations, working_tree: Path) -> bool:
    """Compare both exact bytes, not a working-tree prefix count."""
    try:
        return obligations.feed_bytes == read_bounded(
            working_tree / FEED_NAME
        ) and obligations.policy_bytes == read_bounded(working_tree / POLICY_NAME, POLICY_LIMIT)
    except InputError, OSError:
        return False


def revision_obligations(revision: str) -> InputObligations | None:
    """Derive receiver obligations from both event blobs, without discovery or fallback."""
    try:
        feed, policy = read_revision_inputs(revision)
        # Do not use the producer's obligation builder to corroborate its results.
        delegations = frozenset(parse_policy(policy).delegations)
        candidates: set[Network] = set()
        prefixes = set(delegations)
        for _, prefix, _ in feed_records(feed, own=True, warnings=[]):
            candidates.add(prefix)
            prefixes.add(prefix)
            if len(prefixes) > MAX_CANDIDATES:
                return None
        return InputObligations.derive(frozenset(candidates), delegations, feed, policy)
    except InputError:
        return None
