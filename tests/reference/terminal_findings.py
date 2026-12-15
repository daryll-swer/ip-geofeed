"""Independent exhaustive assignment model for small terminal claim fixtures."""

from collections.abc import Callable
from itertools import combinations, product
from typing import Literal

type Role = Literal["exclusive", "mismatch", "warning"]
type FeedRole = Literal["early", "deadline", "ordinary", "shared"]


def _fits(choices: tuple[frozenset[int], ...]) -> bool:
    return any(len(set(assignment)) == len(choices) for assignment in product(*choices))


def _minimal_disputes(count: int, fits: Callable[[tuple[int, ...]], bool]) -> frozenset[int]:
    failures: list[frozenset[int]] = []
    for size in range(1, count + 1):
        for indices in combinations(range(count), size):
            cohort = frozenset(indices)
            if not any(previous <= cohort for previous in failures) and not fits(indices):
                failures.append(cohort)
    return frozenset().union(*failures)


def disputed(choices: tuple[frozenset[int], ...]) -> frozenset[int]:
    """Find claims in minimal impossible subsets without preferring one claimant."""
    return _minimal_disputes(
        len(choices), lambda indices: _fits(tuple(choices[i] for i in indices))
    )


def joint_disputed(claims: tuple[tuple[Role, frozenset[int]], ...]) -> frozenset[int]:
    """Exhaustively assign small publication claims, sharing only mismatch and warning."""

    def fits(indices: tuple[int, ...]) -> bool:
        roles = tuple(claims[i][0] for i in indices)
        return any(
            all(
                slots[i] != slots[j] or {roles[i], roles[j]} == {"warning", "mismatch"}
                for i, j in combinations(range(len(roles)), 2)
            )
            for slots in product(*(claims[i][1] for i in indices))
        )

    return _minimal_disputes(len(claims), fits)


def feed_disputed(
    claims: tuple[tuple[FeedRole, str | None, frozenset[int]], ...],
) -> frozenset[int]:
    """Exhaustively assign URL claims, including shared bodies and owner identity."""

    def can_share(left: int, right: int) -> bool:
        a, owner_a, _ = claims[left]
        b, owner_b, _ = claims[right]
        if "early" in {a, b}:
            return False
        return "shared" in {a, b} or ({a, b} == {"deadline", "ordinary"} and owner_a == owner_b)

    def fits(indices: tuple[int, ...]) -> bool:
        return any(
            all(by_claim[a] != by_claim[b] or can_share(a, b) for a, b in combinations(indices, 2))
            for assignment in product(*(claims[i][2] for i in indices))
            for by_claim in (dict(zip(indices, assignment, strict=True)),)
        )

    return _minimal_disputes(len(claims), fits)
