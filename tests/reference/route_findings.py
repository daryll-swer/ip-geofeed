"""Independent finite assignment model for RPKI diagnostic claims."""

from itertools import product
from typing import Literal

type Diagnosis = Literal["not-found", "invalid-asn", "invalid-length", "interrupted"]
type Claim = tuple[str | None, Diagnosis]

_ALLOWED: tuple[frozenset[Diagnosis], ...] = (
    frozenset(),
    frozenset({"not-found"}),
    frozenset({"invalid-asn"}),
    frozenset({"invalid-length"}),
    frozenset({"invalid-asn", "invalid-length"}),
    frozenset({"interrupted"}),
)


def fits(claims: tuple[Claim, ...], evaluated: tuple[str, ...], pending: tuple[str, ...]) -> bool:
    """Try every attribution of opaque claims to the original synthetic work."""
    slots = tuple(dict.fromkeys((*evaluated, *pending)))
    choices = [
        (label,) if label is not None else pending if reason == "interrupted" else evaluated
        for label, reason in claims
    ]
    for assigned in product(*choices):
        if any(
            target not in (pending if reason == "interrupted" else evaluated)
            for target, (_, reason) in zip(assigned, claims, strict=True)
        ):
            continue
        if all(
            frozenset(
                reason
                for target, (_, reason) in zip(assigned, claims, strict=True)
                if target == slot
            )
            in _ALLOWED
            for slot in slots
        ):
            return True
    return False
