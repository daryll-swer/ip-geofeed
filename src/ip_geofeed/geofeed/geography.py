"""Typed ISO membership over the pinned local dataset."""

from collections.abc import Iterable

from pycountry import countries, subdivisions
from pycountry.db import Data

# The subdivision lookup override is untyped; the database iterator is typed.
# Snapshot once so parsing does not trigger the dependency's lazy file reads.
_SUBDIVISIONS: Iterable[Data] = subdivisions
_COUNTRY_CODES = frozenset(entry.alpha_2 for entry in countries)
_SUBDIVISION_CODES = frozenset(entry.code for entry in _SUBDIVISIONS)


def known_country(code: str) -> bool:
    """Check membership of a normalised ISO 3166-1 alpha-2 code."""
    return code in _COUNTRY_CODES


def known_subdivision(code: str) -> bool:
    """Check membership of a normalised ISO 3166-2 code."""
    return code in _SUBDIVISION_CODES
