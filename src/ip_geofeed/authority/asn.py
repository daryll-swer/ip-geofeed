"""Parse ASN values shared by registry, routing and CLI inputs."""

import re


def as_number(value: object) -> int:
    """Accept a nonzero 32-bit ASN as an integer or decimal string."""
    if type(value) is int and 0 < value <= 4294967295:
        return value
    if isinstance(value, str):
        name = value.removeprefix("AS")
        if re.fullmatch(r"[0-9]{1,10}", name):
            return as_number(int(name))
    raise ValueError("invalid ASN")
