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


def roa_origin(value: object) -> int:
    """Accept exact AS0 forms for ROAs; an AS0 VRP never matches a route origin."""
    if (type(value) is int and value == 0) or (isinstance(value, str) and value in {"0", "AS0"}):
        return 0
    return as_number(value)
