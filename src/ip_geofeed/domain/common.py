"""Shared input bounds and validation primitives."""

import re
from datetime import UTC, datetime

BODY_LIMIT = 20 * 1024 * 1024
_DNS_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")


class InputError(ValueError):
    """Public-safe input finding; never interpolate input text."""

    @property
    def code(self) -> str:
        """Return the finding code without a line-number prefix."""
        return str(self).rsplit(": ", 1)[-1]


def hostname(value: str) -> str:
    """Return the ASCII DNS name, rejecting malformed labels."""
    name = value.removesuffix(".").encode("idna").decode("ascii").lower()
    if len(name) > 253 or any(not _DNS_LABEL.fullmatch(part) for part in name.split(".")):
        raise ValueError("invalid dns name")
    return name


def no_duplicate_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
    """Build a JSON object, rejecting duplicate keys."""
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON key")
        result[key] = value
    return result


def timestamp(value: str) -> datetime:
    """Parse an evidence timestamp in UTC, treating a missing offset as UTC."""
    if not isinstance(value, str) or not 19 <= len(value) <= 35 or "T" not in value:
        raise ValueError("invalid timestamp")
    parsed = datetime.fromisoformat(
        value.removesuffix("Z") + ("+00:00" if value.endswith("Z") else "")
    )
    return parsed.replace(tzinfo=parsed.tzinfo or UTC).astimezone(UTC)
