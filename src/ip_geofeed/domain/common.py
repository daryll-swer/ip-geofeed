"""Shared input bounds and validation primitives."""

import json
import re
from datetime import UTC, datetime
from typing import Literal

BODY_LIMIT = 20 * 1024 * 1024
CANDIDATE_LIMIT = 1024
SELECTED_URL_LIMIT = 4096
_DNS_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
type InputSeverity = Literal["incomplete", "failure"]


class InputError(ValueError):
    """Public-safe input finding; never interpolate input text."""

    def __init__(
        self, code: str, *, line: int | None = None, severity: InputSeverity = "failure"
    ) -> None:
        super().__init__(code)
        self.code, self.line, self.severity = code, line, severity

    def __str__(self) -> str:
        return self.code if self.line is None else f"line {self.line}: {self.code}"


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


def load_json(raw: str | bytes) -> object:
    """Decode untrusted JSON with unique keys; callers check its shape."""
    value: object = json.loads(raw, object_pairs_hook=no_duplicate_keys)
    return value


def object_fields(value: object) -> dict[str, object]:
    """Require an object from the JSON decoder, without trusting its field values."""
    if not isinstance(value, dict):
        raise ValueError("expected a JSON object")
    # JSON object keys are strings. Narrow values to object until a caller validates them.
    fields: dict[str, object] = value
    return fields


def timestamp(value: str) -> datetime:
    """Parse an evidence timestamp in UTC, treating a missing offset as UTC."""
    if not isinstance(value, str) or not 19 <= len(value) <= 35 or "T" not in value:
        raise ValueError("invalid timestamp")
    parsed = datetime.fromisoformat(
        value.removesuffix("Z") + ("+00:00" if value.endswith("Z") else "")
    )
    local = parsed.replace(tzinfo=parsed.tzinfo or UTC)
    try:
        return local.astimezone(UTC)
    except OverflowError:
        # A valid local datetime can still fall outside datetime's range in UTC.
        raise ValueError("invalid timestamp") from None
