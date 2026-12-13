"""Interpret HTTP Retry-After without depending on either client's retry policy."""

from __future__ import annotations

import math
import re
from datetime import UTC, datetime
from typing import Literal

type RetryAfter = float | Literal["absent", "malformed"]

_MONTHS = ("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec")
_WEEKDAY = "(?:Mon|Tue|Wed|Thu|Fri|Sat|Sun)"
_MONTH = "(?P<month>" + "|".join(_MONTHS) + ")"
_TIME = r"(?P<hour>[0-9]{2}):(?P<minute>[0-9]{2}):(?P<second>[0-9]{2})"
_YEAR = r"(?P<year>[0-9]{4})"
_HTTP_DATES = (
    re.compile(rf"{_WEEKDAY}, (?P<day>[0-9]{{2}}) {_MONTH} {_YEAR} {_TIME} GMT"),
    re.compile(
        rf"(?:Monday|Tuesday|Wednesday|Thursday|Friday|Saturday|Sunday), "
        rf"(?P<day>[0-9]{{2}})-{_MONTH}-(?P<year>[0-9]{{2}}) {_TIME} GMT"
    ),
    re.compile(rf"{_WEEKDAY} {_MONTH} (?P<day> [0-9]|[0-9]{{2}}) {_TIME} {_YEAR}"),
)


def parse_retry_after(value: str | None, wall: float) -> RetryAfter:
    """Return a nonnegative delay (possibly infinite), or distinguish missing and invalid input."""
    if value is None:
        return "absent"
    if re.fullmatch(r"[0-9]+", value):
        delay = float(value)
        # A decimal outside exact float precision must never round the delay down.
        if math.isfinite(delay) and delay < int(value.lstrip("0") or "0"):
            return math.nextafter(delay, math.inf)
        return delay

    match = next((m for pattern in _HTTP_DATES if (m := pattern.fullmatch(value))), None)
    if match is None:
        # The wire reader joins repeated fields; none of these grammars accept a list.
        return "malformed"
    year = int(match["year"])
    month = _MONTHS.index(match["month"]) + 1
    day = int(match["day"])
    hour, minute, second = int(match["hour"]), int(match["minute"]), int(match["second"])
    shift = 0
    if len(match["year"]) == 2:
        try:
            now = datetime.fromtimestamp(wall, UTC)
        except ValueError, OverflowError, OSError:
            return math.inf
        limit = now.year + 50
        year = limit - (limit - year) % 100
        if year == limit and (month, day, hour, minute, second) > (
            now.month,
            now.day,
            now.hour,
            now.minute,
            now.second,
        ):
            year -= 100
        # datetime's representable range is narrower than a rolling century
        # near its endpoints. A whole Gregorian cycle preserves the calendar.
        shift = -400 if year < 1 else 400 if year > 9999 else 0
    try:
        date = datetime(year - shift, month, day, hour, minute, second, tzinfo=UTC)
    except ValueError:
        return "malformed"
    if not math.isfinite(wall):
        return math.inf
    cycle = (shift // 400) * 146097 * 86400
    return max(0.0, date.timestamp() + cycle - wall)
