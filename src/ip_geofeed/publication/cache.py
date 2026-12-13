"""Interpret response freshness headers only for bounded polling delays."""

import re
from email.utils import parsedate_to_datetime

from ip_geofeed.networking.transport import Response

BACKOFF_CAP = 15 * 60


def cache_delay(response: Response, wall: float) -> int:
    """Return bounded freshness in seconds for the next poll."""
    control = response.headers.get("cache-control", "").lower()
    if re.search(r"(?:^|,)\s*(?:no-cache|no-store)(?:[\s,=]|$)", control):
        return 0
    age_header = response.headers.get("age", "")
    age = int(age_header) if re.fullmatch(r"[0-9]{1,9}", age_header) else 0
    for key in ("s-maxage", "max-age"):
        match = re.search(r"(?:^|,)\s*" + key + r'\s*=\s*"?([0-9]{1,9})"?(?:\s*,|\s*$)', control)
        if match:
            return min(BACKOFF_CAP, max(0, int(match[1]) - age))
    try:
        expires = parsedate_to_datetime(response.headers.get("expires", "")).timestamp()
        return max(0, min(BACKOFF_CAP, int(expires - wall)))
    except OSError, OverflowError, TypeError, ValueError:
        return 0
