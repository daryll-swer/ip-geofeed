"""Bound retained HTTP bodies and interpret publication freshness headers."""

import re
from collections import OrderedDict
from email.utils import parsedate_to_datetime

from ip_geofeed.domain.common import BODY_LIMIT
from ip_geofeed.networking.transport import Response

BACKOFF_CAP = 15 * 60
CACHE_BODY_LIMIT = BODY_LIMIT + (4 * 1024 * 1024)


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


class ResponseCache:
    """Keep recent usable responses for conditional requests within the body cap."""

    def __init__(self) -> None:
        """Start with no retained bodies."""
        self._responses: OrderedDict[str, Response] = OrderedDict()
        self._size = 0

    def get(self, url: str) -> Response | None:
        """Return the last cacheable response for the selected URL."""
        return self._responses.get(url)

    def _discard(self, url: str) -> None:
        if url in self._responses:
            self._size -= len(self._responses.pop(url).body)

    def retain(self, urls: set[str]) -> None:
        """Discard responses no longer selected after registry refresh."""
        for url in self._responses.keys() - urls:
            self._discard(url)

    def store(self, url: str, response: Response) -> None:
        """Replace a successful response, evicting oldest bodies to stay bounded."""
        self._discard(url)
        if "no-store" in response.headers.get("cache-control", "").lower():
            return
        self._responses[url] = response
        self._size += len(response.body)
        while self._size > CACHE_BODY_LIMIT:
            _, evicted = self._responses.popitem(last=False)
            self._size -= len(evicted.body)
