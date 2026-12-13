"""Shared publication evidence fixtures."""

from ip_geofeed.authority.discovery import Discovery, Selection
from ip_geofeed.domain.networks import Span, network
from ip_geofeed.domain.reports import Report
from tests.support.fixtures import complete_discovery

URL = "https://managed.example/feed"
DELEGATED_URL = "https://delegate.example/feed"
EXPECTED = b"8.8.8.0/24,US,,Example,0001\r\n"


def discover_url(url: str, report: Report) -> Discovery:
    complete_discovery(report, 2, 1)
    prefix = network("8.8.8.0/24")
    span = Span.of(prefix)
    return Discovery(
        (
            Selection(prefix, span, span, url, False),
            Selection(prefix, span, span, DELEGATED_URL, True),
        )
    )
