"""Shared publication evidence fixtures."""

from ip_geofeed.authority.discovery import Discovery, Selection
from ip_geofeed.domain.execution import Disposition
from ip_geofeed.domain.networks import Span, network
from ip_geofeed.domain.obligations import cover, partition_scope
from ip_geofeed.domain.reports import Report

URL = "https://managed.example/feed"
DELEGATED_URL = "https://delegate.example/feed"
EXPECTED = b"8.8.8.0/24,US,,Example,0001\r\n"


def discover_url(url: str, report: Report) -> Discovery:
    prefix = network("8.8.8.0/24")
    delegated = network("9.9.9.0/24")
    managed_span, delegated_span = Span.of(prefix), Span.of(delegated)
    selection = Discovery(
        (
            Selection(prefix, managed_span, managed_span, url, False),
            Selection(
                delegated,
                delegated_span,
                delegated_span,
                DELEGATED_URL if url != DELEGATED_URL else "https://independent.example/feed",
                True,
            ),
        )
    )
    record_selection(report, selection)
    return selection


def record_selection(report: Report, selection: Discovery) -> None:
    scope = partition_scope(
        frozenset(item.prefix for item in selection.selected if not item.delegated),
        frozenset(item.prefix for item in selection.selected if item.delegated),
    )
    report.plan_authority(frozenset(scope.required_prefixes), scope.required_prefixes, scope=scope)
    for part in scope.partitions:
        report.attempt("authority", part.prefix)
        cells = tuple(
            item.witness()[1] for item in selection.selected if item.prefix == part.prefix
        )
        report.record_prefix(cover(part, cells), Disposition.COMPLETE)
    report.finish("authority")
    report.record_discovery(len(selection.urls), len(selection.managed))
