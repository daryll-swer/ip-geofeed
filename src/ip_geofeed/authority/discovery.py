"""Select the most specific corroborated publication in each APNIC range."""

from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from itertools import pairwise

from ip_geofeed.authority.authorisation import supporting_route
from ip_geofeed.authority.evidence import Evidence
from ip_geofeed.authority.registration import Registration, merge_reference
from ip_geofeed.domain.common import CANDIDATE_LIMIT, SELECTED_URL_LIMIT
from ip_geofeed.domain.networks import Network, Span, net_key
from ip_geofeed.feed.parser import Feed
from ip_geofeed.networking.addresses import url_target
from ip_geofeed.networking.deadlines import Deadline, FetchError
from ip_geofeed.results import Check, Finding

_LEASE_DENIAL = {
    "invalid": "lease-invalid",
    "no-irr": "lease-no-irr",
    "no-route": "lease-no-route",
}


class _SelectionLimit(Exception):
    """Locally selected distinct URLs exceeded the row or aggregate cap."""


@dataclass(frozen=True)
class Discovery:
    """Authority coverage and selected URLs, with URLs omitted from repr."""

    urls: frozenset[str] = field(repr=False)
    check: Check
    findings: tuple[Finding, ...] = ()


def partition(area: Span, boundaries: Iterable[Span]) -> list[Span]:
    """Split an inclusive range without gaps at overlapping registry boundaries."""
    edges = {area.first, area.last + 1}
    for bound in boundaries:
        if area.overlaps(bound):
            edges.update((max(area.first, bound.first), min(area.last, bound.last) + 1))
    return [Span(area.version, lo, hi - 1) for lo, hi in pairwise(sorted(edges))]


def _registry_layers(spans: Iterable[Span], cell: Span) -> list[Span]:
    layers = sorted(
        (span for span in spans if span.covers(cell)),
        key=lambda span: (span.last - span.first, span.first),
    )
    if not layers or any(not larger.covers(smaller) for smaller, larger in pairwise(layers)):
        raise FetchError("ambiguous-registry-boundaries")
    return layers


@dataclass
class _Row:
    prefix: Network
    own_registrant: str
    evidence: Evidence
    deadline: Deadline
    observations: Callable[[], tuple[Network, ...] | None]
    codes: dict[str, None] = field(default_factory=dict)
    references: dict[Span, tuple[Registration, str | None]] = field(default_factory=dict)
    leases: dict[Span, str] = field(default_factory=dict)

    def _reference(
        self, span: Span, primary: Registration, records: list[Registration]
    ) -> tuple[Registration, str | None]:
        if span not in self.references:
            reg = (
                primary if primary.span == span else self.evidence.corroborate(span, self.deadline)
            )
            ref = merge_reference(reg, records, self.evidence.transport)
            # A supplied transport cannot grant a registration a port exception.
            self.references[span] = (reg, url_target(ref).url if ref is not None else None)
        return self.references[span]

    def _authorised(self, reg: Registration) -> bool:
        if not reg.registrant:
            raise FetchError("missing-network-registrant")
        if reg.registrant == self.own_registrant:
            return True
        span = reg.span
        # A lease must support the whole geographic row, not just this cell.
        if not span.covers(Span.of(self.prefix)):
            self.codes["lease-does-not-cover-row"] = None
            return False
        if span not in self.leases:
            self.leases[span] = supporting_route(
                self.prefix, span, self.observations(), self.evidence, self.deadline
            )
        lease = self.leases[span]
        if lease == "valid":
            return True
        if lease == "irr":
            self.codes["lease-supported-by-apnic-irr"] = None
            return True
        self.codes[_LEASE_DENIAL[lease]] = None
        return False

    def _cell(
        self, cell: Span, primary: Registration, by_span: dict[Span, list[Registration]]
    ) -> str | None:
        layers = _registry_layers(by_span, cell)
        closest = layers[0]
        reg, ref = self._reference(closest, primary, by_span[closest])
        if not self._authorised(reg):
            return None
        owned = reg.registrant == self.own_registrant
        for ancestor in layers[1:]:
            if ref is not None:
                break
            self.deadline.remaining()
            reg, ref = self._reference(ancestor, primary, by_span[ancestor])
        if ref is None:
            code = "owned-reference-undiscoverable" if owned else "leased-reference-missing"
            self.codes[code] = None
        else:
            if reg.missing_media:
                self.codes["rdap-geofeed-media-type-missing"] = None
            if not reg.urls:
                self.codes["plaintext-whois-url-binding"] = None
        return ref

    def select(self) -> set[str]:
        self.deadline.remaining()
        records, primary = self.evidence.ranges(self.prefix, self.deadline)
        by_span: dict[Span, list[Registration]] = {}
        for record in records:
            by_span.setdefault(record.span, []).append(record)
        urls: set[str] = set()
        for cell in partition(Span.of(self.prefix), by_span):
            self.deadline.remaining()
            ref = self._cell(cell, primary, by_span)
            if ref is not None:
                urls.add(ref)
                if len(urls) > SELECTED_URL_LIMIT:
                    raise _SelectionLimit
        self.deadline.remaining()
        return urls


def discover(
    feed: Feed,
    evidence: Evidence,
    deadline: Deadline,
    observations: Callable[[], tuple[Network, ...] | None],
) -> Discovery:
    """Evaluate candidate rows, consulting routes only for third-party leases."""
    expected = len(feed.rows)
    if not expected:
        return Discovery(frozenset(), Check("authority", 0, 0))
    if expected > CANDIDATE_LIMIT:
        return Discovery(
            frozenset(), Check("authority", None, 0), (Finding("registry-query-count-limit"),)
        )
    try:
        deadline.remaining()
        own_registrant = evidence.as_registrant(deadline)
        deadline.remaining()
    except FetchError, OSError:
        return Discovery(
            frozenset(), Check("authority", expected, 0), (Finding("authority-unavailable"),)
        )

    urls: set[str] = set()
    findings: list[Finding] = []
    evaluated: set[Network] = set()
    for prefix in sorted(feed.rows, key=net_key):
        if deadline.clock.now() >= deadline.end:
            break
        row = _Row(prefix, own_registrant, evidence, deadline, observations)
        try:
            selected = row.select()
            if len(urls | selected) > SELECTED_URL_LIMIT:
                raise _SelectionLimit
        except _SelectionLimit:
            row.codes["registry-selection-limit"] = None
        except FetchError, OSError:
            row.codes["authority-unavailable"] = None
        else:
            # Do not commit a partial row's URLs if any cell was inconclusive.
            urls.update(selected)
            evaluated.add(prefix)
        findings.extend(Finding(code, prefix) for code in row.codes)
    return Discovery(frozenset(urls), Check("authority", expected, len(evaluated)), tuple(findings))
