"""Audit APNIC authority, published feeds and distinct observed route origins."""

from ip_geofeed.authority.discovery import discover
from ip_geofeed.authority.evidence import Evidence
from ip_geofeed.domain.common import InputError
from ip_geofeed.domain.networks import Network, net_key
from ip_geofeed.feed.parser import Feed, parse_feed
from ip_geofeed.networking.deadlines import Deadline, FetchError
from ip_geofeed.networking.transport import Transport
from ip_geofeed.results import Check, Finding, Result
from ip_geofeed.routing import RpkiState

_RPKI_FAILURE: dict[RpkiState, str | None] = {
    "valid": None,
    "not-found": "rpki-not-found",
    "invalid-asn": "rpki-invalid-asn",
    "invalid-length": "rpki-invalid-length",
    "invalid-asn-and-length": "rpki-invalid-asn-and-length",
}


def _origins(
    evidence: Evidence, deadline: Deadline, findings: list[Finding]
) -> tuple[Network, ...] | None:
    try:
        deadline.remaining()
        snapshot = evidence.observations(deadline)
        origins = tuple(sorted(set(snapshot.prefixes), key=net_key))
        deadline.remaining()
    except FetchError, OSError:
        findings.append(Finding("bgp-unavailable"))
        return None
    if not origins:
        findings.append(Finding("no-observed-origin-routes"))
    return origins


def _rpki(
    origins: tuple[Network, ...] | None,
    evidence: Evidence,
    deadline: Deadline,
    findings: list[Finding],
) -> Check:
    if origins is None:
        return Check("rpki", None, 0)
    evaluated: set[Network] = set()
    for route in origins:
        if deadline.clock.now() >= deadline.end:
            break
        try:
            state = evidence.rpki(route, deadline)
            deadline.remaining()
        except FetchError, OSError:
            findings.append(Finding("rpki-unavailable", route))
        else:
            evaluated.add(route)
            if (code := _RPKI_FAILURE[state]) is not None:
                findings.append(Finding(code, route))
    return Check("rpki", len(origins), len(evaluated))


def _feed(url: str, transport: Transport, deadline: Deadline, findings: list[Finding]) -> bool:
    try:
        response = transport.get(url, deadline)
        deadline.remaining()
        if response.status != 200:
            findings.append(Finding("feed-http-status"))
            return True
        parsed = parse_feed(response.body, own=True, check_budget=deadline.remaining)
        deadline.remaining()
    except FetchError, OSError:
        findings.append(Finding("feed-unavailable"))
        return False
    except InputError as exc:
        # Use the parser's explicit failure class, not its message or diagnostic name.
        if exc.severity == "incomplete" or deadline.clock.now() >= deadline.end:
            findings.append(Finding("feed-unavailable"))
            return False
        findings.append(Finding("fetched-feed-invalid"))
        return True
    findings.extend(Finding(code) for code in sorted({code for code, _ in parsed.warnings}))
    return True


def _feeds(
    urls: frozenset[str], transport: Transport, deadline: Deadline, findings: list[Finding]
) -> Check:
    evaluated: set[str] = set()
    for url in sorted(urls):
        if deadline.clock.now() >= deadline.end:
            break
        if _feed(url, transport, deadline, findings):
            evaluated.add(url)
    return Check("feeds", len(urls), len(evaluated))


def audit(feed: Feed, evidence: Evidence, deadline: Deadline) -> Result:
    """Check actual route lengths and selected feed syntax, not candidate membership."""
    findings: list[Finding] = []
    origins = _origins(evidence, deadline, findings)
    rpki = _rpki(origins, evidence, deadline, findings)
    discovery = discover(feed, evidence, deadline, lambda: origins)
    findings.extend(discovery.findings)
    feeds = _feeds(discovery.urls, evidence.transport, deadline, findings)
    return Result((discovery.check, feeds, rpki), tuple(findings))
