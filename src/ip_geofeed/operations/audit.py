"""Orchestrate observed-route, registry authority and fetched-feed checks."""

from ip_geofeed.authority.discovery import Discovery, Selection, discover
from ip_geofeed.authority.evidence import Evidence
from ip_geofeed.authority.routing import RpkiState
from ip_geofeed.domain.common import InputError
from ip_geofeed.domain.execution import Disposition
from ip_geofeed.domain.networks import Network, Span
from ip_geofeed.domain.policy import Policy
from ip_geofeed.domain.reports import Report, StageReason, StageState
from ip_geofeed.geofeed.parser import Feed, parse_feed
from ip_geofeed.geofeed.scope import required_prefixes
from ip_geofeed.networking.deadlines import Deadline, FetchError
from ip_geofeed.networking.transport import Transport

_RPKI_FAILURE_CODES: dict[RpkiState, tuple[str, ...]] = {
    "valid": (),
    "not-found": ("rpki-not-found",),
    "invalid-asn": ("rpki-invalid-asn",),
    "invalid-length": ("rpki-invalid-length",),
    "invalid-asn-and-length": ("rpki-invalid-asn", "rpki-invalid-length"),
}


def _has_in_scope_data(choice: Selection, feed: Feed, deadline: Deadline) -> bool:
    for row in feed.rows:
        deadline.remaining()
        row_span = Span.of(row)
        if choice.registration.covers(row_span) and choice.cell.overlaps(row_span):
            return True
    return False


def _audit_feed(
    choices: list[Selection], transport: Transport, deadline: Deadline, report: Report
) -> Disposition:
    try:
        response = transport.get(choices[0].url, deadline)
    except OSError:
        raise FetchError("network-io-unavailable") from None
    if response.status != 200:
        report.add(
            "feeds", "failure", "feed-http-status", choices[0].prefix, work_id=choices[0].url
        )
        return Disposition.FAILURE
    parsed = parse_feed(
        response.body,
        own=any(not choice.delegated for choice in choices),
        check_budget=deadline.remaining,
    )
    deadline.remaining()
    result = Disposition.WARNING if parsed.warnings else Disposition.COMPLETE
    for code in sorted({code for code, _ in parsed.warnings}):
        report.add("feeds", "warning", code, choices[0].prefix, work_id=choices[0].url)
    for choice in choices:
        deadline.remaining()
        # Ignore out-of-registration rows; never require candidate membership.
        if choice.delegated and not _has_in_scope_data(choice, parsed, deadline):
            report.add(
                "feeds",
                "warning",
                "delegated-feed-has-no-in-scope-data",
                choice.prefix,
                work_id=choice.url,
            )
            result = Disposition.WARNING
    return result


def _evaluate_feed(
    url: str, choices: list[Selection], transport: Transport, deadline: Deadline, report: Report
) -> None:
    report.attempt("feeds", url)
    try:
        result = _audit_feed(choices, transport, deadline, report)
    except InputError as exc:
        report.add("feeds", exc.severity, "fetched-" + exc.code, choices[0].prefix, work_id=url)
        if exc.severity == "failure":
            report.evaluate("feeds", url, Disposition.FAILURE)
    except FetchError as exc:
        report.add("feeds", "incomplete", exc.code, choices[0].prefix, work_id=url)
    else:
        report.evaluate("feeds", url, result)


def audit_feeds(
    discovery: Discovery, transport: Transport, deadline: Deadline, report: Report
) -> None:
    """Validate selected remote feeds independently of proposed rows."""
    if not report.matches_selection(choice.witness() for choice in discovery.selected):
        report.add("feeds", "incomplete", "authority-selection-mismatch")
        return
    if not discovery.selected:
        reason = (
            StageReason.NO_SELECTED_URLS
            if report.execution("authority").state == StageState.COMPLETE
            else StageReason.AUTHORITY_BLOCKED
        )
        report.skip("feeds", reason)
        return
    grouped: dict[str, list[Selection]] = {}
    for choice in discovery.selected:
        grouped.setdefault(choice.url, []).append(choice)
    report.start("feeds", grouped)
    for url, choices in grouped.items():
        if deadline.clock.now() >= deadline.end:
            break
        _evaluate_feed(url, choices, transport, deadline, report)
    report.finish("feeds")


def _audit_observations(
    evidence: Evidence, deadline: Deadline, report: Report
) -> tuple[Network, ...] | None:
    report.start("bgp", ("snapshot",))
    if deadline.clock.now() >= deadline.end:
        return None
    report.attempt("bgp", "snapshot")
    try:
        observed = evidence.observations(deadline)
    except (FetchError, OSError) as exc:
        report.add(
            "bgp",
            "incomplete",
            exc.code if isinstance(exc, FetchError) else "network-io-unavailable",
        )
        report.skip("rpki", StageReason.BGP_UNAVAILABLE)
        return None
    origins = tuple(dict.fromkeys(observed.prefixes))
    try:
        report.record_observation(observed.evidence, origins)
    except ValueError:
        report.add("bgp", "incomplete", "malformed-bgp-observation")
        report.skip("rpki", StageReason.BGP_UNAVAILABLE)
        return None
    report.evaluate("bgp", "snapshot", Disposition.COMPLETE if origins else Disposition.WARNING)
    report.finish("bgp")
    if not origins:
        report.add("bgp", "warning", "no-observed-origin-routes")
        report.skip("rpki", StageReason.NO_OBSERVED_ROUTES)
    return origins


def _audit_rpki(
    origins: tuple[Network, ...], evidence: Evidence, deadline: Deadline, report: Report
) -> None:
    distinct = tuple(dict.fromkeys(origins))
    report.start("rpki", distinct)
    for route in distinct:
        if deadline.clock.now() >= deadline.end:
            break
        report.attempt("rpki", route)
        try:
            state = evidence.rpki(route, deadline)
        except (FetchError, OSError) as exc:
            code = exc.code if isinstance(exc, FetchError) else "network-io-unavailable"
            report.record_route_result(route, None, (code,))
            if deadline.clock.now() >= deadline.end:
                break
        else:
            codes = _RPKI_FAILURE_CODES[state]
            report.record_route_result(
                route, Disposition.FAILURE if codes else Disposition.COMPLETE, codes
            )
    report.finish("rpki")


def audit(
    feed: Feed, policy: Policy, evidence: Evidence, deadline: Deadline, report: Report
) -> None:
    """Audit observed routes, registry authority and selected feeds within one budget."""
    required = required_prefixes(feed.rows, policy.delegations)
    origins = _audit_observations(evidence, deadline, report)
    if origins:
        _audit_rpki(origins, evidence, deadline, report)
    discovered = discover(
        feed, policy, evidence, deadline, report, lambda: origins, required=required
    )
    audit_feeds(discovered, evidence.transport, deadline, report)
