"""Check independently recorded work, dependencies and public finding consistency."""

from collections.abc import Iterable, Mapping

from ip_geofeed.domain.execution import (
    Disposition,
    Execution,
    ReportStage,
    StageReason,
    StageState,
    Work,
)
from ip_geofeed.domain.findings import (
    CANDIDATE_DELEGATION_CONFLICT,
    CANDIDATE_SCOPE_LIMIT,
    EMPTY_BGP,
    FINDING_LIMIT,
    NO_MANAGED,
    OWNED_UNDISCOVERABLE,
    RPKI_EVIDENCE_MISSING,
    RPKI_FINDING_CONTRADICTION,
    SEVERITY,
    SIZE_LIMIT,
    Finding,
    ReportOutcome,
    ReportSeverity,
)
from ip_geofeed.domain.networks import network
from ip_geofeed.domain.observations import ObservationEvidence
from ip_geofeed.domain.reports import DiscoveryCounts, ReportMode
from ip_geofeed.domain.retention import RECEIPTS_UNAVAILABLE, REFERENCE_COLLISION
from ip_geofeed.evidence.finding_contracts import (
    CSV_FATAL,
    CSV_LIMITS,
    REGISTRATION_NOTES,
    recognised_finding_fits,
)
from ip_geofeed.evidence.receipts import EMPTY_SHA256, Receipts, prefix_commitment
from ip_geofeed.evidence.terminal_findings import input_stops

_SUPERSEDED = "main-revision-superseded"
_AUTHORITY_INFO = REGISTRATION_NOTES | {"geofeed-signature-not-verified"}
_UNREADABLE = CSV_LIMITS | {
    "accepted-feed-unavailable",
    "accepted-policy-unavailable",
    CANDIDATE_SCOPE_LIMIT,
    "local-file-unavailable",
    "policy-entry-limit",
    "policy-nesting-limit",
    "policy-unavailable",
}
_REVISION_INPUT_CODES = {
    "accepted-feed-unavailable",
    "accepted-policy-unavailable",
    "candidate-not-accepted-revision",
    "policy-not-accepted-revision",
}
_INPUT_FAILURES = CSV_FATAL | {
    CANDIDATE_DELEGATION_CONFLICT,
    "candidate-not-accepted-revision",
    "invalid-policy",
    "policy-not-accepted-revision",
}
_RESERVED_FINDINGS: dict[str, tuple[ReportStage, ReportSeverity]] = {
    OWNED_UNDISCOVERABLE: ("authority", "warning"),
    "delegated-feed-has-no-in-scope-data": ("feeds", "warning"),
    REFERENCE_COLLISION: ("authority", "failure"),
    "explicit-row-in-independent-delegation": ("authority", "failure"),
    "delegated-reference-missing": ("authority", "failure"),
    "delegation-inherits-external-reference": ("authority", "failure"),
    "leased-reference-missing": ("authority", "failure"),
    "lease-does-not-cover-row": ("authority", "failure"),
    "lease-invalid": ("authority", "failure"),
    "lease-no-irr": ("authority", "failure"),
    "lease-no-route": ("authority", "failure"),
    "rdap-geofeed-media-type-missing": ("authority", "warning"),
    "rpki-not-found": ("rpki", "failure"),
    "rpki-invalid-asn": ("rpki", "failure"),
    "rpki-invalid-length": ("rpki", "failure"),
    "feed-http-status": ("feeds", "failure"),
    "publication-byte-mismatch": ("publication", "failure"),
    "publication-http-status": ("publication", "failure"),
}


def _ordinary_finding(finding: Finding, execution: Execution) -> bool:
    stage, severity = finding.stage, finding.severity
    state, work = execution.state, execution.work
    if severity == "incomplete":
        return state == StageState.INCOMPLETE
    if state not in {StageState.COMPLETE, StageState.INCOMPLETE}:
        return False
    scope_mismatch = execution.reason == StageReason.WORK_SCOPE_MISMATCH
    if severity == "failure":
        progress = work.attempted if stage == "authority" else work.evaluated
        return stage not in {"bgp", "currency"} and (scope_mismatch or progress > 0)
    return (
        severity == "warning"
        and stage not in {"bgp", "rpki", "currency"}
        and (scope_mismatch or work.attempted > 0)
    )


def _finding_code_fits(finding: Finding, mode: ReportMode) -> bool:
    code = finding.code
    if code in {REFERENCE_COLLISION, CANDIDATE_DELEGATION_CONFLICT} and finding.prefix is not None:
        return False
    if code in _REVISION_INPUT_CODES and (mode != "publication" or finding.prefix is not None):
        return False
    if code in _UNREADABLE:
        return (finding.stage, finding.severity, finding.prefix) == ("input", "incomplete", None)
    if code in _INPUT_FAILURES:
        return (finding.stage, finding.severity, finding.prefix) == ("input", "failure", None)
    expected = _RESERVED_FINDINGS.get(code)
    if expected is not None:
        return (finding.stage, finding.severity) == expected
    return recognised_finding_fits(finding)


def _check_finding(finding: Finding, execution: Execution) -> None:
    stage, severity, code, prefix = finding.stage, finding.severity, finding.code, finding.prefix
    identity = (stage, severity, prefix)
    state, work = execution.state, execution.work
    if code in _AUTHORITY_INFO or severity == "info":
        valid = stage == "authority" and severity == "info" and code in _AUTHORITY_INFO
        valid &= state in {StageState.COMPLETE, StageState.INCOMPLETE}
    elif code == _SUPERSEDED:
        valid = identity == ("currency", "superseded", None) and state == StageState.SUPERSEDED
    elif code == EMPTY_BGP:
        valid = identity == ("bgp", "warning", None) and _accounted(execution)
    elif code == NO_MANAGED:
        valid = identity == ("publication", "warning", None) and (
            state == StageState.SKIPPED and execution.reason == StageReason.NO_MANAGED_URLS
        )
    elif code == RPKI_EVIDENCE_MISSING:
        valid = (
            identity == ("rpki", "incomplete", None)
            and state == StageState.INCOMPLETE
            and work.expected is not None
            and work.expected > 0
            and work.attempted == 0
        )
    elif code == RPKI_FINDING_CONTRADICTION:
        # A late contradiction does not turn a completed evaluation into a timeout.
        valid = identity == ("rpki", "incomplete", None) and work.attempted > 0
    elif code in {SIZE_LIMIT, FINDING_LIMIT}:
        valid = severity == "incomplete" and prefix is None
    elif code == RECEIPTS_UNAVAILABLE:
        valid = stage in {"authority", "bgp"} and severity == "incomplete" and prefix is None
    else:
        valid = _ordinary_finding(finding, execution)
    if not valid:
        raise ValueError


def check_findings(
    mode: ReportMode,
    stages: Mapping[ReportStage, Execution],
    findings: dict[ReportStage, list[Finding]],
) -> None:
    """Check recognised provenance, stage progress and exact refusal signatures."""
    for stage, members in findings.items():
        for finding in members:
            if not _finding_code_fits(finding, mode):
                raise ValueError
            _check_finding(finding, stages[stage])
    rpki = {finding.code for finding in findings.get("rpki", [])}
    if RPKI_EVIDENCE_MISSING in rpki and rpki - {RPKI_EVIDENCE_MISSING, FINDING_LIMIT}:
        raise ValueError
    _check_input_refusal(findings["input"], stages)


def _check_input_refusal(findings: list[Finding], stages: Mapping[ReportStage, Execution]) -> None:
    stops = input_stops(findings)
    if len(stops) > 1 and any(
        f.code in {CANDIDATE_DELEGATION_CONFLICT, CANDIDATE_SCOPE_LIMIT} for f in stops
    ):
        raise ValueError
    for finding in stops:
        if finding.code in _INPUT_FAILURES:
            expected = Execution(StageState.COMPLETE, None, Work(1, 1, 1))
            skip = StageReason.INVALID_INPUT
        elif finding.code in _UNREADABLE:
            expected = Execution(StageState.INCOMPLETE, StageReason.WORK_INCOMPLETE, Work(1, 1, 0))
            skip = StageReason.UNREADABLE_INPUT
        else:
            continue  # An interruption need not have an input refusal's skips.
        if stages["input"] != expected or not all(
            _skip(execution, skip) for stage, execution in stages.items() if stage != "input"
        ):
            raise ValueError


def _skip(execution: Execution, reason: StageReason) -> bool:
    return execution.state == StageState.SKIPPED and execution.reason == reason


def _unstarted(execution: Execution) -> bool:
    return execution.state == StageState.INCOMPLETE and execution.work == Work(None, 0, 0)


def _accounted(execution: Execution) -> bool:
    return execution.state == StageState.COMPLETE or execution.reason == StageReason.WORK_UNFINISHED


def _check_route_work(
    bgp: Execution,
    rpki: Execution,
    findings: list[Finding],
    prefixes: int | None,
) -> None:
    empty = any(finding.code == EMPTY_BGP for finding in findings)
    truncated = any(finding.code == FINDING_LIMIT for finding in findings)
    interrupted = bgp.reason == StageReason.WORK_UNFINISHED and prefixes is None
    if interrupted:
        if empty or not _unstarted(rpki):
            raise ValueError
    elif _accounted(bgp):
        if prefixes is None:
            raise ValueError
        if prefixes == 0:
            if not (
                ((empty or truncated) and _skip(rpki, StageReason.NO_OBSERVED_ROUTES))
                or (rpki.reason == StageReason.WORK_SCOPE_MISMATCH and _unstarted(rpki))
            ):
                raise ValueError
        elif (
            empty
            or rpki.state == StageState.SKIPPED
            or rpki.work.expected in {None, 0}
            or rpki.work.expected != prefixes
        ):
            raise ValueError
    elif (
        prefixes is not None
        or empty
        or not (
            _unstarted(rpki)
            or (
                _skip(rpki, StageReason.BGP_UNAVAILABLE)
                and bgp.state == StageState.INCOMPLETE
                and bgp.work == Work(1, 1, 0)
                # A transport or retention marker is not a lookup diagnosis.
                and any(
                    finding.severity == "incomplete"
                    and finding.code not in {FINDING_LIMIT, SIZE_LIMIT, RECEIPTS_UNAVAILABLE}
                    for finding in findings
                )
            )
        )
    ):
        raise ValueError


def _rpki_failure_labels(findings: Iterable[Finding]) -> set[str]:
    return {
        f.prefix
        for f in findings
        if f.stage == "rpki" and f.severity == "failure" and f.prefix is not None
    }


def _check_audit(
    stages: dict[ReportStage, Execution],
    findings: dict[ReportStage, list[Finding]],
    prefixes: int | None,
    counts: DiscoveryCounts | None,
) -> None:
    bgp, rpki, authority, feeds = (stages[key] for key in ("bgp", "rpki", "authority", "feeds"))
    _check_route_work(bgp, rpki, findings["bgp"], prefixes)
    if len(_rpki_failure_labels(findings["rpki"])) > rpki.work.evaluated:
        raise ValueError
    if counts is None:
        valid = _unstarted(feeds) or (
            authority.state == StageState.INCOMPLETE and _skip(feeds, StageReason.AUTHORITY_BLOCKED)
        )
    elif counts.selected_urls == 0:
        valid = (_accounted(authority) and _skip(feeds, StageReason.NO_SELECTED_URLS)) or (
            feeds.reason == StageReason.WORK_SCOPE_MISMATCH and _unstarted(feeds)
        )
    else:
        valid = (
            feeds.state in {StageState.COMPLETE, StageState.INCOMPLETE}
            and feeds.work.expected == counts.selected_urls
        )
    if bgp.state == StageState.SKIPPED or authority.state == StageState.SKIPPED or not valid:
        raise ValueError


def _check_publication(
    stages: dict[ReportStage, Execution],
    findings: dict[ReportStage, list[Finding]],
    counts: DiscoveryCounts | None,
) -> None:
    currency, authority, publication = (
        stages[key] for key in ("currency", "authority", "publication")
    )
    denied = any(finding.severity == "failure" for finding in findings["authority"])
    stale = any(finding.code == _SUPERSEDED for finding in findings["currency"])
    if currency.state == StageState.SUPERSEDED:
        stopped = _skip(publication, StageReason.STALE_REVISION) or (
            publication.state == StageState.SUPERSEDED
            and counts is not None
            and _accounted(authority)
            and not denied
            and publication.work.expected == counts.managed_urls
        )
        if (
            not stale
            or not stopped
            or (
                authority.state == StageState.SKIPPED
                and not _skip(authority, StageReason.STALE_REVISION)
            )
        ):
            raise ValueError
        return
    if currency.state == StageState.SKIPPED or authority.state == StageState.SKIPPED:
        raise ValueError
    if currency.work.expected is None and (
        authority.work.expected is not None or counts is not None or publication.work.attempted
    ):
        raise ValueError
    if not _accounted(authority) or counts is None or denied:
        valid = _unstarted(publication) or _skip(publication, StageReason.AUTHORITY_BLOCKED)
    elif counts.managed_urls == 0:
        valid = (
            _accounted(currency)
            and _skip(publication, StageReason.NO_MANAGED_URLS)
            and any(
                finding.code in {NO_MANAGED, FINDING_LIMIT} for finding in findings["publication"]
            )
        ) or (
            _unstarted(publication)
            and (
                currency.state == StageState.INCOMPLETE
                or publication.reason == StageReason.WORK_SCOPE_MISMATCH
            )
        )
    else:
        valid = (
            publication.state in {StageState.COMPLETE, StageState.INCOMPLETE}
            and publication.work.expected == counts.managed_urls
            and (_accounted(currency) or publication.work.evaluated == 0)
        )
    if not valid:
        raise ValueError


def _check_dependencies(
    mode: ReportMode,
    stages: dict[ReportStage, Execution],
    findings: dict[ReportStage, list[Finding]],
    observation: ObservationEvidence | None,
    counts: DiscoveryCounts | None,
) -> None:
    prefixes = observation.prefixes if observation is not None else None
    if prefixes is not None and mode != "audit":
        raise ValueError
    candidate = stages["input"]
    input_findings = findings["input"]
    downstream = [execution for stage, execution in stages.items() if stage != "input"]
    if (
        mode == "publication"
        and _unstarted(candidate)
        and stages["currency"].state == StageState.SUPERSEDED
    ):
        if not (
            counts is None
            and observation is None
            and not input_findings
            and _skip(stages["authority"], StageReason.STALE_REVISION)
            and _skip(stages["publication"], StageReason.STALE_REVISION)
            and findings["currency"] == [Finding("currency", "superseded", _SUPERSEDED)]
            and not findings["authority"]
            and not findings["publication"]
        ):
            raise ValueError
        return
    if candidate.state == StageState.SKIPPED:
        raise ValueError
    if any(finding.severity == "failure" for finding in input_findings):
        allowed = _accounted(candidate) and all(
            _skip(stage, StageReason.INVALID_INPUT) for stage in downstream
        )
    elif not _accounted(candidate):
        unreadable = any(
            finding.severity == "incomplete" and finding.code in _UNREADABLE
            for finding in input_findings
        )
        allowed = (
            unreadable and all(_skip(stage, StageReason.UNREADABLE_INPUT) for stage in downstream)
        ) or all(_unstarted(stage) for stage in downstream)
    else:
        if (
            counts is not None
            and counts.selected_urls == 0
            and stages["authority"].reason != StageReason.WORK_SCOPE_MISMATCH
            and not any(
                finding.severity == "failure"
                or (finding.severity == "warning" and finding.code == OWNED_UNDISCOVERABLE)
                or finding.code == FINDING_LIMIT
                for finding in findings["authority"]
            )
        ):
            raise ValueError
        if mode == "audit":
            _check_audit(stages, findings, prefixes, counts)
        else:
            _check_publication(stages, findings, counts)
        return
    if not allowed or prefixes is not None or counts is not None:
        raise ValueError


def check_execution(
    mode: ReportMode,
    stages: dict[ReportStage, Execution],
    findings: dict[ReportStage, list[Finding]],
    observation: ObservationEvidence | None,
    counts: DiscoveryCounts | None,
) -> ReportOutcome:
    """Check stage dependencies and reconstruct the reported outcome."""
    authority = stages["authority"]
    if counts is None:
        if authority.state == StageState.COMPLETE:
            raise ValueError
    elif not (
        _accounted(authority)
        or (
            authority.state == StageState.INCOMPLETE
            and authority.work.evaluated
            and (counts.selected_urls or authority.reason == StageReason.WORK_SCOPE_MISMATCH)
        )
    ):
        raise ValueError
    _check_dependencies(mode, stages, findings, observation, counts)
    outcomes: list[ReportOutcome] = ["pass"]
    for execution in stages.values():
        if execution.state == StageState.INCOMPLETE:
            outcomes.append("incomplete")
        elif execution.state == StageState.SUPERSEDED:
            outcomes.append("superseded")
    outcomes.extend(
        f.severity for members in findings.values() for f in members if f.severity != "info"
    )
    return max(outcomes, key=SEVERITY.__getitem__)


def _work_matches(states: tuple[Disposition, ...], work: Work) -> bool:
    return (
        len(states) == (work.expected or 0)
        and sum(state != Disposition.UNATTEMPTED for state in states) == work.attempted
        and sum(state.evaluated for state in states) == work.evaluated
    )


def check_execution_receipts(
    mode: ReportMode,
    value: Receipts | None,
    stages: Mapping[ReportStage, Execution],
    findings: tuple[Finding, ...],
    counts: DiscoveryCounts | None,
    observations: ObservationEvidence | None,
) -> None:
    """Check decoded receipts against public work and diagnostic commitments."""
    if value is None:
        if not any(
            finding.code == RECEIPTS_UNAVAILABLE
            and finding.severity == "incomplete"
            and finding.stage in {"authority", "bgp"}
            and finding.prefix is None
            for finding in findings
        ):
            raise ValueError
        return
    if any(finding.code == RECEIPTS_UNAVAILABLE for finding in findings):
        raise ValueError
    authority = stages["authority"]
    if (
        value.generation > (1 if mode == "audit" else 2)
        or (authority.state == StageState.SKIPPED and value.generation != 0)
        or (value.authority and value.generation == 0)
        or not _work_matches(value.authority, authority.work)
        or any(not value.authority[cell.prefix].evaluated for cell in value.selections)
        or (not value.authority and value.absent_sha256 != EMPTY_SHA256)
    ):
        raise ValueError
    stage: ReportStage = "feeds" if mode == "audit" else "publication"
    eligible = _read_group_work(value, stages[stage], findings, mode, counts)
    _check_dispositions(value, eligible, stage, findings)
    _check_route_commitments(value, stages, observations, findings)


def _read_group_work(
    value: Receipts,
    execution: Execution,
    findings: tuple[Finding, ...],
    mode: ReportMode,
    counts: DiscoveryCounts | None,
) -> tuple[Disposition, ...]:
    managed = {cell.group for cell in value.selections if not cell.delegated}
    delegated = {cell.group for cell in value.selections if cell.delegated}
    if counts is not None and len(managed) != counts.managed_urls:
        raise ValueError
    if bool(managed & delegated) != any(
        finding.code == REFERENCE_COLLISION for finding in findings
    ):
        raise ValueError
    eligible: list[Disposition] = []
    for i, state in enumerate(value.groups):
        excluded = mode == "publication" and i not in managed
        if excluded != (state == Disposition.EXCLUDED):
            raise ValueError
        if not excluded:
            eligible.append(state)
    if execution.work.expected is None:
        if any(state != Disposition.UNATTEMPTED for state in eligible):
            raise ValueError
    elif not _work_matches(tuple(eligible), execution.work):
        raise ValueError
    return tuple(eligible)


def _check_dispositions(
    value: Receipts,
    eligible: tuple[Disposition, ...],
    stage: ReportStage,
    findings: tuple[Finding, ...],
) -> None:
    for owner, states in (("authority", value.authority), (stage, eligible)):
        severities = {finding.severity for finding in findings if finding.stage == owner}
        if (
            (Disposition.FAILURE in states and "failure" not in severities)
            or (Disposition.WARNING in states and "warning" not in severities)
            or (owner == stage and "failure" in severities and Disposition.FAILURE not in states)
        ):
            raise ValueError


def _check_route_commitments(
    value: Receipts,
    stages: Mapping[ReportStage, Execution],
    observations: ObservationEvidence | None,
    findings: tuple[Finding, ...],
) -> None:
    if observations is None:
        if value.observed_sha256 is not None or value.rpki_sha256 is not None:
            raise ValueError
    else:
        routing = stages["rpki"]
        labels = _rpki_failure_labels(findings)
        if (
            value.observed_sha256 is None
            or value.rpki_sha256 is None
            or (value.observed_sha256 == EMPTY_SHA256) != (observations.prefixes == 0)
            or (value.rpki_sha256 == EMPTY_SHA256) != (routing.work.evaluated == 0)
            or (value.rpki_sha256 == value.observed_sha256)
            != (routing.work.evaluated == observations.prefixes)
            or (
                bool(labels)
                and len(labels) == routing.work.evaluated
                and value.rpki_sha256 != prefix_commitment(map(network, labels))
            )
            or (
                routing.work.evaluated == routing.work.attempted
                and any(f.code == RPKI_FINDING_CONTRADICTION for f in findings)
            )
        ):
            raise ValueError
