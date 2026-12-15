"""Independently verify untrusted execution evidence and accepted scope."""

from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass
from types import MappingProxyType
from typing import Literal, Self, cast

from ip_geofeed.domain.common import load_json, object_fields
from ip_geofeed.domain.execution import Disposition
from ip_geofeed.domain.findings import (
    CANDIDATE_DELEGATION_CONFLICT,
    CANDIDATE_SCOPE_LIMIT,
    RPKI_FINDING_CONTRADICTION,
)
from ip_geofeed.domain.networks import Network, Span, network, public_ip
from ip_geofeed.domain.obligations import InputObligations
from ip_geofeed.domain.observations import ObservationEvidence
from ip_geofeed.domain.reports import (
    CODE,
    EMPTY_BGP,
    FINDING_LIMIT,
    MAX_CANDIDATES,
    MAX_FINDINGS,
    MAX_REPORT_CHARS,
    MAX_SELECTIONS,
    NO_MANAGED,
    OWNED_UNDISCOVERABLE,
    REPORT_VERSION,
    RPKI_EVIDENCE_MISSING,
    SEVERITY,
    SHA,
    SIZE_LIMIT,
    STAGES,
    DiscoveryCounts,
    Execution,
    Finding,
    ReportMode,
    ReportOutcome,
    ReportSeverity,
    ReportStage,
    RunBinding,
    StageReason,
    StageState,
    Work,
)
from ip_geofeed.evidence.encoding import (
    EMPTY_SHA256,
    absence_commitment,
    decode_receipts,
    prefix_commitment,
)
from ip_geofeed.evidence.finding_contracts import (
    CSV_FATAL,
    CSV_LIMITS,
    REGISTRATION_NOTES,
    recognised_finding_fits,
    recognised_finding_progress,
)
from ip_geofeed.evidence.operation_findings import (
    AuthorityQueries,
    AuthorityQuery,
    AuthoritySlot,
    disputed_authority_operations,
    disputed_observation_claims,
    disputed_single_stops,
    unconstrained_cover,
)
from ip_geofeed.evidence.receipts import Receipts
from ip_geofeed.evidence.route_findings import RouteEvidence, route_evidence
from ip_geofeed.evidence.terminal_findings import (
    TerminalDisputes,
    disputed_group_findings,
    disputed_input_findings,
    feed_stage_finding,
    input_stops,
)

_REPORT_FIELDS = {
    "version",
    "mode",
    "revision",
    "outcome",
    "stages",
    "findings",
    "observations",
    "discovery",
    "receipts",
}
_SUPERSEDED = "main-revision-superseded"
_DELEGATED_FEED_EMPTY = "delegated-feed-has-no-in-scope-data"
_REFERENCE_COLLISION = "managed-and-delegated-reference-collision"
_EXPLICIT_DELEGATION = "explicit-row-in-independent-delegation"
_RECEIPTS_UNAVAILABLE = "receipt-evidence-unavailable"
_DELEGATED_MISSES = {"delegated-reference-missing", "delegation-inherits-external-reference"}
_MANAGED_MISSES = {
    OWNED_UNDISCOVERABLE,
    "leased-reference-missing",
    # These deny a cell conclusively; unavailable lease evidence does not.
    "lease-does-not-cover-row",
    "lease-invalid",
    "lease-no-irr",
    "lease-no-route",
}
_MANAGED_FINDINGS = _MANAGED_MISSES | {"lease-evidence-unavailable", "lease-supported-by-apnic-irr"}
_SELECTION_FINDINGS = {"plaintext-whois-url-binding", "rdap-geofeed-media-type-missing"}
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
    _DELEGATED_FEED_EMPTY: ("feeds", "warning"),
    _REFERENCE_COLLISION: ("authority", "failure"),
    _EXPLICIT_DELEGATION: ("authority", "failure"),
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
_SKIPS = {
    StageReason.INVALID_INPUT,
    StageReason.UNREADABLE_INPUT,
    StageReason.NO_OBSERVED_ROUTES,
    StageReason.BGP_UNAVAILABLE,
    StageReason.NO_SELECTED_URLS,
    StageReason.AUTHORITY_BLOCKED,
    StageReason.NO_MANAGED_URLS,
    StageReason.STALE_REVISION,
}
_EMPTY_SCOPES = {
    StageReason.NO_OBSERVED_ROUTES,
    StageReason.NO_SELECTED_URLS,
    StageReason.NO_MANAGED_URLS,
}


def _report_envelope(
    raw: str, mode: ReportMode, revision: str | None, run: RunBinding | None
) -> dict[str, object]:
    if (
        not 0 < len(raw) <= MAX_REPORT_CHARS
        or not raw.isascii()
        or (revision is not None and not SHA.fullmatch(revision))
        or (revision is None and (mode != "audit" or run is not None))
    ):
        raise ValueError
    report = object_fields(load_json(raw))
    fields = _REPORT_FIELDS | {"run"} if run is not None else _REPORT_FIELDS
    if (
        set(report) != fields
        or type(report["version"]) is not int
        or report["version"] != REPORT_VERSION
        or report["mode"] != mode
        or report["revision"] != revision
    ):
        raise ValueError
    if run is not None:
        binding = object_fields(report["run"])
        if set(binding) != {"id", "attempt"} or (
            RunBinding(_count(binding["id"]), _count(binding["attempt"])) != run
        ):
            raise ValueError
    return report


def _count(value: object) -> int:
    if type(value) is not int or value < 0:
        raise ValueError
    return value


def _execution(value: object, stage: ReportStage) -> Execution:
    fields = object_fields(value)
    if set(fields) != {"state", "reason", "work"}:
        raise ValueError
    state_value, reason_value = fields["state"], fields["reason"]
    if not isinstance(state_value, str) or (
        reason_value is not None and not isinstance(reason_value, str)
    ):
        raise ValueError
    state = StageState(state_value)
    reason = StageReason(reason_value) if reason_value is not None else None
    counts = object_fields(fields["work"])
    if set(counts) != {"expected", "attempted", "evaluated"}:
        raise ValueError
    expected = _count(counts["expected"]) if counts["expected"] is not None else None
    attempted = _count(counts["attempted"])
    evaluated = _count(counts["evaluated"])
    work = Work(expected, attempted, evaluated)
    if not evaluated <= attempted <= (expected if expected is not None else 0):
        raise ValueError
    if expected is not None and (
        (stage == "authority" and expected > MAX_CANDIDATES and attempted != 0)
        or (stage in {"feeds", "publication"} and expected > MAX_SELECTIONS)
    ):
        raise ValueError
    if state == StageState.SKIPPED:
        valid = reason in _SKIPS and work == Work(0 if reason in _EMPTY_SCOPES else None, 0, 0)
    elif state == StageState.COMPLETE:
        valid = reason is None and expected is not None and expected == evaluated > 0
    elif state == StageState.SUPERSEDED:
        valid = reason == StageReason.STALE_REVISION and (
            (stage == "currency" and work == Work(1, 1, 1))
            or (stage == "publication" and expected is not None and expected > 0)
        )
    else:
        valid = (
            (reason == StageReason.WORK_UNKNOWN and expected is None)
            or (
                reason == StageReason.WORK_INCOMPLETE
                and expected is not None
                and evaluated < expected
            )
            or (reason == StageReason.WORK_UNFINISHED and expected == evaluated and evaluated > 0)
            or reason == StageReason.WORK_ID_UNKNOWN
            or (
                reason == StageReason.WORK_SCOPE_MISMATCH
                and (attempted == 0 or stage == "authority")
            )
        )
    if not valid or (
        stage in {"input", "bgp", "currency"}
        and state != StageState.SKIPPED
        and expected not in {None, 1}
    ):
        raise ValueError
    return Execution(state, reason, work)


def _report_stages(value: object, mode: ReportMode) -> dict[ReportStage, Execution]:
    fields = object_fields(value)
    if set(fields) != set(STAGES[mode]):
        raise ValueError
    return {stage: _execution(fields[stage], stage) for stage in STAGES[mode]}


def _finding_prefix(text: object) -> str:
    if not isinstance(text, str):
        raise ValueError
    parsed = network(text)
    if (
        str(parsed) != text
        or not public_ip(str(parsed.network_address))
        or not public_ip(str(parsed.broadcast_address))
    ):
        raise ValueError
    return text


def _finding(value: object, stages: dict[ReportStage, Execution]) -> Finding:
    item = object_fields(value)
    if set(item) - {"stage", "severity", "code", "prefix"}:
        raise ValueError
    stage, severity, code = item["stage"], item["severity"], item["code"]
    if (
        not isinstance(stage, str)
        or stage not in stages
        or not isinstance(severity, str)
        or severity not in {"info", "warning", "failure", "incomplete", "superseded"}
        or not isinstance(code, str)
        or not CODE.fullmatch(code)
    ):
        raise ValueError
    prefix = _finding_prefix(item["prefix"]) if "prefix" in item else None
    return Finding(stage, cast("ReportSeverity", severity), code, prefix)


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
    if code in {_REFERENCE_COLLISION, CANDIDATE_DELEGATION_CONFLICT} and finding.prefix is not None:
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
    elif code == _RECEIPTS_UNAVAILABLE:
        valid = stage in {"authority", "bgp"} and severity == "incomplete" and prefix is None
    else:
        valid = _ordinary_finding(finding, execution)
    if not valid:
        raise ValueError


def _report_findings(
    value: object, mode: ReportMode, stages: dict[ReportStage, Execution]
) -> dict[ReportStage, list[Finding]]:
    if not isinstance(value, list) or len(value) > MAX_FINDINGS:
        raise ValueError
    findings: dict[ReportStage, list[Finding]] = {stage: [] for stage in stages}
    seen: set[Finding] = set()
    for item in value:
        finding = _finding(item, stages)
        if finding not in seen:
            if not _finding_code_fits(finding, mode):
                raise ValueError
            _check_finding(finding, stages[finding.stage])
            seen.add(finding)
            findings[finding.stage].append(finding)
    rpki = {finding.code for finding in findings.get("rpki", [])}
    if RPKI_EVIDENCE_MISSING in rpki and rpki - {RPKI_EVIDENCE_MISSING, FINDING_LIMIT}:
        raise ValueError
    _check_input_refusal(findings["input"], stages)
    return findings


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


def _observations(value: object) -> ObservationEvidence | None:
    observations = object_fields(value)
    return ObservationEvidence.from_document(observations) if observations else None


def _discovery_counts(value: object, authority: Execution) -> DiscoveryCounts | None:
    if value is None:
        if authority.state == StageState.COMPLETE:
            raise ValueError
        return None
    fields = object_fields(value)
    if set(fields) != {"selected_urls", "managed_urls"}:
        raise ValueError
    selected, managed = _count(fields["selected_urls"]), _count(fields["managed_urls"])
    if not managed <= selected <= MAX_SELECTIONS or not (
        _accounted(authority)
        or (
            authority.state == StageState.INCOMPLETE
            and authority.work.evaluated
            and (selected or authority.reason == StageReason.WORK_SCOPE_MISMATCH)
        )
    ):
        raise ValueError
    return DiscoveryCounts(selected, managed)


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
                and bgp.work.attempted == 1
                and any(finding.severity == "incomplete" for finding in findings)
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
        valid = _skip(feeds, StageReason.NO_SELECTED_URLS) or (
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
    stale = any(finding.code == _SUPERSEDED for finding in findings["currency"])
    if currency.state == StageState.SUPERSEDED:
        stopped = _skip(publication, StageReason.STALE_REVISION) or (
            publication.state == StageState.SUPERSEDED
            and counts is not None
            and _accounted(authority)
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
    if (
        not _accounted(authority)
        or counts is None
        or any(finding.severity == "failure" for finding in findings["authority"])
    ):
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


@dataclass(frozen=True, slots=True)
class DecodedReport:
    """One immutable, independently checked report at an untrusted boundary."""

    mode: ReportMode
    outcome: ReportOutcome
    stages: Mapping[ReportStage, Execution]
    findings: tuple[Finding, ...]
    observations: ObservationEvidence | None
    discovery: DiscoveryCounts | None
    receipts: Receipts | None
    routes: RouteEvidence


def _work_matches(states: tuple[Disposition, ...], work: Work) -> bool:
    return (
        len(states) == (work.expected or 0)
        and sum(state != Disposition.UNATTEMPTED for state in states) == work.attempted
        and sum(state.evaluated for state in states) == work.evaluated
    )


def _read_execution_receipts(
    mode: ReportMode,
    raw: object,
    stages: Mapping[ReportStage, Execution],
    findings: tuple[Finding, ...],
    counts: DiscoveryCounts | None,
    observations: ObservationEvidence | None,
) -> Receipts | None:
    if raw is None:
        if not any(
            finding.code == _RECEIPTS_UNAVAILABLE
            and finding.severity == "incomplete"
            and finding.stage in {"authority", "bgp"}
            and finding.prefix is None
            for finding in findings
        ):
            raise ValueError
        return None
    if any(finding.code == _RECEIPTS_UNAVAILABLE for finding in findings):
        raise ValueError
    value = decode_receipts(raw, counts.selected_urls if counts else 0)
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
    return value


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
        finding.code == _REFERENCE_COLLISION for finding in findings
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


def decode_report(
    raw: str, mode: str, revision: str | None, *, run: RunBinding | None = None
) -> DecodedReport:
    """Parse once and verify schema, stage evidence and outcome independently."""
    try:
        if mode not in STAGES:
            raise ValueError
        report = _report_envelope(raw, mode, revision, run)
        stages = _report_stages(report["stages"], mode)
        findings = _report_findings(report["findings"], mode, stages)
        counts = _discovery_counts(report["discovery"], stages["authority"])
        observation = _observations(report["observations"])
        _check_dependencies(mode, stages, findings, observation, counts)
        rows = tuple(finding for members in findings.values() for finding in members)
        outcomes: list[ReportOutcome] = ["pass"]
        for execution in stages.values():
            if execution.state == StageState.INCOMPLETE:
                outcomes.append("incomplete")
            elif execution.state == StageState.SUPERSEDED:
                outcomes.append("superseded")
        outcomes.extend(finding.severity for finding in rows if finding.severity != "info")
        outcome = max(outcomes, key=SEVERITY.__getitem__)
        if report["outcome"] != outcome:
            raise ValueError
        receipts = _read_execution_receipts(
            mode, report["receipts"], stages, rows, counts, observation
        )
        if (
            mode == "publication"
            and outcome == "superseded"
            and _unstarted(stages["input"])
            and (run is None or receipts != Receipts(0, (), (), (), EMPTY_SHA256))
        ):
            raise ValueError
    except KeyError, ValueError, OverflowError, RecursionError:
        raise ValueError("missing or invalid report") from None
    routing = stages.get("rpki")
    routes = (
        route_evidence(rows, routing.work, observation, receipts)
        if routing is not None
        else RouteEvidence()
    )
    return DecodedReport(
        mode,
        outcome,
        MappingProxyType(stages),
        rows,
        observation,
        counts,
        receipts,
        routes,
    )


def validate_report(
    raw: str, mode: str, revision: str, *, run: RunBinding | None = None
) -> ReportOutcome:
    """Return the independently verified outcome or reject inconsistent evidence."""
    report = decode_report(raw, mode, revision, run=run)
    if (
        route_finding_problem(report) is not None
        or terminal_finding_problem(report, None) is not None
    ):
        raise ValueError("missing or invalid report")
    return report.outcome


type ScopeProblem = Literal["authority-scope-unavailable", "authority-scope-mismatch"]
type RouteFindingProblem = Literal["rpki-finding-contradiction"]
type TerminalFindingProblem = Literal[
    "terminal-finding-contradiction", "terminal-finding-unverified"
]
type EvidenceProblem = ScopeProblem | Literal["missing-or-invalid-report"]


def route_finding_problem(report: DecodedReport) -> RouteFindingProblem | None:
    """Identify disputed RPKI evidence independently of rendering and Git scope."""
    return "rpki-finding-contradiction" if report.routes.disputed else None


def terminal_finding_problem(
    report: DecodedReport, obligations: InputObligations | None
) -> TerminalFindingProblem | None:
    """Check sequential input stops and final URL dispositions, not diagnostic text."""
    disputes = _terminal_disputes(report, obligations)
    if disputes.incompatible:
        return "terminal-finding-contradiction"
    return "terminal-finding-unverified" if disputes.unverified else None


def _terminal_disputes(
    report: DecodedReport, obligations: InputObligations | None
) -> TerminalDisputes:
    inputs = disputed_input_findings(report.findings)
    progress = frozenset(
        finding
        for finding in report.findings
        if not recognised_finding_progress(finding, report.stages[finding.stage].work)
    )
    feeds = report.mode == "audit"
    stage: ReportStage = "feeds" if feeds else "publication"
    labels: dict[str | None, int] | None = None
    invalid: set[int] = set()
    receipts = report.receipts
    if receipts is not None and obligations is not None:
        partitions = _bound_partitions(receipts, obligations)
        if partitions is not None:
            _, invalid = _receipt_selection_counts(receipts, partitions)
            labels = {
                label: i for label, i in _scope_labels(obligations).items() if i not in invalid
            }
    groups = disputed_group_findings(
        report.findings,
        report.stages[stage].work,
        receipts,
        labels,
        feeds=feeds,
        discovery=report.discovery,
    )
    incompatible = inputs | groups.incompatible | progress
    queries, aggregate = (None, None)
    if any(f.stage == "authority" for f in report.findings):
        queries, aggregate = _authority_attribution(
            obligations, receipts, invalid, bound=labels is not None
        )
    operations = _operation_disputes(report, queries, aggregate, incompatible)
    incompatible |= operations.incompatible
    return TerminalDisputes(
        incompatible, (groups.unverified | operations.unverified) - incompatible
    )


def _authority_attribution(
    obligations: InputObligations | None,
    receipts: Receipts | None,
    invalid: set[int],
    *,
    bound: bool,
) -> tuple[AuthorityQueries | None, tuple[AuthoritySlot, ...] | None]:
    slots: tuple[AuthoritySlot, ...] | None = None
    if receipts is not None:
        selected = {record.prefix for record in receipts.selections if record.prefix not in invalid}
        slots = tuple(
            AuthoritySlot(state, i in selected) for i, state in enumerate(receipts.authority)
        )
    aggregate = None if bound else slots
    if obligations is None:
        return None, aggregate
    named: dict[str, AuthorityQuery] = {}
    hidden: list[AuthorityQuery] = []
    conflicts = obligations.explicit_delegation_conflicts
    for i, part in enumerate(obligations.partitions):
        if i in invalid:
            continue
        query = AuthorityQuery(
            Span.of(part.prefix),
            bool(part.managed),
            bool(part.delegated),
            part.prefix in conflicts,
            slots[i] if bound and slots is not None else None,
        )
        if (label := _prefix_label(part.prefix)) is None:
            hidden.append(query)
        else:
            named[label] = query
    return AuthorityQueries(named, tuple(hidden), bound), aggregate


def _operation_disputes(
    report: DecodedReport,
    queries: AuthorityQueries | None,
    aggregate: tuple[AuthoritySlot, ...] | None,
    known: frozenset[Finding],
) -> TerminalDisputes:
    stage: ReportStage = "bgp" if report.mode == "audit" else "currency"
    outside: frozenset[Finding] = frozenset()
    findings = report.findings
    receipts = report.receipts
    can_cover: Callable[[Span], bool] = unconstrained_cover
    if report.mode == "audit":
        outside, can_cover = disputed_observation_claims(
            findings,
            report.observations.prefixes if report.observations is not None else None,
            report.routes,
            accounted_routes=(
                receipts is not None
                and report.stages["rpki"].state == StageState.COMPLETE
                and receipts.observed_sha256 == receipts.rpki_sha256
            ),
        )
    viable = tuple(f for f in findings if f not in known and f not in outside)
    single = disputed_single_stops(viable, stage)
    if report.mode == "publication":
        single |= disputed_single_stops(viable, "publication")
    authority = disputed_authority_operations(
        viable,
        report.stages["authority"].work,
        queries,
        can_cover,
        aggregate=aggregate,
    )
    return TerminalDisputes(outside | single | authority.incompatible, authority.unverified)


def _prefix_label(prefix: Network) -> str | None:
    if public_ip(str(prefix.network_address)) and public_ip(str(prefix.broadcast_address)):
        return str(prefix)
    return None


def _needs_selection(finding: Finding) -> bool:
    return finding.code in _SELECTION_FINDINGS or (
        finding.stage == "feeds" and not feed_stage_finding(finding)
    )


@dataclass(frozen=True, slots=True)
class _MissingCells:
    managed: frozenset[str | None]
    delegated: frozenset[str | None]

    @classmethod
    def from_findings(cls, findings: tuple[Finding, ...]) -> Self:
        # Different diagnostics (or opaque prefixes) can describe the same miss.
        # Deduct at most one cell per label and policy class.
        return cls(
            frozenset(f.prefix for f in findings if f.code in _MANAGED_MISSES),
            frozenset(f.prefix for f in findings if f.code in _DELEGATED_MISSES),
        )


@dataclass(frozen=True, slots=True)
class _PolicyScope:
    cells: Mapping[str | None, tuple[int, int]]
    managed_spans: Mapping[str | None, int]
    delegated_spans: int
    conflicts: frozenset[str | None]

    @classmethod
    def derive(cls, obligations: InputObligations) -> Self:
        cells: dict[str | None, tuple[int, int]] = {}
        managed_spans: dict[str | None, int] = {}
        delegated_spans = 0
        for part in obligations.partitions:
            label = _prefix_label(part.prefix)
            managed, delegated = part.address_capacity
            old_managed, old_delegated = cells.get(label, (0, 0))
            # Queries can disagree even when prefixes nest. Only opaque labels
            # collapse together here; their address capacities still add up.
            cells[label] = old_managed + managed, old_delegated + delegated
            managed_spans[label] = managed_spans.get(label, 0) + len(part.managed)
            delegated_spans += len(part.delegated)
        return cls(
            MappingProxyType(cells),
            MappingProxyType(managed_spans),
            delegated_spans,
            frozenset(map(_prefix_label, obligations.explicit_delegation_conflicts)),
        )

    def minimum_selections(
        self,
        managed_urls: int,
        delegated_urls: int,
        missing: _MissingCells,
        findings: tuple[Finding, ...],
    ) -> int:
        # A URL may serve several spans, but each span still needs a selection.
        # A warning may cover multiple cells (or multiple opaque prefixes).
        managed_spans = sum(
            count for label, count in self.managed_spans.items() if label not in missing.managed
        )
        # A miss does not erase a verified selection for the same label.
        # Count it once, and only if delegated work cannot explain the detail.
        managed_spans += len(
            {
                finding.prefix
                for finding in findings
                if _needs_selection(finding)
                and finding.prefix in missing.managed
                and self.cells[finding.prefix][1] == 0
            }
        )
        return max(managed_urls, managed_spans) + max(delegated_urls, self.delegated_spans)

    def remaining_cells(self, label: str | None, missing: _MissingCells) -> tuple[int, int]:
        managed, delegated = self.cells.get(label, (0, 0))
        return (
            max(0, managed - int(label in missing.managed)),
            max(0, delegated - int(label in missing.delegated)),
        )

    def allows(self, finding: Finding, missing: _MissingCells) -> bool:
        """Rule out detail that cannot describe the accepted policy scope."""
        managed, delegated = self.cells.get(finding.prefix, (0, 0))
        if finding.code in _MANAGED_FINDINGS:
            return managed > 0
        if finding.code in _DELEGATED_MISSES:
            return delegated > 0
        if finding.code == _DELEGATED_FEED_EMPTY:
            return self.remaining_cells(finding.prefix, missing)[1] > 0
        if finding.code == _EXPLICIT_DELEGATION:
            return finding.prefix in self.conflicts
        if finding.code == _REFERENCE_COLLISION:
            return any(self.remaining_cells(label, missing)[0] for label in self.cells) and any(
                self.remaining_cells(label, missing)[1] for label in self.cells
            )
        if _needs_selection(finding):
            return any(self.remaining_cells(finding.prefix, missing))
        return (
            finding.stage not in {"authority", "feeds"}
            or finding.prefix is None
            or finding.prefix in self.cells
        )


def _policy_fits(
    counts: DiscoveryCounts, findings: tuple[Finding, ...], obligations: InputObligations
) -> bool:
    scope = _PolicyScope.derive(obligations)
    delegated_urls = counts.selected_urls - counts.managed_urls
    if scope.conflicts or bool(delegated_urls) != bool(obligations.delegation_prefixes):
        return False
    missing = _MissingCells.from_findings(findings)
    if not all(scope.allows(finding, missing) for finding in findings):
        return False
    # Each warning proves at least one cell lacked a reference. Multiple opaque
    # misses deduplicate on the wire, so subtract at most one for that label.
    if (
        counts.managed_urls > sum(m for m, _ in scope.cells.values()) - len(missing.managed)
        or delegated_urls > sum(d for _, d in scope.cells.values()) - len(missing.delegated)
        or scope.minimum_selections(counts.managed_urls, delegated_urls, missing, findings)
        > MAX_SELECTIONS
    ):
        return False
    if not counts.managed_urls and missing.managed != {
        label for label, (m, _) in scope.cells.items() if m
    }:
        return False
    for finding in findings:
        if _needs_selection(finding):
            managed, delegated = scope.remaining_cells(finding.prefix, missing)
            has_managed_cell = counts.managed_urls and managed > 0
            has_delegated_cell = delegated_urls and delegated > 0
            if not (has_managed_cell or has_delegated_cell):
                return False
    return True


def authority_scope_problem(
    report: DecodedReport, obligations: InputObligations | None
) -> ScopeProblem | None:
    """Corroborate positive reports without discarding proven negative diagnostics."""
    positive = report.outcome in {"pass", "warning"}
    if obligations is None:
        return "authority-scope-unavailable" if positive else None
    if any(not _input_claim_fits(finding, obligations) for finding in report.findings):
        return "authority-scope-mismatch"
    if report.receipts is None:
        limits = _static_cell_limits(_PolicyScope.derive(obligations))
        if positive or _disputed_missing_cells(report.findings, limits):
            return "authority-scope-mismatch"
        return None
    if not _receipt_scope_fits(report, obligations):
        return "authority-scope-mismatch"
    if not positive:
        return None
    expected = len(obligations.required_prefixes)
    if (
        report.stages["authority"].work != Work(expected, expected, expected)
        or report.discovery is None
        or not _policy_fits(report.discovery, report.findings, obligations)
    ):
        return "authority-scope-mismatch"
    return None


def _input_claim_fits(finding: Finding, obligations: InputObligations) -> bool:
    # Accepted obligations can only be reconstructed for a bounded union.
    if finding.code == CANDIDATE_SCOPE_LIMIT:
        return False
    if finding.code == CANDIDATE_DELEGATION_CONFLICT:
        return bool(obligations.explicit_delegation_conflicts)
    return True


def _receipt_scope_fits(report: DecodedReport, obligations: InputObligations) -> bool:
    receipts = report.receipts
    if receipts is None:
        return False
    if not receipts.authority:
        return report.stages["authority"].work.expected is None
    partitions = _bound_partitions(receipts, obligations)
    if partitions is None:
        return False
    selected, invalid = _receipt_selection_counts(receipts, partitions)
    if invalid:
        return False
    labels = _scope_labels(obligations)
    return _selection_findings_fit(report.findings, labels, receipts) and _receipt_absence_fits(
        report, receipts, obligations, partitions, selected
    )


type _Partitions = tuple[tuple[tuple[Span, bool], ...], ...]


def _bound_partitions(receipts: Receipts, obligations: InputObligations) -> _Partitions | None:
    if (
        len(receipts.authority) != len(obligations.required_prefixes)
        or tuple(part.prefix for part in obligations.partitions) != obligations.required_prefixes
    ):
        return None
    return tuple(part.ordered() for part in obligations.partitions)


def _receipt_selection_counts(
    receipts: Receipts,
    partitions: _Partitions,
) -> tuple[dict[tuple[int, int], int], set[int]]:
    selected: dict[tuple[int, int], int] = {}
    invalid: set[int] = set()
    for record in receipts.selections:
        spans = partitions[record.prefix]
        if record.partition >= len(spans):
            invalid.add(record.prefix)
            continue
        span, delegated = spans[record.partition]
        key = (record.prefix, record.partition)
        selected[key] = selected.get(key, 0) + 1
        if record.delegated != delegated or selected[key] > span.last - span.first + 1:
            invalid.add(record.prefix)
    return selected, invalid


def _selection_findings_fit(
    findings: tuple[Finding, ...], labels: Mapping[str | None, int], receipts: Receipts
) -> bool:
    attached: dict[int, set[Disposition]] = {}
    for record in receipts.selections:
        attached.setdefault(record.prefix, set()).add(receipts.groups[record.group])
    for finding in findings:
        if finding.prefix is None or finding.severity not in {"failure", "warning"}:
            continue
        index = labels.get(finding.prefix)
        if finding.stage in {"feeds", "publication"}:
            expected = (
                {Disposition.FAILURE}
                if finding.severity == "failure"
                else {
                    Disposition.WARNING,
                    Disposition.FAILURE,
                    Disposition.INCOMPLETE,
                }
            )
            if index is None or not (attached.get(index, set()) & expected):
                return False
        elif finding.stage == "authority" and (
            index is None or receipts.authority[index] not in _authority_verdict_states(finding)
        ):
            return False
    return True


def _authority_verdict_states(finding: Finding) -> frozenset[Disposition]:
    states = frozenset({Disposition.FAILURE, Disposition.INCOMPLETE})
    return states | {Disposition.WARNING} if finding.severity == "warning" else states


def _scope_labels(obligations: InputObligations) -> dict[str | None, int]:
    return {
        label: i
        for i, prefix in enumerate(obligations.required_prefixes)
        if (label := _prefix_label(prefix)) is not None
    }


def verified_findings(
    report: DecodedReport, obligations: InputObligations | None
) -> frozenset[Finding]:
    """Qualify unsupported details without discarding other negative evidence."""
    terminal = _terminal_disputes(report, obligations)
    disputed = report.routes.disputed | terminal.incompatible | terminal.unverified
    findings = tuple(f for f in report.findings if f not in disputed)
    if obligations is None:
        # Missing obligations do not prove the union was bounded. Preserve
        # resource refusals but do not assert a conflict that admission might not reach.
        return frozenset(f for f in findings if f.code != CANDIDATE_DELEGATION_CONFLICT)
    scope = _PolicyScope.derive(obligations)
    limits = _static_cell_limits(scope)
    labels = _scope_labels(obligations)
    receipts = report.receipts
    if (
        receipts is not None
        and (partitions := _bound_partitions(receipts, obligations)) is not None
    ):
        selected, invalid = _receipt_selection_counts(receipts, partitions)
        findings = tuple(
            finding
            for finding in findings
            if _selection_findings_fit((finding,), labels, receipts)
            and not (
                finding.stage in {"authority", "feeds", "publication"}
                and labels.get(finding.prefix) in invalid
            )
        )
        limits.update(_receipt_cell_limits(receipts, obligations, partitions, selected, invalid))
    missing_conflicts = _disputed_missing_cells(findings, limits)
    findings = tuple(f for f in findings if f not in missing_conflicts)
    # A contradicted absence cannot disqualify a sibling that used that cell's reference.
    missing = _MissingCells.from_findings(findings)
    return frozenset(
        finding
        for finding in findings
        if _input_claim_fits(finding, obligations) and scope.allows(finding, missing)
    )


type _CellLimits = dict[tuple[str | None, bool], tuple[int, int]]


def _static_cell_limits(scope: _PolicyScope) -> _CellLimits:
    # No selection or disposition can be inferred when receipts are unavailable.
    return {
        (label, delegated): (capacity, capacity)
        for label, cells in scope.cells.items()
        for delegated, capacity in zip((False, True), cells, strict=True)
    }


def _receipt_cell_limits(
    receipts: Receipts,
    obligations: InputObligations,
    partitions: _Partitions,
    selected: Mapping[tuple[int, int], int],
    invalid: set[int],
) -> _CellLimits:
    limits: _CellLimits = {}
    invalid_labels = {_prefix_label(obligations.required_prefixes[i]) for i in invalid}
    for i, (prefix, state) in enumerate(
        zip(obligations.required_prefixes, receipts.authority, strict=True)
    ):
        label = _prefix_label(prefix)
        if label in invalid_labels:
            continue  # Keep the static bound if any contributing query is unbound.
        for j, (span, delegated) in enumerate(partitions[i]):
            key = (label, delegated)
            total, failed = limits.get(key, (0, 0))
            if state not in {Disposition.INCOMPLETE, Disposition.FAILURE, Disposition.WARNING}:
                limits[key] = total, failed
                continue
            # Each selection record consumes at least one address, not an exact cell count.
            spare = span.last - span.first + 1 - selected.get((i, j), 0)
            limits[key] = total + spare, failed + (spare if state != Disposition.WARNING else 0)
    return limits


def _disputed_missing_cells(
    findings: tuple[Finding, ...], limits: _CellLimits
) -> frozenset[Finding]:
    cohorts: dict[tuple[str | None, bool], set[Finding]] = {}
    for finding in findings:
        if finding.stage == "authority" and finding.code in _MANAGED_MISSES | _DELEGATED_MISSES:
            cohorts.setdefault((finding.prefix, finding.code in _DELEGATED_MISSES), set()).add(
                finding
            )
    disputed: set[Finding] = set()
    for key, claims in cohorts.items():
        spare, failure_spare = limits.get(key, (0, 0))
        failures = {f for f in claims if f.severity == "failure"}
        if len(failures) > failure_spare:
            disputed.update(failures)
        other = claims - failures
        # Ineligible failures cannot occupy capacity needed by supported warnings.
        eligible_failures = min(len(failures), failure_spare)
        if len(other) + eligible_failures > spare:
            disputed.update(other)
            if eligible_failures:
                disputed.update(failures)
    return frozenset(disputed)


def _receipt_absence_fits(
    report: DecodedReport,
    receipts: Receipts,
    obligations: InputObligations,
    partitions: _Partitions,
    selected: Mapping[tuple[int, int], int],
) -> bool:
    absent: list[tuple[int, int]] = []
    conclusive = {
        finding.prefix
        for finding in report.findings
        if finding.code == OWNED_UNDISCOVERABLE and finding.severity == "warning"
    }
    compacted = any(
        finding.code == SIZE_LIMIT
        or (finding.stage == "authority" and finding.code == FINDING_LIMIT)
        for finding in report.findings
    )
    conflicts = obligations.explicit_delegation_conflicts
    limits = _receipt_cell_limits(receipts, obligations, partitions, selected, set())
    if _disputed_missing_cells(report.findings, limits):
        return False
    for i, state in enumerate(receipts.authority):
        if not state.evaluated:
            continue
        prefix = obligations.required_prefixes[i]
        if prefix in conflicts and state != Disposition.FAILURE:
            return False
        for j, (_, delegated) in enumerate(partitions[i]):
            if (i, j) in selected:
                continue
            absent.append((i, j))
            if state == Disposition.COMPLETE:
                return False
            if state == Disposition.WARNING and (
                delegated or (not compacted and _prefix_label(prefix) not in conclusive)
            ):
                return False
    return receipts.absent_sha256 == absence_commitment(absent)
