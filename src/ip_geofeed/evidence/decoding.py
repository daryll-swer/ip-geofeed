"""Strict public report decoding before corroborating accepted inputs."""

from collections.abc import Mapping
from dataclasses import dataclass
from types import MappingProxyType
from typing import cast

from ip_geofeed.domain.common import load_json, object_fields
from ip_geofeed.domain.execution import Execution, ReportStage, StageReason, StageState, Work
from ip_geofeed.domain.findings import CODE, Finding, ReportOutcome, ReportSeverity
from ip_geofeed.domain.networks import network, public_ip
from ip_geofeed.domain.observations import ObservationEvidence
from ip_geofeed.domain.reports import (
    MAX_CANDIDATES,
    MAX_FINDINGS,
    MAX_REPORT_CHARS,
    MAX_SELECTIONS,
    REPORT_VERSION,
    SHA,
    STAGES,
    DiscoveryCounts,
    ReportMode,
    RunBinding,
)
from ip_geofeed.evidence.execution_checks import (
    check_execution,
    check_execution_receipts,
    check_findings,
)
from ip_geofeed.evidence.receipts import EMPTY_SHA256, Receipts, decode_receipts
from ip_geofeed.evidence.route_findings import RouteEvidence, route_evidence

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


def _report_findings(
    value: object, stages: dict[ReportStage, Execution]
) -> dict[ReportStage, list[Finding]]:
    if not isinstance(value, list) or len(value) > MAX_FINDINGS:
        raise ValueError
    findings: dict[ReportStage, list[Finding]] = {stage: [] for stage in stages}
    seen: set[Finding] = set()
    for item in value:
        finding = _finding(item, stages)
        if finding not in seen:
            seen.add(finding)
            findings[finding.stage].append(finding)
    return findings


def _observations(value: object) -> ObservationEvidence | None:
    observations = object_fields(value)
    return ObservationEvidence.from_document(observations) if observations else None


def _discovery_counts(value: object) -> DiscoveryCounts | None:
    if value is None:
        return None
    fields = object_fields(value)
    if set(fields) != {"selected_urls", "managed_urls"}:
        raise ValueError
    selected, managed = _count(fields["selected_urls"]), _count(fields["managed_urls"])
    if not managed <= selected <= MAX_SELECTIONS:
        raise ValueError
    return DiscoveryCounts(selected, managed)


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

    def __post_init__(self) -> None:
        stages: dict[ReportStage, Execution] = dict(self.stages)
        detached: Mapping[ReportStage, Execution] = MappingProxyType(stages)
        object.__setattr__(self, "stages", detached)


def decode_report(
    raw: str, mode: str, revision: str | None, *, run: RunBinding | None = None
) -> DecodedReport:
    """Parse once and verify schema, stage evidence and outcome independently."""
    try:
        if mode not in STAGES:
            raise ValueError
        report = _report_envelope(raw, mode, revision, run)
        stages = _report_stages(report["stages"], mode)
        findings = _report_findings(report["findings"], stages)
        check_findings(mode, stages, findings)
        counts = _discovery_counts(report["discovery"])
        observation = _observations(report["observations"])
        outcome = check_execution(mode, stages, findings, observation, counts)
        rows = tuple(finding for members in findings.values() for finding in members)
        if report["outcome"] != outcome:
            raise ValueError
        raw_receipts = report["receipts"]
        receipts = (
            decode_receipts(raw_receipts, counts.selected_urls if counts else 0)
            if raw_receipts is not None
            else None
        )
        check_execution_receipts(mode, receipts, stages, rows, counts, observation)
        if (
            mode == "publication"
            and outcome == "superseded"
            and stages["input"].state == StageState.INCOMPLETE
            and stages["input"].work == Work(None, 0, 0)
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
        stages,
        rows,
        observation,
        counts,
        receipts,
        routes,
    )
