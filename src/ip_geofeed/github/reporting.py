"""Validate the workflow report handoff before rendering public issue text."""

import json
from typing import cast

from ip_geofeed.domain.common import no_duplicate_keys, timestamp
from ip_geofeed.domain.networks import network, public_ip
from ip_geofeed.domain.reports import (
    CODE,
    MAX_FINDINGS,
    MAX_REPORT_CHARS,
    RPKI_EVIDENCE_MISSING,
    SEVERITY,
    SHA,
    STAGES,
    Finding,
    ReportMode,
    ReportOutcome,
    ReportSeverity,
    ReportStage,
    StageStatus,
    stage_outcome,
)
from ip_geofeed.github.client import object_fields

_REPORT_FIELDS = {"version", "mode", "revision", "outcome", "stages", "findings", "observations"}
_OBSERVATION_FIELDS = {"scope", "timestamp", "collectors", "matching_paths", "prefixes"}
_EMPTY_BGP = "no-observed-origin-routes"
_SUPERSEDED = "main-revision-superseded"
_OVERFLOW = "finding-limit"
_SIZE_LIMIT = "report-size-limit"
_AUTHORITY_INFO = {
    "geofeed-signature-not-verified",
    "plaintext-whois-url-binding",
    "lease-supported-by-apnic-irr",
}


def _report_envelope(raw: str, mode: ReportMode, revision: str) -> dict[str, object]:
    if not 0 < len(raw) <= MAX_REPORT_CHARS or not SHA.fullmatch(revision):
        raise ValueError
    report = object_fields(json.loads(raw, object_pairs_hook=no_duplicate_keys))
    if (
        set(report) != _REPORT_FIELDS
        or type(report["version"]) is not int
        or report["version"] != 1
        or report["mode"] != mode
        or report["revision"] != revision
    ):
        raise ValueError
    return report


def _report_stages(value: object, mode: ReportMode) -> dict[ReportStage, StageStatus]:
    fields = object_fields(value)
    if set(fields) != set(STAGES[mode]):
        raise ValueError
    stages: dict[ReportStage, StageStatus] = {}
    for stage in STAGES[mode]:
        status = fields[stage]
        if not isinstance(status, str) or status not in SEVERITY or status == "info":
            raise ValueError
        stages[stage] = status
    return stages


def _check_stage_order(
    mode: ReportMode, stages: dict[ReportStage, StageStatus], truncated: set[ReportStage]
) -> None:
    input_completed = stages["input"] in {"pass", "warning"} or "input" in truncated
    if not input_completed:
        if any(status != "unevaluated" for stage, status in stages.items() if stage != "input"):
            raise ValueError
        return
    if mode == "publication":
        currency, authority = stages["currency"], stages["authority"]
        if currency in {"warning", "failure"} or (
            currency == "unevaluated" and authority not in {"unevaluated", "incomplete"}
        ):
            raise ValueError
        if stages["publication"] in {"pass", "warning", "failure"} and (
            currency != "pass"
            or (authority not in {"pass", "warning"} and "authority" not in truncated)
        ):
            raise ValueError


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


def _finding_line(finding: Finding, mode: str) -> str:
    prefix = f" (`{finding.prefix}`)" if finding.prefix is not None else ""
    return f"- `{mode}/{finding.stage}`: `{finding.code}`{prefix} ({finding.severity})"


def _finding(value: object, stages: dict[ReportStage, StageStatus]) -> Finding:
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
    checked_severity = cast("ReportSeverity", severity)
    if checked_severity != "info" and SEVERITY[checked_severity] > SEVERITY[stages[stage]]:
        raise ValueError
    prefix = _finding_prefix(item["prefix"]) if "prefix" in item else None
    return Finding(stage, checked_severity, code, prefix)


def _check_reserved_finding(finding: Finding, mode: ReportMode) -> None:
    identity = (finding.stage, finding.severity, finding.prefix)
    if finding.severity == "info":
        # Only these producer notes are non-actionable; an arbitrary code could hide a failure.
        valid = finding.stage == "authority" and finding.code in _AUTHORITY_INFO
    elif finding.code == _SUPERSEDED:
        valid = mode == "publication" and identity == ("currency", "superseded", None)
    elif finding.code == _EMPTY_BGP:
        valid = mode == "audit" and identity == ("bgp", "warning", None)
    elif finding.code == RPKI_EVIDENCE_MISSING:
        valid = mode == "audit" and identity == ("rpki", "incomplete", None)
    elif finding.code == _SIZE_LIMIT:
        evaluated_stage = "bgp" if mode == "audit" else "publication"
        valid = (
            finding.stage in {"input", evaluated_stage}
            and finding.severity == "incomplete"
            and finding.prefix is None
        )
    elif finding.code == _OVERFLOW:
        valid = finding.severity == "incomplete" and finding.prefix is None
    else:
        valid = finding.severity != "superseded"
    if not valid:
        raise ValueError


def _report_findings(
    value: object, mode: ReportMode, stages: dict[ReportStage, StageStatus]
) -> list[Finding]:
    if not isinstance(value, list) or len(value) > MAX_FINDINGS:
        raise ValueError
    findings = [_finding(item, stages) for item in value]
    for finding in findings:
        _check_reserved_finding(finding, mode)
    rpki_findings = [finding for finding in findings if finding.stage == "rpki"]
    if len(rpki_findings) > 1 and any(
        finding.code == RPKI_EVIDENCE_MISSING for finding in rpki_findings
    ):
        raise ValueError
    witnessed = {(finding.stage, finding.severity) for finding in findings}
    for stage, status in stages.items():
        # Each affected stage has its own overflow marker if its details were dropped.
        if status not in {"pass", "unevaluated"} and (stage, status) not in witnessed:
            raise ValueError
    return findings


def _count(value: object) -> int:
    if type(value) is not int or value < 0:
        raise ValueError
    return value


def _observation_prefixes(observations: dict[str, object]) -> int:
    if set(observations) != _OBSERVATION_FIELDS or observations["scope"] != "ripe-ris-bgp-state":
        raise ValueError
    when = observations["timestamp"]
    if not isinstance(when, str):
        raise ValueError
    timestamp(when)
    collectors = _count(observations["collectors"])
    paths = _count(observations["matching_paths"])
    prefixes = _count(observations["prefixes"])
    if paths < prefixes or bool(paths) != bool(prefixes) or (paths and not collectors):
        raise ValueError
    return prefixes


def _check_observations(
    value: object, mode: ReportMode, stages: dict[ReportStage, StageStatus], findings: list[Finding]
) -> None:
    observations = object_fields(value)
    size_fallback = any(finding.code == _SIZE_LIMIT for finding in findings)
    if mode == "publication" or size_fallback:
        if observations:
            raise ValueError
        # Size fallback explicitly removes metadata, even after successful routing checks.
        return
    bgp, rpki = stages["bgp"], stages["rpki"]
    empty_warning = any(finding.code == _EMPTY_BGP for finding in findings)
    bgp_truncated = any(
        finding.code == _OVERFLOW and finding.stage == "bgp" for finding in findings
    )
    if not observations:
        if empty_warning or bgp not in {"incomplete", "unevaluated"} or rpki != "unevaluated":
            raise ValueError
        return
    prefixes = _observation_prefixes(observations)
    # A bounded report may omit the original warning, but can never use truncation as recovery.
    if prefixes:
        if (
            rpki == "unevaluated"
            or empty_warning
            or (bgp not in {"pass", "warning"} and not bgp_truncated)
            or any(
                finding.stage == "rpki" and finding.severity == "warning" for finding in findings
            )
        ):
            raise ValueError
    elif (
        rpki != "unevaluated"
        or (bgp != "warning" and not bgp_truncated)
        or not (empty_warning or bgp_truncated)
    ):
        raise ValueError


def _parse_report(
    raw: str, mode: str, revision: str
) -> tuple[ReportOutcome, dict[ReportStage, StageStatus], list[Finding]]:
    try:
        if mode not in STAGES:
            raise ValueError
        report = _report_envelope(raw, mode, revision)
        stages = _report_stages(report["stages"], mode)
        outcome = stage_outcome(stages)
        if report["outcome"] != outcome:
            raise ValueError
        findings = _report_findings(report["findings"], mode, stages)
        truncated = {
            finding.stage for finding in findings if finding.code in {_OVERFLOW, _SIZE_LIMIT}
        }
        _check_stage_order(mode, stages, truncated)
        _check_observations(report["observations"], mode, stages, findings)
    except KeyError, ValueError, OverflowError, RecursionError:
        raise ValueError("missing or invalid report") from None
    return outcome, stages, findings


def validate_report(raw: str, mode: str, revision: str) -> ReportOutcome:
    """Return the verified report outcome, or raise ValueError for invalid evidence."""
    outcome, _, _ = _parse_report(raw, mode, revision)
    return outcome


def issue_lines(raw: str, mode: str, revision: str) -> tuple[bool, list[str]]:
    """Return recovery status and safe issue text; false with no lines means superseded."""
    try:
        outcome, stages, findings = _parse_report(raw, mode, revision)
    except ValueError:
        if mode not in STAGES:
            return False, ["- **incomplete** (invalid report mode)"]
        return False, [f"- `{mode}`: **incomplete** (missing or invalid report)"]
    if outcome == "superseded":
        return False, []
    lines = [
        f"- `{mode}/{stage}`: **{status}**" for stage, status in stages.items() if status != "pass"
    ]
    lines.extend(_finding_line(finding, mode) for finding in findings if finding.severity != "info")
    return outcome == "pass", sorted(set(lines))
