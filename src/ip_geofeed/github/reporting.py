"""Validate the workflow report handoff before rendering public issue text."""

import json

from ip_geofeed.domain.common import no_duplicate_keys
from ip_geofeed.domain.networks import network, public_ip
from ip_geofeed.domain.reports import CODE, MAX_FINDINGS, SEVERITY, STAGES, stage_outcome
from ip_geofeed.github.client import object_fields


def _report_stages(value: object, mode: str) -> dict[str, str]:
    fields = object_fields(value)
    if set(fields) != set(STAGES[mode]):
        raise ValueError
    stages = {}
    for stage, status in fields.items():
        if not isinstance(status, str) or status not in SEVERITY or status == "info":
            raise ValueError
        stages[stage] = status
    return stages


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
    return f" (`{parsed}`)"


def _finding_line(value: object, mode: str, stages: dict[str, str]) -> str | None:
    item = object_fields(value)
    if set(item) - {"stage", "severity", "code", "prefix"}:
        raise ValueError
    stage, severity, code = item["stage"], item["severity"], item["code"]
    if (
        not isinstance(stage, str)
        or stage not in stages
        or not isinstance(severity, str)
        or severity not in {"info", "warning", "failure", "incomplete"}
        or not isinstance(code, str)
        or not CODE.fullmatch(code)
        or (severity != "info" and SEVERITY[severity] > SEVERITY[stages[stage]])
    ):
        raise ValueError
    prefix = _finding_prefix(item["prefix"]) if "prefix" in item else ""
    if severity == "info":
        return None
    return f"- `{mode}/{stage}`: `{code}`{prefix} ({severity})"


def issue_lines(raw: str, mode: str, revision: str) -> tuple[bool, list[str]]:
    """Return recovery status and safe issue text; false with no lines means superseded."""
    try:
        if not 0 < len(raw) <= 32768:
            raise ValueError
        report = object_fields(json.loads(raw, object_pairs_hook=no_duplicate_keys))
        if (
            type(report["version"]) is not int
            or report["version"] != 1
            or report["mode"] != mode
            or report["revision"] != revision
        ):
            raise ValueError
        stages = _report_stages(report["stages"], mode)
        outcome = stage_outcome(stages)
        if report["outcome"] != outcome:
            raise ValueError
        findings = report["findings"]
        if not isinstance(findings, list) or len(findings) > MAX_FINDINGS:
            raise ValueError
        if outcome == "superseded":
            return False, []
        observations = object_fields(report["observations"])
        if any(type(item) not in (int, str) for item in observations.values()):
            raise ValueError
        lines = [
            f"- `{mode}/{stage}`: **{status}**"
            for stage, status in stages.items()
            if status != "pass"
        ]
        for value in findings:
            line = _finding_line(value, mode, stages)
            if line is not None:
                lines.append(line)
        return outcome == "pass", sorted(set(lines))
    except KeyError, ValueError, RecursionError:
        return False, [f"- `{mode}`: **incomplete** (missing or invalid report)"]
