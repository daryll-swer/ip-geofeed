"""Render already checked evidence into safe public diagnostics."""

from ip_geofeed.domain.obligations import InputObligations
from ip_geofeed.domain.reports import SEVERITY, STAGES, ReportOutcome, ReportStage, StageState
from ip_geofeed.evidence.validation import DecodedReport as DecodedReport
from ip_geofeed.evidence.validation import EvidenceProblem as EvidenceProblem
from ip_geofeed.evidence.validation import (
    RouteFindingProblem,
    TerminalFindingProblem,
    verified_findings,
)
from ip_geofeed.evidence.validation import ScopeProblem as ScopeProblem
from ip_geofeed.evidence.validation import authority_scope_problem as authority_scope_problem
from ip_geofeed.evidence.validation import decode_report as decode_report
from ip_geofeed.evidence.validation import validate_report as validate_report


def render_issue_lines(
    report: DecodedReport | None,
    mode: str,
    *,
    problem: EvidenceProblem | None = None,
    route_problem: RouteFindingProblem | None = None,
    terminal_problem: TerminalFindingProblem | None = None,
    obligations: InputObligations | None = None,
) -> list[str]:
    """Render already validated evidence, or a fixed safe message when unavailable."""
    lines: list[str] = []
    if problem in {"authority-scope-unavailable", "authority-scope-mismatch"}:
        lines.append(f"- `{mode}/authority`: **incomplete** (`{problem}`)")
    elif report is None or problem is not None:
        if mode not in STAGES:
            return ["- **incomplete** (invalid report mode)"]
        return [f"- `{mode}`: **incomplete** (missing or invalid report)"]
    if report is None or report.outcome == "superseded":
        return lines
    if route_problem is not None:
        lines.append(f"- `{mode}/rpki`: **incomplete** (`{route_problem}`)")
    if terminal_problem is not None:
        lines.append(f"- `{mode}`: **incomplete** (`{terminal_problem}`)")
    return [*lines, *_render_lines(report, obligations)]


def _render_lines(report: DecodedReport, obligations: InputObligations | None) -> list[str]:
    mode, outcome, stages, findings = report.mode, report.outcome, report.stages, report.findings
    lines = []
    verified = verified_findings(report, obligations)
    statuses: dict[ReportStage, ReportOutcome] = {}
    for stage, execution in stages.items():
        statuses[stage] = "incomplete" if execution.state == StageState.INCOMPLETE else "pass"
        if outcome != "pass" and execution.state == StageState.SKIPPED:
            lines.append(f"- `{mode}/{stage}`: **skipped** (`{execution.reason}`)")
    for finding in findings:
        if finding.severity != "info":
            # Reported severity does not establish that the detail is supported.
            if finding not in verified:
                lines.append(
                    f"- `{mode}/{finding.stage}`: **unverified detail** (reported {finding.severity})"
                )
                continue
            if SEVERITY[finding.severity] > SEVERITY[statuses[finding.stage]]:
                statuses[finding.stage] = finding.severity
            prefix = f" (`{finding.prefix}`)" if finding.prefix is not None else ""
            lines.append(
                f"- `{mode}/{finding.stage}`: `{finding.code}`{prefix} ({finding.severity})"
            )
    lines.extend(
        f"- `{mode}/{stage}`: **{status}**"
        for stage, status in statuses.items()
        if status != "pass"
    )
    return sorted(set(lines))
