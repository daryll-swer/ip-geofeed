"""Render an assessment into safe public diagnostics without checking it again."""

from ip_geofeed.domain.reports import SEVERITY, STAGES, ReportOutcome, ReportStage, StageState
from ip_geofeed.evidence.validation import ReportAssessment


def render_issue_lines(assessment: ReportAssessment | None, mode: str) -> list[str]:
    """Render assessment problems and qualified details, or a fixed missing message."""
    if assessment is None:
        if mode not in STAGES:
            return ["- **incomplete** (invalid report mode)"]
        return [f"- `{mode}`: **incomplete** (missing or invalid report)"]
    lines = []
    if assessment.scope_problem is not None:
        lines.append(f"- `{mode}/authority`: **incomplete** (`{assessment.scope_problem}`)")
    if assessment.report.outcome == "superseded":
        return lines
    if assessment.terminal_problem is not None:
        lines.append(f"- `{mode}`: **incomplete** (`{assessment.terminal_problem}`)")
    return [*lines, *render_report_details(assessment)]


def render_report_details(assessment: ReportAssessment) -> list[str]:
    """Render just stages and findings, with unsupported detail redacted."""
    report = assessment.report
    mode, outcome, stages, findings = report.mode, report.outcome, report.stages, report.findings
    if outcome == "superseded":
        return []
    lines = []
    statuses: dict[ReportStage, ReportOutcome] = {}
    for stage, execution in stages.items():
        statuses[stage] = "incomplete" if execution.state == StageState.INCOMPLETE else "pass"
        if outcome != "pass" and execution.state == StageState.SKIPPED:
            lines.append(f"- `{mode}/{stage}`: **skipped** (`{execution.reason}`)")
    for finding in findings:
        if finding.severity != "info":
            # Reported severity does not establish that the detail is supported.
            if finding not in assessment.findings:
                lines.append(
                    f"- `{mode}/{finding.stage}`: **unverified detail** (reported {finding.severity})"
                )
                continue
            if SEVERITY[finding.severity] > SEVERITY[statuses[finding.stage]]:
                statuses[finding.stage] = finding.severity
            prefix = f" (`{finding.prefix}`)" if finding.prefix is not None else ""
            severity = (
                "observed"
                if assessment.publication_notice is not None
                and finding.stage == "publication"
                and finding.severity == "failure"
                else finding.severity
            )
            lines.append(f"- `{mode}/{finding.stage}`: `{finding.code}`{prefix} ({severity})")
    if assessment.route_problem is not None:
        statuses.pop("rpki")
        lines.append(f"- `{mode}/rpki`: **incomplete** (`{assessment.route_problem}`)")
    if assessment.publication_notice is not None:
        statuses.pop("publication")
        lines.append(f"- `{mode}/publication`: **incomplete** (`{assessment.publication_notice}`)")
    lines.extend(
        f"- `{mode}/{stage}`: **{status}**"
        for stage, status in statuses.items()
        if status != "pass"
    )
    return sorted(set(lines))
