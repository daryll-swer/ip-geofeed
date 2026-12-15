"""Assess one structurally checked report against independently accepted scope."""

from collections.abc import Callable
from dataclasses import dataclass
from typing import Literal

from ip_geofeed.domain.execution import ReportStage, StageState
from ip_geofeed.domain.findings import Finding, ReportOutcome
from ip_geofeed.domain.networks import Span
from ip_geofeed.domain.obligations import InputObligations
from ip_geofeed.domain.reports import RunBinding
from ip_geofeed.evidence.corroboration import (
    Corroboration,
    ScopeProblem,
    authority_attribution,
    authority_scope_problem,
    corroborate,
    qualify_scope,
)
from ip_geofeed.evidence.decoding import DecodedReport, decode_report
from ip_geofeed.evidence.finding_contracts import recognised_finding_progress
from ip_geofeed.evidence.operation_findings import (
    AuthorityQueries,
    AuthoritySlot,
    disputed_authority_operations,
    disputed_observation_claims,
    disputed_single_stops,
    unconstrained_cover,
)
from ip_geofeed.evidence.terminal_findings import (
    TerminalDisputes,
    disputed_group_findings,
    disputed_input_findings,
)

type RouteFindingProblem = Literal["rpki-finding-contradiction"]
type TerminalFindingProblem = Literal[
    "terminal-finding-contradiction", "terminal-finding-unverified"
]
type PublicationNotice = Literal[
    "publication-refresh-required", "publication-confirmation-unverified"
]


@dataclass(frozen=True, slots=True)
class ReportAssessment:
    """Detached evidence and supported details; never permission to recover."""

    report: DecodedReport
    scope_problem: ScopeProblem | None
    route_problem: RouteFindingProblem | None
    terminal_problem: TerminalFindingProblem | None
    findings: frozenset[Finding]
    terminal_disputes: TerminalDisputes
    publication_notice: PublicationNotice | None = None

    @property
    def has_problem(self) -> bool:
        return any((self.scope_problem, self.route_problem, self.terminal_problem))


def assess_report(report: DecodedReport, obligations: InputObligations | None) -> ReportAssessment:
    """Corroborate and qualify once for this report and accepted scope."""
    scope = corroborate(report, obligations) if obligations is not None else None
    scope_problem = authority_scope_problem(report, scope)
    route_problem: RouteFindingProblem | None = (
        "rpki-finding-contradiction"
        if report.routes.scope_mismatch or report.routes.disputed
        else None
    )
    terminal = _terminal_disputes(report, scope)
    terminal_problem: TerminalFindingProblem | None = (
        "terminal-finding-contradiction"
        if terminal.incompatible
        else "terminal-finding-unverified"
        if terminal.unverified
        else None
    )
    disputed = report.routes.disputed | terminal.incompatible | terminal.unverified
    supported = qualify_scope(report, tuple(f for f in report.findings if f not in disputed), scope)
    publication_notice: PublicationNotice | None = None
    if any(f.stage == "publication" and f.severity == "failure" for f in supported):
        if report.receipts is None or report.receipts.generation != 2:
            publication_notice = "publication-refresh-required"
        elif report.outcome != "failure":
            # Only a conclusive handoff corroborates the refreshed sweep
            # and final currency through the adapter's revision channel.
            publication_notice = "publication-confirmation-unverified"
    return ReportAssessment(
        report,
        scope_problem,
        route_problem,
        terminal_problem,
        supported,
        terminal,
        publication_notice=publication_notice,
    )


def validate_report(
    raw: str, mode: str, revision: str, *, run: RunBinding | None = None
) -> ReportOutcome:
    """Verify the outcome without accepted inputs, or reject inconsistent evidence."""
    assessment = assess_report(decode_report(raw, mode, revision, run=run), None)
    if assessment.route_problem is not None or assessment.terminal_problem is not None:
        raise ValueError("missing or invalid report")
    return assessment.report.outcome


def _terminal_disputes(report: DecodedReport, scope: Corroboration | None) -> TerminalDisputes:
    inputs = disputed_input_findings(report.findings)
    progress = frozenset(
        finding
        for finding in report.findings
        if not recognised_finding_progress(finding, report.stages[finding.stage].work)
    )
    feeds = report.mode == "audit"
    stage: ReportStage = "feeds" if feeds else "publication"
    labels = scope.bound_labels() if scope is not None else None
    receipts = report.receipts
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
        queries, aggregate = authority_attribution(receipts, scope)
    operations = _operation_disputes(report, queries, aggregate, incompatible)
    incompatible |= operations.incompatible
    return TerminalDisputes(
        incompatible, (groups.unverified | operations.unverified) - incompatible
    )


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
