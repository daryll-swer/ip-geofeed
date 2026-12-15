"""Trusted main-only publisher for sanitised audit and publication results."""

from __future__ import annotations

import argparse
import os
import re
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Literal
from urllib.parse import urlencode

from ip_geofeed import runtime
from ip_geofeed.domain.common import object_fields
from ip_geofeed.domain.obligations import InputObligations
from ip_geofeed.domain.observations import EvaluationWindow
from ip_geofeed.domain.reports import SHA, ReportMode, RunBinding
from ip_geofeed.evidence.validation import (
    DecodedReport,
    EvidenceProblem,
    RouteFindingProblem,
    TerminalFindingProblem,
    authority_scope_problem,
    decode_report,
    route_finding_problem,
    terminal_finding_problem,
)
from ip_geofeed.geofeed.scope import revision_obligations
from ip_geofeed.github.client import (
    PUBLISHER_SECONDS,
    READ_ATTEMPTS,
    ApiError,
    GitHubAPI,
    Operation,
    Reply,
    positive_int,
)
from ip_geofeed.github.currency import (
    PUBLICATION_REPOSITORY,
    TRUSTED_EVENTS,
    publisher_current,
    repository_name,
    workflow_binding,
)
from ip_geofeed.github.reporting import render_issue_lines
from ip_geofeed.networking.deadlines import Clock, Deadline, FetchError
from ip_geofeed.networking.transport import Transport, validate_github_token

TITLE = "Geofeed validation findings"
MARKER = "<!-- ip-geofeed-live-audit:v1 -->"
BOT = "github-actions[bot]"
LOGIN = re.compile(r"[A-Za-z0-9_-]+(?:\[bot\])?")
NEXT_LINK = re.compile(r';\s*rel\s*=\s*(?:"next"|next)(?=\s*[,;]|\s*$)', re.IGNORECASE)
READBACK_DELAYS = (0, 1, 2)


@dataclass(frozen=True)
class TrackingIssue:
    """Identity and mutable state of the one issue this publisher owns."""

    number: int
    title: str
    body: str
    state: str
    state_reason: str | None

    def confirms(self, number: int | None, payload: dict[str, str]) -> bool:
        """Require the intended identity and every requested state change."""
        fields = {
            "title": self.title,
            "body": self.body,
            "state": self.state,
            "state_reason": self.state_reason,
        }
        return (
            (number is None or self.number == number)
            and self.state == payload.get("state", "open")
            and all(fields.get(key) == expected for key, expected in payload.items())
        )


def tracking_issue(issue: dict[str, object], number: int) -> TrackingIssue | None:
    """Match by bot and first-line marker, not by the editable title."""
    if "pull_request" in issue:
        object_fields(issue["pull_request"])
        return None
    login = object_fields(issue["user"])["login"]
    if not isinstance(login, str) or not LOGIN.fullmatch(login):
        raise ValueError
    if login != BOT:
        return None
    body, title = issue["body"], issue["title"]
    if not isinstance(title, str) or (body is not None and not isinstance(body, str)):
        raise ValueError
    if body is None:
        return None
    body = body.replace("\r\n", "\n")
    if body.partition("\n")[0] != MARKER:
        return None
    state, reason = issue["state"], issue.get("state_reason")
    if (
        not isinstance(state, str)
        or state not in {"open", "closed"}
        or (reason is not None and not isinstance(reason, str))
    ):
        raise ValueError
    return TrackingIssue(number, title, body, state, reason)


def tracking_reply(reply: Reply) -> TrackingIssue | None:
    """Parse an issue reply without exposing its text in diagnostics."""
    try:
        issue = object_fields(reply.json())
        return tracking_issue(issue, positive_int(issue["number"]))
    except KeyError, ValueError:
        raise reply.receipt.error("invalid-issue-response") from None


def _scan_page(
    reply: Reply, seen: set[int], match: TrackingIssue | None, *, more: bool
) -> tuple[TrackingIssue | None, int]:
    try:
        issues = reply.json()
        if not isinstance(issues, list) or len(issues) > 100 or (more and not issues):
            raise ValueError
        for row in issues:
            issue = object_fields(row)
            number = positive_int(issue["number"])
            if number in seen:
                raise ValueError
            seen.add(number)
            candidate = tracking_issue(issue, number)
            if candidate is not None:
                if match is not None:
                    raise reply.receipt.error("multiple-tracking-issues")
                match = candidate
    except KeyError, ValueError:
        raise reply.receipt.error("issue-search-unavailable") from None
    return match, len(issues)


class Issues:
    """Read all bot issue states and reconcile a single marked tracking issue."""

    def __init__(self, api: GitHubAPI, repository: str) -> None:
        self.api = api
        self.path = f"/repos/{repository_name(repository)}/issues"

    def find(self) -> TrackingIssue | None:
        """Return the unique marked issue only after a complete, consistent search."""
        match = None
        seen: set[int] = set()
        more = False
        for page in range(1, 11):
            query = urlencode(
                {
                    "state": "all",
                    "creator": BOT,
                    "sort": "created",
                    "direction": "asc",
                    "per_page": 100,
                    "page": page,
                }
            )
            reply = self.api.get(Operation.ISSUES, self.path + "?" + query)
            match, size = _scan_page(reply, seen, match, more=more)
            more = bool(NEXT_LINK.search(reply.response.headers.get("link", "")))
            if size < 100:
                if more:
                    raise reply.receipt.error("issue-pagination-inconsistent")
                return match
        raise reply.receipt.error("issue-search-limit")

    def _send(
        self, number: int | None, path: str, payload: dict[str, str]
    ) -> tuple[int | None, ApiError | None]:
        operation = Operation.CREATE if number is None else Operation.PATCH
        try:
            reply = self.api.write(operation, path, payload)
        except ApiError as exc:
            if not exc.ambiguous:
                raise
            return number, exc
        try:
            observed = tracking_reply(reply)
        except ApiError as exc:
            # An unreadable response is not proof that the mutation failed.
            return number, exc
        if observed is None or (number is not None and observed.number != number):
            raise reply.receipt.error("issue-write-unconfirmed")
        if observed.confirms(observed.number, payload):
            return observed.number, None
        return observed.number, reply.receipt.error("issue-write-response-unconfirmed")

    def write(self, issue: TrackingIssue | None, payload: dict[str, str]) -> None:
        """Send one mutation and, if ambiguous, confirm it with read-only observations."""
        number = None if issue is None else issue.number
        path = self.path if number is None else f"{self.path}/{number}"
        expected_number, problem = self._send(number, path, payload)
        if problem is None:
            return

        self.api.log(problem.code)
        unconfirmed = problem.receipt.error("issue-write-unconfirmed")
        for delay in READBACK_DELAYS:
            if delay:
                try:
                    self.api.deadline.pause(delay)
                except FetchError:
                    raise unconfirmed from None
            observed = (
                self.find()
                if number is None
                else tracking_reply(self.api.get(Operation.ISSUE, path))
            )
            if observed is not None and observed.confirms(expected_number, payload):
                return
            # Only poll for absence after POST, or for the exact pre-write state after PATCH.
            # Any other observation is conflicting or unreadable, not propagation delay.
            if observed != issue:
                break
        raise unconfirmed


IssueAction = Literal["superseded", "unchanged", "closed", "updated", "opened"]
type RecoveryDecision = Literal["recover", "attention", "invalid-evidence", "superseded"]
type Current = Callable[[], EvaluationWindow | None]


def _plan(
    existing: TrackingIssue | None, complete: bool, body: str
) -> tuple[IssueAction, dict[str, str] | None]:
    if complete:
        if existing is not None and existing.state == "open":
            return "closed", {"state": "closed", "state_reason": "completed"}
        return "unchanged", None
    if existing is None:
        return "opened", {"title": TITLE, "body": body}
    if existing.state != "open" or existing.body != body:
        return "updated", {"title": TITLE, "body": body, "state": "open"}
    return "unchanged", None


def _decode(raw: str, mode: ReportMode, revision: str, run: RunBinding) -> DecodedReport | None:
    try:
        return decode_report(raw, mode, revision, run=run)
    except ValueError:
        return None


def _in_attempt(audit: DecodedReport | None, window: EvaluationWindow) -> bool:
    return (
        audit is None
        or audit.observations is None
        or window.includes(audit.observations.evaluated_at)
    )


def _superseded(audit: DecodedReport | None, publication: DecodedReport | None) -> bool:
    return any(
        report is not None and report.outcome == "superseded" for report in (audit, publication)
    )


@dataclass(frozen=True, slots=True)
class Recovery:
    """A decision and per-report evidence status, independent of diagnostic text."""

    decision: RecoveryDecision
    audit_problem: EvidenceProblem | None = None
    publication_problem: EvidenceProblem | None = None
    in_attempt: bool = True
    audit_route_problem: RouteFindingProblem | None = None
    audit_terminal_problem: TerminalFindingProblem | None = None
    publication_terminal_problem: TerminalFindingProblem | None = None


def decide_recovery(
    audit: DecodedReport | None,
    publication: DecodedReport | None,
    *,
    obligations: InputObligations | None,
    window: EvaluationWindow | None,
) -> Recovery:
    """Combine run-bound evidence with the accepted scope and current attempt window."""
    if window is None or _superseded(audit, publication):
        return Recovery("superseded")
    in_attempt = _in_attempt(audit, window)
    audit_problem = (
        "missing-or-invalid-report"
        if audit is None or not in_attempt
        else authority_scope_problem(audit, obligations)
    )
    audit_route_problem = None if audit is None or not in_attempt else route_finding_problem(audit)
    publication_problem = (
        "missing-or-invalid-report"
        if publication is None
        else authority_scope_problem(publication, obligations)
    )
    audit_terminal_problem = (
        None if audit is None or not in_attempt else terminal_finding_problem(audit, obligations)
    )
    publication_terminal_problem = (
        None if publication is None else terminal_finding_problem(publication, obligations)
    )
    if any(
        (
            audit_problem,
            publication_problem,
            audit_route_problem,
            audit_terminal_problem,
            publication_terminal_problem,
        )
    ):
        return Recovery(
            "invalid-evidence",
            audit_problem,
            publication_problem,
            in_attempt,
            audit_route_problem,
            audit_terminal_problem,
            publication_terminal_problem,
        )
    if (
        audit is not None
        and publication is not None
        and audit.outcome == publication.outcome == "pass"
    ):
        return Recovery("recover")
    return Recovery("attention")


def _issue_body(
    recovery: Recovery,
    audit: DecodedReport | None,
    publication: DecodedReport | None,
    obligations: InputObligations | None,
) -> str:
    if recovery.decision == "recover":
        return ""
    lines = render_issue_lines(
        audit,
        "audit",
        problem=recovery.audit_problem,
        route_problem=recovery.audit_route_problem,
        terminal_problem=recovery.audit_terminal_problem,
        obligations=obligations,
    ) + render_issue_lines(
        publication,
        "publication",
        problem=recovery.publication_problem,
        terminal_problem=recovery.publication_terminal_problem,
        obligations=obligations,
    )
    return MARKER + "\n\nCurrent geofeed checks require attention.\n\n" + "\n".join(lines) + "\n"


def _write_reselected(
    issues: Issues, existing: TrackingIssue | None, payload: dict[str, str], pauses: int
) -> None:
    # Recheck the marker and exact selected state (or absence) after currency.
    if issues.find() != existing:
        raise FetchError("issue-selection-changed")
    if issues.api.pauses != pauses:
        raise FetchError("issue-reconciliation-interrupted")
    issues.write(existing, payload)


def update(
    issues: Issues,
    current: Current,
    audit: str,
    publication: str,
    revision: str,
    *,
    run: RunBinding,
) -> IssueAction:
    """Choose one issue action and revalidate issue identity and currency before writing."""
    audited = _decode(audit, "audit", revision, run)
    published = _decode(publication, "publication", revision, run)
    if _superseded(audited, published):
        return "superseded"
    obligations = revision_obligations(revision)
    window = current()
    recovery = decide_recovery(audited, published, obligations=obligations, window=window)
    if window is None or recovery.decision == "superseded":
        return "superseded"
    complete = recovery.decision == "recover"
    body = _issue_body(recovery, audited, published, obligations)
    for _ in range(READ_ATTEMPTS):
        pauses = issues.api.pauses
        existing = issues.find()
        rechecked_absence = not complete and existing is None
        if rechecked_absence:
            # A just-created issue can be missing from one list snapshot. Never create on it.
            issues.api.deadline.pause(1)
            existing = issues.find()
        action, payload = _plan(existing, complete, body)
        if payload is not None or rechecked_absence or issues.api.pauses != pauses:
            newest = current()
            if newest is None:
                return "superseded"
            if newest.start != window.start or _in_attempt(audited, newest) != recovery.in_attempt:
                raise FetchError("workflow-report-window-changed")
        if issues.api.pauses != pauses:
            # The issue selector is no fresher than the main/run evidence after a wait.
            continue
        if payload is not None:
            _write_reselected(issues, existing, payload, pauses)
        return action
    raise FetchError("issue-reconciliation-interrupted")


def publisher_context(env: Mapping[str, str]) -> tuple[Issues, Current, str, RunBinding]:
    """Build the bounded publisher after the workflow authorisation gate."""
    try:
        repository = repository_name(env.get("GITHUB_REPOSITORY", ""))
    except ValueError:
        raise FetchError("invalid-workflow-repository") from None
    revision = env.get("GITHUB_SHA", "")
    if not SHA.fullmatch(revision):
        raise FetchError("invalid-workflow-revision")
    try:
        run = workflow_binding(env)
    except ValueError:
        raise FetchError("invalid-workflow-run") from None
    token = env.get("GH_ISSUE_TOKEN", "")
    validate_github_token(token)
    clock = Clock()
    deadline = Deadline(clock, clock.now() + PUBLISHER_SECONDS)
    try:
        api = GitHubAPI(Transport(), token, deadline, log=print)
    except OSError:
        raise FetchError("transport-initialisation-unavailable") from None
    return (
        Issues(api, repository),
        lambda: publisher_current(api, repository, revision, run.id, run.attempt),
        revision,
        run,
    )


def main(argv: list[str]) -> int:
    """Reconcile only in the authorised workflow, using arguments after the command."""
    runtime.require_runtime()
    parser = argparse.ArgumentParser(
        prog="geofeed reconcile-issue", description=__doc__, allow_abbrev=False
    )
    parser.add_argument("--apply", action="store_true", help="Allow trusted GitHub workflow writes")
    apply: bool = parser.parse_args(argv).apply
    env = os.environ
    if (
        not apply
        or env.get("GITHUB_ACTIONS") != "true"
        or env.get("GITHUB_REPOSITORY") != PUBLICATION_REPOSITORY
        or env.get("GITHUB_REF") != "refs/heads/main"
        or env.get("GITHUB_EVENT_NAME") not in TRUSTED_EVENTS
    ):
        print("issue-publisher-not-authorised")
        return 2
    try:
        issues, current, revision, run = publisher_context(env)
        result = update(
            issues,
            current,
            env.get("AUDIT_REPORT", ""),
            env.get("PUBLICATION_REPORT", ""),
            revision,
            run=run,
        )
        print(f"issue-{result}")
        return 0
    except FetchError as exc:
        print(f"issue-publisher-incomplete: {exc.code}")
        return 2
