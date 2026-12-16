"""Trusted main-only publisher for sanitised audit and publication results."""

from __future__ import annotations

import argparse
import os
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Literal

from ip_geofeed import runtime
from ip_geofeed.domain.common import object_fields
from ip_geofeed.domain.observations import EvaluationWindow
from ip_geofeed.github.client import (
    PUBLISHER_SECONDS,
    ApiError,
    GitHubAPI,
    Operation,
    Reply,
    positive_int,
)
from ip_geofeed.github.currency import (
    PUBLICATION_REPOSITORY,
    TRUSTED_EVENTS,
    WORKFLOW,
    publisher_current,
    workflow_binding,
)
from ip_geofeed.github.reporting import render_issue_lines
from ip_geofeed.networking.deadlines import Clock, Deadline, FetchError
from ip_geofeed.networking.transport import Transport, validate_github_token
from ip_geofeed.results import INFO, SHA, Result, RunBinding, decode

TITLE = "Geofeed validation findings"
MARKER = "<!-- ip-geofeed-live-audit:v1 -->"
BOT = "github-actions[bot]"
ISSUE_NUMBER = 14
ISSUE_PATH = f"/repos/{PUBLICATION_REPOSITORY}/issues/{ISSUE_NUMBER}"
WORKFLOW_REF = f"{PUBLICATION_REPOSITORY}/.github/workflows/{WORKFLOW}@refs/heads/main"
READBACK_DELAYS = (0, 1, 2)


@dataclass(frozen=True)
class TrackingIssue:
    """Identity and mutable state of the one issue this publisher owns."""

    title: str
    body: str
    state: str
    state_reason: str | None

    def confirms(self, payload: dict[str, str]) -> bool:
        """Confirm every requested change on an already identity-checked issue."""
        fields = {
            "title": self.title,
            "body": self.body,
            "state": self.state,
            "state_reason": self.state_reason,
        }
        return all(fields.get(key) == expected for key, expected in payload.items())


def _tracking_issue(issue: dict[str, object]) -> TrackingIssue | None:
    if (
        positive_int(issue["number"]) != ISSUE_NUMBER
        or "pull_request" in issue
        or object_fields(issue["user"])["login"] != BOT
    ):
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
    return TrackingIssue(title, body, state, reason)


def tracking_reply(reply: Reply) -> TrackingIssue | None:
    """Parse an issue reply without exposing its text in diagnostics."""
    try:
        return _tracking_issue(object_fields(reply.json()))
    except KeyError, ValueError:
        raise reply.receipt.error("invalid-issue-response") from None


class Issues:
    """Read and reconcile only the fixed tracking issue."""

    def __init__(self, api: GitHubAPI) -> None:
        self.api = api

    def read(self) -> TrackingIssue:
        """Require an existing non-PR issue with the expected number, bot and marker."""
        reply = self.api.get(Operation.ISSUE, ISSUE_PATH)
        issue = tracking_reply(reply)
        if issue is None:
            raise reply.receipt.error("tracking-issue-identity-mismatch")
        return issue

    def _send(self, payload: dict[str, str]) -> ApiError | None:
        try:
            reply = self.api.write(Operation.PATCH, ISSUE_PATH, payload)
        except ApiError as exc:
            if not exc.ambiguous:
                raise
            return exc
        try:
            observed = tracking_reply(reply)
        except ApiError as exc:
            # An unreadable response is not proof that the mutation failed.
            return exc
        if observed is None:
            raise reply.receipt.error("issue-write-unconfirmed")
        return (
            None
            if observed.confirms(payload)
            else reply.receipt.error("issue-write-response-unconfirmed")
        )

    def write(self, issue: TrackingIssue, payload: dict[str, str]) -> None:
        """Send one PATCH and, if ambiguous, confirm it with bounded reads only."""
        problem = self._send(payload)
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
            observed = self.read()
            if observed.confirms(payload):
                return
            # Only the exact old state could be propagation delay.
            if observed != issue:
                break
        raise unconfirmed


type IssueAction = Literal["superseded", "unchanged", "closed", "updated", "reopened"]
type Current = Callable[[], EvaluationWindow | None]


def _plan(
    existing: TrackingIssue, complete: bool, body: str
) -> tuple[IssueAction, dict[str, str] | None]:
    if complete:
        if existing.state == "open":
            return "closed", {"state": "closed", "state_reason": "completed"}
        return "unchanged", None
    if existing.state == "closed":
        return "reopened", {"title": TITLE, "body": body, "state": "open"}
    if existing.body != body or existing.title != TITLE:
        return "updated", {"title": TITLE, "body": body, "state": "open"}
    return "unchanged", None


def _decode(raw: str, mode: str, revision: str, run: RunBinding) -> Result | None:
    try:
        return decode(raw, mode, revision, run)
    except ValueError:
        return None


def _clean(result: Result | None, status: str) -> bool:
    return (
        status == "success"
        and result is not None
        and result.outcome == "pass"
        and all(finding.code in INFO for finding in result.findings)
    )


def _confirm_write_currency(current: Current, window: EvaluationWindow) -> None:
    try:
        latest = current()
    except FetchError as exc:
        raise FetchError(f"issue-write-currency-unconfirmed: {exc.code}") from None
    if latest is None:
        raise FetchError("issue-write-superseded")
    if latest.start != window.start:
        raise FetchError("issue-write-currency-unconfirmed")


def update(
    issues: Issues,
    current: Current,
    audit: str,
    publication: str,
    revision: str,
    *,
    run: RunBinding,
    audit_status: str,
    publication_status: str,
) -> IssueAction:
    """Reconcile #14 only on current evidence and check currency again after PATCH."""
    audited = _decode(audit, "audit", revision, run)
    published = _decode(publication, "publication", revision, run)
    if any(result is not None and result.superseded for result in (audited, published)):
        return "superseded"
    window = current()
    if window is None:
        return "superseded"
    complete = _clean(audited, audit_status) and _clean(published, publication_status)
    lines = [MARKER, "", "Current geofeed checks require attention.", ""]
    if not complete:
        lines.extend(render_issue_lines(audited, "audit", audit_status))
        lines.append("")
        lines.extend(render_issue_lines(published, "publication", publication_status))
    existing = issues.read()
    action, payload = _plan(existing, complete, "\n".join(lines) + "\n")
    if payload is None:
        return action

    newest = current()
    if newest is None:
        return "superseded"
    if newest.start != window.start:
        raise FetchError("workflow-report-window-changed")
    pauses = issues.api.pauses
    if issues.read() != existing:
        raise FetchError("issue-selection-changed")
    if issues.api.pauses != pauses or not issues.api.ready:
        raise FetchError("issue-reconciliation-interrupted")

    # GitHub does not atomically bind PATCH to workflow currency. Report the
    # race even after a confirmed write; only the next current run may correct it.
    try:
        issues.write(existing, payload)
    finally:
        _confirm_write_currency(current, newest)
    return action


def publisher_context(env: Mapping[str, str]) -> tuple[Issues, Current, str, RunBinding]:
    """Build the bounded publisher after the workflow authorisation gate."""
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
        Issues(api),
        lambda: publisher_current(api, PUBLICATION_REPOSITORY, revision, run.id, run.attempt),
        revision,
        run,
    )


def main(argv: list[str]) -> int:
    """Reconcile only in the authorised workflow, using arguments after the command."""
    runtime.require_runtime(no_site=True)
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
        or env.get("GITHUB_WORKFLOW_REF") != WORKFLOW_REF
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
            audit_status=env.get("AUDIT_STATUS", ""),
            publication_status=env.get("PUBLICATION_STATUS", ""),
        )
        print(f"issue-{result}")
        return 0
    except FetchError as exc:
        print(f"issue-publisher-incomplete: {exc.code}")
        return 2
