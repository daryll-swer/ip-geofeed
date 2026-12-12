#!/usr/bin/env python3
"""Trusted main-only publisher for sanitised audit and publication results."""

from __future__ import annotations

import argparse
import json
import os
import re
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Literal
from urllib.parse import urlencode

import runtime_pin
from feed import network, no_duplicate_keys
from github_api import (
    PUBLISHER_SECONDS,
    READ_ATTEMPTS,
    ApiError,
    GitHubAPI,
    Operation,
    Reply,
    object_fields,
    positive_int,
)
from github_state import TRUSTED_EVENTS, publisher_current, repository_name
from report import CODE, MAX_FINDINGS, SEVERITY, SHA, STAGES, stage_outcome
from transport import Clock, Deadline, FetchError, Transport, public_ip, validate_github_token

TITLE = "Geofeed validation findings"
MARKER = "<!-- ip-geofeed-live-audit:v1 -->"
BOT = "github-actions[bot]"
LOGIN = re.compile(r"[A-Za-z0-9_-]+(?:\[bot\])?")
NEXT_LINK = re.compile(r';\s*rel\s*=\s*(?:"next"|next)(?=\s*[,;]|\s*$)', re.IGNORECASE)
READBACK_DELAYS = (0, 1, 2)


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
        stage_fields, findings = object_fields(report["stages"]), report["findings"]
        if (
            set(stage_fields) != set(STAGES[mode])
            or not isinstance(findings, list)
            or len(findings) > MAX_FINDINGS
        ):
            raise ValueError
        stages = {}
        for stage_name, status in stage_fields.items():
            if not isinstance(status, str) or status not in SEVERITY or status == "info":
                raise ValueError
            stages[stage_name] = status
        outcome = stage_outcome(stages)
        if report["outcome"] != outcome:
            raise ValueError
        if outcome == "superseded":
            return False, []
        lines = [
            f"- `{mode}/{stage}`: **{status}**"
            for stage, status in stages.items()
            if status != "pass"
        ]
        for value in findings:
            item = object_fields(value)
            if set(item) - {"stage", "severity", "code", "prefix"}:
                raise ValueError
            stage, severity, code = item["stage"], item["severity"], item["code"]
            if (
                not isinstance(stage, str)
                or stage not in stages
                or not isinstance(severity, str)
                or severity not in {"info", "warning", "failure", "incomplete"}
            ):
                raise ValueError
            if (
                not isinstance(code, str)
                or not CODE.fullmatch(code)
                or (severity != "info" and SEVERITY[severity] > SEVERITY[stages[stage]])
            ):
                raise ValueError
            prefix = ""
            if "prefix" in item:
                text = item["prefix"]
                if not isinstance(text, str):
                    raise ValueError
                parsed = network(text)
                if (
                    str(parsed) != text
                    or not public_ip(str(parsed.network_address))
                    or not public_ip(str(parsed.broadcast_address))
                ):
                    raise ValueError
                prefix = f" (`{parsed}`)"
            if severity != "info":
                lines.append(f"- `{mode}/{stage}`: `{code}`{prefix} ({severity})")
        return outcome == "pass", sorted(set(lines))
    except KeyError, ValueError, RecursionError:
        return False, [f"- `{mode}`: **incomplete** (missing or invalid report)"]


@dataclass(frozen=True)
class TrackingIssue:
    number: int
    title: str
    body: str
    state: str
    state_reason: str | None

    def confirms(self, number: int | None, payload: dict[str, str]) -> bool:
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
    if body is None or body.partition("\n")[0] != MARKER:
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
    try:
        issue = object_fields(reply.json())
        return tracking_issue(issue, positive_int(issue["number"]))
    except KeyError, ValueError:
        raise reply.receipt.error("invalid-issue-response") from None


class Issues:
    def __init__(self, api: GitHubAPI, repository: str) -> None:
        self.api = api
        self.path = f"/repos/{repository_name(repository)}/issues"

    def find(self) -> TrackingIssue | None:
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
            more = bool(NEXT_LINK.search(reply.response.headers.get("link", "")))
            if len(issues) < 100:
                if more:
                    raise reply.receipt.error("issue-pagination-inconsistent")
                return match
        raise reply.receipt.error("issue-search-limit")

    def write(self, issue: TrackingIssue | None, payload: dict[str, str]) -> None:
        """Send one mutation and, if ambiguous, confirm it with read-only observations."""
        number = None if issue is None else issue.number
        expected_number = number
        path = self.path if number is None else f"{self.path}/{number}"
        operation = Operation.CREATE if number is None else Operation.PATCH
        try:
            reply = self.api.write(operation, path, payload)
        except ApiError as exc:
            if not exc.ambiguous:
                raise
            problem = exc
        else:
            try:
                observed = tracking_reply(reply)
            except ApiError as exc:
                problem = exc  # An unreadable response is not proof that the mutation failed.
            else:
                if observed is None or (number is not None and observed.number != number):
                    raise reply.receipt.error("issue-write-unconfirmed")
                expected_number = observed.number
                if observed.confirms(expected_number, payload):
                    return
                problem = reply.receipt.error("issue-write-response-unconfirmed")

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


def update(
    issues: Issues, current: Callable[[], bool], audit: str, publication: str, revision: str
) -> IssueAction:
    """Choose one issue action and revalidate issue identity and currency before writing."""
    results = [
        issue_lines(raw, mode, revision)
        for raw, mode in ((audit, "audit"), (publication, "publication"))
    ]
    if any(not complete and not lines for complete, lines in results) or not current():
        return "superseded"
    complete = all(done for done, _ in results)
    lines = [line for _, findings in results for line in findings]
    body = MARKER + "\n\nCurrent geofeed checks require attention.\n\n" + "\n".join(lines) + "\n"
    for _ in range(READ_ATTEMPTS):
        pauses = issues.api.pauses
        existing = issues.find()
        rechecked_absence = not complete and existing is None
        if rechecked_absence:
            # A just-created issue can be missing from one list snapshot. Never create on it.
            issues.api.deadline.pause(1)
            existing = issues.find()
        payload = None
        action: IssueAction = "unchanged"
        if complete and existing is not None and existing.state == "open":
            action, payload = "closed", {"state": "closed", "state_reason": "completed"}
        elif not complete and (
            existing is None or existing.state != "open" or existing.body != body
        ):
            action = "updated" if existing is not None else "opened"
            payload = {"title": TITLE, "body": body}
            if existing is not None:
                payload["state"] = "open"
        if payload is not None or rechecked_absence or issues.api.pauses != pauses:
            if not current():
                return "superseded"
        if issues.api.pauses != pauses:
            # The issue selector is no fresher than the main/run evidence after a wait.
            continue
        if payload is not None:
            issues.write(existing, payload)
        return action
    raise FetchError("issue-reconciliation-interrupted")


def publisher_context(env: Mapping[str, str]) -> tuple[Issues, Callable[[], bool], str]:
    try:
        repository = repository_name(env.get("GITHUB_REPOSITORY", ""))
    except ValueError:
        raise FetchError("invalid-workflow-repository") from None
    revision = env.get("GITHUB_SHA", "")
    if not SHA.fullmatch(revision):
        raise FetchError("invalid-workflow-revision")
    try:
        run_id, attempt = int(env.get("GITHUB_RUN_ID", "")), int(env.get("GITHUB_RUN_ATTEMPT", ""))
        if min(run_id, attempt) < 1:
            raise ValueError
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
        lambda: publisher_current(api, repository, revision, run_id, attempt),
        revision,
    )


def main() -> int:
    runtime_pin.require_runtime()
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--apply", action="store_true", help="Allow trusted GitHub workflow writes")
    args = parser.parse_args()
    env = os.environ
    if (
        not args.apply
        or env.get("GITHUB_ACTIONS") != "true"
        or env.get("GITHUB_REF") != "refs/heads/main"
        or env.get("GITHUB_EVENT_NAME") not in TRUSTED_EVENTS
    ):
        print("issue-publisher-not-authorised")
        return 2
    try:
        issues, current, revision = publisher_context(env)
        result = update(
            issues,
            current,
            env.get("AUDIT_REPORT", ""),
            env.get("PUBLICATION_REPORT", ""),
            revision,
        )
        print(f"issue-{result}")
        return 0
    except FetchError as exc:
        print(f"issue-publisher-incomplete: {exc.code}")
        return 2
    except KeyError, OSError, ValueError:
        print("issue-publisher-incomplete: publisher-local-error")
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
