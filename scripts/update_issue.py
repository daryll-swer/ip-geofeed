#!/usr/bin/env python3
"""Trusted main-only publisher for sanitised audit and publication results."""

from __future__ import annotations

import argparse
import json
import os
import re
from dataclasses import dataclass
from typing import Callable, Mapping
from urllib.parse import urlencode

from feed import network, no_duplicate_keys
from github_api import ApiError, GitHubAPI, Operation, PUBLISHER_SECONDS, READ_ATTEMPTS
from github_state import TRUSTED_EVENTS, WORKFLOW, publisher_current, repository_name
from report import CODE, MAX_FINDINGS, SEVERITY, SHA, STAGES, stage_outcome
from transport import Clock, Deadline, FetchError, Transport, public_ip, validate_github_token

TITLE = "Geofeed validation findings"
MARKER = "<!-- ip-geofeed-live-audit:v1 -->"
BOT = "github-actions[bot]"
LOGIN = re.compile(r"[A-Za-z0-9_-]+(?:\[bot\])?")
NEXT_LINK = re.compile(r';\s*rel\s*=\s*(?:"next"|next)(?=\s*[,;]|\s*$)', re.IGNORECASE)


def issue_lines(raw: str, mode: str, revision: str) -> tuple[bool, list[str]]:
    try:
        if not 0 < len(raw) <= 32768:
            raise ValueError
        report = json.loads(raw, object_pairs_hook=no_duplicate_keys)
        if (type(report["version"]) is not int or report["version"] != 1
                or report["mode"] != mode or report["revision"] != revision):
            raise ValueError
        stages, findings = report["stages"], report["findings"]
        if (set(stages) != set(STAGES[mode]) or any(
            value not in SEVERITY or value == "info" for value in stages.values()
        ) or not isinstance(findings, list) or len(findings) > MAX_FINDINGS):
            raise ValueError
        outcome = stage_outcome(stages)
        if report["outcome"] != outcome:
            raise ValueError
        if outcome == "superseded":
            return False, []
        lines = [f"- `{mode}/{stage}`: **{status}**" for stage, status in stages.items()
                 if status != "pass"]
        for item in findings:
            if set(item) - {"stage", "severity", "code", "prefix"}:
                raise ValueError
            stage, severity, code = item["stage"], item["severity"], item["code"]
            if stage not in stages or severity not in {"info", "warning", "failure", "incomplete"}:
                raise ValueError
            if not CODE.fullmatch(code) or (severity != "info" and
                                            SEVERITY[severity] > SEVERITY[stages[stage]]):
                raise ValueError
            prefix = ""
            if "prefix" in item:
                parsed = network(item["prefix"])
                if (str(parsed) != item["prefix"] or not public_ip(str(parsed.network_address))
                        or not public_ip(str(parsed.broadcast_address))):
                    raise ValueError
                prefix = f" (`{parsed}`)"
            if severity != "info":
                lines.append(f"- `{mode}/{stage}`: `{code}`{prefix} ({severity})")
        return outcome == "pass", sorted(set(lines))
    except (AttributeError, KeyError, TypeError, ValueError, RecursionError):
        return False, [f"- `{mode}`: **incomplete** (missing or invalid report)"]


@dataclass(frozen=True)
class IssueSelector:
    marker: str
    title: str
    exact_title: bool = False

    def matches(self, issue: dict) -> bool:
        if "pull_request" in issue:
            if not isinstance(issue["pull_request"], dict):
                raise ValueError
            return False
        login = issue["user"]["login"]
        if not isinstance(login, str) or not LOGIN.fullmatch(login):
            raise ValueError
        if login != BOT:
            return False
        body, title = issue["body"], issue["title"]
        if not isinstance(title, str) or (body is not None and not isinstance(body, str)):
            raise ValueError
        marked = (body or "").partition("\n")[0] == self.marker
        if self.exact_title and marked != (title == self.title):
            raise ValueError
        return marked


class Issues:
    def __init__(self, api: GitHubAPI, repository: str,
                 selector: IssueSelector = IssueSelector(MARKER, TITLE)) -> None:
        self.api, self.selector = api, selector
        self.path = f"/repos/{repository_name(repository)}/issues"

    def find(self) -> dict | None:
        matches = []
        seen: set[int] = set()
        more = False
        for page in range(1, 11):
            query = urlencode({"state": "all", "creator": BOT, "sort": "created", "direction": "asc",
                               "per_page": 100, "page": page})
            reply = self.api.get(Operation.ISSUES, self.path + "?" + query)
            try:
                issues = reply.json()
                if not isinstance(issues, list) or len(issues) > 100 or (more and not issues):
                    raise ValueError
                for issue in issues:
                    number = issue["number"]
                    if type(number) is not int or number < 1 or number in seen:
                        raise ValueError
                    seen.add(number)
                    if self.selector.matches(issue):
                        if issue["state"] not in {"open", "closed"}:
                            raise ValueError
                        matches.append(issue)
            except (AttributeError, KeyError, TypeError, ValueError, RecursionError):
                raise reply.receipt.error("issue-search-unavailable") from None
            if len(matches) > 1:
                raise reply.receipt.error("multiple-tracking-issues")
            more = bool(NEXT_LINK.search(reply.response.headers.get("link", "")))
            if len(issues) < 100:
                if more:
                    raise reply.receipt.error("issue-pagination-inconsistent")
                return matches[0] if matches else None
        raise reply.receipt.error("issue-search-limit")

    def confirms(self, value: object, number: int | None, payload: dict) -> bool:
        try:
            return (isinstance(value, dict) and self.selector.matches(value)
                    and type(value["number"]) is int and value["number"] > 0
                    and (number is None or value["number"] == number)
                    and all(value.get(key) == expected for key, expected in payload.items())
                    and value["state"] == payload.get("state", "open"))
        except (AttributeError, KeyError, TypeError, ValueError):
            return False

    def write(self, issue: dict | None, payload: dict) -> int:
        number = None if issue is None else issue["number"]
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
                value = reply.json()
                if self.confirms(value, number, payload):
                    return value["number"]
            except ApiError:
                pass  # A response parse failure is not proof that the write failed.
            problem = reply.receipt.error("issue-write-response-unconfirmed")

        self.api.log(problem.code)
        value = self.find() if number is None else self.api.get(Operation.ISSUE, path).json()
        if not self.confirms(value, number, payload):
            raise problem.receipt.error("issue-write-unconfirmed")
        return value["number"]


@dataclass(frozen=True)
class IssueResult:
    action: str
    number: int | None = None


def update(issues: Issues, current: Callable[[], bool], audit: str,
           publication: str, revision: str, *,
           check_existing: Callable[[dict | None], None] | None = None) -> IssueResult:
    results = [issue_lines(raw, mode, revision)
               for raw, mode in ((audit, "audit"), (publication, "publication"))]
    if any(not complete and not lines for complete, lines in results) or not current():
        return IssueResult("superseded")
    complete = all(done for done, _ in results)
    lines = [line for _, findings in results for line in findings]
    body = issues.selector.marker + "\n\nCurrent geofeed checks require attention.\n\n" + "\n".join(lines) + "\n"
    for _ in range(READ_ATTEMPTS):
        pauses = issues.api.pauses
        existing = issues.find()
        if check_existing is not None:
            check_existing(existing)
        number = existing["number"] if existing is not None else None
        state = existing["state"] if existing is not None else None
        payload = None
        action = "unchanged"
        if complete and state == "open":
            action, payload = "closed", {"state": "closed", "state_reason": "completed"}
        elif not complete and (state != "open" or existing["body"] != body):
            action = "updated" if existing is not None else "opened"
            payload = {"title": issues.selector.title, "body": body}
            if existing is not None:
                payload["state"] = "open"
        if payload is not None or issues.api.pauses != pauses:
            if not current():
                return IssueResult("superseded")
        if issues.api.pauses != pauses:
            # The issue selector is no fresher than the main/run evidence after a wait.
            continue
        return IssueResult(action, number if payload is None else issues.write(existing, payload))
    raise FetchError("issue-reconciliation-interrupted")


def publisher_context(env: Mapping[str, str], workflow: str = WORKFLOW,
                      selector: IssueSelector = IssueSelector(MARKER, TITLE)
                      ) -> tuple[Issues, Callable[[], bool], str]:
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
    return (Issues(api, repository, selector),
            lambda: publisher_current(api, repository, revision, run_id, attempt, workflow), revision)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--apply", action="store_true", help="Allow trusted GitHub workflow writes")
    args = parser.parse_args()
    env = os.environ
    if (not args.apply or env.get("GITHUB_ACTIONS") != "true"
            or env.get("GITHUB_REF") != "refs/heads/main"
            or env.get("GITHUB_EVENT_NAME") not in TRUSTED_EVENTS):
        print("issue-publisher-not-authorised")
        return 2
    try:
        issues, current, revision = publisher_context(env)
        result = update(issues, current, env.get("AUDIT_REPORT", ""), env.get("PUBLICATION_REPORT", ""), revision)
        print(f"issue-{result.action}")
        return 0
    except FetchError as exc:
        print(f"issue-publisher-incomplete: {exc.code}")
        return 2
    except (KeyError, OSError, ValueError):
        print("issue-publisher-incomplete: publisher-local-error")
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
