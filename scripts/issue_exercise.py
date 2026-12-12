"""One-use public lifecycle exercise, isolated from the production tracking issue."""

import json
import os
from typing import Callable

from report import Report
from transport import FetchError
from update_issue import IssueSelector, Issues, publisher_context, update

SELECTOR = IssueSelector("<!-- ip-geofeed-issue-exercise:v1 [TEST] -->",
                         "[TEST] Geofeed issue publisher exercise", exact_title=True)
REQUIRED_ENV = {"GITHUB_ACTIONS": "true", "GITHUB_REPOSITORY": "daryll-swer/ip-geofeed",
                "GITHUB_REF": "refs/heads/main", "GITHUB_EVENT_NAME": "workflow_dispatch",
                "GITHUB_ACTOR": "daryll-swer", "GITHUB_TRIGGERING_ACTOR": "daryll-swer",
                "GITHUB_RUN_ATTEMPT": "1", "EXERCISE_CONFIRM": "create-public-test-issue"}


def report_json(mode: str, revision: str, severity: str | None = None) -> str:
    report = Report(mode, revision)
    for stage in report.stages:
        report.done(stage)
    if severity:
        report.add("input", severity, f"test-exercise-{severity}")
    return json.dumps(report.document())


def exercise(issues: Issues, current: Callable[[], bool], revision: str) -> None:
    publication = report_json("publication", revision)
    number = None
    previous_body = None

    def check_existing(existing: dict | None) -> None:
        observed = existing["number"] if existing is not None else None
        if observed != number:
            raise FetchError("exercise-issue-identity-mismatch")

    for phase, severity, expected, state in (
        ("create", "warning", "opened", "open"),
        ("unchanged", "warning", "unchanged", "open"),
        ("update", "failure", "updated", "open"),
        ("close", None, "closed", "closed"),
        ("reopen", "failure", "updated", "open"),
        ("final-close", None, "closed", "closed"),
    ):
        outcome = update(issues, current, report_json("audit", revision, severity), publication,
                         revision, check_existing=check_existing)
        if (outcome.action != expected or outcome.number is None
                or (number is not None and outcome.number != number)):
            raise FetchError(f"exercise-{phase}-unexpected-outcome")
        number = outcome.number
        existing = issues.find()  # Also checks that the selector still identifies only one issue.
        check_existing(existing)
        if (existing["state"] != state or (state == "closed" and existing.get("state_reason") != "completed")
                or (existing["body"] != previous_body) != (phase in {"create", "update"})):
            raise FetchError(f"exercise-{phase}-unexpected-state")
        previous_body = existing["body"]
        print(f"exercise-{phase}: issue #{number} {state}")
        # GitHub recommends spacing closely grouped mutative requests by at least one second.
        if phase not in {"unchanged", "final-close"}:
            issues.api.deadline.pause(1)


def main() -> int:
    if any(os.environ.get(key) != value for key, value in REQUIRED_ENV.items()):
        print("issue-exercise-not-authorised")
        return 2
    try:
        exercise(*publisher_context(os.environ, "issue-exercise.yml", SELECTOR))
        return 0
    except FetchError as exc:
        print(f"issue-exercise-incomplete: {exc.code}")
        return 2
    except (KeyError, OSError, ValueError):
        print("issue-exercise-incomplete: exercise-local-error")
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
