import unittest
from dataclasses import replace
from unittest.mock import Mock

from ip_geofeed.github.client import GitHubAPI
from ip_geofeed.github.currency import PUBLICATION_REPOSITORY
from ip_geofeed.github.issues import BOT, MARKER, TITLE, IssueAction, Issues, update
from ip_geofeed.networking.transport import Response
from ip_geofeed.results import Check, Finding, Result, RunBinding, encode
from tests.support.fixtures import TEST_RUN, Timer, report_window, response

REPOSITORY = PUBLICATION_REPOSITORY
REVISION = "a" * 40
PATH = f"/repos/{REPOSITORY}/issues/14"
RUN: dict[str, object] = {
    "id": 10,
    "run_number": 70,
    "run_attempt": 2,
    "event": "schedule",
    "head_branch": "main",
    "head_sha": REVISION,
    "head_repository": {"full_name": REPOSITORY},
    "created_at": "2026-11-21T16:00:00Z",
    "run_started_at": "2026-11-21T16:00:00Z",
}
MAIN = {"ref": "refs/heads/main", "object": {"type": "commit", "sha": REVISION}}
ISSUE: dict[str, object] = {
    "number": 14,
    "title": TITLE,
    "state": "open",
    "body": MARKER + "\nold",
    "user": {"login": BOT},
}
CLOSED = dict(ISSUE, state="closed", state_reason="completed")


def page(runs: list[dict[str, object]], count: int | None = None) -> Response:
    return response({"workflow_runs": runs, "total_count": len(runs) if count is None else count})


def http(status: int, fields: dict[str, str] | None = None, body: object = None) -> Response:
    return replace(response(body, status=status), headers=fields or {})


def report(
    mode: str,
    *findings: Finding,
    run: RunBinding = TEST_RUN,
    checks: tuple[Check, ...] | None = None,
    superseded: bool = False,
) -> str:
    if checks is None:
        checks = (Check("authority", 2, 2), Check("feeds", 1, 1))
        if mode == "audit":
            checks += (Check("rpki", 1, 1),)
    return encode(Result(checks, findings, superseded), mode, REVISION, run)


class PublisherFixture(unittest.TestCase):
    def setUp(self) -> None:
        self.timer = Timer(120)
        self.wire = Mock()
        self.log = Mock()
        self.api = GitHubAPI(self.wire, "synthetic-credential", self.timer.deadline, self.log)
        self.exchange: Mock = self.wire.github_exchange
        self.issues = Issues(self.api)
        self.current = Mock(return_value=report_window())
        self.audit = report("audit")
        self.publication = report("publication")

    def reconcile(
        self, audit_status: str = "success", publication_status: str = "success"
    ) -> IssueAction:
        return update(
            self.issues,
            self.current,
            self.audit,
            self.publication,
            REVISION,
            run=TEST_RUN,
            audit_status=audit_status,
            publication_status=publication_status,
        )

    def issue_methods(self) -> list[str]:
        return [
            call.kwargs["method"] for call in self.exchange.call_args_list if call.args[0] == PATH
        ]

    def serve_issue(self, initial: dict[str, object]) -> dict[str, object]:
        state = initial.copy()

        def exchange(
            path: str, _budget: object, token: str, *, method: str, payload: dict[str, str] | None
        ) -> Response:
            self.assertEqual(path, PATH)
            self.assertEqual(token, "synthetic-credential")
            if method == "PATCH" and payload is not None:
                state.update(payload)
            else:
                self.assertEqual(method, "GET")
                self.assertIsNone(payload)
            return response(state)

        self.exchange.side_effect = exchange
        return state
