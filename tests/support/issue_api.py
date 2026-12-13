import unittest
from dataclasses import replace
from unittest.mock import Mock, patch

from ip_geofeed.github.client import GitHubAPI
from ip_geofeed.github.currency import (
    PUBLICATION_REPOSITORY,
)
from ip_geofeed.github.issues import (
    BOT,
    MARKER,
    TITLE,
    Issues,
    TrackingIssue,
)
from ip_geofeed.networking.transport import Response
from tests.support.fixtures import (
    Timer,
    report_json,
    response,
)
from tests.support.wire import MANAGED_OBLIGATIONS

REPOSITORY = PUBLICATION_REPOSITORY
REVISION = "a" * 40
PATH = f"/repos/{REPOSITORY}/issues"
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
    "number": 97,
    "title": TITLE,
    "state": "open",
    "body": MARKER + "\nold",
    "user": {"login": BOT},
}
TRACKING = TrackingIssue(97, TITLE, MARKER + "\nold", "open", None)


def page(runs: list[dict[str, object]], count: int | None = None) -> Response:
    return response({"workflow_runs": runs, "total_count": len(runs) if count is None else count})


def http(status: int, fields: dict[str, str] | None = None, body: object = None) -> Response:
    return replace(response(body, status=status), headers=fields or {})


class PublisherFixture(unittest.TestCase):
    def setUp(self) -> None:
        self.enterContext(
            patch("ip_geofeed.github.issues.revision_obligations", return_value=MANAGED_OBLIGATIONS)
        )
        self.timer = Timer(120)
        self.wire = Mock()
        self.log = Mock()
        self.api = GitHubAPI(self.wire, "synthetic-credential", self.timer.deadline, self.log)
        self.exchange: Mock = self.wire.github_exchange
        self.issues = Issues(self.api, REPOSITORY)
        self.audit = report_json("audit", REVISION)
        self.publication = report_json("publication", REVISION)
