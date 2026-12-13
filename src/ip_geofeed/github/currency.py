"""Main-revision and workflow-run currency, without access to discovered feeds."""

import re
from collections.abc import Callable
from dataclasses import dataclass, field
from urllib.parse import urlencode

from ip_geofeed.domain.common import timestamp
from ip_geofeed.domain.reports import SHA
from ip_geofeed.github.client import (
    READ_ATTEMPTS,
    GitHubAPI,
    Operation,
    Receipt,
    object_fields,
    positive_int,
)
from ip_geofeed.networking.deadlines import Deadline, FetchError
from ip_geofeed.networking.transport import GITHUB, Transport, decode_json

TRUSTED_EVENTS = frozenset({"push", "schedule", "workflow_dispatch"})
WORKFLOW = "live-audit.yml"
REPO = re.compile(r"[A-Za-z0-9_-]{1,100}/[A-Za-z0-9_.-]{1,100}")
PUBLICATION_REPOSITORY = "daryll-swer/ip-geofeed"
REF_SECONDS = 45
_REF_LIMIT = 65536


def repository_name(value: str) -> str:
    """Validate an owner/repository name for use in fixed-origin API paths."""
    if not REPO.fullmatch(value) or value.split("/")[1] in (".", ".."):
        raise ValueError("invalid repository")
    return value


def current_main(transport: Transport, repository: str, revision: str, deadline: Deadline) -> bool:
    """Check public main-ref currency without publisher credentials."""
    name = repository_name(repository)
    result = decode_json(
        transport.get(
            f"{GITHUB}/repos/{name}/git/ref/heads/main",
            deadline.child(REF_SECONDS),
            fixed=True,
            fresh=True,
            limit=_REF_LIMIT,
        )
    )
    try:
        return main_sha(result) == revision
    except KeyError, TypeError, ValueError:
        raise FetchError("malformed-main-reference") from None


def main_sha(value: object) -> str:
    """Require a main ref pointing to a complete commit SHA."""
    result = object_fields(value)
    target = object_fields(result["object"])
    sha = target["sha"]
    if (
        result["ref"] != "refs/heads/main"
        or target["type"] != "commit"
        or not isinstance(sha, str)
        or not SHA.fullmatch(sha)
    ):
        raise ValueError
    return sha


class MainRefReader:
    """Read only the canonical main ref, comparing against the parent-bound event SHA."""

    def __init__(
        self,
        transport: Transport,
        token: str,
        revision: str,
        deadline: Deadline,
        log: Callable[[str], None],
    ) -> None:
        if not SHA.fullmatch(revision):
            raise ValueError("invalid revision")
        self._api = GitHubAPI(transport, token, deadline, log)
        self._revision = revision
        self.deadline = deadline

    def current(self) -> bool:
        """Read fresh evidence within the guard budget; keep throttle state across guards."""
        try:
            budget = self.deadline.child(REF_SECONDS)
        except FetchError:
            raise Receipt(Operation.MAIN_REF, None, 0).error("deadline-exceeded") from None
        reply = self._api.get(
            Operation.MAIN_REF,
            f"/repos/{PUBLICATION_REPOSITORY}/git/ref/heads/main",
            budget=budget,
            limit=_REF_LIMIT,
        )
        try:
            current = main_sha(reply.json()) == self._revision
        except KeyError, TypeError, ValueError:
            raise reply.receipt.error("malformed-main-reference") from None
        self._api.log(
            reply.receipt.message(
                "main-reference-current" if current else "main-reference-superseded"
            )
        )
        return current


def run_order(run: dict[str, object]) -> tuple[int, int, int]:
    """Read the run sequence, attempt and unique ID as positive integers."""
    return (
        positive_int(run["run_number"]),
        positive_int(run["run_attempt"]),
        positive_int(run["id"]),
    )


def _trusted(run: dict[str, object], repository: str, revision: str) -> bool:
    event = run["event"]
    if not isinstance(event, str):
        raise ValueError
    if event not in TRUSTED_EVENTS:
        return False
    # Contradictions in the server-side branch and SHA filters are not evidence.
    if run["head_branch"] != "main" or run["head_sha"] != revision:
        raise ValueError
    name = object_fields(run["head_repository"])["full_name"]
    if not isinstance(name, str):
        raise ValueError
    return name.lower() == repository.lower()


@dataclass
class _RunSelection:
    repository: str
    revision: str
    origin: tuple[int, int, int]
    event: object
    ids: set[int] = field(default_factory=set)
    numbers: set[int] = field(default_factory=set)
    found: bool = False
    newer: bool = False

    def add(self, value: object) -> None:
        run = object_fields(value)
        number, attempt, run_id = run_order(run)
        if run_id in self.ids or number in self.numbers:
            raise ValueError
        self.ids.add(run_id)
        self.numbers.add(number)
        trusted = _trusted(run, self.repository, self.revision)
        origin_number, origin_attempt, origin_id = self.origin
        if run_id == origin_id or number == origin_number:
            if (
                not trusted
                or number != origin_number
                or run_id != origin_id
                or attempt < origin_attempt
                or run["event"] != self.event
            ):
                raise ValueError
            self.found = True
            self.newer |= attempt > origin_attempt
        elif trusted and number > origin_number:
            self.newer = True


def _run_page(
    value: object,
    count: int | None,
    seen: int,
) -> tuple[list[object], int]:
    result = object_fields(value)
    runs, reported = result["workflow_runs"], positive_int(result["total_count"])
    if (
        not isinstance(runs, list)
        or reported > 500
        or (count is not None and count != reported)
        or len(runs) != min(50, reported - seen)
    ):
        raise ValueError
    return runs, reported


def _listed_current(api: GitHubAPI, root: str, selection: _RunSelection, created: str) -> bool:
    # Exclude historical runs on an unchanged SHA without assuming list ordering.
    count = None
    for page in range(1, 11):
        query = urlencode(
            {
                "branch": "main",
                "head_sha": selection.revision,
                "created": ">=" + created,
                "per_page": 50,
                "page": page,
            }
        )
        reply = api.get(Operation.RUNS, f"{root}/workflows/{WORKFLOW}/runs?{query}")
        try:
            runs, count = _run_page(reply.json(), count, len(selection.ids))
            for value in runs:
                selection.add(value)
            if len(selection.ids) == count:
                if not selection.found:
                    raise ValueError
                return not selection.newer
        except KeyError, ValueError, OverflowError:
            raise reply.receipt.error("workflow-currency-unavailable") from None
    raise reply.receipt.error("workflow-currency-unavailable")


def current_run(api: GitHubAPI, repository: str, revision: str, run_id: int, attempt: int) -> bool:
    """Establish run currency from a complete, consistent workflow listing."""
    root = f"/repos/{repository_name(repository)}/actions"
    reply = api.get(Operation.RUN, f"{root}/runs/{run_id}")
    try:
        origin = object_fields(reply.json())
        number, origin_attempt, origin_id = run_order(origin)
        if origin_id != run_id or origin_attempt < attempt:
            raise ValueError
        if origin_attempt > attempt or not _trusted(origin, repository, revision):
            return False
        origin_created = origin["created_at"]
        if not isinstance(origin_created, str):
            raise ValueError
        created = timestamp(origin_created).isoformat(timespec="seconds")
        selection = _RunSelection(repository, revision, (number, attempt, run_id), origin["event"])
    except KeyError, ValueError, OverflowError:
        raise reply.receipt.error("workflow-currency-unavailable") from None
    return _listed_current(api, root, selection, created)


def publisher_current(
    api: GitHubAPI, repository: str, revision: str, run_id: int, attempt: int
) -> bool:
    """Require the trusted run and main ref to agree without intervening backoff."""
    for _ in range(READ_ATTEMPTS):
        api.wait()
        pauses = api.pauses
        if not current_run(api, repository, revision, run_id, attempt):
            return False
        reply = api.get(Operation.MAIN_REF, f"/repos/{repository}/git/ref/heads/main")
        try:
            if main_sha(reply.json()) != revision:
                return False
        except KeyError, TypeError, ValueError:
            raise reply.receipt.error("malformed-main-reference") from None
        # A retried late read cannot certify the earlier reads from before the wait.
        if api.pauses == pauses and api.ready:
            return True
    raise reply.receipt.error("workflow-currency-interrupted")
