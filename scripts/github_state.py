"""Main-revision and workflow-run currency, without access to discovered feeds."""

from __future__ import annotations

import re
from urllib.parse import urlencode

from evidence import timestamp
from github_api import READ_ATTEMPTS, GitHubAPI, Operation, object_fields, positive_int
from report import SHA
from transport import GITHUB, Deadline, FetchError, Transport, decode_json

TRUSTED_EVENTS = {"push", "schedule", "workflow_dispatch"}
WORKFLOW = "live-audit.yml"
REPO = re.compile(r"[A-Za-z0-9_-]{1,100}/[A-Za-z0-9_.-]{1,100}")


def repository_name(value: str) -> str:
    if not REPO.fullmatch(value) or value.split("/")[1] in (".", ".."):
        raise ValueError("invalid repository")
    return value


def current_main(transport: Transport, repository: str, revision: str, deadline: Deadline) -> bool:
    name = repository_name(repository)
    result = decode_json(
        transport.get(
            f"{GITHUB}/repos/{name}/git/ref/heads/main",
            deadline.child(45),
            fixed=True,
            fresh=True,
            limit=65536,
        )
    )
    try:
        return main_sha(result) == revision
    except KeyError, TypeError, ValueError:
        raise FetchError("malformed-main-reference") from None


def main_sha(value: object) -> str:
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


def run_order(run: dict[str, object]) -> tuple[int, int, int]:
    return (
        positive_int(run["run_number"]),
        positive_int(run["run_attempt"]),
        positive_int(run["id"]),
    )


def current_run(api: GitHubAPI, repository: str, revision: str, run_id: int, attempt: int) -> bool:
    root = f"/repos/{repository_name(repository)}/actions"

    def trusted(run: dict[str, object]) -> bool:
        event = run["event"]
        if not isinstance(event, str):
            raise ValueError
        if event not in TRUSTED_EVENTS:
            return False
        # Branch and SHA are server-side filters; contradictory trusted rows are not evidence.
        if run["head_branch"] != "main" or run["head_sha"] != revision:
            raise ValueError
        name = object_fields(run["head_repository"])["full_name"]
        if not isinstance(name, str):
            raise ValueError
        return name.lower() == repository.lower()

    reply = api.get(Operation.RUN, f"{root}/runs/{run_id}")
    try:
        origin = object_fields(reply.json())
        origin_number, origin_attempt, origin_id = run_order(origin)
        if origin_id != run_id or origin_attempt < attempt:
            raise ValueError
        if origin_attempt > attempt or not trusted(origin):
            return False
        origin_created = origin["created_at"]
        if not isinstance(origin_created, str):
            raise ValueError
        created = timestamp(origin_created).isoformat(timespec="seconds")
        # Exclude historical runs on an unchanged SHA. Never assume list ordering.
        count = None
        seen_ids: set[int] = set()
        seen_numbers: set[int] = set()
        found = newer = False
        for page in range(1, 11):
            query = urlencode(
                {
                    "branch": "main",
                    "head_sha": revision,
                    "created": ">=" + created,
                    "per_page": 50,
                    "page": page,
                }
            )
            reply = api.get(Operation.RUNS, f"{root}/workflows/{WORKFLOW}/runs?{query}")
            result = object_fields(reply.json())
            runs, reported = result["workflow_runs"], positive_int(result["total_count"])
            if (
                not isinstance(runs, list)
                or reported > 500
                or (count is not None and count != reported)
                or len(runs) != min(50, reported - len(seen_ids))
            ):
                raise ValueError
            count = reported
            for value in runs:
                run = object_fields(value)
                number, candidate_attempt, candidate_id = run_order(run)
                if candidate_id in seen_ids or number in seen_numbers:
                    raise ValueError
                seen_ids.add(candidate_id)
                seen_numbers.add(number)
                is_trusted = trusted(run)
                if candidate_id == run_id or number == origin_number:
                    if (
                        not is_trusted
                        or number != origin_number
                        or candidate_id != run_id
                        or candidate_attempt < attempt
                        or run["event"] != origin["event"]
                    ):
                        raise ValueError
                    found = True
                    newer |= candidate_attempt > attempt
                elif is_trusted and number > origin_number:
                    newer = True
            if len(seen_ids) == count:
                if not found:
                    raise ValueError
                return not newer
        raise ValueError
    except KeyError, ValueError, OverflowError:
        raise reply.receipt.error("workflow-currency-unavailable") from None


def publisher_current(
    api: GitHubAPI, repository: str, revision: str, run_id: int, attempt: int
) -> bool:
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
