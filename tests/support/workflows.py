"""Check workflow trust and execution; actionlint still checks Actions syntax."""

import json
import re
import stat
import unittest
from collections.abc import Callable
from copy import deepcopy
from pathlib import Path

from tests.contracts._workflow_yaml import Fields, Value, parse_workflow

ROOT = Path(__file__).resolve().parents[2]
WORKFLOWS = ROOT / ".github" / "workflows"
NAMES = {
    "validate.yml": "Validate geofeed",
    "live-audit.yml": "Live geofeed checks",
    "python-maintenance.yml": "Python maintenance",
}
CHECKOUT = "actions/checkout"
SETUP_PYTHON = "actions/setup-python"
REVIEWED_PINS = {
    CHECKOUT: "3d3c42e5aac5ba805825da76410c181273ba90b1",
    SETUP_PYTHON: "6d4fd22b20465ccc0f7354476588e8df7c9ca0e0",
}
MAIN_REF = "refs/heads/main"
REPOSITORY_NAME = "daryll-swer/ip-geofeed"
MAIN = f"github.ref == '{MAIN_REF}'"
REPOSITORY = f"github.repository == '{REPOSITORY_NAME}'"
PR_EVENT = "github.event_name == 'pull_request'"
TRUSTED_EVENTS = (
    "(github.event_name == 'push' || github.event_name == 'schedule' "
    "|| github.event_name == 'workflow_dispatch')"
)
TRUSTED_MAIN = f"{REPOSITORY} && {MAIN} && {TRUSTED_EVENTS}"
TRUSTED_CONTEXT_OK = "steps.trusted-context.outcome == 'success'"
CHECK_EXACT_CONTEXT = (
    'case "$GITHUB_EVENT_NAME" in push|schedule|workflow_dispatch) ;; *) exit 1 ;; esac\n'
    f'test "$GITHUB_REPOSITORY" = {REPOSITORY_NAME} &&\n'
    f'test "$GITHUB_REF" = {MAIN_REF}\n'
)
CI_LIVE = "./geofeed ci-live"
GITHUB_CREDENTIAL_EXPRESSION = "${{ github.token }}"
MAIN_EVENTS: Fields = {event: {"branches": ["main"]} for event in ("push", "pull_request")}
READ_ONLY: Fields = {"contents": "read"}
INSTALL_ISO = (
    "python -I -B -bb -X dev -X warn_default_encoding -W error -m venv --without-pip .tooling\n"
    "python -I -B -bb -X dev -X warn_default_encoding -W error -m pip --python .tooling/bin/python install \\\n"
    "  --no-cache-dir --no-compile --require-hashes --only-binary=:all: --no-deps -r requirements.txt\n"
)
LIVE_TIMEOUT = 140
RECONCILE = "./geofeed reconcile-issue --apply"
type EditPath = tuple[str | int, ...]
type Edit = Callable[[Fields], None]
VALIDATE_JOB = ("jobs", "validate")
LIVE_JOB = ("jobs", "live")
PUBLISHER_JOB = ("jobs", "publish-issue")
MAINTENANCE_JOB = ("jobs", "check-python")


def _workflow_directory() -> Path:
    # Check the parent first: lstat does not prevent following intermediate symlinks.
    for path in (WORKFLOWS.parent, WORKFLOWS):
        if not stat.S_ISDIR(path.lstat().st_mode):
            raise AssertionError(f"{path.name!r}: expected a non-symlink directory")
    return WORKFLOWS


def _regular_workflow(path: Path) -> Path:
    if not stat.S_ISREG(path.lstat().st_mode):
        raise AssertionError(f"{path.name!r}: expected a regular non-symlink file")
    return path


def _workflow_names() -> set[str]:
    return {
        _regular_workflow(path).name
        for path in _workflow_directory().iterdir()
        if path.suffix in {".yaml", ".yml"}
    }


def config(name: str) -> str:
    return _regular_workflow(_workflow_directory() / name).read_text(encoding="utf-8")


def _mapping(value: Value, where: str) -> Fields:
    if not isinstance(value, dict):
        raise AssertionError(f"{where}: expected a mapping")
    return value


def _sequence(value: Value, where: str) -> list[Value]:
    if not isinstance(value, list):
        raise AssertionError(f"{where}: expected a sequence")
    return value


def _expect(found: Value, expected: Value, where: str) -> None:
    if isinstance(expected, dict):
        _fields(found, where, expected)
    elif isinstance(expected, list):
        items = _sequence(found, where)
        if len(items) != len(expected):
            raise AssertionError(f"{where}: incorrect sequence length")
        for index, (item, reviewed) in enumerate(zip(items, expected, strict=True), 1):
            _expect(item, reviewed, f"{where}[{index}]")
    elif type(found) is not type(expected) or found != expected:
        # bool is an int subclass: false must never satisfy a zero fetch depth.
        raise AssertionError(f"{where}: differs from the reviewed value or type")


def _fields(value: Value, where: str, expected: Fields, *, inspect: tuple[str, ...] = ()) -> Fields:
    found = _mapping(value, where)
    if found.keys() != expected.keys() | set(inspect):
        raise AssertionError(f"{where}: unexpected or missing keys")
    for key, reviewed in expected.items():
        _expect(found[key], reviewed, f"{where}.{key}")
    return found


def _step(value: Value, where: str, fields: Fields, *, inspect: tuple[str, ...] = ()) -> Fields:
    step = _fields(value, where, fields, inspect=("name", *inspect))
    name = step["name"]
    if not isinstance(name, str) or not name.strip() or "${{" in name:
        raise AssertionError(f"{where}.name: expected a literal step label")
    return step


def _pin(ref: Value, action: str, where: str) -> str:
    if isinstance(ref, str):
        repo, _, sha = ref.partition("@")
        if repo == action and len(sha) == 40 and all(c in "0123456789abcdef" for c in sha):
            return sha
    raise AssertionError(f"{where}: {action} requires an immutable SHA")


def _setup(steps: list[Value], where: str, *, full_history: bool = False) -> tuple[str, str]:
    inputs: Fields = {"persist-credentials": False}
    if full_history:
        inputs["fetch-depth"] = 0
    if len(steps) < 2:
        raise AssertionError(f"{where}: missing required setup steps")
    checkout = _step(steps[0], f"{where}.checkout", {"with": inputs}, inspect=("uses",))
    setup_python = _step(
        steps[1],
        f"{where}.setup-python",
        {"with": {"python-version-file": ".python-version"}},
        inspect=("uses",),
    )
    for value in steps[2:]:
        if "uses" in _mapping(value, f"{where}.steps"):
            raise AssertionError(f"{where}: action outside the two required setup steps")
    return (
        _pin(checkout["uses"], CHECKOUT, f"{where}.checkout.uses"),
        _pin(setup_python["uses"], SETUP_PYTHON, f"{where}.setup-python.uses"),
    )


def _consistent_pins(pins: list[tuple[str, str]]) -> tuple[str, str]:
    reviewed = pins[0]
    for pair in pins[1:]:
        if pair != reviewed:
            raise AssertionError("setup invariant: action pins must agree across jobs")
    return reviewed


def _workflow(
    filename: str, document: Fields, events: Fields, permissions: Fields, *jobs: str
) -> Fields:
    _fields(
        document,
        filename,
        {"name": NAMES[filename], "on": events, "permissions": permissions},
        inspect=("jobs",),
    )
    return _fields(document["jobs"], f"{filename}.jobs", {}, inspect=jobs)


def _job(
    value: Value,
    where: str,
    timeout: int,
    steps: tuple[Fields, ...],
    *,
    options: Fields | None = None,
    full_history: bool = False,
) -> None:
    fields: Fields = {"runs-on": "ubuntu-latest", "timeout-minutes": timeout}
    fields.update(options or {})
    job = _fields(value, where, fields, inspect=("steps",))
    found = _sequence(job["steps"], f"{where}.steps")
    if len(found) != 2 + len(steps):
        raise AssertionError(f"{where}.steps: incorrect step count")
    _setup(found, where, full_history=full_history)
    for index, (step, reviewed) in enumerate(zip(found[2:], steps, strict=True), 3):
        _step(step, f"{where}.steps[{index}]", reviewed)


def _validate(document: Fields) -> None:
    jobs = _workflow("validate.yml", document, MAIN_EVENTS, READ_ONLY, "validate")
    _job(
        jobs["validate"],
        "validate",
        10,
        (
            {"run": "./geofeed bootstrap"},
            {"run": "./geofeed validate"},
            {
                "run": './geofeed compare --base-revision="$BASE_SHA"',
                "env": {
                    "BASE_SHA": "${{ github.event.pull_request.base.sha || github.event.before }}"
                },
            },
            {"run": "./geofeed check"},
        ),
        full_history=True,
    )


def _scheduled(cron: str) -> Fields:
    return {"schedule": [{"cron": cron}], "workflow_dispatch": None}


def _live_jobs(document: Fields) -> Fields:
    return _workflow(
        "live-audit.yml",
        document,
        MAIN_EVENTS | _scheduled("30 6 * * 6"),
        {},
        "live",
        "publisher-context",
        "publish-issue",
    )


def _live(document: Fields) -> None:
    _job(
        _live_jobs(document)["live"],
        "live",
        LIVE_TIMEOUT,
        (
            {"run": INSTALL_ISO},
            {"if": PR_EVENT, "run": CI_LIVE},
            {"id": "trusted-context", "if": TRUSTED_MAIN, "run": CHECK_EXACT_CONTEXT},
            {
                "id": "checks",
                "if": f"{TRUSTED_CONTEXT_OK} && {TRUSTED_MAIN}",
                "env": {"GH_REF_TOKEN": GITHUB_CREDENTIAL_EXPRESSION},
                "run": CI_LIVE,
            },
        ),
        options={
            "if": f"{PR_EVENT} || {MAIN}",
            "permissions": READ_ONLY,
            # Only the trusted step supplies the publisher's two inputs.
            "outputs": {
                kind: f"${{{{ steps.checks.outputs.{kind} }}}}" for kind in ("audit", "publication")
            },
            "concurrency": {
                "group": "geofeed-live-${{ github.event_name == 'pull_request' && "
                "format('pr-{0}', github.event.pull_request.number) || github.ref }}",
                "cancel-in-progress": True,
            },
        },
    )


def _publisher_context(document: Fields) -> None:
    # This job is the only exception to checkout and runtime setup.
    # Match the whole job: no step conditions, tolerated errors or actions.
    gate = _fields(
        _live_jobs(document)["publisher-context"],
        "publisher-context",
        {
            "if": TRUSTED_MAIN,
            "runs-on": "ubuntu-latest",
            "timeout-minutes": 2,
            "permissions": {},
        },
        inspect=("steps",),
    )
    steps = _sequence(gate["steps"], "publisher-context.steps")
    if len(steps) != 1:
        raise AssertionError("publisher-context.steps: incorrect step count")
    _step(steps[0], "publisher-context.steps[1]", {"run": CHECK_EXACT_CONTEXT})


def _publisher(document: Fields) -> None:
    _publisher_context(document)
    _job(
        _live_jobs(document)["publish-issue"],
        "publish-issue",
        5,
        (
            {
                "run": RECONCILE,
                "env": {
                    "AUDIT_REPORT": "${{ needs.live.outputs.audit }}",
                    "PUBLICATION_REPORT": "${{ needs.live.outputs.publication }}",
                    "GH_ISSUE_TOKEN": "${{ github.token }}",
                },
            },
        ),
        options={
            "needs": ["live", "publisher-context"],
            # The more-indented lines of the folded YAML scalar retain newlines.
            "if": f"${{{{ always() && !cancelled() && {REPOSITORY}\n"
            f"  && {MAIN} && (github.event_name == 'push'\n"
            "  || github.event_name == 'schedule' || github.event_name == 'workflow_dispatch')\n"
            "  && needs.publisher-context.result == 'success'\n"
            "  && (needs.live.result == 'success' || needs.live.result == 'failure') }}",
            "permissions": READ_ONLY | {"actions": "read", "issues": "write"},
            "concurrency": {
                "group": "geofeed-trusted-issue-publisher",
                "cancel-in-progress": False,
            },
        },
    )


def _maintenance(document: Fields) -> None:
    jobs = _workflow(
        "python-maintenance.yml", document, _scheduled("0 7 * * 6"), READ_ONLY, "check-python"
    )
    _job(
        jobs["check-python"],
        "check-python",
        5,
        (
            {
                "shell": "bash",
                "run": './geofeed check-runtime 2>&1 \\\n  | tee -a "$GITHUB_STEP_SUMMARY"\n',
            },
        ),
        options={"if": f"{REPOSITORY} && {MAIN}"},
    )


def _reverse_mappings(value: Value) -> Value:
    if isinstance(value, dict):
        return {key: _reverse_mappings(item) for key, item in reversed(value.items())}
    if isinstance(value, list):
        return [_reverse_mappings(item) for item in value]
    return value


def _at(document: Fields, path: EditPath) -> Value:
    item: Value = document
    for part in path:
        item = (
            _mapping(item, "mutation target")[part]
            if isinstance(part, str)
            else _sequence(item, "mutation target")[part]
        )
    return item


def _set(path: EditPath, value: Value) -> Edit:
    def edit(document: Fields) -> None:
        parent = _at(document, path[:-1])
        key = path[-1]
        if isinstance(key, str):
            _mapping(parent, "mutation target")[key] = value
        else:
            _sequence(parent, "mutation target")[key] = value

    return edit


def _delete(path: EditPath, key: str) -> Edit:
    def edit(document: Fields) -> None:
        del _mapping(_at(document, path), "mutation target")[key]

    return edit


def _append(path: EditPath, step: Value) -> Edit:
    def edit(document: Fields) -> None:
        _sequence(_at(document, path), "mutation target").append(step)

    return edit


def _fixture_step(source: str) -> Value:
    return _sequence(parse_workflow(f"steps:\n  {source}\n")["steps"], "fixture steps")[0]


def _swap_checks(document: Fields) -> None:
    steps = _sequence(_at(document, ("jobs", "validate", "steps")), "mutation target")
    steps[2], steps[3] = steps[3], steps[2]


class WorkflowFixture(unittest.TestCase):
    def _setup_pins(self, filename: str, document: Fields) -> list[tuple[str, str]]:
        if filename == "live-audit.yml":
            _publisher_context(document)
        return [
            _setup(
                _sequence(_mapping(value, job).get("steps"), job),
                job,
                full_history=job == "validate",
            )
            for job, value in _mapping(document.get("jobs"), filename).items()
            if (filename, job) != ("live-audit.yml", "publisher-context")
        ]

    def _reject_workflow_changes(
        self,
        filename: str,
        check: Callable[[Fields], None],
        changes: dict[str, tuple[Edit, str]],
    ) -> None:
        control = parse_workflow(config(filename))
        check(control)
        for case, (edit, reason) in changes.items():
            with self.subTest(workflow=filename, case=case):
                candidate = deepcopy(control)
                edit(candidate)
                # JSON distinguishes false from zero, unlike Python equality.
                self.assertNotEqual(json.dumps(candidate), json.dumps(control))
                with self.assertRaisesRegex(AssertionError, re.escape(reason)):
                    check(candidate)
