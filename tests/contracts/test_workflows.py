"""Check workflow trust and execution; actionlint still checks Actions syntax."""

import json
import re
import stat
import unittest
from collections.abc import Callable
from copy import deepcopy
from pathlib import Path
from tempfile import TemporaryDirectory
from textwrap import indent
from unittest.mock import patch

from tests.contracts._workflow_yaml import Fields, Value, parse_workflow
from tools.live_checks import CHECK_SECONDS, REAP_SECONDS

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


def _publisher(document: Fields) -> None:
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
            "needs": "live",
            # The more-indented lines of the folded YAML scalar retain newlines.
            "if": f"${{{{ always() && !cancelled() && {REPOSITORY}\n"
            f"  && {MAIN} && (github.event_name == 'push'\n"
            "  || github.event_name == 'schedule' || github.event_name == 'workflow_dispatch') }}",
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


class WorkflowTests(unittest.TestCase):
    def test_action_pin_check_covers_step_and_mapping_forms(self) -> None:
        for form in (
            "- uses: {}",
            "- name: Checkout\n    uses: {}",
            "- {{uses: {}}}",
            "- 'uses': '{}'",
        ):
            with self.subTest(form=form):
                pin = "a" * 40
                good = _mapping(_fixture_step(form.format(f"{CHECKOUT}@{pin}")), "probe")
                bad = _mapping(_fixture_step(form.format(f"{CHECKOUT}@v7")), "probe")
                self.assertEqual(_pin(good["uses"], CHECKOUT, "probe"), pin)
                with self.assertRaisesRegex(AssertionError, "requires an immutable SHA"):
                    _pin(bad["uses"], CHECKOUT, "probe")

    def test_workflow_names_and_agent_file_map(self) -> None:
        agents = (ROOT / "AGENTS.md").read_text(encoding="utf-8").splitlines()
        self.assertEqual(_workflow_names(), set(NAMES))
        for filename, name in NAMES.items():
            with self.subTest(workflow=filename):
                _expect(parse_workflow(config(filename)).get("name"), name, filename)
                self.assertTrue(
                    any(
                        name in line and f".github/workflows/{filename}" in line for line in agents
                    ),
                    f"AGENTS.md must map {name!r} to {filename}",
                )

    def test_workflow_paths_require_regular_files_and_non_symlink_directories(self) -> None:
        filename = "validate.yml"
        source = "name: Probe\n"
        for changed in (None, ".github", "workflows", filename, "directory at file path"):
            with self.subTest(changed=changed), TemporaryDirectory() as directory:
                root = Path(directory)
                workflows = root / ".github" / "workflows"
                workflow = workflows / filename
                workflows.mkdir(parents=True)
                workflow.write_text(source, encoding="utf-8")
                with patch(f"{__name__}.WORKFLOWS", workflows):
                    if changed is None:
                        self.assertEqual(_workflow_names(), {filename})
                        self.assertEqual(config(filename), source)
                        continue
                    if changed == "directory at file path":
                        workflow.unlink()
                        workflow.mkdir()
                        path = workflow
                    else:
                        path = {
                            ".github": workflows.parent,
                            "workflows": workflows,
                            filename: workflow,
                        }[changed]
                        target = root / "target"
                        path.rename(target)
                        path.symlink_to(target, target_is_directory=changed != filename)
                    kind = (
                        "regular non-symlink file" if path == workflow else "non-symlink directory"
                    )
                    reason = re.escape(f"{path.name!r}: expected a {kind}")
                    with self.assertRaisesRegex(AssertionError, reason):
                        _workflow_names()
                    with self.assertRaisesRegex(AssertionError, reason):
                        config(filename)

    def _setup_pins(self, filename: str, document: Fields) -> list[tuple[str, str]]:
        return [
            _setup(
                _sequence(_mapping(value, job).get("steps"), job),
                job,
                full_history=job == "validate",
            )
            for job, value in _mapping(document.get("jobs"), filename).items()
        ]

    def test_checkout_and_python_setup_are_immutable_isolated_and_consistently_pinned(self) -> None:
        all_pins = [
            pin
            for filename in NAMES
            for pin in self._setup_pins(filename, parse_workflow(config(filename)))
        ]
        actual = _consistent_pins(all_pins)
        self.assertEqual(actual, (REVIEWED_PINS[CHECKOUT], REVIEWED_PINS[SETUP_PYTHON]))

    def test_validate_keeps_required_job_and_calls_only_local_checks(self) -> None:
        _validate(parse_workflow(config("validate.yml")))

    def test_live_audit_has_no_credentials_and_hands_off_through_strict_adapter(self) -> None:
        # This also checks that the separate trusted step gets only the ref token.
        _live(parse_workflow(config("live-audit.yml")))
        self.assertLess(sum(CHECK_SECONDS.values()) + 2 * REAP_SECONDS, LIVE_TIMEOUT * 60)

    def test_only_trusted_publisher_can_write_and_only_reconcile_receives_token(self) -> None:
        _publisher(parse_workflow(config("live-audit.yml")))

    def test_maintenance_is_advisory_main_only_and_uses_step_summary(self) -> None:
        _maintenance(parse_workflow(config("python-maintenance.yml")))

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

    def test_setup_invariants_reject_drift_without_the_canonical_comparison(self) -> None:
        filename = "validate.yml"
        steps = (*VALIDATE_JOB, "steps")
        known = self._setup_pins("live-audit.yml", parse_workflow(config("live-audit.yml")))

        def check(candidate: Fields) -> None:
            _consistent_pins(known + self._setup_pins(filename, candidate))

        self._reject_workflow_changes(
            filename,
            check,
            {
                "persisted checkout credentials": (
                    _set((*steps, 0, "with", "persist-credentials"), True),
                    "checkout.with.persist-credentials",
                ),
                "different immutable action": (
                    _set((*steps, 0, "uses"), f"actions/other@{'a' * 40}"),
                    "checkout.uses",
                ),
                "inconsistent immutable pin": (
                    _set((*steps, 1, "uses"), f"{SETUP_PYTHON}@{'a' * 40}"),
                    "action pins must agree",
                ),
                "different Python pin file": (
                    _set((*steps, 1, "with", "python-version-file"), "other-version"),
                    "setup-python.with.python-version-file",
                ),
                "duplicate Python setup": (
                    _append(steps, {"uses": f"{SETUP_PYTHON}@{'a' * 40}"}),
                    "action outside the two required setup steps",
                ),
            },
        )

    def test_validate_rejects_unreviewed_steps_and_skipped_or_tolerated_checks(self) -> None:
        steps = (*VALIDATE_JOB, "steps")
        fixtures = {
            "unnamed run": "- run: echo unexpected",
            "quoted run key": "- 'run': echo unexpected",
            "flow step": "- {run: echo unexpected}",
            "bare list marker": "-\n    run: echo unexpected",
            "extra pinned action": f"- uses: {CHECKOUT}@{'a' * 40}",
        }
        self._reject_workflow_changes(
            "validate.yml",
            _validate,
            {
                **{
                    case: (
                        _append(steps, _fixture_step(step)),
                        "validate.steps: incorrect step count",
                    )
                    for case, step in fixtures.items()
                },
                "reordered required steps": (_swap_checks, "validate.steps[3].run"),
                "unexpected workflow defaults": (
                    _set(("defaults",), {"run": {"shell": "sh"}}),
                    "validate.yml: unexpected or missing keys",
                ),
                "disabled step": (
                    _set((*steps, 5, "if"), "${{ false }}"),
                    "validate.steps[6]: unexpected or missing keys",
                ),
                "tolerated step failure": (
                    _set((*steps, 5, "continue-on-error"), True),
                    "validate.steps[6]: unexpected or missing keys",
                ),
                "disabled job": (
                    _set((*VALIDATE_JOB, "if"), "${{ false }}"),
                    "validate: unexpected or missing keys",
                ),
                "tolerated job failure": (
                    _set((*VALIDATE_JOB, "continue-on-error"), True),
                    "validate: unexpected or missing keys",
                ),
            },
        )

    def test_live_audit_rejects_unreviewed_commands_and_skipped_or_tolerated_checks(self) -> None:
        steps = (*LIVE_JOB, "steps")

        def before_install(document: Fields) -> None:
            _sequence(_at(document, steps), "mutation target").insert(2, {"run": "echo unexpected"})

        self._reject_workflow_changes(
            "live-audit.yml",
            _live,
            {
                "extra multiline command": (
                    _set((*steps, 2, "run"), INSTALL_ISO + "echo unexpected\n"),
                    "live.steps[3].run",
                ),
                "extra unnamed command": (
                    _append(steps, {"run": "echo unexpected"}),
                    "live.steps: incorrect step count",
                ),
                "command before ISO installation": (
                    before_install,
                    "live.steps: incorrect step count",
                ),
                "disabled step": (
                    _set((*steps, 3, "if"), "${{ false }}"),
                    "live.steps[4].if",
                ),
                "tolerated job failure": (
                    _set((*LIVE_JOB, "continue-on-error"), True),
                    "live: unexpected or missing keys",
                ),
            },
        )

    def test_publisher_rejects_unreviewed_commands_and_tolerated_failures(self) -> None:
        steps = (*PUBLISHER_JOB, "steps")
        self._reject_workflow_changes(
            "live-audit.yml",
            _publisher,
            {
                "unnamed run": (
                    _append(steps, {"run": "echo unexpected"}),
                    "publish-issue.steps: incorrect step count",
                ),
                "tolerated step failure": (
                    _set((*steps, 2, "continue-on-error"), True),
                    "publish-issue.steps[3]: unexpected or missing keys",
                ),
                "tolerated job failure": (
                    _set((*PUBLISHER_JOB, "continue-on-error"), True),
                    "publish-issue: unexpected or missing keys",
                ),
            },
        )

    def test_maintenance_rejects_extra_commands_and_tolerated_failures(self) -> None:
        run = (*MAINTENANCE_JOB, "steps", 2, "run")

        def append_command(document: Fields) -> None:
            original = _at(document, run)
            assert isinstance(original, str)
            _set(run, original + "echo unexpected\n")(document)

        self._reject_workflow_changes(
            "python-maintenance.yml",
            _maintenance,
            {
                "extra multiline command": (append_command, "check-python.steps[3].run"),
                "tolerated job failure": (
                    _set((*MAINTENANCE_JOB, "continue-on-error"), True),
                    "check-python: unexpected or missing keys",
                ),
            },
        )

    def test_yaml_rejects_unsupported_constructs_before_contract_checks(self) -> None:
        cases = {
            "duplicate nested key": (
                'on: {push: {branches: [main], "branches": [main]}}',
                "duplicate mapping key",
            ),
            "anchor": ("name: &unused Probe", "anchors"),
            "alias": ("name: *alias", "aliases"),
            "merge": ("jobs: {<<: {}}", "merge keys"),
            "quoted merge": ("jobs: {'<<': {}}", "merge keys"),
            "version directive": ("%YAML 1.1\n---\non: {}", "directives"),
            "unknown directive": ("%IGNORED value\n---\nname: Probe", "directives"),
            "tag directive": ("%TAG !p! tag:example.org,2026:\n---\nname: Probe", "directives"),
            "tag": ("name: !!str Probe", "tags"),
            "non-specific tag": ("name: ! Probe", "tags"),
            "multiple documents": ("name: One\n---\nname: Two", "one well-formed document"),
            "invalid syntax": ("jobs: {", "one well-formed document"),
            "invalid root": ("[name, Probe]", "workflow must be a mapping"),
            "boolean key": ("true: value", "mapping keys must be strings"),
            "legacy boolean": ("persist-credentials: off", "ambiguous plain scalar"),
            "case-variant boolean": ("persist-credentials: FALSE", "non-canonical scalar"),
            "zero-padded integer": ("timeout-minutes: 010", "non-canonical scalar"),
            "non-decimal integer": ("timeout-minutes: 0xa", "non-canonical scalar"),
            "float": ("timeout-minutes: 10.0", "non-canonical scalar"),
            "timestamp": ("name: 2026-12-13", "non-canonical scalar"),
        }
        self.assertEqual(
            parse_workflow('on: {workflow_dispatch: null}\nname: "off"'),
            {"on": {"workflow_dispatch": None}, "name": "off"},
        )
        for case, (source, reason) in cases.items():
            with self.subTest(case=case), self.assertRaisesRegex(AssertionError, reason):
                parse_workflow(source)

    def test_workflow_contracts_accept_formatting_and_mapping_order_changes(self) -> None:
        checks = {
            "validate.yml": (_validate,),
            "live-audit.yml": (_live, _publisher),
            "python-maintenance.yml": (_maintenance,),
        }
        for filename, checkers in checks.items():
            with self.subTest(workflow=filename):
                control = parse_workflow(config(filename))
                relabelled = deepcopy(control)
                for job in _mapping(relabelled["jobs"], "jobs").values():
                    for step in _sequence(_mapping(job, "job")["steps"], "steps"):
                        _mapping(step, "step")["name"] = "A different literal label"
                for reformatted in (
                    "---\n# YAML formatting only\n" + json.dumps(control, indent=2) + "\n...\n",
                    json.dumps(_reverse_mappings(relabelled), indent=2),
                ):
                    candidate = parse_workflow(reformatted)
                    for checker in checkers:
                        checker(candidate)
                    self.assertEqual(
                        self._setup_pins(filename, candidate), self._setup_pins(filename, control)
                    )

    def test_setup_rejects_extra_credentials_and_type_confusion(self) -> None:
        inputs = (*VALIDATE_JOB, "steps", 0, "with")
        self._reject_workflow_changes(
            "validate.yml",
            _validate,
            {
                "missing disable": (
                    _delete(inputs, "persist-credentials"),
                    "checkout.with: unexpected or missing keys",
                ),
                "quoted boolean": (
                    _set((*inputs, "persist-credentials"), "false"),
                    "checkout.with.persist-credentials",
                ),
                "boolean equals integer": (
                    _set((*inputs, "fetch-depth"), False),
                    "checkout.with.fetch-depth",
                ),
                "integer equals boolean": (
                    _set((*inputs, "persist-credentials"), 0),
                    "checkout.with.persist-credentials",
                ),
                "checkout token input": (
                    _set((*inputs, "token"), "${{ github.token }}"),
                    "checkout.with: unexpected or missing keys",
                ),
                "checkout SSH key": (
                    _set((*inputs, "ssh-key"), "${{ secrets.TEST_SSH_KEY }}"),
                    "checkout.with: unexpected or missing keys",
                ),
                "mutable checkout ref": (
                    _set((*VALIDATE_JOB, "steps", 0, "uses"), f"{CHECKOUT}@v7"),
                    "checkout.uses: actions/checkout requires an immutable SHA",
                ),
            },
        )

    def test_privilege_and_token_scope_fail_closed(self) -> None:
        write_step = (*PUBLISHER_JOB, "steps", 2)
        read_step = (*LIVE_JOB, "steps", 3)
        token_env: Fields = {"GH_ISSUE_TOKEN": "${{ github.token }}"}
        condition = (*PUBLISHER_JOB, "if")

        def change_condition(old: str, new: str) -> Edit:
            def edit(document: Fields) -> None:
                original = _at(document, condition)
                assert isinstance(original, str) and original.count(old) == 1
                _set(condition, original.replace(old, new, 1))(document)

            return edit

        self._reject_workflow_changes(
            "live-audit.yml",
            _publisher,
            {
                "workflow write-all": (
                    _set(("permissions",), "write-all"),
                    "live-audit.yml.permissions: expected a mapping",
                ),
                "job token": (
                    _set((*PUBLISHER_JOB, "env"), token_env),
                    "publish-issue: unexpected or missing keys",
                ),
                "wrong token": (
                    _set((*write_step, "env", "GH_ISSUE_TOKEN"), "${{ secrets.TEST_TOKEN }}"),
                    "publish-issue.steps[3].env.GH_ISSUE_TOKEN",
                ),
                "wrong output": (
                    _set(
                        (*write_step, "env", "PUBLICATION_REPORT"),
                        "${{ needs.live.outputs.audit }}",
                    ),
                    "publish-issue.steps[3].env.PUBLICATION_REPORT",
                ),
                "missing repository gate": (
                    change_condition(REPOSITORY + "\n  && ", ""),
                    "publish-issue.if",
                ),
                "missing main gate": (change_condition(MAIN + " && ", ""), "publish-issue.if"),
                "fork pull request admitted": (
                    change_condition(
                        "github.event_name == 'push'", "github.event_name == 'pull_request'"
                    ),
                    "publish-issue.if",
                ),
                "extra publisher grant": (
                    _set((*PUBLISHER_JOB, "permissions", "pull-requests"), "write"),
                    "publish-issue.permissions: unexpected or missing keys",
                ),
            },
        )
        self._reject_workflow_changes(
            "live-audit.yml",
            _live,
            {
                "live write grant": (
                    _set((*LIVE_JOB, "permissions", "contents"), "write"),
                    "live.permissions.contents",
                ),
                "live step token": (
                    _set((*read_step, "env"), token_env),
                    "live.steps[4]: unexpected or missing keys",
                ),
                "token in step label": (
                    _set((*read_step, "name"), "${{ github.token }}"),
                    "live.steps[4].name: expected a literal step label",
                ),
                "live output swapped": (
                    _set(
                        (*LIVE_JOB, "outputs", "publication"), "${{ steps.checks.outputs.audit }}"
                    ),
                    "live.outputs.publication",
                ),
                "extra event": (
                    _set(("on", "pull_request_target"), None),
                    "live-audit.yml.on: unexpected or missing keys",
                ),
            },
        )

    def test_ref_token_step_requires_repo_main_and_trusted_event(self) -> None:
        pr = (*LIVE_JOB, "steps", 3)
        context = (*LIVE_JOB, "steps", 4)
        trusted = (*LIVE_JOB, "steps", 5)
        wrong_gates = {
            "fork main admitted": f"{MAIN} && {TRUSTED_EVENTS}",
            "non-main dispatch admitted": f"{REPOSITORY} && {TRUSTED_EVENTS}",
            "arbitrary event on canonical main admitted": f"{REPOSITORY} && {MAIN}",
            "pull request on canonical main admitted": TRUSTED_MAIN.replace(
                "'push'", "'pull_request'"
            ),
            "schedule or dispatch bypasses ref and repository": TRUSTED_MAIN.replace(
                TRUSTED_EVENTS, TRUSTED_EVENTS[1:-1]
            ),
            "trusted step disabled": "${{ false }}",
        }
        self._reject_workflow_changes(
            "live-audit.yml",
            _live,
            {
                **{
                    case: (
                        _set((*trusted, "if"), f"{TRUSTED_CONTEXT_OK} && {gate}"),
                        "live.steps[6].if",
                    )
                    for case, gate in wrong_gates.items()
                },
                "trusted step unconditional": (
                    _delete(trusted, "if"),
                    "live.steps[6]: unexpected or missing keys",
                ),
                "preflight outcome ignored": (
                    _set((*trusted, "if"), TRUSTED_MAIN),
                    "live.steps[6].if",
                ),
                "preflight failure masked by conclusion": (
                    _set(
                        (*trusted, "if"),
                        f"{TRUSTED_CONTEXT_OK.replace('.outcome', '.conclusion')} && {TRUSTED_MAIN}",
                    ),
                    "live.steps[6].if",
                ),
                "case-sensitive identity check omitted": (
                    _set((*context, "run"), "true"),
                    "live.steps[5].run",
                ),
                "PR path also runs on push": (
                    _set((*pr, "if"), f"{PR_EVENT} || github.event_name == 'push'"),
                    "live.steps[4].if",
                ),
            },
        )

    def test_ref_token_is_only_in_trusted_step_environment(self) -> None:
        steps = (*LIVE_JOB, "steps")
        trusted = (*steps, 5)
        env: Fields = {"GH_REF_TOKEN": GITHUB_CREDENTIAL_EXPRESSION}
        self._reject_workflow_changes(
            "live-audit.yml",
            _live,
            {
                "workflow credential": (
                    _set(("env",), env),
                    "live-audit.yml: unexpected or missing keys",
                ),
                "job credential": (
                    _set((*LIVE_JOB, "env"), env),
                    "live: unexpected or missing keys",
                ),
                "checkout credential": (
                    _set((*steps, 0, "env"), env),
                    "live.checkout: unexpected or missing keys",
                ),
                "ISO bootstrap credential": (
                    _set((*steps, 2, "env"), env),
                    "live.steps[3]: unexpected or missing keys",
                ),
                "PR credential": (
                    _set((*steps, 3, "env"), env),
                    "live.steps[4]: unexpected or missing keys",
                ),
                "preflight credential": (
                    _set((*steps, 4, "env"), env),
                    "live.steps[5]: unexpected or missing keys",
                ),
                "missing ref token": (
                    _delete((*trusted, "env"), "GH_REF_TOKEN"),
                    "live.steps[6].env: unexpected or missing keys",
                ),
                "unexpected credential source": (
                    _set((*trusted, "env", "GH_REF_TOKEN"), "${{ secrets.TEST_TOKEN }}"),
                    "live.steps[6].env.GH_REF_TOKEN",
                ),
                "read token placed in an output": (
                    _set((*LIVE_JOB, "outputs", "audit"), GITHUB_CREDENTIAL_EXPRESSION),
                    "live.outputs.audit",
                ),
            },
        )

    def test_trusted_live_results_have_no_fallback(self) -> None:
        trusted = (*LIVE_JOB, "steps", 5)
        self._reject_workflow_changes(
            "live-audit.yml",
            _live,
            {
                "unchecked failure": (
                    _set((*trusted, "continue-on-error"), True),
                    "live.steps[6]: unexpected or missing keys",
                ),
                "tolerated preflight failure": (
                    _set((*LIVE_JOB, "steps", 4, "continue-on-error"), True),
                    "live.steps[5]: unexpected or missing keys",
                ),
                "anonymous retry in shell": (
                    _set((*trusted, "run"), f"{CI_LIVE} || env -u GH_REF_TOKEN {CI_LIVE}"),
                    "live.steps[6].run",
                ),
                "incorrect report step id": (
                    _set((*trusted, "id"), "other"),
                    "live.steps[6].id",
                ),
                "audit output falls back to PR": (
                    _set(
                        (*LIVE_JOB, "outputs", "audit"),
                        "${{ steps.checks.outputs.audit || steps.pr-checks.outputs.audit }}",
                    ),
                    "live.outputs.audit",
                ),
                "publication output falls back to success": (
                    _set(
                        (*LIVE_JOB, "outputs", "publication"),
                        "${{ steps.checks.outputs.publication || 'success' }}",
                    ),
                    "live.outputs.publication",
                ),
            },
        )

    def test_execution_contract_checks_exact_settings_and_multiline_commands(self) -> None:
        self._reject_workflow_changes(
            "validate.yml",
            _validate,
            {
                "changed PR branch": (
                    _set(("on", "pull_request", "branches"), ["*"]),
                    "validate.yml.on.pull_request.branches[1]",
                ),
            },
        )
        self._reject_workflow_changes(
            "live-audit.yml",
            _live,
            {
                "changed schedule": (
                    _set(("on", "schedule", 0, "cron"), "31 6 * * 6"),
                    "live-audit.yml.on.schedule[1].cron",
                ),
                "changed timeout": (
                    _set((*LIVE_JOB, "timeout-minutes"), 139),
                    "live.timeout-minutes",
                ),
                "changed cancellation": (
                    _set((*LIVE_JOB, "concurrency", "cancel-in-progress"), False),
                    "live.concurrency.cancel-in-progress",
                ),
                "multiline folded into shell command": (
                    _set(
                        (*LIVE_JOB, "steps", 2, "run"),
                        _fixture_step("- >\n" + indent(INSTALL_ISO, "    ")),
                    ),
                    "live.steps[3].run",
                ),
            },
        )
        self._reject_workflow_changes(
            "python-maintenance.yml",
            _maintenance,
            {
                "wrong summary shell": (
                    _set((*MAINTENANCE_JOB, "steps", 2, "shell"), "sh"),
                    "check-python.steps[3].shell",
                ),
                "changed dispatch shape": (
                    _set(("on", "workflow_dispatch"), {}),
                    "python-maintenance.yml.on.workflow_dispatch",
                ),
            },
        )
