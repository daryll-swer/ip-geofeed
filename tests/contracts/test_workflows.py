"""Check workflow trust and command contracts; actionlint owns YAML validation."""

import re
import unittest
from collections.abc import Callable
from itertools import zip_longest
from pathlib import Path
from unittest.mock import patch

from tools.live_checks import CHECK_SECONDS, REAP_SECONDS

ROOT = Path(__file__).resolve().parents[2]
WORKFLOWS = ROOT / ".github" / "workflows"
NAMES = {
    "validate.yml": "Validate geofeed",
    "live-audit.yml": "Live geofeed checks",
    "python-maintenance.yml": "Python maintenance",
}
CHECKOUT = "actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1"
SETUP_PYTHON = "actions/setup-python@6d4fd22b20465ccc0f7354476588e8df7c9ca0e0 # v7.1.0"
LIVE_SCHEDULE = "30 6 * * 6"
MAINTENANCE_SCHEDULE = "0 7 * * 6"
MAIN = "github.ref == 'refs/heads/main'"
REPOSITORY = "github.repository == 'daryll-swer/ip-geofeed'"
PUBLISHER_BOUNDARY = "\n  publish-issue:\n"
SETUP_ACTIONS = {
    "checkout": "persist-credentials: false",
    "setup-python": "python-version-file: .python-version",
}


def setup_steps(checkout_name: str, *, full_history: bool = False) -> str:
    depth = "          fetch-depth: 0\n" if full_history else ""
    return f"""\
      - name: {checkout_name}
        uses: {CHECKOUT}
        with:
          persist-credentials: false
{depth}
      - name: Set up pinned Python
        uses: {SETUP_PYTHON}
        with:
          python-version-file: .python-version
"""


# Review these complete sections with the corresponding workflow. This is an
# allowlist of source text, not YAML parsing: no unmatched line is ignored.
VALIDATE_WORKFLOW = (
    f"""\
name: {NAMES["validate.yml"]}

on:
  push:
    branches: [main]
  pull_request:
    branches: [main]

permissions:
  contents: read

jobs:
  validate:
    runs-on: ubuntu-latest
    timeout-minutes: 10
    steps:
"""
    + setup_steps("Check out candidate", full_history=True)
    + """
      - name: Bootstrap pinned dependencies and tools
        run: ./geofeed bootstrap

      - name: Validate candidate and policy
        run: ./geofeed validate

      - name: Compare with the previous publication
        env:
          BASE_SHA: ${{ github.event.pull_request.base.sha || github.event.before }}
        run: ./geofeed compare --base-revision="$BASE_SHA"

      - name: Run offline checks and report coverage
        run: ./geofeed check
"""
)
LIVE_WORKFLOW_START = (
    f"""\
name: {NAMES["live-audit.yml"]}

on:
  push:
    branches: [main]
  pull_request:
    branches: [main]
  schedule:
    - cron: '{LIVE_SCHEDULE}'
  workflow_dispatch:

permissions: {{}}

jobs:
  live:
    if: github.event_name == 'pull_request' || {MAIN}
    runs-on: ubuntu-latest
    timeout-minutes: 140
"""
    """\
    concurrency:
      group: geofeed-live-${{ github.event_name == 'pull_request' && format('pr-{0}', github.event.pull_request.number) || github.ref }}
      cancel-in-progress: true
    permissions:
      contents: read
    outputs:
      audit: ${{ steps.checks.outputs.audit }}
      publication: ${{ steps.checks.outputs.publication }}
    steps:
"""
    + setup_steps("Check out run revision")
    + """
      - name: Install pinned ISO data
        run: |
          python -I -B -bb -X dev -X warn_default_encoding -W error -m venv --without-pip .tooling
          python -I -B -bb -X dev -X warn_default_encoding -W error -m pip --python .tooling/bin/python install \\
            --no-cache-dir --no-compile --require-hashes --only-binary=:all: --no-deps -r requirements.txt

      - name: Audit and verify accepted publication
        id: checks
        run: ./geofeed ci-live
"""
)
PUBLISHER_JOB = (
    PUBLISHER_BOUNDARY
    + """\
    needs: live
    if: >-
      ${{ always() && !cancelled() && github.repository == 'daryll-swer/ip-geofeed'
        && github.ref == 'refs/heads/main' && (github.event_name == 'push'
        || github.event_name == 'schedule' || github.event_name == 'workflow_dispatch') }}
    runs-on: ubuntu-latest
    timeout-minutes: 5
    concurrency:
      group: geofeed-trusted-issue-publisher
      cancel-in-progress: false
    permissions:
      contents: read
      actions: read
      issues: write
    steps:
"""
    + setup_steps("Check out trusted run revision")
    + """
      - name: Reconcile tracking issue
        env:
          AUDIT_REPORT: ${{ needs.live.outputs.audit }}
          PUBLICATION_REPORT: ${{ needs.live.outputs.publication }}
          GH_ISSUE_TOKEN: ${{ github.token }}
        run: ./geofeed reconcile-issue --apply
"""
)
MAINTENANCE_WORKFLOW = (
    f"""\
name: {NAMES["python-maintenance.yml"]}

on:
  schedule:
    - cron: '{MAINTENANCE_SCHEDULE}'
  workflow_dispatch:

permissions:
  contents: read

jobs:
  check-python:
    if: {REPOSITORY} && {MAIN}
    runs-on: ubuntu-latest
    timeout-minutes: 5
    steps:
"""
    + setup_steps("Check out trusted main revision")
    + """
      - name: Check for newer stable Python
        shell: bash
        run: |
          ./geofeed check-runtime 2>&1 \\
            | tee -a "$GITHUB_STEP_SUMMARY"
"""
)


def config(name: str) -> str:
    return (WORKFLOWS / name).read_text(encoding="utf-8")


def live_sections(workflow: str) -> tuple[str, str]:
    live, boundary, publisher = workflow.partition(PUBLISHER_BOUNDARY)
    return live, boundary + publisher


class WorkflowTests(unittest.TestCase):
    def assert_canonical(self, actual: str, expected: str, section: str) -> None:
        # Report a location without echoing unreviewed workflow contents.
        for line, (found, reviewed) in enumerate(
            zip_longest(actual.split("\n"), expected.split("\n")), 1
        ):
            if found != reviewed:
                self.fail(f"{section} differs from reviewed workflow at section line {line}")

    def assert_pinned_actions(self, workflow: str) -> None:
        # Cover both uses-only steps and uses mappings in named steps.
        self.assertNotRegex(workflow, r"(?m)^ *(?:- *)?(?:\{|['\"]uses['\"] *:)")
        actions = re.findall(r"(?m)^ *(?:- +)?uses: *([^#\n]+)", workflow)
        self.assertTrue(actions, "workflow has no Actions references")
        for action in actions:
            ref = action.strip().strip("'\"")
            self.assertRegex(ref, r"^[\w.-]+/[\w./-]+@[a-f0-9]{40}$")

    def test_action_pin_check_covers_step_and_mapping_forms(self) -> None:
        for key in ("      - uses:", "        uses:"):
            with self.subTest(key=key):
                self.assert_pinned_actions(f"{key} actions/checkout@{'a' * 40}\n")
                with self.assertRaises(AssertionError):
                    self.assert_pinned_actions(f"{key} 'actions/checkout@v7'\n")
        pinned = f"        uses: actions/checkout@{'a' * 40}\n"
        for unsupported in (
            "      - {uses: actions/checkout@v7}\n",
            "        'uses': actions/checkout@v7\n",
        ):
            with self.subTest(unsupported=unsupported), self.assertRaises(AssertionError):
                self.assert_pinned_actions(pinned + unsupported)

    def test_workflow_names_and_agent_file_map(self) -> None:
        agents = (ROOT / "AGENTS.md").read_text(encoding="utf-8").splitlines()
        self.assertEqual(
            {path.name for path in WORKFLOWS.iterdir() if path.suffix in {".yaml", ".yml"}},
            set(NAMES),
        )
        for file, name in NAMES.items():
            with self.subTest(workflow=file):
                self.assertRegex(config(file), rf"(?m)^name: {re.escape(name)}[ \t]*$")
                self.assertTrue(
                    any(name in line and f".github/workflows/{file}" in line for line in agents),
                    f"AGENTS.md must map {name!r} to {file}",
                )

    def test_checkout_and_python_setup_are_immutable_isolated_and_consistently_pinned(self) -> None:
        pins: dict[str, set[str]] = {action: set() for action in SETUP_ACTIONS}
        for file in NAMES:
            workflow = config(file)
            self.assert_pinned_actions(workflow)
            self.assertNotRegex(workflow, r"(?m)^\s*python-version:", "use the shared pin")
            self.assertNotRegex(workflow, r"\bpull_request_target\b")
            jobs = live_sections(workflow) if file == "live-audit.yml" else (workflow,)
            for index, job in enumerate(jobs, 1):
                self._check_setup(job, f"{file} job {index}", pins)
        for action, refs in pins.items():
            self.assertEqual(len(refs), 1, f"setup invariant: actions/{action} pins must agree")

    def _check_setup(self, job: str, scope: str, pins: dict[str, set[str]]) -> None:
        # Inspect the canonical step form independently of the expected text.
        steps = re.split(r"(?m)^ {6}- ", job)[1:]
        for action, setting in SETUP_ACTIONS.items():
            references = [
                (pin, step)
                for step in steps
                for pin in re.findall(
                    rf"(?m)^(?: {{8}})?uses: actions/{action}@([0-9a-f]{{40}})(?: +#[^\n]*)?$",
                    step,
                )
            ]
            label = f"setup invariant: {scope}, actions/{action}"
            self.assertEqual(len(references), 1, f"{label} must appear once with an immutable pin")
            pin, step = references[0]
            _, _, inputs = step.partition("\n        with:\n")
            key = setting.partition(":")[0]
            matches = [line for line in inputs.splitlines() if line.startswith(f"          {key}:")]
            self.assertTrue(matches == [f"          {setting}"], f"{label} must set {setting}")
            pins[action].add(pin)

    def test_validate_keeps_required_job_and_calls_only_local_checks(self) -> None:
        workflow = config("validate.yml")
        self.assert_canonical(workflow, VALIDATE_WORKFLOW, "validate.yml")
        self.assertNotRegex(workflow, r": +write\b|GH_ISSUE_TOKEN|github\.token|\bsecrets\.")
        self.assertNotRegex(workflow, r"\bscripts/[\w-]+\.py")

    def test_live_audit_has_no_credentials_and_hands_off_through_strict_adapter(self) -> None:
        live, _ = live_sections(config("live-audit.yml"))
        self.assert_canonical(live, LIVE_WORKFLOW_START, "live-audit.yml preamble and live job")
        self.assertLess(sum(CHECK_SECONDS.values()) + 2 * REAP_SECONDS, 140 * 60)
        self.assertNotRegex(live, r"GH_ISSUE_TOKEN|github\.token|\bsecrets\.|reconcile-issue")
        self.assertNotRegex(
            live, r"--json-report\b|\bRUNNER_TEMP\b|\bGITHUB_OUTPUT\b|\brun_check\b"
        )

    def test_only_trusted_publisher_can_write_and_only_reconcile_receives_token(self) -> None:
        workflow = config("live-audit.yml")
        _, publisher = live_sections(workflow)
        self.assert_canonical(publisher, PUBLISHER_JOB, "live-audit.yml publisher job")
        self.assertEqual(re.findall(r"(?m)^ *([\w-]+): write[ \t]*$", workflow), ["issues"])
        self.assertEqual(workflow.count("github.token"), 1)
        self.assertEqual(workflow.count("GH_ISSUE_TOKEN"), 1)
        self.assertNotRegex(publisher, r"\bsecrets\.")

    def test_maintenance_is_advisory_main_only_and_uses_step_summary(self) -> None:
        workflow = config("python-maintenance.yml")
        self.assert_canonical(workflow, MAINTENANCE_WORKFLOW, "python-maintenance.yml")
        self.assertNotRegex(workflow, r": +write\b|GH_ISSUE_TOKEN|github\.token|\bsecrets\.")

    def _reject_workflow_changes(
        self,
        name: str,
        check: Callable[[], None],
        changes: dict[str, tuple[str, str]],
        *,
        diagnostics: dict[str, str] | None = None,
    ) -> None:
        read_config = config
        workflow = read_config(name)
        for change, (before, after) in changes.items():
            with self.subTest(workflow=name, change=change):
                self.assertEqual(workflow.count(before), 1, "ambiguous mutation target")
                candidate = workflow.replace(before, after, 1)
                self.assertNotEqual(workflow, candidate)
                diagnostic = (
                    "differs from reviewed workflow" if diagnostics is None else diagnostics[change]
                )
                with (
                    patch(
                        f"{__name__}.config",
                        side_effect=lambda file, candidate=candidate: (
                            candidate if file == name else read_config(file)
                        ),
                    ),
                    self.assertRaisesRegex(AssertionError, re.escape(diagnostic)),
                ):
                    check()

    def test_setup_invariants_reject_drift_without_the_canonical_comparison(self) -> None:
        setup_action = "uses: actions/setup-python@"
        other_pin = "a" * 40
        offline = "        run: ./geofeed check\n"
        job = "setup invariant: validate.yml job 1,"
        self._reject_workflow_changes(
            "validate.yml",
            self.test_checkout_and_python_setup_are_immutable_isolated_and_consistently_pinned,
            {
                "persisted checkout credentials": (
                    "persist-credentials: false",
                    "persist-credentials: true",
                ),
                "different immutable action": ("actions/checkout@", "actions/other@"),
                "inconsistent immutable pin": (setup_action, f"{setup_action}{other_pin} # was "),
                "different Python pin file": (
                    "python-version-file: .python-version",
                    "python-version-file: other-version",
                ),
                "duplicate Python setup": (
                    offline,
                    offline + f"      - {setup_action}{other_pin}\n",
                ),
            },
            diagnostics={
                "persisted checkout credentials": (
                    f"{job} actions/checkout must set persist-credentials: false"
                ),
                "different immutable action": (
                    f"{job} actions/checkout must appear once with an immutable pin"
                ),
                "inconsistent immutable pin": "setup invariant: actions/setup-python pins must agree",
                "different Python pin file": (
                    f"{job} actions/setup-python must set python-version-file: .python-version"
                ),
                "duplicate Python setup": (
                    f"{job} actions/setup-python must appear once with an immutable pin"
                ),
            },
        )

    def test_validate_rejects_unreviewed_steps_and_skipped_or_tolerated_checks(self) -> None:
        offline = "        run: ./geofeed check\n"
        bootstrap_step = (
            "      - name: Bootstrap pinned dependencies and tools\n"
            "        run: ./geofeed bootstrap\n"
        )
        validate_step = (
            "      - name: Validate candidate and policy\n        run: ./geofeed validate\n"
        )
        self._reject_workflow_changes(
            "validate.yml",
            self.test_validate_keeps_required_job_and_calls_only_local_checks,
            {
                "unnamed run": (offline, offline + "      - run: echo unexpected\n"),
                "quoted run key": (offline, offline + "      - 'run': echo unexpected\n"),
                "flow step": (offline, offline + "      - {run: echo unexpected}\n"),
                "bare list marker": (offline, offline + "      -\n        run: echo unexpected\n"),
                "extra pinned action": (
                    offline,
                    offline + f"      - uses: actions/checkout@{'a' * 40}\n",
                ),
                "reordered required steps": (
                    bootstrap_step + "\n" + validate_step,
                    validate_step + "\n" + bootstrap_step,
                ),
                "unexpected workflow defaults": (
                    "\njobs:\n",
                    "\ndefaults:\n  run:\n    shell: sh\n\njobs:\n",
                ),
                "disabled step": (offline, "        if: ${{ false }}\n" + offline),
                "tolerated step failure": (offline, "        continue-on-error: true\n" + offline),
                "disabled job": ("  validate:\n", "  validate:\n    if: ${{ false }}\n"),
                "tolerated job failure": (
                    "  validate:\n",
                    "  validate:\n    continue-on-error: true\n",
                ),
            },
        )

    def test_live_audit_rejects_unreviewed_commands_and_skipped_or_tolerated_checks(self) -> None:
        install = "--only-binary=:all: --no-deps -r requirements.txt\n"
        checks = "        id: checks\n        run: ./geofeed ci-live\n"
        self._reject_workflow_changes(
            "live-audit.yml",
            self.test_live_audit_has_no_credentials_and_hands_off_through_strict_adapter,
            {
                "extra multiline command": (install, install + "          echo unexpected\n"),
                "extra unnamed command": (checks, checks + "      - run: echo unexpected\n"),
                "command before ISO installation": (
                    "      - name: Install pinned ISO data\n",
                    "      - run: echo unexpected\n\n      - name: Install pinned ISO data\n",
                ),
                "disabled step": (checks, "        if: ${{ false }}\n" + checks),
                "tolerated job failure": ("  live:\n", "  live:\n    continue-on-error: true\n"),
            },
        )

    def test_publisher_rejects_unreviewed_commands_and_tolerated_failures(self) -> None:
        reconcile = "        run: ./geofeed reconcile-issue --apply\n"
        self._reject_workflow_changes(
            "live-audit.yml",
            self.test_only_trusted_publisher_can_write_and_only_reconcile_receives_token,
            {
                "unnamed run": (reconcile, reconcile + "      - run: echo unexpected\n"),
                "tolerated step failure": (
                    reconcile,
                    "        continue-on-error: true\n" + reconcile,
                ),
                "tolerated job failure": (
                    "  publish-issue:\n",
                    "  publish-issue:\n    continue-on-error: true\n",
                ),
            },
        )

    def test_maintenance_rejects_extra_commands_and_tolerated_failures(self) -> None:
        summary = '            | tee -a "$GITHUB_STEP_SUMMARY"\n'
        self._reject_workflow_changes(
            "python-maintenance.yml",
            self.test_maintenance_is_advisory_main_only_and_uses_step_summary,
            {
                "extra multiline command": (summary, summary + "          echo unexpected\n"),
                "tolerated job failure": (
                    "  check-python:\n",
                    "  check-python:\n    continue-on-error: true\n",
                ),
            },
        )
