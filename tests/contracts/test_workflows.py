"""Check workflow trust and command contracts; actionlint owns YAML validation."""

import re
import unittest
from pathlib import Path

from tools.live_checks import CHECK_SECONDS, REAP_SECONDS

ROOT = Path(__file__).resolve().parents[2]
WORKFLOWS = ROOT / ".github" / "workflows"
NAMES = {
    "validate.yml": "Validate geofeed",
    "live-audit.yml": "Live geofeed checks",
    "python-maintenance.yml": "Python maintenance",
}
PIN = ".python-version"
LIVE_SCHEDULE = "30 6 * * 6"
MAINTENANCE_SCHEDULE = "0 7 * * 6"
MAIN = "github.ref == 'refs/heads/main'"
REPOSITORY = "github.repository == 'daryll-swer/ip-geofeed'"
PUBLISHER_GATE = (
    "${{ always() && !cancelled() && "
    f"{REPOSITORY} && {MAIN} "
    "&& (github.event_name == 'push' || github.event_name == 'schedule' "
    "|| github.event_name == 'workflow_dispatch') }}"
)


def config(name: str) -> str:
    return (WORKFLOWS / name).read_text(encoding="utf-8")


def job_sections(workflow: str) -> tuple[str, dict[str, str]]:
    # Match only this repository's canonical block-style job boundaries.
    preamble, separator, body = workflow.partition("\njobs:\n")
    if not separator:
        raise ValueError("expected canonical jobs block")
    headings = list(re.finditer(r"(?m)^ {2}([a-z][a-z0-9-]*): *$", body))
    sections: dict[str, str] = {}
    for index, heading in enumerate(headings):
        end = headings[index + 1].start() if index + 1 < len(headings) else len(body)
        name = heading[1]
        if name in sections:
            raise ValueError(f"duplicate job: {name}")
        sections[name] = body[heading.end() : end]
    return preamble, sections


def permission_lines(section: str, indent: int) -> list[str]:
    indentation = " " * indent
    entries = rf"(?:^{indentation}  [\w-]+: [\w-]+[ \t]*(?:\n|$))+"
    pattern = rf"(?m)^{indentation}permissions:(?: *\{{\}}[ \t]*$|[ \t]*\n({entries}))"
    blocks = re.findall(pattern, section)
    if len(blocks) != 1:
        raise ValueError("expected one explicit canonical permissions block")
    return sorted(line.strip() for line in blocks[0].splitlines())


def job_if(section: str) -> str:
    match = re.search(r"(?m)^ {4}if: *([^\n]*)(\n(?:^ {6}[^\n]*(?:\n|$))*)", section)
    if match is None:
        raise ValueError("missing job condition")
    condition = match[2] if match[1] in {">", ">-", "|", "|-"} else match[1]
    return " ".join(condition.split())


def steps(section: str) -> list[str]:
    return re.split(r"(?m)^ {6}- (?=(?:name|uses|id|run):)", section)[1:]


class WorkflowTests(unittest.TestCase):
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
        checkout_pins: set[str] = set()
        python_pins: set[str] = set()
        for file in NAMES:
            workflow = config(file)
            self.assert_pinned_actions(workflow)
            self.assertNotRegex(workflow, r"(?m)^\s*python-version:", "use the shared pin")
            self.assertNotRegex(workflow, r"\bpull_request_target\b")
            _, jobs = job_sections(workflow)
            self.assertTrue(jobs)
            for name, job in jobs.items():
                with self.subTest(workflow=file, job=name):
                    checkout_pins.add(
                        self._setup_step(job, "checkout", "persist-credentials: false")
                    )
                    python_pins.add(
                        self._setup_step(job, "setup-python", f"python-version-file: {PIN}")
                    )
        self.assertEqual(len(checkout_pins), 1)
        self.assertEqual(len(python_pins), 1)

    def _setup_step(self, job: str, action: str, setting: str) -> str:
        matching = [step for step in steps(job) if f"uses: actions/{action}@" in step]
        self.assertEqual(len(matching), 1, f"expected one {action} step per job")
        pattern = re.escape(setting)
        self.assertEqual(len(re.findall(rf"(?m)^ +{pattern}[ \t]*$", matching[0])), 1)
        pin = re.search(rf"uses: actions/{re.escape(action)}@([a-f0-9]{{40}})\b", matching[0])
        if pin is None:
            self.fail(f"unreviewed {action} reference")
        return pin[1]

    def test_validate_keeps_required_job_and_calls_only_local_checks(self) -> None:
        workflow = config("validate.yml")
        preamble, jobs = job_sections(workflow)
        self.assertEqual(set(jobs), {"validate"})
        self.assertEqual(permission_lines(preamble, 0), ["contents: read"])
        validate = jobs["validate"]
        self.assertEqual(
            re.findall(r"(?m)^ {8}run: +(.+)$", validate),
            [
                "./geofeed bootstrap",
                "./geofeed validate",
                './geofeed compare --base-revision="$BASE_SHA"',
                "./geofeed check",
            ],
        )
        self.assertIn(
            "BASE_SHA: ${{ github.event.pull_request.base.sha || github.event.before }}",
            validate,
        )
        self.assertNotRegex(validate, r"(?m)^\s+permissions:")
        self.assertNotRegex(workflow, r": +write\b|GH_ISSUE_TOKEN|github\.token|\bsecrets\.")
        self.assertNotRegex(workflow, r"\bscripts/[\w-]+\.py")

    def test_live_audit_has_no_credentials_and_hands_off_through_strict_adapter(self) -> None:
        preamble, jobs = job_sections(config("live-audit.yml"))
        self.assertEqual(set(jobs), {"live", "publish-issue"})
        self.assertEqual(permission_lines(preamble, 0), [])
        self.assertIn(f"cron: '{LIVE_SCHEDULE}'", preamble)
        live = jobs["live"]
        self.assertEqual(permission_lines(live, 4), ["contents: read"])
        self.assertEqual(job_if(live), f"github.event_name == 'pull_request' || {MAIN}")
        self.assertIn("timeout-minutes: 140", live)
        self.assertLess(sum(CHECK_SECONDS.values()) + 2 * REAP_SECONDS, 140 * 60)
        self.assertIn("cancel-in-progress: true", live)
        self.assertNotRegex(live, r"GH_ISSUE_TOKEN|github\.token|\bsecrets\.|reconcile-issue")
        for marker in (
            "--no-cache-dir --no-compile --require-hashes --only-binary=:all: --no-deps -r requirements.txt",
            "audit: ${{ steps.checks.outputs.audit }}",
            "publication: ${{ steps.checks.outputs.publication }}",
        ):
            self.assertIn(marker, live)
        checks = [step for step in steps(live) if "id: checks" in step]
        self.assertEqual(len(checks), 1)
        self.assertRegex(checks[0], r"(?m)^ +run: \./geofeed ci-live$")
        self.assertNotRegex(
            live, r"--json-report\b|\bRUNNER_TEMP\b|\bGITHUB_OUTPUT\b|\brun_check\b"
        )

    def test_only_trusted_publisher_can_write_and_only_reconcile_receives_token(self) -> None:
        workflow = config("live-audit.yml")
        _, jobs = job_sections(workflow)
        publisher = jobs["publish-issue"]
        self.assertEqual(
            permission_lines(publisher, 4), ["actions: read", "contents: read", "issues: write"]
        )
        self.assertEqual(job_if(publisher), PUBLISHER_GATE)
        self.assertIn("needs: live", publisher)
        self.assertIn("cancel-in-progress: false", publisher)
        self.assertEqual(re.findall(r"(?m)^ *([\w-]+): write[ \t]*$", workflow), ["issues"])
        self.assertEqual(workflow.count("github.token"), 1)
        self.assertEqual(workflow.count("GH_ISSUE_TOKEN"), 1)
        receiving = [step for step in steps(publisher) if "GH_ISSUE_TOKEN" in step]
        self.assertEqual(len(receiving), 1)
        for marker in (
            "GH_ISSUE_TOKEN: ${{ github.token }}",
            "AUDIT_REPORT: ${{ needs.live.outputs.audit }}",
            "PUBLICATION_REPORT: ${{ needs.live.outputs.publication }}",
            "run: ./geofeed reconcile-issue --apply",
        ):
            self.assertIn(marker, receiving[0])
        self.assertEqual(
            re.findall(r"(?m)^ {8}run: +(.+)$", publisher), ["./geofeed reconcile-issue --apply"]
        )

    def test_maintenance_is_advisory_main_only_and_uses_step_summary(self) -> None:
        workflow = config("python-maintenance.yml")
        preamble, jobs = job_sections(workflow)
        self.assertEqual(set(jobs), {"check-python"})
        self.assertEqual(permission_lines(preamble, 0), ["contents: read"])
        self.assertIn(f"cron: '{MAINTENANCE_SCHEDULE}'", preamble)
        self.assertIn("workflow_dispatch:", preamble)
        self.assertNotRegex(preamble, r"(?m)^  (?:push|pull_request[^:]*):")
        self.assertNotRegex(workflow, r": +write\b|GH_ISSUE_TOKEN|github\.token|\bsecrets\.")
        job = jobs["check-python"]
        self.assertEqual(job_if(job), f"{REPOSITORY} && {MAIN}")
        self.assertNotRegex(job, r"(?m)^\s+permissions:")
        self.assertRegex(
            job,
            r"(?m)^ +shell: bash\n +run: \|\n +\./geofeed check-runtime 2>&1 \\\n"
            r' +\| tee -a "\$GITHUB_STEP_SUMMARY"$',
        )
