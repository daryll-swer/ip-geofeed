"""Check workflow trust and execution; actionlint still checks Actions syntax."""

import re
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from tests.contracts._workflow_yaml import parse_workflow
from tests.support.workflows import (
    CHECKOUT,
    LIVE_TIMEOUT,
    NAMES,
    REVIEWED_PINS,
    ROOT,
    SETUP_PYTHON,
    WorkflowFixture,
    _consistent_pins,
    _expect,
    _fixture_step,
    _live,
    _maintenance,
    _mapping,
    _pin,
    _publisher,
    _validate,
    _workflow_names,
    config,
)
from tools.live_checks import CHECK_SECONDS, REAP_SECONDS


class WorkflowTests(WorkflowFixture):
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
                with patch("tests.support.workflows.WORKFLOWS", workflows):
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
