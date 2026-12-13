"""Check trust-boundary wiring without a GitHub runner or YAML dependency."""

import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1] / ".github/workflows"


class WorkflowTests(unittest.TestCase):
    def assert_pinned_actions(self, config: str) -> None:
        for action in re.findall(r"(?m)^ *(?:- +)?uses: *(\S+)", config):
            self.assertRegex(action, r"@[a-f0-9]{40}$")

    def test_action_pin_check_covers_step_and_mapping_forms(self) -> None:
        for key in ("      - uses:", "        uses:"):
            with self.subTest(key=key):
                self.assert_pinned_actions(f"{key} actions/checkout@{'a' * 40}\n")
                with self.assertRaises(AssertionError):
                    self.assert_pinned_actions(f"{key} actions/checkout@v7\n")

    def test_validate_is_offline_and_runs_pinned_quality_checks(self) -> None:
        config = (ROOT / "validate.yml").read_text(encoding="utf-8")
        for command in (
            "\n  validate:\n",
            "contents: read",
            "python -I -B scripts/bootstrap.py",
            "BASE_SHA: ${{ github.event.pull_request.base.sha || github.event.before }}",
            '.tooling/bin/python -B scripts/validate_geofeed.py geofeed.csv --base-revision="$BASE_SHA"',
            ".tooling/bin/python -B -bb -X dev -X warn_default_encoding -W error "
            "-m unittest discover -s tests",
            ".tooling/bin/ruff check scripts tests",
            ".tooling/bin/ruff format --check scripts tests",
            ".tooling/bin/mypy scripts",
            ".tooling/bin/actionlint -shellcheck= -pyflakes= .github/workflows/*.yml",
        ):
            self.assertIn(command, config)
        self.assertNotIn("check_authority.py", config)
        self.assertNotIn("git cat-file", config)
        self.assertNotIn("geofeed-base.csv", config)
        self.assertNotIn(": write", config)
        self.assertNotIn("github.token", config)
        self.assert_pinned_actions(config)

    def test_only_trusted_publisher_job_has_write_permissions(self) -> None:
        config = (ROOT / "live-audit.yml").read_text(encoding="utf-8")
        live, publisher = config.split("\n  publish-issue:\n", 1)
        self.assertIn("30 6 * * 6", live)
        self.assertIn("cancel-in-progress: true", live)
        self.assertIn('"$GITHUB_EVENT_NAME" != pull_request', live)
        self.assertIn(".venv/bin/python -B scripts/check_authority.py", live)
        self.assertIn("--no-deps -r requirements.txt", live)
        self.assertNotIn("issues: write", live)
        self.assertNotIn("GH_ISSUE_TOKEN", live)
        self.assertNotIn("github.token", live)
        self.assertNotIn("pull_request_target", config)
        self.assertIn("github.ref == 'refs/heads/main'", publisher)
        self.assertIn("github.repository == 'daryll-swer/ip-geofeed'", publisher)
        self.assertIn("needs: live", publisher)
        self.assertIn("cancel-in-progress: false", publisher)
        self.assertIn("GH_ISSUE_TOKEN: ${{ github.token }}", publisher)
        self.assertIn("python -B scripts/update_issue.py --apply", publisher)
        self.assertNotIn("pip install", publisher)
        self.assertEqual(config.count("issues: write"), 1)
        for job in (live, publisher):
            self.assertIn("python-version-file: .python-version", job)
            self.assertIn("python -B scripts/runtime_pin.py", job)
        self.assert_pinned_actions(config)

    def test_maintenance_is_advisory_and_main_only(self) -> None:
        config = (ROOT / "python-maintenance.yml").read_text(encoding="utf-8")
        self.assertIn("schedule:", config)
        self.assertIn("workflow_dispatch:", config)
        self.assertNotRegex(config, r"(?m)^  (?:push|pull_request[^:]*):")
        self.assertIn("github.ref == 'refs/heads/main'", config)
        self.assertIn("github.repository == 'daryll-swer/ip-geofeed'", config)
        self.assertNotIn(": write", config)
        self.assertIn("persist-credentials: false", config)
        self.assertIn("python -B scripts/check_python_release.py", config)
        self.assertIn('tee -a "$GITHUB_STEP_SUMMARY"', config)
        self.assert_pinned_actions(config)
