"""Check trust-boundary wiring without a GitHub runner or YAML dependency."""

import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1] / ".github/workflows"


class WorkflowTests(unittest.TestCase):
    def test_offline_job_never_calls_live_entrypoint_and_pins_checkout(self):
        config = (ROOT / "validate.yml").read_text()
        self.assertIn("\n  validate:\n", config)
        self.assertIn("scripts/validate_geofeed.py", config)
        self.assertIn("-m unittest discover -s tests", config)
        self.assertNotIn("check_authority.py", config)
        self.assertNotIn("issues: write", config)
        self.assertTrue(all(re.search(r"@[a-f0-9]{40}(?: |$)", line)
                            for line in config.splitlines() if "uses:" in line))

    def test_only_trusted_publisher_job_has_write_permissions(self):
        config = (ROOT / "live-audit.yml").read_text()
        live, publisher = config.split("\n  publish-issue:\n", 1)
        self.assertIn("30 6 * * 6", live)
        self.assertIn("cancel-in-progress: true", live)
        self.assertIn('"$GITHUB_EVENT_NAME" != pull_request', live)
        self.assertNotIn("issues: write", live)
        self.assertNotIn("GH_ISSUE_TOKEN", live)
        self.assertNotIn("github.token", live)
        self.assertNotIn("pull_request_target", config)
        self.assertIn("github.ref == 'refs/heads/main'", publisher)
        self.assertIn("github.repository == 'daryll-swer/ip-geofeed'", publisher)
        self.assertIn("needs: live", publisher)
        self.assertIn("cancel-in-progress: false", publisher)
        self.assertIn("scripts/update_issue.py --apply", publisher)
        self.assertEqual(config.count("issues: write"), 1)
        self.assertTrue(all(re.search(r"@[a-f0-9]{40}(?: |$)", line)
                            for line in config.splitlines() if "uses:" in line))

    def test_exercise_is_dispatch_only_owner_gated_and_separate_from_production_concurrency(self):
        config = (ROOT / "issue-exercise.yml").read_text()
        triggers = config.split("\non:\n", 1)[1].split("\npermissions:", 1)[0]
        self.assertEqual(re.findall(r"^  ([a-z_]+):", triggers, re.MULTILINE), ["workflow_dispatch"])
        for guard in ("github.event_name == 'workflow_dispatch'", "github.ref == 'refs/heads/main'",
                      "github.repository == 'daryll-swer/ip-geofeed'", "github.actor == 'daryll-swer'",
                      "github.triggering_actor == 'daryll-swer'", "github.run_attempt == '1'",
                      "inputs.confirm == 'create-public-test-issue'"):
            self.assertIn(guard, config)
        self.assertIn("group: geofeed-temporary-issue-exercise", config)
        self.assertNotIn("geofeed-trusted-issue-publisher", config)
        self.assertIn("cancel-in-progress: false", config)
        self.assertIn("persist-credentials: false", config)
        self.assertEqual(config.count("issues: write"), 1)
        self.assertIn("scripts/issue_exercise.py", config)
        self.assertTrue(all(re.search(r"@[a-f0-9]{40}(?: |$)", line)
                            for line in config.splitlines() if "uses:" in line))
