"""Verify deployment boundaries, leaving workflow syntax to actionlint."""

import unittest
from pathlib import Path

from ruamel.yaml import YAML
from ruamel.yaml.tokens import AliasToken, AnchorToken, TagToken

from ip_geofeed.domain.common import object_fields

ROOT = Path(__file__).resolve().parents[2] / ".github" / "workflows"


def read(path: str) -> dict[str, object]:
    yaml = YAML(typ="safe", pure=True)
    text = (ROOT / path).read_text(encoding="utf-8")
    if any(isinstance(t, (AliasToken, AnchorToken, TagToken)) for t in yaml.scan(text)):
        raise ValueError("unexpected YAML indirection")
    return object_fields(yaml.load(text))


def steps(job: object) -> list[dict[str, object]]:
    items = object_fields(job)["steps"]
    if not isinstance(items, list):
        raise ValueError
    return [object_fields(item) for item in items]


class WorkflowTests(unittest.TestCase):
    def test_offline_pull_requests_and_immutable_actions(self) -> None:
        offline = read("validate.yml")
        self.assertEqual(set(object_fields(offline["on"])), {"pull_request", "push"})
        self.assertEqual(offline["permissions"], {"contents": "read"})
        jobs = object_fields(offline["jobs"])
        self.assertEqual(set(jobs), {"validate"})
        self.assertNotIn("permissions", object_fields(jobs["validate"]))
        self.assertNotIn("check-registrations", str(jobs))
        self.assertIn("github.base_ref", str(object_fields(jobs["validate"])["if"]))
        self.assertIn("repository.default_branch", str(object_fields(jobs["validate"])["if"]))
        guard = object_fields(jobs["validate"])["if"]
        self.assertEqual(
            object_fields(jobs["validate"])["name"],
            "${{ " + str(guard) + " && 'validate' || 'not-publishing' }}",
        )
        self.assertNotIn("github.token", str(jobs))
        commands = [step.get("run") for step in steps(jobs["validate"])]
        self.assertIn("./geofeed validate --check", commands)
        self.assertNotIn("./geofeed validate", commands)
        self.assertEqual(
            {p.name for p in ROOT.iterdir()},
            {"validate.yml", "live-audit.yml", "python-maintenance.yml"},
        )
        for path in ROOT.iterdir():
            workflow = read(path.name)
            self.assertEqual(workflow["permissions"], {"contents": "read"})
            self.assertNotIn("github.token", str(workflow))
            self.assertNotIn("secrets.", str(workflow))
            self.assertNotIn("daryll-swer", str(workflow))
            for job in object_fields(workflow["jobs"]).values():
                self.assertNotIn("permissions", object_fields(job))
                for step in steps(job):
                    if "uses" in step:
                        self.assertRegex(
                            str(step["uses"]), r"^actions/(checkout|setup-python)@[0-9a-f]{40}$"
                        )
                        if str(step["uses"]).startswith("actions/checkout@"):
                            self.assertIs(object_fields(step["with"])["persist-credentials"], False)

    def test_scheduled_jobs_use_only_the_publishing_branch(self) -> None:
        for path, job, cron in (
            ("live-audit.yml", "registrations", "30 6 * * 6"),
            ("python-maintenance.yml", "check-python", "0 7 * * 6"),
        ):
            workflow = read(path)
            events = object_fields(workflow["on"])
            self.assertEqual(events["schedule"], [{"cron": cron}])
            triggers = {"schedule", "workflow_dispatch"}
            if job == "registrations":
                triggers.add("push")
                self.assertEqual(events["push"], {"branches": ["**"]})
            self.assertEqual(set(events), triggers)
            jobs = object_fields(workflow["jobs"])
            gate = "publishing-branch" if job == "registrations" else job
            self.assertEqual(set(jobs), {gate, job})
            context = object_fields(jobs[gate])
            self.assertIn("github.event.repository.default_branch", str(context["if"]))
            guard = steps(context)[0]
            self.assertIn('test "$GITHUB_REF" = "refs/heads/$DEFAULT_BRANCH"', str(guard["run"]))
            self.assertEqual(
                object_fields(guard.get("env", context.get("env")))["DEFAULT_BRANCH"],
                "${{ github.event.repository.default_branch }}",
            )

    def test_exact_branch_gate_precedes_shared_cancellation(self) -> None:
        workflow = read("live-audit.yml")
        jobs = object_fields(workflow["jobs"])
        audit = object_fields(jobs["registrations"])
        self.assertNotIn("concurrency", workflow)
        self.assertEqual(audit.get("needs"), "publishing-branch")
        self.assertEqual(audit["if"], "needs.publishing-branch.outputs.exact == 'true'")
        self.assertTrue(object_fields(audit["concurrency"])["cancel-in-progress"])
        gate = object_fields(jobs["publishing-branch"])
        self.assertNotIn("concurrency", gate)
        self.assertEqual(len(steps(gate)), 1)
        step = steps(gate)[0]
        self.assertEqual(
            object_fields(gate["outputs"])["exact"], "${{ steps.branch.outputs.exact }}"
        )
        self.assertEqual(step["id"], "branch")
        self.assertIn(
            'if test "$GITHUB_REF" = "refs/heads/$DEFAULT_BRANCH"; then', str(step["run"])
        )
        self.assertIn('echo "exact=true" >> "$GITHUB_OUTPUT"', str(step["run"]))

    def test_live_check_propagates_failure_through_the_summary_pipe(self) -> None:
        workflow = read("live-audit.yml")
        job = object_fields(workflow["jobs"])["registrations"]
        step = steps(job)[-1]
        self.assertEqual(step["shell"], "bash")
        self.assertEqual(
            step["run"], './geofeed check-registrations | tee -a "$GITHUB_STEP_SUMMARY"'
        )
        self.assertNotIn("continue-on-error", str(workflow))
