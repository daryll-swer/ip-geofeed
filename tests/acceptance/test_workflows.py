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
        self.assertNotIn("ci-live", str(jobs))
        self.assertNotIn("github.token", str(jobs))
        commands = [step.get("run") for step in steps(jobs["validate"])]
        self.assertIn("./geofeed validate --check", commands)
        self.assertNotIn("./geofeed validate", commands)
        self.assertEqual(
            {p.name for p in ROOT.iterdir()},
            {"validate.yml", "live-audit.yml", "python-maintenance.yml"},
        )
        for path in ROOT.iterdir():
            for job in object_fields(read(path.name)["jobs"]).values():
                for step in steps(job):
                    if "uses" in step:
                        self.assertRegex(
                            str(step["uses"]), r"^actions/(checkout|setup-python)@[0-9a-f]{40}$"
                        )
                        if str(step["uses"]).startswith("actions/checkout@"):
                            self.assertIs(object_fields(step["with"])["persist-credentials"], False)

    def test_independent_gate_and_failure_notification(self) -> None:
        live = read("live-audit.yml")
        self.assertEqual(live["permissions"], {})
        events = object_fields(live["on"])
        self.assertEqual(set(events), {"push", "workflow_dispatch", "schedule"})
        self.assertEqual(events["push"], {"branches": ["main"]})
        jobs = object_fields(live["jobs"])
        self.assertEqual(set(jobs), {"publisher-context", "audit", "publication", "publish-issue"})
        gate = object_fields(jobs["publisher-context"])
        self.assertEqual(gate["permissions"], {})
        self.assertNotIn("needs", gate)
        # Never execute checkout-provided commands here. The gate must compare
        # case-sensitively, unlike an Actions expression.
        self.assertEqual(
            steps(gate)[0]["run"],
            'case "$GITHUB_EVENT_NAME" in push|schedule|workflow_dispatch) ;; *) exit 1 ;; esac\n'
            'test "$GITHUB_REPOSITORY" = daryll-swer/ip-geofeed &&\n'
            'test "$GITHUB_REF" = refs/heads/main\n',
        )
        for name in ("audit", "publication"):
            job = object_fields(jobs[name])
            self.assertEqual(job["needs"], "publisher-context")
            self.assertEqual(job["permissions"], {"contents": "read"})
            self.assertEqual(steps(job)[-1]["run"], f"./geofeed ci-live {name}")
            self.assertEqual(str(job).count("github.token"), int(name == "publication"))
        writer = object_fields(jobs["publish-issue"])
        self.assertEqual(
            writer["permissions"], {"contents": "read", "actions": "read", "issues": "write"}
        )
        self.assertEqual(writer["needs"], ["audit", "publication", "publisher-context"])
        self.assertIn("always() && !cancelled()", str(writer["if"]))
        self.assertIn("needs.publisher-context.result == 'success'", str(writer["if"]))
        self.assertEqual(str(writer).count("github.token"), 1)
        self.assertIs(object_fields(writer["concurrency"])["cancel-in-progress"], False)
        target = steps(writer)[-1]
        self.assertEqual(target["run"], "./geofeed reconcile-issue --apply")
        env = object_fields(target["env"])
        self.assertEqual(env["GH_ISSUE_TOKEN"], "${{ github.token }}")
        for name in ("audit", "publication"):
            self.assertEqual(
                env[name.upper() + "_REPORT"], "${{ needs." + name + ".outputs.result }}"
            )
            self.assertEqual(env[name.upper() + "_STATUS"], "${{ needs." + name + ".result }}")
