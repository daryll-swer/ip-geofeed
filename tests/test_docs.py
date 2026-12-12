"""Check the repository's Markdown and workflow conventions without dependencies."""

import re
import unittest
from pathlib import Path
from urllib.parse import unquote, urlsplit

ROOT = Path(__file__).resolve().parents[1]
WORKFLOWS = ".github/workflows"
NAMES = {
    "validate.yml": "Validate geofeed",
    "live-audit.yml": "Live geofeed checks",
    "python-maintenance.yml": "Python maintenance",
}
ENTRYPOINTS = {
    "validate_geofeed.py",
    "check_authority.py",
    "update_issue.py",
    "runtime_pin.py",
    "check_python_release.py",
    "bootstrap.py",
}
PIN = ".python-version"


def prose(markdown: str) -> str:
    # The maintained docs use inline links and ATX headings outside fenced blocks.
    return re.sub(r"(?ms)^ *```[^\n]*\n.*?^ *```[ \t]*$", "", markdown)


def heading_anchors(markdown: str) -> set[str]:
    anchors: set[str] = set()
    for heading in re.findall(r"(?m)^ {0,3}#{1,6} +(.+?) *#* *$", prose(markdown)):
        base = re.sub(r"[^\w -]", "", heading.lower()).replace(" ", "-")
        anchor, suffix = base, 0
        while anchor in anchors:
            suffix += 1
            anchor = f"{base}-{suffix}"
        anchors.add(anchor)
    return anchors


class DocumentationTests(unittest.TestCase):
    def test_relative_links_and_anchors(self) -> None:
        documents = sorted([*ROOT.glob("*.md"), *(ROOT / "docs").rglob("*.md")])
        self.assertIn(ROOT / "AGENTS.md", documents)
        self.assertIn(ROOT / "PLANS.md", documents)
        for doc in documents:
            markdown = prose(doc.read_text(encoding="utf-8"))
            for link in re.findall(r"\]\(<?([^\s)>]+)>?(?: +\"[^\"]*\")?\)", markdown):
                url = urlsplit(link)
                if url.scheme or url.netloc:
                    continue
                with self.subTest(document=doc.relative_to(ROOT), link=link):
                    target = (doc.parent / unquote(url.path)).resolve() if url.path else doc
                    self.assertTrue(
                        target.is_relative_to(ROOT), "relative link leaves the repository"
                    )
                    self.assertTrue(target.exists(), "relative link target does not exist")
                    if url.fragment and target.suffix == ".md":
                        self.assertIn(
                            unquote(url.fragment),
                            heading_anchors(target.read_text(encoding="utf-8")),
                        )

    def test_agents_documents_existing_entrypoints_and_pin(self) -> None:
        agents = (ROOT / "AGENTS.md").read_text(encoding="utf-8")
        scripts = set(re.findall(r"\bscripts/([a-zA-Z0-9_]+\.py)\b", agents))
        self.assertFalse(
            ENTRYPOINTS - scripts, f"Undocumented CLI files: {sorted(ENTRYPOINTS - scripts)}"
        )
        for script in sorted(scripts):
            self.assertTrue((ROOT / "scripts" / script).is_file(), script)
        self.assertIn(PIN, agents)
        self.assertRegex(
            (ROOT / PIN).read_text(encoding="ascii"),
            r"\A3\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\n?\Z",
        )

    def test_workflow_map_and_shared_setup_pin(self) -> None:
        agents = (ROOT / "AGENTS.md").read_text(encoding="utf-8").splitlines()
        workflows = ROOT / WORKFLOWS
        self.assertEqual(
            {file.name for file in workflows.iterdir() if file.suffix in {".yml", ".yaml"}},
            set(NAMES),
        )
        action_pins: set[str] = set()
        for file, name in NAMES.items():
            with self.subTest(workflow=file):
                config = (workflows / file).read_text(encoding="utf-8")
                self.assertRegex(config, rf"(?m)^name: +{re.escape(name)} *$")
                self.assertTrue(
                    any(name in line and f"{WORKFLOWS}/{file}" in line for line in agents),
                    f"AGENTS.md must map {name!r} to {WORKFLOWS}/{file}",
                )
                self.assertNotRegex(
                    config,
                    r"(?m)^\s*python-version:",
                    "Use the shared pin, never an inline override",
                )
                steps = re.split(r"(?m)^ +-(?= (?:name|uses|id|run):)", config)[1:]
                setup_steps = [step for step in steps if "uses: actions/setup-python@" in step]
                self.assertTrue(setup_steps, "Workflow has no pinned Python setup step")
                for step in setup_steps:
                    match = re.search(r"uses: actions/setup-python@([a-f0-9]{40})(?:\s|$)", step)
                    self.assertIsNotNone(match, "setup-python must use an immutable commit")
                    if match is not None:
                        action_pins.add(match[1])
                    self.assertEqual(
                        re.findall(r"(?m)^\s*python-version-file: *(\S+)", step), [PIN]
                    )
        self.assertEqual(len(action_pins), 1, "setup-python commits differ across workflows")
