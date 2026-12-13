"""Check maintained documentation for local links and current CLI contracts."""

import json
import re
import tomllib
import unittest
from pathlib import Path
from urllib.parse import unquote, urlsplit

from ip_geofeed.cli import COMMANDS
from ip_geofeed.domain.common import BODY_LIMIT
from ip_geofeed.domain.reports import MAX_FINDINGS, MAX_REPORT_CHARS
from ip_geofeed.github.client import PUBLISHER_SECONDS, READ_ATTEMPTS
from ip_geofeed.networking.transport import ATTEMPT_SECONDS, ATTEMPTS, REDIRECTS

ROOT = Path(__file__).resolve().parents[2]
ROOT_DOCS = {"README.md", "AGENTS.md", "PLANS.md", "ARCHITECTURE.md"}
PIN = ".python-version"
INLINE_LINK = re.compile(r'\]\((?:<([^>\n]+)>|([^\s)>]+))(?: +"[^"\n]*")?\)')
LEGACY = re.compile(
    r"\bscripts/[\w./-]+\.py\b|"
    r"\b(?:validate_geofeed|check_authority|update_issue|runtime_pin|check_python_release)\.py\b"
)
SOURCE_FILE = re.compile(r"`((?:src|tools|tests)/[a-zA-Z0-9_./-]+\.py)`")
LAUNCH = re.compile(r"(?:^|[\s`])\./geofeed[ \t]+([a-z][a-z-]*)\b")
EXAMPLE_COMMAND = re.compile(
    r"(?m)^[ \t]*(?:\$[ \t]+)?\./geofeed[ \t]+[^\n]+|`\./geofeed[ \t]+[^`\n]+`"
)
RETIRED_REPORT_FLAG = re.compile(r"(?<![\w-])--json-report\b")


def prose(markdown: str) -> str:
    # These documents use ATX headings and inline links outside fenced examples.
    return re.sub(r"(?ms)^ {0,3}(```|~~~)[^\n]*\n.*?^ {0,3}\1[ \t]*$", "", markdown)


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


def documents() -> list[Path]:
    return sorted([*ROOT.glob("*.md"), *(ROOT / "docs").rglob("*.md")])


def read_adrs(number: int) -> list[Path]:
    return sorted((ROOT / "docs" / "adr").glob(f"{number:04d}-*.md"))


def text(path: Path) -> str:
    return path.read_text(encoding="utf-8")


def example_commands(markdown: str) -> list[str]:
    return EXAMPLE_COMMAND.findall(markdown.replace("\\\n", " "))


class DocumentationTests(unittest.TestCase):
    def test_root_docs_and_numbered_decisions_are_present(self) -> None:
        for name in sorted(ROOT_DOCS):
            with self.subTest(document=name):
                self.assertTrue((ROOT / name).is_file())
        for number in range(1, 23):
            with self.subTest(adr=number):
                self.assertEqual(len(read_adrs(number)), 1, "expected exactly one numbered ADR")
        self.assertTrue((ROOT / "docs/adr/0022-publication-scheduling.md").is_file())

    def test_relative_links_and_anchors(self) -> None:
        for doc in documents():
            for quoted, bare in INLINE_LINK.findall(prose(text(doc))):
                link = quoted or bare
                url = urlsplit(link)
                if url.scheme or url.netloc:
                    continue
                with self.subTest(document=doc.relative_to(ROOT), link=link):
                    target = (doc.parent / unquote(url.path)).resolve() if url.path else doc
                    self.assertTrue(target.is_relative_to(ROOT), "link leaves the checkout")
                    historical = doc.name.startswith("0001-") and LEGACY.search(url.path)
                    if historical and not target.exists():
                        continue
                    self.assertTrue(target.exists(), "relative link target does not exist")
                    if url.fragment and target.suffix == ".md":
                        self.assertIn(unquote(url.fragment), heading_anchors(text(target)))

    def test_current_docs_use_only_existing_source_paths_and_launcher_commands(self) -> None:
        recognised = set(COMMANDS)
        documented: set[str] = set()
        for doc in documents():
            if doc in read_adrs(1):
                continue
            content = text(doc)
            with self.subTest(document=doc.relative_to(ROOT)):
                self.assertNotRegex(content, LEGACY, "retired script in current documentation")
                for path in SOURCE_FILE.findall(content):
                    self.assertTrue((ROOT / path).is_file(), path)
                commands = set(LAUNCH.findall(content))
                self.assertLessEqual(commands, recognised, "unknown launcher subcommand")
                documented.update(commands)
        self.assertLessEqual(recognised, documented, "launcher subcommand lacks documentation")
        self.assertTrue((ROOT / "geofeed").is_file(), "missing launcher")

    def test_report_file_flag_is_absent_from_executable_examples(self) -> None:
        for doc in documents():
            for command in example_commands(text(doc)):
                with self.subTest(document=doc.relative_to(ROOT), command=command):
                    self.assertNotRegex(command, RETIRED_REPORT_FLAG)

    def test_example_scan_distinguishes_explanation_from_commands_and_line_continuations(
        self,
    ) -> None:
        examples = (
            "The retired `--json-report` option is unavailable.\n"
            "Run `./geofeed audit --json-report=out`.\n"
            "```sh\n$ ./geofeed verify-publication \\\n  --json-report out\n```\n"
        )
        self.assertEqual(
            sum(bool(RETIRED_REPORT_FLAG.search(cmd)) for cmd in example_commands(examples)), 2
        )

    def test_local_validation_and_shared_python_pin(self) -> None:
        readme = text(ROOT / "README.md")
        self.assertIn("local-validation", heading_anchors(readme))
        self.assertLessEqual({"bootstrap", "validate", "check"}, set(LAUNCH.findall(readme)))
        self.assertIn(PIN, text(ROOT / "AGENTS.md"))
        self.assertRegex(
            (ROOT / PIN).read_text(encoding="ascii"),
            r"\A3\.(?:0|[1-9][0-9]{0,2})\.(?:0|[1-9][0-9]{0,2})\n?\Z",
        )

    def test_documented_typing_gates_are_enabled(self) -> None:
        from tools.verification import TOOL_BIN, _quality_commands

        executable, *arguments = _quality_commands()["mypy strict"]
        self.assertEqual(Path(executable), TOOL_BIN / "mypy")
        self.assertCountEqual(arguments, ("--strict", "src", "tools", "tests"))
        policy: dict[str, object] = tomllib.loads(text(ROOT / "pyproject.toml"))
        for section in ("tool", "mypy"):
            value = policy[section]
            if not isinstance(value, dict):
                self.fail(f"Expected a TOML table for {section}")
            policy = value
        guide = text(ROOT / "AGENTS.md")
        self.assertIs(policy["strict"], True)
        for option in (
            "disallow_any_explicit",
            "disallow_any_unimported",
            "disallow_any_decorated",
        ):
            with self.subTest(option=option):
                self.assertIn(f"`{option}`", guide)
                self.assertIs(policy.get(option), True)

    def test_documented_network_and_publisher_budgets_match_code(self) -> None:
        from ip_geofeed.domain.reports import CURRENCY_CHECK_SECONDS, PUBLICATION_WINDOW

        transport, publisher = (self._decision(number) for number in (2, 3))
        transport = " ".join(transport.split())
        publisher = " ".join(publisher.split())
        self.assertEqual(BODY_LIMIT, 20 * 1024 * 1024)
        self.assertEqual((ATTEMPT_SECONDS, ATTEMPTS, REDIRECTS), (120, 3, 5))
        self.assertEqual(PUBLICATION_WINDOW, 2 * 60 * 60)
        self.assertEqual((PUBLISHER_SECONDS, READ_ATTEMPTS), (120, 3))
        for phrase in ("20 MiB", "120 seconds per attempt", "five redirect", "two hours"):
            self.assertIn(phrase, transport)
        self.assertIn("30 6 * * 6", transport)
        self.assertIn("120 seconds", publisher)
        self.assertRegex(publisher, r"up to (?:three|3) attempts")
        currency = " ".join(self._decision(11).split())
        self.assertEqual(CURRENCY_CHECK_SECONDS, 45)
        self.assertIn(f"{CURRENCY_CHECK_SECONDS} seconds", currency)
        self.assertRegex(currency, r"at most (?:three|3) attempts")

    def _decision(self, number: int) -> str:
        paths = read_adrs(number)
        self.assertEqual(len(paths), 1, f"missing or duplicate ADR {number:04d}")
        return text(paths[0])

    def test_documented_live_report_bounds_match_code(self) -> None:
        decision = " ".join(self._decision(9).split())
        self.assertEqual((MAX_REPORT_CHARS, MAX_FINDINGS), (32768, 100))
        self.assertIn(f"{MAX_REPORT_CHARS:,} characters", decision)
        self.assertRegex(decision, rf"\b(?:{MAX_FINDINGS} findings|findings to {MAX_FINDINGS})\b")

    def test_current_evidence_matrix_and_migration_example(self) -> None:
        from ip_geofeed.domain.observations import OBSERVATION_FIELDS, ObservationEvidence
        from ip_geofeed.domain.reports import REPORT_VERSION

        contract = text(ROOT / "docs" / "evidence-contract.md")
        self.assertEqual(REPORT_VERSION, 4)
        self.assertIn(f"**version {REPORT_VERSION}**", text(ROOT / "README.md"))
        for field in OBSERVATION_FIELDS:
            self.assertIn(f"`{field}`", contract)
        old, new = re.findall(r"```json\n([^\n]+)\n```", self._decision(12))
        with self.assertRaises(ValueError):
            ObservationEvidence.from_document(json.loads(old))
        self.assertEqual(
            ObservationEvidence.from_document(json.loads(new)).document(), json.loads(new)
        )

    def test_heading_anchors_ignore_examples_and_disambiguate_repeated_titles(self) -> None:
        markdown = "# Local Validation\n## Main branch\n```md\n# Hidden\n```\n## Main branch\n"
        self.assertEqual(
            heading_anchors(markdown), {"local-validation", "main-branch", "main-branch-1"}
        )
