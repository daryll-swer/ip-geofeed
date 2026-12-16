"""Check statement gates and branch-arm counting without sharing monitoring IDs."""

import ast
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from collections.abc import Iterator
from contextlib import AbstractContextManager, nullcontext, redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

from ip_geofeed.runtime import ROOT, STRICT_FLAGS
from tools import statement_coverage, verification
from tools.statement_coverage import Coverage

_CHOOSE = '''\
"""Module documentation."""
def choose(
    flag,
):
    """Function documentation."""
    if flag:
        return 1
    return 0
'''
_PROBE = """\
import json
import runpy
import sys
from pathlib import Path

sys.path.insert(0, str(Path(sys.argv[1]) / 'src'))
from ip_geofeed.runtime import load_checkout_package, require_runtime

require_runtime(no_site=False)
load_checkout_package('tools')
from tools import statement_coverage

statement_coverage.SOURCE = Path(sys.argv[2])
coverage = statement_coverage.Coverage()
with coverage.watch():
    fixture = runpy.run_path(str(statement_coverage.SOURCE / 'fixture.py'))
    for function, argument in json.loads(sys.argv[3]):
        fixture[function](argument)
raise SystemExit(0 if coverage.report(enforce=False) else 1)
"""


class CoverageTests(unittest.TestCase):
    def setUp(self) -> None:
        self.source = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()

    def measure(self, source: str, calls: list[tuple[str, object]]) -> str:
        (self.source / "fixture.py").write_text(source, encoding="utf-8")
        # The canonical test runner already owns sys.monitoring.COVERAGE_ID in this process.
        result = subprocess.run(  # noqa: S603 - pinned interpreter, fixed probe and local fixture
            [
                sys.executable,
                *STRICT_FLAGS,
                "-c",
                _PROBE,
                str(ROOT),
                str(self.source),
                json.dumps(calls),
            ],
            capture_output=True,
            encoding="utf-8",
            check=False,
            timeout=10,
        )
        self.assertEqual((result.returncode, result.stderr), (0, ""))
        return result.stdout

    def test_docstrings_exclude_nodes_not_other_statements_on_their_line(self) -> None:
        with tempfile.TemporaryDirectory() as scratch:
            probe = Path(scratch) / "sample.py"
            for source, expected in (
                ('"doc"\n', set[int]()),
                ('"doc"; answer = 42\n', {1}),
                ('"doc"\nanswer = 42\n', {2}),
                ('def f(): "doc"; return 42\n', {1}),
            ):
                probe.write_text(source, encoding="ascii")
                self.assertEqual(statement_coverage._inventory(probe)[0], expected)

    def test_no_one_and_both_arms_preserve_statement_line_semantics(self) -> None:
        for flags, statements, arms in (([], 1, 0), ([True, True], 3, 1), ([True, False], 4, 2)):
            with self.subTest(flags=flags):
                output = self.measure(_CHOOSE, [("choose", flag) for flag in flags])
                self.assertIn(f"{statements}/4 total", output)
                self.assertIn(f"{arms}/2 total", output)

    def test_loop_nested_and_same_name_scopes_have_distinct_arms(self) -> None:
        output = self.measure(
            "def outer(flags):\n"
            "    def choose(flag):\n"
            "        return 1 if flag else 0\n"
            "    for flag in flags:\n"
            "        choose(flag)\n"
            "first, second = (lambda flag: 1 if flag else 0, lambda flag: 1 if flag else 0)\n",
            [("outer", [True, False]), ("first", True), ("first", True)],
        )
        # Four loop/nested arms, plus one of four arms in the two same-line lambdas.
        self.assertIn("5/8 total", output)

    def test_short_circuit_any_discloses_optimised_destinations_without_overcounting(self) -> None:
        output = self.measure(
            "def scan(items):\n    return any(item for item in items)\n",
            [("scan", [False, True])],
        )
        self.assertIn("5/8 total", output)
        self.assertIn("destination mismatches: 1 (counted by site and arm)", output)
        self.assertIn("out-of-inventory arms ignored: 0", output)

    def test_out_of_inventory_events_are_excluded_and_unimported_arms_are_counted(self) -> None:
        source = "if flag:\n    value = 1\nelse:\n    value = 2\n"
        path = self.source / "fixture.py"
        path.write_text(source, encoding="utf-8")
        (self.source / "cold.py").write_text(source, encoding="utf-8")
        nominal = compile(source, str(path), "exec")
        generated = compile(source.replace("value = 1", "value = 7"), str(path), "exec")
        external = compile(source, str(self.source / "external.py"), "exec")
        site, destination, _ = next(nominal.co_branches())
        left = sys.monitoring.events.BRANCH_LEFT
        with (
            patch.object(statement_coverage, "SOURCE", self.source),
            redirect_stdout(io.StringIO()) as output,
        ):
            coverage = Coverage()
            # A known arm need not emit its nominal destination to be credited.
            coverage._branch(left, nominal, site, destination + 2)
            coverage._branch(left, generated, site, destination)
            coverage._branch(left, external, site, destination)
            self.assertTrue(coverage.report(enforce=False))
        self.assertIn("1/4 total", output.getvalue())
        self.assertIn("destination mismatches: 1", output.getvalue())
        self.assertIn("out-of-inventory arms ignored: 1", output.getvalue())

    def test_statement_floors_include_unimported_files_and_reject_missing_inputs(self) -> None:
        path = self.source / "fixture.py"
        path.write_text(_CHOOSE, encoding="utf-8")
        (self.source / "cold.py").write_text("value = 1\n", encoding="utf-8")
        for floors, passed, message in (
            ({"fixture.py": 75}, True, ""),
            ({"fixture.py": 76}, False, "critical coverage below 76%: fixture.py"),
            ({"cold.py": 1}, False, "critical coverage below 1%: cold.py"),
            ({"missing.py": 1}, False, "Missing critical coverage inputs: missing.py"),
        ):
            with (
                self.subTest(floors=floors),
                patch.object(statement_coverage, "SOURCE", self.source),
                patch.object(statement_coverage, "CRITICAL_COVERAGE", floors),
                redirect_stdout(io.StringIO()) as output,
                redirect_stderr(io.StringIO()) as errors,
            ):
                coverage = Coverage()
                # Includes a module docstring and a signature continuation, neither a statement.
                coverage.lines[str(path)].update({1, 2, 3, 6, 7})
                self.assertIs(coverage.report(enforce=True), passed)
                self.assertIn("3/5 total", output.getvalue())
                self.assertIn("0/2 total", output.getvalue())
                self.assertEqual(errors.getvalue().strip(), message)

    def test_unreadable_noncritical_directory_cannot_shrink_coverage_inventory(self) -> None:
        (self.source / "fixture.py").write_text(_CHOOSE, encoding="utf-8")
        ordinary = self.source / "noncritical"
        ordinary.mkdir()
        (ordinary / "unimported.py").write_text(_CHOOSE, encoding="utf-8")
        cache = self.source / "__pycache__" / "blocked"
        cache.mkdir(parents=True)
        (cache / "cached.pyc").touch()
        original_scandir = os.scandir

        for blocked in (ordinary, cache):

            def scan(
                path: str | Path, blocked: Path = blocked
            ) -> AbstractContextManager[Iterator[os.DirEntry[str]]]:
                if Path(path) == blocked:
                    raise PermissionError("simulated unreadable source directory")
                return original_scandir(path)

            with (
                self.subTest(path=blocked.relative_to(self.source)),
                patch.object(statement_coverage, "SOURCE", self.source),
                patch.object(os, "scandir", side_effect=scan),
                self.assertRaisesRegex(PermissionError, "simulated unreadable source directory"),
            ):
                Coverage()

    def test_inventory_rejects_symlinks_even_when_named_pycache(self) -> None:
        fixture = self.source / "fixture.py"
        fixture.write_text(_CHOOSE, encoding="utf-8")
        cache = self.source / "__pycache__"
        cache.mkdir()
        (cache / "cached.pyc").write_bytes(b"synthetic bytecode")
        nested = cache / "nested"
        nested.mkdir()
        package = self.source / "package"
        package.mkdir()
        with patch.object(statement_coverage, "SOURCE", self.source):
            self.assertEqual(Coverage().files, [fixture])
            for alias, target in (
                (package / "__pycache__", cache),
                (package / "alias.py", fixture),
                (cache / "formerly_ignored.py", self.source / "missing.py"),
                (nested / "alias.pyc", cache / "cached.pyc"),
            ):
                with self.subTest(path=alias.relative_to(self.source)):
                    alias.symlink_to(target, target_is_directory=target == cache)
                    try:
                        with self.assertRaisesRegex(
                            ValueError, "symlink in coverage source inventory"
                        ):
                            Coverage()
                    finally:
                        alias.unlink()

    def test_cache_policy_does_not_consider_ancestors_of_source_root(self) -> None:
        source = self.source / "__pycache__" / "checkout" / "src"
        source.mkdir(parents=True)
        fixture = source / "fixture.py"
        fixture.write_text(_CHOOSE, encoding="utf-8")
        with patch.object(statement_coverage, "SOURCE", source):
            self.assertEqual(Coverage().files, [fixture])

    def test_invalid_coverage_source_fails_check_safely_and_both_later_gates_run(self) -> None:
        src = self.source / "src"
        src.mkdir()
        for name, source, line in (
            ("bad_parse.py", "value = 1\nprivate_source_marker = (\n", 2),
            ("bad_compile.py", "value = 1\nreturn 'private_source_marker'\n", 2),
            ("null_byte.py", "private_source_marker = \x00\n", None),
            ("bad\n\x1b.py", "private_source_marker = (\n", 1),
            ("long_" + "x" * 210 + ".py", "private_source_marker = (\n", 1),
        ):
            path = src / name
            path.write_text(source, encoding="ascii")
            with (
                self.subTest(name=name),
                patch.object(statement_coverage, "SOURCE", src),
                patch.object(verification, "_test_files", return_value=[]),
                patch.object(verification, "_discover"),
                patch.object(verification, "_run_suite", return_value=True),
                patch.object(verification, "load_checkout_package"),
                patch.object(verification, "OFFLINE", verification._Offline()),
                patch.object(Coverage, "watch", return_value=nullcontext()),
                patch("sys.addaudithook"),
                patch.object(
                    verification, "_quality", side_effect=ValueError("quality failed")
                ) as quality,
                patch.object(verification, "_scan_secrets", return_value=True) as scan,
                redirect_stdout(io.StringIO()),
                redirect_stderr(io.StringIO()) as errors,
            ):
                try:
                    self.assertEqual(verification.main("check", []), 1)
                finally:
                    path.unlink()
                quality.assert_called_once_with()
                scan.assert_called_once_with()
                diagnostic, quality_message = errors.getvalue().splitlines()
                location = f":{line}" if line is not None else ": line unavailable"
                if len(name) <= 200:
                    self.assertIn(f"src/{ascii(name)[1:-1]}{location}", diagnostic)
                else:
                    self.assertIn(f"src/{name[:40]}", diagnostic)
                    self.assertTrue(diagnostic.endswith(location))
                self.assertLessEqual(len(diagnostic), 240)
                self.assertNotIn("private_source_marker", diagnostic)
                self.assertNotIn(str(self.source), diagnostic)
                self.assertNotIn("Traceback", diagnostic)
                self.assertEqual(quality_message, "quality checks: quality failed")

    def test_coverage_compilation_does_not_swallow_keyboard_interrupt(self) -> None:
        (self.source / "fixture.py").write_text(_CHOOSE, encoding="ascii")
        with (
            patch.object(statement_coverage, "SOURCE", self.source),
            patch.object(ast, "parse", side_effect=KeyboardInterrupt),
            redirect_stdout(io.StringIO()),
            self.assertRaises(KeyboardInterrupt),
        ):
            Coverage().report(enforce=False)
