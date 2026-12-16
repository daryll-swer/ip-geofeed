"""Exercise fail-closed test inventory and isolated unittest loading."""

import io
import sys
import tempfile
import unittest
from contextlib import ExitStack, nullcontext
from pathlib import Path
from types import ModuleType
from unittest.mock import Mock, patch

from tools import verification


class InventoryTests(unittest.TestCase):
    def setUp(self) -> None:
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.tests = self.root / "tests"
        self.unit = self.tests / "unit"
        self.unit.mkdir(parents=True)
        (self.tests / "__init__.py").touch()
        (self.unit / "__init__.py").touch()
        self.case = self.unit / "test_first.py"
        self.case.touch()
        (self.root / ".git").touch()  # Also support Git worktree markers.
        self.enterContext(patch.object(verification, "ROOT", self.root))
        self.enterContext(patch.object(verification, "TESTS", self.tests))
        self.tracked = self.enterContext(
            patch.object(
                verification,
                "_git_paths",
                return_value={self.case.relative_to(self.root)},
            )
        )

    def assert_rejected_before_import(self, message: str) -> None:
        with (
            patch.object(verification, "load_checkout_package") as package,
            patch.object(verification, "import_module") as module,
            self.assertRaisesRegex(ValueError, message),
        ):
            verification._run_tests(("unit",))
        package.assert_not_called()
        module.assert_not_called()

    def test_includes_new_modules_and_ignores_non_test_fixtures(self) -> None:
        later = self.unit / "test_untracked.py"
        later.touch()
        fixture = self.tests / "fixtures"
        fixture.mkdir()
        (fixture / "data.py").touch()
        dot_source = fixture / ".py"
        dot_source.touch()
        self.tracked.return_value = {
            self.case.relative_to(self.root),
            dot_source.relative_to(self.root),
        }
        self.assertEqual(verification._test_files(("unit",)), [self.case, later])
        self.tracked.assert_called_once_with("--cached", "--", "tests")

    def test_missing_or_empty_git_inventory_cannot_pass(self) -> None:
        self.tracked.return_value = set()
        self.assert_rejected_before_import("no tracked test sources")
        (self.root / ".git").unlink()
        self.assert_rejected_before_import("requires the checkout root")

    def test_missing_tracked_test_or_initialiser_in_unselected_suite_cannot_pass(self) -> None:
        for relative in (
            "tests/properties/test_missing.py",
            "tests/contracts/__init__.py",
            "tests/properties/.py",
            "tests/contracts/...py",
        ):
            with self.subTest(path=relative):
                self.tracked.return_value = {self.case.relative_to(self.root), Path(relative)}
                self.assert_rejected_before_import(f"missing tracked test source: {relative}")

    def test_unreadable_traversal_is_not_an_empty_or_partial_inventory(self) -> None:
        with (
            patch.object(Path, "walk", side_effect=PermissionError("synthetic unreadable subtree")),
            patch.object(verification, "load_checkout_package") as package,
            self.assertRaises(PermissionError),
        ):
            verification._run_tests(("unit",))
        package.assert_not_called()

    def test_nested_test_requires_package_and_valid_qualified_name(self) -> None:
        nested = self.unit / "invalid-package"
        nested.mkdir()
        (nested / "test_nested.py").touch()
        self.assert_rejected_before_import("missing or invalid test package")
        (nested / "__init__.py").touch()
        self.assert_rejected_before_import("invalid test file")

    def test_root_suite_and_nested_initialiser_symlinks_are_refused(self) -> None:
        nested = self.unit / "nested"
        nested.mkdir()
        (nested / "test_nested.py").touch()
        nested_init = nested / "__init__.py"
        nested_init.touch()
        target = self.root / "external.py"
        target.touch()
        for package in (self.tests, self.unit, nested):
            with self.subTest(package=package.name):
                init = package / "__init__.py"
                init.unlink()
                try:
                    init.symlink_to(target)
                    self.assert_rejected_before_import("invalid test package|symlink")
                finally:
                    init.unlink(missing_ok=True)
                    init.touch()

    def test_symlink_directory_and_dangling_test_module_are_refused(self) -> None:
        target = self.root / "outside"
        target.mkdir()
        link = self.unit / "linked"
        link.symlink_to(target, target_is_directory=True)
        self.assert_rejected_before_import("symlink in test inventory")
        link.unlink()
        (self.unit / "test_dangling.py").symlink_to(self.root / "missing.py")
        self.assert_rejected_before_import("symlink in test inventory")

    def test_symlink_test_root_and_canonical_suite_are_refused(self) -> None:
        for directory in (self.tests, self.unit):
            with self.subTest(directory=directory.name):
                elsewhere = directory.with_name("moved")
                directory.rename(elsewhere)
                try:
                    directory.symlink_to(elsewhere, target_is_directory=True)
                    self.assert_rejected_before_import("invalid test package")
                finally:
                    if directory.is_symlink():
                        directory.unlink()
                    elsewhere.rename(directory)


class LoadingTests(unittest.TestCase):
    def setUp(self) -> None:
        self.first = verification.TESTS / "unit" / "test_first.py"
        self.second = verification.TESTS / "unit" / "test_second.py"

        class Fixture(unittest.TestCase):
            def test_ok(self) -> None:
                pass

        self.first_module = self.module_at(self.first)
        self.first_module.__dict__["Fixture"] = Fixture
        self.second_module = self.module_at(self.second)
        self.second_module.__dict__["Alias"] = Fixture

    @staticmethod
    def module_at(path: Path) -> ModuleType:
        module = ModuleType(f"tests.unit.{path.stem}")
        module.__file__ = str(path)
        return module

    def test_import_and_syntax_errors_fail_loading(self) -> None:
        for error in (ImportError("private"), SyntaxError("private")):
            with (
                self.subTest(error=type(error).__name__),
                patch.object(verification, "import_module", side_effect=error),
                self.assertRaisesRegex(ValueError, "cannot import test module"),
            ):
                verification._discover([self.first])

    def test_wrong_origin_and_empty_modules_are_rejected(self) -> None:
        with (
            patch.object(verification, "import_module", return_value=self.second_module),
            self.assertRaisesRegex(ValueError, "unexpected module"),
        ):
            verification._discover([self.first])
        with (
            patch.object(verification, "import_module", return_value=self.module_at(self.first)),
            self.assertRaisesRegex(ValueError, "zero tests in module"),
        ):
            verification._discover([self.first])

    def test_duplicate_cases_across_modules_and_within_one_module_are_rejected(self) -> None:
        with (
            patch.object(
                verification, "import_module", side_effect=[self.first_module, self.second_module]
            ),
            self.assertRaisesRegex(ValueError, "duplicate tests"),
        ):
            verification._discover([self.first, self.second])
        self.first_module.__dict__["Alias"] = self.first_module.__dict__["Fixture"]
        with (
            patch.object(verification, "import_module", return_value=self.first_module),
            self.assertRaisesRegex(ValueError, "duplicate tests"),
        ):
            verification._discover([self.first])

    def test_replacement_hook_cannot_omit_discovered_cases(self) -> None:
        hook = Mock(return_value=unittest.TestSuite())
        self.first_module.__dict__["load_tests"] = hook
        with (
            patch.object(verification, "import_module", return_value=self.first_module),
            self.assertRaisesRegex(ValueError, "custom load_tests"),
        ):
            verification._discover([self.first])
        hook.assert_not_called()

    def test_standalone_test_cannot_hide_behind_a_discovered_unittest_case(self) -> None:
        standalone = Mock()
        for name in ("test_generated", "testGenerated"):
            self.first_module.__dict__[name] = standalone
            with (
                self.subTest(name=name),
                patch.object(verification, "import_module", return_value=self.first_module),
                self.assertRaisesRegex(ValueError, f"standalone test: .*{name}"),
            ):
                verification._discover([self.first])
            del self.first_module.__dict__[name]
        standalone.assert_not_called()

    def test_loader_errors_cannot_pass_with_an_apparently_valid_suite(self) -> None:
        loader = unittest.TestLoader()
        loader.errors.append(ValueError)
        with (
            patch.object(verification, "import_module", return_value=self.first_module),
            patch.object(unittest, "TestLoader", return_value=loader),
            self.assertRaisesRegex(ValueError, "unittest could not load"),
        ):
            verification._discover([self.first])


class ExecutionTests(unittest.TestCase):
    def run_with_diagnostics(self, *cases: unittest.TestCase) -> tuple[bool, str]:
        with patch("sys.stderr", new_callable=io.StringIO) as output:
            passed = verification._run_suite({"unit": list(cases)})
        return passed, output.getvalue()

    def test_fixture_system_exit_fails_check_and_still_runs_both_gates(self) -> None:
        for hook, code in (
            ("setUp", 0),
            ("setUpClass", 0),
            ("setUpModule", 0),
            ("setUpModule", "private-payload"),
            ("tearDown", 0),
            ("tearDownClass", 0),
            ("tearDownModule", 0),
            ("caseCleanup", 0),
            ("classCleanup", 0),
            ("moduleCleanup", 0),
        ):
            with self.subTest(hook=hook, code=code):
                self.assert_fixture_exit_fails_check(hook, code)

    def assert_fixture_exit_fails_check(self, hook: str, code: int | str) -> None:
        body = Mock()

        class Fixture(unittest.TestCase):
            def test_probe(self) -> None:
                body()

        module = ModuleType("verification_exit_fixture")
        Fixture.__module__ = module.__name__
        case = Fixture("test_probe")
        abort = Mock(side_effect=SystemExit(code))
        with (
            ExitStack() as stack,
            patch.dict(sys.modules, {module.__name__: module}),
            patch.object(verification, "_test_files", return_value=[]),
            patch.object(
                verification,
                "_discover",
                return_value={"unit": [case]},
            ),
            patch.object(verification, "load_checkout_package"),
            patch.object(verification, "Coverage", autospec=True),
            patch.object(verification, "OFFLINE", verification._Offline()),
            patch("sys.addaudithook"),
            patch.object(verification, "_quality", return_value=True) as quality,
            patch.object(verification, "_scan_secrets", return_value=True) as scan,
            patch("sys.stderr", new_callable=io.StringIO) as output,
        ):
            if hook == "caseCleanup":
                case.addCleanup(abort)
            elif hook == "classCleanup":
                Fixture.addClassCleanup(abort)
            elif hook == "moduleCleanup":
                stack.enter_context(patch("unittest.case._module_cleanups", []))
                unittest.addModuleCleanup(abort)
            else:
                target = {"setUp": case, "tearDown": case}
                owner = target.get(hook, Fixture if hook.endswith("Class") else module)
                stack.enter_context(patch.object(owner, hook, new=abort, create=True))
            self.assertEqual(verification.main("check", []), 1)
        abort.assert_called_once_with()
        self.assertEqual(body.call_count, 0 if hook.startswith("setUp") else 1)
        quality.assert_called_once_with()
        scan.assert_called_once_with()
        if hook in {"setUp", "tearDown", "caseCleanup"}:
            self.assertIn("Failed: verification_exit_fixture.", output.getvalue())
            self.assertNotIn("SystemExit: 0", output.getvalue())
        else:
            self.assertIn(
                "offline tests: cannot discover or run offline tests: unexpected SystemExit",
                output.getvalue(),
            )
        self.assertNotIn("private-payload", output.getvalue())

    def test_argparse_help_and_keyboard_interrupt_are_not_verification_failures(self) -> None:
        with (
            patch.object(verification, "_test_files", side_effect=KeyboardInterrupt) as inventory,
            patch.object(verification, "_quality") as quality,
            patch.object(verification, "_scan_secrets") as scan,
            patch("sys.stdout", new_callable=io.StringIO) as output,
        ):
            with self.assertRaises(SystemExit) as help_exit:
                verification.main("check", ["--help"])
            self.assertEqual(help_exit.exception.code, 0)
            self.assertIn("usage: geofeed check", output.getvalue())
            inventory.assert_not_called()
            with self.assertRaises(KeyboardInterrupt):
                verification.main("check", [])
        quality.assert_not_called()
        scan.assert_not_called()

    def test_skipped_fixture_cannot_omit_part_of_suite(self) -> None:
        class Unavailable(unittest.TestCase):
            @classmethod
            def setUpClass(cls) -> None:
                raise unittest.SkipTest("synthetic missing fixture")

            def test_omitted(self) -> None:
                self.fail("setup should have skipped this case")

        passed, output = self.run_with_diagnostics(
            unittest.FunctionTestCase(lambda: None), Unavailable("test_omitted")
        )
        self.assertFalse(passed)
        self.assertIn("ran 1 of 2 cases", output)

    def test_zero_executed_and_subtest_skips_are_distinguished(self) -> None:
        class Skips(unittest.TestCase):
            @unittest.skip("synthetic skipped test")
            def test_whole_case(self) -> None:
                self.fail("the whole case should be skipped")

            def test_subtest(self) -> None:
                with self.subTest():
                    self.skipTest("synthetic subtest skip")

        for name, wanted in (("test_whole_case", False), ("test_subtest", True)):
            with self.subTest(case=name):
                passed, output = self.run_with_diagnostics(Skips(name))
                self.assertIs(passed, wanted)
                self.assertEqual("no test cases executed" in output, not wanted)

    def test_selected_suite_cannot_hide_all_method_skips_behind_another_suite(self) -> None:
        events: list[str] = []

        class Shared(unittest.TestCase):
            @classmethod
            def setUpClass(cls) -> None:
                events.append("class setup")

            @classmethod
            def tearDownClass(cls) -> None:
                events.append("class teardown")

            def test_passing(self) -> None:
                events.append("integration")

            @unittest.skip("synthetic whole-method skip")
            def test_skipped(self) -> None:
                self.fail("the whole case should be skipped")

            def test_subtest_skip(self) -> None:
                events.append("unit")
                with self.subTest():
                    self.skipTest("synthetic subtest skip")

        module = ModuleType("verification_shared_fixture")
        module.__dict__["setUpModule"] = lambda: events.append("module setup")
        module.__dict__["tearDownModule"] = lambda: events.append("module teardown")
        Shared.__module__ = module.__name__
        files = [
            verification.TESTS / name / "test_synthetic.py" for name in ("integration", "unit")
        ]
        for mixed in (True, False):
            events.clear()
            unit = [Shared("test_skipped")]
            if mixed:
                unit.append(Shared("test_subtest_skip"))
            with (
                self.subTest(mixed=mixed),
                patch.dict(sys.modules, {module.__name__: module}),
                patch.object(verification, "_test_files", return_value=files),
                patch.object(
                    verification,
                    "_load_test_suite",
                    side_effect=[
                        unittest.TestSuite([Shared("test_passing")]),
                        unittest.TestSuite(unit),
                    ],
                ),
                patch.object(verification, "load_checkout_package"),
                patch.object(verification, "Coverage", autospec=True) as coverage,
                patch.object(verification, "OFFLINE", verification._Offline()),
                patch("sys.addaudithook"),
                patch("sys.stderr", new_callable=io.StringIO) as output,
            ):
                coverage.return_value.watch.return_value = nullcontext()
                coverage.return_value.report.return_value = True
                self.assertIs(verification._run_tests(("integration", "unit")), mixed)
            self.assertEqual(
                events,
                [
                    "module setup",
                    "class setup",
                    "integration",
                    *(["unit"] if mixed else []),
                    "class teardown",
                    "module teardown",
                ],
            )
            if not mixed:
                self.assertIn("no test cases executed in suite: unit", output.getvalue())
