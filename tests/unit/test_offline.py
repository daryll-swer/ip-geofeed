import io
import os
import subprocess
import sys
import tempfile
import textwrap
import unittest
from contextlib import redirect_stderr
from pathlib import Path
from unittest.mock import patch

from ip_geofeed.runtime import ROOT, STRICT_FLAGS
from tools import verification

_FIXTURE_WORKER = """\
import sys
from pathlib import Path
sys.path.insert(0, sys.argv[1])
from ip_geofeed import runtime
runtime.load_checkout_package("tools")
from tools import verification
runtime.ROOT = verification.ROOT = Path(sys.argv[2])
raise SystemExit(verification._test_worker(sys.argv[3:]))
"""
_PASSING_TEST = """\
import unittest

class Passing(unittest.TestCase):
    def test_passes(self):
        self.assertTrue(True)
"""


class OfflineDiscoveryTests(unittest.TestCase):
    def setUp(self) -> None:
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.write("tests/__init__.py", "")

    def write(self, relative: str, source: str) -> None:
        file = self.root / relative
        file.parent.mkdir(parents=True, exist_ok=True)
        file.write_text(textwrap.dedent(source), encoding="ascii")

    def run_worker(self, suite: str = "unit") -> subprocess.CompletedProcess[str]:
        return subprocess.run(  # noqa: S603 - strict local interpreter and synthetic test tree.
            [
                sys.executable,
                *STRICT_FLAGS,
                "-c",
                _FIXTURE_WORKER,
                str(ROOT / "src"),
                str(self.root),
                suite,
            ],
            env={},
            stdin=subprocess.DEVNULL,
            capture_output=True,
            encoding="ascii",
            timeout=5,
            check=False,
        )

    def test_discovers_nested_acceptance_tests_without_loading_unit_tests(self) -> None:
        self.write("tests/unit/__init__.py", 'raise SystemExit("wrong suite")')
        self.write("tests/acceptance/__init__.py", "")
        self.write("tests/acceptance/nested/__init__.py", "")
        self.write("tests/acceptance/nested/test_example.py", _PASSING_TEST)

        run = self.run_worker("acceptance")
        self.assertEqual(run.returncode, 0)
        self.assertIn("(acceptance): ran 1 of 1", run.stdout)
        self.assertEqual(run.stderr, "")

    def test_missing_and_empty_suites_fail(self) -> None:
        missing = self.run_worker()
        self.assertEqual(missing.returncode, 1)
        self.assertIn("could not discover suite: unit", missing.stderr)

        self.write("tests/unit/__init__.py", "")
        empty = self.run_worker()
        self.assertEqual(empty.returncode, 1)
        self.assertIn("no cases discovered in unit", empty.stderr)

    def test_import_and_test_exits_do_not_report_their_payload(self) -> None:
        for name, source in (
            ("__init__.py", "raise SystemExit(0)"),
            ("__init__.py", 'raise SystemExit("private-detail")'),
            ("test_example.py", 'raise ValueError("private-detail")'),
            (
                "test_example.py",
                _PASSING_TEST.replace(
                    "self.assertTrue(True)", 'raise SystemExit("private-detail")'
                ),
            ),
        ):
            with self.subTest(name=name, source=source):
                self.write("tests/unit/__init__.py", "")
                self.write(f"tests/unit/{name}", source)
                run = self.run_worker()
                self.assertEqual(run.returncode, 1)
                self.assertNotIn("private-detail", run.stdout + run.stderr)

    def test_audit_guard_blocks_caught_events_during_import_and_shutdown(self) -> None:
        probe = """
            import sys
            def audit():
                try:
                    sys.audit("socket.getaddrinfo", "private-detail")
                except RuntimeError:
                    return
                raise AssertionError("audit event escaped")
        """
        self.write("tests/unit/__init__.py", "")
        self.write("tests/unit/test_example.py", _PASSING_TEST)
        for call in ("audit()", "import atexit; atexit.register(audit)"):
            with self.subTest(call=call):
                self.write("tests/__init__.py", textwrap.dedent(probe) + call + "\n")
                run = self.run_worker()
                self.assertEqual(run.returncode, 1)
                self.assertIn("(unit): ran 1 of 1", run.stdout)
                self.assertEqual(run.stderr, "offline tests: socket.getaddrinfo\n")

    def test_subtest_failure_reports_only_the_method_identifier(self) -> None:
        self.write("tests/unit/__init__.py", "")
        self.write(
            "tests/unit/test_example.py",
            """
            import unittest

            class Failing(unittest.TestCase):
                def test_fails(self):
                    with self.subTest(label="private-subtest"):
                        self.fail("private-error")
            """,
        )
        run = self.run_worker()
        self.assertEqual(run.returncode, 1)
        self.assertEqual(
            run.stderr, "offline tests: failed tests.unit.test_example.Failing.test_fails\n"
        )
        self.assertNotIn("private-", run.stdout)

    def test_raw_thread_leak_fails_without_waiting_for_the_worker(self) -> None:
        self.write("tests/unit/__init__.py", "")
        self.write(
            "tests/unit/test_example.py",
            """
            import _thread
            import threading
            import unittest

            class Leak(unittest.TestCase):
                def test_leak(self):
                    started = threading.Event()
                    stop = threading.Event()
                    def worker():
                        started.set()
                        stop.wait(10)
                    ident = _thread.start_new_thread(worker, ())
                    self.assertTrue(started.wait(2))
                    self.assertNotIn(ident, {thread.ident for thread in threading.enumerate()})
            """,
        )
        run = self.run_worker()
        self.assertEqual(run.returncode, 1)
        self.assertEqual(run.stderr, "offline tests: live test thread\n")

    def test_background_failures_are_sanitised(self) -> None:
        self.write("tests/unit/__init__.py", "")
        self.write(
            "tests/unit/test_example.py",
            """
            import atexit
            import threading
            import unittest

            def fail():
                raise RuntimeError("private-detail")

            class Background(unittest.TestCase):
                def test_failures(self):
                    thread = threading.Thread(target=fail)
                    thread.start()
                    thread.join()
                    atexit.register(fail)
            """,
        )
        run = self.run_worker()
        self.assertEqual(run.returncode, 1)
        self.assertIn("offline tests: unhandled thread exception\n", run.stderr)
        self.assertIn("offline tests: unraisable exception\n", run.stderr)
        self.assertNotIn("private-detail", run.stdout + run.stderr)


class OfflineLaunchTests(unittest.TestCase):
    def test_suite_filters_reject_duplicates_and_unknown_names(self) -> None:
        self.assertEqual(verification._suite_names(()), ("unit", "properties", "acceptance"))
        self.assertEqual(verification._suite_names(("unit",)), ("unit",))
        with self.assertRaisesRegex(ValueError, "duplicate"):
            verification._suite_names(("unit", "unit"))
        with self.assertRaisesRegex(ValueError, "unknown"):
            verification._suite_names(("integration",))

    def test_check_still_runs_quality_and_secret_scan_after_test_failure(self) -> None:
        with (
            patch.object(verification, "_run_tests", return_value=False) as tests,
            patch.object(verification, "_quality", return_value=True) as quality,
            patch.object(verification, "_scan_secrets", return_value=True) as scan,
        ):
            self.assertEqual(verification.main("check", ()), 1)
        tests.assert_called_once_with(("unit", "properties", "acceptance"))
        quality.assert_called_once_with()
        scan.assert_called_once_with()

    def test_parent_uses_strict_flags_and_an_allowlisted_environment(self) -> None:
        with (
            patch.dict(os.environ, {"GH_TOKEN": "private-detail", "HTTPS_PROXY": "private-detail"}),
            patch("tools.verification.subprocess.run") as run,
        ):
            run.return_value.returncode = 0
            self.assertTrue(verification._run_tests(("properties",)))
        command = run.call_args.args[0]
        self.assertEqual(command[: 1 + len(STRICT_FLAGS)], [sys.executable, *STRICT_FLAGS])
        self.assertEqual(command[-1], "properties")
        self.assertEqual(
            run.call_args.kwargs["env"],
            {"PATH": os.defpath, "HYPOTHESIS_STORAGE_DIRECTORY": str(ROOT / ".tooling/hypothesis")},
        )
        self.assertEqual(run.call_args.kwargs["timeout"], 300)

    def test_parent_times_out_a_stalled_child(self) -> None:
        with (
            patch.object(verification, "TEST_TIMEOUT", 0.25),
            patch.object(verification, "_TEST_WORKER", "import time; time.sleep(10)"),
            redirect_stderr(io.StringIO()) as output,
        ):
            self.assertFalse(verification._run_tests(("unit",)))
        self.assertEqual(output.getvalue(), "offline tests: worker timed out\n")
