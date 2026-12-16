import io
import os
import runpy
import subprocess
import sys
import tempfile
import threading
import unittest
import weakref
from contextlib import redirect_stdout, suppress
from dataclasses import replace
from itertools import permutations
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from ip_geofeed import runtime as runtime_pin
from ip_geofeed.networking.deadlines import FetchError
from ip_geofeed.networking.transport import Response
from ip_geofeed.operations import maintenance as release
from tests.support.fixtures import Timer, response
from tools import verification

PIN = (3, 15, 3)
FINAL = (*PIN, "final", 0)
FLAGS = SimpleNamespace(
    isolated=1,
    dont_write_bytecode=1,
    bytes_warning=2,
    dev_mode=True,
    warn_default_encoding=1,
    no_site=0,
)
_AUDIT_PROBE = """\
import sys
import threading
from pathlib import Path

sys.path.insert(0, str(Path(sys.argv[1]) / "src"))
from ip_geofeed.runtime import load_checkout_package, require_runtime

require_runtime(no_site=False)
load_checkout_package("tools")
from tools.verification import _Offline

guard = _Offline()
original = sys.unraisablehook, threading.excepthook
with guard.watch():
    assert sys.unraisablehook is not original[0]
    assert threading.excepthook is not original[1]
    try:
        sys.audit("socket.getaddrinfo", "private-audit-argument")
    except RuntimeError as exc:
        assert str(exc) == "offline tests must not perform network I/O"
    else:
        raise AssertionError("audit event was not blocked")
assert (sys.unraisablehook, threading.excepthook) == original
sys.audit("socket.getaddrinfo", "private-outside-guard")
assert guard.network == ["socket.getaddrinfo"]
assert guard.failed()
"""


def interpreter(implementation: str = "cpython", version: object = FINAL) -> SimpleNamespace:
    return SimpleNamespace(
        implementation=SimpleNamespace(name=implementation),
        version_info=version,
        flags=FLAGS,
        warnoptions=runtime_pin.STRICT_WARNING_OPTIONS,
    )


def row(version: str, *, latest: bool = False) -> dict[str, object]:
    return {
        "name": f"Python {version}",
        "version": 3,
        "is_published": True,
        "pre_release": False,
        "is_latest": latest,
    }


def _strict_child(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(  # noqa: S603 - pinned interpreter, fixed offline test entry point.
        [sys.executable, *runtime_pin.STRICT_FLAGS, *args],
        env={},
        capture_output=True,
        encoding="ascii",
        check=False,
        timeout=10,
    )


class RuntimePinTests(unittest.TestCase):
    def test_direct_checkout_invocation_rejects_optimisation_flags(self) -> None:
        entry = str(runtime_pin.ROOT / "src")
        self.assertEqual(_strict_child(entry, "--help").returncode, 0)
        for option in ("-O", "-OO"):
            with self.subTest(option=option):
                child = _strict_child(option, entry, "--help")
                self.assertEqual(child.returncode, 1)
                self.assertEqual(child.stdout, "")
                self.assertIn("use the strict geofeed launcher", child.stderr)

    def test_fresh_runtime_uses_checkout_pin_and_actual_interpreter_flags(self) -> None:
        # The launcher imports runtime before coverage starts. Load it afresh to
        # exercise initialisation without replacing the module other commands use.
        source = Path(runtime_pin.__file__).resolve()
        runtime = runpy.run_path(str(source))
        self.assertEqual(runtime["ROOT"], source.parents[2])
        self.assertEqual(runtime["PIN"], source.parents[2] / ".python-version")
        self.assertEqual(runtime["read_pin"](), tuple(sys.version_info[:3]))
        runtime["require_runtime"](no_site=False)

    def test_pin_requires_one_exact_version_and_does_not_echo_invalid_input(self) -> None:
        for contents in (
            b"3.15\n",
            b"3.15.03\n",
            b"3.15.3rc1\n",
            b"3.15.3\nprivate-data",
            b"3.15.3\n\n",
            b"\xff",
        ):
            with self.subTest(contents=contents), patch.object(runtime_pin, "PIN") as pin:
                pin.is_symlink.return_value = False
                pin.open.return_value = io.BytesIO(contents)
                with self.assertRaisesRegex(
                    SystemExit, r"^Python runtime incomplete:.*\.python-version\.$"
                ):
                    runtime_pin.require_runtime()

    def test_unreadable_pin_does_not_expose_path(self) -> None:
        with patch.object(runtime_pin, "PIN") as pin:
            pin.is_symlink.return_value = False
            pin.open.side_effect = PermissionError("private/path")
            with self.assertRaisesRegex(
                SystemExit, r"^Python runtime incomplete:.*\.python-version\.$"
            ):
                runtime_pin.require_runtime()

    def test_exact_final_cpython_passes(self) -> None:
        with (
            patch.object(runtime_pin, "read_pin", return_value=PIN),
            patch.object(runtime_pin, "sys", interpreter()),
        ):
            runtime_pin.require_runtime()

    def test_wrong_patch_minor_prerelease_or_implementation_fails(self) -> None:
        cases = (
            ("cpython", (3, 15, 2, "final", 0)),
            ("cpython", (3, 16, 3, "final", 0)),
            ("cpython", (*PIN, "candidate", 1)),
            ("pypy", FINAL),
        )
        for implementation, version in cases:
            with (
                self.subTest(implementation=implementation, version=version),
                patch.object(runtime_pin, "read_pin", return_value=PIN),
                patch.object(runtime_pin, "sys", interpreter(implementation, version)),
                self.assertRaisesRegex(SystemExit, r"use CPython 3\.15\.3 \(final\)\.$"),
            ):
                runtime_pin.require_runtime()

    def test_each_required_runtime_flag_is_checked(self) -> None:
        for name in (
            "isolated",
            "dont_write_bytecode",
            "bytes_warning",
            "dev_mode",
            "warn_default_encoding",
        ):
            runtime = interpreter()
            runtime.flags = SimpleNamespace(**{**vars(FLAGS), name: 0})
            with (
                self.subTest(name=name),
                patch.object(runtime_pin, "read_pin", return_value=PIN),
                patch.object(runtime_pin, "sys", runtime),
                self.assertRaisesRegex(SystemExit, "strict geofeed launcher"),
            ):
                runtime_pin.require_runtime()

    def test_warnings_and_site_modes_are_checked_separately(self) -> None:
        runtime = interpreter()
        with (
            patch.object(runtime_pin, "read_pin", return_value=PIN),
            patch.object(runtime_pin, "sys", runtime),
        ):
            runtime.warnoptions = ["error", "ignore"]
            with self.assertRaisesRegex(SystemExit, "strict geofeed launcher"):
                runtime_pin.require_runtime()
            runtime.warnoptions = runtime_pin.STRICT_WARNING_OPTIONS
            with self.assertRaisesRegex(SystemExit, "incorrect site mode"):
                runtime_pin.require_runtime(no_site=True)
            runtime.flags = SimpleNamespace(**{**vars(FLAGS), "no_site": 1})
            runtime_pin.require_runtime(no_site=True)
            with self.assertRaisesRegex(SystemExit, "incorrect site mode"):
                runtime_pin.require_runtime(no_site=False)

    def test_pin_symlink_is_not_opened(self) -> None:
        with patch.object(runtime_pin, "PIN") as pin:
            pin.is_symlink.return_value = True
            with self.assertRaisesRegex(SystemExit, r"valid \.python-version"):
                runtime_pin.require_runtime()
            pin.open.assert_not_called()


class ReleaseTests(unittest.TestCase):
    def test_cli_rejects_wrong_runtime_before_creating_transport(self) -> None:
        with (
            patch.object(runtime_pin, "read_pin", return_value=PIN),
            patch.object(runtime_pin, "sys", interpreter(version=(*PIN, "candidate", 1))),
            patch.object(release, "Transport") as transport,
        ):
            with self.assertRaisesRegex(SystemExit, r"use CPython 3\.15\.3 \(final\)\.$"):
                release.main()
            transport.assert_not_called()

    def test_latest_uses_numeric_order_not_feed_order(self) -> None:
        releases = [row("3.15.10", latest=True), row("3.9.99"), row("3.15.3"), row("3.15.9")]
        for order in permutations(releases):
            with self.subTest(order=order):
                self.assertEqual(release.latest_stable(response(order), PIN), (3, 15, 10))

    def test_inconsistent_or_incomplete_release_lists_fail(self) -> None:
        pinned = row("3.15.3", latest=True)
        invalid: tuple[object, ...] = (
            [],
            {"results": [pinned], "next": "private-url"},
            [pinned, None],
            [pinned, {**row("3.16.0"), "pre_release": True}],
            [pinned, {**row("3.16.0"), "is_published": 1}],
            [pinned, {**row("3.16.0"), "version": 3.0}],
            [pinned, {**row("3.16.0"), "is_latest": "true"}],
            [pinned, row("3.16.0\nprivate-data")],
            [pinned, pinned],
            [row("3.16.0", latest=True)],
            [row("3.15.3")],
            [pinned, row("3.16.0")],
            [pinned, row("3.16.0", latest=True)],
        )
        for data in invalid:
            with self.subTest(data=data), self.assertRaises(FetchError):
                release.latest_stable(response(data), PIN)

    def test_bad_json_duplicate_fields_and_http_error_fail(self) -> None:
        reply = response([row("3.15.3", latest=True)])
        for bad in (
            replace(reply, body=b"["),
            replace(reply, body=b"\xff"),
            replace(reply, body=reply.body.replace(b'"version": 3', b'"version": 2, "version": 3')),
            replace(reply, status=206),
        ):
            with self.subTest(bad=bad), self.assertRaises(FetchError):
                release.latest_stable(bad, PIN)

    def test_cli_results_and_fixed_bounded_request(self) -> None:
        cases = (
            ([row("3.15.3", latest=True)], 0, "latest verified stable"),
            ([row("3.15.3"), row("3.16.0", latest=True)], 0, "**Warning:** Python 3.16.0"),
            ([{"name": "private-data"}], 2, "Incomplete:"),
        )
        for data, status, message in cases:
            with (
                self.subTest(status=status, message=message),
                patch.object(release, "read_pin", return_value=PIN),
                patch.object(release, "Clock", return_value=Timer().clock),
                patch.object(release, "Transport") as transport,
                redirect_stdout(io.StringIO()) as output,
            ):
                get = transport.return_value.get
                get.return_value = response(data)
                self.assertEqual(release.main(), status)
                self.assertIn(message, output.getvalue())
                self.assertNotIn("private-data", output.getvalue())
                url, deadline = get.call_args.args
                self.assertEqual(
                    url,
                    "https://www.python.org/api/v2/downloads/release/"
                    "?is_published=true&pre_release=false&version=3",
                )
                self.assertEqual(deadline.remaining(), 60)
                self.assertEqual(get.call_args.kwargs, {"limit": 1024 * 1024, "fixed": True})

    def test_transport_failure_or_expired_budget_is_incomplete(self) -> None:
        for fail_on_fetch in (True, False):
            timer = Timer()

            def delayed_response(
                *args: object, elapsed: Timer = timer, **kwargs: object
            ) -> Response:
                elapsed.sleep(60)
                return response([row("3.15.3", latest=True)])

            with (
                self.subTest(fail_on_fetch=fail_on_fetch),
                patch.object(release, "read_pin", return_value=PIN),
                patch.object(release, "Clock", return_value=timer.clock),
                patch.object(release, "Transport") as transport,
                redirect_stdout(io.StringIO()) as output,
            ):
                transport.return_value.get.side_effect = (
                    FetchError("network-io-unavailable") if fail_on_fetch else delayed_response
                )
                self.assertEqual(release.main(), 2)
                self.assertIn("Incomplete:", output.getvalue())


class VerificationTests(unittest.TestCase):
    def test_leaked_raw_thread_cannot_outlive_network_guard(self) -> None:
        guard = verification._Offline()
        with (
            patch("sys.addaudithook"),
            patch("sys._current_frames", side_effect=[{}, {4: None}]),
            guard.watch(),
        ):
            pass
        with self.assertRaises(RuntimeError):
            guard._audit("socket.getaddrinfo", ())
        self.assertIn("live test thread", guard.unhandled)

    def test_system_exit_does_not_publish_payload(self) -> None:
        def exit_test() -> None:
            raise SystemExit("do-not-print-this")

        with patch("sys.stderr", new_callable=io.StringIO) as output:
            self.assertFalse(
                verification._run_suite({"unit": [unittest.FunctionTestCase(exit_test)]})
            )
        self.assertNotIn("do-not-print-this", output.getvalue())

    def test_actionlint_inputs_require_regular_in_tree_files(self) -> None:
        with tempfile.TemporaryDirectory() as scratch:
            root = Path(scratch).resolve() / "checkout"
            directory = root / ".github" / "workflows"
            directory.mkdir(parents=True)
            good = directory / "regular.yml"
            good.write_text("name: ok\n", encoding="ascii")
            outside = root.parent / "outside"
            outside.touch()
            bad = directory / "extra.yaml"
            with patch.object(verification, "ROOT", root):
                self.assertEqual(verification._quality_commands()["actionlint"][3:], [str(good)])
                for kind in ("link", "pipe"):
                    if kind == "link":
                        bad.symlink_to(outside)
                    else:
                        os.mkfifo(bad)
                    with self.assertRaisesRegex(ValueError, "workflow"):
                        verification._quality_commands()
                    bad.unlink()

    def test_real_offline_audit_hook_records_caught_event_and_restores_exception_hooks(
        self,
    ) -> None:
        # Audit hooks are permanent in a process. Exercise registration in an isolated child.
        result = _strict_child("-c", _AUDIT_PROBE, str(runtime_pin.ROOT))
        self.assertEqual(
            (result.returncode, result.stdout, result.stderr),
            (0, "", "offline tests: socket.getaddrinfo\n"),
        )

    def test_test_package_load_is_offline_guarded(self) -> None:
        guard = verification._Offline()
        suites = {"unit": [unittest.FunctionTestCase(lambda: None)]}

        def package_init(name: str) -> None:
            self.assertEqual(name, "tests")
            # Model an initializer catching a blocked DNS call, without using a socket.
            with suppress(RuntimeError):
                guard._audit("socket.getaddrinfo", ())

        with (
            patch.object(verification, "OFFLINE", guard),
            patch.object(verification, "Coverage", autospec=True) as coverage,
            patch.object(verification, "_test_files", return_value=[]),
            patch.object(verification, "_discover", return_value=suites),
            patch.object(verification, "load_checkout_package", side_effect=package_init),
            patch("sys.addaudithook"),
            patch("sys.stderr", new_callable=io.StringIO) as output,
        ):
            coverage.return_value.report.return_value = True
            self.assertFalse(verification._run_tests(("unit",)))
        self.assertIn("offline tests: socket.getaddrinfo", output.getvalue())

    def test_failed_package_load_restores_hooks_and_reports_blocked_network(self) -> None:
        guard = verification._Offline()
        original_hooks = sys.unraisablehook, threading.excepthook

        def failing_init(_name: str) -> None:
            with suppress(RuntimeError):
                guard._audit("socket.getaddrinfo", ())
            raise SystemExit(0)

        with (
            patch.object(verification, "OFFLINE", guard),
            patch.object(verification, "Coverage", autospec=True),
            patch.object(verification, "_test_files", return_value=[]),
            patch.object(verification, "load_checkout_package", side_effect=failing_init),
            patch("sys.addaudithook"),
            patch("sys.stderr", new_callable=io.StringIO) as output,
            self.assertRaisesRegex(ValueError, "cannot import test package"),
        ):
            verification._run_tests(("unit",))
        self.assertEqual((sys.unraisablehook, threading.excepthook), original_hooks)
        guard._audit("socket.getaddrinfo", ())  # Guard must no longer be active.
        self.assertEqual(guard.network, ["socket.getaddrinfo"])
        self.assertIn("offline tests: socket.getaddrinfo", output.getvalue())

    def test_suite_filters_reject_duplicates_and_unknown_names(self) -> None:
        self.assertEqual(verification._suite_names(()), verification.SUITES)
        self.assertEqual(verification._suite_names(("unit",)), ("unit",))
        with self.assertRaisesRegex(ValueError, "duplicate"):
            verification._suite_names(("unit", "unit"))
        with self.assertRaisesRegex(ValueError, "unknown"):
            verification._suite_names(("unknown",))

    def test_zero_and_missing_test_files_are_not_success(self) -> None:
        root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        tests = root / "tests"
        unit = tests / "unit"
        unit.mkdir(parents=True)
        (root / ".git").mkdir()
        (tests / "__init__.py").touch()
        with (
            patch.object(verification, "ROOT", root),
            patch.object(verification, "TESTS", tests),
            patch.object(verification, "_git_paths", return_value={Path("tests/__init__.py")}),
        ):
            with self.assertRaisesRegex(ValueError, "missing or invalid test package"):
                verification._test_files(("unit",))
            (unit / "__init__.py").touch()
            with self.assertRaisesRegex(ValueError, "no test files"):
                verification._test_files(("unit",))
            (tests / "test_outside_suite.py").touch()
            with self.assertRaisesRegex(ValueError, "outside canonical suites"):
                verification._test_files(("unit",))
        with self.assertRaisesRegex(ValueError, "zero discovered tests"):
            verification._discover([])

    def test_offline_guard_records_caught_worker_attempts_and_unraisables(self) -> None:
        # Invoke the captured audit callback, without trying a live socket operation.
        guard = verification._Offline()

        def unraisable() -> None:
            raise RuntimeError("synthetic finaliser failure")

        def worker() -> None:
            with suppress(RuntimeError):
                guard._audit("socket.getaddrinfo", ())

        class Probe:
            pass

        with patch("sys.addaudithook") as registration, guard.watch():
            registration.assert_called_once()
            thread = threading.Thread(target=worker)
            thread.start()
            thread.join()
            probe = Probe()
            finaliser = weakref.finalize(probe, unraisable)
            del probe
            self.assertFalse(finaliser.alive)
        self.assertEqual(guard.network, ["socket.getaddrinfo"])
        self.assertEqual(guard.unhandled, ["unraisable exception"])

    def test_scan_distinguishes_missing_inaccessible_and_dangling_candidates(self) -> None:
        root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        path = Path("test.txt")
        with (
            patch.object(verification, "ROOT", root),
            patch("sys.stderr", new_callable=io.StringIO),
        ):
            self.assertTrue(verification._scan_file(path))
            (root / path).symlink_to("missing")
            self.assertFalse(verification._scan_file(path))
            with (
                patch.object(Path, "stat", side_effect=PermissionError),
                patch.object(Path, "lstat", side_effect=PermissionError),
            ):
                self.assertFalse(verification._scan_file(Path("inaccessible.txt")))

    def test_secret_scan_does_not_echo_match(self) -> None:
        root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        candidate = Path("candidate.txt")
        token = b"ghp_" + b"X" * 36
        (root / candidate).write_bytes(b"first line\n" + token + b"\n")
        with (
            patch.object(verification, "ROOT", root),
            patch("sys.stderr", new_callable=io.StringIO) as output,
        ):
            self.assertFalse(verification._scan_file(candidate))
        self.assertIn("candidate.txt:2: possible GitHub token", output.getvalue())
        self.assertNotIn(token.decode("ascii"), output.getvalue())
