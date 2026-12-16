"""Run canonical offline regression suites and the repository quality gates."""

import argparse
import atexit
import os
import re
import shutil
import subprocess
import sys
import threading
import unittest
from collections.abc import Callable, Sequence
from pathlib import Path

from ip_geofeed.runtime import ROOT, STRICT_FLAGS, load_checkout_package, require_runtime

SUITES = ("unit", "properties", "acceptance")
TOOL_BIN = ROOT / ".tooling" / "bin"
TEST_TIMEOUT = 300
_TEST_WORKER = """\
import sys
try:
    sys.path.insert(0, sys.argv[1])
    from ip_geofeed.runtime import load_checkout_package
    load_checkout_package("tools")
    from tools.verification import _test_worker
    status = _test_worker(sys.argv[2:])
except (Exception, KeyboardInterrupt, SystemExit):
    print("offline tests: could not start worker", file=sys.stderr)
    status = 1
raise SystemExit(status)
"""
NETWORK_EVENTS = frozenset(
    {
        "socket.bind",
        "socket.connect",
        "socket.getaddrinfo",
        "socket.gethostbyaddr",
        "socket.gethostbyname",
        "socket.getnameinfo",
        "socket.sendmsg",
        "socket.sendto",
    }
)
SECRET_RULES = {
    "private key": re.compile(rb"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
    "GitHub token": re.compile(rb"\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{40,})\b"),
    "AWS access key": re.compile(rb"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b"),
    "Slack token": re.compile(rb"\bxox[baprs]-[A-Za-z0-9-]{20,}\b"),
}
FILE_SCAN_LIMIT = 8 * 1024 * 1024


def _git_paths(*args: str) -> set[Path]:
    git = shutil.which("git")
    if git is None:
        raise ValueError("Git is required to enumerate checkout files")
    result = subprocess.run(  # noqa: S603 - local Git inventory, fixed arguments, no shell.
        [git, "ls-files", "-z", *args], cwd=ROOT, check=True, capture_output=True, timeout=30
    )
    return {Path(os.fsdecode(name)) for name in result.stdout.split(b"\0") if name}


def _suite_names(values: Sequence[str]) -> tuple[str, ...]:
    selected = tuple(values) or SUITES
    if len(set(selected)) != len(selected):
        raise ValueError("duplicate test suite")
    if unknown := set(selected) - set(SUITES):
        raise ValueError(f"unknown test suite: {', '.join(sorted(unknown))}")
    return selected


class _Offline:
    """Keep the child's Python network guard active through process shutdown."""

    def __init__(self) -> None:
        self.findings: set[str] = set()
        # Raw _thread workers are not necessarily listed by threading.enumerate().
        self.initial_threads = set(sys._current_frames())

    def _audit(self, event: str, _args: tuple[object, ...]) -> None:
        if event in NETWORK_EVENTS:
            self.findings.add(event)
            raise RuntimeError("offline tests must not perform network I/O")

    def install(self) -> None:
        """Install once, before importing any test packages."""
        sys.addaudithook(self._audit)
        sys.unraisablehook = self._unraisable
        threading.excepthook = self._thread_failure
        # LIFO ordering lets test-registered shutdown callbacks run under the guard.
        atexit.register(self.fail_on_findings)

    def _unraisable(self, _args: object) -> None:
        self.findings.add("unraisable exception")

    def _thread_failure(self, _args: object) -> None:
        self.findings.add("unhandled thread exception")

    def check_threads(self) -> None:
        """Fail promptly on leaks instead of waiting for non-daemon threads."""
        if set(sys._current_frames()) - self.initial_threads:
            self.findings.add("live test thread")
            self.fail_on_findings()

    def fail_on_findings(self) -> None:
        """Report fixed labels, including failures during shutdown callbacks."""
        if self.findings:
            for finding in sorted(self.findings):
                print(f"offline tests: {finding}", file=sys.stderr, flush=True)
            # Returning from an atexit callback cannot change the exit status.
            os._exit(1)


def _run_suite(name: str) -> bool:
    try:
        suite = unittest.TestLoader().discover(str(ROOT / "tests" / name), top_level_dir=str(ROOT))
    except ImportError, OSError:
        print(f"offline tests: could not discover suite: {name}", file=sys.stderr)
        return False
    expected = suite.countTestCases()
    if not expected:
        print(f"offline tests: no cases discovered in {name}", file=sys.stderr)
        return False
    # The standard result tracks failures; never render their payloads or subtest parameters.
    result = unittest.TestResult()
    suite.run(result)
    print(
        f"Offline tests ({name}): ran {result.testsRun} of {expected}, "
        f"{len(result.failures)} failures, {len(result.errors)} errors, "
        f"{len(result.unexpectedSuccesses)} unexpected successes, {len(result.skipped)} skips",
        flush=True,
    )
    for case, _ in result.failures + result.errors:
        # unittest appends subtest values to the method ID; report only the identifier.
        identifier = case.id().partition(" (")[0]
        if all(part.isidentifier() for part in identifier.split(".")):
            print(f"offline tests: failed {identifier}", file=sys.stderr)
    return result.wasSuccessful() and result.testsRun == expected


def _test_worker(selected: Sequence[str]) -> int:
    guard = _Offline()
    guard.install()
    try:
        require_runtime(no_site=False)
        load_checkout_package("tests")
        results = [_run_suite(name) for name in _suite_names(selected)]
    except SystemExit:
        print("offline tests: unexpected SystemExit", file=sys.stderr)
        return 1
    except Exception, KeyboardInterrupt:
        print("offline tests: could not discover or run suites", file=sys.stderr)
        return 1
    finally:
        guard.check_threads()
    return 0 if all(results) else 1


def _run_tests(selected: Sequence[str]) -> bool:
    # Do not pass the caller's GitHub credentials, proxy settings or Python environment.
    env = {
        "PATH": os.defpath,
        "HYPOTHESIS_STORAGE_DIRECTORY": str(ROOT / ".tooling" / "hypothesis"),
    }
    try:
        result = subprocess.run(  # noqa: S603 - pinned interpreter, fixed code and no shell.
            [sys.executable, *STRICT_FLAGS, "-c", _TEST_WORKER, str(ROOT / "src"), *selected],
            cwd=ROOT,
            env=env,
            stdin=subprocess.DEVNULL,
            timeout=TEST_TIMEOUT,
            check=False,
        )
    except subprocess.TimeoutExpired:
        print("offline tests: worker timed out", file=sys.stderr)
        return False
    except OSError:
        print("offline tests: could not start worker", file=sys.stderr)
        return False
    return result.returncode == 0


def _scan_file(relative: Path) -> bool:
    path = ROOT / relative
    # Path.exists() also suppresses inspection errors. Only confirmed
    # absence is a deletion; an unreadable candidate must fail the scan.
    try:
        path.lstat()
    except FileNotFoundError:
        return True
    except OSError:
        print(f"secret scan: cannot inspect candidate: {relative}", file=sys.stderr)
        return False
    if not path.is_file() or path.resolve() != path:
        print(f"secret scan: not a regular checkout file: {relative}", file=sys.stderr)
        return False
    with path.open("rb") as source:
        data = source.read(FILE_SCAN_LIMIT + 1)
    if len(data) > FILE_SCAN_LIMIT:
        print(f"secret scan: size limit exceeded: {relative}", file=sys.stderr)
        return False
    findings = [
        (label, data.count(b"\n", 0, match.start()) + 1)
        for label, pattern in SECRET_RULES.items()
        if (match := pattern.search(data)) is not None
    ]
    for label, line in findings:
        print(f"secret scan: {relative}:{line}: possible {label}", file=sys.stderr)
    return not findings


def _scan_secrets() -> bool:
    if not (ROOT / ".git").exists():
        raise ValueError("secret scan requires the checkout root")
    paths = _git_paths("--cached", "--others", "--exclude-standard")
    if not paths:
        raise ValueError("secret scan found no checkout files")
    results = [_scan_file(path) for path in sorted(paths)]
    print(f"Secret scan: {len(paths)} candidate paths")
    return all(results)


def _quality_commands() -> dict[str, list[str]]:
    targets = ["src", "tools", "tests"]
    directory = ROOT / ".github" / "workflows"
    if directory.resolve() != directory:
        raise ValueError("workflow directory must be inside the checkout")
    paths = sorted(path for ext in ("*.yml", "*.yaml") for path in directory.glob(ext))
    if any(path.is_symlink() or not path.is_file() for path in paths):
        raise ValueError("workflow inputs must be regular files")
    workflows = [str(path) for path in paths]
    if not workflows:
        raise ValueError("no workflow files for actionlint")
    return {
        "Ruff lint": [str(TOOL_BIN / "ruff"), "check", *targets],
        "Ruff format": [str(TOOL_BIN / "ruff"), "format", "--check", *targets],
        # mypy 2.4.1 omits encoding in its own typeshed version-file reader.
        "mypy strict": [str(TOOL_BIN / "mypy"), "--strict", *targets],
        "actionlint": [str(TOOL_BIN / "actionlint"), "-shellcheck=", "-pyflakes=", *workflows],
    }


def _quality() -> bool:
    passed = True
    for name, command in _quality_commands().items():
        print(f"== {name} ==", flush=True)
        try:
            result = subprocess.run(  # noqa: S603 - fixed pinned tools and checkout paths.
                command, cwd=ROOT, check=False, timeout=180
            )
            if result.returncode:
                passed = False
        except OSError, subprocess.SubprocessError:
            print(f"{name}: could not complete", file=sys.stderr)
            passed = False
    return passed


def _attempt(name: str, operation: Callable[[], bool]) -> bool:
    try:
        return operation()
    except (ImportError, OSError, ValueError, subprocess.SubprocessError) as exc:
        print(f"{name}: {exc}", file=sys.stderr)
        return False


class _Arguments(argparse.Namespace):
    suites: Sequence[str] = ()


def main(command: str, argv: Sequence[str]) -> int:
    """Run selected suites, or all offline suites and quality gates for check."""
    require_runtime()
    parser = argparse.ArgumentParser(prog=f"geofeed {command}", description=__doc__)
    if command == "test":
        parser.add_argument("suites", nargs="*", metavar="SUITE", help=", ".join(SUITES))
    args = _Arguments()
    parser.parse_args(argv, namespace=args)
    try:
        selected = _suite_names(args.suites)
    except ValueError as exc:
        parser.error(str(exc))
    passed = _attempt("offline tests", lambda: _run_tests(selected))
    if command == "check":
        quality = _attempt("quality checks", _quality)
        secrets = _attempt("secret scan", _scan_secrets)
        passed = passed and quality and secrets
    return 0 if passed else 1
