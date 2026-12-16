"""Run canonical offline regression suites and the repository quality gates."""

import argparse
import os
import re
import shutil
import subprocess
import sys
import threading
import unittest
from collections.abc import Callable, Iterator, Sequence
from contextlib import contextmanager
from importlib import import_module
from pathlib import Path
from unittest.mock import patch

from ip_geofeed.runtime import ROOT, load_checkout_package, require_runtime
from tools.inventory import python_sources
from tools.statement_coverage import Coverage

SUITES = ("unit", "properties", "integration", "contracts")
TESTS = ROOT / "tests"
TOOL_BIN = ROOT / ".tooling" / "bin"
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


def _require_test_package(directory: Path) -> None:
    init = directory / "__init__.py"
    if not directory.is_dir() or directory.is_symlink() or not init.is_file() or init.is_symlink():
        raise ValueError(f"missing or invalid test package: {directory.relative_to(ROOT)}")


def _test_files(selected: Sequence[str]) -> list[Path]:
    if not (ROOT / ".git").exists():
        raise ValueError("test inventory requires the checkout root")
    _require_test_package(TESTS)
    for name in selected:
        _require_test_package(TESTS / name)
    sources = set(python_sources(TESTS, label="test", relative_to=ROOT))
    tracked = {
        ROOT / path for path in _git_paths("--cached", "--", "tests") if path.name.endswith(".py")
    }
    if not tracked:
        raise ValueError("Git inventory contains no tracked test sources")
    if missing := tracked - sources:
        raise ValueError(f"missing tracked test source: {min(missing).relative_to(ROOT)}")

    suites: dict[str, list[Path]] = {name: [] for name in SUITES}
    for path in sorted(sources):
        if not path.name.startswith("test"):
            continue
        parts = path.relative_to(TESTS).parts
        if len(parts) < 2 or parts[0] not in SUITES:
            raise ValueError(f"test file outside canonical suites: {path.relative_to(ROOT)}")
        _test_module_name(path)
        suites[parts[0]].append(path)
    for name in selected:
        if not suites[name]:
            raise ValueError(f"no test files in suite: {name}")
    return [file for name in selected for file in suites[name]]


def _cases(suite: unittest.TestSuite) -> Iterator[unittest.TestCase]:
    for test in suite:
        if isinstance(test, unittest.TestSuite):
            yield from _cases(test)
        elif isinstance(test, unittest.TestCase):
            yield test


def _test_module_name(file: Path) -> str:
    relative = file.relative_to(ROOT).with_suffix("")
    for directory in file.relative_to(TESTS).parents:
        _require_test_package(TESTS / directory)
    if not all(p.isidentifier() for p in relative.parts):
        raise ValueError(f"invalid test file: {relative}")
    return ".".join(relative.parts)


def _load_test_suite(name: str, file: Path, loader: unittest.TestLoader) -> unittest.TestSuite:
    try:
        module = import_module(name)
    except Exception as exc:
        raise ValueError(f"cannot import test module: {name} ({type(exc).__name__})") from None
    if module.__file__ != str(file):
        raise ValueError(f"unexpected module for test file: {name}")
    # A load_tests hook can silently replace the cases the standard loader found.
    load_tests: object = getattr(module, "load_tests", None)
    if load_tests is not None:
        raise ValueError(f"custom load_tests is not supported: {name}")
    for label, candidate in vars(module).items():
        if (
            label.startswith(loader.testMethodPrefix)
            and callable(candidate)
            and not isinstance(candidate, type)
        ):
            # unittest ignores module-level functions, including @given tests.
            raise ValueError(f"standalone test: {name}.{label}")
    try:
        suite = loader.loadTestsFromModule(module)
    except Exception as exc:
        raise ValueError(f"cannot load test module: {name} ({type(exc).__name__})") from None
    if loader.errors:
        raise ValueError(f"unittest could not load test file: {name}")
    return suite


def _discover(files: Sequence[Path]) -> dict[str, list[unittest.TestCase]]:
    loader = unittest.TestLoader()
    suites: dict[str, list[unittest.TestCase]] = {}
    known: set[str] = set()
    for file in files:
        name = _test_module_name(file)
        cases = list(_cases(_load_test_suite(name, file, loader)))
        ids = [test.id() for test in cases]
        if not ids:
            raise ValueError(f"zero tests in module: {name}")
        if len(set(ids)) != len(ids) or known.intersection(ids):
            raise ValueError(f"duplicate tests in module: {name}")
        known.update(ids)
        # The inventory file owns the cases even if it imports a TestCase class.
        suites.setdefault(file.relative_to(TESTS).parts[0], []).extend(cases)
    if not suites:
        raise ValueError("zero discovered tests")
    return suites


class _Offline:
    """Block audited network I/O and retain evidence even if the caller catches it."""

    def __init__(self) -> None:
        self.network: list[str] = []
        self.unhandled: list[str] = []
        self._enabled = False
        self._installed = False

    def _audit(self, event: str, _args: tuple[object, ...]) -> None:
        if self._enabled and event in NETWORK_EVENTS:
            self.network.append(event)
            raise RuntimeError("offline tests must not perform network I/O")

    @contextmanager
    def watch(self) -> Iterator[None]:
        """Observe discovery, tests and any Python threads they start."""
        if not self._installed:
            sys.addaudithook(self._audit)
            self._installed = True
        original_unraisable = sys.unraisablehook
        original_thread = threading.excepthook
        # Low-level _thread workers are not necessarily in threading.enumerate().
        threads = set(sys._current_frames())
        self.network.clear()
        self.unhandled.clear()
        self._enabled = True

        def unraisable(_args: object) -> None:
            self.unhandled.append("unraisable exception")

        def thread_failure(_args: object) -> None:
            self.unhandled.append("unhandled thread exception")

        sys.unraisablehook = unraisable
        threading.excepthook = thread_failure
        try:
            yield
        finally:
            if set(sys._current_frames()) - threads:
                self.unhandled.append("live test thread")
                # Keep the process-wide network block until this failed process exits.
            else:
                self._enabled = False
            sys.unraisablehook = original_unraisable
            threading.excepthook = original_thread

    def failed(self) -> bool:
        """Report safe counts without printing raw socket or exception arguments."""
        for finding in sorted(set(self.network + self.unhandled)):
            print(f"offline tests: {finding}", file=sys.stderr)
        return bool(self.network or self.unhandled)


OFFLINE = _Offline()


def _run_suite(suites: dict[str, list[unittest.TestCase]]) -> bool:
    # One runner keeps the requested order and unittest's shared fixture lifecycle.
    suite = unittest.TestSuite(case for cases in suites.values() for case in cases)
    expected = suite.countTestCases()
    # Only print test identifiers, never arbitrary exception or SystemExit payloads.
    result = unittest.TestResult()
    suite.run(result)
    print(f"Offline tests: ran {result.testsRun}")
    for failure, _ in result.errors + result.failures:
        print(f"Failed: {failure.id()}", file=sys.stderr)
    if result.testsRun != expected:
        print(f"offline tests: ran {result.testsRun} of {expected} cases", file=sys.stderr)
        return False
    # A subtest skip does not mean its containing test method did not run.
    skipped = {id(case) for case, _ in result.skipped}
    no_execution = [
        name for name, cases in suites.items() if all(id(case) in skipped for case in cases)
    ]
    for name in no_execution:
        print(f"offline tests: no test cases executed in suite: {name}", file=sys.stderr)
    return result.wasSuccessful() and not no_execution


def _run_tests(selected: Sequence[str]) -> bool:
    phase = "cannot prepare offline tests"
    try:
        files = _test_files(selected)
        coverage = Coverage()
        try:
            storage = {"HYPOTHESIS_STORAGE_DIRECTORY": str(ROOT / ".tooling" / "hypothesis")}
            with OFFLINE.watch(), coverage.watch(), patch.dict(os.environ, storage):
                phase = "cannot import test package"
                try:
                    load_checkout_package("tests")
                except Exception as exc:
                    raise ValueError(f"{phase}: tests ({type(exc).__name__})") from None
                phase = "cannot discover or run offline tests"
                passed = _run_suite(_discover(files))
        finally:
            clean = not OFFLINE.failed()
        phase = "cannot report test coverage"
        covered = coverage.report(enforce=set(selected) == set(SUITES))
        return passed and covered and clean
    except SystemExit:
        # A test or fixture cannot choose the CLI's exit status or log its payload.
        raise ValueError(f"{phase}: unexpected SystemExit") from None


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
