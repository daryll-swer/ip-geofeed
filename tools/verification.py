"""Run canonical offline regression suites and the repository quality gates."""

import argparse
import ast
import dis
import os
import re
import shutil
import subprocess
import sys
import threading
import unittest
from collections import defaultdict
from collections.abc import Callable, Iterator, Sequence
from contextlib import contextmanager
from importlib import import_module
from pathlib import Path
from types import CodeType

from ip_geofeed.runtime import ROOT, load_checkout_package, require_runtime

SUITES = ("unit", "properties", "integration", "contracts")
SOURCE = ROOT / "src"
TESTS = ROOT / "tests"
TOOL_BIN = ROOT / ".tooling" / "bin"
CRITICAL_COVERAGE = {
    "ip_geofeed/authority/discovery.py": 65,
    "ip_geofeed/domain/reports.py": 65,
    "ip_geofeed/github/issues.py": 65,
    "ip_geofeed/networking/addresses.py": 65,
    "ip_geofeed/networking/transport.py": 65,
    "ip_geofeed/publication/verification.py": 65,
    "ip_geofeed/runtime.py": 80,
}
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


def _test_files(selected: Sequence[str]) -> list[Path]:
    # Verify that files cannot silently disappear from discovery or a tracked suite.
    if (ROOT / ".git").exists():
        tracked = _git_paths("--cached", "--", "tests")
        for path in sorted(tracked):
            if path.match("test*.py") and not (ROOT / path).is_file():
                raise ValueError(f"missing test file: {path}")
    for path in TESTS.rglob("test*.py"):
        if path.relative_to(TESTS).parts[0] not in SUITES:
            raise ValueError(f"test file outside canonical suites: {path.relative_to(ROOT)}")
    return [file for name in selected for file in _suite_files(name)]


def _suite_files(name: str) -> list[Path]:
    directory = TESTS / name
    if not (directory / "__init__.py").is_file():
        raise ValueError(f"missing test suite package: {name}")
    files = sorted(directory.rglob("test*.py"))
    if not files:
        raise ValueError(f"no test files in suite: {name}")
    return files


def _cases(suite: unittest.TestSuite) -> Iterator[unittest.TestCase]:
    for test in suite:
        if isinstance(test, unittest.TestSuite):
            yield from _cases(test)
        elif isinstance(test, unittest.TestCase):
            yield test


def _test_module_name(file: Path) -> str:
    relative = file.relative_to(ROOT).with_suffix("")
    for directory in file.relative_to(TESTS).parents:
        if not (TESTS / directory / "__init__.py").is_file():
            raise ValueError(f"missing package for test file: {relative}")
    if not file.is_file() or file.is_symlink() or not all(p.isidentifier() for p in relative.parts):
        raise ValueError(f"invalid test file: {relative}")
    return ".".join(relative.parts)


def _discover(files: Sequence[Path]) -> unittest.TestSuite:
    loader = unittest.TestLoader()
    result = unittest.TestSuite()
    known: set[str] = set()
    for file in files:
        name = _test_module_name(file)
        module = import_module(name)
        if module.__file__ != str(file):
            raise ValueError(f"unexpected module for test file: {name}")
        suite = loader.loadTestsFromModule(module)
        if loader.errors:
            raise ValueError(f"unittest could not load test file: {name}")
        ids = [test.id() for test in _cases(suite)]
        if not ids:
            raise ValueError(f"zero tests in module: {name}")
        if len(set(ids)) != len(ids) or known.intersection(ids):
            raise ValueError(f"duplicate tests in module: {name}")
        known.update(ids)
        result.addTests(suite)
    if not result.countTestCases():
        raise ValueError("zero discovered tests")
    return result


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
        threads = set(threading.enumerate())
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
            if set(threading.enumerate()) - threads:
                self.unhandled.append("live test thread")
            self._enabled = False
            sys.unraisablehook = original_unraisable
            threading.excepthook = original_thread

    def failed(self) -> bool:
        """Report safe counts without printing raw socket or exception arguments."""
        for finding in sorted(set(self.network + self.unhandled)):
            print(f"offline tests: {finding}", file=sys.stderr)
        return bool(self.network or self.unhandled)


OFFLINE = _Offline()


def _code_lines(code: CodeType) -> Iterator[int]:
    yield from (line for _, line in dis.findlinestarts(code) if line is not None)
    for item in code.co_consts:
        if isinstance(item, CodeType):
            yield from _code_lines(item)


def _statements(file: Path) -> set[int]:
    # Count executable AST statement lines, not continuation lines or docstrings.
    source = file.read_bytes()
    filename = str(file)
    tree = ast.parse(source, filename)
    statements = {node.lineno for node in ast.walk(tree) if isinstance(node, ast.stmt)}
    for node in ast.walk(tree):
        if (
            isinstance(node, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef))
            and ast.get_docstring(node, clean=False) is not None
        ):
            statements.discard(node.body[0].lineno)
    return statements.intersection(_code_lines(compile(source, filename, "exec")))


class _Coverage:
    """Collect CPython line events and count executable statement lines."""

    def __init__(self) -> None:
        self.lines: dict[str, set[int]] = defaultdict(set)
        self.files = sorted(SOURCE.rglob("*.py"))
        self.filenames = {str(file) for file in self.files}

    def _line(self, code: CodeType, line: int) -> object:
        if code.co_filename not in self.filenames:
            return sys.monitoring.DISABLE
        self.lines[code.co_filename].add(line)
        return None

    @contextmanager
    def watch(self) -> Iterator[None]:
        """Collect executed checkout statements, including across test threads."""
        monitor = sys.monitoring
        tool = monitor.COVERAGE_ID
        monitor.use_tool_id(tool, "geofeed statement coverage")
        try:
            monitor.register_callback(tool, monitor.events.LINE, self._line)
            monitor.set_events(tool, monitor.events.LINE)
            yield
        finally:
            monitor.set_events(tool, 0)
            monitor.register_callback(tool, monitor.events.LINE, None)
            monitor.free_tool_id(tool)

    def report(self, *, enforce: bool) -> bool:
        """Print the inventory including unimported files and apply critical floors."""
        passed = True
        hit = total = 0
        missing = set(CRITICAL_COVERAGE)
        print("Executable statement-line coverage:")
        for file in self.files:
            name = file.relative_to(SOURCE).as_posix()
            missing.discard(name)
            statements = _statements(file)
            count = len(statements & self.lines.get(str(file), set()))
            hit += count
            total += len(statements)
            print(f"  {count:3}/{len(statements):3}  {name}")
            if (
                enforce
                and (floor := CRITICAL_COVERAGE.get(name)) is not None
                and (not statements or count * 100 < floor * len(statements))
            ):
                print(f"  critical coverage below {floor}%: {name}", file=sys.stderr)
                passed = False
        if enforce and missing:
            print(
                f"Missing critical coverage inputs: {', '.join(sorted(missing))}", file=sys.stderr
            )
            passed = False
        print(f"  {hit}/{total} total ({hit / total:.1%})" if total else "  no source statements")
        return passed and total > 0


def _run_tests(selected: Sequence[str]) -> bool:
    files = _test_files(selected)
    coverage = _Coverage()
    with OFFLINE.watch(), coverage.watch():
        load_checkout_package("tests")
        suite = _discover(files)
        result = unittest.TextTestRunner(verbosity=1, warnings="error").run(suite)
    covered = coverage.report(enforce=set(selected) == set(SUITES))
    clean = not OFFLINE.failed()
    return result.wasSuccessful() and result.testsRun > 0 and covered and clean


def _scan_file(relative: Path) -> bool:
    path = ROOT / relative
    if not path.exists() and not path.is_symlink():
        return True  # Removed from the candidate working tree.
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
    workflows = sorted(str(path) for ext in ("*.yml", "*.yaml") for path in directory.glob(ext))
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


def main(command: str, argv: Sequence[str]) -> int:
    """Run selected suites, or all offline suites and quality gates for check."""
    require_runtime()
    parser = argparse.ArgumentParser(prog=f"geofeed {command}", description=__doc__)
    if command == "test":
        parser.add_argument("suites", nargs="*", metavar="SUITE", help=", ".join(SUITES))
    args = parser.parse_args(argv)
    try:
        selected = _suite_names(args.suites if command == "test" else ())
    except ValueError as exc:
        parser.error(str(exc))
    passed = _attempt("offline tests", lambda: _run_tests(selected))
    if command == "check":
        quality = _attempt("quality checks", _quality)
        secrets = _attempt("secret scan", _scan_secrets)
        passed = passed and quality and secrets
    return 0 if passed else 1
