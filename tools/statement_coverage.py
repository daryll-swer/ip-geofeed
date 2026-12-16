"""Measure checkout statement lines and informational CPython bytecode branches."""

import ast
import dis
import sys
from collections import defaultdict
from collections.abc import Iterator
from contextlib import contextmanager
from functools import partial
from pathlib import Path
from types import CodeType

from ip_geofeed.runtime import ROOT
from tools.inventory import python_sources

SOURCE = ROOT / "src"
CRITICAL_COVERAGE = {
    "ip_geofeed/authority/discovery.py": 65,
    "ip_geofeed/domain/reports.py": 65,
    "ip_geofeed/github/issues.py": 65,
    "ip_geofeed/networking/addresses.py": 65,
    "ip_geofeed/networking/transport.py": 65,
    "ip_geofeed/publication/verification.py": 65,
    "ip_geofeed/runtime.py": 80,
}
type _Arm = tuple[CodeType, int, int]


def _code_objects(code: CodeType) -> Iterator[CodeType]:
    yield code
    constants: tuple[object, ...] = code.co_consts
    for item in constants:
        if isinstance(item, CodeType):
            yield from _code_objects(item)


def _compile_source(file: Path) -> tuple[ast.Module, CodeType]:
    source = file.read_bytes()
    filename = str(file)
    try:
        return ast.parse(source, filename), compile(source, filename, "exec")
    except (SyntaxError, ValueError, OverflowError, RecursionError, Warning) as exc:
        # Compiler exceptions can include source text and absolute paths.
        name = ascii(f"src/{file.relative_to(SOURCE).as_posix()}")[1:-1]
        if len(name) > 160:
            name = name[:157] + "..."
        line = exc.lineno if isinstance(exc, SyntaxError) else None
        location = f"{name}:{line}" if line is not None else f"{name}: line unavailable"
        raise ValueError(f"cannot compile coverage source: {location}") from None


def _inventory(file: Path) -> tuple[set[int], dict[_Arm, int]]:
    # Count executable AST statement lines, not continuation lines or docstrings.
    tree, code = _compile_source(file)
    docstrings = {
        node.body[0]
        for node in ast.walk(tree)
        if isinstance(node, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef))
        and ast.get_docstring(node, clean=False) is not None
    }
    # Another statement can share the same physical line as a docstring.
    statements = {
        node.lineno
        for node in ast.walk(tree)
        if isinstance(node, ast.stmt) and node not in docstrings
    }
    codes = tuple(_code_objects(code))
    lines = {line for code in codes for _, line in dis.findlinestarts(code) if line is not None}
    events = sys.monitoring.events
    # Code objects from the same source compare equal across compiles on the pinned runtime.
    # Using them instead of names keeps identical branch offsets in separate scopes distinct.
    arms = {
        (code, site, event): destination
        for code in codes
        for site, left, right in code.co_branches()
        for event, destination in ((events.BRANCH_LEFT, left), (events.BRANCH_RIGHT, right))
    }
    return statements & lines, arms


class Coverage:
    """Collect coverage without using branch measurements for any gate."""

    def __init__(self) -> None:
        self.lines: dict[str, set[int]] = defaultdict(set)
        self._arms: dict[str, dict[_Arm, set[int]]] = defaultdict(dict)
        self.files = sorted(python_sources(SOURCE, label="coverage source", relative_to=SOURCE))
        self.filenames = {str(file) for file in self.files}

    def _line(self, code: CodeType, line: int) -> object:
        if code.co_filename not in self.filenames:
            return sys.monitoring.DISABLE
        self.lines[code.co_filename].add(line)
        return None

    def _branch(self, event: int, code: CodeType, site: int, destination: int) -> object:
        if code.co_filename not in self.filenames:
            return sys.monitoring.DISABLE
        self._arms[code.co_filename].setdefault((code, site, event), set()).add(destination)
        return None

    @contextmanager
    def watch(self) -> Iterator[None]:
        """Collect checkout line and branch events, including across test threads."""
        monitor = sys.monitoring
        tool = monitor.COVERAGE_ID
        line, left, right = (
            monitor.events.LINE,
            monitor.events.BRANCH_LEFT,
            monitor.events.BRANCH_RIGHT,
        )
        callbacks = (
            (line, self._line),
            (left, partial(self._branch, left)),
            (right, partial(self._branch, right)),
        )
        monitor.use_tool_id(tool, "geofeed coverage")
        try:
            for event, callback in callbacks:
                monitor.register_callback(tool, event, callback)
            monitor.set_events(tool, line | left | right)
            yield
        finally:
            monitor.set_events(tool, 0)
            for event, _ in callbacks:
                monitor.register_callback(tool, event, None)
            monitor.free_tool_id(tool)

    def report(self, *, enforce: bool) -> bool:
        """Print the inventory including unimported files and apply critical floors."""
        passed = True
        hit = total = 0
        branch_hit = branch_total = redirected = excluded = 0
        missing = set(CRITICAL_COVERAGE)
        print("Executable statement-line coverage:")
        for file in self.files:
            name = file.relative_to(SOURCE).as_posix()
            missing.discard(name)
            statements, arms = _inventory(file)
            count = len(statements & self.lines.get(str(file), set()))
            hit += count
            total += len(statements)
            observed = self._arms.get(str(file), {})
            matched = arms.keys() & observed.keys()
            branch_hit += len(matched)
            branch_total += len(arms)
            excluded += len(observed) - len(matched)
            # The interpreter may skip cleanup opcodes and report a different
            # destination for the same arm. Count the arm once, disclose deviations.
            redirected += sum(len(observed[key] - {arms[key]}) for key in matched)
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
        print("CPython bytecode branch-arm coverage (informational):")
        print(
            f"  {branch_hit}/{branch_total} total ({branch_hit / branch_total:.1%})"
            if branch_total
            else "  no branch arms"
        )
        if redirected or excluded:
            print(
                f"  destination mismatches: {redirected} (counted by site and arm); "
                f"out-of-inventory arms ignored: {excluded}"
            )
        return passed and total > 0
