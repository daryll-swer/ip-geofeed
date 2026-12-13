"""Enforce the source-package import and ownership contracts without loading modules."""

import ast
import sys
import unittest
from collections.abc import Iterator
from graphlib import CycleError, TopologicalSorter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
LOCAL_ROOTS = {"ip_geofeed", "tools", "tests"}
LEGACY_ROOTS = {
    "audit",
    "bootstrap",
    "check_authority",
    "check_python_release",
    "evidence",
    "feed",
    "github_api",
    "github_state",
    "publication",
    "report",
    "runtime_pin",
    "scripts",
    "support",
    "transport",
    "update_issue",
    "validate_geofeed",
}
CANONICAL = {
    "domain.networks": "Network network net_key Span public_ip",
    "domain.policy": "Policy",
    "domain.reports": "Report STAGES SEVERITY MAX_FINDINGS CODE SHA",
    "domain.common": "BODY_LIMIT InputError hostname no_duplicate_keys timestamp",
    "geofeed.parser": "Feed parse_feed",
    "geofeed.files": "read_bounded load_policy POLICY_PATH",
    "networking.deadlines": "FetchError Clock Deadline",
    "networking.addresses": "Target url_target resolve dial",
    "networking.transport": "Transport Response decode_json GitHubWireError validate_github_token TRANSIENT",
    "authority.evidence": "Evidence",
    "authority.discovery": "Selection Discovery discover",
    "operations.audit": "audit",
    "github.currency": "current_main repository_name current_run publisher_current",
    "publication.verification": "verify_publication WINDOW",
    "runtime": "require_runtime",
}


def checkout_modules() -> dict[str, Path]:
    modules: dict[str, Path] = {}
    for directory, base in (("src", "src"), ("tests", "."), ("tools", ".")):
        for path in sorted((ROOT / directory).rglob("*.py")):
            parts = path.relative_to(ROOT / base).with_suffix("").parts
            name = ".".join(parts[:-1] if parts[-1] == "__init__" else parts)
            if name in modules:
                raise ValueError(f"duplicate module: {name}")
            modules[name] = path
    return modules


def _literal_import(node: ast.Call) -> str | None:
    func = node.func
    name = (
        func.id
        if isinstance(func, ast.Name)
        else func.attr
        if isinstance(func, ast.Attribute)
        else ""
    )
    if name in {"__import__", "import_module", "load_checkout_package"}:
        argument = (
            node.args[0]
            if node.args
            else next((keyword.value for keyword in node.keywords if keyword.arg == "name"), None)
        )
        if isinstance(argument, ast.Constant) and isinstance(argument.value, str):
            return argument.value
    return None


def imports(tree: ast.AST, known: set[str]) -> Iterator[tuple[int, str]]:
    # Include local and type-checking imports: both can create a dependency cycle.
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            yield from ((node.lineno, alias.name) for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            base = "." * node.level + (node.module or "")
            yield node.lineno, base
            for alias in node.names:
                if (module := f"{base}.{alias.name}") in known:
                    yield node.lineno, module
        elif isinstance(node, ast.Call) and (name := _literal_import(node)) is not None:
            yield node.lineno, name


def defined_symbols(tree: ast.Module) -> set[str]:
    names: set[str] = set()
    for node in tree.body:
        if isinstance(node, (ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
            names.add(node.name)
        elif isinstance(node, (ast.AnnAssign, ast.TypeAlias, ast.Assign)):
            targets = (
                node.targets
                if isinstance(node, ast.Assign)
                else [node.name if isinstance(node, ast.TypeAlias) else node.target]
            )
            names.update(target.id for target in targets if isinstance(target, ast.Name))
    return names


def dependency_map(modules: dict[str, Path]) -> dict[str, list[tuple[int, str]]]:
    known = set(modules)
    return {
        name: list(imports(ast.parse(path.read_bytes(), filename=str(path)), known))
        for name, path in modules.items()
    }


def reachable_imports(start: str, dependencies: dict[str, list[tuple[int, str]]]) -> set[str]:
    seen: set[str] = set()
    pending = [start]
    while pending:
        module = pending.pop()
        if module not in seen:
            seen.add(module)
            pending.extend(name for _, name in dependencies.get(module, ()))
    return seen


class ArchitectureTests(unittest.TestCase):
    def test_legacy_scripts_are_absent_except_ignored_bytecode(self) -> None:
        legacy = ROOT / "scripts"
        self.assertFalse(legacy.is_symlink(), "legacy scripts path is a symlink")
        if not legacy.exists():
            return
        self.assertTrue(legacy.is_dir(), "legacy scripts path is not a directory")
        for path in legacy.iterdir():
            self.assertFalse(path.is_symlink(), f"legacy symlink: {path.name}")
            self.assertTrue(
                path.name == "__pycache__" and path.is_dir(), f"legacy path: {path.name}"
            )
            for entry in path.iterdir():
                self.assertFalse(entry.is_symlink(), f"legacy cache symlink: {entry.name}")
                self.assertTrue(entry.is_file() and entry.suffix == ".pyc", entry.name)

    def test_package_initialisers_are_inert(self) -> None:
        modules = checkout_modules()
        for name, path in modules.items():
            with self.subTest(module=name):
                initialiser = path.name == "__init__.py"
                if parent := name.rpartition(".")[0]:
                    directory = path.parent.parent if initialiser else path.parent
                    self.assertEqual(modules.get(parent), directory / "__init__.py")
                if initialiser:
                    tree = ast.parse(path.read_bytes(), filename=str(path))
                    docstrings = int(ast.get_docstring(tree, clean=False) is not None)
                    self.assertEqual(
                        len(tree.body), docstrings, "package initialiser executes code"
                    )

    def test_canonical_symbols_are_defined_in_their_owning_modules(self) -> None:
        modules = checkout_modules()
        for suffix, symbols in CANONICAL.items():
            name = f"ip_geofeed.{suffix}"
            with self.subTest(module=name):
                self.assertIn(name, modules, "missing canonical module")
                path = modules[name]
                tree = ast.parse(path.read_bytes(), filename=str(path))
                self.assertLessEqual(set(symbols.split()), defined_symbols(tree))

    def test_imports_are_qualified_and_acyclic(self) -> None:
        deps = dependency_map(checkout_modules())
        graph: dict[str, set[str]] = {name: set() for name in deps}
        for source, imports_in_source in deps.items():
            for line, target in imports_in_source:
                with self.subTest(module=source, line=line, target=target):
                    root = target.partition(".")[0]
                    self.assertNotIn(root, LEGACY_ROOTS, "legacy flat import")
                    self.assertFalse(target.startswith("."), "use a qualified package import")
                    if root in LOCAL_ROOTS:
                        self.assertIn(target, deps, "missing checkout module")
                        graph[source].add(target)
        try:
            tuple(TopologicalSorter(graph).static_order())
        except CycleError as exc:
            self.fail(f"checkout import cycle: {exc.args[1]}")

    def test_site_free_commands_only_reach_stdlib_and_checkout_package(self) -> None:
        deps = dependency_map(checkout_modules())
        for entry in ("ip_geofeed.github.issues", "ip_geofeed.operations.maintenance"):
            with self.subTest(module=entry):
                self.assertIn(entry, deps)
                roots = {name.partition(".")[0] for name in reachable_imports(entry, deps)}
                self.assertEqual(roots - sys.stdlib_module_names - {"ip_geofeed"}, set())

    def test_offline_validation_and_comparison_do_not_reach_live_adapters(self) -> None:
        deps = dependency_map(checkout_modules())
        entry = "ip_geofeed.geofeed.comparison"
        self.assertIn(entry, deps)
        adapters = {"ip_geofeed.networking", "ip_geofeed.authority", "ip_geofeed.github"}
        leaks = sorted(
            name
            for name in reachable_imports(entry, deps)
            if ".".join(name.split(".", 2)[:2]) in adapters
        )
        self.assertEqual(leaks, [], "offline commands reach live adapters")

    def test_unprivileged_live_commands_do_not_reach_issue_mutation(self) -> None:
        deps = dependency_map(checkout_modules())
        for entry in (
            "ip_geofeed.operations.audit",
            "ip_geofeed.operations.publication",
            "tools.live_checks",
        ):
            with self.subTest(entry=entry):
                self.assertIn(entry, deps)
                self.assertNotIn("ip_geofeed.github.issues", reachable_imports(entry, deps))

    def test_source_never_imports_developer_packages_outside_cli_dispatch(self) -> None:
        modules = checkout_modules()
        deps = dependency_map(modules)
        cli = "ip_geofeed.cli"
        cli_tree = ast.parse(modules[cli].read_bytes(), filename=str(modules[cli]))
        known = set(deps)
        # Only the lazy function body may load the explicit tools, not defaults,
        # decorators, module scope, or the operational dispatch branch.
        dispatch_imports = {
            edge
            for node in cli_tree.body
            if isinstance(node, ast.FunctionDef) and node.name == "_developer"
            for statement in node.body
            for edge in imports(statement, known)
        }
        tools = {"tools", "tools.bootstrap", "tools.live_checks", "tools.verification"}
        for source, path in modules.items():
            if not path.is_relative_to(ROOT / "src"):
                continue
            for line, target in deps[source]:
                if target.partition(".")[0] in {"tools", "tests"}:
                    with self.subTest(module=source, line=line, target=target):
                        self.assertTrue(
                            source == cli
                            and target in tools
                            and (line, target) in dispatch_imports,
                            "dependency on a developer package outside explicit CLI tooling dispatch",
                        )

    def test_domain_does_not_depend_on_adapters_or_third_party_packages(self) -> None:
        deps = dependency_map(checkout_modules())
        domain = "ip_geofeed.domain"
        for source, imports_in_source in deps.items():
            if source.startswith(domain + "."):
                for _, target in imports_in_source:
                    with self.subTest(module=source, target=target):
                        self.assertTrue(
                            target.partition(".")[0] in sys.stdlib_module_names
                            or target == domain
                            or target.startswith(domain + "."),
                            "domain depends on an adapter or third-party package",
                        )

    def test_ast_scan_covers_lazy_alias_and_literal_imports(self) -> None:
        tree = ast.parse(
            "from ip_geofeed import runtime as pin\n"
            "def lazy():\n"
            "    import transport as old\n"
            "    from . import evidence\n"
            "    load_checkout_package('tests')\n"
            "    load_checkout_package(name='tests')\n"
            "    importlib.import_module(name='ip_geofeed.github.issues')\n"
            "    __import__(fromlist=(), name='ip_geofeed.github.issues')\n"
            "    return importlib.import_module('scripts.feed')\n"
        )
        self.assertEqual(
            set(imports(tree, {"ip_geofeed.runtime"})),
            {
                (1, "ip_geofeed"),
                (1, "ip_geofeed.runtime"),
                (3, "transport"),
                (4, "."),
                (5, "tests"),
                (6, "tests"),
                (7, "ip_geofeed.github.issues"),
                (8, "ip_geofeed.github.issues"),
                (9, "scripts.feed"),
            },
        )
