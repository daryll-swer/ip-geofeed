"""Enforce the source-package import and ownership contracts without loading modules."""

import ast
import os
import re
import sys
import tempfile
import unittest
from collections.abc import Iterator, Mapping
from contextlib import AbstractContextManager
from graphlib import CycleError, TopologicalSorter
from pathlib import Path
from typing import ClassVar
from unittest.mock import patch

from tools.inventory import python_sources

ROOT = Path(__file__).resolve().parents[2]
type ImportEdges = tuple[tuple[int, str], ...]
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
    "domain.obligations": "InputObligations PrefixPartition",
    "domain.networks": "Network network net_key Span public_ip",
    "domain.policy": "Policy",
    "domain.reports": "Report ReportDraft STAGES SHA REPORT_EXIT PUBLICATION_WINDOW",
    "domain.retention": "MAX_FINDINGS discard_optional",
    "domain.execution": "Plan Active Terminal Disposition",
    "domain.findings": "Finding SEVERITY CODE",
    "evidence.receipts": "Receipts GroupSelection encode_receipts decode_receipts prefix_commitment",
    "evidence.encoding": "FinalReport finalise_report",
    "evidence.decoding": "DecodedReport decode_report",
    "evidence.corroboration": "authority_scope_problem corroborate",
    "evidence.validation": "assess_report validate_report",
    "domain.common": "BODY_LIMIT InputError hostname no_duplicate_keys timestamp",
    "geofeed.parser": "Feed parse_feed",
    "geofeed.files": "read_bounded load_policy POLICY_PATH",
    "geofeed.scope": "revision_obligations",
    "networking.deadlines": "FetchError Clock Deadline",
    "networking.addresses": "Target url_target resolve dial",
    "networking.protocol": "RetryAfter parse_retry_after",
    "networking.transport": "Transport Response decode_json GitHubWireError validate_github_token TRANSIENT",
    "authority.evidence": "Evidence",
    "authority.discovery": "Selection Discovery discover",
    "operations.audit": "audit",
    "github.currency": "current_main repository_name current_run publisher_current",
    "publication.schedule": "Schedule PollState Action",
    "publication.verification": "verify_publication",
    "runtime": "require_runtime",
}


def checkout_modules() -> dict[str, Path]:
    modules: dict[str, Path] = {}
    for directory, base in (("src", "src"), ("tests", "."), ("tools", ".")):
        for path in sorted(
            python_sources(ROOT / directory, label="architecture source", relative_to=ROOT)
        ):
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


def dependency_map(trees: Mapping[str, ast.Module]) -> dict[str, ImportEdges]:
    known = set(trees)
    return {name: tuple(imports(tree, known)) for name, tree in trees.items()}


def reachable_imports(start: str, dependencies: Mapping[str, ImportEdges]) -> set[str]:
    seen: set[str] = set()
    pending = [start]
    while pending:
        module = pending.pop()
        if module not in seen:
            seen.add(module)
            pending.extend(name for _, name in dependencies.get(module, ()))
    return seen


def finalisation_reachable(start: str, dependencies: Mapping[str, ImportEdges]) -> bool:
    return "ip_geofeed.evidence.encoding" in reachable_imports(start, dependencies)


class ArchitectureInventoryTests(unittest.TestCase):
    def setUp(self) -> None:
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.enterContext(patch(f"{__name__}.ROOT", self.root))
        self.modules = {
            "__main__": self.root / "src" / "__main__.py",
            "ip_geofeed": self.root / "src" / "ip_geofeed" / "__init__.py",
            "tests": self.root / "tests" / "__init__.py",
            "tools": self.root / "tools" / "__init__.py",
        }
        for path in self.modules.values():
            path.parent.mkdir(parents=True, exist_ok=True)
            path.touch()

    def test_checkout_module_names_and_real_bytecode_cache_exclusion(self) -> None:
        cache = self.root / "tools" / "__pycache__"
        cache.mkdir()
        (cache / "cached.pyc").write_bytes(b"synthetic bytecode")
        self.assertEqual(checkout_modules(), self.modules)

    def test_architecture_inventory_includes_dot_only_python_stems(self) -> None:
        expected = set(self.modules.values())
        for directory in ("src", "tests", "tools"):
            for name in (".py", "..py", "...py", ".hidden.py", ".pyc", "example.py."):
                path = self.root / directory / name
                path.touch()
                if name in {".py", "..py", "...py", ".hidden.py"}:
                    expected.add(path)
        self.assertEqual(set(checkout_modules().values()), expected)

    def test_architecture_inventory_rejects_python_sources_under_real_caches(self) -> None:
        for directory in ("src", "tests", "tools"):
            for cached_name in ("hidden.py", "nested/hidden.py", ".py", "nested/...py"):
                relative = Path(directory) / "__pycache__" / cached_name
                with self.subTest(path=relative):
                    source = self.root / relative
                    source.parent.mkdir(parents=True, exist_ok=True)
                    source.write_text("import scripts\n", encoding="utf-8")
                    try:
                        reason = re.escape(
                            f"Python source in architecture bytecode cache: {relative}"
                        )
                        with self.assertRaisesRegex(ValueError, f"^{reason}$"):
                            checkout_modules()
                    finally:
                        source.unlink()
        self.assertEqual(checkout_modules(), self.modules)

    def test_unreadable_subtree_cannot_disappear_from_architecture_inventory(self) -> None:
        scandir = os.scandir
        for directory in ("src", "tests", "tools"):
            with self.subTest(directory=directory):
                blocked = self.root / directory / "blocked"
                blocked.mkdir()
                hidden = blocked / "hidden.py"
                hidden.touch()
                self.assertIn(hidden, checkout_modules().values())

                def scan(
                    path: str | Path, blocked: Path = blocked
                ) -> AbstractContextManager[Iterator[os.DirEntry[str]]]:
                    if Path(path) == blocked:
                        raise PermissionError("simulated unreadable architecture subtree")
                    return scandir(path)

                with (
                    patch.object(os, "scandir", side_effect=scan),
                    self.assertRaisesRegex(
                        PermissionError, "simulated unreadable architecture subtree"
                    ),
                ):
                    checkout_modules()

    def test_architecture_inventory_rejects_symlink_roots(self) -> None:
        for directory in ("src", "tests", "tools"):
            with self.subTest(directory=directory):
                root = self.root / directory
                target = root.with_name(f"outside-{directory}")
                root.rename(target)
                try:
                    root.symlink_to(target, target_is_directory=True)
                    with self.assertRaisesRegex(ValueError, "root must be a real directory"):
                        checkout_modules()
                finally:
                    root.unlink(missing_ok=True)
                    target.rename(root)
        self.assertEqual(checkout_modules(), self.modules)

    def test_architecture_inventory_rejects_linked_files_and_nested_directories(self) -> None:
        target = self.root / "outside"
        target.mkdir()
        file = target / "entry.py"
        file.touch()
        for directory in ("src", "tests", "tools"):
            for name, link_to in (
                ("alias.py", file),
                ("dangling.py", target / "missing.py"),
                ("linked", target),
                ("__pycache__", target),
            ):
                with self.subTest(directory=directory, name=name):
                    link = self.root / directory / name
                    link.symlink_to(link_to, target_is_directory=link_to == target)
                    reason = f"symlink in architecture source inventory: {directory}/{name}"
                    try:
                        with self.assertRaisesRegex(ValueError, re.escape(reason)):
                            checkout_modules()
                    finally:
                        link.unlink()
        self.assertEqual(checkout_modules(), self.modules)

    def test_architecture_inventory_rejects_fifo_named_as_python_source(self) -> None:
        for directory in ("src", "tests", "tools"):
            for name in ("pipe.py", ".py"):
                relative = Path(directory) / name
                with self.subTest(path=relative):
                    fifo = self.root / relative
                    os.mkfifo(fifo)
                    try:
                        reason = re.escape(f"invalid architecture source: {relative}")
                        with self.assertRaisesRegex(ValueError, f"^{reason}$"):
                            checkout_modules()
                    finally:
                        fifo.unlink()
        self.assertEqual(checkout_modules(), self.modules)


class ArchitectureTests(unittest.TestCase):
    modules: ClassVar[Mapping[str, Path]]
    trees: ClassVar[Mapping[str, ast.Module]]
    dependencies: ClassVar[Mapping[str, ImportEdges]]

    @classmethod
    def setUpClass(cls) -> None:
        super().setUpClass()
        # These tests only read the checkout. Temporary inventory fixtures run
        # separately and never reuse this per-run snapshot.
        modules = checkout_modules()
        trees = {
            name: ast.parse(path.read_bytes(), filename=str(path)) for name, path in modules.items()
        }
        cls.modules = modules
        cls.trees = trees
        cls.dependencies = dependency_map(trees)

    @classmethod
    def tearDownClass(cls) -> None:
        del cls.modules, cls.trees, cls.dependencies
        super().tearDownClass()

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
        modules = self.modules
        for name, path in modules.items():
            with self.subTest(module=name):
                initialiser = path.name == "__init__.py"
                if parent := name.rpartition(".")[0]:
                    directory = path.parent.parent if initialiser else path.parent
                    self.assertEqual(modules.get(parent), directory / "__init__.py")
                if initialiser:
                    tree = self.trees[name]
                    docstrings = int(ast.get_docstring(tree, clean=False) is not None)
                    self.assertEqual(
                        len(tree.body), docstrings, "package initialiser executes code"
                    )

    def test_canonical_symbols_are_defined_in_their_owning_modules(self) -> None:
        for suffix, symbols in CANONICAL.items():
            name = f"ip_geofeed.{suffix}"
            with self.subTest(module=name):
                self.assertIn(name, self.modules, "missing canonical module")
                self.assertLessEqual(set(symbols.split()), defined_symbols(self.trees[name]))

    def test_imports_are_qualified_and_acyclic(self) -> None:
        deps = self.dependencies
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

    def test_publication_scheduler_does_not_import_an_executor_or_clock(self) -> None:
        module = "ip_geofeed.publication.schedule"
        self.assertLessEqual(
            {name for _, name in self.dependencies[module]}, {"dataclasses", "enum"}
        )
        self.assertIn(
            module,
            reachable_imports("ip_geofeed.publication.verification", self.dependencies),
        )

    def test_http_retry_after_protocol_is_shared_and_stdlib_only(self) -> None:
        module = "ip_geofeed.networking.protocol"
        self.assertLessEqual(
            {name.partition(".")[0] for _, name in self.dependencies[module]},
            sys.stdlib_module_names,
        )
        for caller in ("ip_geofeed.networking.transport", "ip_geofeed.github.client"):
            with self.subTest(caller=caller):
                self.assertIn(module, {name for _, name in self.dependencies[caller]})

    def test_reference_models_are_independent_and_helpers_are_not_suites(self) -> None:
        names = {"tests.reference." + name for name in ("obligations", "execution", "recovery")}
        self.assertLessEqual(names | {"tests.reference", "tests.support"}, self.modules.keys())
        for module, edges in self.dependencies.items():
            if (
                module == "tests.reference"
                or module == "tests.support"
                or module.startswith(("tests.reference.", "tests.support."))
            ):
                self.assertFalse(
                    any(
                        isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
                        and node.name.startswith("test")
                        for node in ast.walk(self.trees[module])
                    ),
                    f"unregistered test in {module}",
                )
            for _, target in edges:
                with self.subTest(module=module, target=target):
                    root = target.partition(".")[0]
                    if module == "tests.reference" or module.startswith("tests.reference."):
                        self.assertTrue(
                            root in sys.stdlib_module_names or target in names,
                            "reference model depends on the implementation or fixtures",
                        )
                    if root in {"hypothesis", "sortedcontainers", "_hypothesis_globals"}:
                        self.assertTrue(module.startswith("tests."))
                    if module.startswith("tests.") and target in self.modules:
                        self.assertFalse(
                            target.startswith("tests.")
                            and target.rsplit(".", 1)[-1].startswith("test_"),
                            "test module imports cases or fixtures from another test module",
                        )

    def test_migration_manifest_targets_existing_methods_without_renames(self) -> None:
        manifest = ROOT / "docs" / "test-identity-migration.tsv"
        header, *data = manifest.read_text(encoding="utf-8").splitlines()
        self.assertEqual(header, "previous_id\tcurrent_id")
        self.assertTrue(data)
        sources: set[str] = set()
        destinations: set[str] = set()
        for line in data:
            before, after = line.split("\t")
            with self.subTest(before=before, after=after):
                self.assertNotIn(before, sources)
                self.assertNotIn(after, destinations)
                self.assertNotEqual(before, after)
                module, cls, test = after.rsplit(".", 2)
                self.assertTrue(
                    module.startswith(
                        (
                            "tests.unit.",
                            "tests.integration.",
                            "tests.properties.",
                            "tests.contracts.",
                        )
                    )
                )
                self.assertEqual(before.rsplit(".", 1)[-1], test)
                self.assertTrue(
                    any(
                        isinstance(node, ast.ClassDef)
                        and node.name == cls
                        and test in defined_symbols(ast.Module(body=node.body, type_ignores=[]))
                        for node in self.trees[module].body
                    ),
                    "migration destination is missing",
                )
            sources.add(before)
            destinations.add(after)
        self.assertFalse(sources & destinations, "migration IDs must go directly to a final method")

    def test_site_free_commands_only_reach_stdlib_and_checkout_package(self) -> None:
        deps = self.dependencies
        for entry in (
            "ip_geofeed.github.issues",
            "ip_geofeed.operations.maintenance",
            "tools.live_checks",
            "ip_geofeed.operations.inspection",
        ):
            with self.subTest(module=entry):
                self.assertIn(entry, deps)
                roots = {name.partition(".")[0] for name in reachable_imports(entry, deps)}
                allowed = (
                    {"ip_geofeed", "tools"} if entry == "tools.live_checks" else {"ip_geofeed"}
                )
                self.assertEqual(roots - sys.stdlib_module_names - allowed, set())

    def test_offline_validation_and_comparison_do_not_reach_live_adapters(self) -> None:
        deps = self.dependencies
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
        deps = self.dependencies
        for entry in (
            "ip_geofeed.operations.audit",
            "ip_geofeed.operations.publication",
            "tools.live_checks",
        ):
            with self.subTest(entry=entry):
                self.assertIn(entry, deps)
                self.assertNotIn("ip_geofeed.github.issues", reachable_imports(entry, deps))

    def test_source_never_imports_developer_packages_outside_cli_dispatch(self) -> None:
        deps = self.dependencies
        cli = "ip_geofeed.cli"
        cli_tree = self.trees[cli]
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
        for source, path in self.modules.items():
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
        deps = self.dependencies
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

    def test_receipt_validation_is_below_live_adapters_and_the_publisher(self) -> None:
        validation = "ip_geofeed.evidence.validation"
        for consumer in ("tools.live_checks", "ip_geofeed.github.issues"):
            self.assertIn(validation, {module for _, module in self.dependencies[consumer]})
        for source in (validation, "ip_geofeed.evidence.encoding", "ip_geofeed.evidence.receipts"):
            reachable = reachable_imports(source, self.dependencies)
            for module in reachable:
                self.assertTrue(
                    module.partition(".")[0] in sys.stdlib_module_names
                    or module.startswith(("ip_geofeed.evidence.", "ip_geofeed.domain.")),
                    f"{source} depends on {module}",
                )

    def test_receiver_verification_does_not_use_producer_finalisation(self) -> None:
        for source in (
            "evidence.validation",
            "evidence.decoding",
            "evidence.corroboration",
            "evidence.receipts",
            "github.issues",
            "github.reporting",
            "operations.inspection",
        ):
            with self.subTest(source=source):
                self.assertFalse(finalisation_reachable(f"ip_geofeed.{source}", self.dependencies))
        allocation = reachable_imports("ip_geofeed.evidence.registration", self.dependencies)
        self.assertNotIn("ip_geofeed.evidence.operation_findings", allocation)
        self.assertNotIn("ip_geofeed.evidence.route_findings", allocation)

    def test_receiver_finalisation_boundary_catches_direct_and_transitive_imports(self) -> None:
        for imports_encoding in (
            "import ip_geofeed.evidence.encoding",
            "from ip_geofeed.evidence import encoding",
        ):
            graph = dependency_map(
                {
                    "ip_geofeed.github.issues": ast.parse(imports_encoding),
                    "ip_geofeed.github.reporting": ast.parse(
                        "from ip_geofeed.github import issues"
                    ),
                    "ip_geofeed.operations.inspection": ast.parse(
                        "from ip_geofeed.evidence import validation"
                    ),
                    "ip_geofeed.evidence.validation": ast.parse(""),
                    "ip_geofeed.evidence.encoding": ast.parse(""),
                }
            )
            self.assertTrue(finalisation_reachable("ip_geofeed.github.issues", graph))
            self.assertTrue(finalisation_reachable("ip_geofeed.github.reporting", graph))
            self.assertFalse(finalisation_reachable("ip_geofeed.operations.inspection", graph))

    def test_policy_bound_receivers_reach_accepted_inputs_without_discovery(self) -> None:
        for entry in ("tools.live_checks", "ip_geofeed.github.issues"):
            with self.subTest(entry=entry):
                reachable = reachable_imports(entry, self.dependencies)
                self.assertLessEqual(
                    {
                        "ip_geofeed.domain.obligations",
                        "ip_geofeed.geofeed.scope",
                        "ip_geofeed.geofeed.files",
                        "ip_geofeed.geofeed.records",
                    },
                    reachable,
                )
                self.assertFalse(
                    {
                        "ip_geofeed.geofeed.parser",
                        "ip_geofeed.geofeed.geography",
                        "ip_geofeed.authority.discovery",
                        "ip_geofeed.authority.evidence",
                    }
                    & reachable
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
