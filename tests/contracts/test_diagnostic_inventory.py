"""Fail closed on unreviewed diagnostic emitters and transformations."""

import ast
import unittest
from collections import Counter
from collections.abc import Callable, Iterator
from copy import deepcopy
from pathlib import Path
from unittest.mock import patch

from ip_geofeed.evidence import execution_checks, finding_contracts
from tests.reference import diagnostics as spec
from tools.inventory import python_sources

# These exceptions are printed by other commands or used only by the publisher.
# Review the lexical owner and number of sites, not just the module and code.
_LOCAL_ERRORS = {
    "geofeed.files": {
        "git_output": ("base-revision-unavailable",),
        "_require_commit": (
            "base-revision-not-commit",
            "invalid-base-revision",
            "missing-base-revision",
        ),
        "_revision_blob": (
            "base-object-size-mismatch",
            "base-revision-unavailable",
            "invalid-base-object-size",
        ),
    },
    "networking.transport": {
        "validate_github_token": (
            "github-token-missing",
            "github-token-size-limit",
            "github-token-unsafe-header",
        ),
        "_request_bytes": ("invalid-github-api-origin", "invalid-request-header"),
        "Transport.github_exchange": ("invalid-github-api-path", "invalid-github-api-path"),
    },
    "operations.maintenance": {
        "_release_version": ("invalid-release-name", "invalid-release-row", "invalid-release-row"),
        "latest_stable": (
            "duplicate-release-version",
            "inconsistent-release-list",
            "invalid-release-list",
            "malformed-release-json",
            "release-http-status",
        ),
    },
    "github.issues": {
        "publisher_context": (
            "invalid-workflow-repository",
            "invalid-workflow-revision",
            "invalid-workflow-run",
        ),
        "_write_reselected": ("issue-reconciliation-interrupted", "issue-selection-changed"),
        "update": ("issue-reconciliation-interrupted", "workflow-report-window-changed"),
    },
}

_RESERVED_CODES = (
    spec.AUTHORITY_FAILURES
    | spec.ROUTE_FAILURES
    | {
        "delegated-feed-has-no-in-scope-data",
        "feed-http-status",
        "managed-and-delegated-reference-collision",
        "owned-reference-undiscoverable",
        "publication-byte-mismatch",
        "publication-http-status",
        "rdap-geofeed-media-type-missing",
    }
)
_INTERRUPTION_CODES = (
    spec.HTTP_INTERRUPTS
    | spec.API_INTERRUPTS
    | spec.RIPE_INTERRUPTS
    | spec.AUTHORITY_START
    | spec.REGISTRATION_INTERRUPTS
    | spec.URL_INTERRUPTS
    | spec.SWEEP_INTERRUPTS
    | {
        "authority-selection-mismatch",
        "contradictory-rdap-registrants",
        "malformed-bgp-observation",
        "malformed-main-reference",
        "publication-final-check-unavailable",
        "redirect-cycle",
        "stale-bgp-observation",
    }
)

# Review complete dynamic calls, including subjects and flags after the code.
# Repeated entries represent distinct sites and must not collapse into one.
_DYNAMIC = {
    "authority.discovery": (
        "report.add(_STAGE, 'incomplete', code)",
        "report.add(_STAGE, 'incomplete', code, prefix)",
        "self.report.add(_STAGE, 'failure', 'lease-' + lease, self.prefix)",
    ),
    "domain.reports": (
        "Finding('rpki', 'incomplete', RPKI_EVIDENCE_MISSING)",
        "Finding('rpki', 'incomplete', RPKI_FINDING_CONTRADICTION)",
        "Finding(stage, 'incomplete', FINDING_LIMIT)",
        "Finding(stage, severity, code, safe_prefix)",
        "self.add('rpki', 'failure', code, route)",
        "self.add('rpki', 'incomplete', code, route)",
    ),
    "evidence.decoding": ("Finding(stage, cast('ReportSeverity', severity), code, prefix)",),
    "evidence.encoding": (
        "Finding('authority', 'failure', REFERENCE_COLLISION)",
        "Finding(stage, 'incomplete', code)",
        "Finding(stage, 'incomplete', code)",
        "_mark(rows, _evidence_stage(snapshot), RECEIPTS_UNAVAILABLE)",
        "_mark(rows, _evidence_stage(snapshot), RECEIPTS_UNAVAILABLE)",
        "_mark(rows, _evidence_stage(snapshot), SIZE_LIMIT)",
        "_mark(rows, removed.stage, FINDING_LIMIT)",
        "_mark(rows, removed.stage, SIZE_LIMIT)",
    ),
    "evidence.execution_checks": ("Finding('currency', 'superseded', _SUPERSEDED)",),
    "geofeed.files": ("InputError(different)", "InputError(unavailable, severity='incomplete')"),
    "geofeed.scope": (
        "InputError(CANDIDATE_DELEGATION_CONFLICT)",
        "InputError(CANDIDATE_SCOPE_LIMIT, severity='incomplete')",
    ),
    "operations.audit": (
        "report.add('bgp', 'incomplete', exc.code if isinstance(exc, FetchError) else 'network-io-unavailable')",
        "report.add('feeds', 'incomplete', exc.code, choices[0].prefix, work_id=url)",
        "report.add('feeds', 'warning', code, choices[0].prefix, work_id=choices[0].url)",
        "report.add('feeds', exc.severity, 'fetched-' + exc.code, choices[0].prefix, work_id=url)",
    ),
    "operations.publication": (
        "report.add('authority', 'incomplete', exc.code)",
        "report.add('input', 'incomplete', exc.code)",
        "report.add('input', 'warning', code)",
        "report.add('input', exc.severity, exc.code)",
    ),
    "publication.verification": (
        "_PollResult('incomplete', exc.code)",
        "_PollResult('incomplete', exc.code, byte_mismatch=byte_mismatch)",
        "_PollResult(exc.severity, 'managed-' + exc.code, delay, byte_mismatch=exc.severity == 'incomplete')",
        "self.report.add('authority', 'incomplete', exc.code)",
        "self.report.add('currency', 'incomplete', exc.code)",
        "self.report.add(_STAGE, 'incomplete', exc.code)",
        "self.report.add(_STAGE, severity, verdict.code, work_id=url)",
    ),
}

_FINDING_CONSTANTS = {
    "CANDIDATE_DELEGATION_CONFLICT": "candidate-delegation-conflict",
    "CANDIDATE_SCOPE_LIMIT": "candidate-scope-limit",
    "EMPTY_BGP": "no-observed-origin-routes",
    "FINDING_LIMIT": "finding-limit",
    "NO_MANAGED": "no-managed-publications",
    "OWNED_UNDISCOVERABLE": "owned-reference-undiscoverable",
    "RPKI_EVIDENCE_MISSING": "rpki-evidence-missing",
    "RPKI_FINDING_CONTRADICTION": "rpki-finding-contradiction",
    "SIZE_LIMIT": "report-size-limit",
}
_OTHER_CONSTANTS = {
    "domain.retention": {
        "RECEIPTS_UNAVAILABLE": "receipt-evidence-unavailable",
        "REFERENCE_COLLISION": "managed-and-delegated-reference-collision",
    },
    "evidence.execution_checks": {"_SUPERSEDED": "main-revision-superseded"},
}
_LEASE_STATES = frozenset({"valid", "irr", "invalid", "no-irr", "no-route"})
_STAGE_ALIASES = {"authority.discovery": "authority", "publication.verification": "publication"}
_LITERAL_POLL_RESULTS = frozenset(
    {
        ("incomplete", "network-io-unavailable", False),
        ("failure", "publication-http-status", False),
        ("failure", "publication-byte-mismatch", False),
    }
)


def _string(node: ast.AST) -> str | None:
    return node.value if isinstance(node, ast.Constant) and isinstance(node.value, str) else None


def _sinks(tree: ast.AST) -> Iterator[tuple[ast.Call, str, int]]:
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        sink = ast.unparse(node.func)
        if sink in {"InputError", "FetchError", "warnings.append"}:
            yield node, sink, 0
        elif sink in {"Finding", "_mark"} or _report_add(node):
            yield node, sink, 2
        elif sink == "_PollResult" and not _successful_poll(node):
            yield node, sink, 1


def _report_add(call: ast.Call) -> bool:
    # A plain Set.add is not a report call. Require review of other shapes,
    # including keywords and unpacking, regardless of the receiver spelling.
    return (
        isinstance(call.func, ast.Attribute)
        and call.func.attr == "add"
        and (bool(call.keywords) or len(call.args) != 1 or isinstance(call.args[0], ast.Starred))
    )


def _successful_poll(call: ast.Call) -> bool:
    return (
        len(call.args) == 1
        and _string(call.args[0]) == "pass"
        and all(kw.arg == "cache_delay" for kw in call.keywords)
    )


def _supported_call_shape(call: ast.Call, sink: str, index: int) -> bool:
    # Keep known positional sinks small. A new keyword or forwarding shape
    # must be reviewed rather than silently dropping it from the inventory.
    allowed_keywords = {
        "InputError": {"line", "severity"},
        "FetchError": {"transient"},
        "_PollResult": {"byte_mismatch", "cache_delay"},
    }.get(sink, {"work_id"} if _report_add(call) else set())
    return (
        len(call.args) > index
        and not any(isinstance(arg, ast.Starred) for arg in call.args)
        and all(kw.arg in allowed_keywords for kw in call.keywords)
    )


def _stage_field(expr: ast.expr, stage_alias: str | None) -> str | None:
    if isinstance(expr, ast.Name) and expr.id == "_STAGE":
        return stage_alias
    return _string(expr)


def _literal_placement(call: ast.Call, sink: str, stage_alias: str | None) -> bool:
    if sink == "Finding" or _report_add(call):
        return (
            _stage_field(call.args[0], stage_alias) is not None
            and _string(call.args[1]) is not None
        )
    return sink != "_PollResult" or _string(call.args[0]) is not None


def _literal_code(call: ast.Call, sink: str, index: int) -> str | None:
    if not _supported_call_shape(call, sink, index):
        return None
    expr = call.args[index]
    if sink == "warnings.append" and isinstance(expr, ast.Tuple) and expr.elts:
        expr = expr.elts[0]
    return _string(expr)


def _local_error_sites(tree: ast.AST, codes: set[str]) -> Counter[tuple[str, str]]:
    parents = {child: node for node in ast.walk(tree) for child in ast.iter_child_nodes(node)}
    sites: Counter[tuple[str, str]] = Counter()
    for call, sink, index in _sinks(tree):
        code = _literal_code(call, sink, index)
        if code is None or code not in codes:
            continue
        owner: list[str] = []
        node: ast.AST = call
        while node in parents:
            node = parents[node]
            if isinstance(node, (ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
                owner.append(node.name)
            elif isinstance(node, ast.Lambda):
                owner.append("<lambda>")
        sites[(".".join(reversed(owner)), code)] += 1
    return sites


def _inventory(tree: ast.AST, stage_alias: str | None = None) -> tuple[set[str], Counter[str]]:
    literals: set[str] = set()
    dynamic: Counter[str] = Counter()
    for call, sink, index in _sinks(tree):
        if (code := _literal_code(call, sink, index)) is not None and _literal_placement(
            call, sink, stage_alias
        ):
            literals.add(code)
            continue
        dynamic[ast.unparse(call)] += 1
    return literals, dynamic


def _function(tree: ast.AST, name: str) -> ast.FunctionDef:
    return next(
        node for node in ast.walk(tree) if isinstance(node, ast.FunctionDef) and node.name == name
    )


def _assigned_value(tree: ast.AST, name: str) -> ast.expr:
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign) and any(
            isinstance(target, ast.Name) and target.id == name for target in node.targets
        ):
            return node.value
        if (
            isinstance(node, ast.AnnAssign)
            and isinstance(node.target, ast.Name)
            and node.target.id == name
            and node.value is not None
        ):
            return node.value
    raise AssertionError(f"missing assignment of {name}")


def _strings(tree: ast.AST) -> set[str]:
    return {value for node in ast.walk(tree) if (value := _string(node)) is not None}


def _literal_claims(
    tree: ast.AST, *, stage_alias: str | None
) -> Iterator[tuple[str, str, str, bool]]:
    for call, sink, index in _sinks(tree):
        if not (
            (sink == "Finding" or _report_add(call)) and _supported_call_shape(call, sink, index)
        ):
            continue
        stage_expr, severity_expr, code_expr = call.args[:3]
        stage = _stage_field(stage_expr, stage_alias)
        severity, code = _string(severity_expr), _string(code_expr)
        if stage is not None and severity is not None and code is not None:
            # Only omission or literal None proves a prefixless emission.
            # A variable is fine for an optional subject, not a forbidden one.
            subject = call.args[3] if len(call.args) >= 4 else ast.Constant(None)
            yield (
                stage,
                severity,
                code,
                not (isinstance(subject, ast.Constant) and subject.value is None),
            )


def _unreviewed_claims(
    tree: ast.AST, stage_alias: str | None = None
) -> set[tuple[str, str, str, bool]]:
    placements = spec.rules()
    return {
        (stage, severity, code, subject)
        for stage, severity, code, subject in _literal_claims(tree, stage_alias=stage_alias)
        if not any(
            (rule.stage, rule.severity) == (stage, severity)
            and (not subject or rule.subject != "none")
            for rule in placements.get(code, ())
        )
    }


def _poll_retag(call: ast.Call) -> bool | None:
    keyword = next((kw.value for kw in call.keywords if kw.arg == "byte_mismatch"), None)
    positional = call.args[3:]
    if len(positional) > 1 or (positional and keyword is not None):
        return None  # Not a reviewed call shape.
    value = positional[0] if positional else keyword
    if value is None:
        return False
    return (
        value.value if isinstance(value, ast.Constant) and isinstance(value.value, bool) else None
    )


def _unreviewed_literal_polls(tree: ast.AST) -> set[str]:
    unreviewed = set()
    for call, sink, index in _sinks(tree):
        if sink != "_PollResult" or not _supported_call_shape(call, sink, index):
            continue
        outcome, code = _string(call.args[0]), _string(call.args[1])
        if (
            outcome is not None
            and code is not None
            and (outcome, code, _poll_retag(call)) not in _LITERAL_POLL_RESULTS
        ):
            unreviewed.add(ast.unparse(call))
    return unreviewed


def _expanded_claims() -> Iterator[tuple[str, spec.Rule]]:
    # These are producer transformations, not a second complete receiver
    # catalogue. The sources and the rules they must reach are checked separately.
    for code in spec.CSV_FAILURES | spec.CSV_LIMITS:
        limit = code in spec.CSV_LIMITS
        yield (
            f"fetched-{code}",
            spec.Rule("feeds", "incomplete" if limit else "failure", "public-or-redacted"),
        )
        yield (
            f"managed-{code}",
            spec.Rule("publication", "warning" if limit else "failure", "public-or-redacted"),
        )
    for code in spec.ACCEPTED_INPUT_CODES:
        yield (
            code,
            spec.Rule(
                "input",
                "incomplete" if code.startswith("accepted-") else "failure",
                "none",
                "publication",
            ),
        )
    for suffix in _LEASE_STATES - {"valid", "irr"}:
        yield f"lease-{suffix}", spec.Rule("authority", "failure", "public-or-redacted")
    for codes in spec.RPKI_CODES.values():
        for code in codes:
            yield code, spec.Rule("rpki", "failure", "public-or-redacted")


def _missing_placements(model: dict[str, frozenset[spec.Rule]]) -> set[tuple[str, spec.Rule]]:
    return {(code, rule) for code, rule in _expanded_claims() if rule not in model.get(code, ())}


class DiagnosticInventoryTests(unittest.TestCase):
    trees: dict[str, ast.Module]

    @classmethod
    def setUpClass(cls) -> None:
        checkout = Path(__file__).resolve().parents[2]
        root = checkout / "src" / "ip_geofeed"
        cls.trees = {
            ".".join(path.relative_to(root).with_suffix("").parts): ast.parse(
                path.read_text(encoding="utf-8")
            )
            for path in sorted(
                python_sources(root, label="diagnostic source", relative_to=checkout)
            )
        }

    def test_diagnostic_inventory_propagates_source_walk_errors(self) -> None:
        def partial_walk(
            root: Path, *, on_error: Callable[[OSError], None]
        ) -> Iterator[tuple[Path, list[str], list[str]]]:
            yield root, [], ["__init__.py"]
            on_error(PermissionError("synthetic unreadable subtree"))

        with (
            patch.object(Path, "walk", autospec=True, side_effect=partial_walk),
            self.assertRaisesRegex(PermissionError, "synthetic unreadable subtree"),
        ):
            type(self).setUpClass()

    def test_emitted_diagnostics_and_dynamic_paths_are_reviewed(self) -> None:
        contract = set(spec.rules())
        actual_dynamic = {}
        for module, tree in self.trees.items():
            literals, dynamic = _inventory(tree, _STAGE_ALIASES.get(module))
            local = Counter(
                (owner, code)
                for owner, codes in _LOCAL_ERRORS.get(module, {}).items()
                for code in codes
            )
            local_codes = {code for _, code in local}
            with self.subTest(module=module):
                self.assertLessEqual(literals, contract | local_codes)
                if local:
                    sites = _local_error_sites(tree, local_codes)
                    self.assertEqual((sites - local, local - sites), (Counter(), Counter()))
            if dynamic:
                actual_dynamic[module] = dynamic
        self.assertEqual(
            actual_dynamic, {module: Counter(paths) for module, paths in _DYNAMIC.items()}
        )

    def test_literal_emissions_keep_their_reviewed_stage_and_severity(self) -> None:
        for module, tree in self.trees.items():
            with self.subTest(module=module):
                alias = _STAGE_ALIASES.get(module)
                if alias is not None:
                    self.assertEqual(_string(_assigned_value(tree, "_STAGE")), alias)
                self.assertEqual(_unreviewed_claims(tree, alias), set())

    def test_literal_poll_results_keep_their_reviewed_outcomes_and_severities(self) -> None:
        self.assertEqual(_unreviewed_literal_polls(self.trees["publication.verification"]), set())

    def test_parser_emissions_cover_each_fatal_limit_and_advisory_code(self) -> None:
        actual = {"failure": set[str](), "incomplete": set[str](), "warning": set[str]()}
        for name in ("geofeed.records", "geofeed.parser"):
            for call, sink, _ in _sinks(self.trees[name]):
                if sink == "InputError":
                    severity = next(
                        (_string(kw.value) for kw in call.keywords if kw.arg == "severity"),
                        "failure",
                    )
                    codes, _ = _inventory(call)
                    self.assertIn(severity, actual)
                    if severity is not None:
                        actual[severity].update(codes)
                elif sink == "warnings.append":
                    codes, _ = _inventory(call)
                    actual["warning"].update(codes)
        self.assertEqual(
            actual,
            {
                "failure": spec.CSV_FAILURES,
                "incomplete": spec.CSV_LIMITS,
                "warning": spec.CSV_ADVISORIES,
            },
        )

    def test_dynamic_origin_families_and_publication_severity_conversion(self) -> None:
        accepted = _function(self.trees["geofeed.files"], "require_accepted_inputs")
        alternatives = next(node.iter for node in ast.walk(accepted) if isinstance(node, ast.For))
        self.assertEqual(_strings(alternatives), spec.ACCEPTED_INPUT_CODES)
        lease = _function(self.trees["authority.authorisation"], "supporting_route")
        statuses: set[str] = set()
        for node in ast.walk(lease):
            if isinstance(node, ast.Return) and node.value is not None:
                statuses.update(_strings(node.value))
        self.assertEqual(statuses, _LEASE_STATES)
        for module, owner, expression in (
            (
                "operations.audit",
                "_evaluate_feed",
                "report.add('feeds', exc.severity, 'fetched-' + exc.code, choices[0].prefix, work_id=url)",
            ),
            (
                "publication.verification",
                "_read",
                "_PollResult(exc.severity, 'managed-' + exc.code, delay, byte_mismatch=exc.severity == 'incomplete')",
            ),
            (
                "authority.discovery",
                "_authorised",
                "self.report.add(_STAGE, 'failure', 'lease-' + lease, self.prefix)",
            ),
        ):
            with self.subTest(owner=owner):
                _, paths = _inventory(
                    _function(self.trees[module], owner), _STAGE_ALIASES.get(module)
                )
                self.assertIn(expression, paths)
        record = _function(self.trees["publication.verification"], "_record")
        self.assertEqual(
            sum(
                isinstance(node, ast.Name)
                and node.id == "severity"
                and isinstance(node.ctx, (ast.Store, ast.Del))
                for node in ast.walk(record)
            ),
            1,
            "_record must assign severity exactly once",
        )
        self.assertEqual(
            ast.unparse(_assigned_value(record, "severity")),
            "'warning' if verdict.byte_mismatch else verdict.outcome",
        )

    def test_rpki_result_mapping_has_exact_known_diagnostic_origins(self) -> None:
        self.assertEqual(
            ast.literal_eval(
                _assigned_value(self.trees["operations.audit"], "_RPKI_FAILURE_CODES")
            ),
            spec.RPKI_CODES,
        )

    def test_public_diagnostic_constants_keep_their_reviewed_values(self) -> None:
        for module, expected in (
            ("domain.findings", _FINDING_CONSTANTS),
            *_OTHER_CONSTANTS.items(),
        ):
            with self.subTest(module=module):
                tree = self.trees[module]
                self.assertEqual(
                    {name: _string(_assigned_value(tree, name)) for name in expected},
                    expected,
                )

    def assert_complete_model(self, model: dict[str, frozenset[spec.Rule]]) -> None:
        # Decoder-side re-use of constants does not provide a new origin. The
        # two receiver-only forms in the sink list just reconstruct evidence.
        codes = set(_FINDING_CONSTANTS.values())
        codes.update(code for origins in _OTHER_CONSTANTS.values() for code in origins.values())
        codes.update(code for code, _ in _expanded_claims())
        for module, tree in self.trees.items():
            literals, _ = _inventory(tree, _STAGE_ALIASES.get(module))
            local = {code for values in _LOCAL_ERRORS.get(module, {}).values() for code in values}
            codes.update(literals - local)
        self.assertEqual(codes, set(model))
        self.assertEqual(_missing_placements(model), set())

    def test_every_reviewed_producer_output_reaches_the_receiver_matrix(self) -> None:
        self.assert_complete_model(spec.rules())

    def test_receiver_vocabularies_match_the_reviewed_model(self) -> None:
        model = spec.rules()
        self.assertSetEqual(set(execution_checks._RESERVED_FINDINGS), _RESERVED_CODES)
        self.assertEqual(
            execution_checks._RESERVED_FINDINGS,
            {code: (rule.stage, rule.severity) for code in _RESERVED_CODES for rule in model[code]},
        )
        self.assertSetEqual(set(finding_contracts._INTERRUPTION_STAGES), _INTERRUPTION_CODES)
        self.assertEqual(
            finding_contracts._INTERRUPTION_STAGES,
            {code: frozenset(rule.stage for rule in model[code]) for code in _INTERRUPTION_CODES},
        )
        for actual, expected in (
            (execution_checks._INPUT_FAILURES, spec.CSV_FAILURES | spec.ADMISSION_FAILURES),
            (execution_checks._UNREADABLE, spec.CSV_LIMITS | spec.ADMISSION_INTERRUPTS),
            (execution_checks._REVISION_INPUT_CODES, spec.ACCEPTED_INPUT_CODES),
            (
                execution_checks._AUTHORITY_INFO,
                spec.REGISTRATION_NOTES | {"geofeed-signature-not-verified"},
            ),
            (finding_contracts.PARSE_WARNINGS, spec.CSV_ADVISORIES),
            (finding_contracts._FETCHED_FATAL, {f"fetched-{code}" for code in spec.CSV_FAILURES}),
            (finding_contracts._FETCHED_LIMITS, {f"fetched-{code}" for code in spec.CSV_LIMITS}),
            (finding_contracts._MANAGED_FATAL, {f"managed-{code}" for code in spec.CSV_FAILURES}),
            (
                finding_contracts.MANAGED_PARSE_LIMITS,
                {f"managed-{code}" for code in spec.CSV_LIMITS},
            ),
            (
                finding_contracts._PREFIXLESS_INTERRUPTS,
                spec.AUTHORITY_START
                | spec.SWEEP_INTERRUPTS
                | {"authority-selection-mismatch", "publication-final-check-unavailable"},
            ),
        ):
            self.assertSetEqual(set(actual), set(expected))

    def test_inventory_detects_receiver_only_vocabulary_growth(self) -> None:
        check = self.test_receiver_vocabularies_match_the_reviewed_model
        check()
        with (
            patch.dict(
                execution_checks._RESERVED_FINDINGS, {"future-feed-failure": ("feeds", "failure")}
            ),
            self.assertRaisesRegex(AssertionError, "future-feed-failure"),
        ):
            check()
        for attribute in (
            "_FETCHED_FATAL",
            "_FETCHED_LIMITS",
            "_MANAGED_FATAL",
            "MANAGED_PARSE_LIMITS",
            "_PREFIXLESS_INTERRUPTS",
        ):
            with (
                self.subTest(attribute=attribute),
                patch.object(
                    finding_contracts,
                    attribute,
                    getattr(finding_contracts, attribute) | {"future-csv-code"},
                ),
                self.assertRaisesRegex(AssertionError, "future-csv-code"),
            ):
                check()
        with (
            patch.dict(
                finding_contracts._INTERRUPTION_STAGES, {"future-feed-stop": frozenset({"feeds"})}
            ),
            self.assertRaisesRegex(AssertionError, "future-feed-stop"),
        ):
            check()

    def test_inventory_controls_detect_omitted_dynamic_codes_and_placements(self) -> None:
        complete = spec.rules()
        self.assert_complete_model(complete)
        for missing in (
            {"managed-" + code for code in spec.CSV_FAILURES | spec.CSV_LIMITS},
            spec.ROUTE_FAILURES,
            {"finding-limit"},
        ):
            with self.subTest(missing=missing), self.assertRaises(AssertionError):
                self.assert_complete_model(
                    {code: rules for code, rules in complete.items() if code not in missing}
                )
        policy = "accepted-policy-unavailable"
        incomplete = complete | {
            policy: frozenset({spec.Rule("input", "incomplete", "none", "audit")})
        }
        with self.assertRaises(AssertionError):
            self.assert_complete_model(incomplete)

    def test_inventory_controls_require_review_of_new_call_shapes(self) -> None:
        for expression in (
            "audit_report.add(stage='rpki', severity='failure', code='unknown-code')",
            "audit_report.add('rpki', severity='failure', code='unknown-code')",
            "audit_report.add(*fields)",
            "audit_report.add(**fields)",
            "audit_report.add(stage, 'failure', 'rpki-invalid-asn')",
            "audit_report.add('rpki', severity, 'rpki-invalid-asn')",
            "Finding(stage='rpki', severity='failure', code='unknown-code')",
            "_PollResult(outcome='failure', code='unknown-code')",
            "_mark(rows, **fields)",
            "report.add('authority', 'info', 'geofeed-signature-not-verified', prefix=required[0])",
        ):
            with self.subTest(expression=expression):
                literals, dynamic = _inventory(ast.parse(expression))
                self.assertEqual(literals, set())
                self.assertEqual(dynamic, Counter({expression: 1}))

    def test_emission_inventory_detects_a_new_literal_and_a_changed_transform(self) -> None:
        changed = ast.parse(
            'report.add("feeds", "warning", "undocumented-parser-note")\n'
            'report.add("feeds", exc.severity, "audit-" + exc.code)\n'
        )
        literals, dynamic = _inventory(changed)
        self.assertEqual(literals - spec.rules().keys(), {"undocumented-parser-note"})
        self.assertEqual(
            dynamic - Counter(_DYNAMIC["operations.audit"]),
            Counter({"report.add('feeds', exc.severity, 'audit-' + exc.code)": 1}),
        )

    def test_inventory_controls_detect_dynamic_trailing_arguments_and_dropped_sites(self) -> None:
        check = type(self)("test_emitted_diagnostics_and_dynamic_paths_are_reviewed")
        check.trees = self.trees
        check.debug()
        for module, old, new in (
            (
                "publication.verification",
                "_PollResult('incomplete', exc.code)",
                "_PollResult('incomplete', exc.code, 0, True)",
            ),
            (
                "domain.reports",
                "Finding('rpki', 'incomplete', RPKI_EVIDENCE_MISSING)",
                "Finding('rpki', 'incomplete', RPKI_EVIDENCE_MISSING, '8.8.8.0/24')",
            ),
            (
                "evidence.encoding",
                "_mark(rows, _evidence_stage(snapshot), RECEIPTS_UNAVAILABLE)",
                "None",
            ),
        ):
            with self.subTest(module=module):
                source = ast.unparse(self.trees[module])
                self.assertIn(old, source)
                check.trees = self.trees | {module: ast.parse(source.replace(old, new, 1))}
                with self.assertRaises(AssertionError):
                    check.debug()

    def test_inventory_controls_require_local_error_owner_and_multiplicity(self) -> None:
        module = "networking.transport"
        check = type(self)("test_emitted_diagnostics_and_dynamic_paths_are_reviewed")
        check.trees = self.trees
        check.debug()
        for owner in ("operation", "_request_bytes"):
            with self.subTest(owner=owner):
                tree = deepcopy(self.trees[module])
                fn = _function(tree, owner)
                fn.body[:0] = ast.parse("raise FetchError('invalid-request-header')").body
                check.trees = self.trees | {module: tree}
                with self.assertRaisesRegex(AssertionError, "invalid-request-header"):
                    check.debug()

    def test_inventory_controls_detect_aliased_emission_and_moved_stage(self) -> None:
        original = (
            "audit_report = report\n"
            "audit_report.add('bgp', 'warning', 'no-observed-origin-routes')\n"
            "present.add('unrelated collection item')\n"
        )
        self.assertEqual(_unreviewed_claims(ast.parse(original)), set())
        for old, new, finding in (
            ("'bgp'", "'rpki'", ("rpki", "warning", "no-observed-origin-routes", False)),
            (
                "'no-observed-origin-routes'",
                "'unknown-code'",
                ("bgp", "warning", "unknown-code", False),
            ),
        ):
            with self.subTest(changed=new):
                self.assertEqual(
                    _unreviewed_claims(ast.parse(original.replace(old, new))), {finding}
                )

    def test_inventory_controls_detect_forbidden_finding_subjects(self) -> None:
        code = "geofeed-signature-not-verified"
        for sink, stage in (("report.add", "_STAGE"), ("Finding", "'authority'")):
            call = f"{sink}({stage}, 'info', {code!r}"
            for suffix in (")", ", None)"):
                with self.subTest(sink=sink, suffix=suffix):
                    self.assertEqual(
                        _unreviewed_claims(ast.parse(call + suffix), "authority"), set()
                    )
            for subject in ("'8.8.8.0/24'", "required[0]"):
                with self.subTest(sink=sink, subject=subject):
                    self.assertEqual(
                        _unreviewed_claims(ast.parse(f"{call}, {subject})"), "authority"),
                        {("authority", "info", code, True)},
                    )
        optional = "report.add('authority', 'failure', 'lease-invalid', prefix_for_query)"
        self.assertEqual(_unreviewed_claims(ast.parse(optional)), set())

    def test_inventory_controls_detect_retagged_literal_poll_results(self) -> None:
        for expression in (
            "_PollResult('pass', cache_delay=delay)",
            "_PollResult('incomplete', 'network-io-unavailable')",
            "_PollResult('failure', 'publication-http-status', delay)",
            "_PollResult('failure', 'publication-byte-mismatch', delay, byte_mismatch=False)",
        ):
            with self.subTest(control=expression):
                self.assertEqual(_unreviewed_literal_polls(ast.parse(expression)), set())
        for expression in (
            "_PollResult('incomplete', 'publication-byte-mismatch', delay)",
            "_PollResult('failure', 'publication-byte-mismatch', delay, byte_mismatch=True)",
            "_PollResult('failure', 'publication-byte-mismatch', delay, True)",
            "_PollResult('failure', 'publication-byte-mismatch', delay, byte_mismatch=maybe)",
        ):
            with self.subTest(mutant=expression):
                self.assertEqual(_unreviewed_literal_polls(ast.parse(expression)), {expression})

    def test_inventory_controls_detect_changed_constant_and_rpki_result(self) -> None:
        mutations = (
            (
                "operations.audit",
                "rpki-invalid-length",
                "new-diagnostic",
                "test_rpki_result_mapping_has_exact_known_diagnostic_origins",
            ),
            (
                "domain.findings",
                "report-size-limit",
                "report-size-guard",
                "test_public_diagnostic_constants_keep_their_reviewed_values",
            ),
        )
        for module, old, new, check in mutations:
            with self.subTest(module=module):
                original = self.trees[module]
                case = type(self)(check)
                case.trees = self.trees
                case.debug()
                case.trees = self.trees | {
                    module: ast.parse(ast.unparse(original).replace(old, new))
                }
                with self.assertRaises(AssertionError):
                    case.debug()

    def test_inventory_controls_detect_publication_severity_overwrite(self) -> None:
        module = "publication.verification"
        check = type(self)("test_dynamic_origin_families_and_publication_severity_conversion")
        check.trees = self.trees
        check.debug()
        tree = deepcopy(self.trees[module])
        branch = _function(tree, "_record").body[-1]
        assert isinstance(branch, ast.If) and isinstance(branch.body[0], ast.Assign)
        branch.body[1:1] = ast.parse("severity = verdict.outcome").body
        check.trees = self.trees | {module: tree}
        with self.assertRaisesRegex(AssertionError, "_record must assign severity exactly once"):
            check.debug()
