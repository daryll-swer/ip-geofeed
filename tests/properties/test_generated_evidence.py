"""Finite and generated comparisons between a set-based oracle and v4."""

import os
import unittest
from base64 import b64decode
from dataclasses import replace
from datetime import datetime, timedelta
from hashlib import sha256
from ipaddress import ip_network
from itertools import product
from pathlib import Path
from struct import iter_unpack, pack
from unittest.mock import Mock, patch

from hypothesis import strategies as st
from hypothesis.stateful import (
    RuleBasedStateMachine,
    invariant,
    precondition,
    rule,
    run_state_machine_as_test,
)

from ip_geofeed.domain.common import object_fields
from ip_geofeed.domain.reports import Report, StageReason
from ip_geofeed.evidence.decoding import decode_report
from ip_geofeed.evidence.encoding import finalise_report
from ip_geofeed.evidence.validation import assess_report
from ip_geofeed.github import issues
from tests.reference import execution, obligations, recovery
from tests.reference.execution import Event
from tests.support import wire
from tests.support.fixtures import complete_work, report_fixture
from tests.support.generative import PROFILE, examples, state_rule
from tests.support.model_wire import production_scope, snapshot
from tools import live_checks

MODES: tuple[wire.Mode, ...] = ("audit", "publication")


def scenario(
    ipv6: bool, width: int, slots: set[int], nested: bool, separate: bool
) -> tuple[tuple[str, ...], tuple[str, ...]]:
    base = ip_network("2001:4860:8::/120" if ipv6 else "8.8.8.0/24")
    addr = base.network_address
    bits = base.max_prefixlen
    parent = str(ip_network((addr, bits - width)))
    child = str(ip_network((addr, bits - width + 1)))
    candidates = (parent, child) if nested else (parent,)
    point = 2**width
    selections = {slot % point for slot in slots}
    if separate:
        selections.add(point)
    policy = tuple(str(ip_network((addr + slot, bits))) for slot in sorted(selections))
    return candidates, policy


def reference_cells(
    scope: obligations.Scope, groups: int, absent: frozenset[str] = frozenset()
) -> list[obligations.Cell]:
    cells: list[obligations.Cell] = []
    kinds: tuple[obligations.Kind, ...] = ("managed", "delegated")
    for prefix, spans in sorted(scope.partitions.items()):
        for kind, intervals in zip(kinds, spans, strict=True):
            for interval in intervals:
                group = f"{kind}-{len(cells) % groups}"
                if prefix in absent and kind == "managed":
                    cells.append(obligations.Cell(prefix, interval, kind, "absent"))
                else:
                    cells.append(obligations.Cell(prefix, interval, kind, "reference", group))
    return cells


def _optimistic_report(
    mode: wire.Mode, scope: obligations.Scope, changed: obligations.Discovery
) -> wire.Object:
    """Keep the altered incidence but falsely claim complete authority work."""
    document = snapshot(mode, scope, changed)
    receipt = object_fields(document["receipts"])
    selected = {
        (word >> 22, (word >> 13) & 511)
        for (word,) in iter_unpack("!I", b64decode(str(receipt["selections"])))
    }
    missing = (
        pack("!HH", i, j)
        for i, prefix in enumerate(scope.ordered)
        for j in range(sum(map(len, scope.partitions[prefix])))
        if (i, j) not in selected
    )
    receipt["absent_sha256"] = sha256(b"".join(missing)).hexdigest()
    if mode == "publication" and not changed.managed:
        stages = object_fields(document["stages"])
        stages["publication"] = wire.execution("skipped", "no-managed-urls", 0, 0, 0)
        document.update(
            stages=stages,
            outcome="warning",
            findings=[
                {"stage": "publication", "severity": "warning", "code": "no-managed-publications"}
            ],
        )
    return document | {"receipts": receipt}


class GeneratedEvidenceTests(unittest.TestCase):
    def test_hypothesis_uses_tooling_storage_and_deterministic_settings(self) -> None:
        location = Path(os.environ["HYPOTHESIS_STORAGE_DIRECTORY"])
        self.assertEqual(location, Path(__file__).resolve().parents[2] / ".tooling" / "hypothesis")
        self.assertTrue(PROFILE.derandomize)
        self.assertIsNone(PROFILE.database)

    def check_partition(self, model: obligations.Scope, label: str) -> None:
        query = ip_network(label)
        policy = tuple(ip_network(d) for d in model.delegations)
        # Enumerate addresses only in the small bounded synthetic domains.
        expected = {int(address) for address in query if any(address in p for p in policy)}
        managed, delegated = model.partitions[label]
        self.assertEqual({item for a, b in delegated for item in range(a, b)}, expected)
        self.assertEqual(
            {item for a, b in managed for item in range(a, b)},
            {int(address) for address in query} - expected,
        )

    def compare_partitions(self, model: obligations.Scope) -> None:
        actual = production_scope(model)
        self.assertEqual(frozenset(map(str, actual.required_prefixes)), model.required)
        self.assertEqual(tuple(str(part.prefix) for part in actual.partitions), model.ordered)
        self.assertEqual(frozenset(map(str, actual.explicit_delegation_conflicts)), model.conflicts)
        for part in actual.partitions:
            self.check_partition(model, str(part.prefix))
            self.assertEqual(
                tuple(
                    tuple((s.first, s.last + 1) for s in spans)
                    for spans in (part.managed, part.delegated)
                ),
                model.partitions[str(part.prefix)],
            )

    def test_finite_two_family_scope_matrix(self) -> None:
        for ipv6, mask, nested, separate in product(
            (False, True), range(16), (False, True), (False, True)
        ):
            model = obligations.derive(
                *scenario(ipv6, 2, {i for i in range(4) if mask & 1 << i}, nested, separate)
            )
            self.compare_partitions(model)

    def test_scope_partitions_and_v3_receivers_agree_for_actual_groupings(self) -> None:
        examples(
            st.tuples(
                st.booleans(),
                st.integers(3, 7),
                st.sets(st.integers(0, 127), max_size=28),
                st.booleans(),
                st.booleans(),
                st.integers(1, 32),
            ),
            lambda case: self.check_scope_case(*case),
        )

    def check_scope_case(
        self, ipv6: bool, width: int, slots: set[int], nested: bool, separate: bool, groups: int
    ) -> None:
        model = obligations.derive(*scenario(ipv6, width, slots, nested, separate))
        self.compare_partitions(model)
        cells = reference_cells(model, groups)
        result = obligations.classify(model, cells)
        self.assertEqual(result.evaluated, model.required)
        inputs = production_scope(model)
        for mode in MODES:
            # A clean pass requires managed work in publication and, if any
            # managed cells exist, neither mode may mistake them for denials.
            if not result.managed:
                continue
            document = snapshot(mode, model, result)
            raw = wire.encode(document)
            self.assertEqual(
                live_checks._validated_report(
                    wire.child_output(raw),
                    mode,
                    wire.REVISION,
                    0,
                    obligations=inputs,
                    audit_window=wire.ATTEMPT,
                ).line,
                raw,
            )
            self.assertIsNone(
                assess_report(decode_report(raw, mode, wire.REVISION), inputs).scope_problem
            )

    def test_generated_routing_contradictions_cannot_be_hidden_by_rpki_totals(self) -> None:
        examples(
            st.tuples(
                st.integers(0, 60),
                st.integers(0, 15),
                st.integers(0, 65),
                st.integers(0, 25),
                st.sampled_from((-301, -300, 0, 43200, 43201)),
                st.sampled_from((-5, 0, 5)),
            ),
            lambda case: self.check_routing_case(*case),
        )

    def check_routing_case(
        self,
        rows: int,
        collectors: int,
        paths: int,
        prefixes: int,
        age: int,
        shift: int,
        *,
        anchor: datetime = wire.EVALUATED,
    ) -> None:
        evaluated = anchor + timedelta(seconds=shift)
        observed = evaluated - timedelta(seconds=age)
        counts = (rows, collectors, paths, prefixes)
        document = wire.count_document(*counts)
        document["observations"] = object_fields(document["observations"]) | {
            "snapshot_at": observed.isoformat().replace("+00:00", "Z"),
            "evaluated_at": evaluated.isoformat().replace("+00:00", "Z"),
        }
        raw = wire.encode(document)
        skew = timedelta(seconds=2)
        adapter_valid = execution.routing_consistent(
            counts, observed, evaluated, (wire.ATTEMPT.start - skew, wire.ATTEMPT.end + skew)
        )

        def forward() -> str:
            return live_checks._validated_report(
                wire.child_output(raw),
                "audit",
                wire.REVISION,
                0,
                obligations=wire.OBLIGATIONS,
                audit_window=wire.ATTEMPT,
                run=wire.BINDING,
            ).line

        if adapter_valid:
            self.assertEqual(forward(), wire.forwarded(document))
        else:
            with self.assertRaises(ValueError):
                forward()
        publisher_valid = execution.routing_consistent(
            counts, observed, evaluated, (wire.ATTEMPT.start, wire.ATTEMPT.end)
        )
        audit = (
            recovery.Evidence("pass" if prefixes else "warning", 2, True)
            if publisher_valid
            else None
        )
        verdict = recovery.decision(audit, recovery.Evidence("pass", 2, True), 2)
        client = Mock(spec=issues.Issues)
        client.api = Mock(pauses=0)
        client.find.return_value = issues.TrackingIssue(42, "Finding", "Old report", "open", None)
        with patch.object(issues, "revision_obligations", return_value=wire.OBLIGATIONS):
            action = issues.update(
                client,
                lambda: wire.ATTEMPT,
                wire.forwarded(document),
                wire.forwarded(wire.document("publication", observations={})),
                wire.REVISION,
                run=wire.BINDING,
            )
        self.assertEqual(action, recovery.action(verdict, "open"))
        client.write.assert_called_once()
        if verdict == "invalid-evidence":
            self.assertIn("missing or invalid report", client.write.call_args.args[1]["body"])
        elif verdict == "attention":
            self.assertIn("no-observed-origin-routes", client.write.call_args.args[1]["body"])

    def test_routing_timing_at_each_adapter_and_publisher_boundary(self) -> None:
        for anchor, shift in product((wire.ATTEMPT.start, wire.ATTEMPT.end), range(-3, 4)):
            with self.subTest(anchor=anchor, seconds=shift):
                self.check_routing_case(5, 2, 3, 2, 30, shift, anchor=anchor)

    def test_finding_caps_keep_a_failure_witness(self) -> None:
        examples(
            st.tuples(st.integers(101, 240), st.sampled_from(("feeds", "authority"))),
            lambda case: self.check_finding_cap(*case),
        )

    def check_finding_cap(self, amount: int, failing: str) -> None:
        report = report_fixture("audit", wire.REVISION)
        if failing == "feeds":
            report.add("feeds", "failure", "feed-http-status")
        else:
            report.add("authority", "failure", "authority-fixture")
        for i in range(amount):
            report.add("input", "warning", f"warning-{i}")
        final = finalise_report(report.snapshot())
        self.assertLessEqual(len(final.findings), 100)
        self.assertEqual(
            final.outcome,
            execution.outcome(("failure",), dropped_actionable=True),
        )
        self.assertTrue(
            any(row.stage == failing and row.severity == "failure" for row in final.findings)
        )
        self.assertTrue(any(row["code"] == "finding-limit" for row in report.findings))

    def test_generated_trace_transitions_are_exercised_by_unittest(self) -> None:
        run_state_machine_as_test(ExecutionMachine, settings=PROFILE)

    def test_a_stale_url_cannot_be_evaluated_after_rediscovery(self) -> None:
        machine = ExecutionMachine()
        machine.attempt("u1")
        machine.evaluate("u1")
        machine.rediscover(True)
        machine.actor.attempt("feeds", "u1")
        machine.actor.evaluate("feeds", "u1")
        self.assertEqual(machine.actor.execution("feeds").reason, StageReason.WORK_ID_UNKNOWN)
        attempt = Event("attempt", machine.generation, "u2")
        stale = Event("evaluate", 1, "u2")
        self.assertIsNone(execution.replay(machine.required, machine.generation, (attempt, stale)))
        current = execution.replay(
            machine.required,
            machine.generation,
            (attempt, replace(stale, generation=machine.generation)),
        )
        self.assertIsNotNone(current)
        machine.attempt("u2")
        machine.evaluate("u2")
        self.assertEqual(machine.actor.execution("feeds").work.evaluated, 0)
        # Start a clean generation for the production control; the unknown u1
        # attempt above deliberately invalidated the preceding generation.
        machine.rediscover(True)
        machine.attempt("u2")
        machine.evaluate("u2")
        self.assertEqual(machine.actor.execution("feeds").work.evaluated, 1)

    def test_generated_discovery_cells_cannot_substitute_counts_for_evidence(self) -> None:
        examples(
            st.tuples(
                st.booleans(),
                st.integers(3, 7),
                st.integers(1, 16),
                st.sampled_from(("missing", "denied", "zero-managed", "collision")),
            ),
            lambda case: self.check_missing_cells(*case),
        )

    def check_missing_cells(self, ipv6: bool, width: int, groups: int, change: str) -> None:
        scope = obligations.derive(*scenario(ipv6, width, {1, 2}, False, True))
        raw = reference_cells(scope, groups)
        expected = obligations.classify(scope, raw)
        managed = next(i for i, item in enumerate(raw) if item.kind == "managed")
        delegated = next(i for i, item in enumerate(raw) if item.kind == "delegated")
        urls = execution.Receipt(1, tuple(expected.selected), expected.selected, True)
        registry = execution.Receipt(1, tuple(scope.required), scope.required, True)
        self.assertTrue(
            recovery.selection_pass_witness(scope, raw, expected, registry, "audit", urls, 1)
        )
        altered = raw.copy()
        if change == "missing":
            del altered[managed]
        elif change == "denied":
            altered[managed] = replace(altered[managed], disposition="denied", group=None)
        elif change == "zero-managed":
            altered = [
                replace(cell, disposition="absent", group=None) if cell.kind == "managed" else cell
                for cell in altered
            ]
        else:
            altered[managed] = replace(altered[managed], group=altered[delegated].group)
        claimed = obligations.classify(scope, altered)
        self._check_discovery_receivers(scope, expected, claimed)
        self.assertFalse(
            recovery.selection_pass_witness(scope, raw, claimed, registry, "audit", urls, 1)
        )
        own_groups = execution.Receipt(1, tuple(claimed.selected), claimed.selected, True)
        # Even agreeing raw traces and complete receipts for their groups are
        # insufficient if the observations themselves cannot support a pass.
        self.assertFalse(
            recovery.selection_pass_witness(
                scope, altered, claimed, registry, "audit", own_groups, 1
            )
        )
        if change == "missing":
            self.assertNotIn(raw[managed].prefix, claimed.evaluated)
        elif change == "zero-managed":
            self.assertEqual(claimed.managed, frozenset())
            self.assertEqual(claimed.evaluated, scope.required)

    def _check_discovery_receivers(
        self,
        scope: obligations.Scope,
        control: obligations.Discovery,
        changed: obligations.Discovery,
    ) -> None:
        inputs = production_scope(scope)
        original = {mode: snapshot(mode, scope, control) for mode in MODES}
        for mode in MODES:
            clean = wire.encode(original[mode])
            mutated = _optimistic_report(mode, scope, changed)
            self.assertEqual(
                live_checks._validated_report(
                    wire.child_output(clean),
                    mode,
                    wire.REVISION,
                    0,
                    obligations=inputs,
                    audit_window=wire.ATTEMPT,
                ).line,
                clean,
            )
            # These are well-formed lies about complete partition coverage;
            # only a collision without its failure finding fails decoding.
            error = ValueError if changed.collisions else live_checks._ScopeError
            with self.assertRaises(error):
                live_checks._validated_report(
                    wire.child_output(wire.encode(mutated)),
                    mode,
                    wire.REVISION,
                    0,
                    obligations=inputs,
                    audit_window=wire.ATTEMPT,
                )
            raw = {**original, mode: mutated}
            decoded = {
                side: issues._decode(wire.forwarded(raw[side]), side, wire.REVISION, wire.BINDING)
                for side in MODES
            }
            verdict = issues.decide_recovery(
                decoded["audit"],
                decoded["publication"],
                obligations=inputs,
                window=wire.ATTEMPT,
            )
            self.assertEqual(verdict.decision, "invalid-evidence")
        verified = [
            decode_report(wire.forwarded(original[mode]), mode, wire.REVISION, run=wire.BINDING)
            for mode in MODES
        ]
        self.assertEqual(
            issues.decide_recovery(*verified, obligations=inputs, window=wire.ATTEMPT).decision,
            "recover",
        )


class ExecutionMachine(RuleBasedStateMachine):
    """Compare ordered receipts to production work across discovery generations."""

    def __init__(self) -> None:
        super().__init__()
        self.case = unittest.TestCase()
        self.generation = 1
        self.events: list[Event] = []
        self.actor = Report("audit", wire.REVISION)
        self.required = frozenset({"u1", "u2"})
        self.start_generation()

    def start_generation(self) -> None:
        complete_work(self.actor, "authority", "trusted-prefix")
        self.actor.record_discovery(len(self.required), len(self.required))
        self.actor.start("feeds", self.required)

    def can_progress(self) -> bool:
        return not self.events or self.events[-1].kind != "finish"

    @precondition(can_progress)
    @state_rule(rule(item=st.sampled_from(("u1", "u2", "u3"))))
    def attempt(self, item: str) -> None:
        self.events.append(Event("attempt", self.generation, item))
        self.actor.attempt("feeds", item)

    @precondition(can_progress)
    @state_rule(rule(item=st.sampled_from(("u1", "u2", "u3"))))
    def evaluate(self, item: str) -> None:
        self.events.append(Event("evaluate", self.generation, item))
        self.actor.evaluate("feeds", item)

    @precondition(can_progress)
    @state_rule(rule())
    def finish(self) -> None:
        self.events.append(Event("finish", self.generation))
        self.actor.finish("feeds")

    @state_rule(rule(swap=st.booleans()))
    def rediscover(self, swap: bool) -> None:
        self.generation += 1
        self.events.clear()
        self.actor.reset("authority")
        self.required = frozenset({"u2", "u3"} if swap else {"u1", "u2"})
        self.start_generation()

    @invariant()
    def work_matches_model(self) -> None:
        receipt = execution.replay(self.required, self.generation, self.events)
        if receipt is None:
            self.case.assertEqual(self.actor.execution("feeds").reason, StageReason.WORK_ID_UNKNOWN)
            return
        self.case.assertEqual(
            execution.completed(self.required, receipt, self.generation),
            self.actor.execution("feeds").state == "complete",
        )
        work = self.actor.execution("feeds").work
        self.case.assertEqual(
            (work.expected, work.attempted, work.evaluated),
            (len(self.required), len(set(receipt.attempts)), len(receipt.evaluations)),
        )
