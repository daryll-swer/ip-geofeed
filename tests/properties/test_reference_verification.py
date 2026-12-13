"""Independent controls and differential checks of live evidence."""

import unittest
from dataclasses import replace
from ipaddress import ip_network
from itertools import product

from tests.reference.execution import (
    Event,
    Mode,
    Receipt,
    completed,
    outcome,
    permitted_skip,
    replay,
    work,
)
from tests.reference.obligations import Cell, accepted_inputs, classify, derive, group_incidence
from tests.reference.recovery import Evidence, action, decision, selection_pass_witness


class ReferenceVerificationTests(unittest.TestCase):
    def test_an_equal_count_does_not_prove_the_required_identities(self) -> None:
        expected = frozenset({"a", "b"})
        other = ("a", "c")
        self.assertTrue(completed(expected, Receipt(2, tuple(sorted(expected)), expected, True), 2))
        self.assertFalse(completed(expected, Receipt(2, other, frozenset(other), True), 2))

    def test_adjacent_delegations_do_not_erase_partition_endpoints(self) -> None:
        result = derive(("8.8.8.0/30",), ("8.8.8.0/31", "8.8.8.2/31"))
        first = int.from_bytes(b"\x08\x08\x08\x00")
        self.assertEqual(
            result.partitions["8.8.8.0/30"], ((), ((first, first + 2), (first + 2, first + 4)))
        )
        self.assertEqual(result.conflicts, frozenset())

    def test_only_two_current_passes_allow_closing_an_open_issue(self) -> None:
        good = Evidence("pass", 6, True)
        prior = Evidence("pass", 5, True)
        warn = Evidence("warning", 6, True)
        self.assertEqual(action(decision(good, good, 6), "open"), "closed")
        self.assertEqual(action(decision(good, prior, 6), "open"), "updated")
        self.assertEqual(action(decision(good, warn, 6), "open"), "updated")
        self.assertEqual(action(decision(good, good, 6), "open", current=False), "superseded")

    def test_trusted_input_supports_normalised_prefixes_and_non_ascii_localities(self) -> None:
        feed = " # whole comment\r\n 8.8.8.0/24 ,DE,,M\u00fcnchen, # trailing\r\n2001:4860:0000::/48,,,,\r\n".encode()
        policy = b'{"version":1,"delegations":["9.9.9.0/24"],"https_ports":[]}'
        scope = accepted_inputs(feed, policy)
        self.assertEqual(scope.required, {"8.8.8.0/24", "2001:4860::/48", "9.9.9.0/24"})
        delegations = tuple(f"9.9.9.{i}/32" for i in range(129))
        self.assertEqual(len(derive(("8.8.8.0/24",), delegations[:-1]).delegations), 128)
        with self.assertRaisesRegex(ValueError, "delegation scope"):
            derive(("8.8.8.0/24",), delegations)

    def test_replay_distinguishes_partial_finalisation_and_impossible_event_order(self) -> None:
        wanted = frozenset({"a", "b"})
        start = Event("attempt", 2, "a")
        done = Event("evaluate", 2, "a")
        final = Event("finish", 2)
        good = replay(wanted, 2, (start, start, done, final))
        self.assertEqual(good, Receipt(2, ("a", "a"), frozenset({"a"}), True))
        self.assertFalse(completed(wanted, Receipt(2, ("a", "a"), frozenset({"a"}), True), 2))
        for trace in ((done, start), (start, final, done), (Event("attempt", 1, "a"),)):
            with self.subTest(trace=trace):
                self.assertIsNone(replay(wanted, 2, trace))

    def test_selection_cells_commit_only_fully_evaluated_prefixes(self) -> None:
        parent, child = "8.8.8.0/31", "8.8.8.1/32"
        scope = derive((parent,), (child,))
        first = int.from_bytes(b"\x08\x08\x08\x00")
        managed = Cell(parent, (first, first + 1), "managed", "reference", "a")
        missing = Cell(parent, (first + 1, first + 2), "delegated", "unknown")
        delegated = Cell(child, missing.interval, "delegated", "reference", "b")
        partial = classify(scope, (managed, missing, delegated))
        self.assertEqual(partial.evaluated, {child})
        self.assertEqual(partial.selected, {"b"})
        self.assertEqual(partial.cells, (managed, missing, delegated))
        for reason in ("absent", "denied"):
            conclusive = classify(
                scope,
                (
                    managed,
                    Cell(parent, missing.interval, "delegated", reason),
                    delegated,
                ),
            )
            self.assertEqual(conclusive.evaluated, {parent, child})
            self.assertEqual(conclusive.selected, {"a", "b"})
        collision = classify(
            scope,
            (
                managed,
                Cell(parent, missing.interval, "delegated", "reference", "a"),
                delegated,
            ),
        )
        self.assertEqual(collision.collisions, {"a"})
        authority = Receipt(1, (parent, child), scope.required, True)
        downstream = Receipt(1, ("a", "b"), frozenset({"a", "b"}), True)
        full = classify(
            scope,
            (
                managed,
                Cell(parent, missing.interval, "delegated", "reference", "b"),
                delegated,
            ),
        )
        self.assertTrue(
            selection_pass_witness(scope, full.cells, full, authority, "audit", downstream, 1)
        )
        self.assertFalse(
            selection_pass_witness(scope, full.cells, collision, authority, "audit", downstream, 1)
        )
        self.assertFalse(
            selection_pass_witness(scope, full.cells, full, authority, "audit", downstream, 2)
        )
        self.assertFalse(
            selection_pass_witness(scope, full.cells, full, authority, "publication", downstream, 1)
        )
        managed_only = Receipt(1, ("a",), frozenset({"a"}), True)
        self.assertTrue(
            selection_pass_witness(
                scope, full.cells, full, authority, "publication", managed_only, 1
            )
        )
        denied = classify(
            scope,
            (
                managed,
                Cell(parent, missing.interval, "delegated", "denied"),
                delegated,
            ),
        )
        self.assertEqual(denied.selected, full.selected)
        self.assertFalse(
            selection_pass_witness(scope, denied.cells, denied, authority, "audit", downstream, 1)
        )
        wrong = Receipt(1, ("a", "c"), frozenset({"a", "c"}), True)
        self.assertFalse(
            selection_pass_witness(scope, full.cells, full, authority, "audit", wrong, 1)
        )
        self.assertFalse(
            selection_pass_witness(
                scope, full.cells, replace(full, cells=()), authority, "audit", downstream, 1
            )
        )
        same_queries = derive((parent, child), ())
        self.assertEqual(same_queries.required, scope.required)
        self.assertFalse(
            selection_pass_witness(
                same_queries, full.cells, full, authority, "audit", downstream, 1
            )
        )

    def test_opaque_renumbering_preserves_incidence_but_not_private_identity(self) -> None:
        labels = ("8.8.8.0/32", "8.8.8.1/32", "8.8.8.2/32")
        scope = derive(labels, ())
        cells = tuple(
            Cell(label, scope.partitions[label][0][0], "managed", "reference", group)
            for label, group in zip(labels, ("a", "b", "c"), strict=True)
        )
        renamed = (replace(cells[0], group="b"), replace(cells[1], group="a"), cells[2])
        self.assertEqual(group_incidence(cells), group_incidence(renamed))
        authority = Receipt(1, labels, scope.required, True)
        downstream = Receipt(1, ("a", "b", "c"), frozenset({"a", "b", "c"}), True)
        self.assertTrue(
            selection_pass_witness(
                scope, cells, classify(scope, cells), authority, "audit", downstream, 1
            )
        )
        self.assertFalse(
            selection_pass_witness(
                scope, cells, classify(scope, renamed), authority, "audit", downstream, 1
            )
        )
        shared = (cells[0], cells[1], replace(cells[2], group="a"))
        moved = (cells[0], cells[1], replace(cells[2], group="b"))
        self.assertNotEqual(group_incidence(shared), group_incidence(moved))

    def test_raw_selection_cap_precedes_url_grouping(self) -> None:
        for prefix in ("8.8.0.0/19", "2001:4860:8::/115"):
            model = derive((prefix,), ())
            first = model.partitions[prefix][0][0][0]
            head = tuple(
                Cell(prefix, (i, i + 1), "managed", "reference", "shared")
                for i in range(first, first + 4095)
            )
            end = first + 8192
            at_cap = (*head, Cell(prefix, (first + 4095, end), "managed", "reference", "shared"))
            self.assertEqual(classify(model, at_cap).selected, {"shared"})
            excess = (
                *head,
                Cell(prefix, (first + 4095, first + 4096), "managed", "reference", "shared"),
                Cell(prefix, (first + 4096, end), "managed", "reference", "shared"),
            )
            with self.assertRaisesRegex(ValueError, "selection limit"):
                classify(model, excess)
            next_prefix = str(
                ip_network(
                    (ip_network(prefix).broadcast_address + 1, ip_network(prefix).max_prefixlen - 1)
                )
            )
            next_model = derive((prefix, next_prefix), ())
            speculative = Cell(next_prefix, (end, end + 1), "managed", "reference", "shared")
            unknown = Cell(next_prefix, (end + 1, end + 2), "managed", "unknown")
            with self.assertRaisesRegex(ValueError, "selection limit"):
                classify(next_model, (*at_cap, speculative, unknown))
            self.assertEqual(
                classify(next_model, (*at_cap, unknown, speculative)).evaluated, {prefix}
            )

    def test_skip_table_and_failure_precedence(self) -> None:
        modes: tuple[Mode, ...] = ("audit", "publication")
        for mode, reason in product(modes, ("invalid-input", "unreadable-input", "stale-revision")):
            pending = work(mode, authority=None)
            facts = {"not-current"} if reason == "stale-revision" else {reason}
            expected = reason != "stale-revision" or mode == "publication"
            self.assertEqual(
                permitted_skip(
                    mode, "authority", reason, prerequisites=facts, required=pending["authority"]
                ),
                expected,
            )
            self.assertFalse(
                permitted_skip(
                    mode,
                    "authority",
                    reason,
                    prerequisites=facts,
                    required=pending["authority"],
                    attempts=("attempted",),
                )
            )
        self.assertTrue(
            permitted_skip(
                "audit",
                "rpki",
                "no-observed-routes",
                prerequisites={"empty-observations"},
                required=frozenset(),
            )
        )
        self.assertFalse(
            permitted_skip(
                "audit",
                "rpki",
                "no-observed-routes",
                prerequisites={"empty-observations"},
                required=None,
            )
        )
        self.assertEqual(outcome(("warning", "failure")), "failure")
        self.assertEqual(outcome(("warning", "failure"), unresolved={"bgp"}), "incomplete")
