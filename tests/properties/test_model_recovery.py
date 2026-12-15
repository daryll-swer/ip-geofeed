"""Independent decisions compared with both real v4 evidence receivers."""

import unittest
from itertools import product
from unittest.mock import Mock, patch

from ip_geofeed.domain.common import object_fields
from ip_geofeed.evidence import corroboration, validation
from ip_geofeed.evidence.decoding import decode_report
from ip_geofeed.evidence.validation import validate_report
from ip_geofeed.geofeed.scope import revision_obligations
from ip_geofeed.github import issues
from tests.reference import execution, obligations, recovery
from tests.support import wire
from tools import live_checks

FEED = b"8.8.8.0/24,,,,\r\n9.9.9.0/24,,,,\r\n"
POLICY = b'{"version":1,"delegations":["8.8.8.128/25"],"https_ports":[]}'
STATES: tuple[execution.Outcome, ...] = ("pass", "warning", "failure", "incomplete")
ISSUES: tuple[recovery.Issue, ...] = (None, "open", "closed")
MODES: tuple[wire.Mode, ...] = ("audit", "publication")
_CLOSED = {"state": "closed", "state_reason": "completed"}


def report(mode: wire.Mode, verdict: execution.Outcome = "pass") -> wire.Object:
    authority = len(obligations.accepted_inputs(FEED, POLICY).required)
    result = wire.document(
        mode,
        observations=wire.OBSERVED if mode == "audit" else {},
        authority=authority,
        selected=2,
        managed=1,
    )
    stage = "feeds" if mode == "audit" else "publication"
    if verdict == "warning":
        result["findings"] = [{"stage": "input", "severity": "warning", "code": "input-warning"}]
    elif verdict == "failure":
        code = "feed-http-status" if mode == "audit" else "publication-http-status"
        result["findings"] = [
            {"stage": stage, "severity": "failure", "code": code, "prefix": "9.9.9.0/24"}
        ]
    elif verdict == "incomplete":
        object_fields(result["stages"])[stage] = wire.execution(
            "incomplete", "work-incomplete", 2 if mode == "audit" else 1, 1, 0
        )
    elif verdict == "superseded":
        object_fields(result["stages"])["currency"] = wire.execution(
            "superseded", "stale-revision", 1, 1, 1
        )
        object_fields(result["stages"])["publication"] = wire.execution(
            "skipped", "stale-revision", None, 0, 0
        )
        result["findings"] = [
            {"stage": "currency", "severity": "superseded", "code": "main-revision-superseded"}
        ]
    result["outcome"] = verdict
    return result


class ModelRecoveryTests(unittest.TestCase):
    def setUp(self) -> None:
        self.enterContext(
            patch("ip_geofeed.geofeed.scope.read_revision_inputs", return_value=(FEED, POLICY))
        )

    def forward(self, mode: wire.Mode, document: wire.Object, status: int = 0) -> str:
        return live_checks._validated_report(
            wire.child_output(wire.encode(document)),
            mode,
            wire.REVISION,
            status,
            obligations=revision_obligations(wire.REVISION),
            audit_window=wire.ATTEMPT,
            run=wire.BINDING,
        ).line

    def publisher(
        self,
        audit: str,
        publication: str,
        existing: recovery.Issue = "open",
        *,
        current: bool = True,
        final: bool = True,
    ) -> tuple[issues.IssueAction, Mock]:
        client = Mock(spec=issues.Issues)
        client.api = Mock(pauses=0)
        client.find.return_value = (
            None
            if existing is None
            else issues.TrackingIssue(42, "Finding", "Old wording", existing, None)
        )
        freshness = Mock(
            side_effect=(wire.ATTEMPT if current else None, wire.ATTEMPT if final else None)
        )
        result = issues.update(
            client, freshness, audit, publication, wire.REVISION, run=wire.BINDING
        )
        return result, client

    def test_adapter_and_publisher_each_assess_once_before_rendering(self) -> None:
        bad = report("audit", "failure")
        bad["findings"] = [
            {
                "stage": "feeds",
                "severity": "failure",
                "code": "feed-http-status",
                "prefix": "8.8.8.8/32",
            }
        ]
        with (
            patch.object(
                validation, "_terminal_disputes", wraps=validation._terminal_disputes
            ) as terminal,
            patch.object(
                corroboration,
                "_receipt_selection_counts",
                wraps=corroboration._receipt_selection_counts,
            ) as counts,
            patch.object(live_checks, "_stderr") as log,
        ):
            audited = self.forward("audit", bad, 1)
            self.assertIn("unverified detail", "\n".join(row.args[0] for row in log.call_args_list))
            self.assertEqual((terminal.call_count, counts.call_count), (1, 1))
            published = self.forward("publication", report("publication", "warning"))
            self.assertEqual((terminal.call_count, counts.call_count), (2, 2))
            terminal.reset_mock()
            counts.reset_mock()
            action, client = self.publisher(audited, published)
            self.assertEqual(action, "updated")
            self.assertIn("unverified detail", client.write.call_args.args[1]["body"])
            self.assertEqual((terminal.call_count, counts.call_count), (2, 2))

    def test_execution_outcomes_and_existing_issue_actions_match_the_finite_model(self) -> None:
        exits = {"pass": 0, "warning": 0, "failure": 1, "incomplete": 2}
        for left, right, issue in product(STATES, STATES, ISSUES):
            with self.subTest(audit=left, publication=right, issue=issue):
                want = recovery.decision(
                    recovery.Evidence(left, 2, True), recovery.Evidence(right, 2, True), 2
                )
                expected = recovery.action(want, issue)
                raw_audit = self.forward("audit", report("audit", left), exits[left])
                raw_publication = self.forward(
                    "publication", report("publication", right), exits[right]
                )
                checked = [
                    decode_report(raw, mode, wire.REVISION, run=wire.BINDING)
                    for raw, mode in ((raw_audit, "audit"), (raw_publication, "publication"))
                ]
                self.assertEqual(tuple(entry.outcome for entry in checked), (left, right))
                actual = issues.decide_recovery(
                    *checked, obligations=revision_obligations(wire.REVISION), window=wire.ATTEMPT
                )
                self.assertEqual(actual.decision, want)
                assert actual.audit is not None and actual.publication is not None
                self.assertIsNone(actual.audit.scope_problem)
                self.assertIsNone(actual.publication.scope_problem)
                action, client = self.publisher(
                    raw_audit,
                    raw_publication,
                    issue,
                )
                self.assertEqual(action, expected)
                if expected == "closed":
                    client.write.assert_called_once_with(client.find.return_value, _CLOSED)
                elif expected == "unchanged":
                    client.write.assert_not_called()
                else:
                    client.write.assert_called_once()
                    self.assertNotEqual(client.write.call_args.args[1].get("state"), "closed")
                    body = client.write.call_args.args[1]["body"]
                    self.assertNotIn("missing or invalid report", body)
                    for outcome, code in (
                        (left, "feed-http-status"),
                        (right, "publication-http-status"),
                    ):
                        if outcome == "failure":
                            self.assertIn(code, body)

    def test_correlated_delegation_omission_is_rejected_by_adapter_and_publisher(self) -> None:
        good = {mode: report(mode) for mode in MODES}
        for mode in MODES:
            self.assertEqual(self.forward(mode, good[mode]), wire.forwarded(good[mode]))

        def reject_paired_omission() -> None:
            short: dict[wire.Mode, wire.Object] = {}
            for mode in MODES:
                changed = report(mode)
                object_fields(changed["stages"])["authority"] = wire.complete(2)
                short[mode] = changed
                # The raw execution is internally consistent; the event inputs disprove it.
                self.assertEqual(validate_report(wire.encode(changed), mode, wire.REVISION), "pass")
                try:
                    self.forward(mode, changed)
                except live_checks._ScopeError as exc:
                    self.assertEqual(exc.code, "authority-scope-mismatch")
                else:
                    self.fail("adapter accepted correlated omission")
            state, actor = self.publisher(
                wire.forwarded(short["audit"]), wire.forwarded(short["publication"])
            )
            expected = recovery.action(
                recovery.decision(
                    recovery.Evidence("pass", 2, False), recovery.Evidence("pass", 2, False), 2
                ),
                "open",
            )
            self.assertEqual(state, expected, "publisher accepted correlated omission")
            actor.write.assert_called_once()
            self.assertIn("authority-scope-mismatch", actor.write.call_args.args[1]["body"])

        reject_paired_omission()
        with (
            patch.object(validation, "authority_scope_problem", return_value=None),
            self.assertRaisesRegex(AssertionError, "adapter accepted correlated omission"),
        ):
            reject_paired_omission()
        short_audit = report("audit")
        object_fields(short_audit["stages"])["authority"] = wire.complete(2)
        with patch.object(validation, "authority_scope_problem", return_value=None):
            action, writer = self.publisher(
                wire.forwarded(short_audit), wire.forwarded(good["publication"])
            )
            self.assertEqual(action, "closed")
            writer.write.assert_called_once_with(writer.find.return_value, _CLOSED)
        action, writer = self.publisher(
            wire.forwarded(short_audit), wire.forwarded(good["publication"])
        )
        self.assertEqual(action, "updated")
        self.assertNotEqual(writer.write.call_args.args[1].get("state"), "closed")

    def test_malformed_wire_and_generation_mismatch_never_replace_valid_sibling_failure(
        self,
    ) -> None:
        audit = report("audit", "failure")
        admitted = self.forward("audit", audit, 1)
        positive = report("publication")
        for raw in (
            "",
            "null",
            "{",
            wire.forwarded(positive | {"version": 2}),
            wire.forwarded(positive | {"outcome": "warning"}),
            wire.forwarded(positive, {"id": wire.BINDING.id, "attempt": 1}),
        ):
            with self.subTest(raw=raw[:50]):
                state, client = self.publisher(admitted, raw)
                self.assertEqual(
                    state,
                    recovery.action(
                        recovery.decision(recovery.Evidence("failure", 2, True), None, 2), "open"
                    ),
                )
                self.assertIn("feed-http-status", client.write.call_args.args[1]["body"])
                self.assertIn("missing or invalid report", client.write.call_args.args[1]["body"])

    def test_superseded_evidence_or_final_currency_never_mutates_an_issue(self) -> None:
        audit = self.forward("audit", report("audit"))
        publication = self.forward("publication", report("publication"))
        stale = self.forward("publication", report("publication", "superseded"), 3)
        for left, right, final in (
            (audit, stale, True),
            (audit, publication, False),
            ("{}", publication, False),
        ):
            state, client = self.publisher(left, right, final=final)
            self.assertEqual(state, "superseded")
            client.write.assert_not_called()

    def test_warning_monotonicity_and_recovery_are_independent_of_wording(self) -> None:
        control = self.forward("publication", report("publication"))
        for status in ("pass", "warning"):
            audit = wire.forwarded(report("audit", status))
            original, _ = self.publisher(audit, control)
            with patch.object(
                issues, "render_issue_lines", return_value=["completely different text"]
            ):
                changed, writer = self.publisher(audit, control)
            self.assertEqual(original, changed)
            self.assertEqual(changed, "closed" if status == "pass" else "updated")
            if status == "warning":
                self.assertIn("completely different text", writer.write.call_args.args[1]["body"])

    def test_unavailable_routing_does_not_erase_independent_proven_feed_failure(self) -> None:
        audit = wire.document(
            "audit", observations={}, unavailable=True, authority=3, selected=2, managed=1
        )
        audit["findings"] = [
            {"stage": "bgp", "severity": "incomplete", "code": "http-timeout"},
            {
                "stage": "feeds",
                "severity": "failure",
                "code": "feed-http-status",
                "prefix": "9.9.9.0/24",
            },
        ]
        predicted = execution.outcome(("failure",), unresolved={"bgp"})
        self.assertEqual(audit["outcome"], predicted)
        state, actor = self.publisher(
            self.forward("audit", audit, 2), self.forward("publication", report("publication"))
        )
        self.assertEqual(state, "updated")
        body = actor.write.call_args.args[1]["body"]
        self.assertIn("http-timeout", body)
        self.assertIn("feed-http-status", body)
