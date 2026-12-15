"""Route compatibility across private work and both v4 receivers."""

import unittest
from hashlib import sha256
from itertools import combinations, permutations, product
from unittest.mock import Mock, patch

from ip_geofeed.domain.common import load_json, object_fields
from ip_geofeed.domain.execution import Disposition
from ip_geofeed.domain.networks import network
from ip_geofeed.domain.observations import ObservationEvidence
from ip_geofeed.domain.reports import Report
from ip_geofeed.evidence.decoding import decode_report
from ip_geofeed.evidence.validation import assess_report
from ip_geofeed.github import issues
from tests.reference.route_findings import Claim, fits
from tests.support import wire
from tests.support.fixtures import complete_work, final_pair
from tests.support.packed import packed
from tools import live_checks

_CONTRADICTION = "rpki-finding-contradiction"
_PUBLICATION = wire.document("publication", observations={}, authority=1, selected=1, managed=1)
_OPEN = issues.TrackingIssue(42, "Fixture", "Earlier", "open", None)


def _observation(count: int) -> dict[str, int | str]:
    return {
        "scope": "ripe-ris-bgp-state",
        "snapshot_at": "2001-01-01T00:00:00Z",
        "evaluated_at": "2001-01-01T00:05:00Z",
        "snapshot_rows": count,
        "collectors": 1,
        "matching_paths": count,
        "prefixes": count,
    }


def _row(claim: Claim) -> dict[str, str]:
    label, reason = claim
    row = {
        "stage": "rpki",
        "severity": "incomplete" if reason == "interrupted" else "failure",
        "code": "http-timeout" if reason == "interrupted" else f"rpki-{reason}",
    }
    if label is not None:
        row["prefix"] = label
    return row


def _commitment(labels: tuple[str, ...]) -> str:
    return sha256("".join(f"{label}\n" for label in labels).encode("ascii")).hexdigest()


def _audit(
    claims: tuple[Claim, ...],
    evaluated: tuple[str, ...],
    pending: tuple[str, ...] = (),
    *,
    observed: tuple[str, ...] | None = None,
) -> wire.Object:
    # All callers supply the original synthetic identity sets in address order.
    if observed is None:
        observed = (*evaluated, *pending)
    count, attempted = len(observed), len(evaluated) + len(pending)
    doc = wire.document(
        "audit",
        observations=_observation(count),
        prefixes=count,
        authority=1,
        selected=1,
        managed=1,
    )
    stages = object_fields(doc["stages"])
    incomplete = len(evaluated) < count
    if incomplete:
        stages["rpki"] = wire.execution(
            "incomplete", "work-incomplete", count, attempted, len(evaluated)
        )
    doc.update(
        outcome="incomplete" if incomplete else "failure" if claims else "pass",
        findings=[_row(claim) for claim in claims],
    )
    doc["receipts"] = packed(doc, None) | {
        "observed_sha256": _commitment(observed),
        "rpki_sha256": _commitment(evaluated),
    }
    return doc


def _producer(routes: tuple[str, ...]) -> Report:
    report = Report("audit", wire.REVISION)
    complete_work(report, "input")
    complete_work(report, "bgp")
    origins = tuple(map(network, routes))
    report.record_observation(
        ObservationEvidence.from_document(dict(_observation(len(routes)))), origins
    )
    report.start("rpki", origins)
    for route in origins:
        report.attempt("rpki", route)
    return report


class RouteFindingTests(unittest.TestCase):
    def assert_disputed_handoff(
        self, audit: str, retained: tuple[Claim, ...], *, status: int
    ) -> None:
        with patch.object(live_checks, "_stderr") as diagnostics:
            forwarded = live_checks._validated_report(
                wire.child_output(audit),
                "audit",
                wire.REVISION,
                status,
                obligations=wire.MANAGED_OBLIGATIONS,
                audit_window=wire.ATTEMPT,
                run=wire.BINDING,
            ).line
        self.assertEqual(forwarded, wire.forwarded(object_fields(load_json(audit))))
        report = decode_report(forwarded, "audit", wire.REVISION, run=wire.BINDING)
        qualified = assess_report(report, wire.MANAGED_OBLIGATIONS).findings
        self.assertCountEqual(
            [f.document() for f in qualified], [_row(claim) for claim in retained]
        )
        publication = wire.forwarded(_PUBLICATION)
        published = decode_report(publication, "publication", wire.REVISION, run=wire.BINDING)
        decision = issues.decide_recovery(
            report,
            published,
            obligations=wire.MANAGED_OBLIGATIONS,
            window=wire.ATTEMPT,
        )
        assert decision.audit is not None
        self.assertEqual(
            (decision.decision, decision.audit.route_problem), ("invalid-evidence", _CONTRADICTION)
        )
        client = Mock()
        client.find.return_value = _OPEN
        with patch.object(issues, "revision_obligations", return_value=wire.MANAGED_OBLIGATIONS):
            self.assertEqual(
                issues.update(
                    client,
                    lambda: wire.ATTEMPT,
                    forwarded,
                    publication,
                    wire.REVISION,
                    run=wire.BINDING,
                ),
                "updated",
            )
        client.write.assert_called_once()
        expected_lines = {
            f"- `audit/rpki`: `{f.code}`"
            + (f" (`{f.prefix}`)" if f.prefix else "")
            + f" ({f.severity})"
            for f in qualified
        }
        for output in (
            "\n".join(call.args[0] for call in diagnostics.call_args_list),
            client.write.call_args.args[1]["body"],
        ):
            self.assertIn(_CONTRADICTION, output)
            self.assertEqual(
                {line for line in output.splitlines() if line.startswith("- `audit/rpki`: `")},
                expected_lines,
            )

    def test_receiver_keeps_singleton_and_one_missing_failure_cohort_proofs(self) -> None:
        a, b, c, d = (f"11.0.{i}.0/24" for i in range(4))
        cases: tuple[
            tuple[tuple[str, ...], tuple[str, ...], tuple[Claim, ...], tuple[Claim, ...]], ...
        ] = (
            ((a,), (b, c), ((a, "interrupted"), (b, "interrupted")), ((b, "interrupted"),)),
            (
                (a, b),
                (c, d),
                ((a, "interrupted"), (c, "interrupted"), (b, "not-found")),
                ((c, "interrupted"), (b, "not-found")),
            ),
        )
        for evaluated, pending, claims, retained in cases:
            for ordered in (claims, tuple(reversed(claims)) + claims[:1]):
                with self.subTest(evaluated=evaluated, claims=ordered):
                    self.assertFalse(fits(ordered, evaluated, pending))
                    self.assertTrue(fits(retained, evaluated, pending))
                    self.assert_disputed_handoff(
                        wire.encode(_audit(ordered, evaluated, pending)), retained, status=2
                    )

    def test_receiver_reserves_disputed_evaluation_without_losing_a_compatible_sibling(
        self,
    ) -> None:
        a, b = "11.0.0.0/24", "11.0.1.0/24"
        for sibling in ("not-found", "invalid-asn"):
            with self.subTest(sibling=sibling):
                disputed: tuple[Claim, ...] = ((a, "not-found"), (a, "invalid-asn"))
                named: Claim = (b, sibling)
                opaque: Claim = (None, "invalid-length")
                retained = (named,) if sibling == "not-found" else (named, opaque)
                audit = _audit((*disputed, named, opaque), (a, b))
                self.assert_disputed_handoff(wire.encode(audit), retained, status=1)

    def test_receiver_preserves_opaque_timeout_when_named_ones_are_disproved(self) -> None:
        a, b, c = (f"11.0.{i}.0/24" for i in range(3))
        opaque: Claim = (None, "interrupted")
        claims: tuple[Claim, ...] = ((a, "interrupted"), (b, "interrupted"), opaque)
        for ordered in (claims, (*reversed(claims), opaque)):
            with self.subTest(claims=ordered):
                self.assertFalse(fits(ordered, (a, b), (c,)))
                self.assertTrue(fits((opaque,), (a, b), (c,)))
                self.assert_disputed_handoff(
                    wire.encode(_audit(ordered, (a, b), (c,))), (opaque,), status=2
                )

    def test_observed_completion_releases_only_disproved_pending_names(self) -> None:
        a, b, c = (f"11.0.{i}.0/24" for i in range(3))
        failure: Claim = (a, "not-found")
        named: Claim = (b, "interrupted")
        opaque: Claim = (None, "interrupted")
        outsider: Claim = (c, "interrupted")
        for retained in ((failure, opaque), (failure, named, opaque)):
            with self.subTest(retained=retained):
                claims = (*retained, outsider)
                self.assertFalse(fits(claims, (a,), (b,)))
                self.assertTrue(fits(retained, (a,), (b,)))
                self.assert_disputed_handoff(
                    wire.encode(_audit(claims, (a,), (b,))), retained, status=2
                )

    def test_observed_singleton_keeps_its_timeout_when_an_outsider_is_reported(self) -> None:
        a, b = "11.0.0.0/24", "11.0.1.0/24"
        retained: tuple[Claim, ...] = ((a, "interrupted"),)
        claims: tuple[Claim, ...] = (*retained, (b, "interrupted"))
        self.assert_disputed_handoff(wire.encode(_audit(claims, (), (a,))), retained, status=2)

    def test_mixed_assignment_oracle_distinguishes_proven_from_hidden_routes(self) -> None:
        for family in (4, 6):
            labels = tuple(
                f"11.0.{i}.0/24" if family == 4 else f"2600:0:{i + 1:x}::/48" for i in range(4)
            )
            for size in range(2, 5):
                observed = labels[:size]
                for count in range(1, size):
                    evaluated, pending = observed[:count], observed[count : count + 1]
                    # Only the last evaluated identity is absent from the named failure cohort.
                    anchors: tuple[Claim, ...] = tuple(
                        (name, "invalid-asn") for name in evaluated[:-1]
                    )
                    good: tuple[Claim, ...] = ((pending[0], "interrupted"), (None, "interrupted"))
                    bad: Claim = (evaluated[-1], "interrupted")
                    for named, opaque, wrong in product((False, True), repeat=3):
                        supported = (
                            *anchors,
                            *((good[0],) if named else ()),
                            *((good[1],) if opaque else ()),
                        )
                        original = (*supported, *((bad,) if wrong else ()))
                        self.assertEqual(fits(original, evaluated, pending), not wrong)
                        for claims in (original, (*reversed(original), *original[:1])):
                            with self.subTest(observed=observed, evaluated=count, claims=claims):
                                document = _audit(claims, evaluated, pending, observed=observed)
                                decoded = decode_report(
                                    wire.encode(document), "audit", wire.REVISION
                                )
                                self.assertEqual(
                                    assess_report(decoded, None).route_problem is not None, wrong
                                )
                                self.assertCountEqual(
                                    [f.document() for f in assess_report(decoded, None).findings],
                                    [_row(claim) for claim in supported],
                                )
            # With three evaluated routes and no anchor, naming just one timeout
            # cannot prove that the claim refers to an evaluated identity.
            hidden: tuple[Claim, ...] = ((labels[0], "interrupted"),)
            self.assertFalse(fits(hidden, labels[:3], labels[3:]))
            decoded = decode_report(
                wire.encode(_audit(hidden, labels[:3], labels[3:])), "audit", wire.REVISION
            )
            self.assertIsNone(assess_report(decoded, None).route_problem)

    def test_route_reason_subsets_permutations_duplicates_and_opaque_capacity(self) -> None:
        for first, second in (("11.0.0.0/24", "11.0.1.0/24"), ("2600::/48", "2600:0:1::/48")):
            for labels, evaluated in (
                ((first, first, first), (first,)),
                ((first, second, second), (first, second)),
                ((None, None, None), (first,)),
                ((None, None, None), (first, second)),
                ((first, None, None), (first,)),
            ):
                claims: tuple[Claim, ...] = (
                    (labels[0], "not-found"),
                    (labels[1], "invalid-asn"),
                    (labels[2], "invalid-length"),
                )
                for count in range(len(claims) + 1):
                    for subset in combinations(claims, count):
                        for ordered in permutations(subset):
                            sequences = (ordered, ordered + ordered[:1]) if ordered else (ordered,)
                            for sequence in sequences:
                                with self.subTest(claims=sequence, evaluated=evaluated):
                                    raw = wire.encode(_audit(sequence, evaluated))
                                    report = decode_report(raw, "audit", wire.REVISION)
                                    self.assertEqual(len(report.findings), len(set(sequence)))
                                    compatible = fits(sequence, evaluated, ())
                                    self.assertEqual(
                                        assess_report(report, None).route_problem is None,
                                        compatible,
                                    )
                                    if compatible:
                                        self.assertEqual(
                                            assess_report(report, None).findings,
                                            frozenset(report.findings),
                                        )

    def test_route_interruption_labels_respect_only_provable_commitment_membership(self) -> None:
        a, b, c, d = (f"11.0.{i}.0/24" for i in range(4))
        cases: tuple[
            tuple[tuple[str, ...], tuple[str, ...], tuple[str, ...], tuple[Claim, ...], bool], ...
        ] = (
            ((a, b), (a,), (b,), ((a, "not-found"), (c, "interrupted")), True),
            ((a, b, d), (a,), (b,), ((a, "not-found"), (c, "interrupted")), False),
            ((a,), (), (a,), ((b, "interrupted"),), True),
            ((a, b), (a,), (b,), ((a, "interrupted"),), True),
            ((a, b, c), (a, b), (c,), ((a, "interrupted"), (b, "invalid-length")), True),
            ((a, b, c), (a, b), (c,), ((a, "interrupted"),), False),
            (
                (a, b, c),
                (a,),
                (b, c),
                ((a, "not-found"), (a, "interrupted"), (b, "interrupted")),
                True,
            ),
            (
                (a, b, c),
                (a,),
                (b,),
                ((a, "not-found"), (b, "interrupted"), (c, "interrupted")),
                True,
            ),
        )
        for observed, evaluated, pending, claims, disputed in cases:
            with self.subTest(observed=observed, evaluated=evaluated, claims=claims):
                document = _audit(claims, evaluated, pending, observed=observed)
                decoded = decode_report(wire.encode(document), "audit", wire.REVISION)
                self.assertEqual(
                    assess_report(decoded, None).route_problem, _CONTRADICTION if disputed else None
                )
                if len(claims) == 2 and disputed:
                    self.assertEqual(
                        {f.prefix for f in assess_report(decoded, None).findings},
                        {label for label, reason in claims if reason != "interrupted"},
                    )
                if len(claims) == 1:
                    self.assertEqual(bool(assess_report(decoded, None).findings), not disputed)
                if len(claims) == 3:
                    self.assertEqual(
                        {f.prefix for f in assess_report(decoded, None).findings},
                        {b} if (a, "interrupted") in claims else {a},
                    )

    def test_opaque_claim_cannot_restate_a_conflict_if_no_other_slot_can_support_it(self) -> None:
        first, second = "11.0.0.0/24", "11.0.1.0/24"
        claims: tuple[Claim, ...] = (
            (first, "not-found"),
            (first, "invalid-asn"),
            (None, "not-found"),
        )
        for evaluated in ((first,), (first, second)):
            with self.subTest(evaluated=evaluated):
                raw = wire.encode(_audit(claims, evaluated))
                decoded = decode_report(raw, "audit", wire.REVISION)
                self.assertEqual(assess_report(decoded, None).route_problem, _CONTRADICTION)
                self.assertEqual(
                    {(f.code, f.prefix) for f in assess_report(decoded, None).findings},
                    {("rpki-not-found", None)} if len(evaluated) == 2 else set(),
                )

    def test_receivers_qualify_same_route_contradiction_without_erasing_siblings(self) -> None:
        first, sibling = "11.0.0.0/24", "11.0.1.0/24"
        claims: tuple[Claim, ...] = (
            (first, "not-found"),
            (first, "invalid-asn"),
            (sibling, "invalid-length"),
        )
        evaluated = (first, sibling)
        self.assertFalse(fits(claims, evaluated, ()))
        audit = _audit(claims, evaluated)
        with patch.object(live_checks, "_stderr") as diagnostics:
            forwarded = live_checks._validated_report(
                wire.child_output(wire.encode(audit)),
                "audit",
                wire.REVISION,
                1,
                obligations=wire.MANAGED_OBLIGATIONS,
                audit_window=wire.ATTEMPT,
                run=wire.BINDING,
            ).line
        emitted = "\n".join(call.args[0] for call in diagnostics.call_args_list)
        client = Mock()
        client.find.return_value = _OPEN
        publication = wire.forwarded(_PUBLICATION)
        with patch.object(issues, "revision_obligations", return_value=wire.MANAGED_OBLIGATIONS):
            self.assertEqual(
                issues.update(
                    client,
                    lambda: wire.ATTEMPT,
                    forwarded,
                    publication,
                    wire.REVISION,
                    run=wire.BINDING,
                ),
                "updated",
            )
        client.write.assert_called_once()
        body = client.write.call_args.args[1]["body"]
        for rendered in (emitted, body):
            self.assertIn(_CONTRADICTION, rendered)
            self.assertIn(f"`rpki-invalid-length` (`{sibling}`)", rendered)
            self.assertNotIn(first, rendered)
        audited = decode_report(forwarded, "audit", wire.REVISION, run=wire.BINDING)
        published = decode_report(publication, "publication", wire.REVISION, run=wire.BINDING)
        recovery = issues.decide_recovery(
            audited, published, obligations=wire.MANAGED_OBLIGATIONS, window=wire.ATTEMPT
        )
        assert recovery.audit is not None
        self.assertEqual(
            (recovery.decision, recovery.audit.scope_problem, recovery.audit.route_problem),
            ("invalid-evidence", None, _CONTRADICTION),
        )

    def test_producer_detects_conflict_even_if_the_first_half_was_evicted(self) -> None:
        siblings = tuple(f"11.0.{i}.0/24" for i in range(100))
        target = "11.0.100.0/24"
        report = _producer((*siblings, target))
        for label in (*siblings, target):
            route = network(label)
            report.add("rpki", "failure", "rpki-not-found", route)
            report.evaluate("rpki", route, Disposition.FAILURE)
        self.assertNotIn(target, {row.prefix for row in report._findings["rpki"]})
        report.finish("rpki")
        snapshot = report.snapshot()
        report.record_route_result(network(target), Disposition.FAILURE, ("rpki-not-found",))
        self.assertEqual(final_pair(report.snapshot()), final_pair(snapshot))
        before = snapshot.source.rpki
        report.add("rpki", "failure", "rpki-invalid-asn", network(target))
        report.add("input", "warning", "omitted-fields")
        self.assertEqual(report.snapshot().source.rpki, before)
        raw, result = final_pair(report.snapshot())
        decoded = decode_report(raw, "audit", wire.REVISION)
        self.assertEqual(result, "incomplete")
        self.assertEqual(decoded.stages["rpki"].work.evaluated, len(siblings) + 1)
        self.assertIsNone(decoded.receipts)
        self.assertIn(_CONTRADICTION, {row.code for row in decoded.findings})
        self.assertIn("omitted-fields", {row.code for row in decoded.findings})
        self.assertTrue(any(row.prefix == siblings[0] for row in decoded.findings))
        self.assertNotIn(target, {row.prefix for row in decoded.findings})

    def test_producer_checks_the_whole_result_before_recording_any_diagnosis(self) -> None:
        route = network("2600::/48")
        for result, codes in (
            (Disposition.FAILURE, ("http-timeout",)),
            (Disposition.FAILURE, ("rpki-invalid-asn", "http-timeout")),
            (Disposition.FAILURE, ("http-timeout", "rpki-invalid-asn")),
            (Disposition.FAILURE, ()),
            (Disposition.COMPLETE, ("rpki-invalid-asn",)),
            (Disposition.WARNING, ()),
            (Disposition.UNATTEMPTED, ()),
            (None, ("rpki-invalid-asn",)),
        ):
            with self.subTest(result=result, codes=codes):
                report = _producer((str(route),))
                report.record_route_result(route, result, codes)
                report.finish("rpki")
                raw, outcome = final_pair(report.snapshot())
                decoded = decode_report(raw, "audit", wire.REVISION)
                self.assertEqual(outcome, "incomplete")
                self.assertIsNone(decoded.receipts)
                self.assertEqual(decoded.stages["rpki"].work.evaluated, 0)
                self.assertEqual(
                    {f.code for f in decoded.findings}, {"receipt-evidence-unavailable"}
                )

    def test_receiver_counts_opaque_route_interruptions_but_not_stage_wide_deadlines(self) -> None:
        first, second = "11.0.0.0/24", "11.0.1.0/24"
        for code, pending, disputed in (
            ("network-io-unavailable", (), True),
            ("network-io-unavailable", (second,), False),
            ("deadline-exceeded", (), False),
        ):
            with self.subTest(code=code, pending=pending):
                document = _audit((), (first,), pending, observed=(first, second))
                document["findings"] = [{"stage": "rpki", "severity": "incomplete", "code": code}]
                decoded = decode_report(wire.encode(document), "audit", wire.REVISION)
                self.assertEqual(
                    assess_report(decoded, None).route_problem, _CONTRADICTION if disputed else None
                )
                self.assertEqual(bool(assess_report(decoded, None).findings), not disputed)

    def test_receivers_preserve_both_route_and_authority_evidence_problems(self) -> None:
        route = "11.0.0.0/24"
        audit = _audit(((route, "not-found"), (route, "invalid-asn")), (route,))
        stages = object_fields(audit["stages"])
        stages["authority"] = wire.complete(2)
        receipts = object_fields(audit["receipts"])
        audit["receipts"] = packed(audit, None) | {
            key: receipts[key] for key in ("observed_sha256", "rpki_sha256")
        }
        client = Mock()
        client.find.return_value = _OPEN
        with (
            patch.object(live_checks, "_stderr") as diagnostics,
            patch.object(issues, "revision_obligations", return_value=wire.MANAGED_OBLIGATIONS),
        ):
            forwarded = live_checks._validated_report(
                wire.child_output(wire.encode(audit)),
                "audit",
                wire.REVISION,
                1,
                obligations=wire.MANAGED_OBLIGATIONS,
                audit_window=wire.ATTEMPT,
                run=wire.BINDING,
            ).line
            self.assertEqual(
                issues.update(
                    client,
                    lambda: wire.ATTEMPT,
                    forwarded,
                    wire.forwarded(_PUBLICATION),
                    wire.REVISION,
                    run=wire.BINDING,
                ),
                "updated",
            )
        client.write.assert_called_once()
        for text in (
            "\n".join(call.args[0] for call in diagnostics.call_args_list),
            client.write.call_args.args[1]["body"],
        ):
            self.assertIn("authority-scope-mismatch", text)
            self.assertIn(_CONTRADICTION, text)
            self.assertNotIn(route, text)

    def test_producer_rejects_initial_mixed_results_without_committing_work(self) -> None:
        route = network("2600::/48")
        for order in (("failure", "interrupted"), ("interrupted", "failure")):
            with self.subTest(order=order):
                report = _producer((str(route),))
                for step in order:
                    if step == "failure":
                        report.add("rpki", "failure", "rpki-invalid-length", route)
                    else:
                        report.add("rpki", "incomplete", "http-timeout", route)
                report.evaluate("rpki", route, Disposition.FAILURE)
                report.finish("rpki")
                raw, _ = final_pair(report.snapshot())
                decoded = decode_report(raw, "audit", wire.REVISION)
                self.assertIsNotNone(decoded.receipts)
                self.assertEqual(
                    (decoded.stages["rpki"].work.attempted, decoded.stages["rpki"].work.evaluated),
                    (1, 0),
                )
                self.assertEqual({f.code for f in decoded.findings}, {_CONTRADICTION})

    def test_atomic_result_rejects_an_incompatible_batch_in_either_order(self) -> None:
        route = network("11.0.0.0/24")
        for codes in permutations(("rpki-not-found", "rpki-invalid-asn", "rpki-invalid-length")):
            with self.subTest(codes=codes):
                report = _producer((str(route),))
                report.record_route_result(route, Disposition.FAILURE, codes)
                report.finish("rpki")
                raw, outcome = final_pair(report.snapshot())
                decoded = decode_report(raw, "audit", wire.REVISION)
                self.assertEqual(outcome, "incomplete")
                self.assertIsNotNone(decoded.receipts)
                self.assertEqual(decoded.stages["rpki"].work.evaluated, 0)
                self.assertEqual({f.code for f in decoded.findings}, {_CONTRADICTION})

    def test_publisher_keeps_independent_diagnostics_with_truncation_or_missing_sibling(
        self,
    ) -> None:
        first, sibling = "11.0.0.0/24", "11.0.1.0/24"
        claims: tuple[Claim, ...] = (
            (first, "not-found"),
            (first, "invalid-asn"),
            (sibling, "invalid-length"),
        )
        audit = _audit(claims, (first, sibling)) | {
            "outcome": "incomplete",
            "findings": [
                *map(_row, claims),
                {"stage": "rpki", "severity": "incomplete", "code": "finding-limit"},
            ],
        }
        publication = _PUBLICATION | {
            "outcome": "failure",
            "findings": [
                {"stage": "publication", "severity": "failure", "code": "publication-byte-mismatch"}
            ],
        }
        stale = {"id": wire.BINDING.id, "attempt": wire.BINDING.attempt - 1}
        for audited, published, audit_valid, publication_valid in (
            (wire.forwarded(audit), wire.forwarded(publication), True, True),
            (wire.forwarded(audit), "", True, False),
            (wire.forwarded(audit, stale), wire.forwarded(publication), False, True),
        ):
            with (
                self.subTest(audit_valid=audit_valid, publication_valid=publication_valid),
                patch.object(issues, "revision_obligations", return_value=wire.MANAGED_OBLIGATIONS),
            ):
                client = Mock()
                client.find.return_value = _OPEN
                self.assertEqual(
                    issues.update(
                        client,
                        lambda: wire.ATTEMPT,
                        audited,
                        published,
                        wire.REVISION,
                        run=wire.BINDING,
                    ),
                    "updated",
                )
                client.write.assert_called_once()
                body = client.write.call_args.args[1]["body"]
                self.assertNotIn(first, body)
                self.assertEqual(_CONTRADICTION in body, audit_valid)
                self.assertEqual("`finding-limit`" in body, audit_valid)
                self.assertEqual(f"`rpki-invalid-length` (`{sibling}`)" in body, audit_valid)
                self.assertEqual("`publication-byte-mismatch`" in body, publication_valid)

    def test_producer_disputes_late_results_without_rewriting_execution_or_opaque_support(
        self,
    ) -> None:
        first, second = "10.0.0.0/24", "10.0.1.0/24"
        for late in ("rpki-invalid-asn", "http-timeout"):
            with self.subTest(late=late):
                report = _producer((first, second))
                for label in (first, second):
                    report.record_route_result(
                        network(label), Disposition.FAILURE, ("rpki-not-found",)
                    )
                report.finish("rpki")
                before = report.snapshot()
                if late == "http-timeout":
                    report.add("rpki", "incomplete", late, network(first))
                else:
                    report.add("rpki", "failure", late, network(first))
                after = report.snapshot()
                self.assertEqual(
                    (after.source.rpki, after.stages), (before.source.rpki, before.stages)
                )
                self.assertEqual(after, report.snapshot())
                raw, outcome = final_pair(after)
                decoded = decode_report(raw, "audit", wire.REVISION)
                self.assertEqual(outcome, "incomplete")
                self.assertIsNone(decoded.receipts)
                self.assertEqual(
                    {f.code for f in decoded.findings},
                    {
                        _CONTRADICTION,
                        "rpki-not-found",
                        "receipt-evidence-unavailable",
                    },
                )
                self.assertTrue(all(f.prefix is None for f in decoded.findings))

    def test_late_route_batches_dispute_old_claims_without_admitting_new_claims(self) -> None:
        first, sibling = network("11.0.0.0/24"), network("11.0.1.0/24")
        for result, codes, contradicted in (
            (Disposition.FAILURE, ("rpki-invalid-asn",), True),
            (None, ("http-timeout",), True),
            (Disposition.COMPLETE, (), True),
            (Disposition.FAILURE, ("rpki-not-found",), False),
        ):
            with self.subTest(result=result, codes=codes):
                report = _producer((str(first), str(sibling)))
                report.record_route_result(first, Disposition.FAILURE, ("rpki-not-found",))
                report.record_route_result(sibling, Disposition.FAILURE, ("rpki-invalid-length",))
                report.finish("rpki")
                before = report.snapshot()
                report.record_route_result(first, result, codes)
                after = report.snapshot()
                self.assertEqual(
                    (after.source.rpki, after.stages), (before.source.rpki, before.stages)
                )
                if not contradicted:
                    self.assertEqual(final_pair(after), final_pair(before))
                    continue
                raw, status = final_pair(after)
                self.assertEqual(status, "incomplete")
                decoded = decode_report(raw, "audit", wire.REVISION)
                self.assertIsNone(decoded.receipts)
                expected = {
                    ("rpki-invalid-length", str(sibling)),
                    ("receipt-evidence-unavailable", None),
                }
                expected.add((_CONTRADICTION, None))
                self.assertEqual({(f.code, f.prefix) for f in decoded.findings}, expected)
                forwarded = live_checks._validated_report(
                    wire.child_output(raw),
                    "audit",
                    wire.REVISION,
                    2,
                    obligations=None,
                    audit_window=wire.ATTEMPT,
                    run=wire.BINDING,
                ).line
                client = Mock()
                client.find.return_value = _OPEN
                with patch.object(
                    issues, "revision_obligations", return_value=wire.MANAGED_OBLIGATIONS
                ):
                    action = issues.update(
                        client,
                        lambda: wire.ATTEMPT,
                        forwarded,
                        wire.forwarded(_PUBLICATION),
                        wire.REVISION,
                        run=wire.BINDING,
                    )
                self.assertEqual(action, "updated")
                client.write.assert_called_once()
                body = client.write.call_args.args[1]["body"]
                self.assertEqual(str(first) in body, not contradicted)
                self.assertIn(f"`rpki-invalid-length` (`{sibling}`)", body)

    def test_terminal_replays_normalise_reasons_without_reopening_work(self) -> None:
        mixed = (("rpki-invalid-asn",), ("rpki-invalid-length",))
        mixed_replay = ("rpki-invalid-length", "rpki-invalid-asn", "rpki-invalid-length")
        batches = (
            ("11.0.0.0/24", Disposition.COMPLETE, ((),), ()),
            ("11.0.0.0/24", Disposition.FAILURE, (("rpki-not-found",),), ("rpki-not-found",)),
            ("2600::/48", Disposition.FAILURE, mixed, mixed_replay),
            ("2600::/48", Disposition.FAILURE, mixed[::-1], mixed_replay),
            ("11.0.0.0/24", None, (("http-timeout",),), ("http-timeout", "http-timeout")),
            ("10.0.0.0/24", None, (("http-timeout",),), ("http-timeout", "http-timeout")),
        )
        for prefix, result, original, replay in batches:
            replays = (replay, *original) if len(original) > 1 else (replay,)
            for reasons in replays:
                with self.subTest(route=prefix, result=result, original=original, replay=reasons):
                    route = network(prefix)
                    report = _producer((prefix,))
                    for batch in original:
                        report.record_route_result(route, result, batch)
                    report.finish("rpki")
                    before = report.snapshot()
                    original_bytes = final_pair(before)
                    before_decoded = decode_report(original_bytes[0], "audit", wire.REVISION)
                    # Non-public observations have always lacked a publishable commitment.
                    self.assertEqual(before_decoded.receipts is None, prefix.startswith("10."))
                    for code in reasons:
                        report.add(
                            "rpki", "incomplete" if result is None else "failure", code, route
                        )
                    self.assertEqual(report.snapshot(), before)
                    self.assertEqual(final_pair(report.snapshot()), original_bytes)
                    report.record_route_result(route, result, reasons)
                    after = report.snapshot()
                    self.assertEqual(after, before)
                    self.assertEqual(final_pair(after), original_bytes)

    def test_interruption_reason_overflow_is_already_unprojectable_before_replay(self) -> None:
        sibling, target = network("11.0.0.0/24"), network("11.0.100.0/24")
        for first, second in permutations(("http-timeout", "network-io-unavailable")):
            for evicted in (False, True):
                with self.subTest(first=first, second=second, evicted=evicted):
                    extra = tuple(f"11.0.{i}.0/24" for i in range(1, 100)) if evicted else ()
                    report = _producer((str(sibling), *extra, str(target)))
                    report.record_route_result(sibling, Disposition.FAILURE, ("rpki-not-found",))
                    for prefix in extra:
                        report.record_route_result(network(prefix), None, ("http-timeout",))
                    report.record_route_result(target, None, (first, first))
                    self.assertTrue(report.snapshot().source.route_findings_projectable)
                    report.record_route_result(target, None, (second,))
                    report.finish("rpki")
                    before = report.snapshot()
                    raw, outcome = final_pair(before)
                    decoded = decode_report(raw, "audit", wire.REVISION)
                    self.assertEqual(before.source.rpki.results, ((sibling, Disposition.FAILURE),))
                    self.assertEqual(outcome, "incomplete")
                    self.assertIn(
                        (str(sibling), "rpki-not-found"),
                        {(f.prefix, f.code) for f in decoded.findings},
                    )
                    self.assertEqual(
                        {f.code for f in decoded.findings if f.prefix == str(target)},
                        set() if evicted else {first, second},
                    )
                    for replay in (first, second):
                        for batch in (evicted, not evicted):
                            with self.subTest(replay=replay, batch=batch):
                                if batch:
                                    report.record_route_result(target, None, (replay,))
                                else:
                                    report.add("rpki", "incomplete", replay, target)
                                after = report.snapshot()
                                self.assertEqual(
                                    (after.source.rpki, after.stages),
                                    (before.source.rpki, before.stages),
                                )
                                self.assertEqual(final_pair(after), (raw, outcome))
                    self.assertIsNone(decoded.receipts)
                    self.assertIn(
                        "receipt-evidence-unavailable", {f.code for f in decoded.findings}
                    )
                    self.assertNotIn(_CONTRADICTION, {f.code for f in decoded.findings})

    def test_compatible_but_novel_terminal_route_reason_is_not_admitted(self) -> None:
        route = network("11.0.0.0/24")
        for batch in (False, True):
            with self.subTest(batch=batch):
                report = _producer((str(route),))
                report.record_route_result(route, Disposition.FAILURE, ("rpki-invalid-asn",))
                report.finish("rpki")
                before = report.snapshot()
                if batch:
                    report.record_route_result(
                        route, Disposition.FAILURE, ("rpki-invalid-asn", "rpki-invalid-length")
                    )
                else:
                    report.add("rpki", "failure", "rpki-invalid-length", route)
                after = report.snapshot()
                self.assertEqual(
                    (after.stages, after.source.rpki), (before.stages, before.source.rpki)
                )
                self.assertEqual(after.findings, before.findings)
                decoded = decode_report(final_pair(after)[0], "audit", wire.REVISION)
                self.assertIsNone(decoded.receipts)
                self.assertEqual(
                    {f.code for f in decoded.findings},
                    {"rpki-invalid-asn", "receipt-evidence-unavailable"},
                )

    def test_producer_discards_unsupported_claims_without_borrowing_a_siblings_result(self) -> None:
        first, sibling, unknown = (network(f"11.0.{i}.0/24") for i in range(3))
        report = _producer((str(first), str(sibling)))
        report.reset("rpki")
        report.start("rpki", (first, sibling))
        report.add("rpki", "failure", "rpki-not-found", first)  # Before the attempt.
        report.attempt("rpki", first)
        report.add("rpki", "failure", "rpki-not-found", unknown)
        report.add("rpki", "failure", "rpki-invalid-asn", first)  # No disposition.
        report.attempt("rpki", sibling)
        report.record_route_result(sibling, Disposition.FAILURE, ("rpki-invalid-length",))
        report.finish("rpki")
        raw, outcome = final_pair(report.snapshot())
        decoded = decode_report(raw, "audit", wire.REVISION)
        self.assertEqual(outcome, "incomplete")
        self.assertIsNone(decoded.receipts)
        self.assertEqual(
            {(f.code, f.prefix) for f in decoded.findings},
            {
                ("receipt-evidence-unavailable", None),
                ("rpki-invalid-length", str(sibling)),
            },
        )
