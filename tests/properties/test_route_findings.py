"""Route compatibility across private work and both v4 receivers."""

import unittest
from dataclasses import replace
from hashlib import sha256
from ipaddress import IPv4Address, IPv4Network, IPv6Address, IPv6Network
from itertools import combinations, permutations, product
from unittest.mock import Mock, patch

from ip_geofeed.domain.common import load_json, object_fields
from ip_geofeed.domain.execution import Disposition, ReportStage, StageReason, Work
from ip_geofeed.domain.findings import _NON_RPKI_INTERRUPTS, Finding
from ip_geofeed.domain.networks import Network, network
from ip_geofeed.domain.observations import ObservationEvidence
from ip_geofeed.domain.reports import Report, corroborated_route_work, qualify_route_findings
from ip_geofeed.evidence.decoding import decode_report
from ip_geofeed.evidence.encoding import finalise_report
from ip_geofeed.evidence.validation import assess_report, validate_report
from ip_geofeed.github import issues
from tests.reference import diagnostics as diagnostic_spec
from tests.reference.route_findings import Claim, fits
from tests.support import wire
from tests.support.fixtures import complete_work, final_pair, projectable_report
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


def _projectable_observation(origins: tuple[Network, ...]) -> Report:
    report = projectable_report("audit", wire.REVISION)
    report.reset("bgp")
    evidence = _observation(len(origins))
    if not origins:
        evidence["collectors"] = 0
    report.record_observation(ObservationEvidence.from_document(dict(evidence)), origins)
    complete_work(report, "bgp")
    return report


class RouteFindingTests(unittest.TestCase):
    def test_generic_extension_is_not_a_second_recognised_lookup_stop(self) -> None:
        prefix = "11.0.0.0/24"
        interruption = _row((prefix, "interrupted"))
        dns = interruption | {"code": "dns-timeout"}
        for code in ("http-timeout", "example-extension", "connect-unavailable"):
            other = interruption | {"code": code}
            for rows in ((dns, other), (other, dns)):
                with self.subTest(rows=rows):
                    document = _audit((), (), (prefix,)) | {"findings": rows}
                    report = decode_report(wire.encode(document), "audit", wire.REVISION)
                    result = assess_report(report, wire.MANAGED_OBLIGATIONS)
                    conflict = code == "connect-unavailable"
                    self.assertEqual(result.route_problem is not None, conflict)
                    self.assertEqual(
                        {f.code for f in result.findings},
                        set() if conflict else {code, "dns-timeout"},
                    )

    def test_route_labels_use_admitted_value_not_caller_broadcast_cache(self) -> None:
        for old, prefix, public in (
            ("10.0.0.0/24", "11.0.0.0/24", True),
            ("11.0.0.0/24", "10.0.0.0/24", False),
        ):
            for batch in (False, True):
                with self.subTest(prefix=prefix, batch=batch):
                    route, caller = IPv4Network(prefix), IPv4Network(old)
                    cached = caller.broadcast_address
                    caller.network_address = IPv4Address(route.network_address)
                    self.assertEqual(caller.broadcast_address, cached)
                    self.assertEqual(caller, route)
                    report = _projectable_observation((route,))
                    report.start("rpki", (route,))
                    report.attempt("rpki", route)
                    if batch:
                        report.record_route_result(caller, Disposition.FAILURE, ("rpki-not-found",))
                    else:
                        report.add("rpki", "failure", "rpki-not-found", caller)
                        report.evaluate("rpki", route, Disposition.FAILURE)
                    report.finish("rpki")
                    final = finalise_report(report.snapshot())
                    decoded = decode_report(final.text, "audit", wire.REVISION)
                    self.assertEqual(final.exit_status, 1 if public else 2)
                    self.assertEqual(decoded.receipts is not None, public)
                    actual = {(f.code, f.prefix) for f in decoded.findings if f.stage == "rpki"}
                    expected = {("rpki-not-found", prefix if public else None)}
                    self.assertEqual(actual, expected)

    def test_scoped_route_cannot_be_admitted_as_its_unscoped_identity(self) -> None:
        plain = IPv6Network("2600::/80")
        scoped = IPv6Network("2600::%eth0/80")
        evidence = ObservationEvidence.from_document(dict(_observation(1)))
        for ingress in ("observation", "plan"):
            with self.subTest(ingress=ingress):
                report = projectable_report("audit", wire.REVISION)
                report.reset("bgp")
                if ingress == "observation":
                    with self.assertRaisesRegex(ValueError, "invalid RPKI route identity"):
                        report.record_observation(evidence, (scoped,))
                    self.assertIsNone(report.observations)
                report.record_observation(evidence, (plain,))
                complete_work(report, "bgp")
                if ingress == "plan":
                    with self.assertRaisesRegex(ValueError, "invalid RPKI route identity"):
                        report.start("rpki", (scoped,))
                report.start("rpki", (plain,))
                report.attempt("rpki", plain)
                report.evaluate("rpki", plain)
                report.finish("rpki")
                final = finalise_report(report.snapshot())
                decoded = decode_report(final.text, "audit", wire.REVISION)
                self.assertEqual(decoded.stages["rpki"].work, Work(1, 1, 1))
                self.assertEqual((final.exit_status, decoded.outcome), (2, "incomplete"))
                self.assertIsNone(decoded.receipts)

    def test_same_hash_ipv6_caller_mutation_cannot_change_frozen_route_commitments(self) -> None:
        route = IPv6Network("2600::/80")
        substituted = IPv6Network("2600:1fff:ffff:ffff:ffff::/80")
        self.assertNotEqual(route, substituted)
        self.assertEqual(hash(route), hash(substituted))
        report = _projectable_observation((route,))
        report.start("rpki", (route,))
        report.attempt("rpki", route)
        report.record_route_result(route, Disposition.COMPLETE, ())
        report.finish("rpki")
        draft = report.snapshot()
        baseline = finalise_report(draft)
        self.assertEqual(baseline.exit_status, 0)
        assert baseline.receipts is not None
        expected = _commitment(("2600::/80",))
        self.assertEqual(baseline.receipts.observed_sha256, expected)
        self.assertEqual(baseline.receipts.rpki_sha256, expected)

        route.network_address = IPv6Address("2600:1fff:ffff:ffff:ffff::")
        for snapshot in (draft, draft, report.snapshot()):
            self.assertEqual(finalise_report(snapshot), baseline)

    def test_equal_caller_networks_can_swap_without_reassigning_route_results(self) -> None:
        for labels in (
            ("11.0.0.0/24", "11.0.1.0/24"),
            ("2600::/80", "2600:1fff:ffff:ffff:ffff::/80"),
        ):
            for before_snapshot in (False, True):
                with self.subTest(labels=labels, before_snapshot=before_snapshot):
                    groups = tuple(tuple(map(network, labels)) for _ in range(5))
                    origins, planned, attempted, evaluated, diagnosed = groups
                    report = projectable_report("audit", wire.REVISION)
                    report.reset("bgp")
                    report.start("rpki", planned)  # Planning can precede observation.
                    report.record_observation(
                        ObservationEvidence.from_document(dict(_observation(2))), origins
                    )
                    complete_work(report, "bgp")
                    for route in attempted:
                        report.attempt("rpki", route)
                    report.record_route_result(evaluated[0], Disposition.COMPLETE, ())
                    report.evaluate("rpki", evaluated[1], Disposition.FAILURE)
                    report.add("rpki", "failure", "rpki-not-found", diagnosed[1])
                    report.finish("rpki")
                    frozen = report.snapshot()
                    source = frozen.source
                    assert source.observed is not None and source.rpki.plan is not None
                    owned = (
                        *source.observed,
                        *source.rpki.plan.ids,
                        *source.rpki.attempted,
                        *(route for route, _ in source.rpki.results),
                        *(route for route, _ in source.route_diagnoses),
                        *(route for _, routes in source.route_contributors for route in routes),
                    )
                    self.assertFalse(
                        any(
                            route is value for group in groups for route in group for value in owned
                        )
                    )
                    baseline = finalise_report(frozen)
                    self.assertEqual(baseline.exit_status, 1)
                    assert baseline.receipts is not None
                    expected_digest = _commitment(labels)
                    self.assertEqual(baseline.receipts.rpki_sha256, expected_digest)
                    for pair in groups:
                        for route, label in zip(pair, reversed(labels), strict=True):
                            address = label.split("/", 1)[0]
                            if isinstance(route, IPv4Network):
                                route.network_address = IPv4Address(address)
                            else:
                                route.network_address = IPv6Address(address)
                    updated = report.snapshot() if before_snapshot else frozen
                    for snapshot in (updated, frozen):
                        final = finalise_report(snapshot)
                        self.assertEqual(final, baseline)
                        decoded = decode_report(final.text, "audit", wire.REVISION)
                        actual = {(f.code, f.prefix) for f in decoded.findings if f.stage == "rpki"}
                        expected = {("rpki-not-found", labels[1])}
                        self.assertEqual(actual, expected)

    def test_finalisation_rejects_missing_or_wrong_mode_route_projection(self) -> None:
        route = network("11.0.0.0/24")
        report = _projectable_observation((route,))
        report.start("rpki", (route,))
        report.attempt("rpki", route)
        report.record_route_result(route, None, ("dns-timeout",))
        report.finish("rpki")
        audit = report.snapshot()
        lost_attempt = replace(audit.source.rpki, attempted=frozenset())
        skipped = _projectable_observation(())
        skipped.add("bgp", "warning", "no-observed-origin-routes")
        skipped.skip("rpki", StageReason.NO_OBSERVED_ROUTES)
        publication = projectable_report("publication", wire.REVISION).snapshot()
        for case, draft in (
            (
                "binding and attempt lost",
                replace(
                    audit, _route_projection=None, source=replace(audit.source, rpki=lost_attempt)
                ),
            ),
            ("skipped audit without binding", replace(skipped.snapshot(), _route_projection=None)),
            (
                "publication with audit binding",
                replace(publication, _route_projection=audit._route_projection),
            ),
        ):
            with self.subTest(case=case), self.assertRaisesRegex(ValueError, "route projection"):
                finalise_report(draft)

    def test_detached_timeout_loss_keeps_derived_missing_marker_or_supported_sibling(self) -> None:
        for labels, kept_prefix in (
            (("11.0.0.0/24",), None),
            (("11.0.0.0/24", "11.0.1.0/24"), "11.0.1.0/24"),
            (("10.0.0.0/24", "10.0.1.0/24"), None),
        ):
            with self.subTest(labels=labels):
                routes = tuple(map(network, labels))
                report = _projectable_observation(routes)
                report.start("rpki", routes)
                for route in routes:
                    report.attempt("rpki", route)
                    report.record_route_result(route, None, ("dns-timeout",))
                report.finish("rpki")
                draft = report.snapshot()
                proof = replace(draft.source.rpki, attempted=frozenset(routes[1:]))
                final = finalise_report(replace(draft, source=replace(draft.source, rpki=proof)))
                decoded = decode_report(final.text, "audit", wire.REVISION)
                self.assertEqual((final.exit_status, decoded.outcome), (2, "incomplete"))
                self.assertIsNone(decoded.receipts)
                self.assertEqual(decoded.stages["rpki"].work, Work(len(routes), len(routes) - 1, 0))
                actual = {(f.code, f.prefix) for f in decoded.findings if f.stage == "rpki"}
                expected = (
                    {("rpki-evidence-missing", None)}
                    if len(routes) == 1
                    else {("dns-timeout", kept_prefix)}
                )
                self.assertEqual(actual, expected)

    def test_finalisation_rejects_bad_stage_rosters_but_accepts_reordering(self) -> None:
        for report in (
            projectable_report("audit", wire.REVISION),
            projectable_report("publication", wire.REVISION),
        ):
            draft = report.snapshot()
            missing: ReportStage = "rpki" if report.mode == "audit" else "currency"
            foreign: ReportStage = "currency" if report.mode == "audit" else "rpki"
            execution = dict(draft.stages)[missing]
            remaining = tuple(row for row in draft.stages if row[0] != missing)
            baseline = finalise_report(draft)
            reordered = finalise_report(replace(draft, stages=draft.stages[::-1]))
            decoded = decode_report(reordered.text, report.mode, wire.REVISION)
            self.assertIsNotNone(decoded.receipts)
            self.assertEqual(
                (reordered.exit_status, decoded.receipts), (baseline.exit_status, baseline.receipts)
            )
            for case, stages in (
                ("missing", remaining),
                ("duplicate", (*draft.stages, draft.stages[0])),
                ("foreign", (*remaining, (foreign, execution))),
            ):
                with (
                    self.subTest(mode=report.mode, case=case),
                    self.assertRaisesRegex(ValueError, "invalid report stages"),
                ):
                    finalise_report(replace(draft, stages=stages))

    def test_frozen_route_projection_rejects_equal_count_identity_substitution(self) -> None:
        first, second, sibling = map(network, ("11.0.0.0/24", "11.0.1.0/24", "11.0.2.0/24"))
        for replace_attempt in (False, True):
            with self.subTest(replace_attempt=replace_attempt):
                report = _projectable_observation((first, second, sibling))
                report.start("rpki", (first, second, sibling))
                for route in (first, sibling) if replace_attempt else (first, second, sibling):
                    report.attempt("rpki", route)
                report.record_route_result(first, Disposition.COMPLETE, ())
                report.record_route_result(sibling, Disposition.FAILURE, ("rpki-not-found",))
                report.finish("rpki")
                draft = report.snapshot()
                self.assertIsNotNone(finalise_report(draft).receipts)
                proof = draft.source.rpki
                substituted = replace(
                    proof,
                    attempted=frozenset({second, sibling}) if replace_attempt else proof.attempted,
                    results=((second, Disposition.COMPLETE), (sibling, Disposition.FAILURE)),
                )
                final = finalise_report(
                    replace(draft, source=replace(draft.source, rpki=substituted))
                )
                decoded = decode_report(final.text, "audit", wire.REVISION)
                self.assertEqual((final.exit_status, decoded.outcome), (2, "incomplete"))
                self.assertIsNone(decoded.receipts)
                self.assertEqual(
                    decoded.stages["rpki"].work, Work(3, 1 if replace_attempt else 3, 1)
                )
                actual = {(f.code, f.prefix) for f in decoded.findings if f.stage == "rpki"}
                expected = {("rpki-not-found", str(sibling))}
                self.assertEqual(actual, expected)

    def test_frozen_route_projection_detects_partial_loss_of_shared_contradiction(self) -> None:
        first, second, sibling = map(network, ("11.0.0.0/24", "11.0.1.0/24", "11.0.2.0/24"))
        report = _projectable_observation((first, second, sibling))
        report.start("rpki", (first, second, sibling))
        for route in (first, second, sibling):
            report.attempt("rpki", route)
        for route in (first, second):
            report.record_route_result(
                route, Disposition.FAILURE, ("rpki-not-found", "rpki-invalid-asn")
            )
        report.record_route_result(sibling, Disposition.FAILURE, ("rpki-invalid-length",))
        report.finish("rpki")
        draft = report.snapshot()
        self.assertIsNotNone(finalise_report(draft).receipts)
        source = draft.source
        for delete in ("diagnosis", "contributor"):
            with self.subTest(delete=delete):
                if delete == "diagnosis":
                    changed = replace(
                        source,
                        route_diagnoses=tuple(
                            row for row in source.route_diagnoses if row[0] != first
                        ),
                    )
                else:
                    changed = replace(
                        source,
                        route_contributors=tuple(
                            (f, owners - {first}) for f, owners in source.route_contributors
                        ),
                    )
                final = finalise_report(replace(draft, source=changed))
                decoded = decode_report(final.text, "audit", wire.REVISION)
                self.assertEqual((final.exit_status, decoded.outcome), (2, "incomplete"))
                self.assertIsNone(decoded.receipts)
                actual = {(f.code, f.prefix) for f in decoded.findings if f.stage == "rpki"}
                expected = {(_CONTRADICTION, None), ("rpki-invalid-length", str(sibling))}
                self.assertEqual(actual, expected)

    def test_dropped_results_cannot_recreate_a_pending_route_diagnosis(self) -> None:
        routes = tuple(map(network, ("11.0.0.0/24", "11.0.1.0/24")))
        report = _projectable_observation(routes)
        report.start("rpki", routes)
        for route, code in zip(routes, ("dns-timeout", "network-io-unavailable"), strict=True):
            report.attempt("rpki", route)
            report.record_route_result(route, None, (code,))
        report.finish("rpki")
        draft = report.snapshot()
        done = (routes[0], Disposition.COMPLETE)
        failed = (routes[0], Disposition.FAILURE)
        for results in ((), (done,), (done, done), (done, failed), (failed, done)):
            work = replace(draft.source.rpki, results=results)
            final = finalise_report(replace(draft, source=replace(draft.source, rpki=work)))
            codes = {f.code for f in final.findings}
            self.assertEqual("dns-timeout" in codes, not results)
            self.assertIn("network-io-unavailable", codes)
            self.assertEqual(final.exit_status, 2)
            self.assertEqual(final.receipts is None, bool(results))

    def test_frozen_route_projection_rejects_paired_deletion_and_reason_substitution(self) -> None:
        first, sibling = map(network, ("11.0.0.0/24", "11.0.1.0/24"))
        report = _projectable_observation((first, sibling))
        report.start("rpki", (first, sibling))
        for route, code in ((first, "rpki-invalid-length"), (sibling, "rpki-not-found")):
            report.attempt("rpki", route)
            report.record_route_result(route, Disposition.FAILURE, (code,))
        report.finish("rpki")
        draft = report.snapshot()
        self.assertIsNotNone(finalise_report(draft).receipts)
        source = draft.source
        original = next(f for f in draft.findings if f.prefix == str(first))
        substituted = replace(original, code="rpki-invalid-asn")
        deleted = replace(
            draft,
            findings=tuple(f for f in draft.findings if f != original),
            source=replace(
                source,
                route_contributors=tuple(
                    row for row in source.route_contributors if row[0] != original
                ),
            ),
        )
        changed_reason = replace(
            draft,
            findings=tuple(substituted if f == original else f for f in draft.findings),
            source=replace(
                source,
                route_contributors=tuple(
                    (substituted if f == original else f, owners)
                    for f, owners in source.route_contributors
                ),
                route_diagnoses=tuple(
                    (
                        route,
                        replace(d, reasons=frozenset({substituted.code})) if route == first else d,
                    )
                    for route, d in source.route_diagnoses
                ),
            ),
        )
        extra_reason = replace(
            draft,
            source=replace(
                source,
                route_diagnoses=tuple(
                    (
                        route,
                        replace(d, reasons=frozenset({original.code, substituted.code}))
                        if route == first
                        else d,
                    )
                    for route, d in source.route_diagnoses
                ),
            ),
        )
        for label, modified, retain_original in (
            ("paired deletion", deleted, False),
            ("reason substitution", changed_reason, False),
            ("private reason addition", extra_reason, True),
        ):
            with self.subTest(label=label):
                final = finalise_report(modified)
                decoded = decode_report(final.text, "audit", wire.REVISION)
                self.assertEqual((final.exit_status, decoded.outcome), (2, "incomplete"))
                self.assertIsNone(decoded.receipts)
                actual = {(f.code, f.prefix) for f in decoded.findings if f.stage == "rpki"}
                expected: set[tuple[str, str | None]] = {("rpki-not-found", str(sibling))}
                if retain_original:
                    expected.add((original.code, original.prefix))
                self.assertEqual(actual, expected)

    def test_frozen_route_projection_accepts_structural_copies_but_not_projectability_edits(
        self,
    ) -> None:
        report = projectable_report("audit", wire.REVISION)
        draft = report.snapshot()
        copied = replace(
            draft,
            source=replace(draft.source, rpki=replace(draft.source.rpki)),
            stages=tuple((stage, replace(row)) for stage, row in draft.stages),
        )
        baseline = finalise_report(draft)
        self.assertEqual(finalise_report(copied), baseline)
        advisory = Finding("input", "warning", "omitted-fields")
        amended = finalise_report(replace(copied, findings=(*copied.findings, advisory)))
        self.assertEqual(amended.receipts, baseline.receipts)
        self.assertEqual(amended.exit_status, 0)
        observations = draft.observations
        assert observations is not None
        modified_observation = replace(observations, snapshot_rows=observations.snapshot_rows + 1)
        changed = finalise_report(replace(draft, observations=modified_observation))
        self.assertEqual(changed.exit_status, 2)
        self.assertIsNone(decode_report(changed.text, "audit", wire.REVISION).receipts)
        with self.assertRaisesRegex(ValueError, "cannot attempt terminal work"):
            report.attempt("rpki", network("11.0.1.0/24"))
        rejected = report.snapshot()
        modified = replace(
            rejected, source=replace(rejected.source, route_findings_projectable=True)
        )
        final = finalise_report(modified)
        decoded = decode_report(final.text, "audit", wire.REVISION)
        self.assertEqual((final.exit_status, decoded.outcome), (2, "incomplete"))
        self.assertIsNone(decoded.receipts)

    def test_reserved_route_interruption_exclusions_match_the_independent_vocabulary(self) -> None:
        expected = {
            code
            for code, rules in diagnostic_spec.rules().items()
            if not diagnostic_spec.allowed(rules, "audit", "rpki", "incomplete", True)
        }
        self.assertSetEqual(set(_NON_RPKI_INTERRUPTS), expected)

    def test_caught_rpki_errors_withhold_receipts_after_completion_or_skip(self) -> None:
        first, foreign = map(network, ("11.0.0.0/24", "11.0.1.0/24"))
        for skipped, (operation, error) in product(
            (False, True),
            (
                ("attempt", "cannot attempt terminal work"),
                ("marker", "invalid diagnostic code"),
                ("start", "stage already planned"),
                ("skip", "cannot skip planned work"),
            ),
        ):
            with self.subTest(operation=operation, skipped=skipped):
                report = (
                    _projectable_observation(())
                    if skipped
                    else projectable_report("audit", wire.REVISION)
                )
                if skipped:
                    report.add("bgp", "warning", "no-observed-origin-routes")
                    report.skip("rpki", StageReason.NO_OBSERVED_ROUTES)
                before = finalise_report(report.snapshot())
                self.assertEqual(before.exit_status, 0)
                self.assertIsNotNone(before.receipts)
                with self.assertRaisesRegex(ValueError, error):
                    if operation == "attempt":
                        report.attempt("rpki", foreign)
                    elif operation == "marker":
                        report.add("rpki", "incomplete", "finding-limit", first)
                    elif operation == "start":
                        report.start("rpki", (first,))
                    else:
                        report.skip("rpki", StageReason.NO_OBSERVED_ROUTES)
                final = finalise_report(report.snapshot())
                decoded = decode_report(final.text, "audit", wire.REVISION)
                self.assertEqual(final.stages, before.stages)
                self.assertEqual(final.exit_status, 2)
                self.assertIsNone(decoded.receipts)

    def test_detached_duplicate_route_diagnosis_cannot_select_a_winner_by_order(self) -> None:
        first, sibling = map(network, ("11.0.0.0/24", "11.0.1.0/24"))
        report = _projectable_observation((first, sibling))
        report.start("rpki", (first, sibling))
        for route, code in ((first, "rpki-not-found"), (sibling, "rpki-invalid-asn")):
            report.attempt("rpki", route)
            report.record_route_result(route, Disposition.FAILURE, (code,))
        report.finish("rpki")
        draft = report.snapshot()
        baseline = finalise_report(draft)
        self.assertIsNotNone(baseline.receipts)
        diagnoses = draft.source.route_diagnoses
        original = dict(diagnoses)[first]
        conflicting = (first, replace(original, reasons=frozenset({"rpki-invalid-length"})))
        for earlier in (False, True):
            with self.subTest(earlier=earlier):
                duplicates = (conflicting, *diagnoses) if earlier else (*diagnoses, conflicting)
                final = finalise_report(
                    replace(draft, source=replace(draft.source, route_diagnoses=duplicates))
                )
                decoded = decode_report(final.text, "audit", wire.REVISION)
                self.assertEqual(final.exit_status, 2)
                self.assertIsNone(decoded.receipts)
                self.assertEqual(final.stages, baseline.stages)
                actual = {(f.code, f.prefix) for f in decoded.findings if f.stage == "rpki"}
                expected = {("rpki-invalid-asn", str(sibling))}
                self.assertEqual(actual, expected)

    def test_redacted_interruption_requires_its_exact_private_reason(self) -> None:
        first, sibling = map(network, ("10.0.0.0/24", "10.0.1.0/24"))
        report = _projectable_observation((first, sibling))
        report.start("rpki", (first, sibling))
        for route, code in ((first, "dns-timeout"), (sibling, "http-timeout")):
            report.attempt("rpki", route)
            report.record_route_result(route, None, (code,))
        report.finish("rpki")
        draft = report.snapshot()
        for substitute in (False, True):
            with self.subTest(substitute=substitute):
                contributors = tuple(
                    (
                        finding,
                        frozenset({sibling})
                        if substitute and finding.code == "dns-timeout"
                        else owners,
                    )
                    for finding, owners in draft.source.route_contributors
                )
                final = finalise_report(
                    replace(draft, source=replace(draft.source, route_contributors=contributors))
                )
                decoded = decode_report(final.text, "audit", wire.REVISION)
                self.assertEqual(final.exit_status, 2)
                self.assertIsNone(
                    decoded.receipts
                )  # Private route commitments are not publishable.
                actual = {(f.code, f.prefix) for f in decoded.findings if f.stage == "rpki"}
                expected = {("http-timeout", None)}
                if not substitute:
                    expected.add(("dns-timeout", None))
                self.assertEqual(actual, expected)

    def test_detached_route_contributors_require_one_record_for_each_retained_finding(self) -> None:
        target, sibling = map(network, ("11.0.0.0/24", "11.0.1.0/24"))
        for result, code in ((Disposition.FAILURE, "rpki-not-found"), (None, "dns-timeout")):
            report = _projectable_observation((target, sibling))
            report.start("rpki", (target, sibling))
            report.attempt("rpki", target)
            report.attempt("rpki", sibling)
            report.record_route_result(sibling, Disposition.FAILURE, ("rpki-invalid-asn",))
            report.record_route_result(target, result, (code,))
            report.finish("rpki")
            draft = report.snapshot()
            baseline = finalise_report(draft)
            self.assertIsNotNone(baseline.receipts)
            entry = next(row for row in draft.source.route_contributors if row[0].code == code)
            without_finding = replace(
                draft, findings=tuple(f for f in draft.findings if f != entry[0])
            )
            with_duplicate = replace(
                draft,
                source=replace(
                    draft.source, route_contributors=(*draft.source.route_contributors, entry)
                ),
            )
            for case, malformed in (
                ("missing finding", without_finding),
                ("duplicate record", with_duplicate),
            ):
                with self.subTest(code=code, case=case):
                    final = finalise_report(malformed)
                    decoded = decode_report(final.text, "audit", wire.REVISION)
                    self.assertEqual(final.exit_status, 2)
                    self.assertIsNone(decoded.receipts)
                    self.assertEqual(final.stages, baseline.stages)
                    actual = {(f.code, f.prefix) for f in decoded.findings if f.stage == "rpki"}
                    expected = {("rpki-invalid-asn", str(sibling))}
                    self.assertEqual(actual, expected)

    def test_route_finding_limits_do_not_invalidate_detached_contributors(self) -> None:
        routes = tuple(map(network, ("11.0.0.0/24", "11.0.1.0/24", "11.0.2.0/24")))
        for collect_limit, wire_limit in ((2, 3), (3, 2)):
            with self.subTest(collect_limit=collect_limit, wire_limit=wire_limit):
                report = _projectable_observation(routes)
                report.start("rpki", routes)
                with patch("ip_geofeed.domain.reports.MAX_FINDINGS", collect_limit):
                    for route in routes:
                        report.attempt("rpki", route)
                        report.record_route_result(route, Disposition.FAILURE, ("rpki-not-found",))
                report.finish("rpki")
                draft = report.snapshot()
                self.assertEqual(len(draft.source.route_contributors), collect_limit)
                with patch("ip_geofeed.evidence.encoding.MAX_FINDINGS", wire_limit):
                    final = finalise_report(draft)
                decoded = decode_report(final.text, "audit", wire.REVISION)
                self.assertEqual((final.exit_status, decoded.outcome), (2, "incomplete"))
                self.assertIsNotNone(decoded.receipts)
                self.assertEqual(decoded.stages["rpki"].work, Work(3, 3, 3))
                actual = {f.code for f in decoded.findings}
                expected = {"rpki-not-found", "finding-limit"}
                self.assertEqual(actual, expected)

    def test_rejected_nonconclusive_route_evaluation_taints_later_success(self) -> None:
        route = network("11.0.0.0/24")
        for operation, status in (("clean", 0), ("direct", 2), ("batch", 2)):
            with self.subTest(operation=operation):
                report = _projectable_observation((route,))
                report.start("rpki", (route,))
                report.attempt("rpki", route)
                if operation == "direct":
                    with self.assertRaisesRegex(ValueError, "evaluation must be conclusive"):
                        report.evaluate("rpki", route, Disposition.INCOMPLETE)
                elif operation == "batch":
                    report.record_route_result(route, Disposition.INCOMPLETE, ())
                self.assertEqual(report.execution("rpki").work, Work(1, 1, 0))
                report.evaluate("rpki", route)
                report.finish("rpki")
                final = finalise_report(report.snapshot())
                decoded = decode_report(final.text, "audit", wire.REVISION)
                self.assertEqual(final.exit_status, status)
                self.assertEqual(decoded.receipts is not None, operation == "clean")
                self.assertEqual(decoded.stages["rpki"].work, Work(1, 1, 1))

    def test_redacted_failure_contributor_cannot_borrow_another_routes_reason(self) -> None:
        first, sibling = map(network, ("10.0.0.0/24", "10.0.1.0/24"))
        report = _projectable_observation((first, sibling))
        report.start("rpki", (first, sibling))
        for route, code in ((first, "rpki-not-found"), (sibling, "rpki-invalid-asn")):
            report.attempt("rpki", route)
            report.record_route_result(route, Disposition.FAILURE, (code,))
        report.finish("rpki")
        draft = report.snapshot()
        contributors = tuple(
            (finding, frozenset({sibling}) if finding.code == "rpki-not-found" else owners)
            for finding, owners in draft.source.route_contributors
        )
        final = finalise_report(
            replace(draft, source=replace(draft.source, route_contributors=contributors))
        )
        decoded = decode_report(final.text, "audit", wire.REVISION)
        self.assertEqual(final.exit_status, 2)
        self.assertIsNone(decoded.receipts)
        self.assertEqual(decoded.stages["rpki"].work, Work(2, 2, 2))
        actual = {(f.code, f.prefix) for f in decoded.findings if f.stage == "rpki"}
        expected = {("rpki-invalid-asn", None)}
        self.assertEqual(actual, expected)

    def test_new_result_on_frozen_contradiction_withdraws_receipts(self) -> None:
        route = network("11.0.0.0/24")
        for batch in (False, True):
            with self.subTest(batch=batch):
                report = _projectable_observation((route,))
                report.start("rpki", (route,))
                report.attempt("rpki", route)
                report.record_route_result(
                    route, Disposition.FAILURE, ("rpki-not-found", "rpki-invalid-asn")
                )
                report.finish("rpki")
                before = finalise_report(report.snapshot())
                self.assertIsNotNone(before.receipts)
                if batch:
                    report.record_route_result(route, Disposition.COMPLETE, ())
                else:
                    report.evaluate("rpki", route, Disposition.COMPLETE)
                final = finalise_report(report.snapshot())
                decoded = decode_report(final.text, "audit", wire.REVISION)
                self.assertEqual(final.exit_status, 2)
                self.assertEqual(final.stages, before.stages)
                self.assertIsNone(decoded.receipts)
                actual = {f.code for f in decoded.findings if f.stage == "rpki"}
                expected = {_CONTRADICTION}
                self.assertEqual(actual, expected)

    def test_unattempted_result_does_not_freeze_an_attempted_sibling(self) -> None:
        first, sibling = map(network, ("11.0.0.0/24", "11.0.1.0/24"))
        for batch, result in product((False, True), (Disposition.COMPLETE, Disposition.FAILURE)):
            with self.subTest(batch=batch, result=result):
                report = _projectable_observation((first, sibling))
                report.start("rpki", (first, sibling))
                report.attempt("rpki", sibling)
                if batch:
                    codes = ("rpki-not-found",) if result is Disposition.FAILURE else ()
                    report.record_route_result(first, result, codes)
                else:
                    report.evaluate("rpki", first, result)
                report.add("rpki", "failure", "rpki-invalid-asn", sibling)
                report.evaluate("rpki", sibling, Disposition.FAILURE)
                report.finish("rpki")
                final = finalise_report(report.snapshot())
                decoded = decode_report(final.text, "audit", wire.REVISION)
                self.assertEqual(final.exit_status, 2)
                self.assertEqual(decoded.stages["rpki"].work, Work(2, 1, 1))
                self.assertEqual(decoded.stages["rpki"].reason, StageReason.WORK_INCOMPLETE)
                self.assertIsNone(decoded.receipts)
                assessment = assess_report(decoded, wire.MANAGED_OBLIGATIONS)
                actual = {(f.code, f.prefix) for f in assessment.findings if f.stage == "rpki"}
                expected = {("rpki-invalid-asn", str(sibling))}
                self.assertEqual(actual, expected)

    def test_shared_redacted_failure_cannot_hide_detached_disposition_substitution(self) -> None:
        first, second = map(network, ("10.0.0.0/24", "10.0.1.0/24"))
        report = _projectable_observation((first, second))
        report.start("rpki", (first, second))
        for route in (first, second):
            report.attempt("rpki", route)
            report.record_route_result(route, Disposition.FAILURE, ("rpki-not-found",))
        report.finish("rpki")
        draft = report.snapshot()
        source = draft.source
        damaged = replace(
            source.rpki, results=((first, Disposition.COMPLETE), (second, Disposition.FAILURE))
        )
        # Check the private predicate separately: redacted identities cannot be committed anyway.
        for proof, expected_support in ((source.rpki, True), (damaged, False)):
            with self.subTest(expected_support=expected_support):
                rows, supported = qualify_route_findings(
                    draft.findings,
                    dict(source.route_contributors),
                    corroborated_route_work(source.observed, proof),
                    report.execution("rpki"),
                    dict(source.route_diagnoses),
                )
                self.assertEqual(supported, expected_support)
                actual = {(f.code, f.prefix) for f in rows if f.stage == "rpki"}
                expected = {("rpki-not-found", None)}
                self.assertEqual(actual, expected)
        final = finalise_report(replace(draft, source=replace(source, rpki=damaged)))
        decoded = decode_report(final.text, "audit", wire.REVISION)
        self.assertIsNone(decoded.receipts)
        self.assertEqual(final.exit_status, 2)
        actual = {(f.code, f.prefix) for f in decoded.findings if f.stage == "rpki"}
        expected = {("rpki-not-found", None)}
        self.assertEqual(actual, expected)

    def test_route_interruption_placement_matches_independent_vocabulary(self) -> None:
        target, sibling = map(network, ("11.0.0.0/24", "11.0.1.0/24"))
        placements = diagnostic_spec.rules() | {"future-route-interruption": frozenset()}
        for (code, rules), batch in product(placements.items(), (False, True)):
            with self.subTest(code=code, batch=batch):
                allowed = not rules or diagnostic_spec.allowed(
                    rules, "audit", "rpki", "incomplete", True
                )
                report = _projectable_observation((target, sibling))
                report.start("rpki", (target, sibling))
                for route in (target, sibling):
                    report.attempt("rpki", route)
                report.record_route_result(sibling, Disposition.FAILURE, ("rpki-not-found",))
                if batch:
                    report.record_route_result(target, None, (code,))
                elif code in diagnostic_spec.RETENTION | {
                    "main-revision-superseded",
                    "rpki-evidence-missing",
                    _CONTRADICTION,
                }:
                    with self.assertRaisesRegex(ValueError, "invalid diagnostic code"):
                        report.add("rpki", "incomplete", code, target)
                else:
                    report.add("rpki", "incomplete", code, target)
                report.finish("rpki")
                final = finalise_report(report.snapshot())
                self.assertEqual(final.exit_status, 2)
                decoded = decode_report(final.text, "audit", wire.REVISION)
                self.assertEqual(decoded.stages["rpki"].work, Work(2, 2, 1))
                self.assertEqual(decoded.receipts is not None, allowed)
                assessment = assess_report(decoded, wire.MANAGED_OBLIGATIONS)
                self.assertIsNone(assessment.route_problem)
                expected = {("rpki-not-found", str(sibling))}
                if allowed:
                    expected.add((code, str(target)))
                actual = {(f.code, f.prefix) for f in assessment.findings if f.stage == "rpki"}
                self.assertEqual(actual, expected)

    def test_direct_route_evaluation_and_batch_agree_on_warning_and_late_conflict(self) -> None:
        target, sibling, pending = map(network, ("11.0.0.0/24", "11.0.1.0/24", "11.0.2.0/24"))
        prior_states = (
            (None, ()),
            (Disposition.COMPLETE, ()),
            (Disposition.FAILURE, ("rpki-not-found",)),
            (Disposition.FAILURE, ("rpki-invalid-length",)),
            (None, ("dns-timeout",)),
        )
        for (prior, codes), proposed, frozen in product(
            prior_states, (Disposition.WARNING, Disposition.COMPLETE), (False, True)
        ):
            with self.subTest(codes=codes, prior=prior, proposed=proposed, frozen=frozen):
                outputs = []
                for batch in (False, True):
                    report = _projectable_observation((target, sibling, pending))
                    report.start("rpki", (target, sibling, pending))
                    report.attempt("rpki", target)
                    report.attempt("rpki", sibling)
                    report.record_route_result(sibling, Disposition.FAILURE, ("rpki-invalid-asn",))
                    if prior is not None or codes:
                        report.record_route_result(target, prior, codes)
                    if frozen:
                        report.finish("rpki")
                    if batch:
                        report.record_route_result(target, proposed, ())
                    else:
                        report.evaluate("rpki", target, proposed)
                    report.finish("rpki")
                    final = finalise_report(report.snapshot())
                    decoded = decode_report(final.text, "audit", wire.REVISION)
                    self.assertEqual(final.exit_status, 2)
                    actual = {(f.code, f.prefix) for f in decoded.findings}
                    self.assertIn(("rpki-invalid-asn", str(sibling)), actual)
                    if proposed == Disposition.WARNING:
                        self.assertIsNone(decoded.receipts)
                        self.assertEqual(
                            decoded.stages["rpki"].work, Work(3, 2, 1 + int(prior is not None))
                        )
                    elif codes:
                        actual_codes = {f.code for f in decoded.findings}
                        self.assertIn(_CONTRADICTION, actual_codes)
                        self.assertFalse(any(f.prefix == str(target) for f in decoded.findings))
                    outputs.append(final.text)
                self.assertEqual(outputs[0], outputs[1])

    def test_detached_route_finding_requires_a_contributor_for_its_public_label(self) -> None:
        target, sibling = map(network, ("11.0.0.0/24", "11.0.1.0/24"))
        report = _projectable_observation((target, sibling))
        report.start("rpki", (target, sibling))
        report.attempt("rpki", target)
        report.attempt("rpki", sibling)
        report.record_route_result(target, Disposition.FAILURE, ("rpki-not-found",))
        report.record_route_result(sibling, Disposition.FAILURE, ("rpki-invalid-asn",))
        report.finish("rpki")
        draft = report.snapshot()
        owner_cases: tuple[frozenset[Network], ...] = (frozenset(), frozenset({sibling}))
        for owners in owner_cases:
            with self.subTest(owners=owners):
                contributors = tuple(
                    (finding, owners if finding.prefix == str(target) else routes)
                    for finding, routes in draft.source.route_contributors
                    if owners or finding.prefix != str(target)
                )
                final = finalise_report(
                    replace(draft, source=replace(draft.source, route_contributors=contributors))
                )
                self.assertEqual(final.exit_status, 2)
                decoded = decode_report(final.text, "audit", wire.REVISION)
                self.assertIsNone(decoded.receipts)
                self.assertEqual(decoded.stages["rpki"].work, Work(2, 2, 2))
                actual = {(f.code, f.prefix) for f in decoded.findings if f.stage == "rpki"}
                expected = {("rpki-invalid-asn", str(sibling))}
                self.assertEqual(actual, expected)

    def test_incremental_route_diagnosis_never_advances_work(self) -> None:
        route = network("11.0.0.0/24")
        for steps in permutations(("evaluate", "rpki-invalid-asn", "rpki-invalid-length")):
            with self.subTest(steps=steps):
                report = _projectable_observation((route,))
                report.start("rpki", (route,))
                report.attempt("rpki", route)
                for step in steps:
                    if step == "evaluate":
                        report.evaluate("rpki", route, Disposition.FAILURE)
                    else:
                        before = report.execution("rpki")
                        report.add("rpki", "failure", step, route)
                        self.assertEqual(report.execution("rpki"), before)
                        if not before.work.evaluated:
                            draft = finalise_report(report.snapshot())
                            self.assertIsNone(draft.receipts)
                            self.assertEqual(draft.exit_status, 2)
                            self.assertFalse(any(f.severity == "failure" for f in draft.findings))
                report.finish("rpki")
                final = finalise_report(report.snapshot())
                self.assertEqual(final.exit_status, 1)
                decoded = decode_report(final.text, "audit", wire.REVISION)
                self.assertEqual(decoded.stages["rpki"].work, Work(1, 1, 1))
                self.assertIsNotNone(decoded.receipts)
                actual = {(f.code, f.prefix) for f in decoded.findings if f.stage == "rpki"}
                expected = {("rpki-invalid-asn", str(route)), ("rpki-invalid-length", str(route))}
                self.assertEqual(actual, expected)

    def test_equal_size_route_plan_cannot_credit_an_unobserved_pending_attempt(self) -> None:
        first, required, foreign = map(network, ("11.0.0.0/24", "11.0.1.0/24", "11.0.2.0/24"))
        for pending, supported in ((required, True), (foreign, False)):
            with self.subTest(supported=supported):
                report = _projectable_observation((first, required))
                report.start("rpki", (first, pending))
                report.attempt("rpki", pending)
                report.attempt("rpki", first)
                report.record_route_result(first, Disposition.COMPLETE, ())
                report.finish("rpki")
                final = finalise_report(report.snapshot())
                decoded = decode_report(final.text, "audit", wire.REVISION)
                self.assertEqual((final.exit_status, decoded.outcome), (2, "incomplete"))
                self.assertEqual(decoded.receipts is not None, supported)
                self.assertEqual(report.execution("rpki"), decoded.stages["rpki"])
                self.assertEqual(decoded.stages["rpki"].work, Work(2, 2 if supported else 1, 1))
                self.assertEqual(
                    decoded.stages["rpki"].reason,
                    StageReason.WORK_INCOMPLETE if supported else StageReason.WORK_ID_UNKNOWN,
                )

    def test_illegal_route_transition_withholds_receipts_without_crediting_extra_work(self) -> None:
        first, second, foreign = map(network, ("11.0.0.0/24", "11.0.1.0/24", "11.0.2.0/24"))
        for operation, result in product(
            ("partial", "foreign-attempt", "unattempted-result"),
            (None, Disposition.COMPLETE, Disposition.FAILURE),
        ):
            with self.subTest(operation=operation, result=result):
                report = _projectable_observation((first, second))
                report.start("rpki", (first, second))
                expected: set[tuple[str, str | None]] = set()
                if result is not None:
                    report.attempt("rpki", first)
                    negative = result == Disposition.FAILURE
                    report.record_route_result(
                        first, result, ("rpki-not-found",) if negative else ()
                    )
                    if negative:
                        expected.add(("rpki-not-found", str(first)))
                else:
                    expected.add(("rpki-evidence-missing", None))
                if operation == "foreign-attempt":
                    report.attempt("rpki", foreign)
                elif operation == "unattempted-result":
                    report.evaluate("rpki", second)
                report.finish("rpki")
                final = finalise_report(report.snapshot())
                decoded = decode_report(final.text, "audit", wire.REVISION)
                self.assertEqual((final.exit_status, decoded.outcome), (2, "incomplete"))
                legal = operation == "partial"
                self.assertEqual(decoded.receipts is not None, legal)
                execution = decoded.stages["rpki"]
                count = int(result is not None)
                self.assertEqual(execution.work, Work(2, count, count))
                self.assertEqual(
                    execution.reason,
                    StageReason.WORK_ID_UNKNOWN
                    if operation == "foreign-attempt"
                    else StageReason.WORK_INCOMPLETE,
                )
                if not legal:
                    expected.add(("receipt-evidence-unavailable", None))
                actual = {(f.code, f.prefix) for f in decoded.findings}
                self.assertEqual(actual, expected)

    def test_route_scope_mismatch_retains_stage_deadline_but_not_an_unbound_lookup_stop(
        self,
    ) -> None:
        first, second, foreign = map(network, ("11.0.0.0/24", "11.0.1.0/24", "11.0.2.0/24"))
        for attempts in (0, 1):
            with self.subTest(attempts=attempts):
                report = _projectable_observation((first, second))
                report.start("rpki", (first, foreign))
                if attempts:
                    report.attempt("rpki", first)
                    report.record_route_result(first, Disposition.COMPLETE, ())
                report.add("rpki", "incomplete", "deadline-exceeded")
                report.add("rpki", "incomplete", "dns-timeout")
                report.add("rpki", "failure", "deadline-exceeded")  # Still needs a route.
                report.add("authority", "info", "geofeed-signature-not-verified")
                report.finish("rpki")
                final = finalise_report(report.snapshot())
                decoded = decode_report(final.text, "audit", wire.REVISION)
                self.assertEqual((final.exit_status, decoded.outcome), (2, "incomplete"))
                self.assertIsNone(decoded.receipts)
                self.assertEqual(decoded.stages["rpki"].work, Work(2, attempts, attempts))
                actual = {(f.stage, f.severity, f.code, f.prefix) for f in decoded.findings}
                expected = {
                    ("rpki", "incomplete", "deadline-exceeded", None),
                    ("bgp", "incomplete", "receipt-evidence-unavailable", None),
                    ("authority", "info", "geofeed-signature-not-verified", None),
                }
                self.assertEqual(actual, expected)
                self.assertIsNone(assess_report(decoded, None).route_problem)

    def test_route_diagnostics_require_binding_or_an_incomplete_stage_deadline(self) -> None:
        first, second, foreign = map(network, ("11.0.0.0/24", "11.0.1.0/24", "11.0.2.0/24"))
        for planned, evaluated, rejected, code, retained, receipts in (
            ((first, second), (first,), False, "http-timeout", None, False),
            ((first, second), (first,), True, "http-timeout", None, False),
            ((first, foreign), (), False, "dns-timeout", "rpki-evidence-missing", False),
            ((first, second), (), False, "deadline-exceeded", "deadline-exceeded", True),
            ((first, second), (first, second), False, "deadline-exceeded", None, False),
            ((first, second), (first, second), False, "dns-timeout", None, False),
        ):
            with self.subTest(planned=planned, evaluated=evaluated, rejected=rejected, code=code):
                report = _projectable_observation((first, second))
                report.start("rpki", planned)
                for route in evaluated:
                    report.attempt("rpki", route)
                    report.record_route_result(route, Disposition.COMPLETE, ())
                if rejected:
                    report.attempt("rpki", foreign)
                report.add("rpki", "incomplete", code)
                report.finish("rpki")
                final = finalise_report(report.snapshot())
                decoded = decode_report(final.text, "audit", wire.REVISION)
                self.assertEqual(final.exit_status, 2)
                self.assertEqual(decoded.receipts is not None, receipts)
                assessment = assess_report(decoded, wire.MANAGED_OBLIGATIONS)
                self.assertIsNone(assessment.route_problem)
                expected = {retained} if retained is not None else set()
                for findings in (decoded.findings, assessment.findings):
                    actual = {f.code for f in findings if f.stage == "rpki"}
                    self.assertEqual(actual, expected)

    def test_late_route_transitions_distinguish_frozen_replays_from_new_work(self) -> None:
        first, second, foreign = map(network, ("11.0.0.0/24", "11.0.1.0/24", "11.0.2.0/24"))
        for operation, pending, legal in (
            ("retry", False, True),
            ("retry", True, True),
            ("same-result", False, True),
            ("foreign-attempt", False, False),
            ("unattempted-result", False, False),
            ("pending-result", True, False),
        ):
            with self.subTest(operation=operation, pending=pending):
                report = _projectable_observation((first, second))
                report.start("rpki", (first, second))
                report.attempt("rpki", first)
                report.record_route_result(first, Disposition.FAILURE, ("rpki-not-found",))
                if pending:
                    report.attempt("rpki", second)
                    report.record_route_result(second, None, ("dns-timeout",))
                report.finish("rpki")
                before = report.snapshot()
                if operation == "retry":
                    report.attempt("rpki", second if pending else first)
                elif operation == "same-result":
                    report.evaluate("rpki", first, Disposition.FAILURE)
                elif operation == "foreign-attempt":
                    report.attempt("rpki", foreign)
                else:
                    report.evaluate("rpki", second)
                after = report.snapshot()
                self.assertEqual(
                    (after.stages, after.source.rpki), (before.stages, before.source.rpki)
                )
                final = finalise_report(after)
                decoded = decode_report(final.text, "audit", wire.REVISION)
                self.assertEqual(final.exit_status, 2)
                self.assertEqual(decoded.receipts is not None, legal)
                assessment = assess_report(decoded, wire.MANAGED_OBLIGATIONS)
                self.assertIsNone(assessment.route_problem)
                expected: set[tuple[str, str | None]] = {("rpki-not-found", str(first))}
                if operation == "pending-result":
                    expected.add((_CONTRADICTION, None))
                elif pending:
                    expected.add(("dns-timeout", str(second)))
                actual = {(f.code, f.prefix) for f in assessment.findings if f.stage == "rpki"}
                self.assertEqual(actual, expected)

    def test_detached_route_proof_keeps_only_failures_with_a_supported_contributor(self) -> None:
        first, public, hidden = map(network, ("11.0.0.0/24", "11.0.1.0/24", "10.0.0.0/24"))
        for (sibling, retained), drop_result in product(
            ((None, None), (public, str(public)), (hidden, None)), (False, True)
        ):
            with self.subTest(sibling=sibling, drop_result=drop_result):
                routes = (first,) if sibling is None else (first, sibling)
                report = _projectable_observation(routes)
                report.start("rpki", routes)
                for route in routes:
                    report.attempt("rpki", route)
                    report.record_route_result(route, Disposition.FAILURE, ("rpki-not-found",))
                report.finish("rpki")
                draft = report.snapshot()
                evidence = draft.source.rpki
                proof = replace(
                    evidence,
                    results=tuple(
                        (route, Disposition.COMPLETE if route == first else result)
                        for route, result in evidence.results
                        if route != first or not drop_result
                    ),
                )
                final = finalise_report(replace(draft, source=replace(draft.source, rpki=proof)))
                self.assertEqual(final.exit_status, 2)
                decoded = decode_report(final.text, "audit", wire.REVISION)
                self.assertIsNone(decoded.receipts)
                assessment = assess_report(decoded, wire.MANAGED_OBLIGATIONS)
                self.assertIsNone(assessment.route_problem)
                expected = {("rpki-not-found", retained)} if sibling is not None else set()
                for findings in (decoded.findings, assessment.findings):
                    actual = {(f.code, f.prefix) for f in findings if f.stage == "rpki"}
                    self.assertEqual(actual, expected)

    def test_route_scope_mismatch_retains_only_supported_work_and_diagnostics(self) -> None:
        for labels, visible in (
            (("11.0.0.0/24", "11.0.1.0/24", "11.0.2.0/24"), True),
            (("2001:4860::/48", "2001:4860:1::/48", "2001:4860:2::/48"), True),
            (("10.0.0.0/24", "10.0.1.0/24", "10.0.2.0/24"), False),
            (("fd00::/48", "fd00:0:1::/48", "fd00:0:2::/48"), False),
        ):
            first, required, foreign = map(network, labels)
            for plan, extra, attempts, evaluated in (
                ((first, foreign), "untouched", 1, 1),
                ((first, foreign), "evaluated", 1, 1),
                ((first,), "untouched", 1, 1),
                ((first, required, foreign), "interrupted", 2, 1),
                ((foreign,), "evaluated", 0, 0),
            ):
                with self.subTest(family=first.version, visible=visible, plan=plan, extra=extra):
                    report = _projectable_observation((first, required))
                    expected: set[tuple[str, str | None]] = {("receipt-evidence-unavailable", None)}
                    report.start("rpki", plan)
                    if first in plan:
                        report.attempt("rpki", first)
                        report.record_route_result(first, Disposition.FAILURE, ("rpki-not-found",))
                        expected.add(("rpki-not-found", str(first) if visible else None))
                    if extra == "evaluated":
                        report.attempt("rpki", foreign)
                        report.evaluate("rpki", foreign, Disposition.FAILURE)
                        report.add("rpki", "failure", "rpki-invalid-asn", foreign)
                    elif extra == "interrupted":
                        report.attempt("rpki", foreign)
                        report.record_route_result(foreign, None, ("dns-timeout",))
                        report.attempt("rpki", required)
                        report.record_route_result(required, None, ("dns-timeout",))
                        expected.add(("dns-timeout", str(required) if visible else None))
                    report.add("rpki", "incomplete", "connect-unavailable")  # No route binding.
                    active = report.execution("rpki")
                    report.finish("rpki")
                    if not attempts:
                        expected.add(("rpki-evidence-missing", None))
                    final = finalise_report(report.snapshot())
                    decoded = decode_report(final.text, "audit", wire.REVISION)
                    self.assertEqual((final.exit_status, decoded.outcome), (2, "incomplete"))
                    self.assertIsNone(decoded.receipts)
                    execution = decoded.stages["rpki"]
                    self.assertEqual((active, report.execution("rpki")), (execution, execution))
                    self.assertEqual(execution.work, Work(2, attempts, evaluated))
                    self.assertEqual(
                        execution.reason,
                        StageReason.WORK_ID_UNKNOWN
                        if attempts
                        else StageReason.WORK_SCOPE_MISMATCH,
                    )
                    actual = {(f.code, f.prefix) for f in decoded.findings}
                    self.assertEqual(actual, expected)

    def test_route_plan_absence_and_empty_observations_preserve_valid_fallbacks(self) -> None:
        route = network("11.0.0.0/24")
        for origins, foreign_plan, reason, expected, status in (
            ((route,), False, StageReason.WORK_INCOMPLETE, 1, 2),
            ((), False, StageReason.NO_OBSERVED_ROUTES, 0, 0),
            ((), True, StageReason.WORK_SCOPE_MISMATCH, None, 2),
            (None, False, StageReason.BGP_UNAVAILABLE, None, 2),
            (None, True, StageReason.WORK_SCOPE_MISMATCH, None, 2),
        ):
            with self.subTest(origins=origins, foreign_plan=foreign_plan):
                report = _projectable_observation(origins or ())
                if origins is None:
                    report.reset("bgp")
                    report.start("bgp", ("snapshot",))
                    report.attempt("bgp", "snapshot")
                    report.add("bgp", "incomplete", "dns-timeout")
                if foreign_plan:
                    report.start("rpki", (route,))
                    report.attempt("rpki", route)
                    report.finish("rpki")
                elif reason == StageReason.NO_OBSERVED_ROUTES:
                    report.add("bgp", "warning", "no-observed-origin-routes")
                    report.skip("rpki", reason)
                elif reason == StageReason.BGP_UNAVAILABLE:
                    report.skip("rpki", reason)
                final = finalise_report(report.snapshot())
                decoded = decode_report(final.text, "audit", wire.REVISION)
                self.assertEqual(final.exit_status, status)
                self.assertEqual(decoded.receipts is None, foreign_plan)
                self.assertEqual(decoded.stages["rpki"].work, Work(expected, 0, 0))
                self.assertEqual(decoded.stages["rpki"].reason, reason)

    def test_detached_route_proof_cannot_turn_malformed_results_or_counts_into_a_pass(self) -> None:
        first, second = map(network, ("11.0.0.0/24", "2001:4860::/48"))
        report = _projectable_observation((first, second))
        report.start("rpki", (first, second))
        for route in (first, second):
            report.attempt("rpki", route)
            report.record_route_result(route, Disposition.COMPLETE, ())
        report.finish("rpki")
        snapshot = report.snapshot()
        baseline = finalise_report(snapshot)
        self.assertEqual(baseline.exit_status, 0)
        self.assertIsNotNone(decode_report(baseline.text, "audit", wire.REVISION).receipts)
        work = snapshot.source.rpki
        first_result, second_result = work.results
        mismatched_counts = replace(
            snapshot,
            stages=tuple(
                (stage, replace(row, work=Work(1, 1, 1)) if stage == "rpki" else row)
                for stage, row in snapshot.stages
            ),
        )
        for label, detached, counts in (
            (
                "duplicate",
                replace(work, results=(first_result, first_result, second_result)),
                Work(2, 2, 1),
            ),
            (
                "conflicting duplicate",
                replace(work, results=(first_result, (first, Disposition.FAILURE), second_result)),
                Work(2, 2, 1),
            ),
            (
                "inconclusive",
                replace(work, results=(first_result, (second, Disposition.INCOMPLETE))),
                Work(2, 2, 1),
            ),
            ("missing result", replace(work, results=(first_result,)), Work(2, 2, 1)),
            ("missing attempt", replace(work, attempted=frozenset({first})), Work(2, 1, 1)),
            ("stale counts", work, Work(2, 2, 2)),
        ):
            with self.subTest(label=label):
                draft = mismatched_counts if label == "stale counts" else snapshot
                final = finalise_report(replace(draft, source=replace(draft.source, rpki=detached)))
                decoded = decode_report(final.text, "audit", wire.REVISION)
                self.assertEqual((final.exit_status, decoded.outcome), (2, "incomplete"))
                self.assertIsNone(decoded.receipts)
                self.assertEqual(decoded.stages["rpki"].work, counts)
                self.assertEqual(decoded.stages["rpki"].reason, StageReason.WORK_ID_UNKNOWN)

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
                [
                    line
                    for line in output.splitlines()
                    if line.startswith("- `audit/rpki`: **") and "**unverified detail**" not in line
                ],
                [f"- `audit/rpki`: **incomplete** (`{_CONTRADICTION}`)"],
            )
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

    def test_matching_singleton_commitments_cannot_account_for_two_evaluations(self) -> None:
        a, b = "11.0.0.0/24", "11.0.1.0/24"
        claims: tuple[Claim, ...] = ((a, "not-found"),)
        audit = _audit(claims, (a, b))
        self.assertEqual(validate_report(wire.encode(audit), "audit", wire.REVISION), "failure")
        singleton = _commitment((a,))
        object_fields(audit["receipts"]).update(observed_sha256=singleton, rpki_sha256=singleton)
        raw = wire.encode(audit)
        with self.assertRaises(ValueError):
            validate_report(raw, "audit", wire.REVISION)
        self.assert_disputed_handoff(raw, claims, status=1)

    def test_wrong_count_observation_commitments_still_bound_named_membership(self) -> None:
        a, b, c, d = (f"11.0.{i}.0/24" for i in range(4))
        failure: Claim = (a, "not-found")
        stops: tuple[Claim, ...] = ((b, "interrupted"), (c, "interrupted"))
        cases = (
            ((b,), stops[:1]),
            ((b, c), stops),
            ((a, b, c), (failure, *stops)),
        )
        for committed, retained in cases:
            with self.subTest(committed=committed):
                audit = _audit((failure, *stops), (a,), (b, c), observed=(a, b, c, d))
                object_fields(audit["receipts"])["observed_sha256"] = _commitment(committed)
                self.assert_disputed_handoff(wire.encode(audit), retained, status=2)

    def test_unnamed_singleton_evaluation_cannot_erase_proven_observed_stops(self) -> None:
        a, b, c, d = (f"11.0.{i}.0/24" for i in range(4))
        stops: tuple[Claim, ...] = ((b, "interrupted"), (c, "interrupted"))
        audit = _audit(stops, (a,), (b, c), observed=(a, b, c, d))
        original = decode_report(wire.encode(audit), "audit", wire.REVISION)
        self.assertIsNone(assess_report(original, wire.MANAGED_OBLIGATIONS).route_problem)
        object_fields(audit["receipts"])["observed_sha256"] = _commitment((b, c))
        self.assert_disputed_handoff(wire.encode(audit), stops, status=2)

    def test_unknown_evaluation_membership_cannot_displace_observed_stops(self) -> None:
        for size in range(2, 7):
            routes = tuple(f"11.0.{i}.0/24" for i in range(size))
            stop = "11.1.0.0/24"
            claims: tuple[Claim, ...] = ((routes[0], "not-found"), (stop, "interrupted"))
            with self.subTest(size=size):
                audit = _audit(claims, routes, (stop,))
                original = decode_report(wire.encode(audit), "audit", wire.REVISION)
                self.assertIsNone(assess_report(original, wire.MANAGED_OBLIGATIONS).route_problem)
                observed = _commitment((routes[0], stop))
                object_fields(audit["receipts"])["observed_sha256"] = observed
                self.assert_disputed_handoff(wire.encode(audit), claims, status=2)

    def test_contradicted_scope_reserves_names_without_double_counting_collisions(self) -> None:
        a, b, c, d = (f"11.0.{i}.0/24" for i in range(4))
        stops: tuple[Claim, ...] = ((b, "interrupted"), (c, "interrupted"))
        for label, retained in ((c, stops[:1]), (None, stops)):
            with self.subTest(label=label):
                audit = _audit((*stops, (label, "not-found")), (a, d), (b, c))
                object_fields(audit["receipts"])["observed_sha256"] = _commitment((b, c))
                self.assert_disputed_handoff(wire.encode(audit), retained, status=2)

    def test_wrong_count_evaluation_commitments_still_bound_named_membership(self) -> None:
        a, b, c, d, e, f = (f"11.0.{i}.0/24" for i in range(6))
        failure: Claim = (a, "not-found")
        stops: tuple[Claim, ...] = ((b, "interrupted"), (c, "interrupted"))
        cases = (
            ((b,), stops[1:]),
            ((a,), (failure, *stops)),
            ((b, c), ()),
            ((a, b, c), (failure,)),
        )
        for committed, retained in cases:
            with self.subTest(committed=committed):
                audit = _audit((failure, *stops), (a, d, e, f), (b, c), observed=(a, b, c, d, e, f))
                object_fields(audit["receipts"])["rpki_sha256"] = _commitment(committed)
                self.assert_disputed_handoff(wire.encode(audit), retained, status=2)

    def test_wrong_count_named_failure_cohort_preserves_compatible_redacted_sibling(self) -> None:
        a, b, c, d = (f"11.0.{i}.0/24" for i in range(4))
        claims: tuple[Claim, ...] = (
            (a, "not-found"),
            (b, "invalid-asn"),
            (None, "invalid-length"),
            (d, "interrupted"),
        )
        audit = _audit(claims, (a, b, c), (d,))
        object_fields(audit["receipts"])["rpki_sha256"] = _commitment((a, b))
        self.assert_disputed_handoff(wire.encode(audit), claims, status=2)

    def test_matching_smaller_commitments_do_not_supply_a_phantom_redacted_slot(self) -> None:
        a, b = "11.0.0.0/24", "11.0.1.0/24"
        for reason in ("not-found", "invalid-asn"):
            with self.subTest(reason=reason):
                claims: tuple[Claim, ...] = ((a, "not-found"), (None, reason))
                audit = _audit(claims, (a, b))
                self.assertTrue(fits(claims, (a, b), ()))
                singleton = _commitment((a,))
                object_fields(audit["receipts"]).update(
                    observed_sha256=singleton, rpki_sha256=singleton
                )
                retained = claims if fits(claims, (a,), ()) else ()
                self.assert_disputed_handoff(wire.encode(audit), retained, status=1)

    def test_matching_larger_evaluation_commitment_leaves_no_proven_pending_slot(self) -> None:
        a, b, c, d, e = (f"11.0.{i}.0/24" for i in range(5))
        claims: tuple[Claim, ...] = (
            (b, "interrupted"),
            (c, "interrupted"),
            (d, "interrupted"),
            (None, "interrupted"),
        )
        audit = _audit(claims, (a,), (b, c), observed=(a, b, c, d, e))
        object_fields(audit["receipts"])["rpki_sha256"] = _commitment((b, c, d))
        self.assert_disputed_handoff(wire.encode(audit), (), status=2)

    def test_partial_route_commitments_leave_anonymous_work_and_recovery_controls_intact(
        self,
    ) -> None:
        a, b, c, d = (f"11.0.{i}.0/24" for i in range(4))
        claims: tuple[Claim, ...] = ((a, "not-found"), (None, "interrupted"))
        self.assertTrue(fits(claims, (a, b), (c,)))
        publication = decode_report(
            wire.forwarded(_PUBLICATION), "publication", wire.REVISION, run=wire.BINDING
        )
        for doc, status, outcome, recovery in (
            (_audit(claims, (a, b), (c,), observed=(a, b, c, d)), 2, "incomplete", "attention"),
            (_audit((), (a, b)), 0, "pass", "recover"),
        ):
            raw = wire.encode(doc)
            with self.subTest(outcome=outcome):
                self.assertEqual(validate_report(raw, "audit", wire.REVISION), outcome)
                forwarded = live_checks._validated_report(
                    wire.child_output(raw),
                    "audit",
                    wire.REVISION,
                    status,
                    obligations=wire.MANAGED_OBLIGATIONS,
                    audit_window=wire.ATTEMPT,
                    run=wire.BINDING,
                )
                self.assertIsNone(forwarded.log_problem)
                decoded = decode_report(forwarded.line, "audit", wire.REVISION, run=wire.BINDING)
                decision = issues.decide_recovery(
                    decoded, publication, obligations=wire.MANAGED_OBLIGATIONS, window=wire.ATTEMPT
                )
                self.assertEqual(decision.decision, recovery)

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

    def test_frozen_negative_batch_replay_still_requires_a_diagnosis(self) -> None:
        first, other = map(network, ("11.0.0.0/24", "11.0.1.0/24"))
        for origins, status in (((first,), 1), ((first, other), 2)):
            with self.subTest(origins=origins):
                report = _projectable_observation(origins)
                report.start("rpki", origins)
                report.attempt("rpki", first)
                report.record_route_result(first, Disposition.FAILURE, ("rpki-not-found",))
                report.finish("rpki")
                original = finalise_report(report.snapshot())
                self.assertEqual(original.exit_status, status)
                self.assertIsNotNone(original.receipts)
                report.evaluate("rpki", first, Disposition.FAILURE)
                self.assertEqual(finalise_report(report.snapshot()), original)
                report.record_route_result(first, Disposition.FAILURE, ("rpki-not-found",))
                self.assertEqual(finalise_report(report.snapshot()), original)

                report.record_route_result(first, Disposition.FAILURE, ())
                rejected = finalise_report(report.snapshot())
                decoded = decode_report(rejected.text, "audit", wire.REVISION)
                self.assertEqual((rejected.exit_status, decoded.outcome), (2, "incomplete"))
                self.assertIsNone(decoded.receipts)
                self.assertEqual(rejected.stages, original.stages)
                supported = assess_report(decoded, wire.MANAGED_OBLIGATIONS).findings
                actual = {(f.code, f.prefix) for f in supported if f.stage == "rpki"}
                expected = {("rpki-not-found", str(first))}
                self.assertEqual(actual, expected)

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
