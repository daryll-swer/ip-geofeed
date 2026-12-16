"""Exercise report bounds, authority refresh and the publisher handoff."""

import json
import unittest
from collections.abc import Callable
from copy import deepcopy
from dataclasses import replace
from ipaddress import IPv4Network, IPv6Network
from typing import Never
from unittest.mock import Mock, patch

from ip_geofeed.authority.discovery import Discovery, Selection
from ip_geofeed.domain.common import InputError
from ip_geofeed.domain.execution import Disposition, StageReason
from ip_geofeed.domain.findings import Finding
from ip_geofeed.domain.networks import Span, network
from ip_geofeed.domain.obligations import CellWitness, cover, partition_scope
from ip_geofeed.domain.reports import (
    CURRENCY_CHECK_SECONDS,
    MAX_FINDINGS,
    MAX_REPORT_CHARS,
    PUBLICATION_WINDOW,
    Report,
    ReportMode,
    ReportSeverity,
    ReportStage,
    Work,
)
from ip_geofeed.evidence.encoding import RUN_BINDING_RESERVE, _fit_report, finalise_report
from ip_geofeed.evidence.validation import validate_report
from ip_geofeed.networking.deadlines import Deadline, FetchError
from ip_geofeed.networking.transport import Response
from ip_geofeed.publication.verification import verify_publication
from tests.support.fixtures import (
    FIXTURE_ORIGINS,
    Timer,
    complete_discovery,
    complete_work,
    issue_lines,
    projectable_report,
    report_fixture,
    serialise_fixture,
    stale_currency,
)
from tests.support.publication import record_selection

REVISION = "a" * 40
PREFIX = network("8.8.8.0/24")
EXPECTED = b"8.8.8.0/24,US,,,0001\r\n"
STALE = b"8.8.8.0/24,US,,,0002\r\n"


def complete_report(mode: ReportMode = "publication") -> Report:
    return report_fixture(mode, REVISION)


def partial_work(report: Report, stage: ReportStage) -> None:
    report.start(stage, ("done", "unavailable"))
    report.attempt(stage, "done")
    report.evaluate(stage, "done")
    report.attempt(stage, "unavailable")


def selection(url: str) -> Discovery:
    span = Span.of(PREFIX)
    return Discovery((Selection(PREFIX, span, span, url, False),))


class ReportTests(unittest.TestCase):
    def test_authority_limit_precedes_admission_through_both_interfaces(self) -> None:
        prefixes = tuple(network(f"11.0.{i // 256}.{i % 256}/32") for i in range(1024))
        oversized = (*prefixes, network("11.0.4.0/24"))
        for direct in (False, True):
            report = Report("audit", REVISION)
            complete_work(report, "input")
            before = report.snapshot()
            if direct:
                with self.assertRaisesRegex(ValueError, "authority"):
                    report.start("authority", oversized)
            else:
                self.assertFalse(report.plan_authority(frozenset(oversized), oversized))
            self.assertEqual(report.snapshot(), before)
            self.assertTrue(report.plan_authority(frozenset(prefixes), prefixes))
            report.attempt("authority", prefixes[0])
            self.assertEqual(report.execution("authority").work, Work(1024, 1, 0))

    def test_readmitting_input_does_not_reuse_dependent_evidence(self) -> None:
        for mode in ("audit", "publication"):
            report = projectable_report(mode, REVISION)
            report.reset("input")
            complete_work(report, "input")
            final = finalise_report(report.snapshot())
            self.assertEqual(validate_report(final.text, mode, REVISION), "incomplete")
            self.assertIsNone(final.discovery)
            self.assertIsNone(final.observations)
            for stage, execution in final.stages:
                if stage != "input":
                    self.assertEqual(execution.work, Work(None, 0, 0))

    def test_supersession_can_only_be_recorded_by_a_currency_transition(self) -> None:
        report = projectable_report("publication", REVISION)
        cases: tuple[tuple[ReportSeverity, str], ...] = (
            ("superseded", "main-revision-superseded"),
            ("superseded", "extension"),
            ("incomplete", "main-revision-superseded"),
        )
        for severity, code in cases:
            with self.assertRaises(ValueError):
                report.add("currency", severity, code)
        self.assertEqual(finalise_report(report.snapshot()).outcome, "pass")
        report.supersede()
        for stage in ("input", "currency"):
            with self.assertRaises(ValueError):
                report.reset(stage)
        with self.assertRaises(ValueError):
            report.begin_currency_check()
        final = finalise_report(report.snapshot())
        self.assertEqual(validate_report(final.text, "publication", REVISION), "superseded")

    def test_supersession_rejects_contradictions_before_changing_either_stage(self) -> None:
        for reason in ("unknown", "conflict", "skip", "repeated", "negative"):
            report = Report("publication", REVISION)
            report.begin_currency_check()
            report.attempt("currency", "head")
            result = Disposition.FAILURE if reason == "negative" else Disposition.COMPLETE
            report.evaluate("currency", "head", result)
            if reason == "unknown":
                report.attempt("currency", "foreign")
            elif reason == "conflict":
                report.evaluate("currency", "head", Disposition.FAILURE)
            elif reason == "skip":
                report.skip("publication", StageReason.AUTHORITY_BLOCKED)
            elif reason == "repeated":
                report.supersede()
            before = report.snapshot()
            with self.subTest(reason=reason), self.assertRaises(ValueError):
                report.supersede()
            self.assertEqual(before, report.snapshot())

    def test_stop_requires_head_and_a_coherent_publication_plan(self) -> None:
        blank = Report("publication", REVISION)
        original = blank.snapshot()
        with self.assertRaises(ValueError):
            blank.start("currency", ("foreign",))
        self.assertEqual(original, blank.snapshot())

        for reason in ("empty", "foreign", "unknown", "conflict", "untouched", "attempted"):
            report = projectable_report("publication", REVISION)
            report.reset("publication")
            url = "https://managed.example/feed"
            if reason != "untouched":
                plan = () if reason == "empty" else ("other" if reason == "foreign" else url,)
                report.start("publication", plan)
            if reason in {"attempted", "unknown", "conflict"}:
                report.attempt("publication", "unknown" if reason == "unknown" else url)
            if reason == "conflict":
                report.evaluate("publication", url)
                report.evaluate("publication", url, Disposition.FAILURE)
            with self.subTest(reason=reason):
                if reason in {"untouched", "attempted"}:
                    report.supersede()
                    final = finalise_report(report.snapshot())
                    self.assertEqual(
                        validate_report(final.text, "publication", REVISION), "superseded"
                    )
                else:
                    before = report.snapshot()
                    with self.assertRaises(ValueError):
                        report.supersede()
                    self.assertEqual(before, report.snapshot())

    def test_report_identity_cannot_be_reassigned_or_deleted(self) -> None:
        revision, foreign = "1" * 40, "2" * 40
        report = projectable_report("publication", revision)
        baseline = finalise_report(report.snapshot())
        self.assertIsNotNone(baseline.receipts)
        for field, value in (("revision", foreign), ("mode", "audit")):
            with self.subTest(field=field):
                with self.assertRaises(AttributeError):
                    setattr(report, field, value)
                with self.assertRaises(AttributeError):
                    delattr(report, field)
                self.assertEqual(finalise_report(report.snapshot()), baseline)
        self.assertEqual(validate_report(baseline.text, "publication", revision), "pass")
        with self.assertRaises(ValueError):
            validate_report(baseline.text, "publication", foreign)

    def test_detached_report_cannot_relabel_construction_identity(self) -> None:
        for mode in ("audit", "publication"):
            with self.subTest(mode=mode):
                draft = projectable_report(mode, REVISION).snapshot()
                baseline = finalise_report(draft)
                self.assertIsNotNone(baseline.receipts)
                self.assertEqual(finalise_report(replace(draft)), baseline)
                with self.assertRaisesRegex(ValueError, "invalid report identity"):
                    finalise_report(replace(draft, revision="2" * 40))
                with self.assertRaisesRegex(ValueError, "invalid report identity"):
                    finalise_report(
                        replace(draft, mode="publication" if mode == "audit" else "audit")
                    )

    def test_detached_publication_cannot_receive_another_revisions_completed_work(self) -> None:
        donor = projectable_report("publication", "1" * 40).snapshot()
        recipient = Report("publication", "2" * 40).snapshot()
        self.assertEqual(finalise_report(donor).outcome, "pass")
        self.assertIsNotNone(finalise_report(donor).receipts)
        for foreign in (donor, deepcopy(donor)):
            with self.subTest(copied=foreign is not donor):
                moved = replace(
                    recipient,
                    stages=foreign.stages,
                    findings=foreign.findings,
                    discovery=foreign.discovery,
                    source=foreign.source,
                )
                final = finalise_report(moved)
                self.assertEqual((final.revision, final.exit_status), (recipient.revision, 2))
                self.assertIsNone(final.receipts)
                self.assertEqual(validate_report(final.text, "publication", "2" * 40), "incomplete")

    def test_detached_nested_work_cannot_be_substituted_at_equal_public_counts(self) -> None:
        original = projectable_report("publication", "1" * 40).snapshot()
        foreign = projectable_report("publication", "2" * 40, input_id="foreign-input")
        donor = foreign.snapshot()
        self.assertEqual(original.stages, donor.stages)
        self.assertEqual(original.findings, donor.findings)
        self.assertIsNotNone(finalise_report(original).receipts)
        self.assertIsNotNone(finalise_report(donor).receipts)
        changed = replace(original, source=replace(original.source, input=donor.source.input))
        final = finalise_report(changed)
        self.assertEqual(final.exit_status, 2)
        self.assertIsNone(final.receipts)

    def test_frozen_report_preserves_opaque_hashable_work_identities(self) -> None:
        class NoCopy:
            def __deepcopy__(self, memo: object) -> Never:
                raise AssertionError("work identities are opaque")

        for mode in ("audit", "publication"):
            for identity in (object(), ("typed", object()), NoCopy()):
                with self.subTest(mode=mode, identity_type=type(identity)):
                    report = projectable_report(mode, REVISION, input_id=identity)
                    final = finalise_report(report.snapshot())
                    self.assertEqual(final.outcome, "pass")
                    self.assertIsNotNone(final.receipts)

    def test_mutable_network_attribute_cannot_rewrite_the_frozen_source_baseline(self) -> None:
        draft = projectable_report("publication", REVISION).snapshot()
        original = finalise_report(draft)
        self.assertIsNotNone(original.receipts)
        (witness,) = draft.source.prefixes
        changed_address = network("8.8.8.1").network_address
        for prefix in (witness, deepcopy(witness)):
            with self.subTest(detached=prefix is not witness):
                copy = replace(draft, source=replace(draft.source, prefixes=(prefix,)))
                self.assertEqual(finalise_report(copy), original)
                with patch.object(prefix.prefix, "broadcast_address", changed_address):
                    final = finalise_report(copy)
                self.assertEqual(final.outcome, "incomplete")
                self.assertIsNone(final.receipts)
        self.assertEqual(finalise_report(draft), original)

    def test_rebuilding_sets_cannot_hide_changed_network_keys(self) -> None:
        modes: tuple[ReportMode, ...] = ("publication", "audit")
        for mode in modes:
            draft = projectable_report(mode, REVISION).snapshot()
            work = draft.source.authority
            (expected,) = work.attempted
            first = network(str(expected))
            for duplicate in (True, False):
                changed = network("9.9.9.0/24")
                ids = frozenset((first, changed) if duplicate else (changed,))
                source = replace(draft.source, authority=replace(work, attempted=ids))
                with patch.object(changed, "network_address", first.network_address):
                    final = finalise_report(replace(draft, source=source))
                    self.assertEqual(final.exit_status, 2)
                    self.assertIsNone(final.receipts)
            copy = replace(draft.source, authority=replace(work, attempted=frozenset({first})))
            self.assertEqual(finalise_report(replace(draft, source=copy)).outcome, "pass")

    def test_independent_snapshots_own_their_public_and_private_networks(self) -> None:
        for mode in ("audit", "publication"):
            for label in ("11.0.0.0/24", "2600::/48"):
                with self.subTest(mode=mode, label=label):
                    report = projectable_report(mode, REVISION)
                    prefix = network(label)
                    if mode == "audit":
                        observations = report.observations
                        assert observations is not None
                        report.reset("bgp")
                        report.record_observation(replace(observations), (prefix,))
                        complete_work(report, "bgp")
                        report.start("rpki", (network(label),))
                        report.attempt("rpki", network(label))
                        report.record_route_result(
                            network(label), Disposition.FAILURE, ("rpki-not-found",)
                        )
                        report.finish("rpki")
                    else:
                        report.reset("authority")
                        scope = partition_scope(frozenset({prefix}), frozenset())
                        report.plan_authority(
                            frozenset({network(label)}), (network(label),), scope=scope
                        )
                        report.attempt("authority", network(label))
                        (part,) = scope.partitions
                        area = Span.of(prefix)
                        url = "https://managed.example/evidence"
                        witness = cover(part, (CellWitness(area, False, url, area),))
                        report.record_prefix(
                            replace(witness, prefix=network(label)), Disposition.COMPLETE
                        )
                        report.finish("authority")
                        report.record_discovery(1, 1)
                        complete_work(report, "publication", url)

                    draft, sibling = report.snapshot(), report.snapshot()
                    baseline = finalise_report(sibling)
                    self.assertIsNotNone(baseline.receipts)
                    self.assertEqual(finalise_report(draft), baseline)
                    self.assertEqual(
                        validate_report(baseline.text, mode, REVISION), baseline.outcome
                    )
                    source = draft.source
                    bad_broadcast = prefix.network_address
                    if mode == "audit":
                        assert source.observed is not None and source.rpki.plan is not None
                        projection = draft._route_projection
                        assert projection is not None and projection.observed is not None
                        fields = {
                            "observed": next(iter(source.observed)),
                            "planned": next(iter(source.rpki.plan.ids)),
                            "attempted": next(iter(source.rpki.attempted)),
                            "evaluated": source.rpki.results[0][0],
                            "diagnosed": source.route_diagnoses[0][0],
                            "contributor": next(iter(source.route_contributors[0][1])),
                        }
                        private = next(iter(projection.observed))
                    else:
                        assert source.scope is not None and source.authority.plan is not None
                        private_scope = draft._baseline.source.scope
                        assert private_scope is not None
                        fields = {
                            "policy prefix": next(iter(source.scope.candidate_prefixes)),
                            "partition": source.scope.partitions[0].prefix,
                            "witness": source.prefixes[0].prefix,
                            "planned": next(iter(source.authority.plan.ids)),
                            "attempted": next(iter(source.authority.attempted)),
                            "evaluated": source.authority.results[0][0],
                        }
                        private = next(iter(private_scope.candidate_prefixes))
                    self.assertEqual(len({id(value) for value in fields.values()}), 1)
                    for field, value in fields.items():
                        with self.subTest(field=field):
                            self.assertIsInstance(value, (IPv4Network, IPv6Network))
                            self.assertIsNot(value, private)
                            with patch.object(value, "broadcast_address", bad_broadcast):
                                corrupted = finalise_report(draft)
                                self.assertIsNone(corrupted.receipts)
                                self.assertEqual(corrupted.outcome, "incomplete")
                                self.assertEqual(finalise_report(sibling), baseline)
                                self.assertEqual(finalise_report(report.snapshot()), baseline)
                                if mode == "audit":
                                    self.assertIn(
                                        "rpki-not-found", {f.code for f in corrupted.findings}
                                    )
                            self.assertEqual(finalise_report(draft), baseline)

    def test_unrepresentable_network_preserves_original_stop_and_withholds_receipts(self) -> None:
        cases: tuple[tuple[ReportMode, bool], ...] = (
            ("audit", False),
            ("publication", False),
            ("publication", True),
        )
        for mode, obsolete in cases:
            report = projectable_report(mode, REVISION)
            if obsolete:
                report.supersede()
            draft = report.snapshot()
            prefix = draft.source.prefixes[0].prefix
            with (
                self.subTest(mode=mode, obsolete=obsolete),
                patch.object(prefix, "network_address", network("2600::1").network_address),
            ):
                result = finalise_report(draft)
                self.assertIsNone(result.receipts)
                self.assertEqual(result.outcome, "superseded" if obsolete else "incomplete")

    def test_bad_witness_cannot_restore_unrelated_removed_attempts(self) -> None:
        cases: tuple[tuple[ReportMode, bool], ...] = (
            ("audit", False),
            ("publication", False),
            ("publication", True),
        )
        for mode, obsolete in cases:
            report = projectable_report(mode, REVISION)
            report.reset("authority")
            scope = partition_scope(frozenset({PREFIX}), frozenset())
            report.plan_authority(frozenset({PREFIX}), (PREFIX,), scope=scope)
            report.attempt("authority", PREFIX)
            report.add("authority", "failure", "lease-invalid", PREFIX)
            cell = CellWitness(Span.of(PREFIX), False, None)
            report.record_prefix(cover(scope.partitions[0], (cell,)), Disposition.FAILURE)
            report.finish("authority")
            if obsolete:
                report.supersede()
            draft = report.snapshot()
            source = draft.source
            removed = replace(source.authority, attempted=frozenset())
            for work in (source.authority, removed):
                without_bindings = replace(source, authority=work, work_findings=())
                result = finalise_report(replace(draft, source=without_bindings))
                with self.subTest(mode=mode, obsolete=obsolete, bindings=False):
                    self.assertNotIn("lease-invalid", {f.code for f in result.findings})
                    self.assertIsNone(result.receipts)
                    self.assertEqual(result.outcome, "superseded" if obsolete else "incomplete")
            unaligned = network("8.8.8.0/24")
            damaged = replace(source.prefixes[0], prefix=network("9.9.9.0/24"))
            with (
                patch.object(damaged.prefix, "network_address", network("2600::1").network_address),
                patch.object(unaligned, "network_address", network("8.8.8.1").network_address),
            ):
                substitute = replace(source.authority, attempted=frozenset({unaligned}))
                for work in (source.authority, removed, substitute):
                    for witness in (source.prefixes[0], damaged):
                        with self.subTest(
                            mode=mode,
                            obsolete=obsolete,
                            removed=work is removed,
                            bad=witness is damaged,
                        ):
                            changed = replace(source, authority=work, prefixes=(witness,))
                            result = finalise_report(replace(draft, source=changed))
                            self.assertEqual(
                                "lease-invalid" in {f.code for f in result.findings},
                                work is source.authority,
                            )
                            if witness is damaged or work is not source.authority:
                                self.assertIsNone(result.receipts)
                                self.assertEqual(
                                    result.outcome, "superseded" if obsolete else "incomplete"
                                )

    def test_collision_requires_both_surviving_attempts_and_witnesses(self) -> None:
        other = network("9.9.9.0/24")
        collision = "managed-and-delegated-reference-collision"
        for obsolete in (False, True):
            report = projectable_report("publication", REVISION)
            report.reset("authority")
            scope = partition_scope(frozenset({PREFIX}), frozenset({other}))
            required = scope.required_prefixes
            report.plan_authority(frozenset(required), required, scope=scope)
            for part in scope.partitions:
                area = Span.of(part.prefix)
                report.attempt("authority", part.prefix)
                cell = CellWitness(area, part.prefix == other, "https://example.net/feed", area)
                report.record_prefix(cover(part, (cell,)), Disposition.COMPLETE)
            report.add("authority", "failure", collision)
            report.finish("authority")
            report.record_discovery(1, 1)
            if obsolete:
                report.supersede()
            draft = report.snapshot()
            source = draft.source
            missing = replace(source.authority, attempted=frozenset({PREFIX}))
            for work in (source.authority, missing):
                for witnesses in (source.prefixes, source.prefixes[:1]):
                    supported = work is source.authority and len(witnesses) == 2
                    changed = replace(source, authority=work, prefixes=witnesses)
                    result = finalise_report(replace(draft, source=changed))
                    with self.subTest(obsolete=obsolete, supported=supported):
                        self.assertEqual(collision in {f.code for f in result.findings}, supported)
                        if not supported:
                            self.assertIsNone(result.receipts)
                            self.assertEqual(
                                result.outcome, "superseded" if obsolete else "incomplete"
                            )

    def test_collision_survives_removal_of_unrelated_partition_only(self) -> None:
        shared = network("9.9.9.0/24")
        other = network("11.0.0.0/24")
        code = "managed-and-delegated-reference-collision"
        report = projectable_report("publication", REVISION)
        report.reset("authority")
        scope = partition_scope(frozenset({PREFIX, other}), frozenset({shared}))
        required = scope.required_prefixes
        report.plan_authority(frozenset(required), required, scope=scope)
        for part in scope.partitions:
            area = Span.of(part.prefix)
            report.attempt("authority", part.prefix)
            url = (
                "https://example.net/other" if part.prefix == other else "https://example.net/feed"
            )
            cell = CellWitness(area, part.prefix == shared, url, area)
            report.record_prefix(cover(part, (cell,)), Disposition.COMPLETE)
        report.add("authority", "failure", code)
        report.finish("authority")
        report.record_discovery(2, 2)
        draft = report.snapshot()
        source = draft.source
        for removed in required:
            subset = partition_scope(
                scope.candidate_prefixes - {removed}, scope.delegation_prefixes - {removed}
            )
            witnesses = tuple(w for w in source.prefixes if w.prefix != removed)
            altered = replace(source, scope=subset, prefixes=witnesses)
            with self.subTest(removed=removed):
                result = finalise_report(replace(draft, source=altered))
                self.assertEqual(code in {f.code for f in result.findings}, removed == other)
                self.assertIsNone(result.receipts)
                self.assertEqual(result.outcome, "incomplete")

    def test_detached_additions_cannot_forge_diagnostics_or_loss(self) -> None:
        report = projectable_report("publication", REVISION)
        report.add("input", "warning", "legacy-blank-country")
        draft = report.snapshot()
        advisory = Finding("input", "warning", "omitted-fields")
        for inserted in (
            Finding("currency", "incomplete", "main-reference-ipc-timeout"),
            Finding("publication", "incomplete", "main-reference-ipc-timeout"),
            Finding("authority", "info", "geofeed-signature-not-verified"),
            Finding("publication", "incomplete", "finding-limit"),
            Finding("input", "warning", "report-size-limit"),
            Finding("input", "warning", "main-reference-ipc-timeout"),
            Finding("input", "warning", "deadline-exceeded"),
            Finding("input", "warning", "http-timeout"),
            Finding("input", "warning", "lease-invalid"),
            Finding("input", "failure", "invalid-prefix"),
            replace(advisory, prefix=str(PREFIX)),
            replace(advisory, code="bad code"),
        ):
            with self.subTest(inserted=inserted):
                altered = replace(draft, findings=(*draft.findings, inserted, advisory))
                final = finalise_report(altered)
                self.assertEqual(final.exit_status, 2)
                self.assertIsNone(final.receipts)
                self.assertNotIn(inserted, final.findings)
                self.assertTrue(set(draft.findings) | {advisory} <= set(final.findings))
                self.assertEqual(validate_report(final.text, "publication", REVISION), "incomplete")

    def test_additive_warning_requires_original_and_surviving_input_evaluation(self) -> None:
        completed = projectable_report("publication", REVISION).snapshot()
        empty = Report("publication", REVISION).snapshot()
        advisory = Finding("input", "warning", "omitted-fields")
        for draft, supplied in ((empty, completed), (completed, empty)):
            with self.subTest(original=draft.stages):
                replacement = replace(
                    draft, stages=completed.stages, source=supplied.source, findings=(advisory,)
                )
                final = finalise_report(replacement)
                self.assertEqual(final.exit_status, 2)
                self.assertNotIn(advisory, final.findings)
        with self.assertRaises(ValueError):
            finalise_report(replace(completed, findings=(advisory,) * (2 * MAX_FINDINGS + 1)))

    def test_unbound_prerequisites_cannot_claim_current_publication(self) -> None:
        for obsolete in (False, True):
            report = projectable_report("publication", REVISION)
            if obsolete:
                report.supersede()
            draft = report.snapshot()
            for source in (
                replace(
                    draft.source,
                    input=replace(draft.source.input, attempted=frozenset(), results=()),
                ),
                replace(
                    draft.source,
                    currency=replace(draft.source.currency, attempted=frozenset(), results=()),
                ),
            ):
                final = finalise_report(replace(draft, source=source))
                stages = dict(final.stages)
                for key in ("input", "currency"):
                    self.assertEqual(
                        stages[key].work, Work(1, 1, 1) if obsolete else Work(None, 0, 0)
                    )
                self.assertEqual(stages["publication"].work, Work(None, 0, 0))
                self.assertIsNone(final.receipts)
                self.assertEqual(
                    validate_report(final.text, "publication", REVISION),
                    "superseded" if obsolete else "incomplete",
                )

    def test_pre_input_stop_cannot_be_serialised_without_its_receipt(self) -> None:
        report = Report("publication", REVISION)
        stale_currency(report)
        draft = report.snapshot()
        self.assertIsNotNone(finalise_report(draft).receipts)
        with self.assertRaisesRegex(ValueError, "invalid pre-input supersession"):
            finalise_report(replace(draft, findings=()))

    def test_unscoped_timeout_needs_a_matching_attempt(self) -> None:
        cases: tuple[tuple[ReportMode, ReportStage], ...] = (
            ("publication", "publication"),
            ("audit", "feeds"),
        )
        for mode, stage in cases:
            for attempted in (None, "other", "url"):
                report = Report(mode, REVISION)
                if attempted is not None:
                    report.start(stage, (attempted,))
                    report.attempt(stage, attempted)
                report.add(stage, "incomplete", "http-timeout", work_id="url")
                report.add(stage, "incomplete", "no-managed-publications", work_id="url")
                result = finalise_report(report.snapshot())
                self.assertNotIn("no-managed-publications", {f.code for f in result.findings})
                self.assertEqual(
                    "http-timeout" in {f.code for f in result.findings}, attempted == "url"
                )
                self.assertEqual(result.exit_status, 2)

    def test_edited_progress_uses_common_identities_through_the_receiver(self) -> None:
        cases: tuple[tuple[ReportMode, ReportStage], ...] = (
            ("publication", "publication"),
            ("audit", "feeds"),
        )
        for mode, downstream in cases:
            report = projectable_report(mode, REVISION)
            draft = report.snapshot()
            for stage in ("authority", downstream):
                authority = stage == "authority"
                work = draft.source.authority if authority else draft.source.downstream
                for altered, expected in (
                    (work, Work(1, 1, 1)),
                    (replace(work, results=()), Work(1, 1, 0)),
                    (replace(work, results=work.results * 2), Work(1, 1, 0)),
                    (replace(work, attempted=frozenset({"elsewhere"})), Work(1, 0, 0)),
                ):
                    source = (
                        replace(draft.source, authority=altered)
                        if authority
                        else replace(draft.source, downstream=altered)
                    )
                    stages = tuple(
                        (key, replace(row, work=Work(1, 0, 0)) if key == stage else row)
                        for key, row in draft.stages
                    )
                    final = finalise_report(replace(draft, source=source, stages=stages))
                    self.assertEqual(dict(final.stages)[stage].work, expected)
                    self.assertIsNone(final.receipts)
                    self.assertEqual(validate_report(final.text, mode, REVISION), "incomplete")
            for reset in (downstream, "authority"):
                report.reset(reset)
                result = finalise_report(replace(draft, source=report.snapshot().source))
                self.assertEqual(dict(result.stages)[downstream].work.attempted, 0)
                self.assertEqual(validate_report(result.text, mode, REVISION), "incomplete")

    def test_confirmed_stop_retains_only_surviving_publication_work(self) -> None:
        report = projectable_report("publication", REVISION)
        report.supersede()
        draft = report.snapshot()
        work = draft.source.downstream
        stages = tuple(
            (stage, replace(view, work=Work(1, 0, 0)) if stage == "publication" else view)
            for stage, view in draft.stages
        )
        for evidence, expected in (
            (work, Work(1, 1, 1)),
            (replace(work, results=()), Work(1, 1, 0)),
            (replace(work, results=work.results * 2), Work(1, 1, 0)),
            (replace(work, attempted=frozenset(), results=()), Work(1, 0, 0)),
            (replace(work, plan=None), Work(1, 0, 0)),
            (
                replace(
                    work,
                    attempted=frozenset({"foreign"}),
                    results=(("foreign", Disposition.COMPLETE),),
                ),
                Work(1, 0, 0),
            ),
        ):
            source = replace(draft.source, downstream=evidence)
            result = finalise_report(replace(draft, stages=stages, source=source))
            self.assertEqual(dict(result.stages)["publication"].work, expected)
            self.assertIsNone(result.receipts)
            self.assertEqual(validate_report(result.text, "publication", REVISION), "superseded")

    def test_supersession_preserves_only_qualified_additions(self) -> None:
        report = projectable_report("publication", REVISION)
        report.supersede()
        draft = report.snapshot()
        advisory = Finding("input", "warning", "omitted-fields")
        invented = Finding("publication", "incomplete", "main-reference-ipc-timeout")
        for rows in ((advisory, invented), (*draft.findings, invented, advisory)):
            result = finalise_report(replace(draft, findings=rows))
            self.assertEqual(result.outcome, "superseded")
            self.assertIn(advisory, result.findings)
            self.assertNotIn(invented, result.findings)
            self.assertIsNone(result.receipts)
            self.assertEqual(validate_report(result.text, "publication", REVISION), "superseded")

    def test_supersession_never_restores_an_input_diagnosis_after_withdrawal(self) -> None:
        report = projectable_report("publication", REVISION)
        report.add("input", "warning", "legacy-blank-country")
        report.supersede()
        draft = report.snapshot()
        work = replace(draft.source.input, attempted=frozenset(), results=())
        for rows in ((), draft.findings):
            result = finalise_report(
                replace(draft, source=replace(draft.source, input=work), findings=rows)
            )
            self.assertIsNone(result.receipts)
            self.assertNotIn("legacy-blank-country", {f.code for f in result.findings})
            self.assertEqual(validate_report(result.text, "publication", REVISION), "superseded")

    def test_rediscovery_does_not_repeat_the_revision_input_evaluation(self) -> None:
        report = projectable_report("publication", REVISION)
        report.add("input", "warning", "legacy-blank-country")
        before = report.snapshot()
        scope = before.source.scope
        assert scope is not None
        report.reset("authority")
        report.plan_authority(
            frozenset(scope.required_prefixes), scope.required_prefixes, scope=scope
        )
        refreshed = report.snapshot()
        self.assertGreater(refreshed.source.generation, before.source.generation)
        self.assertEqual(refreshed.source.input, before.source.input)
        self.assertIn(before.findings[0], refreshed.findings)
        added = Finding("input", "warning", "omitted-fields")
        changed = replace(before, source=refreshed.source, findings=(*before.findings, added))
        final = finalise_report(changed)
        self.assertIsNone(final.receipts)
        self.assertTrue({before.findings[0], added} <= set(final.findings))

    def test_public_fitting_counts_distinct_findings_before_either_limit(self) -> None:
        draft = projectable_report("publication", REVISION).snapshot()
        warning = Finding("input", "warning", "omitted-fields")
        other = Finding("input", "warning", "extra-fields-ignored")
        single = finalise_report(replace(draft, findings=(warning,)))
        pair = finalise_report(replace(draft, findings=(warning, other)))
        self.assertIsNotNone(single.receipts)
        self.assertEqual(
            finalise_report(replace(draft, findings=(warning,) * (MAX_FINDINGS + 1))), single
        )
        cap = len(pair.text) + RUN_BINDING_RESERVE
        with patch("ip_geofeed.evidence.encoding.MAX_REPORT_CHARS", cap):
            repeated = replace(draft, findings=(warning, other, warning))
            self.assertEqual(finalise_report(repeated), pair)
        # Exercise distinct extensions through their legitimate collector path.
        report = projectable_report("publication", REVISION)
        for i in range(MAX_FINDINGS + 1):
            report.add("input", "warning", f"advisory-{i}")
        overflow = finalise_report(report.snapshot())
        self.assertEqual((overflow.outcome, overflow.exit_status), ("incomplete", 2))
        self.assertIn("finding-limit", {f.code for f in overflow.findings})
        self.assertLessEqual(len(overflow.findings), MAX_FINDINGS)
        self.assertLessEqual(len(overflow.text), MAX_REPORT_CHARS - RUN_BINDING_RESERVE)

    def test_detached_removal_of_collected_adverse_finding_cannot_enable_recovery(self) -> None:
        for mode in ("audit", "publication"):
            with self.subTest(mode=mode):
                report = projectable_report(mode, REVISION)
                report.add("input", "warning", "legacy-blank-country")
                draft = report.snapshot()
                baseline = finalise_report(draft)
                self.assertEqual(baseline.outcome, "warning")
                self.assertIsNotNone(baseline.receipts)
                final = finalise_report(replace(draft, findings=()))
                self.assertEqual(final.exit_status, 2)
                self.assertIsNone(final.receipts)
                self.assertEqual(validate_report(final.text, mode, REVISION), "incomplete")

    def test_detached_supersession_cannot_be_removed_or_transferred(self) -> None:
        current = projectable_report("publication", "1" * 40).snapshot()
        obsolete = projectable_report("publication", "2" * 40)
        obsolete.supersede()
        stale = obsolete.snapshot()
        self.assertEqual(finalise_report(stale).outcome, "superseded")
        for original, donor, expected in (
            (stale, current, "superseded"),
            (current, stale, "incomplete"),
        ):
            with self.subTest(expected=expected):
                final = finalise_report(
                    replace(original, stages=donor.stages, findings=donor.findings)
                )
                self.assertEqual(final.outcome, expected)
                self.assertIsNone(final.receipts)

    def test_detached_value_copies_and_reordered_public_rows_preserve_receipts(self) -> None:
        for mode in ("audit", "publication"):
            with self.subTest(mode=mode):
                report = projectable_report(mode, REVISION)
                report.add("input", "warning", "legacy-blank-country")
                report.add("input", "warning", "fixture-warning")
                if mode == "audit":
                    route = FIXTURE_ORIGINS[0]
                    report.reset("rpki")
                    report.start("rpki", (route,))
                    report.attempt("rpki", route)
                    report.record_route_result(
                        route, Disposition.FAILURE, ("rpki-invalid-asn", "rpki-invalid-length")
                    )
                    report.finish("rpki")
                draft = report.snapshot()
                baseline = finalise_report(draft)
                copy = deepcopy(draft)
                self.assertIsNotNone(baseline.receipts)
                self.assertEqual(finalise_report(copy), baseline)
                reordered = finalise_report(
                    replace(copy, stages=copy.stages[::-1], findings=copy.findings[::-1])
                )
                self.assertEqual(reordered.receipts, baseline.receipts)
                self.assertEqual(reordered.outcome, baseline.outcome)

    def test_completing_rpki_removes_snapshot_only_missing_evidence(self) -> None:
        report = report_fixture("audit", REVISION, rpki=False)
        missing = {"stage": "rpki", "severity": "incomplete", "code": "rpki-evidence-missing"}
        self.assertIn(missing, report.findings)
        self.assertEqual(finalise_report(report.snapshot()).outcome, "incomplete")
        complete_work(report, "rpki", *FIXTURE_ORIGINS)
        self.assertNotIn(missing, report.findings)
        self.assertEqual(report.stages["rpki"].state, "complete")
        self.assertEqual(validate_report(serialise_fixture(report), "audit", REVISION), "pass")

    def test_missing_required_rpki_round_trips_with_other_findings_and_truncation(self) -> None:
        for severity in ("warning", "failure", "incomplete"):
            for limit in (None, "findings", "size"):
                with self.subTest(severity=severity, limit=limit):
                    report = report_fixture("audit", REVISION, rpki=False)
                    if severity == "incomplete":
                        report.reset("authority")
                        partial_work(report, "authority")
                        report.record_discovery(1, 1)
                        complete_work(report, "feeds")
                    report.add("authority", severity, "other-finding")
                    if limit == "findings":
                        for index in range(MAX_FINDINGS):
                            report.add("feeds", "warning", f"feed-warning-{index}")
                    elif limit == "size":
                        for index in range(20):
                            report.add("feeds", "warning", f"wide-{index}-" + "x" * 49)
                    if limit == "size":
                        baseline = finalise_report(report.snapshot())
                        with patch(
                            "ip_geofeed.evidence.encoding.MAX_REPORT_CHARS",
                            len(baseline.text) + RUN_BINDING_RESERVE - 100,
                        ):
                            raw = finalise_report(report.snapshot()).text
                    else:
                        raw = serialise_fixture(report)
                    self.assertEqual(report.stages["rpki"].state, "incomplete")
                    self.assertEqual(finalise_report(report.snapshot()).exit_status, 2)
                    self.assertEqual(validate_report(raw, "audit", REVISION), "incomplete")
                    self.assertIn(
                        {"stage": "authority", "severity": severity, "code": "other-finding"},
                        report.findings,
                    )

    def test_equal_severity_overflow_retains_missing_rpki_and_proven_failures(self) -> None:
        report = report_fixture("audit", REVISION, rpki=False)
        report.reset("authority")
        partial_work(report, "authority")
        report.record_discovery(2, 1)
        partial_work(report, "feeds")
        other_stages: tuple[ReportStage, ...] = ("authority", "feeds")
        for stage in other_stages:
            report.add(stage, "failure", f"proved-{stage}")
        report.add("feeds", "incomplete", "http-timeout", work_id="unavailable")
        for index in range(MAX_FINDINGS):
            report.add("authority", "incomplete", f"unavailable-{index}")

        raw = serialise_fixture(report)
        self.assertEqual(len(finalise_report(report.snapshot()).findings), MAX_FINDINGS)
        self.assertIn(
            {"stage": "rpki", "severity": "incomplete", "code": "rpki-evidence-missing"},
            report.findings,
        )
        for stage in other_stages:
            self.assertIn(
                {"stage": stage, "severity": "failure", "code": f"proved-{stage}"},
                report.findings,
            )
        self.assertEqual(validate_report(raw, "audit", REVISION), "incomplete")

    def test_count_boundaries_and_round_trip(self) -> None:
        for count in (0, 1, 99, 100, 101, 5000):
            with self.subTest(count=count):
                report = Report("publication", REVISION)
                for stage in ("input", "currency"):
                    complete_work(report, stage)
                scope = partition_scope(frozenset({PREFIX}), frozenset())
                report.plan_authority(frozenset({PREFIX}), (PREFIX,), scope=scope)
                report.attempt("authority", PREFIX)
                for index in range(max(0, count - 1)):
                    report.add("authority", "warning", f"finding-{index}", PREFIX)
                span = Span.of(PREFIX)
                url = "https://managed.example/feed"
                report.record_prefix(
                    cover(scope.partitions[0], (CellWitness(span, False, url, span),)),
                    Disposition.WARNING if count > 1 else Disposition.COMPLETE,
                )
                report.finish("authority")
                report.record_discovery(1, 1)
                report.start("publication", (url,))
                report.attempt("publication", url)
                if count:
                    report.add("publication", "failure", "publication-http-status", work_id=url)
                report.evaluate(
                    "publication", url, Disposition.FAILURE if count else Disposition.COMPLETE
                )
                report.finish("publication")
                final = finalise_report(report.snapshot())
                raw = final.text
                rows = json.loads(raw)["findings"]
                self.assertEqual(len(rows), min(count, MAX_FINDINGS))
                self.assertEqual(len({row["code"] for row in rows}), len(rows))
                self.assertLessEqual(len(raw), MAX_REPORT_CHARS)
                self.assertEqual(raw, serialise_fixture(report))
                self.assertNotIn("\n", raw)
                self.assertTrue(raw.isascii())
                self.assertIsInstance(final.document()["receipts"], dict)
                self.assertEqual(json.loads(raw), final.document())
                complete, lines = issue_lines(raw, "publication", REVISION)
                self.assertEqual(complete, count == 0)
                self.assertFalse(any("invalid report" in line for line in lines))
                markers = [row for row in rows if row["code"] == "finding-limit"]
                if count > MAX_FINDINGS:
                    self.assertEqual(finalise_report(report.snapshot()).outcome, "incomplete")
                    self.assertEqual(
                        markers,
                        [
                            {
                                "stage": "authority",
                                "severity": "incomplete",
                                "code": "finding-limit",
                            }
                        ],
                    )
                else:
                    self.assertEqual(markers, [])
                    self.assertEqual(final.outcome, "failure" if count else "pass")

    def test_actionable_evicts_information_and_snapshots_cannot_mutate_report(self) -> None:
        report = complete_report()
        for index in range(MAX_FINDINGS + 1):
            report.add(
                "authority", "info", "plaintext-whois-url-binding", network(f"2001:4860::{index:x}")
            )
        for private in ("10.0.0.0/8", "127.0.0.0/8"):
            report.add("publication", "failure", "safe-failure", network(private))
        self.assertEqual(finalise_report(report.snapshot()).outcome, "incomplete")
        self.assertEqual(len(finalise_report(report.snapshot()).findings), MAX_FINDINGS)
        self.assertEqual(
            report.findings[-1],
            {"stage": "publication", "severity": "failure", "code": "safe-failure"},
        )
        baseline = serialise_fixture(report)
        snapshot = report.snapshot()
        finalise_report(snapshot).document()["findings"] = []
        report.findings[-1]["code"] = "caller-change"
        report.stages.clear()
        self.assertEqual(serialise_fixture(snapshot), baseline)
        self.assertEqual(serialise_fixture(report), baseline)
        _, lines = issue_lines(baseline, "publication", REVISION)
        self.assertTrue(any("safe-failure" in line for line in lines))

    def test_overflow_preserves_a_proven_failure_per_stage(self) -> None:
        report = complete_report("audit")
        report.reset("authority")
        pending = network("9.9.9.0/24")
        required = frozenset({PREFIX, pending})
        scope = partition_scope(required, frozenset())
        report.plan_authority(required, scope.required_prefixes, scope=scope)
        report.attempt("authority", PREFIX)
        report.add("authority", "failure", "proved-authority", PREFIX)
        urls = tuple(f"https://fixture.example/{index}" for index in range(2 * MAX_FINDINGS + 1))
        area = Span.of(PREFIX)
        cells = tuple(
            CellWitness(
                Span(4, area.first + i, area.last if i == len(urls) - 1 else area.first + i),
                False,
                url,
                area,
            )
            for i, url in enumerate(urls)
        )
        report.record_prefix(cover(scope.partitions[0], cells), Disposition.FAILURE)
        report.attempt("authority", pending)
        report.record_discovery(len(urls), len(urls))
        report.start("feeds", urls)
        report.attempt("feeds", urls[0])
        report.add("feeds", "failure", "proved-feeds", PREFIX, work_id=urls[0])
        report.evaluate("feeds", urls[0], Disposition.FAILURE)
        stages: tuple[ReportStage, ...] = ("authority", "feeds")
        for index, url in enumerate(urls[1:]):
            report.add("authority", "incomplete", f"unavailable-{index}")
            report.attempt("feeds", url)
            report.add("feeds", "incomplete", f"unavailable-{index}", work_id=url)
        final = finalise_report(report.snapshot())
        self.assertEqual(len(final.findings), MAX_FINDINGS)
        self.assertEqual(final.outcome, "incomplete")
        rows = tuple(row.document() for row in final.findings)
        for stage in stages:
            self.assertIn(
                {"stage": stage, "severity": "incomplete", "code": "finding-limit"},
                rows,
            )
            self.assertIn(
                {
                    "stage": stage,
                    "severity": "failure",
                    "code": f"proved-{stage}",
                    "prefix": str(PREFIX),
                },
                rows,
            )
        complete, lines = issue_lines(final.text, "audit", REVISION)
        self.assertFalse(complete)
        self.assertTrue(all(any(f"proved-{stage}" in line for line in lines) for stage in stages))

    def test_reset_recovers_findings_displaced_by_a_prior_authority_snapshot(self) -> None:
        report = complete_report()
        report.add("input", "warning", "keep-input")
        for index in range(MAX_FINDINGS):
            report.add("authority", "failure", f"prior-{index}")
        self.assertEqual(report.stages["input"].state, "complete")
        self.assertEqual(finalise_report(report.snapshot()).outcome, "incomplete")
        for index in range(3):
            report.reset("authority")
            report.add(
                "authority", "info", "plaintext-whois-url-binding", network(f"2001:4860::{index:x}")
            )
            complete_discovery(report)
            complete_work(report, "publication")
            self.assertEqual(report.stages["input"].state, "complete")
            self.assertEqual(report.stages["publication"].state, "complete")
            self.assertEqual(finalise_report(report.snapshot()).outcome, "incomplete")
            self.assertEqual(
                [row["code"] for row in report.findings],
                ["keep-input", "plaintext-whois-url-binding"],
            )
            self.assertEqual(report.findings[-1]["prefix"], str(network(f"2001:4860::{index:x}")))

    def test_overflow_does_not_mask_superseded(self) -> None:
        report = Report("publication", REVISION)
        complete_work(report, "input")
        complete_work(report, "currency")
        partial_work(report, "authority")
        for index in range(MAX_FINDINGS + 1):
            report.add("authority", "failure", f"failure-{index}")
        report.supersede()
        self.assertEqual(finalise_report(report.snapshot()).outcome, "superseded")
        self.assertEqual(
            issue_lines(serialise_fixture(report), "publication", REVISION), (False, [])
        )

    def test_serialised_cap_is_measured_after_ascii_escaping(self) -> None:
        report = complete_report()
        draft = report.snapshot()
        # These rows exercise the wire fitter only; collected findings and
        # observations cannot contain arbitrary Unicode padding.
        row = Finding("publication", "info", "x" * 63)
        escaped = replace(row, code="x" * 62 + "\u2603")
        expected = _fit_report(draft, [row], None, None)
        cap = len(expected.text) + RUN_BINDING_RESERVE
        with patch("ip_geofeed.evidence.encoding.MAX_REPORT_CHARS", cap):
            self.assertEqual(_fit_report(draft, [row], None, None).text, expected.text)
            fitted = _fit_report(draft, [escaped], None, None)
        self.assertLess(len(fitted.text), cap - RUN_BINDING_RESERVE)
        self.assertTrue(fitted.text.isascii())
        self.assertEqual(fitted.observations, None)
        self.assertNotIn("\\u2603", fitted.text)

    def test_oversized_metadata_round_trips_without_wiping_other_evidence(self) -> None:
        cases: tuple[tuple[ReportMode, ReportStage], ...] = (
            ("audit", "bgp"),
            ("publication", "publication"),
        )
        for mode, stage in cases:
            with self.subTest(mode=mode):
                report = complete_report(mode)
                report.add("authority", "warning", "keep-authority", PREFIX)
                for index in range(20):
                    report.add("authority", "warning", f"optional-{index}-" + "x" * 49)
                baseline = finalise_report(report.snapshot())
                with patch(
                    "ip_geofeed.evidence.encoding.MAX_REPORT_CHARS",
                    len(baseline.text) + RUN_BINDING_RESERVE - 200,
                ):
                    raw = finalise_report(report.snapshot()).text
                self.assertLessEqual(len(raw), MAX_REPORT_CHARS)
                self.assertEqual(
                    json.loads(raw)["observations"], baseline.document()["observations"]
                )
                self.assertEqual(report.stages[stage].state, "complete")
                if mode == "audit":
                    self.assertEqual(report.stages["rpki"].state, "complete")
                complete, lines = issue_lines(raw, mode, REVISION)
                self.assertFalse(complete)
                self.assertTrue(any("report-size-limit" in line for line in lines))
                self.assertTrue(any("keep-authority" in line for line in lines))


class PublicationReportTests(unittest.TestCase):
    def test_real_polling_refresh_obeys_the_global_cap(self) -> None:
        first = "https://managed.example/old"
        second = "https://managed.example/new"
        visits: list[str] = []
        timer = Timer(PUBLICATION_WINDOW)
        report = Report("publication", REVISION)
        complete_work(report, "input")
        for index in range(MAX_FINDINGS - 1):
            report.add("input", "warning", f"input-context-{index}")

        def discover(_deadline: Deadline, status: Report) -> Discovery:
            url, code = (second, "new-reference") if visits else (first, "old-reference")
            visits.append(url)
            for index in range(MAX_FINDINGS + 1):
                status.add(
                    "authority",
                    "info",
                    "plaintext-whois-url-binding",
                    network(f"2001:4860::{index:x}"),
                )
            status.add("authority", "warning", code)
            complete_discovery(status)
            return selection(url)

        def fetch(url: str, _deadline: Deadline, *, fresh: bool) -> Response:
            return Response(200, EXPECTED if url == second else STALE, {}, url)

        transport = Mock()
        transport.get.side_effect = fetch
        verify_publication(EXPECTED, discover, lambda _: True, transport, timer.deadline, report)
        self.assertEqual(visits, [first, second])
        self.assertEqual(report.stages["publication"].state, "complete")
        self.assertEqual(report.stages["publication"].work, Work(1, 1, 1))
        self.assertEqual(len(finalise_report(report.snapshot()).findings), MAX_FINDINGS)
        complete, lines = issue_lines(serialise_fixture(report), "publication", REVISION)
        self.assertFalse(complete)
        self.assertTrue(any("new-reference" in line for line in lines))
        self.assertFalse(any("old-reference" in line or "invalid report" in line for line in lines))

    def test_complete_byte_mismatch_stays_a_failure_when_optional_parse_is_incomplete(self) -> None:
        timer = Timer(PUBLICATION_WINDOW)
        report = Report("publication", REVISION)
        complete_work(report, "input")
        url = "https://managed.example/feed"
        transport = Mock()
        transport.get.return_value = Response(200, STALE, {}, url)

        def discover(_deadline: Deadline, status: Report) -> Discovery:
            selected = selection(url)
            record_selection(status, selected)
            return selected

        with patch(
            "ip_geofeed.publication.verification.parse_feed",
            side_effect=InputError("synthetic-evidence-error", severity="incomplete"),
        ):
            verify_publication(
                EXPECTED, discover, lambda _: True, transport, timer.deadline, report
            )
        self.assertEqual(report.stages["publication"].state, "complete")
        self.assertEqual(report.stages["publication"].work, Work(1, 1, 1))
        self.assertEqual(finalise_report(report.snapshot()).outcome, "failure")
        self.assertEqual(finalise_report(report.snapshot()).exit_status, 1)
        self.assertEqual(
            {(row["code"], row["severity"]) for row in report.findings},
            {
                ("publication-byte-mismatch", "failure"),
                ("managed-synthetic-evidence-error", "warning"),
            },
        )
        self.assertGreaterEqual(timer.tick, PUBLICATION_WINDOW - 600)
        self.assertEqual(
            issue_lines(serialise_fixture(report), "publication", REVISION),
            (
                False,
                [
                    "- `publication/publication`: **failure**",
                    "- `publication/publication`: `managed-synthetic-evidence-error` (warning)",
                    "- `publication/publication`: `publication-byte-mismatch` (failure)",
                ],
            ),
        )

    def test_optional_parse_exhausting_the_final_budget_cannot_report_a_mismatch(self) -> None:
        timer = Timer(PUBLICATION_WINDOW)
        report = Report("publication", REVISION)
        complete_work(report, "input")
        url = "https://managed.example/feed"
        transport = Mock()
        transport.get.return_value = Response(200, STALE, {}, url)

        def discover(_deadline: Deadline, status: Report) -> Discovery:
            complete_discovery(status)
            return selection(url)

        def parse(_body: bytes, *, own: bool, check_budget: Callable[[], float]) -> Never:
            if timer.tick >= PUBLICATION_WINDOW - 600:
                timer.sleep(check_budget())
                check_budget()
            raise InputError("synthetic-evidence-error", severity="incomplete")

        def final(budget: Deadline) -> bool:
            timer.sleep(budget.remaining())
            return True

        with patch("ip_geofeed.publication.verification.parse_feed", side_effect=parse):
            verify_publication(
                EXPECTED,
                discover,
                lambda _: True,
                transport,
                timer.deadline,
                report,
                final_currency=final,
            )
        self.assertEqual(timer.tick, PUBLICATION_WINDOW)
        self.assertEqual(finalise_report(report.snapshot()).outcome, "incomplete")
        self.assertNotIn("publication-byte-mismatch", {row["code"] for row in report.findings})

    def test_optional_parse_using_only_the_download_budget_preserves_full_body_mismatch(
        self,
    ) -> None:
        timer = Timer(PUBLICATION_WINDOW)
        report = Report("publication", REVISION)
        complete_work(report, "input")
        url = "https://managed.example/feed"
        transport = Mock()
        transport.get.return_value = Response(200, STALE, {}, url)

        def discover(_deadline: Deadline, status: Report) -> Discovery:
            complete_discovery(status)
            return selection(url)

        def parse(_body: bytes, *, own: bool, check_budget: Callable[[], float]) -> Never:
            if timer.tick >= PUBLICATION_WINDOW - 600:
                timer.sleep(check_budget())
                check_budget()
            raise InputError("synthetic-evidence-error", severity="incomplete")

        final = Mock(return_value=True)
        with patch("ip_geofeed.publication.verification.parse_feed", side_effect=parse):
            verify_publication(
                EXPECTED,
                discover,
                lambda _: True,
                transport,
                timer.deadline,
                report,
                final_currency=final,
            )
        self.assertEqual(timer.tick, PUBLICATION_WINDOW - CURRENCY_CHECK_SECONDS)
        final.assert_called_once_with(timer.deadline)
        self.assertEqual(
            validate_report(serialise_fixture(report), "publication", REVISION), "failure"
        )
        self.assertEqual(report.stages["publication"].work, Work(1, 1, 1))
        self.assertEqual(
            {(row["code"], row["severity"]) for row in report.findings},
            {("publication-byte-mismatch", "failure"), ("deadline-exceeded", "warning")},
        )

    def test_polling_without_a_body_cannot_claim_byte_mismatch(self) -> None:
        timer = Timer(PUBLICATION_WINDOW)
        report = Report("publication", REVISION)
        complete_work(report, "input")
        transport = Mock()
        transport.get.side_effect = FetchError("response-unavailable")

        def discover(_deadline: Deadline, status: Report) -> Discovery:
            complete_discovery(status)
            return selection("https://managed.example/feed")

        verify_publication(EXPECTED, discover, lambda _: True, transport, timer.deadline, report)
        self.assertEqual(report.stages["publication"].state, "incomplete")
        self.assertEqual(report.stages["publication"].work, Work(1, 1, 0))
        self.assertEqual([row["code"] for row in report.findings], ["response-unavailable"])
