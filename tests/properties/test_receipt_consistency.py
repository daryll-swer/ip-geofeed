"""Prove receipt consistency with private work and hand-built wire mutations."""

import json
import unittest
from base64 import b64encode
from collections.abc import Callable, Hashable
from dataclasses import replace
from functools import partial
from hashlib import sha256
from itertools import permutations, product
from struct import pack
from typing import cast
from unittest.mock import Mock, patch

from ip_geofeed.authority.discovery import Discovery, Selection
from ip_geofeed.domain.common import object_fields
from ip_geofeed.domain.execution import Disposition, Execution, StageReason, StageState, Work
from ip_geofeed.domain.networks import Network, Span, network
from ip_geofeed.domain.obligations import (
    AuthorityScope,
    CellWitness,
    InputObligations,
    PrefixPartition,
    cover,
    partition_scope,
)
from ip_geofeed.domain.observations import ObservationEvidence
from ip_geofeed.domain.reports import (
    DiscoveryCounts,
    Report,
    ReportMode,
    ReportSeverity,
    ReportStage,
    RunBinding,
)
from ip_geofeed.evidence.decoding import decode_report
from ip_geofeed.evidence.encoding import finalise_report
from ip_geofeed.evidence.validation import assess_report
from ip_geofeed.networking.deadlines import Deadline
from ip_geofeed.networking.transport import Response
from ip_geofeed.publication.verification import verify_publication
from tests.support import wire
from tests.support.fixtures import Timer, complete_work, final_pair, projectable_report
from tools import live_checks

_POLICY = b'{"version":1,"delegations":[],"https_ports":[]}'
_URL = "https://managed.example/feed"
_ROUTE = network("11.0.0.0/24")
_SIBLING = network("11.0.1.0/24")


def _candidate(label: str) -> InputObligations:
    return InputObligations.derive(
        frozenset({network(label)}), frozenset(), f"{label},,,,\r\n".encode("ascii"), _POLICY
    )


def _stage(report: Report, stage: ReportStage, identity: Hashable, state: Disposition) -> None:
    report.start(stage, (identity,))
    report.attempt(stage, identity)
    report.evaluate(stage, identity, state)
    report.finish(stage)


def _report(
    mode: ReportMode,
    stage: ReportStage = "input",
    disposition: Disposition = Disposition.COMPLETE,
    *,
    with_authority: bool = True,
) -> Report:
    report = Report(mode, wire.REVISION)
    _stage(report, "input", "candidate", disposition if stage == "input" else Disposition.COMPLETE)
    if mode == "publication":
        _stage(
            report, "currency", "head", disposition if stage == "currency" else Disposition.COMPLETE
        )
    else:
        _stage(report, "bgp", "snapshot", disposition if stage == "bgp" else Disposition.COMPLETE)
        observation = wire.OBSERVED | {"prefixes": 1}
        report.record_observation(ObservationEvidence.from_document(observation), (_ROUTE,))
        _stage(report, "rpki", _ROUTE, Disposition.COMPLETE)
    if not with_authority:
        return report
    if stage == "currency" and disposition != Disposition.COMPLETE:
        # Bypass both discovery and commitment gates to test the finaliser.
        with patch.object(report, "_confirmed_currency", return_value=True):
            _finish_managed(report)
    else:
        _finish_managed(report)
    return report


def _finish_managed(report: Report) -> None:
    scope = _candidate("8.8.8.8/32")
    (partition,) = scope.partitions
    report.plan_authority(frozenset(scope.required_prefixes), scope.required_prefixes, scope=scope)
    prefix = partition.prefix
    report.attempt("authority", prefix)
    report.record_prefix(
        cover(partition, (CellWitness(Span.of(prefix), False, _URL, Span.of(prefix)),)),
        Disposition.COMPLETE,
    )
    report.finish("authority")
    report.record_discovery(1, 1)
    complete_work(report, "feeds" if report.mode == "audit" else "publication", _URL)


def _wire_receipts(authority: int, group: int, *, audit: bool) -> wire.Object:
    digest = sha256(b"11.0.0.0/24\n").hexdigest() if audit else None
    return {
        "encoding": "packed-v1",
        "generation": 1,
        "authority": b64encode(bytes([authority])).decode("ascii"),
        "selections": "AAAAAA==",
        "groups": b64encode(bytes([group << 4])).decode("ascii"),
        "absent_sha256": sha256(b"").hexdigest(),
        "observed_sha256": digest,
        "rpki_sha256": digest,
    }


def _shared_url_report(mode: ReportMode, count: int = 2) -> tuple[Report, tuple[str, ...]]:
    report = _report(mode, with_authority=False)
    scope = _candidate("8.8.8.0/24")
    (part,) = scope.partitions
    report.plan_authority(frozenset(scope.required_prefixes), scope.required_prefixes, scope=scope)
    report.attempt("authority", part.prefix)
    area = Span.of(part.prefix)
    urls = tuple(f"{_URL}/{i}" for i in range(count))
    cells = tuple(
        CellWitness(
            Span(4, area.first + i * 256 // count, area.first + (i + 1) * 256 // count - 1),
            False,
            url,
            area,
        )
        for i, url in enumerate(urls)
    )
    report.record_prefix(cover(part, cells), Disposition.COMPLETE)
    report.finish("authority")
    report.record_discovery(count, count)
    return report, urls


def _mixed_role_audit() -> tuple[Report, tuple[str, str]]:
    report = _report("audit", with_authority=False)
    aggregate, independent, managed_half = map(
        network, ("8.8.8.0/24", "8.8.8.128/25", "8.8.8.0/25")
    )
    scope = partition_scope(frozenset({aggregate}), frozenset({independent}))
    report.plan_authority(frozenset(scope.required_prefixes), scope.required_prefixes, scope=scope)
    urls = (_URL, _URL + "-delegated")
    for part in scope.partitions:
        report.attempt("authority", part.prefix)
        spans = (managed_half, independent) if part.prefix == aggregate else (independent,)
        cells = tuple(
            CellWitness(
                Span.of(prefix),
                prefix == independent,
                urls[int(prefix == independent)],
                Span.of(prefix),
            )
            for prefix in spans
        )
        report.record_prefix(cover(part, cells), Disposition.COMPLETE)
    report.finish("authority")
    report.record_discovery(2, 1)
    report.start("feeds", urls)
    for url in urls:
        report.attempt("feeds", url)
    return report, urls


def _row(stage: str, severity: str, code: str, prefix: str | None = None) -> wire.Object:
    row: wire.Object = {"stage": stage, "severity": severity, "code": code}
    if prefix is not None:
        row["prefix"] = prefix
    return row


class ReceiptConsistencyTests(unittest.TestCase):
    def test_publication_owns_url_results_not_individual_registration_labels(self) -> None:
        required = frozenset(map(network, ("8.8.8.0/24", "9.9.9.0/24")))
        scope = partition_scope(required, frozenset())
        for labels, interrupted, repeated in product(
            permutations(scope.required_prefixes), (False, True), (False, True)
        ):
            report = _report("publication", with_authority=False)
            report.plan_authority(required, scope.required_prefixes, scope=scope)
            for part in scope.partitions:
                span = Span.of(part.prefix)
                report.attempt("authority", part.prefix)
                proof = cover(part, (CellWitness(span, False, _URL, span),))
                report.record_prefix(proof, Disposition.COMPLETE)
            report.finish("authority")
            report.record_discovery(1, 1)
            report.start("publication", (_URL,))
            report.attempt("publication", _URL)
            for label in labels if repeated else labels[:1]:
                if interrupted:
                    report.add("publication", "incomplete", "http-timeout", label, work_id=_URL)
                else:
                    report.add(
                        "publication", "warning", "managed-record-size-limit", label, work_id=_URL
                    )
                    report.add(
                        "publication", "failure", "publication-byte-mismatch", label, work_id=_URL
                    )
            if not interrupted:
                report.evaluate("publication", _URL, Disposition.FAILURE)
            report.finish("publication")
            draft = report.snapshot()
            witnesses = draft.source.prefixes
            for kept in (witnesses, witnesses[:1], witnesses[1:], ()):
                with self.subTest(labels=labels, interrupted=interrupted, remaining=len(kept)):
                    final = finalise_report(
                        replace(draft, source=replace(draft.source, prefixes=kept))
                    )
                    rows = [row for row in final.findings if row.stage == "publication"]
                    expected = (
                        str(labels[0])
                        if not repeated and any(w.prefix == labels[0] for w in kept)
                        else None
                    )
                    self.assertEqual(
                        {r.prefix for r in rows if r.code != "receipt-evidence-unavailable"},
                        {expected},
                    )
                    codes = {row.code for row in rows}
                    if interrupted:
                        self.assertIn("http-timeout", codes)
                    else:
                        self.assertIn("publication-byte-mismatch", codes)
                        self.assertIn("managed-record-size-limit", codes)
                    self.assertEqual(
                        dict(final.stages)["publication"].work, Work(1, 1, int(not interrupted))
                    )
                    self.assertEqual(final.receipts is None, kept != witnesses)
                    self.assertEqual(
                        decode_report(final.text, "publication", wire.REVISION).outcome,
                        final.outcome,
                    )

        report, (url,) = _shared_url_report("publication", 1)
        report.start("publication", (url,))
        report.attempt("publication", url)
        report.add(
            "publication",
            "failure",
            "publication-byte-mismatch",
            network("9.9.9.0/24"),
            work_id=url,
        )
        self.assertNotIn(
            "publication-byte-mismatch", {row.code for row in report.snapshot().findings}
        )

    def test_network_bounds_must_be_intact_when_url_work_is_admitted(self) -> None:
        for publication, cidr in product((False, True), ("8.8.8.0/24", "2600::/48")):
            mode: ReportMode = "publication" if publication else "audit"
            stage: ReportStage = "publication" if publication else "feeds"
            # Distinct equal objects ensure no role borrows the cache of another.
            source = partition_scope(frozenset({network(cidr)}), frozenset())
            part = replace(source.partitions[0], prefix=network(cidr))
            scope = replace(source, required_prefixes=(network(cidr),), partitions=(part,))
            planned, attempted, result, label = (network(cidr) for _ in range(4))
            roles = (
                *scope.candidate_prefixes,
                *scope.required_prefixes,
                part.prefix,
                planned,
                attempted,
                result,
                label,
            )
            span = Span.of(label)
            proof = replace(cover(part, (CellWitness(span, False, _URL, span),)), prefix=label)
            for (index, key), early in product(enumerate(roles), (False, True)):
                report = _report(mode, with_authority=False)
                report.plan_authority(frozenset({planned}), scope.required_prefixes, scope=scope)
                report.attempt("authority", attempted)
                report.evaluate("authority", result)
                report.record_prefix(proof, Disposition.COMPLETE)
                report.finish("authority")
                report.record_discovery(1, 1)
                if not early:
                    complete_work(report, stage, _URL)
                with (
                    self.subTest(mode=mode, cidr=cidr, index=index, early=early),
                    patch.object(key, "broadcast_address", key.network_address),
                ):
                    if early:
                        complete_work(report, stage, _URL)
                    expected = Work(1, int(not early), int(not early))
                    self.assertEqual(report.execution(stage).work, expected)
                    final = finalise_report(report.snapshot())
                    self.assertEqual(dict(final.stages)[stage].work, expected)
                    self.assertIsNone(final.receipts)
                    self.assertEqual(
                        decode_report(final.text, mode, wire.REVISION).outcome, "incomplete"
                    )

    def test_partial_audit_requires_completed_cells_before_binding_each_url(self) -> None:
        required = frozenset(map(network, ("8.8.8.0/24", "9.9.9.0/24")))
        scope = partition_scope(required, frozenset())
        part = scope.partitions[0]
        span = Span.of(part.prefix)
        for valid, damaged in product((False, True), repeat=2):
            report = _report("audit", with_authority=False)
            report.plan_authority(required, scope.required_prefixes, scope=scope)
            report.attempt("authority", part.prefix)
            # Retain the real query key even if a separate witness label is lost.
            report.evaluate("authority", part.prefix)
            label = network(str(part.prefix))
            witness = cover(part, (CellWitness(span, False, _URL, span),))
            proof = replace(witness, prefix=label, cells=witness.cells if valid else ())
            report.record_prefix(proof, Disposition.COMPLETE)
            report.finish("authority")
            report.record_discovery(1, 1)
            complete_work(report, "feeds", _URL)
            with self.subTest(valid=valid, damaged=damaged):
                expected = Work(1, int(valid), int(valid))
                self.assertEqual(report.execution("feeds").work, expected)
                if damaged:
                    with patch.object(label, "network_address", network("2600::1").network_address):
                        draft = report.snapshot()
                else:
                    draft = report.snapshot()
                final = finalise_report(draft)
                self.assertEqual(dict(final.stages)["feeds"].work, expected)
                self.assertEqual(final.receipts is not None, valid and not damaged)
                self.assertEqual(
                    decode_report(final.text, "audit", wire.REVISION).outcome, "incomplete"
                )

    def test_publication_requires_all_registry_witnesses_before_admission(self) -> None:
        for missing, delegated in product((False, True), repeat=2):
            report = _report("publication", with_authority=False)
            required = frozenset(map(network, ("8.8.8.0/24", "9.9.9.0/24")))
            scope = partition_scope(
                frozenset() if delegated else required, required if delegated else frozenset()
            )
            report.plan_authority(required, scope.required_prefixes, scope=scope)
            for index, part in enumerate(scope.partitions):
                report.attempt("authority", part.prefix)
                if index and missing:
                    report.evaluate("authority", part.prefix)
                else:
                    span = Span.of(part.prefix)
                    cell = CellWitness(span, delegated, _URL, span)
                    report.record_prefix(cover(part, (cell,)), Disposition.COMPLETE)
            report.finish("authority")
            report.record_discovery(1, 0 if delegated else 1)
            if delegated:
                report.skip("publication", StageReason.NO_MANAGED_URLS)
                code = "no-managed-publications"
                report.add("publication", "warning", code)
            else:
                report.start("publication", (_URL,))
                report.attempt("publication", _URL)
                code = "publication-byte-mismatch"
                report.add("publication", "failure", code, work_id=_URL)
                report.evaluate("publication", _URL, Disposition.FAILURE)
                report.finish("publication")
            with self.subTest(missing=missing, delegated=delegated):
                final = finalise_report(report.snapshot())
                work = dict(final.stages)["publication"].work
                self.assertEqual(work.attempted, int(not (missing or delegated)))
                self.assertEqual(code in {row.code for row in final.findings}, not missing)
                self.assertEqual(final.receipts is None, missing)
                self.assertEqual(
                    decode_report(final.text, "publication", wire.REVISION).outcome, final.outcome
                )
                if missing:
                    self.assertEqual(final.outcome, "incomplete")

    def test_scope_cannot_adopt_earlier_ownerless_diagnoses(self) -> None:
        for publication, registry, failure in product((False, True), repeat=3):
            mode: ReportMode = "publication" if publication else "audit"
            stage: ReportStage = (
                "authority" if registry else "publication" if publication else "feeds"
            )
            code = "prior-negative" if failure else "prior-warning"
            report = _report(mode, with_authority=False)
            report.add("authority", "info", "geofeed-signature-not-verified")
            report.add(stage, "failure" if failure else "warning", code)
            self.assertIn(code, {row.code for row in report.snapshot().findings})
            _finish_managed(report)
            with self.subTest(mode=mode, stage=stage, code=code):
                draft = report.snapshot()
                self.assertNotIn(code, {row.code for row in draft.findings})
                self.assertFalse(report.has_failure(stage))
                final = finalise_report(draft)
                self.assertIn(
                    "geofeed-signature-not-verified", {row.code for row in final.findings}
                )
                self.assertIsNone(final.receipts)
                self.assertEqual(
                    decode_report(final.text, mode, wire.REVISION).outcome, "incomplete"
                )

    def test_finalisation_requires_ownership_even_if_scope_cleanup_is_bypassed(self) -> None:
        report = _report("audit", with_authority=False)
        report.add("feeds", "failure", "fetched-publication-requires-crlf")
        with patch.object(report, "_retire_unscoped"):
            _finish_managed(report)
        draft = report.snapshot()
        self.assertTrue(any(row.severity == "failure" for row in draft.findings))
        final = finalise_report(draft)
        self.assertFalse(any(row.severity == "failure" for row in final.findings))
        self.assertIsNone(final.receipts)
        self.assertEqual(decode_report(final.text, "audit", wire.REVISION).outcome, "incomplete")

    def test_public_counts_reject_integer_lookalikes(self) -> None:
        for value in (True, False, 1.0, 0.0):
            # Exercise runtime types at the detached-draft boundary.
            count = cast(int, value)
            with self.subTest(value=value):
                for args in ((count, 1, 1), (1, count, 1), (1, 1, count)):
                    with self.assertRaises(ValueError):
                        Work(*args)
                for pair in ((count, 0), (1, count)):
                    with self.assertRaises(ValueError):
                        DiscoveryCounts(*pair)

    def test_later_input_or_revision_cannot_justify_earlier_work(self) -> None:
        for preplanned in (False, True):
            report = Report("audit", wire.REVISION)
            if preplanned:
                report.start("input", ("candidate",))
                report.attempt("input", "candidate")
            _stage(report, "bgp", "snapshot", Disposition.COMPLETE)
            with self.assertRaisesRegex(ValueError, "input"):
                if preplanned:
                    report.evaluate("input", "candidate")
                else:
                    complete_work(report, "input", "candidate")
        publication = Report("publication", wire.REVISION)
        complete_work(publication, "input", "candidate")
        scope = _candidate("8.8.8.8/32")
        required = frozenset(scope.required_prefixes)
        with self.assertRaisesRegex(ValueError, "currency"):
            publication.plan_authority(required, scope.required_prefixes, scope=scope)
        complete_work(publication, "currency", "head")
        self.assertTrue(publication.plan_authority(required, scope.required_prefixes, scope=scope))

    def test_discovery_cannot_authorise_earlier_unscoped_url_work(self) -> None:
        for publication, substituted, timing in product(
            (False, True), (False, True), ("failure", "complete", "planned", "bypass")
        ):
            mode: ReportMode = "publication" if publication else "audit"
            stage: ReportStage = "publication" if publication else "feeds"
            report = _report(mode, with_authority=False)
            url = _URL + "/foreign" if substituted else _URL
            if timing == "failure":
                report.start(stage, (url, _URL) if substituted else (url,))
                report.attempt(stage, url)
                report.add(
                    stage,
                    "failure",
                    "publication-byte-mismatch" if publication else "feed-http-status",
                )
                report.evaluate(stage, url, Disposition.FAILURE)
                report.finish(stage)
            elif timing == "planned":
                report.start(stage, (url,))
            else:
                complete_work(report, stage, url)
            scope = _candidate("8.8.8.8/32")
            (part,) = scope.partitions
            prefix = part.prefix
            span = Span.of(prefix)
            if timing == "bypass":
                with patch.object(report, "_retire_unscoped"):
                    report.plan_authority(frozenset({prefix}), (prefix,), scope=scope)
            else:
                report.plan_authority(frozenset({prefix}), (prefix,), scope=scope)
            report.attempt("authority", prefix)
            report.record_prefix(
                cover(part, (CellWitness(span, False, _URL, span),)), Disposition.COMPLETE
            )
            report.finish("authority")
            report.record_discovery(1, 1)
            if timing == "planned":
                report.attempt(stage, url)
                report.evaluate(stage, url)
                report.finish(stage)
            with self.subTest(mode=mode, substituted=substituted, timing=timing):
                if timing != "bypass":
                    self.assertEqual(report.execution(stage).work, Work(1, 0, 0))
                final = finalise_report(report.snapshot())
                self.assertIsNone(final.receipts)
                self.assertEqual(dict(final.stages)[stage].work, Work(1, 0, 0))
                self.assertFalse(any(f.severity == "failure" for f in final.findings))
                self.assertEqual(
                    decode_report(final.text, mode, wire.REVISION).outcome, "incomplete"
                )
                report.reset(stage)
                complete_work(report, stage, _URL)
                self.assertEqual(finalise_report(report.snapshot()).outcome, "pass")

    def test_audit_only_warnings_cannot_attach_to_managed_publication(self) -> None:
        for code in ("lf-line-ending", "delegated-feed-has-no-in-scope-data"):
            report, (url,) = _shared_url_report("publication", 1)
            report.start("publication", (url,))
            report.attempt("publication", url)
            report.add("publication", "warning", code, work_id=url)
            self.assertNotIn(code, {row.code for row in report.snapshot().findings})
            report.evaluate("publication", url, Disposition.WARNING)
            report.finish("publication")
            final = finalise_report(report.snapshot())
            self.assertNotIn(code, {row.code for row in final.findings})
            self.assertEqual(
                decode_report(final.text, "publication", wire.REVISION).outcome, "incomplete"
            )

    def test_finalisation_rechecks_collector_url_admission_before_retention(self) -> None:
        for mode in ("publication", "audit"):
            publication = mode == "publication"
            stage: ReportStage = "publication" if publication else "feeds"
            report, (first, _) = _shared_url_report("publication" if publication else "audit")
            foreign = f"{_URL}/outside"
            # Simulate an admission regression. A successful comparison of an
            # unrelated URL cannot make the remaining plan a complete sweep.
            with patch.object(report, "_admitted_urls", return_value=True):
                report.start(stage, (first, foreign))
            report.attempt(stage, first)
            code = "publication-byte-mismatch" if publication else "feed-http-status"
            report.add(stage, "failure", code, work_id=first)
            report.evaluate(stage, first, Disposition.FAILURE)
            report.attempt(stage, foreign)
            report.evaluate(stage, foreign)
            report.finish(stage)
            final = finalise_report(report.snapshot())
            self.assertEqual(final.outcome, "incomplete")
            self.assertIsNone(final.receipts)
            self.assertEqual(dict(final.stages)[stage].work, Work(2, 1, 1))
            self.assertIn(code, {f.code for f in final.findings})
            self.assertEqual(
                decode_report(final.text, report.mode, wire.REVISION).outcome, "incomplete"
            )

    def test_url_work_requires_an_applicable_query_and_role_before_projection(self) -> None:
        for mode, complete, index in product(("publication", "audit"), (False, True), (0, 1, 2)):
            publication = mode == "publication"
            stage: ReportStage = "publication" if publication else "feeds"
            code = "publication-byte-mismatch" if publication else "feed-http-status"
            report = _report("publication" if publication else "audit", with_authority=False)
            scope = partition_scope(
                frozenset({network("8.8.8.0/24")}), frozenset({network("9.9.9.0/24")})
            )
            report.plan_authority(
                frozenset(scope.required_prefixes), scope.required_prefixes, scope=scope
            )
            urls = tuple(f"{_URL}/{i}" for i in range(3))
            for i, part in enumerate(scope.partitions):
                report.attempt("authority", part.prefix)
                if i and not complete:
                    break
                span = Span.of(part.prefix)
                report.record_prefix(
                    cover(part, (CellWitness(span, bool(i), urls[i], span),)), Disposition.COMPLETE
                )
            report.finish("authority")
            report.record_discovery(2 if complete else 1, 1)
            # Equal cardinality is not enough: swap in a delegated-only,
            # not-yet-discovered or entirely unrelated URL.
            plan = (urls[index],) if publication or not complete else (urls[index], urls[1])
            permitted = index == 0 and (complete or not publication)
            with self.subTest(mode=mode, complete=complete, index=index):
                report.start(stage, plan)
                report.attempt(stage, urls[index])
                report.add(stage, "failure", code, work_id=urls[index])
                report.evaluate(stage, urls[index], Disposition.FAILURE)
                if permitted and len(plan) == 2:
                    report.attempt(stage, urls[1])
                    report.evaluate(stage, urls[1])
                report.finish(stage)
                final = finalise_report(report.snapshot())
                work = dict(final.stages)[stage].work
                expected = len(plan) if permitted else 0
                self.assertEqual((work.attempted, work.evaluated), (expected, expected))
                self.assertEqual(code in {f.code for f in final.findings}, permitted)
                self.assertEqual(
                    final.outcome, "failure" if permitted and complete else "incomplete"
                )
                self.assertEqual(
                    decode_report(final.text, report.mode, wire.REVISION).outcome, final.outcome
                )

    def test_publication_requires_positive_guard_and_unblocked_stop_history(self) -> None:
        for result in (Disposition.WARNING, Disposition.FAILURE):
            report, (url,) = _shared_url_report("publication", 1)
            report.start("publication", (url,))
            report.attempt("publication", url)
            report.begin_currency_check()
            report.attempt("currency", "head")
            report.evaluate("currency", "head", result)
            report.finish("currency")
            before = report.snapshot()
            with self.assertRaisesRegex(ValueError, "currency"):
                report.evaluate("publication", url)
            self.assertEqual(report.snapshot(), before)

        report, (url,) = _shared_url_report("publication", 1)
        report.start("publication", (url,))
        report.attempt("publication", url)
        report.add("authority", "failure", "managed-and-delegated-reference-collision")
        before = report.snapshot()
        with self.assertRaisesRegex(ValueError, "publication"):
            report.supersede()
        self.assertEqual(report.snapshot(), before)

        stopped, _ = _shared_url_report("publication", 1)
        stopped.add("authority", "failure", "managed-and-delegated-reference-collision")
        stopped.supersede()
        self.assertEqual(stopped.execution("publication").reason, StageReason.STALE_REVISION)
        raw, _ = final_pair(stopped.snapshot())
        self.assertEqual(decode_report(raw, "publication", wire.REVISION).outcome, "superseded")

    def test_stale_resets_withdraw_history_without_reopening_work(self) -> None:
        for withdraw_authority, evaluated in product((False, True), repeat=2):
            report, (url,) = _shared_url_report("publication", 1)
            report.start("publication", (url,))
            report.attempt("publication", url)
            if evaluated:
                report.evaluate("publication", url)
            report.supersede()
            original = finalise_report(report.snapshot())
            self.assertEqual(dict(original.stages)["publication"].work, Work(1, 1, int(evaluated)))
            self.assertEqual(
                decode_report(original.text, "publication", wire.REVISION).outcome, "superseded"
            )
            for _ in range(2):
                report.reset("authority" if withdraw_authority else "publication")
                before = report.snapshot()
                mutations: tuple[Callable[[], None], ...] = (
                    partial(report.start, "publication", (url,)),
                    partial(report.attempt, "publication", url),
                    partial(report.evaluate, "publication", url),
                    partial(report.finish, "authority"),
                    partial(report.add, "authority", "incomplete", "http-timeout"),
                    partial(report.record_discovery, 1, 1),
                    report.begin_currency_check,
                )
                for mutate in mutations:
                    with self.assertRaisesRegex(ValueError, "superseded"):
                        mutate()
                    self.assertEqual(before, report.snapshot())
                final = finalise_report(before)
                for stage in (
                    ("authority", "publication") if withdraw_authority else ("publication",)
                ):
                    state = dict(final.stages)[stage]
                    self.assertEqual(state.reason, StageReason.STALE_REVISION)
                    self.assertEqual(state.work, Work(None, 0, 0))
                self.assertEqual(
                    decode_report(final.text, "publication", wire.REVISION).outcome, "superseded"
                )

    def test_scope_adoption_never_retires_disputed_work_as_an_unstarted_plan(self) -> None:
        scope = _candidate("8.8.8.8/32")
        required = frozenset(scope.required_prefixes)
        disputed = (
            "empty",
            "attempted",
            "evaluated",
            "unknown",
            "finished",
            "unplanned",
            "untouched",
            StageReason.INVALID_INPUT,
            StageReason.UNREADABLE_INPUT,
            StageReason.NO_OBSERVED_ROUTES,
            StageReason.BGP_UNAVAILABLE,
            StageReason.NO_SELECTED_URLS,
            StageReason.AUTHORITY_BLOCKED,
            StageReason.NO_MANAGED_URLS,
            StageReason.STALE_REVISION,
        )
        for publication, prior in product((False, True), disputed):
            stage: ReportStage = "publication" if publication else "feeds"
            report = _report("publication" if publication else "audit", with_authority=False)
            if isinstance(prior, StageReason):
                report.skip(stage, prior)
            elif prior == "unplanned":
                report.finish(stage)
            else:
                report.start(stage, () if prior == "empty" else (_URL,))
                if prior == "unknown":
                    report.attempt(stage, "unknown")
                if prior in {"attempted", "evaluated", "finished"}:
                    report.attempt(stage, _URL)
                if prior in {"evaluated", "finished"}:
                    report.evaluate(stage, _URL)
                if prior in {"finished", "untouched"}:
                    report.finish(stage)
            with self.subTest(stage=stage, prior=prior):
                report.plan_authority(required, scope.required_prefixes, scope=scope)
                before = report.snapshot()
                self.assertEqual(report.execution(stage).reason, StageReason.WORK_SCOPE_MISMATCH)
                self.assertEqual(report.execution(stage).work, Work(None, 0, 0))
                if publication:
                    with self.assertRaisesRegex(ValueError, "inconsistent publication"):
                        report.supersede()
                    self.assertEqual(report.snapshot(), before)
                    report.reset(stage)
                    report.supersede()
                    self.assertEqual(report.execution(stage).reason, StageReason.STALE_REVISION)

    def test_pre_input_stop_is_exclusively_a_clean_parent_decision(self) -> None:
        run = RunBinding(42, 1)
        raw = live_checks._obsolete_report(wire.REVISION, run)
        self.assertEqual(
            decode_report(raw, "publication", wire.REVISION, run=run).outcome, "superseded"
        )
        with self.assertRaises(ValueError):
            decode_report(raw, "publication", wire.REVISION)
        parent = Report("publication", wire.REVISION)
        complete_work(parent, "currency", "head")
        parent.supersede()
        with self.assertRaisesRegex(ValueError, "pre-input"):
            finalise_report(parent.snapshot())
        parent.skip("authority", StageReason.STALE_REVISION)
        self.assertEqual(live_checks._stamp(finalise_report(parent.snapshot()).text, run), raw)

        for prior in (
            StageReason.AUTHORITY_BLOCKED,
            StageReason.STALE_REVISION,
            StageReason.NO_MANAGED_URLS,
            "partial",
            "diagnostic",
            "plan",
            "generation",
        ):
            report = Report("publication", wire.REVISION)
            if isinstance(prior, StageReason):
                report.skip("authority", prior)
            elif prior == "partial":
                report.start("input", ("candidate",))
                report.attempt("input", "candidate")
            elif prior == "diagnostic":
                report.add("authority", "info", "geofeed-signature-not-verified")
            elif prior == "plan":
                report.start("authority", (_ROUTE,))
            else:
                report.plan_authority(frozenset({_ROUTE}), (_ROUTE,))
                report.reset("authority")
            complete_work(report, "currency", "head")
            before = report.snapshot()
            with self.subTest(prior=prior), self.assertRaisesRegex(ValueError, "input"):
                report.supersede()
            self.assertEqual(report.snapshot(), before)

        child = _report("publication", with_authority=False)
        child.skip("authority", StageReason.AUTHORITY_BLOCKED)
        child.supersede()
        result = finalise_report(child.snapshot())
        verified = decode_report(result.text, "publication", wire.REVISION)
        self.assertEqual(verified.outcome, "superseded")
        self.assertEqual(verified.stages["authority"].state, StageState.INCOMPLETE)

    def test_retired_unscoped_plan_cannot_block_a_currency_stop(self) -> None:
        report = _report("publication", with_authority=False)
        report.start("publication", (_URL,))
        scope = _candidate("8.8.8.8/32")
        report.plan_authority(
            frozenset(scope.required_prefixes), scope.required_prefixes, scope=scope
        )
        # These rejections have exactly the same public evidence as retirement.
        # Neither a rejected plan nor a rejected skip is a discarded generation.
        for retire_first, skip in product((False, True), repeat=2):
            rejected = _report("publication", with_authority=False)
            if retire_first:
                rejected.start("publication", (_URL,))
            rejected.plan_authority(
                frozenset(scope.required_prefixes), scope.required_prefixes, scope=scope
            )
            if retire_first:
                rejected.reset("publication")
            if skip:
                rejected.skip("publication", StageReason.NO_MANAGED_URLS)
            else:
                rejected.start("publication", (_URL,))
            self.assertEqual(rejected.execution("publication"), report.execution("publication"))
            prior = rejected.snapshot()
            with self.assertRaisesRegex(ValueError, "inconsistent publication"):
                rejected.supersede()
            self.assertEqual(rejected.snapshot(), prior)
        prefix = scope.required_prefixes[0]
        report.attempt("authority", prefix)
        report.supersede()
        before = report.snapshot()
        with self.assertRaisesRegex(ValueError, "superseded"):
            report.evaluate("authority", prefix)
        self.assertEqual(report.snapshot(), before)
        final = finalise_report(before)
        self.assertEqual(
            decode_report(final.text, "publication", wire.REVISION).outcome, "superseded"
        )
        self.assertEqual(dict(final.stages)["publication"].reason, StageReason.STALE_REVISION)

    def test_publication_commit_requires_the_replacement_guard(self) -> None:
        for attempted, result in product(
            (False, True), (Disposition.COMPLETE, Disposition.FAILURE)
        ):
            report, (url,) = _shared_url_report("publication", 1)
            report.start("publication", (url,))
            report.attempt("publication", url)
            report.begin_currency_check()
            if attempted:
                report.attempt("currency", "head")
            before = report.snapshot()
            with self.assertRaisesRegex(ValueError, "currency"):
                report.evaluate("publication", url, result)
            self.assertEqual(report.snapshot(), before)
            if not attempted:
                report.attempt("currency", "head")
            report.evaluate("currency", "head")
            report.finish("currency")
            report.evaluate("publication", url, result)
            report.finish("publication")
            self.assertEqual(report.execution("publication").work, Work(1, 1, 1))

    def test_failed_authority_blocks_fetch_even_if_its_diagnosis_is_rejected(self) -> None:
        variants = (
            (True, False, True, True),
            (True, True, True, True),
            (True, True, False, True),
            (True, True, False, False),
            (True, False, False, False),
            (False, False, True, True),
            (False, False, False, True),
            (False, False, False, False),
        )
        for (failed, wrong, managed, has_selection), early in product(variants, (False, True)):
            with self.subTest(
                failed=failed, wrong=wrong, managed=managed, selected=has_selection, early=early
            ):
                prefix = network("8.8.8.0/24")
                delegated = has_selection and not managed
                scope = partition_scope(
                    frozenset() if delegated else frozenset({prefix}),
                    frozenset({prefix}) if delegated else frozenset(),
                )
                (part,) = scope.partitions
                span = Span.of(part.prefix)
                selection = Selection(part.prefix, span, span, _URL, delegated)
                expected = b"8.8.8.0/24,,,,\r\n"
                report = _report("publication", with_authority=False)
                transport = Mock()
                transport.get.return_value = Response(200, expected, {}, _URL)
                timer = Timer(120)

                def discover(
                    budget: Deadline,
                    status: Report,
                    *,
                    failure: bool = failed,
                    incorrect: bool = wrong,
                    candidate: PrefixPartition = part,
                    selected: Selection = selection,
                    partitions: AuthorityScope = scope,
                    managed_count: int = int(managed),
                    has_feed: bool = has_selection,
                    stop_at_boundary: bool = early,
                    clock: Timer = timer,
                ) -> Discovery:
                    status.plan_authority(
                        frozenset(partitions.required_prefixes),
                        partitions.required_prefixes,
                        scope=partitions,
                    )
                    status.attempt("authority", candidate.prefix)
                    if failure:
                        label = network("9.9.9.0/24") if incorrect else candidate.prefix
                        status.add("authority", "failure", "lease-invalid", label)
                    elif not has_feed:
                        status.add(
                            "authority",
                            "warning",
                            "owned-reference-undiscoverable",
                            candidate.prefix,
                        )
                    cell = (
                        selected.witness()[1]
                        if has_feed
                        else CellWitness(selected.cell, False, None)
                    )
                    status.record_prefix(
                        cover(candidate, (cell,)),
                        Disposition.FAILURE
                        if failure
                        else Disposition.COMPLETE
                        if has_feed
                        else Disposition.WARNING,
                    )
                    status.finish("authority")
                    status.record_discovery(int(has_feed), managed_count)
                    if stop_at_boundary:
                        clock.tick = budget.end
                    return Discovery((selected,) if has_feed else ())

                verify_publication(
                    expected, discover, lambda _: True, transport, timer.deadline, report
                )
                self.assertEqual(report.has_failure("authority"), failed)
                self.assertEqual(transport.get.call_count, int(not (failed or early) and managed))
                result = finalise_report(report.snapshot())
                outcome = (
                    "incomplete"
                    if wrong or early
                    else "failure"
                    if failed
                    else "pass"
                    if managed
                    else "warning"
                )
                self.assertEqual(result.outcome, outcome)
                self.assertEqual(result.receipts is None, wrong)
                received = decode_report(result.text, "publication", wire.REVISION)
                self.assertEqual(received.outcome, result.outcome)
                if wrong and not has_selection:
                    self.assertEqual(
                        received.stages["authority"].reason, StageReason.WORK_SCOPE_MISMATCH
                    )
                    publication = received.stages["publication"]
                    self.assertEqual(
                        publication.reason,
                        StageReason.WORK_UNKNOWN if early else StageReason.AUTHORITY_BLOCKED,
                    )
                    self.assertEqual(publication.work, Work(None, 0, 0))
                    self.assertNotIn("lease-invalid", {f.code for f in received.findings})
                elif wrong:
                    self.assertEqual(
                        received.stages["publication"],
                        Execution(
                            StageState.INCOMPLETE,
                            StageReason.WORK_INCOMPLETE
                            if early and managed
                            else StageReason.WORK_SCOPE_MISMATCH,
                            Work(1 if managed else None, 0, 0),
                        ),
                    )
                    self.assertNotIn("lease-invalid", {f.code for f in received.findings})
                elif failed:
                    publication = received.stages["publication"]
                    self.assertEqual(
                        publication.reason,
                        StageReason.WORK_UNKNOWN if early else StageReason.AUTHORITY_BLOCKED,
                    )
                    self.assertEqual(publication.work, Work(None, 0, 0))
                    self.assertIn("lease-invalid", {f.code for f in received.findings})
                elif not managed:
                    self.assertEqual(
                        received.stages["publication"].reason,
                        StageReason.WORK_SCOPE_MISMATCH if early else StageReason.NO_MANAGED_URLS,
                    )
                report.reset("authority")
                self.assertFalse(report.has_failure("authority"))

    def test_zero_selections_need_public_authority_support_in_both_modes(self) -> None:
        modes: tuple[tuple[ReportMode, ReportStage], ...] = (
            ("audit", "feeds"),
            ("publication", "publication"),
        )
        for (mode, stage), diagnosis, unfinished, skipped in product(
            modes, ("failed", "wrong", "missing", "owned"), (False, True), (False, True)
        ):
            with self.subTest(
                mode=mode, diagnosis=diagnosis, unfinished=unfinished, skipped=skipped
            ):
                report = _report(mode, with_authority=False)
                scope = _candidate("8.8.8.0/24")
                (part,) = scope.partitions
                report.plan_authority(
                    frozenset(scope.required_prefixes), scope.required_prefixes, scope=scope
                )
                report.attempt("authority", part.prefix)
                owned = diagnosis == "owned"
                if owned:
                    report.add(
                        "authority", "warning", "owned-reference-undiscoverable", part.prefix
                    )
                elif diagnosis != "missing":
                    label = part.prefix if diagnosis == "failed" else network("9.9.9.0/24")
                    report.add("authority", "failure", "lease-invalid", label)
                report.record_prefix(
                    cover(part, (CellWitness(Span.of(part.prefix), False, None),)),
                    Disposition.WARNING if owned else Disposition.FAILURE,
                )
                if not unfinished:
                    report.finish("authority")
                report.record_discovery(0, 0)
                if skipped:
                    if mode == "audit":
                        report.skip(stage, StageReason.NO_SELECTED_URLS)
                    elif owned:
                        report.skip(stage, StageReason.NO_MANAGED_URLS)
                        report.add(stage, "warning", "no-managed-publications")
                    else:
                        report.skip(stage, StageReason.AUTHORITY_BLOCKED)
                final = finalise_report(report.snapshot())
                received = decode_report(final.text, mode, wire.REVISION)
                supported = diagnosis in {"failed", "owned"}
                self.assertEqual(final.receipts is not None, supported)
                self.assertEqual(
                    received.stages["authority"].reason,
                    (
                        StageReason.WORK_SCOPE_MISMATCH
                        if not supported
                        else StageReason.WORK_UNFINISHED
                        if unfinished
                        else None
                    ),
                )
                self.assertEqual(
                    any(f.code == "lease-invalid" for f in received.findings), diagnosis == "failed"
                )
                self.assertEqual(
                    any(f.code == "owned-reference-undiscoverable" for f in received.findings),
                    owned,
                )
                self.assertEqual(received.stages[stage].work.attempted, 0)

    def test_url_interruptions_need_private_work_before_retention(self) -> None:
        modes: tuple[tuple[ReportMode, ReportStage, str], ...] = (
            ("audit", "feeds", "feed-http-status"),
            ("publication", "publication", "publication-http-status"),
        )
        for (mode, stage, sibling), bound, reverse, pressure in product(
            modes, (False, True), (False, True), (False, True)
        ):
            with self.subTest(mode=mode, bound=bound, reverse=reverse, pressure=pressure):
                report, (first, second) = _shared_url_report(mode)
                prefix = network("8.8.8.0/24") if mode == "audit" else None
                report.start(stage, (first, second))
                report.attempt(stage, first)
                if mode == "audit" and reverse:
                    report.add(stage, "warning", "omitted-fields", prefix, work_id=first)
                report.add(
                    stage, "incomplete", "dns-timeout", prefix, work_id=first if bound else None
                )
                if mode == "audit" and not reverse:
                    report.add(stage, "warning", "omitted-fields", prefix, work_id=first)
                report.attempt(stage, second)
                report.add(stage, "failure", sibling, prefix, work_id=second)
                report.evaluate(stage, second, Disposition.FAILURE)
                report.finish(stage)
                if pressure:
                    for i in range(101):
                        report.add("input", "warning", f"warning-{i}")
                result = finalise_report(report.snapshot())
                self.assertEqual(result.exit_status, 2)
                self.assertEqual(result.receipts is not None, mode == "publication" and bound)
                self.assertIn(sibling, {finding.code for finding in result.findings})
                self.assertEqual(
                    any(finding.code == "dns-timeout" for finding in result.findings),
                    mode == "publication" and bound,
                )
                self.assertEqual(
                    decode_report(result.text, mode, wire.REVISION).outcome, "incomplete"
                )

    def test_stage_wide_feed_and_publication_guards_do_not_claim_url_work(self) -> None:
        cases: tuple[tuple[ReportMode, ReportStage, str, bool], ...] = (
            ("audit", "feeds", "authority-selection-mismatch", False),
            ("audit", "feeds", "deadline-exceeded", True),
            ("publication", "publication", "main-reference-ipc-timeout", False),
            ("publication", "publication", "publication-final-check-unavailable", True),
        )
        for mode, stage, code, attempted in cases:
            with self.subTest(mode=mode, code=code):
                report, urls = _shared_url_report(mode)
                if code != "authority-selection-mismatch":
                    report.start(stage, urls)
                if attempted:
                    report.attempt(stage, urls[0])
                report.add(stage, "incomplete", code)
                result = finalise_report(report.snapshot())
                self.assertIsNotNone(result.receipts)
                self.assertEqual(result.outcome, "incomplete")
                self.assertIn(code, {finding.code for finding in result.findings})
                self.assertEqual(
                    decode_report(result.text, mode, wire.REVISION).outcome, "incomplete"
                )

    def test_shared_label_cannot_substitute_successful_url_for_failed_url(self) -> None:
        cases: tuple[tuple[ReportMode, ReportStage, str], ...] = (
            ("audit", "feeds", "feed-http-status"),
            ("publication", "publication", "publication-http-status"),
        )
        for mode, stage, code in cases:
            for wrong in (False, True):
                with self.subTest(mode=mode, wrong=wrong):
                    report, urls = _shared_url_report(mode)
                    label = network("8.8.8.0/24") if mode == "audit" else None
                    report.start(stage, urls)
                    for i, url in enumerate(urls):
                        report.attempt(stage, url)
                        if i == int(wrong):
                            report.add(stage, "failure", code, label, work_id=url)
                        report.evaluate(
                            stage, url, Disposition.COMPLETE if i else Disposition.FAILURE
                        )
                    report.finish(stage)
                    result = finalise_report(report.snapshot())
                    self.assertEqual(result.outcome, "incomplete" if wrong else "failure")
                    self.assertEqual(result.receipts is None, wrong)
                    self.assertEqual(any(f.code == code for f in result.findings), not wrong)
                    received = decode_report(result.text, mode, wire.REVISION)
                    self.assertEqual(received.outcome, result.outcome)

    def test_final_guard_needs_a_common_unfinished_planned_url(self) -> None:
        report, urls = _shared_url_report("publication")
        report.start("publication", urls)
        report.attempt("publication", urls[0])
        report.evaluate("publication", urls[0], Disposition.COMPLETE)
        code = "publication-final-check-unavailable"
        report.add("publication", "incomplete", code)
        draft = report.snapshot()
        for ids in ((urls[0],), urls, (*urls, "extra"), (urls[1],)):
            results = tuple((key, Disposition.COMPLETE) for key in ids)
            work = replace(draft.source.downstream, results=results)
            final = finalise_report(replace(draft, source=replace(draft.source, downstream=work)))
            self.assertEqual(code in {f.code for f in final.findings}, ids == (urls[0],))
            self.assertEqual(final.receipts is not None, ids == (urls[0],))
            self.assertEqual(final.exit_status, 2)

    def test_removed_authority_failure_cannot_license_a_publication_skip(self) -> None:
        report = _report("publication", with_authority=False)
        scope = _candidate("8.8.8.8/32")
        part = scope.partitions[0]
        report.plan_authority(
            frozenset(scope.required_prefixes), scope.required_prefixes, scope=scope
        )
        report.attempt("authority", part.prefix)
        report.add("authority", "failure", "lease-invalid", part.prefix)
        cell = CellWitness(Span.of(part.prefix), False, _URL, Span.of(part.prefix))
        report.record_prefix(cover(part, (cell,)), Disposition.FAILURE)
        report.skip("publication", StageReason.AUTHORITY_BLOCKED)
        before = report.snapshot()
        report.record_discovery(1, 1)
        withdrawn = finalise_report(replace(report.snapshot(), findings=()))
        self.assertEqual(
            decode_report(withdrawn.text, "publication", wire.REVISION).outcome, "incomplete"
        )
        report.finish("authority")
        blocked = report.snapshot()
        self.assertEqual(finalise_report(blocked).outcome, "failure")
        final = finalise_report(replace(blocked, findings=()))
        self.assertEqual(
            decode_report(final.text, "publication", wire.REVISION).outcome, "incomplete"
        )
        self.assertNotIn("lease-invalid", {f.code for f in final.findings})
        report.reset("publication")
        combined = finalise_report(replace(blocked, findings=(), source=report.snapshot().source))
        self.assertEqual(
            decode_report(combined.text, "publication", wire.REVISION).outcome, "incomplete"
        )
        report.reset("authority")
        for draft in (before, blocked):
            cleared = finalise_report(replace(draft, source=report.snapshot().source))
            received = decode_report(cleared.text, "publication", wire.REVISION)
            self.assertEqual(received.stages["authority"].work, Work(1, 0, 0))

    def test_shared_url_does_not_transfer_a_withdrawn_prefix_warning(self) -> None:
        code = "delegated-feed-has-no-in-scope-data"
        for label in ("8.8.8.0/24", "8.8.8.128/25"):
            report, urls = _mixed_role_audit()
            report.evaluate("feeds", urls[0])
            report.add("feeds", "warning", code, network(label), work_id=urls[1])
            report.evaluate("feeds", urls[1], Disposition.WARNING)
            report.finish("feeds")
            draft = report.snapshot()
            for removed in ("8.8.8.0/24", "8.8.8.128/25"):
                witnesses = tuple(w for w in draft.source.prefixes if str(w.prefix) != removed)
                final = finalise_report(
                    replace(draft, source=replace(draft.source, prefixes=witnesses))
                )
                self.assertEqual(code in {f.code for f in final.findings}, label != removed)
                received = decode_report(final.text, "audit", wire.REVISION)
                self.assertEqual(received.stages["feeds"].work, Work(2, 2, 2))
                self.assertEqual(received.outcome, "incomplete")

    def test_scalar_edits_and_deleted_bgp_skip_reasons_cannot_break_decoding(self) -> None:
        draft = _report("publication").snapshot()
        invalid = Execution(StageState.INCOMPLETE, StageReason.WORK_INCOMPLETE, Work(1, 1, 0))
        for key in ("input", "currency"):
            stages = tuple((k, invalid if k == key else v) for k, v in draft.stages)
            final = finalise_report(replace(draft, stages=stages))
            self.assertEqual(
                decode_report(final.text, "publication", wire.REVISION).outcome, "incomplete"
            )
        report = _report("audit")
        report.reset("bgp")
        complete_work(report, "bgp")
        observation = ObservationEvidence.from_document(
            wire.OBSERVED | {"prefixes": 0, "matching_paths": 0}
        )
        report.record_observation(observation, ())
        report.add("bgp", "warning", "no-observed-origin-routes")
        report.skip("rpki", StageReason.NO_OBSERVED_ROUTES)
        empty = report.snapshot()
        self.assertEqual(finalise_report(empty).outcome, "warning")
        final = finalise_report(replace(empty, findings=()))
        self.assertEqual(decode_report(final.text, "audit", wire.REVISION).outcome, "incomplete")

    def test_bgp_reset_cannot_lend_observations_or_skip_reasons(self) -> None:
        report = _report("audit")
        positive = report.snapshot()
        report.reset("bgp")
        cleared = report.snapshot()
        complete_work(report, "bgp")
        observation = ObservationEvidence.from_document(
            wire.OBSERVED | {"prefixes": 0, "matching_paths": 0}
        )
        report.record_observation(observation, ())
        report.add("bgp", "warning", "no-observed-origin-routes")
        report.skip("rpki", StageReason.NO_OBSERVED_ROUTES)
        empty = report.snapshot()
        for first, second in ((positive, cleared), (empty, positive), (positive, empty)):
            for observations in (first.observations, second.observations):
                final = finalise_report(
                    replace(first, source=second.source, observations=observations)
                )
                received = decode_report(final.text, "audit", wire.REVISION)
                self.assertEqual(received.outcome, "incomplete")
                self.assertIsNone(final.observations)
                self.assertEqual(received.stages["authority"].work, Work(1, 1, 1))
                self.assertEqual(received.stages["rpki"].work, Work(None, 0, 0))
                self.assertFalse(any(f.stage in {"bgp", "rpki"} for f in final.findings))

    def test_interrupted_work_cannot_invent_empty_or_blocked_scope(self) -> None:
        report = _report("audit")
        report.reset("bgp")
        report.start("bgp", ("lookup",))
        report.attempt("bgp", "lookup")
        report.evaluate("bgp", "lookup")
        report.add("bgp", "warning", "no-observed-origin-routes")
        audit = finalise_report(report.snapshot())
        self.assertNotIn("no-observed-origin-routes", {f.code for f in audit.findings})
        self.assertEqual(decode_report(audit.text, "audit", wire.REVISION).outcome, "incomplete")
        publication = _report("publication", with_authority=False)
        scope = _candidate("8.8.8.8/32")
        part = scope.partitions[0]
        publication.plan_authority(
            frozenset(scope.required_prefixes), scope.required_prefixes, scope=scope
        )
        publication.attempt("authority", part.prefix)
        cell = CellWitness(Span.of(part.prefix), False, _URL, Span.of(part.prefix))
        publication.record_prefix(cover(part, (cell,)), Disposition.COMPLETE)
        publication.record_discovery(1, 1)
        publication.skip("publication", StageReason.AUTHORITY_BLOCKED)
        final = finalise_report(publication.snapshot())
        received = decode_report(final.text, "publication", wire.REVISION)
        self.assertEqual(received.stages["publication"].state, StageState.INCOMPLETE)

    def test_reset_distinguishes_input_refusals_from_stage_local_skips(self) -> None:
        for reason in (StageReason.INVALID_INPUT, StageReason.UNREADABLE_INPUT):
            report = Report("audit", wire.REVISION)
            report.start("input", ("input",))
            report.attempt("input", "input")
            if reason == StageReason.INVALID_INPUT:
                report.evaluate("input", "input", Disposition.FAILURE)
                report.finish("input")
                report.add("input", "failure", "candidate-delegation-conflict")
            else:
                report.add("input", "incomplete", "local-file-unavailable")
            for key in ("authority", "feeds", "bgp", "rpki"):
                report.skip(key, reason)
            original = report.snapshot()
            report.reset("bgp")
            report.skip("bgp", reason)
            report.skip("rpki", reason)
            final = finalise_report(replace(original, source=report.snapshot().source))
            received = decode_report(final.text, "audit", wire.REVISION)
            self.assertEqual(received.stages["bgp"].reason, reason)
            self.assertEqual(received.stages["rpki"].reason, reason)
            self.assertIsNone(received.receipts)
        blocked = _report("audit", with_authority=False)
        blocked.skip("feeds", StageReason.AUTHORITY_BLOCKED)
        original = blocked.snapshot()
        blocked.reset("feeds")
        final = finalise_report(replace(original, source=blocked.snapshot().source))
        received = decode_report(final.text, "audit", wire.REVISION)
        self.assertEqual(received.stages["feeds"].state, StageState.INCOMPLETE)

    def test_replacing_a_guard_preserves_only_uncommitted_sweeps(self) -> None:
        for progress, replace_guard in product(range(4), (False, True)):
            report, (url,) = _shared_url_report("publication", 1)
            if progress:
                report.start("publication", (url,))
            if progress >= 2:
                report.attempt("publication", url)
            if progress == 3:
                report.evaluate("publication", url)
            if replace_guard:
                report.begin_currency_check()
            else:
                report.reset("currency")
            final = finalise_report(report.snapshot())
            received = decode_report(final.text, "publication", wire.REVISION)
            self.assertEqual(final.outcome, "incomplete")
            self.assertEqual(received.discovery is not None, replace_guard and progress < 3)
            self.assertEqual(
                received.stages["publication"].work.attempted,
                int(replace_guard and progress == 2),
            )

    def test_currency_reset_invalidates_committed_comparisons_before_snapshot(self) -> None:
        for finished in (False, True):
            report, (url,) = _shared_url_report("publication", 1)
            report.start("publication", (url,))
            report.attempt("publication", url)
            report.add("publication", "failure", "publication-byte-mismatch", work_id=url)
            report.evaluate("publication", url, Disposition.FAILURE)
            if finished:
                report.finish("publication")
            report.reset("currency")
            for checked in (False, True):
                if checked:
                    complete_work(report, "currency", "head")
                final = finalise_report(report.snapshot())
                self.assertEqual(final.outcome, "incomplete")
                self.assertFalse(any(f.stage == "publication" for f in final.findings))
                received = decode_report(final.text, "publication", wire.REVISION)
                self.assertEqual(received.stages["publication"].work.evaluated, 0)

    def test_resets_invalidate_even_zero_work_skips(self) -> None:
        report = _report("audit", with_authority=False)
        report.reset("bgp")
        complete_work(report, "bgp")
        report.record_observation(
            ObservationEvidence.from_document(wire.OBSERVED | {"prefixes": 0, "matching_paths": 0}),
            (),
        )
        report.add("bgp", "warning", "no-observed-origin-routes")
        report.skip("rpki", StageReason.NO_OBSERVED_ROUTES)
        scope = _candidate("8.8.8.8/32")
        part = scope.partitions[0]
        report.plan_authority(
            frozenset(scope.required_prefixes), scope.required_prefixes, scope=scope
        )
        report.attempt("authority", part.prefix)
        report.add("authority", "warning", "owned-reference-undiscoverable", part.prefix)
        cell = CellWitness(Span.of(part.prefix), False, None)
        report.record_prefix(cover(part, (cell,)), Disposition.WARNING)
        report.finish("authority")
        report.record_discovery(0, 0)
        report.skip("feeds", StageReason.NO_SELECTED_URLS)
        draft = report.snapshot()
        self.assertEqual(finalise_report(draft).outcome, "warning")
        for stage in ("rpki", "feeds"):
            report.reset(stage)
            final = finalise_report(replace(draft, source=report.snapshot().source))
            received = decode_report(final.text, "audit", wire.REVISION)
            self.assertEqual(received.stages[stage].state, StageState.INCOMPLETE)

    def test_rpki_counts_cannot_transfer_completion_in_either_direction(self) -> None:
        report = _report("audit")
        report.reset("rpki")
        report.start("rpki", (_ROUTE,))
        planned = report.snapshot()
        report.attempt("rpki", _ROUTE)
        attempted = report.snapshot()
        report.evaluate("rpki", _ROUTE)
        evaluated = report.snapshot()
        report.finish("rpki")
        finished = report.snapshot()
        points = (planned, attempted, evaluated, finished)
        for original, evidence, summary in product(range(4), repeat=3):
            draft = replace(
                points[original], source=points[evidence].source, stages=points[summary].stages
            )
            final = finalise_report(draft)
            received = decode_report(final.text, "audit", wire.REVISION)
            self.assertEqual(received.outcome == "pass", original == summary == 3 and evidence >= 2)
            progress = min(original, evidence)
            self.assertEqual(
                received.stages["rpki"].work, Work(1, int(progress >= 1), int(progress >= 2))
            )

    def test_bgp_unavailable_does_not_permit_a_completed_lookup_on_the_wire(self) -> None:
        report = _report("audit")
        report.reset("bgp")
        report.start("bgp", ("lookup",))
        report.attempt("bgp", "lookup")
        report.add("bgp", "incomplete", "http-timeout")
        report.skip("rpki", StageReason.BGP_UNAVAILABLE)
        document = finalise_report(report.snapshot()).document()
        bgp = object_fields(object_fields(document["stages"])["bgp"])
        bgp["reason"] = "work-id-unknown"
        self.assertEqual(
            decode_report(wire.encode(document), "audit", wire.REVISION).outcome, "incomplete"
        )
        object_fields(bgp["work"])["evaluated"] = 1
        with self.assertRaises(ValueError):
            decode_report(wire.encode(document), "audit", wire.REVISION)

    def test_corruption_before_snapshot_distinguishes_cache_from_invalid_identity(self) -> None:
        report = _report("publication", with_authority=False)
        scope = _candidate("8.8.8.0/24")
        (part,) = scope.partitions
        prefix = part.prefix
        area = Span.of(prefix)
        report.plan_authority(frozenset({prefix}), (prefix,), scope=scope)
        report.attempt("authority", prefix)
        # Record the result and the registration cells with equal but
        # independent network objects so either can be damaged alone.
        report.evaluate("authority", prefix)
        label = network(str(prefix))
        witness = cover(part, (CellWitness(area, False, _URL, area),))
        report.record_prefix(replace(witness, prefix=label), Disposition.COMPLETE)
        report.finish("authority")
        report.record_discovery(1, 1)
        report.start("publication", (_URL,))
        report.attempt("publication", _URL)
        code = "publication-byte-mismatch"
        report.add("publication", "failure", code, work_id=_URL)
        report.evaluate("publication", _URL, Disposition.FAILURE)
        report.finish("publication")
        for target, field, address, supported in (
            (prefix, "broadcast_address", network("9.9.9.0/24").broadcast_address, True),
            (prefix, "network_address", network("2600::1").network_address, False),
            (label, "network_address", network("2600::1").network_address, True),
        ):
            with (
                self.subTest(field=field, supported=supported),
                patch.object(target, field, address),
            ):
                final = finalise_report(report.snapshot())
                self.assertIsNone(final.receipts)
                self.assertEqual(code in {f.code for f in final.findings}, supported)
                self.assertEqual(
                    decode_report(final.text, "publication", wire.REVISION).outcome, "incomplete"
                )

    def test_missing_broadcast_cache_cannot_prevent_a_terminal_report(self) -> None:
        for mode in ("audit", "publication"):
            report, urls = _shared_url_report(mode, 1)
            stage: ReportStage = "feeds" if mode == "audit" else "publication"
            report.start(stage, urls)
            report.attempt(stage, urls[0])
            if mode == "publication":
                report.supersede()
            draft = report.snapshot()
            with patch.object(draft.source.prefixes[0].prefix, "broadcast_address", None):
                final = finalise_report(draft)
                self.assertIsNone(final.receipts)
                self.assertEqual(
                    decode_report(final.text, mode, wire.REVISION).outcome,
                    "superseded" if mode == "publication" else "incomplete",
                )

    def test_invalid_network_cannot_erase_stop_or_substantiate_a_label(self) -> None:
        report = _report("publication", with_authority=False)
        prefix = network("8.8.8.0/24")
        scope = partition_scope(frozenset({prefix}), frozenset())
        report.plan_authority(frozenset({prefix}), (prefix,), scope=scope)
        report.attempt("authority", prefix)
        report.supersede()
        with patch.object(prefix, "network_address", network("2600::1").network_address):
            final = finalise_report(report.snapshot())
            self.assertIsNone(final.receipts)
            self.assertEqual(
                decode_report(final.text, "publication", wire.REVISION).outcome, "superseded"
            )
        audit, urls = _mixed_role_audit()
        audit.evaluate("feeds", urls[0])
        delegated = network("8.8.8.128/25")
        code = "delegated-feed-has-no-in-scope-data"
        audit.add("feeds", "warning", code, delegated, work_id=urls[1])
        audit.evaluate("feeds", urls[1], Disposition.WARNING)
        audit.finish("feeds")
        draft = audit.snapshot()
        label = next(w.prefix for w in draft.source.prefixes if w.prefix == delegated)
        with patch.object(label, "broadcast_address", network("9.9.9.0/24").broadcast_address):
            final = finalise_report(draft)
            self.assertNotIn(code, {f.code for f in final.findings})
            self.assertEqual(
                decode_report(final.text, "audit", wire.REVISION).outcome, "incomplete"
            )

    def test_reporting_loss_cannot_explain_a_skipped_lookup(self) -> None:
        report = _report("audit")
        report.reset("bgp")
        report.start("bgp", ("lookup",))
        report.attempt("bgp", "lookup")
        report.add("bgp", "incomplete", "receipt-evidence-unavailable")
        report.skip("rpki", StageReason.BGP_UNAVAILABLE)
        final = finalise_report(report.snapshot())
        issued = decode_report(final.text, "audit", wire.REVISION)
        self.assertIsNone(issued.receipts)
        self.assertEqual(issued.stages["rpki"].state, StageState.INCOMPLETE)
        doc = wire.document("audit", observations={}, unavailable=True)
        doc["receipts"] = None
        reason = {"stage": "bgp", "severity": "incomplete", "code": "http-timeout"}
        loss = {**reason, "code": "receipt-evidence-unavailable"}
        for marker in (None, "finding-limit", "report-size-limit"):
            rows = [loss] if marker is None else [loss, {**reason, "code": marker}]
            for ordered in permutations(rows):
                with self.assertRaises(ValueError):
                    decode_report(wire.encode(doc | {"findings": ordered}), "audit", wire.REVISION)
                supported = doc | {"findings": (*ordered, reason)}
                received = decode_report(wire.encode(supported), "audit", wire.REVISION)
                self.assertEqual(received.outcome, "incomplete")

    def test_unaccounted_authority_cannot_justify_skipping_all_selected_feeds(self) -> None:
        doc = wire.document("audit", observations=wire.OBSERVED, authority=1, selected=0, managed=0)
        loss = {
            "stage": "authority",
            "severity": "incomplete",
            "code": "receipt-evidence-unavailable",
        }
        miss = {
            "stage": "authority",
            "severity": "warning",
            "code": "owned-reference-undiscoverable",
            "prefix": "8.8.8.8/32",
        }
        stages = object_fields(doc["stages"])
        stages["feeds"] = wire.execution("skipped", "no-selected-urls", 0, 0, 0)
        doc.update(stages=stages, outcome="incomplete", receipts=None, findings=[miss, loss])
        self.assertEqual(
            decode_report(wire.encode(doc), "audit", wire.REVISION).outcome, "incomplete"
        )
        stages["authority"] = wire.execution("incomplete", "work-scope-mismatch", 1, 1, 1)
        for findings in ([loss], [miss, loss]):
            with self.assertRaises(ValueError):
                decode_report(wire.encode(doc | {"findings": findings}), "audit", wire.REVISION)

    def test_bgp_unavailable_requires_an_unevaluated_attempt_and_a_reason(self) -> None:
        for evaluated in (False, True):
            report = _report("audit")
            report.reset("bgp")
            report.start("bgp", ("lookup",))
            report.attempt("bgp", "lookup")
            if evaluated:
                report.evaluate("bgp", "lookup")
            report.add("bgp", "incomplete", "http-timeout")
            report.skip("rpki", StageReason.BGP_UNAVAILABLE)
            draft = report.snapshot()
            for findings in (draft.findings, ()):
                final = finalise_report(replace(draft, findings=findings))
                received = decode_report(final.text, "audit", wire.REVISION)
                self.assertEqual(
                    received.stages["rpki"].state == StageState.SKIPPED,
                    bool(findings) and not evaluated,
                )

    def test_rpki_finish_and_reset_are_not_transferable(self) -> None:
        report = _report("audit")
        report.reset("rpki")
        report.start("rpki", (_ROUTE,))
        report.attempt("rpki", _ROUTE)
        report.evaluate("rpki", _ROUTE)
        unfinished = report.snapshot()
        report.finish("rpki")
        done = report.snapshot()
        report.reset("rpki")
        complete_work(report, "rpki", _ROUTE)
        for draft, evaluated in (
            (replace(unfinished, stages=done.stages), 1),
            (replace(done, source=report.snapshot().source), 0),
        ):
            final = finalise_report(draft)
            received = decode_report(final.text, "audit", wire.REVISION)
            self.assertEqual(received.outcome, "incomplete")
            self.assertEqual(received.stages["rpki"].state, StageState.INCOMPLETE)
            self.assertEqual(received.stages["rpki"].work.evaluated, evaluated)

    def test_distinct_collectors_cannot_share_evidence_at_equal_epochs(self) -> None:
        for mode in ("audit", "publication"):
            draft = _report(mode).snapshot()
            donor = _report(mode).snapshot()
            self.assertEqual(finalise_report(draft).outcome, "pass")
            final = finalise_report(replace(draft, source=donor.source))
            self.assertIsNone(final.receipts)
            self.assertEqual(decode_report(final.text, mode, wire.REVISION).outcome, "incomplete")

    def test_unlabelled_lf_warning_needs_surviving_delegated_coverage(self) -> None:
        report, urls = _mixed_role_audit()
        report.evaluate("feeds", urls[0])
        report.add("feeds", "warning", "lf-line-ending", work_id=urls[1])
        report.evaluate("feeds", urls[1], Disposition.WARNING)
        report.finish("feeds")
        draft = report.snapshot()
        for witnesses in (draft.source.prefixes, draft.source.prefixes[:1], ()):
            final = finalise_report(
                replace(draft, source=replace(draft.source, prefixes=witnesses))
            )
            self.assertEqual("lf-line-ending" in {f.code for f in final.findings}, bool(witnesses))
            self.assertEqual(
                decode_report(final.text, "audit", wire.REVISION).outcome, final.outcome
            )

    def test_scalar_withdrawal_cannot_orphan_a_prerequisite_skip(self) -> None:
        audit = _report("audit")
        audit.reset("bgp")
        audit.start("bgp", ("lookup",))
        audit.attempt("bgp", "lookup")
        audit.add("bgp", "incomplete", "http-timeout")
        audit.skip("rpki", StageReason.BGP_UNAVAILABLE)
        refused = Report("publication", wire.REVISION)
        _stage(refused, "input", "candidate", Disposition.FAILURE)
        refused.add("input", "failure", "candidate-not-accepted-revision")
        for stage in ("currency", "authority", "publication"):
            refused.skip(stage, StageReason.INVALID_INPUT)
        unknown = Execution(StageState.INCOMPLETE, StageReason.WORK_UNKNOWN, Work(None, 0, 0))
        for draft in (
            audit.snapshot(),
            refused.snapshot(),
            _report("audit").snapshot(),
            _report("publication").snapshot(),
        ):
            for stage, previous in draft.stages:
                if previous == unknown:
                    continue
                stages = tuple(
                    (key, unknown if key == stage else value) for key, value in draft.stages
                )
                final = finalise_report(replace(draft, stages=stages))
                self.assertIsNone(final.receipts)
                self.assertEqual(
                    decode_report(final.text, draft.mode, wire.REVISION).outcome, "incomplete"
                )

    def test_equal_work_from_another_revision_cannot_supply_the_source(self) -> None:
        for mode in ("publication", "audit"):
            draft = projectable_report(mode, wire.REVISION).snapshot()
            foreign = projectable_report(mode, "0" * 40).snapshot()
            final = finalise_report(replace(draft, source=foreign.source))
            self.assertIsNone(final.receipts)
            self.assertEqual(decode_report(final.text, mode, wire.REVISION).outcome, "incomplete")

    def test_withdrawn_query_preserves_only_independent_audit_selections(self) -> None:
        report, urls = _mixed_role_audit()
        for url in urls:
            report.evaluate("feeds", url, Disposition.COMPLETE)
        report.finish("feeds")
        draft = report.snapshot()
        for row in draft.source.authority.results:
            work = replace(draft.source.authority, results=(row,))
            final = finalise_report(replace(draft, source=replace(draft.source, authority=work)))
            received = decode_report(final.text, "audit", wire.REVISION)
            self.assertEqual(received.outcome, "incomplete")
            count = 2 if str(row[0]) == "8.8.8.0/24" else 1
            self.assertEqual(received.stages["feeds"].work, Work(count, count, count))

    def test_empty_skip_cannot_outlive_its_justification(self) -> None:
        report = _report("publication", with_authority=False)
        scope = _candidate("8.8.8.8/32")
        part = scope.partitions[0]
        report.plan_authority(
            frozenset(scope.required_prefixes), scope.required_prefixes, scope=scope
        )
        report.attempt("authority", part.prefix)
        report.add("authority", "warning", "owned-reference-undiscoverable", part.prefix)
        cell = CellWitness(Span.of(part.prefix), False, None)
        report.record_prefix(cover(part, (cell,)), Disposition.WARNING)
        report.finish("authority")
        report.record_discovery(0, 0)
        report.skip("publication", StageReason.NO_MANAGED_URLS)
        report.add("publication", "warning", "no-managed-publications")
        draft = report.snapshot()
        for rows in (draft.findings, draft.findings[:1], draft.findings[1:], ()):
            final = finalise_report(replace(draft, findings=rows))
            received = decode_report(final.text, "publication", wire.REVISION)
            self.assertEqual(
                received.outcome, "warning" if rows == draft.findings else "incomplete"
            )

    def test_actual_collection_loss_does_not_revive_manually_deleted_diagnoses(self) -> None:
        for obsolete in (False, True):
            report, urls = _shared_url_report("publication", 110)
            report.start("publication", urls)
            for i, url in enumerate(urls):
                report.attempt("publication", url)
                if i:
                    report.add("publication", "incomplete", f"error-{i}", work_id=url)
                else:
                    report.add("publication", "failure", "publication-http-status", work_id=url)
                    report.evaluate("publication", url, Disposition.FAILURE)
            report.finish("publication")
            if obsolete:
                report.supersede()
            draft = report.snapshot()
            self.assertIn("finding-limit", {f.code for f in draft.findings})
            original = finalise_report(draft)
            self.assertEqual(
                "publication-http-status" in {f.code for f in original.findings}, not obsolete
            )
            self.assertEqual(
                decode_report(original.text, "publication", wire.REVISION).outcome, original.outcome
            )
            replacement = replace(draft.source, generation=draft.source.generation + 1)
            updated = finalise_report(replace(draft, source=replacement))
            self.assertFalse(any(f.stage == "publication" for f in updated.findings))
            self.assertEqual(updated.exit_status, 3 if obsolete else 2)
            self.assertIsNone(updated.receipts)
            for reset in ("publication", "authority"):
                report.reset(reset)
                cleared = finalise_report(replace(draft, source=report.snapshot().source))
                self.assertFalse(any(f.stage == "publication" for f in cleared.findings))
                if obsolete:
                    for stage in ("input", "currency"):
                        self.assertEqual(dict(cleared.stages)[stage], dict(draft.stages)[stage])
                    self.assertEqual(dict(cleared.stages)["publication"].work, Work(None, 0, 0))
                self.assertEqual(
                    decode_report(cleared.text, "publication", wire.REVISION).outcome,
                    updated.outcome,
                )
            rows = tuple(f for f in draft.findings if f.severity != "failure")
            final = finalise_report(replace(draft, findings=rows))
            self.assertNotIn("publication-http-status", {f.code for f in final.findings})
            self.assertEqual(final.exit_status, 3 if obsolete else 2)
            self.assertIsNone(final.receipts)

    def test_diagnoses_require_one_result_per_identity_in_the_same_generation(self) -> None:
        report, urls = _shared_url_report("publication")
        report.start("publication", urls)
        codes = ("publication-http-status", "publication-byte-mismatch")
        for url, code in zip(urls, codes, strict=True):
            report.attempt("publication", url)
            report.add("publication", "failure", code, work_id=url)
            report.evaluate("publication", url, Disposition.FAILURE)
        report.finish("publication")
        draft = report.snapshot()
        source = draft.source
        first, second = source.downstream.results
        extra = (first[0], Disposition.COMPLETE)
        for rows in ((first, second, extra), (extra, first, second), (first, first, second)):
            work = replace(source.downstream, results=rows)
            final = finalise_report(replace(draft, source=replace(source, downstream=work)))
            self.assertIsNone(final.receipts)
            self.assertEqual(
                {f.code for f in final.findings if f.severity == "failure"}, {codes[1]}
            )
        refreshed = replace(source, generation=source.generation + 1)
        final = finalise_report(replace(draft, source=refreshed))
        self.assertIsNone(final.receipts)
        self.assertFalse({f.code for f in final.findings}.intersection(codes))

    def test_stage_guards_are_validated_against_frozen_work_in_either_order(self) -> None:
        codes = (
            "authority-selection-mismatch",
            "main-reference-ipc-timeout",
            "publication-final-check-unavailable",
            "deadline-exceeded",
        )
        for code, completed, before, saturated in product(
            codes, (0, 1, 2), (False, True), (False, True)
        ):
            with self.subTest(code=code, completed=completed, before=before, saturated=saturated):
                report, urls = _shared_url_report("publication")
                report.start("publication", urls)
                if before:
                    report.add("publication", "incomplete", code)
                for url in urls[:completed]:
                    report.attempt("publication", url)
                    report.add("publication", "failure", "publication-http-status", work_id=url)
                    report.evaluate("publication", url, Disposition.FAILURE)
                if completed:
                    report.finish("publication")
                if not before:
                    report.add("publication", "incomplete", code)
                if saturated:
                    for i in range(101):
                        report.add("input", "warning", f"compact-{i}")
                final = finalise_report(report.snapshot())
                valid = completed == 0 or (
                    completed == 1
                    and code
                    in {
                        "publication-final-check-unavailable",
                        "deadline-exceeded",
                    }
                )
                self.assertEqual(final.receipts is not None, valid)
                findings = {f.code for f in final.findings}
                self.assertEqual(code in findings, valid)
                self.assertEqual("publication-http-status" in findings, completed > 0)
                self.assertEqual(
                    decode_report(final.text, "publication", wire.REVISION).outcome, "incomplete"
                )

    def test_public_deadline_survives_if_either_private_contributor_supports_it(self) -> None:
        modes: tuple[tuple[ReportMode, ReportStage], ...] = (
            ("audit", "feeds"),
            ("publication", "publication"),
        )
        for (mode, stage), completed, (guard, work), first, pressure, labelled in product(
            modes,
            (0, 1, 2),
            ((True, False), (False, True), (True, True)),
            (True, False),
            (True, False),
            (True, False),
        ):
            with self.subTest(
                mode=mode,
                completed=completed,
                guard=guard,
                work=work,
                first=first,
                pressure=pressure,
                labelled=labelled,
            ):
                report, urls = _shared_url_report(mode)
                report.start(stage, urls)
                report.attempt(stage, urls[0])
                prefix = network("8.8.8.0/24") if labelled else None
                for is_guard in (first, not first):
                    if is_guard and guard:
                        report.add(stage, "incomplete", "deadline-exceeded")
                    if not is_guard and work:
                        report.add(
                            stage, "incomplete", "deadline-exceeded", prefix, work_id=urls[0]
                        )
                for index in range(completed):
                    report.attempt(stage, urls[index])
                    report.evaluate(stage, urls[index])
                report.finish(stage)
                if pressure:
                    for i in range(101):
                        report.add("input", "warning", f"compact-{i}")
                valid_guard = guard and completed < 2
                valid_work = work and completed == 0
                expected: set[str | None] = {None} if valid_guard else set()
                if valid_work:
                    expected.add(str(prefix) if prefix is not None else None)
                final = finalise_report(report.snapshot())
                self.assertEqual(
                    final.receipts is not None, guard == valid_guard and work == valid_work
                )
                decoded = decode_report(final.text, mode, wire.REVISION)
                self.assertEqual(
                    {
                        f.prefix
                        for f in decoded.findings
                        if f.stage == stage and f.code == "deadline-exceeded"
                    },
                    expected,
                )

    def test_evicted_url_conflict_keeps_another_urls_shared_byte_mismatch(self) -> None:
        report, urls = _shared_url_report("publication", 102)
        report.start("publication", urls)
        for url in urls:
            report.attempt("publication", url)
        report.add("publication", "failure", "publication-byte-mismatch", work_id=urls[1])
        for index, url in enumerate(urls[2:]):
            report.add("publication", "failure", f"managed-fixture-{index}", work_id=url)
        report.add("publication", "failure", "publication-http-status", work_id=urls[0])
        self.assertNotIn("publication-http-status", {f.code for f in report.snapshot().findings})
        for _ in range(2):
            report.add("publication", "failure", "publication-byte-mismatch", work_id=urls[0])
        for url in urls:
            report.evaluate("publication", url, Disposition.FAILURE)
        report.finish("publication")
        result = finalise_report(report.snapshot())
        self.assertEqual(result.exit_status, 2)
        self.assertIsNone(result.receipts)
        self.assertIn("publication-byte-mismatch", {f.code for f in result.findings})
        self.assertIsNone(decode_report(result.text, "publication", wire.REVISION).receipts)
        report.reset("publication")
        complete_work(report, "publication", *urls)
        reset = finalise_report(report.snapshot())
        self.assertEqual(reset.exit_status, 0)
        self.assertIsNotNone(reset.receipts)

    def test_two_post_mismatch_warnings_suppress_only_the_secondary_diagnoses(self) -> None:
        codes = ("deadline-exceeded", "managed-record-size-limit")
        for order in permutations(codes):
            for distinct in (False, True):
                with self.subTest(order=order, distinct=distinct):
                    report, urls = _shared_url_report("publication")
                    report.start("publication", urls)
                    for i, url in enumerate(urls):
                        report.attempt("publication", url)
                        warnings = (
                            (order if distinct else (order[0], order[0])) if not i else (codes[1],)
                        )
                        for code in warnings:
                            report.add("publication", "warning", code, work_id=url)
                        report.add(
                            "publication", "failure", "publication-byte-mismatch", work_id=url
                        )
                        report.evaluate("publication", url, Disposition.FAILURE)
                    report.finish("publication")
                    final = finalise_report(report.snapshot())
                    self.assertEqual(final.outcome, "incomplete" if distinct else "failure")
                    self.assertEqual(final.receipts is None, distinct)
                    self.assertEqual(
                        {f.code for f in final.findings if f.stage == "publication"},
                        {"publication-byte-mismatch", codes[1]}
                        if distinct
                        else {"publication-byte-mismatch", order[0], codes[1]},
                    )
                    self.assertEqual(
                        decode_report(final.text, "publication", wire.REVISION).outcome,
                        final.outcome,
                    )

    def test_audit_parser_ownership_is_order_independent_and_leaves_delegated_support(self) -> None:
        a, b = map(network, ("8.8.8.0/24", "8.8.8.128/25"))
        claims: tuple[tuple[ReportSeverity, str, Network], ...] = (
            ("warning", "omitted-fields", a),
            ("warning", "noncanonical-ipv6", b),
            ("incomplete", "deadline-exceeded", a),
            ("warning", "delegated-feed-has-no-in-scope-data", b),
        )
        for order in permutations(claims):
            report, (managed, independent) = _mixed_role_audit()
            report.evaluate("feeds", managed)
            for severity, code, prefix in order:
                report.add("feeds", severity, code, prefix, work_id=independent)
            report.finish("feeds")
            result = finalise_report(report.snapshot())
            self.assertIsNone(result.receipts)
            self.assertEqual(
                {f.code for f in result.findings if f.stage == "feeds"}, {claims[-1][1]}
            )
            self.assertEqual(
                decode_report(result.text, "audit", wire.REVISION).outcome, "incomplete"
            )

    def test_feed_diagnostic_roles_bind_to_the_actual_url(self) -> None:
        a = network("8.8.8.0/24")
        claims: tuple[tuple[ReportSeverity, str, bool], ...] = (
            ("warning", "delegated-feed-has-no-in-scope-data", True),
            ("warning", "lf-line-ending", True),
            ("failure", "fetched-publication-requires-crlf", False),
            ("incomplete", "dns-timeout", True),
        )
        for severity, code, delegated in claims:
            for wrong in (False, True):
                with self.subTest(code=code, wrong=wrong):
                    report, urls = _mixed_role_audit()
                    url = urls[int(delegated != wrong)] if code != "dns-timeout" else urls[1]
                    selected_code = (
                        "deadline-exceeded" if code == "dns-timeout" and not wrong else code
                    )
                    report.add("feeds", severity, selected_code, a, work_id=url)
                    if code == "dns-timeout":
                        label = a if wrong else network("8.8.8.128/25")
                        report.add(
                            "feeds",
                            "warning",
                            "omitted-fields" if wrong else "delegated-feed-has-no-in-scope-data",
                            label,
                            work_id=url,
                        )
                    for candidate in urls:
                        if code == "dns-timeout" and candidate == url:
                            continue
                        state = (
                            Disposition.WARNING if severity == "warning" else Disposition.FAILURE
                        )
                        report.evaluate(
                            "feeds", candidate, state if candidate == url else Disposition.COMPLETE
                        )
                    report.finish("feeds")
                    result = finalise_report(report.snapshot())
                    self.assertEqual(result.receipts is None, wrong)
                    self.assertEqual(
                        any(f.code == selected_code for f in result.findings), not wrong
                    )
                    self.assertEqual(
                        decode_report(result.text, "audit", wire.REVISION).outcome, result.outcome
                    )

    def test_corrupted_observation_evidence_cannot_reach_the_wire(self) -> None:
        audit = _report("audit").snapshot()
        evidence = audit.observations
        assert evidence is not None
        for change in (
            {"scope": "other"},
            {"matching_paths": True},
            {"matching_paths": 0},
            {"trace": "private-synthetic-example"},
            {"evaluated_at": "never"},
            {"snapshot_at": "1999-01-01T00:00:00Z"},
            {"snapshot_rows": 30_001},
        ):
            with self.subTest(change=change), self.assertRaises(ValueError):
                ObservationEvidence.from_document({**evidence.document(), **change})
        for draft in (
            replace(audit, observations=None),
            replace(audit, observations=replace(evidence, prefixes=2)),
            replace(_report("publication").snapshot(), observations=evidence),
        ):
            with self.assertRaises(ValueError):
                finalise_report(draft)
        corrupt = replace(audit)
        object.__setattr__(corrupt, "observations", {"trace": "private-synthetic-example"})
        with self.assertRaises(ValueError):
            finalise_report(corrupt)
        self.assertEqual(finalise_report(audit).document()["observations"], evidence.document())

    def test_execution_draft_cannot_supply_a_verdict_or_wire_document(self) -> None:
        cases: tuple[tuple[ReportMode, ReportStage], ...] = (
            ("audit", "input"),
            ("audit", "bgp"),
            ("publication", "input"),
            ("publication", "currency"),
        )
        for mode, stage in cases:
            for disposition in (Disposition.FAILURE, Disposition.WARNING, Disposition.COMPLETE):
                with self.subTest(mode=mode, stage=stage, disposition=disposition):
                    report = _report(mode, stage, disposition)
                    draft = report.snapshot()
                    raw, outcome = final_pair(draft)
                    self.assertEqual(
                        outcome, "pass" if disposition is Disposition.COMPLETE else "incomplete"
                    )
                    self.assertEqual(decode_report(raw, mode, wire.REVISION).outcome, outcome)
                    for state in (report, draft):
                        self.assertFalse(hasattr(state, "outcome"))
                        self.assertFalse(hasattr(state, "document"))

    def test_authority_and_url_findings_cannot_borrow_a_sibling_disposition(self) -> None:
        cases: tuple[tuple[ReportMode, ReportStage, Disposition, str], ...] = (
            ("audit", "authority", Disposition.WARNING, "rdap-geofeed-media-type-missing"),
            ("publication", "authority", Disposition.WARNING, "rdap-geofeed-media-type-missing"),
            ("audit", "feeds", Disposition.FAILURE, "feed-http-status"),
            ("audit", "feeds", Disposition.WARNING, "omitted-fields"),
            ("publication", "publication", Disposition.FAILURE, "publication-http-status"),
        )
        for mode, stage, disposition, code in cases:
            for wrong in (False, True):
                with self.subTest(mode=mode, stage=stage, code=code, wrong=wrong):
                    report = _report(mode, with_authority=False)
                    scope = InputObligations.derive(
                        frozenset(map(network, ("8.8.8.0/24", "9.9.9.0/24"))),
                        frozenset(),
                        b"8.8.8.0/24,,,,\r\n9.9.9.0/24,,,,\r\n",
                        _POLICY,
                    )
                    labels = scope.required_prefixes
                    urls = (_URL, _URL + "-sibling")
                    result: ReportSeverity = (
                        "warning" if disposition is Disposition.WARNING else "failure"
                    )
                    report.plan_authority(frozenset(labels), labels, scope=scope)
                    for i, part in enumerate(scope.partitions):
                        report.attempt("authority", part.prefix)
                        if stage == "authority" and i == 0:
                            report.add(stage, result, code, labels[int(wrong)])
                        span = Span.of(part.prefix)
                        report.record_prefix(
                            cover(part, (CellWitness(span, False, urls[i], span),)),
                            disposition
                            if stage == "authority" and i == 0
                            else Disposition.COMPLETE,
                        )
                    report.finish("authority")
                    report.record_discovery(2, 2)
                    downstream: ReportStage = "feeds" if mode == "audit" else "publication"
                    report.start(downstream, urls)
                    for i, url in enumerate(urls):
                        report.attempt(downstream, url)
                        if stage == downstream and i == 0:
                            report.add(stage, result, code, labels[int(wrong)], work_id=url)
                        report.evaluate(
                            downstream,
                            url,
                            disposition if stage == downstream and i == 0 else Disposition.COMPLETE,
                        )
                    report.finish(downstream)
                    raw, outcome = final_pair(report.snapshot())
                    self.assertEqual(outcome, "incomplete" if wrong else result)
                    decoded = decode_report(raw, mode, wire.REVISION)
                    self.assertEqual(decoded.receipts is None, wrong)
                    self.assertEqual(any(f.code == code for f in decoded.findings), not wrong)

    def test_invalid_partition_cannot_reinstate_a_contradicted_sibling_absence(self) -> None:
        prefixes = ("8.8.8.8/32", "9.9.9.9/32", "11.0.0.0/32")
        candidates = frozenset(map(network, prefixes))
        scope = InputObligations.derive(
            candidates, frozenset(), b"".join(f"{p},,,,\r\n".encode() for p in prefixes), _POLICY
        )
        doc = wire.document(
            "audit",
            observations=wire.OBSERVED | {"prefixes": 1},
            prefixes=1,
            authority=3,
            selected=3,
            managed=3,
        )
        findings = [
            _row("authority", "failure", "leased-reference-missing", prefixes[0]),
            _row("feeds", "failure", "feed-http-status", prefixes[0]),
            _row("feeds", "failure", "fetched-invalid-country", prefixes[1]),
            _row("feeds", "failure", "fetched-invalid-prefix", prefixes[2]),
        ]
        receipts = _wire_receipts(3, 3, audit=True) | {"authority": "AwIC", "groups": "MzA="}
        for middle, supported in (
            (0, {"feed-http-status", "fetched-invalid-country", "fetched-invalid-prefix"}),
            (1, {"feed-http-status", "fetched-invalid-prefix"}),
        ):
            with self.subTest(middle=middle):
                selection = pack("!III", 0, (1 << 22) | (middle << 13) | 2, (2 << 22) | 4)
                changed = doc | {
                    "outcome": "failure",
                    "findings": findings,
                    "receipts": receipts | {"selections": b64encode(selection).decode("ascii")},
                }
                report = decode_report(wire.encode(changed), "audit", wire.REVISION)
                self.assertEqual(
                    assess_report(report, scope).scope_problem, "authority-scope-mismatch"
                )
                self.assertEqual({f.code for f in assess_report(report, scope).findings}, supported)

    def test_diagnosed_input_failure_round_trips_and_blocks_work(self) -> None:
        report = Report("publication", wire.REVISION)
        _stage(report, "input", "candidate", Disposition.FAILURE)
        report.add("input", "failure", "candidate-not-accepted-revision")
        for stage in ("currency", "authority", "publication"):
            report.skip(stage, StageReason.INVALID_INPUT)
        raw, outcome = final_pair(report.snapshot())
        self.assertEqual(outcome, "failure")
        self.assertIsNotNone(decode_report(raw, "publication", wire.REVISION).receipts)

    def test_warning_receipt_cannot_be_promoted_by_removing_its_finding(self) -> None:
        report = _report("publication", "input", Disposition.WARNING)
        report.add("input", "warning", "legacy-blank-country")
        snapshot = report.snapshot()
        raw, outcome = final_pair(snapshot)
        self.assertEqual(outcome, "warning")
        self.assertIsNotNone(decode_report(raw, "publication", wire.REVISION).receipts)
        raw, outcome = final_pair(replace(snapshot, findings=()))
        self.assertEqual(outcome, "incomplete")
        self.assertIsNone(decode_report(raw, "publication", wire.REVISION).receipts)

    def test_unrepresented_conclusive_dispositions_cannot_project_as_success(self) -> None:
        cases: tuple[tuple[ReportMode, ReportStage], ...] = (
            ("publication", "input"),
            ("audit", "input"),
            ("publication", "currency"),
            ("audit", "bgp"),
        )
        for mode, stage in cases:
            with self.subTest(mode=mode, stage=stage):
                raw, outcome = final_pair(_report(mode).snapshot())
                self.assertEqual(outcome, "pass")
                self.assertIsNotNone(decode_report(raw, mode, wire.REVISION).receipts)
                raw, outcome = final_pair(_report(mode, stage, Disposition.FAILURE).snapshot())
                self.assertEqual(outcome, "incomplete")
                self.assertIsNone(decode_report(raw, mode, wire.REVISION).receipts)

    def test_unrelated_or_local_compaction_cannot_replace_failure_representative(self) -> None:
        for losing, authority, group in (("authority", 3, 2), ("publication", 2, 3)):
            for stage in ("input", losing):
                for code in ("finding-limit", "report-size-limit"):
                    with self.subTest(losing=losing, stage=stage, code=code):
                        doc = wire.document(
                            "publication", observations={}, authority=1, selected=1, managed=1
                        )
                        doc.update(
                            outcome="incomplete",
                            findings=[_row(stage, "incomplete", code)],
                            receipts=_wire_receipts(authority, group, audit=False),
                        )
                        # Same wire shape and compaction marker with all work complete is legal.
                        control = doc | {"receipts": _wire_receipts(2, 2, audit=False)}
                        decoded = decode_report(wire.encode(control), "publication", wire.REVISION)
                        self.assertIsNone(
                            assess_report(decoded, _candidate("8.8.8.8/32")).scope_problem
                        )
                        with self.assertRaises(ValueError):
                            decode_report(wire.encode(doc), "publication", wire.REVISION)

    def test_missing_reference_requires_capacity_without_disqualifying_proven_feed_failure(
        self,
    ) -> None:
        for label, fits in (("8.8.8.8/32", False), ("8.8.8.8/31", True)):
            with self.subTest(label=label):
                doc = wire.document(
                    "audit",
                    observations=wire.OBSERVED | {"prefixes": 1},
                    prefixes=1,
                    authority=1,
                    selected=1,
                    managed=1,
                )
                doc.update(
                    outcome="failure",
                    receipts=_wire_receipts(3, 3, audit=True),
                    findings=[
                        _row("authority", "failure", "leased-reference-missing", label),
                        _row("feeds", "failure", "feed-http-status", label),
                    ],
                )
                report = decode_report(wire.encode(doc), "audit", wire.REVISION)
                scope = _candidate(label)
                self.assertEqual(
                    assess_report(report, scope).scope_problem,
                    None if fits else "authority-scope-mismatch",
                )
                self.assertEqual(
                    {finding.code for finding in assess_report(report, scope).findings},
                    {"leased-reference-missing", "feed-http-status"}
                    if fits
                    else {"feed-http-status"},
                )

    def test_rpki_distinct_failure_labels_cannot_exceed_evaluated_routes(self) -> None:
        raw, _ = final_pair(_report("audit").snapshot())
        doc: wire.Object = json.loads(raw)
        first = _row("rpki", "failure", "rpki-invalid-asn", str(_ROUTE))
        second = _row("rpki", "failure", "rpki-invalid-length", str(_ROUTE))
        original = doc | {"outcome": "failure", "findings": [first, second]}
        decoded = decode_report(wire.encode(original), "audit", wire.REVISION)
        self.assertEqual(decoded.outcome, "failure")
        changed = original | {"findings": [first, second | {"prefix": str(_SIBLING)}]}
        with self.assertRaises(ValueError):
            decode_report(wire.encode(changed), "audit", wire.REVISION)
        substitution = original | {"findings": [first | {"prefix": str(_SIBLING)}]}
        with self.assertRaises(ValueError):
            decode_report(wire.encode(substitution), "audit", wire.REVISION)
        opaque = original | {"findings": [_row("rpki", "failure", "rpki-not-found")]}
        self.assertEqual(
            decode_report(wire.encode(opaque), "audit", wire.REVISION).outcome, "failure"
        )
        partial = wire.document(
            "audit",
            observations=wire.OBSERVED | {"prefixes": 2},
            prefixes=2,
            authority=1,
            selected=1,
            managed=1,
        )
        digest = sha256(f"{_ROUTE}\n{_SIBLING}\n".encode("ascii")).hexdigest()
        partial.update(
            outcome="failure",
            findings=[first],
            receipts=_wire_receipts(2, 2, audit=True)
            | {"observed_sha256": digest, "rpki_sha256": digest},
        )
        self.assertEqual(
            decode_report(wire.encode(partial), "audit", wire.REVISION).outcome, "failure"
        )
