"""Prove receipt consistency with private work and hand-built wire mutations."""

import json
import unittest
from base64 import b64encode
from collections.abc import Hashable
from dataclasses import replace
from hashlib import sha256
from struct import pack

from ip_geofeed.domain.execution import Disposition, StageReason
from ip_geofeed.domain.networks import Span, network
from ip_geofeed.domain.obligations import CellWitness, InputObligations, cover
from ip_geofeed.domain.reports import Report, ReportMode, ReportStage
from ip_geofeed.evidence.encoding import serialise_report
from ip_geofeed.evidence.validation import authority_scope_problem, decode_report, verified_findings
from tests.support import wire
from tests.support.fixtures import complete_work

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
    mode: ReportMode, stage: ReportStage = "input", disposition: Disposition = Disposition.COMPLETE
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
        report.observations = {k: v for k, v in observation.items() if isinstance(v, (int, str))}
        report.record_origins((_ROUTE,))
        _stage(report, "rpki", _ROUTE, Disposition.COMPLETE)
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
    complete_work(report, "feeds" if mode == "audit" else "publication", _URL)
    return report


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


def _row(stage: str, severity: str, code: str, prefix: str | None = None) -> wire.Object:
    row: wire.Object = {"stage": stage, "severity": severity, "code": code}
    if prefix is not None:
        row["prefix"] = prefix
    return row


class ReceiptConsistencyTests(unittest.TestCase):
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
                self.assertEqual(authority_scope_problem(report, scope), "authority-scope-mismatch")
                self.assertEqual({f.code for f in verified_findings(report, scope)}, supported)

    def test_diagnosed_input_failure_round_trips_and_blocks_work(self) -> None:
        report = Report("publication", wire.REVISION)
        _stage(report, "input", "candidate", Disposition.FAILURE)
        report.add("input", "failure", "candidate-not-accepted-revision")
        for stage in ("currency", "authority", "publication"):
            report.skip(stage, StageReason.INVALID_INPUT)
        raw, outcome = serialise_report(report.snapshot())
        self.assertEqual(outcome, "failure")
        self.assertIsNotNone(decode_report(raw, "publication", wire.REVISION).receipts)

    def test_warning_receipt_cannot_be_promoted_by_removing_its_finding(self) -> None:
        report = _report("publication", "input", Disposition.WARNING)
        report.add("input", "warning", "legacy-blank-country")
        snapshot = report.snapshot()
        raw, outcome = serialise_report(snapshot)
        self.assertEqual(outcome, "warning")
        self.assertIsNotNone(decode_report(raw, "publication", wire.REVISION).receipts)
        raw, outcome = serialise_report(replace(snapshot, findings=()))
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
                raw, outcome = serialise_report(_report(mode).snapshot())
                self.assertEqual(outcome, "pass")
                self.assertIsNotNone(decode_report(raw, mode, wire.REVISION).receipts)
                raw, outcome = serialise_report(
                    _report(mode, stage, Disposition.FAILURE).snapshot()
                )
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
                            authority_scope_problem(decoded, _candidate("8.8.8.8/32"))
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
                    authority_scope_problem(report, scope),
                    None if fits else "authority-scope-mismatch",
                )
                self.assertEqual(
                    {finding.code for finding in verified_findings(report, scope)},
                    {"leased-reference-missing", "feed-http-status"}
                    if fits
                    else {"feed-http-status"},
                )

    def test_rpki_distinct_failure_labels_cannot_exceed_evaluated_routes(self) -> None:
        raw, _ = serialise_report(_report("audit").snapshot())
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
