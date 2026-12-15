"""Hand-built v4 envelopes, with no producer or codec used for the oracle."""

import json
import unittest
from base64 import b64decode, b64encode
from dataclasses import replace
from hashlib import sha256
from pathlib import Path
from struct import pack
from tempfile import TemporaryDirectory
from unittest.mock import Mock, patch

from ip_geofeed.authority.discovery import discover
from ip_geofeed.domain.common import object_fields
from ip_geofeed.domain.execution import Disposition
from ip_geofeed.domain.networks import Span, network
from ip_geofeed.domain.obligations import CellWitness, PrefixWitness, cover, partition_scope
from ip_geofeed.domain.observations import ObservationEvidence
from ip_geofeed.domain.policy import Policy
from ip_geofeed.domain.reports import Report
from ip_geofeed.evidence import execution_checks, receipts
from ip_geofeed.evidence.decoding import decode_report
from ip_geofeed.evidence.receipts import GroupSelection, decode_receipts, encode_receipts
from ip_geofeed.evidence.validation import assess_report
from ip_geofeed.geofeed.parser import parse_feed
from ip_geofeed.geofeed.scope import revision_obligations
from ip_geofeed.github import issues
from ip_geofeed.github.reporting import render_issue_lines
from ip_geofeed.networking.transport import Response
from ip_geofeed.operations.audit import audit_feeds
from tests.support import wire
from tests.support.audit import fake_evidence, reg
from tests.support.fixtures import Timer, complete_work, final_pair
from tools import live_checks

_POLICY = b'{"version":1,"delegations":[],"https_ports":[]}'
_MAX_FEED = b"".join(f"11.{i // 256}.{i % 256}.0/24,,,,\r\n".encode("ascii") for i in range(1024))
_RUN = {"id": 10**20 - 1, "attempt": 10**20 - 1}


def b64(value: bytes) -> str:
    return b64encode(value).decode("ascii")


def maximum() -> wire.Object:
    observed = sha256(b"11.0.0.0/24\n").hexdigest()
    selections = b"".join(pack("!I", (i // 4) << 22 | i << 1) for i in range(4096))
    doc = wire.document(
        "audit",
        observations=wire.OBSERVED | {"prefixes": 1},
        prefixes=1,
        authority=1024,
        selected=4096,
        managed=4096,
    )
    doc.update(
        version=4,
        outcome="warning",
        findings=[{"stage": "input", "severity": "warning", "code": f"w{i}"} for i in range(100)],
        receipts={
            "encoding": "packed-v1",
            "generation": 1,
            "authority": b64(b"\x02" * 1024),
            "selections": b64(selections),
            "groups": b64(b"\x22" * 2048),
            "absent_sha256": sha256(b"").hexdigest(),
            "observed_sha256": observed,
            "rpki_sha256": observed,
        },
    )
    return doc


def private_audit(
    size: int,
    *,
    substitute: bool = False,
    lost_rpki_failure: bool = False,
    failure: bool = False,
) -> Report:
    """Supply actual typed producer evidence, not a count-only mock."""
    report = Report("audit", wire.REVISION)
    complete_work(report, "input")
    own = frozenset(network(f"11.{i // 256}.{i % 256}.0/24") for i in range(size))
    scope = partition_scope(own, frozenset())
    observed = network("11.0.0.0/24")
    complete_work(report, "bgp")
    report.record_observation(
        ObservationEvidence.from_document(wire.OBSERVED | {"prefixes": 1}), (observed,)
    )
    report.start("rpki", (observed,))
    report.attempt("rpki", observed)
    report.evaluate(
        "rpki", observed, Disposition.FAILURE if lost_rpki_failure else Disposition.COMPLETE
    )
    report.finish("rpki")
    if not report.plan_authority(own, scope.required_prefixes, scope=scope):
        raise ValueError("fixture authority plan")
    urls: list[str] = []
    for part in scope.partitions:
        report.attempt("authority", part.prefix)
        span = Span.of(part.prefix)
        local = [f"https://test.example/{len(urls) + i}" for i in range(4)]
        cells = tuple(
            CellWitness(Span(4, span.first + 64 * i, span.first + 64 * i + 63), False, url, span)
            for i, url in enumerate(local)
        )
        report.record_prefix(cover(part, cells), Disposition.COMPLETE)
        urls.extend(local)
    report.finish("authority")
    report.record_discovery(len(urls), len(urls))
    if substitute:
        urls[-1] = "https://test.example/substitute"
    report.start("feeds", urls)
    for i, url in enumerate(urls):
        report.attempt("feeds", url)
        report.evaluate(
            "feeds", url, Disposition.FAILURE if failure and i == 0 else Disposition.COMPLETE
        )
    if failure:
        report.add(
            "feeds", "failure", "feed-http-status", scope.required_prefixes[0], work_id=urls[0]
        )
    report.finish("feeds")
    return report


class EvidenceV4Tests(unittest.TestCase):
    def test_maximum_complete_receipts_and_one_hundred_findings_fit_with_run_binding(self) -> None:
        document = maximum()
        raw = wire.encode(document)
        bound = wire.forwarded(document, _RUN)
        self.assertTrue(raw.isascii())
        self.assertLessEqual(len(bound), 32768)
        self.assertEqual(len(bound) - len(raw), 65)
        with patch(
            "ip_geofeed.geofeed.scope.read_revision_inputs", return_value=(_MAX_FEED, _POLICY)
        ):
            inputs = revision_obligations(wire.REVISION)
        self.assertIsNotNone(inputs)
        self.assertEqual(
            live_checks._validated_report(
                wire.child_output(raw),
                "audit",
                wire.REVISION,
                0,
                obligations=inputs,
                audit_window=wire.ATTEMPT,
            ).line,
            raw,
        )

    def test_assessed_report_does_not_alias_a_stage_mapping(self) -> None:
        document = wire.document("publication", observations={})
        report = decode_report(wire.encode(document), "publication", wire.REVISION)
        stages = dict(report.stages)
        assessment = assess_report(replace(report, stages=stages), wire.OBLIGATIONS)
        stages.clear()
        self.assertEqual(assessment.report.stages, report.stages)
        self.assertEqual(assessment.report.outcome, "pass")

    def test_v3_unversioned_and_v4_without_receipts_do_not_decode(self) -> None:
        document = wire.document("audit", observations=wire.OBSERVED)
        control = wire.encode(document)
        self.assertEqual(decode_report(control, "audit", wire.REVISION).outcome, "pass")
        v3 = document | {"version": 3}
        mixed = json.loads(control) | {"version": 3}
        missing = json.loads(control)
        missing.pop("version")
        for doc in (v3, mixed, missing, document):
            with self.subTest(version=doc.get("version")), self.assertRaises(ValueError):
                decode_report(json.dumps(doc, separators=(",", ":")), "audit", wire.REVISION)

    def test_noncanonical_bytes_reserved_values_and_encode_range_bleed_are_rejected(self) -> None:
        document = maximum()
        self.assertEqual(
            decode_report(wire.encode(document), "audit", wire.REVISION).outcome, "warning"
        )
        proof = document["receipts"]
        if not isinstance(proof, dict):
            self.fail("missing raw receipt fixture")
        actual = decode_receipts(proof, 4096)
        self.assertEqual(encode_receipts(actual), proof)
        authority = b64decode(proof["authority"])
        groups = b64decode(proof["groups"])
        selections = b64decode(proof["selections"])
        for field, invalid in (
            ("authority", b64(b"\x05" + authority[1:])),
            ("groups", b64(b"\x62" + groups[1:])),
            ("authority", proof["authority"] + "="),
            ("selections", b64(selections[:-1])),
            ("selections", b64(selections[:4] + selections[:-4])),
        ):
            with self.subTest(field=field, invalid=invalid[:20]), self.assertRaises(ValueError):
                decode_report(
                    wire.encode(document | {"receipts": proof | {field: invalid}}),
                    "audit",
                    wire.REVISION,
                )
        with self.assertRaises(ValueError):
            decode_receipts(proof, True)
        with self.assertRaises(ValueError):
            encode_receipts(replace(actual, selections=(GroupSelection(0, 512, 0, False),)))

    def test_packed_guard_mutations_have_no_independent_rejection(self) -> None:
        document = maximum()
        proof = object_fields(document["receipts"])
        rows = document["findings"]
        if not isinstance(rows, list):
            self.fail("missing fixture findings")
        # The same two groups have equal incidence. Both orders have a
        # matching warning finding; only the disposition tie-break differs.
        warned = document | {
            "findings": [
                {"stage": "feeds", "severity": "warning", "code": "feed-warning"},
                *rows[1:],
            ]
        }
        groups = b64decode(str(proof["groups"]))
        waiting = wire.encode(
            warned | {"receipts": proof | {"groups": b64(groups[:1] + b"\x24" + groups[2:])}}
        )
        reversed_groups = wire.encode(
            warned | {"receipts": proof | {"groups": b64(groups[:1] + b"\x42" + groups[2:])}}
        )
        self.assertEqual(decode_report(waiting, "audit", wire.REVISION).outcome, "warning")
        with self.assertRaises(ValueError):
            decode_report(reversed_groups, "audit", wire.REVISION)
        with patch.object(receipts, "_ordered_incidence", return_value=True):
            self.assertEqual(
                decode_report(reversed_groups, "audit", wire.REVISION).outcome, "warning"
            )

        records = b64decode(str(proof["selections"]))
        last = int.from_bytes(records[-4:]) | (511 << 13)
        overflow = wire.encode(
            document | {"receipts": proof | {"selections": b64(records[:-4] + pack("!I", last))}}
        )
        self.assertEqual(
            decode_report(wire.encode(document), "audit", wire.REVISION).outcome, "warning"
        )
        with self.assertRaises(ValueError):
            decode_report(overflow, "audit", wire.REVISION)
        with patch.object(receipts, "MAX_PARTITIONS", 512):
            self.assertEqual(decode_report(overflow, "audit", wire.REVISION).outcome, "warning")

    def test_equal_sized_route_substitution_cannot_match_both_commitments(self) -> None:
        data = json.loads(wire.encode(maximum()))
        self.assertEqual(
            decode_report(wire.encode(data), "audit", wire.REVISION).outcome, "warning"
        )
        substitute = sha256(b"11.0.1.0/24\n").hexdigest()
        for field in ("observed_sha256", "rpki_sha256"):
            changed = data | {"receipts": data["receipts"] | {field: substitute}}
            raw = wire.encode(changed)
            with self.subTest(field=field):
                with self.assertRaisesRegex(ValueError, "missing or invalid report"):
                    decode_report(raw, "audit", wire.REVISION)
                with patch.object(execution_checks, "_check_route_commitments", return_value=None):
                    self.assertEqual(decode_report(raw, "audit", wire.REVISION).outcome, "warning")

    def test_finding_attribution_uses_actual_group_and_remaining_address_cells(self) -> None:
        first, second = "11.0.0.0/31", "11.0.0.2/32"
        feed = f"{first},,,,\r\n{second},,,,\r\n".encode("ascii")
        with patch("ip_geofeed.geofeed.scope.read_revision_inputs", return_value=(feed, _POLICY)):
            inputs = revision_obligations(wire.REVISION)
        doc = wire.document("publication", observations={}, authority=2, selected=2, managed=2)
        raw = json.loads(wire.encode(doc))
        receipt = raw["receipts"]
        receipt["groups"] = b64(b"\x32")
        raw["outcome"] = "failure"
        failed = {"stage": "publication", "code": "publication-http-status", "severity": "failure"}
        reliable = {"stage": "input", "code": "input-warning", "severity": "warning"}
        for label in (first, second):
            with self.subTest(label=label):
                raw["findings"] = [failed | {"prefix": label}, reliable]
                report = decode_report(json.dumps(raw), "publication", wire.REVISION)
                assessment = assess_report(report, inputs)
                self.assertEqual(
                    assessment.scope_problem, None if label == first else "authority-scope-mismatch"
                )
                lines = "\n".join(render_issue_lines(assessment, "publication"))
                self.assertIn("input-warning", lines)
                self.assertEqual("publication-http-status" in lines, label == first)
        raw["outcome"] = "warning"
        raw["findings"] = [
            {
                "stage": "authority",
                "code": "owned-reference-undiscoverable",
                "severity": "warning",
                "prefix": first,
            },
        ]
        receipt["authority"] = b64(b"\x04\x02")
        receipt["groups"] = b64(b"\x22")
        for arrangement, expected in (
            ((0, 1 << 22 | 2), None),
            ((0, 2, 1 << 22 | 2), "authority-scope-mismatch"),
        ):
            receipt["selections"] = b64(b"".join(pack("!I", cell) for cell in arrangement))
            self.assertEqual(
                assess_report(
                    decode_report(json.dumps(raw), "publication", wire.REVISION), inputs
                ).scope_problem,
                expected,
            )

    def test_producer_compacts_long_findings_without_losing_decisive_failure(self) -> None:
        report = private_audit(1024, failure=True)
        for i in range(99):
            report.add("input", "warning", "optional-" + str(i).zfill(2) + "-" + "x" * 49)
        text, outcome = final_pair(report.snapshot())
        self.assertEqual(outcome, "incomplete")
        self.assertLessEqual(len(text), 32768 - 65)
        decoded = decode_report(text, "audit", wire.REVISION)
        self.assertIn("report-size-limit", {f.code for f in decoded.findings})
        self.assertIn("feed-http-status", {f.code for f in decoded.findings})
        if decoded.receipts is None:
            self.fail("complete evidence was dropped to make room for diagnostics")
        else:
            self.assertEqual(
                (len(decoded.receipts.authority), len(decoded.receipts.groups)), (1024, 4096)
            )

    def test_projection_failures_are_decodable_and_keep_failure_at_the_cap(self) -> None:
        for report in (
            private_audit(1, substitute=True),
            private_audit(1, lost_rpki_failure=True),
            private_audit(1024, substitute=True, failure=True),
        ):
            for i in range(99):
                report.add("input", "warning", f"w{i}")
            text, outcome = final_pair(report.snapshot())
            self.assertEqual(outcome, "incomplete")
            decoded = decode_report(text, "audit", wire.REVISION)
            self.assertIsNone(decoded.receipts)
            self.assertIn("receipt-evidence-unavailable", {f.code for f in decoded.findings})
            if report.has_failure("feeds"):
                self.assertIn("feed-http-status", {f.code for f in decoded.findings})

    def test_fabricated_prefix_witness_cannot_be_projected(self) -> None:
        snapshot = private_audit(1).snapshot()
        (prefix,) = snapshot.source.prefixes
        source = replace(snapshot.source, prefixes=(replace(prefix, cells=()),))
        text, outcome = final_pair(replace(snapshot, source=source))
        self.assertEqual(outcome, "incomplete")
        self.assertIsNone(decode_report(text, "audit", wire.REVISION).receipts)

    def test_commit_rejection_omits_only_its_selections_and_keeps_a_proven_rpki_failure(
        self,
    ) -> None:
        report = Report("audit", wire.REVISION)
        first = network("11.0.0.0/24")
        complete_work(report, "input")
        complete_work(report, "bgp")
        report.record_observation(
            ObservationEvidence.from_document(wire.OBSERVED | {"prefixes": 1}), (first,)
        )
        report.start("rpki", (first,))
        report.attempt("rpki", first)
        report.evaluate("rpki", first, Disposition.FAILURE)
        report.add("rpki", "failure", "rpki-invalid-asn", first)
        report.finish("rpki")
        feed = parse_feed(b"11.0.0.0/24,,,,\r\n11.0.1.0/24,,,,\r\n", own=True)
        evidence = fake_evidence()
        deadline = Timer().deadline
        accepted = report.record_prefix

        def commit(witness: PrefixWitness, state: Disposition) -> None:
            if witness.prefix == first:
                raise ValueError("synthetic witness commit rejection")
            accepted(witness, state)

        records = {
            prefix: reg(str(prefix), (f"https://example.test/{index}",))
            for index, prefix in enumerate(feed.rows)
        }
        evidence.ranges.side_effect = lambda prefix, _: ([records[prefix]], records[prefix])
        evidence.transport.get.return_value = Response(
            200, b"11.0.1.0/24,,,,\r\n", {}, "https://example.test/1"
        )
        with patch.object(report, "record_prefix", side_effect=commit):
            selected = discover(
                feed,
                Policy((), frozenset()),
                evidence,
                deadline,
                report,
                lambda: (first,),
                required=frozenset(feed.rows),
            )
        self.assertEqual({item.prefix for item in selected.selected}, {network("11.0.1.0/24")})
        audit_feeds(selected, evidence.transport, deadline, report)
        text, outcome = final_pair(report.snapshot())
        self.assertEqual(outcome, "incomplete")
        decoded = decode_report(text, "audit", wire.REVISION)
        self.assertEqual(
            {finding.code for finding in decoded.findings if finding.severity != "info"},
            {"rpki-invalid-asn", "registry-cell-coverage-mismatch"},
        )
        self.assertIsNotNone(decoded.receipts)
        evidence.transport.get.assert_called_once()

    def test_authenticated_supersession_survives_bad_child_output_and_broken_send(self) -> None:
        reader = Mock()
        reader.current.return_value = False
        channel = Mock()
        channel.recv.return_value = b"D"
        channel.sendall.side_effect = BrokenPipeError
        for raw, returned in ((b"broken", 2), (b"", 3), (b"", 0)):

            def capture(
                *args: object, observed: bytes = raw, status: int = returned
            ) -> tuple[bytes, int, object]:
                active = args[-1]
                if not isinstance(active, live_checks._ReferenceSession):
                    self.fail("missing trusted reference session")
                self.assertFalse(active.serve(channel))
                return observed, status, wire.ATTEMPT

            with self.subTest(status=returned), TemporaryDirectory() as directory:
                output = Path(directory) / "output"
                with (
                    patch.object(live_checks, "_capture", side_effect=capture),
                    patch.object(live_checks, "revision_obligations", return_value=None),
                    patch.object(live_checks, "print", create=True),
                ):
                    status = live_checks._check(
                        "publication",
                        wire.REVISION,
                        output,
                        live_checks._Cancellation(),
                        reader,
                        run=wire.BINDING,
                    )
                self.assertEqual(status, 3)
                _, _, handed = output.read_text(encoding="ascii").partition("=")
                self.assertEqual(
                    decode_report(
                        handed.rstrip(), "publication", wire.REVISION, run=wire.BINDING
                    ).outcome,
                    "superseded",
                )
                client = Mock(spec=issues.Issues)
                current = Mock()
                self.assertEqual(
                    issues.update(
                        client, current, "", handed.rstrip(), wire.REVISION, run=wire.BINDING
                    ),
                    "superseded",
                )
                client.find.assert_not_called()
                client.write.assert_not_called()
                current.assert_not_called()

    def test_poll_after_unstarted_replacement_cannot_extend_previous_sweep(self) -> None:
        for suffix, managed, generation, failure, accepted, rejected in (
            (b"SPF", 3, 1, False, False, True),
            (b"S?PF", 3, 1, False, False, True),
            (b"SF", 2, 1, True, True, False),
            (b"SF", 2, 1, False, False, False),
            (b"SBPPF", 3, 1, False, True, False),
            (b"SDSBPPF", 3, 2, False, True, False),
        ):
            with self.subTest(suffix=suffix, failure=failure):
                reader = Mock()
                reader.current.return_value = True
                session = live_checks._ReferenceSession(reader)
                channel = Mock()
                for byte in b"DSBP" + suffix:
                    channel.recv.return_value = bytes((byte,))
                    before = reader.current.call_count
                    if not session.serve(channel):
                        self.assertEqual(reader.current.call_count, before)
                        break
                    if byte == ord("B"):
                        self.assertEqual(reader.current.call_count, before)
                document = wire.document(
                    "publication", observations={}, authority=1, selected=managed, managed=managed
                )
                if failure:
                    document.update(
                        outcome="failure",
                        findings=[
                            {
                                "stage": "publication",
                                "severity": "failure",
                                "code": "publication-byte-mismatch",
                            }
                        ],
                    )
                data = json.loads(wire.encode(document))
                data["receipts"]["generation"] = generation
                decoded = decode_report(wire.encode(data), "publication", wire.REVISION)
                if accepted:
                    session.verify(int(failure), decoded)
                else:
                    self.assertEqual(session.rejected, rejected)
                    with self.assertRaises(ValueError):
                        session.verify(int(failure), decoded)
