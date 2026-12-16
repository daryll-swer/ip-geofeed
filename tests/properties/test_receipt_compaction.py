"""Full producer receipts under publication, audit and diagnostic limits."""

import json
import socket
import unittest
from dataclasses import replace
from functools import partial
from unittest.mock import Mock, patch

from ip_geofeed.authority.discovery import Discovery, discover
from ip_geofeed.domain.execution import Disposition, StageReason
from ip_geofeed.domain.networks import Span, network
from ip_geofeed.domain.obligations import CellWitness, cover, partition_scope
from ip_geofeed.domain.policy import Policy
from ip_geofeed.domain.reports import REPORT_EXIT, Report, ReportMode
from ip_geofeed.evidence.decoding import decode_report
from ip_geofeed.evidence.validation import assess_report
from ip_geofeed.geofeed.parser import parse_feed
from ip_geofeed.geofeed.scope import revision_obligations
from ip_geofeed.github import issues
from ip_geofeed.github.currency import MainRefReader
from ip_geofeed.github.ref_channel import (
    BEFORE_SWEEP,
    CHECK,
    CURRENT,
    DISCOVER,
    FINAL,
    POLL,
    START_SWEEP,
    MainRefChecks,
)
from ip_geofeed.networking.deadlines import Deadline, FetchError
from ip_geofeed.networking.transport import Response
from ip_geofeed.publication.verification import verify_publication
from tests.reference.obligations import accepted_inputs
from tests.support import wire
from tests.support.audit import fake_evidence, reg
from tests.support.fixtures import Timer, complete_work, final_pair
from tools import live_checks


def capped_discovery(report: Report, count: int) -> tuple[bytes, bytes, list[str]]:
    candidates = tuple(f"11.{i // 256}.{i % 256}.0/24" for i in range(count))
    delegated = network("8.8.0.0/20")
    candidate_bytes = b"".join(f"{prefix},,,,\r\n".encode("ascii") for prefix in candidates)
    policy_bytes = b'{"version":1,"delegations":["8.8.0.0/20"],"https_ports":[]}'
    rows = frozenset(map(network, candidates))
    scope = partition_scope(rows, frozenset({delegated}))
    if not report.plan_authority(rows | {delegated}, scope.required_prefixes, scope=scope):
        raise AssertionError("fixture scope mismatch")
    urls = [f"https://delegated.example/{i}" for i in range(4096)]
    for part in scope.partitions:
        span = Span.of(part.prefix)
        report.attempt("authority", part.prefix)
        if part.prefix == delegated:
            cells = tuple(
                CellWitness(Span(4, span.first + i, span.first + i), True, url, span)
                for i, url in enumerate(urls)
            )
            report.record_prefix(cover(part, cells), Disposition.COMPLETE)
        else:
            report.record_prefix(
                cover(part, (CellWitness(span, False, None),)), Disposition.WARNING
            )
            report.add("authority", "warning", "owned-reference-undiscoverable", part.prefix)
    report.finish("authority")
    report.record_discovery(4096, 0)
    return candidate_bytes, policy_bytes, urls


class ReceiptCompactionTests(unittest.TestCase):
    def test_refreshed_two_url_sweeps_pass_parent_ipc_without_reusing_interrupted_bodies(
        self,
    ) -> None:
        candidate = b"8.8.8.0/24,US,,,\r\n9.9.9.0/24,US,,,\r\n"
        policy_bytes = b'{"version":1,"delegations":[],"https_ports":[]}'
        feed = parse_feed(candidate, own=True)
        policy = Policy((), frozenset())
        first = "https://a.example/feed"
        second = "https://b.example/feed"
        records = {
            network("8.8.8.0/24"): reg("8.8.8.0/24", (first,)),
            network("9.9.9.0/24"): reg("9.9.9.0/24", (second,)),
        }
        evidence = fake_evidence()
        evidence.ranges.side_effect = lambda prefix, _: ([records[prefix]], records[prefix])

        def registry(budget: Deadline, report: Report) -> Discovery:
            return discover(
                feed,
                policy,
                evidence,
                budget,
                report,
                lambda: None,
                required=frozenset(records),
            )

        with patch(
            "ip_geofeed.geofeed.scope.read_revision_inputs", return_value=(candidate, policy_bytes)
        ):
            obligations = revision_obligations(wire.REVISION)
        self.assertIsNotNone(obligations)
        for interrupted in (False, True):
            with self.subTest(interrupted=interrupted):
                body = Response(200, candidate, {}, second)
                transport = Mock()
                transport.get.side_effect = (
                    Response(200, candidate.replace(b"US", b"AU"), {}, first),
                    body,
                    Response(200, candidate, {}, first),
                    FetchError("http-timeout") if interrupted else body,
                )
                report = Report("publication", wire.REVISION)
                complete_work(report, "input")
                reader = Mock(spec=MainRefReader)
                reader.current.return_value = True
                session = live_checks._ReferenceSession(reader)
                requests: list[tuple[bytes, float]] = []
                parent, child = socket.socketpair()
                with parent, child:
                    parent.settimeout(1)
                    child.settimeout(1)

                    def check(
                        request: bytes,
                        budget: Deadline,
                        requests: list[tuple[bytes, float]] = requests,
                        parent: socket.socket = parent,
                        child: socket.socket = child,
                        session: live_checks._ReferenceSession = session,
                    ) -> bool:
                        requests.append((request, budget.end))
                        child.sendall(request)
                        self.assertTrue(session.serve(parent))
                        return child.recv(1) == CURRENT

                    checkpoints = MainRefChecks(
                        partial(check, CHECK),
                        partial(check, FINAL),
                        partial(check, DISCOVER),
                        partial(check, BEFORE_SWEEP),
                        partial(check, START_SWEEP),
                        partial(check, POLL),
                    )
                    verify_publication(
                        candidate,
                        registry,
                        checkpoints.current,
                        transport,
                        Timer(120).deadline,
                        report,
                        final_currency=checkpoints.final,
                        checkpoints=checkpoints,
                    )
                self.assertEqual(
                    requests,
                    [
                        (DISCOVER, 120),
                        (BEFORE_SWEEP, 120),
                        (START_SWEEP, 90),
                        (POLL, 120),
                        (DISCOVER, 120),
                        (BEFORE_SWEEP, 120),
                        (START_SWEEP, 110),
                        (POLL, 120),
                        (FINAL, 120),
                    ],
                )
                text, outcome = final_pair(report.snapshot())
                status = REPORT_EXIT[outcome]
                self.assertEqual(status, 2 if interrupted else 0)
                forwarded = live_checks._validated_report(
                    wire.child_output(text),
                    "publication",
                    wire.REVISION,
                    status,
                    obligations=obligations,
                    session=session,
                    run=wire.BINDING,
                ).line
                decoded = decode_report(forwarded, "publication", wire.REVISION, run=wire.BINDING)
                self.assertIsNone(assess_report(decoded, obligations).scope_problem)
                receipts = decoded.receipts
                if receipts is None:
                    self.fail("expected projected work for the actual refreshed generation")
                self.assertEqual(receipts.generation, 2)
                self.assertEqual(
                    receipts.groups,
                    (
                        Disposition.COMPLETE,
                        Disposition.INCOMPLETE if interrupted else Disposition.COMPLETE,
                    ),
                )
                codes = {"geofeed-signature-not-verified"}
                if interrupted:
                    codes.add("http-timeout")
                self.assertEqual({finding.code for finding in decoded.findings}, codes)

    def test_compaction_keeps_empty_managed_and_unavailable_bgp_skip_prerequisites(self) -> None:
        cases: tuple[tuple[ReportMode, int], ...] = (
            ("publication", 98),
            ("publication", 1023),
            ("audit", 90),
        )
        for mode, size in cases:
            with self.subTest(mode=mode, size=size):
                report = Report(mode, wire.REVISION)
                complete_work(report, "input")
                if mode == "publication":
                    complete_work(report, "currency")
                feed, policy, urls = capped_discovery(report, size)
                if mode == "publication":
                    report.skip("publication", StageReason.NO_MANAGED_URLS)
                    report.add("publication", "warning", "no-managed-publications")
                    prerequisites = {"no-managed-publications"}
                else:
                    report.start("bgp", ("snapshot",))
                    report.attempt("bgp", "snapshot")
                    report.add("bgp", "incomplete", "http-timeout")
                    report.skip("rpki", StageReason.BGP_UNAVAILABLE)
                    report.start("feeds", urls)
                    for i, url in enumerate(urls):
                        report.attempt("feeds", url)
                        if i == 0:
                            report.add("feeds", "incomplete", "network-io-unavailable", work_id=url)
                        else:
                            report.evaluate("feeds", url)
                    report.finish("feeds")
                    prerequisites = {"http-timeout", "network-io-unavailable"}
                text, outcome = final_pair(report.snapshot())
                self.assertLessEqual(len(text), 32768 - 65)
                self.assertEqual(REPORT_EXIT[outcome], 2)
                decoded = decode_report(text, mode, wire.REVISION)
                self.assertLessEqual(prerequisites, {finding.code for finding in decoded.findings})
                with patch(
                    "ip_geofeed.geofeed.scope.read_revision_inputs", return_value=(feed, policy)
                ):
                    self.assertIsNone(
                        assess_report(decoded, revision_obligations(wire.REVISION)).scope_problem
                    )

    def test_real_mixed_publication_recovers_and_missing_receipt_keeps_byte_mismatch(self) -> None:
        candidate = b"8.8.8.0/24,US,,Original,\r\n"
        delegation = b'{"version":1,"delegations":["8.8.8.0/25"],"https_ports":[]}'
        feed = parse_feed(candidate, own=True)
        child = network("8.8.8.0/25")
        parent = network("8.8.8.0/24")
        policy = Policy((child,), frozenset())
        owned_ref = reg(str(parent), ("https://managed.example/feed",))
        independent_ref = reg(str(child), ("https://delegated.example/feed",))
        evidence = fake_evidence()
        records = {
            parent: ([owned_ref, independent_ref], owned_ref),
            child: ([independent_ref], independent_ref),
        }
        evidence.ranges.side_effect = lambda prefix, _: records[prefix]
        evidence.corroborate.return_value = independent_ref

        def registry(budget: Deadline, report: Report) -> Discovery:
            return discover(
                feed,
                policy,
                evidence,
                budget,
                report,
                lambda: None,
                required=frozenset({parent, child}),
            )

        for matches in (True, False):
            with self.subTest(matches=matches):
                transport = Mock()
                body = candidate if matches else candidate.replace(b"Original", b"Later")
                transport.get.return_value = Response(200, body, {}, "https://managed.example/feed")
                report = Report("publication", wire.REVISION)
                complete_work(report, "input")
                verify_publication(
                    candidate, registry, lambda _: True, transport, Timer(120).deadline, report
                )
                snapshot = report.snapshot()
                complete_text, complete_outcome = final_pair(snapshot)
                complete = decode_report(complete_text, "publication", wire.REVISION)
                receipts = complete.receipts
                if receipts is None:
                    self.fail("actual mixed discovery and publication must project receipts")
                self.assertEqual(receipts.generation, 1 if matches else 2)
                self.assertEqual(len(receipts.selections), 3)
                self.assertEqual(len(receipts.groups), 2)
                self.assertEqual(complete_outcome, "pass" if matches else "failure")
                if not matches:
                    snapshot = replace(snapshot, source=replace(snapshot.source, prefixes=()))
                text, outcome = final_pair(snapshot)
                decoded = decode_report(text, "publication", wire.REVISION)
                if matches:
                    self.assertEqual(outcome, "pass")
                    self.assertIsNotNone(decoded.receipts)
                    audit = wire.forwarded(
                        wire.document(
                            "audit", observations=wire.OBSERVED, authority=2, selected=2, managed=1
                        ),
                        scope=accepted_inputs(candidate, delegation),
                    )
                    client = Mock(spec=issues.Issues)
                    client.api = Mock(pauses=0)
                    client.find.return_value = issues.TrackingIssue(
                        42, "Finding", "Open", "open", None
                    )
                    with patch(
                        "ip_geofeed.geofeed.scope.read_revision_inputs",
                        return_value=(candidate, delegation),
                    ):
                        result = issues.update(
                            client,
                            lambda: wire.ATTEMPT,
                            audit,
                            wire.forwarded(json.loads(text)),
                            wire.REVISION,
                            run=wire.BINDING,
                        )
                    self.assertEqual(result, "closed")
                    client.write.assert_called_once_with(
                        client.find.return_value, {"state": "closed", "state_reason": "completed"}
                    )
                else:
                    self.assertEqual(REPORT_EXIT[outcome], 2)
                    self.assertIsNone(decoded.receipts)
                    self.assertIn(
                        "publication-byte-mismatch", {finding.code for finding in decoded.findings}
                    )
