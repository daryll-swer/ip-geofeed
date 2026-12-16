"""Terminal evidence capacity checked at the workflow adapter and publisher."""

import unittest
from base64 import b64encode
from collections import Counter
from collections.abc import Iterator
from hashlib import sha256
from itertools import combinations, combinations_with_replacement, permutations, product, repeat
from struct import pack
from unittest.mock import Mock, patch

from ip_geofeed.domain.common import load_json, object_fields
from ip_geofeed.domain.execution import Disposition, Work
from ip_geofeed.domain.findings import Finding
from ip_geofeed.domain.networks import Span, network
from ip_geofeed.domain.obligations import InputObligations
from ip_geofeed.evidence import registration
from ip_geofeed.evidence.decoding import decode_report
from ip_geofeed.evidence.operation_findings import (
    AuthorityQueries,
    AuthorityQuery,
    AuthoritySlot,
    disputed_authority_operations,
)
from ip_geofeed.evidence.receipts import GroupSelection, Receipts
from ip_geofeed.evidence.terminal_findings import disputed_group_findings
from ip_geofeed.evidence.validation import assess_report
from ip_geofeed.github import issues
from tests.reference.terminal_findings import (
    FeedRole,
    Role,
    disputed,
    feed_disputed,
    joint_disputed,
    named_registration_disputed,
    registration_disputed,
)
from tests.support import wire
from tests.support.scope import _EMPTY_POLICY, _OPEN
from tools import live_checks


def _inputs(prefixes: tuple[str, ...]) -> InputObligations:
    return InputObligations.derive(
        frozenset(map(network, prefixes)),
        frozenset(),
        "".join(f"{p},,,,\r\n" for p in prefixes).encode("ascii"),
        _EMPTY_POLICY,
    )


def _finding(
    stage: str, code: str, prefix: str | None = None, *, severity: str = "failure"
) -> dict[str, str]:
    row = {"stage": stage, "code": code, "severity": severity}
    if prefix is not None:
        row["prefix"] = prefix
    return row


def _b64(data: bytes) -> str:
    return b64encode(data).decode("ascii")


def _frame(
    mode: wire.Mode,
    authority: tuple[int, ...],
    links: tuple[tuple[int, ...], ...],
    groups: tuple[int, ...],
    findings: tuple[dict[str, str], ...] = (),
) -> wire.Object:
    # Hand-pack known one-partition managed queries, without production projection.
    origins = sha256(b"11.0.0.0/24\n").hexdigest() if mode == "audit" else None
    document = wire.document(
        mode,
        observations=wire.OBSERVED | {"prefixes": 1} if mode == "audit" else {},
        prefixes=1,
        authority=len(authority),
        selected=len(groups),
        managed=len(groups),
    )
    words = sorted(i << 22 | g << 1 for g, prefixes in enumerate(links) for i in prefixes)
    document["receipts"] = {
        "encoding": "packed-v1",
        "generation": 1,
        "authority": _b64(bytes(authority)),
        "selections": _b64(b"".join(pack("!I", word) for word in words)),
        "groups": _b64(
            bytes(
                groups[i] << 4 | (groups[i + 1] if i + 1 < len(groups) else 0)
                for i in range(0, len(groups), 2)
            )
        ),
        "absent_sha256": sha256(b"").hexdigest(),
        "observed_sha256": origins,
        "rpki_sha256": origins,
    }
    severity = {row["severity"] for row in findings}
    document.update(
        outcome="incomplete"
        if "incomplete" in severity
        else "failure"
        if "failure" in severity
        else "warning"
        if "warning" in severity
        else "pass",
        findings=list(findings),
    )
    return document


def _input_stop(
    mode: wire.Mode, findings: tuple[dict[str, str], ...], *, failed: bool
) -> wire.Object:
    document = wire.document(mode, observations={})
    stages = object_fields(document["stages"])
    input_state = (
        wire.complete(1) if failed else wire.execution("incomplete", "work-incomplete", 1, 1, 0)
    )
    reason = "invalid-input" if failed else "unreadable-input"
    document.update(
        outcome="failure" if failed else "incomplete",
        discovery=None,
        findings=findings,
        stages={
            key: input_state if key == "input" else wire.execution("skipped", reason, None, 0, 0)
            for key in stages
        },
    )
    return document


def _parser_class_frame(
    mode: wire.Mode,
    links: tuple[tuple[int, ...], ...],
    states: tuple[int, ...],
    findings: tuple[dict[str, str], ...] = (),
) -> wire.Object:
    # Prefix 1 is delegated; links can attach it to a managed URL.
    doc = _frame(mode, (2, 2, 2), links, states, findings)
    managed = sum(any(i != 1 for i in members) for members in links)
    object_fields(doc["discovery"])["managed_urls"] = managed
    object_fields(doc["receipts"])["selections"] = _b64(
        b"".join(
            sorted(
                pack("!I", i << 22 | g << 1 | int(i == 1))
                for g, group in enumerate(links)
                for i in group
            )
        )
    )
    if mode == "publication":
        object_fields(doc["stages"])["publication"] = wire.complete(managed)
    return doc


def _lookup_frame(mode: wire.Mode, stage: str, rows: tuple[dict[str, str], ...]) -> wire.Object:
    if stage == "authority":
        attempted = int(any("prefix" in row for row in rows))
        doc = _frame(mode, (attempted,), (), (), rows)
        doc["discovery"] = None
        object_fields(doc["stages"])["feeds" if mode == "audit" else "publication"] = (
            wire.execution("incomplete", "work-unknown", None, 0, 0)
        )
    else:
        attempted = 1
        doc = _frame(mode, (2,), ((0,),), (0 if stage == "currency" else 2,), rows)
    stages = object_fields(doc["stages"])
    receipts = object_fields(doc["receipts"])
    stages[stage] = wire.execution("incomplete", "work-incomplete", 1, attempted, 0)
    if stage == "currency":
        stages["publication"] = wire.execution("incomplete", "work-incomplete", 1, 0, 0)
    if stage == "bgp":
        doc["observations"] = {}
        stages["rpki"] = wire.execution("skipped", "bgp-unavailable", None, 0, 0)
        receipts.update(observed_sha256=None, rpki_sha256=None)
    if stage == "rpki":
        receipts["rpki_sha256"] = sha256(b"").hexdigest()
    return doc


class TerminalFindingsTests(unittest.TestCase):
    def assert_rejected_handoff(
        self, mode: wire.Mode, document: wire.Object, inputs: InputObligations
    ) -> None:
        status = {"pass": 0, "warning": 0, "failure": 1, "incomplete": 2}[str(document["outcome"])]
        with self.assertRaises(ValueError):
            live_checks._validated_report(
                wire.child_output(wire.encode(document)),
                mode,
                wire.REVISION,
                status,
                obligations=inputs,
                audit_window=wire.ATTEMPT,
                run=wire.BINDING,
            )
        rejected = wire.forwarded(document)
        self.assertIsNone(issues._decode(rejected, mode, wire.REVISION, wire.BINDING))
        other_mode: wire.Mode = "publication" if mode == "audit" else "audit"
        other = wire.forwarded(_frame(other_mode, (2,), ((0,),), (2,)))
        pair = (rejected, other) if mode == "audit" else (other, rejected)
        client = Mock()
        client.find.return_value = _OPEN
        with patch.object(issues, "revision_obligations", return_value=inputs):
            self.assertEqual(
                issues.update(client, lambda: wire.ATTEMPT, *pair, wire.REVISION, run=wire.BINDING),
                "updated",
            )
        client.write.assert_called_once()
        self.assertEqual(client.write.call_args.args[1]["state"], "open")

    def test_supersession_cannot_restore_publication_after_authority_denial(self) -> None:
        stale = _finding("currency", "main-revision-superseded", severity="superseded")
        collision = _finding("authority", "managed-and-delegated-reference-collision")
        for blocked in (False, True):
            doc = _parser_class_frame(
                "publication",
                ((0, 1), (2,)) if blocked else ((0,), (1,), (2,)),
                (2, 2) if blocked else (2, 5, 2),
                (collision, stale) if blocked else (stale,),
            )
            stages = object_fields(doc["stages"])
            stages["currency"] = wire.execution("superseded", "stale-revision", 1, 1, 1)
            stages["publication"] = wire.execution("superseded", "stale-revision", 2, 2, 2)
            doc["outcome"] = "superseded"
            if blocked:
                with self.assertRaises(ValueError):
                    decode_report(wire.encode(doc), "publication", wire.REVISION)
            else:
                decoded = decode_report(wire.encode(doc), "publication", wire.REVISION)
                self.assertEqual(decoded.outcome, "superseded")

    def test_line_ending_claims_compete_with_http_for_receiptless_work(self) -> None:
        for code, severity in (
            ("fetched-publication-requires-crlf", "failure"),
            ("lf-line-ending", "warning"),
        ):
            self.check_line_ending_capacity(code, severity)

    def check_line_ending_capacity(self, code: str, severity: str) -> None:
        http = "feed-http-status"
        claims = (
            _finding("feeds", code, "8.8.8.0/24", severity=severity),
            _finding("feeds", code, "9.9.9.0/24", severity=severity),
            _finding("feeds", http, "11.0.0.0/24"),
        )
        for count, capacity in ((1, 1), (2, 1), (1, 0)):
            managed = capacity if severity == "failure" else count - capacity
            for rows in (*permutations(claims), *((row,) for row in claims)):
                doc = _frame("audit", (2, 2, 2), ((0, 1, 2),) * count, (3,) * count, rows)
                object_fields(doc["discovery"])["managed_urls"] = managed
                report = decode_report(wire.unprojectable(doc), "audit", wire.REVISION)
                kept = {f.code for f in assess_report(report, None).findings if f.stage == "feeds"}
                expected = {http} if count > 1 or not capacity else set()
                if len(rows) == 1:
                    expected = {rows[0]["code"]} if capacity or rows[0]["code"] == http else set()
                self.assertEqual(kept, expected)

    def test_local_cell_disputes_do_not_exhaust_independent_hidden_work(self) -> None:
        for size in (1, 8, 20):
            rows = [
                _finding("authority", code, f"8.8.8.{i}/32", severity=severity)
                for i in range(size)
                for code, severity in (
                    ("owned-reference-undiscoverable", "warning"),
                    ("leased-reference-missing", "failure"),
                )
            ]
            rows.append(_finding("authority", "delegated-reference-missing"))
            for order in (rows, rows[::-1]):
                doc = _frame("audit", (2,) * (size + 1), (), (), tuple(order))
                object_fields(doc["stages"])["feeds"] = wire.execution(
                    "skipped", "no-selected-urls", 0, 0, 0
                )
                report = decode_report(wire.unprojectable(doc), "audit", wire.REVISION)
                assessment = assess_report(report, None)
                self.assertEqual(len(assessment.terminal_disputes.incompatible), size * 2)
                self.assertIn("delegated-reference-missing", {f.code for f in assessment.findings})

    def test_parser_findings_have_exact_stage_and_severity(self) -> None:
        fatal = (
            "bare-cr",
            "utf8-bom",
            "invalid-utf8",
            "publication-requires-crlf",
            "control-character",
            "invalid-csv",
            "empty-feed",
            "invalid-prefix",
            "duplicate-prefix",
            "invalid-country",
            "invalid-subdivision",
            "unknown-country",
            "unknown-subdivision",
            "inconsistent-subdivision",
        )
        limits = ("input-size-limit", "row-count-limit", "record-size-limit")
        modes: tuple[wire.Mode, ...] = ("audit", "publication")
        for mode, cause, severity in product(
            modes, (*fatal, *limits), ("warning", "failure", "incomplete")
        ):
            stage = "feeds" if mode == "audit" else "publication"
            stem = "fetched-" if mode == "audit" else "managed-"
            row = _finding(
                stage, stem + cause, "8.8.8.0/24" if mode == "audit" else None, severity=severity
            )
            rows: tuple[dict[str, str], ...] = (row,)
            if mode == "publication" and severity == "warning":
                rows += (_finding(stage, "publication-byte-mismatch"),)
            state = (
                1
                if severity == "incomplete"
                else 3
                if mode == "publication" or severity == "failure"
                else 4
            )
            document = _frame(mode, (2,), ((0,),), (state,), rows)
            if severity == "incomplete":
                object_fields(document["stages"])[stage] = wire.execution(
                    "incomplete", "work-incomplete", 1, 1, 0
                )
            expected = (
                "failure" if cause in fatal else "incomplete" if mode == "audit" else "warning"
            )
            with self.subTest(mode=mode, code=row["code"], severity=severity):
                if severity == expected:
                    self.assert_handoff(
                        mode, document, wire.MANAGED_OBLIGATIONS, rows, invalid=False
                    )
                else:
                    self.assert_rejected_handoff(mode, document, wire.MANAGED_OBLIGATIONS)

    def test_signature_note_is_optional_and_has_no_prefix(self) -> None:
        for mode in ("audit", "publication"):
            note = _finding("authority", "geofeed-signature-not-verified", severity="info")
            for prefix in (None, "8.8.8.0/24", "9.9.9.0/24", "no-note"):
                row = note if prefix is None else dict(note, prefix=prefix)
                document = _frame(mode, (2,), ((0,),), (2,), () if prefix == "no-note" else (row,))
                with self.subTest(mode=mode, prefix=prefix):
                    if prefix in (None, "no-note"):
                        self.assertEqual(
                            live_checks._validated_report(
                                wire.child_output(wire.encode(document)),
                                mode,
                                wire.REVISION,
                                0,
                                obligations=wire.MANAGED_OBLIGATIONS,
                                audit_window=wire.ATTEMPT,
                                run=wire.BINDING,
                            ).line,
                            wire.forwarded(document),
                        )
                        pair = {
                            m: wire.forwarded(
                                document if m == mode else _frame(m, (2,), ((0,),), (2,))
                            )
                            for m in ("audit", "publication")
                        }
                        client = Mock()
                        client.find.return_value = _OPEN
                        with patch.object(
                            issues, "revision_obligations", return_value=wire.MANAGED_OBLIGATIONS
                        ):
                            self.assertEqual(
                                issues.update(
                                    client,
                                    lambda: wire.ATTEMPT,
                                    pair["audit"],
                                    pair["publication"],
                                    wire.REVISION,
                                    run=wire.BINDING,
                                ),
                                "closed",
                            )
                        client.write.assert_called_once()
                        self.assertEqual(client.write.call_args.args[1]["state"], "closed")
                    else:
                        self.assert_rejected_handoff(mode, document, wire.MANAGED_OBLIGATIONS)

    def test_transport_and_parser_codes_cannot_cross_operations_as_warnings(self) -> None:
        recognisable = (
            "dns-timeout",
            "tls-verification-failed",
            "network-io-unavailable",
            "malformed-api-response",
            "malformed-rdap-autnum",
            "malformed-whois-route",
            "malformed-rpki-evidence",
            "stale-bgp-observation",
            "authority-selection-mismatch",
            "main-reference-ipc-timeout",
            "publication-final-check-unavailable",
            "fetched-invalid-prefix",
            "managed-invalid-prefix",
        )
        modes: tuple[wire.Mode, ...] = ("audit", "publication")
        for mode, operation in product(modes, ("input", "authority", "url")):
            stage = (
                ("feeds" if mode == "audit" else "publication") if operation == "url" else operation
            )
            authority = (4,) if stage == "authority" else (2,)
            states = (4,) if operation == "url" and mode == "audit" else (2,)
            rows: tuple[dict[str, str], ...]
            for code in (
                *recognisable,
                "future-diagnostic",
                "fetched-future-advisory",
                "managed-future-advisory",
            ):
                if stage == "publication":
                    # Publication warnings cannot satisfy a WARNING receipt; use a failure sibling.
                    rows = (
                        _finding(stage, code, severity="warning"),
                        _finding(stage, "publication-byte-mismatch"),
                    )
                    doc = _frame(mode, authority, ((0,),), (3,), rows)
                else:
                    rows = (
                        _finding(
                            stage,
                            code,
                            "8.8.8.0/24" if stage == "feeds" else None,
                            severity="warning",
                        ),
                    )
                    doc = _frame(mode, authority, ((0,),), states, rows)
                with self.subTest(mode=mode, stage=stage, code=code):
                    if code in recognisable:
                        self.assert_rejected_handoff(mode, doc, wire.MANAGED_OBLIGATIONS)
                    else:
                        self.assert_handoff(
                            mode, doc, wire.MANAGED_OBLIGATIONS, rows, invalid=False
                        )

    def test_redacted_parser_diagnostics_do_not_require_public_prefixes(self) -> None:
        inputs = _inputs(("10.0.0.0/24",))
        row = _finding("feeds", "fetched-invalid-prefix")
        self.assert_handoff(
            "audit", _frame("audit", (2,), ((0,),), (3,), (row,)), inputs, (row,), invalid=False
        )

    def test_fixed_api_redirects_and_registry_reference_validation_differ(self) -> None:
        prefix = "8.8.8.0/24"
        for code in (
            "dns-timeout",
            "redirect-not-allowed",
            "redirect-cycle",
            "unsafe-https-url",
            "unapproved-https-port",
        ):
            fixed_ok = code in {"dns-timeout", "redirect-not-allowed"}
            for mode in ("audit", "publication"):
                fixed_stage = "rpki" if mode == "audit" else "currency"
                row = _finding(fixed_stage, code, severity="incomplete")
                doc = _frame(mode, (2,), ((0,),), (2 if mode == "audit" else 0,), (row,))
                stages = object_fields(doc["stages"])
                stages[fixed_stage] = wire.execution("incomplete", "work-incomplete", 1, 1, 0)
                if mode == "audit":
                    object_fields(doc["receipts"])["rpki_sha256"] = sha256(b"").hexdigest()
                else:
                    stages["publication"] = wire.execution("incomplete", "work-incomplete", 1, 0, 0)
                with self.subTest(mode=mode, fixed_stage=fixed_stage, code=code):
                    if fixed_ok:
                        self.assert_handoff(
                            mode, doc, wire.MANAGED_OBLIGATIONS, (row,), invalid=False
                        )
                    else:
                        self.assert_rejected_handoff(mode, doc, wire.MANAGED_OBLIGATIONS)
                for attempted in (False, True):
                    row = _finding(
                        "authority", code, prefix if attempted else None, severity="incomplete"
                    )
                    doc = _frame(mode, (1 if attempted else 0,), (), (), (row,))
                    doc["discovery"] = None
                    stages = object_fields(doc["stages"])
                    stages["authority"] = wire.execution(
                        "incomplete", "work-incomplete", 1, int(attempted), 0
                    )
                    stages["feeds" if mode == "audit" else "publication"] = wire.execution(
                        "incomplete", "work-unknown", None, 0, 0
                    )
                    support = fixed_ok or (attempted and code != "redirect-cycle")
                    with self.subTest(mode=mode, authority_attempted=attempted, code=code):
                        if code == "redirect-cycle":
                            self.assert_rejected_handoff(mode, doc, wire.MANAGED_OBLIGATIONS)
                        else:
                            self.assert_handoff(
                                mode,
                                doc,
                                wire.MANAGED_OBLIGATIONS,
                                (row,) if support else (),
                                invalid=not support,
                            )

    def test_single_lookup_cannot_report_two_recognised_transport_stops(self) -> None:
        operations: tuple[tuple[wire.Mode, str, str | None], ...] = (
            ("audit", "authority", None),
            ("publication", "authority", None),
            ("audit", "authority", "8.8.8.0/24"),
            ("publication", "authority", "8.8.8.0/24"),
            ("audit", "bgp", None),
            ("publication", "currency", None),
            ("audit", "rpki", "11.0.0.0/24"),
            ("audit", "rpki", None),
        )
        for (mode, stage, label), code in product(
            operations, ("dns-timeout", "tls-verification-failed", "network-io-unavailable")
        ):
            first = _finding(stage, code, label, severity="incomplete")
            for second_code in (code, "malformed-api-response", "future-transport-error"):
                second = _finding(stage, second_code, label, severity="incomplete")
                conflict = second_code == "malformed-api-response"
                expected = () if conflict else (first,) if first == second else (first, second)
                for rows in ((first, second), (second, first)):
                    with self.subTest(
                        mode=mode, stage=stage, label=label, code=code, second=second_code
                    ):
                        self.assert_handoff(
                            mode,
                            _lookup_frame(mode, stage, rows),
                            wire.MANAGED_OBLIGATIONS,
                            expected,
                            invalid=conflict,
                        )

    def test_invalid_whois_query_requires_an_attempted_registry_query(self) -> None:
        for mode in ("audit", "publication"):
            for prefix in (None, "8.8.8.0/24"):
                row = _finding("authority", "invalid-whois-query", prefix, severity="incomplete")
                with self.subTest(mode=mode, prefix=prefix):
                    self.assert_handoff(
                        mode,
                        _lookup_frame(mode, "authority", (row,)),
                        wire.MANAGED_OBLIGATIONS,
                        (row,) if prefix else (),
                        invalid=prefix is None,
                    )

    def test_registry_deadline_cannot_borrow_another_prefix_pending_receipt(self) -> None:
        a, b = "8.8.8.0/24", "9.9.9.0/24"
        sibling = _finding("feeds", "feed-http-status", a)
        for label in (a, b, None):
            deadline = _finding("authority", "deadline-exceeded", label, severity="incomplete")
            doc = _frame("audit", (2, 1), ((0,),), (3,), (deadline, sibling))
            object_fields(doc["stages"])["authority"] = wire.execution(
                "incomplete", "work-incomplete", 2, 2, 1
            )
            with self.subTest(label=label):
                self.assert_handoff(
                    "audit",
                    doc,
                    _inputs((a, b)),
                    (sibling,) if label == a else (deadline, sibling),
                    invalid=label == a,
                )

    def test_impossible_lease_denial_does_not_erase_a_completed_irr_note(self) -> None:
        label = "8.8.8.0/24"
        irr = _finding("authority", "lease-supported-by-apnic-irr", label, severity="info")
        denial = _finding("authority", "lease-invalid", label)
        sibling = _finding("feeds", "feed-http-status", label)
        for invalid in (False, True):
            rows = (irr, sibling, denial) if invalid else (irr, sibling)
            for order in (rows, rows[::-1]):
                doc = _frame("audit", (2,), ((0,),), (3,), order)
                self.assert_handoff(
                    "audit", doc, wire.MANAGED_OBLIGATIONS, (irr, sibling), invalid=invalid
                )

    def test_registration_notes_need_attempted_work_but_not_conclusive_work(self) -> None:
        labels = ("8.8.8.0/24", "9.9.9.0/24", "11.0.0.0/24")
        inputs = _inputs(labels)
        modes: tuple[wire.Mode, ...] = ("audit", "publication")
        for mode, code, index in product(
            modes, ("lease-supported-by-apnic-irr", "plaintext-whois-url-binding"), range(3)
        ):
            note = _finding("authority", code, labels[index], severity="info")
            deadline = _finding("authority", "deadline-exceeded", labels[1], severity="incomplete")
            doc = _frame(mode, (2, 1, 0), ((0,),), (2 if mode == "audit" else 0,), (note, deadline))
            stages = object_fields(doc["stages"])
            stages["authority"] = wire.execution("incomplete", "work-incomplete", 3, 2, 1)
            if mode == "publication":
                stages["publication"] = wire.execution("skipped", "authority-blocked", None, 0, 0)
            with self.subTest(
                mode=mode, code=code, disposition=("complete", "interrupted", "unattempted")[index]
            ):
                self.assert_handoff(
                    mode,
                    doc,
                    inputs,
                    (note, deadline) if index != 2 else (deadline,),
                    invalid=index == 2,
                )

    def test_interrupted_selection_requires_a_cell_that_reached_selection(self) -> None:
        cases = (
            ("8.8.8.8/32", False, 1),
            ("8.8.8.8/31", False, 2),
            ("2600::1/128", False, 1),
            ("2600::/127", False, 2),
            ("10.0.0.1/32", True, 1),
            ("10.0.0.0/31", True, 2),
        )
        for cidr, hidden, cells in cases:
            label = None if hidden else cidr
            inputs = _inputs((cidr,))
            denial = _finding("authority", "lease-invalid", label)
            missing = _finding(
                "authority", "owned-reference-undiscoverable", label, severity="warning"
            )
            binding = _finding("authority", "plaintext-whois-url-binding", label, severity="info")
            media = _finding(
                "authority", "rdap-geofeed-media-type-missing", label, severity="warning"
            )
            late = _finding("authority", "deadline-exceeded", severity="incomplete")
            stopped = _finding(
                "authority", "lease-evidence-unavailable", label, severity="incomplete"
            )
            for stops, notes, reverse in product(
                ((), (denial,), (missing,), (stopped,), (denial, missing), (stopped, missing)),
                ((binding,), (media,), (binding, media)),
                (False, True),
            ):
                rows = (*stops, *notes, late)
                doc = _frame("publication", (1,), (), (), rows[::-1] if reverse else rows)
                doc["discovery"] = None
                stages = object_fields(doc["stages"])
                stages["authority"] = wire.execution("incomplete", "work-incomplete", 1, 1, 0)
                stages["publication"] = wire.execution("skipped", "authority-blocked", None, 0, 0)
                with self.subTest(cidr=cidr, stops=stops, notes=notes, reverse=reverse):
                    conflict = len(stops) >= cells
                    self.assert_handoff(
                        "publication", doc, inputs, (late,) if conflict else rows, invalid=conflict
                    )

    def test_delegated_selection_respects_static_and_projected_query_capacity(self) -> None:
        for cidr in ("8.8.8.8/32", "8.8.8.8/31", "2600::1/128", "10.0.0.1/32"):
            prefix = network(cidr)
            inputs = InputObligations.derive(frozenset(), frozenset({prefix}), b"", b"")
            label = None if cidr.startswith("10.") else cidr
            denial = _finding("authority", "delegated-reference-missing", label)
            note = _finding("authority", "plaintext-whois-url-binding", label, severity="info")
            late = _finding("authority", "deadline-exceeded", severity="incomplete")
            doc = _frame("publication", (1,), (), (), (denial, note, late))
            doc["discovery"] = None
            stages = object_fields(doc["stages"])
            stages["authority"] = wire.execution("incomplete", "work-incomplete", 1, 1, 0)
            stages["publication"] = wire.execution("skipped", "authority-blocked", None, 0, 0)
            for bound, projected in product((False, True), repeat=2):
                with self.subTest(cidr=cidr, bound=bound, projected=projected):
                    raw = wire.encode(doc) if projected else wire.unprojectable(doc)
                    report = decode_report(raw, "publication", wire.REVISION)
                    result = assess_report(report, inputs if bound else None)
                    conflict = prefix.num_addresses == 1 and (bound or label is not None)
                    self.assertEqual(result.terminal_problem is not None, conflict)
                    self.assertEqual(
                        {f.code for f in result.terminal_disputes.incompatible},
                        {denial["code"], note["code"]} if conflict else set(),
                    )

    def test_hidden_pending_query_cannot_borrow_a_failed_or_unattempted_address(self) -> None:
        late = _finding("authority", "deadline-exceeded", severity="incomplete")
        stopped = _finding("authority", "lease-evidence-unavailable", severity="incomplete")
        note = _finding("authority", "plaintext-whois-url-binding", severity="info")
        denial = _finding("authority", "lease-invalid")
        for projected, pending, extra, reverse in product(
            (False, True), (1, 2), (1, 2), (False, True)
        ):
            first = "10.0.0.0/32" if pending == 1 else "10.0.0.0/31"
            second = "10.0.0.4/31" if projected else "10.0.0.4/32"
            inputs = _inputs((first, second))
            failed = projected and extra == 1
            rows = (late, stopped, note, denial) if failed else (late, stopped, note)
            doc = _frame(
                "publication", (1, 3 if failed else 1), (), (), rows[::-1] if reverse else rows
            )
            doc["discovery"] = None
            stages = object_fields(doc["stages"])
            stages["authority"] = wire.execution(
                "incomplete", "work-incomplete", 2, 2 if projected else extra, int(failed)
            )
            stages["publication"] = wire.execution("skipped", "authority-blocked", None, 0, 0)
            with self.subTest(projected=projected, pending=pending, extra=extra, reverse=reverse):
                raw = wire.encode(doc) if projected else wire.unprojectable(doc)
                result = assess_report(decode_report(raw, "publication", wire.REVISION), inputs)
                conflict = pending == 1 and extra == 1
                self.assertEqual(
                    {f.code for f in result.terminal_disputes.incompatible},
                    {note["code"], stopped["code"]} if conflict else set(),
                )
                self.assertFalse(result.terminal_disputes.unverified)
                if failed:
                    self.assertIn(denial["code"], {f.code for f in result.findings})

    def test_hidden_cell_assignment_matches_explicit_address_choices(self) -> None:
        stopped = _finding("authority", "lease-evidence-unavailable", severity="incomplete")
        missing = _finding("authority", "owned-reference-undiscoverable", severity="warning")
        note = _finding("authority", "plaintext-whois-url-binding", severity="info")
        for left, right, attempts, include_miss in product((1, 2), (1, 2), (1, 2), (False, True)):
            inputs = _inputs((f"10.0.0.0/{33 - left}", f"10.0.0.4/{33 - right}"))
            claims = (stopped, note, missing) if include_miss else (stopped, note)
            # Each of these three outcomes needs its own address. Enumerate
            # physical choices directly, independently of receipt grouping.
            owners = (0,) * left + (1,) * right
            possible = any(
                len({owners[i] for i in chosen}) <= attempts
                for chosen in combinations(range(len(owners)), len(claims))
            )
            doc = _frame("publication", (1, 1), (), (), claims)
            doc["discovery"] = None
            stages = object_fields(doc["stages"])
            stages["authority"] = wire.execution("incomplete", "work-incomplete", 2, attempts, 0)
            stages["publication"] = wire.execution("skipped", "authority-blocked", None, 0, 0)
            report = decode_report(wire.unprojectable(doc), "publication", wire.REVISION)
            with self.subTest(left=left, right=right, attempts=attempts, miss=include_miss):
                result = assess_report(report, inputs)
                self.assertEqual(result.terminal_problem is None, possible)
                self.assertFalse(result.terminal_disputes.unverified)

    def test_irr_support_needs_a_lease_cell_not_an_owned_miss(self) -> None:
        for width, hidden, leased in product((1, 2), (False, True), (False, True)):
            cidr = ("10.0.0.0" if hidden else "8.8.8.8") + f"/{33 - width}"
            label = None if hidden else cidr
            support = _finding("authority", "lease-supported-by-apnic-irr", label, severity="info")
            miss = (
                _finding("authority", "leased-reference-missing", label)
                if leased
                else _finding(
                    "authority", "owned-reference-undiscoverable", label, severity="warning"
                )
            )
            late = _finding("authority", "deadline-exceeded", severity="incomplete")
            rows = (support, miss, late)
            doc = _frame("publication", (1,), (), (), rows)
            doc["discovery"] = None
            stages = object_fields(doc["stages"])
            stages["authority"] = wire.execution("incomplete", "work-incomplete", 1, 1, 0)
            stages["publication"] = wire.execution("skipped", "authority-blocked", None, 0, 0)
            conflict = width == 1 and not leased
            with self.subTest(width=width, hidden=hidden, leased=leased):
                self.assert_handoff(
                    "publication",
                    doc,
                    _inputs((cidr,)),
                    (late,) if conflict else rows,
                    invalid=conflict,
                )

    def test_cell_search_exhaustion_preserves_independent_named_denial(self) -> None:
        denial = _finding("authority", "lease-invalid", "8.8.8.0/24")
        stopped = _finding("authority", "lease-evidence-unavailable", severity="incomplete")
        note = _finding("authority", "plaintext-whois-url-binding", severity="info")
        late = _finding("authority", "deadline-exceeded", severity="incomplete")
        doc = _frame("publication", (3, 1), (), (), (denial, stopped, note, late))
        doc["discovery"] = None
        stages = object_fields(doc["stages"])
        stages["authority"] = wire.execution("incomplete", "work-incomplete", 2, 2, 1)
        stages["publication"] = wire.execution("skipped", "authority-blocked", None, 0, 0)
        report = decode_report(wire.encode(doc), "publication", wire.REVISION)
        for budget in (0, 1):
            with (
                self.subTest(budget=budget),
                patch.object(registration, "_REGISTRATION_SUBSETS", budget),
            ):
                result = assess_report(report, _inputs(("8.8.8.0/24", "10.0.0.0/32")))
                self.assertEqual(result.terminal_problem, "terminal-finding-unverified")
                self.assertCountEqual([f.document() for f in result.findings], (late, denial))

    def test_anonymous_receipts_charge_selections_to_the_same_named_query(self) -> None:
        support = _finding(
            "authority", "lease-supported-by-apnic-irr", "9.9.9.0/24", severity="info"
        )
        for label, width in (("8.8.8.8/32", 1), ("8.8.8.8/31", 2), ("2001:4860::/127", 2)):
            missing = _finding(
                "authority", "owned-reference-undiscoverable", label, severity="warning"
            )
            for count, first in product((1, 2), (0, 1)):
                links = tuple(sorted(((0, 1),) + ((first,),) * (count - 1)))
                states = (4, 2) if first == 0 else (2, 4)
                doc = _frame("publication", states, links, (2,) * count, (support, missing))
                with self.subTest(label=label, count=count, first=first):
                    decoded = decode_report(wire.encode(doc), "publication", wire.REVISION)
                    result = assess_report(decoded, None)
                    self.assertEqual(result.scope_problem, "authority-scope-unavailable")
                    self.assertEqual(result.terminal_problem is None, count + 1 <= width)
                    self.assertFalse(result.terminal_disputes.unverified)
                    self.assertCountEqual(
                        [f.document() for f in result.findings],
                        [support, missing] if count + 1 <= width else [support],
                    )

    def test_anonymous_competition_cannot_discredit_an_independent_sibling(self) -> None:
        labels = ("8.8.8.8/32", "8.8.8.10/31", "8.8.8.12/30", None)
        outcomes = (Disposition.COMPLETE, Disposition.WARNING)
        for counts, pair, states in product(
            product(range(3), repeat=2), combinations(labels, 2), product(outcomes, repeat=2)
        ):
            slots = tuple(AuthoritySlot(s, n) for s, n in zip(states, counts, strict=True))
            rows = tuple(
                Finding("authority", "warning", "owned-reference-undiscoverable", label)
                for label in pair
            )
            # Two distinct names (or one name and one hidden query) require
            # separate receipts. A singleton impossibility is not competition.
            options = [
                {
                    i
                    for i, state in enumerate(states)
                    if state == Disposition.WARNING
                    and (label is None or network(label).num_addresses > counts[i])
                }
                for label in pair
            ]
            rejected = {row for row, keys in zip(rows, options, strict=True) if not keys}
            if all(options) and len(set.union(*options)) == 1:
                rejected.update(rows)
            with self.subTest(counts=counts, labels=pair, states=states):
                result = disputed_authority_operations(
                    rows, Work(2, 2, 2), None, lambda _: True, aggregate=slots
                )
                self.assertEqual(result.incompatible, rejected)
                self.assertFalse(result.unverified)

    def test_anonymous_capacity_search_exhaustion_is_not_a_contradiction(self) -> None:
        slots = (AuthoritySlot(Disposition.WARNING, 1), AuthoritySlot(Disposition.WARNING))
        rows = tuple(
            Finding("authority", "warning", "owned-reference-undiscoverable", label)
            for label in ("8.8.8.8/32", None)
        )
        with patch.object(registration, "_REGISTRATION_SUBSETS", 0):
            result = disputed_authority_operations(
                rows, Work(2, 2, 2), None, lambda _: True, aggregate=slots
            )
        self.assertFalse(result.incompatible)
        self.assertEqual(result.unverified, set(rows))

    def test_bound_full_partition_excludes_denial_before_irr_competition(self) -> None:
        label = "8.8.8.8/31"
        scope = InputObligations.derive(
            frozenset({network(label)}), frozenset({network("8.8.8.9/32")}), b"", b""
        )
        denial = _finding("authority", "lease-invalid", label)
        support = _finding("authority", "lease-supported-by-apnic-irr", label, severity="info")
        missing = _finding("authority", "delegated-reference-missing", label)
        for rows in permutations((denial, missing, support)):
            doc = _frame("publication", (3, 3), ((0,),), (0,), rows)
            object_fields(doc["stages"])["publication"] = wire.execution(
                "skipped", "authority-blocked", None, 0, 0
            )
            self.assert_handoff("publication", doc, scope, (missing, support), invalid=True)

    def test_fixed_impossibility_cannot_exhaust_independent_anonymous_queries(self) -> None:
        single, other = "8.8.8.8/32", "9.9.9.9/32"
        missing = Finding("authority", "warning", "owned-reference-undiscoverable", single)
        support = Finding("authority", "info", "lease-supported-by-apnic-irr", other)
        stops = tuple(
            Finding("authority", "incomplete", code)
            for code in (
                "dns-timeout",
                "network-io-unavailable",
                "api-http-status",
                "tls-protocol-error",
                "invalid-whois-query",
            )
        )
        queries = AuthorityQueries(
            {
                label: AuthorityQuery(Span.of(network(label)), True, False, False, None, (1, 0))
                for label in (single, other)
            },
            tuple(
                AuthorityQuery(
                    Span.of(network(f"10.0.{i}.0/{32 - i}")), False, True, False, None, (0, 2**i)
                )
                for i in range(1, 9)
            ),
            projected=False,
        )
        slots = (
            AuthoritySlot(Disposition.WARNING, 1),
            AuthoritySlot(Disposition.COMPLETE, 1),
            *(AuthoritySlot(Disposition.INCOMPLETE, 0, 1) for _ in range(7)),
        )
        for rows in ((missing, support, *stops), (support, *stops)):
            result = disputed_authority_operations(
                rows, Work(9, 9, 2), queries, lambda _: True, aggregate=slots
            )
            self.assertEqual(result.incompatible, {missing}.intersection(rows))
            self.assertFalse(result.unverified)

        # Both evaluated receipts appear contested until the impossible
        # name is removed. The pending pool is one short of five stops.
        tight = (slots[0], AuthoritySlot(Disposition.FAILURE, 1), *slots[2:6])
        # With a bare failure the miss survives, but it cannot compete
        # for the warning receipt's already occupied address.
        spare = (
            slots[0],
            AuthoritySlot(Disposition.FAILURE),
            AuthoritySlot(Disposition.COMPLETE, 0, 1),
            *slots[2:6],
        )
        for receipts in (tight, spare):
            n = len(receipts)
            result = disputed_authority_operations(
                (missing, support, *stops),
                Work(n, n, n - 4),
                queries,
                lambda _: True,
                aggregate=receipts,
            )
            self.assertEqual(missing in result.incompatible, receipts == tight)
            self.assertNotIn(support, result.incompatible | result.unverified)
            self.assertTrue(set(stops) <= result.incompatible)
            self.assertFalse(result.unverified)

    def test_pending_named_reservation_precedes_both_attribution_checks(self) -> None:
        label = "8.8.8.8/32"
        named = Finding("authority", "incomplete", "lease-evidence-unavailable", label)
        hidden = Finding("authority", "incomplete", "lease-evidence-unavailable")
        miss = Finding("authority", "warning", "owned-reference-undiscoverable")
        queries = AuthorityQueries(
            {label: AuthorityQuery(Span.of(network(label)), True, False, False, None, (1, 0))},
            tuple(
                AuthorityQuery(Span.of(network(x)), True, False, False, None, (1, 0))
                for x in ("10.0.0.1/32", "10.0.0.2/32")
            ),
            False,
        )
        for rows in permutations((named, hidden, miss)):
            for work in (Work(3, 2, 1), Work(3, 3, 1)):
                result = disputed_authority_operations(
                    rows, work, queries, lambda _: True, aggregate=None
                )
                self.assertEqual(result.incompatible, {hidden} if work.attempted == 2 else set())
                self.assertFalse(result.unverified)

    def test_infeasible_named_query_cannot_reserve_pending_capacity(self) -> None:
        for label, capacity in (("8.8.8.8/32", 1), ("8.8.8.8/31", 2)):
            claims = (
                Finding("authority", "incomplete", "lease-evidence-unavailable", label),
                Finding("authority", "incomplete", "lease-evidence-unavailable"),
                Finding("authority", "warning", "owned-reference-undiscoverable", label),
                Finding("authority", "warning", "owned-reference-undiscoverable"),
            )
            queries = AuthorityQueries(
                {
                    label: AuthorityQuery(
                        Span.of(network(label)), True, False, False, None, (capacity, 0)
                    )
                },
                (
                    AuthorityQuery(
                        Span.of(network("10.0.0.1/32")), True, False, False, None, (1, 0)
                    ),
                ),
                False,
            )
            for rows in permutations(claims):
                result = disputed_authority_operations(
                    rows, Work(2, 2, 1), queries, lambda _: True, aggregate=None
                )
                self.assertEqual(
                    result.incompatible, frozenset(claims) if capacity == 1 else {claims[1]}
                )
                self.assertFalse(result.unverified)

    def test_incidence_conflict_does_not_mask_overlapping_cell_conflicts(self) -> None:
        label = "8.8.8.8/32"
        claims = (
            Finding("authority", "warning", "owned-reference-undiscoverable", label),
            Finding("authority", "info", "lease-supported-by-apnic-irr", label),
            Finding("authority", "incomplete", "lease-evidence-unavailable", label),
        )
        slot = AuthoritySlot(Disposition.INCOMPLETE)
        for bound in (False, True):
            query = AuthorityQuery(
                Span.of(network(label)), True, False, False, slot if bound else None, (1, 0)
            )
            queries = AuthorityQueries({label: query}, (), bound)
            for count in (1, 2, 3):
                for rows in permutations(claims, count):
                    result = disputed_authority_operations(
                        rows,
                        Work(1, 1, 0),
                        queries,
                        lambda _: True,
                        aggregate=None if bound else (slot,),
                    )
                    self.assertFalse(result.unverified)
                    self.assertEqual(
                        result.incompatible, frozenset(rows) if count > 1 else frozenset()
                    )

    def test_impossible_names_do_not_consume_the_anonymous_subset_budget(self) -> None:
        slots = (AuthoritySlot(Disposition.WARNING, 1),) * 25
        impossible = tuple(
            Finding("authority", "warning", "owned-reference-undiscoverable", f"8.8.8.{i}/32")
            for i in range(24)
        )
        label = "9.9.9.8/31"
        pair = (
            Finding("authority", "warning", "owned-reference-undiscoverable", label),
            Finding("authority", "info", "lease-supported-by-apnic-irr", label),
        )
        for rows in ((*impossible, *pair), (*pair, *impossible)):
            result = disputed_authority_operations(
                rows, Work(25, 25, 25), None, lambda _: True, aggregate=slots
            )
            self.assertEqual(result.incompatible, set(impossible))
            self.assertFalse(result.unverified)

    def test_excluded_name_cannot_create_artificial_attempt_pressure(self) -> None:
        slots = (AuthoritySlot(Disposition.FAILURE, 0, 1),) * 24 + (
            AuthoritySlot(Disposition.COMPLETE, 1),
        )
        claims = tuple(
            finding
            for i in range(24)
            for label in (f"8.8.8.{2 * i}/31",)
            for finding in (
                Finding("authority", "warning", "owned-reference-undiscoverable", label),
                Finding("authority", "info", "lease-supported-by-apnic-irr", label),
            )
        )
        single = Finding("authority", "warning", "owned-reference-undiscoverable", "9.9.9.9/32")
        for label in ("11.0.0.0/31", "11.0.0.0/32"):
            support = Finding("authority", "info", "lease-supported-by-apnic-irr", label)
            for rows in ((*claims, support), (*claims, single, support)):
                result = disputed_authority_operations(
                    rows, Work(25, 25, 25), None, lambda _: True, aggregate=slots
                )
                self.assertNotIn(support, result.incompatible | result.unverified)
                self.assertEqual(single in result.incompatible, single in rows)
                self.assertFalse(result.unverified)
                self.assertTrue(set(claims) <= result.incompatible)

    def test_completed_irr_needs_managed_selection_unless_a_lease_could_have_failed(self) -> None:
        for hidden, selected in product((False, True), repeat=2):
            label = None if hidden else "8.8.8.8/31"
            inputs = _inputs((label or "10.0.0.0/31", "11.0.0.0/24"))
            support = _finding("authority", "lease-supported-by-apnic-irr", label, severity="info")
            miss = _finding(
                "authority", "owned-reference-undiscoverable", label, severity="warning"
            )
            rows = (support, miss)
            doc = _frame("publication", (4, 2), ((0, 1) if selected else (1,),), (2,), rows)
            if not selected:
                object_fields(doc["receipts"])["absent_sha256"] = sha256(
                    pack("!HH", 0, 0)
                ).hexdigest()
            with self.subTest(hidden=hidden, selected=selected):
                unbound = decode_report(wire.encode(doc), "publication", wire.REVISION)
                # A named miss and support must occupy the same receipt.
                # Hidden findings can use different anonymous receipts.
                self.assertEqual(
                    assess_report(unbound, None).terminal_problem is None, selected or hidden
                )
                if selected:
                    self.assert_handoff("publication", doc, inputs, rows, invalid=False)
                    continue
                # The adapter must not forward disputed exit-zero reports.
                raw = wire.encode(doc)
                with patch.object(live_checks, "_stderr"), self.assertRaises(ValueError):
                    live_checks._validated_report(
                        wire.child_output(raw),
                        "publication",
                        wire.REVISION,
                        0,
                        obligations=inputs,
                        audit_window=wire.ATTEMPT,
                        run=wire.BINDING,
                    )
                received = decode_report(raw, "publication", wire.REVISION)
                result = assess_report(received, inputs)
                self.assertEqual(result.terminal_problem, "terminal-finding-contradiction")
                self.assertEqual([f.document() for f in result.findings], [miss])

    def test_receiptless_registration_notes_still_need_attempted_work(self) -> None:
        missing = _finding("authority", "receipt-evidence-unavailable", severity="incomplete")
        for code, attempted, opaque in product(
            (
                "lease-supported-by-apnic-irr",
                "plaintext-whois-url-binding",
                "geofeed-signature-not-verified",
            ),
            (0, 1),
            (False, True),
        ):
            signature = code == "geofeed-signature-not-verified"
            prefix = "10.0.0.0/24" if opaque else "8.8.8.0/24"
            note = _finding(
                "authority", code, None if opaque or signature else prefix, severity="info"
            )
            doc = _lookup_frame("publication", "authority", (note,))
            object_fields(doc["stages"])["authority"] = wire.execution(
                "incomplete", "work-incomplete", 1, attempted, 0
            )
            doc = object_fields(load_json(wire.unprojectable(doc)))
            invalid = not signature and not attempted
            with self.subTest(code=code, attempted=attempted, opaque=opaque):
                self.assert_handoff(
                    "publication",
                    doc,
                    _inputs((prefix,)),
                    (missing,) if invalid else (missing, note),
                    invalid=invalid,
                )

    def test_completed_selection_notes_need_incidence_on_their_own_query(self) -> None:
        modes: tuple[wire.Mode, ...] = ("audit", "publication")
        for mode, opaque, reverse, attached, state, code in product(
            modes,
            (False, True),
            (False, True),
            (False, True),
            (1, 3),
            ("plaintext-whois-url-binding", "rdap-geofeed-media-type-missing"),
        ):
            if state == 1 and attached:
                continue  # An interrupted query cannot have a committed selection.
            subject = None if opaque else "8.8.8.0/24"
            inputs = _inputs((subject or "10.0.0.0/24", "11.0.0.0/24"))
            note = _finding(
                "authority",
                code,
                subject,
                severity="info" if code.startswith("plain") else "warning",
            )
            denial = _finding("authority", "lease-invalid", subject)
            deadline = _finding("authority", "deadline-exceeded", severity="incomplete")
            rows = (denial, note, *((deadline,) if state == 1 else ()))
            links = ((0, 1),) if attached else ((1,),)
            doc = _frame(
                mode,
                (state, 2),
                links,
                (2 if mode == "audit" else 0,),
                rows[::-1] if reverse else rows,
            )
            if not attached and state == 3:
                object_fields(doc["receipts"])["absent_sha256"] = sha256(
                    pack("!HH", 0, 0)
                ).hexdigest()
            stages = object_fields(doc["stages"])
            if state == 1:
                stages["authority"] = wire.execution("incomplete", "work-incomplete", 2, 2, 1)
            if mode == "publication":
                stages["publication"] = wire.execution("skipped", "authority-blocked", None, 0, 0)
            with self.subTest(
                mode=mode, opaque=opaque, attached=attached, state=state, code=code, reverse=reverse
            ):
                invalid = not attached and state == 3
                self.assert_handoff(
                    mode, doc, inputs, (denial,) if invalid else rows, invalid=invalid
                )
                if invalid and opaque and not reverse:
                    missing = _finding(
                        "authority", "receipt-evidence-unavailable", severity="incomplete"
                    )
                    unprojected = object_fields(load_json(wire.unprojectable(doc)))
                    self.assert_handoff(mode, unprojected, inputs, (*rows, missing), invalid=False)

    def test_redacted_selection_can_use_another_hidden_query_but_irr_is_not_incidence(self) -> None:
        denial = _finding("authority", "leased-reference-missing")
        irr = _finding("authority", "lease-supported-by-apnic-irr", severity="info")
        note = _finding("authority", "plaintext-whois-url-binding", severity="info")
        rows = (denial, irr, note)
        for another_hidden in (False, True):
            inputs = _inputs(("10.0.0.0/24", "10.0.1.0/24" if another_hidden else "11.0.0.0/24"))
            doc = _frame("publication", (3, 2), ((1,),), (0,), rows)
            object_fields(doc["stages"])["publication"] = wire.execution(
                "skipped", "authority-blocked", None, 0, 0
            )
            # The lease query had no reference; only the other query committed a selection.
            object_fields(doc["receipts"])["absent_sha256"] = sha256(pack("!HH", 0, 0)).hexdigest()
            with self.subTest(another_hidden=another_hidden):
                self.assert_handoff(
                    "publication",
                    doc,
                    inputs,
                    rows if another_hidden else (denial, irr),
                    invalid=not another_hidden,
                )

    def test_named_lease_conflict_does_not_exhaust_an_independent_opaque_component(self) -> None:
        for count, delta, reverse in product((7, 8), (-1, 0, 1), (False, True)):
            labels = tuple(f"11.{i}.0.0/24" for i in range(count - 1))
            scope = _inputs((*labels, "10.0.0.0/24", "12.0.0.0/24"))
            named = tuple(_finding("authority", "lease-invalid", label) for label in labels)
            opaque = _finding("authority", "lease-invalid")
            local = _finding("authority", "lease-no-route", labels[0])
            signature = _finding("authority", "geofeed-signature-not-verified", severity="info")
            missing = _finding("authority", "receipt-evidence-unavailable", severity="incomplete")
            rows = (*named, opaque, local, signature)
            doc = _lookup_frame("publication", "authority", rows[::-1] if reverse else rows)
            object_fields(doc["stages"])["authority"] = wire.execution(
                "incomplete", "work-incomplete", count + 1, count + delta, 0
            )
            doc = object_fields(load_json(wire.unprojectable(doc)))
            with self.subTest(count=count, delta=delta, reverse=reverse):
                kept = (
                    (signature, missing) if delta < 0 else (*named[1:], opaque, signature, missing)
                )
                self.assert_handoff("publication", doc, scope, kept, invalid=True)

    def test_opaque_stop_conflict_preserves_twenty_four_named_denials(self) -> None:
        labels = tuple(f"11.{i}.0.0/24" for i in range(24))
        scope = _inputs((*labels, "10.0.0.0/24", "12.0.0.0/24"))
        named = tuple(_finding("authority", "lease-invalid", label) for label in labels)
        dns = _finding("authority", "dns-timeout", severity="incomplete")
        network_error = _finding("authority", "network-io-unavailable", severity="incomplete")
        missing = _finding("authority", "receipt-evidence-unavailable", severity="incomplete")
        for conflict, reverse, attempted in product((False, True), (False, True), (24, 25, 26)):
            rows = (*named, dns, *((network_error,) if conflict else ()))
            doc = _lookup_frame("publication", "authority", rows[::-1] if reverse else rows)
            object_fields(doc["stages"])["authority"] = wire.execution(
                "incomplete", "work-incomplete", 26, attempted, attempted - 2
            )
            doc = object_fields(load_json(wire.unprojectable(doc)))
            kept = (
                (missing,)
                if attempted == 24
                else (*named, missing)
                if conflict
                else (*rows, missing)
            )
            with self.subTest(conflict=conflict, reverse=reverse, attempted=attempted):
                self.assert_handoff(
                    "publication", doc, scope, kept, invalid=conflict or attempted == 24
                )

    def test_receiptless_stop_multiplicity_does_not_create_attempt_pressure(self) -> None:
        names = tuple(f"11.{i}.0.0/24" for i in range(24))
        inputs = _inputs((*names, "10.0.0.0/24", "10.0.1.0/24"))
        named = tuple(_finding("authority", "lease-invalid", label) for label in names)
        codes = (
            "dns-timeout",
            "network-io-unavailable",
            "api-http-status",
            "tls-protocol-error",
            "invalid-whois-query",
            "malformed-rdap-network",
            "malformed-whois-response",
            "registry-selection-limit",
            "whois-body-limit",
            "dns-invalid-answer",
            "missing-whois-coverage",
            "whois-unavailable",
        )
        loss = _finding("authority", "receipt-evidence-unavailable", severity="incomplete")
        lease_pair = (
            _finding("authority", "leased-reference-missing"),
            _finding("authority", "lease-supported-by-apnic-irr", severity="info"),
        )
        for count, pending, attempted, reverse, support in product(
            (8, 9, 12), (1, 2), (24, 25), (False, True), ((), lease_pair)
        ):
            stops = tuple(_finding("authority", c, severity="incomplete") for c in codes[:count])
            rows = (*named, *stops, *support)
            doc = _lookup_frame("publication", "authority", rows[::-1] if reverse else rows)
            object_fields(doc["stages"])["authority"] = wire.execution(
                "incomplete", "work-incomplete", 26, attempted, attempted - pending
            )
            doc = object_fields(load_json(wire.unprojectable(doc)))
            with self.subTest(
                count=count,
                pending=pending,
                attempted=attempted,
                reverse=reverse,
                compatible=bool(support),
            ):
                kept = (
                    (loss,)
                    if attempted == 24
                    else (*named, *support, loss)
                    if pending == 1
                    else (*support, loss)
                )
                self.assert_handoff("publication", doc, inputs, kept, invalid=True)

    def test_receiptless_probe_or_subset_exhaustion_preserves_independent_named_denials(
        self,
    ) -> None:
        names = tuple(f"11.{i}.0.0/24" for i in range(24))
        managed = (*names, "10.0.0.0/24")
        inputs = InputObligations.derive(
            frozenset(map(network, managed)),
            frozenset({network("10.0.1.0/24")}),
            "".join(f"{p},,,,\r\n" for p in managed).encode("ascii"),
            b'{"version":1,"delegations":["10.0.1.0/24"],"https_ports":[]}',
        )
        named = tuple(_finding("authority", "lease-invalid", label) for label in names)
        opaque = (
            _finding("authority", "leased-reference-missing"),
            _finding("authority", "lease-supported-by-apnic-irr", severity="info"),
            _finding("authority", "delegated-reference-missing"),
        )
        stops = tuple(
            _finding("authority", c, severity="incomplete")
            for c in ("dns-timeout", "network-io-unavailable")
        )
        loss = _finding("authority", "receipt-evidence-unavailable", severity="incomplete")
        rows = (*named, *opaque, *stops)
        for reverse in (False, True):
            doc = _lookup_frame("publication", "authority", rows[::-1] if reverse else rows)
            object_fields(doc["stages"])["authority"] = wire.execution(
                "incomplete", "work-incomplete", 26, 26, 25
            )
            doc = object_fields(load_json(wire.unprojectable(doc)))
            self.assert_handoff("publication", doc, inputs, (*named, *opaque, loss), invalid=True)
            # One class-count probe proves the stop conflict without testing
            # the two interchangeable interruptions separately.
            with patch.object(registration, "_REGISTRATION_SUBSETS", 1):
                self.assert_handoff(
                    "publication", doc, inputs, (*named, *opaque, loss), invalid=True
                )
            for limit in ("_REGISTRATION_SUBSETS", "_REGISTRATION_PROBES"):
                with (
                    self.subTest(limit=limit, reverse=reverse),
                    patch.object(registration, limit, 0),
                ):
                    self.assert_handoff(
                        "publication", doc, inputs, (*named, *opaque, loss), invalid=True
                    )
                    fewer = doc | {
                        "stages": object_fields(doc["stages"])
                        | {"authority": wire.execution("incomplete", "work-incomplete", 26, 25, 24)}
                    }
                    self.assert_handoff("publication", fewer, inputs, (loss,), invalid=True)

    def test_conflict_directed_search_agrees_with_exhaustive_downward_closed_domains(self) -> None:
        limits = (2, 2, 1)
        vectors = tuple(product(*(range(limit + 1) for limit in limits)))
        for left, right in combinations_with_replacement(vectors[1:], 2):

            def fits(
                vector: tuple[int, ...], rules: tuple[tuple[int, ...], ...] = (left, right)
            ) -> bool:
                return not any(
                    all(n >= bound for n, bound in zip(vector, rule, strict=True)) for rule in rules
                )

            # Exhaust all vectors, including binary thresholds and overlapping
            # conflicts. A strict subset can only reduce a coordinate.
            expected = frozenset(
                i
                for vector in vectors
                if not fits(vector)
                and all(
                    fits((*vector[:j], value - 1, *vector[j + 1 :]))
                    for j, value in enumerate(vector)
                    if value
                )
                for i, n in enumerate(vector)
                if n
            )
            for order in ((0, 1, 2), (2, 1, 0)):
                with self.subTest(left=left, right=right, order=order):
                    self.assertEqual(
                        registration._conflict_regions(limits, order, fits, 256),
                        (expected, frozenset()),
                    )
                    proved, pending = registration._conflict_regions(limits, order, fits, 3)
                    self.assertLessEqual(proved, expected)
                    self.assertLessEqual(expected - proved, pending)

    def test_conflict_directed_search_distinguishes_unfinished_and_proven_conflicts(self) -> None:
        limits = (1, 1, 1)
        order = (2, 0, 1)

        def fits(vector: tuple[int, ...]) -> bool:
            return not (vector[0] and vector[1])

        for calls, expected in (
            (2, (frozenset(), frozenset({0, 1, 2}))),
            (4, (frozenset({0, 1}), frozenset({2}))),
            (6, (frozenset({0, 1}), frozenset())),
        ):
            quota = iter((True,) * calls)

            def bounded(vector: tuple[int, ...], quota: Iterator[bool] = quota) -> bool | None:
                return fits(vector) if next(quota, False) else None

            with self.subTest(calls=calls):
                self.assertEqual(
                    registration._conflict_regions(limits, order, bounded, 256), expected
                )

    def test_conflict_directed_search_discards_covered_pending_regions(self) -> None:
        limits = (1,) * 5
        order = (4, 3, 2, 1, 0)
        conflicts = ((0, 1), (0, 2), (1, 3))
        calls: list[tuple[int, ...]] = []

        def fits(vector: tuple[int, ...]) -> bool:
            calls.append(vector)
            return not any(vector[a] and vector[b] for a, b in conflicts)

        # Six visits leave both a covered duplicate and an open sibling.
        # By visit seven only the already-covered duplicate remains.
        for visits, unresolved, checks in ((6, {4}, 18), (7, set(), 19), (8, set(), 19)):
            with self.subTest(visits=visits):
                calls.clear()
                self.assertEqual(
                    registration._conflict_regions(limits, order, fits, visits),
                    (frozenset(range(4)), frozenset(unresolved)),
                )
                self.assertEqual(len(calls), checks)

        # The reproducer isolates region bookkeeping; with both ceilings
        # at seven, there really are unexamined alternatives.
        calls.clear()
        cached = registration._cached_probe(fits, iter((True,) * 7), {(0,) * 5: True})
        self.assertEqual(
            registration._conflict_regions(limits, order, cached, 7),
            (frozenset({0, 1}), frozenset({2, 3, 4})),
        )
        self.assertEqual(len(calls), 7)

    def test_mismatched_scope_registration_claims_need_one_joint_witness(self) -> None:
        earlier = _finding("input", "omitted-fields", severity="warning")
        delegated = _finding("authority", "delegated-reference-missing")
        modes: tuple[wire.Mode, ...] = ("audit", "publication")
        for mode, count, failures, shape, reverse, all_managed in product(
            modes, (2, 4), (1, 2), ("disjoint", "shared", "named"), (False, True), (False, True)
        ):
            managed = {"disjoint": "10.0.0.0/24", "shared": "10.0.0.0/23", "named": "8.8.8.0/24"}[
                shape
            ]
            scope = InputObligations.derive(
                frozenset({network(managed)}),
                frozenset(map(network, ("10.0.1.0/24", "10.0.2.0/24"))),
                b"",
                b"",
            )
            denial = _finding("authority", "lease-invalid", managed if shape == "named" else None)
            rows = (denial, delegated, earlier)
            doc = _frame(
                mode,
                (*((3,) * failures), *((2,) * (count - failures))),
                (tuple(range(0 if all_managed else 1, count)),),
                (2 if mode == "audit" else 0,),
                rows[::-1] if reverse else rows,
            )
            if mode == "publication":
                object_fields(doc["stages"])["publication"] = wire.execution(
                    "skipped", "authority-blocked", None, 0, 0
                )
            # A delegated-only query cannot carry a managed selection.
            impossible = all_managed and shape != "shared"
            conflict = (failures == 1 or impossible) and shape != "shared"
            kept = (denial, earlier) if impossible else (earlier,) if conflict else rows
            with self.subTest(
                mode=mode,
                count=count,
                failures=failures,
                shape=shape,
                reverse=reverse,
                all_managed=all_managed,
            ):
                self.assert_handoff(mode, doc, scope, kept, invalid=True)
                report = decode_report(wire.encode(doc), mode, wire.REVISION)
                self.assertEqual(
                    assess_report(report, scope).terminal_problem,
                    "terminal-finding-contradiction" if conflict else None,
                )

    def test_mismatched_scope_joint_assignment_preserves_independent_selection_under_limits(
        self,
    ) -> None:
        scope = InputObligations.derive(
            frozenset(map(network, ("8.8.8.0/24", "10.0.0.0/24"))),
            frozenset({network("10.0.1.0/24")}),
            b"",
            b"",
        )
        note = _finding("authority", "plaintext-whois-url-binding", "8.8.8.0/24", severity="info")
        rows = (
            _finding("authority", "lease-invalid"),
            _finding("authority", "delegated-reference-missing"),
            note,
            _finding("input", "omitted-fields", severity="warning"),
        )
        for reverse, budget in product(
            (False, True), ("_REGISTRATION_SUBSETS", "_REGISTRATION_PROBES")
        ):
            doc = _frame("publication", (3, 2), ((1,),), (0,), rows[::-1] if reverse else rows)
            object_fields(doc["stages"])["publication"] = wire.execution(
                "skipped", "authority-blocked", None, 0, 0
            )
            with (
                self.subTest(reverse=reverse, budget=budget),
                patch.object(registration, budget, 0),
            ):
                self.assert_handoff("publication", doc, scope, rows[2:], invalid=True)
                report = decode_report(wire.encode(doc), "publication", wire.REVISION)
                self.assertEqual(
                    assess_report(report, scope).terminal_problem, "terminal-finding-unverified"
                )

    def test_mismatched_scope_joins_eligibility_and_receipt_incidence_against_oracle(self) -> None:
        slots = (
            ((3, False), (2, True)),
            ((3, False), (3, True)),
            ((1, False), (3, True)),
            ((1, False), (2, True), (3, False), (3, True)),
        )
        for shared, classes, reverse in product((False, True), slots, (False, True)):
            scope = InputObligations.derive(
                frozenset(
                    map(network, ("10.0.0.0/23" if shared else "10.0.0.0/24", "10.0.2.0/24"))
                ),
                frozenset({network("10.0.1.0/24")}),
                b"",
                b"",
            )
            managed, delegated, all_queries = (
                frozenset({0, 2}),
                frozenset({0, 1} if shared else {1}),
                frozenset({0, 1, 2}),
            )
            negative = frozenset(i for i, (state, _) in enumerate(classes) if state in (1, 3))
            pending = frozenset(i for i, (state, _) in enumerate(classes) if state == 1)
            selected = frozenset(i for i, (_, choice) in enumerate(classes) if choice)
            kinds = (
                ("lease-invalid", "failure", managed, "invalid", negative),
                ("delegated-reference-missing", "failure", delegated, None, negative),
                (
                    "lease-supported-by-apnic-irr",
                    "info",
                    managed,
                    "irr",
                    frozenset(range(len(classes))),
                ),
                ("lease-evidence-unavailable", "incomplete", managed, "unavailable", pending),
                ("plaintext-whois-url-binding", "info", all_queries, None, pending | selected),
                (
                    "rdap-geofeed-media-type-missing",
                    "warning",
                    all_queries,
                    None,
                    pending | (selected & negative),
                ),
            )
            for size in (2, 3, 5):
                for extras in combinations(kinds[1:], size - 1):
                    cohort = (kinds[0], *extras)
                    if not pending and any(
                        severity == "incomplete" for _, severity, _, _, _ in cohort
                    ):
                        continue
                    rows = tuple(
                        _finding("authority", code, severity=severity)
                        for code, severity, _, _, _ in cohort
                    )
                    expected = registration_disputed(
                        tuple(
                            (queries, role, severity == "incomplete")
                            for _, severity, queries, role, _ in cohort
                        ),
                        len(classes),
                        len(pending),
                        receipts=tuple(eligible for _, _, _, _, eligible in cohort),
                        managed_selections=selected,
                        managed_queries=managed,
                    )
                    doc = _frame(
                        "publication",
                        tuple(state for state, _ in classes),
                        (tuple(sorted(selected)),),
                        (0,),
                        rows[::-1] if reverse else rows,
                    )
                    stages = object_fields(doc["stages"])
                    if pending:
                        doc["outcome"] = "incomplete"
                        stages["authority"] = wire.execution(
                            "incomplete",
                            "work-incomplete",
                            len(classes),
                            len(classes),
                            len(classes) - len(pending),
                        )
                    stages["publication"] = wire.execution(
                        "skipped", "authority-blocked", None, 0, 0
                    )
                    report = decode_report(wire.encode(doc), "publication", wire.REVISION)
                    with self.subTest(shared=shared, classes=classes, reverse=reverse, rows=rows):
                        self.assertCountEqual(
                            [f.document() for f in assess_report(report, scope).findings],
                            [row for i, row in enumerate(rows) if i not in expected],
                        )

    def test_mismatched_scope_shared_note_narrows_the_receipt_domain(self) -> None:
        label = "8.8.8.0/24"
        scope = AuthorityQueries(
            {label: AuthorityQuery(Span.of(network(label)), True, False, False, None)},
            (
                AuthorityQuery(Span.of(network("10.0.0.0/24")), True, False, False, None),
                AuthorityQuery(Span.of(network("10.0.1.0/24")), False, True, False, None),
            ),
            projected=False,
        )
        denial = Finding("authority", "failure", "lease-invalid")
        note = Finding("authority", "info", "plaintext-whois-url-binding")
        stop = Finding("authority", "incomplete", "dns-timeout", label)
        for selected, reverse in product((False, True), repeat=2):
            claims = (denial, note, stop)
            receipts = (
                AuthoritySlot(Disposition.INCOMPLETE),
                AuthoritySlot(Disposition.FAILURE, managed=int(selected)),
            )
            with self.subTest(selected=selected, reverse=reverse):
                # The redacted note cannot share the named stop's query. It
                # can share the denial's failed query only if that query selected.
                result = disputed_authority_operations(
                    claims[::-1] if reverse else claims,
                    Work(2, 2, 1),
                    scope,
                    lambda _: True,
                    aggregate=receipts,
                )
                self.assertEqual(result.incompatible, frozenset() if selected else {note, stop})
                self.assertFalse(result.unverified)

    def test_mismatched_scope_joint_assignment_respects_covering_route_eligibility(self) -> None:
        scope = InputObligations.derive(
            frozenset(map(network, ("100.64.0.0/24", "10.0.0.0/24"))),
            frozenset({network("10.0.1.0/24")}),
            b"",
            b"",
        )
        denial = _finding("authority", "lease-no-irr")
        delegated = _finding("authority", "delegated-reference-missing")
        for covering, failures, reverse, all_managed in product(
            (False, True), (1, 2), (False, True), (False, True)
        ):
            route = "100.0.0.0/8" if covering else "11.0.0.0/24"
            observed = _finding("rpki", "rpki-not-found", route)
            rows = (denial, delegated, observed)
            doc = _frame(
                "audit",
                (3, failures + 1),
                ((0, 1) if all_managed else (1,),),
                (2,),
                rows[::-1] if reverse else rows,
            )
            digest = sha256(f"{route}\n".encode("ascii")).hexdigest()
            object_fields(doc["receipts"]).update(observed_sha256=digest, rpki_sha256=digest)
            kept = (delegated, observed) if not covering else rows if failures == 2 else (observed,)
            if all_managed:
                kept = (denial, observed) if covering else (observed,)
            with self.subTest(
                covering=covering, failures=failures, reverse=reverse, all_managed=all_managed
            ):
                self.assert_handoff("audit", doc, scope, kept, invalid=True)

    def test_unbound_opaque_stop_multiplicity_preserves_earlier_findings(self) -> None:
        codes = (
            "dns-timeout",
            "network-io-unavailable",
            "api-http-status",
            "tls-protocol-error",
            "invalid-whois-query",
            "malformed-rdap-network",
            "malformed-whois-response",
            "registry-selection-limit",
            "whois-body-limit",
            "dns-invalid-answer",
            "missing-whois-coverage",
            "whois-unavailable",
        )
        controls = (
            ("lease-invalid", "failure"),
            ("lease-supported-by-apnic-irr", "info"),
            ("rdap-geofeed-media-type-missing", "warning"),
            ("leased-reference-missing", "failure"),
        )
        for count, reverse, (code, severity) in product(
            (1, 2, 6, 7, 8, 9, 12), (False, True), controls
        ):
            earlier = (
                (_finding("authority", code, severity=severity),)
                if severity == "failure"
                else (
                    _finding("authority", code, severity=severity),
                    _finding("authority", "lease-does-not-cover-row"),
                )
            )
            stops = tuple(
                _finding("authority", reason, severity="incomplete") for reason in codes[:count]
            )
            rows = (*earlier, *stops)
            doc = _frame("publication", (1, 3), ((1,),), (0,), rows[::-1] if reverse else rows)
            stages = object_fields(doc["stages"])
            stages["authority"] = wire.execution("incomplete", "work-incomplete", 2, 2, 1)
            stages["publication"] = wire.execution("skipped", "authority-blocked", None, 0, 0)
            with self.subTest(count=count, reverse=reverse, code=code):
                self.assert_handoff(
                    "publication", doc, None, earlier if count > 1 else rows, invalid=count > 1
                )
                if count == 8:
                    for limit in ("_REGISTRATION_SUBSETS", "_REGISTRATION_PROBES"):
                        with patch.object(registration, limit, 0):
                            self.assert_handoff("publication", doc, None, earlier, invalid=True)

    def test_bound_opaque_stops_survive_independent_covering_lease_conflicts(self) -> None:
        codes = (
            "dns-timeout",
            "network-io-unavailable",
            "api-http-status",
            "tls-protocol-error",
            "invalid-whois-query",
            "malformed-rdap-network",
            "malformed-whois-response",
            "registry-selection-limit",
            "whois-body-limit",
            "dns-invalid-answer",
            "missing-whois-coverage",
            "whois-unavailable",
            "ambiguous-http-header",
            "dns-worker-unavailable",
            "http-header-limit",
            "tls-verification-failed",
            "invalid-gzip",
            "invalid-http-chunk",
            "invalid-http-framing",
            "invalid-http-header",
            "invalid-http-line",
            "invalid-http-status",
        )
        alternatives = (
            _finding("authority", "leased-reference-missing"),
            _finding("authority", "lease-supported-by-apnic-irr", severity="info"),
        )
        earlier = (
            _finding("authority", "lease-does-not-cover-row"),
            _finding("authority", "delegated-reference-missing"),
        )
        invalid = _finding("authority", "lease-invalid")
        modes: tuple[wire.Mode, ...] = ("audit", "publication")
        layouts = (
            *((count, 0) for count in (4, 8, 10, 12, 14, 15, 16, 17, 19)),
            *((count, 1) for count in (1, 4, 8, 10, 11, 12, 14, 15, 16, 17, 19, 22)),
            *((count, -1) for count in (4, 12, 16, 22)),
        )
        for mode, (count, mismatch), reverse, conflict in product(
            modes, layouts, (False, True), (False, True)
        ):
            delegates = count + int(mismatch < 0)
            prefixes = tuple(network(f"10.0.{i}.0/24") for i in range(delegates + 1))
            scope = InputObligations.derive(
                frozenset({prefixes[-1]}), frozenset(prefixes[:-1]), b"", b""
            )
            stops = tuple(
                _finding("authority", code, severity="incomplete") for code in codes[:count]
            )
            rows = (*stops, *alternatives, *earlier, *((invalid,) if conflict else ()))
            doc = _frame(
                mode,
                (*((1,) * count), 3, *((0,) if mismatch > 0 else ())),
                ((count,),),
                (2 if mode == "audit" else 0,),
                rows[::-1] if reverse else rows,
            )
            stages = object_fields(doc["stages"])
            stages["authority"] = wire.execution(
                "incomplete", "work-incomplete", count + 1 + int(mismatch > 0), count + 1, 1
            )
            if mode == "publication":
                stages["publication"] = wire.execution("skipped", "authority-blocked", None, 0, 0)
            other: wire.Mode = "publication" if mode == "audit" else "audit"
            sibling = _frame(
                other,
                (2,) * (delegates + 1),
                (tuple(range(delegates)), (delegates,)),
                (5, 2) if other == "publication" else (2, 2),
            )
            sibling["discovery"] = {"selected_urls": 2, "managed_urls": 1}
            object_fields(sibling["receipts"])["selections"] = _b64(
                b"".join(pack("!I", i << 22 | 1) for i in range(delegates))
                + pack("!I", delegates << 22 | 2)
            )
            if other == "publication":
                object_fields(sibling["stages"])["publication"] = wire.complete(1)
            with self.subTest(
                mode=mode, count=count, mismatch=mismatch, reverse=reverse, conflict=conflict
            ):
                self.assert_handoff(
                    mode,
                    doc,
                    scope,
                    (*stops, *earlier) if conflict else rows,
                    invalid=conflict or mismatch != 0,
                    sibling=sibling,
                )

    def test_receiptless_opaque_stops_reuse_attempts_without_hiding_earlier_diagnoses(self) -> None:
        codes = (
            "dns-timeout",
            "network-io-unavailable",
            "api-http-status",
            "tls-protocol-error",
            "invalid-whois-query",
            "malformed-rdap-network",
            "malformed-whois-response",
            "registry-selection-limit",
            "whois-body-limit",
            "dns-invalid-answer",
            "missing-whois-coverage",
            "whois-unavailable",
            "ambiguous-http-header",
            "dns-worker-unavailable",
            "http-header-limit",
            "tls-verification-failed",
        )
        delegated = frozenset(network(f"10.0.{i}.0/24") for i in range(len(codes)))
        scope = InputObligations.derive(frozenset({network("10.0.16.0/24")}), delegated, b"", b"")
        stops = tuple(_finding("authority", code, severity="incomplete") for code in codes)
        earlier = (
            _finding("authority", "lease-does-not-cover-row"),
            _finding("authority", "delegated-reference-missing"),
        )
        lease = (
            _finding("authority", "lease-invalid"),
            _finding("authority", "leased-reference-missing"),
            _finding("authority", "lease-supported-by-apnic-irr", severity="info"),
        )
        loss = _finding("authority", "receipt-evidence-unavailable", severity="incomplete")
        rows = (*stops, *earlier, *lease)
        modes: tuple[wire.Mode, ...] = ("audit", "publication")
        for mode, attempted, reverse, budget in product(
            modes,
            (15, 16, 17),
            (False, True),
            (None, "_REGISTRATION_SUBSETS", "_REGISTRATION_PROBES"),
        ):
            doc = _lookup_frame(mode, "authority", rows[::-1] if reverse else rows)
            pending = min(attempted, len(stops))
            object_fields(doc["stages"])["authority"] = wire.execution(
                "incomplete", "work-incomplete", len(codes) + 1, attempted, attempted - pending
            )
            doc = object_fields(load_json(wire.unprojectable(doc)))
            kept = (*earlier, *(stops if pending == len(stops) else ()), loss)
            with self.subTest(mode=mode, attempted=attempted, reverse=reverse, budget=budget):
                if budget is None:
                    self.assert_handoff(mode, doc, scope, kept, invalid=True)
                else:
                    with patch.object(registration, budget, 0):
                        self.assert_handoff(mode, doc, scope, kept, invalid=True)

    def test_receiptless_stop_reuse_agrees_with_shared_partition_assignments(self) -> None:
        scope = InputObligations.derive(
            frozenset(map(network, ("10.0.0.0/24", "10.0.1.0/24"))),
            frozenset({network("10.0.0.128/25")}),
            b"",
            b"",
        )
        all_queries, managed, delegated = frozenset({0, 1, 2}), frozenset({0, 2}), frozenset({0, 1})
        kinds = (
            ("dns-timeout", "incomplete", all_queries, None),
            ("network-io-unavailable", "incomplete", all_queries, None),
            ("lease-evidence-unavailable", "incomplete", managed, "unavailable"),
            ("lease-invalid", "failure", managed, "invalid"),
            ("lease-does-not-cover-row", "failure", managed, None),
            ("delegated-reference-missing", "failure", delegated, None),
        )
        cohorts = tuple(cohort for size in (2, 3, 4, 6) for cohort in combinations(kinds, size))
        for attempted, pending, reverse, cohort in product(
            (1, 2, 3), (1, 2, 3), (False, True), cohorts
        ):
            if pending > attempted:
                continue
            rows = tuple(
                _finding("authority", code, severity=severity) for code, severity, _, _ in cohort
            )
            expected = registration_disputed(
                tuple(
                    (domain, lease, severity == "incomplete")
                    for _, severity, domain, lease in cohort
                ),
                attempted,
                pending,
            )
            doc = _lookup_frame("publication", "authority", rows[::-1] if reverse else rows)
            object_fields(doc["stages"])["authority"] = wire.execution(
                "incomplete", "work-incomplete", 3, attempted, attempted - pending
            )
            report = decode_report(wire.unprojectable(doc), "publication", wire.REVISION)
            with self.subTest(attempted=attempted, pending=pending, reverse=reverse, rows=rows):
                self.assertCountEqual(
                    [
                        f.document()
                        for f in assess_report(report, scope).findings
                        if f.code != "receipt-evidence-unavailable"
                    ],
                    [row for i, row in enumerate(rows) if i not in expected],
                )

    def test_opaque_delegated_diagnosis_requires_attempt_headroom_under_exhaustion(self) -> None:
        scope = InputObligations.derive(
            frozenset({network("10.0.0.0/24")}), frozenset({network("10.0.1.0/24")}), b"", b""
        )
        denial = _finding("authority", "delegated-reference-missing")
        absent = _finding("authority", "receipt-evidence-unavailable", severity="incomplete")
        rows = (
            _finding("authority", "lease-invalid"),
            _finding("authority", "lease-no-route"),
            denial,
        )
        for projected, attempted, reverse, budget in product(
            (False, True),
            (1, 2),
            (False, True),
            (None, "_REGISTRATION_SUBSETS", "_REGISTRATION_PROBES"),
        ):
            findings = rows[::-1] if reverse else rows
            if projected:
                doc = _frame(
                    "publication", (3, 3) if attempted == 2 else (3, 0), ((0,),), (0,), findings
                )
                object_fields(doc["receipts"])["absent_sha256"] = sha256(
                    pack("!HH", 1, 0) if attempted == 2 else b""
                ).hexdigest()
                if attempted == 1:
                    doc["outcome"] = "incomplete"
                    object_fields(doc["stages"])["authority"] = wire.execution(
                        "incomplete", "work-incomplete", 2, 1, 1
                    )
            else:
                doc = _lookup_frame("publication", "authority", findings)
                object_fields(doc["stages"])["authority"] = wire.execution(
                    "incomplete", "work-incomplete", 2, attempted, 0
                )
                doc = object_fields(load_json(wire.unprojectable(doc)))
            object_fields(doc["stages"])["publication"] = wire.execution(
                "skipped", "authority-blocked", None, 0, 0
            )
            kept = (*((denial,) if attempted == 2 else ()), *((absent,) if not projected else ()))
            with self.subTest(
                projected=projected, attempted=attempted, reverse=reverse, budget=budget
            ):
                if budget is None:
                    self.assert_handoff("publication", doc, scope, kept, invalid=True)
                else:
                    with patch.object(registration, budget, 0):
                        self.assert_handoff("publication", doc, scope, kept, invalid=True)

    def test_receiptless_opaque_stop_slack_requires_pending_work(self) -> None:
        scope = InputObligations.derive(
            frozenset({network("10.0.0.0/24")}), frozenset({network("10.0.1.0/24")}), b"", b""
        )
        codes = ("dns-timeout", "lease-evidence-unavailable")
        rows = tuple(_finding("authority", code, severity="incomplete") for code in codes)
        for pending, reverse, exhausted in product((1, 2), (False, True), (False, True)):
            doc = _lookup_frame("publication", "authority", rows[::-1] if reverse else rows)
            object_fields(doc["stages"])["authority"] = wire.execution(
                "incomplete", "work-incomplete", 2, 2, 2 - pending
            )
            report = decode_report(wire.unprojectable(doc), "publication", wire.REVISION)
            with (
                self.subTest(pending=pending, reverse=reverse, exhausted=exhausted),
                patch.object(registration, "_REGISTRATION_SUBSETS", 0 if exhausted else 256),
            ):
                problem = (
                    None
                    if pending == 2
                    else "terminal-finding-unverified"
                    if exhausted
                    else "terminal-finding-contradiction"
                )
                self.assertEqual(assess_report(report, scope).terminal_problem, problem)
                kept = {finding.code for finding in assess_report(report, scope).findings}
                self.assertEqual(kept.intersection(codes), set(codes) if pending == 2 else set())

    def test_receiptless_residual_charges_each_opaque_stop_one_pending_slot(self) -> None:
        stops = tuple(
            registration.RegistrationClaim(
                Finding("authority", "incomplete", code),
                "stop",
                "any",
                frozenset({Disposition.INCOMPLETE}),
            )
            for code in ("dns-timeout", "network-io-unavailable")
        )
        prior = registration.RegistrationClaim(
            Finding("authority", "failure", "lease-invalid"),
            "denial",
            "managed",
            frozenset({Disposition.INCOMPLETE, Disposition.FAILURE}),
        )
        cohort = (*stops, prior)
        patterns = Counter({frozenset(cohort): 2})
        for pending in (1, 2, 3):
            with self.subTest(pending=pending):
                result = registration._receiptless_residual(
                    cohort,
                    patterns,
                    registration._Budget(3, pending),
                    repeat(True, 4),
                )
                # Both stops need separate queries, but the prior failure can
                # share either. A third attempt cannot replace a pending slot.
                self.assertEqual(
                    result,
                    registration._IMPOSSIBLE_BUDGET
                    if pending == 1
                    else registration._Budget(1, pending - 2),
                )

    def test_opaque_pending_conflict_keeps_separate_aggregate_support_under_exhaustion(
        self,
    ) -> None:
        named = _finding("authority", "lease-invalid", "11.0.0.0/24")
        earlier = (
            named,
            _finding("authority", "lease-supported-by-apnic-irr", severity="info"),
            _finding("authority", "rdap-geofeed-media-type-missing", severity="warning"),
        )
        stops = tuple(
            _finding("authority", code, severity="incomplete")
            for code in (
                "dns-timeout",
                "network-io-unavailable",
                "invalid-whois-query",
                "malformed-rdap-network",
            )
        )
        lease_stop = _finding("authority", "lease-evidence-unavailable", severity="incomplete")
        for pending, reverse, forced in product((1, 2), (False, True), (False, True)):
            # Each ordinary stop can use any pending slot. The lease
            # interruption competes for one, while the failed and warning
            # slots independently support the retained contributors.
            rows = (*earlier, *stops, lease_stop)
            states = (*((1,) * pending), 3, 4)
            doc = _frame(
                "publication", states, ((pending + 1,),), (0,), rows[::-1] if reverse else rows
            )
            stages = object_fields(doc["stages"])
            stages["authority"] = wire.execution(
                "incomplete", "work-incomplete", len(states), len(states), 2
            )
            stages["publication"] = wire.execution("skipped", "authority-blocked", None, 0, 0)
            with (
                self.subTest(pending=pending, reverse=reverse, forced=forced),
                patch.object(registration, "_REGISTRATION_PROBES", 0 if forced else 4096),
            ):
                self.assert_handoff("publication", doc, None, earlier, invalid=True)

    def test_unbound_authority_receipts_still_constrain_joint_registration_evidence(self) -> None:
        a, b, c = "8.8.8.0/24", "9.9.9.0/24", "11.0.0.0/24"
        # Raw receipt slots have no known prefix ownership. Enumerate legal
        # assignments to the actual disposition/selection pairs independently.
        slot_types = ((1, False), (2, True), (3, False), (3, True))
        kinds = (
            ("lease-invalid", "failure"),
            ("plaintext-whois-url-binding", "info"),
            ("rdap-geofeed-media-type-missing", "warning"),
            ("dns-timeout", "incomplete"),
        )
        shapes = (
            ((0, 0), (1, 1)),
            ((0, 0), (0, 1)),
            ((0, 0), (1, 2)),
            ((0, 0), (0, 2)),
            ((0, 0), (1, 2), (2, 1)),
            ((0, 0), (1, 1), (1, 2)),
            ((0, 0), (0, 1), (1, 2)),
            ((0, 0), (1, 3)),
            ((0, 0), (0, 3), (1, 1)),
            ((0, 0), (1, 3), (2, 2)),
            ((0, 0), (1, 0)),
            ((0, 0), (1, 0), (2, 0)),
        )
        loss = _finding("authority", "deadline-exceeded", severity="incomplete")
        for count, reverse in product((2, 3), (False, True)):
            for slots, shape in product(combinations_with_replacement(slot_types, count), shapes):
                states = tuple(state for state, _ in slots)
                if 3 not in states or (any(kind == 3 for _, kind in shape) and 1 not in states):
                    continue
                rows = tuple(
                    _finding("authority", kinds[kind][0], (a, b, c)[owner], severity=kinds[kind][1])
                    for owner, kind in shape
                )
                records = tuple(i for i, (_, selected) in enumerate(slots) if selected)
                findings = (*rows, *((loss,) if 1 in states else ()))
                doc = _frame(
                    "publication",
                    states,
                    (records,) if records else (),
                    (0,) if records else (),
                    findings[::-1] if reverse else findings,
                )
                object_fields(doc["receipts"])["absent_sha256"] = sha256(
                    b"".join(
                        pack("!HH", i, 0) for i, slot in enumerate(slots) if slot == (3, False)
                    )
                ).hexdigest()
                stages = object_fields(doc["stages"])
                if 1 in states:
                    stages["authority"] = wire.execution(
                        "incomplete", "work-incomplete", count, count, count - states.count(1)
                    )
                if not records and 1 in states:
                    doc["discovery"] = None
                stages["publication"] = wire.execution("skipped", "authority-blocked", None, 0, 0)

                def allows(kind: int, slot: tuple[int, bool]) -> bool:
                    state, selected = slot
                    return state == 1 or (
                        state == 3
                        if kind == 0
                        else kind in (1, 2) and selected and (kind == 1 or state == 3)
                    )

                eligible = tuple(
                    frozenset(i for i, slot in enumerate(slots) if allows(kind, slot))
                    for _, kind in shape
                )
                conflicts = named_registration_disputed(
                    tuple(owner for owner, _ in shape), eligible
                )
                expected = (
                    *[row for i, row in enumerate(rows) if i not in conflicts],
                    *((loss,) if 1 in states else ()),
                )
                with self.subTest(slots=slots, shape=shape, reverse=reverse):
                    report = decode_report(wire.encode(doc), "publication", wire.REVISION)
                    self.assertCountEqual(
                        [f.document() for f in assess_report(report, None).findings], expected
                    )

    def test_unbound_mixed_registration_classes_agree_with_assignment_oracle(self) -> None:
        a, b = "8.8.8.0/24", "9.9.9.0/24"
        for states, stops, lease, owner, reverse in product(
            ((1, 3), (1, 1, 3), (1, 2, 3), (1, 3, 4)),
            (1, 2),
            ("lease-invalid", "leased-reference-missing"),
            (None, a, b),
            (False, True),
        ):
            slots = frozenset(range(len(states)))
            pending = frozenset(i for i, state in enumerate(states) if state == 1)
            negative = pending | {states.index(3)}
            tail = ("dns-timeout", "network-io-unavailable")[:stops]
            rows = (
                _finding("authority", "lease-does-not-cover-row", b),
                _finding("authority", lease),
                _finding("authority", "lease-supported-by-apnic-irr", severity="info"),
                _finding("authority", "lease-evidence-unavailable", severity="incomplete"),
                _finding("authority", "rdap-geofeed-media-type-missing", owner, severity="warning"),
                *(_finding("authority", code, severity="incomplete") for code in tail),
            )
            conflict = registration_disputed(
                (
                    (negative, None, False),
                    (
                        negative,
                        "missing" if lease == "leased-reference-missing" else "invalid",
                        False,
                    ),
                    (slots, "irr", False),
                    (pending, "unavailable", True),
                    (slots - {i for i, state in enumerate(states) if state == 2}, None, False),
                    *((pending, None, True) for _ in tail),
                ),
                len(states),
                len(pending),
                owners=tuple(row.get("prefix") for row in rows),
            )
            selected = tuple(sorted(slots - pending))
            doc = _frame("publication", states, (selected,), (0,), rows[::-1] if reverse else rows)
            stages = object_fields(doc["stages"])
            stages["authority"] = wire.execution(
                "incomplete", "work-incomplete", len(slots), len(slots), len(selected)
            )
            stages["publication"] = wire.execution("skipped", "authority-blocked", None, 0, 0)
            with self.subTest(
                states=states, stops=stops, lease=lease, owner=owner, reverse=reverse
            ):
                report = decode_report(wire.encode(doc), "publication", wire.REVISION)
                self.assertCountEqual(
                    [f.document() for f in assess_report(report, None).findings],
                    [row for i, row in enumerate(rows) if i not in conflict],
                )

    def test_unbound_pending_pressure_does_not_displace_an_independent_denial(self) -> None:
        codes = (
            "dns-timeout",
            "network-io-unavailable",
            "api-http-status",
            "tls-protocol-error",
            "invalid-whois-query",
            "malformed-rdap-network",
            "malformed-whois-response",
            "registry-selection-limit",
            "whois-body-limit",
            "dns-invalid-answer",
            "missing-whois-coverage",
            "whois-unavailable",
            "ambiguous-http-header",
            "dns-worker-unavailable",
            "http-header-limit",
            "tls-verification-failed",
            "invalid-gzip",
            "invalid-http-chunk",
            "invalid-http-framing",
            "invalid-http-header",
            "invalid-http-line",
        )
        for shape, count, reverse in product(
            ("double", "mixed", "many"), (3, 4, 5, 6, 12, 15, 16, 17, 21), (False, True)
        ):
            pending = count - int(shape == "double")
            named_codes = ("deadline-exceeded",) if shape == "mixed" else codes[:2]
            named = tuple(
                _finding("authority", code, f"11.{i}.0.0/24", severity="incomplete")
                for i in range(count)
                for code in named_codes
            )
            opaque = (
                ()
                if shape == "double"
                else tuple(
                    _finding("authority", code, severity="incomplete") for code in codes[:count]
                )
            )
            denial = _finding(
                "authority", "lease-invalid", "12.0.0.0/24" if shape == "double" else None
            )
            rows = (*named, *opaque, denial)
            states = (*((1,) * pending), 3, *((0,) * (count - pending)))
            doc = _frame(
                "publication", states, ((pending,),), (0,), rows[::-1] if reverse else rows
            )
            stages = object_fields(doc["stages"])
            stages["authority"] = wire.execution(
                "incomplete", "work-incomplete", len(states), pending + 1, 1
            )
            stages["publication"] = wire.execution("skipped", "authority-blocked", None, 0, 0)
            with self.subTest(shape=shape, count=count, reverse=reverse):
                self.assert_handoff("publication", doc, None, (denial,), invalid=True)
                report = decode_report(wire.encode(doc), "publication", wire.REVISION)
                self.assertEqual(
                    assess_report(report, None).terminal_problem, "terminal-finding-contradiction"
                )

    def test_unbound_stop_pressure_respects_spare_slots_and_earlier_cell_sharing(self) -> None:
        for kind, spare, reverse, forced in product(
            ("named", "opaque", "lease"), (None, 2, 3), (False, True), (False, True)
        ):
            stop_a = _finding(
                "authority",
                "dns-timeout",
                "8.8.8.0/24" if kind == "named" else None,
                severity="incomplete",
            )
            stop_b = _finding(
                "authority",
                "lease-evidence-unavailable" if kind == "lease" else "network-io-unavailable",
                "9.9.9.0/24" if kind == "named" else None,
                severity="incomplete",
            )
            denial = _finding("authority", "lease-invalid")
            rows = (stop_a, stop_b, denial)
            states = (1,) if spare is None else (1, spare)
            records = () if spare is None else ((1,),)
            doc = _frame(
                "publication",
                states,
                records,
                (0,) if records else (),
                rows[::-1] if reverse else rows,
            )
            if not records:
                doc["discovery"] = None
            stages = object_fields(doc["stages"])
            stages["authority"] = wire.execution(
                "incomplete", "work-incomplete", len(states), len(states), len(records)
            )
            stages["publication"] = wire.execution("skipped", "authority-blocked", None, 0, 0)
            with (
                self.subTest(kind=kind, spare=spare, reverse=reverse, forced=forced),
                patch.object(registration, "_REGISTRATION_SUBSETS", 0 if forced else 256),
                patch.object(registration, "_REGISTRATION_PROBES", 0 if forced else 4096),
            ):
                self.assert_handoff(
                    "publication",
                    doc,
                    None,
                    (denial,) if spare == 3 or kind == "opaque" else (),
                    invalid=True,
                )

    def test_unbound_receipt_pools_do_not_charge_local_conflicts_to_other_queries(self) -> None:
        for count, related, reverse in product((7, 8, 9, 24, 64, 98), (False, True), (False, True)):
            labels = tuple(f"11.{i}.0.0/24" for i in range(count))
            denials = tuple(_finding("authority", "lease-invalid", p) for p in labels)
            conflict = _finding("authority", "lease-no-route", labels[0])
            rows = (*denials, conflict) if related else denials
            doc = _frame(
                "publication",
                (3,) * count,
                (tuple(range(count)),),
                (0,),
                rows[::-1] if reverse else rows,
            )
            object_fields(doc["stages"])["publication"] = wire.execution(
                "skipped", "authority-blocked", None, 0, 0
            )
            with self.subTest(count=count, related=related, reverse=reverse):
                self.assert_handoff(
                    "publication", doc, None, denials[1:] if related else denials, invalid=related
                )
                if count == 8 and related:
                    for limit in ("_REGISTRATION_SUBSETS", "_REGISTRATION_PROBES"):
                        with patch.object(registration, limit, 0):
                            self.assert_handoff("publication", doc, None, denials[1:], invalid=True)

    def test_unbound_heterogeneous_receipt_pool_retains_its_independent_note(self) -> None:
        count = 8
        denials = tuple(
            _finding("authority", "lease-invalid", f"11.{i}.0.0/24") for i in range(count)
        )
        conflict = _finding("authority", "lease-no-route", "11.0.0.0/24")
        note = _finding("authority", "plaintext-whois-url-binding", "12.0.0.0/24", severity="info")
        for deficit, reverse in product((0, 1), (False, True)):
            states = (3,) * (count - deficit) + (2,) * (1 + deficit)
            rows = (*denials, conflict, note)
            doc = _frame(
                "publication",
                states,
                (tuple(range(len(states))),),
                (0,),
                rows[::-1] if reverse else rows,
            )
            object_fields(doc["stages"])["publication"] = wire.execution(
                "skipped", "authority-blocked", None, 0, 0
            )
            with self.subTest(deficit=deficit, reverse=reverse):
                kept = (note,) if deficit else (*denials[1:], note)
                self.assert_handoff("publication", doc, None, kept, invalid=True)

    def test_unbound_selection_needs_one_slot_with_both_disposition_and_incidence(self) -> None:
        denial = _finding("authority", "lease-invalid", "11.0.0.0/24")
        for subject, code in product(
            (None, "12.0.0.0/24"),
            ("rdap-geofeed-media-type-missing", "plaintext-whois-url-binding"),
        ):
            note = _finding(
                "authority",
                code,
                subject,
                severity="warning" if code.startswith("rdap") else "info",
            )
            doc = _frame("publication", (3, 2), ((1,),), (0,), (denial, note))
            object_fields(doc["receipts"])["absent_sha256"] = sha256(pack("!HH", 0, 0)).hexdigest()
            object_fields(doc["stages"])["publication"] = wire.execution(
                "skipped", "authority-blocked", None, 0, 0
            )
            invalid = note["severity"] == "warning"
            with self.subTest(subject=subject, code=code):
                self.assert_handoff(
                    "publication",
                    doc,
                    None,
                    (denial,) if invalid else (denial, note),
                    invalid=invalid,
                )

    def test_named_pending_conflicts_leave_an_earlier_independent_denial(self) -> None:
        labels = tuple(f"11.{i}.0.0/24" for i in range(5))
        inputs = _inputs(labels)
        first = _finding("authority", "lease-invalid", labels[1])
        other = _finding("authority", "lease-no-route", labels[3])
        stops = (
            _finding("authority", "dns-timeout", labels[0], severity="incomplete"),
            _finding("authority", "network-io-unavailable", labels[2], severity="incomplete"),
        )
        loss = _finding("authority", "receipt-evidence-unavailable", severity="incomplete")
        for extra, reverse in product((False, True), repeat=2):
            rows = (first, *stops, *((other,) if extra else ()))
            doc = _lookup_frame("publication", "authority", rows[::-1] if reverse else rows)
            object_fields(doc["stages"])["authority"] = wire.execution(
                "incomplete", "work-incomplete", 5, 2, 1
            )
            doc = object_fields(load_json(wire.unprojectable(doc)))
            with self.subTest(extra=extra, reverse=reverse):
                self.assert_handoff(
                    "publication", doc, inputs, (loss,) if extra else (first, loss), invalid=True
                )

    def test_registration_budget_exhaustion_qualifies_only_the_binding_dimension(self) -> None:
        a, b = "8.8.8.0/24", "9.9.9.0/24"
        scope = _inputs((a, b, "10.0.0.0/24", "10.0.1.0/24"))
        early = (
            _finding("authority", "lease-invalid", a),
            _finding("authority", "lease-no-route", b),
        )
        stops = (
            _finding("authority", "deadline-exceeded", b, severity="incomplete"),
            _finding("authority", "dns-timeout", severity="incomplete"),
            _finding("authority", "network-io-unavailable", severity="incomplete"),
        )
        missing = _finding("authority", "receipt-evidence-unavailable", severity="incomplete")
        doc = _lookup_frame("publication", "authority", (*early, *stops))
        object_fields(doc["stages"])["authority"] = wire.execution(
            "incomplete", "work-incomplete", 4, 4, 2
        )
        doc = object_fields(load_json(wire.unprojectable(doc)))
        for exhausted in (False, True):
            with (
                self.subTest(exhausted=exhausted),
                patch.object(registration, "_REGISTRATION_SUBSETS", 1 if exhausted else 256),
            ):
                report = decode_report(wire.encode(doc), "publication", wire.REVISION)
                self.assertEqual(
                    assess_report(report, scope).terminal_problem,
                    "terminal-finding-unverified"
                    if exhausted
                    else "terminal-finding-contradiction",
                )
                self.assert_handoff("publication", doc, scope, (*early, missing), invalid=True)

    def test_missing_authority_scope_does_not_remove_demonstrable_work_bounds(self) -> None:
        note = _finding("authority", "plaintext-whois-url-binding", severity="info")
        for attempted in (0, 1):
            doc = _lookup_frame("publication", "authority", (note,))
            object_fields(doc["stages"])["authority"] = wire.execution(
                "incomplete", "work-incomplete", 1, attempted, 0
            )
            report = decode_report(wire.unprojectable(doc), "publication", wire.REVISION)
            with self.subTest(attempted=attempted):
                self.assertEqual(
                    assess_report(report, None).terminal_problem is not None, attempted == 0
                )
                self.assertEqual(
                    any(f.code == note["code"] for f in assess_report(report, None).findings),
                    bool(attempted),
                )
        rows = (
            _finding("authority", "delegated-reference-missing", "8.8.8.0/24"),
            _finding("authority", "plaintext-whois-url-binding", "9.9.9.0/24", severity="info"),
        )
        for attempted in (1, 2):
            doc = _lookup_frame("publication", "authority", rows)
            object_fields(doc["stages"])["authority"] = wire.execution(
                "incomplete", "work-incomplete", 2, attempted, 0
            )
            report = decode_report(wire.unprojectable(doc), "publication", wire.REVISION)
            with self.subTest(attempted=attempted):
                self.assertEqual(
                    assess_report(report, None).terminal_problem is not None, attempted == 1
                )

    def test_unbound_zero_subset_budget_preserves_independent_denial(
        self,
    ) -> None:
        denial = _finding("authority", "lease-invalid", "8.8.8.0/24")
        deadline = _finding("authority", "deadline-exceeded", severity="incomplete")
        for count, reverse in product((2, 9), (False, True)):
            notes = tuple(
                _finding(
                    "authority", "plaintext-whois-url-binding", f"11.{i}.0.0/24", severity="info"
                )
                for i in range(count)
            )
            rows = (denial, deadline, *notes)
            doc = _frame("publication", (1, 3, 2), ((2,),), (0,), rows[::-1] if reverse else rows)
            stages = object_fields(doc["stages"])
            stages["authority"] = wire.execution("incomplete", "work-incomplete", 3, 3, 2)
            stages["publication"] = wire.execution("skipped", "authority-blocked", None, 0, 0)
            object_fields(doc["receipts"])["absent_sha256"] = sha256(pack("!HH", 1, 0)).hexdigest()
            with (
                self.subTest(count=count, reverse=reverse),
                patch.object(registration, "_REGISTRATION_SUBSETS", 0),
            ):
                report = decode_report(wire.encode(doc), "publication", wire.REVISION)
                assessment = assess_report(report, None)
                self.assertEqual(
                    assessment.terminal_problem,
                    # Nine different labels exceed the total of three attempts
                    # without even needing a search over their eligible slots.
                    None if count == 2 else "terminal-finding-contradiction",
                )
                self.assertCountEqual(
                    [finding.document() for finding in assessment.findings],
                    rows if count == 2 else (denial, deadline),
                )

    def test_projected_opaque_covering_lease_roles_share_only_eligible_queries(self) -> None:
        denial = Finding("authority", "failure", "lease-invalid")
        missing = Finding("authority", "failure", "leased-reference-missing")
        irr = Finding("authority", "info", "lease-supported-by-apnic-irr")
        for second_managed, reverse in product((False, True), repeat=2):
            failed = AuthoritySlot(Disposition.FAILURE)
            scope = AuthorityQueries(
                {},
                (
                    AuthorityQuery(Span.of(network("10.0.0.0/24")), True, False, False, failed),
                    AuthorityQuery(
                        Span.of(network("10.0.1.0/24")),
                        second_managed,
                        not second_managed,
                        False,
                        failed,
                    ),
                ),
                projected=True,
            )
            rows = (denial, missing, irr)
            with self.subTest(second_managed=second_managed, reverse=reverse):
                result = disputed_authority_operations(
                    rows[::-1] if reverse else rows,
                    Work(2, 2, 2),
                    scope,
                    lambda _: True,
                    aggregate=None,
                )
                self.assertEqual(result.incompatible, frozenset() if second_managed else set(rows))
                self.assertFalse(result.unverified)

    def test_receiptless_compatible_lease_answers_share_one_residual_attempt(self) -> None:
        support = (
            Finding("authority", "failure", "leased-reference-missing"),
            Finding("authority", "info", "lease-supported-by-apnic-irr"),
        )
        stops = (
            Finding("authority", "incomplete", "dns-timeout", "8.8.8.0/24"),
            Finding("authority", "incomplete", "network-io-unavailable", "9.9.9.0/24"),
        )
        for attempted, competing, reverse in product((1, 2, 3), (False, True), (False, True)):
            rows = (*support, *(stops if competing else stops[:1]))
            with self.subTest(attempted=attempted, competing=competing, reverse=reverse):
                result = disputed_authority_operations(
                    rows[::-1] if reverse else rows,
                    Work(5, attempted, attempted - 1),
                    None,
                    lambda _: True,
                    aggregate=None,
                )
                expected = set(rows) if attempted == 1 else set(stops) if competing else set()
                self.assertEqual(result.incompatible, expected)
                self.assertFalse(result.unverified)

    def test_opaque_covering_lease_claims_need_distinct_eligible_queries(self) -> None:
        labels = ("8.8.8.0/24", "10.0.0.0/24", "10.0.1.0/24")
        sibling = _finding("authority", "lease-does-not-cover-row", labels[0])
        # The exhaustive small-fixture matcher shares only the two support roles.
        claims: tuple[tuple[Role, str, str, frozenset[int]], ...] = (
            ("exclusive", "lease-invalid", "failure", frozenset({1, 3})),
            ("exclusive", "lease-no-route", "failure", frozenset({1, 3})),
            ("exclusive", "lease-evidence-unavailable", "incomplete", frozenset({1})),
            ("mismatch", "leased-reference-missing", "failure", frozenset({1, 3})),
            ("warning", "lease-supported-by-apnic-irr", "info", frozenset({1, 2, 3, 4})),
        )
        inputs = _inputs(labels)
        for states in combinations_with_replacement(range(5), 2):
            evaluated = tuple(i for i, state in enumerate((3, *states)) if state in {2, 3, 4})
            warning = (
                (_finding("authority", "owned-reference-undiscoverable", severity="warning"),)
                if 4 in states
                else ()
            )
            for cohort in (
                c for size in range(1, len(claims) + 1) for c in combinations(claims, size)
            ):
                rows = tuple(
                    _finding("authority", code, severity=severity)
                    for _, code, severity, _ in cohort
                )
                if len(evaluated) == 3 and any(row["severity"] == "incomplete" for row in rows):
                    continue  # The wire decoder already disallows this on a complete stage.
                positions = tuple(
                    (role, frozenset(i for i, state in enumerate(states) if state in eligible))
                    for role, _, _, eligible in cohort
                )
                disputed_indices = joint_disputed(positions)
                kept = tuple(row for i, row in enumerate(rows) if i not in disputed_indices)
                doc = _frame(
                    "publication", (3, *states), (evaluated,), (0,), (sibling, *warning, *rows)
                )
                stages = object_fields(doc["stages"])
                stages["publication"] = wire.execution("skipped", "authority-blocked", None, 0, 0)
                if 0 in states or 1 in states:
                    stages["authority"] = wire.execution(
                        "incomplete", "work-incomplete", 3, 3 - states.count(0), len(evaluated)
                    )
                    doc["outcome"] = "incomplete"
                with self.subTest(states=states, codes=tuple(row["code"] for row in rows)):
                    report = decode_report(wire.encode(doc), "publication", wire.REVISION)
                    codes = {row["code"] for row in rows}
                    self.assertCountEqual(
                        [
                            f.document()
                            for f in assess_report(report, inputs).findings
                            if f.code in codes
                        ],
                        kept,
                    )
                    if (
                        states in {(2, 3), (3, 3)}
                        and len(rows) == 2
                        and all(row["code"] in {"lease-invalid", "lease-no-route"} for row in rows)
                    ):
                        self.assert_handoff(
                            "publication",
                            doc,
                            inputs,
                            (sibling, *kept),
                            invalid=bool(disputed_indices),
                        )

    def test_opaque_no_irr_cannot_use_an_all_invalid_observation_set(self) -> None:
        inputs = _inputs(("100.64.0.0/24",))
        observed = "100.0.0.0/8"
        denial = _finding("authority", "lease-no-irr")
        lost = _finding("rpki", "finding-limit", severity="incomplete")
        missing = _finding("authority", "receipt-evidence-unavailable", severity="incomplete")
        for code, projected in product(("rpki-not-found", "rpki-invalid-length"), (False, True)):
            route = _finding("rpki", code, observed)
            doc = _frame("audit", (3,), ((0,),), (2,), (denial, route, lost))
            digest = sha256(f"{observed}\n".encode("ascii")).hexdigest()
            object_fields(doc["receipts"]).update(observed_sha256=digest, rpki_sha256=digest)
            invalid = projected and code != "rpki-not-found"
            kept: tuple[dict[str, str], ...] = (route, lost) if invalid else (denial, route, lost)
            if not projected:
                doc = object_fields(load_json(wire.unprojectable(doc)))
                kept += (missing,)
            with self.subTest(code=code, projected=projected):
                self.assert_handoff("audit", doc, inputs, kept, invalid=invalid)

    def test_named_registration_diagnoses_cannot_borrow_attempts_without_receipts(self) -> None:
        a, b = "8.8.8.0/24", "9.9.9.0/24"
        inputs = _inputs((a, b))
        missing = _finding("authority", "receipt-evidence-unavailable", severity="incomplete")
        extension = _finding("authority", "future-registration-advisory", b, severity="warning")
        first = _finding("authority", "lease-invalid", a)
        second = _finding("authority", "lease-no-route", b)
        for attempted, reverse in product((1, 2), (False, True)):
            rows = (first, second, extension)
            doc = _frame("publication", (1, 1), (), (), rows[::-1] if reverse else rows)
            doc["discovery"] = None
            stages = object_fields(doc["stages"])
            stages["authority"] = wire.execution("incomplete", "work-incomplete", 2, attempted, 0)
            stages["publication"] = wire.execution("skipped", "authority-blocked", None, 0, 0)
            doc = object_fields(load_json(wire.unprojectable(doc)))
            with self.subTest(attempted=attempted, reverse=reverse):
                kept = (missing, extension) if attempted == 1 else (*rows, missing)
                self.assert_handoff("publication", doc, inputs, kept, invalid=attempted == 1)

    def test_opaque_no_irr_requires_a_covering_route_on_an_eligible_hidden_query(self) -> None:
        inputs = _inputs(("100.64.0.0/24", "198.18.0.0/24", "210.0.0.0/24"))
        denial = _finding("authority", "lease-no-irr")
        loss = _finding("rpki", "report-size-limit", severity="incomplete")
        deadline = _finding("authority", "deadline-exceeded", severity="incomplete")
        routes = ("100.0.0.0/8", "198.16.0.0/12", "11.0.0.0/24", "2001:4860::/32")
        for states, route, lost, reverse in product(
            ((2, 3), (3, 2), (3, 3), (1, 3), (3, 1), (1, 1)), routes, (False, True), (False, True)
        ):
            rpki = _finding("rpki", "rpki-not-found", route)
            sibling = (rpki, *((loss,) if lost else ()), *((deadline,) if 1 in states else ()))
            rows = (denial, *sibling)
            selected = tuple(i for i, state in enumerate((*states, 2)) if state in {2, 3})
            doc = _frame("audit", (*states, 2), (selected,), (2,), rows[::-1] if reverse else rows)
            if 1 in states:
                object_fields(doc["stages"])["authority"] = wire.execution(
                    "incomplete", "work-incomplete", 3, 3, 3 - states.count(1)
                )
            digest = sha256(f"{route}\n".encode("ascii")).hexdigest()
            object_fields(doc["receipts"]).update(observed_sha256=digest, rpki_sha256=digest)
            expected = any(
                route == covering and state in {1, 3}
                for covering, state in zip(routes[:2], states, strict=True)
            )
            with self.subTest(states=states, route=route, lost=lost, reverse=reverse):
                self.assert_handoff(
                    "audit", doc, inputs, rows if expected else sibling, invalid=not expected
                )
                if states == (3, 3) and route == "11.0.0.0/24" and lost and not reverse:
                    missing = _finding(
                        "authority", "receipt-evidence-unavailable", severity="incomplete"
                    )
                    unprojected = object_fields(load_json(wire.unprojectable(doc)))
                    self.assert_handoff(
                        "audit", unprojected, inputs, (*rows, missing), invalid=False
                    )

    def test_registration_roles_share_only_compatible_query_attempts(self) -> None:
        a, b, hidden = "8.8.8.0/24", "9.9.9.0/24", "100.64.0.0/24"
        inputs = InputObligations.derive(
            frozenset(map(network, (a, hidden))),
            frozenset({network(b)}),
            f"{a},,,,\r\n{hidden},,,,\r\n".encode("ascii"),
            b'{"version":1,"delegations":["9.9.9.0/24"],"https_ports":[]}',
        )
        missing = _finding("authority", "receipt-evidence-unavailable", severity="incomplete")
        roles: tuple[tuple[dict[str, str], tuple[frozenset[int], str | None, bool]], ...] = (
            (
                _finding("authority", "owned-reference-undiscoverable", a, severity="warning"),
                (frozenset({0}), None, False),
            ),
            (
                _finding("authority", "deadline-exceeded", a, severity="incomplete"),
                (frozenset({0}), None, True),
            ),
            (
                _finding("authority", "plaintext-whois-url-binding", b, severity="info"),
                (frozenset({1}), None, False),
            ),
            (_finding("authority", "lease-invalid"), (frozenset({2}), "invalid", False)),
            (
                _finding("authority", "lease-supported-by-apnic-irr", severity="info"),
                (frozenset({2}), "irr", False),
            ),
            (
                _finding("authority", "dns-timeout", severity="incomplete"),
                (frozenset({2}), None, True),
            ),
            (
                _finding("authority", "delegated-reference-missing", b),
                (frozenset({1}), None, False),
            ),
        )
        modes: tuple[wire.Mode, ...] = ("audit", "publication")
        samples = (
            *(c for size in (2, 3, 4) for c in combinations(roles[:-1], size)),
            (*roles[:3], roles[-1]),
        )
        for mode, attempted, pending, reverse, cohort in product(
            modes, (1, 2, 3), (1, 2), (False, True), samples
        ):
            if pending > attempted:
                continue
            rows = tuple(row for row, _ in cohort)
            # If the only pending slot is already attributable to a compatible
            # named cohort, no opaque interruption can use it.
            named = {row["prefix"] for row in rows if "prefix" in row}
            eligible = tuple(
                (frozenset(), lease, stop)
                if row["code"] == "dns-timeout"
                and pending == 1
                and roles[1][0] in rows
                and len(named) <= attempted
                else (choices, lease, stop)
                for row, (choices, lease, stop) in cohort
            )
            expected = registration_disputed(eligible, attempted, pending)
            kept = tuple(row for i, row in enumerate(rows) if i not in expected)
            doc = _frame(mode, (1, 1, 1), (), (), rows[::-1] if reverse else rows)
            doc["discovery"] = None
            stages = object_fields(doc["stages"])
            stages["authority"] = wire.execution(
                "incomplete", "work-incomplete", 3, attempted, attempted - pending
            )
            stages["feeds" if mode == "audit" else "publication"] = wire.execution(
                "skipped", "authority-blocked", None, 0, 0
            )
            raw = wire.unprojectable(doc)
            with self.subTest(
                mode=mode,
                attempted=attempted,
                pending=pending,
                reverse=reverse,
                codes=tuple(row["code"] for row in rows),
            ):
                report = decode_report(raw, mode, wire.REVISION)
                self.assertCountEqual(
                    [f.document() for f in assess_report(report, inputs).findings], (*kept, missing)
                )
                if cohort == roles[:3]:
                    other: wire.Mode = "audit" if mode == "publication" else "publication"
                    sibling = _parser_class_frame(
                        other, ((0, 2), (1,)), (2, 2 if other == "audit" else 5)
                    )
                    self.assert_handoff(
                        mode,
                        object_fields(load_json(raw)),
                        inputs,
                        (*kept, missing),
                        invalid=bool(expected),
                        sibling=sibling,
                    )

    def test_opaque_covering_route_restriction_applies_during_joint_assignment(self) -> None:
        inputs = _inputs(("100.64.0.0/24", "198.18.0.0/24"))
        support = _finding("authority", "plaintext-whois-url-binding", severity="info")
        no_irr = _finding("authority", "lease-no-irr")
        unavailable = _finding("authority", "lease-evidence-unavailable", severity="incomplete")
        for route, reverse in product(("100.0.0.0/8", "198.16.0.0/12"), (False, True)):
            route_row = _finding("rpki", "rpki-not-found", route)
            rows = (no_irr, unavailable, support, route_row)
            doc = _frame("audit", (1, 3), ((1,),), (2,), rows[::-1] if reverse else rows)
            object_fields(doc["stages"])["authority"] = wire.execution(
                "incomplete", "work-incomplete", 2, 2, 1
            )
            digest = sha256(f"{route}\n".encode("ascii")).hexdigest()
            object_fields(doc["receipts"]).update(observed_sha256=digest, rpki_sha256=digest)
            invalid = route == "100.0.0.0/8"
            with self.subTest(route=route, reverse=reverse):
                self.assert_handoff(
                    "audit", doc, inputs, (support, route_row) if invalid else rows, invalid=invalid
                )

    def test_opaque_lease_uses_pending_queries_without_borrowing_named_work(self) -> None:
        missing = _finding("authority", "receipt-evidence-unavailable", severity="incomplete")
        unavailable = _finding("authority", "lease-evidence-unavailable", severity="incomplete")
        irr = _finding("authority", "lease-supported-by-apnic-irr", severity="info")
        for projected, occupied in product((False, True), (False, True)):
            label = "8.8.8.0/24" if occupied else "10.0.0.0/24"
            inputs = _inputs((label, "10.0.1.0/24"))
            deadline = _finding("authority", "deadline-exceeded", label, severity="incomplete")
            rows = (deadline, unavailable, irr) if occupied else (unavailable, irr)
            doc = _frame("publication", (1, 2), ((1,),), (0,), rows)
            stages = object_fields(doc["stages"])
            stages["authority"] = wire.execution("incomplete", "work-incomplete", 2, 2, 1)
            stages["publication"] = wire.execution("skipped", "authority-blocked", None, 0, 0)
            kept: tuple[dict[str, str], ...] = (deadline, irr) if occupied else rows
            if not projected:
                doc = object_fields(load_json(wire.unprojectable(doc)))
                kept += (missing,)
            with self.subTest(projected=projected, occupied=occupied):
                self.assert_handoff("publication", doc, inputs, kept, invalid=occupied)

    def test_opaque_lease_denial_can_precede_an_interruption_of_the_same_query(self) -> None:
        label = "10.0.0.0/24"
        denial = _finding("authority", "lease-invalid")
        timeout = _finding("authority", "dns-timeout", severity="incomplete")
        missing = _finding("authority", "receipt-evidence-unavailable", severity="incomplete")
        for projected in (False, True):
            doc = _lookup_frame("publication", "authority", (denial, timeout))
            object_fields(doc["stages"])["authority"] = wire.execution(
                "incomplete", "work-incomplete", 1, 1, 0
            )
            object_fields(doc["receipts"])["authority"] = _b64(b"\x01")
            kept: tuple[dict[str, str], ...] = (
                (denial, timeout) if projected else (denial, timeout, missing)
            )
            if not projected:
                doc = object_fields(load_json(wire.unprojectable(doc)))
            with self.subTest(projected=projected):
                self.assert_handoff("publication", doc, _inputs((label,)), kept, invalid=False)

    def test_one_covering_lease_cannot_report_competing_denials(self) -> None:
        causes = (
            "lease-invalid",
            "lease-no-route",
            "lease-no-irr",
            "lease-evidence-unavailable",
            "leased-reference-missing",
            "lease-supported-by-apnic-irr",
        )
        modes: tuple[wire.Mode, ...] = ("audit", "publication")
        for mode, prefix, projected, first, second in product(
            modes,
            ("8.8.8.0/24", "2400:7060:101::/48"),
            (False, True),
            (0, 1, 2, 3),
            (0, 1, 2, 3, 4, 5),
        ):
            # A separate narrower foreign registration can fail coverage even
            # when the one covering lease has a different result.
            narrow = _finding("authority", "lease-does-not-cover-row", prefix)
            covering = "8.8.8.0/23" if ":" not in prefix else "2400:7060:100::/47"
            rpki = (_finding("rpki", "rpki-not-found", covering),) if mode == "audit" else ()
            kinds = ("failure", "failure", "failure", "incomplete", "failure", "info")
            left = _finding("authority", causes[first], prefix, severity=kinds[first])
            right = _finding("authority", causes[second], prefix, severity=kinds[second])
            interrupted = 3 in {first, second}
            rows = (*rpki, narrow, left, right)
            doc = _frame(
                mode,
                (1 if interrupted else 3,),
                () if interrupted else ((0,),),
                () if interrupted else (2 if mode == "audit" else 0,),
                rows,
            )
            stages = object_fields(doc["stages"])
            if mode == "audit":
                digest = sha256(f"{covering}\n".encode("ascii")).hexdigest()
                object_fields(doc["receipts"]).update(observed_sha256=digest, rpki_sha256=digest)
            if interrupted:
                doc["discovery"] = None
                stages["authority"] = wire.execution("incomplete", "work-incomplete", 1, 1, 0)
            if mode == "publication" or interrupted:
                stages["feeds" if mode == "audit" else "publication"] = wire.execution(
                    "skipped", "authority-blocked", None, 0, 0
                )
            if not projected:
                doc = object_fields(load_json(wire.unprojectable(doc)))
            conflict = first != second
            kept = (*rpki, narrow, *((left,) if not conflict else ()))
            if not projected:
                kept += (
                    _finding("authority", "receipt-evidence-unavailable", severity="incomplete"),
                )
            # Only the direct receipt assertion is repeated for all combinations;
            # issue writes are sampled in each mode/family below.
            inputs = _inputs((prefix,))
            with self.subTest(
                mode=mode, prefix=prefix, projected=projected, first=first, second=second
            ):
                decoded = decode_report(wire.encode(doc), mode, wire.REVISION)
                self.assertCountEqual(
                    [f.document() for f in assess_report(decoded, inputs).findings], kept
                )
                if first == 0 and second in (0, 1):
                    self.assert_handoff(mode, doc, inputs, kept, invalid=conflict)

    def test_no_irr_requires_not_found_only_after_a_complete_bound_route_audit(self) -> None:
        prefix = "8.8.8.0/24"
        denial = _finding("authority", "lease-no-irr", prefix)
        other_route = _finding("rpki", "rpki-invalid-length", "12.0.0.0/24")
        for context in (
            "not-found",
            "interrupted",
            "stripped",
            "route-loss",
            "unrelated-loss",
            "no-receipts",
            "disjoint",
            "disjoint-interrupted",
            "disjoint-route-loss",
            "invalid-cover-route-loss",
            "not-found-cover-route-loss",
        ):
            with self.subTest(context=context):
                first_route = "11.0.0.0/24" if context.startswith("disjoint") else "8.8.8.0/23"
                contexts: dict[str, tuple[dict[str, str], ...]] = {
                    "not-found": (_finding("rpki", "rpki-not-found", first_route),),
                    "disjoint": (_finding("rpki", "rpki-not-found", first_route),),
                    "interrupted": (
                        _finding("rpki", "dns-timeout", first_route, severity="incomplete"),
                    ),
                    "disjoint-interrupted": (
                        _finding("rpki", "dns-timeout", first_route, severity="incomplete"),
                    ),
                    "route-loss": (_finding("rpki", "finding-limit", severity="incomplete"),),
                    "disjoint-route-loss": (
                        _finding("rpki", "rpki-invalid-asn", first_route),
                        _finding("rpki", "finding-limit", severity="incomplete"),
                    ),
                    "invalid-cover-route-loss": (
                        _finding("rpki", "rpki-invalid-asn", first_route),
                        _finding("rpki", "report-size-limit", severity="incomplete"),
                    ),
                    "not-found-cover-route-loss": (
                        _finding("rpki", "rpki-not-found", first_route),
                        _finding("rpki", "report-size-limit", severity="incomplete"),
                    ),
                    "unrelated-loss": (
                        _finding("authority", "report-size-limit", severity="incomplete"),
                    ),
                }
                extra = contexts.get(context, ())
                doc = _frame("audit", (3,), ((0,),), (2,), (denial, other_route, *extra))
                object_fields(doc["observations"])["prefixes"] = 2
                receipts = object_fields(doc["receipts"])
                receipts["observed_sha256"] = sha256(
                    f"{first_route}\n12.0.0.0/24\n".encode("ascii")
                ).hexdigest()
                if context.endswith("interrupted"):
                    object_fields(doc["stages"])["rpki"] = wire.execution(
                        "incomplete", "work-incomplete", 2, 2, 1
                    )
                    receipts["rpki_sha256"] = sha256(b"12.0.0.0/24\n").hexdigest()
                else:
                    object_fields(doc["stages"])["rpki"] = wire.complete(2)
                    receipts["rpki_sha256"] = receipts["observed_sha256"]
                if context == "no-receipts":
                    doc = object_fields(load_json(wire.unprojectable(doc)))
                    extra += (
                        _finding(
                            "authority", "receipt-evidence-unavailable", severity="incomplete"
                        ),
                    )
                contradiction = context in {
                    "stripped",
                    "unrelated-loss",
                    "invalid-cover-route-loss",
                } or context.startswith("disjoint")
                kept = (other_route, *extra, *((denial,) if not contradiction else ()))
                self.assert_handoff(
                    "audit", doc, wire.MANAGED_OBLIGATIONS, kept, invalid=contradiction
                )

    def test_cached_exact_route_diagnoses_qualify_indirect_lease_claims(self) -> None:
        prefix = "8.8.8.0/24"
        covering = _finding("rpki", "rpki-not-found", "8.8.8.0/23")
        narrow = _finding("authority", "lease-does-not-cover-row", prefix)
        for exact, keep_case, projected in product(
            ("rpki-not-found", "rpki-invalid-asn"),
            ("lease-no-route", "lease-no-irr", "lease-invalid", "lease-supported-by-apnic-irr"),
            (False, True),
        ):
            cause = _finding("rpki", exact, prefix)
            lease = _finding(
                "authority",
                keep_case,
                prefix,
                severity="info" if keep_case == "lease-supported-by-apnic-irr" else "failure",
            )
            doc = _frame("audit", (3,), ((0,),), (2,), (cause, covering, narrow, lease))
            object_fields(doc["observations"])["prefixes"] = 2
            object_fields(doc["stages"])["rpki"] = wire.complete(2)
            digest = sha256(b"8.8.8.0/23\n8.8.8.0/24\n").hexdigest()
            object_fields(doc["receipts"]).update(observed_sha256=digest, rpki_sha256=digest)
            contradiction = projected and (
                keep_case == "lease-no-route"
                or (
                    exact == "rpki-invalid-asn"
                    and keep_case in {"lease-no-irr", "lease-supported-by-apnic-irr"}
                )
            )
            kept = (cause, covering, narrow, *((lease,) if not contradiction else ()))
            if not projected:
                doc = object_fields(load_json(wire.unprojectable(doc)))
                kept += (
                    _finding("authority", "receipt-evidence-unavailable", severity="incomplete"),
                )
            with self.subTest(exact=exact, keep_case=keep_case, projected=projected):
                self.assert_handoff(
                    "audit", doc, wire.MANAGED_OBLIGATIONS, kept, invalid=contradiction
                )

    def test_observed_exact_route_excludes_no_route_even_after_rpki_timeout(self) -> None:
        for (prefix, covering), projected, exact in product(
            (("8.8.8.0/24", "8.8.8.0/23"), ("2400:7060:101::/48", "2400:7060:100::/47")),
            (False, True),
            (False, True),
        ):
            origin = prefix if exact else covering
            timeout = _finding("rpki", "dns-timeout", origin, severity="incomplete")
            denial = _finding("authority", "lease-no-route", prefix)
            sibling = _finding("authority", "lease-does-not-cover-row", prefix)
            for order in ((timeout, denial, sibling), (sibling, denial, timeout)):
                doc = _frame("audit", (3,), ((0,),), (2,), order)
                object_fields(doc["stages"])["rpki"] = wire.execution(
                    "incomplete", "work-incomplete", 1, 1, 0
                )
                object_fields(doc["receipts"]).update(
                    observed_sha256=sha256(f"{origin}\n".encode("ascii")).hexdigest(),
                    rpki_sha256=sha256(b"").hexdigest(),
                )
                contradiction = exact and projected
                kept = (timeout, sibling, *((denial,) if not contradiction else ()))
                if not projected:
                    doc = object_fields(load_json(wire.unprojectable(doc)))
                    kept += (
                        _finding(
                            "authority", "receipt-evidence-unavailable", severity="incomplete"
                        ),
                    )
                with self.subTest(origin=origin, exact=exact, projected=projected):
                    self.assert_handoff(
                        "audit", doc, _inputs((prefix,)), kept, invalid=contradiction
                    )

    def test_line_endings_use_url_class_and_keep_unrelated_diagnostics(self) -> None:
        a, b, c = "8.8.8.0/24", "9.9.9.0/24", "11.0.0.0/24"
        inputs = InputObligations.derive(
            frozenset(map(network, (a, c))),
            frozenset({network(b)}),
            f"{a},,,,\r\n{c},,,,\r\n".encode("ascii"),
            b'{"version":1,"delegations":["9.9.9.0/24"],"https_ports":[]}',
        )
        separate = ((0,), (1,), (2,))
        sibling = _parser_class_frame("publication", separate, (2, 5, 2))
        status = _finding("feeds", "feed-http-status", c)
        collision = _finding("authority", "managed-and-delegated-reference-collision")
        absent = _finding("authority", "receipt-evidence-unavailable", severity="incomplete")
        for collides, receipt, label, severity in product(
            (False, True), (False, True), (a, b), ("warning", "failure")
        ):
            rows: tuple[dict[str, str], ...] = (
                status,
                _finding(
                    "feeds",
                    "lf-line-ending"
                    if severity == "warning"
                    else "fetched-publication-requires-crlf",
                    label,
                    severity=severity,
                ),
            )
            state = 4 if severity == "warning" else 3
            if collides:
                rows = (*rows, collision)
            links = ((0, 1), (2,)) if collides else separate
            states = (state, 3) if collides else (state, state, 3)
            document = _parser_class_frame("audit", links, states, rows)
            if not receipt:
                document = object_fields(load_json(wire.unprojectable(document)))
            unsupported = (severity == "warning" and (collides or (receipt and label == a))) or (
                severity == "failure" and receipt and not collides and label == b
            )
            kept = (rows[0], *rows[2:]) if unsupported else rows
            if not receipt:
                kept = (*kept, absent)
            with self.subTest(collides=collides, receipt=receipt, label=label, severity=severity):
                self.assert_handoff(
                    "audit", document, inputs, kept, invalid=unsupported, sibling=sibling
                )

    def test_line_ending_warning_and_deadline_need_a_compatible_parser_owner(self) -> None:
        a, b = "8.8.8.0/24", "9.9.9.0/24"
        lf = Finding("feeds", "warning", "lf-line-ending", a)
        for other, states, eligible in product(
            (a, b), ((1,), (1, 1), (1, 4), (4, 1)), (False, True)
        ):
            deadline = Finding("feeds", "incomplete", "deadline-exceeded", other)
            # Group 0 is exclusively delegated, group 1 (when present) managed.
            links: tuple[GroupSelection, ...] = (
                GroupSelection(0, 0, 0, True),
                GroupSelection(1, 0, 0, True),
            )
            if len(states) > 1:
                links += (
                    GroupSelection(int(other == b) if eligible else int(other == a), 0, 1, False),
                )
            receipts = Receipts(
                1, (Disposition.COMPLETE,) * 2, links, tuple(map(Disposition, states)), "0" * 64
            )
            roles: tuple[tuple[FeedRole, str | None, frozenset[int]], ...] = (
                ("ordinary", a, frozenset({0})),
                (
                    "deadline",
                    other,
                    frozenset(
                        i for i, state in enumerate(states) if state == 1 and (i == 0 or eligible)
                    ),
                ),
            )
            expected = frozenset((lf, deadline)[i] for i in feed_disputed(roles))
            for order in ((lf, deadline), (deadline, lf)):
                with self.subTest(other=other, states=states, eligible=eligible, order=order):
                    result = disputed_group_findings(
                        order,
                        Work(len(states), len(states), states.count(4)),
                        receipts,
                        {a: 0, b: 1},
                        feeds=True,
                    )
                    self.assertEqual(result.incompatible, expected)
                    self.assertFalse(result.unverified)

    def assert_handoff(
        self,
        mode: wire.Mode,
        document: wire.Object,
        inputs: InputObligations | None,
        kept: tuple[dict[str, str], ...],
        *,
        invalid: bool,
        sibling: wire.Object | None = None,
    ) -> None:
        raw = wire.encode(document)
        status = {"failure": 1, "incomplete": 2, "warning": 0}[str(document["outcome"])]
        with patch.object(live_checks, "_stderr") as diagnostics:
            forwarded = live_checks._validated_report(
                wire.child_output(raw),
                mode,
                wire.REVISION,
                status,
                obligations=inputs,
                audit_window=wire.ATTEMPT,
                run=wire.BINDING,
            ).line
        self.assertEqual(forwarded, wire.forwarded(document))
        received = decode_report(forwarded, mode, wire.REVISION, run=wire.BINDING)
        self.assertCountEqual(
            [finding.document() for finding in assess_report(received, inputs).findings], kept
        )
        other_mode: wire.Mode = "publication" if mode == "audit" else "audit"
        count = len(inputs.required_prefixes) if inputs is not None else 1
        if sibling is None and inputs is None:
            stage, code = (
                ("feeds", "feed-http-status")
                if other_mode == "audit"
                else ("publication", "publication-http-status")
            )
            sibling = _frame(other_mode, (2,), ((0,),), (3,), (_finding(stage, code),))
        other_doc = (
            sibling
            if sibling is not None
            else _frame(other_mode, (2,) * count, (tuple(range(count)),), (2,))
        )
        other = wire.forwarded(other_doc)
        other_report = decode_report(other, other_mode, wire.REVISION, run=wire.BINDING)
        pair = (forwarded, other) if mode == "audit" else (other, forwarded)
        reports = (received, other_report) if mode == "audit" else (other_report, received)
        recovery = issues.decide_recovery(*reports, obligations=inputs, window=wire.ATTEMPT)
        self.assertEqual(recovery.decision, "invalid-evidence" if invalid else "attention")
        client = Mock()
        client.find.return_value = _OPEN
        with patch.object(issues, "revision_obligations", return_value=inputs):
            self.assertEqual(
                issues.update(client, lambda: wire.ATTEMPT, *pair, wire.REVISION, run=wire.BINDING),
                "updated",
            )
        client.write.assert_called_once()
        expected = {
            f"- `{mode}/{row['stage']}`: `{row['code']}`"
            + (f" (`{row['prefix']}`)" if "prefix" in row else "")
            # These fixtures have at most one discovery, not a refreshed failure.
            + (
                " (observed)"
                if (row["stage"], row["severity"]) == ("publication", "failure")
                else f" ({row['severity']})"
            )
            for row in kept
            if row["severity"] != "info"  # Informational evidence is not rendered in issues.
        }
        payload = client.write.call_args.args[1]
        self.assertEqual(payload["state"], "open")
        adapter = "\n".join(call.args[0] for call in diagnostics.call_args_list)
        for output in (payload["body"], adapter) if invalid else (payload["body"],):
            self.assertEqual(
                {
                    line
                    for line in output.splitlines()
                    if line.startswith(f"- `{mode}/") and "`: `" in line
                },
                expected,
            )

    def test_audit_failed_groups_require_joint_assignment_and_keep_a_disjoint_sibling(self) -> None:
        labels = ("8.8.8.0/24", "9.9.9.0/24", "11.0.0.0/24")
        inputs = _inputs(labels)
        for other in ("fetched-invalid-prefix", "feed-http-status"):
            for links in (((0, 1), (2,), (2,)), ((0,), (1,), (2,))):
                rows = tuple(
                    _finding("feeds", code, label)
                    for code, label in zip(
                        ("feed-http-status", other, "fetched-invalid-country"), labels, strict=True
                    )
                )
                choices = tuple(
                    frozenset(g for g, owners in enumerate(links) if i in owners)
                    for i in range(len(labels))
                )
                unsupported = disputed(choices)
                kept = tuple(row for i, row in enumerate(rows) if i not in unsupported)
                for ordered in (rows, (*reversed(rows), rows[0])):
                    with self.subTest(links=links, codes=[row["code"] for row in ordered]):
                        self.assert_handoff(
                            "audit",
                            _frame("audit", (2, 2, 2), links, (3, 3, 3), ordered),
                            inputs,
                            kept,
                            invalid=bool(unsupported),
                        )

    def test_publication_terminal_failures_and_mismatch_warning_share_only_compatible_work(
        self,
    ) -> None:
        scope = wire.MANAGED_OBLIGATIONS
        mismatch = _finding("publication", "publication-byte-mismatch")
        status = _finding("publication", "publication-http-status")
        warning = _finding("publication", "deadline-exceeded", severity="warning")
        for count, findings, kept in (
            (1, (status, mismatch), ()),
            (2, (status, mismatch), (status, mismatch)),
            (1, (mismatch, warning), (mismatch, warning)),
            (2, (status, mismatch, warning), (status, mismatch, warning)),
            (1, (status, status), (status,)),
        ):
            with self.subTest(count=count, codes=[f["code"] for f in findings]):
                doc = _frame("publication", (2,), ((0,),) * count, (3,) * count, findings)
                self.assert_handoff("publication", doc, scope, kept, invalid=not kept)

    def test_publication_parse_warning_requires_byte_mismatch_or_retention(self) -> None:
        status = _finding("publication", "publication-http-status")
        mismatch = _finding("publication", "publication-byte-mismatch")
        for code in ("deadline-exceeded", "managed-row-count-limit"):
            warning = _finding("publication", code, severity="warning")
            for stage, evidence, supported in (
                ("publication", None, False),
                ("publication", "publication-byte-mismatch", True),
                ("publication", "finding-limit", True),
                ("authority", "finding-limit", False),
            ):
                with self.subTest(code=code, stage=stage, evidence=evidence):
                    extra = (
                        ()
                        if evidence is None
                        else (mismatch,)
                        if evidence == mismatch["code"]
                        else (_finding(stage, evidence, severity="incomplete"),)
                    )
                    rows = (status, *extra, warning)
                    doc = _frame("publication", (2,), ((0,), (0,)), (3, 3), rows)
                    self.assert_handoff(
                        "publication",
                        doc,
                        wire.MANAGED_OBLIGATIONS,
                        rows if supported else rows[:-1],
                        invalid=not supported,
                    )

    def test_group_interruptions_require_an_eligible_attempt(self) -> None:
        a, b = "8.8.8.0/24", "9.9.9.0/24"
        modes: tuple[tuple[wire.Mode, str, str], ...] = (
            ("audit", "feeds", "feed-http-status"),
            ("publication", "publication", "publication-http-status"),
        )
        for mode, stage, failure_code in modes:
            failure = _finding(stage, failure_code, a)
            for code, label, state, supported in (
                ("http-timeout", a, 1, False),
                ("http-timeout", b, 1, True),
                ("dns-timeout", a, 1, False),
                ("dns-timeout", b, 1, True),
                ("tls-verification-failed", None, 0, False),
                ("tls-verification-failed", None, 1, True),
                ("future-transport-error", a, 1, False),
                ("future-transport-error", None, 1, True),
                ("network-io-unavailable", None, 1, True),
                ("network-io-unavailable", None, 0, False),
                ("deadline-exceeded", a, 1, False),
                ("deadline-exceeded", None, 0, True),
                ("authority-selection-mismatch", None, 0, False),
                *(
                    (
                        ("main-reference-ipc-timeout", None, 0, False),
                        ("publication-final-check-unavailable", None, 0, True),
                    )
                    if mode == "publication"
                    else ()
                ),
            ):
                with self.subTest(mode=mode, code=code, label=label, state=state):
                    interrupted = _finding(stage, code, label, severity="incomplete")
                    rows = (failure, interrupted)
                    doc = _frame(mode, (2, 2), ((0,), (1,)), (3, state), rows)
                    object_fields(doc["stages"])[stage] = wire.execution(
                        "incomplete", "work-incomplete", 2, 1 + state, 1
                    )
                    self.assert_handoff(
                        mode,
                        doc,
                        _inputs((a, "10.0.0.0/24" if label is None else b)),
                        rows if supported else (failure,),
                        invalid=not supported,
                    )

    def test_selection_mismatch_precedes_any_group_attempt(self) -> None:
        modes: tuple[tuple[wire.Mode, str], ...] = (
            ("audit", "feeds"),
            ("publication", "publication"),
        )
        for mode, stage in modes:
            with self.subTest(mode=mode):
                guard = _finding(stage, "authority-selection-mismatch", severity="incomplete")
                doc = _frame(mode, (2,), ((0,),), (0,), (guard,))
                object_fields(doc["stages"])[stage] = wire.execution(
                    "incomplete", "work-incomplete", 1, 0, 0
                )
                self.assert_handoff(mode, doc, wire.MANAGED_OBLIGATIONS, (guard,), invalid=False)

    def test_feed_warning_and_deadline_share_only_a_common_owner_and_assignment(self) -> None:
        a, b = "8.8.8.0/24", "9.9.9.0/24"
        note = _finding("feeds", "omitted-fields", a, severity="warning")
        dns = _finding("feeds", "dns-timeout", severity="incomplete")
        for links, label, early in (
            (((0, 1),), a, ()),
            (((0, 1),), b, ()),
            (((0,), (1,)), a, (dns,)),
            (((0,), (1,)), b, (dns,)),
            (((0,), (1,), (2,)), b, (dns,)),
        ):
            with self.subTest(links=links, label=label):
                prefixes = (a, b, "10.0.0.0/24")
                deadline = _finding("feeds", "deadline-exceeded", label, severity="incomplete")
                rows = (note, deadline, *early)
                # Keep a hidden selection on an existing URL unless it is the spare URL.
                attached = links if len(links) == 3 else (*links[:-1], (*links[-1], 2))
                roles: tuple[tuple[FeedRole, str | None, frozenset[int]], ...] = (
                    ("ordinary", a, frozenset(i for i, group in enumerate(links) if 0 in group)),
                    (
                        "deadline",
                        label,
                        frozenset(
                            i for i, group in enumerate(links) if prefixes.index(label) in group
                        ),
                    ),
                )
                if early:
                    roles = (*roles, ("early", None, frozenset(range(len(links)))))
                disputes = feed_disputed(roles)
                doc = _frame("audit", (2, 2, 2), attached, (1,) * len(links), rows)
                object_fields(doc["stages"])["feeds"] = wire.execution(
                    "incomplete", "work-incomplete", len(links), len(links), 0
                )
                self.assert_handoff(
                    "audit",
                    doc,
                    _inputs(prefixes),
                    tuple(row for i, row in enumerate(rows) if i not in disputes),
                    invalid=bool(disputes),
                )
                doc["findings"] = list(reversed(rows))
                decoded = decode_report(wire.encode(doc), "audit", wire.REVISION)
                self.assertCountEqual(
                    [f.document() for f in assess_report(decoded, _inputs(prefixes)).findings],
                    [row for i, row in enumerate(rows) if i not in disputes],
                )

    def test_disputed_deadline_does_not_erase_independent_parse_warning(self) -> None:
        a, b = "8.8.8.0/24", "9.9.9.0/24"
        inputs = _inputs((a, b))
        warning = _finding("feeds", "omitted-fields", a, severity="warning")
        deadline = _finding("feeds", "deadline-exceeded", a, severity="incomplete")
        for states, links in (
            ((4, 1), ((0,), (0, 1))),
            ((1,), ((0, 1),)),
            ((1, 1), ((0,), (0, 1))),
            ((4, 1, 1), ((0,), (0, 1), (1,))),
        ):
            for label, named in ((a, 0), (b, 1)):
                interrupted = _finding("feeds", "dns-timeout", label, severity="incomplete")
                claims = (warning, deadline, interrupted)
                roles: tuple[tuple[FeedRole, str | None, frozenset[int]], ...] = (
                    ("ordinary", a, frozenset(i for i, group in enumerate(links) if 0 in group)),
                    (
                        "deadline",
                        a,
                        frozenset(
                            i for i, group in enumerate(links) if 0 in group and states[i] == 1
                        ),
                    ),
                    (
                        "early",
                        label,
                        frozenset(
                            i for i, group in enumerate(links) if named in group and states[i] == 1
                        ),
                    ),
                )
                disputes = feed_disputed(roles)
                kept = tuple(row for i, row in enumerate(claims) if i not in disputes)
                for rows in (claims, claims[::-1]):
                    with self.subTest(states=states, label=label, order=rows[0]["code"]):
                        doc = _frame("audit", (2, 2), links, states, rows)
                        object_fields(doc["stages"])["feeds"] = wire.execution(
                            "incomplete",
                            "work-incomplete",
                            len(states),
                            len(states),
                            states.count(4),
                        )
                        self.assert_handoff("audit", doc, inputs, kept, invalid=bool(disputes))

    def test_overlapping_feed_conflicts_keep_only_the_disconnected_sibling(self) -> None:
        a, b, c = "8.8.8.0/24", "9.9.9.0/24", "11.0.0.0/24"
        warnings = (
            _finding("feeds", "omitted-fields", a, severity="warning"),
            _finding("feeds", "noncanonical-ipv6", b, severity="warning"),
        )
        deadline = _finding("feeds", "deadline-exceeded", a, severity="incomplete")
        dns = _finding("feeds", "dns-timeout", a, severity="incomplete")
        sibling = _finding("feeds", "feed-http-status", c)
        for pending in ((0,), (0, 1)):
            links = (pending, (0, 1), (2,))
            states = (1, 4, 3)
            roles: tuple[tuple[FeedRole, str | None, frozenset[int]], ...] = (
                ("ordinary", a, frozenset({0, 1})),
                ("ordinary", b, frozenset(i for i, group in enumerate(links) if 1 in group)),
                ("deadline", a, frozenset({0})),
                ("early", a, frozenset({0})),
                ("early", c, frozenset({2})),
            )
            self.assertEqual(feed_disputed(roles), {0, 1, 2, 3})
            rows = (*warnings, deadline, dns, sibling)
            for order in (rows, rows[::-1]):
                with self.subTest(pending=pending, first=order[0]["code"]):
                    doc = _frame("audit", (2, 2, 2), links, states, order)
                    object_fields(doc["stages"])["feeds"] = wire.execution(
                        "incomplete", "work-incomplete", 3, 3, 2
                    )
                    self.assert_handoff("audit", doc, _inputs((a, b, c)), (sibling,), invalid=True)

    def test_two_feed_warnings_agree_with_joint_assignment_oracle(self) -> None:
        prefixes = ("8.8.8.0/24", "9.9.9.0/24")
        inputs = _inputs(prefixes)
        group_options = tuple(product(((0,), (0, 1), (1,)), (1, 4)))
        for size in (1, 2, 3):
            for choices in combinations_with_replacement(group_options, size):
                links, states = zip(*choices, strict=True)
                if 1 not in states or {i for group in links for i in group} != {0, 1}:
                    continue
                for deadlines, dns in product(((0,), (1,), (0, 1)), (0, 1)):
                    records: tuple[tuple[FeedRole, str, int], ...] = (
                        ("ordinary", "omitted-fields", 0),
                        ("ordinary", "noncanonical-ipv6", 1),
                        *(("deadline", "deadline-exceeded", i) for i in deadlines),
                        ("early", "dns-timeout", dns),
                    )
                    roles = tuple(
                        (
                            role,
                            prefixes[i],
                            frozenset(
                                g
                                for g, (members, state) in enumerate(choices)
                                if i in members and (state == 1 or role == "ordinary")
                            ),
                        )
                        for role, _, i in records
                    )
                    disputes = feed_disputed(roles)
                    rows = tuple(
                        _finding(
                            "feeds",
                            code,
                            prefixes[i],
                            severity="warning" if role == "ordinary" else "incomplete",
                        )
                        for role, code, i in records
                    )
                    kept = [row for i, row in enumerate(rows) if i not in disputes]
                    for order in (rows, rows[::-1]):
                        with self.subTest(
                            choices=choices, deadlines=deadlines, dns=dns, reversed=order != rows
                        ):
                            doc = _frame("audit", (2, 2), links, states, order)
                            object_fields(doc["stages"])["feeds"] = wire.execution(
                                "incomplete", "work-incomplete", size, size, states.count(4)
                            )
                            report = decode_report(wire.encode(doc), "audit", wire.REVISION)
                            self.assertEqual(
                                assess_report(report, inputs).terminal_problem,
                                "terminal-finding-contradiction" if disputes else None,
                            )
                            self.assertCountEqual(
                                [f.document() for f in assess_report(report, inputs).findings], kept
                            )

    def test_feed_representative_budget_qualifies_only_the_unresolved_component(self) -> None:
        prefixes = tuple(f"{i}.0.0.0/24" for i in (8, 9, 11, 12, 13, 14, 15, 16, 17, 18))
        inputs = _inputs(prefixes)
        warnings = tuple(
            _finding("feeds", "omitted-fields", label, severity="warning") for label in prefixes[:7]
        )
        deadlines = tuple(
            _finding("feeds", "deadline-exceeded", label, severity="incomplete")
            for label in prefixes[:7]
        )
        early = _finding("feeds", "dns-timeout", prefixes[2], severity="incomplete")
        small = (
            _finding("feeds", "omitted-fields", prefixes[7], severity="warning"),
            _finding("feeds", "noncanonical-ipv6", prefixes[8], severity="warning"),
            _finding("feeds", "deadline-exceeded", prefixes[7], severity="incomplete"),
            _finding("feeds", "dns-timeout", prefixes[7], severity="incomplete"),
        )
        sibling = _finding("feeds", "feed-http-status", prefixes[-1])
        # Seven warnings can use seven completed groups, but every deadline
        # competes for the one pending group. The choices exceed the budget.
        doc = _frame(
            "audit",
            (2,) * 10,
            (*(tuple(range(7)),) * 8, (7, 8), (7, 8), (9,)),
            (1, *(4,) * 7, 1, 4, 3),
            (*warnings, *deadlines, early, *small, sibling),
        )
        object_fields(doc["stages"])["feeds"] = wire.execution(
            "incomplete", "work-incomplete", 11, 11, 9
        )
        report = decode_report(wire.encode(doc), "audit", wire.REVISION)
        disputes = assess_report(report, inputs).terminal_disputes
        self.assertCountEqual(
            [f.document() for f in disputes.incompatible], (*deadlines, early, *small)
        )
        self.assertCountEqual([f.document() for f in disputes.unverified], warnings)
        self.assert_handoff("audit", doc, inputs, (sibling,), invalid=True)

    def test_feed_interruption_after_parse_can_keep_supported_warnings(self) -> None:
        a = "8.8.8.0/24"
        note = _finding("feeds", "omitted-fields", a, severity="warning")
        for size, codes, supported in (
            (1, ("fetched-row-count-limit",), False),
            (1, ("dns-timeout",), False),
            (1, ("tls-verification-failed",), False),
            (1, ("deadline-exceeded",), True),
            (2, ("dns-timeout",), True),
            (2, ("dns-timeout", "tls-verification-failed"), False),
            (2, ("tls-verification-failed", "deadline-exceeded"), True),
        ):
            for fallback in (False, True):
                with self.subTest(size=size, codes=codes, fallback=fallback):
                    rows = (
                        note,
                        *(_finding("feeds", code, a, severity="incomplete") for code in codes),
                    )
                    doc = _frame("audit", (2,), ((0,),) * size, (1,) * size, rows)
                    object_fields(doc["stages"])["feeds"] = wire.execution(
                        "incomplete", "work-incomplete", size, size, 0
                    )
                    marker: tuple[dict[str, str], ...] = ()
                    if fallback:
                        doc = object_fields(load_json(wire.unprojectable(doc)))
                        marker = (
                            _finding(
                                "authority", "receipt-evidence-unavailable", severity="incomplete"
                            ),
                        )
                    self.assert_handoff(
                        "audit",
                        doc,
                        _inputs((a,)),
                        (*rows, *marker) if supported else marker,
                        invalid=not supported,
                    )

    def test_small_interruption_assignments_agree_with_assignment_oracle(self) -> None:
        prefixes = ("8.8.8.0/24", "9.9.9.0/24", "10.0.0.0/24", "11.0.0.0/24")
        inputs = _inputs(prefixes)
        labels = (prefixes[0], prefixes[1], None, prefixes[3])
        modes: tuple[tuple[wire.Mode, str, str], ...] = (
            ("audit", "feeds", "feed-http-status"),
            ("publication", "publication", "publication-http-status"),
        )
        for (mode, stage, status), states, codes, indices in product(
            modes,
            product((0, 1), repeat=3),
            (
                ("dns-timeout", "tls-verification-failed"),
                ("http-timeout", "future-transport-error"),
                ("network-io-unavailable", "dns-timeout"),
            ),
            product(range(4), repeat=2),
        ):
            status_finding = _finding(stage, status, prefixes[0])
            pending = frozenset(i for i, state in enumerate(states, 1) if state)
            rows = tuple(
                _finding(stage, code, labels[i], severity="incomplete")
                for code, i in zip(codes, indices, strict=True)
            )
            choices = tuple(frozenset({i}) & pending if labels[i] else pending for i in indices)
            disputes = disputed(choices)
            expected = [status_finding, *(row for i, row in enumerate(rows) if i not in disputes)]
            for order in (rows, rows[::-1]):
                doc = _frame(
                    mode, (2,) * 4, ((0,), (1,), (2,), (3,)), (3, *states), (*order, status_finding)
                )
                object_fields(doc["stages"])[stage] = wire.execution(
                    "incomplete", "work-incomplete", 4, 1 + len(pending), 1
                )
                decoded = decode_report(wire.encode(doc), mode, wire.REVISION)
                self.assertCountEqual(
                    [finding.document() for finding in assess_report(decoded, inputs).findings],
                    expected,
                )

    def test_publication_named_warning_and_terminal_claims_use_the_same_assignment(self) -> None:
        a, b, c = "8.8.8.0/24", "9.9.9.0/24", "11.0.0.0/24"
        mismatch = _finding("publication", "publication-byte-mismatch", a)
        http = _finding("publication", "publication-http-status")
        for prefixes, label, compatible in (
            ((a, b), b, False),
            ((a, b), a, True),
            ((a, b), None, True),
            ((a, b, c), b, True),
        ):
            with self.subTest(prefixes=prefixes, warning_label=label):
                warning = _finding("publication", "deadline-exceeded", label, severity="warning")
                rows = (mismatch, http, warning)
                doc = _frame(
                    "publication",
                    (2,) * len(prefixes),
                    tuple((i,) for i in range(len(prefixes))),
                    (3,) * len(prefixes),
                    rows,
                )
                self.assert_handoff(
                    "publication",
                    doc,
                    _inputs(prefixes),
                    rows if compatible else (),
                    invalid=not compatible,
                )

    def test_publication_warned_groups_are_not_chosen_from_ambiguous_labels(self) -> None:
        a, b = "8.8.8.0/24", "9.9.9.0/24"
        mismatch = _finding("publication", "publication-byte-mismatch", a)
        warning = _finding("publication", "deadline-exceeded", a, severity="warning")
        other = _finding("publication", "managed-record-size-limit", a, severity="warning")
        for links, findings in (
            (((0,), (0, 1)), (mismatch, warning)),
            (((0,), (1,)), (mismatch, warning, other)),
        ):
            with self.subTest(links=links):
                doc = _frame("publication", (2, 2), links, (3, 3), findings)
                self.assert_handoff("publication", doc, _inputs((a, b)), (mismatch,), invalid=True)

    def test_small_publication_assignments_agree_with_joint_assignment_oracle(self) -> None:
        for count in range(1, 4):
            prefixes = ("8.8.8.0/24", "9.9.9.0/24", "11.0.0.0/24")[:count]
            labels = (None, *prefixes)
            warning_labels = (*labels, "absent")
            inputs = _inputs(prefixes)
            links = tuple((i,) for i in range(count))
            for status, mismatch, a, b in product(labels, labels, warning_labels, warning_labels):
                original: tuple[tuple[Role, str, str | None], ...] = (
                    ("exclusive", "publication-http-status", status),
                    ("mismatch", "publication-byte-mismatch", mismatch),
                    ("warning", "deadline-exceeded", a),
                    ("warning", "managed-record-size-limit", b),
                )
                claims = tuple(
                    (role, code, label) for role, code, label in original if label != "absent"
                )
                slots = tuple(
                    (
                        role,
                        frozenset(range(count))
                        if label is None
                        else frozenset({prefixes.index(label)}),
                    )
                    for role, _, label in claims
                )
                expected = joint_disputed(slots)
                findings = tuple(
                    _finding(
                        "publication",
                        code,
                        label,
                        severity="warning" if role == "warning" else "failure",
                    )
                    for role, code, label in claims
                )
                retained = [row for i, row in enumerate(findings) if i not in expected]
                for ordered in (findings, tuple(reversed(findings))):
                    with self.subTest(
                        groups=count, claims=claims, reversed_order=ordered != findings
                    ):
                        doc = _frame("publication", (2,) * count, links, (3,) * count, ordered)
                        decoded = decode_report(wire.encode(doc), "publication", wire.REVISION)
                        self.assertCountEqual(
                            [f.document() for f in assess_report(decoded, inputs).findings],
                            retained,
                        )

    def test_disputed_mismatch_cannot_support_a_parse_warning(self) -> None:
        a, b = "8.8.8.0/24", "9.9.9.0/24"
        inputs = _inputs((a, b))
        warning = _finding("publication", "managed-row-count-limit", b, severity="warning")
        for prefix in (a, b):
            mismatch = _finding("publication", "publication-byte-mismatch", prefix)
            for rows in permutations((mismatch, warning)):
                doc = _frame("publication", (2, 2), ((0,), (1,)), (2, 3), rows)
                self.assert_handoff(
                    "publication", doc, inputs, rows if prefix == b else (), invalid=prefix == a
                )

    def test_overlapping_publication_reservations_against_joint_oracle(self) -> None:
        prefixes = ("8.8.8.0/24", "9.9.9.0/24", "11.0.0.0/24")
        inputs = _inputs(prefixes)
        canonical = ((0,), (0, 1), (0, 1, 2), (0, 2), (1,), (1, 2), (2,))
        for count in (1, 2, 3):
            for links in combinations_with_replacement(canonical, count):
                if {i for group in links for i in group} != {0, 1, 2}:
                    continue
                for warning, http, two in product((0, 1, 2, None), (0, 1, None), (False, True)):
                    claims: tuple[tuple[Role, str, int | None], ...] = (
                        ("mismatch", "publication-byte-mismatch", 0),
                        ("exclusive", "publication-http-status", http),
                        ("exclusive", "managed-invalid-prefix", 1),
                        ("warning", "deadline-exceeded", warning),
                    )
                    if two:
                        claims = (*claims, ("warning", "managed-row-count-limit", 2))
                    slots = tuple(
                        (
                            role,
                            frozenset(
                                g for g, group in enumerate(links) if i is None or i in group
                            ),
                        )
                        for role, _, i in claims
                    )
                    if any(
                        role == "warning" and i is not None and len(eligible) > 1
                        for (role, _, i), (_, eligible) in zip(claims, slots, strict=True)
                    ):
                        continue  # Multi-group named warnings are unverified by contract.
                    disputes = joint_disputed(slots)
                    rows = tuple(
                        _finding(
                            "publication",
                            code,
                            prefixes[i] if i is not None else None,
                            severity="warning" if role == "warning" else "failure",
                        )
                        for role, code, i in claims
                    )
                    exact = links == ((0,), (0, 1), (2,)) and warning == 1 and http is None and two
                    for order in (rows, rows[::-1]):
                        with self.subTest(
                            links=links, warning=warning, http=http, two=two, reversed=order != rows
                        ):
                            doc = _frame("publication", (2,) * 3, links, (3,) * count, order)
                            kept = tuple(row for i, row in enumerate(rows) if i not in disputes)
                            if exact:
                                self.assertEqual(disputes, {0, 1, 2, 3, 4})
                                self.assert_handoff("publication", doc, inputs, kept, invalid=True)
                                control = tuple(
                                    row for row in order if row["code"] != "managed-invalid-prefix"
                                )
                                self.assert_handoff(
                                    "publication",
                                    doc | {"findings": list(control)},
                                    inputs,
                                    control,
                                    invalid=False,
                                )
                            else:
                                report = decode_report(
                                    wire.encode(doc), "publication", wire.REVISION
                                )
                                self.assertEqual(
                                    assess_report(report, inputs).terminal_problem,
                                    "terminal-finding-contradiction" if disputes else None,
                                )
                                self.assertCountEqual(
                                    [f.document() for f in assess_report(report, inputs).findings],
                                    kept,
                                )

    def test_mixed_attribution_budget_does_not_reject_a_feasible_full_report(self) -> None:
        prefixes = tuple(f"{i}.0.0.0/24" for i in (8, 9, 11, 12, 13, 14, 15, 16, 17, 18, 19))
        inputs = _inputs(prefixes)
        links = (*((0, i) for i in range(1, 9)), (9,), (9, 10))
        competing = (
            _finding("publication", "publication-http-status", prefixes[1]),
            _finding("publication", "managed-invalid-prefix", prefixes[1]),
        )
        mismatch = _finding("publication", "publication-byte-mismatch", prefixes[0])
        warnings = tuple(
            _finding("publication", "deadline-exceeded", prefix, severity="warning")
            for prefix in prefixes[2:9]
        )
        sibling = (
            _finding("publication", "publication-http-status", prefixes[9]),
            _finding("publication", "publication-byte-mismatch", prefixes[9]),
            _finding("publication", "deadline-exceeded", prefixes[10], severity="warning"),
        )
        rows = (*competing, mismatch, *warnings, *sibling)
        for order in (rows, rows[::-1]):
            with self.subTest(reversed=order != rows):
                doc = _frame("publication", (2,) * len(prefixes), links, (3,) * len(links), order)
                report = decode_report(wire.encode(doc), "publication", wire.REVISION)
                disputes = assess_report(report, inputs).terminal_disputes
                self.assertCountEqual([f.document() for f in disputes.incompatible], competing)
                self.assertCountEqual(
                    [f.document() for f in disputes.unverified], (mismatch, *warnings)
                )
                self.assert_handoff("publication", doc, inputs, sibling, invalid=True)
                # Removing one competing result gives a full witness: the
                # mismatch can share a group with a warning and no search is needed.
                control = tuple(row for row in order if row != competing[1])
                self.assert_handoff(
                    "publication", doc | {"findings": list(control)}, inputs, control, invalid=False
                )

    def test_recognised_input_refusals_require_an_attempt_and_dependency_skips(self) -> None:
        cases: tuple[tuple[wire.Mode, str], ...] = (
            ("audit", "local-file-unavailable"),
            ("audit", "row-count-limit"),
            ("publication", "accepted-feed-unavailable"),
            ("publication", "accepted-policy-unavailable"),
        )
        for mode, code in cases:
            for variant in ("valid", "unattempted", "unblocked"):
                with self.subTest(mode=mode, code=code, variant=variant):
                    rows = (
                        _finding("input", code, severity="incomplete"),
                        _finding("input", "finding-limit", severity="incomplete"),
                    )
                    doc = _input_stop(mode, rows, failed=False)
                    stages = object_fields(doc["stages"])
                    if variant == "unattempted":
                        stages["input"] = wire.execution("incomplete", "work-incomplete", 1, 0, 0)
                    elif variant == "unblocked":
                        for stage in stages.keys() - {"input"}:
                            stages[stage] = wire.execution("incomplete", "work-unknown", None, 0, 0)
                    if variant == "valid":
                        self.assert_handoff(
                            mode, doc, wire.MANAGED_OBLIGATIONS, rows, invalid=False
                        )
                    else:
                        with self.assertRaises(ValueError):
                            live_checks._validated_report(
                                wire.child_output(wire.encode(doc)),
                                mode,
                                wire.REVISION,
                                2,
                                obligations=wire.MANAGED_OBLIGATIONS,
                            )
                        self.assertIsNone(
                            issues._decode(wire.forwarded(doc), mode, wire.REVISION, wire.BINDING)
                        )

    def test_recognised_input_failure_codes_cannot_masquerade_as_warnings(self) -> None:
        modes: tuple[wire.Mode, ...] = ("audit", "publication")
        for mode in modes:
            allowed = _finding("input", "omitted-fields", severity="warning")
            self.assert_handoff(
                mode,
                _frame(mode, (2,), ((0,),), (2,), (allowed,)),
                wire.MANAGED_OBLIGATIONS,
                (allowed,),
                invalid=False,
            )
            for code in ("invalid-prefix", "empty-feed", "invalid-policy"):
                for stage in ("input", "authority"):
                    with self.subTest(mode=mode, code=code, stage=stage):
                        fake = _finding(stage, code, severity="warning")
                        doc = _frame(
                            mode, (4 if stage == "authority" else 2,), ((0,),), (2,), (fake,)
                        )
                        with self.assertRaises(ValueError):
                            live_checks._validated_report(
                                wire.child_output(wire.encode(doc)),
                                mode,
                                wire.REVISION,
                                0,
                                obligations=wire.MANAGED_OBLIGATIONS,
                                audit_window=wire.ATTEMPT,
                            )
                        self.assertIsNone(
                            issues._decode(wire.forwarded(doc), mode, wire.REVISION, wire.BINDING)
                        )
                named = _finding("input", code, "8.8.8.0/24")
                doc = _input_stop(mode, (named,), failed=True)
                with self.assertRaises(ValueError):
                    decode_report(wire.encode(doc), mode, wire.REVISION)

    def test_shared_delegated_url_can_warn_about_many_prefixes_but_parse_has_one_label(
        self,
    ) -> None:
        managed, first, second = ("8.8.8.0/24", "9.9.9.0/24", "11.0.0.0/24")
        policy = wire.encode({"version": 1, "delegations": [first, second], "https_ports": []})
        inputs = InputObligations.derive(
            frozenset({network(managed)}),
            frozenset({network(first), network(second)}),
            f"{managed},,,,\r\n".encode("ascii"),
            policy.encode("ascii"),
        )
        selections = _b64(pack("!III", 0, (1 << 22) | 3, (2 << 22) | 3))
        sibling = _frame("publication", (2, 2, 2), ((0,), (1, 2)), (2, 5))
        object_fields(sibling["discovery"])["managed_urls"] = 1
        object_fields(sibling["stages"])["publication"] = wire.complete(1)
        object_fields(sibling["receipts"])["selections"] = selections
        delegated = tuple(
            _finding("feeds", "delegated-feed-has-no-in-scope-data", prefix, severity="warning")
            for prefix in (first, second)
        )
        parse = (
            _finding("feeds", "omitted-fields", first, severity="warning"),
            _finding("feeds", "noncanonical-ipv6", second, severity="warning"),
        )
        for bad in (False, True):
            with self.subTest(conflicting_parse_attributions=bad):
                findings = (*delegated, *parse) if bad else (*delegated, parse[0])
                audit = _frame("audit", (2, 2, 2), ((0,), (1, 2)), (2, 4), findings)
                object_fields(audit["discovery"])["managed_urls"] = 1
                object_fields(audit["receipts"])["selections"] = selections
                if bad:
                    with (
                        patch.object(live_checks, "_stderr") as output,
                        self.assertRaises(ValueError),
                    ):
                        live_checks._validated_report(
                            wire.child_output(wire.encode(audit)),
                            "audit",
                            wire.REVISION,
                            0,
                            obligations=inputs,
                            audit_window=wire.ATTEMPT,
                        )
                    lines = "\n".join(call.args[0] for call in output.call_args_list)
                    self.assertEqual(lines.count("`delegated-feed-has-no-in-scope-data`"), 2)
                    self.assertNotIn("`omitted-fields`", lines)
                decoded = decode_report(wire.encode(audit), "audit", wire.REVISION)
                self.assertCountEqual(
                    [f.document() for f in assess_report(decoded, inputs).findings],
                    delegated if bad else findings,
                )
                if not bad:
                    self.assert_handoff(
                        "audit", audit, inputs, findings, invalid=False, sibling=sibling
                    )
        for code, supported in (("tls-verification-failed", False), ("deadline-exceeded", True)):
            with self.subTest(shared_delegated_interruption=code):
                interrupt = _finding("feeds", code, first, severity="incomplete")
                findings = (*delegated, interrupt)
                audit = _frame("audit", (2, 2, 2), ((0,), (1, 2)), (2, 1), findings)
                object_fields(audit["discovery"])["managed_urls"] = 1
                object_fields(audit["receipts"])["selections"] = selections
                object_fields(audit["stages"])["feeds"] = wire.execution(
                    "incomplete", "work-incomplete", 2, 2, 1
                )
                self.assert_handoff(
                    "audit",
                    audit,
                    inputs,
                    findings if supported else (),
                    invalid=not supported,
                    sibling=sibling,
                )

    def test_unavailable_group_receipts_apply_only_the_evaluated_capacity_bound(self) -> None:
        one = _finding("publication", "publication-http-status")
        two = _finding("publication", "publication-byte-mismatch")
        for count in (1, 2):
            with self.subTest(evaluated=count):
                doc = _frame("publication", (2,), ((0,),) * count, (3,) * count, (one, two))
                fallback = object_fields(load_json(wire.unprojectable(doc)))
                marker = _finding(
                    "authority", "receipt-evidence-unavailable", severity="incomplete"
                )
                kept = (marker,) if count == 1 else (marker, one, two)
                self.assert_handoff(
                    "publication", fallback, wire.MANAGED_OBLIGATIONS, kept, invalid=count == 1
                )

    def test_delegated_warnings_reserve_parsed_groups_jointly(self) -> None:
        a, b, c, managed = "8.8.8.0/24", "9.9.9.0/24", "11.0.0.0/24", "12.0.0.0/24"
        policy = wire.encode({"version": 1, "delegations": [a, b, c], "https_ports": []})
        inputs = InputObligations.derive(
            frozenset({network(managed)}),
            frozenset(map(network, (a, b, c))),
            f"{managed},,,,\r\n".encode("ascii"),
            policy.encode("ascii"),
        )
        dns = _finding("feeds", "dns-timeout", c, severity="incomplete")
        sibling = _finding("feeds", "feed-http-status", managed)
        delegated = tuple(
            _finding("feeds", "delegated-feed-has-no-in-scope-data", label, severity="warning")
            for label in (a, b)
        )
        publication = _frame("publication", (2,) * 4, ((0, 1, 2), (3,)), (5, 2))
        object_fields(publication["discovery"])["managed_urls"] = 1
        object_fields(publication["stages"])["publication"] = wire.complete(1)
        object_fields(publication["receipts"])["selections"] = _b64(
            pack("!IIII", 1, (1 << 22) | 1, (2 << 22) | 1, (3 << 22) | 2)
        )
        for spare in (False, True):
            with self.subTest(spare=spare):
                links = ((0, 2), (1, 2), (2,), (3,)) if spare else ((0, 2), (1, 2), (3,))
                count = len(links)
                rows = (*delegated, dns, sibling)
                roles: tuple[tuple[FeedRole, str | None, frozenset[int]], ...] = (
                    ("shared", a, frozenset({0})),
                    ("shared", b, frozenset({1})),
                    ("early", c, frozenset(range(count - 1))),
                    ("early", managed, frozenset({count - 1})),
                )
                disputes = feed_disputed(roles)
                audit = _frame("audit", (2,) * 4, links, (1,) * (count - 1) + (3,), rows)
                object_fields(audit["discovery"])["managed_urls"] = 1
                object_fields(audit["receipts"])["selections"] = _b64(
                    b"".join(
                        sorted(
                            pack("!I", i << 22 | g << 1 | int(i < 3))
                            for g, indices in enumerate(links)
                            for i in indices
                        )
                    )
                )
                object_fields(audit["stages"])["feeds"] = wire.execution(
                    "incomplete", "work-incomplete", count, count, 1
                )
                self.assert_handoff(
                    "audit",
                    audit,
                    inputs,
                    tuple(row for i, row in enumerate(rows) if i not in disputes),
                    invalid=bool(disputes),
                    sibling=publication,
                )

    def test_delegated_body_sharing_against_joint_oracle(self) -> None:
        prefixes = ("8.8.8.0/24", "9.9.9.0/24", "11.0.0.0/24", "12.0.0.0/24")
        a, b, c, managed = prefixes
        policy = wire.encode({"version": 1, "delegations": [a, b, c], "https_ports": []})
        inputs = InputObligations.derive(
            frozenset({network(managed)}),
            frozenset(map(network, (a, b, c))),
            f"{managed},,,,\r\n".encode("ascii"),
            policy.encode("ascii"),
        )
        sibling = _frame("publication", (2,) * 4, ((0, 1, 2), (3,)), (5, 2))
        object_fields(sibling["discovery"])["managed_urls"] = 1
        object_fields(sibling["stages"])["publication"] = wire.complete(1)
        object_fields(sibling["receipts"])["selections"] = _b64(
            pack("!IIII", 1, (1 << 22) | 1, (2 << 22) | 1, (3 << 22) | 2)
        )
        for delegated_links, ordinary, deadline, dns, shared in product(
            (((0, 1), (0, 1, 2)), ((0, 1, 2), (0, 2), (1, 2))),
            (0, 1, 2),
            (False, True),
            (0, 2),
            ((2,), (0, 2)),
        ):
            links = (*delegated_links, (3,))
            count = len(links)
            states = (1,) * (count - 1) + (2,)
            warnings: tuple[tuple[FeedRole, str, int], ...] = (
                ("ordinary", "omitted-fields", 0),
                ("ordinary", "noncanonical-ipv6", 1),
            )
            claims: tuple[tuple[FeedRole, str, int], ...] = (
                *warnings[:ordinary],
                ("early", "dns-timeout", dns),
                *(("shared", "delegated-feed-has-no-in-scope-data", i) for i in shared),
            )
            if deadline:
                claims = (*claims, ("deadline", "deadline-exceeded", 0))
            roles = tuple(
                (role, prefixes[i], frozenset(g for g, group in enumerate(links) if i in group))
                for role, _, i in claims
            )
            disputes = feed_disputed(roles)
            rows = tuple(
                _finding(
                    "feeds",
                    code,
                    prefixes[i],
                    severity="warning" if role in {"ordinary", "shared"} else "incomplete",
                )
                for role, code, i in claims
            )
            kept = tuple(row for i, row in enumerate(rows) if i not in disputes)
            for order in (rows, rows[::-1]):
                with self.subTest(links=links, claims=claims, reversed=order != rows):
                    doc = _frame("audit", (2,) * 4, links, states, order)
                    object_fields(doc["discovery"])["managed_urls"] = 1
                    object_fields(doc["receipts"])["selections"] = _b64(
                        b"".join(
                            sorted(
                                pack("!I", i << 22 | g << 1 | int(i < 3))
                                for g, members in enumerate(links)
                                for i in members
                            )
                        )
                    )
                    object_fields(doc["stages"])["feeds"] = wire.execution(
                        "incomplete", "work-incomplete", count, count, 1
                    )
                    self.assert_handoff(
                        "audit", doc, inputs, kept, invalid=bool(disputes), sibling=sibling
                    )

    def test_mixed_feed_budget_does_not_starve_disconnected_parsed_body(self) -> None:
        for size in (6, 7, 10):
            labels = tuple(f"11.0.0.{i}/32" for i in range(size + 3))
            indices: dict[str | None, int] = dict(zip(labels, range(len(labels)), strict=True))
            links = (tuple(range(size)), tuple(range(size + 1)), (size + 1,), (size + 1, size + 2))
            receipts = Receipts(
                1,
                (Disposition.COMPLETE,) * len(labels),
                tuple(
                    sorted(
                        GroupSelection(i, 0, g, True)
                        for g, group in enumerate(links)
                        for i in group
                    )
                ),
                (Disposition.INCOMPLETE,) * 4,
                "0" * 64,
            )
            sibling = (
                Finding("feeds", "incomplete", "dns-timeout", labels[-2]),
                Finding("feeds", "warning", "delegated-feed-has-no-in-scope-data", labels[-1]),
            )
            rows = (
                *(Finding("feeds", "warning", "omitted-fields", label) for label in labels[:size]),
                Finding("feeds", "incomplete", "dns-timeout", labels[0]),
                Finding("feeds", "warning", "delegated-feed-has-no-in-scope-data", labels[size]),
                *sibling,
            )
            for order in (rows, rows[::-1]):
                with self.subTest(size=size, reversed=order != rows):
                    result = disputed_group_findings(
                        order, Work(4, 4, 0), receipts, indices, feeds=True
                    )
                    self.assertTrue(result.incompatible)
                    self.assertTrue(
                        set(sibling).isdisjoint(result.incompatible | result.unverified)
                    )

    def test_competing_sequential_input_stops_are_unverified_not_facts(self) -> None:
        for left, right, failed in (
            ("candidate-not-accepted-revision", "policy-not-accepted-revision", True),
            ("invalid-prefix", "policy-not-accepted-revision", True),
            ("accepted-feed-unavailable", "accepted-policy-unavailable", False),
        ):
            for a, b in permutations((left, right)):
                severity = "failure" if failed else "incomplete"
                rows = tuple(_finding("input", code, severity=severity) for code in (a, b))
                note = _finding("input", "omitted-fields", severity="warning")
                with self.subTest(first=a, second=b):
                    self.assert_handoff(
                        "publication",
                        _input_stop("publication", (*rows, note), failed=failed),
                        wire.MANAGED_OBLIGATIONS,
                        (),
                        invalid=True,
                    )

    def test_a_single_input_stop_disproves_parser_warning_but_remains_supported(self) -> None:
        note = _finding("input", "omitted-fields", severity="warning")
        cases: tuple[tuple[wire.Mode, str, bool], ...] = (
            ("audit", "invalid-prefix", True),
            ("publication", "invalid-prefix", True),
            ("publication", "accepted-feed-unavailable", False),
        )
        for mode, cause, failed in cases:
            with self.subTest(mode=mode, cause=cause):
                stop = _finding("input", cause, severity="failure" if failed else "incomplete")
                self.assert_handoff(
                    mode,
                    _input_stop(mode, (stop, note), failed=failed),
                    wire.MANAGED_OBLIGATIONS,
                    (stop,),
                    invalid=True,
                )

    def test_authority_denials_consume_distinct_cells_not_selected_url_counts(self) -> None:
        for small, large in (("8.8.8.0/31", "8.8.8.0/30"), ("2600::/127", "2600::/126")):
            for label, denied_count in ((small, 1), (small, 2), (large, 2)):
                inputs = _inputs((label,))
                denials = (
                    _finding("authority", "leased-reference-missing", label),
                    _finding("authority", "lease-does-not-cover-row", label),
                )[:denied_count]
                fetched = _finding("feeds", "feed-http-status", label)
                bad = label == small and denied_count == 2
                with self.subTest(label=label, denied_count=denied_count):
                    self.assert_handoff(
                        "audit",
                        _frame("audit", (3,), ((0,),), (3,), (*denials, fetched)),
                        inputs,
                        (fetched,) if bad else (*denials, fetched),
                        invalid=bad,
                    )

    def test_accepted_capacity_applies_without_receipts(self) -> None:
        for label, public, supported in (
            ("8.8.8.8/32", True, False),
            ("8.8.8.0/31", True, True),
            ("10.0.0.1/32", False, False),
            ("10.0.0.0/31", False, True),
        ):
            with self.subTest(label=label):
                denials = tuple(
                    _finding("authority", code, label if public else None)
                    for code in ("leased-reference-missing", "lease-does-not-cover-row")
                )
                doc = _frame("audit", (3,), ((0,),), (2,), denials)
                fallback = object_fields(load_json(wire.unprojectable(doc)))
                marker = _finding(
                    "authority", "receipt-evidence-unavailable", severity="incomplete"
                )
                self.assert_handoff(
                    "audit",
                    fallback,
                    _inputs((label,)),
                    (marker, *denials) if supported else (marker,),
                    invalid=not supported,
                )

    def test_disproved_authority_denial_cannot_displace_a_warning(self) -> None:
        for label, public in (("8.8.8.0/31", True), ("10.0.0.0/31", False)):
            prefix = label if public else None
            missing = _finding(
                "authority", "owned-reference-undiscoverable", prefix, severity="warning"
            )
            denial = _finding("authority", "leased-reference-missing", prefix)
            fetched = _finding("feeds", "feed-http-status", prefix)
            for state, supported in ((3, False), (4, True)):
                with self.subTest(label=label, state=state):
                    doc = _frame("audit", (state,), ((0,),), (3,), (fetched, missing, denial))
                    self.assert_handoff(
                        "audit",
                        doc,
                        _inputs((label,)),
                        (fetched, missing) if supported else (fetched,),
                        invalid=True,
                    )
