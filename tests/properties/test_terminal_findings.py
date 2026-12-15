"""Terminal evidence capacity checked at the workflow adapter and publisher."""

import unittest
from base64 import b64encode
from hashlib import sha256
from itertools import combinations_with_replacement, permutations, product
from struct import pack
from unittest.mock import Mock, patch

from ip_geofeed.domain.common import load_json, object_fields
from ip_geofeed.domain.execution import Disposition, Work
from ip_geofeed.domain.findings import Finding
from ip_geofeed.domain.networks import network
from ip_geofeed.domain.obligations import InputObligations
from ip_geofeed.evidence.receipts import GroupSelection, Receipts
from ip_geofeed.evidence.terminal_findings import disputed_group_findings
from ip_geofeed.evidence.validation import (
    _terminal_disputes,
    decode_report,
    terminal_finding_problem,
    verified_findings,
)
from ip_geofeed.github import issues
from tests.reference.terminal_findings import (
    FeedRole,
    Role,
    disputed,
    feed_disputed,
    joint_disputed,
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


class TerminalFindingsTests(unittest.TestCase):
    def assert_handoff(
        self,
        mode: wire.Mode,
        document: wire.Object,
        inputs: InputObligations,
        kept: tuple[dict[str, str], ...],
        *,
        invalid: bool,
        sibling: wire.Object | None = None,
    ) -> None:
        raw = wire.encode(document)
        status = {"failure": 1, "incomplete": 2, "warning": 0}[str(document["outcome"])]
        with patch.object(live_checks, "_stderr") as diagnostics:
            forwarded = live_checks._report(
                wire.child_output(raw),
                mode,
                wire.REVISION,
                status,
                obligations=inputs,
                audit_window=wire.ATTEMPT,
                run=wire.BINDING,
            )
        self.assertEqual(forwarded, wire.forwarded(document))
        received = decode_report(forwarded, mode, wire.REVISION, run=wire.BINDING)
        self.assertCountEqual(
            [finding.document() for finding in verified_findings(received, inputs)], kept
        )
        other_mode: wire.Mode = "publication" if mode == "audit" else "audit"
        count = len(inputs.required_prefixes)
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
            + f" ({row['severity']})"
            for row in kept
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
                        ("main-reference-ipc-timeout", None, 0, True),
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
                    [f.document() for f in verified_findings(decoded, _inputs(prefixes))],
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
                                terminal_finding_problem(report, inputs),
                                "terminal-finding-contradiction" if disputes else None,
                            )
                            self.assertCountEqual(
                                [f.document() for f in verified_findings(report, inputs)], kept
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
        disputes = _terminal_disputes(report, inputs)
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
                    [finding.document() for finding in verified_findings(decoded, inputs)],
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
                            [f.document() for f in verified_findings(decoded, inputs)], retained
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
                                    terminal_finding_problem(report, inputs),
                                    "terminal-finding-contradiction" if disputes else None,
                                )
                                self.assertCountEqual(
                                    [f.document() for f in verified_findings(report, inputs)], kept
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
                disputes = _terminal_disputes(report, inputs)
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
                            live_checks._report(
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
                            live_checks._report(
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
                        live_checks._report(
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
                    [f.document() for f in verified_findings(decoded, inputs)],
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
