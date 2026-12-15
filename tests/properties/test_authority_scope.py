"""Independent input, adapter and publisher controls for authority scope."""

import os
import subprocess
from unittest.mock import Mock, patch

from ip_geofeed.domain.common import object_fields
from ip_geofeed.domain.networks import Span, network
from ip_geofeed.domain.observations import EvaluationWindow
from ip_geofeed.evidence import validation
from ip_geofeed.evidence.decoding import decode_report
from ip_geofeed.evidence.validation import assess_report
from ip_geofeed.geofeed.scope import revision_obligations
from ip_geofeed.github import issues
from tests.reference.obligations import accepted_inputs
from tests.support import wire
from tests.support.packed import packed
from tests.support.scope import (
    _CLOSE,
    _EMPTY_OBSERVATION,
    _EMPTY_POLICY,
    _OPEN,
    RevisionScopeFixture,
    _feed,
)
from tools import live_checks


def _input_refusal(
    mode: wire.Mode,
    status: int,
    code: str,
    *,
    prefix: str | None = None,
    sibling: dict[str, str] | None = None,
) -> wire.Object:
    failure = status == 1
    severity = "failure" if failure else "incomplete"
    skip = "invalid-input" if failure else "unreadable-input"
    finding = {"stage": "input", "severity": severity, "code": code}
    if prefix is not None:
        finding["prefix"] = prefix
    names = (
        ("bgp", "rpki", "authority", "feeds")
        if mode == "audit"
        else ("currency", "authority", "publication")
    )
    document = wire.document(mode, observations={})
    document.update(
        outcome=severity,
        discovery=None,
        findings=[finding] if sibling is None else [finding, sibling],
        stages={
            "input": wire.complete(1)
            if failure
            else wire.execution("incomplete", "work-incomplete", 1, 1, 0),
            **{name: wire.execution("skipped", skip, None, 0, 0) for name in names},
        },
    )
    return document


class RevisionScopeTests(RevisionScopeFixture):
    def test_both_receivers_check_candidate_refusal_evidence(self) -> None:
        for code, status, feed, delegation in (
            ("candidate-delegation-conflict", 1, _feed(1), "11.0.0.0/32"),
            ("candidate-scope-limit", 2, _feed(1024), "12.0.0.0/32"),
        ):
            policy = f'{{"version":1,"delegations":["{delegation}"],"https_ports":[]}}'.encode(
                "ascii"
            )
            with patch(
                "ip_geofeed.geofeed.scope.read_revision_inputs", return_value=(feed, policy)
            ):
                obligations = revision_obligations(wire.REVISION)
                for prefix in (None, "11.0.0.0/32"):
                    with self.subTest(code=code, unexpected_prefix=prefix):
                        forwarded = []
                        modes: tuple[wire.Mode, ...] = ("audit", "publication")
                        for mode in modes:
                            document = _input_refusal(mode, status, code, prefix=prefix)
                            forwarded.append(wire.forwarded(document))
                            raw = wire.child_output(wire.encode(document))
                            if prefix is None:
                                self.assertEqual(
                                    live_checks._validated_report(
                                        raw,
                                        mode,
                                        wire.REVISION,
                                        status,
                                        obligations=obligations,
                                        run=wire.BINDING,
                                    ).line,
                                    forwarded[-1],
                                )
                            else:
                                with self.assertRaises(ValueError):
                                    live_checks._validated_report(
                                        raw, mode, wire.REVISION, status, obligations=obligations
                                    )
                        client = Mock()
                        client.find.return_value = _OPEN
                        result = issues.update(
                            client,
                            lambda: wire.ATTEMPT,
                            forwarded[0],
                            forwarded[1],
                            wire.REVISION,
                            run=wire.BINDING,
                        )
                        self.assertEqual(result, "updated")
                        client.write.assert_called_once()
                        body = client.write.call_args.args[1]["body"]
                        self.assertEqual(body.count(f"`{code}`"), 2 if prefix is None else 0)
                        self.assertEqual(
                            body.count("missing or invalid report"), 0 if prefix is None else 2
                        )

    def test_receivers_qualify_refusals_disproved_by_accepted_inputs(self) -> None:
        sibling = {"stage": "input", "severity": "warning", "code": "input-advisory"}
        audit = _input_refusal("audit", 1, "candidate-delegation-conflict", sibling=sibling)
        publication = _input_refusal("publication", 2, "candidate-scope-limit", sibling=sibling)
        reports: tuple[tuple[wire.Mode, int, wire.Object], ...] = (
            ("audit", 1, audit),
            ("publication", 2, publication),
        )
        disjoint = b'{"version":1,"delegations":["11.0.0.1/32"],"https_ports":[]}'
        overflow = b'{"version":1,"delegations":["11.0.0.0/32","12.0.0.0/8"],"https_ports":[]}'
        for context, feed, policy in (
            ("unavailable", b"", disjoint),
            ("oversized", _feed(1024), overflow),
            ("bounded", _feed(1), disjoint),
        ):
            bounded = context == "bounded"
            with (
                self.subTest(accepted_context=context),
                patch(
                    "ip_geofeed.geofeed.scope.read_revision_inputs",
                    return_value=(feed, policy),
                ),
                patch.object(live_checks, "_stderr") as diagnostics,
            ):
                obligations = revision_obligations(wire.REVISION)
                for mode, status, document in reports:
                    self.assertEqual(
                        live_checks._validated_report(
                            wire.child_output(wire.encode(document)),
                            mode,
                            wire.REVISION,
                            status,
                            obligations=obligations,
                            run=wire.BINDING,
                        ).line,
                        wire.forwarded(document),
                    )
                adapter_lines = "\n".join(call.args[0] for call in diagnostics.call_args_list)
                self.assertEqual(adapter_lines.count("unverified detail"), 2 if bounded else 0)
                self.assertEqual(adapter_lines.count("`input-advisory`"), 2 if bounded else 0)
                self.assertNotIn("`candidate-", adapter_lines)
                client = Mock()
                client.find.return_value = _OPEN
                result = issues.update(
                    client,
                    lambda: wire.ATTEMPT,
                    wire.forwarded(audit),
                    wire.forwarded(publication),
                    wire.REVISION,
                    run=wire.BINDING,
                )
                self.assertEqual(result, "updated")
                client.write.assert_called_once()
                body = client.write.call_args.args[1]["body"]
                self.assertEqual(body.count("unverified detail"), 2 if bounded else 1)
                self.assertEqual(body.count("`authority-scope-mismatch`"), 2 if bounded else 0)
                self.assertNotIn("`candidate-delegation-conflict`", body)
                self.assertEqual(body.count("`candidate-scope-limit`"), 0 if bounded else 1)
                self.assertEqual(body.count("`input-advisory`"), 2)

    def test_receivers_require_exact_candidate_refusal_work_and_skips(self) -> None:
        modes: tuple[wire.Mode, ...] = ("audit", "publication")
        for mode in modes:
            for status, code, change in (
                (1, "candidate-delegation-conflict", "unfinished"),
                (2, "candidate-scope-limit", "unattempted"),
                (2, "candidate-scope-limit", "unskipped"),
            ):
                with self.subTest(mode=mode, change=change):
                    document = _input_refusal(mode, status, code)
                    stages = object_fields(document["stages"])
                    exit_status = status
                    if change == "unfinished":
                        stages["input"] = wire.execution("incomplete", "work-unfinished", 1, 1, 1)
                        document.update(outcome="incomplete")
                        exit_status = 2
                    elif change == "unattempted":
                        stages["input"] = wire.execution("incomplete", "work-incomplete", 1, 0, 0)
                    else:
                        for stage in stages.keys() - {"input"}:
                            stages[stage] = wire.execution("incomplete", "work-unknown", None, 0, 0)
                    with self.assertRaises(ValueError):
                        live_checks._validated_report(
                            wire.child_output(wire.encode(document)),
                            mode,
                            wire.REVISION,
                            exit_status,
                            obligations=None,
                        )
                    self.assertIsNone(
                        issues._decode(wire.forwarded(document), mode, wire.REVISION, wire.BINDING)
                    )

    def test_skipped_authority_cannot_claim_a_discovery_generation(self) -> None:
        modes: tuple[wire.Mode, ...] = ("audit", "publication")
        for mode in modes:
            for status, code in (
                (1, "invalid-policy"),
                (1, "candidate-delegation-conflict"),
                (2, "candidate-scope-limit"),
            ):
                document = _input_refusal(mode, status, code)
                for generation in range(2 if mode == "audit" else 3):
                    with self.subTest(mode=mode, code=code, generation=generation):
                        document["receipts"] = packed(document, None) | {"generation": generation}
                        raw = wire.child_output(wire.encode(document))
                        forwarded = wire.forwarded(document)
                        decoded = issues._decode(forwarded, mode, wire.REVISION, wire.BINDING)
                        if generation:
                            with self.assertRaises(ValueError):
                                live_checks._validated_report(
                                    raw, mode, wire.REVISION, status, obligations=None
                                )
                            self.assertIsNone(decoded)
                        else:
                            self.assertEqual(
                                live_checks._validated_report(
                                    raw,
                                    mode,
                                    wire.REVISION,
                                    status,
                                    obligations=None,
                                    run=wire.BINDING,
                                ).line,
                                forwarded,
                            )
                            self.assertIsNotNone(decoded)

    def test_receivers_reject_competing_input_stop_causes(self) -> None:
        cases: tuple[tuple[wire.Mode, int, str, str], ...] = (
            ("audit", 1, "failure", "invalid-prefix"),
            ("audit", 1, "incomplete", "candidate-scope-limit"),
            ("audit", 2, "incomplete", "policy-unavailable"),
            ("publication", 1, "failure", "candidate-not-accepted-revision"),
            ("publication", 1, "failure", "policy-not-accepted-revision"),
            ("publication", 2, "incomplete", "accepted-feed-unavailable"),
            ("publication", 2, "incomplete", "accepted-policy-unavailable"),
        )
        with patch(
            "ip_geofeed.geofeed.scope.read_revision_inputs", return_value=(b"", _EMPTY_POLICY)
        ):
            for mode, status, severity, competing in cases:
                code = "candidate-delegation-conflict" if status == 1 else "candidate-scope-limit"
                with self.subTest(mode=mode, code=code, competing=competing):
                    report = _input_refusal(
                        mode,
                        status,
                        code,
                        sibling={
                            "stage": "input",
                            "severity": severity,
                            "code": competing,
                        },
                    )
                    if status == 1 and severity == "incomplete":
                        stages = object_fields(report["stages"])
                        stages["input"] = wire.execution("incomplete", "work-unfinished", 1, 1, 1)
                        report.update(outcome="incomplete")
                    raw = wire.child_output(wire.encode(report))
                    with self.assertRaises(ValueError):
                        live_checks._validated_report(
                            raw,
                            mode,
                            wire.REVISION,
                            2 if severity == "incomplete" else status,
                            obligations=None,
                        )
                    suspect = wire.forwarded(report)
                    other: wire.Mode = "publication" if mode == "audit" else "audit"
                    control = wire.forwarded(_input_refusal(other, 1, "invalid-policy"))
                    audit, publication = (
                        (suspect, control) if mode == "audit" else (control, suspect)
                    )
                    client = Mock()
                    client.find.return_value = _OPEN
                    self.assertEqual(
                        issues.update(
                            client,
                            lambda: wire.ATTEMPT,
                            audit,
                            publication,
                            wire.REVISION,
                            run=wire.BINDING,
                        ),
                        "updated",
                    )
                    client.write.assert_called_once()
                    body = client.write.call_args.args[1]["body"]
                    self.assertIn(f"`{mode}`: **incomplete** (missing or invalid report)", body)
                    self.assertIn(f"`{other}/input`: `invalid-policy`", body)

    def test_policy_partitions_exact_prefixes_at_delegation_endpoints(self) -> None:
        feed = b"2001:4860:0000:0000::/32,,,,\r\n8.8.8.0/24,,,,\r\n"
        policy = (
            b'{"version":1,"delegations":["2001:4860:8000::/33","8.8.8.128/26",'
            b'"8.8.8.0/26"],"https_ports":[]}'
        )
        inputs = self.load_obligations(feed, policy)
        expected = tuple(
            map(
                network,
                (
                    "8.8.8.0/24",
                    "8.8.8.0/26",
                    "8.8.8.128/26",
                    "2001:4860::/32",
                    "2001:4860:8000::/33",
                ),
            )
        )
        self.assertEqual(inputs.required_prefixes, expected)
        self.assertEqual(inputs.candidate_prefixes, {expected[0], expected[3]})
        self.assertEqual(inputs.delegation_prefixes, {expected[1], expected[2], expected[4]})
        self.assertEqual((inputs.feed_bytes, inputs.policy_bytes), (feed, policy))
        self.assertEqual(tuple(part.prefix for part in inputs.partitions), expected)
        v4, left, right, v6, child = inputs.partitions
        self.assertEqual(
            v4.managed,
            tuple(Span.of(network(value)) for value in ("8.8.8.64/26", "8.8.8.192/26")),
        )
        self.assertEqual(v4.delegated, (Span.of(left.prefix), Span.of(right.prefix)))
        self.assertEqual(v6.managed, (Span.of(network("2001:4860::/33")),))
        self.assertEqual(v6.delegated, (Span.of(child.prefix),))
        self.assertTrue(all(not part.managed for part in (left, right, child)))
        self.assertFalse(inputs.explicit_delegation_conflicts)

    def test_publisher_rejects_self_consistent_delegated_claims_without_policy(self) -> None:
        for selected, managed, pub_selected in ((1, 1, 1), (1, 1, 2), (1, 0, 1), (2, 1, 2)):
            with (
                self.subTest(audit=(selected, managed), publication=pub_selected),
                patch(
                    "ip_geofeed.geofeed.scope.read_revision_inputs",
                    return_value=(_feed(1), _EMPTY_POLICY),
                ),
            ):
                audit = wire.document(
                    "audit",
                    observations=wire.OBSERVED,
                    authority=1,
                    selected=selected,
                    managed=managed,
                )
                publication = wire.document(
                    "publication",
                    observations={},
                    authority=1,
                    selected=pub_selected,
                    managed=1,
                )
                client = Mock()
                client.find.return_value = _OPEN
                result = issues.update(
                    client,
                    lambda: wire.ATTEMPT,
                    wire.forwarded(audit),
                    wire.forwarded(publication),
                    wire.REVISION,
                    run=wire.BINDING,
                )
                if selected == managed == pub_selected == 1:
                    self.assertEqual(result, "closed")
                    client.write.assert_called_once_with(_OPEN, _CLOSE)
                else:
                    self.assertEqual(result, "updated")
                    self.assertIn(
                        "authority-scope-mismatch", client.write.call_args.args[1]["body"]
                    )

    def test_publisher_allows_two_different_valid_mixed_snapshots(self) -> None:
        audit = wire.document("audit", observations=wire.OBSERVED, selected=4, managed=2)
        publication = wire.document("publication", observations={}, selected=2, managed=1)
        client = Mock()
        client.find.return_value = _OPEN
        with patch(
            "ip_geofeed.geofeed.scope.read_revision_inputs",
            return_value=(wire.SCOPE_FEED, wire.POLICY),
        ):
            self.assertEqual(
                issues.update(
                    client,
                    lambda: wire.ATTEMPT,
                    wire.forwarded(audit),
                    wire.forwarded(publication),
                    wire.REVISION,
                    run=wire.BINDING,
                ),
                "closed",
            )
        client.write.assert_called_once_with(_OPEN, _CLOSE)

    def test_counts_exact_prefixes_at_one_and_cap_and_rejects_overflow(self) -> None:
        nested = b'{"version":1,"delegations":["11.0.0.0/31"],"https_ports":[]}'
        shared = b'{"version":1,"delegations":["11.0.0.0/32"],"https_ports":[]}'
        for rows, policy, expected in (
            (1, _EMPTY_POLICY, 1),
            (1024, _EMPTY_POLICY, 1024),
            (1025, _EMPTY_POLICY, None),
            (1023, nested, 1024),
            (1024, nested, None),
            (1024, shared, 1024),
        ):
            with (
                self.subTest(rows=rows, policy=policy),
                patch(
                    "ip_geofeed.geofeed.scope.read_revision_inputs",
                    return_value=(_feed(rows), policy),
                ),
            ):
                accepted = revision_obligations(wire.REVISION)
                self.assertEqual(
                    None if accepted is None else len(accepted.required_prefixes), expected
                )

    def test_invalid_lexical_csv_or_policy_never_supplies_scope(self) -> None:
        for feed, policy in (
            (b"", _EMPTY_POLICY),
            (_feed(1).replace(b"\r\n", b"\n"), _EMPTY_POLICY),
            (b'11.0.0.0/32,US,,"unterminated,\r\n', _EMPTY_POLICY),
            (b"2001:0DB8::/48,,,,\r\n2001:db8::/48,,,,\r\n", _EMPTY_POLICY),
            (_feed(1), b'{"version":1,"version":1,"delegations":[],"https_ports":[]}'),
            (_feed(1), b'{"version":1,"delegations":["11.0.0.1/31"],"https_ports":[]}'),
        ):
            with (
                self.subTest(feed=feed, policy=policy),
                patch("ip_geofeed.geofeed.scope.read_revision_inputs", return_value=(feed, policy)),
            ):
                self.assertIsNone(revision_obligations(wire.REVISION))

    def test_positive_discovery_requires_each_policy_class_that_applies(self) -> None:
        feed = b"8.8.8.0/24,,,,\r\n"
        mixed = b'{"version":1,"delegations":["8.8.8.0/25"],"https_ports":[]}'
        split = b'{"version":1,"delegations":["8.8.8.0/25","8.8.8.128/25"],"https_ports":[]}'
        explicit = b'{"version":1,"delegations":["8.8.8.0/24"],"https_ports":[]}'
        for policy, selected, managed, allowed in (
            (mixed, 3, 1, True),
            (mixed, 2, 2, False),
            (mixed, 2, 0, False),
            (split, 1, 0, True),
            (split, 2, 1, False),
            (explicit, 1, 0, False),
        ):
            with self.subTest(policy=repr(policy), selected=selected, managed=managed):
                obligations = self.load_obligations(feed, policy)
                raw = wire.document(
                    "audit",
                    observations=wire.OBSERVED,
                    authority=len(obligations.required_prefixes),
                    selected=selected,
                    managed=managed,
                )
                encoded = wire.encode(raw, scope=accepted_inputs(feed, policy))
                if allowed:
                    self.assertIsNone(
                        assess_report(
                            decode_report(encoded, "audit", wire.REVISION), obligations
                        ).scope_problem
                    )
                else:
                    with self.assertRaises(ValueError):
                        live_checks._validated_report(
                            wire.child_output(encoded),
                            "audit",
                            wire.REVISION,
                            0,
                            obligations=obligations,
                            audit_window=wire.ATTEMPT,
                        )

    def test_cells_bound_each_class_without_combining_nested_queries(self) -> None:
        delegated_block = b'{"version":1,"delegations":["8.8.9.0/30"],"https_ports":[]}'
        delegated_host = b'{"version":1,"delegations":["8.8.9.0/32"],"https_ports":[]}'
        nested = b"8.8.8.8/31,,,,\r\n8.8.8.8/32,,,,\r\n"
        for feed, policy, selected, managed, allowed in (
            (b"8.8.8.8/32,,,,\r\n", delegated_block, 5, 1, True),
            (b"8.8.8.8/32,,,,\r\n", delegated_block, 3, 2, False),
            (b"8.8.8.8/30,,,,\r\n", delegated_host, 3, 1, False),
            (nested, _EMPTY_POLICY, 1, 1, True),
            (nested, _EMPTY_POLICY, 3, 3, True),
            (nested, _EMPTY_POLICY, 4, 4, False),
        ):
            with self.subTest(policy=repr(policy), selected=selected, managed=managed):
                inputs = self.load_obligations(feed, policy)
                raw = wire.document(
                    "audit",
                    observations=wire.OBSERVED,
                    authority=2,
                    selected=selected,
                    managed=managed,
                )
                report = decode_report(
                    wire.encode(raw, scope=accepted_inputs(feed, policy)), "audit", wire.REVISION
                )
                self.assertEqual(
                    assess_report(report, inputs).scope_problem,
                    None if allowed else "authority-scope-mismatch",
                )

    def test_only_justified_missing_reference_warnings_explain_zero_managed_urls(self) -> None:
        feed = b"8.8.8.0/24,,,,\r\n8.8.9.0/24,,,,\r\n"
        mixed = b'{"version":1,"delegations":["8.8.8.0/25"],"https_ports":[]}'
        obligations = self.load_obligations(feed, mixed)
        raw = wire.document("audit", observations=wire.OBSERVED, authority=3, selected=1, managed=0)
        for prefixes, allowed in (
            (("8.8.8.0/24", "8.8.9.0/24"), True),
            (("8.8.8.0/24",), False),
            (("8.8.8.0/25", "8.8.9.0/24"), False),
            ((None, "8.8.9.0/24"), False),
        ):
            with self.subTest(prefixes=prefixes):
                findings = [
                    {
                        "stage": "authority",
                        "severity": "warning",
                        "code": "owned-reference-undiscoverable",
                    }
                    | ({"prefix": prefix} if prefix is not None else {})
                    for prefix in prefixes
                ]
                doc = raw | {"outcome": "warning", "findings": findings}
                decoded = decode_report(
                    wire.encode(doc, scope=accepted_inputs(feed, mixed)), "audit", wire.REVISION
                )
                self.assertEqual(
                    assess_report(decoded, obligations).scope_problem,
                    None if allowed else "authority-scope-mismatch",
                )

        opaque = self.load_obligations(b"192.0.2.0/24,,,,\r\n192.0.2.1/32,,,,\r\n", _EMPTY_POLICY)
        raw = wire.document("audit", observations=wire.OBSERVED, authority=2, selected=0, managed=0)
        object_fields(raw["stages"])["feeds"] = wire.execution(
            "skipped", "no-selected-urls", 0, 0, 0
        )
        doc = raw | {
            "outcome": "warning",
            "findings": [
                {
                    "stage": "authority",
                    "severity": "warning",
                    "code": "owned-reference-undiscoverable",
                }
            ],
        }
        self.assertIsNone(
            assess_report(
                decode_report(
                    wire.encode(doc, scope=accepted_inputs(opaque.feed_bytes, opaque.policy_bytes)),
                    "audit",
                    wire.REVISION,
                ),
                opaque,
            ).scope_problem
        )

    def test_collision_and_authority_conflicts_cannot_be_relabelled_as_warnings(self) -> None:
        raw = wire.document("audit", observations=wire.OBSERVED)
        for code in (
            "managed-and-delegated-reference-collision",
            "explicit-row-in-independent-delegation",
            "delegated-reference-missing",
            "rdap-whois-reference-conflict",
            "rdap-whois-registrant-conflict",
        ):
            with self.subTest(code=code), self.assertRaisesRegex(ValueError, "invalid report"):
                decode_report(
                    wire.encode(
                        raw
                        | {
                            "outcome": "warning",
                            "findings": [
                                {"stage": "authority", "severity": "warning", "code": code}
                            ],
                        }
                    ),
                    "audit",
                    wire.REVISION,
                )
        # Knowledge of the policy is not needed to retain an honestly classified failure.
        failure = raw | {
            "outcome": "failure",
            "findings": [
                {
                    "stage": "authority",
                    "severity": "failure",
                    "code": "managed-and-delegated-reference-collision",
                }
            ],
        }
        decoded = decode_report(wire.unprojectable(failure), "audit", wire.REVISION)
        self.assertIsNone(assess_report(decoded, None).scope_problem)

    def test_publisher_reads_exact_event_blobs_with_isolated_git_and_no_fallback(self) -> None:
        def reconcile() -> tuple[str, Mock]:
            client = Mock()
            client.find.return_value = _OPEN
            action = issues.update(
                client,
                lambda: wire.ATTEMPT,
                wire.forwarded(
                    wire.document(
                        "audit", observations=wire.OBSERVED, authority=1, selected=1, managed=1
                    )
                ),
                wire.forwarded(
                    wire.document(
                        "publication", observations={}, authority=1, selected=1, managed=1
                    )
                ),
                wire.REVISION,
                run=wire.BINDING,
            )
            return action, client

        expected_commands = [
            ("-t", wire.REVISION),
            ("-s", f"{wire.REVISION}:geofeed.csv"),
            ("-t", f"{wire.REVISION}:geofeed.csv"),
            ("blob", f"{wire.REVISION}:geofeed.csv"),
            ("-s", f"{wire.REVISION}:geofeed-policy.json"),
            ("-t", f"{wire.REVISION}:geofeed-policy.json"),
            ("blob", f"{wire.REVISION}:geofeed-policy.json"),
        ]
        feed = _feed(1)
        replies = [
            b"commit\n",
            f"{len(feed)}\n".encode("ascii"),
            b"blob\n",
            feed,
            f"{len(_EMPTY_POLICY)}\n".encode("ascii"),
            b"blob\n",
            _EMPTY_POLICY,
        ]
        for fault_at, bad in (
            (None, None),
            (1, b"99999999\n"),
            (2, b"tree\n"),
            (4, subprocess.CalledProcessError(1, "git")),
            (4, b"65537\n"),
            (6, b"corrupt".ljust(len(_EMPTY_POLICY))),
        ):
            with self.subTest(fault_at=fault_at, bad=bad):
                commands: list[tuple[str, ...]] = []

                def git(
                    argv: list[str],
                    *,
                    calls: list[tuple[str, ...]] = commands,
                    fault: int | None = fault_at,
                    error: bytes | subprocess.CalledProcessError | None = bad,
                    **kwargs: object,
                ) -> subprocess.CompletedProcess[bytes]:
                    self.assertEqual(
                        argv[:4], ["git", "--no-lazy-fetch", "--no-replace-objects", "cat-file"]
                    )
                    self.assertEqual(
                        kwargs["env"],
                        {
                            "PATH": "/synthetic/bin",
                            "GIT_CONFIG_NOSYSTEM": "1",
                            "GIT_CONFIG_GLOBAL": os.devnull,
                            "GIT_TERMINAL_PROMPT": "0",
                        },
                    )
                    self.assertEqual(kwargs["timeout"], 10)
                    i = len(calls)
                    calls.append(tuple(argv[4:]))
                    if i == fault:
                        if isinstance(error, subprocess.CalledProcessError):
                            raise error
                        assert isinstance(error, bytes)
                        return subprocess.CompletedProcess(argv, 0, error)
                    return subprocess.CompletedProcess(argv, 0, replies[i])

                with (
                    patch.dict(
                        os.environ,
                        {
                            "PATH": "/synthetic/bin",
                            "GH_ISSUE_TOKEN": "synthetic",
                            "GH_REF_TOKEN": "synthetic",
                            "GIT_CONFIG_COUNT": "1",
                            "GIT_DIR": "synthetic",
                            "HTTPS_PROXY": "http://proxy.example",
                        },
                        clear=True,
                    ),
                    patch("ip_geofeed.geofeed.files.subprocess.run", side_effect=git),
                ):
                    action, client = reconcile()
                if fault_at is None:
                    self.assertEqual(action, "closed")
                    client.write.assert_called_once_with(_OPEN, _CLOSE)
                    self.assertEqual(commands, expected_commands)
                else:
                    self.assertEqual(action, "updated")
                    self.assertIn(
                        "authority-scope-unavailable", client.write.call_args.args[1]["body"]
                    )
                    self.assertEqual(commands, expected_commands[: fault_at + 1])

    def test_recovery_is_pure_and_scope_and_attempt_precede_rendering(self) -> None:
        audit = decode_report(
            wire.encode(wire.document("audit", observations=wire.OBSERVED)),
            "audit",
            wire.REVISION,
        )
        publication = decode_report(
            wire.encode(wire.document("publication", observations={})),
            "publication",
            wire.REVISION,
        )
        warning = decode_report(
            wire.encode(wire.document("audit", observations=_EMPTY_OBSERVATION, prefixes=0)),
            "audit",
            wire.REVISION,
        )
        with patch(
            "ip_geofeed.geofeed.scope.read_revision_inputs",
            return_value=(wire.SCOPE_FEED.removesuffix(b"11.0.0.5/32,,,,\r\n"), wire.POLICY),
        ):
            shorter = revision_obligations(wire.REVISION)
        self.assertIsNotNone(shorter)
        for left, right, obligations, window, verdict in (
            (audit, publication, wire.OBLIGATIONS, wire.ATTEMPT, "recover"),
            (warning, publication, wire.OBLIGATIONS, wire.ATTEMPT, "attention"),
            (None, publication, wire.OBLIGATIONS, wire.ATTEMPT, "invalid-evidence"),
            (audit, publication, shorter, wire.ATTEMPT, "invalid-evidence"),
            (audit, publication, None, wire.ATTEMPT, "invalid-evidence"),
            (audit, publication, wire.OBLIGATIONS, None, "superseded"),
        ):
            with self.subTest(verdict=verdict):
                result = issues.decide_recovery(left, right, obligations=obligations, window=window)
                self.assertEqual(result.decision, verdict)

    def test_publisher_retains_valid_warning_and_failure_but_not_stale_warning(self) -> None:
        warning = wire.document("audit", observations=_EMPTY_OBSERVATION, prefixes=0, authority=1)
        failure = wire.document("publication", observations={}, authority=9) | {
            "outcome": "failure",
            "findings": [
                {"stage": "publication", "severity": "failure", "code": "publication-byte-mismatch"}
            ],
        }
        for window, expected_warning in (
            (wire.ATTEMPT, True),
            (EvaluationWindow(wire.EVALUATED + wire.TICK, wire.EVALUATION_DAY.end), False),
        ):
            with (
                self.subTest(warning_in_attempt=expected_warning),
                patch(
                    "ip_geofeed.geofeed.scope.read_revision_inputs",
                    return_value=(wire.SCOPE_FEED, wire.POLICY),
                ),
            ):
                client = Mock()
                client.find.return_value = _OPEN
                action = issues.update(
                    client,
                    Mock(return_value=window),
                    wire.forwarded(warning),
                    wire.forwarded(failure),
                    wire.REVISION,
                    run=wire.BINDING,
                )
                self.assertEqual(action, "updated")
                body = client.write.call_args.args[1]["body"]
                self.assertIn("publication-byte-mismatch", body)
                self.assertEqual("no-observed-origin-routes" in body, expected_warning)
                self.assertIn(
                    "authority-scope-mismatch" if expected_warning else "missing or invalid report",
                    body,
                )

    def test_publisher_still_rejects_a_short_plan_if_the_adapter_guard_is_removed(self) -> None:
        short = wire.document("audit", observations=wire.OBSERVED, authority=1)
        frame = wire.child_output(wire.encode(short))
        with self.assertRaisesRegex(ValueError, "authority-scope-mismatch"):
            live_checks._validated_report(
                frame,
                "audit",
                wire.REVISION,
                0,
                obligations=wire.OBLIGATIONS,
                audit_window=wire.ATTEMPT,
                run=wire.BINDING,
            )
        with patch.object(validation, "authority_scope_problem", return_value=None):
            exported = live_checks._validated_report(
                frame,
                "audit",
                wire.REVISION,
                0,
                obligations=wire.OBLIGATIONS,
                audit_window=wire.ATTEMPT,
                run=wire.BINDING,
            ).line
        client = Mock()
        client.find.return_value = _OPEN
        publication = wire.document("publication", observations={})
        with patch(
            "ip_geofeed.geofeed.scope.read_revision_inputs",
            return_value=(wire.SCOPE_FEED, wire.POLICY),
        ):
            self.assertEqual(
                issues.update(
                    client,
                    lambda: wire.ATTEMPT,
                    exported,
                    wire.forwarded(publication),
                    wire.REVISION,
                    run=wire.BINDING,
                ),
                "updated",
            )
        self.assertIn("authority-scope-mismatch", client.write.call_args.args[1]["body"])
