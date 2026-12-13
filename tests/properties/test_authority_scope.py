"""Independent input, adapter and publisher controls for v3 authority scope."""

import os
import subprocess
import unittest
from unittest.mock import Mock, patch

from ip_geofeed.domain.common import object_fields
from ip_geofeed.domain.networks import Span, network
from ip_geofeed.domain.obligations import InputObligations
from ip_geofeed.domain.observations import EvaluationWindow
from ip_geofeed.geofeed.scope import revision_obligations
from ip_geofeed.github import issues
from ip_geofeed.github.reporting import authority_scope_problem, decode_report, render_issue_lines
from tests import wire
from tools import live_checks

_EMPTY_POLICY = b'{"version":1,"delegations":[],"https_ports":[]}'
_OPEN = issues.TrackingIssue(42, "Fixture", "Earlier", "open", None)
_CLOSE = {"state": "closed", "state_reason": "completed"}
_EMPTY_OBSERVATION = wire.OBSERVED | {
    "snapshot_rows": 0,
    "collectors": 0,
    "matching_paths": 0,
    "prefixes": 0,
}


def _feed(count: int) -> bytes:
    return b"".join(f"11.0.{i // 256}.{i % 256}/32,,,,\r\n".encode("ascii") for i in range(count))


class RevisionScopeTests(unittest.TestCase):
    def test_missing_label_with_a_managed_selection_still_uses_the_raw_selection_budget(
        self,
    ) -> None:
        feed = b"8.8.8.8/31,,,,\r\n8.8.9.9/32,,,,\r\n"
        missing = {
            "stage": "authority",
            "severity": "warning",
            "code": "owned-reference-undiscoverable",
            "prefix": "8.8.8.8/31",
        }
        selected = {
            "stage": "authority",
            "severity": "warning",
            "code": "rdap-geofeed-media-type-missing",
            "prefix": "8.8.8.8/31",
        }
        duplicate = selected | {"severity": "info", "code": "plaintext-whois-url-binding"}
        for total, mixed, details, allowed in (
            (4096, False, [missing, selected], False),
            (4095, False, [missing, selected], True),
            (4095, False, [missing, selected, duplicate], True),
            (4096, False, [missing], True),
            (4096, True, [missing, selected], True),
        ):
            delegations = ["9.9.0.0/16", "8.8.8.9/32"] if mixed else ["9.9.0.0/16"]
            policy = wire.encode({"version": 1, "delegations": delegations, "https_ports": []})
            inputs = self.load_obligations(feed, policy.encode("ascii"))
            for mode in ("audit", "publication"):
                with self.subTest(mode=mode, total=total, mixed=mixed, details=len(details)):
                    doc = wire.document(
                        mode,
                        observations=wire.OBSERVED if mode == "audit" else {},
                        authority=2 + len(delegations),
                        selected=total,
                        managed=1,
                    ) | {"outcome": "warning", "findings": details}
                    report = decode_report(wire.encode(doc), mode, wire.REVISION)
                    self.assertEqual(
                        authority_scope_problem(report, inputs),
                        None if allowed else "authority-scope-mismatch",
                    )

    def test_policy_spans_can_exhaust_the_raw_selection_budget_in_both_modes(self) -> None:
        feed = b"8.8.0.0/19,,,,\r\n"
        for delegated, selected, managed, missing, allowed in (
            ("8.8.8.8/32", 4096, 4095, False, False),
            ("8.8.8.8/32", 4095, 4094, False, True),
            ("8.8.8.8/32", 4096, 4094, False, True),
            ("8.8.8.8/32", 2, 1, False, True),
            ("8.8.8.0/21", 4096, 1, False, False),
            ("8.8.8.0/21", 4096, 1, True, True),
        ):
            policy = wire.encode({"version": 1, "delegations": [delegated], "https_ports": []})
            inputs = self.load_obligations(feed, policy.encode("ascii"))
            for mode in ("audit", "publication"):
                with self.subTest(
                    mode=mode, delegated=delegated, urls=(selected, managed), missing=missing
                ):
                    doc = wire.document(
                        mode,
                        observations=wire.OBSERVED if mode == "audit" else {},
                        authority=2,
                        selected=selected,
                        managed=managed,
                    )
                    if missing:
                        doc |= {
                            "outcome": "warning",
                            "findings": [
                                {
                                    "stage": "authority",
                                    "severity": "warning",
                                    "code": "owned-reference-undiscoverable",
                                    "prefix": "8.8.0.0/19",
                                }
                            ],
                        }
                    frame = wire.child_output(wire.encode(doc))
                    if allowed:
                        self.assertEqual(
                            live_checks._report(
                                frame,
                                mode,
                                wire.REVISION,
                                0,
                                obligations=inputs,
                                audit_window=wire.ATTEMPT,
                            ),
                            wire.encode(doc),
                        )
                    else:
                        with self.assertRaisesRegex(ValueError, "authority-scope-mismatch"):
                            live_checks._report(
                                frame,
                                mode,
                                wire.REVISION,
                                0,
                                obligations=inputs,
                                audit_window=wire.ATTEMPT,
                            )

    def test_collision_needs_remaining_cells_and_only_conclusive_lease_denials_consume_them(
        self,
    ) -> None:
        parent = "8.8.8.8/31"
        inputs = self.load_obligations(
            f"{parent},,,,\r\n".encode("ascii"),
            b'{"version":1,"delegations":["8.8.8.9/32"],"https_ports":[]}',
        )
        for denial in (
            "lease-invalid",
            "lease-no-route",
            "lease-no-irr",
            "lease-does-not-cover-row",
            "lease-evidence-unavailable",
        ):
            with self.subTest(denial=denial):
                raw = wire.document(
                    "audit", observations=wire.OBSERVED, authority=2, selected=2, managed=1
                )
                incomplete = denial == "lease-evidence-unavailable"
                if incomplete:
                    object_fields(raw["stages"])["authority"] = wire.execution(
                        "incomplete", "work-incomplete", 2, 2, 1
                    )
                report = decode_report(
                    wire.encode(
                        raw
                        | {
                            "outcome": "incomplete" if incomplete else "failure",
                            "findings": [
                                {
                                    "stage": "authority",
                                    "severity": "failure",
                                    "code": "managed-and-delegated-reference-collision",
                                },
                                {
                                    "stage": "authority",
                                    "severity": "incomplete" if incomplete else "failure",
                                    "code": denial,
                                    "prefix": parent,
                                },
                                {
                                    "stage": "feeds",
                                    "severity": "failure",
                                    "code": "feed-http-status",
                                    "prefix": parent,
                                },
                            ],
                        }
                    ),
                    "audit",
                    wire.REVISION,
                )
                body = "\n".join(render_issue_lines(report, "audit", obligations=inputs))
                self.assertIn(denial, body)
                self.assertIn(
                    "feed-http-status", body
                )  # The parent can still supply a delegated cell.
                self.assertEqual("managed-and-delegated-reference-collision" in body, incomplete)
                self.assertEqual("**unverified detail** (reported failure)" in body, not incomplete)

    def test_missing_cells_are_deducted_independently_for_each_policy_class(self) -> None:
        policy = b'{"version":1,"delegations":["8.8.8.9/32"],"https_ports":[]}'
        inputs = self.load_obligations(b"8.8.8.8/31,,,,\r\n", policy)
        parent, child = "8.8.8.8/31", "8.8.8.9/32"
        for code, prefix, managed_missing, has_cell in (
            ("delegated-reference-missing", child, False, False),
            ("delegation-inherits-external-reference", child, False, False),
            ("delegated-reference-missing", parent, False, True),
            ("delegated-reference-missing", parent, True, False),
        ):
            with self.subTest(code=code, prefix=prefix, managed_missing=managed_missing):
                raw = wire.document(
                    "audit",
                    observations=wire.OBSERVED,
                    authority=2,
                    selected=2,
                    managed=1,
                )
                findings = [
                    {"stage": "authority", "severity": "failure", "code": code, "prefix": prefix},
                    {
                        "stage": "feeds",
                        "severity": "failure",
                        "code": "feed-http-status",
                        "prefix": prefix,
                    },
                ]
                if managed_missing:
                    findings.append(
                        {
                            "stage": "authority",
                            "severity": "failure",
                            "code": "leased-reference-missing",
                            "prefix": parent,
                        }
                    )
                report = decode_report(
                    wire.encode(raw | {"outcome": "failure", "findings": findings}),
                    "audit",
                    wire.REVISION,
                )
                body = "\n".join(render_issue_lines(report, "audit", obligations=inputs))
                self.assertIn(code, body)
                self.assertEqual("feed-http-status" in body, has_cell)
                self.assertEqual("`audit/feeds`: **failure**" in body, has_cell)
                self.assertEqual("**unverified detail** (reported failure)" in body, not has_cell)

        # Two codes at one label need not identify two different missing cells.
        inputs = self.load_obligations(
            b"8.8.9.0/32,,,,\r\n",
            b'{"version":1,"delegations":["8.8.8.8/31"],"https_ports":[]}',
        )
        raw = wire.document("audit", observations=wire.OBSERVED, authority=2, selected=2, managed=1)
        findings = [
            {"stage": stage, "severity": "failure", "code": code, "prefix": parent}
            for stage, code in (
                ("authority", "delegated-reference-missing"),
                ("authority", "delegation-inherits-external-reference"),
                ("feeds", "feed-http-status"),
            )
        ]
        limited = decode_report(
            wire.encode(
                raw
                | {
                    "outcome": "incomplete",
                    "findings": [
                        *findings,
                        {"stage": "feeds", "severity": "incomplete", "code": "finding-limit"},
                    ],
                }
            ),
            "audit",
            wire.REVISION,
        )
        body = "\n".join(render_issue_lines(limited, "audit", obligations=inputs))
        self.assertIn("feed-http-status", body)
        self.assertIn("finding-limit", body)
        self.assertNotIn("unverified detail", body)

    def test_partial_discovery_can_supply_real_diagnostics_without_committing_a_selection(
        self,
    ) -> None:
        inputs = self.load_obligations(b"8.8.8.8/32,,,,\r\n8.8.9.0/31,,,,\r\n", _EMPTY_POLICY)
        raw = wire.document("audit", observations=wire.OBSERVED, authority=2)
        stages = object_fields(raw["stages"])
        stages["authority"] = wire.execution("incomplete", "work-incomplete", 2, 2, 0)
        stages["feeds"] = wire.execution("skipped", "authority-blocked", None, 0, 0)
        report = decode_report(
            wire.encode(
                raw
                | {
                    "outcome": "incomplete",
                    "discovery": None,
                    "findings": [
                        {
                            "stage": "authority",
                            "severity": "warning",
                            "code": "rdap-geofeed-media-type-missing",
                            "prefix": "8.8.8.8/32",
                        },
                        {
                            "stage": "authority",
                            "severity": "incomplete",
                            "code": "ambiguous-registry-reference",
                            "prefix": "8.8.8.8/32",
                        },
                    ],
                }
            ),
            "audit",
            wire.REVISION,
        )
        lines = "\n".join(render_issue_lines(report, "audit", obligations=inputs))
        self.assertIn("rdap-geofeed-media-type-missing", lines)
        self.assertIn("ambiguous-registry-reference", lines)
        self.assertNotIn("unverified detail", lines)

    def test_selection_detail_cannot_also_come_from_an_exhausted_cell(self) -> None:
        inputs = self.load_obligations(b"8.8.8.8/32,,,,\r\n8.8.9.0/31,,,,\r\n", _EMPTY_POLICY)
        raw = wire.document("audit", observations=wire.OBSERVED, authority=2, selected=1, managed=1)
        missing = {
            "stage": "authority",
            "severity": "warning",
            "code": "owned-reference-undiscoverable",
            "prefix": "8.8.8.8/32",
        }
        for stage, code, severity in (
            ("feeds", "omitted-fields", "warning"),
            ("authority", "rdap-geofeed-media-type-missing", "warning"),
            ("feeds", "feed-http-status", "failure"),
        ):
            for prefix in ("8.8.8.8/32", "8.8.9.0/31"):
                with self.subTest(code=code, prefix=prefix):
                    finding = {"stage": stage, "severity": severity, "code": code, "prefix": prefix}
                    report = decode_report(
                        wire.encode(raw | {"outcome": severity, "findings": [missing, finding]}),
                        "audit",
                        wire.REVISION,
                    )
                    if severity == "warning":
                        expected = "authority-scope-mismatch" if prefix == "8.8.8.8/32" else None
                        self.assertEqual(authority_scope_problem(report, inputs), expected)
                    else:
                        self.assertEqual(report.outcome, "failure")
                        rendered = "\n".join(
                            render_issue_lines(report, "audit", obligations=inputs)
                        )
                        self.assertIn("owned-reference-undiscoverable", rendered)
                        if prefix == "8.8.8.8/32":
                            self.assertNotIn("feed-http-status", rendered)
                            self.assertNotIn("`audit/feeds`: **failure**", rendered)
                            self.assertIn(
                                "`audit/feeds`: **unverified detail** (reported failure)", rendered
                            )
                            self.assertIn(
                                "feed-http-status", "\n".join(render_issue_lines(report, "audit"))
                            )
                        else:
                            self.assertIn("feed-http-status", rendered)
                            self.assertIn("`audit/feeds`: **failure**", rendered)

    def test_single_address_does_not_corroborate_two_distinct_urls(self) -> None:
        for prefix in ("8.8.8.8/32", "2001:4860::1/128"):
            for count in (1, 2):
                with (
                    self.subTest(prefix=prefix, urls=count),
                    patch(
                        "ip_geofeed.geofeed.scope.read_revision_inputs",
                        return_value=(f"{prefix},,,,\r\n".encode("ascii"), _EMPTY_POLICY),
                    ),
                ):
                    client = Mock()
                    client.find.return_value = _OPEN
                    audit = wire.document(
                        "audit",
                        observations=wire.OBSERVED,
                        authority=1,
                        selected=count,
                        managed=count,
                    )
                    publication = wire.document(
                        "publication", observations={}, authority=1, selected=count, managed=count
                    )
                    result = issues.update(
                        client,
                        lambda: wire.ATTEMPT,
                        wire.forwarded(audit),
                        wire.forwarded(publication),
                        wire.REVISION,
                        run=wire.BINDING,
                    )
                    self.assertEqual(result, "closed" if count == 1 else "updated")

    def test_missing_managed_cell_reduces_capacity_and_positive_details_must_fit(self) -> None:
        inputs = self.load_obligations(b"8.8.8.8/31,,,,\r\n", _EMPTY_POLICY)
        missing = {
            "stage": "authority",
            "severity": "warning",
            "code": "owned-reference-undiscoverable",
            "prefix": "8.8.8.8/31",
        }
        plaintext = {
            "stage": "authority",
            "severity": "info",
            "code": "plaintext-whois-url-binding",
            "prefix": "8.8.8.8/31",
        }
        for count, findings, allowed in (
            (2, [plaintext], True),
            (1, [missing, plaintext], True),
            (2, [missing], False),
            (1, [plaintext | {"prefix": "9.9.9.9/32"}], False),
        ):
            with self.subTest(count=count, findings=findings):
                doc = wire.document(
                    "audit",
                    observations=wire.OBSERVED,
                    authority=1,
                    selected=count,
                    managed=count,
                ) | {"outcome": "warning" if missing in findings else "pass", "findings": findings}
                checked = decode_report(wire.encode(doc), "audit", wire.REVISION)
                self.assertEqual(
                    authority_scope_problem(checked, inputs),
                    None if allowed else "authority-scope-mismatch",
                )

    def test_publisher_omits_impossible_negative_detail_only_when_policy_is_known(self) -> None:
        audit = wire.document(
            "audit", observations=wire.OBSERVED, authority=1, selected=1, managed=1
        ) | {
            "outcome": "failure",
            "findings": [
                {
                    "stage": "authority",
                    "severity": "failure",
                    "code": "delegated-reference-missing",
                    "prefix": "9.9.9.9/32",
                },
                {
                    "stage": "authority",
                    "severity": "failure",
                    "code": "lease-does-not-cover-row",
                    "prefix": "11.0.0.0/32",
                },
            ],
        }
        publication = wire.document(
            "publication", observations={}, authority=1, selected=1, managed=1
        ) | {
            "outcome": "failure",
            "findings": [
                {"stage": "publication", "severity": "failure", "code": "publication-byte-mismatch"}
            ],
        }
        for policy in (_EMPTY_POLICY, b"malformed"):
            with (
                self.subTest(known=policy == _EMPTY_POLICY),
                patch(
                    "ip_geofeed.geofeed.scope.read_revision_inputs", return_value=(_feed(1), policy)
                ),
            ):
                client = Mock()
                client.find.return_value = _OPEN
                self.assertEqual(
                    issues.update(
                        client,
                        lambda: wire.ATTEMPT,
                        wire.forwarded(audit),
                        wire.forwarded(publication),
                        wire.REVISION,
                        run=wire.BINDING,
                    ),
                    "updated",
                )
                body = client.write.call_args.args[1]["body"]
                self.assertEqual("delegated-reference-missing" in body, policy != _EMPTY_POLICY)
                self.assertIn("`audit/authority`: **failure**", body)
                self.assertEqual("unverified detail" in body, policy == _EMPTY_POLICY)
                self.assertIn("lease-does-not-cover-row", body)
                self.assertIn("publication-byte-mismatch", body)

    def load_obligations(self, feed: bytes, policy: bytes) -> InputObligations:
        with patch("ip_geofeed.geofeed.scope.read_revision_inputs", return_value=(feed, policy)):
            obligations = revision_obligations(wire.REVISION)
        if obligations is None:
            self.fail("expected valid obligations")
        return obligations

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
                decoded = decode_report(wire.encode(raw), "audit", wire.REVISION)
                self.assertEqual(
                    authority_scope_problem(decoded, obligations),
                    None if allowed else "authority-scope-mismatch",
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
                report = decode_report(wire.encode(raw), "audit", wire.REVISION)
                self.assertEqual(
                    authority_scope_problem(report, inputs),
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
                decoded = decode_report(wire.encode(doc), "audit", wire.REVISION)
                self.assertEqual(
                    authority_scope_problem(decoded, obligations),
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
            authority_scope_problem(decode_report(wire.encode(doc), "audit", wire.REVISION), opaque)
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
        decoded = decode_report(wire.encode(failure), "audit", wire.REVISION)
        self.assertIsNone(authority_scope_problem(decoded, None))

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
            live_checks._report(
                frame,
                "audit",
                wire.REVISION,
                0,
                obligations=wire.OBLIGATIONS,
                audit_window=wire.ATTEMPT,
                run=wire.BINDING,
            )
        with patch.object(live_checks, "authority_scope_problem", return_value=None):
            exported = live_checks._report(
                frame,
                "audit",
                wire.REVISION,
                0,
                obligations=wire.OBLIGATIONS,
                audit_window=wire.ATTEMPT,
                run=wire.BINDING,
            )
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
