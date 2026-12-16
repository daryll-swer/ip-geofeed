"""Independent input, adapter and publisher controls for policy cells."""

import json
from unittest.mock import Mock, patch

from ip_geofeed.domain.common import object_fields
from ip_geofeed.evidence.decoding import decode_report
from ip_geofeed.evidence.validation import assess_report
from ip_geofeed.github import issues
from ip_geofeed.github.reporting import render_report_details
from tests.reference.obligations import Scope, accepted_inputs
from tests.support import wire
from tests.support.scope import _EMPTY_POLICY, _OPEN, RevisionScopeFixture
from tools import live_checks


class RevisionScopeTests(RevisionScopeFixture):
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
                    model = accepted_inputs(feed, policy.encode("ascii"))
                    omit = (
                        frozenset({("8.8.8.8/31", 0)})
                        if mixed or len(details) == 1
                        else frozenset()
                    )
                    encoded = wire.encode(doc, scope=model, omit=omit)
                    if allowed:
                        self.assertIsNone(
                            assess_report(
                                decode_report(encoded, mode, wire.REVISION), inputs
                            ).scope_problem
                        )
                    else:
                        with self.assertRaises(ValueError):
                            live_checks._validated_report(
                                wire.child_output(encoded),
                                mode,
                                wire.REVISION,
                                0,
                                obligations=inputs,
                                audit_window=wire.ATTEMPT,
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
                    encoded = wire.encode(
                        doc,
                        scope=accepted_inputs(feed, policy.encode("ascii")),
                        omit=frozenset({("8.8.0.0/19", 2)}) if missing else frozenset(),
                    )
                    frame = wire.child_output(encoded)
                    if allowed:
                        self.assertEqual(
                            live_checks._validated_report(
                                frame,
                                mode,
                                wire.REVISION,
                                0,
                                obligations=inputs,
                                audit_window=wire.ATTEMPT,
                            ).line,
                            encoded,
                        )
                    else:
                        with self.assertRaises(ValueError):
                            live_checks._validated_report(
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
                    wire.unprojectable(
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
                body = "\n".join(render_report_details(assess_report(report, inputs)))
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
                absent = {(child, 0)} if prefix == child else {(parent, 1)}
                if managed_missing:
                    absent.add((parent, 0))
                raw = wire.document(
                    "audit",
                    observations=wire.OBSERVED,
                    authority=2,
                    selected=1 if managed_missing else 2,
                    managed=0 if managed_missing else 1,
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
                # When the named feed has no selection, its claim can only
                # be attributed to a failed group on another prefix.
                seed = (
                    findings
                    if has_cell
                    else [
                        *findings,
                        {"stage": "feeds", "severity": "failure", "code": "feed-http-status"},
                    ]
                )
                encoded = json.loads(
                    wire.encode(
                        raw | {"outcome": "failure", "findings": seed},
                        scope=accepted_inputs(inputs.feed_bytes, inputs.policy_bytes),
                        omit=frozenset(absent),
                    )
                )
                report = decode_report(
                    wire.encode(encoded | {"findings": findings}),
                    "audit",
                    wire.REVISION,
                )
                body = "\n".join(render_report_details(assess_report(report, inputs)))
                self.assertIn(code, body)
                self.assertEqual("feed-http-status" in body, has_cell)
                self.assertEqual("`audit/feeds`: **failure**" in body, has_cell)
                self.assertEqual("**unverified detail** (reported failure)" in body, not has_cell)

        raw = wire.document("audit", observations=wire.OBSERVED, authority=2, selected=2, managed=1)
        # Both terminal denials fit only when at least two delegated cells remain.
        for prefix, fits in (("8.8.8.8/31", False), ("8.8.8.8/30", True)):
            with self.subTest(delegated=prefix):
                policy = f'{{"version":1,"delegations":["{prefix}"],"https_ports":[]}}'.encode(
                    "ascii"
                )
                inputs = self.load_obligations(b"8.8.9.0/32,,,,\r\n", policy)
                findings = [
                    {"stage": stage, "severity": "failure", "code": code, "prefix": prefix}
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
                                {
                                    "stage": "feeds",
                                    "severity": "incomplete",
                                    "code": "finding-limit",
                                },
                            ],
                        },
                        scope=accepted_inputs(inputs.feed_bytes, inputs.policy_bytes),
                    ),
                    "audit",
                    wire.REVISION,
                )
                body = "\n".join(render_report_details(assess_report(limited, inputs)))
                self.assertIn("feed-http-status", body)
                self.assertIn("finding-limit", body)
                self.assertEqual("unverified detail" in body, not fits)
                for finding in findings[:2]:
                    self.assertEqual(finding["code"] in body, fits)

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
        lines = "\n".join(render_report_details(assess_report(report, inputs)))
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
                    scope = accepted_inputs(inputs.feed_bytes, inputs.policy_bytes)
                    # Group 0 served the larger prefix. Alter only attribution.
                    control = wire.encode(
                        raw
                        | {
                            "outcome": severity,
                            "findings": [missing, finding | {"prefix": "8.8.9.0/31"}],
                        },
                        scope=scope,
                        omit=frozenset({("8.8.8.8/32", 0)}),
                    )
                    if prefix == "8.8.8.8/32":
                        control = control.replace(
                            f'"code":"{code}","prefix":"8.8.9.0/31"',
                            f'"code":"{code}","prefix":"{prefix}"',
                        )
                    report = decode_report(
                        control,
                        "audit",
                        wire.REVISION,
                    )
                    if severity == "warning":
                        expected = "authority-scope-mismatch" if prefix == "8.8.8.8/32" else None
                        self.assertEqual(assess_report(report, inputs).scope_problem, expected)
                    else:
                        self.assertEqual(report.outcome, "failure")
                        rendered = "\n".join(render_report_details(assess_report(report, inputs)))
                        self.assertIn("owned-reference-undiscoverable", rendered)
                        if prefix == "8.8.8.8/32":
                            self.assertNotIn("feed-http-status", rendered)
                            self.assertNotIn("`audit/feeds`: **failure**", rendered)
                            self.assertIn(
                                "`audit/feeds`: **unverified detail** (reported failure)", rendered
                            )
                            self.assertIn(
                                "feed-http-status",
                                "\n".join(render_report_details(assess_report(report, None))),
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
                    assess_report(checked, inputs).scope_problem,
                    None if allowed else "authority-scope-mismatch",
                )

    def test_publisher_omits_impossible_negative_detail_only_when_policy_is_known(self) -> None:
        feed = b"11.0.0.0/31,,,,\r\n"
        scope = accepted_inputs(feed, _EMPTY_POLICY)
        # Both receipts have a selection. Only the /31 has room for a
        # delegated miss as well, even without the accepted scope.
        for label in ("9.9.9.9/32", "9.9.9.8/31"):
            with self.subTest(label=label):
                self._check_publisher_miss(feed, scope, label)

    def _check_publisher_miss(self, feed: bytes, scope: Scope, label: str) -> None:
        reported_scope = accepted_inputs(f"{label},,,,\r\n".encode("ascii") + feed, _EMPTY_POLICY)
        audit = wire.document(
            "audit", observations=wire.OBSERVED, authority=2, selected=1, managed=1
        ) | {
            "outcome": "failure",
            "findings": [
                {
                    "stage": "authority",
                    "severity": "failure",
                    "code": "delegated-reference-missing",
                    "prefix": label,
                },
                {
                    "stage": "authority",
                    "severity": "failure",
                    "code": "lease-does-not-cover-row",
                    "prefix": "11.0.0.0/31",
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
                patch("ip_geofeed.geofeed.scope.read_revision_inputs", return_value=(feed, policy)),
            ):
                client = Mock()
                client.find.return_value = _OPEN
                self.assertEqual(
                    issues.update(
                        client,
                        lambda: wire.ATTEMPT,
                        wire.forwarded(audit, scope=reported_scope),
                        wire.forwarded(publication, scope=scope),
                        wire.REVISION,
                        run=wire.BINDING,
                    ),
                    "updated",
                )
                body = client.write.call_args.args[1]["body"]
                supported = policy != _EMPTY_POLICY and label == "9.9.9.8/31"
                self.assertEqual("delegated-reference-missing" in body, supported)
                self.assertIn("`audit/authority`: **failure**", body)
                self.assertEqual("unverified detail" in body, not supported)
                self.assertIn("lease-does-not-cover-row", body)
                self.assertIn("publication-byte-mismatch", body)
