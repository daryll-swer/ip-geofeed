"""Exercise the strict CI adapter with a real local fake launcher, without network."""

import json
import shlex
from contextlib import redirect_stderr, redirect_stdout
from dataclasses import replace
from io import StringIO
from unittest.mock import patch

from ip_geofeed.cli import COMMANDS
from ip_geofeed.domain.common import object_fields
from ip_geofeed.domain.networks import network
from ip_geofeed.domain.obligations import InputObligations
from ip_geofeed.domain.reports import (
    MAX_FINDINGS,
    MAX_REPORT_CHARS,
    PUBLICATION_WINDOW,
    REPORT_EXIT,
    ReportMode,
    ReportOutcome,
    RunBinding,
)
from ip_geofeed.evidence.validation import assess_report, validate_report
from ip_geofeed.operations.publication import AUDIT_SECONDS
from tests.reference.obligations import accepted_inputs
from tests.support import wire
from tests.support.fixtures import fixture_document, report_window, serialise_fixture
from tests.support.live import (
    _CURRENT_RECEIPT,
    _FEED,
    _POLICY,
    AUDIT_ARGV,
    PUBLICATION_ARGV,
    REVISION,
    RUN,
    TRUSTED_AUTH,
    LiveChecksFixture,
    forwarded,
    line,
    make_report,
    report_fields,
)
from tests.support.wire import MANAGED_OBLIGATIONS
from tools import live_checks


class LiveChecksTests(LiveChecksFixture):
    def test_incompatible_terminal_failures_are_handed_off_but_not_logged_as_facts(self) -> None:
        codes = ("feed-http-status", "fetched-invalid-prefix")
        audit = line(
            report_fields()
            | {
                "outcome": "failure",
                "findings": [
                    {"stage": "feeds", "severity": "failure", "code": code} for code in codes
                ],
            }
        )
        publication = line(report_fields("publication"))
        self.reply("audit", audit, status=1)
        self.reply("verify-publication", publication)
        result = self.adapter(TRUSTED_AUTH)
        self.assertEqual(result.returncode, 1)
        self.assertIn(b"terminal-finding-contradiction", result.stdout)
        self.assertIn(b"unverified detail", result.stderr)
        for code in codes:
            self.assertNotIn(code.encode("ascii"), result.stdout + result.stderr)
        self.assertEqual(
            self.output.read_bytes(),
            b"audit=" + forwarded(audit) + b"publication=" + forwarded(publication),
        )

    def test_disputed_audit_is_handed_off_without_logging_raw_claims(self) -> None:
        first, sibling = "11.0.0.0/32", "11.0.0.1/32"
        audit = line(
            report_fields()
            | {
                "outcome": "failure",
                "findings": [
                    {"stage": "rpki", "severity": "failure", "code": code, "prefix": prefix}
                    for code, prefix in (
                        ("rpki-not-found", first),
                        ("rpki-invalid-asn", first),
                        ("rpki-invalid-length", sibling),
                    )
                ],
            }
        )
        publication = line(report_fields("publication"))
        self.reply("audit", audit, status=1)
        self.reply("verify-publication", publication)
        result = self.adapter(TRUSTED_AUTH)
        self.assertEqual(result.returncode, 1)
        self.assertIn(b"rpki-finding-contradiction", result.stdout)
        self.assertIn(f"`rpki-invalid-length` (`{sibling}`)".encode("ascii"), result.stderr)
        self.assertNotIn(first.encode("ascii"), result.stdout + result.stderr)
        self.assertEqual(
            self.output.read_bytes(),
            b"audit=" + forwarded(audit) + b"publication=" + forwarded(publication),
        )

    def test_adapter_rejects_two_managed_urls_for_a_single_address_in_either_family(self) -> None:
        self.reference_mode("two-managed")
        modes: tuple[tuple[ReportMode, str, str], ...] = (
            ("audit", "audit", "feeds"),
            ("publication", "verify-publication", "publication"),
        )
        for prefix in ("8.8.8.8/32", "2001:4860::1/128"):
            with self.subTest(prefix=prefix):
                feed = f"{prefix},,,,\r\n".encode("ascii")
                for name in ("event-feed", "geofeed.csv"):
                    (self.work / name).write_bytes(feed)
                for mode, command, stage in modes:
                    report = json.loads(line(report_fields(mode)))
                    del report["receipts"]
                    report["discovery"] = {"selected_urls": 2, "managed_urls": 2}
                    report["stages"][stage]["work"] = {
                        "expected": 2,
                        "attempted": 2,
                        "evaluated": 2,
                    }
                    self.reply(command, line(report))
                result = self.adapter(TRUSTED_AUTH)
                self.assertEqual((result.returncode, result.stdout), (2, b""))
                self.assertEqual(result.stderr.count(b"authority-scope-mismatch"), 2)
                self.assertFalse(self.output.exists())

    def test_adapter_rejects_delegated_url_claims_without_policy_delegations(self) -> None:
        control_audit = line(report_fields())
        control_publication = line(report_fields("publication"))
        for audit_counts, publication_counts in (
            ((1, 1), (1, 1)),
            ((1, 1), (2, 1)),
            ((1, 0), (1, 1)),
            ((2, 1), (2, 1)),
        ):
            with self.subTest(audit=audit_counts, publication=publication_counts):
                self.output.unlink(missing_ok=True)
                audit = json.loads(control_audit)
                audit["discovery"] = dict(
                    zip(("selected_urls", "managed_urls"), audit_counts, strict=True)
                )
                if audit_counts[0] == 2:
                    audit["stages"]["feeds"]["work"] = {
                        "expected": 2,
                        "attempted": 2,
                        "evaluated": 2,
                    }
                publication = json.loads(control_publication)
                publication["discovery"] = dict(
                    zip(("selected_urls", "managed_urls"), publication_counts, strict=True)
                )
                self.reply("audit", line(audit))
                self.reply("verify-publication", line(publication))
                result = self.adapter(TRUSTED_AUTH)
                expected = (forwarded(control_audit) if audit_counts == (1, 1) else b"") + (
                    forwarded(control_publication) if publication_counts == (1, 1) else b""
                )
                self.assertEqual(result.stdout, expected, result.stderr.decode("ascii"))
                self.assertEqual(
                    result.returncode,
                    0
                    if expected == forwarded(control_audit) + forwarded(control_publication)
                    else 2,
                )

    def test_adapter_allows_mixed_snapshots_and_valid_fully_delegated_selection(self) -> None:
        for fully_delegated, policy in (
            (False, b'{"version":1,"delegations":["8.8.8.0/25"],"https_ports":[]}'),
            (True, b'{"version":1,"delegations":["8.8.8.0/25","8.8.8.128/25"],"https_ports":[]}'),
        ):
            with self.subTest(fully_delegated=fully_delegated):
                self.output.unlink(missing_ok=True)
                for name in ("event-policy", "geofeed-policy.json"):
                    (self.work / name).write_bytes(policy)
                self.reference_mode("no-managed" if fully_delegated else "normal")
                scope = accepted_inputs(_FEED, policy)
                audit = json.loads(line(report_fields()))
                publication = json.loads(line(report_fields("publication")))
                required = 3 if fully_delegated else 2
                for report in (audit, publication):
                    del report["receipts"]
                    report["stages"]["authority"]["work"] = {
                        "expected": required,
                        "attempted": required,
                        "evaluated": required,
                    }
                if fully_delegated:
                    audit["discovery"] = {"selected_urls": 1, "managed_urls": 0}
                    publication["discovery"] = audit["discovery"]
                    publication["outcome"] = "warning"
                    publication["stages"]["publication"] = {
                        "state": "skipped",
                        "reason": "no-managed-urls",
                        "work": {"expected": 0, "attempted": 0, "evaluated": 0},
                    }
                    publication["findings"] = [
                        {
                            "stage": "publication",
                            "severity": "warning",
                            "code": "no-managed-publications",
                        }
                    ]
                else:
                    audit["discovery"] = {"selected_urls": 3, "managed_urls": 2}
                    audit["stages"]["feeds"]["work"] = {
                        "expected": 3,
                        "attempted": 3,
                        "evaluated": 3,
                    }
                    publication["discovery"] = {"selected_urls": 2, "managed_urls": 1}
                self.reply("audit", line(audit, scope=scope))
                self.reply("verify-publication", line(publication, scope=scope))
                result = self.adapter(TRUSTED_AUTH)
                self.assertEqual(result.returncode, 0, result.stderr.decode("ascii"))
                self.assertEqual(
                    result.stdout,
                    forwarded(line(audit, scope=scope)) + forwarded(line(publication, scope=scope)),
                )

    def test_adapter_matches_producer_commands_size_fields_and_exit_contract(self) -> None:
        self.assertEqual(
            REPORT_EXIT, {"pass": 0, "warning": 0, "failure": 1, "incomplete": 2, "superseded": 3}
        )
        self.assertGreater(live_checks.CHECK_SECONDS["audit"], AUDIT_SECONDS)
        self.assertGreater(live_checks.CHECK_SECONDS["publication"], PUBLICATION_WINDOW)
        self.assertEqual(
            live_checks.COMMANDS, {"audit": "audit", "publication": "verify-publication"}
        )
        self.assertLessEqual(set(live_checks.COMMANDS.values()), set(COMMANDS))

    def test_adapter_owns_run_binding_and_enforces_the_forwarded_size(self) -> None:
        raw = line(report_fields())
        self.reply("audit", raw)
        result = self.adapter({"GITHUB_RUN_ATTEMPT": "3"})
        rerun = RunBinding(RUN.id, 3)
        self.assertEqual((result.returncode, result.stdout), (0, forwarded(raw, rerun)))
        safe = result.stdout.decode("ascii").removesuffix("\n")
        self.assertEqual(validate_report(safe, "audit", REVISION, run=rerun), "pass")
        with self.assertRaises(ValueError):
            validate_report(safe, "audit", REVISION, run=RUN)
        self.output.unlink()
        # The adapter rejects a child's binding even when its identifiers happen to match.
        self.reply("audit", forwarded(raw))
        result = self.adapter()
        self.assertEqual((result.returncode, result.stdout), (2, b""))
        self.assertFalse(self.output.exists())
        with (
            patch.object(live_checks, "MAX_REPORT_CHARS", len(raw) - 1),
            self.assertRaises(ValueError),
        ):
            live_checks._validated_report(
                raw,
                "audit",
                REVISION,
                0,
                obligations=MANAGED_OBLIGATIONS,
                audit_window=report_window(),
                run=RUN,
            )

    def test_adapter_uses_child_wall_window_with_only_bounded_clock_skew(self) -> None:
        for evaluated_at, accepted in (
            ("2026-11-21T15:59:58Z", True),
            ("2026-11-21T15:59:57.999999Z", False),
            ("2026-11-21T16:00:02Z", True),
            ("2026-11-21T16:00:02.000001Z", False),
        ):
            with self.subTest(evaluated_at=evaluated_at):
                self.output.unlink(missing_ok=True)
                document = json.loads(line(report_fields()))
                document["observations"]["evaluated_at"] = evaluated_at
                raw = line(document)
                self.reply("audit", raw)
                result = self.adapter()
                self.assertEqual(
                    (result.returncode, result.stdout),
                    ((0, forwarded(raw)) if accepted else (2, b"")),
                )
                self.assertEqual(self.output.exists(), accepted)

    def test_adapter_reads_both_event_blobs_without_inheriting_credentials(self) -> None:
        self.reply("audit", line(report_fields()))
        self.reply("verify-publication", line(report_fields("publication")))
        result = self.adapter(
            TRUSTED_AUTH
            | {
                "GH_ISSUE_TOKEN": "synthetic-issue-credential",
                "GITHUB_TOKEN": "synthetic-ambient-credential",
                "GIT_DIR": "wrong-git-directory",
                "GIT_CONFIG_COUNT": "2",
                "HTTPS_PROXY": "http://proxy.example",
                "HOME": "ambient-home",
            }
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(len(self.output.read_bytes().splitlines()), 2)

    def test_adapter_rejects_positive_scope_mismatch_but_keeps_warning_diagnostics(self) -> None:
        good = line(report_fields("audit", "warning"))
        self.reply("audit", good)
        self.assertEqual(self.adapter().stdout, forwarded(good))
        self.output.unlink()
        wrong = json.loads(good)
        del wrong["receipts"]
        wrong["stages"]["authority"]["work"] = {"expected": 2, "attempted": 2, "evaluated": 2}
        self.reply("audit", line(wrong))
        result = self.adapter()
        self.assertEqual((result.returncode, result.stdout), (2, b""))
        self.assertIn(b"authority-scope-mismatch", result.stderr)
        self.assertIn(b"input-warning", result.stderr)
        self.assertFalse(self.output.exists())

    def test_scope_rejection_requalifies_details_only_after_an_unequal_scope_reread(self) -> None:
        before = InputObligations.derive(
            frozenset({network("9.9.9.0/24"), network("11.0.0.0/24")}),
            frozenset(),
            b"9.9.9.0/24,,,,\r\n11.0.0.0/24,,,,\r\n",
            MANAGED_OBLIGATIONS.policy_bytes,
        )
        doc = wire.document("audit", observations=wire.OBSERVED, authority=1, selected=1, managed=1)
        doc.update(
            revision=REVISION,
            outcome="warning",
            findings=[
                {
                    "stage": "feeds",
                    "severity": "warning",
                    "code": "omitted-fields",
                    "prefix": "8.8.8.0/24",
                }
            ],
        )
        raw = wire.child_output(wire.encode(doc))
        # If accepted before the child ran, this scope would allow forwarding.
        self.assertEqual(
            live_checks._validated_report(
                raw,
                "audit",
                REVISION,
                0,
                obligations=MANAGED_OBLIGATIONS,
                audit_window=wire.ATTEMPT,
                run=RUN,
            ).line,
            forwarded(raw).decode("ascii").removesuffix("\n"),
        )
        for changed, later in ((False, replace(before)), (True, MANAGED_OBLIGATIONS)):
            with (
                self.subTest(changed=changed),
                patch.object(
                    live_checks, "revision_obligations", side_effect=(before, later)
                ) as read,
                patch.object(live_checks, "matches_working_inputs", return_value=True),
                patch.object(
                    live_checks, "_capture", return_value=(raw, 0, wire.ATTEMPT)
                ) as capture,
                patch.object(live_checks, "assess_report", wraps=assess_report) as assess,
                redirect_stdout(StringIO()) as stdout,
                redirect_stderr(StringIO()) as stderr,
            ):
                status = live_checks._check(
                    "audit", REVISION, self.output, live_checks._Cancellation(), run=RUN
                )
            self.assertEqual((status, stdout.getvalue()), (2, ""))
            self.assertFalse(self.output.exists())
            self.assertEqual(read.call_count, 2)
            capture.assert_called_once()
            self.assertEqual(
                [entry.args[1] for entry in assess.call_args_list],
                [before, later] if changed else [before],
            )
            if changed:
                self.assertIs(assess.call_args_list[0].args[0], assess.call_args_list[1].args[0])
            log = stderr.getvalue()
            self.assertIn("ERROR: audit authority-scope-mismatch", log)
            self.assertEqual("`omitted-fields` (`8.8.8.0/24`) (warning)" in log, changed)
            self.assertEqual("unverified detail" in log, not changed)

    def test_adapter_blocks_a_pass_if_either_working_blob_drifted_before_or_during_child(
        self,
    ) -> None:
        audit = line(report_fields())
        self.reply("audit", audit)
        for name, accepted in (("geofeed.csv", _FEED), ("geofeed-policy.json", _POLICY)):
            path = self.work / name
            original = self.work / "geofeed"
            launcher = original.read_text(encoding="ascii")
            drift = accepted + (b"# drift\r\n" if name.endswith(".csv") else b"\n")
            for pre_drift in (True, False):
                with self.subTest(name=name, pre_drift=pre_drift):
                    path.write_bytes(drift if pre_drift else accepted)
                    (self.work / "replacement").write_bytes(accepted if pre_drift else drift)
                    original.write_text(
                        launcher.replace(
                            "set -eu\n", f"set -eu\n/bin/cp replacement {shlex.quote(name)}\n"
                        ),
                        encoding="ascii",
                    )
                    result = self.adapter()
                    self.assertEqual((result.returncode, result.stdout), (2, b""))
                    self.assertIn(b"authority-scope-unavailable", result.stderr)
                    self.assertFalse(self.output.exists())
            original.write_text(launcher, encoding="ascii")
            path.write_bytes(accepted)

    def test_unknown_scope_does_not_suppress_a_verified_failure_or_blocked_input(self) -> None:
        (self.work / "event-policy").unlink()
        cases: tuple[tuple[ReportOutcome, int], ...] = (
            ("warning", 0),
            ("failure", 1),
            ("incomplete", 2),
        )
        for outcome, status in cases:
            with self.subTest(outcome=outcome):
                self.output.unlink(missing_ok=True)
                audit = line(report_fields("audit", outcome))
                self.reply("audit", audit, status=status)
                result = self.adapter()
                if status == 0:
                    self.assertEqual((result.returncode, result.stdout), (2, b""))
                    self.assertIn(b"authority-scope-unavailable", result.stderr)
                    self.assertIn(b"input-warning", result.stderr)
                    self.assertFalse(self.output.exists())
                else:
                    self.assertEqual((result.returncode, result.stdout), (status, forwarded(audit)))
                    self.assertTrue(self.output.exists())

    def test_malformed_policy_blocks_pass_even_when_working_bytes_match(self) -> None:
        for name in ("event-policy", "geofeed-policy.json"):
            (self.work / name).write_bytes(b'{"version":1,"delegations":[false],"https_ports":[]}')
        self.reply("audit", line(report_fields()))
        result = self.adapter()
        self.assertEqual((result.returncode, result.stdout), (2, b""))
        self.assertIn(b"authority-scope-unavailable", result.stderr)
        self.assertFalse(self.output.exists())

    def test_invalid_audit_does_not_block_valid_publication_or_forward_raw_bytes(self) -> None:
        self.reply("audit", b"untrusted raw bytes\n", status=1)
        publication = line(report_fields("publication"))
        self.reply("verify-publication", publication)

        result = self.adapter(TRUSTED_AUTH)

        self.assertEqual((result.returncode, result.stdout), (2, forwarded(publication)))
        self.assertEqual(
            result.stderr, b"ERROR: audit returned no valid report\n" + _CURRENT_RECEIPT * 3
        )
        self.assertEqual(self.output.read_bytes(), b"publication=" + forwarded(publication))
        self.assert_invocations(AUDIT_ARGV, PUBLICATION_ARGV)

    def test_adapter_rejects_warning_exit_with_positive_bgp_and_unevaluated_rpki(self) -> None:
        report = make_report(outcome="warning")
        document = json.loads(serialise_fixture(report))
        document["stages"]["rpki"] = {
            "state": "incomplete",
            "reason": "work-unknown",
            "work": {"expected": None, "attempted": 0, "evaluated": 0},
        }
        audit = line(document)
        self.reply("audit", audit, status=0)
        publication = line(report_fields("publication"))
        self.reply("verify-publication", publication)

        result = self.adapter(TRUSTED_AUTH)

        self.assertEqual((result.returncode, result.stdout), (2, forwarded(publication)))
        self.assertEqual(
            result.stderr, b"ERROR: audit returned no valid report\n" + _CURRENT_RECEIPT * 3
        )
        self.assertEqual(self.output.read_bytes(), b"publication=" + forwarded(publication))
        self.assert_invocations(AUDIT_ARGV, PUBLICATION_ARGV)

    def test_adapter_forwards_incomplete_report_with_missing_required_rpki(self) -> None:
        report = make_report(outcome="warning", skip_rpki=True)
        audit = line(fixture_document(report))
        self.reply("audit", audit, status=2)
        publication = line(report_fields("publication"))
        self.reply("verify-publication", publication)

        result = self.adapter(TRUSTED_AUTH)

        self.assertEqual(
            (result.returncode, result.stdout, result.stderr),
            (2, forwarded(audit) + forwarded(publication), _CURRENT_RECEIPT * 3),
        )
        self.assertEqual(
            self.output.read_bytes(),
            b"audit=" + forwarded(audit) + b"publication=" + forwarded(publication),
        )
        self.assert_invocations(AUDIT_ARGV, PUBLICATION_ARGV)

    def test_adapter_rejects_missing_rpki_marker_with_proven_rpki_failure(self) -> None:
        report = make_report(outcome="warning", skip_rpki=True)
        failure = {
            "stage": "rpki",
            "severity": "failure",
            "code": "rpki-invalid-asn",
            "prefix": "8.8.8.0/24",
        }
        audit = line(dict(fixture_document(report), findings=[*report.findings, failure]))
        self.reply("audit", audit, status=2)
        publication = line(report_fields("publication"))
        self.reply("verify-publication", publication)

        result = self.adapter(TRUSTED_AUTH)

        self.assertEqual((result.returncode, result.stdout), (2, forwarded(publication)))
        self.assertEqual(
            result.stderr, b"ERROR: audit returned no valid report\n" + _CURRENT_RECEIPT * 3
        )
        self.assertEqual(self.output.read_bytes(), b"publication=" + forwarded(publication))
        self.assert_invocations(AUDIT_ARGV, PUBLICATION_ARGV)

    def test_invalid_publication_does_not_discard_audit(self) -> None:
        audit = line(report_fields())
        self.reply("audit", audit)
        self.reply("verify-publication", audit)

        result = self.adapter(TRUSTED_AUTH)

        self.assertEqual((result.returncode, result.stdout), (2, forwarded(audit)))
        self.assertEqual(
            result.stderr, _CURRENT_RECEIPT * 3 + b"ERROR: publication returned no valid report\n"
        )
        self.assertEqual(self.output.read_bytes(), b"audit=" + forwarded(audit))
        self.assert_invocations(AUDIT_ARGV, PUBLICATION_ARGV)

    def test_finding_count_is_bounded_independently_of_report_bytes(self) -> None:
        report = report_fields()
        total = MAX_FINDINGS + 1
        feed = b"".join(f"8.8.8.{index}/32,,,,\r\n".encode("ascii") for index in range(total))
        for name in ("event-feed", "geofeed.csv"):
            (self.work / name).write_bytes(feed)
        authority = object_fields(object_fields(report["stages"])["authority"])
        authority["work"] = {
            "expected": total,
            "attempted": total,
            "evaluated": total,
        }
        findings = [
            {
                "stage": "authority",
                "severity": "info",
                "code": "plaintext-whois-url-binding",
                "prefix": f"8.8.8.{index}/32",
            }
            for index in range(total)
        ]
        valid = line(report | {"findings": findings[:-1]})
        self.reply("audit", valid)
        result = self.adapter()
        self.assertEqual((result.returncode, result.stdout), (0, forwarded(valid)))
        self.assertEqual(self.output.read_bytes(), b"audit=" + forwarded(valid))

        self.reply("audit", line(report | {"findings": findings}))
        result = self.adapter()
        self.assertEqual((result.returncode, result.stdout), (2, b""))
        self.assertEqual(result.stderr, b"ERROR: audit returned no valid report\n")
        self.assertEqual(self.output.read_bytes(), b"audit=" + forwarded(valid))

    def test_pr_pass_claim_with_failed_stage_is_neither_logged_nor_written(self) -> None:
        failure = report_fields(outcome="failure")
        self.reply("audit", line(failure | {"outcome": "pass"}))

        result = self.adapter()

        self.assertEqual((result.returncode, result.stdout), (2, b""))
        self.assertEqual(result.stderr, b"ERROR: audit returned no valid report\n")
        self.assertFalse(self.output.exists())
        self.assert_invocations(AUDIT_ARGV)

    def test_bad_framing_or_envelope_is_not_logged_or_written(self) -> None:
        regular = report_fields()
        valid = line(regular)
        cases = {
            "missing": (b"", 0),
            "no LF": (valid[:-1], 0),
            "CRLF": (valid[:-1] + b"\r\n", 0),
            "extra line": (valid + b"::noise::untrusted\n", 0),
            "non-ASCII": (valid[:-2] + b"\xff}\n", 0),
            "non-compact": (b" " + valid, 0),
            "interior space": (valid.replace(b'":', b'": ', 1), 0),
            "invalid JSON": (b"{untrusted\n", 0),
            "duplicate top key": (b'{"version":3,' + valid[1:], 0),
            "old version": (line(regular | {"version": 2}), 0),
            "duplicate nested key": (
                line(regular | {"observations": {}}).replace(
                    b'"observations":{}', b'"observations":{"a":1,"a":2}'
                ),
                0,
            ),
            "missing key": (
                line({key: value for key, value in regular.items() if key != "stages"}),
                0,
            ),
            "extra key": (line(regular | {"unexpected": "untrusted"}), 0),
            "bad version": (line(regular | {"version": True}), 0),
            "bad mode": (line(regular | {"mode": "publication"}), 0),
            "bad revision": (line(regular | {"revision": "b" * 40}), 0),
            "bad findings shape": (line(regular | {"findings": {}}), 0),
            "bad observations shape": (line(regular | {"observations": []}), 0),
            "bad stages shape": (line(regular | {"stages": []}), 0),
            "wrong exit": (valid, 1),
            "unknown exit": (valid, 7),
        }
        self.output.write_bytes(b"previous-step=value\n")
        for name, (stdout, status) in cases.items():
            with self.subTest(name=name):
                self.reply("audit", stdout, status=status)
                result = self.adapter()
                self.assertEqual((result.returncode, result.stdout), (2, b""))
                self.assertEqual(result.stderr, b"ERROR: audit returned no valid report\n")
                self.assertEqual(self.output.read_bytes(), b"previous-step=value\n")

    def test_oversized_stdout_is_rejected_instead_of_truncated(self) -> None:
        valid = line(report_fields())
        padding = MAX_REPORT_CHARS + 1 - len(valid)
        for excess in (1, MAX_REPORT_CHARS * 4):
            with self.subTest(excess=excess):
                oversized = valid + b"x" * (padding + excess)
                self.reply("audit", oversized)
                result = self.adapter()
                self.assertEqual((result.returncode, result.stdout), (2, b""))
                self.assertIn(b"ERROR: audit returned no valid report\n", result.stderr)
                self.assertFalse(self.output.exists())
