import json
import os
import subprocess
import sys
import unittest
from contextlib import redirect_stdout
from io import StringIO
from unittest.mock import Mock, patch
from urllib.parse import parse_qs, urlsplit

from ip_geofeed.authority.routing import Observation
from ip_geofeed.domain.common import object_fields
from ip_geofeed.domain.networks import network
from ip_geofeed.domain.observations import ObservationEvidence
from ip_geofeed.domain.policy import Policy
from ip_geofeed.domain.reports import (
    MAX_FINDINGS,
    MAX_REPORT_CHARS,
    Report,
    ReportMode,
    ReportSeverity,
    ReportStage,
    RunBinding,
)
from ip_geofeed.evidence.validation import validate_report
from ip_geofeed.geofeed.parser import parse_feed
from ip_geofeed.github.client import GitHubAPI
from ip_geofeed.github.currency import PUBLICATION_REPOSITORY, current_run
from ip_geofeed.github.issues import (
    BOT,
    MARKER,
    TITLE,
    Issues,
    TrackingIssue,
    main,
)
from ip_geofeed.networking.transport import Response
from ip_geofeed.operations.audit import audit
from ip_geofeed.operations.publication import main as run_live_check
from ip_geofeed.runtime import ROOT, STRICT_FLAGS
from tests.support.fixtures import (
    OBSERVATION_TIME,
    Timer,
    bind_fixture,
    complete_work,
    fixture_document,
    issue_lines,
    reconcile_fixture,
    report_fixture,
    report_json,
    report_window,
    response,
    serialise_fixture,
    stale_currency,
)
from tests.support.publication import EXPECTED, URL, discover_url
from tests.support.wire import MANAGED_OBLIGATIONS, encode

REVISION = "a" * 40


class IssuesTests(unittest.TestCase):
    def setUp(self) -> None:
        self.enterContext(
            patch("ip_geofeed.github.issues.revision_obligations", return_value=MANAGED_OBLIGATIONS)
        )
        self.audit = report_json("audit", REVISION)
        self.publication = report_json("publication", REVISION)
        self.issues = Mock()
        self.issues.find.return_value = None
        self.issues.api.pauses = 0

    def test_runtime_is_required_before_cli_parsing(self) -> None:
        with (
            patch(
                "ip_geofeed.github.issues.runtime.require_runtime",
                side_effect=SystemExit("runtime"),
            ),
            patch("ip_geofeed.github.issues.argparse.ArgumentParser") as parser,
            self.assertRaisesRegex(SystemExit, "runtime"),
        ):
            main(["--apply"])
        parser.assert_not_called()

    def test_no_apply_is_refused_before_transport(self) -> None:
        with (
            patch("sys.argv", ["ip_geofeed.github.issues.py"]),
            patch("ip_geofeed.github.issues.Transport") as network_client,
            patch("builtins.print"),
        ):
            self.assertEqual(main([]), 2)
        network_client.assert_not_called()

    def test_publisher_dispatch_without_site_packages_refuses_untrusted_context(self) -> None:
        # Start the real isolated source entrypoint, without the parent's workflow environment.
        result = subprocess.run(  # noqa: S603 - pinned interpreter and local source, no shell.
            [sys.executable, *STRICT_FLAGS, "-S", str(ROOT / "src"), "reconcile-issue", "--apply"],
            env={},
            capture_output=True,
            encoding="ascii",
            check=False,
            timeout=10,
        )
        self.assertEqual(
            (result.returncode, result.stdout, result.stderr),
            (
                2,
                "issue-publisher-not-authorised\n",
                "",
            ),
        )

    def test_apply_requires_exact_workflow_context_before_transport(self) -> None:
        for field, value in (
            ("GITHUB_ACTIONS", "True"),
            ("GITHUB_REPOSITORY", "owner/repo"),
            ("GITHUB_REPOSITORY", PUBLICATION_REPOSITORY.upper()),
            ("GITHUB_REF", "refs/heads/feature"),
            ("GITHUB_REF", "refs/tags/main"),
            ("GITHUB_EVENT_NAME", "pull_request"),
            ("GITHUB_EVENT_NAME", ""),
        ):
            env = self.workflow_env("synthetic")
            env[field] = value
            with (
                self.subTest(field=field, value=value),
                patch.dict(os.environ, env, clear=True),
                patch("ip_geofeed.github.issues.Transport") as transport,
                patch("builtins.print") as log,
            ):
                self.assertEqual(main(["--apply"]), 2)
                transport.assert_not_called()
                log.assert_called_once_with("issue-publisher-not-authorised")

    def test_abbreviated_apply_is_not_authorisation(self) -> None:
        with (
            patch.dict(os.environ, self.workflow_env("synthetic"), clear=True),
            patch("sys.stderr"),
            patch("ip_geofeed.github.issues.Transport") as transport,
            self.assertRaises(SystemExit) as error,
        ):
            main(["--app"])
        self.assertEqual(error.exception.code, 2)
        transport.assert_not_called()

    def test_help_names_the_command_without_exposing_the_launcher_path(self) -> None:
        with (
            patch("sys.argv", ["/private/synthetic/path/geofeed"]),
            redirect_stdout(StringIO()) as output,
            self.assertRaises(SystemExit) as error,
        ):
            main(["--help"])
        self.assertEqual(error.exception.code, 0)
        self.assertIn("usage: geofeed reconcile-issue", output.getvalue())
        self.assertNotIn("/private/synthetic/path", output.getvalue())

    def workflow_env(self, token: str) -> dict[str, str]:
        return {
            "GITHUB_ACTIONS": "true",
            "GITHUB_REF": "refs/heads/main",
            "GITHUB_EVENT_NAME": "push",
            "GITHUB_REPOSITORY": PUBLICATION_REPOSITORY,
            "GITHUB_SHA": REVISION,
            "GITHUB_RUN_ID": "10",
            "GITHUB_RUN_ATTEMPT": "1",
            "GH_ISSUE_TOKEN": token,
            "AUDIT_REPORT": bind_fixture(self.audit, RunBinding(10, 1)),
            "PUBLICATION_REPORT": bind_fixture(self.publication, RunBinding(10, 1)),
        }

    def test_entrypoint_accepts_legacy_and_long_stateless_tokens(self) -> None:
        run = {
            "id": 10,
            "run_number": 7,
            "run_attempt": 1,
            "event": "push",
            "head_branch": "main",
            "head_sha": REVISION,
            "created_at": "2026-11-21T16:00:00Z",
            "run_started_at": "2026-11-21T16:00:00Z",
            "head_repository": {"full_name": PUBLICATION_REPOSITORY},
        }
        for token in (
            "ghs_" + "a" * 36,
            "ghs_fixture_" + "a" * 40 + "." + "b" * 426 + "." + "c" * 40,
        ):
            replies = [
                response(run),
                response({"workflow_runs": [run], "total_count": 1}),
                response({"ref": "refs/heads/main", "object": {"type": "commit", "sha": REVISION}}),
                response({"workflow_runs": [run], "total_count": 1}),
                response([]),
            ]
            with (
                self.subTest(length=len(token)),
                patch.dict(os.environ, self.workflow_env(token), clear=True),
                patch("sys.argv", ["ip_geofeed.github.issues.py", "--apply"]),
                patch("builtins.print") as log,
                patch(
                    "ip_geofeed.networking.transport.Transport._exchange", side_effect=replies
                ) as exchange,
            ):
                self.assertEqual(main(["--apply"]), 0)
                log.assert_called_once_with("issue-unchanged")
            self.assertEqual(exchange.call_count, 5)
            for call in exchange.call_args_list:
                self.assertEqual((call.args[0].host, call.args[0].port), ("api.github.com", 443))
                self.assertEqual(call.args[4] if len(call.args) > 4 else "GET", "GET")
            self.assertEqual(
                [call.kwargs.get("github_token") for call in exchange.call_args_list], [token] * 5
            )

    def test_entrypoint_token_rejections_are_named_and_do_not_start_transport(self) -> None:
        for token, code in (
            ("", "github-token-missing"),
            ("x" * 4097, "github-token-size-limit"),
            ("synthetic\r\nInjected: secret", "github-token-unsafe-header"),
            ("synthetic\u00e9", "github-token-unsafe-header"),
        ):
            with (
                self.subTest(code=code),
                patch.dict(os.environ, self.workflow_env(token), clear=True),
                patch("sys.argv", ["ip_geofeed.github.issues.py", "--apply"]),
                patch("builtins.print") as log,
                patch("ip_geofeed.github.issues.Transport") as transport,
            ):
                self.assertEqual(main(["--apply"]), 2)
                transport.assert_not_called()
                log.assert_called_once_with(f"issue-publisher-incomplete: {code}")

    def test_entrypoint_emits_safe_fetch_error_code(self) -> None:
        with (
            patch.dict(os.environ, self.workflow_env("synthetic"), clear=True),
            patch("sys.argv", ["ip_geofeed.github.issues.py", "--apply"]),
            patch("builtins.print") as log,
            patch(
                "ip_geofeed.networking.transport.Transport._exchange",
                return_value=response({}, status=401),
            ),
        ):
            self.assertEqual(main(["--apply"]), 2)
            log.assert_called_once_with(
                "issue-publisher-incomplete: github-http-status "
                "operation=workflow-run status=401 attempt=1 throttle=none"
            )

    def test_issue_api_only_edits_marked_bot_issue(self) -> None:
        marked = {
            "number": 9,
            "title": "Previous title",
            "state": "open",
            "body": MARKER + "\nprevious",
            "user": {"login": BOT},
        }
        another = {**marked, "number": 10, "user": {"login": "human"}}
        transport = Mock()
        transport.github_exchange.side_effect = [
            response([marked, another]),
            response([marked, another]),
            response(dict(marked, state="closed", state_reason="completed")),
        ]
        issues = Issues(GitHubAPI(transport, "token", Timer().deadline), "owner/repo")
        self.assertEqual(
            reconcile_fixture(issues, report_window, self.audit, self.publication, REVISION),
            "closed",
        )
        operation = transport.github_exchange.call_args
        self.assertEqual(operation.args[0], "/repos/owner/repo/issues/9")
        self.assertEqual(
            operation.kwargs,
            {"method": "PATCH", "payload": {"state": "closed", "state_reason": "completed"}},
        )

    def test_only_complete_current_recovery_could_close(self) -> None:
        self.issues.find.return_value = TrackingIssue(
            123, TITLE, MARKER + "\nprevious", "open", None
        )
        self.assertEqual(
            reconcile_fixture(self.issues, report_window, self.audit, "", REVISION), "updated"
        )
        self.assertNotEqual(self.issues.write.call_args.args[1].get("state"), "closed")
        self.issues.write.reset_mock()
        current = Mock(side_effect=[report_window(), None])
        self.assertEqual(
            reconcile_fixture(self.issues, current, self.audit, self.publication, REVISION),
            "superseded",
        )
        self.issues.write.assert_not_called()
        self.assertEqual(
            reconcile_fixture(self.issues, report_window, self.audit, self.publication, REVISION),
            "closed",
        )
        self.assertEqual(self.issues.write.call_args.args[1]["state"], "closed")

    def test_null_missing_or_contradictory_report_evidence_cannot_close(self) -> None:
        self.issues.find.return_value = TrackingIssue(
            123, TITLE, MARKER + "\nprevious", "open", None
        )
        for mode in ("audit", "publication"):
            document = json.loads(report_json(mode, REVISION))
            for field in document:
                missing = {key: value for key, value in document.items() if key != field}
                for altered in (missing, dict(document, **{field: None})):
                    with self.subTest(mode=mode, field=field, altered=altered):
                        self.issues.write.reset_mock()
                        audit, publication = self.audit, self.publication
                        if mode == "audit":
                            audit = json.dumps(altered)
                        else:
                            publication = json.dumps(altered)
                        self.assertEqual(
                            reconcile_fixture(
                                self.issues, report_window, audit, publication, REVISION
                            ),
                            "updated",
                        )
                        self.assertEqual(self.issues.write.call_args.args[1]["state"], "open")
            self.assertFalse(
                issue_lines(json.dumps(dict(document, outcome="failure")), mode, REVISION)[0]
            )

    def test_superseded_and_injected_report_never_publish_unsafe_text(self) -> None:
        report = Report("publication", REVISION)
        complete_work(report, "input")
        stale_currency(report)
        current = Mock(return_value=report_window())
        self.assertEqual(
            reconcile_fixture(
                self.issues, current, self.audit, serialise_fixture(report), REVISION
            ),
            "superseded",
        )
        current.assert_not_called()
        self.issues.find.assert_not_called()
        self.issues.write.assert_not_called()
        tampered = json.loads(report_json("audit", REVISION, "warning"))
        tampered["findings"][0]["code"] = "@someone https://user:secret@example.org"
        complete, lines = issue_lines(json.dumps(tampered), "audit", REVISION)
        self.assertFalse(complete)
        self.assertNotIn("secret", lines[0])
        self.assertIn("invalid report", lines[0])
        tampered["findings"][0].update({"code": "safe", "prefix": "127.0.0.0/8"})
        self.assertIn("invalid report", issue_lines(json.dumps(tampered), "audit", REVISION)[1][0])

    def test_routing_evidence_mutations_never_allow_close(self) -> None:
        self.issues.find.return_value = TrackingIssue(123, TITLE, MARKER + "\nold", "open", None)
        base = report_fixture("audit", REVISION)
        for key, invalid_values in (
            ("scope", ("another-source", None)),
            ("snapshot_at", ("yesterday", "2026-02-30T10:00:00Z", "0001-01-01T00:00:00+23:00")),
            ("evaluated_at", (None, "2026-11-21T16:00:00+00:00", "2026-11-21T16:00Z")),
            ("snapshot_rows", (False, 2, 30001)),
            ("collectors", (False, -1, 0, "2")),
            ("matching_paths", (True, -1, 0, 1, 2.0)),
            ("prefixes", (False, -1, 0, 4)),
        ):
            for value in invalid_values:
                with self.subTest(key=key, value=value):
                    document = fixture_document(base)
                    observations = object_fields(document["observations"]) | {key: value}
                    raw = json.dumps(dict(document, observations=observations))
                    self.issues.write.reset_mock()
                    self.assertEqual(
                        reconcile_fixture(
                            self.issues, report_window, raw, self.publication, REVISION
                        ),
                        "updated",
                    )
                    self.assertEqual(self.issues.write.call_args.args[1]["state"], "open")
                    self.assertIn("invalid report", self.issues.write.call_args.args[1]["body"])

    def test_observation_age_at_evaluation_cannot_be_replayed_as_fresh(self) -> None:
        document = json.loads(self.audit)
        document["observations"]["snapshot_at"] = "2020-01-01T00:00:00Z"
        with self.assertRaisesRegex(ValueError, "missing or invalid report"):
            validate_report(json.dumps(document), "audit", REVISION)

    def test_positive_bgp_with_unevaluated_rpki_is_rejected_before_issue_recovery(self) -> None:
        self.issues.find.return_value = TrackingIssue(123, TITLE, MARKER + "\nold", "open", None)
        for severity in ("warning", "failure", "incomplete"):
            with self.subTest(severity=severity):
                base = report_fixture("audit", REVISION)
                base.add("authority", severity, "test-authority")
                document = json.loads(serialise_fixture(base))
                document["stages"]["rpki"]["work"]["expected"] = None
                document["stages"]["rpki"]["work"]["attempted"] = 0
                document["stages"]["rpki"]["work"]["evaluated"] = 0
                document["stages"]["rpki"].update(state="incomplete", reason="work-unknown")
                raw = json.dumps(document)
                self.assertEqual(
                    reconcile_fixture(self.issues, report_window, raw, self.publication, REVISION),
                    "updated",
                )
                payload = self.issues.write.call_args.args[1]
                self.assertEqual(payload["state"], "open")
                self.assertIn("invalid report", payload["body"])
                with self.assertRaisesRegex(ValueError, "missing or invalid report"):
                    validate_report(raw, "audit", REVISION)

    def test_positive_bgp_rejects_rpki_warnings_and_mislabelled_missing_evidence(self) -> None:
        cases: tuple[tuple[ReportStage, ReportSeverity, str, str | None], ...] = (
            ("rpki", "warning", "invented-warning", None),
            ("rpki", "warning", "rpki-evidence-missing", None),
            ("rpki", "failure", "rpki-evidence-missing", None),
            ("rpki", "incomplete", "rpki-evidence-missing", "8.8.8.0/24"),
            ("authority", "incomplete", "rpki-evidence-missing", None),
        )
        for stage, severity, code, prefix in cases:
            with self.subTest(stage=stage, severity=severity, code=code, prefix=prefix):
                base = report_fixture("audit", REVISION)
                base.add(stage, severity, "test-finding")
                finding = {"stage": stage, "severity": severity, "code": code}
                if prefix is not None:
                    finding["prefix"] = prefix
                raw = json.dumps(dict(fixture_document(base), findings=[finding]))
                with self.assertRaisesRegex(ValueError, "missing or invalid report"):
                    validate_report(raw, "audit", REVISION)

        base = report_fixture("audit", REVISION)
        base.add("rpki", "incomplete", "deadline-exceeded")
        warning = {"stage": "rpki", "severity": "warning", "code": "invented-warning"}
        raw = json.dumps(dict(fixture_document(base), findings=[*base.findings, warning]))
        with self.assertRaisesRegex(ValueError, "missing or invalid report"):
            validate_report(raw, "audit", REVISION)

    def test_report_schema_rejects_extra_missing_and_contradictory_fields(self) -> None:
        base = report_fixture("audit", REVISION)
        audit_document = fixture_document(base)
        observations = object_fields(audit_document["observations"])
        for document in (
            dict(audit_document, unknown="unexpected"),
            dict(audit_document, revision="b" * 40),
            dict(audit_document, mode="publication"),
            dict(audit_document, observations={}),
            dict(audit_document, observations=observations | {"extra": 0}),
            dict(
                audit_document,
                observations={
                    key: value for key, value in observations.items() if key != "collectors"
                },
            ),
            dict(
                audit_document,
                stages=json.loads(serialise_fixture(base))["stages"] | {"bgp": "warning"},
                outcome="warning",
            ),
            dict(audit_document, findings=[{"stage": "rpki", "severity": "failure", "code": "x"}]),
            dict(
                audit_document,
                findings=[{"stage": "rpki", "severity": "info", "code": "x", "extra": 0}],
            ),
        ):
            with self.subTest(document=document):
                raw = json.dumps(document)
                with self.assertRaisesRegex(ValueError, "^missing or invalid report$"):
                    validate_report(raw, "audit", REVISION)
                complete, lines = issue_lines(raw, "audit", REVISION)
                self.assertFalse(complete)
                self.assertIn("invalid report", lines[0])
        publication = report_fixture("publication", REVISION)
        altered = json.loads(serialise_fixture(publication)) | {
            "observations": audit_document["observations"]
        }
        self.assertIn(
            "invalid report",
            issue_lines(json.dumps(altered), "publication", REVISION)[1][0],
        )

    def test_reserved_finding_cannot_claim_another_stage_or_severity(self) -> None:
        cases: tuple[tuple[ReportMode, str, str, str], ...] = (
            ("audit", "authority", "warning", "rpki-invalid-length"),
            ("audit", "authority", "warning", "local-file-unavailable"),
            ("publication", "publication", "warning", "publication-byte-mismatch"),
            ("publication", "authority", "warning", "publication-http-status"),
        )
        for mode, stage, severity, code in cases:
            with self.subTest(mode=mode, stage=stage, code=code):
                document = json.loads(report_json(mode, REVISION))
                document["outcome"] = severity
                finding = {"stage": stage, "severity": severity, "code": "synthetic-warning"}
                document["findings"] = [finding]
                self.assertEqual(validate_report(json.dumps(document), mode, REVISION), severity)
                finding["code"] = code
                with self.assertRaises(ValueError):
                    validate_report(json.dumps(document), mode, REVISION)

    def test_valid_empty_observation_warns_without_rpki_and_cannot_close(self) -> None:
        self.issues.find.return_value = TrackingIssue(123, TITLE, MARKER + "\nold", "open", None)
        for collectors in (0, 2):
            report = Report("audit", REVISION)
            complete_work(report, "input")
            evidence = Mock()
            evidence.observations.return_value = Observation(
                (),
                ObservationEvidence(
                    OBSERVATION_TIME, OBSERVATION_TIME, collectors, collectors, 0, 0
                ),
            )
            evidence.transport.get.return_value = Response(200, EXPECTED, {}, URL)
            with patch(
                "ip_geofeed.operations.audit.discover",
                side_effect=lambda _feed, _policy, _evidence, _deadline, status, _origins, **_kw: (
                    discover_url(URL, status)
                ),
            ):
                audit(
                    parse_feed(EXPECTED, own=True),
                    Policy((), frozenset()),
                    evidence,
                    Timer().deadline,
                    report,
                )
            evidence.rpki.assert_not_called()
            self.assertEqual(report.stages["rpki"].reason, "no-observed-routes")
            self.issues.write.reset_mock()
            self.assertEqual(
                reconcile_fixture(
                    self.issues,
                    report_window,
                    serialise_fixture(report),
                    self.publication,
                    REVISION,
                ),
                "updated",
            )
            payload = self.issues.write.call_args.args[1]
            self.assertEqual(payload["state"], "open")
            self.assertIn("no-observed-origin-routes", payload["body"])
            self.assertIn("`audit/rpki`: **skipped** (`no-observed-routes`)", payload["body"])
            for altered in (
                dict(fixture_document(report), findings=[]),
                dict(
                    fixture_document(report),
                    stages=json.loads(serialise_fixture(report))["stages"]
                    | {
                        "rpki": {
                            "state": "complete",
                            "reason": None,
                            "work": {
                                "expected": 1,
                                "attempted": 1,
                                "evaluated": 1,
                            },
                        },
                    },
                ),
                dict(
                    fixture_document(report),
                    observations=object_fields(fixture_document(report)["observations"])
                    | {"matching_paths": 1},
                ),
            ):
                self.assertIn(
                    "invalid report", issue_lines(json.dumps(altered), "audit", REVISION)[1][0]
                )

    def test_uncorroborated_supersession_is_invalid_not_a_noop(self) -> None:
        report = Report("publication", REVISION)
        complete_work(report, "input")
        stale_currency(report)
        document = fixture_document(report)
        for altered in (
            dict(document, findings=[]),
            dict(
                document, findings=[{"stage": "currency", "severity": "superseded", "code": "fake"}]
            ),
            dict(document, observations={"scope": "ripe-ris-bgp-state"}),
            dict(
                document,
                stages=json.loads(serialise_fixture(report))["stages"]
                | {
                    "input": {
                        "state": "incomplete",
                        "reason": "work-unknown",
                        "work": {
                            "expected": None,
                            "attempted": 0,
                            "evaluated": 0,
                        },
                    },
                },
            ),
        ):
            with self.subTest(altered=altered):
                complete, lines = issue_lines(json.dumps(altered), "publication", REVISION)
                self.assertFalse(complete)
                self.assertIn("invalid report", lines[0])

    def test_actual_input_failure_handoff_preserves_failure_and_unevaluated_checks(self) -> None:
        for mode in ("audit", "publication"):
            with (
                self.subTest(mode=mode),
                patch(
                    "ip_geofeed.operations.publication.read_bounded",
                    return_value=b"invalid-prefix,US,,,\r\n",
                ),
                patch("ip_geofeed.operations.publication.Transport") as transport,
                redirect_stdout(StringIO()) as output,
            ):
                self.assertEqual(run_live_check(mode, ["--revision", REVISION]), 1)
            transport.assert_not_called()
            complete, lines = issue_lines(output.getvalue().removesuffix("\n"), mode, REVISION)
            self.assertFalse(complete)
            self.assertIn(f"- `{mode}/input`: **failure**", lines)
            self.assertTrue(any("**skipped** (`invalid-input`)" in line for line in lines))
            self.assertTrue(all("invalid report" not in line for line in lines))

    def test_finding_overflow_handoff_remains_incomplete(self) -> None:
        report = report_fixture("audit", REVISION)
        for i in range(MAX_FINDINGS + 1):
            report.add("authority", "warning", f"fixture-warning-{i}")
        complete, lines = issue_lines(serialise_fixture(report), "audit", REVISION)
        self.assertFalse(complete)
        self.assertIn("- `audit/authority`: `finding-limit` (incomplete)", lines)
        self.assertIn("- `audit/authority`: **incomplete**", lines)

    def test_size_fallback_handoff_is_incomplete_before_or_after_checks(self) -> None:
        for mode in ("audit", "publication"):
            for evaluated in (False, True):
                with self.subTest(mode=mode, evaluated=evaluated):
                    report = report_fixture(mode, REVISION) if evaluated else Report(mode, REVISION)
                    stage = ("bgp" if mode == "audit" else "publication") if evaluated else "input"
                    doc = json.loads(serialise_fixture(report))
                    doc.update(
                        outcome="incomplete",
                        findings=[
                            {"stage": stage, "code": "report-size-limit", "severity": "incomplete"}
                        ],
                    )
                    raw = json.dumps(doc)
                    self.assertLessEqual(len(raw), MAX_REPORT_CHARS)
                    expected = (
                        fixture_document(report_fixture("audit", REVISION))["observations"]
                        if mode == "audit" and evaluated
                        else {}
                    )
                    self.assertEqual(json.loads(raw)["observations"], expected)
                    complete, lines = issue_lines(raw, mode, REVISION)
                    self.assertFalse(complete)
                    self.assertIn(f"- `{mode}/{stage}`: `report-size-limit` (incomplete)", lines)

    def test_size_fallback_marker_survives_a_full_set_of_actionable_findings(self) -> None:
        report = report_fixture("audit", REVISION)
        doc = json.loads(serialise_fixture(report))
        doc.update(
            outcome="incomplete",
            findings=[
                {"stage": "bgp", "severity": "incomplete", "code": "report-size-limit"},
                {"stage": "authority", "severity": "incomplete", "code": "finding-limit"},
                *(
                    {"stage": "authority", "severity": "warning", "code": f"fixture-incomplete-{i}"}
                    for i in range(MAX_FINDINGS - 2)
                ),
            ],
        )
        complete, lines = issue_lines(json.dumps(doc), "audit", REVISION)
        self.assertFalse(complete)
        self.assertIn("- `audit/bgp`: `report-size-limit` (incomplete)", lines)
        self.assertIn("- `audit/authority`: `finding-limit` (incomplete)", lines)
        self.assertIn("- `audit/bgp`: **incomplete**", lines)

    def test_publication_input_size_fallback_accepts_evaluated_later_stages(self) -> None:
        report = report_fixture("publication", REVISION)
        document = dict(
            fixture_document(report),
            outcome="incomplete",
            findings=[{"stage": "input", "severity": "incomplete", "code": "report-size-limit"}],
        )
        complete, lines = issue_lines(encode(document), "publication", REVISION)
        self.assertFalse(complete)
        self.assertIn("- `publication/input`: `report-size-limit` (incomplete)", lines)
        document["findings"] = [{"stage": "input", "severity": "incomplete", "code": "other"}]
        self.assertIn(
            "invalid report", issue_lines(json.dumps(document), "publication", REVISION)[1][0]
        )

    def test_report_reader_rejects_oversized_input(self) -> None:
        raw = self.audit + " " * (MAX_REPORT_CHARS - len(self.audit) + 1)
        with self.assertRaisesRegex(ValueError, "^missing or invalid report$"):
            validate_report(raw, "audit", REVISION)
        self.assertIn("invalid report", issue_lines(raw, "audit", REVISION)[1][0])

    def test_shared_validation_rejects_invalid_json_modes_and_duplicate_keys(self) -> None:
        for raw, mode in (
            ("{", "audit"),
            ("null", "audit"),
            ("[" * 2000 + "]" * 2000, "audit"),
            (self.audit.replace('"version":4', '"version":4,"version":4'), "audit"),
            (self.audit, "wrong-mode"),
        ):
            with (
                self.subTest(mode=mode, prefix=raw[:30]),
                self.assertRaisesRegex(ValueError, "^missing or invalid report$"),
            ):
                validate_report(raw, mode, REVISION)

    def test_actionable_findings_labelled_info_cannot_close(self) -> None:
        self.issues.find.return_value = TrackingIssue(123, TITLE, MARKER + "\nold", "open", None)
        cases: tuple[tuple[ReportStage, str], ...] = (
            ("publication", "publication-byte-mismatch"),
            ("authority", "publication-byte-mismatch"),
            ("publication", "geofeed-signature-not-verified"),
        )
        for stage, code in cases:
            with self.subTest(stage=stage, code=code):
                report = report_fixture("publication", REVISION)
                report.add(stage, "info", code)
                raw = serialise_fixture(report)
                with self.assertRaisesRegex(ValueError, "^missing or invalid report$"):
                    validate_report(raw, "publication", REVISION)
                self.issues.write.reset_mock()
                self.assertEqual(
                    reconcile_fixture(self.issues, report_window, self.audit, raw, REVISION),
                    "updated",
                )
                payload = self.issues.write.call_args.args[1]
                self.assertEqual(payload["state"], "open")
                self.assertIn("invalid report", payload["body"])

    def test_known_authority_info_does_not_prevent_recovery(self) -> None:
        report = report_fixture("audit", REVISION)
        report.add("authority", "info", "geofeed-signature-not-verified")
        for code in ("plaintext-whois-url-binding", "lease-supported-by-apnic-irr"):
            report.add("authority", "info", code, network("8.8.8.0/24"))
        raw = serialise_fixture(report)
        self.assertEqual(validate_report(raw, "audit", REVISION), "pass")
        self.assertEqual(issue_lines(raw, "audit", REVISION), (True, []))

    def test_run_currency_uses_bounded_pagination_without_ordering_assumption(self) -> None:
        repository = "owner/repo"
        run = {
            "id": 10,
            "run_number": 70,
            "run_attempt": 2,
            "event": "schedule",
            "head_branch": "main",
            "head_sha": REVISION,
            "created_at": "2026-11-21T16:00:00Z",
            "run_started_at": "2026-11-21T16:00:00Z",
            "head_repository": {"full_name": repository},
        }
        earlier = [dict(run, id=100 + i, run_number=i) for i in range(1, 51)]
        transport = Mock()
        api = GitHubAPI(transport, "token", Timer().deadline)
        transport.github_exchange.side_effect = [
            response(run),
            response({"workflow_runs": earlier, "total_count": 51}),
            response({"workflow_runs": [run], "total_count": 51}),
        ]
        self.assertTrue(current_run(api, repository, REVISION, 10, 2))
        filter_string = transport.github_exchange.call_args_list[2].args[0]
        self.assertEqual(parse_qs(urlsplit(filter_string).query)["page"], ["2"])
        self.assertIn(">=2026", parse_qs(urlsplit(filter_string).query)["created"][0])
        transport.github_exchange.side_effect = [
            response(run),
            response({"workflow_runs": [dict(run, id=11, run_number=71), run], "total_count": 2}),
        ]
        self.assertFalse(current_run(api, repository, REVISION, 10, 2))
