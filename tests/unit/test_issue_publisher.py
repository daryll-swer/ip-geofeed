import json

from ip_geofeed.domain.networks import network
from ip_geofeed.github.client import ApiError
from ip_geofeed.github.currency import publisher_current
from ip_geofeed.github.issues import MARKER
from ip_geofeed.networking.deadlines import FetchError
from ip_geofeed.results import Check, Finding, RunBinding
from tests.support.fixtures import response
from tests.support.issue_api import (
    CLOSED,
    ISSUE,
    MAIN,
    PATH,
    REPOSITORY,
    REVISION,
    RUN,
    PublisherFixture,
    http,
    page,
    report,
)


class IssuePublisherTests(PublisherFixture):
    def test_fixed_issue_lifecycle_is_idempotent(self) -> None:
        state = self.serve_issue(ISSUE)
        self.assertEqual(self.reconcile(), "closed")
        self.assertEqual(state["state_reason"], "completed")
        self.assertEqual(self.reconcile(), "unchanged")
        self.audit = report(
            "audit", Finding("owned-reference-undiscoverable", network("8.8.8.0/24"))
        )
        self.assertEqual(self.reconcile(), "reopened")
        self.assertEqual(state["state"], "open")
        self.assertIn("8.8.8.0/24", str(state["body"]))
        self.assertEqual(self.reconcile(), "unchanged")
        self.publication = report("publication", Finding("publication-byte-mismatch"))
        self.assertEqual(self.reconcile("success", "failure"), "updated")
        self.assertIn("Published bytes differ", str(state["body"]))
        self.assertEqual(self.issue_methods().count("PATCH"), 3)
        self.assertEqual({call.args[0] for call in self.exchange.call_args_list}, {PATH})

    def test_informational_findings_do_not_block_recovery(self) -> None:
        state = self.serve_issue(ISSUE)
        self.audit = report("audit", Finding("plaintext-whois-url-binding"))
        self.publication = report("publication", Finding("lease-supported-by-apnic-irr"))
        self.assertEqual(self.reconcile(), "closed")
        self.assertEqual(state["state"], "closed")
        self.assertEqual(self.current.call_count, 3)

    def test_bad_job_status_blocks_recovery_even_when_both_results_pass(self) -> None:
        for audit_status, publication_status in (
            ("failure", "success"),
            ("success", ""),
            ("success", "cancelled"),
        ):
            with self.subTest(audit_status=audit_status, publication_status=publication_status):
                state = self.serve_issue(CLOSED)
                self.assertEqual(self.reconcile(audit_status, publication_status), "reopened")
                self.assertEqual(state["state"], "open")
                self.assertNotIn("cancelled", str(state["body"]))

    def test_malformed_missing_and_stale_result_do_not_hide_the_other_jobs_failure(self) -> None:
        self.publication = report("publication", Finding("publication-byte-mismatch"))
        for raw in (
            "",
            "<private https://example.test/>",
            report("audit", run=RunBinding(10, 1)),
            report("audit", run=RunBinding(11, 2)),
        ):
            with self.subTest(raw=raw):
                state = self.serve_issue(CLOSED)
                self.audit = raw
                self.assertEqual(self.reconcile("success", "failure"), "reopened")
                body = str(state["body"])
                self.assertIn("No valid result for this workflow attempt", body)
                self.assertIn("Published bytes differ", body)
                self.assertNotIn("example.test", body)

    def test_incomplete_work_and_rpki_failure_render_together(self) -> None:
        state = self.serve_issue(CLOSED)
        self.audit = report(
            "audit",
            Finding("rpki-not-found", network("8.8.8.0/24")),
            checks=(Check("authority", 2, 1), Check("feeds", None, 0), Check("rpki", 1, 1)),
        )
        self.assertEqual(self.reconcile("failure"), "reopened")
        body = str(state["body"])
        self.assertIn("Incomplete", body)
        self.assertIn("Candidate rows: 1 of 2", body)
        self.assertIn("Selected feeds: 0 of unknown", body)
        self.assertIn("RPKI: no authorisation found: `8.8.8.0/24`", body)

    def test_superseded_report_or_current_check_never_mutates(self) -> None:
        self.publication = report("publication", superseded=True)
        self.assertEqual(self.reconcile("failure", "failure"), "superseded")
        self.exchange.assert_not_called()
        self.current.assert_not_called()
        self.publication = report("publication")
        self.current.return_value = None
        self.assertEqual(self.reconcile(), "superseded")
        self.exchange.assert_not_called()

    def test_wrong_identity_or_missing_issue_never_mutates(self) -> None:
        for reply in (
            http(404),
            response(dict(ISSUE, number=13)),
            response(dict(ISSUE, number=True)),
            response(dict(ISSUE, pull_request=None)),
            response(dict(ISSUE, user={"login": "human"})),
            response(dict(ISSUE, body="\n" + MARKER)),
            response(dict(ISSUE, body=MARKER + " \n")),
        ):
            with self.subTest(status=reply.status, body=reply.body):
                self.exchange.reset_mock()
                self.exchange.return_value = reply
                with self.assertRaises(ApiError):
                    self.reconcile()
                self.assertEqual(self.issue_methods(), ["GET"])

    def test_issue_state_or_identity_change_on_recheck_prevents_patch(self) -> None:
        for observed in (
            dict(ISSUE, body=MARKER + "\nchanged"),
            dict(ISSUE, user={"login": "human"}),
        ):
            with self.subTest(observed=observed):
                self.exchange.reset_mock()
                self.exchange.side_effect = [response(ISSUE), response(observed)]
                with self.assertRaisesRegex(
                    FetchError, "issue-selection-changed|identity-mismatch"
                ):
                    self.reconcile()
                self.assertEqual(self.issue_methods(), ["GET", "GET"])

    def test_wait_during_final_issue_read_invalidates_the_prepatch_guard(self) -> None:
        self.exchange.side_effect = [response(ISSUE), http(503), response(ISSUE)]
        with self.assertRaisesRegex(FetchError, "issue-reconciliation-interrupted"):
            self.reconcile()
        self.assertEqual(self.issue_methods(), ["GET", "GET", "GET"])
        self.assertEqual(self.timer.tick, 1)

    def test_same_sha_newer_run_during_main_read_prevents_patch(self) -> None:
        newer = dict(RUN, id=11, run_number=71)
        normal = [response(RUN), page([RUN]), response(MAIN), page([RUN])]
        racing = [response(RUN), page([RUN]), response(MAIN), page([newer, RUN])]
        self.current.side_effect = lambda: publisher_current(self.api, REPOSITORY, REVISION, 10, 2)
        self.exchange.side_effect = [*normal, response(ISSUE), *racing]
        self.assertEqual(self.reconcile(), "superseded")
        self.assertEqual(self.issue_methods(), ["GET"])
        self.assertEqual(self.exchange.call_count, 9)

    def test_new_attempt_after_patch_is_a_notification_failure_not_success(self) -> None:
        normal = [response(RUN), page([RUN]), response(MAIN), page([RUN])]
        self.current.side_effect = lambda: publisher_current(self.api, REPOSITORY, REVISION, 10, 2)
        self.exchange.side_effect = [
            *normal,
            response(ISSUE),
            *normal,
            response(ISSUE),
            response(CLOSED),
            response(dict(RUN, run_attempt=3)),
        ]
        with self.assertRaisesRegex(FetchError, "^issue-write-superseded$"):
            self.reconcile()
        self.assertEqual(self.issue_methods(), ["GET", "GET", "PATCH"])

    def test_unavailable_postwrite_currency_is_visible(self) -> None:
        window = self.current.return_value
        self.current.side_effect = [window, window, FetchError("workflow-currency-unavailable")]
        self.exchange.side_effect = [response(ISSUE), response(ISSUE), response(CLOSED)]
        with self.assertRaisesRegex(FetchError, "issue-write-currency-unconfirmed"):
            self.reconcile()
        self.assertEqual(self.issue_methods(), ["GET", "GET", "PATCH"])

    def test_ambiguous_patch_is_read_back_without_replay(self) -> None:
        self.exchange.side_effect = [
            response(ISSUE),
            response(ISSUE),
            http(502),
            response(ISSUE),
            response(CLOSED),
        ]
        self.assertEqual(self.reconcile(), "closed")
        self.assertEqual(self.issue_methods(), ["GET", "GET", "PATCH", "GET", "GET"])
        self.assertEqual(self.timer.tick, 1)
        self.assertEqual(self.current.call_count, 3)

    def test_ambiguous_patch_stops_on_conflict_without_replay(self) -> None:
        conflict = dict(ISSUE, body=MARKER + "\nexternally changed")
        self.exchange.side_effect = [
            response(ISSUE),
            response(ISSUE),
            http(502),
            response(conflict),
        ]
        with self.assertRaisesRegex(ApiError, "issue-write-unconfirmed"):
            self.reconcile()
        self.assertEqual(self.issue_methods(), ["GET", "GET", "PATCH", "GET"])
        self.assertEqual(self.timer.tick, 0)

    def test_ambiguous_patch_has_three_readbacks_and_no_replay(self) -> None:
        self.exchange.side_effect = [response(ISSUE)] * 2 + [http(502)] + [response(ISSUE)] * 3
        with self.assertRaisesRegex(ApiError, "issue-write-unconfirmed"):
            self.reconcile()
        self.assertEqual(self.issue_methods(), ["GET", "GET", "PATCH", "GET", "GET", "GET"])
        self.assertEqual(self.timer.tick, 3)

    def test_explicit_rejection_is_not_retried(self) -> None:
        self.exchange.side_effect = [response(ISSUE), response(ISSUE), http(403)]
        with self.assertRaisesRegex(ApiError, "operation=issue-patch status=403 attempt=1"):
            self.reconcile()
        self.assertEqual(self.issue_methods(), ["GET", "GET", "PATCH"])

    def test_repeated_finding_prefixes_are_bounded_without_dropping_other_codes(self) -> None:
        state = self.serve_issue(ISSUE)
        warnings = tuple(
            Finding("owned-reference-undiscoverable", network(f"8.8.{octet}.0/24"))
            for octet in range(80)
        )
        self.audit = report("audit", *warnings, Finding("rpki-invalid-asn", network("9.9.9.0/24")))
        self.assertEqual(self.reconcile(), "updated")
        body = str(state["body"])
        self.assertIn("(77 more)", body)
        self.assertIn("9.9.9.0/24", body)
        self.assertIn("RPKI: unauthorised origin ASN", body)
        self.assertLess(len(body), 1000)
        self.audit = report(
            "audit", Finding("rpki-invalid-asn", network("9.9.9.0/24")), *reversed(warnings)
        )
        self.assertEqual(self.reconcile(), "unchanged")

    def test_crlf_issue_body_is_equivalent_for_idempotence(self) -> None:
        state = self.serve_issue(ISSUE)
        self.audit = report("audit", Finding("owned-reference-undiscoverable"))
        self.assertEqual(self.reconcile(), "updated")
        state["body"] = str(state["body"]).replace("\n", "\r\n")
        self.assertEqual(self.reconcile(), "unchanged")

    def test_arbitrary_finding_code_does_not_reach_the_issue_body(self) -> None:
        payload = json.loads(self.audit)
        payload["findings"] = [["https://fixture.example/private", None]]
        self.audit = json.dumps(payload, separators=(",", ":"))
        state = self.serve_issue(ISSUE)
        self.assertEqual(self.reconcile(), "updated")
        self.assertNotIn("fixture.example", str(state["body"]))
        self.assertIn("No valid result", str(state["body"]))
