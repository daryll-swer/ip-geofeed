import os
import unittest
from dataclasses import replace
from unittest.mock import Mock, patch

from support import Timer, response
from github_api import ApiError, GitHubAPI, Operation
from github_state import WORKFLOW, current_run, publisher_current
from issue_exercise import REQUIRED_ENV, SELECTOR, exercise, main as exercise_main, report_json
from transport import FetchError
from update_issue import BOT, MARKER, TITLE, Issues, update

REPOSITORY = "daryll-swer/ip-geofeed"
REVISION = "a" * 40
PATH = f"/repos/{REPOSITORY}/issues"
RUN = {"id": 10, "run_number": 70, "run_attempt": 2, "event": "schedule",
       "head_branch": "main", "head_sha": REVISION, "head_repository": {"full_name": REPOSITORY},
       "created_at": "2026-11-21T16:00:00Z"}
MAIN = {"ref": "refs/heads/main", "object": {"type": "commit", "sha": REVISION}}
ISSUE = {"number": 97, "title": TITLE, "state": "open", "body": MARKER + "\nold",
         "user": {"login": BOT}}


def page(runs, count=None):
    return response({"workflow_runs": runs, "total_count": len(runs) if count is None else count})


def http(status, fields=None, body=None):
    return replace(response(body, status=status), headers=fields or {})


class PublisherTests(unittest.TestCase):
    def setUp(self):
        self.timer = Timer(120)
        self.wire = Mock()
        self.log = Mock()
        self.api = GitHubAPI(self.wire, "synthetic-credential", self.timer.deadline, self.log)
        self.exchange = self.wire.github_exchange
        self.issues = Issues(self.api, REPOSITORY)
        self.audit = report_json("audit", REVISION)
        self.publication = report_json("publication", REVISION)

    def test_read_retry_honours_later_of_retry_after_and_primary_reset(self):
        self.exchange.side_effect = [http(403, {"retry-after": "2", "x-ratelimit-remaining": "0",
                                               "x-ratelimit-reset": str(int(self.timer.clock.wall() + 7))}),
                                     response([])]
        reply = self.api.get(Operation.ISSUES, PATH)
        self.assertEqual(reply.receipt.attempt, 2)
        self.assertEqual(self.timer.tick, 7)
        self.log.assert_called_once_with("github-backoff operation=issue-list status=403 attempt=1 throttle=primary")

    def test_read_stops_at_third_attempt_and_does_not_retry_plain_forbidden_or_redirect(self):
        self.exchange.side_effect = [http(502), http(503), http(500)]
        with self.assertRaisesRegex(ApiError, "operation=main-ref status=500 attempt=3 throttle=none"):
            self.api.get(Operation.MAIN_REF, PATH)
        self.assertEqual((self.exchange.call_count, self.timer.tick), (3, 3))
        for status in (302, 403):
            with self.subTest(status=status):
                self.exchange.reset_mock(side_effect=True)
                self.exchange.return_value = http(status, {"location": "https://external.example/secret"},
                                                  {"message": "synthetic-credential"})
                with self.assertRaisesRegex(ApiError, f"status={status} attempt=1 throttle=none") as caught:
                    self.api.get(Operation.ISSUES, PATH)
                self.assertNotIn("secret", caught.exception.code)
                self.assertNotIn("synthetic-credential", caught.exception.code)
                self.exchange.assert_called_once()

    def test_secondary_limit_doubles_and_refuses_unaffordable_or_invalid_wait(self):
        self.exchange.side_effect = [http(403, body={"message": "Hit secondary rate limit"}), http(429)]
        with self.assertRaisesRegex(ApiError, "backoff-budget-exceeded.*status=429 attempt=2 throttle=secondary"):
            self.api.get(Operation.ISSUES, PATH)
        self.assertEqual((self.exchange.call_count, self.timer.tick), (2, 60))
        self.exchange.reset_mock(side_effect=True)
        with self.assertRaises(ApiError):
            self.api.get(Operation.RUN, PATH)  # An exhausted retry must not unblock the next call.
        self.exchange.assert_not_called()
        for after in ("not-a-delay", "999999999999"):
            with self.subTest(after=after):
                self.setUp()
                self.exchange.return_value = http(429, {"retry-after": after})
                with self.assertRaisesRegex(ApiError, "backoff-budget-exceeded"):
                    self.api.get(Operation.RUN, PATH)
                self.exchange.assert_called_once()
                self.assertEqual(self.timer.tick, 0)

    def test_calls_have_30_second_cap_and_share_the_120_second_deadline(self):
        windows = []

        def slow(_, budget, *args, **kwargs):
            windows.append(budget.remaining())
            self.timer.sleep(budget.remaining())
            return response([])

        self.exchange.side_effect = slow
        for _ in range(2):
            with self.assertRaises(ApiError):
                self.api.get(Operation.ISSUES, PATH)
        self.assertEqual(windows, [30, 30, 30, 27])
        self.assertEqual(self.timer.tick, 120)

    def test_ambiguous_create_is_never_resent_and_requires_exact_readback(self):
        payload = {"title": TITLE, "body": MARKER + "\nnew"}
        for failure in (FetchError("network-io-unavailable", transient=True), http(102), http(503),
                        http(201, body={"number": 1})):
            for matches in (True, False):
                with self.subTest(failure=failure, matches=matches):
                    self.setUp()
                    observed = [dict(ISSUE, **payload)] if matches else [ISSUE]
                    self.exchange.side_effect = [failure, response(observed)]
                    if matches:
                        self.assertEqual(self.issues.write(None, payload), ISSUE["number"])
                    else:
                        with self.assertRaisesRegex(ApiError, "issue-write-unconfirmed operation=issue-create"):
                            self.issues.write(None, payload)
                    self.assertEqual([call.kwargs["method"] for call in self.exchange.call_args_list], ["POST", "GET"])

    def test_ambiguous_patch_reads_exact_number_and_validates_intended_state(self):
        for number in (ISSUE["number"], 98):
            with self.subTest(number=number):
                self.setUp()
                payload = {"state": "closed", "state_reason": "completed"}
                self.exchange.side_effect = [http(504), response(dict(ISSUE, number=number, **payload))]
                if number == ISSUE["number"]:
                    self.assertEqual(self.issues.write(ISSUE, payload), number)
                else:
                    with self.assertRaisesRegex(ApiError, "issue-write-unconfirmed operation=issue-patch"):
                        self.issues.write(ISSUE, payload)
                self.assertEqual([call.kwargs["method"] for call in self.exchange.call_args_list], ["PATCH", "GET"])
                self.assertEqual(self.exchange.call_args.args[0], f"{PATH}/{ISSUE['number']}")

    def test_write_on_throttle_is_not_retried_or_reconciled_as_ambiguity(self):
        self.exchange.return_value = http(429, {"retry-after": "3"})
        with self.assertRaisesRegex(ApiError, "operation=issue-create status=429 attempt=1 throttle=secondary"):
            self.issues.write(None, {"title": TITLE})
        self.exchange.assert_called_once()

    def test_creator_filter_does_not_turn_malformed_rows_into_absence(self):
        for user in ({}, {"user": None}, {"user": []}, {"user": {}}, {"user": {"login": None}},
                     {"user": {"login": " "}}, {"user": {"login": f"{BOT} "}},
                     {"user": {"login": BOT}, "pull_request": None}):
            with self.subTest(user=user):
                issue = {key: value for key, value in ISSUE.items() if key != "user"} | user
                self.exchange.return_value = response([issue])
                with self.assertRaisesRegex(ApiError, "issue-search-unavailable"):
                    update(self.issues, lambda: True, report_json("audit", REVISION, "warning"),
                           self.publication, REVISION)
        self.assertTrue(all(call.kwargs["method"] == "GET" for call in self.exchange.call_args_list))
        self.exchange.return_value = response([dict(ISSUE, user={"login": "human"}),
                                               dict(ISSUE, number=98, body=None),
                                               dict(ISSUE, number=99, pull_request={})])
        self.assertIsNone(self.issues.find())

    def test_issue_pagination_does_not_accept_duplicates_or_a_contradictory_next_page(self):
        unmarked = [dict(ISSUE, number=index, body=None) for index in range(100, 199)]
        for final in ([unmarked[0]], [dict(ISSUE, number=13)]):
            self.exchange.side_effect = [response([ISSUE, *unmarked]), response(final)]
            with self.assertRaisesRegex(ApiError, "issue-search-unavailable|multiple-tracking-issues"):
                self.issues.find()
        self.exchange.side_effect = [response([*unmarked, ISSUE]), response([])]
        self.assertEqual(self.issues.find(), ISSUE)
        self.exchange.side_effect = [http(200, {"link": '<https://not-github.example/>; rel="next"'}, [])]
        with self.assertRaisesRegex(ApiError, "issue-pagination-inconsistent"):
            self.issues.find()

    def test_run_count_duplicates_and_stale_reruns_do_not_establish_currency(self):
        earlier = [dict(RUN, id=100 + i, run_number=i) for i in range(1, 51)]
        for pages in ([page(earlier, 51), page([RUN], 50)], [page([RUN], 2)],
                      [page(earlier, 52), page([earlier[0], RUN], 52)],
                      [page([RUN, dict(RUN, id=100)])], [page([dict(RUN, run_attempt=1)])],
                      [page([RUN], 501)]):
            with self.subTest(pages=len(pages)):
                self.exchange.side_effect = [response(RUN), *pages]
                with self.assertRaisesRegex(ApiError, "workflow-currency-unavailable"):
                    current_run(self.api, REPOSITORY, REVISION, 10, 2)
        self.exchange.side_effect = [response(RUN), page([dict(RUN, run_attempt=3)])]
        self.assertFalse(current_run(self.api, REPOSITORY, REVISION, 10, 2))
        self.exchange.side_effect = [response(dict(RUN, run_attempt=3))]
        self.assertFalse(current_run(self.api, REPOSITORY, REVISION, 10, 2))

    def test_retry_during_final_guard_rechecks_full_currency_and_issue_selection(self):
        for newer_run in (False, True):
            with self.subTest(newer_run=newer_run):
                self.setUp()
                snapshot = [response(RUN), page([RUN]), response(MAIN)]
                after_delay = [response(RUN), page([RUN, dict(RUN, id=11, run_number=71)])] if newer_run else snapshot
                self.exchange.side_effect = [*snapshot, response([ISSUE]), response(RUN), page([RUN]),
                                             http(503), response(MAIN), *after_delay,
                                             response([dict(ISSUE, body="marker removed during delay")])]
                outcome = update(self.issues, lambda: publisher_current(self.api, REPOSITORY, REVISION, 10, 2,
                                                                        WORKFLOW),
                                 self.audit, self.publication, REVISION)
                self.assertEqual(outcome.action, "superseded" if newer_run else "unchanged")
                self.assertTrue(all(call.kwargs["method"] == "GET" for call in self.exchange.call_args_list))
                self.assertEqual(sum(call.args[0].endswith("/runs/10") for call in self.exchange.call_args_list), 3)

    def fake_exercise(self, empty_listing=None):
        production = ISSUE.copy()
        test = None
        writes = []
        listings = 0

        def exchange(path, budget, token, *, method, payload):
            nonlocal test, listings
            if method == "GET":
                listings += 1
                return response([production, test] if test is not None and listings != empty_listing
                                else [production])
            writes.append((method, path, payload))
            if method == "POST":
                self.assertIsNone(test)
                self.assertEqual(path, PATH)
                self.assertEqual(payload["title"], SELECTOR.title)
                self.assertTrue(payload["body"].startswith(SELECTOR.marker + "\n"))
                test = dict(ISSUE, number=101, **payload)
                return response(test, status=201)
            self.assertEqual(path, f"{PATH}/101")
            test = dict(test, **payload)
            return response(test)

        self.exchange.side_effect = exchange
        return Issues(self.api, REPOSITORY, SELECTOR), writes

    def test_exercise_checks_one_issue_through_all_six_phases(self):
        issues, writes = self.fake_exercise()
        with patch("builtins.print") as log:
            exercise(issues, lambda: True, REVISION)
        self.assertEqual([method for method, _, _ in writes], ["POST", "PATCH", "PATCH", "PATCH", "PATCH"])
        self.assertEqual([payload.get("state") for _, _, payload in writes], [None, "open", "closed", "open", "closed"])
        self.assertEqual([call.args[0] for call in log.call_args_list], [
            f"exercise-{phase}: issue #101 {state}" for phase, state in
            (("create", "open"), ("unchanged", "open"), ("update", "open"), ("close", "closed"),
             ("reopen", "open"), ("final-close", "closed"))])

    def test_exercise_never_creates_again_if_listing_is_temporarily_missing_issue(self):
        for listing in (2, 3, 5):
            with self.subTest(listing=listing):
                self.setUp()
                issues, writes = self.fake_exercise(empty_listing=listing)
                with patch("builtins.print"), self.assertRaisesRegex(FetchError, "exercise-issue-identity-mismatch"):
                    exercise(issues, lambda: True, REVISION)
                self.assertEqual([method for method, _, _ in writes], ["POST"])

    def test_exercise_rejects_wrong_repository_actor_ref_event_confirmation_or_attempt(self):
        for key in REQUIRED_ENV:
            with self.subTest(key=key), patch.dict(os.environ, dict(REQUIRED_ENV, **{key: "wrong"}), clear=True), \
                    patch("issue_exercise.publisher_context") as publisher, patch("builtins.print") as log:
                self.assertEqual(exercise_main(), 2)
                publisher.assert_not_called()
                log.assert_called_once_with("issue-exercise-not-authorised")
