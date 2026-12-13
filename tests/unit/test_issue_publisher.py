import json
import unittest
from dataclasses import replace
from itertools import permutations
from unittest.mock import Mock, patch
from urllib.parse import parse_qs, urlsplit

from ip_geofeed.domain.reports import ReportSeverity, RunBinding
from ip_geofeed.github.client import ApiError, GitHubAPI, Operation
from ip_geofeed.github.currency import (
    PUBLICATION_REPOSITORY,
    MainRefReader,
    current_run,
    publisher_current,
)
from ip_geofeed.github.issues import (
    BOT,
    MARKER,
    TITLE,
    Issues,
    TrackingIssue,
    tracking_issue,
    update,
)
from ip_geofeed.networking.deadlines import Deadline, FetchError
from ip_geofeed.networking.transport import Response
from tests.support import (
    TEST_RUN,
    Timer,
    bind_fixture,
    reconcile_fixture,
    report_fixture,
    report_json,
    report_window,
    response,
)
from tests.wire import MANAGED_OBLIGATIONS

REPOSITORY = PUBLICATION_REPOSITORY
REVISION = "a" * 40
PATH = f"/repos/{REPOSITORY}/issues"
RUN: dict[str, object] = {
    "id": 10,
    "run_number": 70,
    "run_attempt": 2,
    "event": "schedule",
    "head_branch": "main",
    "head_sha": REVISION,
    "head_repository": {"full_name": REPOSITORY},
    "created_at": "2026-11-21T16:00:00Z",
    "run_started_at": "2026-11-21T16:00:00Z",
}
MAIN = {"ref": "refs/heads/main", "object": {"type": "commit", "sha": REVISION}}
ISSUE: dict[str, object] = {
    "number": 97,
    "title": TITLE,
    "state": "open",
    "body": MARKER + "\nold",
    "user": {"login": BOT},
}
TRACKING = TrackingIssue(97, TITLE, MARKER + "\nold", "open", None)


def page(runs: list[dict[str, object]], count: int | None = None) -> Response:
    return response({"workflow_runs": runs, "total_count": len(runs) if count is None else count})


def http(status: int, fields: dict[str, str] | None = None, body: object = None) -> Response:
    return replace(response(body, status=status), headers=fields or {})


class MainRefTests(unittest.TestCase):
    def test_authenticates_fixed_get_and_reuses_throttle_not_the_head(self) -> None:
        timer = Timer(120)
        wire, log = Mock(), Mock()
        changed = dict(MAIN, object={"type": "commit", "sha": "b" * 40})
        wire.github_exchange.side_effect = [
            http(
                200,
                {
                    "x-ratelimit-remaining": "0",
                    "x-ratelimit-reset": str(int(timer.clock.wall()) + 7),
                },
                MAIN,
            ),
            response(changed),
        ]
        reader = MainRefReader(wire, "synthetic-credential", REVISION, timer.deadline, log)

        self.assertTrue(reader.current())
        self.assertEqual(timer.tick, 0)
        self.assertFalse(reader.current())
        self.assertEqual(timer.tick, 7)
        self.assertEqual(wire.github_exchange.call_count, 2)
        for call in wire.github_exchange.call_args_list:
            path, _, credential = call.args
            self.assertEqual(path, f"/repos/{REPOSITORY}/git/ref/heads/main")
            self.assertEqual(credential, "synthetic-credential")
            self.assertEqual(call.kwargs, {"method": "GET", "payload": None, "limit": 65536})
        wire.get.assert_not_called()
        self.assertEqual(
            [msg.args[0] for msg in log.call_args_list],
            [
                "main-reference-current operation=main-ref status=200 attempt=1 throttle=primary",
                "github-backoff operation=main-ref status=200 attempt=1 throttle=primary",
                "main-reference-superseded operation=main-ref status=200 attempt=1 throttle=none",
            ],
        )

    def test_ordinary_rejections_do_not_retry_and_limits_use_bounded_gets(self) -> None:
        for status, headers, attempts, tick, throttle in (
            (403, {}, 1, 0, "none"),
            (404, {}, 1, 0, "none"),
            (409, {}, 1, 0, "none"),
            (403, {"retry-after": "2"}, 3, 4, "secondary"),
            (429, {"retry-after": "2"}, 3, 4, "secondary"),
            (503, {"retry-after": "2"}, 3, 4, "retry-after"),
        ):
            with self.subTest(status=status, headers=headers):
                timer, wire, log = Timer(120), Mock(), Mock()
                wire.github_exchange.return_value = http(status, headers, {"message": "fake"})
                reader = MainRefReader(wire, "synthetic", REVISION, timer.deadline, log)
                with self.assertRaises(ApiError) as caught:
                    reader.current()
                receipt = caught.exception.receipt
                self.assertEqual(
                    (receipt.status, receipt.attempt, receipt.throttle),
                    (status, attempts, throttle),
                )
                self.assertEqual((wire.github_exchange.call_count, timer.tick), (attempts, tick))

    def test_wait_equal_to_guard_or_publication_budget_cannot_retry(self) -> None:
        for outer, wait in ((120, 45), (4, 4), (4, 5)):
            with self.subTest(outer=outer, wait=wait):
                timer, wire = Timer(outer), Mock()
                wire.github_exchange.return_value = http(429, {"retry-after": str(wait)})
                reader = MainRefReader(wire, "synthetic", REVISION, timer.deadline, Mock())
                with self.assertRaisesRegex(ApiError, "github-backoff-budget-exceeded"):
                    reader.current()
                self.assertEqual((wire.github_exchange.call_count, timer.tick), (1, 0))

    def test_late_success_and_malformed_ref_cannot_prove_currency(self) -> None:
        timer, wire, log = Timer(120), Mock(), Mock()

        def late(_path: str, budget: Deadline, *_args: object, **_kwargs: object) -> Response:
            timer.sleep(budget.remaining())
            return response(MAIN)

        wire.github_exchange.side_effect = late
        reader = MainRefReader(wire, "synthetic", REVISION, timer.deadline, log)
        with self.assertRaisesRegex(ApiError, "github-backoff-budget-exceeded") as caught:
            reader.current()
        self.assertEqual(
            (caught.exception.receipt.status, caught.exception.receipt.attempt), (200, 2)
        )
        self.assertEqual(timer.tick, 45)
        self.assertEqual(wire.github_exchange.call_count, 2)
        self.assertTrue(
            all(
                not call.args[0].startswith("main-reference-current") for call in log.call_args_list
            )
        )
        wire.github_exchange.side_effect = None
        for malformed in (
            dict(MAIN, ref="refs/heads/not-main"),
            dict(MAIN, object={"type": "tag", "sha": REVISION}),
            dict(MAIN, object={"type": "commit", "sha": "a" * 39}),
        ):
            with self.subTest(malformed=malformed):
                wire.github_exchange.return_value = response(malformed)
                with self.assertRaisesRegex(ApiError, "malformed-main-reference"):
                    reader.current()


class PublisherTests(unittest.TestCase):
    def setUp(self) -> None:
        self.enterContext(
            patch("ip_geofeed.github.issues.revision_obligations", return_value=MANAGED_OBLIGATIONS)
        )
        self.timer = Timer(120)
        self.wire = Mock()
        self.log = Mock()
        self.api = GitHubAPI(self.wire, "synthetic-credential", self.timer.deadline, self.log)
        self.exchange: Mock = self.wire.github_exchange
        self.issues = Issues(self.api, REPOSITORY)
        self.audit = report_json("audit", REVISION)
        self.publication = report_json("publication", REVISION)

    def test_issue_body_normalises_crlf_only_and_keeps_exact_bot_marker(self) -> None:
        body = MARKER + "\r\n\n old \r\ntail\rwith-CR\r\n"
        row = dict(ISSUE, body=body)
        self.assertEqual(
            tracking_issue(row, 97),
            replace(TRACKING, body=MARKER + "\n\n old \ntail\rwith-CR\n"),
        )
        for unmarked in (
            dict(row, body=None),
            dict(row, body=MARKER + "\rold"),
            dict(row, body=MARKER + " \r\nold"),
            dict(row, body=" " + body),
            dict(row, body="other\r\n" + body),
            dict(row, user={"login": "human"}),
            dict(row, pull_request={}),
        ):
            with self.subTest(unmarked=unmarked):
                self.assertIsNone(tracking_issue(unmarked, 97))
        self.assertEqual(tracking_issue(dict(row, body=MARKER), 97), replace(TRACKING, body=MARKER))
        for malformed in (dict(row, body=[]), dict(row, pull_request=False)):
            with self.subTest(malformed=malformed), self.assertRaises(ValueError):
                tracking_issue(malformed, 97)

    def test_crlf_issue_is_idempotent_and_competing_trackers_block_writes(self) -> None:
        audit = report_json("audit", REVISION, "warning")

        def exchange(
            _path: str,
            _budget: Deadline,
            _token: str,
            *,
            method: str,
            payload: dict[str, str] | None,
        ) -> Response:
            if method == "GET":
                return response([ISSUE])
            self.assertEqual(method, "PATCH")
            assert payload is not None
            return response(dict(ISSUE, **payload))

        self.exchange.side_effect = exchange
        self.assertEqual(
            reconcile_fixture(self.issues, report_window, audit, self.publication, REVISION),
            "updated",
        )
        intended = self.exchange.call_args_list[1].kwargs["payload"]["body"]
        crlf = dict(ISSUE, body=intended.replace("\n", "\r\n", 1))

        self.exchange.reset_mock()
        self.exchange.side_effect = [response([crlf]), response([crlf]), http(201, body=crlf)]
        self.assertEqual(
            reconcile_fixture(self.issues, report_window, audit, self.publication, REVISION),
            "unchanged",
        )
        self.exchange.assert_called_once()

        self.exchange.reset_mock()
        self.exchange.side_effect = [response([crlf, dict(ISSUE, number=98, state="closed")])]
        with self.assertRaisesRegex(ApiError, "multiple-tracking-issues"):
            reconcile_fixture(self.issues, report_window, audit, self.publication, REVISION)
        self.exchange.assert_called_once()

    def test_crlf_write_reply_and_ambiguous_readback_confirm_without_replay(self) -> None:
        payload = {"title": TITLE, "body": MARKER + "\nnew\n"}
        expected = dict(ISSUE, **payload)
        observed = dict(expected, body=payload["body"].replace("\n", "\r\n"))
        old = dict(ISSUE, body=MARKER + "\r\nold")
        for issue, replies, methods in (
            (None, [http(201, body=observed)], ["POST"]),
            (None, [http(503), response([observed])], ["POST", "GET"]),
            (TRACKING, [http(504), response(old), response(observed)], ["PATCH", "GET", "GET"]),
        ):
            with self.subTest(methods=methods):
                self.exchange.reset_mock()
                self.exchange.side_effect = replies
                self.issues.write(issue, payload)
                self.assertEqual(
                    [call.kwargs["method"] for call in self.exchange.call_args_list], methods
                )

    def test_read_retry_uses_the_rolling_http_year_not_the_email_pivot(self) -> None:
        for value, allowed in (
            ("Thursday, 01-Jan-71 00:00:00 GMT", False),
            ("Friday, 01-Jan-21 00:00:00 GMT", True),
        ):
            with self.subTest(value=value):
                timer = Timer(120)
                wire = Mock()
                wire.github_exchange.side_effect = [
                    http(429, {"retry-after": value}),
                    response([]),
                ]
                api = GitHubAPI(wire, "synthetic-credential", timer.deadline, Mock())
                if allowed:
                    reply = api.get(Operation.ISSUES, PATH)
                    self.assertEqual((reply.receipt.attempt, timer.tick), (2, 1))
                else:
                    with self.assertRaisesRegex(
                        ApiError, "backoff-budget-exceeded.*status=429 attempt=1 throttle=secondary"
                    ):
                        api.get(Operation.ISSUES, PATH)
                    self.assertEqual(timer.tick, 0)
                    wire.github_exchange.assert_called_once()

    def test_read_retry_honours_later_of_retry_after_and_primary_reset(self) -> None:
        self.exchange.side_effect = [
            http(
                403,
                {
                    "retry-after": "2",
                    "x-ratelimit-remaining": "0",
                    "x-ratelimit-reset": str(int(self.timer.clock.wall() + 7)),
                },
            ),
            response([]),
        ]
        reply = self.api.get(Operation.ISSUES, PATH)
        self.assertEqual(reply.receipt.attempt, 2)
        self.assertEqual(self.timer.tick, 7)
        self.log.assert_called_once_with(
            "github-backoff operation=issue-list status=403 attempt=1 throttle=primary"
        )

    def test_read_stops_at_third_attempt_and_does_not_retry_plain_forbidden_or_redirect(
        self,
    ) -> None:
        self.exchange.side_effect = [http(502), http(503), http(500)]
        with self.assertRaisesRegex(
            ApiError, "operation=main-ref status=500 attempt=3 throttle=none"
        ):
            self.api.get(Operation.MAIN_REF, PATH)
        self.assertEqual((self.exchange.call_count, self.timer.tick), (3, 3))
        for status in (302, 403):
            with self.subTest(status=status):
                self.exchange.reset_mock(side_effect=True)
                self.exchange.return_value = http(
                    status,
                    {"location": "https://external.example/secret"},
                    {"message": "synthetic-credential"},
                )
                with self.assertRaisesRegex(
                    ApiError, f"status={status} attempt=1 throttle=none"
                ) as caught:
                    self.api.get(Operation.ISSUES, PATH)
                self.assertNotIn("secret", caught.exception.code)
                self.assertNotIn("synthetic-credential", caught.exception.code)
                self.exchange.assert_called_once()

    def test_secondary_limit_doubles_and_refuses_unaffordable_or_invalid_wait(self) -> None:
        self.exchange.side_effect = [
            http(403, body={"message": "Hit secondary rate limit"}),
            http(429),
        ]
        with self.assertRaisesRegex(
            ApiError, "backoff-budget-exceeded.*status=429 attempt=2 throttle=secondary"
        ):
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

    def test_calls_have_30_second_cap_and_share_the_120_second_deadline(self) -> None:
        windows: list[float] = []

        def slow(_path: str, budget: Deadline, *_args: object, **_kwargs: object) -> Response:
            windows.append(budget.remaining())
            self.timer.sleep(budget.remaining())
            return response([])

        self.exchange.side_effect = slow
        for _ in range(2):
            with self.assertRaises(ApiError):
                self.api.get(Operation.ISSUES, PATH)
        self.assertEqual(windows, [30, 30, 30, 27])
        self.assertEqual(self.timer.tick, 120)

    def test_ambiguous_create_is_never_resent_and_requires_exact_readback(self) -> None:
        payload = {"title": TITLE, "body": MARKER + "\nnew"}
        for failure in (
            FetchError("network-io-unavailable", transient=True),
            OSError("must not become a public diagnostic"),
            http(102),
            http(503),
            http(520),
            http(201, body={"number": 1}),
        ):
            for matches in (True, False):
                with self.subTest(failure=failure, matches=matches):
                    self.setUp()
                    observed = [dict(ISSUE, **payload)] if matches else [ISSUE]
                    self.exchange.side_effect = [failure, response(observed)]
                    if matches:
                        self.issues.write(None, payload)
                    else:
                        with self.assertRaisesRegex(
                            ApiError, "issue-write-unconfirmed operation=issue-create"
                        ):
                            self.issues.write(None, payload)
                    self.assertEqual(
                        [call.kwargs["method"] for call in self.exchange.call_args_list],
                        ["POST", "GET"],
                    )

    def test_write_classifies_every_server_error_without_broadening_read_retries(self) -> None:
        payload = {"title": TITLE, "body": MARKER + "\nfixture"}
        for status in (*range(500, 600), 408, 409, 425, 400, 401, 403, 404, 422, 429):
            with self.subTest(status=status):
                self.exchange.reset_mock()
                self.log.reset_mock()
                self.exchange.side_effect = [http(status), response([dict(ISSUE, **payload)])]
                if status >= 500 or status in {408, 409, 425}:
                    self.issues.write(None, payload)
                    self.log.assert_called_once_with(
                        f"github-http-status operation=issue-create status={status} attempt=1 throttle=none"
                    )
                    expected = ["POST", "GET"]
                else:
                    with self.assertRaises(ApiError) as rejected:
                        self.issues.write(None, payload)
                    self.assertFalse(rejected.exception.ambiguous)
                    expected = ["POST"]
                self.assertEqual(
                    [c.kwargs["method"] for c in self.exchange.call_args_list], expected
                )

        for status in (501, 520, 599):
            with self.subTest(read_status=status):
                self.exchange.reset_mock()
                self.exchange.side_effect = [http(status)]
                api = GitHubAPI(self.wire, "synthetic-credential", Timer(120).deadline, self.log)
                with self.assertRaises(ApiError) as failure:
                    api.get(Operation.ISSUES, PATH)
                self.assertEqual(failure.exception.receipt.status, status)
                self.exchange.assert_called_once()

    def test_ambiguous_patch_reads_exact_number_and_validates_intended_state(self) -> None:
        for number in (ISSUE["number"], 98):
            with self.subTest(number=number):
                self.setUp()
                payload = {"state": "closed", "state_reason": "completed"}
                self.exchange.side_effect = [
                    http(504),
                    response(dict(ISSUE, number=number, **payload)),
                ]
                if number == ISSUE["number"]:
                    self.issues.write(TRACKING, payload)
                else:
                    with self.assertRaisesRegex(
                        ApiError, "issue-write-unconfirmed operation=issue-patch"
                    ):
                        self.issues.write(TRACKING, payload)
                self.assertEqual(
                    [call.kwargs["method"] for call in self.exchange.call_args_list],
                    ["PATCH", "GET"],
                )
                self.assertEqual(self.exchange.call_args.args[0], f"{PATH}/{ISSUE['number']}")

    def test_ambiguous_create_polls_absence_until_confirmed_without_resending(self) -> None:
        payload = {"title": TITLE, "body": MARKER + "\nnew"}
        self.exchange.side_effect = [
            http(503, {"retry-after": "5"}),
            response([]),
            response([]),
            response([dict(ISSUE, **payload)]),
        ]
        self.issues.write(None, payload)
        self.assertEqual(
            [call.kwargs["method"] for call in self.exchange.call_args_list],
            ["POST", "GET", "GET", "GET"],
        )
        self.assertEqual(self.timer.tick, 8)  # Retry-After plus the two consistency waits.

    def test_write_response_identity_conflict_cannot_be_confirmed_by_another_issue(self) -> None:
        payload = {"title": TITLE, "body": MARKER + "\nnew"}
        self.exchange.side_effect = [
            http(201, body=ISSUE),
            response([dict(ISSUE, number=98, **payload)]),
        ]
        with self.assertRaisesRegex(ApiError, "issue-write-unconfirmed operation=issue-create"):
            self.issues.write(None, payload)
        self.assertEqual(self.exchange.call_count, 2)

        self.exchange.reset_mock()
        self.exchange.side_effect = [response(dict(ISSUE, body="removed marker"))]
        with self.assertRaisesRegex(ApiError, "issue-write-unconfirmed operation=issue-patch"):
            self.issues.write(TRACKING, {"state": "closed", "state_reason": "completed"})
        self.exchange.assert_called_once()

    def test_persistent_absence_stops_after_three_readback_observations(self) -> None:
        payload = {"title": TITLE, "body": MARKER + "\nnew"}
        self.exchange.side_effect = [http(503), response([]), response([]), response([])]
        with self.assertRaisesRegex(ApiError, "issue-write-unconfirmed operation=issue-create"):
            self.issues.write(None, payload)
        self.assertEqual(
            [call.kwargs["method"] for call in self.exchange.call_args_list],
            ["POST", "GET", "GET", "GET"],
        )
        self.assertEqual(self.timer.tick, 3)

    def test_ambiguous_patch_polls_only_the_exact_old_state(self) -> None:
        payload = {"state": "closed", "state_reason": "completed"}
        self.exchange.side_effect = [http(504), response(ISSUE), response(dict(ISSUE, **payload))]
        self.issues.write(TRACKING, payload)
        self.assertEqual(
            [call.kwargs["method"] for call in self.exchange.call_args_list],
            ["PATCH", "GET", "GET"],
        )
        self.assertEqual(self.timer.tick, 1)
        self.exchange.reset_mock()
        for row in (
            dict(ISSUE, body="removed marker"),
            dict(ISSUE, title="operator changed it"),
            {},
        ):
            with self.subTest(row=row):
                self.exchange.reset_mock()
                self.exchange.side_effect = [http(504), response(row)]
                with self.assertRaisesRegex(
                    ApiError, "issue-write-unconfirmed|invalid-issue-response"
                ):
                    self.issues.write(TRACKING, payload)
                self.assertEqual(
                    [call.kwargs["method"] for call in self.exchange.call_args_list],
                    ["PATCH", "GET"],
                )

    def test_ambiguous_create_stops_immediately_on_duplicate_or_unreadable_observation(
        self,
    ) -> None:
        payload = {"title": TITLE, "body": MARKER + "\nnew"}
        observations: tuple[object, ...] = ([ISSUE, dict(ISSUE, number=98)], {})
        for observed in observations:
            with self.subTest(observed=observed):
                self.exchange.reset_mock()
                self.exchange.side_effect = [http(503), response(observed)]
                with self.assertRaisesRegex(
                    ApiError, "multiple-tracking-issues|issue-search-unavailable"
                ):
                    self.issues.write(None, payload)
                self.assertEqual(
                    [call.kwargs["method"] for call in self.exchange.call_args_list],
                    ["POST", "GET"],
                )
                self.assertEqual(self.timer.tick, 0)

    def test_readback_wait_uses_the_remaining_publisher_deadline(self) -> None:
        self.timer.sleep(119.5)
        self.exchange.side_effect = [http(503), response([])]
        with self.assertRaisesRegex(ApiError, "issue-write-unconfirmed operation=issue-create"):
            self.issues.write(None, {"title": TITLE, "body": MARKER + "\nnew"})
        self.assertEqual(self.exchange.call_count, 2)
        self.assertEqual(self.timer.tick, 120)

    def test_write_on_throttle_is_not_retried_or_reconciled_as_ambiguity(self) -> None:
        self.exchange.return_value = http(429, {"retry-after": "3"})
        with self.assertRaisesRegex(
            ApiError, "operation=issue-create status=429 attempt=1 throttle=secondary"
        ):
            self.issues.write(None, {"title": TITLE})
        self.exchange.assert_called_once()

    def test_creator_filter_does_not_turn_malformed_rows_into_absence(self) -> None:
        users: tuple[dict[str, object], ...] = (
            {},
            {"user": None},
            {"user": []},
            {"user": {}},
            {"user": {"login": None}},
            {"user": {"login": " "}},
            {"user": {"login": f"{BOT} "}},
            {"user": {"login": BOT}, "pull_request": None},
        )
        for user in users:
            with self.subTest(user=user):
                issue = {key: value for key, value in ISSUE.items() if key != "user"} | user
                self.exchange.return_value = response([issue])
                with self.assertRaisesRegex(ApiError, "issue-search-unavailable"):
                    reconcile_fixture(
                        self.issues,
                        report_window,
                        report_json("audit", REVISION, "warning"),
                        self.publication,
                        REVISION,
                    )
        self.assertTrue(
            all(call.kwargs["method"] == "GET" for call in self.exchange.call_args_list)
        )
        self.exchange.return_value = response(
            [
                dict(ISSUE, user={"login": "human"}),
                dict(ISSUE, number=98, body=None),
                dict(ISSUE, number=99, pull_request={}),
            ]
        )
        self.assertIsNone(self.issues.find())

    def test_issue_pagination_does_not_accept_duplicates_or_a_contradictory_next_page(self) -> None:
        unmarked = [dict(ISSUE, number=index, body=None) for index in range(100, 199)]
        for final in ([unmarked[0]], [dict(ISSUE, number=13)]):
            self.exchange.side_effect = [response([ISSUE, *unmarked]), response(final)]
            with self.assertRaisesRegex(
                ApiError, "issue-search-unavailable|multiple-tracking-issues"
            ):
                self.issues.find()
        self.exchange.side_effect = [response([*unmarked, ISSUE]), response([])]
        self.assertEqual(self.issues.find(), TRACKING)
        self.exchange.side_effect = [
            http(200, {"link": '<https://not-github.example/>; rel="next"'}, [])
        ]
        with self.assertRaisesRegex(ApiError, "issue-pagination-inconsistent"):
            self.issues.find()

    def test_run_count_duplicates_and_stale_reruns_do_not_establish_currency(self) -> None:
        earlier = [dict(RUN, id=100 + i, run_number=i) for i in range(1, 51)]
        for pages in (
            [page(earlier, 51), page([RUN], 50)],
            [page([RUN], 2)],
            [page(earlier, 52), page([earlier[0], RUN], 52)],
            [page([RUN, dict(RUN, id=100)])],
            [page([dict(RUN, run_attempt=1)])],
            [page([RUN], 501)],
        ):
            with self.subTest(pages=len(pages)):
                self.exchange.side_effect = [response(RUN), *pages]
                with self.assertRaisesRegex(ApiError, "workflow-currency-unavailable"):
                    current_run(self.api, REPOSITORY, REVISION, 10, 2)
        self.exchange.side_effect = [response(RUN), page([dict(RUN, run_attempt=3)])]
        self.assertFalse(current_run(self.api, REPOSITORY, REVISION, 10, 2))
        self.exchange.side_effect = [response(dict(RUN, run_attempt=3))]
        self.assertFalse(current_run(self.api, REPOSITORY, REVISION, 10, 2))

    def test_publication_delay_and_small_rerun_clock_inversion_still_allow_recovery(self) -> None:
        run = dict(RUN, created_at="2026-11-21T16:00:01Z", run_started_at="2026-11-21T16:00:00Z")
        clock = replace(self.timer.clock, wall=lambda: self.timer.clock.wall() + 7200)
        api = GitHubAPI(self.wire, "synthetic", Deadline(clock, 120), self.log)
        audit = json.loads(self.audit)
        audit["observations"]["snapshot_at"] = "2026-11-21T04:00:00Z"  # Exactly 12 h at evaluation.
        snapshot = [response(run), page([run]), response(MAIN)]
        self.exchange.side_effect = [
            *snapshot,
            response([ISSUE]),
            *snapshot,
            response(dict(ISSUE, state="closed", state_reason="completed")),
        ]

        action = update(
            Issues(api, REPOSITORY),
            lambda: publisher_current(api, REPOSITORY, REVISION, TEST_RUN.id, TEST_RUN.attempt),
            bind_fixture(json.dumps(audit)),
            bind_fixture(self.publication),
            REVISION,
            run=TEST_RUN,
        )

        self.assertEqual(action, "closed")
        listing = self.exchange.call_args_list[1].args[0]
        self.assertEqual(
            parse_qs(urlsplit(listing).query)["created"], [">=2026-11-21T16:00:00+00:00"]
        )
        self.assertEqual(
            self.exchange.call_args.kwargs["payload"],
            {
                "state": "closed",
                "state_reason": "completed",
            },
        )

    def test_malformed_attempt_start_cannot_authorise_issue_mutation(self) -> None:
        for invalid in (
            {key: value for key, value in RUN.items() if key != "run_started_at"},
            dict(RUN, run_started_at=None),
            dict(RUN, run_started_at="2026-11-21T16:00:00"),
            dict(RUN, run_started_at="2026-11-21T15:59:57.999999Z"),
            dict(RUN, run_started_at="2026-11-21T16:00:01Z"),
        ):
            with self.subTest(invalid=invalid):
                self.exchange.reset_mock()
                self.exchange.side_effect = [response(invalid), page([invalid]), response(MAIN)]
                with self.assertRaisesRegex(ApiError, "workflow-currency-unavailable"):
                    update(
                        self.issues,
                        lambda: publisher_current(self.api, REPOSITORY, REVISION, 10, 2),
                        bind_fixture(self.audit),
                        bind_fixture(self.publication),
                        REVISION,
                        run=TEST_RUN,
                    )
                self.assertTrue(
                    all(
                        call.kwargs["method"] == "GET" and "/issues" not in call.args[0]
                        for call in self.exchange.call_args_list
                    )
                )

    def test_both_reports_must_match_attempt_even_when_revision_is_unchanged(self) -> None:
        other = RunBinding(TEST_RUN.id, 1)
        for audit_run, publication_run in (
            (other, TEST_RUN),
            (TEST_RUN, other),
            (TEST_RUN, TEST_RUN),
        ):
            with self.subTest(audit_run=audit_run, publication_run=publication_run):
                issues = Mock()
                issues.find.return_value = TRACKING
                action = update(
                    issues,
                    report_window,
                    bind_fixture(self.audit, audit_run),
                    bind_fixture(self.publication, publication_run),
                    REVISION,
                    run=TEST_RUN,
                )
                recovery = audit_run == publication_run == TEST_RUN
                self.assertEqual(action, "closed" if recovery else "updated")
                self.assertEqual(
                    issues.write.call_args.args[1]["state"], "closed" if recovery else "open"
                )

    def test_retry_during_final_guard_rechecks_full_currency_and_issue_selection(self) -> None:
        for newer_run in (False, True):
            with self.subTest(newer_run=newer_run):
                self.setUp()
                snapshot = [response(RUN), page([RUN]), response(MAIN)]
                after_delay = (
                    [response(RUN), page([RUN, dict(RUN, id=11, run_number=71)])]
                    if newer_run
                    else snapshot
                )
                self.exchange.side_effect = [
                    *snapshot,
                    response([ISSUE]),
                    response(RUN),
                    page([RUN]),
                    http(503),
                    response(MAIN),
                    *after_delay,
                    response([dict(ISSUE, body="marker removed during delay")]),
                ]
                outcome = reconcile_fixture(
                    self.issues,
                    lambda: publisher_current(self.api, REPOSITORY, REVISION, 10, 2),
                    self.audit,
                    self.publication,
                    REVISION,
                )
                self.assertEqual(outcome, "superseded" if newer_run else "unchanged")
                self.assertTrue(
                    all(call.kwargs["method"] == "GET" for call in self.exchange.call_args_list)
                )
                self.assertEqual(
                    sum(call.args[0].endswith("/runs/10") for call in self.exchange.call_args_list),
                    3,
                )

    def test_production_reconciles_one_issue_through_open_update_close_and_reopen(self) -> None:
        existing: dict[str, object] | None = None
        writes: list[str] = []
        foreign = dict(ISSUE, number=45, user={"login": "operator"})

        def exchange(
            path: str,
            _budget: Deadline,
            token: str,
            *,
            method: str,
            payload: dict[str, str] | None,
        ) -> Response:
            nonlocal existing
            self.assertEqual(token, "synthetic-credential")
            if method == "GET":
                return response([foreign] if existing is None else [foreign, existing])
            assert payload is not None
            writes.append(method)
            if method == "POST":
                self.assertIsNone(existing)
                self.assertEqual(path, PATH)
                self.assertEqual(payload["title"], TITLE)
                self.assertTrue(payload["body"].startswith(MARKER + "\n"))
                existing = dict(ISSUE, **payload)
                return response(existing, status=201)
            self.assertEqual(path, f"{PATH}/{ISSUE['number']}")
            assert existing is not None
            existing = dict(existing, **payload)
            return response(existing)

        self.exchange.side_effect = exchange
        cases: tuple[tuple[ReportSeverity | None, str, str], ...] = (
            ("warning", "opened", "open"),
            ("warning", "unchanged", "open"),
            ("failure", "updated", "open"),
            (None, "closed", "closed"),
            ("failure", "updated", "open"),
            (None, "closed", "closed"),
        )
        for severity, action, state in cases:
            audit = report_json("audit", REVISION, severity)
            self.assertEqual(
                reconcile_fixture(self.issues, report_window, audit, self.publication, REVISION),
                action,
            )
            assert existing is not None
            self.assertEqual(existing["state"], state)
        self.assertEqual(writes, ["POST", "PATCH", "PATCH", "PATCH", "PATCH"])
        self.assertEqual(self.timer.tick, 1)  # A second absent snapshot was required before create.

    def test_transient_empty_list_does_not_create_a_duplicate(self) -> None:
        warning = report_json("audit", REVISION, "warning")
        self.exchange.side_effect = [response([]), response([ISSUE]), http(403)]
        with self.assertRaisesRegex(ApiError, "operation=issue-patch"):
            reconcile_fixture(self.issues, report_window, warning, self.publication, REVISION)
        self.assertEqual(
            [call.kwargs["method"] for call in self.exchange.call_args_list],
            ["GET", "GET", "PATCH"],
        )
        self.assertEqual(self.exchange.call_args.args[0], f"{PATH}/{ISSUE['number']}")
        self.assertEqual(self.timer.tick, 1)

    def test_confirmed_absence_still_requires_fresh_currency_before_post(self) -> None:
        warning = report_json("audit", REVISION, "warning")
        self.exchange.side_effect = [response([]), response([])]
        current = Mock(side_effect=[report_window(), None])
        self.assertEqual(
            reconcile_fixture(self.issues, current, warning, self.publication, REVISION),
            "superseded",
        )
        self.assertEqual(current.call_count, 2)
        self.assertEqual(
            [call.kwargs["method"] for call in self.exchange.call_args_list], ["GET", "GET"]
        )

    def test_currency_is_order_independent_but_only_for_complete_trusted_evidence(self) -> None:
        earlier = dict(RUN, id=9, run_number=69)
        for later, expected in (
            (dict(RUN, id=11, run_number=71), False),
            (dict(RUN, id=11, run_number=71, event="pull_request"), True),
            (dict(RUN, id=11, run_number=71, head_repository={"full_name": "other/fork"}), True),
        ):
            for rows in permutations((RUN, earlier, later)):
                with self.subTest(ids=[row["id"] for row in rows], expected=expected):
                    self.exchange.side_effect = [response(RUN), page(list(rows))]
                    self.assertEqual(current_run(self.api, REPOSITORY, REVISION, 10, 2), expected)
                    # Neither a newer run nor an earlier one can substitute for the missing origin.
                    self.exchange.side_effect = [response(RUN), page([earlier, later])]
                    with self.assertRaisesRegex(ApiError, "workflow-currency-unavailable"):
                        current_run(self.api, REPOSITORY, REVISION, 10, 2)

    def test_retry_after_requires_strictly_more_budget_than_the_wait(self) -> None:
        for budget in (0.5, 2.5, 3, 3.5, 30, 120):
            with self.subTest(budget=budget):
                wire = Mock()
                timer = Timer(budget)
                api = GitHubAPI(wire, "synthetic-credential", timer.deadline, self.log)
                wire.github_exchange.side_effect = [http(503, {"retry-after": "3"}), response([])]
                if budget <= 3:
                    with self.assertRaisesRegex(ApiError, "backoff-budget-exceeded"):
                        api.get(Operation.ISSUES, PATH)
                    self.assertEqual((wire.github_exchange.call_count, timer.tick), (1, 0))
                else:
                    reply = api.get(Operation.ISSUES, PATH)
                    self.assertEqual(reply.receipt.attempt, 2)
                    self.assertEqual((wire.github_exchange.call_count, timer.tick), (2, 3))

    def test_equivalent_findings_are_idempotent_across_order_and_duplicates(self) -> None:
        report = report_fixture("audit", REVISION)
        report.add("input", "warning", "first-warning")
        report.add("authority", "warning", "second-warning")
        report.add("authority", "info", "geofeed-signature-not-verified")

        def exchange(
            _path: str,
            _budget: Deadline,
            _token: str,
            *,
            method: str,
            payload: dict[str, str] | None,
        ) -> Response:
            if method == "GET":
                return response([ISSUE])
            self.assertEqual(method, "PATCH")
            assert payload is not None
            return response(dict(ISSUE, **payload))

        self.exchange.side_effect = exchange
        current = Mock(return_value=report_window())
        raw = json.dumps(report.document())
        self.assertEqual(
            reconcile_fixture(self.issues, current, raw, self.publication, REVISION), "updated"
        )
        intended = self.exchange.call_args.kwargs["payload"]
        observed = response([dict(ISSUE, **intended)])
        for rows in permutations(report.findings):
            for findings in (rows, (*rows, rows[0])):
                with self.subTest(findings=findings):
                    audit = json.dumps(dict(report.document(), findings=findings), sort_keys=True)
                    self.exchange.reset_mock()
                    self.exchange.side_effect = [observed]
                    self.assertEqual(
                        reconcile_fixture(self.issues, current, audit, self.publication, REVISION),
                        "unchanged",
                    )
                    self.exchange.assert_called_once()
                    self.assertEqual(self.exchange.call_args.kwargs["method"], "GET")

    def test_null_or_malformed_final_currency_does_not_allow_close(self) -> None:
        snapshot = [response(RUN), page([RUN]), response(MAIN)]
        for final, code in (
            ([response(None)], "workflow-currency-unavailable"),
            ([response(dict(RUN, head_repository=None))], "workflow-currency-unavailable"),
            ([response(RUN), page([dict(RUN, event=None)])], "workflow-currency-unavailable"),
            (
                [
                    response(RUN),
                    page([RUN]),
                    response(dict(MAIN, object={"type": "commit", "sha": None})),
                ],
                "malformed-main-reference",
            ),
            ([response(RUN), page([RUN]), response(None)], "malformed-main-reference"),
        ):
            with self.subTest(code=code, final=final):
                self.exchange.reset_mock()
                self.exchange.side_effect = [*snapshot, response([ISSUE]), *final]
                with self.assertRaisesRegex(ApiError, code):
                    reconcile_fixture(
                        self.issues,
                        lambda: publisher_current(self.api, REPOSITORY, REVISION, 10, 2),
                        self.audit,
                        self.publication,
                        REVISION,
                    )
                self.assertTrue(
                    all(call.kwargs["method"] == "GET" for call in self.exchange.call_args_list)
                )
