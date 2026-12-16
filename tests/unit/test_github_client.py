import unittest
from unittest.mock import Mock, patch

from ip_geofeed.github.client import ApiError, GitHubAPI, Operation
from ip_geofeed.github.currency import (
    MainRefReader,
)
from ip_geofeed.github.issues import (
    MARKER,
    TITLE,
)
from ip_geofeed.networking.deadlines import Deadline
from ip_geofeed.networking.transport import Response, Transport
from tests.support.fixtures import (
    Timer,
    response,
)
from tests.support.http import http_wire
from tests.support.issue_api import ISSUE, MAIN, PATH, REPOSITORY, REVISION, PublisherFixture, http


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


class PublisherTests(PublisherFixture):
    def test_fixed_tracking_issue_write_is_patch_on_the_http_wire(self) -> None:
        wire = http_wire(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}")
        client = GitHubAPI(Transport(), "synthetic-credential", self.timer.deadline, self.log)
        with patch("ip_geofeed.networking.transport.dial", return_value=wire) as dial:
            client.write(Operation.PATCH, PATH, {"state": "closed", "state_reason": "completed"})
        request = wire.sendall.call_args.args[0]
        self.assertTrue(request.startswith(f"PATCH {PATH} HTTP/1.1\r\n".encode("ascii")))
        self.assertIn(b"\r\nAuthorization: Bearer synthetic-credential\r\n", request)
        self.assertEqual(dial.call_args.args[:2], ("api.github.com", 443))
        wire.sendall.assert_called_once()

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
                    reply = api.get(Operation.ISSUE, PATH)
                    self.assertEqual((reply.receipt.attempt, timer.tick), (2, 1))
                else:
                    with self.assertRaisesRegex(
                        ApiError, "backoff-budget-exceeded.*status=429 attempt=1 throttle=secondary"
                    ):
                        api.get(Operation.ISSUE, PATH)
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
        reply = self.api.get(Operation.ISSUE, PATH)
        self.assertEqual(reply.receipt.attempt, 2)
        self.assertEqual(self.timer.tick, 7)
        self.log.assert_called_once_with(
            "github-backoff operation=issue-read status=403 attempt=1 throttle=primary"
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
                    self.api.get(Operation.ISSUE, PATH)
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
            self.api.get(Operation.ISSUE, PATH)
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
                self.api.get(Operation.ISSUE, PATH)
        self.assertEqual(windows, [30, 30, 30, 27])
        self.assertEqual(self.timer.tick, 120)

    def test_write_classifies_every_server_error_without_broadening_read_retries(self) -> None:
        payload = {"title": TITLE, "body": MARKER + "\nfixture"}
        for status in (*range(500, 600), 408, 409, 425, 400, 401, 403, 404, 422, 429):
            with self.subTest(status=status):
                self.exchange.reset_mock()
                self.log.reset_mock()
                self.exchange.side_effect = [http(status), response(dict(ISSUE, **payload))]
                with self.assertRaises(ApiError) as rejected:
                    self.api.write(Operation.PATCH, PATH, payload)
                error = rejected.exception
                self.assertEqual(error.receipt.status, status)
                self.assertEqual(error.ambiguous, status >= 500 or status in {408, 409, 425})
                self.assertEqual(self.issue_methods(), ["PATCH"])

        for status in (501, 520, 599):
            with self.subTest(read_status=status):
                self.exchange.reset_mock()
                self.exchange.side_effect = [http(status)]
                api = GitHubAPI(self.wire, "synthetic-credential", Timer(120).deadline, self.log)
                with self.assertRaises(ApiError) as failure:
                    api.get(Operation.ISSUE, PATH)
                self.assertEqual(failure.exception.receipt.status, status)
                self.exchange.assert_called_once()

    def test_retry_after_requires_strictly_more_budget_than_the_wait(self) -> None:
        for budget in (0.5, 2.5, 3, 3.5, 30, 120):
            with self.subTest(budget=budget):
                wire = Mock()
                timer = Timer(budget)
                api = GitHubAPI(wire, "synthetic-credential", timer.deadline, self.log)
                wire.github_exchange.side_effect = [http(503, {"retry-after": "3"}), response([])]
                if budget <= 3:
                    with self.assertRaisesRegex(ApiError, "backoff-budget-exceeded"):
                        api.get(Operation.ISSUE, PATH)
                    self.assertEqual((wire.github_exchange.call_count, timer.tick), (1, 0))
                else:
                    reply = api.get(Operation.ISSUE, PATH)
                    self.assertEqual(reply.receipt.attempt, 2)
                    self.assertEqual((wire.github_exchange.call_count, timer.tick), (2, 3))
