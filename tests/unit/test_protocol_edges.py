"""Offline regressions for HTTP response heads and authenticated throttling."""

import unittest
from unittest.mock import Mock, patch

from ip_geofeed.github.client import ApiError, GitHubAPI, Operation
from ip_geofeed.networking.addresses import url_target
from ip_geofeed.networking.deadlines import Clock, Deadline, FetchError
from ip_geofeed.networking.http import body_framing
from ip_geofeed.networking.transport import GitHubWireError, Transport
from tests.support.fixtures import Timer
from tests.support.http import A_FEED, B_FEED, FEED, feed_wire, http_wire, redirect_wire

_API = "/repos/example/feed/issues"
_DIAL = "ip_geofeed.networking.transport.dial"
_BUSY = b"HTTP/1.1 429 Busy\r\n"


class ProtocolEdgeTests(unittest.TestCase):
    def test_ambiguous_framing_respects_only_a_unique_complete_retry_instruction(self) -> None:
        length = b"Content-Length: 0\r\n"
        delay = b"Retry-After: 180\r\n"
        for status in (302, 503):
            for fields, blocked in (
                (delay + length * 2, True),
                (length * 2 + delay, True),
                (delay + length * 2 + delay, False),
            ):
                timer = Timer(300)
                transport = Transport()
                bad = http_wire(f"HTTP/1.1 {status} Response\r\n".encode() + fields + b"\r\n")
                with patch(_DIAL, side_effect=[redirect_wire(B_FEED), bad, feed_wire()]) as dial:
                    with self.assertRaisesRegex(FetchError, "ambiguous-http-header"):
                        transport.get(A_FEED, timer.deadline)
                    timer.sleep(1)
                    if blocked:
                        for url in (A_FEED, B_FEED):
                            with self.assertRaisesRegex(
                                FetchError, "http-retry-after-budget-exceeded"
                            ):
                                transport.get(url, Deadline(timer.clock, 6))
                        self.assertEqual(dial.call_count, 2)
                        timer.sleep(179)
                    self.assertEqual(transport.get(B_FEED, timer.deadline).body, FEED)
                    self.assertEqual(dial.call_count, 3)

    def test_truncation_cannot_turn_a_known_duplicate_into_a_transient_retry(self) -> None:
        for length_fields in (1, 2):
            partial = b"HTTP/1.1 503 Busy\r\nRetry-After: 180\r\n"
            wire = http_wire(partial + b"Content-Length: 0\r\n" * length_fields)
            wire.recv.side_effect = [wire.recv.return_value, b""]
            timer = Timer(300)
            with patch(_DIAL, side_effect=[wire, feed_wire()]) as dial:
                transport = Transport()
                if length_fields == 1:
                    self.assertEqual(transport.get(A_FEED, timer.deadline).body, FEED)
                    self.assertEqual((dial.call_count, timer.tick), (2, 1))
                else:
                    with self.assertRaisesRegex(FetchError, "ambiguous-http-header"):
                        transport.get(A_FEED, timer.deadline)
                    self.assertEqual((dial.call_count, timer.tick), (1, 0))
                    self.assertEqual(transport.get(A_FEED, timer.deadline).body, FEED)
                    self.assertEqual(timer.tick, 0)

    def test_expiry_after_redirect_head_does_not_erase_the_responders_delay(self) -> None:
        destination = "https://third.example/feed"
        for status in (301, 302, 303, 307, 308):
            timer = Timer(300)
            transport = Transport()

            def expire(fields: dict[str, str], timer: Timer = timer) -> tuple[bool, int | None]:
                if "retry-after" in fields:
                    timer.sleep(5)
                return body_framing(fields)

            replies = [
                redirect_wire(B_FEED),
                redirect_wire(destination, status, ("180",)),
                feed_wire(),
                feed_wire(),
            ]
            with (
                patch(_DIAL, side_effect=replies) as dial,
                patch("ip_geofeed.networking.transport.body_framing", side_effect=expire),
            ):
                with self.assertRaisesRegex(FetchError, "deadline-exceeded"):
                    transport.get(A_FEED, Deadline(timer.clock, 5))
                for url in (A_FEED, B_FEED):
                    with self.assertRaisesRegex(FetchError, "http-retry-after-budget-exceeded"):
                        transport.get(url, Deadline(timer.clock, 10))
                self.assertEqual(dial.call_count, 2)
                self.assertEqual(transport.get(destination, timer.deadline).body, FEED)
                timer.sleep(180)
                self.assertEqual(transport.get(A_FEED, timer.deadline).body, FEED)
                self.assertEqual(dial.call_count, 4)

    def test_teardown_preserves_protocol_failure_and_only_complete_delays(self) -> None:
        head = _BUSY + b"Retry-After: 180\r\n" + b"Content-Length: 0\r\n" * 2
        for complete in (True, False):
            timer = Timer(300)
            transport = Transport()
            wire = http_wire(head + (b"\r\n" if complete else b""))
            wire.recv.side_effect = [wire.recv.return_value, b""]
            wire.__exit__.side_effect = OSError("synthetic")
            with patch(_DIAL, side_effect=[redirect_wire(B_FEED), wire, feed_wire()]) as dial:
                with self.assertRaisesRegex(FetchError, "ambiguous-http-header"):
                    transport.get(A_FEED, timer.deadline)
                if complete:
                    for url in (A_FEED, B_FEED):
                        with self.assertRaisesRegex(FetchError, "http-retry-after-budget-exceeded"):
                            transport.get(url, Deadline(timer.clock, 10))
                    timer.sleep(180)
                self.assertEqual(dial.call_count, 2)
                self.assertEqual(transport.get(B_FEED, timer.deadline).body, FEED)
        for response, code, status in (
            (http_wire(head + b"\r\n"), "ambiguous-http-header", 429),
            (feed_wire(), "network-io-unavailable", 200),
        ):
            response.__exit__.side_effect = OSError("synthetic")
            with patch(_DIAL, return_value=response) as dial:
                with self.assertRaises(GitHubWireError) as failure:
                    Transport().github_exchange(_API, Timer().deadline, "synthetic", method="POST")
                error = failure.exception
                self.assertEqual(
                    (error.code, error.status, error.transient), (code, status, status == 200)
                )
                dial.assert_called_once()

    def test_malformed_throttled_heads_still_block_both_selected_url_and_hop(self) -> None:
        for status in (302, 429, 503):
            for redirect in (False, True):
                with self.subTest(status=status, redirect=redirect):
                    timer = Timer(120)
                    transport = Transport()
                    bad = http_wire(
                        f"HTTP/1.1 {status} Example\r\nRetry-After: 60\r\n".encode()
                        + b"Content-Length: 1\r\nTransfer-Encoding: chunked\r\n\r\n"
                    )
                    selected = A_FEED if redirect else B_FEED
                    responses = [redirect_wire(B_FEED), bad] if redirect else [bad]
                    with patch(_DIAL, side_effect=[*responses, feed_wire()]) as dial:
                        with self.assertRaisesRegex(FetchError, "invalid-http-framing"):
                            transport.get(selected, timer.deadline)
                        short = Deadline(timer.clock, 30)
                        for url in {selected, B_FEED}:
                            with self.assertRaisesRegex(
                                FetchError, "http-retry-after-budget-exceeded"
                            ):
                                transport.get(url, short)
                        self.assertEqual((dial.call_count, timer.tick), (len(responses), 0))
                        timer.sleep(60)
                        self.assertEqual(transport.get(B_FEED, timer.deadline).body, FEED)
                        self.assertEqual(dial.call_count, len(responses) + 1)

    def test_non_success_response_heads_require_valid_framing_without_reading_bodies(self) -> None:
        for status in (302, 404, 503):
            for fields in (
                b"Content-Length: 3\r\nTransfer-Encoding: chunked\r\n",
                b"Content-Length: +3\r\n",
                b"Transfer-Encoding: gzip, chunked\r\n",
            ):
                with self.subTest(status=status, fields=fields):
                    head = f"HTTP/1.1 {status} Example\r\nLocation: {B_FEED}\r\n".encode()
                    response = http_wire(head + fields + b"\r\n")
                    with patch(_DIAL, side_effect=[response, feed_wire()]) as dial:
                        with self.assertRaisesRegex(FetchError, "invalid-http-framing"):
                            Transport().get(A_FEED, Timer().deadline)
                        dial.assert_called_once()
                    response.recv.assert_called_once()
        for status in (302, 404):
            with self.subTest(valid=status):
                head = f"HTTP/1.1 {status} Example\r\nLocation: {B_FEED}\r\n".encode()
                response = http_wire(head + b"Content-Length: 40\r\n\r\n")
                with patch(_DIAL, side_effect=[response, feed_wire()]):
                    result = Transport().get(A_FEED, Timer().deadline)
                self.assertEqual(
                    (result.status, result.body), (200, FEED) if status == 302 else (404, b"")
                )
                response.recv.assert_called_once()

    def test_split_retry_after_date_is_malformed_on_both_clients(self) -> None:
        for joined in (False, True):
            with self.subTest(joined=joined):
                date = b"Retry-After: Thu, 01 Jan 1970 00:00:00 GMT\r\n"
                split = b"Retry-After: Thu\r\nretry-after: 01 Jan 1970 00:00:00 GMT\r\n"
                timer = Timer(120)
                wire = http_wire(_BUSY + (date if joined else split) + b"\r\n")
                api = GitHubAPI(Transport(), "synthetic", timer.deadline, Mock())
                with patch(_DIAL, side_effect=[wire, feed_wire()]) as dial:
                    if joined:
                        api.get(Operation.ISSUES, _API)
                    else:
                        with self.assertRaisesRegex(ApiError, "github-backoff-budget-exceeded"):
                            api.get(Operation.ISSUES, _API)
                self.assertEqual((dial.call_count, timer.tick), (2, 1) if joined else (1, 0))

        for delays, expected in (
            (("Sat, 21 Nov 2026 16:00:07 GMT",), 7),
            (("Sat", "21 Nov 2026 16:00:07 GMT"), 0),
        ):
            with self.subTest(delays=delays):
                timer = Timer(120)
                with patch(
                    _DIAL, side_effect=[redirect_wire(B_FEED, retry_after=delays), feed_wire()]
                ):
                    self.assertEqual(Transport().get(A_FEED, timer.deadline).body, FEED)
                self.assertEqual(timer.tick, expected)

    def test_empty_query_has_distinct_request_identity_direct_and_after_redirect(self) -> None:
        self.assertNotEqual(url_target(A_FEED), url_target(A_FEED + "?"))
        for location in (None, "/feed?", "?"):
            with self.subTest(location=location):
                wire = feed_wire()
                source = (redirect_wire(location), wire) if location else (wire,)
                with patch(_DIAL, side_effect=source):
                    result = Transport().get(A_FEED if location else A_FEED + "?", Timer().deadline)
                self.assertEqual(result.url, A_FEED + "?")
                sent = wire.sendall.call_args.args[0]
                self.assertTrue(sent.startswith(b"GET /feed? HTTP/1.1\r\n"))

    def test_authenticated_reads_never_cross_throttle_early_on_an_inexact_sleep(self) -> None:
        for advances in (0, 1, 7):
            with self.subTest(advances=advances):
                timer = Timer(120)
                sleeps: list[float] = []

                def sleep(
                    delay: float,
                    advances: int = advances,
                    timer: Timer = timer,
                    sleeps: list[float] = sleeps,
                ) -> None:
                    sleeps.append(delay)
                    timer.sleep(advances)

                deadline = Deadline(Clock(timer.clock.now, sleep, timer.clock.wall), 120)
                api = GitHubAPI(Transport(), "synthetic", deadline, Mock())
                wire = http_wire(_BUSY + b"Retry-After: 7\r\n\r\n")
                with patch(_DIAL, side_effect=[wire, feed_wire()]) as dial:
                    if advances < 7:
                        with self.assertRaisesRegex(ApiError, "github-backoff-budget-exceeded"):
                            api.get(Operation.ISSUES, _API)
                        dial.assert_called_once()
                        self.assertFalse(api.ready)
                    else:
                        self.assertEqual(api.get(Operation.ISSUES, _API).response.body, FEED)
                        self.assertEqual(dial.call_count, 2)
                self.assertEqual(sleeps, [7])

    def test_framing_does_not_erase_write_status_or_cause_a_second_send(self) -> None:
        for status, ambiguous in ((200, True), (503, True), (404, False)):
            with self.subTest(status=status):
                head = f"HTTP/1.1 {status} Example\r\n".encode()
                wire = http_wire(head + b"Content-Length: 1\r\nTransfer-Encoding: chunked\r\n\r\n")
                api = GitHubAPI(Transport(), "synthetic", Timer().deadline, Mock())
                with patch(_DIAL, return_value=wire) as dial:
                    with self.assertRaisesRegex(ApiError, "invalid-http-framing") as rejected:
                        api.write(Operation.PATCH, _API + "/42", {"state": "closed"})
                    dial.assert_called_once()
                wire.sendall.assert_called_once()
                self.assertEqual(rejected.exception.receipt.status, status)
                self.assertEqual(rejected.exception.ambiguous, ambiguous)
