import gzip
import json
import os
import socket
import ssl
import threading
import unittest
from collections.abc import Callable, Iterator
from datetime import UTC, datetime
from email.utils import formatdate
from unittest.mock import MagicMock, Mock, patch

from ip_geofeed.authority.discovery import Discovery, Selection
from ip_geofeed.domain.networks import Span, network
from ip_geofeed.domain.reports import REPORT_EXIT, Report, ReportMode, ReportStage, Work
from ip_geofeed.github.client import ApiError, GitHubAPI, Operation
from ip_geofeed.github.reporting import validate_report
from ip_geofeed.networking.addresses import dial, resolve, url_target
from ip_geofeed.networking.deadlines import Clock, Deadline, FetchError
from ip_geofeed.networking.http import Reader, headers, read_body
from ip_geofeed.networking.protocol import parse_retry_after
from ip_geofeed.networking.transport import GITHUB_TOKEN_LIMIT, GitHubWireError, Response, Transport
from ip_geofeed.operations.audit import audit_feeds
from ip_geofeed.publication.verification import verify_publication
from tests.support import Timer, complete_discovery, complete_work, report_fixture

REVISION = "a" * 40
A_FEED = "https://first.example/feed"
B_FEED = "https://second.example/feed"
FEED = b"8.8.8.0/24,,,,\r\n"
MALFORMED_LOCATION = "https://[bad-ipv6/diagnostic-marker"
EMPTY_AUTHORITY = "https:///moved"


def _http_wire(raw: bytes) -> MagicMock:
    wire = MagicMock()
    wire.__enter__.return_value = wire
    wire.recv.return_value = raw
    return wire


def _redirect_wire(
    location: str, status: int = 302, retry_after: tuple[str, ...] = ()
) -> MagicMock:
    delays = "".join(f"Retry-After: {delay}\r\n" for delay in retry_after)
    return _http_wire(
        f"HTTP/1.1 {status} Redirect\r\nLocation: {location}\r\n{delays}\r\n".encode("ascii")
    )


def _feed_wire(body: bytes = FEED) -> MagicMock:
    return _http_wire(
        f"HTTP/1.1 200 OK\r\nContent-Length: {len(body)}\r\n\r\n".encode("ascii") + body
    )


def _selected_feeds() -> Discovery:
    prefix = network("8.8.8.0/24")
    span = Span.of(prefix)
    return Discovery(tuple(Selection(prefix, span, span, url, False) for url in (A_FEED, B_FEED)))


class Wire:
    def __init__(self, data: bytes, timer: Timer, delay: float = 0, chunk: int = 16384) -> None:
        self.data, self.timer, self.delay, self.chunk = data, timer, delay, chunk

    def settimeout(self, timeout: float) -> None:
        self.timeout = timeout

    def recv(self, count: int) -> bytes:
        self.timer.sleep(self.delay)
        count = min(count, self.chunk)
        data, self.data = self.data[:count], self.data[count:]
        return data


class TransportTests(unittest.TestCase):
    def test_informational_responses_are_not_the_public_or_authenticated_final_response(
        self,
    ) -> None:
        early = b"HTTP/1.1 103 Early Hints\r\nLink: </preview>\r\nRetry-After: 999\r\n\r\n"
        control = b"HTTP/1.1 100 Continue\r\n\r\n"
        final = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"
        for interim in (b"", early, early + control):
            with self.subTest(interim=interim):
                wire = _http_wire(b"")
                # Separate receives and buffered heads both exercise the same reader.
                wire.recv.side_effect = [interim + final[:5], final[5:]]
                client = Transport()
                with patch("ip_geofeed.networking.transport.dial", return_value=wire):
                    public = client.get(A_FEED, Timer().deadline)
                    self.assertEqual(
                        (public.status, public.headers, public.body),
                        (200, {"content-length": "2"}, b"ok"),
                    )
                    wire.recv.side_effect = [interim + final]
                    authenticated = client.github_exchange(
                        "/repos/a/b/issues", Timer().deadline, "synthetic"
                    )
                    self.assertEqual(
                        (authenticated.status, authenticated.headers, authenticated.body),
                        (200, {"content-length": "2"}, b"ok"),
                    )

    def test_informational_heads_have_shared_count_and_byte_limits_and_no_framing(self) -> None:
        early = b"HTTP/1.1 103 Early Hints\r\n"
        final = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"
        padding = b"X-Pad: " + b"x" * 7000 + b"\r\n"
        for prefix, limit in (
            (b"", None),
            ((early + b"\r\n") * 8, None),
            ((early + b"\r\n") * 9, "http-interim-response-limit"),
            (
                (early + padding * 2 + b"\r\n") * 5,
                "http-line-limit|invalid-http-line|http-header-limit",
            ),
            (early + b"Content-Length: 0\r\n\r\n", "invalid-interim-http-framing"),
            (early + b"Transfer-Encoding: chunked\r\n\r\n", "invalid-interim-http-framing"),
            (b"HTTP/1.1 101 Switching Protocols\r\n\r\n", "unsupported-http-upgrade"),
        ):
            with self.subTest(length=len(prefix), limit=limit):
                timer = Timer()
                wire = Wire(prefix + final, timer, chunk=997)
                sock = MagicMock()
                sock.__enter__.return_value = sock
                sock.recv.side_effect = wire.recv
                with patch("ip_geofeed.networking.transport.dial", return_value=sock):
                    client = Transport()
                    if limit is None:
                        self.assertEqual(client.get(A_FEED, timer.deadline).status, 200)
                    else:
                        with self.assertRaisesRegex(FetchError, limit):
                            client.get(A_FEED, timer.deadline)
                sock.sendall.assert_called_once()

    def test_github_write_attributes_a_partial_reply_only_to_a_final_status(self) -> None:
        early = b"HTTP/1.1 103 Early Hints\r\nRetry-After: 7200\r\n\r\n"
        for final, status, ambiguous in (
            (b"", None, True),
            (b"HTTP/1.1 101 Switching Protocols\r\n\r\n", None, True),
            (b"HTTP/1.1 429 Too Many Requests\r\nBad header\r\n", 429, False),
            (b"HTTP/1.1 503 Busy\r\nBad header\r\n", 503, True),
        ):
            with self.subTest(status=status, ambiguous=ambiguous):
                sock = _http_wire(b"")
                sock.recv.side_effect = [early + final, b""]
                api = GitHubAPI(Transport(), "synthetic", Timer().deadline)
                with (
                    patch("ip_geofeed.networking.transport.dial", return_value=sock) as connect,
                    self.assertRaises(ApiError) as error,
                ):
                    api.write(Operation.CREATE, "/repos/a/b/issues", {"title": "fixture"})
                self.assertEqual(error.exception.receipt.status, status)
                self.assertEqual(error.exception.ambiguous, ambiguous)
                self.assertEqual(
                    error.exception.receipt.throttle, "secondary" if status == 429 else "none"
                )
                connect.assert_called_once()
                sock.sendall.assert_called_once()

    def test_public_redirect_delays_each_supported_status_without_replaying_source(self) -> None:
        for status in (301, 302, 303, 307, 308):
            for kind, delay in (
                ("absent", 0),
                ("seconds", 7),
                ("imf", 11),
                ("rfc850", 13),
                ("asctime", 17),
                ("invalid", 0),
                ("duplicate-seconds", 0),
                ("duplicate-date", 0),
            ):
                with self.subTest(status=status, kind=kind):
                    timer = Timer()
                    imf = formatdate(timer.clock.wall() + delay, usegmt=True)
                    values = {
                        "absent": (),
                        "seconds": (str(delay),),
                        "imf": (imf,),
                        "rfc850": ("Saturday, 21-Nov-26 16:00:13 GMT",),
                        "asctime": ("Sat Nov 21 16:00:17 2026",),
                        "invalid": ("not-a-delay",),
                        "duplicate-seconds": ("2", "3"),
                        "duplicate-date": (imf, imf),
                    }
                    visits: list[tuple[str, float]] = []
                    source = _redirect_wire(B_FEED, status, values[kind])

                    def connect(
                        host: str,
                        *_args: object,
                        clock: Timer = timer,
                        seen: list[tuple[str, float]] = visits,
                        redirect: MagicMock = source,
                    ) -> MagicMock:
                        seen.append((host, clock.tick))
                        return redirect if host == "first.example" else _feed_wire()

                    with patch("ip_geofeed.networking.transport.dial", side_effect=connect):
                        self.assertEqual(Transport().get(A_FEED, timer.deadline).body, FEED)
                    self.assertEqual(visits, [("first.example", 0), ("second.example", delay)])

    def test_public_transient_response_honours_retry_after_seconds(self) -> None:
        for status in (429, 503):
            with self.subTest(status=status):
                timer = Timer(300)
                times: list[float] = []

                def connect(
                    *_args: object,
                    clock: Timer = timer,
                    attempts: list[float] = times,
                    status_code: int = status,
                    **_kwargs: object,
                ) -> MagicMock:
                    attempts.append(clock.tick)
                    if len(attempts) == 1:
                        return _http_wire(
                            f"HTTP/1.1 {status_code} Busy\r\nRetry-After: 120\r\n\r\n".encode(
                                "ascii"
                            )
                        )
                    return _feed_wire()

                with patch("ip_geofeed.networking.transport.dial", side_effect=connect):
                    self.assertEqual(Transport().get(A_FEED, timer.deadline).body, FEED)
                self.assertEqual(times, [0, 120])

    def test_redirect_cooldown_covers_selected_and_source_but_not_independent_destination(
        self,
    ) -> None:
        timer = Timer(7200)
        wall_offset = 0.0
        clock = Clock(timer.clock.now, timer.sleep, lambda: timer.clock.wall() + wall_offset)
        visits: list[tuple[str, str, float]] = []
        destination = "https://signed.example/old"
        unrelated = "https://signed.example/other"
        date = formatdate(clock.wall() + 10, usegmt=True)
        rotated = False

        def connect(host: str, *_args: object) -> MagicMock:
            sock = _http_wire(b"")

            def send(request: bytes) -> None:
                path = request.split(b" ", 2)[1].decode("ascii")
                visits.append((host, path, timer.tick))
                if not rotated and host == "first.example":
                    reply = _redirect_wire(B_FEED)
                elif not rotated and host == "second.example":
                    reply = _redirect_wire(destination, retry_after=(date,))
                elif host == "first.example":
                    reply = _redirect_wire("https://signed.example/new")
                elif host == "alias.example":
                    reply = _redirect_wire(destination)
                else:
                    reply = _feed_wire()
                sock.recv.return_value = reply.recv.return_value

            sock.sendall.side_effect = send
            return sock

        client = Transport()
        with patch("ip_geofeed.networking.transport.dial", side_effect=connect):
            for url in (A_FEED, A_FEED, B_FEED):
                with self.subTest(url=url):
                    with self.assertRaisesRegex(FetchError, "http-retry-after-budget-exceeded"):
                        client.get(url, Deadline(clock, 10))
                    rotated = True
                    wall_offset = 86400
            self.assertEqual(
                visits,
                [
                    ("first.example", "/feed", 0),
                    ("second.example", "/feed", 0),
                ],
            )
            self.assertEqual(client.get(destination, Deadline(clock, 10), fixed=True).body, FEED)
            self.assertEqual(
                client.get("https://alias.example/feed", Deadline(clock, 10)).body, FEED
            )
            self.assertEqual(client.get(unrelated, Deadline(clock, 10)).body, FEED)
            timer.sleep(10)
            self.assertEqual(client.get(A_FEED, Deadline(clock, 20)).body, FEED)
            self.assertEqual(
                visits[-3:],
                [
                    ("signed.example", "/other", 0),
                    ("first.example", "/feed", 10),
                    ("signed.example", "/new", 10),
                ],
            )

    def test_redirect_does_not_overwrite_a_destinations_own_longer_cooldown(self) -> None:
        timer = Timer(7200)
        client = Transport()
        with patch(
            "ip_geofeed.networking.transport.dial",
            side_effect=[
                _http_wire(b"HTTP/1.1 503 Busy\r\nRetry-After: 300\r\n\r\n"),
                _redirect_wire(B_FEED, retry_after=("10",)),
                _redirect_wire("https://signed.example/new"),
                _feed_wire(),
                _feed_wire(),
            ],
        ) as connect:
            for url, budget in (
                (B_FEED, timer.deadline),
                (A_FEED, Deadline(timer.clock, 10)),
                (B_FEED, timer.deadline),
            ):
                with (
                    self.subTest(url=url),
                    self.assertRaisesRegex(FetchError, "http-retry-after-budget-exceeded"),
                ):
                    client.get(url, budget)
            self.assertEqual((connect.call_count, timer.tick), (2, 0))
            timer.sleep(10)
            with self.assertRaisesRegex(FetchError, "http-retry-after-budget-exceeded"):
                client.get(B_FEED, timer.deadline)
            self.assertEqual(client.get(A_FEED, timer.deadline).url, "https://signed.example/new")
            timer.sleep(290)
            self.assertEqual(client.get(B_FEED, timer.deadline).body, FEED)

    def test_redirect_wait_preserves_attempt_and_operation_deadlines(self) -> None:
        for outer, latency, values, succeeds in (
            (12, 2, ("9",), True),
            (12, 2, ("10",), False),
            (900, 110, ("9",), True),
            (900, 110, ("10",), True),
            (600, 1, ("120",), True),
            (7200, 0, ("7000",), False),
            (7200, 0, ("9" * 5000,), False),
        ):
            with self.subTest(outer=outer, latency=latency, delay=values[0][:16]):
                timer = Timer(outer)
                source = _redirect_wire(B_FEED, retry_after=values)
                raw: bytes = source.recv.return_value
                source.recv.side_effect = Wire(raw, timer, delay=latency).recv
                with patch(
                    "ip_geofeed.networking.transport.dial", side_effect=[source, _feed_wire()]
                ) as connect:
                    client = Transport()
                    if succeeds:
                        self.assertEqual(client.get(A_FEED, timer.deadline).body, FEED)
                        self.assertEqual(
                            (connect.call_count, timer.tick), (2, latency + int(values[0]))
                        )
                    else:
                        with self.assertRaisesRegex(FetchError, "http-retry-after-budget-exceeded"):
                            client.get(A_FEED, timer.deadline)
                        self.assertEqual((connect.call_count, timer.tick), (1, latency))

    def test_redirect_wait_renewals_share_the_attempt_limit_without_replay(self) -> None:
        for final, expected in (
            ("/four", "http-retry-after-budget-exceeded"),
            (A_FEED, "redirect-cycle"),
        ):
            with self.subTest(final=final):
                timer = Timer(600)
                replies = [
                    _redirect_wire(location, retry_after=("120",))
                    for location in ("/two", "/three", final)
                ]
                visits: list[tuple[float, float]] = []

                def connect(
                    _host: str,
                    _port: int,
                    attempt: Deadline,
                    _context: ssl.SSLContext,
                    clock: Timer = timer,
                    sockets: list[MagicMock] = replies,
                    seen: list[tuple[float, float]] = visits,
                ) -> MagicMock:
                    seen.append((clock.tick, attempt.end))
                    response = sockets[len(seen) - 1]
                    raw: bytes = response.recv.return_value
                    response.recv.side_effect = Wire(raw, clock, delay=1).recv
                    return response

                with (
                    patch("ip_geofeed.networking.transport.dial", side_effect=connect),
                    self.assertRaisesRegex(FetchError, expected),
                ):
                    Transport().get(A_FEED, timer.deadline)
                self.assertEqual(visits, [(0, 120), (121, 241), (242, 362)])
                self.assertEqual(timer.tick, 243)

    def test_redirect_delay_can_expire_while_recording_cooldowns(self) -> None:
        timer = Timer()
        ticks: Iterator[float] = iter(())
        sleep = Mock(side_effect=timer.sleep)

        def wall() -> float:
            nonlocal ticks
            ticks = iter((0.0, 0.0005, 0.002))
            return 1795276800.999

        def now() -> float:
            timer.tick = next(ticks, timer.tick)
            return timer.tick

        clock = Clock(now, sleep, wall)
        with patch(
            "ip_geofeed.networking.transport.dial",
            side_effect=[
                _redirect_wire(B_FEED, retry_after=("Sat, 21 Nov 2026 16:00:01 GMT",)),
                _feed_wire(),
            ],
        ) as connect:
            self.assertEqual(Transport().get(A_FEED, Deadline(clock, 30)).body, FEED)
        self.assertEqual((connect.call_count, timer.tick), (2, 0.002))
        sleep.assert_not_called()

    def test_clients_share_wire_retry_after_parsing_but_not_malformed_policy(self) -> None:
        for fields, public_tick, github_tick in (
            (b"Retry-After: 7\r\n", 7, 7),
            (b"Retry-After: Sat, 21 Nov 2026 16:00:07 GMT\r\n", 7, 7),
            (b"Retry-After: Saturday, 21-Nov-26 16:00:07 GMT\r\n", 7, 7),
            (b"Retry-After: Sat Nov 21 16:00:07 2026\r\n", 7, 7),
            (b"Retry-After: 2\r\nRetry-After: 3\r\n", 1, None),
            (b"Retry-After: \r\n", 1, None),
            (b"", 1, 60),
        ):
            with self.subTest(fields=fields):
                raw = b"HTTP/1.1 429 Busy\r\n" + fields + b"\r\n"
                timer = Timer(120)
                public = _http_wire(raw)
                feed = _feed_wire()
                with patch("ip_geofeed.networking.transport.dial", side_effect=[public, feed]):
                    self.assertEqual(Transport().get(A_FEED, timer.deadline).body, FEED)
                self.assertEqual(timer.tick, public_tick)
                self.assertNotIn(b"Authorization:", public.sendall.call_args.args[0])

                timer = Timer(120)
                auth = _http_wire(raw)
                api = GitHubAPI(Transport(), "synthetic", timer.deadline, Mock())
                with patch(
                    "ip_geofeed.networking.transport.dial", side_effect=[auth, _feed_wire()]
                ) as connect:
                    if github_tick is None:
                        with self.assertRaisesRegex(ApiError, "github-backoff-budget-exceeded"):
                            api.get(Operation.RUN, "/repos/a/b/actions/runs/1")
                        self.assertEqual((connect.call_count, timer.tick), (1, 0))
                    else:
                        reply = api.get(Operation.RUN, "/repos/a/b/actions/runs/1")
                        self.assertEqual((reply.receipt.attempt, timer.tick), (2, github_tick))
                self.assertEqual(
                    {call.args[0] for call in connect.call_args_list}, {"api.github.com"}
                )
                self.assertIn(
                    b"Authorization: Bearer synthetic\r\n", auth.sendall.call_args.args[0]
                )

    def test_public_cooldown_does_not_affect_github_or_replay_a_write(self) -> None:
        timer = Timer(120)
        client = Transport()
        path = "/repos/a/b/issues"
        auth = GitHubAPI(client, "synthetic", timer.deadline, Mock())
        public = _redirect_wire("https://external.example/", retry_after=("600",))
        redirect = _redirect_wire("https://external.example/", retry_after=("600",))
        write = _http_wire(b"HTTP/1.1 503 Busy\r\nRetry-After: 600\r\n\r\n")
        independent = _feed_wire()
        with patch(
            "ip_geofeed.networking.transport.dial",
            side_effect=[public, redirect, write, independent],
        ) as connect:
            with self.assertRaisesRegex(FetchError, "http-retry-after-budget-exceeded"):
                client.get("https://api.github.com" + path, timer.deadline)
            with self.assertRaisesRegex(ApiError, "status=302 attempt=1 throttle=none"):
                auth.get(Operation.ISSUES, path)
            with self.assertRaisesRegex(
                ApiError, "status=503 attempt=1 throttle=retry-after"
            ) as err:
                auth.write(Operation.CREATE, path, {"title": "fixture"})
            self.assertTrue(err.exception.ambiguous)
            self.assertEqual(
                client.get("https://api.github.com/elsewhere", timer.deadline).body, FEED
            )
        self.assertEqual(timer.tick, 0)
        self.assertEqual([call.args[0] for call in connect.call_args_list], ["api.github.com"] * 4)
        write.sendall.assert_called_once()
        self.assertIn(b"Authorization: Bearer synthetic\r\n", write.sendall.call_args.args[0])
        for sock in (public, independent):
            self.assertNotIn(b"Authorization:", sock.sendall.call_args.args[0])

    def test_retry_after_parser_distinguishes_invalid_missing_and_unaffordable(self) -> None:
        wall = Timer().clock.wall()
        controls: tuple[tuple[str | None, float | str], ...] = (
            (None, "absent"),
            ("", "malformed"),
            ("+4", "malformed"),
            ("4.0", "malformed"),
            ("2, 3", "malformed"),
            ("Sun, 29 Feb 2026 16:00:00 GMT", "malformed"),
            ("xxx, 21 Nov 2026 16:00:00 GMT", "malformed"),
            ("Sat, 21 Nov 2026 16:00:02 +0000", "malformed"),
            ("Sat Nov  6 08:49:37 1994", 0.0),
            ("00" + "7", 7.0),
            ("0" * 5000 + "1", 1.0),
            ("9007199254740993", 9007199254740994.0),
            ("9" * 5000, float("inf")),
        )
        for value, expected in controls:
            with self.subTest(value=value[:40] if value is not None else value):
                self.assertEqual(parse_retry_after(value, wall), expected)
        self.assertEqual(
            parse_retry_after("Saturday, 21-Nov-26 16:00:13 GMT", float("inf")), float("inf")
        )
        end = datetime(9999, 1, 1, tzinfo=UTC).timestamp()
        self.assertEqual(
            parse_retry_after("Thursday, 01-Jan-20 00:00:00 GMT", end),
            (datetime(9620, 1, 1, tzinfo=UTC) - datetime(9599, 1, 1, tzinfo=UTC)).total_seconds(),
        )

    def test_retry_after_rfc850_uses_the_full_rolling_boundary(self) -> None:
        wall = Timer().clock.wall()
        threshold = datetime(2076, 11, 21, 16, tzinfo=UTC).timestamp()
        for value, wait in (
            ("Saturday, 21-Nov-76 15:59:59 GMT", threshold - wall - 1),
            ("Saturday, 21-Nov-76 16:00:00 GMT", threshold - wall),
            ("Saturday, 21-Nov-76 16:00:01 GMT", 0),
            ("Sunday, 22-Nov-76 00:00:00 GMT", 0),
            ("Sunday, 29-Feb-04 00:00:00 GMT", 0),
        ):
            with self.subTest(value=value):
                self.assertEqual(parse_retry_after(value, wall), wait)
        exact = "Saturday, 21-Nov-76 16:00:00 GMT"
        self.assertEqual(parse_retry_after(exact, wall - 0.5), 0)
        self.assertEqual(parse_retry_after(exact, wall + 0.5), threshold - wall - 0.5)

    def test_retry_after_http_date_persists_at_redirect_target_without_long_sleeps(self) -> None:
        timer = Timer(7200)
        wall_skew = 0.0
        clock = Clock(timer.clock.now, timer.clock.sleep, lambda: timer.clock.wall() + wall_skew)
        deadline = Deadline(clock, 7200)
        visits: list[tuple[str, float]] = []
        delay = 7000
        date = formatdate(clock.wall() + delay, usegmt=True)

        def connect(host: str, *_args: object, **_kwargs: object) -> MagicMock:
            visits.append((host, timer.tick))
            if host == "first.example":
                return _redirect_wire(B_FEED if len(visits) == 1 else "https://signed.example/new")
            if len(visits) == 2:
                return _http_wire(
                    f"HTTP/1.1 429 Busy\r\nRetry-After: {date}\r\n\r\n".encode("ascii")
                )
            return _feed_wire()

        client = Transport()
        with patch("ip_geofeed.networking.transport.dial", side_effect=connect):
            with self.assertRaisesRegex(FetchError, "http-retry-after-budget-exceeded"):
                client.get(A_FEED, deadline)
            self.assertEqual(timer.tick, 0)
            wall_skew = 7200
            for target in (A_FEED, B_FEED):
                with self.assertRaisesRegex(FetchError, "http-retry-after-budget-exceeded"):
                    client.get(target, deadline)
            self.assertEqual(visits, [("first.example", 0), ("second.example", 0)])
            self.assertEqual(client.get("https://second.example/other", deadline).body, FEED)

            timer.sleep(delay - 1)
            with self.assertRaisesRegex(FetchError, "http-retry-after-budget-exceeded"):
                client.get(B_FEED, Deadline(clock, delay))
            self.assertEqual(timer.tick, delay - 1)
            self.assertEqual(client.get(A_FEED, deadline).body, FEED)
            self.assertEqual(visits[-2:], [("first.example", delay), ("signed.example", delay)])
            self.assertEqual(client.get(B_FEED, deadline).body, FEED)
            self.assertEqual(visits[-1], ("second.example", delay))
            self.assertEqual(timer.tick, delay)

    def test_retry_after_obsolete_http_date_uses_rolling_year(self) -> None:
        now = datetime(2026, 1, 1, tzinfo=UTC).timestamp()
        future = datetime(2069, 11, 6, 8, 49, 37, tzinfo=UTC)
        self.assertEqual(
            parse_retry_after("Wednesday, 06-Nov-69 08:49:37 GMT", now),
            future.timestamp() - now,
        )
        self.assertEqual(parse_retry_after("Tuesday, 06-Nov-94 08:49:37 GMT", now), 0)
        self.assertEqual(parse_retry_after("Wed, 06 Nov 2069 08:49:37 GMT, 0", now), "malformed")

    def test_rejects_credentials_special_ranges_and_ports_before_dial(self) -> None:
        for url in (
            "http://example.org/feed",
            "https://user:secret@example.org/feed",
            "https://example.org:8443/",
            "https://127.0.0.1/",
            "https://169.254.169.254/",
            "https://100.64.0.1/",
            "https://224.0.0.1/",
            "https://[::ffff:8.8.8.8]/",
            "https://[fc00::1]/",
            "https://[fe80::1%25en0]/",
            "https://[2002:7f00:1::]/",
            "https://[64:ff9b::7f00:1]/",
            "https://[3fff::1]/",
            "https://[v1.example]/",
            "https://example.org\\@example.com/",
        ):
            with self.subTest(url=url), self.assertRaises(FetchError):
                url_target(url)
        self.assertEqual(url_target("https://[2606:4700::1111]/").host, "2606:4700::1111")
        self.assertEqual(
            url_target("https://example.org:8443/", frozenset({("example.org", 8443)})).port, 8443
        )

    def test_rejects_mixed_dns_answers_before_any_connection(self) -> None:
        answers = [
            (socket.AF_INET, 1, 6, "", ("8.8.8.8", 443)),
            (socket.AF_INET6, 1, 6, "", ("::1", 443, 0, 0)),
        ]
        with (
            patch("ip_geofeed.networking.addresses.socket.getaddrinfo", return_value=answers),
            patch("ip_geofeed.networking.addresses.socket.socket") as sock,
        ):
            with self.assertRaisesRegex(FetchError, "non-public-address"):
                dial("example.org", 443, Timer().deadline, None)
            sock.assert_not_called()

    def test_resolution_is_pinned_and_hostname_still_verified(self) -> None:
        answers = [(socket.AF_INET6, 1, 6, "", ("2606:4700::1111", 443, 0, 0))]
        ctx = Mock()
        with (
            patch(
                "ip_geofeed.networking.addresses.socket.getaddrinfo",
                side_effect=[answers, OSError()],
            ) as resolver,
            patch("ip_geofeed.networking.addresses.socket.socket") as sock,
        ):
            self.assertIs(
                dial("example.org", 443, Timer().deadline, ctx), ctx.wrap_socket.return_value
            )
            resolver.assert_called_once()
            sock.return_value.connect.assert_called_once_with(("2606:4700::1111", 443, 0, 0))
            ctx.wrap_socket.assert_called_once_with(
                sock.return_value, server_hostname="example.org", suppress_ragged_eofs=False
            )
        real = Transport().context
        self.assertTrue(real.check_hostname)
        self.assertEqual(real.verify_mode, ssl.CERT_REQUIRED)

    def test_dns_deadline_stops_waiting_for_uncancellable_lookup(self) -> None:
        timer = Timer(0.02)
        clock = Clock()
        deadline = Deadline(clock, clock.now() + 0.02)
        release = threading.Event()
        workers: list[threading.Thread] = []
        thread = threading.Thread

        def blocked(*_: object) -> list[object]:
            release.wait(1)
            return []

        def capture(*, target: Callable[[], None], daemon: bool) -> threading.Thread:
            worker = thread(target=target, daemon=daemon)
            workers.append(worker)
            return worker

        try:
            with (
                patch("ip_geofeed.networking.addresses.socket.getaddrinfo", side_effect=blocked),
                patch("ip_geofeed.networking.addresses.threading.Thread", side_effect=capture),
            ):
                with self.assertRaisesRegex(FetchError, "dns-timeout"):
                    resolve("example.org", 443, deadline)
                with self.assertRaisesRegex(FetchError, "dns-resolver-busy"):
                    resolve("example.net", 443, timer.deadline)
        finally:
            release.set()
            for worker in workers:
                worker.join(1)
                self.assertFalse(worker.is_alive())

    def test_redirect_validates_every_hop_and_never_forwards_foreign_validators(self) -> None:
        client = Transport()
        start = "https://example.org/start"
        with patch.object(
            client,
            "_exchange",
            side_effect=[
                Response(302, b"", {"location": "https://another.example/feed"}, start),
                Response(200, b"new", {}, "https://another.example/feed"),
            ],
        ) as request:
            self.assertEqual(client.get(start, Timer().deadline, fresh=True).body, b"new")
            self.assertEqual(
                [call.args[3] for call in request.call_args_list],
                [{"Cache-Control": "no-cache"}] * 2,
            )
        for redirect, code in (
            ("https://[::1]/", "non-public-address"),
            ("/start", "redirect-cycle"),
            ("http://another.example/feed", "unsafe-https-url"),
        ):
            with patch.object(
                client,
                "_exchange",
                return_value=Response(302, b"", {"location": redirect}, start),
            ) as request:
                with self.subTest(redirect=redirect), self.assertRaisesRegex(FetchError, code):
                    client.get(start, Timer().deadline, fresh=True)
                request.assert_called_once()

    def test_invalid_ipv6_location_is_permanent_but_fixed_redirect_has_priority(self) -> None:
        for location, fixed, code in (
            (MALFORMED_LOCATION, False, "unsafe-https-url"),
            ("//[not-ipv6]/feed", False, "unsafe-https-url"),
            ("https://[::1]/", False, "non-public-address"),
            ("https://second.example:8443/", False, "unapproved-https-port"),
            (A_FEED, False, "redirect-cycle"),
            (MALFORMED_LOCATION, True, "redirect-not-allowed"),
        ):
            with (
                self.subTest(location=location, fixed=fixed),
                patch(
                    "ip_geofeed.networking.transport.dial",
                    return_value=_redirect_wire(location, retry_after=("600",)),
                ) as connect,
            ):
                timer = Timer()
                with self.assertRaises(FetchError) as caught:
                    Transport().get(A_FEED, timer.deadline, fixed=fixed)
                self.assertEqual(caught.exception.code, code)
                self.assertFalse(caught.exception.transient)
                self.assertEqual(timer.tick, 0)
                connect.assert_called_once()

    def test_rejected_redirect_records_cooldown_without_waiting_or_contacting_destination(
        self,
    ) -> None:
        for location, code in (
            (B_FEED, "redirect-cycle"),
            ("https://[::1]/", "non-public-address"),
            (MALFORMED_LOCATION, "unsafe-https-url"),
        ):
            with self.subTest(location=location):
                timer = Timer()
                client = Transport()
                with patch(
                    "ip_geofeed.networking.transport.dial",
                    side_effect=[
                        _redirect_wire(B_FEED),
                        _redirect_wire(location, retry_after=("120",)),
                        _feed_wire(),
                        _feed_wire(),
                    ],
                ) as connect:
                    with self.assertRaisesRegex(FetchError, f"^{code}$"):
                        client.get(A_FEED, timer.deadline)
                    self.assertEqual((connect.call_count, timer.tick), (2, 0))
                    timer.sleep(60)
                    for url in (A_FEED, B_FEED):
                        with self.assertRaisesRegex(FetchError, "http-retry-after-budget-exceeded"):
                            client.get(url, Deadline(timer.clock, 120))
                    self.assertEqual((connect.call_count, timer.tick), (2, 60))
                    timer.sleep(60)
                    for url in (A_FEED, B_FEED):
                        self.assertEqual(client.get(url, timer.deadline).body, FEED)
                    self.assertEqual((connect.call_count, timer.tick), (4, 120))

    def test_explicit_redirect_authority_must_not_be_repaired(self) -> None:
        client = Transport()
        for location in (
            "https:/",
            "https:/moved",
            "https://",
            "https:bare",
            EMPTY_AUTHORITY,
            "HTTPS:///moved",
            "///path",
            "//?x",
            "//#fragment",
        ):
            with (
                self.subTest(location=location),
                patch(
                    "ip_geofeed.networking.transport.dial",
                    side_effect=[_redirect_wire(location), _feed_wire()],
                ) as connect,
            ):
                with self.assertRaisesRegex(FetchError, "^unsafe-https-url$"):
                    client.get(A_FEED, Timer().deadline)
                connect.assert_called_once()

    def test_valid_relative_network_path_and_absolute_redirects_are_followed(self) -> None:
        client = Transport()
        for location, host in (
            ("moved", "first.example"),
            ("//second.example/moved", "second.example"),
            ("https://second.example/moved", "second.example"),
        ):
            wire = _feed_wire()
            with (
                self.subTest(location=location),
                patch(
                    "ip_geofeed.networking.transport.dial",
                    side_effect=[_redirect_wire(location), wire],
                ) as connect,
            ):
                result = client.get(A_FEED, Timer().deadline)
            self.assertEqual(result.url, f"https://{host}/moved")
            self.assertEqual(result.body, FEED)
            self.assertEqual(
                [request.args[0] for request in connect.call_args_list], ["first.example", host]
            )
            self.assertTrue(wire.sendall.call_args.args[0].startswith(b"GET /moved HTTP/1.1\r\n"))

    def test_audit_reports_malformed_redirect_and_checks_the_next_url(self) -> None:
        report = report_fixture("audit", REVISION)
        report.reset("authority")
        complete_discovery(report, 2, 2)
        first, redirect, second = (
            _redirect_wire(MALFORMED_LOCATION),
            _redirect_wire("/moved"),
            _feed_wire(),
        )
        client = Transport()
        with patch(
            "ip_geofeed.networking.transport.dial", side_effect=[first, redirect, second]
        ) as connect:
            audit_feeds(_selected_feeds(), client, Timer().deadline, report)

        self.assertEqual(
            [request.args[0] for request in connect.call_args_list],
            ["first.example", "second.example", "second.example"],
        )
        self.assertTrue(second.sendall.call_args.args[0].startswith(b"GET /moved HTTP/1.1\r\n"))
        self.assertEqual(report.execution("feeds").work, Work(2, 2, 1))
        raw = report.serialise()
        self.assertEqual(json.loads(raw)["version"], 3)
        self.assertEqual(validate_report(raw, "audit", REVISION), "incomplete")
        self.assertEqual(REPORT_EXIT[report.outcome], 2)
        self.assertEqual(report.findings[0]["code"], "unsafe-https-url")
        self.assertNotIn("diagnostic-marker", raw)

    def test_publication_preserves_malformed_redirect_as_incomplete_after_rediscovery(self) -> None:
        report = Report("publication", REVISION)
        complete_work(report, "input")
        timer = Timer(120)
        discovery_times: list[float] = []

        def discover(_deadline: Deadline, status: Report) -> Discovery:
            discovery_times.append(timer.tick)
            complete_discovery(status, 2, 2)
            return _selected_feeds()

        client = Transport()
        connections = {
            "first.example": _redirect_wire(MALFORMED_LOCATION),
            "second.example": _feed_wire(),
        }
        with patch(
            "ip_geofeed.networking.transport.dial", side_effect=lambda host, *_: connections[host]
        ) as connect:
            verify_publication(FEED, discover, lambda _: True, client, timer.deadline, report)

        self.assertGreaterEqual(connect.call_count, 4)
        self.assertEqual(discovery_times, [0, 90])
        self.assertEqual(
            [request.args[0] for request in connect.call_args_list[-2:]],
            ["first.example", "second.example"],
        )
        self.assertEqual(report.execution("publication").work, Work(2, 2, 1))
        raw = report.serialise()
        self.assertEqual(json.loads(raw)["version"], 3)
        self.assertEqual(validate_report(raw, "publication", REVISION), "incomplete")
        self.assertEqual(REPORT_EXIT[report.outcome], 2)
        self.assertEqual(
            report.findings,
            ({"stage": "publication", "severity": "incomplete", "code": "unsafe-https-url"},),
        )
        self.assertNotIn("diagnostic-marker", raw)

    def test_empty_redirect_authority_does_not_hide_independent_conclusive_findings(self) -> None:
        cases: tuple[tuple[ReportMode, ReportStage, bytes, str | None], ...] = (
            ("audit", "feeds", b"bad-prefix,,,,\r\n", "fetched-invalid-prefix"),
            ("publication", "publication", b"8.8.8.0/24,US,,,\r\n", "publication-byte-mismatch"),
            ("publication", "publication", FEED, None),
        )
        for mode, stage, body, failure in cases:
            with self.subTest(mode=mode, failure=failure):
                client = Transport()
                timer = Timer(120)
                requested: list[str] = []

                def discover(_deadline: Deadline, status: Report) -> Discovery:
                    complete_discovery(status, 2, 2)
                    return _selected_feeds()

                def connect(
                    host: str,
                    *_args: object,
                    visits: list[str] = requested,
                    second_body: bytes = body,
                ) -> MagicMock:
                    repaired = visits[-1:] == [host]
                    visits.append(host)
                    if host == "first.example":
                        # The old join would make a second request at the original host.
                        return _feed_wire() if repaired else _redirect_wire(EMPTY_AUTHORITY)
                    self.assertEqual(host, "second.example")
                    return _feed_wire(second_body)

                with patch("ip_geofeed.networking.transport.dial", side_effect=connect):
                    if mode == "audit":
                        report = report_fixture("audit", REVISION)
                        report.reset("authority")
                        audit_feeds(
                            discover(timer.deadline, report), client, timer.deadline, report
                        )
                    else:
                        report = Report(mode, REVISION)
                        complete_work(report, "input")
                        verify_publication(
                            FEED, discover, lambda _: True, client, timer.deadline, report
                        )

                self.assertGreaterEqual(len(requested), 2)
                self.assertEqual(
                    requested, ["first.example", "second.example"] * (len(requested) // 2)
                )
                self.assertEqual(report.execution(stage).work, Work(2, 2, 1))
                raw = report.serialise()
                expected = {("unsafe-https-url", "incomplete")}
                if failure is not None:
                    expected.add((failure, "failure"))
                self.assertEqual(
                    {(row["code"], row["severity"]) for row in json.loads(raw)["findings"]},
                    expected,
                )
                self.assertEqual(validate_report(raw, mode, REVISION), "incomplete")
                self.assertEqual(REPORT_EXIT[report.outcome], 2)

    def test_conditional_hit_and_transient_retry_budget(self) -> None:
        client = Transport()
        url = "https://example.org/"
        with (
            patch.object(client, "_exchange", return_value=Response(304, b"", {}, url)) as request,
            self.assertRaisesRegex(FetchError, "^unexpected-not-modified$"),
        ):
            client.get(url, Timer().deadline, fresh=True)
        request.assert_called_once()
        timer = Timer()
        with patch.object(
            client,
            "_exchange",
            side_effect=[
                FetchError("retry", transient=True),
                FetchError("retry", transient=True),
                Response(200, b"\r\n", {}, url),
            ],
        ) as request:
            self.assertEqual(client.get(url, timer.deadline, fresh=True).body, b"\r\n")
            self.assertEqual(request.call_count, 3)
            self.assertEqual(timer.tick, 3)

    def test_five_redirects_allowed_but_no_sixth_hop(self) -> None:
        client = Transport()
        for final_status in (200, 302):
            replies = [
                Response(302, b"", {"location": f"/{i + 1}"}, f"https://example.org/{i}")
                for i in range(5)
            ]
            replies.append(Response(final_status, b"", {"location": "/6"}, "https://example.org/5"))
            with (
                self.subTest(final=final_status),
                patch.object(client, "_exchange", side_effect=replies) as send,
            ):
                if final_status == 200:
                    self.assertEqual(
                        client.get("https://example.org/0", Timer().deadline).status, 200
                    )
                else:
                    with self.assertRaisesRegex(FetchError, "redirect-not-allowed"):
                        client.get("https://example.org/0", Timer().deadline)
                self.assertEqual(send.call_count, 6)

    def test_tls_verification_or_protocol_failure_never_falls_back_to_cleartext(self) -> None:
        for fault, expected in (
            (ssl.SSLCertVerificationError(), "tls-verification-failed"),
            (ssl.SSLError(), "tls-protocol-error"),
        ):
            with (
                self.subTest(expected=expected),
                patch("ip_geofeed.networking.addresses.socket.socket") as sock,
            ):
                context = Mock()
                context.wrap_socket.side_effect = fault
                with self.assertRaisesRegex(FetchError, expected):
                    dial("8.8.8.8", 443, Timer().deadline, context)
                sock.return_value.close.assert_called_once()
                sock.return_value.sendall.assert_not_called()

    def test_whois_uses_only_apnic_and_bounds_query_and_exchange(self) -> None:
        client = Transport()
        timer = Timer()
        with patch("ip_geofeed.networking.whois.dial") as connect:
            with self.assertRaisesRegex(FetchError, "invalid-whois-query"):
                client.whois("example\r\nsecond-query", timer.deadline)
            connect.assert_not_called()
            wire = connect.return_value.__enter__.return_value
            wire.recv.side_effect = [b"% APNIC\n", b"test", b""]
            self.assertEqual(
                client.whois("-L -r -T inetnum 8.8.8.0/24", timer.deadline), "% APNIC\ntest"
            )
            host, port, attempt, context = connect.call_args.args
            self.assertEqual((host, port, attempt.end, context), ("whois.apnic.net", 43, 120, None))
            wire.sendall.assert_called_once_with(b"-L -r -T inetnum 8.8.8.0/24\r\n")

    def test_whois_size_limit_is_permanent(self) -> None:
        client = Transport()
        with patch("ip_geofeed.networking.whois.dial") as connect:
            wire = connect.return_value.__enter__.return_value
            wire.recv.return_value = b"x" * 16384
            with self.assertRaisesRegex(FetchError, "whois-body-limit"):
                client.whois("8.8.8.0/24", Timer().deadline)
            connect.assert_called_once()

    def test_headers_and_body_use_absolute_budget_even_with_progress(self) -> None:
        timer = Timer(5)
        reader = Reader(Wire(b"HTTP/1.1 200 OK\r\n", timer, delay=1, chunk=1), timer.deadline)
        with self.assertRaisesRegex(FetchError, "deadline-exceeded"):
            reader.line(8192)
        self.assertEqual(timer.tick, 5)
        timer = Timer(5)
        reader = Reader(Wire(b"abcdefgh", timer, delay=1, chunk=1), timer.deadline)
        with self.assertRaisesRegex(FetchError, "deadline-exceeded"):
            read_body(reader, {"content-length": "8"}, 8)

    def test_framing_and_compression_bounds(self) -> None:
        encoded = gzip.compress(b"loc\r\n")
        timer = Timer()
        chunks = f"{len(encoded):x}\r\n".encode() + encoded + b"\r\n0\r\n\r\n"
        self.assertEqual(
            read_body(
                Reader(Wire(chunks, timer), timer.deadline),
                {"transfer-encoding": "chunked", "content-encoding": "gzip"},
                100,
            ),
            b"loc\r\n",
        )
        cases = [
            (b"3\r\nab", {"transfer-encoding": "chunked"}, 10, "truncated-response"),
            (b"2\r\nab\r\n0\r\n", {"transfer-encoding": "chunked"}, 10, "truncated-response"),
            (b"1\r\na\r\n" * 14000, {"transfer-encoding": "chunked"}, 20000, "chunk-framing-limit"),
            (b"", {"content-length": "128"}, 100, "transferred-body-limit"),
            (encoded[:-5], {"content-encoding": "gzip"}, 100, "truncated-gzip"),
            (gzip.compress(b"a" * 1000), {"content-encoding": "gzip"}, 100, "decoded-body-limit"),
            (b"abcdef", {"content-length": "3"}, 100, "surplus-http-body"),
        ]
        for data, fields, limit, code in cases:
            with self.subTest(code=code), self.assertRaisesRegex(FetchError, code):
                read_body(Reader(Wire(data, timer), timer.deadline), fields, limit)

    def test_rejects_duplicate_or_oversized_http_headers(self) -> None:
        timer = Timer()
        for raw, code in (
            (b"Content-Length: 10\r\nContent-Length: 9\r\n\r\n", "ambiguous-http-header"),
            (
                b"Transfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\n\r\n",
                "ambiguous-http-header",
            ),
            (b"x: " + b"a" * 9000 + b"\r\n", "invalid-http-line"),
            ((b"x: " + b"a" * 1000 + b"\r\n") * 80, "http-line-limit|invalid-http-line"),
        ):
            with self.subTest(code=code), self.assertRaisesRegex(FetchError, code):
                headers(Reader(Wire(raw, timer), timer.deadline))
        with self.assertRaisesRegex(FetchError, "invalid-http-framing"):
            read_body(
                Reader(Wire(b"", timer), timer.deadline),
                {"transfer-encoding": "chunked", "content-length": "10"},
                100,
            )

    def test_authenticated_origin_and_redirect_boundary(self) -> None:
        client = Transport()
        with patch.object(client, "_exchange") as request:
            with self.assertRaisesRegex(FetchError, "invalid-github-api-path"):
                client.github_exchange("@host.example", Timer().deadline, "token")
            request.assert_not_called()

    def test_long_authorization_serialises_only_to_github_and_does_not_follow_redirects(
        self,
    ) -> None:
        client = Transport()
        token = "synthetic." + "a" * (GITHUB_TOKEN_LIMIT - len("synthetic."))
        wire = MagicMock()
        wire.__enter__.return_value = wire
        wire.recv.return_value = (
            b"HTTP/1.1 302 Found\r\n"
            b"Location: https://example.org/other\r\nContent-Length: 0\r\n\r\n"
        )
        with patch("ip_geofeed.networking.transport.dial", return_value=wire) as connect:
            result = client.github_exchange("/repos/owner/repo/issues", Timer().deadline, token)
        self.assertEqual(result.status, 302)
        connect.assert_called_once()
        self.assertEqual(connect.call_args.args[:2], ("api.github.com", 443))
        self.assertIs(connect.call_args.args[3], client.context)
        sent = wire.sendall.call_args.args[0]
        self.assertIn(("Authorization: Bearer " + token + "\r\n").encode("ascii"), sent)

    def test_ordinary_main_and_discovered_gets_ignore_ambient_credentials(self) -> None:
        client = Transport()
        env = {
            "GITHUB_TOKEN": "synthetic-one",
            "GH_ISSUE_TOKEN": "synthetic-two",
            "GH_REF_TOKEN": "synthetic-three",
            "HTTPS_PROXY": "https://test-proxy.example",
        }
        for url in (
            "https://api.github.com/repos/owner/repo/git/ref/heads/main",
            "https://public.example/geofeed.csv",
        ):
            with (
                self.subTest(url=url),
                patch.dict(os.environ, env),
                patch("ip_geofeed.networking.transport.dial") as connect,
            ):
                wire = connect.return_value.__enter__.return_value
                wire.recv.return_value = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}"
                self.assertEqual(client.get(url, Timer().deadline).body, b"{}")
                sent = wire.sendall.call_args.args[0]
                self.assertNotIn(b"Authorization", sent)
                self.assertNotIn(b"synthetic", sent)
                self.assertEqual(connect.call_args.args[0], url_target(url).host)

    def test_authenticated_ref_response_cap_applies_before_body_read(self) -> None:
        client = Transport()
        with patch("ip_geofeed.networking.transport.dial") as connect:
            wire = connect.return_value.__enter__.return_value
            wire.recv.return_value = b"HTTP/1.1 200 OK\r\nContent-Length: 65537\r\n\r\n"
            with self.assertRaises(GitHubWireError) as caught:
                client.github_exchange(
                    "/repos/owner/repo/git/ref/heads/main",
                    Timer().deadline,
                    "synthetic",
                    limit=65536,
                )
        self.assertEqual(caught.exception.status, 200)
        self.assertEqual(caught.exception.code, "transferred-body-limit")
        wire.recv.assert_called_once()
        request = wire.sendall.call_args.args[0]
        self.assertIn(b"Cache-Control: no-cache\r\n", request)

    def test_authenticated_wire_retains_http_status_and_throttle_headers(self) -> None:
        client = Transport()
        path = "/repos/owner/repo/issues"
        with patch("ip_geofeed.networking.transport.dial") as connect:
            wire = connect.return_value.__enter__.return_value
            wire.recv.return_value = (
                b"HTTP/1.1 503 Busy\r\nRetry-After: 7\r\nContent-Length: 0\r\n\r\n"
            )
            reply = client.github_exchange(path, Timer().deadline, "synthetic")
            self.assertEqual((reply.status, reply.headers["retry-after"]), (503, "7"))
            wire.recv.side_effect = [b"HTTP/1.1 201 Created\r\nContent-Length: 2\r\n\r\n{", b""]
            with self.assertRaises(GitHubWireError) as caught:
                client.github_exchange(
                    path, Timer().deadline, "synthetic", method="POST", payload={}
                )
            self.assertEqual(
                (caught.exception.code, caught.exception.status), ("truncated-response", 201)
            )

    def test_unsafe_authorization_and_oversized_generic_headers_fail_before_dial(self) -> None:
        client = Transport()
        budget = Timer().deadline
        fixture = "synthetic"
        with patch("ip_geofeed.networking.transport.dial") as connect:
            for token, code in (
                ("", "github-token-missing"),
                ("x" * (GITHUB_TOKEN_LIMIT + 1), "github-token-size-limit"),
                ("x\ny", "github-token-unsafe-header"),
                ("x\ty", "github-token-unsafe-header"),
                ("x y", "github-token-unsafe-header"),
                ("x\x7f", "github-token-unsafe-header"),
            ):
                with self.subTest(code=code), self.assertRaisesRegex(FetchError, code):
                    client.github_exchange("/repos/owner/repo/issues", budget, token)
            with self.assertRaisesRegex(FetchError, "invalid-github-api-origin"):
                client._exchange(
                    url_target("https://example.org/"), budget, 100, {}, github_token=fixture
                )
            with self.assertRaisesRegex(FetchError, "invalid-request-header"):
                client._exchange(
                    url_target("https://example.org/"),
                    budget,
                    100,
                    {"aUtHoRiZaTiOn": "Bearer synthetic"},
                )
            with self.assertRaisesRegex(FetchError, "invalid-request-header"):
                client._exchange(
                    url_target("https://example.org/"), budget, 100, {"If-None-Match": "x" * 1025}
                )
            connect.assert_not_called()
