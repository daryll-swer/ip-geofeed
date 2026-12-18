import unittest
from collections.abc import Iterator
from datetime import UTC, datetime
from email.utils import formatdate
from itertools import chain, repeat
from unittest.mock import MagicMock, Mock, patch

from ip_geofeed.networking.deadlines import Clock, Deadline, FetchError
from ip_geofeed.networking.protocol import parse_retry_after
from ip_geofeed.networking.transport import Transport, UnconfirmedTarget
from tests.support.fixtures import Timer
from tests.support.http import A_FEED, B_FEED, FEED, Wire, feed_wire, http_wire, redirect_wire


class TransportTests(unittest.TestCase):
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
                    source = redirect_wire(B_FEED, status, values[kind])

                    def connect(
                        host: str,
                        *_args: object,
                        clock: Timer = timer,
                        seen: list[tuple[str, float]] = visits,
                        redirect: MagicMock = source,
                    ) -> MagicMock:
                        seen.append((host, clock.tick))
                        return redirect if host == "first.example" else feed_wire()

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
                        return http_wire(
                            f"HTTP/1.1 {status_code} Busy\r\nRetry-After: 120\r\n\r\n".encode(
                                "ascii"
                            )
                        )
                    return feed_wire()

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
            sock = http_wire(b"")

            def send(request: bytes) -> None:
                path = request.split(b" ", 2)[1].decode("ascii")
                visits.append((host, path, timer.tick))
                if not rotated and host == "first.example":
                    reply = redirect_wire(B_FEED)
                elif not rotated and host == "second.example":
                    reply = redirect_wire(destination, retry_after=(date,))
                elif host == "first.example":
                    reply = redirect_wire("https://signed.example/new")
                elif host == "alias.example":
                    reply = redirect_wire(destination)
                else:
                    reply = feed_wire()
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
                http_wire(b"HTTP/1.1 503 Busy\r\nRetry-After: 300\r\n\r\n"),
                redirect_wire(B_FEED, retry_after=("10",)),
                redirect_wire("https://signed.example/new"),
                feed_wire(),
                feed_wire(),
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
            (12, 2, ("11",), False),
            (900, 110, ("9",), True),
            (900, 110, ("10",), False),
            (600, 1, ("120",), False),
            (7200, 0, ("7000",), False),
            (7200, 0, ("9" * 5000,), False),
        ):
            with self.subTest(outer=outer, latency=latency, delay=values[0][:16]):
                timer = Timer(outer)
                source = redirect_wire(B_FEED, retry_after=values)
                raw: bytes = source.recv.return_value
                source.recv.side_effect = Wire(raw, timer, delay=latency).recv
                with patch(
                    "ip_geofeed.networking.transport.dial", side_effect=[source, feed_wire()]
                ) as connect:
                    client = Transport()
                    if succeeds:
                        self.assertEqual(client.get(A_FEED, timer.deadline).body, FEED)
                        self.assertEqual(
                            (connect.call_count, timer.tick), (2, latency + int(values[0]))
                        )
                    else:
                        reason = "http-retry-after-budget-exceeded"
                        with self.assertRaisesRegex(UnconfirmedTarget, reason):
                            client.get(A_FEED, timer.deadline)
                        # Refusal must preserve the cooldown for a subsequent short lookup.
                        with self.assertRaisesRegex(FetchError, reason):
                            client.get(A_FEED, Deadline(timer.clock, latency + 1))
                        self.assertEqual((connect.call_count, timer.tick), (1, latency))

    def test_redirect_chain_checks_cycles_before_waiting_within_one_budget(self) -> None:
        for final, expected in (
            ("/four", "http-retry-after-budget-exceeded"),
            (A_FEED, "redirect-cycle"),
        ):
            with self.subTest(final=final):
                timer = Timer(12)
                replies = [
                    redirect_wire(location, retry_after=("4",))
                    for location in ("/two", "/three", final)
                ]
                with (
                    patch("ip_geofeed.networking.transport.dial", side_effect=replies) as connect,
                    self.assertRaisesRegex(UnconfirmedTarget, expected),
                ):
                    Transport().get(A_FEED, timer.deadline)
                self.assertEqual((connect.call_count, timer.tick), (3, 8))

    def test_expired_deadline_prevents_first_attempt(self) -> None:
        with (
            patch("ip_geofeed.networking.transport.dial") as connect,
            self.assertRaisesRegex(FetchError, "deadline-exceeded"),
        ):
            Transport().get(A_FEED, Timer(0).deadline)
        connect.assert_not_called()

    def test_redirect_cannot_proceed_on_early_wake_or_expired_attempt(self) -> None:
        def check(reason: str, *ticks: int) -> None:
            now = Mock(return_value=0)

            def sleep(delay: float) -> None:
                self.assertEqual(delay, 4)
                # Resume during the wait check or at the start of the next hop.
                now.side_effect = chain(ticks, repeat(ticks[-1]))

            with (
                patch(
                    "ip_geofeed.networking.transport.dial",
                    return_value=redirect_wire(B_FEED, retry_after=("4",)),
                ) as connect,
                self.assertRaisesRegex(UnconfirmedTarget, reason),
            ):
                Transport().get(A_FEED, Deadline(Clock(now, sleep), 600))
            connect.assert_called_once()

        check("http-retry-after-budget-exceeded", 2)
        check("deadline-exceeded", 120)
        check("deadline-exceeded", 119, 120)
        check("deadline-exceeded", 119, 119, 120)

    def test_timely_destination_start_preserves_transient_retries(self) -> None:
        def check(timeout: int, code: str) -> None:
            timer = Timer(600)
            visits: list[tuple[str, float]] = []

            def dial(host: str, *_args: object) -> MagicMock:
                visits.append((host, timer.tick))
                if host == "first.example":
                    return redirect_wire(B_FEED, retry_after=("1",))
                if len(visits) == 2:
                    timer.sleep(timeout)
                    raise FetchError(code, transient=True)
                return feed_wire()

            with patch("ip_geofeed.networking.transport.dial", side_effect=dial):
                self.assertEqual(Transport().get(A_FEED, timer.deadline).body, FEED)
            self.assertEqual(
                visits,
                [
                    ("first.example", 0),
                    ("second.example", 1),
                    ("first.example", timeout + 2),
                    ("second.example", timeout + 3),
                ],
            )

        for code in ("deadline-exceeded", "dns-timeout"):
            check(5, code)
            check(119, code)

    def test_time_lost_before_sleep_cannot_extend_a_wait_or_replay_a_redirect(self) -> None:
        def check(reply: MagicMock, *, budget: int, start: int, resume: int, stop: int) -> None:
            timer = Timer()
            ticks: Iterator[float] = iter(())

            def wall() -> float:
                nonlocal ticks
                # Deschedule after checking a transient delay, or just before
                # checking a redirect delay (which also records a cooldown).
                ticks = iter((start, start, start, resume))
                return timer.clock.wall()

            def now() -> float:
                timer.tick = next(ticks, timer.tick)
                return timer.tick

            with (
                patch(
                    "ip_geofeed.networking.transport.dial", side_effect=[reply, feed_wire()]
                ) as dial,
                self.assertRaisesRegex(FetchError, "deadline-exceeded"),
            ):
                Transport().get(A_FEED, Deadline(Clock(now, timer.sleep, wall), budget))
            self.assertEqual((dial.call_count, timer.tick), (1, stop))

        busy = http_wire(b"HTTP/1.1 503 Busy\r\nRetry-After: 59\r\n\r\n")
        check(busy, budget=60, start=0, resume=59, stop=60)
        redirect = redirect_wire(B_FEED, retry_after=("2",))
        check(redirect, budget=600, start=119, resume=120, stop=120)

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
                redirect_wire(B_FEED, retry_after=("Sat, 21 Nov 2026 16:00:01 GMT",)),
                feed_wire(),
            ],
        ) as connect:
            self.assertEqual(Transport().get(A_FEED, Deadline(clock, 30)).body, FEED)
        self.assertEqual((connect.call_count, timer.tick), (2, 0.002))
        sleep.assert_not_called()

    def test_wire_retry_after_uses_local_backoff_for_missing_or_malformed_values(self) -> None:
        for fields, expected in (
            (b"Retry-After: 7\r\n", 7),
            (b"Retry-After: Sat, 21 Nov 2026 16:00:07 GMT\r\n", 7),
            (b"Retry-After: Saturday, 21-Nov-26 16:00:07 GMT\r\n", 7),
            (b"Retry-After: Sat Nov 21 16:00:07 2026\r\n", 7),
            (b"Retry-After: 2\r\nRetry-After: 3\r\n", 1),
            (b"Retry-After: \r\n", 1),
            (b"", 1),
        ):
            with self.subTest(fields=fields):
                raw = b"HTTP/1.1 429 Busy\r\n" + fields + b"\r\n"
                timer = Timer(120)
                public = http_wire(raw)
                feed = feed_wire()
                with patch("ip_geofeed.networking.transport.dial", side_effect=[public, feed]):
                    self.assertEqual(Transport().get(A_FEED, timer.deadline).body, FEED)
                self.assertEqual(timer.tick, expected)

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
                return redirect_wire(B_FEED if len(visits) == 1 else "https://signed.example/new")
            if len(visits) == 2:
                return http_wire(
                    f"HTTP/1.1 429 Busy\r\nRetry-After: {date}\r\n\r\n".encode("ascii")
                )
            return feed_wire()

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
