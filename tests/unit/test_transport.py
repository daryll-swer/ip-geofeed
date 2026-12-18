import errno
import gzip
import os
import socket
import ssl
import threading
import unittest
from collections.abc import Callable
from unittest.mock import MagicMock, Mock, call, patch

from ip_geofeed.networking.addresses import dial, resolve, url_target
from ip_geofeed.networking.deadlines import Clock, Deadline, FetchError
from ip_geofeed.networking.http import Reader, headers, read_body
from ip_geofeed.networking.transport import Response, Transport
from tests.support.fixtures import Timer
from tests.support.http import A_FEED, B_FEED, FEED, Wire, feed_wire, http_wire, redirect_wire

MALFORMED_LOCATION = "https://[bad-ipv6/diagnostic-marker"
EMPTY_AUTHORITY = "https:///moved"
_DIAL = "ip_geofeed.networking.transport.dial"
_WHOIS_DIAL = "ip_geofeed.networking.whois.dial"
_A_RDAP = "https://first.example/rdap/ip/192.0.2.0/24"
_B_RDAP = "https://second.example/rdap/ip/192.0.2.0/24"


class DialFallbackTests(unittest.TestCase):
    def setUp(self) -> None:
        self.resolver = self.enterContext(
            patch.object(
                socket,
                "getaddrinfo",
                return_value=[
                    (socket.AF_INET6, 1, 6, "", ("2606:4700::1111", 443, 0, 0)),
                    (socket.AF_INET, 1, 6, "", ("8.8.8.8", 443)),
                ],
            )
        )
        self.constructor = self.enterContext(patch.object(socket, "socket"))

    def test_whois_uses_the_pinned_ipv4_address_when_ipv6_socket_is_unsupported(self) -> None:
        wire = http_wire(b"")
        wire.recv.side_effect = [b"% APNIC\n", b""]
        self.constructor.side_effect = [OSError(errno.EAFNOSUPPORT, "unsupported family"), wire]

        self.assertEqual(
            Transport().whois("whois.apnic.net", "8.8.8.0/24", Timer().deadline), "% APNIC\n"
        )

        self.resolver.assert_called_once_with(
            "whois.apnic.net.", 43, socket.AF_UNSPEC, socket.SOCK_STREAM, socket.IPPROTO_TCP
        )
        self.assertEqual(
            self.constructor.call_args_list,
            [
                call(socket.AF_INET6, socket.SOCK_STREAM, socket.IPPROTO_TCP),
                call(socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP),
            ],
        )
        wire.connect.assert_called_once_with(("8.8.8.8", 43))
        wire.sendall.assert_called_once_with(b"8.8.8.0/24\r\n")

    def test_https_fallback_keeps_the_original_deadline_and_tls_hostname(self) -> None:
        timer = Timer(5)
        client = Transport()
        raw, tls = Mock(), feed_wire()

        def create(family: int, *_: object) -> Mock:
            if family == socket.AF_INET6:
                timer.sleep(2)
                raise OSError(errno.EAFNOSUPPORT, "unsupported family")
            return raw

        self.constructor.side_effect = create
        with patch.object(client, "context") as context:
            context.wrap_socket.return_value = tls
            self.assertEqual(client.get(A_FEED, timer.deadline).body, FEED)

        self.resolver.assert_called_once()
        raw.connect.assert_called_once_with(("8.8.8.8", 443))
        self.assertEqual(raw.settimeout.call_args_list, [call(3), call(3)])
        context.wrap_socket.assert_called_once_with(
            raw, server_hostname="first.example", suppress_ragged_eofs=False
        )
        raw.sendall.assert_not_called()
        tls.sendall.assert_called_once()

    def test_other_constructor_errors_propagate_without_fallback(self) -> None:
        for number in (errno.EMFILE, errno.EPROTONOSUPPORT):
            with self.subTest(number=number):
                self.constructor.reset_mock()
                fault = OSError(number, "socket creation failed")
                self.constructor.side_effect = fault
                with self.assertRaises(OSError) as caught:
                    dial("example.org", 443, Timer().deadline, None)
                self.assertIs(caught.exception, fault)
                self.constructor.assert_called_once_with(
                    socket.AF_INET6, socket.SOCK_STREAM, socket.IPPROTO_TCP
                )

    def test_unsupported_socket_exhaustion_is_transient_connect_unavailable(self) -> None:
        self.constructor.side_effect = OSError(errno.EAFNOSUPPORT, "unsupported family")

        with self.assertRaises(FetchError) as caught:
            dial("example.org", 443, Timer().deadline, None)

        self.assertEqual(caught.exception.code, "connect-unavailable")
        self.assertTrue(caught.exception.transient)
        self.assertEqual(self.constructor.call_count, 2)
        self.resolver.assert_called_once()

    def test_expiry_after_unsupported_socket_prevents_the_next_socket_creation(self) -> None:
        timer = Timer(5)

        def create(*_: object) -> Mock:
            timer.sleep(5)
            raise OSError(errno.EAFNOSUPPORT, "unsupported family")

        self.constructor.side_effect = create
        with self.assertRaises(FetchError) as caught:
            dial("example.org", 443, timer.deadline, None)

        self.assertEqual(caught.exception.code, "deadline-exceeded")
        self.assertTrue(caught.exception.transient)
        self.constructor.assert_called_once()


class TransportTests(unittest.TestCase):
    def test_informational_responses_are_not_the_final_response(self) -> None:
        early = b"HTTP/1.1 103 Early Hints\r\nLink: </preview>\r\nRetry-After: 999\r\n\r\n"
        control = b"HTTP/1.1 100 Continue\r\n\r\n"
        final = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"
        for interim in (b"", early, early + control):
            with self.subTest(interim=interim):
                wire = http_wire(b"")
                # Separate receives and buffered heads both exercise the same reader.
                wire.recv.side_effect = [interim + final[:5], final[5:]]
                client = Transport()
                with patch("ip_geofeed.networking.transport.dial", return_value=wire):
                    response = client.get(A_FEED, Timer().deadline)
                    self.assertEqual(
                        (response.status, response.headers, response.body),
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

    def test_url_target_rejects_insecure_urls_credentials_and_special_ranges(self) -> None:
        for url in (
            "http://example.org/feed",
            "https://user:secret@example.org/feed",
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

    def test_direct_https_rejects_non_default_ports_before_dial(self) -> None:
        client = Transport()
        with patch("ip_geofeed.networking.transport.dial") as connect:
            for port in (0, 80, 8443, 65535):
                with self.subTest(port=port):
                    with self.assertRaises(FetchError) as caught:
                        client.get(f"https://first.example:{port}/feed", Timer().deadline)
                    self.assertEqual(caught.exception.code, "unapproved-https-port")
                    self.assertFalse(caught.exception.transient)
            connect.assert_not_called()

    def test_explicit_https_443_is_canonical_on_direct_requests_and_redirects(self) -> None:
        direct = "https://first.example:443/feed"
        redirect = "https://second.example:443/feed"
        first, second = redirect_wire(redirect), feed_wire()
        client = Transport()

        self.assertEqual(url_target(direct), url_target(A_FEED))
        with patch("ip_geofeed.networking.transport.dial", side_effect=[first, second]) as connect:
            result = client.get(direct, Timer().deadline)

        self.assertEqual((result.url, result.body), (B_FEED, FEED))
        self.assertEqual(
            [entry.args[:2] for entry in connect.call_args_list],
            [("first.example", 443), ("second.example", 443)],
        )
        self.assertIn(b"\r\nHost: first.example\r\n", first.sendall.call_args.args[0])
        self.assertIn(b"\r\nHost: second.example\r\n", second.sendall.call_args.args[0])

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
                    return_value=redirect_wire(location, retry_after=("600",)),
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
            ("/other", "unapproved-https-url"),
            ("https://[::1]/", "non-public-address"),
            (MALFORMED_LOCATION, "unsafe-https-url"),
        ):
            with self.subTest(location=location):
                timer = Timer()
                client = Transport()
                with patch(
                    "ip_geofeed.networking.transport.dial",
                    side_effect=[
                        redirect_wire(B_FEED),
                        redirect_wire(location, retry_after=("120",)),
                        feed_wire(),
                        feed_wire(),
                    ],
                ) as connect:
                    with self.assertRaisesRegex(FetchError, f"^{code}$"):
                        client.get(A_FEED, timer.deadline, allowed_urls=frozenset({A_FEED, B_FEED}))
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
                    side_effect=[redirect_wire(location), feed_wire()],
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
            wire = feed_wire()
            with (
                self.subTest(location=location),
                patch(
                    "ip_geofeed.networking.transport.dial",
                    side_effect=[redirect_wire(location), wire],
                ) as connect,
            ):
                result = client.get(A_FEED, Timer().deadline)
            self.assertEqual(result.url, f"https://{host}/moved")
            self.assertEqual(result.body, FEED)
            self.assertEqual(
                [request.args[0] for request in connect.call_args_list], ["first.example", host]
            )
            self.assertTrue(wire.sendall.call_args.args[0].startswith(b"GET /moved HTTP/1.1\r\n"))

    def test_allowlist_rejects_unapproved_initial_urls_before_waiting_or_dial(self) -> None:
        allowed = frozenset({_A_RDAP})
        for url, allowed_urls in (
            (_A_RDAP, frozenset()),
            (_B_RDAP, allowed),
            ("https://first.example.other.example/rdap/ip/192.0.2.0/24", allowed),
            ("https://first.example/synthetic-feed.csv", allowed),
            (_A_RDAP + "?extra=1", allowed),
        ):
            with self.subTest(url=url, allowed_urls=allowed_urls), patch(_DIAL) as connect:
                timer = Timer()
                with self.assertRaisesRegex(FetchError, "^unapproved-https-url$") as caught:
                    Transport().get(url, timer.deadline, allowed_urls=allowed_urls)
                self.assertFalse(caught.exception.transient)
                self.assertEqual(timer.tick, 0)
                connect.assert_not_called()

    def test_allowlist_rejects_same_host_path_and_query_redirects_without_waiting(self) -> None:
        for location in ("/synthetic-feed.csv", "?extra=1"):
            with (
                self.subTest(location=location),
                patch(_DIAL, side_effect=[redirect_wire(location, retry_after=("10",))]) as connect,
            ):
                timer = Timer()
                with self.assertRaisesRegex(FetchError, "^unapproved-https-url$") as caught:
                    Transport().get(_A_RDAP, timer.deadline, allowed_urls=frozenset({_A_RDAP}))
                self.assertFalse(caught.exception.transient)
                self.assertEqual(timer.tick, 0)
                connect.assert_called_once()

    def test_allowlist_checks_each_rdap_redirect_and_respects_fixed_mode(self) -> None:
        approved = "https://SECOND.example:443/rdap/ip/192.0.2.0/24"
        allowed = frozenset({_A_RDAP, _B_RDAP})
        client = Transport()
        with patch(_DIAL, return_value=redirect_wire(approved)) as connect:
            with self.assertRaisesRegex(FetchError, "^redirect-not-allowed$"):
                client.get(_A_RDAP, Timer().deadline, fixed=True, allowed_urls=allowed)
            connect.assert_called_once()

        body = (
            b'{"rdapConformance":["rdap_level_0"],"objectClassName":"ip network",'
            b'"startAddress":"192.0.2.0","endAddress":"192.0.2.255","ipVersion":"v4"}'
        )
        with patch(_DIAL, side_effect=[redirect_wire(approved), feed_wire(body)]) as connect:
            result = client.get(_A_RDAP, Timer().deadline, allowed_urls=allowed)
            self.assertEqual((result.url, result.body), (_B_RDAP, body))
            self.assertEqual(
                [attempt.args[:2] for attempt in connect.call_args_list],
                [("first.example", 443), ("second.example", 443)],
            )

        for location, code in (
            ("/rdap/ip/192.0.2.0/25", "unapproved-https-url"),
            ("//second.example.other.example/rdap/ip/192.0.2.0/24", "unapproved-https-url"),
            ("https://second.example:8443/rdap/ip/192.0.2.0/24", "unapproved-https-port"),
            ("http://second.example/rdap/ip/192.0.2.0/24", "unsafe-https-url"),
        ):
            pending = [redirect_wire(approved), redirect_wire(location)]
            with self.subTest(location=location), patch(_DIAL, side_effect=pending) as connect:
                with self.assertRaisesRegex(FetchError, f"^{code}$"):
                    client.get(_A_RDAP, Timer().deadline, allowed_urls=allowed)
                self.assertEqual(
                    [attempt.args[0] for attempt in connect.call_args_list],
                    ["first.example", "second.example"],
                )

    def test_unsolicited_not_modified_and_transient_retry_budget(self) -> None:
        client = Transport()
        url = "https://example.org/"
        with (
            patch.object(client, "_exchange", return_value=Response(304, b"", {}, url)) as request,
            self.assertRaisesRegex(FetchError, "^unexpected-not-modified$"),
        ):
            client.get(url, Timer().deadline)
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
            self.assertEqual(client.get(url, timer.deadline).body, b"\r\n")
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

    def test_whois_uses_the_five_fixed_rirs_without_following_referrals(self) -> None:
        referral = b"ReferralServer: whois://referral.example:43\r\n"
        client = Transport()
        for host in (
            "whois.apnic.net",
            "whois.arin.net",
            "whois.ripe.net",
            "whois.afrinic.net",
            "whois.lacnic.net",
        ):
            with self.subTest(host=host), patch(_WHOIS_DIAL) as connect:
                wire = connect.return_value.__enter__.return_value
                wire.recv.side_effect = [b"% registry\n", referral, b""]
                self.assertEqual(
                    client.whois(host, "8.8.8.0/24", Timer().deadline),
                    (b"% registry\n" + referral).decode("ascii"),
                )
                connect.assert_called_once()
                selected, port, attempt, context = connect.call_args.args
                self.assertEqual((selected, port, attempt.end, context), (host, 43, 120, None))
                wire.sendall.assert_called_once_with(b"8.8.8.0/24\r\n")

    def test_whois_rejects_unapproved_hosts_and_query_injection_before_dial(self) -> None:
        client = Transport()
        with patch(_WHOIS_DIAL) as connect:
            for host in ("referral.example", "whois.apnic.net:43", "whois.arin.net.other.example"):
                with (
                    self.subTest(host=host),
                    self.assertRaisesRegex(FetchError, "^unapproved-whois-host$"),
                ):
                    client.whois(host, "8.8.8.0/24", Timer().deadline)
            with self.assertRaisesRegex(FetchError, "^invalid-whois-query$"):
                client.whois("whois.apnic.net", "example\r\nsecond-query", Timer().deadline)
            connect.assert_not_called()

    def test_whois_retries_only_the_selected_rir_within_the_original_budget(self) -> None:
        host = "whois.lacnic.net"
        timer = Timer(5)
        with patch(_WHOIS_DIAL) as connect:
            connect.return_value.__enter__.return_value.recv.side_effect = [b"% registry\n", b""]
            connect.side_effect = [TimeoutError, connect.return_value]
            self.assertEqual(Transport().whois(host, "8.8.8.0/24", timer.deadline), "% registry\n")
        self.assertEqual(connect.call_count, 2)
        for request in connect.call_args_list:
            selected, port, attempt, tls = request.args
            self.assertEqual((selected, port, attempt.end, tls), (host, 43, 5, None))
        self.assertEqual(timer.tick, 1)

    def test_whois_size_limit_is_permanent(self) -> None:
        client = Transport()
        with patch(_WHOIS_DIAL) as connect:
            wire = connect.return_value.__enter__.return_value
            wire.recv.return_value = b"x" * 16384
            with self.assertRaisesRegex(FetchError, "whois-body-limit"):
                client.whois("whois.arin.net", "8.8.8.0/24", Timer().deadline)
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

    def test_gets_ignore_ambient_credentials_and_proxies(self) -> None:
        client = Transport()
        env = {
            "HTTPS_PROXY": "https://operator:synthetic@test-proxy.example",
            "NETRC": "/not-used",
        }
        first, second = redirect_wire(B_FEED), feed_wire(b"{}")
        with patch.dict(os.environ, env), patch(_DIAL, side_effect=[first, second]) as connect:
            self.assertEqual(client.get(A_FEED, Timer().deadline).body, b"{}")
            self.assertEqual(
                [attempt.args[0] for attempt in connect.call_args_list],
                ["first.example", "second.example"],
            )
        for host, wire in (("first.example", first), ("second.example", second)):
            self.assertEqual(
                wire.sendall.call_args.args[0],
                (
                    f"GET /feed HTTP/1.1\r\nHost: {host}\r\n"
                    "User-Agent: geofeed-check/1.0\r\nConnection: close\r\n"
                    "Accept-Encoding: gzip\r\n\r\n"
                ).encode("ascii"),
            )
