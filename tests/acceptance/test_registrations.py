"""Run the fork workflow offline, replacing only external I/O."""

import io
import os
import unittest
from contextlib import redirect_stderr, redirect_stdout
from unittest.mock import Mock, patch

from ip_geofeed.feed.comparison import validate_candidate
from ip_geofeed.networking.deadlines import FetchError
from ip_geofeed.networking.transport import Response, Transport
from ip_geofeed.registrations import check_registrations, main
from ip_geofeed.registry import Check, Registry
from tests.support.fixtures import Timer, response

FORK = {
    "GITHUB_ACTIONS": "true",
    "GITHUB_SERVER_URL": "https://github.com",
    "GITHUB_REPOSITORY": "operator/example-network",
    "DEFAULT_BRANCH": "release",
    "GITHUB_REF": "refs/heads/release",
    "GITHUB_EVENT_NAME": "workflow_dispatch",
}
RAW = "https://raw.githubusercontent.com/operator/example-network/release/geofeed.csv"
ARIN = "https://rdap.arin.net/registry/"
ROW = b"192.0.2.0/24,GB,,Example,AB1 2CD\r\n"


class RegistrationTests(unittest.TestCase):
    def test_fork_with_only_csv_replaced_uses_real_whois_encoder(self) -> None:
        def get(url: str, *_: object, **_kwargs: object) -> Response:
            if url == "https://data.iana.org/rdap/ipv4.json":
                return response({"services": [[["192.0.0.0/8"], [ARIN]]]}, url=url)
            self.assertEqual(url, ARIN + "ip/192.0.2.0/24")
            return response(
                {
                    "objectClassName": "ip network",
                    "startAddress": "192.0.2.0",
                    "endAddress": "192.0.2.255",
                },
                url=url,
            )

        def whois(host: str, packet: bytes, _deadline: object) -> str:
            self.assertEqual(host, "whois.arin.net")
            self.assertTrue(packet.endswith(b"\r\n"))
            self.assertEqual(packet.count(b"\n"), 1)
            self.assertIn(b"192.0.2.0/24", packet)
            return f"NetRange: 192.0.2.0 - 192.0.2.255\nComment: Geofeed {RAW}\n"

        with (
            patch.dict(os.environ, FORK, clear=True),
            patch("ip_geofeed.registrations.read_bounded", return_value=ROW),
            patch.object(Transport, "get", side_effect=get) as get_calls,
            patch("ip_geofeed.networking.transport.query_registry", side_effect=whois) as queries,
            redirect_stdout(io.StringIO()) as output,
        ):
            self.assertEqual(main([]), 0, output.getvalue())
        self.assertEqual(get_calls.call_count, 2)
        queries.assert_called_once()
        self.assertIn(RAW, output.getvalue())
        self.assertIn("192.0.2.0/24", output.getvalue())
        self.assertIn("1 matched", output.getvalue())

    def test_validation_and_identity_fail_before_network(self) -> None:
        oversized = b"# comment\r\n" * 6 + b"192.0.2.0/24,IN,," + b"x" * 131072 + b",\r\n"
        for raw, env, reason in (
            (ROW[:-2], FORK, "publication-requires-final-crlf"),
            (ROW + b"2001:DB8::1,,,,\r\n", FORK, "line 2: noncanonical-ipv6"),
            (oversized, FORK, "line 7: record-size-limit"),
            (
                ROW,
                FORK | {"GITHUB_EVENT_NAME": "pull_request"},
                "expected-default-branch-on-github",
            ),
        ):
            with (
                self.subTest(reason=reason),
                patch.dict(os.environ, env, clear=True),
                patch("ip_geofeed.registrations.read_bounded", return_value=raw),
                patch("ip_geofeed.registrations.Transport") as transport,
                redirect_stderr(io.StringIO()) as errors,
                redirect_stdout(io.StringIO()),
            ):
                self.assertEqual(main([]), 2)
                self.assertEqual(errors.getvalue(), f"Cannot check registrations: {reason}.\n")
                transport.assert_not_called()

    def test_interruption_does_not_hide_a_failure_or_skip_the_next_prefix(self) -> None:
        feed = validate_candidate(ROW + b"2001:db8::/32,,,,\r\n198.51.100.0/24,,,,\r\n")
        source = Mock(spec=Registry)
        source.check.side_effect = [
            Check("ARIN", "WHOIS", None, "mismatch", "registry-url-mismatch"),
            OSError("https://private.example/token"),
            Check("RIPE", "RDAP", None, "match", "registry-url-match"),
        ]
        with redirect_stdout(io.StringIO()) as output:
            self.assertEqual(check_registrations(feed, RAW, source, Timer().deadline), 2)
        summary = output.getvalue()
        self.assertNotIn("private", summary)
        self.assertIn("1 matched, 1 failed, 1 incomplete", summary)
        for prefix in feed.rows:
            self.assertEqual(summary.count(str(prefix)), 1)

    def test_failure_and_exhausted_budget_are_not_success(self) -> None:
        source = Mock(spec=Registry)
        source.check.return_value = Check("ARIN", "WHOIS", None, "missing", "registry-url-missing")
        feed = validate_candidate(ROW)
        with redirect_stdout(io.StringIO()) as output:
            self.assertEqual(check_registrations(feed, RAW, source, Timer().deadline), 1)
            self.assertEqual(check_registrations(feed, RAW, source, Timer(0).deadline), 2)
            source.check.side_effect = FetchError("deadline-exceeded")
            self.assertEqual(check_registrations(feed, RAW, source, Timer().deadline), 2)
        self.assertEqual(source.check.call_count, 2)
        self.assertIn("deadline-exceeded", output.getvalue())
