"""Operator scenarios shared across the two implementations, without live I/O."""

import unittest
from pathlib import Path
from unittest.mock import Mock

from ip_geofeed.audit import audit
from ip_geofeed.authority.evidence import Evidence
from ip_geofeed.authority.registration import Registration
from ip_geofeed.domain.common import InputError
from ip_geofeed.domain.networks import Network, Span, network
from ip_geofeed.feed.parser import Feed, parse_feed
from ip_geofeed.networking.deadlines import Deadline, FetchError
from ip_geofeed.networking.transport import Response
from tests.support.fixtures import OBSERVATION_TIME, Timer, response

MANAGED = "https://example.org/feed"
CANDIDATE = b"8.8.8.0/24,,,,\r\n2001:4860::/32,,,,\r\n"


def run_audit(feed: Feed, source: Mock, budget: Deadline) -> int:
    return audit(feed, source, budget).exit_status


class OperatorTests(unittest.TestCase):
    def test_publication_profile(self) -> None:
        raw = (Path(__file__).resolve().parents[2] / "geofeed.csv").read_bytes()
        feed = parse_feed(raw, own=True)
        self.assertFalse(feed.warnings)
        self.assertNotIn(b"\n", raw.replace(b"\r\n", b""))
        for prefix in ("122.99.126.0/23", "2400:7060::/44"):
            self.assertEqual(feed.rows[network(prefix)], ("", "", "", ""))
        for prefix in ("122.99.127.0/24", "2400:7060:1::/48"):
            self.assertEqual(feed.rows[network(prefix)], ("SG", "SG-05", "Singapore", "627753"))

    def test_own_crlf_external_lf_and_duplicate_alias(self) -> None:
        lf = CANDIDATE.replace(b"\r", b"")
        self.assertTrue(parse_feed(lf, own=False).warnings)
        with self.assertRaises(InputError):
            parse_feed(lf, own=True)
        with self.assertRaisesRegex(InputError, "duplicate-prefix"):
            parse_feed(CANDIDATE + b"2001:4860:0::/32,,,,\r\n", own=True)

    def test_independent_route_and_registry_scope(self) -> None:
        feed = parse_feed(CANDIDATE, own=True)
        route = network("9.9.9.0/24")
        timer = Timer()
        snapshot = response(
            {
                "status": "ok",
                "status_code": 200,
                "data_call_name": "bgp-state",
                "data": {
                    "resource": "AS149794",
                    "timestamp": OBSERVATION_TIME.isoformat(),
                    "nr_routes": 2,
                    "bgp_state": [
                        {"target_prefix": str(route), "source_id": source, "path": [149794]}
                        for source in ("01-8.8.4.4", "02-8.8.8.8")
                    ],
                },
            }
        )

        def ranges(prefix: Network, _: Deadline) -> tuple[list[Registration], Registration]:
            row = Registration(Span.of(prefix), "ORG-OWNER", (MANAGED,), None)
            return [row], row

        for status, origin, expected in (
            ("valid", 149794, 0),
            ("invalid_asn", 210, 1),
            ("unavailable", 0, 2),
        ):
            with self.subTest(status=status):
                rpki = (
                    FetchError("network-io-unavailable")
                    if status == "unavailable"
                    else response(
                        {
                            "status": "ok",
                            "status_code": 200,
                            "data_call_name": "rpki-validation",
                            "data": {
                                "resource": "AS149794",
                                "status": status,
                                "prefix": str(route),
                                "validating_roas": [
                                    {"prefix": str(route), "origin": origin, "max_length": 24}
                                ],
                            },
                        }
                    )
                )
                transport = Mock()
                transport.get.side_effect = [snapshot, rpki, Response(200, CANDIDATE, {}, MANAGED)]
                source = Mock(wraps=Evidence(transport, 149794), asn=149794)
                source.transport = transport
                source.as_registrant.return_value = "ORG-OWNER"
                source.ranges.side_effect = ranges
                self.assertEqual(run_audit(feed, source, timer.deadline), expected)
                self.assertEqual(
                    {call.args[0] for call in source.ranges.call_args_list}, set(feed.rows)
                )
                self.assertEqual([call.args[0] for call in source.rpki.call_args_list], [route])
                self.assertEqual(transport.get.call_count, 3)
                self.assertIn("/rpki-validation/", transport.get.call_args_list[1].args[0])
