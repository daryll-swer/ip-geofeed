"""Operator scenarios shared across the two implementations, without live I/O."""

import unittest
from datetime import UTC, datetime
from pathlib import Path
from unittest.mock import Mock

from ip_geofeed.authority.registration import Registration
from ip_geofeed.authority.routing import Observation
from ip_geofeed.domain.common import InputError
from ip_geofeed.domain.execution import Disposition
from ip_geofeed.domain.networks import Network, Span, network
from ip_geofeed.domain.observations import ObservationEvidence
from ip_geofeed.domain.policy import Policy
from ip_geofeed.domain.reports import Report
from ip_geofeed.evidence.encoding import finalise_report
from ip_geofeed.geofeed.parser import Feed, parse_feed
from ip_geofeed.networking.deadlines import Clock, Deadline, FetchError
from ip_geofeed.networking.transport import Response
from ip_geofeed.operations.audit import audit

MANAGED = "https://example.org/feed"
CANDIDATE = b"8.8.8.0/24,,,,\r\n2001:4860::/32,,,,\r\n"


def run_audit(feed: Feed, source: Mock, budget: Deadline) -> int:
    report = Report("audit")
    report.start("input", ("candidate",))
    report.attempt("input", "candidate")

    report.evaluate("input", "candidate", Disposition.COMPLETE)
    report.finish("input")
    audit(feed, Policy((), frozenset()), source, budget, report)
    return finalise_report(report.snapshot()).exit_status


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
        now = datetime.now(UTC)
        observed = Observation((route, route), ObservationEvidence(now, now, 2, 2, 2, 1))

        def ranges(prefix: Network, _: Deadline) -> tuple[list[Registration], Registration]:
            row = Registration(Span.of(prefix), "ORG-OWNER", (MANAGED,), None)
            return [row], row

        for status, expected in (("valid", 0), ("invalid-asn", 1), ("unavailable", 2)):
            with self.subTest(status=status):
                source = Mock(asn=149794)
                source.as_registrant.return_value = "ORG-OWNER"
                source.ranges.side_effect = ranges
                source.observations.return_value = observed
                if status == "unavailable":
                    source.rpki.side_effect = FetchError("network-io-unavailable")
                else:
                    source.rpki.return_value = status
                source.transport.ports = frozenset()
                source.transport.get.return_value = Response(200, CANDIDATE, {}, MANAGED)
                clock = Clock()
                self.assertEqual(
                    run_audit(feed, source, Deadline(clock, clock.now() + 60)), expected
                )
                self.assertEqual(
                    {call.args[0] for call in source.ranges.call_args_list}, set(feed.rows)
                )
                self.assertEqual([call.args[0] for call in source.rpki.call_args_list], [route])
                source.transport.get.assert_called_once()
