"""A fork can supply its own data; test these locations as examples only."""

import unittest
from pathlib import Path

from ip_geofeed.domain.common import InputError
from ip_geofeed.domain.networks import network
from ip_geofeed.feed.comparison import validate_candidate
from ip_geofeed.feed.parser import parse_feed

CANDIDATE = b"192.0.2.0/24,,,,\r\n2001:db8::/32,,,,\r\n"


class OperatorTests(unittest.TestCase):
    def test_publication_profile(self) -> None:
        raw = (Path(__file__).resolve().parents[2] / "geofeed.csv").read_bytes()
        feed = validate_candidate(raw)
        self.assertTrue(feed.rows)
        self.assertFalse(feed.warnings)
        self.assertNotIn(b"\n", raw.replace(b"\r\n", b""))

    def test_empty_aggregates_and_specific_exceptions_are_distinct(self) -> None:
        feed = validate_candidate(
            b"122.99.126.0/23,,,,\r\n"
            b"122.99.127.0/24,SG,SG-05,Singapore,627753\r\n"
            b"2400:7060::/44,,,,\r\n"
            b"2400:7060:1::/48,SG,SG-05,Singapore,627753\r\n"
        )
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
            parse_feed(CANDIDATE + b"2001:db8:0::/32,,,,\r\n", own=True)
