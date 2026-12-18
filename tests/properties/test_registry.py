"""Check registry selection invariants over bounded offline input spaces."""

import unittest
from ipaddress import IPv4Address, IPv6Address
from itertools import permutations, product

from ip_geofeed.domain.networks import Span
from ip_geofeed.registry import _decide
from ip_geofeed.registry._records import InvalidRecords, Registration, parse_rdap


class RegistryProperties(unittest.TestCase):
    def test_closest_range_wins_even_without_a_link_in_either_family(self) -> None:
        expected = "https://feed.example/main.csv"
        options = (frozenset[str](), frozenset({expected}), frozenset({expected + "?other"}))
        for version, first in ((4, 0), (6, (1 << 128) - 64)):
            spans = [Span(version, first, first + size - 1) for size in (8, 16, 32)]
            for values in product(options, repeat=len(spans)):
                records = [
                    Registration(span, urls) for span, urls in zip(spans, values, strict=True)
                ]
                # The smallest WHOIS range is known by construction. Only
                # an RDAP answer at that same range can contribute a link.
                for area, remote in product(spans, options):
                    links = values[0] | remote if area == spans[0] else values[0]
                    if not links:
                        status = "missing"
                    elif len(links) > 1:
                        status = "conflict"
                    else:
                        status = "match" if expected in links else "mismatch"
                    for order in permutations(records):
                        result = _decide("APNIC", Registration(area, remote), order, expected)
                        self.assertEqual((result.status, result.covering), (status, spans[0]))

    def test_rdap_inclusive_coverage_agrees_with_enumerated_small_ranges(self) -> None:
        for address in (IPv4Address, IPv6Address):
            endpoint = int(address("255.255.255.255" if address is IPv4Address else "ffff::ffff"))
            first = endpoint - 15
            area = Span(address(first).version, first + 4, first + 11)
            needed = set(range(area.first, area.last + 1))
            for lower in range(first, endpoint + 1):
                for upper in range(lower, endpoint + 1):
                    fields: dict[str, object] = {
                        "objectClassName": "ip network",
                        "startAddress": str(address(lower)),
                        "endAddress": str(address(upper)),
                    }
                    if needed <= set(range(lower, upper + 1)):
                        self.assertEqual(
                            parse_rdap(fields, area).span, Span(area.version, lower, upper)
                        )
                    else:
                        with self.assertRaises(InvalidRecords):
                            parse_rdap(fields, area)
