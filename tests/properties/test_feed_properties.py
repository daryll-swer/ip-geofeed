import ipaddress
import unittest
from itertools import permutations, product

from hypothesis import strategies as st

from ip_geofeed.domain.common import InputError
from ip_geofeed.domain.networks import network
from ip_geofeed.feed.comparison import _repair_format, validate_candidate
from ip_geofeed.feed.parser import parse_feed
from tests.support.generative import examples


class FeedProperties(unittest.TestCase):
    def test_repair_preserves_fork_data_and_is_idempotent(self) -> None:
        def check(case: tuple[str, str, str, bytes, bytes, bool]) -> None:
            address, city, postal, first, last, bom = case
            prefix = network(address)
            row = f"{prefix},GB,,{city},{postal}".encode()
            raw = (b"\xef\xbb\xbf" if bom else b"") + b"# feed" + first + row + last
            repaired = _repair_format(raw)
            self.assertEqual(repaired, b"# feed\r\n" + row + b"\r\n")
            self.assertEqual(_repair_format(repaired), repaired)
            self.assertEqual(validate_candidate(repaired).rows, {prefix: ("GB", "", city, postal)})

        examples(
            st.tuples(
                st.ip_addresses().map(str),
                st.text(alphabet="AaBbc -'\u00e9\u6771", max_size=30),
                st.text(alphabet="001239 AB-", max_size=12),
                st.sampled_from((b"\n", b"\r\n")),
                st.sampled_from((b"", b"\n", b"\r\n")),
                st.booleans(),
            ),
            check,
        )

    def test_equivalent_address_spellings_collide_in_both_orders(self) -> None:
        for ipv4 in (0, 1, 255, 256, 2**31, 2**32 - 1):
            address = ipaddress.IPv4Address(ipv4)
            self._assert_duplicate(f"{address}", f"{address}/32")
        for ipv6 in (0, 1, 2**64 - 1, 2**64, 2**127, 2**128 - 1):
            address6 = ipaddress.IPv6Address(ipv6)
            self._assert_duplicate(address6.compressed, f"{address6.exploded.upper()}/128")

    def _assert_duplicate(self, first: str, second: str) -> None:
        for left, right in ((first, second), (second, first)):
            with self.subTest(left=left, right=right):
                single = parse_feed(f"{left},,,,\r\n".encode("ascii"), own=True)
                self.assertEqual(single.rows, {network(right): ("", "", "", "")})
                with self.assertRaisesRegex(InputError, "^line 2: duplicate-prefix$"):
                    parse_feed(f"{left},,,,\r\n{right},,,,\r\n".encode("ascii"), own=True)

    def test_order_and_interoperable_line_endings_preserve_location_map(self) -> None:
        records = (
            b"8.8.8.0/24,us,us-ca,Example,0007",
            b"8.8.8.9,,,,",
            b'2001:4860:1::/48,sg,sg-05,"A,B",0000',
        )
        expected = parse_feed(b"\r\n".join(records) + b"\r\n", own=True)
        for order, terminated in product(permutations(records), (False, True)):
            with self.subTest(order=order, terminated=terminated):
                crlf = b"\r\n".join(order) + (b"\r\n" if terminated else b"")
                lf = crlf.replace(b"\r\n", b"\n")
                managed = parse_feed(crlf, own=True)
                independent = parse_feed(lf, own=False)
                self.assertEqual(managed.rows, expected.rows)
                self.assertEqual(independent.rows, expected.rows)
                self.assertEqual(independent.warnings, (("lf-line-ending", 0), *managed.warnings))
                with self.assertRaisesRegex(InputError, "^publication-requires-crlf$"):
                    parse_feed(lf, own=True)
