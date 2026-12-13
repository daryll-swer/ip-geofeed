import gzip
import random
import unittest
from collections import deque
from collections.abc import Iterator
from itertools import product

from ip_geofeed.networking.deadlines import FetchError
from ip_geofeed.networking.http import Reader, headers, read_body, read_status
from tests.support import Timer


class FragmentedWire:
    def __init__(self, fragments: Iterator[bytes]) -> None:
        self.fragments = deque(fragments)

    def settimeout(self, _seconds: float) -> None:
        pass

    def recv(self, count: int) -> bytes:
        if not self.fragments:
            return b""
        part = self.fragments.popleft()
        if len(part) > count:
            self.fragments.appendleft(part[count:])
        return part[:count]


def fragments(data: bytes, widths: tuple[int, ...]) -> Iterator[bytes]:
    cursor = 0
    while cursor < len(data):
        for width in widths:
            part = data[cursor : cursor + width]
            if not part:
                return
            yield part
            cursor += width


def encode_response(body: bytes, framing: str, *, compressed: bool = False) -> bytes:
    wire_body = gzip.compress(body, mtime=0) if compressed else body
    fields = b"Content-Encoding: gzip\r\n" if compressed else b""
    if framing == "length":
        fields += f"Content-Length: {len(wire_body)}\r\n".encode()
    elif framing == "chunked":
        fields += b"Transfer-Encoding: chunked\r\n"
        wire_body = (
            b"".join(
                f"{len(part):x};fixture=1\r\n".encode() + part + b"\r\n"
                for part in fragments(wire_body, (1, 13, 29))
            )
            + b"0\r\nX-Trailer: accepted\r\n\r\n"
        )
    return b"HTTP/1.1 200 OK\r\nX-Test: 1\r\nX-Test: 2\r\n" + fields + b"\r\n" + wire_body


class HttpProperties(unittest.TestCase):
    def test_valid_messages_preserve_decoded_bytes_at_each_fragmentation(self) -> None:
        rng = random.Random(149794)  # noqa: S311 - fixed, reproducible test data only.
        bodies = [b"", b"8.8.8.0/24,US,,,0001\r\n", b"\x00\xff\r\n" * 70]
        bodies.extend(rng.randbytes(length) for length in (1, 3, 31, 32, 63, 64, 127, 256, 511))
        for body, framing, compressed, widths in product(
            bodies,
            ("length", "chunked", "close"),
            (False, True),
            ((1,), (2, 3, 1, 17), (16, 64, 5), (16384,)),
        ):
            with self.subTest(size=len(body), framing=framing, gzip=compressed, widths=widths):
                wire = encode_response(body, framing, compressed=compressed)
                reader = Reader(FragmentedWire(fragments(wire, widths)), Timer().deadline)
                self.assertEqual(read_status(reader), 200)
                fields = headers(reader)
                self.assertEqual(fields["x-test"], "1, 2")
                self.assertEqual(read_body(reader, fields, 1024), body)

    def test_no_strict_prefix_of_framed_message_can_pass(self) -> None:
        for framing, compressed, widths in product(
            ("length", "chunked"), (False, True), ((1,), (4, 17), (16384,))
        ):
            wire = encode_response(b"publication\r\n", framing, compressed=compressed)
            for end in range(len(wire)):
                with self.subTest(framing=framing, gzip=compressed, widths=widths, end=end):
                    reader = Reader(FragmentedWire(fragments(wire[:end], widths)), Timer().deadline)
                    with self.assertRaises(FetchError) as error:
                        read_status(reader)
                        read_body(reader, headers(reader), 1024)
                    self.assertEqual(error.exception.code, "truncated-response")
                    self.assertTrue(error.exception.transient)
