import gzip
import io
import random
import unittest
from collections import deque
from collections.abc import Buffer, Iterator
from http.client import HTTPResponse
from itertools import product
from socket import socket
from typing import cast

from ip_geofeed.networking.deadlines import FetchError
from ip_geofeed.networking.http import Reader, headers, read_body, read_status
from tests.support.fixtures import Timer


class FragmentedWire(io.RawIOBase):
    def __init__(self, fragments: Iterator[bytes]) -> None:
        super().__init__()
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

    def readable(self) -> bool:
        return True

    def readinto(self, buffer: Buffer, /) -> int:
        with memoryview(buffer).cast("B") as view:
            data = self.recv(len(view))
            view[: len(data)] = data
            return len(data)

    def makefile(self, mode: str) -> io.BufferedReader:
        assert mode == "rb"
        return io.BufferedReader(self)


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


def bounded_read(wire: FragmentedWire, *, limit: int = 1024) -> bytes:
    with wire:
        reader = Reader(wire, Timer().deadline)
        read_status(reader)
        return read_body(reader, headers(reader), limit)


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
                if not compressed:
                    # The stub expects a socket; HTTPResponse only needs makefile().
                    stream = FragmentedWire(fragments(wire, widths))
                    with HTTPResponse(cast(socket, stream), method="GET") as standard:
                        standard.begin()
                        self.assertEqual((standard.status, standard.read()), (200, body))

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

    def test_framing_conflicts_are_rejected_without_selecting_a_header(self) -> None:
        for wire, code in (
            (
                b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\nContent-Length: 4\r\n\r\nabc",
                "ambiguous-http-header",
            ),
            (
                b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Length: 0\r\n\r\n"
                b"3\r\nabc\r\n0\r\n\r\n",
                "invalid-http-framing",
            ),
        ):
            for widths in ((1,), (3, 8), (16384,)):
                with (
                    self.subTest(code=code, widths=widths),
                    self.assertRaisesRegex(FetchError, f"^{code}$") as caught,
                ):
                    bounded_read(FragmentedWire(fragments(wire, widths)))
                self.assertFalse(caught.exception.transient)

    def test_gzip_checked_for_decoded_limit_integrity_and_single_member(self) -> None:
        encoding = b"HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\n"
        compressed = gzip.compress(b"a" * 32, mtime=0)
        for encoded, limit, code in (
            (compressed, 32, None),
            (compressed, 31, "decoded-body-limit"),
            (compressed[:-1], 32, "truncated-gzip"),
            (compressed + compressed, 128, "invalid-gzip"),
        ):
            wire = encoding + f"Content-Length: {len(encoded)}\r\n\r\n".encode("ascii") + encoded
            for widths in ((1,), (7, 2), (16384,)):
                with self.subTest(code=code, widths=widths):
                    if code is None:
                        self.assertEqual(
                            bounded_read(FragmentedWire(fragments(wire, widths)), limit=limit),
                            b"a" * 32,
                        )
                    else:
                        with self.assertRaisesRegex(FetchError, f"^{code}$") as caught:
                            bounded_read(FragmentedWire(fragments(wire, widths)), limit=limit)
                        self.assertEqual(caught.exception.transient, code == "truncated-gzip")

    def test_chunk_extensions_are_ignored_but_delimiters_and_trailers_are_checked(self) -> None:
        heading = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nETag: initial\r\n\r\n"
        chunk = b'3; note="a;b"\r\nabc'
        good = heading + chunk + b"\r\n0;done\r\nETag: trailer\r\n\r\n"
        with FragmentedWire(fragments(good, (1, 8))) as wire:
            reader = Reader(wire, Timer().deadline)
            self.assertEqual(read_status(reader), 200)
            fields = headers(reader)
            self.assertEqual(read_body(reader, fields, 3), b"abc")
            self.assertEqual(fields["etag"], "initial")

        for payload, code, transient in (
            (chunk + b"!!0\r\n\r\n", "invalid-http-line|http-line-limit", False),
            (chunk + b"\r\n0\r\nnot a header\r\n\r\n", "invalid-http-header", False),
            (chunk + b"\r\n0\r\nX-Trailer: incomplete\r\n", "truncated-response", True),
            (b"3;fixture=\x01\r\nabc\r\n0\r\n\r\n", "invalid-http-chunk", False),
        ):
            for widths in ((1,), (3, 8), (16384,)):
                with (
                    self.subTest(code=code, widths=widths),
                    self.assertRaisesRegex(FetchError, f"^(?:{code})$") as caught,
                ):
                    bounded_read(FragmentedWire(fragments(heading + payload, widths)))
                self.assertEqual(caught.exception.transient, transient)

    def test_the_bounded_reader_consumes_one_header_block_not_interim_chains(self) -> None:
        final = b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nabc"
        for status, interim in ((100, b"100 Continue"), (103, b"103 Early Hints")):
            for widths in ((1,), (3, 8), (16384,)):
                with self.subTest(status=status, widths=widths):
                    data = b"HTTP/1.1 " + interim + b"\r\nX-Interim: yes\r\n\r\n" + final
                    with FragmentedWire(fragments(data, widths)) as wire:
                        reader = Reader(wire, Timer().deadline)
                        self.assertEqual(read_status(reader), status)
                        self.assertEqual(headers(reader), {"x-interim": "yes"})
                        # The parser leaves any following block unread; it does not classify it.
                        self.assertEqual(read_status(reader), 200)
                        self.assertEqual(read_body(reader, headers(reader), 3), b"abc")
