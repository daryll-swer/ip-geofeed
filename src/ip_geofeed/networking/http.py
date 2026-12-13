"""Read the bounded HTTP/1.x framing used by the HTTPS client."""

from __future__ import annotations

import re
import zlib
from dataclasses import dataclass
from datetime import UTC, datetime
from email.utils import parsedate_to_datetime

from ip_geofeed.networking.addresses import BUFFER, ReadSocket, recv_bounded
from ip_geofeed.networking.deadlines import Deadline, FetchError

HEADER_LIMIT = 65536
MAX_INTERIM_RESPONSES = 8
TOKEN = re.compile(rb"[!#$%&'*+.^_`|~0-9A-Za-z-]+")
SINGLE_HEADERS = frozenset(
    {"location", "transfer-encoding", "content-length", "content-encoding", "etag", "last-modified"}
)
_HTTP_DATE = re.compile(
    r"(?:[A-Za-z]{3}, [0-9]{2} [A-Za-z]{3} [0-9]{4} (?:[0-9]{2}:){2}[0-9]{2} GMT"
    r"|[A-Za-z]{6,9}, [0-9]{2}-[A-Za-z]{3}-(?P<short_year>[0-9]{2}) (?:[0-9]{2}:){2}[0-9]{2} GMT"
    r"|[A-Za-z]{3} [A-Za-z]{3} (?: [0-9]|[0-9]{2}) (?:[0-9]{2}:){2}[0-9]{2} [0-9]{4})"
)


def retry_after_seconds(value: str, wall: float) -> float | None:
    """Return an HTTP delay, distinguishing absent or invalid values from long waits."""
    if re.fullmatch(r"[0-9]+", value):
        return float(value)
    match = _HTTP_DATE.fullmatch(value)
    if not match:
        return None
    try:
        date = parsedate_to_datetime(value)
        if date.tzinfo is None:
            date = date.replace(tzinfo=UTC)
        if match["short_year"]:
            # HTTP's obsolete date uses a rolling 50-year rule, not email's fixed pivot.
            now = datetime.fromtimestamp(wall, UTC)
            limit = now.year + 50
            year = limit - (limit - int(match["short_year"])) % 100
            if year == limit and (date.month, date.day, date.time()) > (
                now.month,
                now.day,
                now.time(),
            ):
                year -= 100
            date = date.replace(year=year)
        return max(0.0, date.timestamp() - wall)
    except ValueError, TypeError, OverflowError, OSError:
        return None


class Reader:
    """Buffer a single response while charging all reads to the same deadline."""

    def __init__(self, sock: ReadSocket, deadline: Deadline) -> None:
        """Start with an empty buffer against the supplied operation budget."""
        self.sock, self.deadline = sock, deadline
        self.buf = bytearray()

    def line(self, limit: int) -> bytes:
        """Read exactly one CRLF-terminated line within the byte limit."""
        while True:
            pos = self.buf.find(b"\n")
            if pos >= 0:
                if pos + 1 > limit or pos == 0 or self.buf[pos - 1] != 13:
                    raise FetchError("invalid-http-line")
                line = bytes(self.buf[: pos - 1])
                del self.buf[: pos + 1]
                return line
            if len(self.buf) >= limit:
                raise FetchError("http-line-limit")
            part = recv_bounded(self.sock, self.deadline)
            if not part:
                raise FetchError("truncated-response", transient=True)
            self.buf.extend(part)

    def read(self, count: int) -> bytes:
        """Return up to count bytes, consuming buffered data before receiving."""
        if not self.buf:
            self.buf.extend(recv_bounded(self.sock, self.deadline))
        data = bytes(self.buf[:count])
        del self.buf[:count]
        return data


@dataclass
class HeaderBudget:
    """Charge status lines, fields and delimiters to one response-head allowance."""

    remaining: int = HEADER_LIMIT

    def line(self, reader: Reader) -> bytes:
        if self.remaining < 2:
            raise FetchError("http-header-limit")
        line = reader.line(min(8192, self.remaining))
        self.remaining -= len(line) + 2
        return line


def read_status(reader: Reader, budget: HeaderBudget | None = None) -> int:
    """Parse a single HTTP/1.0 or HTTP/1.1 status line."""
    line = (budget or HeaderBudget()).line(reader)
    match = re.fullmatch(rb"HTTP/1\.[01] ([1-5][0-9][0-9])(?: [ -~]*)?", line)
    if not match:
        raise FetchError("invalid-http-status")
    return int(match[1])


def headers(reader: Reader, budget: HeaderBudget | None = None) -> dict[str, str]:
    """Parse bounded fields and reject repeated framing or validator headers."""
    budget = budget or HeaderBudget()
    result: dict[str, str] = {}
    for _ in range(101):
        line = budget.line(reader)
        if not line:
            return result
        key, sep, value = line.partition(b":")
        if (
            not sep
            or not TOKEN.fullmatch(key)
            or any((b < 32 and b != 9) or b == 127 for b in value)
        ):
            raise FetchError("invalid-http-header")
        name, text = key.decode("ascii").lower(), value.strip(b" \t").decode("latin-1")
        if name in result and name in SINGLE_HEADERS:
            raise FetchError("ambiguous-http-header")
        result[name] = result[name] + ", " + text if name in result else text
    raise FetchError("http-header-limit")


def read_final_status(reader: Reader, budget: HeaderBudget) -> int:
    """Consume informational heads; leave the final fields unread for error attribution."""
    for interim_count in range(MAX_INTERIM_RESPONSES + 1):
        status = read_status(reader, budget)
        if status >= 200:
            return status
        if status == 101:
            raise FetchError("unsupported-http-upgrade")
        if interim_count == MAX_INTERIM_RESPONSES:
            raise FetchError("http-interim-response-limit")
        if {"content-length", "transfer-encoding"} & headers(reader, budget).keys():
            raise FetchError("invalid-interim-http-framing")
    raise AssertionError("unreachable")


class _Body:
    def __init__(self, reader: Reader, limit: int, encoding: str) -> None:
        self.reader = reader
        self.limit = limit
        self.decoder = zlib.decompressobj(16 + zlib.MAX_WBITS) if encoding == "gzip" else None
        self.output = bytearray()
        self.transferred = 0

    def _append(self, part: bytes) -> None:
        self.transferred += len(part)
        if self.transferred > self.limit:
            raise FetchError("transferred-body-limit")
        try:
            # One byte beyond the allowance lets us detect overflow without decoding the rest.
            decoded = (
                self.decoder.decompress(part, self.limit - len(self.output) + 1)
                if self.decoder
                else part
            )
        except zlib.error:
            raise FetchError("invalid-gzip") from None
        self.output.extend(decoded)
        if len(self.output) > self.limit:
            raise FetchError("decoded-body-limit")
        if self.decoder and self.decoder.unused_data:
            raise FetchError("invalid-gzip")
        self.reader.deadline.remaining()

    def consume(self, count: int | None) -> None:
        """Consume a fixed-length segment, or read until EOF when no length is given."""
        if count is not None and count > self.limit - self.transferred:
            raise FetchError("transferred-body-limit")
        while count is None or count > 0:
            part = self.reader.read(BUFFER if count is None else min(BUFFER, count))
            if not part:
                if count is not None:
                    raise FetchError("truncated-response", transient=True)
                return
            if count is not None:
                count -= len(part)
            self._append(part)

    def finish(self) -> bytes:
        """Reject surplus buffered data and incomplete gzip before returning bytes."""
        if self.reader.buf:
            raise FetchError("surplus-http-body")
        if self.decoder and not self.decoder.eof:
            raise FetchError("truncated-gzip", transient=True)
        self.reader.deadline.remaining()
        return bytes(self.output)


def _consume_chunks(reader: Reader, body: _Body) -> None:
    framing = 0
    while True:
        line = reader.line(1024)
        framing += len(line) + 4
        if framing > HEADER_LIMIT:
            raise FetchError("chunk-framing-limit")
        size = line.partition(b";")[0]
        if not re.fullmatch(rb"[0-9a-fA-F]{1,12}", size) or any(not 32 <= b <= 126 for b in line):
            raise FetchError("invalid-http-chunk")
        count = int(size, 16)
        if not count:
            headers(reader)
            return
        body.consume(count)
        if reader.line(2):
            raise FetchError("invalid-http-chunk")


def read_body(reader: Reader, fields: dict[str, str], limit: int) -> bytes:
    """Return decoded bytes within separate transferred and decoded size limits."""
    transfer = fields.get("transfer-encoding", "").lower()
    length = fields.get("content-length")
    if ("transfer-encoding" in fields and transfer != "chunked") or (
        transfer and length is not None
    ):
        raise FetchError("invalid-http-framing")
    if length is not None and not re.fullmatch(r"[0-9]{1,12}", length):
        raise FetchError("invalid-http-framing")
    encoding = fields.get("content-encoding", "identity").lower()
    if encoding not in {"identity", "gzip"}:
        raise FetchError("unsupported-content-encoding")
    body = _Body(reader, limit, encoding)
    if transfer:
        _consume_chunks(reader, body)
    else:
        body.consume(int(length) if length is not None else None)
    return body.finish()
