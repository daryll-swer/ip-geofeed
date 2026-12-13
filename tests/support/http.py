"""Fragmentable HTTP responses for socket-free transport tests."""

from unittest.mock import MagicMock

from tests.support.fixtures import Timer

A_FEED = "https://first.example/feed"
B_FEED = "https://second.example/feed"
FEED = b"8.8.8.0/24,,,,\r\n"


def http_wire(raw: bytes) -> MagicMock:
    wire = MagicMock()
    wire.__enter__.return_value = wire
    wire.recv.return_value = raw
    return wire


def redirect_wire(location: str, status: int = 302, retry_after: tuple[str, ...] = ()) -> MagicMock:
    delays = "".join(f"Retry-After: {delay}\r\n" for delay in retry_after)
    return http_wire(
        f"HTTP/1.1 {status} Redirect\r\nLocation: {location}\r\n{delays}\r\n".encode("ascii")
    )


def feed_wire(body: bytes = FEED) -> MagicMock:
    return http_wire(
        f"HTTP/1.1 200 OK\r\nContent-Length: {len(body)}\r\n\r\n".encode("ascii") + body
    )


class Wire:
    def __init__(self, data: bytes, timer: Timer, delay: float = 0, chunk: int = 16384) -> None:
        self.data, self.timer, self.delay, self.chunk = data, timer, delay, chunk

    def settimeout(self, timeout: float) -> None:
        self.timeout = timeout

    def recv(self, count: int) -> bytes:
        self.timer.sleep(self.delay)
        count = min(count, self.chunk)
        data, self.data = self.data[:count], self.data[count:]
        return data
