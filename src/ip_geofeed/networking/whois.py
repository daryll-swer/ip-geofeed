"""Single bounded exchanges with the fixed APNIC WHOIS service."""

import re

from ip_geofeed.networking.addresses import dial, recv_bounded
from ip_geofeed.networking.deadlines import Deadline, FetchError

WHOIS_HOST = "whois.apnic.net"
WHOIS_LIMIT = 4 * 1024 * 1024


def encode_query(query: str) -> bytes:
    """Validate and encode one WHOIS query without accepting control characters."""
    if not re.fullmatch(r"[-A-Za-z0-9 .,:/]{1,160}", query):
        raise FetchError("invalid-whois-query")
    return (query + "\r\n").encode("ascii")


def query_apnic(request: bytes, deadline: Deadline) -> str:
    """Send a validated WHOIS request and read the bounded reply to EOF."""
    try:
        with dial(WHOIS_HOST, 43, deadline, None) as sock:
            sock.settimeout(deadline.remaining())
            sock.sendall(request)
            data = bytearray()
            while part := recv_bounded(sock, deadline):
                data.extend(part)
                if len(data) > WHOIS_LIMIT:
                    raise FetchError("whois-body-limit")
            return data.decode("utf-8", errors="replace")
    except OSError:
        raise FetchError("whois-unavailable", transient=True) from None
