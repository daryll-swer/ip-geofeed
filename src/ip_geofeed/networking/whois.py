"""Single bounded WHOIS exchanges with the five RIR services."""

import re

from ip_geofeed.networking.addresses import dial, recv_bounded
from ip_geofeed.networking.deadlines import Deadline, FetchError

_WHOIS_HOSTS = frozenset(
    {"whois.apnic.net", "whois.arin.net", "whois.ripe.net", "whois.afrinic.net", "whois.lacnic.net"}
)
WHOIS_LIMIT = 4 * 1024 * 1024


def encode_query(query: str) -> bytes:
    """Validate and encode one WHOIS query without accepting control characters."""
    # ARIN uses + for details. Only the encoder may supply the final CRLF.
    if not re.fullmatch(r"[-A-Za-z0-9 .,:/+]{1,160}", query):
        raise FetchError("invalid-whois-query")
    return (query + "\r\n").encode("ascii")


def query_registry(host: str, request: bytes, deadline: Deadline) -> str:
    """Send a validated query to a fixed RIR and read the bounded reply to EOF."""
    if host not in _WHOIS_HOSTS:
        raise FetchError("unapproved-whois-host")
    try:
        with dial(host, 43, deadline, None) as sock:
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
