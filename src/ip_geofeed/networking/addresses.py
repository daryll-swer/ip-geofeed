"""Validate HTTPS targets, pin public DNS answers, and dial numeric addresses."""

from __future__ import annotations

import errno
import ipaddress
import queue
import socket
import ssl
import threading
import urllib.parse
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Protocol

from ip_geofeed.domain.common import hostname
from ip_geofeed.domain.networks import public_ip
from ip_geofeed.networking.deadlines import Deadline, FetchError

BUFFER = 16384
DNS_SECONDS = 12
# getaddrinfo cannot be cancelled portably. Never accumulate timed-out workers.
DNS_SLOT = threading.BoundedSemaphore(1)

type _Sockaddr = tuple[str, int] | tuple[str, int, int, int]
type Address = tuple[int, _Sockaddr]
type _DNSRecord = tuple[int, int, int, str, _Sockaddr | tuple[int, bytes]]


class ReadSocket(Protocol):
    """Socket receive operations shared by HTTP, WHOIS, and offline fixtures."""

    def settimeout(self, value: float, /) -> None:
        """Set the timeout of the next operation in seconds."""

    def recv(self, size: int, /) -> bytes:
        """Return up to size bytes, or empty bytes on EOF."""


def recv_bounded(sock: ReadSocket, deadline: Deadline) -> bytes:
    """Read one buffer without allowing progress to extend the deadline."""
    sock.settimeout(deadline.remaining())
    data = sock.recv(BUFFER)
    deadline.remaining()
    return data


@dataclass(frozen=True)
class Target:
    """Canonical HTTPS URL, origin, and request-target components."""

    url: str
    host: str
    port: int
    authority: str
    path: str


def _split_https(url: str) -> urllib.parse.SplitResult:
    if (
        not isinstance(url, str)
        or not 0 < len(url) <= 8192
        or any(char.isspace() or ord(char) < 32 or ord(char) == 127 for char in url)
        or "\\" in url
    ):
        raise ValueError
    parsed = urllib.parse.urlsplit(url)
    if (
        parsed.scheme != "https"
        or not parsed.hostname
        or "@" in parsed.netloc
        or "%" in parsed.netloc
        or parsed.netloc.endswith(":")
    ):
        raise ValueError
    return parsed


def _host_authority(parsed: urllib.parse.SplitResult) -> tuple[str, str]:
    host = parsed.hostname
    if host is None:
        raise ValueError
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        if "[" in parsed.netloc or "]" in parsed.netloc:
            raise ValueError from None
        host = hostname(host)
        if "." not in host:
            raise ValueError from None
        return host, host
    if not public_ip(host):
        raise FetchError("non-public-address")
    host = str(ip)
    return host, f"[{host}]" if ip.version == 6 else host


def url_target(url: str, ports: frozenset[tuple[str, int]] = frozenset()) -> Target:
    """Approve and canonicalise an HTTPS target without resolving its hostname."""
    try:
        parsed = _split_https(url)
        port = parsed.port if parsed.port is not None else 443
        host, authority = _host_authority(parsed)
        if port != 443:
            if (host, port) not in ports:
                raise FetchError("unapproved-https-port")
            authority += f":{port}"
        path = urllib.parse.quote(parsed.path or "/", safe="/%:@!$&'()*+,;=-._~")
        if "?" in url.partition("#")[0]:
            path += "?" + urllib.parse.quote(parsed.query, safe="/?%:@!$&'()*+,;=-._~")
        return Target(f"https://{authority}{path}", host, port, authority, path)
    except UnicodeError, ValueError:
        raise FetchError("unsafe-https-url") from None


def _dns_lookup(host: str, port: int, deadline: Deadline) -> Sequence[_DNSRecord]:
    dns = deadline.child(DNS_SECONDS)
    if not DNS_SLOT.acquire(blocking=False):
        raise FetchError("dns-resolver-busy", transient=True)
    result: queue.Queue[Sequence[_DNSRecord] | None] = queue.Queue(maxsize=1)

    def lookup() -> None:
        try:
            # A fully qualified name prevents DNS search-list suffix expansion.
            answer = socket.getaddrinfo(
                host + ".", port, socket.AF_UNSPEC, socket.SOCK_STREAM, socket.IPPROTO_TCP
            )
        except OSError:
            answer = None
        finally:
            DNS_SLOT.release()
        result.put_nowait(answer)

    thread = threading.Thread(target=lookup, daemon=True)
    try:
        thread.start()
    except RuntimeError:
        DNS_SLOT.release()
        raise FetchError("dns-worker-unavailable", transient=True) from None
    try:
        infos = result.get(timeout=dns.remaining())
    except queue.Empty:
        raise FetchError("dns-timeout", transient=True) from None
    dns.remaining()
    if not infos or len(infos) > 64:
        raise FetchError("dns-no-usable-answer", transient=True)
    return infos


def _numeric_endpoint(record: _DNSRecord, port: int) -> Address:
    family, _, _, _, address = record
    if family not in (socket.AF_INET, socket.AF_INET6):
        raise FetchError("dns-unsupported-family")
    host = address[0]
    if not isinstance(host, str) or (family == socket.AF_INET6 and len(address) != 4):
        raise FetchError("dns-invalid-answer")
    try:
        ip = ipaddress.ip_address(host)
        if (
            ip.version != (4 if family == socket.AF_INET else 6)
            or not public_ip(host)
            or (len(address) == 4 and family == socket.AF_INET6 and address[3] != 0)
        ):
            raise FetchError("non-public-address")
    except ValueError:
        raise FetchError("dns-invalid-answer") from None
    # Reconstruct the numeric sockaddr; connect never receives the DNS name.
    return family, (str(ip), port) if ip.version == 4 else (str(ip), port, 0, 0)


def resolve(host: str, port: int, deadline: Deadline) -> list[Address]:
    """Return deduplicated pinned endpoints; reject the entire set if any is unsafe."""
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        ip = None  # This is a DNS name, not an IP literal.
    if ip is not None:
        if not public_ip(host):
            raise FetchError("non-public-address")
        return (
            [(socket.AF_INET, (str(ip), port))]
            if ip.version == 4
            else [(socket.AF_INET6, (str(ip), port, 0, 0))]
        )
    return list(
        dict.fromkeys(
            _numeric_endpoint(record, port) for record in _dns_lookup(host, port, deadline)
        )
    )


def dial(host: str, port: int, deadline: Deadline, context: ssl.SSLContext | None) -> socket.socket:
    """Connect to a pinned address and verify TLS against the original host."""
    for family, address in resolve(host, port, deadline):
        try:
            sock = socket.socket(family, socket.SOCK_STREAM, socket.IPPROTO_TCP)
        except OSError as exc:
            if exc.errno != errno.EAFNOSUPPORT:
                raise
            # Do not open another socket after the original deadline expires.
            deadline.remaining()
            continue
        try:
            sock.settimeout(min(12, deadline.remaining()))
            sock.connect(address)
            if context is not None:
                sock.settimeout(deadline.remaining())
                sock = context.wrap_socket(sock, server_hostname=host, suppress_ragged_eofs=False)
            deadline.remaining()
        except ssl.SSLCertVerificationError:
            sock.close()
            raise FetchError("tls-verification-failed") from None
        except ssl.SSLError:
            sock.close()
            raise FetchError("tls-protocol-error") from None
        except OSError:
            sock.close()
        except FetchError:
            sock.close()
            raise
        else:
            return sock
    deadline.remaining()
    raise FetchError("connect-unavailable", transient=True)
