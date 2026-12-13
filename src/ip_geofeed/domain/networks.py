"""Strict prefixes, inclusive address spans and public destination policy."""

import ipaddress
import re
from dataclasses import dataclass
from typing import Self

type Network = ipaddress.IPv4Network | ipaddress.IPv6Network

V4_SPECIAL = tuple(map(ipaddress.IPv4Network, ("192.0.0.0/24", "192.88.99.0/24")))
V6_UNICAST = ipaddress.IPv6Network("2000::/3")
V6_SPECIAL = tuple(map(ipaddress.IPv6Network, ("2001::/23", "2002::/16", "3fff::/20")))


def network(value: str) -> Network:
    """Parse a single address or strict CIDR without zone IDs or netmasks."""
    if not isinstance(value, str) or "%" in value:
        raise ValueError("invalid address")
    if "/" in value and not re.fullmatch(r"[0-9]{1,3}", value.rsplit("/", 1)[1]):
        raise ValueError("invalid prefix length")
    return ipaddress.ip_network(value, strict=True)


def net_key(prefix: Network) -> tuple[int, int, int]:
    """Sort by family, numeric address and prefix length."""
    return prefix.version, int(prefix.network_address), prefix.prefixlen


def public_ip(value: str) -> bool:
    """Check a literal IP against the repository's public unicast policy."""
    if "%" in value:
        return False
    ip = ipaddress.ip_address(value)
    if not ip.is_global or ip.is_multicast or ip.is_reserved or ip.is_loopback or ip.is_link_local:
        return False
    if ip.version == 4:
        # Deny these special-purpose ranges regardless of ipaddress classification.
        return not any(ip in block for block in V4_SPECIAL)
    # Require native public unicast; avoid mapped, translation and tunnel destinations.
    return ip in V6_UNICAST and not any(ip in block for block in V6_SPECIAL)


@dataclass(frozen=True)
class Span:
    """Inclusive address bounds; containment and overlap never cross families."""

    version: int
    first: int
    last: int

    @classmethod
    def of(cls, prefix: Network) -> Self:
        """Build the inclusive span of a prefix."""
        return cls(prefix.version, int(prefix.network_address), int(prefix.broadcast_address))

    @classmethod
    def parse(cls, first: str, last: str) -> Self:
        """Parse ordered address endpoints in the same family."""
        if "%" in first or "%" in last:
            raise ValueError
        start, end = ipaddress.ip_address(first), ipaddress.ip_address(last)
        if start.version != end.version or int(start) > int(end):
            raise ValueError
        return cls(start.version, int(start), int(end))

    def covers(self, other: Span) -> bool:
        """Check full containment without crossing families."""
        return (
            self.version == other.version and self.first <= other.first <= other.last <= self.last
        )

    def overlaps(self, other: Span) -> bool:
        """Check for a shared address in the same family."""
        return (
            self.version == other.version and self.first <= other.last and other.first <= self.last
        )

    def blocks(self) -> list[Network]:
        """Return the minimal CIDR cover of the span."""
        # Keep both endpoints in the same family, even for small IPv6 integers.
        if self.version == 4:
            return list(
                ipaddress.summarize_address_range(
                    ipaddress.IPv4Address(self.first), ipaddress.IPv4Address(self.last)
                )
            )
        return list(
            ipaddress.summarize_address_range(
                ipaddress.IPv6Address(self.first), ipaddress.IPv6Address(self.last)
            )
        )

    def query(self) -> str:
        """Render a CIDR or inclusive range for registry queries."""
        blocks = self.blocks()
        if len(blocks) == 1:
            return str(blocks[0])
        return f"{blocks[0].network_address} - {blocks[-1].broadcast_address}"
