"""Reviewed delegation and HTTPS port exceptions."""

from dataclasses import dataclass

from ip_geofeed.domain.networks import Network


@dataclass(frozen=True)
class Policy:
    """Prefix-scoped delegations and host-scoped HTTPS port exceptions."""

    delegations: tuple[Network, ...]
    https_ports: frozenset[tuple[str, int]]
