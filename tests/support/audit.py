from datetime import datetime
from unittest.mock import Mock

from ip_geofeed.authority.registration import (
    Registration,
)
from ip_geofeed.domain.networks import Span, network
from ip_geofeed.domain.policy import Policy

MANAGED = "https://managed.example/feed"
CHILD = "https://child.example/feed"
NO_POLICY = Policy((), frozenset())
OUTSIDE_UTC = ("0001-01-01T00:00:00+14:00", "9999-12-31T23:59:59-12:00")


def reg(
    prefix: str,
    urls: tuple[str, ...] = (),
    identity: str | None = "ORG-OWNER",
    *,
    updated: datetime | None = None,
) -> Registration:
    return Registration(Span.of(network(prefix)), identity, urls, updated)


def fake_evidence() -> Mock:
    source = Mock()
    source.asn = 149794
    source.transport.ports = frozenset()
    source.as_registrant.return_value = "ORG-OWNER"
    return source
