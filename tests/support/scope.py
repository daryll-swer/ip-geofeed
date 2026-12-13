"""Independent input, adapter and publisher controls for v3 authority scope."""

import unittest
from unittest.mock import patch

from ip_geofeed.domain.obligations import InputObligations
from ip_geofeed.geofeed.scope import revision_obligations
from ip_geofeed.github import issues
from tests.support import wire

_EMPTY_POLICY = b'{"version":1,"delegations":[],"https_ports":[]}'
_OPEN = issues.TrackingIssue(42, "Fixture", "Earlier", "open", None)
_CLOSE = {"state": "closed", "state_reason": "completed"}
_EMPTY_OBSERVATION = wire.OBSERVED | {
    "snapshot_rows": 0,
    "collectors": 0,
    "matching_paths": 0,
    "prefixes": 0,
}


def _feed(count: int) -> bytes:
    return b"".join(f"11.0.{i // 256}.{i % 256}/32,,,,\r\n".encode("ascii") for i in range(count))


class RevisionScopeFixture(unittest.TestCase):
    def load_obligations(self, feed: bytes, policy: bytes) -> InputObligations:
        with patch("ip_geofeed.geofeed.scope.read_revision_inputs", return_value=(feed, policy)):
            obligations = revision_obligations(wire.REVISION)
        if obligations is None:
            self.fail("expected valid obligations")
        return obligations
