"""Exercise raw RIS row counts independently of the forwarded report schema."""

import unittest
from datetime import UTC, datetime
from itertools import product
from unittest.mock import Mock, patch

from ip_geofeed.authority import routing
from ip_geofeed.networking.deadlines import FetchError
from ip_geofeed.networking.transport import Transport
from tests.support.fixtures import Timer, response

_ASN = 64496
_MATCH: dict[str, object] = {
    "path": [64497, _ASN],
    "target_prefix": "192.0.2.0/24",
    "source_id": "1-192.0.2.1",
}
_ALIAS = _MATCH | {"source_id": "001-192.0.2.2"}
_OTHER: dict[str, object] = {
    "path": [_ASN, 64497],
    "target_prefix": "2001:db8::/32",
    "source_id": "002-2001:db8::1",
}


class RawEvidenceGuardTests(unittest.TestCase):
    def test_declared_count_is_for_all_raw_rows_not_only_valid_matching_paths(self) -> None:
        def observe(rows: tuple[dict[str, object], ...], declared: object) -> routing.Observation:
            timer = Timer()
            transport = Mock(spec=Transport)
            transport.get.return_value = response(
                {
                    "status": "ok",
                    "status_code": 200,
                    "data_call_name": "bgp-state",
                    "data": {
                        "resource": f"AS{_ASN}",
                        "timestamp": datetime.fromtimestamp(timer.clock.wall(), UTC).isoformat(),
                        "nr_routes": declared,
                        "bgp_state": rows,
                    },
                }
            )
            return routing.fetch_observations(_ASN, transport, timer.deadline)

        def assert_counts(rows: tuple[dict[str, object], ...], declared: int) -> None:
            result = observe(rows, declared)
            evidence = result.evidence
            self.assertEqual(
                (
                    evidence.snapshot_rows,
                    evidence.collectors,
                    evidence.matching_paths,
                    evidence.prefixes,
                ),
                (3, 2, 2, 1),
            )
            self.assertEqual(tuple(map(str, result.prefixes)), ("192.0.2.0/24",))

        snapshot = (_MATCH, _ALIAS, _OTHER)
        for rows, declared in product((snapshot, snapshot[::-1]), (2, 3, 4)):
            with self.subTest(rows=rows, declared=declared):
                if declared == 3:
                    assert_counts(rows, declared)
                else:
                    with self.assertRaisesRegex(FetchError, "^malformed-bgp-observation$"):
                        observe(rows, declared)

        snapshot_guard = routing._snapshot

        def disregard_declared_count(data: dict[str, object]) -> tuple[datetime, list[object]]:
            rows = data["bgp_state"]
            if isinstance(rows, list):
                data = data | {"nr_routes": len(rows)}
            return snapshot_guard(data)

        malformed_nonmatch = (_MATCH, _ALIAS, _OTHER | {"source_id": "002-not-an-address"})
        with patch.object(routing, "_snapshot", side_effect=disregard_declared_count):
            assert_counts(snapshot, 2)
            assert_counts(snapshot, 4)
            with self.assertRaisesRegex(FetchError, "^malformed-bgp-observation$"):
                observe(malformed_nonmatch, 3)
