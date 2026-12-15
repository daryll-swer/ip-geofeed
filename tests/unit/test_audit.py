import unittest
from datetime import UTC, datetime
from unittest.mock import Mock

from ip_geofeed.authority.evidence import Evidence
from ip_geofeed.authority.routing import Observation
from ip_geofeed.domain.networks import Network, network
from ip_geofeed.domain.observations import ObservationEvidence
from ip_geofeed.domain.reports import Report, Work
from ip_geofeed.evidence.validation import validate_report
from ip_geofeed.geofeed.parser import Feed
from ip_geofeed.networking.deadlines import Deadline, FetchError
from ip_geofeed.operations.audit import audit
from tests.support.audit import NO_POLICY, OUTSIDE_UTC, fake_evidence, reg
from tests.support.fixtures import (
    OBSERVATION_TIME,
    Timer,
    complete_work,
    response,
    serialise_fixture,
)


class RoutingTests(unittest.TestCase):
    def setUp(self) -> None:
        self.timer = Timer()
        self.transport = Mock()
        self.evidence = Evidence(self.transport, 149794)
        self.time = datetime.fromtimestamp(self.timer.clock.wall(), UTC).isoformat()

    def ripe(self, endpoint: str, **data: object) -> None:
        self.transport.get.return_value = response(
            {
                "status": "ok",
                "status_code": 200,
                "data_call_name": endpoint,
                "data": {"resource": "149794", **data},
            }
        )

    def test_fresh_empty_origin_is_warning_and_rpki_unevaluated(self) -> None:
        self.ripe("bgp-state", timestamp=self.time, bgp_state=[], nr_routes=0)
        self.assertEqual(self.evidence.observations(self.timer.deadline).prefixes, ())
        evidence = fake_evidence()
        evidence.observations.return_value = Observation(
            (), ObservationEvidence(OBSERVATION_TIME, OBSERVATION_TIME, 0, 0, 0, 0)
        )
        item = reg("8.8.8.0/24")
        evidence.ranges.return_value = ([item], item)
        report = Report("audit")
        audit(
            Feed({network("8.8.8.8"): ("", "", "", "")}, ()),
            NO_POLICY,
            evidence,
            self.timer.deadline,
            report,
        )
        self.assertEqual(report.stages["bgp"].state, "complete")
        self.assertEqual(report.stages["rpki"].reason, "no-observed-routes")
        self.assertIn("no-observed-origin-routes", {item["code"] for item in report.findings})

    def test_distinct_route_plan_keeps_failure_and_unattempted_route_at_deadline(self) -> None:
        revision = "a" * 40
        first, second, third = map(network, ("8.8.8.0/24", "8.8.9.0/24", "8.8.10.0/24"))
        evidence = fake_evidence()
        evidence.observations.return_value = Observation(
            (first, first, second, third),
            ObservationEvidence(OBSERVATION_TIME, OBSERVATION_TIME, 4, 2, 4, 3),
        )

        def rpki(prefix: Network, deadline: Deadline) -> str:
            if prefix == first:
                return "invalid-asn"
            self.timer.sleep(deadline.remaining())
            deadline.remaining()
            raise AssertionError("deadline crossing did not interrupt lookup")

        evidence.rpki.side_effect = rpki
        report = Report("audit", revision)
        complete_work(report, "input")
        audit(Feed({first: ("", "", "", "")}, ()), NO_POLICY, evidence, self.timer.deadline, report)

        assert report.observations is not None
        self.assertEqual(report.observations.prefixes, 3)
        self.assertEqual(report.stages["rpki"].work, Work(3, 2, 1))
        self.assertEqual(report.stages["authority"].work, Work(1, 0, 0))
        self.assertEqual(
            [row["code"] for row in report.findings if row["stage"] == "rpki"],
            ["rpki-invalid-asn", "deadline-exceeded"],
        )
        self.assertEqual(
            validate_report(serialise_fixture(report), "audit", revision), "incomplete"
        )

    def test_bgp_filters_terminal_as_and_validates_freshness_and_entire_path(self) -> None:
        valid = {"target_prefix": "8.8.8.0/24", "source_id": "00-8.8.4.4", "path": [210, 149794]}
        foreign = dict(valid, path=[149794, 123])
        self.ripe("bgp-state", timestamp=self.time, bgp_state=[valid, foreign], nr_routes=2)
        result = self.evidence.observations(self.timer.deadline)
        self.assertEqual(result.prefixes, (network("8.8.8.0/24"),))
        self.assertEqual(result.evidence.matching_paths, 1)
        for time, route, code in (
            (self.time, dict(valid, path=[None, 149794]), "malformed-bgp-observation"),
            ("2020-01-01T01:01:01Z", valid, "stale-bgp-observation"),
            (OUTSIDE_UTC[0], valid, "malformed-bgp-observation"),
            (OUTSIDE_UTC[1], valid, "malformed-bgp-observation"),
        ):
            self.ripe("bgp-state", timestamp=time, bgp_state=[route], nr_routes=1)
            with self.assertRaisesRegex(FetchError, code):
                self.evidence.observations(self.timer.deadline)

    def test_bgp_rejects_reduced_timestamp_and_scoped_peer_literals(self) -> None:
        row = {"target_prefix": "8.8.8.0/24", "source_id": "01-8.8.4.4", "path": [149794]}
        for when, route in (
            (self.time[:16] + "Z", row),
            (self.time, dict(row, source_id="01-fe80::1%eth0")),
        ):
            with self.subTest(when=when, route=route):
                self.ripe("bgp-state", timestamp=when, bgp_state=[route], nr_routes=1)
                with self.assertRaisesRegex(FetchError, "malformed-bgp-observation"):
                    self.evidence.observations(self.timer.deadline)

    def test_bgp_normalises_equivalent_source_times_and_counts_nonorigin_rows(self) -> None:
        self.timer.sleep(0.234567)
        rows = [
            {"target_prefix": "8.8.8.0/24", "source_id": "01-8.8.4.4", "path": [149794]},
            {"target_prefix": "8.8.8.0/24", "source_id": "02-2001:4860::1", "path": [210]},
        ]
        self.ripe(
            "bgp-state",
            timestamp="2026-11-21T17:00:00.123456+01:00",
            query_time="2026-11-21T16:00:00.123456",
            bgp_state=rows,
            nr_routes=2,
        )
        result = self.evidence.observations(self.timer.deadline)
        self.assertEqual(
            result.evidence.document(),
            {
                "scope": "ripe-ris-bgp-state",
                "snapshot_at": "2026-11-21T16:00:00.123456Z",
                "evaluated_at": "2026-11-21T16:00:00.234567Z",
                "snapshot_rows": 2,
                "collectors": 2,
                "matching_paths": 1,
                "prefixes": 1,
            },
        )

    def test_irr_route_with_wrong_address_family_is_malformed(self) -> None:
        self.transport.whois.return_value = (
            "% APNIC\n\nroute: ::808:808/128\norigin: AS149794\nsource: APNIC\n"
        )
        with self.assertRaisesRegex(FetchError, "malformed-whois-route"):
            self.evidence.irr_routes(network("8.8.8.8"), self.timer.deadline)

    def test_rpki_outcomes_and_max_lengths(self) -> None:
        route = network("2001:4860:11::/48")
        for state, roas, expected in (
            ("valid", [("149794", 48)], "valid"),
            ("invalid_asn", [("15169", 48)], "invalid-asn"),
            ("invalid_length", [("149794", 32)], "invalid-length"),
            ("unknown", [], "not-found"),
        ):
            self.evidence.rpki_cache.clear()
            self.ripe(
                "rpki-validation",
                prefix=str(route),
                status=state,
                validating_roas=[
                    {"origin": asn, "prefix": "2001:4860::/32", "max_length": maximum}
                    for asn, maximum in roas
                ],
            )
            self.assertEqual(self.evidence.rpki(route, self.timer.deadline), expected)
        self.evidence.rpki_cache.clear()
        self.ripe("rpki-validation", prefix=str(route), status="valid", validating_roas=[])
        with self.assertRaisesRegex(FetchError, "malformed-rpki-evidence"):
            self.evidence.rpki(route, self.timer.deadline)
