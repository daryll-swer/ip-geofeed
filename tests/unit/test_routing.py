"""Offline checks for corroborated RIPEstat routing decisions."""

import unittest
from datetime import UTC, datetime, timedelta
from unittest.mock import Mock

from ip_geofeed.audit import audit
from ip_geofeed.authority.asn import as_number
from ip_geofeed.authority.authorisation import supporting_route
from ip_geofeed.authority.evidence import Evidence
from ip_geofeed.authority.registration import Registration
from ip_geofeed.domain.networks import Network, Span, network
from ip_geofeed.domain.observations import ObservationEvidence
from ip_geofeed.feed.parser import Feed
from ip_geofeed.networking.deadlines import FetchError
from ip_geofeed.networking.transport import Response
from ip_geofeed.results import Check, Finding, Result, decode, encode
from ip_geofeed.routing import Observation, fetch_irr_routes, fetch_observations
from tests.support.fixtures import OBSERVATION_TIME, Timer, response

ASN = 149794
REVISION = "a" * 40
URL = "https://managed.example/feed"
V4 = network("8.8.8.0/24")
V6 = network("2001:4860:11::/48")


def ripe(endpoint: str, data: dict[str, object], *, status_code: object = 200) -> Response:
    return response(
        {
            "status": "ok",
            "status_code": status_code,
            "data_call_name": endpoint,
            "data": {"resource": f"AS{ASN}", **data},
        }
    )


def roa(prefix: str, origin: object, maximum: object) -> dict[str, object]:
    return {"prefix": prefix, "origin": origin, "max_length": maximum}


def validation(route: Network, status: object, *vrps: dict[str, object]) -> Response:
    return ripe(
        "rpki-validation",
        {"prefix": str(route), "status": status, "validating_roas": list(vrps)},
    )


def irr_object(route: Network) -> str:
    kind = "route" if route.version == 4 else "route6"
    return f"% APNIC\n\n{kind}: {route}\norigin: AS{ASN}\nsource: APNIC\n"


class RegistryRouteEdgeTests(unittest.TestCase):
    def test_typed_route_queries_require_a_route_key_in_apnic_objects(self) -> None:
        for route in (V4, V6):
            with self.subTest(route=route):
                transport = Mock()
                budget = Timer().deadline
                transport.whois.return_value = "% APNIC\n%ERROR:101: no entries found\n"
                self.assertEqual(fetch_irr_routes(route, ASN, transport, budget), set())
                valid = irr_object(route)
                transport.whois.return_value = valid
                self.assertEqual(fetch_irr_routes(route, ASN, transport, budget), {route})
                for body in ("% APNIC\n", valid):
                    for source in ("APNIC", "", " ", "# comment"):
                        transport.whois.return_value = f"{body}\nsource: {source}\n"
                        with self.assertRaisesRegex(FetchError, "malformed-whois-route"):
                            fetch_irr_routes(route, ASN, transport, budget)

    def test_less_specific_irr_cannot_cure_conflicting_not_found_observation(self) -> None:
        for parent, observed, row in (
            (V4, network("8.8.8.0/25"), network("8.8.8.0/26")),
            (V6, network("2001:4860:11::/49"), network("2001:4860:11::/50")),
        ):
            for conflict in (False, True):
                with self.subTest(observed=observed, conflict=conflict):
                    transport = Mock()
                    transport.whois.return_value = irr_object(parent)
                    # The foreign VRP revealed by the row lookup conflicts with
                    # the earlier observation only when it also covers its prefix.
                    cover = observed if conflict else row
                    transport.get.side_effect = [
                        validation(observed, "unknown"),
                        validation(row, "invalid_asn", roa(str(cover), "AS0", cover.prefixlen)),
                        validation(parent, "unknown"),
                    ]
                    evidence = Evidence(transport, ASN)
                    timer = Timer()
                    if conflict:
                        with self.assertRaisesRegex(FetchError, "lease-evidence-unavailable"):
                            supporting_route(
                                row, Span.of(parent), (observed,), evidence, timer.deadline
                            )
                    else:
                        self.assertEqual(
                            supporting_route(
                                row, Span.of(parent), (observed,), evidence, timer.deadline
                            ),
                            "irr",
                        )


def audit_route(timer: Timer, route: Network, validation_reply: Response) -> Result:
    transport = Mock()
    transport.get.side_effect = [
        ripe(
            "bgp-state",
            {
                "timestamp": datetime.fromtimestamp(timer.clock.wall(), UTC).isoformat(),
                "nr_routes": 1,
                "bgp_state": [
                    {"target_prefix": str(route), "source_id": "01-8.8.4.4", "path": [210, ASN]}
                ],
            },
        ),
        validation_reply,
        Response(200, f"{route},,,,\r\n".encode("ascii"), {}, URL),
    ]
    evidence = Mock(wraps=Evidence(transport, ASN))
    evidence.transport = transport
    evidence.as_registrant.return_value = "ORG-OWNER"
    registration = Registration(Span.of(route), "ORG-OWNER", (URL,))
    evidence.ranges.return_value = ([registration], registration)
    return audit(Feed({route: ("", "", "", "")}, ()), evidence, timer.deadline)


class RoutingCorroborationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.timer = Timer()
        self.transport = Mock()
        self.evidence = Evidence(self.transport, ASN)

    def test_observation_rejects_count_duplicates_and_noncanonical_order(self) -> None:
        counts = ObservationEvidence(OBSERVATION_TIME, OBSERVATION_TIME, 3, 2, 3, 2)
        for prefixes, error in (
            ((V4,), "observation prefix count mismatch"),
            ((V4, V6, V6), "observation prefix count mismatch"),
            ((V4, V4), "observation prefixes out of order or duplicated"),
            ((V6, V4), "observation prefixes out of order or duplicated"),
            ((network("8.8.8.0/25"), V4), "observation prefixes out of order or duplicated"),
        ):
            with self.subTest(prefixes=prefixes), self.assertRaisesRegex(ValueError, error):
                Observation(prefixes, counts)

    def test_snapshot_requires_present_and_fresh_time(self) -> None:
        stale = OBSERVATION_TIME - timedelta(hours=12, seconds=1)
        for fields, error in (
            ({}, "malformed-bgp-observation"),
            ({"timestamp": stale.isoformat()}, "stale-bgp-observation"),
        ):
            with self.subTest(fields=fields), self.assertRaisesRegex(FetchError, error):
                self.transport.get.return_value = ripe(
                    "bgp-state", {"nr_routes": 0, "bgp_state": [], **fields}
                )
                fetch_observations(ASN, self.transport, self.timer.deadline)

    def test_ris_snapshot_limit_bounds_the_produced_rpki_scope(self) -> None:
        body = b"8.8.8.0/24,,,,\r\n"
        registration = Registration(Span.of(V4), "OWNER", (URL,))
        source = Mock(wraps=self.evidence)
        source.transport = self.transport
        source.as_registrant.return_value = "OWNER"
        source.ranges.return_value = ([registration], registration)
        source.rpki.side_effect = lambda *_: "valid"
        feed = Feed({V4: ("", "", "", "")}, ())
        for count in (29999, 30000, 30001):
            with self.subTest(count=count):
                rows = [
                    {
                        "target_prefix": f"8.10.{i // 256}.{i % 256}/32",
                        "source_id": "01-8.8.4.4",
                        "path": [ASN],
                    }
                    for i in range(count)
                ]
                self.transport.get.side_effect = [
                    ripe(
                        "bgp-state",
                        {
                            "timestamp": OBSERVATION_TIME.isoformat(),
                            "nr_routes": count,
                            "bgp_state": rows,
                        },
                    ),
                    Response(200, body, {}, URL),
                ]
                result = audit(feed, source, self.timer.deadline)
                self.assertEqual(
                    decode(encode(result, "audit", REVISION), "audit", REVISION), result
                )
                if count <= 30000:
                    self.assertEqual(result.checks[2], Check("rpki", count, count))
                    self.assertEqual(result.exit_status, 0)
                else:
                    self.assertEqual(result.checks[2], Check("rpki", None, 0))
                    self.assertEqual(result.findings, (Finding("bgp-unavailable"),))
                    self.assertEqual(result.exit_status, 2)

    def test_asn_accepts_only_supported_nonzero_forms(self) -> None:
        for value in (1, "AS1", "1", 4294967295, "AS4294967295"):
            with self.subTest(value=value):
                self.assertGreater(as_number(value), 0)
        invalid = (True, False, 0, "0", "AS0", 149794.0, 4294967296, "4294967296", "AS 1", "\uff11")
        for invalid_value in invalid:
            with self.subTest(value=invalid_value), self.assertRaises(ValueError):
                as_number(invalid_value)

    def test_as0_is_accepted_only_as_an_exact_roa_origin(self) -> None:
        for origin in (0, "0", "AS0"):
            with self.subTest(origin=origin):
                self.transport.get.return_value = validation(
                    V4, "invalid_asn", roa(str(V4), origin, 24)
                )
                self.evidence.rpki_cache.clear()
                evidence = self.evidence.rpki_evidence(V4, self.timer.deadline)
                self.assertEqual(evidence.state, "invalid-asn")
                self.assertEqual(evidence.vrps[0].origin, 0)
        for invalid_origin in (False, True, 0.0, 149794.0, "AS00", "00"):
            with self.subTest(origin=invalid_origin):
                self.transport.get.return_value = validation(
                    V4, "invalid_asn", roa(str(V4), invalid_origin, 24)
                )
                self.evidence.rpki_cache.clear()
                with self.assertRaisesRegex(FetchError, "malformed-rpki-evidence"):
                    self.evidence.rpki(V4, self.timer.deadline)
                self.assertNotIn(V4, self.evidence.rpki_cache)

    def test_envelope_and_counts_require_json_integers(self) -> None:
        snapshot = {
            "timestamp": datetime.fromtimestamp(self.timer.clock.wall(), UTC).isoformat(),
            "nr_routes": 0,
            "bgp_state": [],
        }
        for status_code in (200.0, "200", True):
            with self.subTest(status_code=status_code):
                self.transport.get.return_value = ripe(
                    "bgp-state", snapshot, status_code=status_code
                )
                with self.assertRaisesRegex(FetchError, "malformed-ripestat-envelope"):
                    self.evidence.observations(self.timer.deadline)
        for count in (0.0, "0", False):
            with self.subTest(count=count):
                self.transport.get.return_value = ripe("bgp-state", dict(snapshot, nr_routes=count))
                with self.assertRaisesRegex(FetchError, "malformed-bgp-observation"):
                    self.evidence.observations(self.timer.deadline)
        for maximum in (24.0, "24", False):
            with self.subTest(maximum=maximum):
                self.transport.get.return_value = validation(
                    V4, "valid", roa(str(V4), ASN, maximum)
                )
                with self.assertRaisesRegex(FetchError, "malformed-rpki-evidence"):
                    self.evidence.rpki(V4, self.timer.deadline)

    def test_contradictory_reason_is_incomplete_and_never_cached(self) -> None:
        foreign = roa("8.8.0.0/16", 15169, 16)
        too_long = roa("8.8.0.0/16", ASN, 16)
        valid = roa(str(V4), ASN, 24)
        for status, vrps in (
            ("invalid_length", (foreign,)),
            ("invalid_asn", (too_long,)),
            ("unknown", (foreign,)),
            ("invalid_asn", ()),
            ("valid", (foreign,)),
            ("invalid_asn", (foreign, too_long, valid)),
            ("valid", (valid, roa(str(V6), ASN, 48))),
        ):
            with self.subTest(status=status, vrps=vrps):
                self.evidence.rpki_cache.clear()
                self.transport.get.return_value = validation(V4, status, *vrps)
                with self.assertRaisesRegex(FetchError, "malformed-rpki-evidence"):
                    self.evidence.rpki(V4, self.timer.deadline)
                self.assertNotIn(V4, self.evidence.rpki_cache)
        self.transport.get.return_value = validation(
            V4, "valid", foreign, too_long, roa(str(V4), "AS0", 24), valid
        )
        self.assertEqual(self.evidence.rpki(V4, self.timer.deadline), "valid")
        calls = self.transport.get.call_count
        self.assertEqual(self.evidence.rpki(V4, self.timer.deadline), "valid")
        self.assertEqual(self.transport.get.call_count, calls)

    def test_mixed_labels_produce_both_failures_in_audit_order(self) -> None:
        for route, block in ((V4, "8.8.0.0/16"), (V6, "2001:4860::/32")):
            for label in ("invalid_asn", "invalid_length"):
                with self.subTest(route=route, label=label):
                    maximum = network(block).prefixlen
                    foreign = roa(block, "AS0", maximum)
                    too_long = roa(block, ASN, maximum)
                    vrps = (foreign, too_long) if label == "invalid_asn" else (too_long, foreign)
                    report = audit_route(self.timer, route, validation(route, label, *vrps))
                    self.assertEqual(report.outcome, "failure")
                    self.assertIn(Finding("rpki-invalid-asn-and-length", route), report.findings)

    def test_bad_lease_evidence_does_not_fall_back_to_irr(self) -> None:
        bad = validation(V4, "invalid_length", roa(str(V4), "AS0", 24))
        self.transport.get.return_value = bad
        self.transport.whois.return_value = (
            "% APNIC\n\nroute: 8.8.8.0/24\norigin: AS149794\nsource: APNIC\n"
        )
        with self.assertRaisesRegex(FetchError, "lease-evidence-unavailable"):
            supporting_route(V4, Span.of(V4), (V4,), self.evidence, self.timer.deadline)
        self.assertNotIn(V4, self.evidence.rpki_cache)
        report = audit_route(self.timer, V4, bad)
        self.assertEqual(report.outcome, "incomplete")
        self.assertIn(Finding("rpki-unavailable", V4), report.findings)

    def test_invalid_supporting_block_beats_irr_only_but_not_independent_validity(self) -> None:
        row = network("8.8.8.1")
        route = network("8.8.8.0/25")
        self.transport.whois.return_value = (
            "% APNIC\n\nroute: 8.8.8.0/25\norigin: AS149794\nsource: APNIC\n"
        )
        for route_reply, expected in (
            (validation(route, "unknown"), "invalid"),
            (validation(route, "valid", roa(str(route), ASN, 25)), "valid"),
        ):
            with self.subTest(expected=expected):
                self.evidence.rpki_cache.clear()
                self.transport.get.side_effect = [
                    validation(row, "invalid_length", roa(str(V4), ASN, 24)),
                    validation(V4, "invalid_asn", roa(str(V4), "AS0", 24)),
                    route_reply,
                ]
                self.assertEqual(
                    supporting_route(row, Span.of(V4), (), self.evidence, self.timer.deadline),
                    expected,
                )

    def test_irr_not_found_conflicts_with_covering_vrp_in_either_lookup_order(self) -> None:
        for block, row in ((V4, network("8.8.8.0/25")), (V6, network("2001:4860:11::/49"))):
            covering = validation(row, "invalid_length", roa(str(block), ASN, block.prefixlen))
            not_found = validation(block, "unknown")
            self.transport.whois.return_value = irr_object(block)
            for observed in ((), (block,)):
                with self.subTest(block=block, observed=observed):
                    self.evidence.rpki_cache.clear()
                    self.transport.get.reset_mock()
                    self.transport.get.side_effect = (
                        [not_found, covering] if observed else [covering, not_found]
                    )
                    with self.assertRaisesRegex(FetchError, "lease-evidence-unavailable"):
                        supporting_route(
                            row, Span.of(block), observed, self.evidence, self.timer.deadline
                        )
                    self.assertEqual(self.transport.get.call_count, 2)

    def test_foreign_vrp_blocks_covered_not_found_but_not_a_parent(self) -> None:
        row = network("8.8.8.0/25")
        self.transport.whois.return_value = irr_object(V4)
        for cover in (V4, row):
            with self.subTest(cover=cover):
                self.evidence.rpki_cache.clear()
                self.transport.get.side_effect = [
                    validation(row, "invalid_asn", roa(str(cover), "AS0", cover.prefixlen)),
                    validation(V4, "unknown"),
                ]
                if cover == V4:
                    with self.assertRaisesRegex(FetchError, "lease-evidence-unavailable"):
                        supporting_route(row, Span.of(V4), (), self.evidence, self.timer.deadline)
                else:
                    self.assertEqual(
                        supporting_route(row, Span.of(V4), (), self.evidence, self.timer.deadline),
                        "irr",
                    )

    def test_covering_vrp_seen_on_supporting_recheck_also_blocks_not_found(self) -> None:
        row = network("8.8.8.1")
        block = network("8.8.8.0/25")
        self.transport.whois.return_value = irr_object(V4)
        self.transport.get.side_effect = [
            validation(row, "invalid_length", roa(str(block), ASN, 25)),
            validation(block, "valid", roa(str(V4), ASN, 25)),
            validation(V4, "unknown"),
        ]
        with self.assertRaisesRegex(FetchError, "lease-evidence-unavailable"):
            supporting_route(row, Span.of(V4), (), self.evidence, self.timer.deadline)

    def test_missing_supporting_payload_requires_independently_valid_evidence(self) -> None:
        row = network("8.8.8.0/30")
        block = network("8.8.8.0/25")
        for parent_status in (None, "unknown", "valid"):
            with self.subTest(parent_status=parent_status):
                self.evidence.rpki_cache.clear()
                replies = [
                    validation(row, "invalid_length", roa(str(block), ASN, 25)),
                    validation(block, "unknown"),
                ]
                if parent_status is None:
                    self.transport.whois.return_value = "% APNIC\n%ERROR:101: no entries found\n"
                else:
                    self.transport.whois.return_value = irr_object(V4)
                    payloads = [roa(str(V4), ASN, 24)] if parent_status == "valid" else []
                    replies.append(validation(V4, parent_status, *payloads))
                self.transport.get.side_effect = replies
                if parent_status == "valid":
                    self.assertEqual(
                        supporting_route(row, Span.of(V4), (), self.evidence, self.timer.deadline),
                        "valid",
                    )
                else:
                    with self.assertRaisesRegex(FetchError, "lease-evidence-unavailable"):
                        supporting_route(row, Span.of(V4), (), self.evidence, self.timer.deadline)

    def test_second_irr_not_found_cannot_mask_a_conflicting_candidate(self) -> None:
        row = network("8.8.8.0/30")
        block = network("8.8.8.0/25")
        self.transport.whois.return_value = f"{irr_object(V4)}\n{irr_object(block)}"
        self.transport.get.side_effect = [
            validation(row, "invalid_asn", roa(str(block), "AS0", 25)),
            validation(V4, "unknown"),
            validation(block, "unknown"),
        ]
        with self.assertRaisesRegex(FetchError, "lease-evidence-unavailable"):
            supporting_route(row, Span.of(V4), (), self.evidence, self.timer.deadline)
