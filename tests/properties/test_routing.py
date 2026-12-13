"""Compare routing evidence with a bounded grid of independent VRP witnesses."""

import unittest
from dataclasses import dataclass
from ipaddress import IPv4Network, IPv6Network, ip_network
from itertools import product
from unittest.mock import Mock
from urllib.parse import parse_qs, urlsplit

from ip_geofeed.authority.evidence import Evidence
from ip_geofeed.networking.deadlines import FetchError
from ip_geofeed.networking.transport import Transport
from tests.support.fixtures import Timer, response

type Route = IPv4Network | IPv6Network
type Payload = tuple[Route, int, int]

ASN = 149794
FOREIGN_ASN = 15169
STATES = {
    "unknown": "not-found",
    "valid": "valid",
    "invalid_asn": "invalid-asn",
    "invalid_length": "invalid-length",
}
ROUTES = tuple(
    map(
        ip_network,
        ("8.8.8.0/24", "8.8.8.128/25", "2001:4860:1234::/48", "2001:4860:1234:8000::/49"),
    )
)


@dataclass(frozen=True)
class Witness:
    supports: str
    prefix: Route
    origin: int
    max_length: int

    def wire(self) -> dict[str, object]:
        return {"prefix": str(self.prefix), "origin": self.origin, "max_length": self.max_length}

    @property
    def payload(self) -> Payload:
        return self.prefix, self.origin, self.max_length


def witnesses(route: Route) -> tuple[Witness, ...]:
    parent = route.supernet()
    length = route.prefixlen
    return (
        Witness("valid", route, ASN, length),
        Witness("valid", parent, ASN, length),
        # A different origin is ineligible even when its length would also be too short.
        Witness("invalid_asn", parent, FOREIGN_ASN, length - 1),
        Witness("invalid_asn", parent, 0, length),
        Witness("invalid_length", parent, ASN, length - 1),
    )


def supported_statuses(rows: tuple[Witness, ...]) -> set[str]:
    # Construction labels each row independently; the oracle never parses or
    # applies the production classifier to network, origin or max-length data.
    labels = {row.supports for row in rows}
    if "valid" in labels:
        return {"valid"}
    return labels or {"unknown"}


def envelope(
    route: Route, status: object, rows: object, *, status_code: object = 200
) -> dict[str, object]:
    return {
        "status": "ok",
        "status_code": status_code,
        "data_call_name": "rpki-validation",
        "data": {
            "resource": f"AS{ASN}",
            "prefix": str(route),
            "status": status,
            "validating_roas": rows,
        },
    }


class RoutingEvidenceProperties(unittest.TestCase):
    def setUp(self) -> None:
        self.timer = Timer()
        self.transport = Mock(spec_set=Transport)

    def test_all_short_lists_agree_with_witnesses_at_the_route_length(self) -> None:
        for route in ROUTES:
            basis = witnesses(route)
            # Ordered lists include all permutations, repetitions and empty evidence.
            for count in range(4):
                for rows in product(basis, repeat=count):
                    self.check_statuses(route, rows)

    def check_statuses(self, route: Route, rows: tuple[Witness, ...]) -> None:
        wire_rows = [row.wire() for row in rows]
        expected = supported_statuses(rows)
        expected_set = {row.payload for row in rows}
        for status, state in STATES.items():
            with self.subTest(route=route, rows=rows, status=status):
                self.transport.get.return_value = response(envelope(route, status, wire_rows))
                evidence = Evidence(self.transport, ASN)
                if status not in expected:
                    with self.assertRaisesRegex(FetchError, "^malformed-rpki-evidence$"):
                        evidence.rpki_evidence(route, self.timer.deadline)
                    continue
                result = evidence.rpki_evidence(route, self.timer.deadline)
                self.assertEqual(
                    result.state, "invalid-asn-and-length" if len(expected) > 1 else state
                )
                self.assertEqual(
                    {(vrp.prefix, vrp.origin, vrp.max_length) for vrp in result.vrps},
                    expected_set,
                )

    def test_as0_wire_representations_are_not_matches(self) -> None:
        for route in ROUTES:
            row = Witness("invalid_asn", route.supernet(), 0, route.prefixlen)
            expected = {row.payload}
            for origin in (0, "0", "AS0"):
                with self.subTest(route=route, origin=origin):
                    self.transport.get.return_value = response(
                        envelope(route, "invalid_asn", [row.wire() | {"origin": origin}])
                    )
                    result = Evidence(self.transport, ASN).rpki_evidence(route, self.timer.deadline)
                    self.assertEqual(result.state, "invalid-asn")
                    self.assertEqual(
                        {(vrp.prefix, vrp.origin, vrp.max_length) for vrp in result.vrps}, expected
                    )

    def test_cache_and_query_distinguish_real_aggregate_and_child_lengths(self) -> None:
        for aggregate, child in ((ROUTES[0], ROUTES[1]), (ROUTES[2], ROUTES[3])):
            with self.subTest(aggregate=aggregate, child=child):
                row = Witness("valid", aggregate, ASN, aggregate.prefixlen).wire()
                self.transport.get.reset_mock()
                self.transport.get.side_effect = [
                    response(envelope(aggregate, "valid", [row])),
                    response(envelope(child, "invalid_length", [row])),
                ]
                evidence = Evidence(self.transport, ASN)
                for route, state in (
                    (aggregate, "valid"),
                    (child, "invalid-length"),
                    (aggregate, "valid"),
                ):
                    self.assertEqual(
                        evidence.rpki_evidence(route, self.timer.deadline).state, state
                    )
                self.assertEqual(
                    [
                        parse_qs(urlsplit(call.args[0]).query)["prefix"]
                        for call in self.transport.get.call_args_list
                    ],
                    [[str(aggregate)], [str(child)]],
                )

    def test_malformed_vrp_is_not_ignored_after_a_match(self) -> None:
        for route in (ROUTES[0], ROUTES[2]):
            match = witnesses(route)[0].wire()
            sibling = next(block for block in route.supernet().subnets() if block != route)
            other_family = ROUTES[2] if route.version == 4 else ROUTES[0]
            bad_fields: tuple[tuple[str, tuple[object, ...]], ...] = (
                ("origin", (False, True, 0.0, float(ASN), None, [], -1, 2**32)),
                (
                    "max_length",
                    (
                        False,
                        float(route.prefixlen),
                        str(route.prefixlen),
                        None,
                        route.prefixlen - 1,
                        route.max_prefixlen + 1,
                    ),
                ),
                (
                    "prefix",
                    (None, True, [], str(sibling), str(other_family), str(next(route.subnets()))),
                ),
            )
            for field, values in bad_fields:
                for value in values:
                    with self.subTest(route=route, field=field, value=value):
                        self.reject(route, "valid", [match, match | {field: value}])
            bad_lists: tuple[object, ...] = (
                None,
                {},
                "not-a-list",
                [match, None],
                [match, {"prefix": str(route)}],
            )
            for rows in bad_lists:
                with self.subTest(route=route, rows=rows):
                    self.reject(route, "valid", rows)

    def test_malformed_labels_and_envelope_numbers_are_not_coerced(self) -> None:
        route = ROUTES[0]
        row = witnesses(route)[0].wire()
        bad_labels: tuple[object, ...] = (False, 0, None, [], {}, "Valid", "invalid")
        for status in bad_labels:
            with self.subTest(status=status):
                self.reject(route, status, [row])
        for code in (200.0, "200", True, None):
            with self.subTest(code=code):
                self.transport.get.return_value = response(
                    envelope(route, "valid", [row], status_code=code)
                )
                with self.assertRaisesRegex(FetchError, "^malformed-ripestat-envelope$"):
                    Evidence(self.transport, ASN).rpki_evidence(route, self.timer.deadline)

    def reject(self, route: Route, status: object, rows: object) -> None:
        self.transport.get.return_value = response(envelope(route, status, rows))
        with self.assertRaisesRegex(FetchError, "^malformed-rpki-evidence$"):
            Evidence(self.transport, ASN).rpki_evidence(route, self.timer.deadline)
