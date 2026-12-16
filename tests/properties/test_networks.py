"""Deterministic properties for address partitions, leases and route evidence."""

import random
import unittest
from collections.abc import Iterator
from datetime import UTC, datetime
from unittest.mock import ANY, Mock

from ip_geofeed.authority.authorisation import supporting_route
from ip_geofeed.authority.discovery import partition
from ip_geofeed.authority.evidence import Evidence
from ip_geofeed.domain.networks import Network, Span, network
from ip_geofeed.routing import Rpki
from tests.support.fixtures import Timer, response

ASN = 149794


def subnets(prefix: Network, extra: int) -> Iterator[Network]:
    return prefix.subnets(prefixlen_diff=extra)


def within(inner: Network, outer: Network) -> bool:
    return inner.network_address in outer and inner.broadcast_address in outer


def ripe(endpoint: str, **data: object) -> object:
    return {
        "status": "ok",
        "status_code": 200,
        "data_call_name": endpoint,
        "data": {"resource": str(ASN), **data},
    }


class NetworkProperties(unittest.TestCase):
    def test_partitions_cover_every_address_and_respect_all_boundaries(self) -> None:
        rng = random.Random(149794)  # noqa: S311 - deterministic test data, not security randomness
        for version, bits in ((4, 32), (6, 128)):
            for first in (0, (1 << (bits - 1)), (1 << bits) - 256):
                area = Span(version, first, first + 255)
                for _ in range(100):
                    boundaries = [
                        Span(version, *sorted(rng.sample(range(first, first + 256), 2)))
                        for _ in range(20)
                    ]
                    other_version = 6 if version == 4 else 4
                    result = partition(area, boundaries)
                    self.assertEqual(
                        result,
                        partition(
                            area, [Span(other_version, first + 1, first + 2), *reversed(boundaries)]
                        ),
                    )
                    self.assertEqual(
                        [addr for part in result for addr in range(part.first, part.last + 1)],
                        list(range(first, first + 256)),
                    )
                    for part in result:
                        self.assertEqual(part.version, version)
                        self.assertTrue(
                            all(
                                not part.overlaps(bound) or bound.covers(part)
                                for bound in boundaries
                            )
                        )

    def test_observed_and_irr_authorisation_never_escape_the_lease(self) -> None:
        for lease in (network("8.8.8.0/24"), network("2001:4860:11::/48")):
            parent: Network = lease.supernet()
            sibling = next(block for block in subnets(parent, 1) if block != lease)
            partitions = list(subnets(lease, 2))
            for inside in partitions:
                for row in (*subnets(inside, 2), lease, sibling):
                    self._check_lease(row, lease, [lease, parent, sibling, *partitions])

    def _check_lease(self, row: Network, lease: Network, routes: list[Network]) -> None:
        for route in routes:
            for source in ("observed", "irr"):
                with self.subTest(row=row, lease=lease, route=route, source=source):
                    eligible = within(row, route) and within(route, lease)
                    evidence = Mock(spec=Evidence)
                    evidence.asn = ASN
                    evidence.rpki_evidence.return_value = Rpki("not-found", ())
                    evidence.rpki.return_value = "valid" if source == "observed" else "not-found"
                    evidence.irr_routes.return_value = {route} if source == "irr" else set()
                    result = supporting_route(
                        row,
                        Span.of(lease),
                        (route,) if source == "observed" else (),
                        evidence,
                        Timer().deadline,
                    )
                    authorised = "valid" if source == "observed" else "irr"
                    self.assertEqual(result, authorised if eligible else "no-route")
                    if eligible:
                        evidence.rpki.assert_called_once_with(route, ANY)
                    else:
                        evidence.rpki.assert_not_called()

    def test_bgp_keeps_only_terminal_origins_at_actual_route_lengths(self) -> None:
        rng = random.Random(8805)  # noqa: S311 - deterministic test data, not security randomness
        timer = Timer()
        transport = Mock()
        evidence = Evidence(transport, ASN)
        when = datetime.fromtimestamp(timer.clock.wall(), UTC).isoformat()
        paths: list[list[int | str]] = [[210, ASN], [ASN, 210], [ASN, "{210,149794}"]]
        routes = [
            route
            for aggregate in (
                network("8.8.8.0/24"),
                network("10.0.0.0/24"),
                network("2001:4860:11::/48"),
            )
            for route in (aggregate, *subnets(aggregate, 2))
        ]
        for _ in range(30):
            matching: list[Network] = []
            snapshot: list[dict[str, object]] = []
            for route in routes:
                for source_id in ("01-8.8.4.4", "02-2001:4860::1"):
                    path = rng.choice(paths)
                    snapshot.append(
                        {"path": path, "target_prefix": str(route), "source_id": source_id}
                    )
                    if path[-1] == ASN:
                        matching.append(route)
            rng.shuffle(snapshot)
            transport.get.return_value = response(
                ripe("bgp-state", timestamp=when, bgp_state=snapshot, nr_routes=len(snapshot))
            )
            result = evidence.observations(timer.deadline)
            # The fixture is in numeric family/address/length order, unlike the wire rows.
            self.assertEqual(result.prefixes, tuple(route for route in routes if route in matching))
            self.assertEqual(result.evidence.matching_paths, len(matching))
            self.assertEqual(result.evidence.collectors, 2)
            self.assertEqual(result.evidence.snapshot_rows, len(snapshot))

    def test_rpki_evaluates_each_route_at_its_own_length(self) -> None:
        timer = Timer()
        transport = Mock()
        for block in (network("8.8.8.0/24"), network("2001:4860:11::/48")):
            for extra in range(5):
                route = block if extra == 0 else next(subnets(block, extra))
                for maximum in range(block.prefixlen, block.prefixlen + 5):
                    valid = route.prefixlen <= maximum
                    transport.get.return_value = response(
                        ripe(
                            "rpki-validation",
                            prefix=str(route),
                            status="valid" if valid else "invalid_length",
                            validating_roas=[
                                {"origin": ASN, "prefix": str(block), "max_length": maximum}
                            ],
                        )
                    )
                    self.assertEqual(
                        Evidence(transport, ASN).rpki(route, timer.deadline),
                        "valid" if valid else "invalid-length",
                    )
