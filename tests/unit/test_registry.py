import json
import unittest
from unittest.mock import Mock

from ip_geofeed.authority.discovery import discover
from ip_geofeed.authority.evidence import Evidence
from ip_geofeed.authority.registration import Registration
from ip_geofeed.domain.networks import Span, network
from ip_geofeed.feed.parser import Feed
from ip_geofeed.networking.deadlines import Clock, Deadline, FetchError
from ip_geofeed.networking.transport import Response, Transport
from ip_geofeed.results import Check, Finding
from ip_geofeed.routing import Rpki, Vrp

_PARENT = "https://parent.example/feed.csv"
_CHILD = "https://child.example/feed.csv"
_DEADLINE = Deadline(Clock(now=lambda: 0.0), 10.0)
_AREA = network("8.8.8.0/24")


def _json(value: dict[str, object]) -> Response:
    return Response(200, json.dumps(value).encode(), {}, "")


def _rdap(first: str, last: str, url: str) -> Response:
    return _json(
        {
            "objectClassName": "ip network",
            "startAddress": first,
            "endAddress": last,
            "entities": [{"handle": "ORG-OWNER", "roles": ["registrant"]}],
            "links": [
                {"value": url, "rel": "geofeed", "href": url, "type": "application/geofeed+csv"}
            ],
        }
    )


class RegistryTests(unittest.TestCase):
    def test_non_cidr_child_crosses_row_boundary_and_overrides_only_its_cell(self) -> None:
        transport = Mock(spec=Transport)
        transport.ports = frozenset()
        transport.get.side_effect = [
            _json(
                {
                    "objectClassName": "autnum",
                    "startAutnum": 149794,
                    "endAutnum": 149794,
                    "entities": [{"handle": "ORG-OWNER", "roles": ["registrant"]}],
                }
            ),
            _rdap("8.8.8.0", "8.8.8.255", _PARENT),
            _rdap("8.8.8.32", "8.8.8.159", _CHILD),
        ]
        transport.whois.side_effect = [
            "% APNIC\n\ninetnum: 8.8.8.0 - 8.8.8.255\n"
            f"org: ORG-OWNER\ngeofeed: {_PARENT}\nsource: APNIC\n",
            "% APNIC\n\ninetnum: 8.8.8.32 - 8.8.8.159\n"
            f"org: ORG-OWNER\ngeofeed: {_CHILD}\nsource: APNIC\n",
        ]
        obs = Mock(side_effect=AssertionError("owned rows must not use BGP"))
        feed = Feed({network("8.8.8.0/25"): ("", "", "", "")}, ())

        result = discover(feed, Evidence(transport, 149794), _DEADLINE, obs)

        self.assertEqual(result.check, Check("authority", 1, 1))
        self.assertEqual(result.urls, frozenset({_PARENT, _CHILD}))
        self.assertEqual(result.findings, ())
        self.assertEqual(
            [call.args[0] for call in transport.whois.call_args_list],
            ["-L -r -T inetnum 8.8.8.0/25", "-M -r -T inetnum 8.8.8.0/24"],
        )
        self.assertEqual(
            [call.args[0] for call in transport.get.call_args_list],
            [
                "https://rdap.apnic.net/autnum/149794",
                "https://rdap.apnic.net/ip/8.8.8.0/25",
                "https://rdap.apnic.net/ip/8.8.8.64/26",
            ],
        )

    def setUp(self) -> None:
        self.evidence = Mock(spec=Evidence)
        self.evidence.transport = Mock(spec=Transport)
        self.evidence.transport.ports = frozenset()
        self.evidence.asn = 149794
        self.evidence.as_registrant.return_value = "OWNER"
        self.feed = Feed({_AREA: ("", "", "", "")}, ())

    def test_owned_reference_absent_is_evaluated_and_warns(self) -> None:
        owned = Registration(Span.of(_AREA), "OWNER", ())
        self.evidence.ranges.return_value = [owned], owned
        obs = Mock(side_effect=AssertionError("owned rows must not use BGP"))

        result = discover(self.feed, self.evidence, _DEADLINE, obs)

        self.assertEqual(result.check, Check("authority", 1, 1))
        self.assertEqual(result.findings, (Finding("owned-reference-undiscoverable", _AREA),))
        self.assertFalse(result.urls)

    def test_foreign_child_does_not_authorise_aggregate_even_with_owned_parent(self) -> None:
        parent = Registration(Span.of(_AREA), "OWNER", (_PARENT,))
        child = Registration(Span.of(network("8.8.8.128/25")), "FOREIGN", (_CHILD,))
        self.evidence.ranges.return_value = [parent, child], parent
        self.evidence.corroborate.return_value = child
        obs = Mock(side_effect=AssertionError("out-of-range lease must not use BGP"))

        result = discover(self.feed, self.evidence, _DEADLINE, obs)

        self.assertEqual(result.check, Check("authority", 1, 1))
        self.assertEqual(result.urls, frozenset({_PARENT}))
        self.assertEqual(result.findings, (Finding("lease-does-not-cover-row", _AREA),))

    def test_dormant_lease_checks_roa_at_actual_supporting_length(self) -> None:
        leased = Registration(Span.of(_AREA), "FOREIGN", (_PARENT,))
        row = network("8.8.8.8")
        self.evidence.ranges.return_value = [leased], leased
        vrp = Vrp(_AREA, 149794, _AREA.prefixlen)
        self.evidence.rpki_evidence.side_effect = [
            Rpki("invalid-length", (vrp,)),
            Rpki("valid", (vrp,)),
        ]

        result = discover(Feed({row: ("", "", "", "")}, ()), self.evidence, _DEADLINE, lambda: ())

        self.assertEqual(result.check, Check("authority", 1, 1))
        self.assertEqual(result.urls, frozenset({_PARENT}))
        self.assertEqual(result.findings, ())
        self.assertEqual(
            [call.args[0] for call in self.evidence.rpki_evidence.call_args_list], [row, _AREA]
        )

    def test_irr_fallback_distinguishes_notfound_invalid_and_unavailable(self) -> None:
        leased = Registration(Span.of(_AREA), "FOREIGN", (_PARENT,))
        self.evidence.ranges.return_value = [leased], leased
        self.evidence.rpki_evidence.return_value = Rpki("not-found", ())
        self.evidence.irr_routes.return_value = {_AREA}
        self.evidence.rpki.side_effect = ["not-found", "invalid-asn", FetchError("opaque")]
        cases: tuple[tuple[str, frozenset[str], int], ...] = (
            ("lease-supported-by-apnic-irr", frozenset({_PARENT}), 1),
            ("lease-invalid", frozenset(), 1),
            ("authority-unavailable", frozenset(), 0),
        )
        for code, urls, count in cases:
            with self.subTest(code=code):
                result = discover(self.feed, self.evidence, _DEADLINE, lambda: (_AREA,))
                self.assertEqual(result.check, Check("authority", 1, count))
                self.assertEqual(result.urls, urls)
                self.assertEqual(result.findings, (Finding(code, _AREA),))
        self.assertEqual(self.evidence.rpki.call_count, 3)

    def test_missing_child_reference_inherits_only_when_child_is_corroborated(self) -> None:
        parent = Registration(Span.of(_AREA), "OWNER", (_PARENT,))
        child = Registration(Span.of(network("8.8.8.128/25")), "OWNER", ())
        self.evidence.ranges.return_value = [parent, child], parent
        self.evidence.corroborate.side_effect = [child, FetchError("private detail")]

        complete = discover(self.feed, self.evidence, _DEADLINE, lambda: None)
        incomplete = discover(self.feed, self.evidence, _DEADLINE, lambda: None)

        self.assertEqual(complete.check, Check("authority", 1, 1))
        self.assertEqual(complete.urls, frozenset({_PARENT}))
        self.assertEqual(incomplete.check, Check("authority", 1, 0))
        self.assertFalse(incomplete.urls)
        self.assertEqual(incomplete.findings, (Finding("authority-unavailable", _AREA),))

    def test_unsafe_specific_reference_is_not_replaced_by_safe_ancestor(self) -> None:
        parent = Registration(Span.of(_AREA), "OWNER", (_PARENT,))
        row = network("8.8.8.8")
        self.evidence.transport.ports = frozenset({("child.example", 8443)})
        for url in (
            "https://user:secret@child.example/feed.csv",
            "https://child.example:8443/feed.csv",
        ):
            with self.subTest(url=url):
                specific = Registration(Span.of(row), "OWNER", (url,))
                self.evidence.ranges.return_value = [parent, specific], specific

                result = discover(
                    Feed({row: ("", "", "", "")}, ()), self.evidence, _DEADLINE, lambda: None
                )

                self.assertFalse(result.urls)
                self.assertEqual(result.check, Check("authority", 1, 0))
                self.assertEqual(result.findings, (Finding("authority-unavailable", row),))
                self.evidence.corroborate.assert_not_called()

    def test_unknown_registry_identity_does_not_default_to_owned(self) -> None:
        unknown = Registration(Span.of(_AREA), None, (_PARENT,))
        self.evidence.ranges.return_value = [unknown], unknown

        result = discover(self.feed, self.evidence, _DEADLINE, lambda: None)

        self.assertFalse(result.urls)
        self.assertEqual(result.check, Check("authority", 1, 0))
        self.assertEqual(result.findings, (Finding("authority-unavailable", _AREA),))
