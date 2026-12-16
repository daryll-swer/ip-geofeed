import json
import unittest
from unittest.mock import Mock, patch

from ip_geofeed.authority.discovery import discover
from ip_geofeed.authority.evidence import Evidence
from ip_geofeed.authority.registration import Registration
from ip_geofeed.domain.networks import Network, Span, network
from ip_geofeed.feed.parser import Feed, parse_feed
from ip_geofeed.networking.deadlines import Clock, Deadline, FetchError
from ip_geofeed.networking.transport import Response, Transport
from ip_geofeed.results import Check, Finding, Result, decode, encode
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

    def test_direct_discovery_never_reports_unrepresentable_authority_scope(self) -> None:
        def ranges(prefix: Network, _: Deadline) -> tuple[list[Registration], Registration]:
            record = Registration(Span.of(prefix), "OWNER", (_PARENT,))
            return [record], record

        for count in (1023, 1024, 1025):
            with self.subTest(count=count):
                self.evidence.reset_mock()
                self.evidence.ranges.side_effect = ranges
                raw = "".join(f"8.9.{i // 256}.{i % 256}/32,,,,\r\n" for i in range(count))
                result = discover(
                    parse_feed(raw.encode(), own=True), self.evidence, _DEADLINE, lambda: None
                )
                if count <= 1024:
                    self.assertEqual(result.check, Check("authority", count, count))
                    self.assertEqual(result.urls, frozenset({_PARENT}))
                    self.assertEqual(result.findings, ())
                    self.assertEqual(self.evidence.ranges.call_count, count)
                else:
                    self.assertEqual(result.check, Check("authority", None, 0))
                    self.assertFalse(result.urls)
                    self.assertEqual(result.findings, (Finding("registry-query-count-limit"),))
                    self.assertEqual(self.evidence.mock_calls, [])
                revision = "a" * 40
                handoff = Result(
                    (result.check, Check("feeds", len(result.urls), len(result.urls))),
                    result.findings,
                )
                self.assertEqual(
                    decode(encode(handoff, "publication", revision), "publication", revision),
                    handoff,
                )

    def test_row_and_global_url_limits_discard_the_entire_overflowing_row(self) -> None:
        urls = [f"https://feeds.example/{i}" for i in range(4097)]
        owned = Registration(Span.of(_AREA), "OWNER", ())
        self.evidence.ranges.return_value = [owned], owned
        second = network("9.9.9.0/24")
        two_rows = Feed({**self.feed.rows, second: ("", "", "", "")}, ())
        for count in (4095, 4096, 4097):
            # Supply distinct cell references without creating thousands of registry ranges.
            with (
                self.subTest(count=count, scope="row"),
                patch(
                    "ip_geofeed.authority.discovery.partition", return_value=[owned.span] * count
                ),
                patch("ip_geofeed.authority.discovery._Row._cell", side_effect=urls[:count]),
            ):
                result = discover(self.feed, self.evidence, _DEADLINE, lambda: None)
                if count > 4096:
                    self.assertEqual(result.check, Check("authority", 1, 0))
                    self.assertEqual(result.findings, (Finding("registry-selection-limit", _AREA),))
                    self.assertFalse(result.urls)
                else:
                    self.assertEqual(result.check, Check("authority", 1, 1))
                    self.assertEqual(result.urls, frozenset(urls[:count]))
                    self.assertEqual(result.findings, ())

            # The second row is small and overlaps the first; only distinct URLs count.
            first = set(urls[:4094])
            with (
                self.subTest(count=count, scope="global"),
                patch(
                    "ip_geofeed.authority.discovery._Row.select",
                    side_effect=[first, set(urls[4093:count])],
                ),
            ):
                result = discover(two_rows, self.evidence, _DEADLINE, lambda: None)
                if count > 4096:
                    self.assertEqual(result.check, Check("authority", 2, 1))
                    self.assertEqual(
                        result.findings, (Finding("registry-selection-limit", second),)
                    )
                    self.assertEqual(result.urls, first)
                else:
                    self.assertEqual(result.check, Check("authority", 2, 2))
                    self.assertEqual(result.urls, frozenset(urls[:count]))
                    self.assertEqual(result.findings, ())

    def test_ordinary_registry_errors_have_generic_public_diagnostics(self) -> None:
        for error in (FetchError("registry-selection-limit"), OSError("private path")):
            for stage, prefix in (("as_registrant", None), ("ranges", _AREA)):
                with self.subTest(error=type(error).__name__, stage=stage):
                    operation = getattr(self.evidence, stage)
                    operation.side_effect = error
                    result = discover(self.feed, self.evidence, _DEADLINE, lambda: None)
                    operation.side_effect = None
                    self.assertEqual(result.check, Check("authority", 1, 0))
                    self.assertFalse(result.urls)
                    self.assertEqual(result.findings, (Finding("authority-unavailable", prefix),))

    def test_late_cell_error_retains_conclusive_findings_but_no_partial_urls(self) -> None:
        first = Registration(Span.of(network("8.8.8.0/26")), "OWNER", (_CHILD,))
        missing = Registration(Span.of(_AREA), "OWNER", ())
        late = Registration(Span.of(network("8.8.8.128/25")), "OWNER", (_PARENT,))
        self.evidence.ranges.return_value = [first, missing, late], missing
        self.evidence.corroborate.side_effect = [first, OSError("private path")]

        result = discover(self.feed, self.evidence, _DEADLINE, lambda: None)

        self.assertEqual(result.check, Check("authority", 1, 0))
        self.assertFalse(result.urls)
        self.assertEqual(
            result.findings,
            (
                Finding("owned-reference-undiscoverable", _AREA),
                Finding("authority-unavailable", _AREA),
            ),
        )
