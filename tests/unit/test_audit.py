import unittest
from types import SimpleNamespace
from unittest.mock import Mock, patch

from ip_geofeed.audit import audit
from ip_geofeed.authority.evidence import Evidence
from ip_geofeed.authority.registration import Registration
from ip_geofeed.domain.common import InputError, InputSeverity
from ip_geofeed.domain.networks import Network, Span, network
from ip_geofeed.feed.parser import Feed
from ip_geofeed.networking.deadlines import Clock, Deadline, FetchError
from ip_geofeed.networking.transport import Response, Transport
from ip_geofeed.results import Check, Finding
from ip_geofeed.routing import RpkiState

_URL = "https://publish.example/feed.csv"
_OTHER = "https://extra.example/feed.csv"
_ROW = network("8.8.8.8")
_PREFIX = network("8.8.8.0/24")
_ROUTE = network("2001:4860:11::/48")


class AuditTests(unittest.TestCase):
    def setUp(self) -> None:
        self.evidence = Mock(spec=Evidence)
        self.evidence.transport = Mock(spec=Transport)
        self.evidence.transport.ports = frozenset()
        self.evidence.as_registrant.return_value = "OWNER"
        self.evidence.observations.return_value = SimpleNamespace(prefixes=())
        owned = Registration(Span.of(_PREFIX), "OWNER", (_URL,))
        self.evidence.ranges.return_value = [owned], owned
        self.evidence.transport.get.return_value = Response(200, b"8.8.8.0/24,,,,\r\n", {}, _URL)
        self.feed = Feed({_ROW: ("", "", "", "")}, ())
        self.now = 0.0
        self.deadline = Deadline(Clock(now=lambda: self.now), 10.0)

    def test_checks_distinct_routes_and_urls_not_candidate_membership(self) -> None:
        feed = Feed(dict.fromkeys((_ROW, _PREFIX), ("", "", "", "")), ())
        self.evidence.observations.return_value = SimpleNamespace(
            prefixes=(_ROUTE, _PREFIX, _ROUTE)
        )
        self.evidence.rpki.side_effect = ["not-found", "invalid-asn-and-length"]

        result = audit(feed, self.evidence, self.deadline)

        self.assertEqual(
            result.checks, (Check("authority", 2, 2), Check("feeds", 1, 1), Check("rpki", 2, 2))
        )
        self.assertEqual(
            result.findings,
            (Finding("rpki-not-found", _PREFIX), Finding("rpki-invalid-asn-and-length", _ROUTE)),
        )
        self.assertEqual(result.outcome, "failure")
        self.assertEqual(
            [call.args[0] for call in self.evidence.rpki.call_args_list], [_PREFIX, _ROUTE]
        )
        self.evidence.transport.get.assert_called_once_with(_URL, self.deadline)

    def test_empty_bgp_warns_but_its_count_is_known(self) -> None:
        result = audit(self.feed, self.evidence, self.deadline)

        self.assertEqual(
            result.checks, (Check("authority", 1, 1), Check("feeds", 1, 1), Check("rpki", 0, 0))
        )
        self.assertEqual(result.findings, (Finding("no-observed-origin-routes"),))
        self.assertEqual(result.outcome, "warning")
        self.evidence.rpki.assert_not_called()

    def test_bgp_and_authority_evidence_can_fail_without_blocking_completed_row_urls(self) -> None:
        second = network("8.8.9.0/24")
        first = Registration(Span.of(_PREFIX), "OWNER", (_URL,))
        parent = Registration(Span.of(second), "OWNER", (_OTHER,))
        child = Registration(Span.of(network("8.8.9.128/25")), "OWNER", ())
        self.evidence.observations.side_effect = FetchError("private BGP detail")
        self.evidence.ranges.side_effect = [([first], first), ([parent, child], parent)]
        self.evidence.corroborate.side_effect = OSError("private registry detail")
        feed = Feed(dict.fromkeys((_ROW, second), ("", "", "", "")), ())

        result = audit(feed, self.evidence, self.deadline)

        self.assertEqual(
            result.checks, (Check("authority", 2, 1), Check("feeds", 1, 1), Check("rpki", None, 0))
        )
        self.assertEqual(
            result.findings, (Finding("bgp-unavailable"), Finding("authority-unavailable", second))
        )
        self.assertEqual(result.outcome, "incomplete")
        self.evidence.rpki.assert_not_called()
        self.evidence.transport.get.assert_called_once_with(_URL, self.deadline)

    def test_deadline_preserves_completed_failure_but_never_counts_late_result(self) -> None:
        third = network("2001:4860:12::/48")
        self.evidence.observations.return_value = SimpleNamespace(prefixes=(_PREFIX, _ROUTE, third))

        def validate(route: Network, _: Deadline) -> RpkiState:
            if route == _PREFIX:
                return "invalid-length"
            self.now = self.deadline.end
            return "valid"

        self.evidence.rpki.side_effect = validate

        result = audit(self.feed, self.evidence, self.deadline)

        self.assertEqual(
            result.checks, (Check("authority", 1, 0), Check("feeds", 0, 0), Check("rpki", 3, 1))
        )
        self.assertIn(Finding("rpki-invalid-length", _PREFIX), result.findings)
        self.assertIn(Finding("rpki-unavailable", _ROUTE), result.findings)
        self.assertEqual(self.evidence.rpki.call_count, 2)
        self.evidence.as_registrant.assert_not_called()
        self.evidence.transport.get.assert_not_called()

    def test_conclusive_http_and_lf_failures_are_evaluated(self) -> None:
        for response, code in (
            (Response(404, b"", {}, _URL), "feed-http-status"),
            (Response(200, b"8.8.8.0/24,,,,\n", {}, _URL), "fetched-feed-invalid"),
        ):
            with self.subTest(code=code):
                self.evidence.transport.get.return_value = response
                result = audit(self.feed, self.evidence, self.deadline)
                self.assertIn(Check("feeds", 1, 1), result.checks)
                self.assertEqual(
                    result.findings, (Finding("no-observed-origin-routes"), Finding(code))
                )

    def test_unavailable_feed_does_not_suppress_other_selected_urls(self) -> None:
        second = network("8.8.9.0/24")
        first = Registration(Span.of(_PREFIX), "OWNER", (_OTHER,))
        next_reg = Registration(Span.of(second), "OWNER", (_URL,))
        self.evidence.ranges.side_effect = [([first], first), ([next_reg], next_reg)]
        self.evidence.transport.get.side_effect = [
            FetchError("private fetch detail"),
            Response(200, b"8.8.9.0/24,,,,\r\n", {}, _URL),
        ]

        result = audit(
            Feed(dict.fromkeys((_ROW, second), ("", "", "", "")), ()),
            self.evidence,
            self.deadline,
        )

        self.assertIn(Check("feeds", 2, 1), result.checks)
        self.assertEqual(
            result.findings, (Finding("no-observed-origin-routes"), Finding("feed-unavailable"))
        )
        self.assertEqual(
            [call.args[0] for call in self.evidence.transport.get.call_args_list], [_OTHER, _URL]
        )

    def test_parser_error_class_not_message_controls_completion(self) -> None:
        cases: tuple[tuple[InputSeverity, str, int], ...] = (
            ("failure", "fetched-feed-invalid", 1),
            ("incomplete", "feed-unavailable", 0),
        )
        for severity, code, evaluated in cases:
            with (
                self.subTest(severity=severity),
                patch(
                    "ip_geofeed.audit.parse_feed",
                    side_effect=InputError("identical-private-code", severity=severity),
                ),
            ):
                result = audit(self.feed, self.evidence, self.deadline)
                self.assertIn(Check("feeds", 1, evaluated), result.checks)
                self.assertEqual(
                    result.findings, (Finding("no-observed-origin-routes"), Finding(code))
                )

    def test_parser_warning_codes_deduplicate_without_line_numbers(self) -> None:
        self.evidence.transport.get.return_value = Response(
            200, b"8.8.8.0/24\r\n8.8.9.0/24\r\n", {}, _URL
        )

        result = audit(self.feed, self.evidence, self.deadline)

        self.assertIn(Check("feeds", 1, 1), result.checks)
        self.assertEqual(
            result.findings, (Finding("no-observed-origin-routes"), Finding("omitted-fields"))
        )

    def test_late_parser_rejection_does_not_count_as_a_completed_check(self) -> None:
        def reject(*_: object, **_options: object) -> Feed:
            self.now = self.deadline.end
            raise InputError("invalid-csv")

        with patch("ip_geofeed.audit.parse_feed", side_effect=reject):
            result = audit(self.feed, self.evidence, self.deadline)

        self.assertIn(Check("feeds", 1, 0), result.checks)
        self.assertEqual(
            result.findings, (Finding("no-observed-origin-routes"), Finding("feed-unavailable"))
        )
