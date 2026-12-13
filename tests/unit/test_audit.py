import io
import json
import os
import socket
import unittest
from collections.abc import Callable
from contextlib import redirect_stderr
from datetime import UTC, datetime
from unittest.mock import Mock, patch

from ip_geofeed.authority.authorisation import supporting_route
from ip_geofeed.authority.discovery import Discovery, Selection, discover
from ip_geofeed.authority.evidence import Evidence
from ip_geofeed.authority.registration import (
    Registration,
    merge_reference,
    parse_rdap,
    whois_ranges,
)
from ip_geofeed.authority.routing import Observation, Rpki, Vrp
from ip_geofeed.domain.common import InputError, timestamp
from ip_geofeed.domain.networks import Network, Span, network
from ip_geofeed.domain.observations import ObservationEvidence
from ip_geofeed.domain.policy import Policy
from ip_geofeed.domain.reports import Report, ReportMode, Work
from ip_geofeed.geofeed.parser import Feed
from ip_geofeed.github.ref_channel import END_ENV, FD_ENV, inherited_main_ref
from ip_geofeed.github.reporting import validate_report
from ip_geofeed.networking.deadlines import Deadline, FetchError
from ip_geofeed.networking.transport import Response, Transport
from ip_geofeed.operations.audit import audit, audit_feeds
from ip_geofeed.operations.publication import main
from tests.support import (
    OBSERVATION_TIME,
    Timer,
    complete_discovery,
    complete_work,
    response,
    stale_currency,
)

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


class RegistryTests(unittest.TestCase):
    def test_equal_range_whois_withdrawal_is_not_filtered_before_timestamp_ordering(self) -> None:
        prefix = "8.8.8.0/24"
        older = datetime(2026, 1, 1, tzinfo=UTC)
        newer = datetime(2026, 1, 2, tzinfo=UTC)
        transport = Transport()
        remote = reg(prefix)
        old = reg(prefix, (MANAGED,), updated=older)
        absent = reg(prefix, updated=newer)
        for local in ([old, absent], [absent, old]):
            with self.subTest(local=local):
                self.assertIsNone(merge_reference(remote, local, transport))
                self.assertEqual(merge_reference(reg(prefix, (CHILD,)), local, transport), CHILD)
        self.assertEqual(
            merge_reference(
                remote,
                [reg(prefix, updated=older), reg(prefix, (MANAGED,), updated=newer)],
                transport,
            ),
            MANAGED,
        )
        for update in (None, older):
            with (
                self.subTest(update=update),
                self.assertRaisesRegex(FetchError, "ambiguous-registry-reference"),
            ):
                merge_reference(remote, [old, reg(prefix, updated=update)], transport)

    def test_whois_legacy_remark_requires_the_literal_marker(self) -> None:
        base = "% APNIC\n\ninetnum: 8.8.8.0 - 8.8.8.255\nsource: APNIC\n"
        for marker, expected in (
            ("Geofeed ", (CHILD,)),
            ("geofeed ", ()),
            ("GEOFEED ", ()),
            ("Geofeed\t", ()),
        ):
            with self.subTest(marker=marker):
                text = base + f"remarks: {marker}{CHILD}\n"
                self.assertEqual(whois_ranges(text)[0].urls, expected)
                self.assertEqual(whois_ranges(text + f"geofeed: {MANAGED}\n")[0].urls, (MANAGED,))

    def test_malformed_rdap_links_prevent_whois_fallback(self) -> None:
        prefix = network("8.8.8.0/24")
        base = {
            "objectClassName": "ip network",
            "startAddress": "8.8.8.0",
            "endAddress": "8.8.8.255",
            "entities": [{"handle": "ORG-OWNER", "roles": ["registrant"]}],
        }
        link = {"rel": "alternate", "value": MANAGED, "href": CHILD}
        malformed: list[object] = [None, [], "geofeed", 1, True]
        invalid_values: tuple[object, ...] = (None, [], {}, 1, True, "")
        for field in link:
            malformed.append({key: value for key, value in link.items() if key != field})
            malformed.extend(dict(link, **{field: value}) for value in invalid_values)
        malformed.extend(
            dict(link, rel=rel)
            for rel in (
                " ",
                "\t",
                " geofeed",
                "alternate\t",
                "geo feed",
                "geo\tfeed",
                "geo\nfeed",
                "geo\u00a0feed",
                "geo\x00feed",
                "geo\x1bfeed",
                "geo\x7ffeed",
                "geo\x80feed",
            )
        )
        for row in malformed:
            with self.subTest(row=row):
                transport = Mock()
                transport.get.return_value = response(dict(base, links=[row]))
                transport.whois.return_value = (
                    "inetnum: 8.8.8.0 - 8.8.8.255\norg: ORG-OWNER\n"
                    f"geofeed: {MANAGED}\nsource: APNIC\n"
                )
                with self.assertRaisesRegex(FetchError, "^malformed-rdap-network$"):
                    Evidence(transport, 149794).ranges(prefix, Timer().deadline)
                transport.whois.assert_not_called()

    def test_rdap_unrelated_links_and_absent_references_do_not_hide_geofeed_conflicts(self) -> None:
        prefix = network("8.8.8.0/24")
        base = {
            "objectClassName": "ip network",
            "startAddress": "8.8.8.0",
            "endAddress": "8.8.8.255",
            "entities": [{"handle": "ORG-OWNER", "roles": ["registrant"]}],
        }
        unrelated = {"rel": "https://links.example/custom", "value": MANAGED, "href": "urn:other"}
        unknown_token = dict(unrelated, rel="private-relation")
        transport = fake_evidence().transport
        local = [reg(str(prefix), (MANAGED,))]
        for document in (base, dict(base, links=[]), dict(base, links=[unrelated, unknown_token])):
            remote = parse_rdap(document, prefix)
            self.assertEqual(remote.urls, ())
            self.assertEqual(merge_reference(remote, local, transport), MANAGED)
        geofeed = {"rel": "geofeed", "value": MANAGED, "href": MANAGED}
        other = dict(geofeed, rel="GeOfEeD", href=CHILD, type="application/geofeed+csv")
        with self.assertRaisesRegex(FetchError, "^rdap-whois-reference-conflict$"):
            merge_reference(
                parse_rdap(dict(base, links=[unrelated, other]), prefix), local, transport
            )
        with self.assertRaisesRegex(FetchError, "^ambiguous-registry-reference$"):
            merge_reference(
                parse_rdap(dict(base, links=[unrelated, geofeed, other]), prefix), local, transport
            )

    def test_rdap_extension_advertisement_not_required_and_types(self) -> None:
        prefix = network("8.8.8.0/24")
        base = {
            "objectClassName": "ip network",
            "startAddress": "8.8.8.0",
            "endAddress": "8.8.8.255",
            "entities": [{"handle": "ORG-OWNER", "roles": ["registrant"]}],
            "links": [
                {"value": "https://rdap.example/ip/8.8.8.0/24", "rel": "geofeed", "href": MANAGED}
            ],
        }
        reg_apnic = parse_rdap(base, prefix)
        self.assertTrue(reg_apnic.missing_media)
        self.assertEqual(reg_apnic.urls, (MANAGED,))
        for changed in (
            dict(base, endAddress="8.8.8.127"),
            dict(base, links=[{"rel": "geofeed"}]),
            dict(base, links=[None]),
            dict(base, entities=[None]),
        ):
            with self.assertRaises(FetchError):
                parse_rdap(changed, prefix)

    def test_rpsl_attribute_precedence_and_conflicting_rdap(self) -> None:
        text = (
            "% APNIC service\n\ninetnum: 8.8.8.0 - 8.8.8.255\norg: ORG-OWNER\n"
            f"remarks: Geofeed {CHILD}\ngeofeed: {MANAGED}\nsource: APNIC\n"
        )
        local = whois_ranges(text)
        self.assertEqual(local[0].urls, (MANAGED,))
        transport = fake_evidence().transport
        self.assertEqual(merge_reference(reg("8.8.8.0/24"), local, transport), MANAGED)
        self.assertEqual(whois_ranges("% APNIC service\n%ERROR:101: no entries found\n"), [])
        with self.assertRaisesRegex(FetchError, "rdap-whois-reference-conflict"):
            merge_reference(reg("8.8.8.0/24", (CHILD,)), local, transport)
        with self.assertRaisesRegex(FetchError, "ambiguous-registry-reference"):
            merge_reference(reg("8.8.8.0/24", (MANAGED, CHILD)), [], transport)

    def test_equal_range_conflict_needs_timestamps_on_all_whois_references(self) -> None:
        prefix = "8.8.8.0/24"
        transport = fake_evidence().transport
        remote = reg(prefix)
        older = reg(prefix, (CHILD,), updated=datetime.fromisoformat("2026-01-01T00:00:00Z"))
        newer = reg(prefix, (MANAGED,), updated=datetime.fromisoformat("2026-02-01T00:00:00Z"))

        self.assertEqual(merge_reference(remote, [older, newer], transport), MANAGED)
        with self.assertRaisesRegex(FetchError, "ambiguous-registry-reference"):
            merge_reference(remote, [reg(prefix, (CHILD,)), newer], transport)

    def test_registration_rejects_timestamps_outside_utc_range(self) -> None:
        for value in OUTSIDE_UTC:
            with self.subTest(value=value):
                with self.assertRaisesRegex(ValueError, "^invalid timestamp$"):
                    timestamp(value)
                text = (
                    "% APNIC service\n\ninetnum: 8.8.8.0 - 8.8.8.255\norg: ORG-OWNER\n"
                    f"last-modified: {value}\nsource: APNIC\n"
                )
                with self.assertRaisesRegex(FetchError, "^malformed-whois-registration$"):
                    whois_ranges(text)
        self.assertEqual(timestamp("0001-01-01T14:00:00+14:00"), datetime.min.replace(tzinfo=UTC))

    def test_real_hierarchy_queries_entire_row_and_covering_envelope(self) -> None:
        transport = Mock()
        transport.get.return_value = response(
            {
                "objectClassName": "ip network",
                "startAddress": "8.8.8.0",
                "endAddress": "8.8.8.255",
                "entities": [{"handle": "ORG-OWNER", "roles": ["registrant"]}],
            }
        )
        transport.whois.side_effect = [
            "% APNIC\n\ninetnum: 8.8.8.0 - 8.8.8.255\nsource: APNIC\n",
            "% APNIC\n\ninetnum: 8.8.8.32 - 8.8.8.159\nsource: APNIC\n",
        ]
        evidence = Evidence(transport, 149794)
        records, remote = evidence.ranges(network("8.8.8.0/25"), Timer().deadline)
        self.assertEqual(len(records), 2)
        self.assertEqual(remote.span, Span.of(network("8.8.8.0/24")))
        self.assertEqual(transport.whois.call_args_list[0].args[0], "-L -r -T inetnum 8.8.8.0/25")
        self.assertEqual(transport.whois.call_args_list[1].args[0], "-M -r -T inetnum 8.8.8.0/24")
        self.assertTrue(transport.get.call_args.args[0].endswith("/ip/8.8.8.0/25"))

    def test_more_specific_reference_wins_even_if_parent_broken(self) -> None:
        parent = reg("8.8.8.0/24", ("http://bad.example/feed",))
        child = reg("8.8.8.0/25", (CHILD,))
        evidence = fake_evidence()
        evidence.ranges.return_value = ([child, parent], child)
        report = Report("audit")
        feed = Feed({network("8.8.8.8"): ("US", "", "", "")}, ())
        selection = discover(
            feed,
            NO_POLICY,
            evidence,
            Timer().deadline,
            report,
            lambda: (),
            required=frozenset(feed.rows),
        )
        self.assertEqual(selection.managed, {CHILD})
        evidence.corroborate.assert_not_called()
        self.assertEqual(report.stages["authority"].state, "complete")

    def test_child_without_reference_inherits_and_owned_need_no_routing(self) -> None:
        parent = reg("8.8.8.0/24", (MANAGED,))
        child = reg("8.8.8.0/25")
        evidence = fake_evidence()
        evidence.ranges.return_value = ([child, parent], child)
        evidence.corroborate.return_value = parent
        report = Report("audit")
        feed = Feed({network("8.8.8.8"): ("US", "", "", "")}, ())
        self.assertEqual(
            discover(
                feed,
                NO_POLICY,
                evidence,
                Timer().deadline,
                report,
                lambda: None,
                required=frozenset(feed.rows),
            ).managed,
            {MANAGED},
        )
        evidence.rpki.assert_not_called()
        evidence.ranges.return_value = ([child], child)
        report = Report("audit")
        discover(
            feed,
            NO_POLICY,
            evidence,
            Timer().deadline,
            report,
            lambda: None,
            required=frozenset(feed.rows),
        )
        self.assertEqual(report.stages["authority"].state, "complete")
        self.assertEqual(report.findings[-1]["code"], "owned-reference-undiscoverable")

    def test_delegation_wins_inside_aggregate_and_conflicts_with_explicit_row(self) -> None:
        parent, child = reg("8.8.8.0/24", (MANAGED,)), reg("8.8.8.128/25", (CHILD,), "ORG-LESSEE")
        evidence = fake_evidence()
        evidence.ranges.side_effect = lambda prefix, deadline: (
            ([child, parent], parent if prefix.prefixlen == 24 else child)
        )
        evidence.corroborate.return_value = child
        candidates = {network("8.8.8.0/24"): ("US", "", "", "")}
        policy = Policy((network("8.8.8.128/25"),), frozenset())
        report = Report("audit")
        result = discover(
            Feed(candidates, ()),
            policy,
            evidence,
            Timer().deadline,
            report,
            lambda: (),
            required=frozenset(candidates).union(policy.delegations),
        )
        self.assertEqual(result.managed, {MANAGED})
        self.assertTrue(any(item.url == CHILD and item.delegated for item in result.selected))
        self.assertEqual(report.stages["authority"].state, "complete")
        candidates[policy.delegations[0]] = ("", "", "", "")
        report = Report("audit")
        discover(
            Feed(candidates, ()),
            policy,
            evidence,
            Timer().deadline,
            report,
            lambda: (),
            required=frozenset(candidates),
        )
        self.assertEqual(report.stages["authority"].work, Work(2, 2, 2))
        self.assertIn(
            "explicit-row-in-independent-delegation", {f["code"] for f in report.findings}
        )

    def test_unknown_registration_identity_has_no_owned_default(self) -> None:
        evidence = fake_evidence()
        item = reg("8.8.8.0/24", (), None)
        evidence.ranges.return_value = ([item], item)
        report = Report("audit")
        discover(
            Feed({network("8.8.8.8"): ("", "", "", "")}, ()),
            NO_POLICY,
            evidence,
            Timer().deadline,
            report,
            lambda: (),
            required=frozenset({network("8.8.8.8")}),
        )
        self.assertEqual(report.stages["authority"].state, "incomplete")

    def test_eligible_dormant_roa_and_ineligible_parent_or_sibling(self) -> None:
        for geo, block, parent, sibling in (
            ("8.8.8.1", "8.8.8.0/24", "8.8.8.0/23", "8.8.9.0/24"),
            ("2001:4860:11::/64", "2001:4860:11::/48", "2001:4860:10::/47", "2001:4860:10::/48"),
        ):
            with self.subTest(geo=geo):
                lease = Span.of(network(block))
                vrp = Vrp(network(block), 149794, network(block).prefixlen)
                evidence = fake_evidence()

                def rpki_for(
                    candidate: Network, _: object, vrp: Vrp = vrp, lease: Span = lease
                ) -> Rpki:
                    if candidate == vrp.prefix:
                        return Rpki("valid", (vrp,))
                    if lease.covers(Span.of(candidate)):
                        return Rpki("invalid-length", (vrp,))
                    return Rpki("not-found", ())

                evidence.rpki_evidence.side_effect = rpki_for
                evidence.irr_routes.return_value = set()
                self.assertEqual(
                    supporting_route(network(geo), lease, (), evidence, Timer().deadline), "valid"
                )
                for rejected in (parent, sibling):
                    self.assertEqual(
                        supporting_route(network(rejected), lease, (), evidence, Timer().deadline),
                        "no-route",
                    )
                self.assertFalse(evidence.rpki.called)

    def test_lease_candidates_in_other_address_family_are_ignored(self) -> None:
        row = network("8.8.8.8")
        lease = Span.of(network("8.8.8.0/24"))
        # This IPv6 address has the same integer value as the IPv4 address.
        other = network("::808:808")
        evidence = fake_evidence()
        evidence.rpki_evidence.return_value = Rpki("not-found", (Vrp(other, 149794, 128),))
        evidence.irr_routes.return_value = {other}

        result = supporting_route(row, lease, (other,), evidence, Timer().deadline)

        self.assertEqual(result, "no-route")
        evidence.rpki.assert_not_called()
        evidence.rpki_evidence.assert_called_once()

    def test_irr_fallback_only_on_notfound_not_unavailable_or_invalid(self) -> None:
        row, route = network("8.8.8.8"), network("8.8.8.0/24")
        lease = Span.of(route)
        evidence = fake_evidence()
        evidence.rpki_evidence.return_value = Rpki("not-found", ())
        evidence.irr_routes.return_value = {route}
        evidence.rpki.return_value = "not-found"
        self.assertEqual(supporting_route(row, lease, (route,), evidence, Timer().deadline), "irr")
        for invalid in ("invalid-asn", "invalid-length"):
            evidence.rpki.return_value = invalid
            self.assertEqual(
                supporting_route(row, lease, (route,), evidence, Timer().deadline), "invalid"
            )
        evidence.rpki.reset_mock()
        evidence.rpki.side_effect = FetchError("api-unavailable")
        with self.assertRaisesRegex(FetchError, "lease-evidence-unavailable"):
            supporting_route(row, lease, (route,), evidence, Timer().deadline)
        evidence.rpki.assert_called_once()

    def test_audit_does_not_require_candidate_to_exist_and_classifies_lf(self) -> None:
        candidate = network("8.8.8.9")
        parent = Span.of(network("8.8.8.0/24"))
        transport = Mock()
        for delegated, ending, wanted in (
            (False, b"\r\n", "pass"),
            (False, b"\n", "failure"),
            (True, b"\n", "warning"),
        ):
            with self.subTest(delegated=delegated, ending=ending):
                transport.get.return_value = Response(200, b"8.8.8.0/24,,,," + ending, {}, MANAGED)
                report = Report("audit")
                complete_discovery(report, 1, int(not delegated))
                audit_feeds(
                    Discovery(
                        (Selection(candidate, Span.of(candidate), parent, MANAGED, delegated),)
                    ),
                    transport,
                    Timer().deadline,
                    report,
                )
                self.assertEqual(report.stages["feeds"].state, "complete")
                self.assertEqual(
                    [item["severity"] for item in report.findings if item["stage"] == "feeds"],
                    [] if wanted == "pass" else [wanted],
                )
                if not delegated and ending == b"\n":
                    self.assertIn(
                        "fetched-publication-requires-crlf",
                        {finding["code"] for finding in report.findings},
                    )

    def test_fetched_feed_severity_is_not_inferred_from_finding_code(self) -> None:
        prefix = network("8.8.8.0/24")
        span = Span.of(prefix)
        selection = Discovery((Selection(prefix, span, span, MANAGED, False),))
        transport = Mock()
        transport.get.return_value = Response(200, b"", {}, MANAGED)
        for error in (
            InputError("synthetic-limit"),
            InputError("synthetic-unavailable", severity="incomplete"),
        ):
            with (
                self.subTest(error=error),
                patch("ip_geofeed.operations.audit.parse_feed", side_effect=error),
                patch.object(InputError, "__str__", return_value="Line 1: cannot check record"),
            ):
                report = Report("audit")
                complete_discovery(report)
                audit_feeds(selection, transport, Timer().deadline, report)
            self.assertEqual(
                report.stages["feeds"].work.evaluated, int(error.severity == "failure")
            )
            self.assertEqual(report.findings[0]["severity"], error.severity)
            self.assertEqual(report.findings[0]["code"], f"fetched-{error.code}")

    def test_audit_checks_completed_prefix_urls_when_bgp_and_later_registry_cell_fail(self) -> None:
        revision = "a" * 40
        prefixes = ("8.8.8.0/24", "8.8.9.0/24")
        first = reg(prefixes[0], (MANAGED,))
        second = reg(prefixes[1], (CHILD,))
        child = reg("8.8.9.128/25")
        evidence = fake_evidence()
        evidence.observations.side_effect = FetchError("bgp-unavailable")
        evidence.ranges.side_effect = [([first], first), ([second, child], second)]
        evidence.corroborate.side_effect = FetchError("registry-unavailable")
        evidence.transport.get.return_value = Response(200, b"8.8.8.0/24,,,,\r\n", {}, MANAGED)
        report = Report("audit", revision)
        complete_work(report, "input")
        feed = Feed(dict.fromkeys(map(network, prefixes), ("", "", "", "")), ())

        timer = Timer()
        audit(feed, NO_POLICY, evidence, timer.deadline, report)

        evidence.rpki.assert_not_called()
        evidence.transport.get.assert_called_once_with(MANAGED, timer.deadline)
        self.assertEqual(report.stages["rpki"].work, Work(None, 0, 0))
        self.assertEqual(report.stages["authority"].work, Work(2, 2, 1))
        self.assertEqual(report.stages["feeds"].work, Work(1, 1, 1))
        self.assertEqual(report.document()["discovery"], {"selected_urls": 1, "managed_urls": 1})
        self.assertEqual(validate_report(report.serialise(), "audit", revision), "incomplete")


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

        self.assertEqual(report.observations["prefixes"], 3)
        self.assertEqual(report.stages["rpki"].work, Work(3, 2, 1))
        self.assertEqual(report.stages["authority"].work, Work(1, 0, 0))
        self.assertEqual(
            [row["code"] for row in report.findings if row["stage"] == "rpki"],
            ["rpki-invalid-asn", "deadline-exceeded"],
        )
        self.assertEqual(validate_report(report.serialise(), "audit", revision), "incomplete")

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


class AuthorityCommandTests(unittest.TestCase):
    command = "ip_geofeed.operations.publication"
    revision = "a" * 40
    raw = b"8.8.8.0/24,US,,,\r\n"
    policy_raw = b'{"version":1,"delegations":[],"https_ports":[]}'

    def test_positive_bgp_without_rpki_exits_incomplete_despite_unrelated_warning(self) -> None:
        def interrupted_audit(
            _feed: Feed, _policy: Policy, _evidence: Evidence, _deadline: Deadline, report: Report
        ) -> None:
            report.observations = ObservationEvidence(
                OBSERVATION_TIME, OBSERVATION_TIME, 1, 1, 1, 1
            ).document()
            complete_work(report, "bgp")
            report.add("input", "warning", "input-warning")

        with (
            patch(f"{self.command}.load_policy", return_value=NO_POLICY),
            patch(f"{self.command}.read_bounded", return_value=self.raw),
            patch(f"{self.command}.Transport"),
            patch(f"{self.command}.audit", side_effect=interrupted_audit),
            patch("builtins.print") as output,
        ):
            status = main("audit", ["--revision", self.revision])
        self.assertEqual(status, 2)
        raw = output.call_args.args[0]
        document = json.loads(raw)
        self.assertEqual(document["version"], 3)
        self.assertEqual(document["stages"]["rpki"]["state"], "incomplete")
        self.assertIn(
            {"stage": "input", "severity": "warning", "code": "input-warning"}, document["findings"]
        )
        self.assertEqual(validate_report(raw, "audit", self.revision), "incomplete")

    def test_audit_defaults_and_report_contract(self) -> None:
        with (
            patch(f"{self.command}.load_policy", return_value=NO_POLICY),
            patch(f"{self.command}.read_bounded", return_value=self.raw),
            patch(f"{self.command}.Transport"),
            patch(f"{self.command}.audit") as audit_call,
            patch("builtins.print") as output,
        ):
            self.assertEqual(main("audit", []), 2)
        self.assertEqual(audit_call.call_args.args[2].asn, 149794)
        document = json.loads(output.call_args.args[0])
        self.assertEqual(
            (document["version"], document["mode"], document["outcome"]), (3, "audit", "incomplete")
        )
        self.assertEqual(document["stages"]["input"]["state"], "complete")

    def test_publication_defaults_and_forwards_superseded_outcome(self) -> None:
        def verify(
            raw: bytes,
            _: object,
            current: Callable[[Deadline], bool],
            transport: object,
            deadline: Deadline,
            report: Report,
            *,
            final_currency: Callable[[Deadline], bool] | None,
        ) -> None:
            self.assertEqual(raw, self.raw)
            self.assertIs(transport, client.return_value)
            self.assertFalse(current(deadline))
            self.assertIsNone(final_currency)
            stale_currency(report)

        with (
            patch(f"{self.command}.read_policy", return_value=self.policy_raw),
            patch(f"{self.command}.read_bounded", return_value=self.raw),
            patch(f"{self.command}.require_accepted_inputs") as accepted,
            patch(f"{self.command}.Transport") as client,
            patch(f"{self.command}.current_main", return_value=False) as currency,
            patch(f"{self.command}.verify_publication", side_effect=verify),
            patch("builtins.print") as output,
        ):
            self.assertEqual(main("publication", ["--revision", self.revision]), 3)
        accepted.assert_called_once_with(self.revision, self.raw, self.policy_raw)
        self.assertEqual(
            currency.call_args.args[:3],
            (client.return_value, "daryll-swer/ip-geofeed", self.revision),
        )
        document = json.loads(output.call_args.args[0])
        self.assertEqual((document["mode"], document["outcome"]), ("publication", "superseded"))

    def test_broken_ci_channel_does_not_fall_back_to_anonymous_currency(self) -> None:
        for env in ({FD_ENV: "-1"}, {END_ENV: "nan"}, {FD_ENV: "2", END_ENV: "100"}):
            with (
                self.subTest(env=env),
                patch.dict(os.environ, env, clear=True),
                patch(f"{self.command}.read_policy", return_value=self.policy_raw),
                patch(f"{self.command}.read_bounded", return_value=self.raw),
                patch(f"{self.command}.require_accepted_inputs"),
                patch(f"{self.command}.Transport"),
                patch(f"{self.command}.current_main") as anonymous,
                patch(f"{self.command}._discover_publication") as discovery,
                patch("builtins.print") as output,
            ):
                status = main("publication", ["--revision", self.revision])
            anonymous.assert_not_called()
            discovery.assert_not_called()
            self.assertEqual(status, 2)
            raw = output.call_args.args[0]
            self.assertEqual(validate_report(raw, "publication", self.revision), "incomplete")
            self.assertIn("main-reference-ipc-unavailable", raw)

    def test_inherited_connector_bounds_and_consumes_private_environment(self) -> None:
        for reply, expected in (
            (b"+", True),
            (b"-", False),
            (b"+other", None),
            (b"!", None),
            (b"", None),
        ):
            with self.subTest(reply=reply):
                original, parent = socket.socketpair()
                with original, parent:
                    fd = os.dup(original.fileno())
                    if reply:
                        parent.sendall(reply)
                    parent.shutdown(socket.SHUT_WR)
                    timer = Timer(100)
                    with (
                        patch.dict(os.environ, {FD_ENV: str(fd), END_ENV: "55"}, clear=True),
                        inherited_main_ref(timer.deadline) as (budget, reference),
                    ):
                        self.assertIsNotNone(reference)
                        assert reference is not None
                        self.assertEqual(budget.end, 55)
                        self.assertNotIn(FD_ENV, os.environ)
                        self.assertNotIn(END_ENV, os.environ)
                        self.assertFalse(os.get_inheritable(fd))
                        if expected is None:
                            with self.assertRaisesRegex(
                                FetchError, "main-reference-(ipc-)?unavailable"
                            ):
                                reference.final(budget)
                        else:
                            self.assertIs(reference.final(budget), expected)
                        self.assertEqual(parent.recv(2), b"F")
                    with self.assertRaises(OSError):
                        os.fstat(fd)

    def test_publication_rejects_missing_revision_and_old_mode_option(self) -> None:
        cases: tuple[tuple[ReportMode, list[str]], ...] = (
            ("publication", []),
            ("audit", ["--mode", "audit"]),
            ("audit", ["--json-report=report.json"]),
            ("publication", ["--revision", self.revision, "--json-rep=report.json"]),
        )
        for mode, argv in cases:
            with (
                self.subTest(mode=mode, argv=argv),
                redirect_stderr(io.StringIO()),
                patch(f"{self.command}.Transport") as client,
                patch("builtins.print") as output,
                self.assertRaises(SystemExit) as exit_status,
            ):
                main(mode, argv)
            self.assertEqual(exit_status.exception.code, 2)
            client.assert_not_called()
            output.assert_not_called()

    def test_typed_input_errors_stop_before_creating_transport(self) -> None:
        for error in (
            InputError("policy-unavailable", severity="incomplete"),
            InputError("invalid-policy"),
            InputError("synthetic-limit"),
        ):
            with (
                self.subTest(error=error),
                patch(f"{self.command}.load_policy", side_effect=error),
                patch(f"{self.command}.Transport") as client,
                patch("builtins.print") as output,
            ):
                self.assertEqual(main("audit", []), {"failure": 1, "incomplete": 2}[error.severity])
            client.assert_not_called()
            output.assert_called_once()
            document = json.loads(output.call_args.args[0])
            self.assertEqual(document["outcome"], error.severity)
            self.assertEqual(
                document["findings"],
                [{"stage": "input", "severity": error.severity, "code": error.code}],
            )

    def test_unavailable_accepted_blob_is_incomplete_before_transport(self) -> None:
        with (
            patch(f"{self.command}.read_policy", return_value=self.policy_raw),
            patch(f"{self.command}.read_bounded", return_value=self.raw),
            patch(
                f"{self.command}.require_accepted_inputs",
                side_effect=InputError("accepted-feed-unavailable", severity="incomplete"),
            ),
            patch(f"{self.command}.Transport") as client,
            patch("builtins.print") as output,
        ):
            self.assertEqual(main("publication", ["--revision", self.revision]), 2)
        client.assert_not_called()
        output.assert_called_once()
        document = json.loads(output.call_args.args[0])
        self.assertEqual(document["outcome"], "incomplete")
        self.assertEqual(document["stages"]["currency"]["reason"], "unreadable-input")

    def test_publication_byte_mismatch_fails_locally_before_transport(self) -> None:
        with (
            patch(f"{self.command}.read_policy", return_value=self.policy_raw),
            patch(f"{self.command}.read_bounded", return_value=self.raw),
            patch(
                f"{self.command}.require_accepted_inputs",
                side_effect=InputError("candidate-not-accepted-revision"),
            ),
            patch(f"{self.command}.Transport") as client,
            patch("builtins.print") as output,
        ):
            self.assertEqual(main("publication", ["--revision", self.revision]), 1)
        client.assert_not_called()
        document = json.loads(output.call_args.args[0])
        self.assertEqual(document["stages"]["input"]["state"], "complete")
        self.assertEqual(document["findings"][0]["code"], "candidate-not-accepted-revision")
