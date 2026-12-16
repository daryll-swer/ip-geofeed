import unittest
from datetime import UTC, datetime
from itertools import product
from unittest.mock import Mock, patch

from ip_geofeed.authority.authorisation import supporting_route
from ip_geofeed.authority.discovery import Discovery, Selection, discover
from ip_geofeed.authority.evidence import Evidence
from ip_geofeed.authority.registration import (
    child_ranges,
    merge_reference,
    parse_rdap,
    whois_ranges,
)
from ip_geofeed.authority.routing import Rpki, RpkiState, Vrp
from ip_geofeed.domain.common import InputError, timestamp
from ip_geofeed.domain.execution import Disposition
from ip_geofeed.domain.networks import Network, Span, network
from ip_geofeed.domain.policy import Policy
from ip_geofeed.domain.reports import Report, Work
from ip_geofeed.evidence.validation import validate_report
from ip_geofeed.geofeed.parser import Feed
from ip_geofeed.networking.deadlines import FetchError
from ip_geofeed.networking.transport import Response, Transport
from ip_geofeed.operations.audit import audit, audit_feeds
from tests.support.audit import CHILD, MANAGED, NO_POLICY, OUTSIDE_UTC, fake_evidence, reg
from tests.support.fixtures import (
    Timer,
    complete_discovery,
    complete_work,
    fixture_document,
    response,
    serialise_fixture,
)


class RegistryTests(unittest.TestCase):
    def test_rpki_cache_belongs_to_one_origin(self) -> None:
        route = network("11.0.0.0/24")
        deadline = Timer().deadline
        first = Evidence(Mock(), 64512)
        second = Evidence(Mock(), 64513)
        records = (Rpki("valid", (Vrp(route, 64512, 24),)), Rpki("invalid-asn", ()))
        with patch("ip_geofeed.authority.evidence.fetch_rpki", side_effect=records) as fetch:
            self.assertEqual(first.rpki(route, deadline), "valid")
            with self.assertRaises(AttributeError):
                object.__setattr__(first, "asn", 64513)
            self.assertEqual(first.rpki(route, deadline), "valid")
            self.assertEqual(second.rpki(route, deadline), "invalid-asn")
            self.assertEqual([call.args[1] for call in fetch.call_args_list], [64512, 64513])

    def test_orphan_whois_continuations_cannot_cache_an_empty_child_query(self) -> None:
        prefix = network("8.8.8.0/24")
        parent = reg(str(prefix))
        transport = Mock()
        evidence = Evidence(transport, 64512)
        empty = "% APNIC\n% ERROR:101: no entries found\n"
        child = "inetnum: 8.8.8.0 - 8.8.8.63\n"
        with (
            patch.object(evidence, "rdap", return_value=parent),
            patch("ip_geofeed.authority.evidence.covering_ranges", return_value=[parent]),
        ):
            for marker in ("+", "\t", " "):
                transport.whois.return_value = empty + marker + child
                with self.assertRaisesRegex(FetchError, "malformed-whois-response"):
                    evidence.ranges(prefix, Timer().deadline)
                self.assertFalse(evidence.child_cache)
            transport.whois.return_value = (
                "% APNIC\n" + child + "x-note: one\n+two\nsource: APNIC\n"
            )
            found, _ = evidence.ranges(prefix, Timer().deadline)
            self.assertEqual(len(found), 2)

    def test_typed_child_queries_never_treat_untyped_apnic_objects_as_empty(self) -> None:
        for parent, record in (
            ("8.8.8.0/24", "inetnum: 8.8.8.0 - 8.8.8.63"),
            ("2001:4860:11::/48", "inet6num: 2001:4860:11::/49"),
        ):
            with self.subTest(parent=parent):
                transport = Mock()
                envelope = Span.of(network(parent))
                budget = Timer().deadline
                transport.whois.return_value = "% APNIC\n%ERROR:101: no entries found\n"
                self.assertEqual(child_ranges(envelope, transport, budget), [])
                valid = f"% APNIC\n\n{record}\nsource: APNIC\n"
                transport.whois.return_value = valid
                self.assertEqual(len(child_ranges(envelope, transport, budget)), 1)
                for body in ("% APNIC\n", valid):
                    for source in ("APNIC", "", " ", "# comment"):
                        transport.whois.return_value = f"{body}\nsource: {source}\n"
                        with self.assertRaisesRegex(FetchError, "malformed-whois-registration"):
                            child_ranges(envelope, transport, budget)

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

    def test_mixed_registrants_classify_missing_references_by_cell(self) -> None:
        cases: tuple[tuple[str, RpkiState, bool, bool], ...] = (
            ("valid", "valid", False, False),
            ("irr", "not-found", False, False),
            ("invalid", "invalid-asn", False, False),
            ("no-route", "not-found", False, False),
            ("no-irr", "not-found", False, False),
            ("valid", "valid", True, False),
            ("valid", "valid", False, True),
            ("invalid", "invalid-asn", True, False),
        )
        for raw, owned_first, reverse, (lease, state, parent_ref, child_ref) in product(
            ("8.8.8.0/24", "2400:7060:101::/48"), (True, False), (False, True), cases
        ):
            with self.subTest(
                prefix=raw,
                owned_first=owned_first,
                reverse=reverse,
                lease=lease,
                parent_ref=parent_ref,
                child_ref=child_ref,
            ):
                prefix = network(raw)
                lower, upper = prefix.subnets()
                owned, leased = (lower, upper) if owned_first else (upper, lower)
                parent = reg(raw, (MANAGED,) if parent_ref else (), "ORG-FOREIGN")
                child = reg(str(owned), (CHILD,) if child_ref else ())
                evidence = fake_evidence()
                evidence.ranges.return_value = (
                    [parent, child] if reverse else [child, parent],
                    parent,
                )
                evidence.corroborate.return_value = child
                evidence.rpki.return_value = state
                evidence.rpki_evidence.return_value = (
                    Rpki("invalid-asn", (Vrp(prefix, 64000, prefix.prefixlen),))
                    if lease == "invalid"
                    else Rpki("not-found", ())
                )
                evidence.irr_routes.return_value = {prefix} if lease == "irr" else set()
                observed = Mock(return_value=() if lease == "no-route" else (prefix,))
                deadline = Timer().deadline
                report = Report("audit")
                result = discover(
                    Feed({prefix: ("", "", "", "")}, ()),
                    NO_POLICY,
                    evidence,
                    deadline,
                    report,
                    observed,
                    required=frozenset({prefix}),
                )

                findings = [("info", "geofeed-signature-not-verified")]
                selections = set()
                if lease == "irr":
                    findings.append(("info", "lease-supported-by-apnic-irr"))
                if lease not in {"valid", "irr"}:
                    findings.append(("failure", f"lease-{lease}"))
                elif parent_ref:
                    selections.add(Selection(prefix, Span.of(leased), parent.span, MANAGED, False))
                else:
                    findings.append(("failure", "leased-reference-missing"))
                if child_ref:
                    selections.add(Selection(prefix, Span.of(owned), child.span, CHILD, False))
                elif parent_ref:
                    selections.add(Selection(prefix, Span.of(owned), parent.span, MANAGED, False))
                else:
                    findings.append(("warning", "owned-reference-undiscoverable"))
                self.assertCountEqual(
                    report.findings,
                    [
                        {"stage": "authority", "severity": severity, "code": code}
                        | ({"prefix": raw} if code != "geofeed-signature-not-verified" else {})
                        for severity, code in findings
                    ],
                )
                self.assertEqual(set(result.selected), selections)
                self.assertEqual(result.managed, {selection.url for selection in selections})
                self.assertEqual(report.execution("authority").work, Work(1, 1, 1))
                source = report.snapshot().source
                self.assertEqual(
                    dict(source.authority.results),
                    {
                        prefix: Disposition.FAILURE
                        if any(s == "failure" for s, _ in findings)
                        else Disposition.COMPLETE
                    },
                )
                (witness,) = source.prefixes
                selected_by_span = {selection.cell: selection.url for selection in selections}
                self.assertEqual(
                    [(cell.span, cell.reference, cell.delegated) for cell in witness.cells],
                    [
                        (span, selected_by_span.get(span), False)
                        for span in map(Span.of, (lower, upper))
                    ],
                )
                observed.assert_called_once_with()
                evidence.ranges.assert_called_once_with(prefix, deadline)
                evidence.corroborate.assert_called_once_with(child.span, deadline)
                self.assertEqual(evidence.rpki.call_count, int(lease != "no-route"))
                self.assertEqual(evidence.rpki_evidence.call_count, int(lease != "valid"))
                self.assertEqual(evidence.irr_routes.call_count, int(lease != "valid"))

    def test_delegated_missing_reference_takes_precedence_over_the_cached_lease(self) -> None:
        for raw, parent_ref in product(("8.8.8.0/24", "2400:7060:101::/48"), (True, False)):
            with self.subTest(prefix=raw, parent_ref=parent_ref):
                prefix = network(raw)
                managed, delegated = prefix.subnets()
                parent = reg(raw, (MANAGED,) if parent_ref else (), "ORG-FOREIGN")
                child = reg(str(delegated))
                evidence = fake_evidence()
                ranges = {prefix: ([parent, child], parent), delegated: ([parent, child], child)}
                evidence.ranges.side_effect = lambda row, _, records=ranges: records[row]
                registrations = {parent.span: parent, child.span: child}
                evidence.corroborate.side_effect = lambda span, _, records=registrations: records[
                    span
                ]
                evidence.rpki.return_value = "valid"
                report = Report("audit")
                observed = Mock(return_value=(prefix,))
                deadline = Timer().deadline
                result = discover(
                    Feed({prefix: ("", "", "", "")}, ()),
                    Policy((delegated,), frozenset()),
                    evidence,
                    deadline,
                    report,
                    observed,
                    required=frozenset({prefix, delegated}),
                )
                denied = (
                    "delegation-inherits-external-reference"
                    if parent_ref
                    else "delegated-reference-missing"
                )
                expected = [
                    {
                        "stage": "authority",
                        "severity": "info",
                        "code": "geofeed-signature-not-verified",
                    },
                    *(
                        {
                            "stage": "authority",
                            "severity": "failure",
                            "code": denied,
                            "prefix": str(row),
                        }
                        for row in (prefix, delegated)
                    ),
                ]
                if not parent_ref:
                    expected.append(
                        {
                            "stage": "authority",
                            "severity": "failure",
                            "code": "leased-reference-missing",
                            "prefix": raw,
                        }
                    )
                self.assertCountEqual(report.findings, expected)
                self.assertEqual(
                    result.selected,
                    (Selection(prefix, Span.of(managed), parent.span, MANAGED, False),)
                    if parent_ref
                    else (),
                )
                self.assertEqual(report.execution("authority").work, Work(2, 2, 2))
                self.assertEqual(
                    dict(report.snapshot().source.authority.results),
                    {prefix: Disposition.FAILURE, delegated: Disposition.FAILURE},
                )
                observed.assert_called_once_with()
                self.assertEqual(evidence.ranges.call_count, 2)
                self.assertEqual(evidence.corroborate.call_count, 2)
                evidence.rpki.assert_called_once_with(prefix, deadline)
                evidence.rpki_evidence.assert_not_called()
                evidence.irr_routes.assert_not_called()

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
        self.assertEqual(
            fixture_document(report)["discovery"], {"selected_urls": 1, "managed_urls": 1}
        )
        self.assertEqual(
            validate_report(serialise_fixture(report), "audit", revision), "incomplete"
        )
