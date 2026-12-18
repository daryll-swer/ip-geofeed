"""Offline registration checks with IANA, RDAP and WHOIS fixtures."""

import unittest
from collections.abc import Sequence
from unittest.mock import ANY, Mock, patch

from ip_geofeed.domain.networks import Network, Span, network
from ip_geofeed.networking.deadlines import Deadline, FetchError
from ip_geofeed.networking.transport import Response, Transport
from ip_geofeed.networking.whois import encode_query
from ip_geofeed.registry import Check, Registry
from tests.support.fixtures import Timer, response
from tests.support.http import feed_wire, http_wire, redirect_wire

URL = "https://feed.example/geofeed.csv"
OTHER = "https://other.example/geofeed.csv"
APNIC = "https://rdap.apnic.net/"
ARIN = "https://rdap.arin.net/registry/"
RIPE = "https://rdap.db.ripe.net/"
AFRINIC = "https://rdap.afrinic.net/rdap/"
LACNIC = "https://rdap.lacnic.net/rdap/"
V4 = network("1.2.3.0/24")


def bootstrap(*entries: tuple[str, str]) -> Response:
    return response(
        {"version": "1.0", "services": [[[prefix], [base]] for prefix, base in entries]}
    )


def rdap(
    area: Network,
    *urls: str,
    base: str = APNIC,
    query: Network | None = None,
    context: str | None = None,
    parent: Network | str | None = None,
    handle: str | None = None,
) -> Response:
    target = f"{base}ip/{query or area}"
    if handle is None and base != ARIN:
        handle = str(area)
    return response(
        {
            "objectClassName": "ip network",
            **({"handle": handle} if handle is not None else {}),
            **({"parentHandle": str(parent)} if parent is not None else {}),
            "startAddress": str(area.network_address),
            "endAddress": str(area.broadcast_address),
            "links": [
                {
                    "value": context if context is not None else target,
                    "rel": "geofeed",
                    "href": url,
                    "type": "application/geofeed+csv",
                }
                for url in urls
            ],
        },
        url=target,
    )


def apnic(area: Network, attributes: str = "") -> str:
    key = "inetnum" if area.version == 4 else "inet6num"
    return (
        f"% Information related to '{area}'\n\n"
        f"{key}: {area.network_address} - {area.broadcast_address}\n"
        f"netname: EXAMPLE\n{attributes}source: APNIC\n"
    )


def fixture(
    responses: Sequence[Response | FetchError],
    whois: str | FetchError,
) -> tuple[Registry, Mock]:
    transport = Mock(spec=Transport)
    transport.get.side_effect = list(responses)
    if isinstance(whois, FetchError):
        transport.whois.side_effect = whois
    else:
        transport.whois.return_value = whois
    return Registry(transport), transport


class RegistryTests(unittest.TestCase):
    def test_one_slow_source_does_not_consume_the_other_sources_budget(self) -> None:
        for slow in ("RDAP", "WHOIS"):
            with self.subTest(slow=slow):
                self.check_slow_source(slow)

    def check_slow_source(self, slow: str) -> None:
        timer = Timer(seconds=90)
        transport = Mock(spec=Transport)

        def get(url: str, budget: Deadline, **_kwargs: object) -> Response:
            if url.startswith("https://data.iana.org/"):
                return bootstrap(("1.0.0.0/8", APNIC))
            if slow == "RDAP":
                budget.pause(budget.remaining())
            return rdap(V4, URL)

        def whois(host: str, query: str, budget: Deadline) -> str:
            budget.remaining()
            if slow == "WHOIS":
                budget.pause(budget.remaining())
            return apnic(V4, f"geofeed: {URL}\n")

        transport.get.side_effect = get
        transport.whois.side_effect = whois
        result = Registry(transport).check(V4, URL, timer.deadline)
        self.assertEqual(result.status, "match")
        self.assertNotIn(slow, result.source)
        self.assertLess(timer.tick, 90)

    def test_all_five_rirs_use_their_own_wire_format_and_full_cidr(self) -> None:
        cases = (
            (
                "APNIC",
                "apnic",
                APNIC,
                "1.0.0.0/8",
                V4,
                apnic(V4, f"geofeed: {URL}\n"),
                "-r -T inetnum 1.2.3.0/24",
            ),
            (
                "ARIN",
                "arin",
                ARIN,
                "23.0.0.0/8",
                network("23.1.2.0/24"),
                f"#\n# ARIN WHOIS\n#\n\nNetRange: 23.1.2.0 - 23.1.2.255\n"
                f"NetHandle: NET-23-1-2-0-1\nParent: NET-23-1-0-0-1\nComment: Geofeed {URL}\n",
                "+ r 23.1.2.0/24",
            ),
            (
                "RIPE",
                "ripe",
                RIPE,
                "2a00::/12",
                network("2a02:1234::/32"),
                f"% RIPE Database\n\ninet6num: 2a02:1234::/32\n"
                f"remarks: Geofeed {URL}\nsource: RIPE\n",
                "-r -T inet6num 2a02:1234::/32",
            ),
            (
                "AFRINIC",
                "afrinic",
                AFRINIC,
                "41.0.0.0/8",
                network("41.6.5.0/24"),
                f"% AFRINIC Whois\n\ninetnum: 41.6.5.0 - 41.6.5.255\n"
                f"remarks: Geofeed {URL}\nsource: AFRINIC\n",
                "-r -T inetnum 41.6.5.0/24",
            ),
            (
                "LACNIC",
                "lacnic",
                LACNIC,
                "190.0.0.0/8",
                network("190.112.52.0/24"),
                f"% IP Client: 192.0.2.1\n\ninetnum: 190.112.52/24\n"
                f"owner: EXAMPLE\nremarks: Geofeed {URL}\n",
                "190.112.52.0/24",
            ),
        )
        for rir, label, base, allocation, area, text, query in cases:
            with self.subTest(rir=rir):
                registry, transport = fixture(
                    [bootstrap((allocation, base)), rdap(area, base=base)], text
                )
                deadline = Timer().deadline
                self.assertEqual(
                    registry.check(area, URL, deadline),
                    Check(rir, "WHOIS", Span.of(area), "match", "registry-url-match"),
                )
                self.assertEqual(
                    [item.args[0] for item in transport.get.call_args_list],
                    [f"https://data.iana.org/rdap/ipv{area.version}.json", f"{base}ip/{area}"],
                )
                self.assertTrue(transport.get.call_args_list[0].kwargs["fixed"])
                transport.whois.assert_called_once_with(f"whois.{label}.net", query, ANY)
                self.assertEqual(encode_query(query), f"{query}\r\n".encode("ascii"))

    def test_longest_bootstrap_entry_and_vetted_redirect_reassign_whois(self) -> None:
        initial = bootstrap(("1.0.0.0/8", ARIN), ("1.2.0.0/16", APNIC), ("2.0.0.0/8", RIPE))
        registry, transport = fixture([initial, rdap(V4, URL, base=RIPE)], FetchError("offline"))
        deadline = Timer().deadline
        self.assertEqual(
            registry.check(V4, URL, deadline),
            Check("RIPE", "RDAP", Span.of(V4), "match", "registry-url-match"),
        )
        self.assertEqual(transport.get.call_args.args[0], f"{APNIC}ip/{V4}")
        self.assertEqual(
            transport.get.call_args.kwargs["allowed_urls"],
            {f"{base}ip/{V4}" for base in (ARIN, APNIC, RIPE)},
        )
        transport.whois.assert_called_once_with("whois.ripe.net", f"-r -T inetnum {V4}", ANY)

    def test_transfers_follow_only_the_same_rdap_lookup_at_a_bootstrapped_service(self) -> None:
        table = bootstrap(("1.0.0.0/8", APNIC), ("23.0.0.0/8", ARIN))
        for redirect, allowed in (
            (f"{ARIN}ip/{V4}", True),
            (f"{ARIN}ip/{V4.supernet()}", False),
            (f"{RIPE}ip/{V4}", False),
            ("/synthetic-feed.csv", False),
        ):
            wires = [feed_wire(table.body), redirect_wire(redirect)]
            if allowed:
                wires.append(feed_wire(rdap(V4, URL, base=ARIN).body))
            with (
                self.subTest(redirect=redirect),
                patch("ip_geofeed.networking.transport.dial", side_effect=wires) as dial,
                patch.object(Transport, "whois", side_effect=FetchError("offline")) as whois,
            ):
                result = Registry(Transport()).check(V4, URL, Timer().deadline)
                self.assertEqual(dial.call_count, len(wires))
                if allowed:
                    self.assertEqual((result.rir, result.status), ("ARIN", "match"))
                    whois.assert_called_once_with("whois.arin.net", f"+ r {V4}", ANY)
                else:
                    self.assertEqual(result.status, "incomplete")
                    whois.assert_not_called()

    def test_failed_transfer_cannot_fall_back_to_original_whois(self) -> None:
        table = bootstrap(("1.0.0.0/8", ARIN), ("23.0.0.0/8", APNIC))
        stale = f"NetRange: 1.2.3.0 - 1.2.3.255\nComment: Geofeed {URL}\n"
        unavailable = b"HTTP/1.1 503 Unavailable\r\nContent-Length: 0\r\n\r\n"
        for redirects in (0, 1, 3):
            wires = [feed_wire(table.body)]
            for attempt in range(3):
                if attempt < redirects:
                    wires.append(redirect_wire(f"{APNIC}ip/{V4}"))
                wires.append(http_wire(unavailable))
            with (
                self.subTest(redirects=redirects),
                patch("ip_geofeed.networking.transport.dial", side_effect=wires) as dial,
                patch.object(Transport, "whois", return_value=stale) as whois,
            ):
                result = Registry(Transport()).check(V4, URL, Timer().deadline)
                self.assertEqual(dial.call_count, len(wires))
                if redirects:
                    self.assertEqual(result.status, "incomplete")
                    whois.assert_not_called()
                else:
                    self.assertEqual(result.status, "match")
                    whois.assert_called_once()

    def test_retried_transfer_must_finish_at_the_new_registry(self) -> None:
        table = bootstrap(("1.0.0.0/8", ARIN), ("23.0.0.0/8", APNIC))
        destination = f"{APNIC}ip/{V4}"
        for follow, final in (
            (False, http_wire(b"HTTP/1.1 404 Missing\r\nContent-Length: 0\r\n\r\n")),
            (False, feed_wire(rdap(V4, URL, base=ARIN).body)),
            (True, feed_wire(rdap(V4, URL).body)),
        ):
            wires = [
                feed_wire(table.body),
                redirect_wire(destination),
                http_wire(b"HTTP/1.1 503 Unavailable\r\nContent-Length: 0\r\n\r\n"),
            ]
            if follow:
                wires.append(redirect_wire(destination))
            wires.append(final)
            with (
                self.subTest(follow=follow),
                patch("ip_geofeed.networking.transport.dial", side_effect=wires),
                patch.object(Transport, "whois", side_effect=FetchError("offline")) as whois,
            ):
                result = Registry(Transport()).check(V4, URL, Timer().deadline)
                if follow:
                    self.assertEqual((result.rir, result.status), ("APNIC", "match"))
                    whois.assert_called_once_with("whois.apnic.net", f"-r -T inetnum {V4}", ANY)
                else:
                    self.assertEqual(result.status, "incomplete")
                    whois.assert_not_called()

    def test_rdap_retries_must_not_change_a_delegation_at_any_hop(self) -> None:
        table = bootstrap(
            ("1.0.0.0/8", ARIN), ("23.0.0.0/8", APNIC), ("2.0.0.0/8", RIPE), ("41.0.0.0/8", AFRINIC)
        )
        for first in ((), (AFRINIC,)):
            for destination in (APNIC, RIPE):
                wires = [feed_wire(table.body)]
                for endpoint, reply in (
                    (APNIC, http_wire(b"HTTP/1.1 503 Unavailable\r\nContent-Length: 0\r\n\r\n")),
                    (destination, feed_wire(rdap(V4, URL, base=destination).body)),
                ):
                    wires.extend(redirect_wire(f"{base}ip/{V4}") for base in (*first, endpoint))
                    wires.append(reply)
                with (
                    self.subTest(first=first, destination=destination),
                    patch("ip_geofeed.networking.transport.dial", side_effect=wires) as dial,
                    patch.object(Transport, "whois", side_effect=FetchError("offline")) as whois,
                ):
                    result = Registry(Transport()).check(V4, URL, Timer().deadline)
                    if destination == APNIC:
                        self.assertEqual((result.rir, result.status), ("APNIC", "match"))
                    else:
                        self.assertEqual(result.status, "incomplete")
                        self.assertEqual(dial.call_count, len(wires) - 1)
                        whois.assert_not_called()

    def test_unvetted_endpoint_and_split_authority_do_not_query_registry(self) -> None:
        for entries in (
            (("1.0.0.0/8", "https://unvetted.example/"),),
            (("1.0.0.0/8", APNIC), ("1.2.3.0/25", ARIN)),
            (("1.0.0.0/8", APNIC), ("1.0.0.0/8", ARIN)),
        ):
            with self.subTest(entries=entries):
                registry, transport = fixture([bootstrap(*entries)], "")
                result = registry.check(V4, URL, Timer().deadline)
                self.assertEqual((result.rir, result.status), ("IANA", "incomplete"))
                self.assertEqual(transport.get.call_count, 1)
                transport.whois.assert_not_called()

    def test_both_sources_agree_and_explicit_attribute_overrides_remarks(self) -> None:
        for expected, status in ((URL, "match"), (OTHER, "mismatch")):
            registry, transport = fixture(
                [bootstrap(("1.0.0.0/8", APNIC)), rdap(V4, URL, URL)],
                apnic(V4, f"geofeed: {URL}\nremarks: Geofeed {OTHER}\n"),
            )
            result = registry.check(V4, expected, Timer().deadline)
            self.assertEqual((result.source, result.status), ("RDAP+WHOIS", status))
            self.assertEqual(transport.get.call_count, 2)
            transport.whois.assert_called_once()

    def test_bootstrap_reused_across_rows_per_family(self) -> None:
        sibling = network("1.2.4.0/24")
        v6 = network("2400:1234::/32")
        registry, transport = fixture(
            [
                bootstrap(("1.0.0.0/8", APNIC)),
                rdap(V4, URL),
                rdap(sibling, URL),
                bootstrap(("2400::/12", APNIC)),
                rdap(v6, URL),
            ],
            FetchError("offline"),
        )
        for area in (V4, sibling, v6):
            self.assertEqual(registry.check(area, URL, Timer().deadline).status, "match")
        calls = [item.args[0] for item in transport.get.call_args_list]
        self.assertEqual(calls.count("https://data.iana.org/rdap/ipv4.json"), 1)
        self.assertEqual(calls.count("https://data.iana.org/rdap/ipv6.json"), 1)

    def test_literal_url_comparison_does_not_alias(self) -> None:
        for different in (
            "https://FEED.example/geofeed.csv",
            "https://feed.example:443/geofeed.csv",
            "https://feed.example/%67eofeed.csv",
            URL + "#fragment",
        ):
            with self.subTest(different=different):
                registry, _ = fixture(
                    [bootstrap(("1.0.0.0/8", APNIC)), rdap(V4, different)], FetchError("offline")
                )
                result = registry.check(V4, URL, Timer().deadline)
                self.assertEqual(result.status, "mismatch")
                self.assertNotIn(different, repr(result))

    def test_unavailable_is_not_missing_but_one_source_can_match(self) -> None:
        for text, status in ((apnic(V4, f"geofeed: {URL}\n"), "match"), (apnic(V4), "incomplete")):
            registry, _ = fixture([bootstrap(("1.0.0.0/8", APNIC)), FetchError("offline")], text)
            self.assertEqual(registry.check(V4, URL, Timer().deadline).status, status)

    def test_rdap_link_context_must_fit_the_returned_network(self) -> None:
        for row in (V4, network("2001:db8:1::/48")):
            table = bootstrap((str(row), APNIC))
            encoded = str(row.supernet()).replace(":", "%3A").replace("/", "%2F")
            for context, status in (
                (f"{APNIC}ip/{row.supernet()}", "incomplete"),
                (f"{APNIC}ip/{encoded}/?lang=en", "incomplete"),
                (f"{APNIC}ip/192.0.2.1", "incomplete"),
                (f"{APNIC}ip/{row.network_address}", "match"),
                (f"https://example.net/rdap/ip/{row}", "match"),
                ("https://example.net/network/123", "match"),
                (f"urn:example:record/ip/{row.supernet()}", "match"),
                ("https://example.net/records/%FF", "match"),
            ):
                with self.subTest(row=row, context=context):
                    registry, transport = fixture(
                        [table, rdap(row, URL, context=context)], apnic(row)
                    )
                    result = registry.check(row, URL, Timer().deadline)
                    self.assertEqual(result.status, status)
                    self.assertNotIn(context, repr(result))
                    self.assertEqual(transport.get.call_count, 2)
                    transport.whois.assert_called_once()

    def test_whois_service_error_cannot_hide_a_closer_network(self) -> None:
        broad = V4.supernet()
        answers = [bootstrap((str(broad), APNIC)), rdap(broad, URL, query=V4)]
        closer = apnic(V4, f"geofeed: {OTHER}\n")
        error = "% ERROR: query failed\n"
        for text, status in (
            (error, "match"),
            (closer, "mismatch"),
            (error + closer, "incomplete"),
            (closer + error, "incomplete"),
            (closer + "\n" + error, "incomplete"),
            ("%\u00a0ERROR: query failed\n" + closer, "incomplete"),
            (closer + "%\u00a0ERROR: query failed\n", "incomplete"),
            ("%\u00a0ERROR: query failed\n", "match"),
            (closer + "%\nERROR: not a service marker\n", "mismatch"),
        ):
            with self.subTest(text=text):
                registry, _ = fixture(answers, text)
                self.assertEqual(registry.check(V4, URL, Timer().deadline).status, status)

    def test_split_geofeed_marker_is_not_an_unrelated_remark(self) -> None:
        answers = [bootstrap((str(V4), APNIC)), rdap(V4, URL)]
        for remark, status in (
            ("Geofeed", "incomplete"),
            ("Geofeed\n+ not a URL", "incomplete"),
            (f"Geofeed\r\n {URL}", "incomplete"),
            (f"Geofeed\t{OTHER}", "incomplete"),
            ("Other\n+ Geofeed details", "match"),
            (f"Geofeed {OTHER}", "conflict"),
        ):
            with self.subTest(remark=remark):
                registry, _ = fixture(answers, apnic(V4, f"remarks: {remark}\n"))
                self.assertEqual(registry.check(V4, URL, Timer().deadline).status, status)

    def test_partial_overlap_does_not_veto_a_whole_row_registration(self) -> None:
        for row, covering, partial in (
            (V4, network("1.2.0.0/16"), "inetnum: 1.2.2.128 - 1.2.3.127"),
            (
                network("2001:db8:1::/48"),
                network("2001:db8::/32"),
                "inet6num: 2001:db8:1:8000:: - 2001:db8:2::",
            ),
        ):
            answers = [bootstrap((str(covering), APNIC)), rdap(covering, URL, query=row)]
            whole = apnic(covering, f"geofeed: {URL}\n")
            other = f"{partial}\ngeofeed: {OTHER}\n"
            for text in (whole + "\n" + other, other + "\n" + whole):
                registry, _ = fixture(answers, text)
                result = registry.check(row, URL, Timer().deadline)
                self.assertEqual((result.status, result.covering), ("match", Span.of(covering)))
            registry, _ = fixture(answers, other)
            self.assertEqual(registry.check(row, URL, Timer().deadline).status, "incomplete")

    def test_partial_and_foreign_coverage_cannot_pass(self) -> None:
        for partial in (network("1.2.3.0/25"), network("1.2.4.0/24"), network("2400::/24")):
            with self.subTest(partial=partial):
                registry, _ = fixture(
                    [bootstrap(("1.0.0.0/8", APNIC)), rdap(partial, URL)],
                    apnic(V4, f"geofeed: {URL}\n"),
                )
                self.assertEqual(registry.check(V4, URL, Timer().deadline).status, "incomplete")
        registry, _ = fixture(
            [bootstrap(("1.0.0.0/8", APNIC)), rdap(V4, URL)],
            apnic(network("1.2.3.0/25"), f"geofeed: {URL}\n"),
        )
        self.assertEqual(registry.check(V4, URL, Timer().deadline).status, "incomplete")

    def test_conflicting_peer_references_do_not_pass(self) -> None:
        for remote, local in (((URL, OTHER), URL), ((URL,), OTHER)):
            with self.subTest(remote=remote, local=local):
                registry, _ = fixture(
                    [bootstrap(("1.0.0.0/8", APNIC)), rdap(V4, *remote)],
                    apnic(V4, f"geofeed: {local}\n"),
                )
                self.assertEqual(registry.check(V4, URL, Timer().deadline).status, "conflict")

    def test_wrong_child_shadows_matching_parent(self) -> None:
        parent = V4.supernet()
        registry, transport = fixture(
            [bootstrap(("1.0.0.0/8", APNIC)), rdap(parent, URL, query=V4)],
            apnic(V4, f"geofeed: {OTHER}\n") + "\n" + apnic(parent, f"geofeed: {URL}\n"),
        )
        result = registry.check(V4, URL, Timer().deadline)
        self.assertEqual((result.status, result.covering), ("mismatch", Span.of(V4)))
        self.assertEqual(transport.get.call_count, 2)

    def test_listed_parent_and_child_are_independent(self) -> None:
        parent = V4.supernet()
        both = apnic(V4, f"geofeed: {OTHER}\n") + "\n" + apnic(parent, f"geofeed: {URL}\n")
        registry, _ = fixture(
            [bootstrap(("1.0.0.0/8", APNIC)), rdap(parent, URL), rdap(V4, OTHER)],
            both,
        )
        self.assertEqual(registry.check(parent, URL, Timer().deadline).status, "match")
        self.assertEqual(registry.check(V4, URL, Timer().deadline).status, "mismatch")

    def test_unlisted_child_reference_is_out_of_scope_only_for_the_aggregate(self) -> None:
        child = network("1.2.3.128/25")
        aggregate = f"NetRange: 1.2.3.0 - 1.2.3.255\nComment: Geofeed {URL}\n"
        malformed = "NetRange: 1.2.3.128 - 1.2.3.255\nComment: Geofeed see operator documentation\n"
        for text in (aggregate + "\n" + malformed, malformed + "\n" + aggregate):
            registry, _ = fixture(
                [bootstrap(("1.0.0.0/8", ARIN)), rdap(V4, URL, base=ARIN), rdap(child, base=ARIN)],
                text,
            )
            self.assertEqual(registry.check(V4, URL, Timer().deadline).status, "match")
            self.assertEqual(registry.check(child, URL, Timer().deadline).status, "incomplete")

    def test_source_is_validated_only_on_applicable_networks(self) -> None:
        for parent, child in (
            (V4, network("1.2.3.0/25")),
            (network("2001:db8::/32"), network("2001:db8::/48")),
        ):
            records = apnic(parent, f"geofeed: {URL}\n") + "\n" + apnic(child, "source: APNIC\n")
            registry, _ = fixture(
                [bootstrap((str(parent), APNIC)), rdap(parent, URL), rdap(child, URL)], records
            )
            self.assertEqual(registry.check(parent, URL, Timer().deadline).status, "match")
            self.assertEqual(registry.check(child, URL, Timer().deadline).status, "incomplete")

    def test_linkless_closest_range_never_inherits_across_protocols(self) -> None:
        for row in (V4, network("2001:db8:1::/48")):
            broad = row.supernet()
            link = apnic(broad, f"geofeed: {URL}\n")
            for remote, text in (
                (rdap(row), link),
                (rdap(broad, URL, query=row), apnic(row)),
                (rdap(row), link + "\n" + apnic(row)),
                (rdap(row), apnic(row) + "\n" + link),
            ):
                with self.subTest(row=row):
                    registry, transport = fixture([bootstrap((str(broad), APNIC)), remote], text)
                    result = registry.check(row, URL, Timer().deadline)
                    self.assertEqual((result.status, result.covering), ("missing", Span.of(row)))
                    self.assertEqual(transport.get.call_count, 2)
                    transport.whois.assert_called_once()

    def test_closest_registration_can_be_broader_than_the_listing(self) -> None:
        for row in (V4, network("2001:db8:1::/48")):
            broad = row.supernet()
            registry, _ = fixture(
                [bootstrap((str(broad), APNIC)), rdap(broad, URL, query=row)],
                apnic(broad),
            )
            result = registry.check(row, URL, Timer().deadline)
            self.assertEqual((result.status, result.covering), ("match", Span.of(broad)))

    def test_parent_metadata_never_triggers_a_follow_up(self) -> None:
        for base, text in (
            (ARIN, "NetRange: 1.2.3.0 - 1.2.3.255\nParent: NET-A\nParent: NET-B\n"),
            (LACNIC, "inetnum: 1.2.3/24\ninetnum-up: 1.2.2/23\ninetnum-up: 1.2.0/22\n"),
        ):
            for urls, status in (((), "missing"), ((URL,), "match")):
                with self.subTest(base=base, status=status):
                    registry, transport = fixture(
                        [
                            bootstrap(("1.0.0.0/8", base)),
                            rdap(V4, *urls, base=base, parent="NET-A"),
                        ],
                        text,
                    )
                    self.assertEqual(registry.check(V4, URL, Timer().deadline).status, status)
                    transport.whois.assert_called_once()
                    self.assertEqual(transport.get.call_count, 2)
        with self.assertRaises(FetchError):
            encode_query("n ! NET-A")

    def test_one_linkless_source_cannot_prove_absence_or_inherit(self) -> None:
        text = (
            "inetnum: 1.2.3/24\ninetnum-up: 1.2.0/22\n\n"
            f"inetnum: 1.2.0/21\nremarks: Geofeed {URL}\n"
        )
        for remote, local in (
            (FetchError("offline"), text),
            (rdap(V4, base=LACNIC), FetchError("offline")),
        ):
            registry, transport = fixture([bootstrap(("1.0.0.0/8", LACNIC)), remote], local)
            result = registry.check(V4, URL, Timer().deadline)
            self.assertEqual((result.status, result.covering), ("incomplete", Span.of(V4)))
            self.assertEqual(transport.get.call_count, 2)
            transport.whois.assert_called_once()

    def test_irregular_covering_range_is_checked_without_rounding(self) -> None:
        closest = "inetnum: 1.2.2.15 - 1.2.3.255\ninetnum-up: 1.2.0/22\n"
        for link, status in (("", "missing"), (f"remarks: Geofeed {URL}\n", "match")):
            registry, transport = fixture(
                [bootstrap(("1.0.0.0/8", LACNIC)), rdap(V4.supernet(), URL, base=LACNIC, query=V4)],
                closest + link,
            )
            result = registry.check(V4, URL, Timer().deadline)
            self.assertEqual(
                (result.status, result.covering), (status, Span.parse("1.2.2.15", "1.2.3.255"))
            )
            self.assertEqual(transport.get.call_count, 2)
            transport.whois.assert_called_once()

    def test_broader_links_do_not_affect_a_direct_match(self) -> None:
        broad = V4.supernet()
        for remote, local in (
            (rdap(V4, URL), apnic(broad, "geofeed: \n") + "\n" + apnic(V4)),
            (rdap(broad, "", query=V4), apnic(V4, f"geofeed: {URL}\n")),
        ):
            registry, _ = fixture([bootstrap(("1.0.0.0/8", APNIC)), remote], local)
            self.assertEqual(registry.check(V4, URL, Timer().deadline).status, "match")

    def test_crossing_ranges_and_contradictory_direct_records_conflict(self) -> None:
        left = "inetnum: 1.2.1.0 - 1.2.3.255\n"
        right = "inetnum: 1.2.2.0 - 1.2.4.255\n"
        for text in (
            left + "\n" + right,
            apnic(V4, f"geofeed: {URL}\n") + "\n" + apnic(V4, f"geofeed: {OTHER}\n"),
        ):
            registry, _ = fixture([bootstrap(("1.0.0.0/8", APNIC)), FetchError("offline")], text)
            self.assertEqual(registry.check(V4, URL, Timer().deadline).status, "conflict")

    def test_arin_direct_identity_must_not_contradict_the_other_records(self) -> None:
        direct = "NetRange: 1.2.3.0 - 1.2.3.255\nNetHandle: NET-A\n"
        broad = "NetRange: 1.2.2.0 - 1.2.3.255\nNetHandle: NET-A\n"
        for text, status in (
            (direct, "match"),
            (direct.replace("NET-A", "NET-B"), "conflict"),
            (direct + "\n" + broad, "conflict"),
            (broad, "conflict"),
        ):
            registry, _ = fixture(
                [bootstrap(("1.0.0.0/8", ARIN)), rdap(V4, URL, base=ARIN, handle="NET-A")],
                text,
            )
            self.assertEqual(registry.check(V4, URL, Timer().deadline).status, status)

    def test_malformed_child_reference_is_not_absence(self) -> None:
        registry, _ = fixture(
            [bootstrap(("1.0.0.0/8", APNIC)), rdap(V4.supernet(), URL, query=V4)],
            apnic(V4, "geofeed: \n"),
        )
        self.assertEqual(registry.check(V4, URL, Timer().deadline).status, "incomplete")
