"""Offline regressions for local input reads and distinct authority work."""

import errno
import os
import subprocess
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Never
from unittest.mock import Mock, patch

from ip_geofeed.authority.discovery import discover
from ip_geofeed.authority.registration import Registration
from ip_geofeed.domain.common import InputError
from ip_geofeed.domain.networks import Network, Span, network
from ip_geofeed.domain.policy import Policy
from ip_geofeed.domain.reports import Report, Work
from ip_geofeed.geofeed.files import read_bounded, read_revision, require_accepted_inputs
from ip_geofeed.geofeed.parser import Feed, Location
from ip_geofeed.geofeed.scope import required_prefixes
from ip_geofeed.networking.deadlines import Deadline, FetchError
from ip_geofeed.networking.transport import Transport
from tests.support.fixtures import Timer, fixture_document

CLI = Path(__file__).resolve().parents[2] / "geofeed"
CANDIDATE = b"8.8.8.0/24,US,US-CA,Current,0007\r\n"
SUCCESS = "OK: validated 1 geofeed prefixes and policy\n"
LOCATION: Location = ("", "", "", "")
MANAGED = "https://managed.example/feed"
DELEGATED = "https://delegated.example/feed"
PARTIAL = "https://partial.example/feed"


class LocalInputTests(unittest.TestCase):
    def setUp(self) -> None:
        self.directory = Path(self.enterContext(TemporaryDirectory(prefix="geofeed inputs ")))
        self.candidate = self.directory / "candidate.csv"
        self.candidate.write_bytes(CANDIDATE)

    def cli(self, *argv: str | Path) -> tuple[int, str, str]:
        # No network-capable commands and no inherited Git/CI environment.
        result = subprocess.run(  # noqa: S603
            [str(CLI), *map(str, argv)],
            cwd=self.directory,
            env={"PATH": os.defpath},
            capture_output=True,
            encoding="utf-8",
            timeout=3,
            check=False,
        )
        return result.returncode, result.stdout, result.stderr

    def test_fifo_inputs_do_not_block_the_launcher(self) -> None:
        unreadable = self.directory / "no writer"
        os.mkfifo(unreadable)
        self.assertEqual(self.cli("validate", self.candidate), (0, SUCCESS, ""))
        self.assertEqual(
            self.cli("compare", self.candidate, "--base", self.candidate), (0, SUCCESS, "")
        )
        self.assert_unavailable_inputs(unreadable)

    def test_symlink_inputs_are_not_followed(self) -> None:
        link = self.directory / "linked candidate"
        link.symlink_to(self.candidate)
        self.assert_unavailable_inputs(link)

    def assert_unavailable_inputs(self, unavailable: Path) -> None:
        cases = (
            (("validate", unavailable), (1, "", "ERROR: local-file-unavailable\n")),
            (
                ("validate", self.candidate, "--policy", unavailable),
                (1, "", "ERROR: policy-unavailable\n"),
            ),
            (
                ("compare", self.candidate, "--base", unavailable),
                (
                    0,
                    SUCCESS,
                    "WARNING: historical comparison unavailable (base-file-unavailable)\n",
                ),
            ),
        )
        for argv, expected in cases:
            with self.subTest(argv=argv):
                self.assertEqual(self.cli(*argv), expected)

    def test_file_limit_is_inclusive_and_directory_is_unavailable(self) -> None:
        self.assertEqual(read_bounded(self.candidate, len(CANDIDATE)), CANDIDATE)
        with self.assertRaisesRegex(InputError, "^input-size-limit$") as caught:
            read_bounded(self.candidate, len(CANDIDATE) - 1)
        self.assertEqual(caught.exception.severity, "incomplete")
        with self.assertRaises(OSError):
            read_bounded(self.directory)

    def test_file_growth_after_fstat_does_not_bypass_the_read_limit(self) -> None:
        fstat = os.fstat

        def grow(fd: int) -> os.stat_result:
            info = fstat(fd)
            self.candidate.write_bytes(CANDIDATE + b"extra")
            return info

        with (
            patch("ip_geofeed.geofeed.files.os.fstat", side_effect=grow),
            self.assertRaisesRegex(InputError, "^input-size-limit$") as caught,
        ):
            read_bounded(self.candidate, len(CANDIDATE))
        self.assertEqual(caught.exception.severity, "incomplete")

    def test_failed_descriptor_setup_closes_the_opened_file(self) -> None:
        for operation in ("fstat", "fdopen"):
            with self.subTest(operation=operation):
                fd = os.open(self.candidate, os.O_RDONLY)
                try:
                    with (
                        patch("ip_geofeed.geofeed.files.os.open", return_value=fd),
                        patch(f"ip_geofeed.geofeed.files.os.{operation}", side_effect=OSError),
                        self.assertRaises(OSError),
                    ):
                        read_bounded(self.candidate)
                    with self.assertRaises(OSError) as caught:
                        os.fstat(fd)
                    self.assertEqual(caught.exception.errno, errno.EBADF)
                finally:
                    try:
                        os.close(fd)
                    except OSError as exc:
                        if exc.errno != errno.EBADF:
                            raise

    def test_missing_git_keeps_historical_and_accepted_classifications(self) -> None:
        revision = "a" * 40
        with (
            patch("ip_geofeed.geofeed.files.subprocess.run", side_effect=FileNotFoundError) as git,
            self.assertRaisesRegex(InputError, "^base-revision-unavailable$") as base,
        ):
            read_revision(revision)
        self.assertEqual(base.exception.severity, "incomplete")
        self.assertEqual(git.call_count, 1)
        with (
            patch("ip_geofeed.geofeed.files.subprocess.run", side_effect=FileNotFoundError) as git,
            self.assertRaisesRegex(InputError, "^accepted-feed-unavailable$") as accepted,
        ):
            require_accepted_inputs(revision, b"", b"")
        self.assertEqual(accepted.exception.severity, "incomplete")
        self.assertEqual(git.call_count, 1)


class _NoRowsIteration(dict[Network, Location]):
    def keys(self) -> Never:
        raise AssertionError("oversized candidate key set must not be materialised")


class AuthorityLimitTests(unittest.TestCase):
    def test_plan_must_match_required_prefix_identities(self) -> None:
        first, second, unrelated = map(network, ("8.8.8.0/24", "8.8.9.0/24", "8.8.10.0/24"))
        policy = Policy((second,), frozenset())
        feed = Feed({first: LOCATION}, ())
        for planned in ({first}, {first, unrelated}):
            with self.subTest(planned=planned):
                evidence = Mock()
                evidence.transport = Transport()
                evidence.as_registrant.return_value = "ORG-OWNER"

                def ranges(prefix: Network, _: Deadline) -> tuple[list[Registration], Registration]:
                    record = Registration(Span.of(prefix), "ORG-OWNER", (MANAGED,))
                    return [record], record

                evidence.ranges.side_effect = ranges
                report = Report("audit")
                with patch(
                    "ip_geofeed.authority.discovery._candidate_prefixes", return_value=planned
                ):
                    result = discover(
                        feed,
                        policy,
                        evidence,
                        Timer().deadline,
                        report,
                        lambda: (),
                        required=required_prefixes(feed.rows, policy.delegations),
                    )
                self.assertEqual(report.execution("authority").state, "incomplete")
                self.assertEqual(result.selected, ())
                evidence.as_registrant.assert_not_called()

    def test_limit_counts_distinct_prefixes_and_keeps_explicit_delegation_failure(self) -> None:
        explicit = network("8.8.0.0/23")
        parent = network("2001:db8::/48")
        child = network("2001:db8::/64")
        child_record = Registration(Span.of(child), "ORG-OWNER", (DELEGATED,))

        def ranges(prefix: Network, _: Deadline) -> tuple[list[Registration], Registration]:
            url = DELEGATED if prefix in {explicit, child} else MANAGED
            record = Registration(Span.of(prefix), "ORG-OWNER", (url,))
            return ([record, child_record] if prefix == parent else [record]), record

        policy = Policy((explicit, child), frozenset())
        for size in (1_023, 1_024, 1_025):
            with self.subTest(distinct=size):
                rows = {network(f"11.0.{i // 256}.{i % 256}"): LOCATION for i in range(size - 3)}
                rows.update({explicit: LOCATION, parent: LOCATION})
                evidence = Mock()
                evidence.transport = Transport(frozenset())
                evidence.as_registrant.return_value = "ORG-OWNER"
                evidence.ranges.side_effect = ranges
                evidence.corroborate.return_value = child_record
                report = Report("audit")

                result = discover(
                    Feed(rows, ()),
                    policy,
                    evidence,
                    Timer().deadline,
                    report,
                    lambda: (),
                    required=required_prefixes(rows, policy.delegations),
                )
                codes = {finding["code"] for finding in report.findings}
                if size <= 1_024:
                    self.assertEqual(report.execution("authority").work, Work(size, size, size))
                    self.assertEqual(evidence.ranges.call_count, size)
                    self.assertEqual(result.managed, {MANAGED})
                    self.assertEqual(result.urls, {MANAGED, DELEGATED})
                    self.assertIn("explicit-row-in-independent-delegation", codes)
                    self.assertNotIn("registry-query-count-limit", codes)
                else:
                    self.assertEqual(report.execution("authority").work, Work(None, 0, 0))
                    self.assertEqual(result.selected, ())
                    self.assertIn("registry-query-count-limit", codes)
                    evidence.as_registrant.assert_not_called()
                    evidence.ranges.assert_not_called()

    def test_oversized_feed_does_not_need_a_copy_of_candidate_keys(self) -> None:
        rows = _NoRowsIteration(
            {network(f"11.0.{i // 256}.{i % 256}"): LOCATION for i in range(1_025)}
        )
        evidence = Mock()
        report = Report("audit")
        result = discover(
            Feed(rows, ()),
            Policy((), frozenset()),
            evidence,
            Timer().deadline,
            report,
            lambda: (),
            required=required_prefixes(rows, ()),
        )
        self.assertEqual(result.selected, ())
        self.assertEqual(report.execution("authority").work, Work(None, 0, 0))
        evidence.as_registrant.assert_not_called()

    def test_incomplete_cell_does_not_publish_partial_prefix(self) -> None:
        parent, child, independent = map(network, ("8.8.0.0/24", "8.8.0.128/25", "2001:db8::/64"))
        primary = Registration(Span.of(parent), "ORG-OWNER", (PARTIAL,))
        child_record = Registration(Span.of(child), "ORG-OWNER", ())
        complete = Registration(Span.of(independent), "ORG-OWNER", (MANAGED,))
        evidence = Mock()
        evidence.transport = Transport(frozenset())
        evidence.as_registrant.return_value = "ORG-OWNER"
        evidence.ranges.side_effect = [([primary, child_record], primary), ([complete], complete)]
        evidence.corroborate.side_effect = FetchError("rdap-network-unavailable")
        report = Report("audit")
        result = discover(
            Feed({parent: LOCATION, independent: LOCATION}, ()),
            Policy((), frozenset()),
            evidence,
            Timer().deadline,
            report,
            lambda: (),
            required=frozenset({parent, independent}),
        )
        self.assertEqual(result.urls, {MANAGED})
        self.assertEqual(report.execution("authority").work, Work(2, 2, 1))
        self.assertEqual(
            fixture_document(report)["discovery"], {"selected_urls": 1, "managed_urls": 1}
        )
        evidence.corroborate.assert_called_once()
