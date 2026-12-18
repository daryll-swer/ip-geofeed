import unittest
from subprocess import TimeoutExpired
from unittest.mock import call, patch

from ip_geofeed.domain.common import BODY_LIMIT, InputError
from ip_geofeed.domain.networks import network
from ip_geofeed.feed.files import read_revision
from ip_geofeed.feed.parser import parse_feed


class FeedTests(unittest.TestCase):
    def test_input_code_does_not_depend_on_display_wording(self) -> None:
        with self.assertRaisesRegex(InputError, "^line 2: invalid-prefix$") as caught:
            parse_feed(b"# comment\r\ninvalid-prefix,,,,\r\n", own=True)
        error = caught.exception
        with patch.object(InputError, "__str__", return_value="Line 1: invalid prefix"):
            self.assertEqual(str(error), "Line 1: invalid prefix")
            self.assertEqual(error.code, "invalid-prefix")
            self.assertEqual(error.severity, "failure")
            self.assertEqual(error.line, 2)

    def test_optional_fields_comments_and_reserved_legacy_blank(self) -> None:
        feed = parse_feed(
            "8.8.8.0/24,,sg-05,北\u200d区,0007 # not part of the feed\r\n"
            '8.8.8.1,ZZ\r\n2001:4860:0000::/32,sg,sg-05,"A,B",\r\n'
            "8.8.9.1 # omitted fields\r\n".encode(),
            own=True,
        )
        self.assertEqual(feed.rows[network("8.8.8.0/24")], ("", "SG-05", "北\u200d区", "0007 "))
        self.assertEqual(feed.rows[network("8.8.8.1")], ("", "", "", ""))
        self.assertIn(("legacy-blank-country", 2), feed.warnings)
        self.assertIn(("comma-in-locality", 3), feed.warnings)

    def test_extra_fields_ignored_and_unsigned_authenticator_comments(self) -> None:
        raw = b"8.8.8.0/24,US,US-CA,Sample,0099,next,extension\r\n# RPKI Signature:\r\n# data\r\n"
        feed = parse_feed(raw, own=True)
        self.assertEqual(feed.rows[network("8.8.8.0/24")], ("US", "US-CA", "Sample", "0099"))
        self.assertIn(("extra-fields-ignored", 1), feed.warnings)

    def test_strict_vs_interoperable_newlines(self) -> None:
        raw = b"8.8.8.8,,,,\n"
        self.assertIn(("lf-line-ending", 0), parse_feed(raw, own=False).warnings)
        with self.assertRaisesRegex(InputError, "publication-requires-crlf"):
            parse_feed(raw, own=True)
        with self.assertRaisesRegex(InputError, "bare-cr"):
            parse_feed(b"8.8.8.8,,,,\r", own=False)

    def test_rejects_bad_csv_iso_and_prefixes_without_echoing_input(self) -> None:
        cases = (
            (b"8.8.8.8,XK,,,", "unknown-country"),
            (b"8.8.8.8,SG,SG-99,,", "unknown-subdivision"),
            (b"8.8.8.8,SG,US-CA,,", "inconsistent-subdivision"),
            (b'8.8.8.8,US,,bad"quote,', "invalid-csv"),
            (b'8.8.8.8,US,,"bad#comment",', "invalid-csv"),
            (b"8.8.8.9/24,,,,", "invalid-prefix"),
            (b"8.8.8.0/255.255.255.0,,,,", "invalid-prefix"),
            (b"8.8.8.8,,,,\xff", "invalid-utf8"),
            (b"\xef\xbb\xbf8.8.8.8,,,,", "utf8-bom"),
            (b"8.8.8.8,US,,\x00,", "control-character"),
        )
        for raw, reason in cases:
            with self.subTest(reason=reason), self.assertRaisesRegex(InputError, reason) as error:
                parse_feed(raw, own=True)
            self.assertEqual(error.exception.severity, "failure")

    def test_feed_resource_limits_have_explicit_incomplete_severity(self) -> None:
        with (
            patch("ip_geofeed.feed.records.BODY_LIMIT", 1),
            self.assertRaises(InputError) as size_error,
        ):
            parse_feed(b"8.8.8.8,,,,\r\n", own=True)
        self.assertEqual(
            (size_error.exception.code, size_error.exception.line, size_error.exception.severity),
            ("input-size-limit", None, "incomplete"),
        )
        with self.assertRaisesRegex(InputError, "^line 1: record-size-limit$") as record_error:
            parse_feed(b"8.8.8.8,US,," + b"x" * 131072 + b",\r\n", own=True)
        self.assertEqual(
            (
                record_error.exception.code,
                record_error.exception.line,
                record_error.exception.severity,
            ),
            ("record-size-limit", 1, "incomplete"),
        )

    def test_canonical_duplicates_and_nesting(self) -> None:
        with self.assertRaisesRegex(InputError, "duplicate-prefix"):
            parse_feed(b"2001:4860::1\r\n2001:4860:0:0:0:0:0:1/128", own=True)
        with self.assertRaisesRegex(InputError, "duplicate-prefix"):
            parse_feed(b"8.8.8.8\r\n8.8.8.8/32", own=True)
        self.assertEqual(len(parse_feed(b"2001:4860::/32\r\n2001:4860:1::/48", own=True).rows), 2)


class HistoricalBlobTests(unittest.TestCase):
    def test_historical_revision_rejects_tag_without_peeling_it(self) -> None:
        revision = "b" * 40
        with patch("ip_geofeed.feed.files.git_output", return_value=b"tag\n") as git:
            with self.assertRaisesRegex(InputError, "^base-revision-not-commit$"):
                read_revision(revision)
            git.assert_called_once_with("-t", revision)

    def test_requires_commit_and_reads_exact_sized_bytes(self) -> None:
        revision = "a" * 40
        spec = f"{revision}:geofeed.csv"
        with patch(
            "ip_geofeed.feed.files.git_output",
            side_effect=[b"commit\n", b"2\n", b"blob\n", b"\r\n"],
        ) as git:
            self.assertEqual(read_revision(revision), b"\r\n")
            self.assertEqual(
                git.call_args_list,
                [call("-t", revision), call("-s", spec), call("-t", spec), call("blob", spec)],
            )

    def test_invalid_revision_never_reaches_git(self) -> None:
        with patch("ip_geofeed.feed.files.git_output") as git:
            with self.assertRaisesRegex(InputError, "^invalid-base-revision$"):
                read_revision("HEAD")
            git.assert_not_called()

    def test_bad_or_oversized_object_fails_before_any_blob_read(self) -> None:
        for size in (b"0\n", b"3 ", b"-1\n", f"{BODY_LIMIT + 1}\n".encode("ascii")):
            with (
                self.subTest(size=size),
                patch("ip_geofeed.feed.files.git_output", side_effect=[b"commit\n", size]) as git,
                self.assertRaises(InputError),
            ):
                read_revision("c" * 40)
            self.assertEqual(git.call_count, 2)

    def test_size_mismatch_is_unavailable(self) -> None:
        with (
            patch(
                "ip_geofeed.feed.files.git_output",
                side_effect=[b"commit\n", b"2\n", b"blob\n", b"x"],
            ),
            self.assertRaisesRegex(InputError, "^base-object-size-mismatch$"),
        ):
            read_revision("d" * 40)

    def test_git_timeout_is_incomplete_without_extracting_a_blob(self) -> None:
        with (
            patch(
                "ip_geofeed.feed.files.subprocess.run", side_effect=TimeoutExpired("git", 10)
            ) as git,
            self.assertRaisesRegex(InputError, "^base-revision-unavailable$") as error,
        ):
            read_revision("d" * 40)
        self.assertEqual(error.exception.severity, "incomplete")
        git.assert_called_once()
