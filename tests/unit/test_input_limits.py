"""Offline regressions for local input reads and distinct authority work."""

import errno
import os
import subprocess
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from ip_geofeed.domain.common import InputError
from ip_geofeed.feed.comparison import _validate_and_repair
from ip_geofeed.feed.files import (
    read_bounded,
    read_repair_source,
    read_revision,
    replace_repair_source,
    require_accepted_inputs,
)

CLI = Path(__file__).resolve().parents[2] / "geofeed"
CANDIDATE = b"8.8.8.0/24,US,US-CA,Current,0007\r\n"
SUCCESS = "OK: validated 1 geofeed prefixes and policy\n"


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
            patch("ip_geofeed.feed.files.os.fstat", side_effect=grow),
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
                        patch("ip_geofeed.feed.files.os.open", return_value=fd),
                        patch(f"ip_geofeed.feed.files.os.{operation}", side_effect=OSError),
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

    def test_format_expansion_is_bounded_before_staging(self) -> None:
        raw = CANDIDATE.replace(b"\r\n", b"\n")
        self.candidate.write_bytes(raw)
        with (
            patch("ip_geofeed.feed.comparison.BODY_LIMIT", len(raw)),
            patch("ip_geofeed.feed.files.NamedTemporaryFile") as stage,
            self.assertRaisesRegex(InputError, "^input-size-limit$") as caught,
        ):
            _validate_and_repair(self.candidate)
        self.assertEqual(caught.exception.severity, "incomplete")
        stage.assert_not_called()
        self.assertEqual(self.candidate.read_bytes(), raw)

    def test_format_repair_cannot_turn_bare_cr_into_a_separator(self) -> None:
        for ending in (b"\r", b"\r\r\n"):
            with self.subTest(ending=ending):
                raw = CANDIDATE.removesuffix(b"\r\n") + ending
                self.candidate.write_bytes(raw)
                with self.assertRaisesRegex(InputError, "^bare-cr$"):
                    _validate_and_repair(self.candidate)
                self.assertEqual(self.candidate.read_bytes(), raw)
                self.assertEqual(list(self.directory.iterdir()), [self.candidate])

    def test_repair_refuses_changed_source_and_removes_staged_file(self) -> None:
        raw = CANDIDATE.replace(b"\r\n", b"\n")
        moved = self.directory / "moved.csv"
        for conflict in ("bytes", "mode", "identity"):
            with self.subTest(conflict=conflict):
                self.candidate.write_bytes(raw)
                self.candidate.chmod(0o640)
                original, info = read_repair_source(self.candidate)
                if conflict == "bytes":
                    self.candidate.write_bytes(raw.replace(b"Current", b"Changed"))
                elif conflict == "mode":
                    self.candidate.chmod(0o600)
                else:
                    self.candidate.rename(moved)
                    self.candidate.write_bytes(raw)
                    self.candidate.chmod(0o640)
                expected = self.candidate.read_bytes()
                status = self.candidate.stat()
                names = set(self.directory.iterdir())
                with (
                    patch("ip_geofeed.feed.files.os.replace") as replace,
                    self.assertRaisesRegex(InputError, "^format-repair-source-changed$"),
                ):
                    replace_repair_source(self.candidate, original, info, CANDIDATE)
                replace.assert_not_called()
                current = self.candidate.stat()
                self.assertEqual((current.st_ino, current.st_mode), (status.st_ino, status.st_mode))
                self.assertEqual(self.candidate.read_bytes(), expected)
                self.assertEqual(set(self.directory.iterdir()), names)

    def test_failed_replace_keeps_source_and_removes_staged_file(self) -> None:
        raw = CANDIDATE.replace(b"\r\n", b"\n")
        self.candidate.write_bytes(raw)
        original, info = read_repair_source(self.candidate)
        with (
            patch("ip_geofeed.feed.files.os.replace", side_effect=PermissionError) as replace,
            self.assertRaises(PermissionError),
        ):
            replace_repair_source(self.candidate, original, info, CANDIDATE)
        replace.assert_called_once()
        self.assertEqual(self.candidate.read_bytes(), raw)
        self.assertEqual(self.candidate.stat().st_ino, info.st_ino)
        self.assertEqual(list(self.directory.iterdir()), [self.candidate])

    def test_repair_cannot_replace_a_read_only_feed_via_directory_access(self) -> None:
        raw = CANDIDATE.replace(b"\r\n", b"\n")
        self.candidate.write_bytes(raw)
        self.candidate.chmod(0o444)
        with (
            patch("ip_geofeed.feed.files.NamedTemporaryFile") as stage,
            self.assertRaisesRegex(InputError, "^format-repair-source-read-only$"),
        ):
            _validate_and_repair(self.candidate)
        stage.assert_not_called()
        self.assertEqual(self.candidate.read_bytes(), raw)

    def test_missing_git_keeps_historical_and_accepted_classifications(self) -> None:
        revision = "a" * 40
        with (
            patch("ip_geofeed.feed.files.subprocess.run", side_effect=FileNotFoundError) as git,
            self.assertRaisesRegex(InputError, "^base-revision-unavailable$") as base,
        ):
            read_revision(revision)
        self.assertEqual(base.exception.severity, "incomplete")
        self.assertEqual(git.call_count, 1)
        with (
            patch("ip_geofeed.feed.files.subprocess.run", side_effect=FileNotFoundError) as git,
            self.assertRaisesRegex(InputError, "^accepted-feed-unavailable$") as accepted,
        ):
            require_accepted_inputs(revision, b"", b"")
        self.assertEqual(accepted.exception.severity, "incomplete")
        self.assertEqual(git.call_count, 1)
