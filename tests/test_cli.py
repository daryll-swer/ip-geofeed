"""Offline subprocess checks for candidate validation and advisory history."""

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

CLI = Path(__file__).resolve().parents[1] / "scripts" / "validate_geofeed.py"
CANDIDATE = b"8.8.8.0/24,US,US-CA,Current,0007\r\n"
SUCCESS = "OK: validated 1 geofeed prefixes and policy\n"
REVISION = "a" * 40
MAX_BYTES = 20 * 1024 * 1024


class ValidateCliTests(unittest.TestCase):
    def setUp(self) -> None:
        self.work = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.candidate = self.work / "geofeed.csv"
        self.candidate.write_bytes(CANDIDATE)
        self.base = self.work / "historical feed.csv"
        self.log = self.work / "git-args"

    def cli(
        self, *options: str | Path, env: dict[str, str] | None = None
    ) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [
                sys.executable,
                "-B",
                "-bb",
                "-X",
                "dev",
                "-X",
                "warn_default_encoding",
                "-W",
                "error",
                str(CLI),
                *map(str, options),
            ],
            cwd=self.work,
            env=env,
            capture_output=True,
            encoding="utf-8",
            check=False,
            timeout=25,
        )

    def fake_git(
        self, size: int, content: bytes = b"", *, status: int = 0, object_type: str = "commit"
    ) -> dict[str, str]:
        git = self.work / "git"
        git.write_text(
            "#!/bin/sh\n"
            'printf "%s\\n" "$@" >> "$TEST_GIT_LOG"\n'
            'case "$4" in\n'
            '    -t) printf "%s\\n" "$TEST_GIT_TYPE" ;;\n'
            '    -s) if [ "$TEST_GIT_STATUS" -ne 0 ]; then exit "$TEST_GIT_STATUS"; fi\n'
            '        printf "%s\\n" "$TEST_GIT_SIZE" ;;\n'
            '    blob) printf "%s" "$TEST_GIT_CONTENT" ;;\n'
            "    *) exit 91 ;;\n"
            "esac\n",
            encoding="utf-8",
        )
        git.chmod(0o700)
        return os.environ | {
            "PATH": f"{self.work}{os.pathsep}{os.environ.get('PATH', os.defpath)}",
            "TEST_GIT_CONTENT": content.decode("ascii"),
            "TEST_GIT_LOG": str(self.log),
            "TEST_GIT_SIZE": str(size),
            "TEST_GIT_STATUS": str(status),
            "TEST_GIT_TYPE": object_type,
        }

    def assert_unavailable(self, result: subprocess.CompletedProcess[str], reason: str) -> None:
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, SUCCESS)  # No misleading additions or byte comparison.
        self.assertEqual(result.stderr, f"WARNING: historical comparison unavailable ({reason})\n")

    def test_missing_or_nonregular_history_is_advisory(self) -> None:
        self.assert_unavailable(self.cli("--base", self.base), "base-file-unavailable")
        self.assert_unavailable(self.cli("--base", self.work), "base-file-unavailable")

    def test_empty_malformed_and_obsolete_history_are_advisory(self) -> None:
        for raw, reason in (
            (b"", "empty-feed"),
            (b"# No rows\r\n", "empty-feed"),
            (b"not-a-prefix,,,,\r\n", "invalid-prefix"),
            (b"8.8.8.0/24,AN,,,\r\n", "unknown-country"),
        ):
            with self.subTest(reason=reason, raw=raw):
                self.base.write_bytes(raw)
                self.assert_unavailable(self.cli("--base", self.base), reason)

    def test_oversized_path_history_is_advisory(self) -> None:
        with self.base.open("wb") as handle:
            handle.truncate(MAX_BYTES + 1)
        self.assert_unavailable(self.cli("--base", self.base), "input-size-limit")

    def test_invalid_candidate_and_policy_fail_before_git_lookup(self) -> None:
        env = self.fake_git(len(CANDIDATE), CANDIDATE)
        self.candidate.write_bytes(CANDIDATE.replace(b"\r\n", b"\n"))
        result = self.cli(f"--base-revision={REVISION}", env=env)
        self.assertEqual((result.returncode, result.stdout), (1, ""))
        self.assertEqual(result.stderr, "ERROR: publication-requires-crlf\n")
        self.candidate.write_bytes(CANDIDATE)
        policy = self.work / "invalid policy.json"
        policy.write_text("{}", encoding="utf-8")
        result = self.cli("--policy", policy, f"--base-revision={REVISION}", env=env)
        self.assertEqual((result.returncode, result.stdout), (1, ""))
        self.assertEqual(result.stderr, "ERROR: invalid-policy\n")
        self.assertFalse(self.log.exists())

    def test_tag_hash_is_not_peeled_to_a_commit(self) -> None:
        result = self.cli(f"--base-revision={REVISION}", env=self.fake_git(1, object_type="tag"))
        self.assert_unavailable(result, "base-revision-not-commit")
        self.assertEqual(self.log.read_text(encoding="utf-8").splitlines()[-2:], ["-t", REVISION])

    def test_byte_only_history_is_separate_from_location_changes(self) -> None:
        self.base.write_bytes(CANDIDATE)
        result = self.cli("--base", self.base)
        self.assertEqual((result.returncode, result.stdout, result.stderr), (0, SUCCESS, ""))
        self.base.write_bytes(b"# Historical comment\n" + CANDIDATE.replace(b"\r\n", b"\n"))
        result = self.cli("--base", self.base)
        self.assertEqual((result.returncode, result.stderr), (0, ""))
        self.assertEqual(
            result.stdout,
            "NOTE: historical comparison found byte-only differences (no location changes)\n"
            + SUCCESS,
        )

    def test_location_changes_keep_sorted_before_after_json(self) -> None:
        self.candidate.write_bytes(CANDIDATE + b"9.9.9.0/24,,,,\r\n")
        self.base.write_bytes(b"8.8.8.0/24,US,US-CA,Previous,0007\n8.8.9.0/24,,,,\n")
        result = self.cli("--base", self.base)
        self.assertEqual((result.returncode, result.stderr), (0, ""))
        lines = result.stdout.splitlines()
        self.assertEqual(lines[-1], "OK: validated 2 geofeed prefixes and policy")
        self.assertEqual(
            [json.loads(line) for line in lines[:-1]],
            [
                {
                    "prefix": "8.8.8.0/24",
                    "before": ["US", "US-CA", "Previous", "0007"],
                    "after": ["US", "US-CA", "Current", "0007"],
                },
                {"prefix": "8.8.9.0/24", "before": ["", "", "", ""], "after": None},
                {"prefix": "9.9.9.0/24", "before": None, "after": ["", "", "", ""]},
            ],
        )

    def test_only_full_revisions_reach_git(self) -> None:
        env = self.fake_git(len(CANDIDATE), CANDIDATE)
        for value in ("", "0" * 40, "HEAD", "--help", f"{REVISION}:geofeed.csv"):
            with self.subTest(value=value):
                reason = (
                    "missing-base-revision" if value in {"", "0" * 40} else "invalid-base-revision"
                )
                self.assert_unavailable(self.cli(f"--base-revision={value}", env=env), reason)
        self.assertFalse(self.log.exists())

    def test_git_checks_size_before_reading_and_skips_unusable_objects(self) -> None:
        for size, status, reason in (
            (MAX_BYTES + 1, 0, "input-size-limit"),
            (0, 0, "empty-feed"),
            (0, 1, "base-revision-unavailable"),
        ):
            with self.subTest(reason=reason):
                self.log.unlink(missing_ok=True)
                result = self.cli(
                    f"--base-revision={REVISION}", env=self.fake_git(size, status=status)
                )
                self.assert_unavailable(result, reason)
                self.assertEqual(
                    self.log.read_text(encoding="utf-8").splitlines(),
                    [
                        "--no-lazy-fetch",
                        "--no-replace-objects",
                        "cat-file",
                        "-t",
                        REVISION,
                        "--no-lazy-fetch",
                        "--no-replace-objects",
                        "cat-file",
                        "-s",
                        f"{REVISION}:geofeed.csv",
                    ],
                )

    def test_git_comparison_handles_valid_blob_and_rejects_size_mismatch(self) -> None:
        old = CANDIDATE.replace(b"Current", b"Previous")
        result = self.cli(f"--base-revision={REVISION}", env=self.fake_git(len(old), old))
        self.assertEqual((result.returncode, result.stderr), (0, ""))
        self.assertEqual(json.loads(result.stdout.splitlines()[0])["before"][2], "Previous")
        self.assertEqual(
            self.log.read_text(encoding="utf-8").splitlines()[3::5], ["-t", "-s", "blob"]
        )
        result = self.cli(f"--base-revision={REVISION}", env=self.fake_git(len(old) + 1, old))
        self.assert_unavailable(result, "base-object-size-mismatch")
