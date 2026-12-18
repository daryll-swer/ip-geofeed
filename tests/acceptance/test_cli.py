"""Exercise the strict launcher with offline inputs and a synthetic Git executable."""

import json
import os
import shlex
import shutil
import subprocess
import tempfile
import unittest
from itertools import permutations
from pathlib import Path

from ip_geofeed.domain.common import BODY_LIMIT

CLI = Path(__file__).resolve().parents[2] / "geofeed"
CANDIDATE = b"8.8.8.0/24,US,US-CA,Current,0007\r\n"
SUCCESS = "OK: validated 1 geofeed prefixes\n"
BYTE_ONLY = "NOTE: historical comparison found byte-only differences (no location changes)\n"
REVISION = "a" * 40
GIT_COMMAND = ["--no-lazy-fetch", "--no-replace-objects", "cat-file"]


class CliTests(unittest.TestCase):
    def setUp(self) -> None:
        self.work = Path(self.enterContext(tempfile.TemporaryDirectory(prefix="geofeed cli ")))
        self.launcher = CLI
        self.candidate = self.work / "geofeed.csv"
        self.candidate.write_bytes(CANDIDATE)
        self.base = self.work / "historical feed.csv"
        self.log = self.work / "git-args"

    def cli(
        self, *argv: str | Path, env: dict[str, str] | None = None
    ) -> subprocess.CompletedProcess[str]:
        # A hosted runner must still be able to exercise the local editor's workflow.
        local = os.environ.copy()
        local.pop("CI", None)
        local.pop("GITHUB_ACTIONS", None)
        # Run the actual checkout launcher by absolute path, from the input directory.
        return subprocess.run(  # noqa: S603
            [str(self.launcher), *map(str, argv)],
            cwd=self.work,
            env=local | (env or {}),
            capture_output=True,
            encoding="utf-8",
            check=False,
            timeout=35,
        )

    def managed_checkout(self) -> None:
        # Give the real launcher its own root so a repair cannot touch the published CSV.
        self.launcher = self.work / "geofeed"
        shutil.copy(CLI, self.launcher)
        shutil.copytree(CLI.parent / "src", self.work / "src", symlinks=True)
        shutil.copy(CLI.parent / ".python-version", self.work)
        (self.work / ".tooling").symlink_to(CLI.parent / ".tooling", target_is_directory=True)

    def test_local_repair_preserves_records_and_leaves_clean_file_untouched(self) -> None:
        self.managed_checkout()
        comment = b"# keep this spacing  "
        row = b'192.0.2.0/24, in , IN-KA ,"Bengaluru",0007'
        other = "2001:db8::/48,FR,,Nîmes,".encode()
        raw = b"\xef\xbb\xbf" + comment + b"\n\r\n" + row + b"\n" + other
        expected = b"\r\n".join([comment, b"", row, other, b""])
        self.candidate.write_bytes(raw)
        self.candidate.chmod(0o640)
        self.assertEqual(self.cli("validate", "--check").returncode, 1)
        self.assertEqual(self.candidate.read_bytes(), raw)
        repaired = self.cli("validate")
        self.assertEqual(repaired.returncode, 0, repaired.stderr)
        self.assertIn("FIXED:", repaired.stdout)
        self.assertEqual(self.candidate.read_bytes(), expected)
        before = self.candidate.stat()
        self.assertEqual(before.st_mode & 0o777, 0o640)
        for args in (("validate",), ("validate", "--check")):
            result = self.cli(*args)
            self.assertEqual(result.returncode, 0)
            self.assertNotIn("FIXED:", result.stdout)
            self.assertEqual(self.candidate.read_bytes(), expected)
            after = self.candidate.stat()
            self.assertEqual(after.st_ino, before.st_ino)
            self.assertEqual(after.st_mtime_ns, before.st_mtime_ns)

    def assert_read_only_validation(self, *args: str, env: dict[str, str] | None = None) -> None:
        for raw, code, hint in (
            (CANDIDATE, "", ""),
            (CANDIDATE[:-2], "publication-requires-final-crlf", "End the last line with CRLF."),
            (
                CANDIDATE[:-2] + b"\n",
                "publication-requires-crlf",
                "Use CRLF line endings throughout the file.",
            ),
        ):
            with self.subTest(args=args, env=env, code=code):
                self.candidate.write_bytes(raw)
                before = self.candidate.stat()
                result = self.cli("validate", *args, env=env)
                if code:
                    self.assertEqual((result.returncode, result.stdout), (1, ""))
                    self.assertEqual(result.stderr, f"ERROR: {code}\n{hint}\nNo changes written.\n")
                else:
                    self.assertEqual(
                        (result.returncode, result.stdout, result.stderr), (0, SUCCESS, "")
                    )
                self.assertEqual(self.candidate.read_bytes(), raw)
                after = self.candidate.stat()
                self.assertEqual(
                    (after.st_ino, after.st_mtime_ns), (before.st_ino, before.st_mtime_ns)
                )

    def test_repair_belongs_only_to_plain_local_validation(self) -> None:
        self.assert_read_only_validation()  # Outside the checkout.
        self.managed_checkout()
        self.assert_read_only_validation("--check")
        self.assert_read_only_validation("geofeed.csv")
        for variable in ("CI", "GITHUB_ACTIONS"):
            for value in ("true", ""):
                self.assert_read_only_validation(env={variable: value})

    def test_comparison_never_repairs_lf_input(self) -> None:
        self.managed_checkout()
        raw = CANDIDATE.replace(b"\r\n", b"\n")
        self.candidate.write_bytes(raw)
        result = self.cli("compare", "--base", "geofeed.csv")
        self.assertEqual(result.returncode, 1)
        self.assertEqual(self.candidate.read_bytes(), raw)

    def test_check_rejects_each_format_that_local_validation_repairs(self) -> None:
        self.managed_checkout()
        canonical = b"192.0.2.0/24,IN,,,\r\n"
        for raw in (b"\xef\xbb\xbf" + canonical, canonical[:-2] + b"\n", canonical[:-2]):
            with self.subTest(raw=raw):
                self.candidate.write_bytes(raw)
                self.assertEqual(self.cli("validate", "--check").returncode, 1)
                self.assertEqual(self.candidate.read_bytes(), raw)
                repaired = self.cli("validate")
                self.assertEqual(repaired.returncode, 0, repaired.stderr)
                self.assertIn("FIXED:", repaired.stdout)
                self.assertEqual(self.candidate.read_bytes(), canonical)

    def test_publication_rejects_row_warnings_before_any_repair(self) -> None:
        self.managed_checkout()
        cases = (
            ("omitted-fields", b"192.0.2.0/24,IN"),
            ("extra-fields-ignored", b"192.0.2.0/24,IN,,,,extra"),
            ("legacy-blank-country", b"192.0.2.0/24,ZZ,,,"),
            ("noncanonical-ipv6", b"2001:0db8::/32,,,,"),
            ("noncanonical-ipv6", b"2001:db8:0:0:0:0:0:1,,,,"),
            ("noncanonical-ipv6", b"2001:DB8::1,,,,"),
            ("noncanonical-ipv6", b" 2001:db8::1 ,,,,"),
            ("comma-in-locality", b'192.0.2.0/24,IN,,"A,B",'),
        )
        for code, row in cases:
            canonical = b"# comment\r\n" + CANDIDATE + row + b"\r\n"
            needs_repair = b"\xef\xbb\xbf" + canonical.replace(b"\r\n", b"\n").rstrip(b"\n")
            for args, raw in (((), canonical), (("--check",), canonical), ((), needs_repair)):
                with self.subTest(code=code, row=row, args=args, repair=raw == needs_repair):
                    self.candidate.write_bytes(raw)
                    before = self.candidate.stat()
                    result = self.cli("validate", *args)
                    self.assertEqual((result.returncode, result.stdout), (1, ""))
                    self.assertIn(f"ERROR: line 3: {code}\n", result.stderr)
                    self.assertGreaterEqual(len(result.stderr.splitlines()), 3)
                    self.assertIn("No changes written.", result.stderr)
                    self.assertNotIn(row.decode(), result.stderr)
                    self.assertEqual(self.candidate.read_bytes(), raw)
                    self.assertEqual(self.candidate.stat().st_ino, before.st_ino)

    def test_ipv6_address_and_host_cidr_validate_and_compare(self) -> None:
        self.managed_checkout()
        bare = b"2001:db8::1,,,,\r\n"
        cidr = b"2001:db8::1/128,,,,\r\n"
        noncanonical = b"2001:DB8::1,,,,\r\n"
        for raw, history, advisory in (
            (bare, noncanonical, ""),
            (cidr, bare, ""),
            (noncanonical, cidr, "WARNING: noncanonical-ipv6 (line 1)\n"),
        ):
            with self.subTest(raw=raw):
                self.candidate.write_bytes(raw)
                self.base.write_bytes(history)
                if not advisory:
                    for args in ((), ("--check",)):
                        checked = self.cli("validate", *args)
                        self.assertEqual(
                            (checked.returncode, checked.stdout, checked.stderr), (0, SUCCESS, "")
                        )
                compared = self.cli("compare", "--base", self.base)
                self.assertEqual(
                    (compared.returncode, compared.stdout, compared.stderr),
                    (0, BYTE_ONLY + advisory + SUCCESS, ""),
                )
                self.assertEqual(self.candidate.read_bytes(), raw)
                self.assertEqual(self.base.read_bytes(), history)

    def test_comparison_remains_advisory_for_omitted_fields(self) -> None:
        raw = b"192.0.2.0/24,IN\r\n"
        self.candidate.write_bytes(raw)
        self.base.write_bytes(b"192.0.2.0/24,IN,,,0007,extension\n")
        result = self.cli("compare", "--base", self.base)
        self.assertEqual((result.returncode, result.stderr), (0, ""))
        self.assertIn("WARNING: omitted-fields (line 1)", result.stdout)
        self.assertEqual(json.loads(result.stdout.splitlines()[0])["before"][-1], "0007")
        self.assertEqual(self.candidate.read_bytes(), raw)

    def test_comparison_accepts_unterminated_candidate_and_history_without_writing(self) -> None:
        self.managed_checkout()
        raw = CANDIDATE[:-2]
        history = raw.replace(b"Current", b"Previous")
        self.candidate.write_bytes(raw)
        self.base.write_bytes(history)

        result = self.cli("compare", "--base", self.base)

        self.assertEqual((result.returncode, result.stderr), (0, ""))
        diff, status = result.stdout.splitlines()
        self.assertEqual(json.loads(diff)["before"], ["US", "US-CA", "Previous", "0007"])
        self.assertEqual(json.loads(diff)["after"], ["US", "US-CA", "Current", "0007"])
        self.assertEqual(status, SUCCESS.rstrip())
        self.assertEqual(self.candidate.read_bytes(), raw)
        self.assertEqual(self.base.read_bytes(), history)

    def test_invalid_data_never_causes_a_partial_rewrite(self) -> None:
        self.managed_checkout()
        invalid_inputs = (
            b"\xef\xbb\xbf\xef\xbb\xbf" + CANDIDATE,
            b"# private\xff\n" + CANDIDATE,
            b"192.0.2.0/24,,,,\r\r\n",
            b'192.0.2.0/24,IN,,bad"quote,\n',
            b"192.0.2.0/24,IN,US-CA,,\n",
            b"192.0.2.0/24,,,,\n" * 2,
            "".join(f"2001:db8::{i:x}/128,,,,\n" for i in range(1025)).encode("ascii"),
        )
        for case, raw in enumerate(invalid_inputs):
            with self.subTest(case=case):
                self.candidate.write_bytes(raw)
                self.assertEqual(self.cli("validate").returncode, 1)
                self.assertEqual(self.candidate.read_bytes(), raw)

    def test_bare_validation_does_not_replace_linked_files(self) -> None:
        self.managed_checkout()
        raw = CANDIDATE[:-2]
        self.base.write_bytes(raw)
        self.candidate.unlink()
        self.candidate.symlink_to(self.base)
        self.assertEqual(self.cli("validate").returncode, 1)
        self.assertTrue(self.candidate.is_symlink())
        self.candidate.unlink()
        self.candidate.hardlink_to(self.base)
        self.assertEqual(self.cli("validate").returncode, 1)
        self.assertTrue(self.candidate.samefile(self.base))
        self.assertEqual(self.base.read_bytes(), raw)

    def fake_git(
        self,
        size: int,
        content: bytes = b"",
        *,
        status: int = 0,
        object_type: str = "commit",
        feed_type: str = "blob",
        blob_status: int = 0,
    ) -> dict[str, str]:
        git = self.work / "git"
        fixture = self.work / "git-object"
        fixture.write_bytes(content)
        git.write_text(
            "#!/bin/sh\n"
            f'printf "%s\\n" "$@" >> {shlex.quote(str(self.log))}\n'
            'case "$4" in\n'
            '    -t) case "$5" in\n'
            f'        *:geofeed.csv) printf "%s\\n" {shlex.quote(feed_type)} ;;\n'
            f'        *) printf "%s\\n" {shlex.quote(object_type)} ;;\n'
            "        esac ;;\n"
            f"    -s) if [ {status} -ne 0 ]; then exit {status}; fi\n"
            f'        printf "%s\\n" {size} ;;\n'
            f"    blob) if [ {blob_status} -ne 0 ]; then exit {blob_status}; fi\n"
            f"          /bin/cat {shlex.quote(str(fixture))} ;;\n"
            "    *) exit 91 ;;\n"
            "esac\n",
            encoding="utf-8",
        )
        git.chmod(0o700)
        return os.environ | {"PATH": f"{self.work}{os.pathsep}{os.environ.get('PATH', os.defpath)}"}

    def assert_unavailable(self, result: subprocess.CompletedProcess[str], reason: str) -> None:
        self.assertEqual((result.returncode, result.stdout), (0, SUCCESS))
        self.assertEqual(result.stderr, f"WARNING: historical comparison unavailable ({reason})\n")

    def test_launcher_ignores_injected_pythonpath_and_preserves_relative_paths(self) -> None:
        for name in ("ip_geofeed.py", "sitecustomize.py", "pycountry.py"):
            (self.work / name).write_text('raise RuntimeError("injected")\n', encoding="utf-8")
        path = self.work / "candidate feed.csv"
        path.write_bytes(CANDIDATE)
        result = self.cli("validate", path.name, env=os.environ | {"PYTHONPATH": str(self.work)})
        self.assertEqual((result.returncode, result.stdout, result.stderr), (0, SUCCESS, ""))

    def test_missing_or_nonregular_history_is_advisory(self) -> None:
        self.assert_unavailable(self.cli("compare", "--base", self.base), "base-file-unavailable")
        self.assert_unavailable(self.cli("compare", "--base", self.work), "base-file-unavailable")

    def test_empty_malformed_and_obsolete_history_are_advisory(self) -> None:
        for raw, reason in (
            (b"", "empty-feed"),
            (b"# No rows\r\n", "empty-feed"),
            (b"not-a-prefix,,,,\r\n", "invalid-prefix"),
            (b"8.8.8.0/24,AN,,,\r\n", "unknown-country"),
        ):
            with self.subTest(reason=reason, raw=raw):
                self.base.write_bytes(raw)
                self.assert_unavailable(self.cli("compare", "--base", self.base), reason)

    def test_oversized_record_rejects_validation_without_repair(self) -> None:
        self.managed_checkout()
        raw = b"# comment\n" * 6 + b"192.0.2.0/24,IN,," + b"x" * 131072 + b",\n"
        self.candidate.write_bytes(raw)
        result = self.cli("validate")
        self.assertEqual((result.returncode, result.stdout), (1, ""))
        self.assertEqual(result.stderr, "ERROR: line 7: record-size-limit\n")
        self.assertEqual(self.candidate.read_bytes(), raw)

    def test_oversized_path_history_is_advisory(self) -> None:
        with self.base.open("wb") as handle:
            handle.truncate(BODY_LIMIT + 1)
        self.assert_unavailable(self.cli("compare", "--base", self.base), "input-size-limit")

    def test_invalid_candidate_fails_before_git_lookup(self) -> None:
        env = self.fake_git(len(CANDIDATE), CANDIDATE)
        self.candidate.write_bytes(CANDIDATE.replace(b"\r\n", b"\n"))
        result = self.cli("compare", f"--base-revision={REVISION}", env=env)
        self.assertEqual((result.returncode, result.stdout), (1, ""))
        self.assertEqual(result.stderr, "ERROR: publication-requires-crlf\n")
        self.assertFalse(self.log.exists())

    def test_identical_history_produces_no_diff(self) -> None:
        self.base.write_bytes(CANDIDATE)
        result = self.cli("compare", "--base", self.base.name)
        self.assertEqual((result.returncode, result.stdout, result.stderr), (0, SUCCESS, ""))

    def test_row_permutations_are_byte_only_differences(self) -> None:
        rows = (CANDIDATE.rstrip(b"\r\n"), b"9.9.9.0/24,,,,", b"2001:4860::/32,,,,")
        self.candidate.write_bytes(b"\r\n".join(rows) + b"\r\n")
        for ordering in permutations(rows):
            with self.subTest(ordering=ordering):
                self.base.write_bytes(b"# Historical comment\n" + b"\n".join(ordering) + b"\n")
                result = self.cli("compare", "--base", self.base)
                self.assertEqual((result.returncode, result.stderr), (0, ""))
                self.assertEqual(result.stdout, BYTE_ONLY + "OK: validated 3 geofeed prefixes\n")

    def test_location_changes_keep_sorted_before_after_json(self) -> None:
        self.candidate.write_bytes(CANDIDATE + b"9.9.9.0/24,,,,\r\n")
        self.base.write_bytes(b"8.8.8.0/24,US,US-CA,Previous,0007\n8.8.9.0/24,,,,\n")
        result = self.cli("compare", "--base", self.base)
        self.assertEqual((result.returncode, result.stderr), (0, ""))
        lines = result.stdout.splitlines()
        self.assertEqual(lines[-1], "OK: validated 2 geofeed prefixes")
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
                self.assert_unavailable(
                    self.cli("compare", f"--base-revision={value}", env=env), reason
                )
        self.assertFalse(self.log.exists())

    def test_tag_hash_is_not_peeled_to_a_commit(self) -> None:
        result = self.cli(
            "compare", f"--base-revision={REVISION}", env=self.fake_git(1, object_type="tag")
        )
        self.assert_unavailable(result, "base-revision-not-commit")
        self.assertEqual(
            self.log.read_text(encoding="utf-8").splitlines(), [*GIT_COMMAND, "-t", REVISION]
        )

    def test_git_checks_size_before_reading_and_skips_unusable_objects(self) -> None:
        for size, status, reason in (
            (BODY_LIMIT + 1, 0, "input-size-limit"),
            (0, 0, "empty-feed"),
            (0, 1, "base-revision-unavailable"),
        ):
            with self.subTest(reason=reason):
                self.log.unlink(missing_ok=True)
                result = self.cli(
                    "compare", f"--base-revision={REVISION}", env=self.fake_git(size, status=status)
                )
                self.assert_unavailable(result, reason)
                self.assertEqual(
                    self.log.read_text(encoding="utf-8").splitlines(),
                    [*GIT_COMMAND, "-t", REVISION, *GIT_COMMAND, "-s", f"{REVISION}:geofeed.csv"],
                )

    def test_git_comparison_handles_valid_blob_and_rejects_size_mismatch(self) -> None:
        old = CANDIDATE.replace(b"Current", b"Previous")
        result = self.cli(
            "compare", f"--base-revision={REVISION}", env=self.fake_git(len(old), old)
        )
        self.assertEqual((result.returncode, result.stderr), (0, ""))
        self.assertEqual(json.loads(result.stdout.splitlines()[0])["before"][2], "Previous")
        self.assertEqual(
            self.log.read_text(encoding="utf-8").splitlines()[3::5], ["-t", "-s", "-t", "blob"]
        )
        result = self.cli(
            "compare", f"--base-revision={REVISION}", env=self.fake_git(len(old) + 1, old)
        )
        self.assert_unavailable(result, "base-object-size-mismatch")
