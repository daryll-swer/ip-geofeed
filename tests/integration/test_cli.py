"""Exercise the strict launcher with offline inputs and a synthetic Git executable."""

import json
import os
import shlex
import subprocess
import sys
import tempfile
import unittest
from ipaddress import ip_address
from itertools import permutations
from pathlib import Path

from ip_geofeed.domain.common import BODY_LIMIT
from ip_geofeed.evidence.validation import validate_report
from ip_geofeed.github.ref_channel import FD_ENV
from tests.reference.obligations import admission
from tests.support import wire

CLI = Path(__file__).resolve().parents[2] / "geofeed"
CANDIDATE = b"8.8.8.0/24,US,US-CA,Current,0007\r\n"
SUCCESS = "OK: validated 1 geofeed prefixes and policy\n"
BYTE_ONLY = "NOTE: historical comparison found byte-only differences (no location changes)\n"
REVISION = "a" * 40
GIT_COMMAND = ["--no-lazy-fetch", "--no-replace-objects", "cat-file"]
POLICY = b'{"version":1,"delegations":[],"https_ports":[]}'


def candidate_rows(prefixes: tuple[str, ...], *, ending: str = "\r\n") -> bytes:
    return "".join(f"{prefix},,,,{ending}" for prefix in prefixes).encode("ascii")


def candidate_policy(delegations: tuple[str, ...]) -> bytes:
    return json.dumps({"version": 1, "delegations": delegations, "https_ports": []}).encode("ascii")


class CliTests(unittest.TestCase):
    def setUp(self) -> None:
        self.work = Path(self.enterContext(tempfile.TemporaryDirectory(prefix="geofeed cli ")))
        self.candidate = self.work / "geofeed.csv"
        self.candidate.write_bytes(CANDIDATE)
        self.base = self.work / "historical feed.csv"
        self.log = self.work / "git-args"

    def cli(
        self, *argv: str | Path, env: dict[str, str] | None = None
    ) -> subprocess.CompletedProcess[str]:
        # Run the actual checkout launcher by absolute path, from the input directory.
        return subprocess.run(  # noqa: S603
            [str(CLI), *map(str, argv)],
            cwd=self.work,
            env=env,
            capture_output=True,
            encoding="utf-8",
            check=False,
            timeout=35,
        )

    def fake_git(
        self,
        size: int,
        content: bytes = b"",
        *,
        status: int = 0,
        object_type: str = "commit",
        feed_type: str = "blob",
        blob_status: int = 0,
        policy: bytes | None = None,
    ) -> dict[str, str]:
        git = self.work / "git"
        fixture = self.work / "git-object"
        fixture.write_bytes(content)
        policy_fixture = self.work / "git-policy"
        if policy is None:
            policy_fixture.unlink(missing_ok=True)
        else:
            policy_fixture.write_bytes(policy)
        git.write_text(
            "#!/bin/sh\n"
            f'printf "%s\\n" "$@" >> {shlex.quote(str(self.log))}\n'
            'case "$5" in *:geofeed-policy.json)\n'
            f"    test -f {shlex.quote(str(policy_fixture))} || exit 3\n"
            '    case "$4" in\n'
            f'        -s) printf "%s\\n" {len(policy) if policy is not None else 0} ;;\n'
            "        -t) printf 'blob\\n' ;;\n"
            f"        blob) /bin/cat {shlex.quote(str(policy_fixture))} ;;\n"
            "        *) exit 91 ;;\n"
            "    esac; exit ;;\n"
            "esac\n"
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

    def test_validate_and_compare_admit_the_combined_candidate_scope(self) -> None:
        policy = self.work / "candidate policy.json"
        self.base.write_bytes(b"not-a-prefix,,,,\n")
        for start, parent, child, adjacent, disjoint in (
            ("11.0.0.0", "8.8.8.0/24", "8.8.8.0/25", "8.8.8.128/25", "12.0.0.0/8"),
            ("2600::", "2001:4860::/32", "2001:4860::/33", "2001:4860:8000::/33", "2800::/12"),
        ):
            address = ip_address(start)
            hosts = tuple(f"{address + i}/{address.max_prefixlen}" for i in range(1025))
            for rows, delegations, expected in (
                (hosts[:1023], (), "admitted"),
                (hosts[:1024], (), "admitted"),
                (hosts, (), "limit"),
                (hosts[:1023], (disjoint,), "admitted"),
                (hosts[:1024], (disjoint,), "limit"),
                (hosts[:1024], (hosts[0],), "conflict"),
                (hosts[:1024], (hosts[0], disjoint), "limit"),
                ((child,), (parent,), "conflict"),
                ((child,), (adjacent,), "admitted"),
                ((parent,), (child, adjacent), "admitted"),
                ((parent, child), (), "admitted"),
            ):
                self.assertEqual(admission(rows, delegations), expected)
                self.candidate.write_bytes(candidate_rows(rows))
                policy.write_bytes(candidate_policy(delegations))
                for command, extra in (("validate", ()), ("compare", ("--base", self.base))):
                    with self.subTest(
                        family=address.version,
                        rows=len(rows),
                        delegations=delegations,
                        expected=expected,
                        command=command,
                    ):
                        result = self.cli(command, "--policy", policy, *extra)
                        if expected == "admitted":
                            self.assertEqual(result.returncode, 0)
                            self.assertIn(f"OK: validated {len(rows)}", result.stdout)
                            self.assertEqual(
                                result.stderr,
                                ""
                                if not extra
                                else "WARNING: historical comparison unavailable (invalid-prefix)\n",
                            )
                        else:
                            code = {
                                "limit": "candidate-scope-limit",
                                "conflict": "candidate-delegation-conflict",
                            }[expected]
                            self.assertEqual(
                                (result.returncode, result.stdout, result.stderr),
                                (1, "", f"ERROR: {code}\n"),
                            )

    def test_comparison_does_not_admit_historical_rows_as_candidate_input(self) -> None:
        policy = self.work / "delegation.json"
        policy.write_bytes(candidate_policy(("11.0.0.0/24",)))
        historical = tuple(f"11.0.{i // 256}.{i % 256}/32" for i in range(1025))
        self.base.write_bytes(candidate_rows(historical, ending="\n"))
        result = self.cli("compare", "--policy", policy, "--base", self.base)
        self.assertEqual((result.returncode, result.stderr), (0, ""))
        rows = [json.loads(line) for line in result.stdout.splitlines()[:-1]]
        self.assertEqual(len(rows), 1026)
        self.assertEqual(
            rows[1], {"prefix": historical[0], "before": ["", "", "", ""], "after": None}
        )
        self.assertTrue(result.stdout.endswith(SUCCESS))

    def test_publication_admission_preserves_git_and_parse_precedence(self) -> None:
        policy_path = self.work / "candidate policy.json"
        equal = ("2001:4860::/32",)
        raw = candidate_rows(("2001:4860:0000::/32", *(f"2600::{i:x}/128" for i in range(1023))))
        overflow = (*equal, "2800::/12")
        invalid = raw + b"invalid,,,,\r\n"
        for feed, delegations, accepted_feed, accepted_policy, status, code in (
            (raw, equal, raw, candidate_policy(equal), 1, "candidate-delegation-conflict"),
            (raw, overflow, raw, candidate_policy(overflow), 2, "candidate-scope-limit"),
            (
                raw,
                overflow,
                CANDIDATE,
                candidate_policy(overflow),
                1,
                "candidate-not-accepted-revision",
            ),
            (raw, equal, raw, POLICY, 1, "policy-not-accepted-revision"),
            (raw, overflow, raw, None, 2, "accepted-policy-unavailable"),
            (invalid, overflow, CANDIDATE, POLICY, 1, "invalid-prefix"),
        ):
            with self.subTest(code=code):
                self.candidate.write_bytes(feed)
                policy_path.write_bytes(candidate_policy(delegations))
                env = self.fake_git(len(accepted_feed), accepted_feed, policy=accepted_policy)
                result = self.cli(
                    "verify-publication",
                    f"--revision={REVISION}",
                    "--policy",
                    policy_path,
                    env=env | {FD_ENV: "-1"},
                )
                self.assert_input_report(result, status, "publication", code, REVISION)

    def test_help_and_bad_arguments(self) -> None:
        for args in (
            ("--help",),
            ("validate", "--help"),
            ("compare", "--help"),
            ("audit", "--help"),
            ("verify-publication", "--help"),
            ("inspect-evidence", "--help"),
        ):
            with self.subTest(args=args):
                result = self.cli(*args)
                self.assertEqual((result.returncode, result.stderr), (0, ""))
                self.assertIn("usage: geofeed", result.stdout)
                if args[0] == "compare":
                    self.assertIn("--base-revision", result.stdout)

        for invalid in (
            ("unknown-command",),
            ("validate", "--base", self.base),
            ("compare",),
            ("compare", "--base", self.base, f"--base-revision={REVISION}"),
            ("verify-publication",),
            ("verify-publication", "--revision=HEAD"),
        ):
            with self.subTest(args=invalid):
                result = self.cli(*invalid)
                self.assertEqual((result.returncode, result.stdout), (2, ""))
                self.assertIn("usage: geofeed", result.stderr)

    def test_site_free_commands_use_real_launcher_on_local_and_ci_paths_without_credentials(
        self,
    ) -> None:
        # The shim distinguishes CI's PATH lookup from the local checkout interpreter.
        python = self.work / "python3"
        python.write_text(
            "#!/bin/sh\n"
            "printf 'CI interpreter selected\\n' >&2\n"
            'exec "$TEST_PINNED_PYTHON" "$@"\n',
            encoding="ascii",
        )
        python.chmod(0o700)
        before = set(self.work.iterdir())
        for switch in (None, "CI", "GITHUB_ACTIONS"):
            with self.subTest(switch=switch):
                env = {
                    "PATH": f"{self.work}{os.pathsep}{os.defpath}",
                    "TEST_PINNED_PYTHON": sys.executable,
                }
                if switch is not None:
                    env[switch] = "true"
                stderr = "" if switch is None else "CI interpreter selected\n"
                for command in ("reconcile-issue", "check-runtime", "ci-live", "inspect-evidence"):
                    with self.subTest(command=command):
                        result = self.cli(command, "--help", env=env)
                        self.assertEqual((result.returncode, result.stderr), (0, stderr))
                        self.assertTrue(result.stdout.startswith(f"usage: geofeed {command} "))
                result = self.cli("reconcile-issue", env=env)
                self.assertEqual(
                    (result.returncode, result.stdout, result.stderr),
                    (2, "issue-publisher-not-authorised\n", stderr),
                )
                self.assertEqual(set(self.work.iterdir()), before)
                self.assertEqual(self.candidate.read_bytes(), CANDIDATE)

    def test_inspect_evidence_decodes_public_receipts_and_rejects_raw_legacy_input(self) -> None:
        evidence = self.work / "public report.json"
        document = wire.document(
            "audit", observations=wire.OBSERVED, authority=1, selected=1, managed=1
        )
        evidence.write_text(wire.forwarded(document) + "\n", encoding="ascii")
        env = {
            "PATH": os.defpath,
            "GH_REF_TOKEN": "synthetic-ref",
            "GH_ISSUE_TOKEN": "synthetic-issue",
        }
        result = self.cli("inspect-evidence", evidence.name, env=env)
        self.assertEqual((result.returncode, result.stderr), (0, ""))
        display = json.loads(result.stdout)
        self.assertEqual((display["mode"], display["outcome"]), ("audit", "pass"))
        receipts = display["receipts"]
        self.assertEqual(receipts["authority"], ["complete"])
        self.assertEqual(receipts["selections"], [[0, 0, 0, False]])
        self.assertEqual(receipts["groups"], ["complete"])
        self.assertNotIn("synthetic-", result.stdout)
        for invalid in (
            json.dumps(document | {"version": 3}),
            json.dumps(document),  # v4 without receipts: no fixture repacking.
            " " * 32769,
        ):
            evidence.write_text(invalid, encoding="ascii")
            result = self.cli("inspect-evidence", evidence.name, env=env)
            self.assertEqual((result.returncode, result.stdout), (2, ""))
            self.assertEqual(result.stderr, "ERROR: missing or invalid v4 evidence\n")

    def test_ci_live_launches_site_free_before_importing_adapter(self) -> None:
        python = self.work / "python3"
        python.write_text(
            "#!/bin/sh\n"
            'test "${10}" = -S || exit 93\n'
            "printf 'site-free CI interpreter selected\\n' >&2\n"
            'exec "$TEST_PINNED_PYTHON" "$@"\n',
            encoding="ascii",
        )
        python.chmod(0o700)
        result = self.cli(
            "ci-live",
            "--help",
            env={
                "PATH": f"{self.work}{os.pathsep}{os.defpath}",
                "TEST_PINNED_PYTHON": sys.executable,
                "GITHUB_ACTIONS": "true",
                "GH_REF_TOKEN": "synthetic",
            },
        )
        self.assertEqual(
            (result.returncode, result.stderr), (0, "site-free CI interpreter selected\n")
        )
        self.assertTrue(result.stdout.startswith("usage: geofeed ci-live"))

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

    def test_oversized_path_history_is_advisory(self) -> None:
        with self.base.open("wb") as handle:
            handle.truncate(BODY_LIMIT + 1)
        self.assert_unavailable(self.cli("compare", "--base", self.base), "input-size-limit")

    def test_invalid_candidate_and_policy_fail_before_git_lookup(self) -> None:
        env = self.fake_git(len(CANDIDATE), CANDIDATE)
        self.candidate.write_bytes(CANDIDATE.replace(b"\r\n", b"\n"))
        result = self.cli("compare", f"--base-revision={REVISION}", env=env)
        self.assertEqual((result.returncode, result.stdout), (1, ""))
        self.assertEqual(result.stderr, "ERROR: publication-requires-crlf\n")
        self.candidate.write_bytes(CANDIDATE)
        policy = self.work / "invalid policy.json"
        policy.write_text("{}", encoding="utf-8")
        result = self.cli("compare", "--policy", policy, f"--base-revision={REVISION}", env=env)
        self.assertEqual((result.returncode, result.stdout), (1, ""))
        self.assertEqual(result.stderr, "ERROR: invalid-policy\n")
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
                self.assertEqual(
                    result.stdout, BYTE_ONLY + "OK: validated 3 geofeed prefixes and policy\n"
                )

    def test_location_changes_keep_sorted_before_after_json(self) -> None:
        self.candidate.write_bytes(CANDIDATE + b"9.9.9.0/24,,,,\r\n")
        self.base.write_bytes(b"8.8.8.0/24,US,US-CA,Previous,0007\n8.8.9.0/24,,,,\n")
        result = self.cli("compare", "--base", self.base)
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

    def test_live_commands_refuse_report_paths_and_old_abbreviations(self) -> None:
        report = self.work / "audit report.json"
        # Invalid input keeps these tests offline even if argument refusal regresses.
        original = b"not-a-prefix,,,,\r\n"
        self.candidate.write_bytes(original)
        alias = self.work / "candidate alias.csv"
        alias.symlink_to(self.candidate)
        for args in (("audit",), ("verify-publication", f"--revision={REVISION}")):
            help_result = self.cli(*args, "--help")
            self.assertEqual(help_result.returncode, 0)
            self.assertNotIn("--json-report", help_result.stdout)
            for option in ("--json-report", "--json-rep", "--json", "--report"):
                with self.subTest(command=args[0], option=option):
                    result = self.cli(*args, f"{option}={report}")
                    self.assertEqual((result.returncode, result.stdout), (2, ""))
                    self.assertIn("unrecognized arguments", result.stderr)
                    self.assertFalse(report.exists())
            result = self.cli(*args, "--json-report", report)
            self.assertEqual((result.returncode, result.stdout), (2, ""))
            self.assertFalse(report.exists())
            result = self.cli(*args, "--json-report", alias)
            self.assertEqual((result.returncode, result.stdout), (2, ""))
            self.assertEqual(self.candidate.read_bytes(), original)

    def assert_input_report(
        self,
        result: subprocess.CompletedProcess[str],
        status: int,
        mode: str,
        code: str,
        revision: str | None = None,
    ) -> None:
        self.assertEqual((result.returncode, result.stderr), (status, ""))
        self.assertEqual(result.stdout.count("\n"), 1)
        self.assertTrue(result.stdout.endswith("\n"))
        self.assertTrue(result.stdout.isascii())
        document = json.loads(result.stdout)
        severity = {1: "failure", 2: "incomplete"}[status]
        self.assertEqual(
            (document["version"], document["mode"], document["revision"], document["outcome"]),
            (4, mode, revision, severity),
        )
        self.assertEqual(
            document["stages"]["input"]["state"], "complete" if status == 1 else "incomplete"
        )
        self.assertEqual(
            {value["reason"] for key, value in document["stages"].items() if key != "input"},
            {"invalid-input" if status == 1 else "unreadable-input"},
        )
        self.assertEqual(
            document["findings"], [{"stage": "input", "severity": severity, "code": code}]
        )

    def test_audit_reports_invalid_data_and_unavailable_files_on_stdout(self) -> None:
        self.candidate.write_bytes(b"not-a-prefix,,,,\r\n")
        self.assert_input_report(self.cli("audit"), 1, "audit", "invalid-prefix")
        self.candidate.write_bytes(CANDIDATE)
        self.assert_input_report(
            self.cli("audit", "--policy", self.work / "absent.json"),
            2,
            "audit",
            "policy-unavailable",
        )
        self.assert_input_report(
            self.cli("audit", "--geofeed", self.work / "absent.csv"),
            2,
            "audit",
            "local-file-unavailable",
        )

    def test_launcher_validate_and_in_process_audit_agree_on_candidate_policy_overlap(self) -> None:
        from contextlib import redirect_stderr, redirect_stdout
        from io import StringIO
        from unittest.mock import patch

        from ip_geofeed import cli as entrypoint
        from ip_geofeed.operations import publication

        policy = self.work / "candidate policy.json"
        env = {"PATH": os.defpath}
        policy_args = ["--policy", str(policy)]
        audit_args = [
            str(CLI),
            "audit",
            "--geofeed",
            str(self.candidate),
            *policy_args,
            "--revision",
            REVISION,
        ]
        for parent, child, sibling in (
            ("8.8.8.0/24", "8.8.8.0/25", "8.8.8.128/25"),
            ("2001:4860::/32", "2001:4860::/33", "2001:4860:8000::/33"),
        ):
            self.candidate.write_bytes(candidate_rows((child,)))
            for delegation, expected in (
                (child, "conflict"),
                (parent, "conflict"),
                (sibling, "admitted"),
            ):
                out, err = StringIO(), StringIO()
                # The runner's offline guard does not extend to launcher children.
                with (
                    self.subTest(delegation=delegation),
                    patch.object(sys, "argv", audit_args),
                    patch.object(
                        publication,
                        "Transport",
                        side_effect=AssertionError("audit reached transport"),
                    ) as transport,
                    redirect_stdout(out),
                    redirect_stderr(err),
                ):
                    self.assertEqual(admission((child,), (delegation,)), expected)
                    policy.write_bytes(candidate_policy((delegation,)))
                    validated = self.cli("validate", *policy_args, self.candidate, env=env)
                    if expected == "admitted":
                        self.assertEqual(
                            (validated.returncode, validated.stdout, validated.stderr),
                            (0, SUCCESS, ""),
                        )
                        with self.assertRaisesRegex(AssertionError, "audit reached transport"):
                            entrypoint.main()
                        transport.assert_called_once_with(frozenset())
                        continue
                    self.assertEqual(
                        (validated.returncode, validated.stdout, validated.stderr),
                        (1, "", "ERROR: candidate-delegation-conflict\n"),
                    )
                    status = entrypoint.main()
                    transport.assert_not_called()
                    result = subprocess.CompletedProcess(
                        audit_args, status, out.getvalue(), err.getvalue()
                    )
                    self.assert_input_report(
                        result, 1, "audit", "candidate-delegation-conflict", REVISION
                    )
                    self.assertEqual(
                        validate_report(result.stdout, "audit", REVISION),
                        "failure",
                    )

    def test_publication_with_unavailable_accepted_git_evidence_is_incomplete(self) -> None:
        for env in (
            self.fake_git(1, object_type="tag"),
            self.fake_git(1, status=1),
            self.fake_git(BODY_LIMIT + 1),
        ):
            result = self.cli("verify-publication", f"--revision={REVISION}", env=env)
            self.assert_input_report(
                result, 2, "publication", "accepted-feed-unavailable", REVISION
            )

    def test_publication_with_a_different_accepted_blob_stops_offline(self) -> None:
        old = CANDIDATE.replace(b"Current", b"Previous")
        result = self.cli(
            "verify-publication", f"--revision={REVISION}", env=self.fake_git(len(old), old)
        )
        self.assert_input_report(
            result, 1, "publication", "candidate-not-accepted-revision", REVISION
        )

    def test_publication_rejects_policy_only_byte_drift_before_currency(self) -> None:
        policy = self.work / "candidate-policy.json"
        policy.write_bytes(POLICY + b"\n")
        env = self.fake_git(len(CANDIDATE), CANDIDATE, policy=POLICY)
        # A broken inherited reference channel guarantees the baseline also stays offline.
        result = self.cli(
            "verify-publication",
            f"--revision={REVISION}",
            "--policy",
            policy,
            env=env | {FD_ENV: "-1"},
        )
        self.assert_input_report(result, 1, "publication", "policy-not-accepted-revision", REVISION)

    def test_publication_distinguishes_mismatched_and_unavailable_inputs(self) -> None:
        path = self.work / "override-policy.json"
        path.write_bytes(POLICY)
        for remote_feed, feed_status, remote_policy, outcome, diagnostic in (
            (CANDIDATE, 0, None, "incomplete", "accepted-policy-unavailable"),
            (CANDIDATE, 1, POLICY, "incomplete", "accepted-feed-unavailable"),
            (CANDIDATE, 1, POLICY + b"\n", "failure", "policy-not-accepted-revision"),
            (b"", 0, None, "failure", "candidate-not-accepted-revision"),
            (CANDIDATE, 0, POLICY, "incomplete", "main-reference-ipc-unavailable"),
        ):
            with self.subTest(feed_status=feed_status, policy=remote_policy, diagnostic=diagnostic):
                env = self.fake_git(
                    len(remote_feed),
                    remote_feed,
                    blob_status=feed_status,
                    policy=remote_policy,
                )
                result = self.cli(
                    "verify-publication",
                    f"--revision={REVISION}",
                    "--policy",
                    path,
                    env=env | {FD_ENV: "-1"},
                )
                self.assertEqual(result.stderr, "")
                self.assertEqual(result.returncode, 1 if outcome == "failure" else 2)
                self.assertEqual(validate_report(result.stdout, "publication", REVISION), outcome)
                document = json.loads(result.stdout)
                self.assertEqual(
                    [finding["code"] for finding in document["findings"]], [diagnostic]
                )
                self.assertEqual(
                    document["stages"]["currency"]["state"],
                    "incomplete" if diagnostic == "main-reference-ipc-unavailable" else "skipped",
                )
        path.unlink()
        self.log.unlink(missing_ok=True)
        result = self.cli(
            "verify-publication", f"--revision={REVISION}", "--policy", path, env={FD_ENV: "-1"}
        )
        self.assert_input_report(result, 2, "publication", "policy-unavailable", REVISION)
        self.assertFalse(self.log.exists())

    def test_empty_accepted_blob_is_a_mismatch_only_after_successful_read(self) -> None:
        for git_status, exit_status, code in (
            (0, 1, "candidate-not-accepted-revision"),
            (1, 2, "accepted-feed-unavailable"),
        ):
            with self.subTest(git_status=git_status):
                self.log.unlink(missing_ok=True)
                result = self.cli(
                    "verify-publication",
                    f"--revision={REVISION}",
                    env=self.fake_git(0, blob_status=git_status),
                )
                self.assert_input_report(result, exit_status, "publication", code, REVISION)
                self.assertEqual(
                    self.log.read_text(encoding="utf-8").splitlines()[3::5],
                    ["-t", "-s", "-t", "blob"] + (["-s"] if git_status else []),
                )

    def test_non_blob_at_accepted_path_is_not_read_as_a_feed(self) -> None:
        for object_type in ("tree", "tag"):
            with self.subTest(object_type=object_type):
                self.log.unlink(missing_ok=True)
                result = self.cli(
                    "verify-publication",
                    f"--revision={REVISION}",
                    env=self.fake_git(0, feed_type=object_type),
                )
                self.assert_input_report(
                    result, 2, "publication", "accepted-feed-unavailable", REVISION
                )
                self.assertEqual(
                    self.log.read_text(encoding="utf-8").splitlines()[3::5],
                    ["-t", "-s", "-t", "-s"],
                )
