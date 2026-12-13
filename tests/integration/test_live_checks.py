"""Exercise the strict CI adapter with a real local fake launcher, without network."""

import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from ip_geofeed.cli import COMMANDS
from ip_geofeed.domain.reports import (
    MAX_FINDINGS,
    MAX_REPORT_CHARS,
    Report,
    ReportMode,
    ReportOutcome,
)
from ip_geofeed.operations.publication import AUDIT_SECONDS, EXIT
from ip_geofeed.publication.verification import WINDOW
from ip_geofeed.runtime import STRICT_FLAGS
from tools import live_checks

ROOT = Path(__file__).resolve().parents[2]
REVISION = "a" * 40
REPOSITORY = "daryll-swer/ip-geofeed"
AUDIT_ARGV = ["audit", "--asn", "149794", "--revision", REVISION]
PUBLICATION_ARGV = [
    "verify-publication",
    "--asn",
    "149794",
    "--revision",
    REVISION,
    "--repository",
    REPOSITORY,
]


def make_report(
    mode: ReportMode = "audit", outcome: ReportOutcome = "pass", *, skip_rpki: bool = False
) -> Report:
    report = Report(mode, REVISION)
    if outcome in {"failure", "incomplete"}:
        report.add("input", outcome, "test-finding")
        return report
    report.done("input")
    if outcome == "superseded":
        report.add("currency", "superseded", "main-revision-superseded")
        return report
    for stage in report.stages:
        if stage != "rpki" or not skip_rpki:
            report.done(stage)
    if mode == "audit":
        report.observations = {
            "scope": "ripe-ris-bgp-state",
            "timestamp": "2026-12-13T00:00:00+00:00",
            "collectors": 1,
            "matching_paths": 2,
            "prefixes": 1,
        }
    if outcome == "warning":
        report.add("feeds", outcome, "test-finding")
    return report


def report_fields(mode: ReportMode = "audit", outcome: ReportOutcome = "pass") -> dict[str, object]:
    return make_report(mode, outcome).document()


def line(data: dict[str, object]) -> bytes:
    return (json.dumps(data, ensure_ascii=True, separators=(",", ":")) + "\n").encode("ascii")


class LiveChecksTests(unittest.TestCase):
    def setUp(self) -> None:
        self.work = Path(
            self.enterContext(tempfile.TemporaryDirectory(prefix="live-checks-"))
        ).resolve()
        self.output = self.work / "outputs"
        self.invocations = self.work / "invocations"
        self.src = self.work / "src"
        shutil.copytree(ROOT / "src", self.src, ignore=shutil.ignore_patterns("__pycache__"))
        (self.work / "tools").mkdir()
        for name in ("__init__.py", "live_checks.py"):
            shutil.copyfile(ROOT / "tools" / name, self.work / "tools" / name)
        shutil.copyfile(ROOT / ".python-version", self.work / ".python-version")
        launcher = self.work / "geofeed"
        launcher.write_text(
            "#!/bin/sh\n"
            "set -eu\n"
            'test -z "${GITHUB_OUTPUT+x}" || exit 90\n'
            'printf "%s\\n" "$@" >> invocations\n'
            '/bin/cat "$1.stderr" >&2\n'
            '/bin/cat "$1.stdout"\n'
            'case "$(/bin/cat "$1.stall")" in\n'
            "  descendant) /bin/sleep 8 & exit 0 ;;\n"
            "  closed-stdout) exec 1>&-; exec /bin/sleep 8 ;;\n"
            "esac\n"
            'exit "$(/bin/cat "$1.status")"\n',
            encoding="ascii",
        )
        launcher.chmod(0o700)
        self.environment = {
            "PATH": os.defpath,
            "GITHUB_ACTIONS": "true",
            "GITHUB_EVENT_NAME": "pull_request",
            "GITHUB_SHA": REVISION,
            "GITHUB_REPOSITORY": REPOSITORY,
            "GITHUB_OUTPUT": str(self.output),
        }

    def reply(
        self, command: str, stdout: bytes, *, status: int = 0, stderr: bytes = b"", stall: str = ""
    ) -> None:
        (self.work / f"{command}.stdout").write_bytes(stdout)
        (self.work / f"{command}.stderr").write_bytes(stderr)
        (self.work / f"{command}.status").write_text(str(status), encoding="ascii")
        (self.work / f"{command}.stall").write_text(stall, encoding="ascii")

    def adapter(
        self,
        env: dict[str, str] | None = None,
        *,
        short_audit: bool = False,
        cwd: Path | None = None,
        argv: tuple[str, ...] = (),
    ) -> subprocess.CompletedProcess[bytes]:
        if short_audit:
            (self.src / "__main__.py").write_text(
                "from ip_geofeed.cli import main\n"
                "from ip_geofeed.runtime import load_checkout_package\n"
                "load_checkout_package('tools')\n"
                "from tools.live_checks import CHECK_SECONDS\n"
                "CHECK_SECONDS['audit'] = 0.3\n"
                "raise SystemExit(main())\n",
                encoding="ascii",
            )
        return subprocess.run(  # noqa: S603 - pinned interpreter, checkout adapter, local fake child.
            [sys.executable, *STRICT_FLAGS, str(self.src), "ci-live", *argv],
            cwd=cwd or self.work,
            env=self.environment | (env or {}),
            capture_output=True,
            check=False,
            timeout=5 if short_audit else 15,
        )

    def assert_invocations(self, *expected: list[str]) -> None:
        self.assertEqual(
            self.invocations.read_text(encoding="ascii").splitlines(),
            [arg for command in expected for arg in command],
        )

    def test_adapter_matches_producer_commands_size_fields_and_exit_contract(self) -> None:
        self.assertGreater(live_checks.CHECK_SECONDS["audit"], AUDIT_SECONDS)
        self.assertGreater(live_checks.CHECK_SECONDS["publication"], WINDOW)
        self.assertEqual(
            live_checks.COMMANDS, {"audit": "audit", "publication": "verify-publication"}
        )
        self.assertLessEqual(set(live_checks.COMMANDS.values()), set(COMMANDS))

    def test_pull_request_only_runs_audit_forwards_warning_and_keeps_stderr_separate(self) -> None:
        audit = (make_report(outcome="warning").serialise() + "\n").encode("ascii")
        self.reply("audit", audit, stderr=b"audit diagnostic\n")
        self.reply("verify-publication", line(report_fields("publication")))
        result = self.adapter()
        self.assertEqual(
            (result.returncode, result.stdout, result.stderr), (0, audit, b"audit diagnostic\n")
        )
        self.assertEqual(self.output.read_bytes(), b"audit=" + audit)
        self.assert_invocations(AUDIT_ARGV)

    def test_trusted_events_keep_both_reports_and_any_nonzero_status(self) -> None:
        cases: tuple[tuple[str, ReportOutcome, ReportOutcome], ...] = (
            ("push", "failure", "pass"),
            ("schedule", "pass", "incomplete"),
            ("workflow_dispatch", "failure", "superseded"),
        )
        for event, audit_outcome, publication_outcome in cases:
            with self.subTest(event=event):
                self.output.unlink(missing_ok=True)
                self.invocations.unlink(missing_ok=True)
                audit = line(report_fields(outcome=audit_outcome))
                publication = line(report_fields("publication", publication_outcome))
                self.reply("audit", audit, status=EXIT[audit_outcome])
                self.reply("verify-publication", publication, status=EXIT[publication_outcome])

                result = self.adapter({"GITHUB_EVENT_NAME": event})

                self.assertEqual(
                    result.returncode, max(EXIT[audit_outcome], EXIT[publication_outcome])
                )
                self.assertEqual((result.stdout, result.stderr), (audit + publication, b""))
                self.assertEqual(
                    self.output.read_bytes(), b"audit=" + audit + b"publication=" + publication
                )
                self.assert_invocations(AUDIT_ARGV, PUBLICATION_ARGV)

    def test_invalid_audit_does_not_block_valid_publication_or_forward_raw_bytes(self) -> None:
        self.reply("audit", b"untrusted raw bytes\n", status=1)
        publication = line(report_fields("publication"))
        self.reply("verify-publication", publication)

        result = self.adapter({"GITHUB_EVENT_NAME": "push"})

        self.assertEqual((result.returncode, result.stdout), (2, publication))
        self.assertEqual(result.stderr, b"ERROR: audit returned no valid report\n")
        self.assertEqual(self.output.read_bytes(), b"publication=" + publication)
        self.assert_invocations(AUDIT_ARGV, PUBLICATION_ARGV)

    def test_adapter_rejects_warning_exit_with_positive_bgp_and_unevaluated_rpki(self) -> None:
        report = make_report(outcome="warning")
        audit = line(dict(report.document(), stages=report.stages | {"rpki": "unevaluated"}))
        self.reply("audit", audit, status=0)
        publication = line(report_fields("publication"))
        self.reply("verify-publication", publication)

        result = self.adapter({"GITHUB_EVENT_NAME": "push"})

        self.assertEqual((result.returncode, result.stdout), (2, publication))
        self.assertEqual(result.stderr, b"ERROR: audit returned no valid report\n")
        self.assertEqual(self.output.read_bytes(), b"publication=" + publication)
        self.assert_invocations(AUDIT_ARGV, PUBLICATION_ARGV)

    def test_adapter_forwards_incomplete_report_with_missing_required_rpki(self) -> None:
        report = make_report(outcome="warning", skip_rpki=True)
        audit = line(report.document())
        self.reply("audit", audit, status=2)
        publication = line(report_fields("publication"))
        self.reply("verify-publication", publication)

        result = self.adapter({"GITHUB_EVENT_NAME": "push"})

        self.assertEqual(
            (result.returncode, result.stdout, result.stderr), (2, audit + publication, b"")
        )
        self.assertEqual(
            self.output.read_bytes(), b"audit=" + audit + b"publication=" + publication
        )
        self.assert_invocations(AUDIT_ARGV, PUBLICATION_ARGV)

    def test_adapter_rejects_missing_rpki_marker_with_proven_rpki_failure(self) -> None:
        report = make_report(outcome="warning", skip_rpki=True)
        failure = {
            "stage": "rpki",
            "severity": "failure",
            "code": "rpki-invalid-asn",
            "prefix": "8.8.8.0/24",
        }
        audit = line(dict(report.document(), findings=[*report.findings, failure]))
        self.reply("audit", audit, status=2)
        publication = line(report_fields("publication"))
        self.reply("verify-publication", publication)

        result = self.adapter({"GITHUB_EVENT_NAME": "push"})

        self.assertEqual((result.returncode, result.stdout), (2, publication))
        self.assertEqual(result.stderr, b"ERROR: audit returned no valid report\n")
        self.assertEqual(self.output.read_bytes(), b"publication=" + publication)
        self.assert_invocations(AUDIT_ARGV, PUBLICATION_ARGV)

    def test_invalid_publication_does_not_discard_audit(self) -> None:
        audit = line(report_fields())
        self.reply("audit", audit)
        self.reply("verify-publication", audit)

        result = self.adapter({"GITHUB_EVENT_NAME": "push"})

        self.assertEqual((result.returncode, result.stdout), (2, audit))
        self.assertEqual(result.stderr, b"ERROR: publication returned no valid report\n")
        self.assertEqual(self.output.read_bytes(), b"audit=" + audit)
        self.assert_invocations(AUDIT_ARGV, PUBLICATION_ARGV)

    def test_timed_out_audit_does_not_block_publication(self) -> None:
        audit = line(report_fields())
        publication = line(report_fields("publication"))
        self.reply("verify-publication", publication)
        for stall in ("descendant", "closed-stdout"):
            with self.subTest(stall=stall):
                self.output.unlink(missing_ok=True)
                self.invocations.unlink(missing_ok=True)
                self.reply("audit", audit, stall=stall)

                result = self.adapter({"GITHUB_EVENT_NAME": "push"}, short_audit=True)

                self.assertEqual((result.returncode, result.stdout), (2, publication))
                self.assertEqual(result.stderr, b"ERROR: audit timed out\n")
                self.assertEqual(self.output.read_bytes(), b"publication=" + publication)
                self.assert_invocations(AUDIT_ARGV, PUBLICATION_ARGV)

    def test_finding_count_is_bounded_independently_of_report_bytes(self) -> None:
        report = report_fields()
        findings = [
            {
                "stage": "authority",
                "severity": "info",
                "code": "plaintext-whois-url-binding",
                "prefix": f"8.8.8.{index}/32",
            }
            for index in range(MAX_FINDINGS + 1)
        ]
        valid = line(report | {"findings": findings[:-1]})
        self.reply("audit", valid)
        result = self.adapter()
        self.assertEqual((result.returncode, result.stdout), (0, valid))
        self.assertEqual(self.output.read_bytes(), b"audit=" + valid)

        self.reply("audit", line(report | {"findings": findings}))
        result = self.adapter()
        self.assertEqual((result.returncode, result.stdout), (2, b""))
        self.assertEqual(result.stderr, b"ERROR: audit returned no valid report\n")
        self.assertEqual(self.output.read_bytes(), b"audit=" + valid)

    def test_pr_pass_claim_with_failed_stage_is_neither_logged_nor_written(self) -> None:
        failure = report_fields(outcome="failure")
        self.reply("audit", line(failure | {"outcome": "pass"}))

        result = self.adapter()

        self.assertEqual((result.returncode, result.stdout), (2, b""))
        self.assertEqual(result.stderr, b"ERROR: audit returned no valid report\n")
        self.assertFalse(self.output.exists())
        self.assert_invocations(AUDIT_ARGV)

    def test_bad_framing_or_envelope_is_not_logged_or_written(self) -> None:
        regular = report_fields()
        valid = line(regular)
        cases = {
            "missing": (b"", 0),
            "no LF": (valid[:-1], 0),
            "CRLF": (valid[:-1] + b"\r\n", 0),
            "extra line": (valid + b"::noise::untrusted\n", 0),
            "non-ASCII": (valid[:-2] + b"\xff}\n", 0),
            "non-compact": (b" " + valid, 0),
            "interior space": (valid.replace(b'":', b'": ', 1), 0),
            "invalid JSON": (b"{untrusted\n", 0),
            "duplicate top key": (b'{"version":1,' + valid[1:], 0),
            "duplicate nested key": (
                line(regular | {"observations": {}}).replace(
                    b'"observations":{}', b'"observations":{"a":1,"a":2}'
                ),
                0,
            ),
            "missing key": (
                line({key: value for key, value in regular.items() if key != "stages"}),
                0,
            ),
            "extra key": (line(regular | {"unexpected": "untrusted"}), 0),
            "bad version": (line(regular | {"version": True}), 0),
            "bad mode": (line(regular | {"mode": "publication"}), 0),
            "bad revision": (line(regular | {"revision": "b" * 40}), 0),
            "bad findings shape": (line(regular | {"findings": {}}), 0),
            "bad observations shape": (line(regular | {"observations": []}), 0),
            "bad stages shape": (line(regular | {"stages": []}), 0),
            "wrong exit": (valid, 1),
            "unknown exit": (valid, 7),
        }
        self.output.write_bytes(b"previous-step=value\n")
        for name, (stdout, status) in cases.items():
            with self.subTest(name=name):
                self.reply("audit", stdout, status=status)
                result = self.adapter()
                self.assertEqual((result.returncode, result.stdout), (2, b""))
                self.assertEqual(result.stderr, b"ERROR: audit returned no valid report\n")
                self.assertEqual(self.output.read_bytes(), b"previous-step=value\n")

    def test_oversized_stdout_is_rejected_instead_of_truncated(self) -> None:
        valid = line(report_fields())
        padding = MAX_REPORT_CHARS + 1 - len(valid)
        for excess in (1, MAX_REPORT_CHARS * 4):
            with self.subTest(excess=excess):
                oversized = valid + b"x" * (padding + excess)
                self.reply("audit", oversized)
                result = self.adapter()
                self.assertEqual((result.returncode, result.stdout), (2, b""))
                self.assertIn(b"ERROR: audit returned no valid report\n", result.stderr)
                self.assertFalse(self.output.exists())

    def test_invalid_ci_environment_never_runs_a_child(self) -> None:
        for update in (
            {"GITHUB_ACTIONS": ""},
            {"GITHUB_EVENT_NAME": "pull_request_target"},
            {"GITHUB_SHA": "not-a-revision"},
            {"GITHUB_OUTPUT": ""},
        ):
            with self.subTest(update=update):
                result = self.adapter(update)
                self.assertEqual((result.returncode, result.stdout), (2, b""))
                self.assertEqual(result.stderr, b"ERROR: invalid live check environment\n")
                self.assertFalse(self.invocations.exists())
                self.assertFalse(self.output.exists())

    def test_help_and_extra_args_never_spawn_and_wrong_checkout_is_refused(self) -> None:
        outside = self.work / "outside"
        outside.mkdir()
        shutil.copy2(self.work / "geofeed", outside / "geofeed")
        help_result = self.adapter({"GITHUB_ACTIONS": ""}, cwd=outside, argv=("--help",))
        self.assertEqual((help_result.returncode, help_result.stderr), (0, b""))
        self.assertIn(b"usage: geofeed ci-live", help_result.stdout)
        extra = self.adapter(argv=("external-command",))
        self.assertEqual((extra.returncode, extra.stdout), (2, b""))
        self.assertEqual(extra.stderr, b"ERROR: ci-live does not accept arguments\n")
        wrong_cwd = self.adapter(cwd=outside)
        self.assertEqual((wrong_cwd.returncode, wrong_cwd.stdout), (2, b""))
        self.assertEqual(wrong_cwd.stderr, b"ERROR: invalid live check environment\n")
        self.assertFalse((outside / "invocations").exists())
        self.assertFalse(self.invocations.exists())
        self.assertFalse(self.output.exists())

    def test_output_file_error_leaves_both_checks_running(self) -> None:
        audit = line(report_fields())
        publication = line(report_fields("publication"))
        self.reply("audit", audit)
        self.reply("verify-publication", publication)

        result = self.adapter(
            {"GITHUB_EVENT_NAME": "push", "GITHUB_OUTPUT": str(self.work / "missing" / "output")}
        )

        self.assertEqual((result.returncode, result.stdout), (2, audit + publication))
        self.assertEqual(
            result.stderr,
            b"ERROR: audit report handoff unavailable\nERROR: publication report handoff unavailable\n",
        )
        self.assert_invocations(AUDIT_ARGV, PUBLICATION_ARGV)
