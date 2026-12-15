"""Exercise the strict CI adapter with a real local fake launcher, without network."""

import os
import shutil
import signal
import subprocess
import sys
import time

from ip_geofeed.domain.networks import network
from ip_geofeed.domain.reports import (
    REPORT_EXIT,
    Report,
    ReportOutcome,
    StageReason,
)
from ip_geofeed.runtime import STRICT_FLAGS
from tests.support.fixtures import (
    complete_discovery,
    complete_work,
    fixture_document,
    serialise_fixture,
)
from tests.support.live import (
    _CURRENT_RECEIPT,
    _STALE_RECEIPT,
    AUDIT_ARGV,
    PUBLICATION_ARGV,
    REVISION,
    TRUSTED,
    TRUSTED_AUTH,
    LiveChecksFixture,
    forwarded,
    line,
    make_report,
    report_fields,
)


class LiveChecksTests(LiveChecksFixture):
    def test_pull_request_only_runs_audit_forwards_warning_and_keeps_stderr_separate(self) -> None:
        audit = (serialise_fixture(make_report(outcome="warning")) + "\n").encode("ascii")
        self.reply("audit", audit, stderr=b"audit diagnostic\n")
        self.reply("verify-publication", line(report_fields("publication")))
        result = self.adapter()
        self.assertEqual(
            (result.returncode, result.stdout, result.stderr),
            (0, forwarded(audit), b"audit diagnostic\n"),
        )
        self.assertEqual(self.output.read_bytes(), b"audit=" + forwarded(audit))
        self.assert_invocations(AUDIT_ARGV)

    def test_missing_trusted_token_cannot_use_old_anonymous_publication_guard(self) -> None:
        audit = line(report_fields())
        self.reply("audit", audit)
        self.reply("verify-publication", line(report_fields("publication")))

        result = self.adapter(TRUSTED)

        self.assertEqual((result.returncode, result.stdout), (2, forwarded(audit)))
        self.assertIn(b"github-token-missing", result.stderr)
        self.assertEqual(self.output.read_bytes(), b"audit=" + forwarded(audit))
        self.assert_invocations(AUDIT_ARGV)

    def test_pull_request_rejects_accidental_read_token_before_spawning(self) -> None:
        self.reply("audit", line(report_fields()))

        result = self.adapter({"GH_REF_TOKEN": "synthetic-read-credential"})

        self.assertEqual((result.returncode, result.stdout), (2, b""))
        self.assertNotIn(b"synthetic-read-credential", result.stderr)
        self.assertFalse(self.invocations.exists())
        self.assertFalse(self.output.exists())

    def test_audit_child_does_not_inherit_ambient_credentials_or_git_config(self) -> None:
        launcher = self.work / "geofeed"
        source = launcher.read_text(encoding="ascii")
        launcher.write_text(
            source.replace(
                "set -eu\n",
                'set -eu\ntest -z "${GITHUB_TOKEN+x}${GIT_CONFIG_GLOBAL+x}" || exit 91\n',
            ),
            encoding="ascii",
        )
        audit = line(report_fields())
        self.reply("audit", audit)

        result = self.adapter({"GITHUB_TOKEN": "synthetic", "GIT_CONFIG_GLOBAL": "ambient"})

        self.assertEqual(
            (result.returncode, result.stdout, result.stderr), (0, forwarded(audit), b"")
        )

    def test_authenticated_publication_requires_initial_poll_and_explicit_final_proof(self) -> None:
        audit, publication = line(report_fields()), line(report_fields("publication"))
        self.reply("audit", audit)
        self.reply("verify-publication", publication)
        for mode, gets in (
            ("none", 0),
            ("no-final", 4),
            ("too-few", 2),
            ("invalid", 0),
            ("invalid-after-final", 3),
            ("unavailable", 1),
            ("normal", 3),
        ):
            with self.subTest(mode=mode):
                self.output.unlink(missing_ok=True)
                calls = self.work / "reference.calls"
                calls.unlink(missing_ok=True)
                self.reference_mode(mode)
                result = self.adapter(
                    TRUSTED_AUTH
                    | {
                        "GITHUB_TOKEN": "synthetic-ambient",
                        "GITHUB_ENV": "ambient-output",
                        "GIT_CONFIG_GLOBAL": "ambient-config",
                        "PATH": self.environment["PATH"] + ":/untrusted/path",
                    }
                )
                expected = (
                    forwarded(audit) + forwarded(publication)
                    if mode == "normal"
                    else forwarded(audit)
                )
                self.assertEqual(
                    (result.returncode, result.stdout), (0 if mode == "normal" else 2, expected)
                )
                self.assertEqual(
                    self.output.read_bytes(),
                    b"audit="
                    + forwarded(audit)
                    + (b"publication=" + forwarded(publication) if mode == "normal" else b""),
                )
                self.assertEqual(calls.read_bytes() if calls.exists() else b"", b"GET\n" * gets)
                combined = result.stdout + result.stderr + self.output.read_bytes()
                for restricted in (b"synthetic-read", b"synthetic-ambient", b"private unsafe"):
                    self.assertNotIn(restricted, combined)

    def test_unavailable_reference_still_forwards_honest_incomplete_currency(self) -> None:
        audit = line(report_fields())
        report = Report("publication", REVISION)
        complete_work(report, "input")
        report.start("currency", ("head",))
        report.attempt("currency", "head")
        report.add("currency", "incomplete", "main-reference-unavailable")
        publication = line(fixture_document(report))
        self.reply("audit", audit)
        self.reply("verify-publication", publication, status=2)
        self.reference_mode("unavailable")

        result = self.adapter(TRUSTED_AUTH)

        self.assertEqual(
            (result.returncode, result.stdout), (2, forwarded(audit) + forwarded(publication))
        )
        self.assertEqual(
            self.output.read_bytes(),
            b"audit=" + forwarded(audit) + b"publication=" + forwarded(publication),
        )
        self.assertEqual(
            result.stderr,
            b"github-http-status operation=main-ref status=403 attempt=1 throttle=none\n",
        )

    def test_authority_failure_needs_initial_currency_but_no_final_confirmation(self) -> None:
        audit = line(report_fields())
        report = Report("publication", REVISION)
        complete_work(report, "input")
        complete_work(report, "currency")
        complete_discovery(report, 0, 0)
        report.add("authority", "failure", "leased-reference-missing", network("8.8.8.0/24"))
        report.skip("publication", StageReason.AUTHORITY_BLOCKED)
        publication = line(fixture_document(report))
        self.reply("audit", audit)
        self.reply("verify-publication", publication, status=1)
        self.reference_mode("blocked")

        result = self.adapter(TRUSTED_AUTH)

        self.assertEqual(
            (result.returncode, result.stdout, result.stderr),
            (
                1,
                forwarded(audit) + forwarded(publication),
                _CURRENT_RECEIPT,
            ),
        )
        self.assertEqual(
            self.output.read_bytes(),
            b"audit=" + forwarded(audit) + b"publication=" + forwarded(publication),
        )

    def test_cancellation_during_report_validation_blocks_stdout_and_output(self) -> None:
        for raw in (line(report_fields()), b"{}\n"):
            with self.subTest(raw=raw):
                self.invocations.unlink(missing_ok=True)
                self.reply("audit", raw)

                result = self.adapter({"FIXTURE_CANCEL_DURING_VALIDATION": "1"})

                self.assertEqual((result.returncode, result.stdout), (2, b""))
                self.assertEqual(result.stderr, b"ERROR: live checks cancelled\n")
                self.assertFalse(self.output.exists())
                self.assert_invocations(AUDIT_ARGV)

    def test_cancellation_during_ipc_read_reaps_launcher_and_preserves_audit(self) -> None:
        audit = line(report_fields())
        self.reply("audit", audit)
        self.reply("verify-publication", line(report_fields("publication")))
        self.reference_mode("wait")
        with subprocess.Popen(  # noqa: S603 - fixed test interpreter and local adapter.
            [sys.executable, *STRICT_FLAGS, "-S", str(self.src), "ci-live"],
            cwd=self.work,
            env=self.environment | TRUSTED_AUTH,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        ) as process:
            try:
                deadline = time.monotonic() + 4
                while not (self.work / "reference.calls").exists() and time.monotonic() < deadline:
                    time.sleep(0.01)
                self.assertTrue((self.work / "reference.calls").exists())
                process.send_signal(signal.SIGTERM)
                stdout, stderr = process.communicate(timeout=3)
            finally:
                if process.poll() is None:
                    process.kill()
                    process.communicate(timeout=3)
        self.assertEqual((process.returncode, stdout), (2, forwarded(audit)))
        self.assertIn(b"ERROR: live checks cancelled\n", stderr)
        self.assertEqual(self.output.read_bytes(), b"audit=" + forwarded(audit))
        pid = int((self.work / "launch.pid").read_text(encoding="ascii"))
        with self.assertRaises(ProcessLookupError):
            os.kill(pid, 0)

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
                self.reply("audit", audit, status=REPORT_EXIT[audit_outcome])
                self.reply(
                    "verify-publication", publication, status=REPORT_EXIT[publication_outcome]
                )

                result = self.adapter(TRUSTED_AUTH | {"GITHUB_EVENT_NAME": event})

                self.assertEqual(
                    result.returncode,
                    max(REPORT_EXIT[audit_outcome], REPORT_EXIT[publication_outcome]),
                )
                diagnostics = {
                    "pass": _CURRENT_RECEIPT * 3,
                    "incomplete": b"",
                    "superseded": _STALE_RECEIPT,
                }
                self.assertEqual(
                    (result.stdout, result.stderr),
                    (forwarded(audit) + forwarded(publication), diagnostics[publication_outcome]),
                )
                self.assertEqual(
                    self.output.read_bytes(),
                    b"audit=" + forwarded(audit) + b"publication=" + forwarded(publication),
                )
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

                result = self.adapter(TRUSTED_AUTH, short_audit=True)

                self.assertEqual((result.returncode, result.stdout), (2, forwarded(publication)))
                self.assertEqual(result.stderr, b"ERROR: audit timed out\n" + _CURRENT_RECEIPT * 3)
                self.assertEqual(self.output.read_bytes(), b"publication=" + forwarded(publication))
                self.assert_invocations(AUDIT_ARGV, PUBLICATION_ARGV)

    def test_invalid_ci_environment_never_runs_a_child(self) -> None:
        for update in (
            {"GITHUB_ACTIONS": ""},
            {"GITHUB_EVENT_NAME": "pull_request_target"},
            {"GITHUB_SHA": "not-a-revision"},
            {"GITHUB_RUN_ID": ""},
            {"GITHUB_RUN_ATTEMPT": "0"},
            {"GITHUB_RUN_ATTEMPT": "+2"},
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
            TRUSTED_AUTH | {"GITHUB_OUTPUT": str(self.work / "missing" / "output")}
        )

        self.assertEqual(
            (result.returncode, result.stdout), (2, forwarded(audit) + forwarded(publication))
        )
        self.assertEqual(
            result.stderr,
            b"ERROR: audit report handoff unavailable\n"
            + _CURRENT_RECEIPT * 3
            + b"ERROR: publication report handoff unavailable\n",
        )
        self.assert_invocations(AUDIT_ARGV, PUBLICATION_ARGV)
