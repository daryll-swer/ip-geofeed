"""Exercise the strict CI adapter with a real local fake launcher, without network."""

import json
import os
import shlex
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from ip_geofeed.cli import COMMANDS
from ip_geofeed.domain.common import object_fields
from ip_geofeed.domain.reports import (
    MAX_FINDINGS,
    MAX_REPORT_CHARS,
    PUBLICATION_WINDOW,
    REPORT_EXIT,
    Report,
    ReportMode,
    ReportOutcome,
    RunBinding,
    StageReason,
)
from ip_geofeed.github.reporting import validate_report
from ip_geofeed.operations.publication import AUDIT_SECONDS
from ip_geofeed.runtime import STRICT_FLAGS
from tests.support import complete_discovery, complete_work, report_fixture, report_window
from tests.wire import MANAGED_OBLIGATIONS
from tools import live_checks

ROOT = Path(__file__).resolve().parents[2]
REVISION = "a" * 40
RUN = RunBinding(10, 2)
REPOSITORY = "daryll-swer/ip-geofeed"
TRUSTED = {"GITHUB_EVENT_NAME": "push", "GITHUB_REF": "refs/heads/main"}
TRUSTED_AUTH = TRUSTED | {"GH_REF_TOKEN": "synthetic-read-credential"}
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
_CURRENT_RECEIPT = b"main-reference-current operation=main-ref status=200 attempt=1 throttle=none\n"
_STALE_RECEIPT = (
    b"main-reference-superseded operation=main-ref status=200 attempt=1 throttle=none\n"
)
_FEED = b"8.8.8.0/24,,,,\r\n"
_POLICY = b'{"version":1,"delegations":[],"https_ports":[]}'

_FAKE_GIT = f"""#!/bin/sh
set -eu
test "$1 $2 $3" = '--no-lazy-fetch --no-replace-objects cat-file'
test -z "${{GH_REF_TOKEN+x}}${{GH_ISSUE_TOKEN+x}}${{GITHUB_TOKEN+x}}${{GITHUB_OUTPUT+x}}"
test -z "${{GIT_DIR+x}}${{GIT_CONFIG_COUNT+x}}${{HTTPS_PROXY+x}}${{HOME+x}}"
test "$GIT_CONFIG_GLOBAL" = /dev/null
test "$GIT_CONFIG_NOSYSTEM" = 1
test "$GIT_TERMINAL_PROMPT" = 0
case "$5" in
    {REVISION}) test "$4" = -t; printf 'commit\\n'; exit ;;
    {REVISION}:geofeed.csv) input=event-feed ;;
    {REVISION}:geofeed-policy.json) input=event-policy ;;
    *) exit 94 ;;
esac
test -f "$input"
case "$4" in
    -s) wc -c < "$input" | tr -d ' ' ;;
    -t) printf 'blob\\n' ;;
    blob) cat "$input" ;;
    *) exit 95 ;;
esac
"""

# The fake launcher uses a real inherited socket. The fake transport runs only in the
# adapter, recording its calls without letting any test process reach the network.
_FAKE_REFERENCE = """\
import os
import socket
from pathlib import Path

assert "GH_REF_TOKEN" not in os.environ
assert "GITHUB_TOKEN" not in os.environ
assert "GITHUB_OUTPUT" not in os.environ
assert "GITHUB_ENV" not in os.environ
assert "GITHUB_RUN_ID" not in os.environ
assert "GITHUB_RUN_ATTEMPT" not in os.environ
assert "GIT_CONFIG_GLOBAL" not in os.environ
assert os.environ["PATH"] == os.defpath
status = int(Path("verify-publication.status").read_text(encoding="ascii"))
mode = Path("reference.mode").read_text(encoding="ascii")
with socket.socket(fileno=int(os.environ["GEOFEED_CI_REF_FD"])) as wire:
    wire.settimeout(5)
    plan = {
        "normal": {0: b"??F", 3: b"?"}.get(status, b""),
        "two-managed": b"???F",
        "none": b"",
        "no-final": b"????",
        "too-few": b"?F",
        "invalid": b"X",
        "invalid-after-final": b"??FX",
        "unavailable": b"?",
        "blocked": b"?",
        "wait": b"?",
    }[mode]
    Path("reference.pid").write_text(str(os.getpid()), encoding="ascii")
    for operation in plan:
        wire.sendall(bytes([operation]))
        answer = wire.recv(2)
        if mode == "normal":
            assert answer == (b"-" if status == 3 else b"+")
        if answer != b"+":
            break
"""

_FAKE_ADAPTER = """\
import json
import os
import signal
import sys
import time
from datetime import datetime
from pathlib import Path
from ip_geofeed.cli import main
from ip_geofeed.networking.transport import Response
from ip_geofeed.runtime import load_checkout_package
load_checkout_package("tools")
from tools import live_checks

assert sys.flags.no_site
assert "site" not in sys.modules and "pycountry" not in sys.modules

class FakeTransport:
    def github_exchange(self, path, budget, token, *, method, payload, limit):
        assert "GH_REF_TOKEN" not in os.environ
        assert token == "synthetic-read-credential"
        assert path == "/repos/daryll-swer/ip-geofeed/git/ref/heads/main"
        assert method == "GET" and payload is None and limit == 65536
        assert 0 < budget.remaining() <= 30
        with Path("reference.calls").open("a", encoding="ascii") as handle:
            handle.write("GET\\n")
        mode = Path("reference.mode").read_text(encoding="ascii")
        status = int(Path("verify-publication.status").read_text(encoding="ascii"))
        if mode == "wait":
            time.sleep(10)
        if mode == "unavailable":
            return Response(403, b'{"message":"private unsafe upstream text"}', {}, "")
        sha = ("b" if status == 3 else "a") * 40
        body = dict(ref="refs/heads/main", object=dict(type="commit", sha=sha))
        return Response(200, json.dumps(body).encode("ascii"), {}, "")

live_checks.Transport = FakeTransport
live_checks._wall_utc = lambda: datetime.fromisoformat("2026-11-21T16:00:00Z")
if os.environ.get("FIXTURE_SHORT_AUDIT"):
    live_checks.CHECK_SECONDS["audit"] = 0.3
if os.environ.get("FIXTURE_CANCEL_DURING_VALIDATION"):
    validate = live_checks.decode_report
    def interrupted(raw, mode, revision):
        os.kill(os.getpid(), signal.SIGTERM)
        return validate(raw, mode, revision)
    live_checks.decode_report = interrupted
raise SystemExit(main())
"""


def make_report(
    mode: ReportMode = "audit", outcome: ReportOutcome = "pass", *, skip_rpki: bool = False
) -> Report:
    return report_fixture(
        mode, REVISION, None if outcome == "pass" else outcome, rpki=not skip_rpki
    )


def report_fields(mode: ReportMode = "audit", outcome: ReportOutcome = "pass") -> dict[str, object]:
    return make_report(mode, outcome).document()


def line(data: dict[str, object]) -> bytes:
    return (json.dumps(data, ensure_ascii=True, separators=(",", ":")) + "\n").encode("ascii")


def forwarded(raw: bytes, run: RunBinding = RUN) -> bytes:
    return line(json.loads(raw) | {"run": {"id": run.id, "attempt": run.attempt}})


class LiveChecksTests(unittest.TestCase):
    def test_adapter_rejects_two_managed_urls_for_a_single_address_in_either_family(self) -> None:
        self.reference_mode("two-managed")
        modes: tuple[tuple[ReportMode, str, str], ...] = (
            ("audit", "audit", "feeds"),
            ("publication", "verify-publication", "publication"),
        )
        for prefix in ("8.8.8.8/32", "2001:4860::1/128"):
            with self.subTest(prefix=prefix):
                feed = f"{prefix},,,,\r\n".encode("ascii")
                for name in ("event-feed", "geofeed.csv"):
                    (self.work / name).write_bytes(feed)
                for mode, command, stage in modes:
                    report = json.loads(line(report_fields(mode)))
                    report["discovery"] = {"selected_urls": 2, "managed_urls": 2}
                    report["stages"][stage]["work"] = {
                        "expected": 2,
                        "attempted": 2,
                        "evaluated": 2,
                    }
                    self.reply(command, line(report))
                result = self.adapter(TRUSTED_AUTH)
                self.assertEqual((result.returncode, result.stdout), (2, b""))
                self.assertEqual(result.stderr.count(b"authority-scope-mismatch"), 2)
                self.assertFalse(self.output.exists())

    def test_adapter_rejects_delegated_url_claims_without_policy_delegations(self) -> None:
        control_audit = line(report_fields())
        control_publication = line(report_fields("publication"))
        for audit_counts, publication_counts in (
            ((1, 1), (1, 1)),
            ((1, 1), (2, 1)),
            ((1, 0), (1, 1)),
            ((2, 1), (2, 1)),
        ):
            with self.subTest(audit=audit_counts, publication=publication_counts):
                self.output.unlink(missing_ok=True)
                audit = json.loads(control_audit)
                audit["discovery"] = dict(
                    zip(("selected_urls", "managed_urls"), audit_counts, strict=True)
                )
                if audit_counts[0] == 2:
                    audit["stages"]["feeds"]["work"] = {
                        "expected": 2,
                        "attempted": 2,
                        "evaluated": 2,
                    }
                publication = json.loads(control_publication)
                publication["discovery"] = dict(
                    zip(("selected_urls", "managed_urls"), publication_counts, strict=True)
                )
                self.reply("audit", line(audit))
                self.reply("verify-publication", line(publication))
                result = self.adapter(TRUSTED_AUTH)
                expected = (forwarded(control_audit) if audit_counts == (1, 1) else b"") + (
                    forwarded(control_publication) if publication_counts == (1, 1) else b""
                )
                self.assertEqual(result.stdout, expected, result.stderr.decode("ascii"))
                self.assertEqual(
                    result.returncode,
                    0
                    if expected == forwarded(control_audit) + forwarded(control_publication)
                    else 2,
                )

    def test_adapter_allows_mixed_snapshots_and_valid_fully_delegated_selection(self) -> None:
        for fully_delegated, policy in (
            (False, b'{"version":1,"delegations":["8.8.8.0/25"],"https_ports":[]}'),
            (True, b'{"version":1,"delegations":["8.8.8.0/25","8.8.8.128/25"],"https_ports":[]}'),
        ):
            with self.subTest(fully_delegated=fully_delegated):
                self.output.unlink(missing_ok=True)
                for name in ("event-policy", "geofeed-policy.json"):
                    (self.work / name).write_bytes(policy)
                audit = json.loads(line(report_fields()))
                publication = json.loads(line(report_fields("publication")))
                required = 3 if fully_delegated else 2
                for report in (audit, publication):
                    report["stages"]["authority"]["work"] = {
                        "expected": required,
                        "attempted": required,
                        "evaluated": required,
                    }
                if fully_delegated:
                    audit["discovery"] = {"selected_urls": 1, "managed_urls": 0}
                    publication["discovery"] = audit["discovery"]
                    publication["outcome"] = "warning"
                    publication["stages"]["publication"] = {
                        "state": "skipped",
                        "reason": "no-managed-urls",
                        "work": {"expected": 0, "attempted": 0, "evaluated": 0},
                    }
                    publication["findings"] = [
                        {
                            "stage": "publication",
                            "severity": "warning",
                            "code": "no-managed-publications",
                        }
                    ]
                else:
                    audit["discovery"] = {"selected_urls": 3, "managed_urls": 2}
                    audit["stages"]["feeds"]["work"] = {
                        "expected": 3,
                        "attempted": 3,
                        "evaluated": 3,
                    }
                    publication["discovery"] = {"selected_urls": 2, "managed_urls": 1}
                self.reply("audit", line(audit))
                self.reply("verify-publication", line(publication))
                result = self.adapter(TRUSTED_AUTH)
                self.assertEqual(result.returncode, 0, result.stderr.decode("ascii"))
                self.assertEqual(
                    result.stdout, forwarded(line(audit)) + forwarded(line(publication))
                )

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
        (self.src / "__main__.py").write_text(_FAKE_ADAPTER, encoding="ascii")
        (self.work / "reference.py").write_text(_FAKE_REFERENCE, encoding="ascii")
        self.reference_mode("normal")
        launcher = self.work / "geofeed"
        launcher.write_text(
            "#!/bin/sh\n"
            "set -eu\n"
            'test -z "${GITHUB_OUTPUT+x}" || exit 90\n'
            'printf "%s\\n" "$@" >> invocations\n'
            'if [ "$1" = verify-publication ]; then\n'
            '  printf "%s\\n" "$$" > launch.pid\n'
            f"  {shlex.quote(sys.executable)} -I -B reference.py\n"
            "else\n"
            '  test -z "${GEOFEED_CI_REF_FD+x}${GEOFEED_CI_DEADLINE+x}" || exit 92\n'
            "fi\n"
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
        git = self.work / "git"
        git.write_text(_FAKE_GIT, encoding="ascii")
        git.chmod(0o700)
        for path, raw in (
            ("event-feed", _FEED),
            ("geofeed.csv", _FEED),
            ("event-policy", _POLICY),
            ("geofeed-policy.json", _POLICY),
        ):
            (self.work / path).write_bytes(raw)
        self.environment = {
            "PATH": f"{self.work}{os.pathsep}{os.defpath}",
            "GITHUB_ACTIONS": "true",
            "GITHUB_EVENT_NAME": "pull_request",
            "GITHUB_SHA": REVISION,
            "GITHUB_REPOSITORY": REPOSITORY,
            "GITHUB_RUN_ID": str(RUN.id),
            "GITHUB_RUN_ATTEMPT": str(RUN.attempt),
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
        return subprocess.run(  # noqa: S603 - pinned interpreter, checkout adapter, local fake child.
            [sys.executable, *STRICT_FLAGS, "-S", str(self.src), "ci-live", *argv],
            cwd=cwd or self.work,
            env=self.environment
            | (env or {})
            | ({"FIXTURE_SHORT_AUDIT": "1"} if short_audit else {}),
            capture_output=True,
            check=False,
            timeout=5 if short_audit else 15,
        )

    def reference_mode(self, mode: str) -> None:
        (self.work / "reference.mode").write_text(mode, encoding="ascii")

    def assert_invocations(self, *expected: list[str]) -> None:
        self.assertEqual(
            self.invocations.read_text(encoding="ascii").splitlines(),
            [arg for command in expected for arg in command],
        )

    def test_adapter_matches_producer_commands_size_fields_and_exit_contract(self) -> None:
        self.assertEqual(
            REPORT_EXIT, {"pass": 0, "warning": 0, "failure": 1, "incomplete": 2, "superseded": 3}
        )
        self.assertGreater(live_checks.CHECK_SECONDS["audit"], AUDIT_SECONDS)
        self.assertGreater(live_checks.CHECK_SECONDS["publication"], PUBLICATION_WINDOW)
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
            (result.returncode, result.stdout, result.stderr),
            (0, forwarded(audit), b"audit diagnostic\n"),
        )
        self.assertEqual(self.output.read_bytes(), b"audit=" + forwarded(audit))
        self.assert_invocations(AUDIT_ARGV)

    def test_adapter_owns_run_binding_and_enforces_the_forwarded_size(self) -> None:
        raw = line(report_fields())
        self.reply("audit", raw)
        result = self.adapter({"GITHUB_RUN_ATTEMPT": "3"})
        rerun = RunBinding(RUN.id, 3)
        self.assertEqual((result.returncode, result.stdout), (0, forwarded(raw, rerun)))
        safe = result.stdout.decode("ascii").removesuffix("\n")
        self.assertEqual(validate_report(safe, "audit", REVISION, run=rerun), "pass")
        with self.assertRaises(ValueError):
            validate_report(safe, "audit", REVISION, run=RUN)
        self.output.unlink()
        # The adapter rejects a child's binding even when its identifiers happen to match.
        self.reply("audit", forwarded(raw))
        result = self.adapter()
        self.assertEqual((result.returncode, result.stdout), (2, b""))
        self.assertFalse(self.output.exists())
        with (
            patch.object(live_checks, "MAX_REPORT_CHARS", len(raw) - 1),
            self.assertRaises(ValueError),
        ):
            live_checks._report(
                raw,
                "audit",
                REVISION,
                0,
                obligations=MANAGED_OBLIGATIONS,
                audit_window=report_window(),
                run=RUN,
            )

    def test_adapter_uses_child_wall_window_with_only_bounded_clock_skew(self) -> None:
        for evaluated_at, accepted in (
            ("2026-11-21T15:59:58Z", True),
            ("2026-11-21T15:59:57.999999Z", False),
            ("2026-11-21T16:00:02Z", True),
            ("2026-11-21T16:00:02.000001Z", False),
        ):
            with self.subTest(evaluated_at=evaluated_at):
                self.output.unlink(missing_ok=True)
                document = json.loads(line(report_fields()))
                document["observations"]["evaluated_at"] = evaluated_at
                raw = line(document)
                self.reply("audit", raw)
                result = self.adapter()
                self.assertEqual(
                    (result.returncode, result.stdout),
                    ((0, forwarded(raw)) if accepted else (2, b"")),
                )
                self.assertEqual(self.output.exists(), accepted)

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

    def test_adapter_reads_both_event_blobs_without_inheriting_credentials(self) -> None:
        self.reply("audit", line(report_fields()))
        self.reply("verify-publication", line(report_fields("publication")))
        result = self.adapter(
            TRUSTED_AUTH
            | {
                "GH_ISSUE_TOKEN": "synthetic-issue-credential",
                "GITHUB_TOKEN": "synthetic-ambient-credential",
                "GIT_DIR": "wrong-git-directory",
                "GIT_CONFIG_COUNT": "2",
                "HTTPS_PROXY": "http://proxy.example",
                "HOME": "ambient-home",
            }
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(len(self.output.read_bytes().splitlines()), 2)

    def test_adapter_rejects_positive_scope_mismatch_but_keeps_warning_diagnostics(self) -> None:
        good = line(report_fields("audit", "warning"))
        self.reply("audit", good)
        self.assertEqual(self.adapter().stdout, forwarded(good))
        self.output.unlink()
        wrong = json.loads(good)
        wrong["stages"]["authority"]["work"] = {"expected": 2, "attempted": 2, "evaluated": 2}
        self.reply("audit", line(wrong))
        result = self.adapter()
        self.assertEqual((result.returncode, result.stdout), (2, b""))
        self.assertIn(b"authority-scope-mismatch", result.stderr)
        self.assertIn(b"input-warning", result.stderr)
        self.assertFalse(self.output.exists())

    def test_adapter_blocks_a_pass_if_either_working_blob_drifted_before_or_during_child(
        self,
    ) -> None:
        audit = line(report_fields())
        self.reply("audit", audit)
        for name, accepted in (("geofeed.csv", _FEED), ("geofeed-policy.json", _POLICY)):
            path = self.work / name
            original = self.work / "geofeed"
            launcher = original.read_text(encoding="ascii")
            drift = accepted + (b"# drift\r\n" if name.endswith(".csv") else b"\n")
            for pre_drift in (True, False):
                with self.subTest(name=name, pre_drift=pre_drift):
                    path.write_bytes(drift if pre_drift else accepted)
                    (self.work / "replacement").write_bytes(accepted if pre_drift else drift)
                    original.write_text(
                        launcher.replace(
                            "set -eu\n", f"set -eu\n/bin/cp replacement {shlex.quote(name)}\n"
                        ),
                        encoding="ascii",
                    )
                    result = self.adapter()
                    self.assertEqual((result.returncode, result.stdout), (2, b""))
                    self.assertIn(b"authority-scope-unavailable", result.stderr)
                    self.assertFalse(self.output.exists())
            original.write_text(launcher, encoding="ascii")
            path.write_bytes(accepted)

    def test_unknown_scope_does_not_suppress_a_verified_failure_or_blocked_input(self) -> None:
        (self.work / "event-policy").unlink()
        cases: tuple[tuple[ReportOutcome, int], ...] = (
            ("warning", 0),
            ("failure", 1),
            ("incomplete", 2),
        )
        for outcome, status in cases:
            with self.subTest(outcome=outcome):
                self.output.unlink(missing_ok=True)
                audit = line(report_fields("audit", outcome))
                self.reply("audit", audit, status=status)
                result = self.adapter()
                if status == 0:
                    self.assertEqual((result.returncode, result.stdout), (2, b""))
                    self.assertIn(b"authority-scope-unavailable", result.stderr)
                    self.assertIn(b"input-warning", result.stderr)
                    self.assertFalse(self.output.exists())
                else:
                    self.assertEqual((result.returncode, result.stdout), (status, forwarded(audit)))
                    self.assertTrue(self.output.exists())

    def test_malformed_policy_blocks_pass_even_when_working_bytes_match(self) -> None:
        for name in ("event-policy", "geofeed-policy.json"):
            (self.work / name).write_bytes(b'{"version":1,"delegations":[false],"https_ports":[]}')
        self.reply("audit", line(report_fields()))
        result = self.adapter()
        self.assertEqual((result.returncode, result.stdout), (2, b""))
        self.assertIn(b"authority-scope-unavailable", result.stderr)
        self.assertFalse(self.output.exists())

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
        publication = line(report.document())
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
        report.add("authority", "failure", "delegated-reference-missing")
        report.skip("publication", StageReason.AUTHORITY_BLOCKED)
        publication = line(report.document())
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

    def test_invalid_audit_does_not_block_valid_publication_or_forward_raw_bytes(self) -> None:
        self.reply("audit", b"untrusted raw bytes\n", status=1)
        publication = line(report_fields("publication"))
        self.reply("verify-publication", publication)

        result = self.adapter(TRUSTED_AUTH)

        self.assertEqual((result.returncode, result.stdout), (2, forwarded(publication)))
        self.assertEqual(
            result.stderr, b"ERROR: audit returned no valid report\n" + _CURRENT_RECEIPT * 3
        )
        self.assertEqual(self.output.read_bytes(), b"publication=" + forwarded(publication))
        self.assert_invocations(AUDIT_ARGV, PUBLICATION_ARGV)

    def test_adapter_rejects_warning_exit_with_positive_bgp_and_unevaluated_rpki(self) -> None:
        report = make_report(outcome="warning")
        document = json.loads(report.serialise())
        document["stages"]["rpki"] = {
            "state": "incomplete",
            "reason": "work-unknown",
            "work": {"expected": None, "attempted": 0, "evaluated": 0},
        }
        audit = line(document)
        self.reply("audit", audit, status=0)
        publication = line(report_fields("publication"))
        self.reply("verify-publication", publication)

        result = self.adapter(TRUSTED_AUTH)

        self.assertEqual((result.returncode, result.stdout), (2, forwarded(publication)))
        self.assertEqual(
            result.stderr, b"ERROR: audit returned no valid report\n" + _CURRENT_RECEIPT * 3
        )
        self.assertEqual(self.output.read_bytes(), b"publication=" + forwarded(publication))
        self.assert_invocations(AUDIT_ARGV, PUBLICATION_ARGV)

    def test_adapter_forwards_incomplete_report_with_missing_required_rpki(self) -> None:
        report = make_report(outcome="warning", skip_rpki=True)
        audit = line(report.document())
        self.reply("audit", audit, status=2)
        publication = line(report_fields("publication"))
        self.reply("verify-publication", publication)

        result = self.adapter(TRUSTED_AUTH)

        self.assertEqual(
            (result.returncode, result.stdout, result.stderr),
            (2, forwarded(audit) + forwarded(publication), _CURRENT_RECEIPT * 3),
        )
        self.assertEqual(
            self.output.read_bytes(),
            b"audit=" + forwarded(audit) + b"publication=" + forwarded(publication),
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

        result = self.adapter(TRUSTED_AUTH)

        self.assertEqual((result.returncode, result.stdout), (2, forwarded(publication)))
        self.assertEqual(
            result.stderr, b"ERROR: audit returned no valid report\n" + _CURRENT_RECEIPT * 3
        )
        self.assertEqual(self.output.read_bytes(), b"publication=" + forwarded(publication))
        self.assert_invocations(AUDIT_ARGV, PUBLICATION_ARGV)

    def test_invalid_publication_does_not_discard_audit(self) -> None:
        audit = line(report_fields())
        self.reply("audit", audit)
        self.reply("verify-publication", audit)

        result = self.adapter(TRUSTED_AUTH)

        self.assertEqual((result.returncode, result.stdout), (2, forwarded(audit)))
        self.assertEqual(
            result.stderr, _CURRENT_RECEIPT * 3 + b"ERROR: publication returned no valid report\n"
        )
        self.assertEqual(self.output.read_bytes(), b"audit=" + forwarded(audit))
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

    def test_finding_count_is_bounded_independently_of_report_bytes(self) -> None:
        report = report_fields()
        total = MAX_FINDINGS + 1
        feed = b"".join(f"8.8.8.{index}/32,,,,\r\n".encode("ascii") for index in range(total))
        for name in ("event-feed", "geofeed.csv"):
            (self.work / name).write_bytes(feed)
        authority = object_fields(object_fields(report["stages"])["authority"])
        authority["work"] = {
            "expected": total,
            "attempted": total,
            "evaluated": total,
        }
        findings = [
            {
                "stage": "authority",
                "severity": "info",
                "code": "plaintext-whois-url-binding",
                "prefix": f"8.8.8.{index}/32",
            }
            for index in range(total)
        ]
        valid = line(report | {"findings": findings[:-1]})
        self.reply("audit", valid)
        result = self.adapter()
        self.assertEqual((result.returncode, result.stdout), (0, forwarded(valid)))
        self.assertEqual(self.output.read_bytes(), b"audit=" + forwarded(valid))

        self.reply("audit", line(report | {"findings": findings}))
        result = self.adapter()
        self.assertEqual((result.returncode, result.stdout), (2, b""))
        self.assertEqual(result.stderr, b"ERROR: audit returned no valid report\n")
        self.assertEqual(self.output.read_bytes(), b"audit=" + forwarded(valid))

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
            "duplicate top key": (b'{"version":3,' + valid[1:], 0),
            "old version": (line(regular | {"version": 2}), 0),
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
