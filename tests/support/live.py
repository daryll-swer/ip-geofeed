"""Exercise the strict CI adapter with a real local fake launcher, without network."""

import json
import os
import shlex
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from ip_geofeed.domain.reports import (
    Report,
    ReportMode,
    ReportOutcome,
    RunBinding,
)
from ip_geofeed.runtime import STRICT_FLAGS
from tests.reference.obligations import Scope
from tests.support.fixtures import fixture_document, report_fixture
from tests.support.wire import encode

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
        "normal": {0: b"DSBF", 3: b"D"}.get(status, b""),
        "two-managed": b"DSBPF",
        "no-managed": b"DF",
        "none": b"",
        "no-final": b"DSBPP",
        "too-few": b"DF",
        "invalid": b"X",
        "invalid-after-final": b"DSBFX",
        "unavailable": b"D",
        "blocked": b"D",
        "wait": b"D",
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
    return fixture_document(make_report(mode, outcome))


def line(data: dict[str, object], *, scope: Scope | None = None) -> bytes:
    return (encode(data, scope=scope) + "\n").encode("ascii")


def forwarded(raw: bytes, run: RunBinding = RUN) -> bytes:
    return line(json.loads(raw) | {"run": {"id": run.id, "attempt": run.attempt}})


class LiveChecksFixture(unittest.TestCase):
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
