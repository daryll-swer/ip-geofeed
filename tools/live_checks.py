"""Forward bounded geofeed reports from the unprivileged GitHub Actions job."""

import os
import selectors
import signal
import subprocess
import sys
import time
from contextlib import suppress
from pathlib import Path
from typing import Literal

from ip_geofeed.domain.reports import MAX_REPORT_CHARS, SHA
from ip_geofeed.github.currency import TRUSTED_EVENTS, repository_name
from ip_geofeed.github.reporting import validate_report
from ip_geofeed.operations.publication import EXIT
from ip_geofeed.runtime import ROOT

type Mode = Literal["audit", "publication"]

COMMANDS: dict[Mode, str] = {"audit": "audit", "publication": "verify-publication"}
# Leave time for startup and cleanup within the 140-minute live job.
CHECK_SECONDS: dict[Mode, float] = {"audit": 16 * 60, "publication": 121 * 60}
REAP_SECONDS = 2


def _report(raw: bytes, mode: Mode, revision: str, status: int) -> str:
    if not 1 < len(raw) <= MAX_REPORT_CHARS + 1 or not raw.endswith(b"\n"):
        raise ValueError
    line = raw[:-1].decode("ascii")
    # The v1 producer emits compact JSON with no spaces in its field values.
    if not line.isprintable() or " " in line:
        raise ValueError
    if EXIT[validate_report(line, mode, revision)] != status:
        raise ValueError
    return line


def _remaining(deadline: float) -> float:
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise TimeoutError
    return remaining


def _read_stdout(fd: int, deadline: float) -> bytes:
    limit = MAX_REPORT_CHARS + 1  # Include the required LF.
    data = bytearray()
    with selectors.DefaultSelector() as ready:
        ready.register(fd, selectors.EVENT_READ)
        while True:
            if not ready.select(_remaining(deadline)):
                raise TimeoutError
            chunk = os.read(fd, limit + 1 - len(data))
            if not chunk:
                return bytes(data)
            data.extend(chunk)
            if len(data) > limit:
                raise ValueError


def _capture(command: list[str], timeout: float) -> tuple[bytes, int]:
    env = dict(os.environ)
    env.pop("GITHUB_OUTPUT", None)
    deadline = time.monotonic() + timeout
    # Only stdout feeds the handoff. The child owns stderr diagnostics.
    child = subprocess.Popen(  # noqa: S603 - fixed launcher, validated arguments, no shell.
        command,
        cwd=ROOT,
        stdout=subprocess.PIPE,
        stdin=subprocess.DEVNULL,
        env=env,
        start_new_session=True,
    )
    try:
        if child.stdout is None:
            raise OSError
        with child.stdout as stream:
            raw = _read_stdout(stream.fileno(), deadline)
            return raw, child.wait(timeout=_remaining(deadline))
    finally:
        if child.returncode is None:
            # A descendant can hold stdout open even after the leader exits.
            # Do not reap the leader before signalling its process group.
            with suppress(ProcessLookupError):
                os.killpg(child.pid, signal.SIGKILL)
            child.wait(timeout=REAP_SECONDS)


def _check(mode: Mode, revision: str, output: Path, repository: str = "") -> int:
    command = [str(ROOT / "geofeed"), COMMANDS[mode], "--asn", "149794", "--revision", revision]
    if mode == "publication":
        command.extend(("--repository", repository))
    try:
        raw, status = _capture(command, CHECK_SECONDS[mode])
        report = _report(raw, mode, revision, status)
    except TimeoutError, subprocess.TimeoutExpired:
        print(f"ERROR: {mode} timed out", file=sys.stderr)
        return 2
    except OSError, ValueError, RecursionError:
        print(f"ERROR: {mode} returned no valid report", file=sys.stderr)
        return 2
    print(report, flush=True)
    try:
        with output.open("a", encoding="ascii", newline="\n") as handle:
            handle.write(f"{mode}={report}\n")
    except OSError:
        print(f"ERROR: {mode} report handoff unavailable", file=sys.stderr)
        return 2
    return status


def main(argv: list[str]) -> int:
    """Run the event's checks independently, retaining the highest exit status."""
    if argv == ["--help"] or argv == ["-h"]:
        print("usage: geofeed ci-live (GitHub Actions checkout root only)")
        return 0
    if argv:
        print("ERROR: ci-live does not accept arguments", file=sys.stderr)
        return 2
    event = os.environ.get("GITHUB_EVENT_NAME", "")
    revision = os.environ.get("GITHUB_SHA", "")
    output = os.environ.get("GITHUB_OUTPUT", "")
    try:
        repository = repository_name(os.environ.get("GITHUB_REPOSITORY", ""))
        if (
            os.environ.get("GITHUB_ACTIONS") != "true"
            or Path.cwd() != ROOT
            or event not in TRUSTED_EVENTS | {"pull_request"}
            or not SHA.fullmatch(revision)
            or not output
        ):
            raise ValueError
    except OSError, ValueError:
        print("ERROR: invalid live check environment", file=sys.stderr)
        return 2
    audit = _check("audit", revision, Path(output))
    if event == "pull_request":
        return audit
    return max(audit, _check("publication", revision, Path(output), repository))
