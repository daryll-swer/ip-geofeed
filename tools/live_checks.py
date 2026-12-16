"""Forward bounded geofeed reports from the unprivileged GitHub Actions job."""

import os
import selectors
import signal
import socket
import subprocess
import sys
import time
from collections.abc import Iterator
from contextlib import ExitStack, contextmanager, suppress
from dataclasses import dataclass
from pathlib import Path
from types import FrameType
from typing import Literal

from ip_geofeed.github.client import ApiError
from ip_geofeed.github.currency import (
    PUBLICATION_REPOSITORY,
    TRUSTED_EVENTS,
    MainRefReader,
    workflow_binding,
)
from ip_geofeed.github.ref_channel import (
    CHECK,
    CURRENT,
    END_ENV,
    FD_ENV,
    FINAL,
    SUPERSEDED,
    UNAVAILABLE,
)
from ip_geofeed.networking.deadlines import Clock, Deadline, FetchError
from ip_geofeed.networking.transport import Transport, validate_github_token
from ip_geofeed.results import MAX_BYTES, PUBLICATION_WINDOW, SHA, Result, decode, encode
from ip_geofeed.runtime import ROOT

type Mode = Literal["audit", "publication"]

COMMANDS: dict[Mode, str] = {"audit": "audit", "publication": "verify-publication"}
# Leave time for startup and cleanup within each job's timeout.
CHECK_SECONDS: dict[Mode, float] = {"audit": 16 * 60, "publication": 121 * 60}
REAP_SECONDS = 2

_REF_ENV = "GH_REF_TOKEN"
_REF_CODES = {
    "github-http-status",
    "github-backoff-budget-exceeded",
    "deadline-exceeded",
    "invalid-api-json",
    "malformed-main-reference",
    "network-io-unavailable",
    "decoded-body-limit",
    "transferred-body-limit",
    "truncated-response",
    "dns-timeout",
    "dns-resolver-busy",
    "dns-no-usable-answer",
    "connect-unavailable",
    "tls-verification-failed",
    "tls-protocol-error",
    "non-public-address",
}


class _Cancelled(Exception):
    """The parent must abort and reap any running child."""


@dataclass
class _Cancellation:
    requested: bool = False
    active: bool = False

    def signal(self, _number: int, _frame: FrameType | None) -> None:
        if not self.requested:
            self.requested = True
            if self.active:
                raise _Cancelled

    def check(self) -> None:
        if self.requested:
            raise _Cancelled


@contextmanager
def _cancellation() -> Iterator[_Cancellation]:
    cancel = _Cancellation()
    with ExitStack() as stack:
        for signum in (signal.SIGINT, signal.SIGTERM):
            old = signal.signal(signum, cancel.signal)
            stack.callback(signal.signal, signum, old)
        yield cancel


def _remaining(deadline: float) -> float:
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise TimeoutError
    return remaining


def _stderr(message: str) -> None:
    print(message, file=sys.stderr, flush=True)


@dataclass
class _ReferenceSession:
    reader: MainRefReader
    current_answers: int = 0
    final_accepted: bool = False
    terminal: bytes | None = None
    rejected: bool = False

    def serve(self, channel: socket.socket) -> bool:
        """Accept only bounded, fixed-destination currency checks from the child."""
        request = channel.recv(2)
        if not request:
            return False
        if (
            request not in (CHECK, FINAL)
            or self.final_accepted
            or self.terminal
            or (request == FINAL and not self.current_answers)
            # The one final confirmation has its own reserved request.
            or (request == CHECK and self.current_answers >= 256)
        ):
            self.rejected = True
            return False
        try:
            answer = CURRENT if self.reader.current() else SUPERSEDED
        except ApiError as exc:
            code = exc.reason if exc.reason in _REF_CODES else "main-reference-request-unavailable"
            _stderr(exc.receipt.message(code))
            answer = UNAVAILABLE
        channel.sendall(answer)
        if answer != CURRENT:
            self.terminal = answer
            return False
        self.current_answers += 1
        self.final_accepted = request == FINAL
        return True


def _read_stdout(
    fd: int, deadline: float, reference: tuple[socket.socket, _ReferenceSession] | None
) -> bytes:
    limit = MAX_BYTES + 1  # Include the required LF.
    data = bytearray()
    with selectors.DefaultSelector() as ready:
        ready.register(fd, selectors.EVENT_READ)
        if reference is not None:
            ready.register(reference[0], selectors.EVENT_READ)
        while True:
            events = ready.select(_remaining(deadline))
            if not events:
                raise TimeoutError
            eof = False
            for key, _ in events:
                if key.fd == fd:
                    chunk = os.read(fd, limit + 1 - len(data))
                    if not chunk:
                        eof = True
                    data.extend(chunk)
                    if len(data) > limit:
                        raise ValueError
                elif reference is not None and not reference[1].serve(reference[0]):
                    ready.unregister(reference[0])
                    reference[0].close()
            if eof:
                return bytes(data)


def _capture(
    command: list[str],
    timeout: float,
    cancel: _Cancellation,
    session: _ReferenceSession | None,
) -> tuple[bytes, int]:
    deadline = time.monotonic() + timeout
    env = {"PATH": os.defpath}
    reference = None
    inherited = None
    with ExitStack() as stack:
        if session is not None:
            parent, inherited = socket.socketpair()
            stack.enter_context(parent)
            stack.enter_context(inherited)
            parent.setblocking(False)
            env.update({FD_ENV: str(inherited.fileno()), END_ENV: str(session.reader.deadline.end)})
            reference = (parent, session)
        cancel.check()
        # During spawn and reap a signal records cancellation without interrupting ownership.
        child = subprocess.Popen(  # noqa: S603 - fixed launcher, validated arguments, no shell.
            command,
            cwd=ROOT,
            stdout=subprocess.PIPE,
            stdin=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            env=env,
            pass_fds=() if inherited is None else (inherited.fileno(),),
            start_new_session=True,
        )
        try:
            cancel.active = True
            cancel.check()
            if inherited is not None:
                inherited.close()
            if child.stdout is None:
                raise OSError
            raw = _read_stdout(child.stdout.fileno(), deadline, reference)
            if reference is not None:
                reference[0].close()
            status = child.wait(timeout=_remaining(deadline))
            return raw, status
        finally:
            cancel.active = False
            if child.stdout is not None:
                with suppress(OSError):
                    child.stdout.close()
            if child.returncode is None:
                # A descendant can hold stdout open after the leader exits.
                # Signal the group before reaping the leader.
                with suppress(ProcessLookupError):
                    os.killpg(child.pid, signal.SIGKILL)
                child.wait(timeout=REAP_SECONDS)


def _verified(
    raw: bytes, status: int, mode: Mode, revision: str, session: _ReferenceSession | None
) -> Result:
    if not raw.endswith(b"\n"):
        raise ValueError
    result = decode(raw[:-1].decode("ascii"), mode, revision)
    if status != result.exit_status:
        raise ValueError
    if mode == "publication":
        if (
            session is None
            or session.rejected
            or result.superseded != (session.terminal == SUPERSEDED)
        ):
            raise ValueError
        if result.checks and result.outcome in {"pass", "warning", "failure"}:
            session.reader.deadline.remaining()
            if not session.final_accepted:
                raise ValueError
    return result


def main(argv: list[str]) -> int:
    """Launch one credential-free child; attach the run identity only on success."""
    if argv not in (["audit"], ["publication"]):
        _stderr("ci-live requires audit or publication")
        return 2
    mode: Mode = "audit" if argv[0] == "audit" else "publication"
    revision = os.environ.get("GITHUB_SHA", "")
    token = os.environ.pop(_REF_ENV, "")
    try:
        output = os.environ["GITHUB_OUTPUT"]
        run = workflow_binding(os.environ)
        if (
            os.environ.get("GITHUB_ACTIONS") != "true"
            or Path.cwd() != ROOT
            or os.environ.get("GITHUB_EVENT_NAME") not in TRUSTED_EVENTS
            or os.environ.get("GITHUB_REPOSITORY") != PUBLICATION_REPOSITORY
            or os.environ.get("GITHUB_REF") != "refs/heads/main"
            or os.environ.get("GITHUB_JOB") != mode
            or not SHA.fullmatch(revision)
            or not output
        ):
            raise ValueError
        session = None
        if mode == "publication":
            validate_github_token(token)
            clock = Clock()
            deadline = Deadline(clock, clock.now() + PUBLICATION_WINDOW)
            session = _ReferenceSession(
                MainRefReader(Transport(), token, revision, deadline, _stderr)
            )
        elif token:
            raise ValueError
        command = [str(ROOT / "geofeed"), COMMANDS[mode], "--revision", revision]
        with _cancellation() as cancel:
            raw, status = _capture(command, CHECK_SECONDS[mode], cancel, session)
            cancel.check()
            result = _verified(raw, status, mode, revision, session)
            line = encode(result, mode, revision, run)
            cancel.check()
            with Path(output).open("a", encoding="ascii") as stream:
                stream.write(f"result={line}\n")
            print(line)
            return 0 if result.superseded else status
    except KeyError, OSError, ValueError, FetchError, subprocess.SubprocessError, _Cancelled:
        _stderr(f"{mode}: incomplete workflow handoff")
        return 2
