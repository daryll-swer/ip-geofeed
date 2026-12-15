"""Forward bounded geofeed reports from the unprivileged GitHub Actions job."""

import json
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
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import FrameType
from typing import Literal

from ip_geofeed.domain.obligations import InputObligations
from ip_geofeed.domain.observations import EvaluationWindow
from ip_geofeed.domain.reports import (
    MAX_REPORT_CHARS,
    PUBLICATION_WINDOW,
    REPORT_EXIT,
    SHA,
    Report,
    RunBinding,
    StageReason,
    StageState,
)
from ip_geofeed.evidence.encoding import serialise_report
from ip_geofeed.evidence.validation import (
    DecodedReport,
    ScopeProblem,
    authority_scope_problem,
    decode_report,
    route_finding_problem,
    terminal_finding_problem,
)
from ip_geofeed.geofeed.scope import matches_working_inputs, revision_obligations
from ip_geofeed.github.client import ApiError, Operation, Receipt
from ip_geofeed.github.currency import (
    PUBLICATION_REPOSITORY,
    TRUSTED_EVENTS,
    MainRefReader,
    repository_name,
    workflow_binding,
)
from ip_geofeed.github.ref_channel import (
    BEFORE_SWEEP,
    CHECK,
    CURRENT,
    DISCOVER,
    END_ENV,
    FD_ENV,
    FINAL,
    POLL,
    START_SWEEP,
    SUPERSEDED,
    UNAVAILABLE,
)
from ip_geofeed.github.reporting import render_issue_lines
from ip_geofeed.networking.deadlines import Clock, Deadline, FetchError
from ip_geofeed.networking.transport import Transport, validate_github_token
from ip_geofeed.runtime import ROOT

type Mode = Literal["audit", "publication"]

COMMANDS: dict[Mode, str] = {"audit": "audit", "publication": "verify-publication"}
# Leave time for startup and cleanup within the 140-minute live job.
CHECK_SECONDS: dict[Mode, float] = {"audit": 16 * 60, "publication": 121 * 60}
REAP_SECONDS = 2
AUDIT_CLOCK_SKEW = timedelta(seconds=2)
_REF_ENV = "GH_REF_TOKEN"
_IDLE_RECEIPT = Receipt(Operation.MAIN_REF, None, 0)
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


class _ScopeError(ValueError):
    def __init__(self, code: ScopeProblem, report: DecodedReport) -> None:
        super().__init__(code)
        self.code = code
        self.report = report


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


@dataclass(frozen=True, slots=True)
class _Handoff:
    line: str
    log_problem: str | None = None


def _validated_report(
    raw: bytes,
    mode: Mode,
    revision: str,
    status: int,
    *,
    obligations: InputObligations | None,
    audit_window: EvaluationWindow | None = None,
    session: _ReferenceSession | None = None,
    run: RunBinding | None = None,
) -> _Handoff:
    if not 1 < len(raw) <= MAX_REPORT_CHARS + 1 or not raw.endswith(b"\n"):
        raise ValueError
    line = raw[:-1].decode("ascii")
    # The producer emits compact JSON with no spaces in its field values.
    if not line.isprintable() or " " in line:
        raise ValueError
    report = decode_report(line, mode, revision)
    if REPORT_EXIT[report.outcome] != status:
        raise ValueError
    if report.observations is not None and (
        audit_window is None
        or not audit_window.includes(report.observations.evaluated_at, skew=AUDIT_CLOCK_SKEW)
    ):
        raise ValueError
    if session is not None:
        session.verify(status, report)
    scope_problem = authority_scope_problem(report, obligations)
    route_problem = route_finding_problem(report)
    terminal_problem = terminal_finding_problem(report, obligations)
    if scope_problem is not None and status == 0 and terminal_problem is None:
        raise _ScopeError(scope_problem, report)
    log_problem = route_problem or terminal_problem or scope_problem
    if log_problem is not None:
        # Forward structurally valid negative evidence for independent
        # qualification by the publisher; never forward a disputed success.
        for finding in render_issue_lines(
            report,
            mode,
            problem=scope_problem,
            route_problem=route_problem,
            terminal_problem=terminal_problem,
            obligations=obligations,
        ):
            _stderr(finding)
        if status == 0:
            raise ValueError
    return _Handoff(_stamp(line, run), log_problem)


def _report(
    raw: bytes,
    mode: Mode,
    revision: str,
    status: int,
    *,
    obligations: InputObligations | None,
    audit_window: EvaluationWindow | None = None,
    session: _ReferenceSession | None = None,
    run: RunBinding | None = None,
) -> str:
    return _validated_report(
        raw,
        mode,
        revision,
        status,
        obligations=obligations,
        audit_window=audit_window,
        session=session,
        run=run,
    ).line


def _stamp(line: str, run: RunBinding | None) -> str:
    if run is None:
        return line
    stamp = json.dumps({"id": run.id, "attempt": run.attempt}, separators=(",", ":"))
    bound = f'{line[:-1]},"run":{stamp}}}'
    if len(bound) > MAX_REPORT_CHARS:
        raise ValueError
    return bound


def _wall_utc() -> datetime:
    return datetime.now(UTC)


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
    discoveries: int = 0
    sweep_polls: int = 0
    waiting_to_start: bool = False

    def serve(self, channel: socket.socket) -> bool:
        """Serve one selected request; close the channel on EOF or terminal results."""
        try:
            request = channel.recv(2)
            if not request:
                return False
            if not self._allows(request):
                self.rejected = True
                _stderr(_IDLE_RECEIPT.message("main-reference-ipc-invalid"))
                return False
            if request == START_SWEEP:
                channel.sendall(CURRENT)
                self.waiting_to_start = False
                self.sweep_polls = 1
                return True
            try:
                answer = CURRENT if self.reader.current() else SUPERSEDED
            except ApiError as exc:
                code = (
                    exc.reason if exc.reason in _REF_CODES else "main-reference-request-unavailable"
                )
                _stderr(exc.receipt.message(code))
                answer = UNAVAILABLE
            if answer != CURRENT:
                self.terminal = answer
            channel.sendall(answer)
        except OSError:
            self.rejected = True
            return False
        if answer != CURRENT:
            return False
        if request == FINAL:
            self.final_accepted = True
        else:
            self.current_answers += 1
            self._record(request)
        return True

    def _allows(self, request: bytes) -> bool:
        if self.final_accepted or self.terminal is not None:
            return False
        return (
            request == CHECK
            or (request == DISCOVER and self.discoveries < 2)
            or (request in {BEFORE_SWEEP, FINAL} and self.discoveries > 0)
            or (request == START_SWEEP and self.waiting_to_start)
            or (request == POLL and not self.waiting_to_start and self.sweep_polls > 0)
        )

    def _record(self, request: bytes) -> None:
        if request == DISCOVER:
            self.discoveries += 1
            self.sweep_polls = 0
            self.waiting_to_start = False
        elif request == BEFORE_SWEEP:
            self.waiting_to_start = True
        elif request == POLL:
            self.sweep_polls += 1

    def verify(self, status: int, report: DecodedReport) -> None:
        """Corroborate conclusive child verdicts with this invocation's replies."""
        if status == 2:
            return
        if status == 3:
            if self.terminal != SUPERSEDED or self.rejected:
                raise ValueError
            return
        stages = report.stages
        if status == 1 and stages["currency"].state != StageState.COMPLETE:
            return  # Invalid local input can fail before any guard.
        if report.receipts is None or self.discoveries != report.receipts.generation:
            raise ValueError
        required = self.discoveries
        if status == 1 and stages["publication"].state == StageState.SKIPPED:
            final = False  # Authority failed after the initial guard, before any poll.
        else:
            final = True
            if stages["publication"].state == StageState.COMPLETE:
                if (
                    report.discovery is None
                    or self.sweep_polls < report.discovery.managed_urls
                    or (status == 0 and self.waiting_to_start)
                ):
                    raise ValueError
                required += report.discovery.managed_urls
        if (
            self.rejected
            or self.terminal is not None
            or self.current_answers < required
            or (final and not self.final_accepted)
        ):
            raise ValueError


def _read_stdout(
    fd: int, deadline: float, reference: tuple[socket.socket, _ReferenceSession] | None
) -> bytes:
    limit = MAX_REPORT_CHARS + 1  # Include the required LF.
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
) -> tuple[bytes, int, EvaluationWindow]:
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
        started = _wall_utc()
        child = subprocess.Popen(  # noqa: S603 - fixed launcher, validated arguments, no shell.
            command,
            cwd=ROOT,
            stdout=subprocess.PIPE,
            stdin=subprocess.DEVNULL,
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
            return raw, status, EvaluationWindow(started, _wall_utc())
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


def _obsolete_report(revision: str, run: RunBinding) -> str:
    """Retain the trusted parent ref decision without asserting child work."""
    report = Report("publication", revision)
    report.start("currency", ("head",))
    report.attempt("currency", "head")
    report.evaluate("currency", "head")
    report.supersede()
    report.skip("authority", StageReason.STALE_REVISION)
    line, _ = serialise_report(report.snapshot())
    return _stamp(line, run)


def _capture_report(
    command: list[str],
    mode: Mode,
    revision: str,
    cancel: _Cancellation,
    session: _ReferenceSession | None,
    run: RunBinding,
) -> tuple[_Handoff, int]:
    obligations = revision_obligations(revision)
    matched_before = obligations is not None and matches_working_inputs(obligations, ROOT)
    cancel.check()
    try:
        raw, status, window = _capture(command, CHECK_SECONDS[mode], cancel, session)
        cancel.check()
        if session is not None and session.terminal == SUPERSEDED and status != 3:
            return _Handoff(_obsolete_report(revision, run)), 3
        if status == 0 and not (
            matched_before and obligations is not None and matches_working_inputs(obligations, ROOT)
        ):
            obligations = None
        return _validated_report(
            raw,
            mode,
            revision,
            status,
            obligations=obligations,
            audit_window=window,
            session=session,
            run=run,
        ), status
    except OSError, ValueError, RecursionError, subprocess.TimeoutExpired:
        if session is not None and session.terminal == SUPERSEDED:
            return _Handoff(_obsolete_report(revision, run)), 3
        raise


def _check(
    mode: Mode,
    revision: str,
    output: Path,
    cancel: _Cancellation,
    reader: MainRefReader | None = None,
    *,
    run: RunBinding,
) -> int:
    command = [str(ROOT / "geofeed"), COMMANDS[mode], "--asn", "149794", "--revision", revision]
    if mode == "publication":
        command.extend(("--repository", PUBLICATION_REPOSITORY))
    session = _ReferenceSession(reader) if reader is not None else None
    try:
        report, status = _capture_report(command, mode, revision, cancel, session, run)
        cancel.check()
    except TimeoutError, subprocess.TimeoutExpired:
        cancel.check()
        print(f"ERROR: {mode} timed out", file=sys.stderr)
        return 2
    except _ScopeError as exc:
        cancel.check()
        print(f"ERROR: {mode} {exc.code}", file=sys.stderr)
        for finding in render_issue_lines(
            exc.report, mode, obligations=revision_obligations(revision)
        ):
            _stderr(finding)
        return 2
    except OSError, ValueError, RecursionError:
        cancel.check()
        print(f"ERROR: {mode} returned no valid report", file=sys.stderr)
        return 2
    if report.log_problem is None:
        print(report.line, flush=True)
    else:
        print(f"{mode}: {report.log_problem}; raw findings withheld from the log", flush=True)
    cancel.check()
    try:
        with output.open("a", encoding="ascii", newline="\n") as handle:
            handle.write(f"{mode}={report.line}\n")
    except OSError:
        cancel.check()
        print(f"ERROR: {mode} report handoff unavailable", file=sys.stderr)
        return 2
    cancel.check()
    return status


def _checks(event: str, revision: str, output: Path, token: str | None, run: RunBinding) -> int:
    with _cancellation() as cancel:
        try:
            audit = _check("audit", revision, output, cancel, run=run)
            cancel.check()
            if event == "pull_request":
                return audit
            cancel.check()
            try:
                validate_github_token(token or "")
                clock = Clock()
                reader = MainRefReader(
                    Transport(),
                    token or "",
                    revision,
                    Deadline(clock, clock.now() + PUBLICATION_WINDOW),
                    _stderr,
                )
            except FetchError as exc:
                _stderr(_IDLE_RECEIPT.message(exc.code))
                return max(audit, 2)
            except OSError:
                _stderr(_IDLE_RECEIPT.message("main-reference-transport-unavailable"))
                return max(audit, 2)
            publication = _check("publication", revision, output, cancel, reader, run=run)
            cancel.check()
            return max(audit, publication)
        except _Cancelled:
            _stderr("ERROR: live checks cancelled")
            return 2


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
    token = os.environ.pop(_REF_ENV, None)
    try:
        repository = repository_name(os.environ.get("GITHUB_REPOSITORY", ""))
        run = workflow_binding(os.environ)
        if (
            os.environ.get("GITHUB_ACTIONS") != "true"
            or Path.cwd() != ROOT
            or event not in TRUSTED_EVENTS | {"pull_request"}
            or not SHA.fullmatch(revision)
            or not output
            or (event == "pull_request" and token is not None)
            or (
                event in TRUSTED_EVENTS
                and (
                    repository != PUBLICATION_REPOSITORY
                    or os.environ.get("GITHUB_REF") != "refs/heads/main"
                )
            )
        ):
            raise ValueError
    except OSError, ValueError:
        print("ERROR: invalid live check environment", file=sys.stderr)
        return 2
    return _checks(event, revision, Path(output), token, run)
