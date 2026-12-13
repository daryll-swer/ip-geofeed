"""Private publication-child channel for the parent's fixed main-ref lookup."""

import math
import os
import re
import socket
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from typing import Never

from ip_geofeed.domain.reports import CURRENCY_CHECK_SECONDS
from ip_geofeed.networking.deadlines import Deadline, FetchError

FD_ENV = "GEOFEED_CI_REF_FD"
END_ENV = "GEOFEED_CI_DEADLINE"
CHECK = b"?"
DISCOVER = b"D"
BEFORE_SWEEP = b"S"
START_SWEEP = b"B"
POLL = b"P"
FINAL = b"F"
CURRENT = b"+"
SUPERSEDED = b"-"
UNAVAILABLE = b"!"

type MainRefCheck = Callable[[Deadline], bool]


@dataclass(frozen=True)
class MainRefChecks:
    """The child's regular guard and separate final confirmation."""

    current: MainRefCheck
    final: MainRefCheck
    discover: MainRefCheck
    before_sweep: MainRefCheck
    start_sweep: MainRefCheck
    poll: MainRefCheck


def _failed_checks() -> MainRefChecks:
    return MainRefChecks(*((_unavailable,) * 6))


def _unavailable(_deadline: Deadline) -> Never:
    raise FetchError("main-reference-ipc-unavailable")


def _query(sock: socket.socket, deadline: Deadline, request: bytes) -> bool:
    try:
        budget = deadline.child(CURRENCY_CHECK_SECONDS)
        sock.settimeout(budget.remaining())
        sock.sendall(request)
        sock.settimeout(budget.remaining())
        reply = sock.recv(2)
        if reply == SUPERSEDED:
            return False
        budget.remaining()
    except TimeoutError, FetchError:
        sock.close()
        raise FetchError("main-reference-ipc-timeout") from None
    except OSError:
        sock.close()
        raise FetchError("main-reference-ipc-unavailable") from None
    if reply == CURRENT:
        return True
    if reply == UNAVAILABLE:
        raise FetchError("main-reference-unavailable")
    # An invalid reply, including EOF, cannot satisfy this or a later request.
    sock.close()
    raise FetchError("main-reference-ipc-unavailable")


def _socket(value: str) -> socket.socket:
    if not re.fullmatch(r"[0-9]{1,10}", value) or int(value) < 3:
        raise ValueError
    sock = socket.socket(fileno=int(value))
    try:
        sock.set_inheritable(False)
        if (
            sock.family != socket.AF_UNIX
            or sock.getsockopt(socket.SOL_SOCKET, socket.SO_TYPE) != socket.SOCK_STREAM
            or sock.getpeername() != ""
        ):
            raise ValueError
    except OSError, ValueError:
        sock.close()
        raise
    return sock


@contextmanager
def inherited_main_ref(deadline: Deadline) -> Iterator[tuple[Deadline, MainRefChecks | None]]:
    """Open and contain the child endpoint; only complete absence selects local mode."""
    fd = os.environ.pop(FD_ENV, None)
    end = os.environ.pop(END_ENV, None)
    if fd is None and end is None:
        yield deadline, None
        return
    try:
        sock = _socket(fd or "")
    except OSError, OverflowError, ValueError:
        yield deadline, _failed_checks()
        return
    with sock:
        try:
            expires = float(end or "")
            if not math.isfinite(expires):
                raise ValueError
        except ValueError:
            yield deadline, _failed_checks()
            return
        # Both processes share a monotonic clock. The guard cannot spend the adapter's
        # extra time reserved for collecting stdout and reaping the child.
        budget = Deadline(deadline.clock, min(deadline.end, expires))
        yield (
            budget,
            MainRefChecks(
                lambda remaining: _query(sock, remaining, CHECK),
                lambda remaining: _query(sock, remaining, FINAL),
                lambda remaining: _query(sock, remaining, DISCOVER),
                lambda remaining: _query(sock, remaining, BEFORE_SWEEP),
                lambda remaining: _query(sock, remaining, START_SWEEP),
                lambda remaining: _query(sock, remaining, POLL),
            ),
        )
