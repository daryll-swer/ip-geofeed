"""Fixed-origin GitHub API: bounded reads, throttling and single-attempt writes."""

from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import dataclass
from enum import Enum

from ip_geofeed.domain.common import load_json, object_fields
from ip_geofeed.networking.deadlines import Deadline, FetchError
from ip_geofeed.networking.protocol import parse_retry_after
from ip_geofeed.networking.transport import (
    TRANSIENT,
    GitHubWireError,
    Response,
    Transport,
    validate_github_token,
)

PUBLISHER_SECONDS = 120
CALL_SECONDS = 30
READ_ATTEMPTS = 3


class Operation(Enum):
    """Safe operation names for GitHub diagnostics."""

    MAIN_REF = "main-ref"
    RUN = "workflow-run"
    RUNS = "workflow-runs"
    ISSUES = "issue-list"
    ISSUE = "issue-read"
    CREATE = "issue-create"
    PATCH = "issue-patch"


class ApiError(FetchError):
    """Safe diagnostic; ambiguity means a mutation may have committed."""

    def __init__(self, reason: str, receipt: Receipt, *, ambiguous: bool = False) -> None:
        super().__init__(receipt.message(reason))
        self.reason, self.receipt, self.ambiguous = reason, receipt, ambiguous


@dataclass(frozen=True)
class Receipt:
    """Request metadata safe to include in public diagnostics."""

    operation: Operation
    status: int | None
    attempt: int
    throttle: str = "none"

    def message(self, code: str) -> str:
        """Format only safe result and receipt fields."""
        status = self.status if self.status is not None else "none"
        return (
            f"{code} operation={self.operation.value} status={status} "
            f"attempt={self.attempt} throttle={self.throttle}"
        )

    def error(self, reason: str, *, ambiguous: bool = False) -> ApiError:
        """Attach request metadata to a safe error code."""
        return ApiError(reason, self, ambiguous=ambiguous)


@dataclass(frozen=True)
class Reply:
    """Successful exchange paired with diagnostic metadata."""

    response: Response
    receipt: Receipt

    def json(self) -> object:
        """Decode JSON, rejecting duplicate keys and invalid bodies."""
        try:
            return load_json(self.response.body)
        except ValueError, RecursionError:
            raise self.receipt.error("invalid-api-json") from None


def positive_int(value: object) -> int:
    """Require a positive JSON integer, excluding booleans."""
    if type(value) is not int or value < 1:
        raise ValueError("expected a positive JSON integer")
    return value


def _reset_delay(value: str, wall: float) -> float:
    if re.fullmatch(r"[0-9]{1,12}", value):
        return max(0.0, int(value) - wall)
    return float("inf")  # A malformed limit must not make the client retry sooner.


def secondary_limit(body: bytes) -> bool:
    """Recognise secondary rate limits without exposing the response body."""
    try:
        message = object_fields(load_json(body)).get("message")
        return isinstance(message, str) and any(
            marker in message.lower() for marker in ("secondary rate limit", "abuse detection")
        )
    except ValueError, RecursionError:
        return False


@dataclass(frozen=True)
class _Exchange:
    response: Response | None
    receipt: Receipt
    reason: str
    transient: bool

    def retryable(self, expected: int) -> bool:
        status = self.receipt.status
        return (
            status in TRANSIENT
            or (status in {403, 429} and self.receipt.throttle != "none")
            or (self.transient and (status is None or status == expected))
        )

    def write_error(self) -> ApiError:
        # A server error can follow a committed mutation, even when it would
        # not justify a read retry. Preserve other previously ambiguous replies.
        status = self.receipt.status
        ambiguous = (
            status is None
            or status in {408, 409, 425}
            or 100 <= status < 300
            or 500 <= status < 600
        )
        return self.receipt.error(self.reason, ambiguous=ambiguous)


class GitHubAPI:
    """Bound authenticated reads and send each mutation at most once."""

    def __init__(
        self,
        transport: Transport,
        token: str,
        deadline: Deadline,
        log: Callable[[str], None] = print,
    ) -> None:
        validate_github_token(token)
        self.transport, self._token, self.deadline, self.log = transport, token, deadline, log
        self.pauses = 0
        self._blocked_until = 0.0
        self._block_receipt: Receipt | None = None

    @property
    def ready(self) -> bool:
        """Tell whether GitHub's throttle permits an immediate request."""
        return self._block_receipt is None or self.deadline.clock.now() >= self._blocked_until

    def wait(self, budget: Deadline | None = None) -> None:
        """Wait for a known throttle only if the delay fits the publisher budget."""
        receipt = self._block_receipt
        if receipt is not None:
            delay = self._blocked_until - self.deadline.clock.now()
            if delay > 0:
                self._pause(delay, receipt, budget or self.deadline)
                if not self.ready:
                    raise receipt.error("github-backoff-budget-exceeded")

    def _pause(self, delay: float, receipt: Receipt, budget: Deadline) -> None:
        try:
            if delay >= budget.remaining():
                raise FetchError("deadline-exceeded")
            if delay > 0:
                self.pauses += 1
                self.log(receipt.error("github-backoff").code)
                budget.pause(delay)
        except FetchError:
            raise receipt.error("github-backoff-budget-exceeded") from None

    def _throttle(
        self, status: int | None, fields: dict[str, str], body: bytes, attempt: int
    ) -> tuple[str, float]:
        wall = self.deadline.clock.wall()
        after = fields.get("retry-after")
        remaining = fields.get("x-ratelimit-remaining")
        # Repeated fields are joined by the HTTP parser. An ambiguous
        # balance must not turn an exhausted quota into a normal retry.
        if remaining is not None and not re.fullmatch(r"[0-9]+", remaining):
            return "primary", float("inf")
        primary = remaining is not None and not remaining.strip("0")
        secondary = status == 429 or (
            status == 403 and (after is not None or secondary_limit(body))
        )
        if not (primary or secondary or (after is not None and status in TRANSIENT)):
            return "none", 0

        # A diagnostic label is not a scheduling decision. An exhausted
        # primary quota must not mask a separate secondary backoff.
        kind = "primary" if primary else "secondary" if secondary else "retry-after"
        primary_delay = 0.0
        if primary:
            reset = fields.get("x-ratelimit-reset")
            primary_delay = (
                _reset_delay(reset, wall) if reset is not None else (60 if after is None else 0)
            )
        secondary_delay = 60 * 2.0 ** (attempt - 1) if secondary and after is None else 0
        parsed = parse_retry_after(after, wall)
        # Unlike public HTTPS, GitHub treats a malformed throttle as unpayable.
        server_delay = (
            float("inf") if parsed == "malformed" else 0 if parsed == "absent" else parsed
        )
        return kind, max(primary_delay, secondary_delay, server_delay)

    def get(
        self,
        operation: Operation,
        path: str,
        *,
        budget: Deadline | None = None,
        limit: int | None = None,
    ) -> Reply:
        """Read with bounded transient retries and throttle handling."""
        budget = (
            self.deadline
            if budget is None
            else Deadline(self.deadline.clock, min(self.deadline.end, budget.end))
        )
        return self._request(operation, path, "GET", None, budget, limit)

    def write(self, operation: Operation, path: str, payload: dict[str, str]) -> Reply:
        """Send one mutation; never wait or retry after the caller's guard."""
        if operation not in {Operation.CREATE, Operation.PATCH}:
            raise ValueError("invalid write operation")
        return self._request(
            operation,
            path,
            "POST" if operation is Operation.CREATE else "PATCH",
            payload,
            self.deadline,
            None,
        )

    def _exchange(
        self,
        operation: Operation,
        path: str,
        method: str,
        payload: dict[str, str] | None,
        attempt: int,
        deadline: Deadline,
        limit: int | None,
    ) -> tuple[_Exchange, float]:
        status = None
        fields: dict[str, str] = {}
        reason = "github-http-status"
        transient = False
        incomplete_head = False
        try:
            budget = deadline.child(CALL_SECONDS)
        except FetchError:
            raise Receipt(operation, None, attempt).error("deadline-exceeded") from None
        try:
            limits = {"limit": limit} if limit is not None else {}
            response = self.transport.github_exchange(
                path, budget, self._token, method=method, payload=payload, **limits
            )
            status, fields = response.status, response.headers
            budget.remaining()
        except FetchError as exc:
            if isinstance(exc, GitHubWireError):
                status, fields = exc.status, exc.headers
                incomplete_head = exc.incomplete_head
            response, reason, transient = None, exc.code, exc.transient
        except OSError:
            # An I/O failure during a write may have occurred after transmission.
            response, reason, transient = None, "network-io-unavailable", True
        throttle, delay = self._throttle(
            status, fields, response.body if response else b"", attempt
        )
        # A primary reset alone cannot account for a lost secondary signal.
        if incomplete_head or (status == 403 and response is None and "retry-after" not in fields):
            # A partial head can hide a longer delay. Even with complete
            # headers, losing a 403 body can hide a secondary limit. Keep the
            # status for write reconciliation, but block further sends.
            delay = float("inf")
        receipt = Receipt(operation, status, attempt, throttle)
        if delay > 0:
            self._blocked_until = self.deadline.clock.now() + delay
            self._block_receipt = receipt
        return _Exchange(response, receipt, reason, transient), delay

    def _request(
        self,
        operation: Operation,
        path: str,
        method: str,
        payload: dict[str, str] | None,
        budget: Deadline,
        limit: int | None,
    ) -> Reply:
        read = method == "GET"
        expected = 201 if method == "POST" else 200
        attempts = READ_ATTEMPTS if read else 1
        for attempt in range(1, attempts + 1):
            if read:
                self.wait(budget)
            elif (block := self._block_receipt) is not None and not self.ready:
                # Waiting here would invalidate the publisher's currency guard.
                raise block.error("write-requires-fresh-currency")
            exchange, delay = self._exchange(
                operation, path, method, payload, attempt, budget, limit
            )
            if exchange.response is not None and exchange.receipt.status == expected:
                return Reply(exchange.response, exchange.receipt)
            if not read:
                raise exchange.write_error()
            if not exchange.retryable(expected) or attempt == attempts:
                raise exchange.receipt.error(exchange.reason)
            if delay == 0:
                self._pause(2.0 ** (attempt - 1), exchange.receipt, budget)
        raise AssertionError("unreachable")
