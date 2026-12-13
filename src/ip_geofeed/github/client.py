"""Fixed-origin GitHub API: bounded reads, throttling and single-attempt writes."""

from __future__ import annotations

import json
import re
from collections.abc import Callable
from dataclasses import dataclass
from email.utils import parsedate_to_datetime
from enum import Enum

from ip_geofeed.domain.common import no_duplicate_keys
from ip_geofeed.networking.deadlines import Deadline, FetchError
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
            return json.loads(self.response.body, object_pairs_hook=no_duplicate_keys)
        except ValueError, RecursionError:
            raise self.receipt.error("invalid-api-json") from None


def object_fields(value: object) -> dict[str, object]:
    """Require a JSON object; callers still validate the fields they consume."""
    if not isinstance(value, dict):
        raise ValueError("expected a JSON object")
    return value


def positive_int(value: object) -> int:
    """Require a positive JSON integer, excluding booleans."""
    if type(value) is not int or value < 1:
        raise ValueError("expected a positive JSON integer")
    return value


def seconds(value: str, wall: float, *, retry_after: bool = False) -> float:
    """Convert a throttle header to a safe delay in seconds."""
    if re.fullmatch(r"[0-9]{1,12}", value):
        return float(value) if retry_after else max(0.0, int(value) - wall)
    if retry_after:
        try:
            date = parsedate_to_datetime(value)
            if date.tzinfo is not None:
                return max(0.0, date.timestamp() - wall)
        except ValueError, TypeError, OverflowError, OSError:
            return float("inf")
    return float("inf")  # A malformed limit must not make the client retry sooner.


def secondary_limit(body: bytes) -> bool:
    """Recognise secondary rate limits without exposing the response body."""
    try:
        result = json.loads(body, object_pairs_hook=no_duplicate_keys)
        message = result.get("message") if isinstance(result, dict) else None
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
        # Partial or transient responses can follow a committed mutation. A
        # confirmed rejection (including 429) is not an ambiguous write.
        status = self.receipt.status
        ambiguous = (
            status is None or status in TRANSIENT - {429} or status == 409 or (100 <= status < 300)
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
        if fields.get("x-ratelimit-remaining") == "0":
            reset = fields.get("x-ratelimit-reset")
            delay = seconds(reset, wall) if reset is not None else (60 if after is None else 0)
            kind = "primary"
        elif status == 429 or (status == 403 and (after is not None or secondary_limit(body))):
            kind, delay = "secondary", (60 * 2 ** (attempt - 1) if after is None else 0)
        elif after is not None and status in TRANSIENT:
            kind, delay = "retry-after", 0
        else:
            return "none", 0
        server_delay = seconds(after, wall, retry_after=True) if after is not None else 0
        return kind, max(delay, server_delay)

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
            response, reason, transient = None, exc.code, exc.transient
        throttle, delay = self._throttle(
            status, fields, response.body if response else b"", attempt
        )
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
                self._pause(2 ** (attempt - 1), exchange.receipt, budget)
        raise AssertionError("unreachable")
