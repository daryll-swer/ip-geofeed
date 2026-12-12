"""Fixed-origin publisher API: bounded reads, throttling and single-attempt writes."""

from __future__ import annotations

import json
import re
from collections.abc import Callable
from dataclasses import dataclass
from email.utils import parsedate_to_datetime
from enum import Enum

from feed import no_duplicate_keys
from transport import (
    TRANSIENT,
    Deadline,
    FetchError,
    GitHubWireError,
    Response,
    Transport,
    validate_github_token,
)

PUBLISHER_SECONDS = 120
CALL_SECONDS = 30
READ_ATTEMPTS = 3


class Operation(Enum):
    MAIN_REF = "main-ref"
    RUN = "workflow-run"
    RUNS = "workflow-runs"
    ISSUES = "issue-list"
    ISSUE = "issue-read"
    CREATE = "issue-create"
    PATCH = "issue-patch"


class ApiError(FetchError):
    def __init__(self, reason: str, receipt: Receipt, *, ambiguous: bool = False) -> None:
        super().__init__(
            f"{reason} operation={receipt.operation.value} "
            f"status={receipt.status if receipt.status is not None else 'none'} "
            f"attempt={receipt.attempt} throttle={receipt.throttle}"
        )
        self.receipt, self.ambiguous = receipt, ambiguous


@dataclass(frozen=True)
class Receipt:
    operation: Operation
    status: int | None
    attempt: int
    throttle: str = "none"

    def error(self, reason: str, *, ambiguous: bool = False) -> ApiError:
        return ApiError(reason, self, ambiguous=ambiguous)


@dataclass(frozen=True)
class Reply:
    response: Response
    receipt: Receipt

    def json(self) -> object:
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
    if type(value) is not int or value < 1:
        raise ValueError("expected a positive JSON integer")
    return value


def seconds(value: str, wall: float, *, retry_after: bool = False) -> float:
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
    try:
        result = json.loads(body, object_pairs_hook=no_duplicate_keys)
        message = result.get("message") if isinstance(result, dict) else None
        return isinstance(message, str) and any(
            marker in message.lower() for marker in ("secondary rate limit", "abuse detection")
        )
    except ValueError, RecursionError:
        return False


class GitHubAPI:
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
        return self._block_receipt is None or self.deadline.clock.now() >= self._blocked_until

    def wait(self) -> None:
        if not self.ready:
            assert self._block_receipt is not None
            self._pause(self._blocked_until - self.deadline.clock.now(), self._block_receipt)

    def _pause(self, delay: float, receipt: Receipt) -> None:
        try:
            if delay >= self.deadline.remaining():
                raise FetchError("deadline-exceeded")
            if delay > 0:
                self.pauses += 1
                self.log(receipt.error("github-backoff").code)
                self.deadline.pause(delay)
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
        return kind, max(delay, seconds(after, wall, retry_after=True) if after is not None else 0)

    def get(self, operation: Operation, path: str) -> Reply:
        return self._request(operation, path, "GET", None)

    def write(self, operation: Operation, path: str, payload: dict[str, str]) -> Reply:
        if operation not in {Operation.CREATE, Operation.PATCH}:
            raise ValueError("invalid write operation")
        return self._request(
            operation, path, "POST" if operation is Operation.CREATE else "PATCH", payload
        )

    def _request(
        self, operation: Operation, path: str, method: str, payload: dict[str, str] | None
    ) -> Reply:
        read = method == "GET"
        expected = 201 if method == "POST" else 200
        attempts = READ_ATTEMPTS if read else 1
        for attempt in range(1, attempts + 1):
            if read:
                self.wait()
            elif not self.ready:
                # Never insert a wait between the publisher's currency guard and a write.
                assert self._block_receipt is not None
                raise self._block_receipt.error("write-requires-fresh-currency")
            response = None
            status = None
            fields: dict[str, str] = {}
            reason = "github-http-status"
            transient = False
            try:
                budget = self.deadline.child(CALL_SECONDS)
            except FetchError:
                raise Receipt(operation, None, attempt).error("deadline-exceeded") from None
            try:
                response = self.transport.github_exchange(
                    path, budget, self._token, method=method, payload=payload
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
            if response is not None and status == expected:
                return Reply(response, receipt)
            retryable = (
                status in TRANSIENT
                or (status in {403, 429} and throttle != "none")
                or (transient and (status is None or status == expected))
            )
            if not read:
                # A partial or transient response might follow a committed mutation. Read back;
                # a confirmed rejection (including 429) is not an ambiguous write.
                ambiguous = (
                    status is None
                    or status in TRANSIENT - {429}
                    or status == 409
                    or (100 <= status < 300)
                )
                raise receipt.error(reason, ambiguous=ambiguous)
            if not retryable or attempt == attempts:
                raise receipt.error(reason)
            if delay == 0:
                self._pause(2 ** (attempt - 1), receipt)
        raise AssertionError("unreachable")
