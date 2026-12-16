"""Bounded HTTPS and WHOIS without ambient network configuration."""

from __future__ import annotations

import json
import re
import ssl
import urllib.parse
from collections.abc import Callable
from dataclasses import dataclass

from ip_geofeed.domain.common import BODY_LIMIT, load_json, object_fields
from ip_geofeed.networking.addresses import Target, dial, url_target
from ip_geofeed.networking.deadlines import Deadline, FetchError
from ip_geofeed.networking.http import (
    AmbiguousHeader,
    HeaderBudget,
    Reader,
    body_framing,
    headers,
    read_body,
    read_final_status,
)
from ip_geofeed.networking.protocol import parse_retry_after
from ip_geofeed.networking.whois import encode_query, query_apnic

ATTEMPT_SECONDS = 120
ATTEMPTS = 3
MAX_RETRY_AFTER_SLEEP = 120
REDIRECTS = 5
UA = "AS149794-geofeed-ci/2.0"
GITHUB = "https://api.github.com"
GITHUB_TOKEN_LIMIT = 4096
TRANSIENT = {408, 425, 429, 500, 502, 503, 504}
REDIRECT = {301, 302, 303, 307, 308}


class GitHubWireError(FetchError):
    """Retain the status and headers if a GitHub exchange fails after reading them."""

    def __init__(
        self, error: FetchError, status: int | None, fields: dict[str, str] | None
    ) -> None:
        """Preserve only the HTTP evidence received before the failure."""
        super().__init__(error.code, transient=error.transient)
        self.status, self.headers = status, fields or {}
        self.incomplete_head = status is not None and fields is None


class _RetryAfter(FetchError):
    def __init__(self, not_before: float) -> None:
        super().__init__("http-transient-status", transient=True)
        self.not_before = not_before


@dataclass
class _Attempts:
    deadline: Deadline
    left: int = ATTEMPTS

    def start(self) -> Deadline:
        self.left -= 1
        return self.deadline.child(ATTEMPT_SECONDS)


@dataclass(frozen=True)
class Response:
    """HTTP result with normalised headers and decoded, otherwise unchanged bytes."""

    status: int
    body: bytes
    headers: dict[str, str]
    url: str


def _safe_header(value: str) -> bool:
    return bool(re.fullmatch(r"[ -~]{1,1024}", value))


def validate_github_token(token: str) -> None:
    """Reject empty, oversized or unsafe header tokens without interpreting their format."""
    # GitHub documents opaque, variable-length installation tokens:
    # https://github.blog/changelog/2026-10-02-stateless-github-app-installation-tokens-rolled-out/
    if not token:
        raise FetchError("github-token-missing")
    if len(token) > GITHUB_TOKEN_LIMIT:
        raise FetchError("github-token-size-limit")
    if not re.fullmatch(r"[!-~]+", token):
        raise FetchError("github-token-unsafe-header")


def _request_bytes(
    target: Target, extra: dict[str, str], method: str, body: bytes, github_token: str | None
) -> bytes:
    request = {
        "Host": target.authority,
        "User-Agent": UA,
        "Connection": "close",
        "Accept-Encoding": "gzip",
        **extra,
    }
    if body:
        request.update({"Content-Type": "application/json", "Content-Length": str(len(body))})
    if any(
        key.lower() == "authorization" or not _safe_header(value) for key, value in request.items()
    ):
        raise FetchError("invalid-request-header")
    if github_token is not None:
        if target.host != "api.github.com" or target.port != 443:
            raise FetchError("invalid-github-api-origin")
        validate_github_token(github_token)
        request["Authorization"] = "Bearer " + github_token
    message = f"{method} {target.path} HTTP/1.1\r\n"
    message += "".join(f"{key}: {value}\r\n" for key, value in request.items()) + "\r\n"
    return message.encode("ascii") + body


def _response_body(
    reader: Reader, fields: dict[str, str], status: int, limit: int, *, github: bool
) -> bytes:
    if status in {200, 201}:
        return read_body(reader, fields, limit)
    if github and status == 403:
        # GitHub can signal a secondary limit only in this error body.
        return read_body(reader, fields, 65536)
    body_framing(fields)
    return b""


def _redirect_url(target: Target, result: Response, hop: int, *, fixed: bool) -> str:
    location = result.headers.get("location")
    if fixed or hop == REDIRECTS or not location:
        raise FetchError("redirect-not-allowed")
    if (
        not _safe_header(location)
        or location != location.strip()
        or "\\" in location
        or any(char.isspace() for char in location)
    ):
        raise FetchError("unsafe-https-url")
    try:
        reference = urllib.parse.urlsplit(location)
        # An explicit authority must not inherit the current host during joining.
        if (reference.scheme or location.startswith("//")) and not reference.netloc:
            raise FetchError("unsafe-https-url")
        return urllib.parse.urljoin(target.url, location)
    except ValueError:
        # Malformed authorities can fail before per-hop validation.
        raise FetchError("unsafe-https-url") from None


def _public_retry_at(fields: dict[str, str], budget: Deadline) -> float | None:
    delay = parse_retry_after(fields.get("retry-after"), budget.clock.wall())
    # Public transient failures keep local backoff for missing/malformed values;
    # a redirect with no valid delay can proceed without a server-imposed wait.
    return budget.clock.now() + delay if isinstance(delay, float) else None


def _pause_retry_after(delay: float, budget: Deadline) -> None:
    # Return incomplete rather than tying up a poll across its next guard.
    if delay > MAX_RETRY_AFTER_SLEEP or delay >= budget.remaining():
        raise FetchError("http-retry-after-budget-exceeded")
    budget.pause(delay)


class Transport:
    """Use one verified TLS context and explicit budgets for network exchanges."""

    def __init__(self, ports: frozenset[tuple[str, int]] = frozenset()) -> None:
        """Load trust roots and record the reviewed HTTPS port exceptions."""
        self.ports = ports
        self._public_not_before: dict[str, float] = {}
        # Unlike create_default_context, this never uses SSLKEYLOGFILE.
        self.context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        self.context.load_default_certs()

    def _exchange(
        self,
        target: Target,
        deadline: Deadline,
        limit: int,
        extra: dict[str, str],
        method: str = "GET",
        body: bytes = b"",
        *,
        github_token: str | None = None,
    ) -> Response:
        request = _request_bytes(target, extra, method, body, github_token)
        status = None
        fields: dict[str, str] | None = None
        primary: FetchError | None = None
        try:
            with dial(target.host, target.port, deadline, self.context) as sock:
                try:
                    sock.settimeout(deadline.remaining())
                    sock.sendall(request)
                    reader = Reader(sock, deadline)
                    head = HeaderBudget()
                    status = read_final_status(reader, head)
                    fields = headers(reader, head)
                    response_body = _response_body(
                        reader, fields, status, limit, github=github_token is not None
                    )
                    if github_token is None and status in TRANSIENT:
                        raise self._public_transient(target, fields, deadline)
                    deadline.remaining()
                except FetchError as failure:
                    # Closing the socket can itself fail. Preserve the original
                    # protocol decision and any server-directed delay.
                    primary = failure
                    raise
        except (FetchError, OSError) as exc:
            if primary is not None and isinstance(exc, OSError):
                exc = primary
            # A rejected interim head has no final status. Never attribute
            # its fields to the final response or trust a truncated head.
            if status is not None and fields is None and isinstance(exc, AmbiguousHeader):
                fields = exc.cooldown
            # A complete public head still constrains the responder on
            # framing or teardown failure. _RetryAfter owns its original expiry.
            if (
                github_token is None
                and fields is not None
                and not isinstance(exc, _RetryAfter)
                and (status in REDIRECT or status in TRANSIENT)
                and (not_before := _public_retry_at(fields, deadline)) is not None
            ):
                self._remember_public_wait(target.url, not_before)
            error = (
                exc
                if isinstance(exc, FetchError)
                else FetchError("network-io-unavailable", transient=True)
            )
            if github_token is not None:
                raise GitHubWireError(error, status, fields) from None
            raise error from None
        return Response(status, response_body, fields, target.url)

    def _public_transient(
        self, target: Target, fields: dict[str, str], deadline: Deadline
    ) -> FetchError:
        not_before = _public_retry_at(fields, deadline)
        if not_before is None:
            return FetchError("http-transient-status", transient=True)
        # Store the actual hop here; the caller also records the selected URL.
        self._remember_public_wait(target.url, not_before)
        return _RetryAfter(not_before)

    def _remember_public_wait(self, url: str, not_before: float) -> None:
        self._public_not_before[url] = max(not_before, self._public_not_before.get(url, not_before))

    def _public_exchange(
        self, target: Target, selected: str, budget: Deadline, limit: int, fields: dict[str, str]
    ) -> Response:
        try:
            not_before = self._public_not_before.get(target.url)
            if not_before is not None:
                if budget.clock.now() < not_before:
                    raise _RetryAfter(not_before)
                del self._public_not_before[target.url]
            return self._exchange(target, budget, limit, fields)
        except FetchError:
            # A refreshed redirect must not circumvent a wait from an earlier hop.
            if (not_before := self._public_not_before.get(target.url)) is not None:
                self._remember_public_wait(selected, not_before)
            raise

    def _wait_redirect(
        self, not_before: float | None, attempt: Deadline, attempts: _Attempts
    ) -> Deadline:
        if not_before is None:
            return attempt
        delay = not_before - attempt.clock.now()
        if delay <= 0:
            return attempt
        if not_before >= attempt.end and not attempts.left:
            raise FetchError("http-retry-after-budget-exceeded")
        _pause_retry_after(delay, attempts.deadline)
        now = attempt.clock.now()
        if now < not_before:
            raise FetchError("http-retry-after-budget-exceeded")
        if now < attempt.end:
            return attempt
        # The idle wait can outlast the first I/O budget without replaying
        # the redirect. A fresh I/O budget costs one of the same attempts.
        if not attempts.left:
            raise FetchError("http-retry-after-budget-exceeded")
        return attempts.start()

    def _retry[T](self, operation: Callable[[Deadline, _Attempts], T], deadline: Deadline) -> T:
        attempts = _Attempts(deadline)
        for retry in range(ATTEMPTS):
            try:
                return operation(attempts.start(), attempts)
            except FetchError as exc:
                if not exc.transient or not attempts.left:
                    raise
                delay = 2.0**retry
                if isinstance(exc, _RetryAfter):
                    delay = max(delay, exc.not_before - deadline.clock.now())
                    _pause_retry_after(delay, deadline)
                else:
                    deadline.pause(delay)
        raise AssertionError("unreachable")

    def get(
        self,
        url: str,
        deadline: Deadline,
        *,
        limit: int = BODY_LIMIT,
        fixed: bool = False,
        fresh: bool = False,
    ) -> Response:
        """Fetch HTTPS with bounded retries, per-hop validation and no conditional reuse."""
        request_headers = {"Cache-Control": "no-cache"} if fresh else {}
        selected = url_target(url, self.ports)

        def operation(attempt: Deadline, attempts: _Attempts) -> Response:
            target = selected
            seen: set[str] = set()
            for hop in range(REDIRECTS + 1):
                seen.add(target.url)
                result = self._public_exchange(
                    target, selected.url, attempt, limit, request_headers
                )
                if result.status == 304:
                    raise FetchError("unexpected-not-modified")
                if result.status not in REDIRECT:
                    return result
                not_before = _public_retry_at(result.headers, attempt)
                if not_before is not None and not_before > attempt.clock.now():
                    # Even a rejected Location must not let later polls bypass
                    # the responder's delay. Never constrain the destination.
                    self._remember_public_wait(target.url, not_before)
                    self._remember_public_wait(selected.url, not_before)
                following = url_target(_redirect_url(target, result, hop, fixed=fixed), self.ports)
                if following.url in seen:
                    raise FetchError("redirect-cycle")
                attempt = self._wait_redirect(not_before, attempt, attempts)
                target = following
            raise AssertionError("unreachable")

        return self._retry(operation, deadline)

    def whois(self, query: str, deadline: Deadline) -> str:
        """Query the fixed APNIC service, retrying only transient failures."""
        request = encode_query(query)
        return self._retry(lambda attempt, _: query_apnic(request, attempt), deadline)

    def github_exchange(
        self,
        path: str,
        deadline: Deadline,
        token: str,
        *,
        method: str = "GET",
        payload: dict[str, str] | None = None,
        limit: int = 4 * 1024 * 1024,
    ) -> Response:
        """Perform one authenticated exchange, without redirects, a proxy or retries."""
        if (
            not path.startswith("/repos/")
            or "\\" in path
            or "#" in path
            or method not in {"GET", "POST", "PATCH"}
        ):
            raise FetchError("invalid-github-api-path")
        target = url_target(GITHUB + path)
        if target.host != "api.github.com" or target.port != 443:
            raise FetchError("invalid-github-api-path")
        return self._exchange(
            target,
            deadline,
            limit,
            {
                "Accept": "application/vnd.github+json",
                "Cache-Control": "no-cache",
                "X-GitHub-Api-Version": "2022-11-28",
            },
            method,
            json.dumps(payload).encode() if payload is not None else b"",
            github_token=token,
        )


def decode_json(response: Response) -> dict[str, object]:
    """Require a successful JSON object with no duplicate keys; callers validate its schema."""
    if response.status != 200:
        raise FetchError("api-http-status")
    try:
        return object_fields(load_json(response.body))
    except ValueError, RecursionError:
        raise FetchError("malformed-api-response") from None
