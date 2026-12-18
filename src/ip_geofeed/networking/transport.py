"""Bounded HTTPS and WHOIS without ambient network configuration."""

from __future__ import annotations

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
from ip_geofeed.networking.whois import encode_query, query_registry

ATTEMPT_SECONDS = 120
ATTEMPTS = 3
MAX_RETRY_AFTER_SLEEP = 120
REDIRECTS = 5
UA = "geofeed-check/1.0"
TRANSIENT = {408, 425, 429, 500, 502, 503, 504}
REDIRECT = {301, 302, 303, 307, 308}


class UnconfirmedTarget(FetchError):
    """The target was rejected or a redirect left the final URL unresolved."""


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


def _request_bytes(target: Target) -> bytes:
    return (
        f"GET {target.path} HTTP/1.1\r\n"
        f"Host: {target.authority}\r\n"
        f"User-Agent: {UA}\r\n"
        "Connection: close\r\n"
        "Accept-Encoding: gzip\r\n\r\n"
    ).encode("ascii")


def _response_body(reader: Reader, fields: dict[str, str], status: int, limit: int) -> bytes:
    if status in {200, 201}:
        return read_body(reader, fields, limit)
    body_framing(fields)
    return b""


def _approved_target(
    url: str, allowed_urls: frozenset[str] | None, *, previous: str | None = None
) -> Target:
    target = url_target(url)
    if allowed_urls is not None:
        if target.url not in allowed_urls:
            raise UnconfirmedTarget("unapproved-https-url")
        if previous is not None and target.url != previous:
            raise UnconfirmedTarget("inconsistent-redirect")
    return target


def _redirect_url(target: Target, result: Response, hop: int, *, fixed: bool) -> str:
    location = result.headers.get("location")
    if fixed or hop == REDIRECTS or not location:
        raise FetchError("redirect-not-allowed")
    if (
        not re.fullmatch(r"[ -~]{1,1024}", location)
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


def _public_retry_at(value: str | None, budget: Deadline) -> float | None:
    delay = parse_retry_after(value, budget.clock.wall())
    # Public transient failures keep local backoff for missing/malformed values;
    # a redirect with no valid delay can proceed without a server-imposed wait.
    return budget.clock.now() + delay if isinstance(delay, float) else None


def _pause_retry_after(delay: float, budget: Deadline) -> None:
    # Reject unaffordable delays rather than retrying sooner than requested.
    if delay > MAX_RETRY_AFTER_SLEEP or delay >= budget.remaining():
        raise FetchError("http-retry-after-budget-exceeded")
    budget.pause(delay)


class Transport:
    """Use one verified TLS context and explicit budgets for network exchanges."""

    def __init__(self) -> None:
        """Load trust roots for HTTPS exchanges."""
        self._public_not_before: dict[str, float] = {}
        # Unlike create_default_context, this never uses SSLKEYLOGFILE.
        self.context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        self.context.load_default_certs()

    def _exchange(self, target: Target, deadline: Deadline, limit: int) -> Response:
        request = _request_bytes(target)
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
                    response_body = _response_body(reader, fields, status, limit)
                    if status in TRANSIENT:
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
            retry_after = fields.get("retry-after") if fields is not None else None
            if isinstance(exc, AmbiguousHeader):
                retry_after = exc.retry_after
            # A complete public head still constrains the responder on
            # framing or teardown failure. _RetryAfter owns its original expiry.
            if (
                not isinstance(exc, _RetryAfter)
                and (status in REDIRECT or status in TRANSIENT)
                and (not_before := _public_retry_at(retry_after, deadline)) is not None
            ):
                self._remember_public_wait(target.url, not_before)
            error = (
                exc
                if isinstance(exc, FetchError)
                else FetchError("network-io-unavailable", transient=True)
            )
            if status in REDIRECT:
                raise UnconfirmedTarget(error.code, transient=error.transient) from None
            raise error from None
        return Response(status, response_body, fields, target.url)

    def _public_transient(
        self, target: Target, fields: dict[str, str], deadline: Deadline
    ) -> FetchError:
        not_before = _public_retry_at(fields.get("retry-after"), deadline)
        if not_before is None:
            return FetchError("http-transient-status", transient=True)
        # Store the actual hop here; the caller also records the selected URL.
        self._remember_public_wait(target.url, not_before)
        return _RetryAfter(not_before)

    def _remember_public_wait(self, url: str, not_before: float) -> None:
        self._public_not_before[url] = max(not_before, self._public_not_before.get(url, not_before))

    def _public_exchange(
        self, target: Target, selected: str, budget: Deadline, limit: int
    ) -> Response:
        try:
            not_before = self._public_not_before.get(target.url)
            if not_before is not None:
                if budget.clock.now() < not_before:
                    raise _RetryAfter(not_before)
                del self._public_not_before[target.url]
            response = self._exchange(target, budget, limit)
            if response.status == 304:
                raise FetchError("unexpected-not-modified")
            return response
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
        allowed_urls: frozenset[str] | None = None,
    ) -> Response:
        """Fetch HTTPS with bounded retries and optional exact canonical URL restrictions.

        Supply canonical `Target.url` values for the initial request and any redirects,
        including the path and any query. Fixed endpoints reject all redirects.
        """
        selected = _approved_target(url, allowed_urls)
        # Retries restart at the original URL. Remember each delegation
        # for this lookup only. None marks an unresolved redirect.
        redirected: dict[str, str | None] = {}

        def operation(attempt: Deadline, attempts: _Attempts) -> Response:
            target = selected
            seen: set[str] = set()
            for hop in range(REDIRECTS + 1):
                seen.add(target.url)
                try:
                    result = self._public_exchange(target, selected.url, attempt, limit)
                except UnconfirmedTarget:
                    redirected.setdefault(target.url, None)
                    raise
                if result.status not in REDIRECT:
                    # An allowlisted endpoint cannot both delegate this
                    # query and answer it on retry in the same lookup.
                    if allowed_urls is not None and target.url in redirected:
                        raise UnconfirmedTarget("inconsistent-redirect")
                    return result
                previous = redirected.setdefault(target.url, None)
                not_before = _public_retry_at(result.headers.get("retry-after"), attempt)
                if not_before is not None and not_before > attempt.clock.now():
                    # Even a rejected Location must not let later requests bypass
                    # the responder's delay. Never constrain the destination.
                    self._remember_public_wait(target.url, not_before)
                    self._remember_public_wait(selected.url, not_before)
                following = _approved_target(
                    _redirect_url(target, result, hop, fixed=fixed), allowed_urls, previous=previous
                )
                if following.url in seen:
                    raise FetchError("redirect-cycle")
                redirected[target.url] = following.url
                attempt = self._wait_redirect(not_before, attempt, attempts)
                target = following
            raise AssertionError("unreachable")

        try:
            return self._retry(operation, deadline)
        except FetchError as exc:
            if redirected:
                raise UnconfirmedTarget(exc.code) from None
            raise

    def whois(self, host: str, query: str, deadline: Deadline) -> str:
        """Query a fixed RIR service, retrying transient failures without following referrals."""
        request = encode_query(query)
        return self._retry(lambda attempt, _: query_registry(host, request, attempt), deadline)


def decode_json(response: Response) -> dict[str, object]:
    """Require a successful JSON object with no duplicate keys; callers validate its schema."""
    if response.status != 200:
        raise FetchError("api-http-status")
    try:
        return object_fields(load_json(response.body))
    except ValueError, RecursionError:
        raise FetchError("malformed-api-response") from None
