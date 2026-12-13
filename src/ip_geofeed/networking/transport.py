"""Bounded HTTPS and WHOIS without ambient network configuration."""

from __future__ import annotations

import json
import re
import ssl
import urllib.parse
from collections.abc import Callable
from dataclasses import dataclass

from ip_geofeed.domain.common import BODY_LIMIT, no_duplicate_keys
from ip_geofeed.networking.addresses import Target, dial, url_target
from ip_geofeed.networking.deadlines import Deadline, FetchError
from ip_geofeed.networking.http import Reader, headers, read_body, read_status
from ip_geofeed.networking.whois import encode_query, query_apnic

ATTEMPT_SECONDS = 120
ATTEMPTS = 3
REDIRECTS = 5
UA = "AS149794-geofeed-ci/2.0"
GITHUB = "https://api.github.com"
GITHUB_TOKEN_LIMIT = 4096
TRANSIENT = {408, 425, 429, 500, 502, 503, 504}
REDIRECT = {301, 302, 303, 307, 308}


class GitHubWireError(FetchError):
    """Retain the status and headers if a GitHub exchange fails after reading them."""

    def __init__(self, error: FetchError, status: int | None, fields: dict[str, str]) -> None:
        """Preserve only the HTTP evidence received before the failure."""
        super().__init__(error.code, transient=error.transient)
        self.status, self.headers = status, fields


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
    if not github and status in TRANSIENT:
        raise FetchError("http-transient-status", transient=True)
    if status in {200, 201}:
        return read_body(reader, fields, limit)
    if github and status == 403:
        # GitHub can signal a secondary limit only in this error body.
        return read_body(reader, fields, 65536)
    return b""


def _conditional_headers(
    target: Target, cached: Response | None, *, fresh: bool
) -> tuple[dict[str, str], bool]:
    conditional = {"Cache-Control": "no-cache"} if fresh else {}
    has_validator = False
    if cached and cached.url == target.url:
        for name, header in (("etag", "If-None-Match"), ("last-modified", "If-Modified-Since")):
            if _safe_header(cached.headers.get(name, "")):
                conditional[header] = cached.headers[name]
                has_validator = True
    return conditional, has_validator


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


class Transport:
    """Use one verified TLS context and explicit budgets for network exchanges."""

    def __init__(self, ports: frozenset[tuple[str, int]] = frozenset()) -> None:
        """Load trust roots and record the reviewed HTTPS port exceptions."""
        self.ports = ports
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
        fields: dict[str, str] = {}
        try:
            with dial(target.host, target.port, deadline, self.context) as sock:
                sock.settimeout(deadline.remaining())
                sock.sendall(request)
                reader = Reader(sock, deadline)
                status = read_status(reader)
                fields = headers(reader)
                response_body = _response_body(
                    reader, fields, status, limit, github=github_token is not None
                )
                deadline.remaining()
        except (FetchError, OSError) as exc:
            if isinstance(exc, FetchError) and github_token is None:
                raise
            error = (
                exc
                if isinstance(exc, FetchError)
                else FetchError("network-io-unavailable", transient=True)
            )
            if github_token is not None:
                raise GitHubWireError(error, status, fields) from None
            raise error from None
        return Response(status, response_body, fields, target.url)

    def _retry[T](self, operation: Callable[[Deadline], T], deadline: Deadline) -> T:
        for attempt in range(ATTEMPTS):
            try:
                return operation(deadline.child(ATTEMPT_SECONDS))
            except FetchError as exc:
                if not exc.transient or attempt == ATTEMPTS - 1:
                    raise
                deadline.pause(2**attempt)
        raise AssertionError("unreachable")

    def get(
        self,
        url: str,
        deadline: Deadline,
        *,
        limit: int = BODY_LIMIT,
        cached: Response | None = None,
        fixed: bool = False,
        fresh: bool = False,
    ) -> Response:
        """Fetch HTTPS with bounded retries, per-hop validation and URL-bound validators."""

        def operation(attempt: Deadline) -> Response:
            current = url
            seen: set[str] = set()
            for hop in range(REDIRECTS + 1):
                target = url_target(current, self.ports)
                if target.url in seen:
                    raise FetchError("redirect-cycle")
                seen.add(target.url)
                conditional, has_validator = _conditional_headers(target, cached, fresh=fresh)
                result = self._exchange(target, attempt, limit, conditional)
                if result.status == 304:
                    if not has_validator or cached is None:
                        raise FetchError("unexpected-not-modified")
                    return Response(
                        200, cached.body, {**cached.headers, **result.headers}, result.url
                    )
                if result.status not in REDIRECT:
                    return result
                current = _redirect_url(target, result, hop, fixed=fixed)
            raise AssertionError("unreachable")

        return self._retry(operation, deadline)

    def whois(self, query: str, deadline: Deadline) -> str:
        """Query the fixed APNIC service, retrying only transient failures."""
        request = encode_query(query)
        return self._retry(lambda attempt: query_apnic(request, attempt), deadline)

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
        value: object = json.loads(response.body, object_pairs_hook=no_duplicate_keys)
        if not isinstance(value, dict):
            raise ValueError
    except ValueError, RecursionError:
        raise FetchError("malformed-api-response") from None
    return value
