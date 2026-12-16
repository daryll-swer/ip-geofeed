"""Load accepted Git data before any external observation or comparison."""

import argparse
from dataclasses import replace
from functools import lru_cache
from pathlib import Path

from ip_geofeed.audit import audit
from ip_geofeed.authority.discovery import Discovery, discover
from ip_geofeed.authority.evidence import Evidence
from ip_geofeed.domain.common import InputError
from ip_geofeed.domain.networks import Network
from ip_geofeed.feed.files import (
    POLICY_PATH,
    parse_policy,
    read_bounded,
    read_policy,
    require_accepted_inputs,
)
from ip_geofeed.feed.parser import Feed, admit_candidate, parse_feed
from ip_geofeed.github.currency import PUBLICATION_REPOSITORY, current_main
from ip_geofeed.github.ref_channel import inherited_main_ref
from ip_geofeed.networking.deadlines import Clock, Deadline, FetchError
from ip_geofeed.networking.transport import Transport
from ip_geofeed.publication import verify_publication
from ip_geofeed.results import PUBLICATION_WINDOW, SHA, Finding, Result, decode, encode

ASN = 149794


def _inputs(revision: str) -> tuple[bytes, Feed]:
    # Even when one file is unreadable, check the other for accepted-byte drift.
    policy: bytes | InputError
    raw: bytes | InputError
    try:
        policy = read_policy(POLICY_PATH)
    except InputError as error:
        policy = error
    try:
        raw = read_bounded(Path("geofeed.csv"))
    except InputError as error:
        raw = error
    except OSError:
        raw = InputError("local-file-unavailable", severity="incomplete")
    require_accepted_inputs(revision, raw, policy)
    if isinstance(raw, InputError) or isinstance(policy, InputError):
        raise InputError("input-unavailable", severity="incomplete")
    parse_policy(policy)
    feed = parse_feed(raw, own=True)
    admit_candidate(feed)
    return raw, feed


def _discover(feed: Feed, transport: Transport, deadline: Deadline) -> Discovery:
    # Discovery retries must not inherit earlier RDAP results or lease evidence.
    evidence = Evidence(transport, ASN)

    @lru_cache(maxsize=1)
    def origins() -> tuple[Network, ...] | None:
        try:
            return evidence.observations(deadline).prefixes
        except FetchError, OSError:
            return None

    return discover(feed, evidence, deadline, origins)


def run(mode: str, revision: str) -> Result:
    """Run one mode with a fresh monotonic budget and no write capability."""
    clock = Clock()
    deadline = Deadline(clock, clock.now() + (900 if mode == "audit" else PUBLICATION_WINDOW))
    try:
        raw, feed = _inputs(revision)
    except InputError as error:
        code = "input-unavailable" if error.severity == "incomplete" else "invalid-input"
        if error.code in {"candidate-not-accepted-revision", "policy-not-accepted-revision"}:
            code = error.code
        elif error.code == "candidate-scope-limit":
            code = "registry-query-count-limit"
        return Result((), (Finding(code),))
    warnings = tuple(Finding(code) for code, _ in feed.warnings)
    try:
        transport = Transport()
        if mode == "audit":
            result = audit(feed, Evidence(transport, ASN), deadline)
        else:
            with inherited_main_ref(deadline) as (budget, channel):

                def current(remaining: Deadline) -> bool:
                    return current_main(transport, PUBLICATION_REPOSITORY, revision, remaining)

                result = verify_publication(
                    raw,
                    lambda limit: _discover(feed, transport, limit),
                    channel.current if channel else current,
                    transport,
                    budget,
                    final_currency=channel.final if channel else None,
                )
    except FetchError, OSError:
        return Result((), (*warnings, Finding("check-interrupted")))
    # Use the admitted rows, not the number a shortened lookup loop happened to see.
    authority = result.checks[0]
    if authority.expected is not None and authority.expected != len(feed.rows):
        return Result((), (*warnings, *result.findings, Finding("check-interrupted")))
    return replace(result, findings=warnings + result.findings)


class _Arguments(argparse.Namespace):
    revision: str


def main(mode: str, argv: list[str]) -> int:
    """Write only a validated, bounded result for the invoking adapter."""
    parser = argparse.ArgumentParser(allow_abbrev=False)
    parser.add_argument("--revision", required=True)
    args = parser.parse_args(argv, namespace=_Arguments())
    if not SHA.fullmatch(args.revision):
        parser.error("expected full accepted commit SHA")
    line = encode(run(mode, args.revision), mode, args.revision)
    checked = decode(line, mode, args.revision)
    print(line)
    return checked.exit_status
