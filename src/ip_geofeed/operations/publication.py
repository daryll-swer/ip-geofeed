"""Run a live authority audit or verify an accepted geofeed publication."""

import argparse
from contextlib import nullcontext
from dataclasses import dataclass
from pathlib import Path

from ip_geofeed import runtime
from ip_geofeed.authority.asn import as_number
from ip_geofeed.authority.discovery import Discovery, discover
from ip_geofeed.authority.evidence import Evidence
from ip_geofeed.domain.common import InputError
from ip_geofeed.domain.execution import Disposition
from ip_geofeed.domain.networks import Network
from ip_geofeed.domain.policy import Policy
from ip_geofeed.domain.reports import (
    PUBLICATION_WINDOW,
    SHA,
    STAGES,
    Report,
    ReportMode,
    StageReason,
)
from ip_geofeed.evidence.encoding import finalise_report
from ip_geofeed.geofeed.files import (
    POLICY_PATH,
    load_policy,
    parse_policy,
    read_bounded,
    read_policy,
    require_accepted_inputs,
)
from ip_geofeed.geofeed.parser import Feed, parse_feed
from ip_geofeed.geofeed.scope import admit_candidate, required_prefixes
from ip_geofeed.github.currency import PUBLICATION_REPOSITORY, current_main, repository_name
from ip_geofeed.github.ref_channel import MainRefChecks, inherited_main_ref
from ip_geofeed.networking.deadlines import Clock, Deadline, FetchError
from ip_geofeed.networking.transport import Transport
from ip_geofeed.operations.audit import audit
from ip_geofeed.publication.verification import verify_publication

AUDIT_SECONDS = 15 * 60
_ASN = "149794"


@dataclass(frozen=True)
class _Arguments:
    geofeed: Path
    policy: Path
    asn: int
    repository: str
    revision: str | None


class _Options(argparse.Namespace):
    geofeed: Path
    policy: Path
    asn: str
    repository: str
    revision: str | None


def _arguments(mode: ReportMode, argv: list[str]) -> _Arguments:
    command = "audit" if mode == "audit" else "verify-publication"
    parser = argparse.ArgumentParser(prog=f"geofeed {command}", description=__doc__)
    if mode not in {"audit", "publication"}:
        parser.error("invalid operation mode")
    parser.add_argument("--geofeed", type=Path, default=Path("geofeed.csv"))
    parser.add_argument("--policy", type=Path, default=POLICY_PATH)
    parser.add_argument("--asn", default=_ASN)
    parser.add_argument(
        "--repository", default=PUBLICATION_REPOSITORY, help="GitHub owner/repository"
    )
    parser.add_argument("--revision", help="Accepted commit SHA, required for publication")
    args = _Options()
    parser.parse_args(argv, namespace=args)
    if args.revision is not None and not SHA.fullmatch(args.revision):
        parser.error("--revision must be a full lowercase commit SHA")
    if mode == "publication" and args.revision is None:
        parser.error("publication requires --revision")
    try:
        asn = as_number(args.asn)
        repository_name(args.repository)
    except ValueError:
        parser.error("invalid ASN or repository")
    return _Arguments(args.geofeed, args.policy, asn, args.repository, args.revision)


def _discover_publication(
    feed: Feed,
    policy: Policy,
    transport: Transport,
    asn: int,
    budget: Deadline,
    status: Report,
    *,
    required: frozenset[Network] | None,
) -> Discovery:
    evidence = Evidence(transport, asn)
    observed: tuple[Network, ...] | None = None
    attempted = False

    def origins() -> tuple[Network, ...] | None:
        # Publication needs observations only for a lease and at most once per discovery.
        nonlocal observed, attempted
        if not attempted:
            attempted = True
            try:
                observed = evidence.observations(budget).prefixes
            except FetchError, OSError:
                return None
        return observed

    return discover(feed, policy, evidence, budget, status, origins, required=required)


def _publication_bytes(args: _Arguments) -> tuple[bytes, bytes]:
    # A missing file must not mask a provable change to its sibling.
    policy: bytes | InputError
    feed: bytes | InputError
    try:
        policy = read_policy(args.policy)
    except InputError as exc:
        policy = exc
    try:
        feed = read_bounded(args.geofeed)
    except InputError as exc:
        feed = exc
    except OSError:
        feed = InputError("local-file-unavailable", severity="incomplete")
    if isinstance(policy, InputError) and isinstance(feed, InputError):
        raise policy
    if isinstance(policy, InputError) or isinstance(feed, InputError):
        if isinstance(policy, bytes):
            # Policy parsing precedes a CSV read error on the command path.
            parse_policy(policy)
        require_accepted_inputs(args.revision or "", feed, policy)
        raise AssertionError("accepted unreadable input")
    return policy, feed


def _read_inputs(
    mode: ReportMode, args: _Arguments, deadline: Deadline
) -> tuple[Policy, bytes, Feed]:
    policy_raw: bytes | None = None
    if mode == "publication":
        policy_raw, raw = _publication_bytes(args)
        policy = parse_policy(policy_raw)
    else:
        policy = load_policy(args.policy)
        raw = read_bounded(args.geofeed)
    feed = parse_feed(raw, own=True, check_budget=deadline.remaining)
    if policy_raw is not None:
        require_accepted_inputs(args.revision or "", raw, policy_raw)
    admit_candidate(feed.rows, policy)
    return policy, raw, feed


def _local_input(
    mode: ReportMode, args: _Arguments, deadline: Deadline, report: Report
) -> tuple[Policy, bytes, Feed] | None:
    report.start("input", ("candidate",))
    report.attempt("input", "candidate")
    blocked: StageReason | None = None
    try:
        policy, raw, feed = _read_inputs(mode, args, deadline)
        for code, _ in feed.warnings:
            report.add("input", "warning", code)
    except OSError:
        report.add("input", "incomplete", "local-file-unavailable")
        blocked = StageReason.UNREADABLE_INPUT
    except InputError as exc:
        report.add("input", exc.severity, exc.code)
        if exc.severity == "failure":
            report.evaluate("input", "candidate", Disposition.FAILURE)
            report.finish("input")
            blocked = StageReason.INVALID_INPUT
        else:
            blocked = StageReason.UNREADABLE_INPUT
    except FetchError as exc:
        report.add("input", "incomplete", exc.code)
    else:
        report.evaluate(
            "input", "candidate", Disposition.WARNING if feed.warnings else Disposition.COMPLETE
        )
        report.finish("input")
        return policy, raw, feed
    if blocked is not None:
        for stage in STAGES[mode][1:]:
            report.skip(stage, blocked)
    return None


def _run_checks(
    mode: ReportMode,
    args: _Arguments,
    candidate: tuple[Policy, bytes, Feed],
    deadline: Deadline,
    report: Report,
    reference: MainRefChecks | None,
) -> None:
    policy, raw, feed = candidate
    try:
        deadline.remaining()
    except FetchError as exc:
        report.add("authority", "incomplete", exc.code)
        return
    try:
        transport = Transport(policy.https_ports)
    except OSError:
        report.add("authority", "incomplete", "transport-initialisation-unavailable")
        return
    if mode == "audit":
        audit(feed, policy, Evidence(transport, args.asn), deadline, report)
        return
    revision = args.revision
    if revision is None:
        raise ValueError("publication requires an accepted revision")
    required = required_prefixes(feed.rows, policy.delegations)
    verify_publication(
        raw,
        lambda budget, status: _discover_publication(
            feed, policy, transport, args.asn, budget, status, required=required
        ),
        reference.current
        if reference is not None
        else (lambda budget: current_main(transport, args.repository, revision, budget)),
        transport,
        deadline,
        report,
        final_currency=reference.final if reference is not None else None,
        checkpoints=reference,
    )


def main(mode: ReportMode, argv: list[str]) -> int:
    """Run audit or publication mode and emit the versioned report and status."""
    runtime.require_runtime()
    args = _arguments(mode, argv)
    report = Report(mode, args.revision)
    clock = Clock()
    deadline = Deadline(
        clock, clock.now() + (AUDIT_SECONDS if mode == "audit" else PUBLICATION_WINDOW)
    )
    with (
        inherited_main_ref(deadline) if mode == "publication" else nullcontext((deadline, None))
    ) as (
        budget,
        current,
    ):
        candidate = _local_input(mode, args, budget, report)
        if candidate is not None:
            _run_checks(mode, args, candidate, budget, report, current)
    final = finalise_report(report.snapshot())
    print(final.text)
    return final.exit_status
