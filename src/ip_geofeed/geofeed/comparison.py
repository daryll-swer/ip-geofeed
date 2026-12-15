"""Validate current input and report advisory historical differences offline."""

import argparse
import json
import sys
from pathlib import Path

from ip_geofeed.domain.common import InputError
from ip_geofeed.domain.networks import net_key
from ip_geofeed.geofeed.files import POLICY_PATH, load_policy, read_bounded, read_revision
from ip_geofeed.geofeed.parser import Feed, parse_feed
from ip_geofeed.geofeed.scope import admit_candidate


class _Arguments(argparse.Namespace):
    geofeed: Path
    policy: Path
    base: Path | None = None
    base_revision: str | None = None


def _arguments(command: str, argv: list[str]) -> _Arguments:
    parser = argparse.ArgumentParser(prog=f"geofeed {command}", description=__doc__)
    parser.add_argument("geofeed", type=Path, nargs="?", default=Path("geofeed.csv"))
    parser.add_argument("--policy", type=Path, default=POLICY_PATH)
    if command == "compare":
        base = parser.add_mutually_exclusive_group(required=True)
        base.add_argument("--base", type=Path, help="Previous feed for a location-change review")
        base.add_argument("--base-revision", help="Full SHA of the previous Git commit")
    args = _Arguments()
    parser.parse_args(argv, namespace=args)
    return args


def _read_base(args: _Arguments) -> bytes:
    if args.base is not None:
        return read_bounded(args.base)
    return read_revision(args.base_revision or "")


def _compare(candidate: bytes, feed: Feed, args: _Arguments) -> None:
    try:
        raw = _read_base(args)
        old = parse_feed(raw, own=False).rows
    except (OSError, InputError) as exc:
        reason = exc.code if isinstance(exc, InputError) else "base-file-unavailable"
        print(f"WARNING: historical comparison unavailable ({reason})", file=sys.stderr)
        return

    if old == feed.rows:
        if raw != candidate:
            print("NOTE: historical comparison found byte-only differences (no location changes)")
        return
    for prefix in sorted(old.keys() | feed.rows.keys(), key=net_key):
        before, after = old.get(prefix), feed.rows.get(prefix)
        if before != after:
            print(
                json.dumps(
                    {"prefix": str(prefix), "before": before, "after": after}, ensure_ascii=True
                )
            )


def main(command: str, argv: list[str]) -> int:
    """Validate candidate and policy before optionally comparing a historical feed."""
    args = _arguments(command, argv)
    try:
        policy = load_policy(args.policy)
        candidate = read_bounded(args.geofeed)
        feed = parse_feed(candidate, own=True)
        admit_candidate(feed.rows, policy)
    except (OSError, InputError) as exc:
        reason = exc if isinstance(exc, InputError) else "local-file-unavailable"
        print(f"ERROR: {reason}", file=sys.stderr)
        return 1
    if command == "compare":
        _compare(candidate, feed, args)
    for code, line in feed.warnings:
        print(f"WARNING: {code} (line {line})")
    print(f"OK: validated {len(feed.rows)} geofeed prefixes and policy")
    return 0
