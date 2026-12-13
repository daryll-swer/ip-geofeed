#!/usr/bin/env python3
"""Validate candidate CSV and policy offline using the pinned ISO dataset."""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
from pathlib import Path

from feed import (
    BODY_LIMIT,
    POLICY_PATH,
    Feed,
    InputError,
    load_policy,
    net_key,
    parse_feed,
    read_bounded,
)


def git_output(*args: str) -> bytes:
    """Read local Git objects without fetching missing objects or substituting replacements."""
    try:
        return subprocess.run(
            ["git", "--no-lazy-fetch", "--no-replace-objects", "cat-file", *args],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            check=True,
            timeout=10,
        ).stdout
    except OSError, subprocess.SubprocessError:
        raise InputError("base-revision-unavailable") from None


def read_revision(revision: str) -> bytes:
    if not revision or revision == "0" * 40:
        raise InputError("missing-base-revision")
    if not re.fullmatch(r"[0-9a-f]{40}", revision):
        raise InputError("invalid-base-revision")
    if git_output("-t", revision) != b"commit\n":
        raise InputError("base-revision-not-commit")
    # An exact SHA without replacement objects fixes the object between sizing and reading.
    spec = f"{revision}:geofeed.csv"
    size_text = git_output("-s", spec)
    if not re.fullmatch(rb"[0-9]{1,20}\n", size_text):
        raise InputError("invalid-base-object-size")
    size = int(size_text)
    if size > BODY_LIMIT:
        raise InputError("input-size-limit")
    if size == 0:
        raise InputError("empty-feed")
    raw = git_output("blob", spec)
    if len(raw) != size:
        raise InputError("base-object-size-mismatch")
    return raw


def compare_history(candidate: bytes, feed: Feed, base: Path | None, revision: str | None) -> None:
    try:
        if base is not None:
            if not base.is_file():
                raise InputError("base-file-unavailable")
            raw = read_bounded(base)
        elif revision is not None:
            raw = read_revision(revision)
        else:
            return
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


def main() -> int:
    from runtime_pin import require_runtime

    require_runtime()
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("geofeed", type=Path, nargs="?", default=Path("geofeed.csv"))
    parser.add_argument("--policy", type=Path, default=POLICY_PATH)
    comparison = parser.add_mutually_exclusive_group()
    comparison.add_argument("--base", type=Path, help="Previous feed for a location-change review")
    comparison.add_argument("--base-revision", help="Full SHA of the previous Git commit")
    args = parser.parse_args()
    try:
        load_policy(args.policy)
        candidate = read_bounded(args.geofeed)
        feed = parse_feed(candidate, own=True)
    except (OSError, InputError) as exc:
        print(
            f"ERROR: {exc if isinstance(exc, InputError) else 'local-file-unavailable'}",
            file=sys.stderr,
        )
        return 1
    compare_history(candidate, feed, args.base, args.base_revision)
    for code, line in feed.warnings:
        print(f"WARNING: {code} (line {line})")
    print(f"OK: validated {len(feed.rows)} geofeed prefixes and policy")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
