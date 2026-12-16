"""Validate current input and report advisory historical differences offline."""

import argparse
import codecs
import json
import os
import sys
from pathlib import Path

from ip_geofeed.domain.common import BODY_LIMIT, InputError
from ip_geofeed.domain.networks import net_key
from ip_geofeed.feed.files import (
    FEED_NAME,
    POLICY_PATH,
    load_policy,
    read_bounded,
    read_repair_source,
    read_revision,
    replace_repair_source,
)
from ip_geofeed.feed.parser import Feed, admit_candidate, parse_feed
from ip_geofeed.runtime import ROOT

_PUBLICATION_HINTS = {
    "omitted-fields": "Expected five CSV fields. Keep commas for intentionally empty fields.",
    "extra-fields-ignored": "Expected five CSV fields. Check for an extra comma or column.",
    "legacy-blank-country": "Use an empty country field instead of ZZ for an unlocated prefix.",
    "noncanonical-ipv6": "Use a compressed lowercase IPv6 prefix without surrounding spaces.",
    "comma-in-locality": "Use a city and postal code without embedded commas.",
    "utf8-bom": "Save the file as UTF-8 without a byte order mark.",
    "invalid-utf8": "Save the file as UTF-8 without a byte order mark.",
    "bare-cr": "Replace isolated carriage returns with complete line endings.",
    "publication-requires-crlf": "Use CRLF line endings throughout the file.",
    "publication-requires-final-crlf": "End the last line with CRLF.",
    "control-character": "Remove control characters from the CSV fields.",
    "invalid-csv": "Check CSV quoting and field separators on this line.",
    "invalid-prefix": "Check the address, prefix length and network boundary.",
    "duplicate-prefix": "Keep only one row for each distinct network.",
    "invalid-country": "Use a two-letter ISO 3166-1 country code or leave the field empty.",
    "unknown-country": "Check the country code against ISO 3166-1.",
    "invalid-subdivision": "Use a full ISO 3166-2 code such as IN-KA or leave the field empty.",
    "unknown-subdivision": "Check the subdivision code against ISO 3166-2.",
    "inconsistent-subdivision": "Check that the subdivision belongs to the specified country.",
}


class _Arguments(argparse.Namespace):
    geofeed: Path
    policy: Path
    base: Path | None = None
    base_revision: str | None = None
    check: bool = False


def _arguments(command: str, argv: list[str]) -> _Arguments:
    description = __doc__
    if command == "validate":
        description = (
            "Require a warning-free feed and valid policy. Without arguments at the checkout root "
            "and outside CI, repair a leading UTF-8 BOM, LF line endings, or a missing final "
            "CRLF in geofeed.csv."
        )
    parser = argparse.ArgumentParser(prog=f"geofeed {command}", description=description)
    parser.add_argument("geofeed", type=Path, nargs="?", default=Path(FEED_NAME))
    parser.add_argument("--policy", type=Path, default=POLICY_PATH)
    if command == "compare":
        base = parser.add_mutually_exclusive_group(required=True)
        base.add_argument("--base", type=Path, help="Previous feed for a location-change review")
        base.add_argument("--base-revision", help="Full SHA of the previous Git commit")
    else:
        parser.add_argument("--check", action="store_true", help="Require CRLF without editing")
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


def _candidate(raw: bytes, *, publication: bool) -> Feed:
    feed = parse_feed(raw, own=True)
    admit_candidate(feed)
    # Interoperable parsing and historical comparisons may tolerate a row
    # that we would not publish. Decide before installing any repaired bytes.
    if publication and feed.warnings:
        code, line = feed.warnings[0]
        raise InputError(code, line=line)
    return feed


def _repair_format(raw: bytes) -> bytes:
    # Collapse only existing pairs first, so a lone CR cannot be repaired as a separator.
    lines = raw.removeprefix(codecs.BOM_UTF8).replace(b"\r\n", b"\n")
    if b"\r" in lines:
        raise InputError("bare-cr")
    final = b"" if not lines or lines.endswith(b"\n") else b"\r\n"
    if len(lines) + lines.count(b"\n") + len(final) > BODY_LIMIT:
        raise InputError("input-size-limit", severity="incomplete")
    return lines.replace(b"\n", b"\r\n") + final


def _validate_and_repair(path: Path) -> Feed:
    original, info = read_repair_source(path)
    repaired = _repair_format(original)
    feed = _candidate(repaired, publication=True)
    if repaired != original:
        replace_repair_source(path, original, info, repaired)
        print(f"FIXED: normalised {FEED_NAME} to BOM-free UTF-8 with CRLF line endings")
    return feed


def _repair_allowed(command: str, argv: list[str]) -> bool:
    return (
        command == "validate"
        and not argv
        and "CI" not in os.environ
        and "GITHUB_ACTIONS" not in os.environ
        and Path.cwd() == ROOT
    )


def main(command: str, argv: list[str]) -> int:
    """Validate candidate and policy before optionally comparing a historical feed."""
    args = _arguments(command, argv)
    try:
        load_policy(args.policy)
        if _repair_allowed(command, argv):
            feed = _validate_and_repair(ROOT / FEED_NAME)
        else:
            candidate = read_bounded(args.geofeed)
            feed = _candidate(candidate, publication=command == "validate")
            if args.check and not candidate.endswith(b"\r\n"):
                raise InputError("publication-requires-final-crlf")
            if command == "compare":
                _compare(candidate, feed, args)
    except (OSError, InputError) as exc:
        reason = exc if isinstance(exc, InputError) else "local-file-unavailable"
        print(f"ERROR: {reason}", file=sys.stderr)
        hint = _PUBLICATION_HINTS.get(exc.code) if isinstance(exc, InputError) else None
        if command == "validate" and hint:
            print(f"{hint}\nNo changes written.", file=sys.stderr)
        return 1
    for code, line in feed.warnings:
        print(f"WARNING: {code} (line {line})")
    print(f"OK: validated {len(feed.rows)} geofeed prefixes and policy")
    return 0
