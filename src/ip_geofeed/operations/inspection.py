"""Decode public v4 execution receipts offline; not a current-revision check."""

import argparse
import json
import sys
from pathlib import Path

from ip_geofeed.domain.common import InputError, load_json, object_fields
from ip_geofeed.domain.reports import MAX_REPORT_CHARS, RunBinding
from ip_geofeed.evidence.validation import decode_report
from ip_geofeed.geofeed.files import read_bounded


def _binding(value: object) -> RunBinding:
    fields = object_fields(value)
    run, attempt = fields.get("id"), fields.get("attempt")
    if type(run) is not int or type(attempt) is not int:
        raise ValueError
    return RunBinding(run, attempt)


def main(argv: list[str]) -> int:
    """Read and decode one bounded local public report."""
    parser = argparse.ArgumentParser(prog="geofeed inspect-evidence", description=__doc__)
    parser.add_argument("report", type=Path)
    args = parser.parse_args(argv, namespace=_Options())
    try:
        raw = read_bounded(args.report, MAX_REPORT_CHARS + 1).decode("ascii").removesuffix("\n")
        outer = object_fields(load_json(raw))
        mode, revision = outer.get("mode"), outer.get("revision")
        if not isinstance(mode, str) or mode not in {"audit", "publication"}:
            raise ValueError
        if revision is not None and not isinstance(revision, str):
            raise ValueError
        report = decode_report(
            raw, mode, revision, run=_binding(outer["run"]) if "run" in outer else None
        )
    except InputError, OSError, ValueError, OverflowError, RecursionError:
        print("ERROR: missing or invalid v4 evidence", file=sys.stderr)
        return 2
    receipt = report.receipts
    decoded: dict[str, object] | None = (
        None
        if receipt is None
        else {
            "generation": receipt.generation,
            "authority": [state.name.lower() for state in receipt.authority],
            "selections": [
                [row.prefix, row.partition, row.group, row.delegated] for row in receipt.selections
            ],
            "groups": [state.name.lower() for state in receipt.groups],
            "absent_sha256": receipt.absent_sha256,
            "observed_sha256": receipt.observed_sha256,
            "rpki_sha256": receipt.rpki_sha256,
        }
    )
    display: dict[str, object] = {
        "mode": report.mode,
        "outcome": report.outcome,
        "receipts": decoded,
    }
    print(json.dumps(display, indent=2))
    return 0


class _Options(argparse.Namespace):
    report: Path
