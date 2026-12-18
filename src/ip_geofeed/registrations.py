"""Compare the listed prefixes' registration references without fetching any feed."""

import argparse
import sys

from ip_geofeed.domain.common import InputError
from ip_geofeed.feed.comparison import validate_candidate
from ip_geofeed.feed.files import FEED_NAME, read_bounded
from ip_geofeed.feed.parser import Feed
from ip_geofeed.identity import publication_url
from ip_geofeed.networking.deadlines import Clock, Deadline, FetchError
from ip_geofeed.networking.transport import Transport
from ip_geofeed.registry import Registry
from ip_geofeed.runtime import ROOT

# Leave time for setup and the summary within the 20-minute Actions job.
RUN_SECONDS = 900
PREFIX_SECONDS = 90


def check_registrations(feed: Feed, expected: str, registry: Registry, budget: Deadline) -> int:
    """Report each row, including any that cannot be checked within the budget."""
    print("| Prefix | RIR | Covering registration | Source | Result | Detail |")
    print("|---|---|---|---|---|---|")
    matched = incomplete = 0
    for prefix in feed.rows:
        try:
            deadline = budget.child(PREFIX_SECONDS)
            result = registry.check(prefix, expected, deadline)
            deadline.remaining()
        except FetchError as exc:
            print(f"| `{prefix}` | - | - | - | incomplete | {exc.code} |")
            incomplete += 1
            continue
        except OSError, ValueError:
            print(f"| `{prefix}` | - | - | - | incomplete | unavailable registration |")
            incomplete += 1
            continue
        # Only fixed labels and parsed address ranges belong in an Actions summary.
        covering = result.covering.query() if result.covering is not None else "-"
        print(
            f"| `{prefix}` | {result.rir} | `{covering}` | {result.source} "
            f"| {result.status} | {result.reason} |"
        )
        matched += result.status == "match"
        incomplete += result.status == "incomplete"

    failed = len(feed.rows) - matched - incomplete
    print(
        f"\n{len(feed.rows)} listed: {matched} matched, {failed} failed, {incomplete} incomplete."
    )
    if failed:
        print("Check the most-specific registration for each failed row against the URL above.")
    if incomplete:
        print("Verify registry availability and coverage before retrying.")
        return 2
    return int(failed != 0)


def main(argv: list[str]) -> int:
    """Read this checkout's CSV and emit a Markdown summary for the terminal and Actions."""
    argparse.ArgumentParser(prog="geofeed check-registrations", description=__doc__).parse_args(
        argv
    )
    try:
        expected = publication_url()
        print(f"Expected registration URL: `{expected}`\n", flush=True)
        feed = validate_candidate(read_bounded(ROOT / FEED_NAME))
    except InputError as exc:
        print(f"Cannot check registrations: {exc}.", file=sys.stderr)
        if exc.code == "origin-or-default-branch-unavailable":
            print(
                "Check the GitHub origin. Refresh its default branch with "
                "'git remote set-head origin --auto' after fetching origin.",
                file=sys.stderr,
            )
        return 2
    except OSError:
        print("Cannot read geofeed.csv.", file=sys.stderr)
        return 2
    clock = Clock()
    budget = Deadline(clock, clock.now() + RUN_SECONDS)
    try:
        registry = Registry(Transport())
    except OSError:
        print("Cannot initialise registry transport.", file=sys.stderr)
        return 2
    return check_registrations(feed, expected, registry, budget)
