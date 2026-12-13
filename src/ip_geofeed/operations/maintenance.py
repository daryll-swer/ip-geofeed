"""Check for stable CPython release drift without changing the exact pin."""

import argparse
import re
from collections.abc import Sequence

from ip_geofeed.domain.common import load_json, object_fields
from ip_geofeed.networking.deadlines import Clock, Deadline, FetchError
from ip_geofeed.networking.transport import Response, Transport
from ip_geofeed.runtime import VERSION, Version, read_pin, require_runtime

RELEASES = (
    "https://www.python.org/api/v2/downloads/release/?is_published=true&pre_release=false&version=3"
)


def _release_version(row: object) -> tuple[Version, bool]:
    try:
        fields = object_fields(row)
    except ValueError:
        raise FetchError("invalid-release-row") from None
    version, name, latest = fields.get("version"), fields.get("name"), fields.get("is_latest")
    if (
        type(version) is not int
        or version != 3
        or fields.get("is_published") is not True
        or fields.get("pre_release") is not False
        or type(latest) is not bool
        or not isinstance(name, str)
    ):
        raise FetchError("invalid-release-row")
    match = re.fullmatch(r"Python " + VERSION, name)
    if match is None:
        raise FetchError("invalid-release-name")
    return (int(match[1]), int(match[2]), int(match[3])), latest


def latest_stable(response: Response, pinned: Version) -> Version:
    """Accept only a stable release list consistent with its latest marker and pin."""
    if response.status != 200:
        raise FetchError("release-http-status")
    try:
        rows = load_json(response.body)
    except ValueError, RecursionError:
        raise FetchError("malformed-release-json") from None
    if not isinstance(rows, list) or not rows:
        raise FetchError("invalid-release-list")

    releases: set[Version] = set()
    marked_latest: list[Version] = []
    for row in rows:
        version, is_latest = _release_version(row)
        if version in releases:
            raise FetchError("duplicate-release-version")
        releases.add(version)
        if is_latest:
            marked_latest.append(version)
    latest = max(releases)
    # The public API returns a bare list, not a paginated envelope.
    if pinned not in releases or marked_latest != [latest]:
        raise FetchError("inconsistent-release-list")
    return latest


def main(argv: Sequence[str] = ()) -> int:
    """Print a workflow summary line and return 2 on incomplete evidence."""
    require_runtime()
    parser = argparse.ArgumentParser(prog="geofeed check-runtime", description=__doc__)
    parser.parse_args(argv)
    try:
        pinned = read_pin()
        clock = Clock()
        deadline = Deadline(clock, clock.now() + 60)
        response = Transport().get(RELEASES, deadline, limit=1024 * 1024, fixed=True)
        latest = latest_stable(response, pinned)
        deadline.remaining()
    except (FetchError, OSError, ValueError) as exc:
        detail = (
            exc.code if isinstance(exc, FetchError) else "local runtime configuration unavailable"
        )
        print(f"Incomplete: Python release check could not verify stable releases ({detail}).")
        return 2

    current = ".".join(map(str, pinned))
    if latest > pinned:
        newer = ".".join(map(str, latest))
        print(
            f"**Warning:** Python {newer} is available; the pin remains {current}. Review manually."
        )
    else:
        print(f"Python {current} is the latest verified stable release.")
    return 0
