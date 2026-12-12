"""Report release drift against python.org without changing the runtime pin."""

import json
import re

from feed import no_duplicate_keys
from runtime_pin import VERSION, Version, read_pin, require_runtime
from transport import Clock, Deadline, FetchError, Response, Transport

RELEASES = (
    "https://www.python.org/api/v2/downloads/release/?is_published=true&pre_release=false&version=3"
)


def latest_stable(response: Response, pinned: Version) -> Version:
    """Accept only a stable release list consistent with its latest marker and pin."""
    if response.status != 200:
        raise FetchError("release-http-status")
    try:
        rows = json.loads(response.body, object_pairs_hook=no_duplicate_keys)
    except ValueError, RecursionError:
        raise FetchError("malformed-release-json") from None
    if not isinstance(rows, list) or not rows:
        raise FetchError("invalid-release-list")

    releases: set[Version] = set()
    marked_latest: list[Version] = []
    for row in rows:
        if (
            not isinstance(row, dict)
            or type(row.get("version")) is not int
            or row["version"] != 3
            or row.get("is_published") is not True
            or row.get("pre_release") is not False
            or type(row.get("is_latest")) is not bool
            or not isinstance(row.get("name"), str)
        ):
            raise FetchError("invalid-release-row")
        match = re.fullmatch(r"Python " + VERSION, row["name"])
        if match is None:
            raise FetchError("invalid-release-name")
        version = int(match[1]), int(match[2]), int(match[3])
        if version in releases:
            raise FetchError("duplicate-release-version")
        releases.add(version)
        if row["is_latest"]:
            marked_latest.append(version)

    latest = max(releases)
    # The public API returns a bare list, not a paginated envelope.
    if pinned not in releases or marked_latest != [latest]:
        raise FetchError("inconsistent-release-list")
    return latest


def main() -> int:
    """Print a safe workflow summary line and return 2 on incomplete evidence."""
    require_runtime()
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


if __name__ == "__main__":
    raise SystemExit(main())
