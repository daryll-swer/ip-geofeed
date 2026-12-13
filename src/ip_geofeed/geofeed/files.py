"""Bound local policy, file and Git reads separately from feed parsing."""

import errno
import json
import os
import re
import stat
import subprocess
from pathlib import Path

from ip_geofeed.domain.common import BODY_LIMIT, InputError, hostname, no_duplicate_keys
from ip_geofeed.domain.networks import Network, network
from ip_geofeed.domain.policy import Policy
from ip_geofeed.domain.reports import SHA

POLICY_PATH = Path(__file__).resolve().parents[3] / "geofeed-policy.json"


def read_bounded(path: Path, limit: int = BODY_LIMIT) -> bytes:
    """Read a complete regular file; do not follow a symlink at the input name."""
    # A FIFO must not block open before the descriptor's type can be checked.
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_NOCTTY)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise OSError(errno.EINVAL, "not a regular file", path)
        if info.st_size > limit:
            raise InputError("input-size-limit", severity="incomplete")
        with os.fdopen(fd, "rb", closefd=False) as handle:
            raw = handle.read(limit + 1)
    finally:
        os.close(fd)
    # The descriptor's reported size is not authoritative for a growing file.
    if len(raw) > limit:
        raise InputError("input-size-limit", severity="incomplete")
    return raw


def _delegations(items: list[object]) -> tuple[Network, ...]:
    delegations: list[Network] = []
    for item in items:
        if not isinstance(item, str):
            raise ValueError
        prefix = network(item)
        if str(prefix) != item or any(
            prefix.overlaps(old) for old in delegations if prefix.version == old.version
        ):
            raise ValueError
        delegations.append(prefix)
    return tuple(delegations)


def _port_entry(item: object) -> tuple[str, int]:
    if not isinstance(item, dict) or set(item) != {"host", "port"}:
        raise ValueError
    host: object = item["host"]
    port: object = item["port"]
    if (
        not isinstance(host, str)
        or host != hostname(host)
        or "." not in host
        or type(port) is not int
        or not 1 <= port <= 65535
        or port == 443
    ):
        raise ValueError
    return host, port


def load_policy(path: Path) -> Policy:
    """Load reviewed delegations and HTTPS port exceptions as a unit."""
    try:
        doc: object = json.loads(read_bounded(path, 65536), object_pairs_hook=no_duplicate_keys)
        if not isinstance(doc, dict) or set(doc) != {"version", "delegations", "https_ports"}:
            raise ValueError
        if type(doc["version"]) is not int or doc["version"] != 1:
            raise ValueError
        delegations, ports = doc["delegations"], doc["https_ports"]
        if not isinstance(delegations, list) or not isinstance(ports, list):
            raise ValueError
        if len(delegations) > 128 or len(ports) > 128:
            raise InputError("policy-entry-limit", severity="incomplete")
        port_set = frozenset(map(_port_entry, ports))
        if len(port_set) != len(ports):
            raise ValueError
        return Policy(_delegations(delegations), port_set)
    except OSError:
        raise InputError("policy-unavailable", severity="incomplete") from None
    except RecursionError:
        raise InputError("policy-nesting-limit", severity="incomplete") from None
    except InputError:
        raise
    except ValueError:
        raise InputError("invalid-policy") from None


def git_output(*args: str) -> bytes:
    """Read local Git objects without fetching or substituting replacements."""
    try:
        # Trust Git on the runner's PATH. Callers validate SHAs and no shell interprets argv.
        return subprocess.run(  # noqa: S603
            ["git", "--no-lazy-fetch", "--no-replace-objects", "cat-file", *args],  # noqa: S607
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            timeout=10,
            check=True,
        ).stdout
    except OSError, subprocess.SubprocessError:
        raise InputError("base-revision-unavailable", severity="incomplete") from None


def _read_revision(revision: str, *, allow_empty: bool) -> bytes:
    if not revision or revision == "0" * 40:
        raise InputError("missing-base-revision", severity="incomplete")
    if not SHA.fullmatch(revision):
        raise InputError("invalid-base-revision")
    if git_output("-t", revision) != b"commit\n":
        raise InputError("base-revision-not-commit", severity="incomplete")
    # An exact SHA without replacements fixes the object between sizing and reading.
    spec = f"{revision}:geofeed.csv"
    size_text = git_output("-s", spec)
    if not re.fullmatch(rb"[0-9]{1,20}\n", size_text):
        raise InputError("invalid-base-object-size", severity="incomplete")
    size = int(size_text)
    if size > BODY_LIMIT:
        raise InputError("input-size-limit", severity="incomplete")
    if not allow_empty and size == 0:
        raise InputError("empty-feed")
    # Check the actual object's type: `cat-file blob` can peel some objects.
    if git_output("-t", spec) != b"blob\n":
        raise InputError("base-revision-unavailable", severity="incomplete")
    raw = git_output("blob", spec)
    if len(raw) != size:
        raise InputError("base-object-size-mismatch", severity="incomplete")
    return raw


def read_revision(revision: str) -> bytes:
    """Read a bounded, nonempty historical feed for advisory comparison."""
    return _read_revision(revision, allow_empty=False)


def accepted_blob(revision: str) -> bytes:
    """Read the publication from an exact commit, reporting unavailable evidence."""
    try:
        # A confirmed empty blob is still evidence for exact byte comparison.
        return _read_revision(revision, allow_empty=True)
    except InputError:
        raise InputError("accepted-feed-unavailable", severity="incomplete") from None
