"""Bound local policy, file and Git reads separately from feed parsing."""

import errno
import os
import re
import stat
import subprocess
from pathlib import Path

from ip_geofeed.domain.common import BODY_LIMIT, InputError, hostname, load_json, object_fields
from ip_geofeed.domain.networks import Network, network
from ip_geofeed.domain.policy import Policy
from ip_geofeed.domain.reports import SHA

FEED_NAME = "geofeed.csv"
POLICY_NAME = "geofeed-policy.json"
POLICY_PATH = Path(__file__).resolve().parents[3] / POLICY_NAME
POLICY_LIMIT = 65536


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
    fields = object_fields(item)
    if set(fields) != {"host", "port"}:
        raise ValueError
    host, port = fields["host"], fields["port"]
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
    return parse_policy(read_policy(path))


def read_policy(path: Path) -> bytes:
    """Read bounded policy bytes so validation and comparison can share the same input."""
    try:
        return read_bounded(path, POLICY_LIMIT)
    except OSError:
        raise InputError("policy-unavailable", severity="incomplete") from None


def parse_policy(raw: bytes) -> Policy:
    """Validate bounded reviewed policy bytes from a file or commit."""
    try:
        doc = object_fields(load_json(raw))
        if set(doc) != {"version", "delegations", "https_ports"}:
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
            env={
                "PATH": os.environ.get("PATH", os.defpath),
                "GIT_CONFIG_NOSYSTEM": "1",
                "GIT_CONFIG_GLOBAL": os.devnull,
                "GIT_TERMINAL_PROMPT": "0",
            },
            timeout=10,
            check=True,
        ).stdout
    except OSError, subprocess.SubprocessError:
        raise InputError("base-revision-unavailable", severity="incomplete") from None


def _require_commit(revision: str) -> None:
    if not revision or revision == "0" * 40:
        raise InputError("missing-base-revision", severity="incomplete")
    if not SHA.fullmatch(revision):
        raise InputError("invalid-base-revision")
    if git_output("-t", revision) != b"commit\n":
        raise InputError("base-revision-not-commit", severity="incomplete")


def _revision_blob(revision: str, name: str, limit: int, *, allow_empty: bool = True) -> bytes:
    # An exact SHA without replacements fixes the object between sizing and reading.
    spec = f"{revision}:{name}"
    size_text = git_output("-s", spec)
    if not re.fullmatch(rb"[0-9]{1,20}\n", size_text):
        raise InputError("invalid-base-object-size", severity="incomplete")
    size = int(size_text)
    if size > limit:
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
    _require_commit(revision)
    return _revision_blob(revision, FEED_NAME, BODY_LIMIT, allow_empty=False)


def require_accepted_inputs(
    revision: str, feed: bytes | InputError, policy: bytes | InputError
) -> None:
    """Check every available pair. A byte mismatch outranks either missing sibling."""
    unreadable = next((item for item in (policy, feed) if isinstance(item, InputError)), None)
    try:
        _require_commit(revision)
    except InputError:
        if unreadable is not None:
            raise unreadable from None
        raise InputError("accepted-feed-unavailable", severity="incomplete") from None

    unavailable = None
    for name, limit, working, missing, different in (
        (
            FEED_NAME,
            BODY_LIMIT,
            feed,
            "accepted-feed-unavailable",
            "candidate-not-accepted-revision",
        ),
        (
            POLICY_NAME,
            POLICY_LIMIT,
            policy,
            "accepted-policy-unavailable",
            "policy-not-accepted-revision",
        ),
    ):
        if isinstance(working, InputError):
            continue
        try:
            accepted = _revision_blob(revision, name, limit)
        except InputError:
            unavailable = unavailable or missing
        else:
            if working != accepted:
                raise InputError(different)
    if unreadable is not None:
        raise unreadable
    if unavailable is not None:
        raise InputError(unavailable, severity="incomplete")


def read_revision_inputs(revision: str) -> tuple[bytes, bytes]:
    """Read the bounded feed and policy blobs at one exact revision, without fallbacks."""
    _require_commit(revision)
    return (
        _revision_blob(revision, FEED_NAME, BODY_LIMIT),
        _revision_blob(revision, POLICY_NAME, POLICY_LIMIT),
    )
