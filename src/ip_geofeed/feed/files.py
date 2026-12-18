"""Bound local file and Git reads separately from feed parsing."""

import errno
import os
import re
import stat
import subprocess
from pathlib import Path
from tempfile import NamedTemporaryFile

from ip_geofeed.domain.common import BODY_LIMIT, InputError

FEED_NAME = "geofeed.csv"


def read_bounded(path: Path, limit: int = BODY_LIMIT) -> bytes:
    """Read a complete regular file; do not follow a symlink at the input name."""
    return _read_bounded(path, limit)[0]


def _read_bounded(path: Path, limit: int) -> tuple[bytes, os.stat_result]:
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
    return raw, info


def _source_version(info: os.stat_result) -> tuple[int, ...]:
    # Exclude access time: reading the feed can change it.
    return (
        info.st_dev,
        info.st_ino,
        info.st_mode,
        info.st_uid,
        info.st_gid,
        info.st_nlink,
        info.st_size,
        info.st_mtime_ns,
        info.st_ctime_ns,
    )


def read_repair_source(path: Path) -> tuple[bytes, os.stat_result]:
    """Snapshot a single-link regular feed, with metadata from its read descriptor."""
    raw, info = _read_bounded(path, BODY_LIMIT)
    if info.st_nlink != 1:
        raise InputError("format-repair-requires-single-link")
    if _source_version(path.lstat()) != _source_version(info):
        raise InputError("format-repair-source-changed")
    return raw, info


def replace_repair_source(
    path: Path, original: bytes, info: os.stat_result, repaired: bytes
) -> None:
    """Atomically install validated bytes if the source still matches its snapshot."""
    mode = stat.S_IMODE(info.st_mode)
    if mode & ~0o777:
        raise InputError("format-repair-requires-ordinary-permissions")
    if not mode & stat.S_IWUSR:
        raise InputError("format-repair-source-read-only")
    temporary: Path | None = None
    try:
        with NamedTemporaryFile(dir=path.parent, prefix=f".{path.name}.", delete=False) as handle:
            temporary = Path(handle.name)
            fd = handle.fileno()
            created = os.fstat(fd)
            if (created.st_uid, created.st_gid) != (info.st_uid, info.st_gid):
                raise InputError("format-repair-ownership-mismatch")
            handle.write(repaired)
            handle.flush()
            os.fchmod(fd, mode)
            os.fsync(fd)

        # Check the source after staging the new bytes, just before the rename.
        current, current_info = read_repair_source(path)
        if _source_version(current_info) != _source_version(info) or current != original:
            raise InputError("format-repair-source-changed")
        os.replace(temporary, path)
        temporary = None
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)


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


def read_revision(revision: str) -> bytes:
    """Read a bounded, nonempty historical feed for advisory comparison."""
    if not revision or revision == "0" * 40:
        raise InputError("missing-base-revision", severity="incomplete")
    if not re.fullmatch(r"[0-9a-f]{40}", revision):
        raise InputError("invalid-base-revision")
    if git_output("-t", revision) != b"commit\n":
        raise InputError("base-revision-not-commit", severity="incomplete")

    spec = f"{revision}:{FEED_NAME}"
    size_text = git_output("-s", spec)
    if not re.fullmatch(rb"[0-9]{1,20}\n", size_text):
        raise InputError("invalid-base-object-size", severity="incomplete")
    size = int(size_text)
    if size > BODY_LIMIT:
        raise InputError("input-size-limit", severity="incomplete")
    if size == 0:
        raise InputError("empty-feed")
    # Check the actual object's type: `cat-file blob` can peel some objects.
    if git_output("-t", spec) != b"blob\n":
        raise InputError("base-revision-unavailable", severity="incomplete")
    raw = git_output("blob", spec)
    if len(raw) != size:
        raise InputError("base-object-size-mismatch", severity="incomplete")
    return raw
