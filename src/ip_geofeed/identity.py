"""Identify the publishing GitHub repository without contacting it."""

import os
import re
import subprocess
from urllib.parse import quote

from ip_geofeed.domain.common import InputError
from ip_geofeed.feed.files import FEED_NAME
from ip_geofeed.runtime import ROOT


def _git(*args: str) -> str:
    """Read one local value without exposing Git configuration or remote credentials."""
    try:
        result = subprocess.run(  # noqa: S603 - constant metadata queries, no shell.
            ["git", *args],  # noqa: S607
            cwd=ROOT,
            env={
                "PATH": os.environ.get("PATH", os.defpath),
                "GIT_CONFIG_NOSYSTEM": "1",
                "GIT_CONFIG_GLOBAL": os.devnull,
                "GIT_TERMINAL_PROMPT": "0",
            },
            stdin=subprocess.DEVNULL,
            capture_output=True,
            timeout=10,
            check=True,
        )
        return result.stdout.decode("utf-8").removesuffix("\n")
    except OSError, subprocess.SubprocessError, UnicodeError:
        raise InputError("origin-or-default-branch-unavailable") from None


def _local_publication() -> tuple[str, str]:
    # Do not substitute the working branch, upstream remote or a guessed "main".
    origin = _git("remote", "get-url", "--all", "origin")
    match = re.fullmatch(
        r"(?:https://github\.com/|git@github\.com:|ssh://git@github\.com(?::22)?/)"
        r"([^/\s]+/[^/\s]+?)(?:\.git)?/?",
        origin,
    )
    if not match:
        raise InputError("expected-one-github-origin")
    head = _git("symbolic-ref", "--quiet", "refs/remotes/origin/HEAD")
    prefix = "refs/remotes/origin/"
    if not head.startswith(prefix):
        raise InputError("origin-default-branch-unavailable")
    return match[1], head.removeprefix(prefix)


def publication_url() -> str:
    """Return the expected literal URL for this checkout or trusted Actions event."""
    if "GITHUB_ACTIONS" in os.environ:
        repository = os.environ.get("GITHUB_REPOSITORY", "")
        branch = os.environ.get("DEFAULT_BRANCH", "")
        if (
            os.environ.get("GITHUB_ACTIONS") != "true"
            or os.environ.get("GITHUB_SERVER_URL") != "https://github.com"
            or os.environ.get("GITHUB_EVENT_NAME") not in {"push", "schedule", "workflow_dispatch"}
            or os.environ.get("GITHUB_REF") != f"refs/heads/{branch}"
        ):
            raise InputError("expected-default-branch-on-github")
    else:
        repository, branch = _local_publication()

    slug = re.fullmatch(r"[A-Za-z0-9-]+/([A-Za-z0-9_.-]+)", repository)
    if not slug or slug[1] in {".", ".."}:
        raise InputError("invalid-github-repository")
    if (
        any(part in {"", ".", ".."} for part in branch.split("/"))
        or any(c.isspace() or ord(c) < 32 or c in "\\~^:?*[" for c in branch)
        or not branch.isprintable()
    ):
        raise InputError("invalid-default-branch")
    return f"https://raw.githubusercontent.com/{repository}/{quote(branch)}/{FEED_NAME}"
