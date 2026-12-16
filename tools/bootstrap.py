"""Install the repository's hash-pinned development tooling into a fresh venv."""

import argparse
import gzip
import hashlib
import io
import os
import platform
import shutil
import subprocess
import sys
import tarfile
import tempfile
import venv
import zlib
from collections.abc import Sequence
from contextlib import closing
from http.client import HTTPException, HTTPSConnection
from pathlib import Path
from urllib.parse import urlsplit, urlunsplit

from ip_geofeed.runtime import ROOT, STRICT_FLAGS, require_runtime

ACTIONLINT_VERSION = "1.7.12"
# https://github.com/rhysd/actionlint/releases/tag/v1.7.12
ACTIONLINT_ASSETS = {
    ("Darwin", "arm64"): (
        "darwin_arm64",
        "aba9ced2dee8d27fecca3dc7feb1a7f9a52caefa1eb46f3271ea66b6e0e6953f",
    ),
    ("Linux", "x86_64"): (
        "linux_amd64",
        "8aca8db96f1b94770f1b0d72b6dddcb1ebb8123cb3712530b08cc387b349a3d8",
    ),
}
MANIFESTS = (".python-version", "requirements.txt", "requirements-dev.txt")
MAX_ARCHIVE = 4 * 1024 * 1024
DOWNLOAD_TIMEOUT = 30
MAX_REDIRECTS = 5
RELEASE_CDN = "release-assets.githubusercontent.com"
REDIRECT_STATUSES = frozenset({301, 302, 303, 307, 308})
_FETCH_WORKER = """\
import sys
sys.path.insert(0, sys.argv[1])
from ip_geofeed.runtime import load_checkout_package
load_checkout_package("tools")
from tools.bootstrap import _download_worker
raise SystemExit(_download_worker(sys.argv[2]))
"""


def _release_target(location: str) -> str:
    if not location or any(not 32 < ord(char) < 127 for char in location):
        raise ValueError("unexpected actionlint download redirect")
    target = urlsplit(location)
    if target.scheme != "https" or target.netloc != RELEASE_CDN or target.fragment:
        raise ValueError("unexpected actionlint download redirect")
    return urlunsplit(("", "", target.path or "/", target.query, ""))


def _fetch_archive(name: str) -> bytes:
    host = "github.com"
    target = f"/rhysd/actionlint/releases/download/v{ACTIONLINT_VERSION}/{name}"
    for redirects in range(MAX_REDIRECTS + 1):
        # A direct HTTPS connection ignores proxy settings and does not follow redirects.
        with closing(HTTPSConnection(host, timeout=DOWNLOAD_TIMEOUT)) as connection:
            connection.request("GET", target)
            with connection.getresponse() as response:
                if response.status == 200:
                    return response.read(MAX_ARCHIVE + 1)
                if response.status not in REDIRECT_STATUSES or redirects == MAX_REDIRECTS:
                    break
                locations = [
                    value for key, value in response.getheaders() if key.lower() == "location"
                ]
                if len(locations) != 1:
                    break
                # Close redirect responses without consuming their bodies.
                target = _release_target(locations[0])
                host = RELEASE_CDN
    raise ValueError("unexpected actionlint download response")


def _download_worker(name: str) -> int:
    try:
        sys.stdout.buffer.write(_fetch_archive(name))
    except HTTPException, OSError, ValueError:
        return 1
    return 0


def _download_archive(name: str) -> bytes:
    # A socket timeout cannot bound DNS or a slow stream. The parent kills and
    # reaps the worker on timeout; the worker emits at most MAX_ARCHIVE + 1 bytes.
    try:
        return subprocess.run(  # noqa: S603 - pinned Python, fixed code and no shell.
            [sys.executable, *STRICT_FLAGS, "-S", "-c", _FETCH_WORKER, str(ROOT / "src"), name],
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            check=True,
            timeout=DOWNLOAD_TIMEOUT,
        ).stdout
    except subprocess.TimeoutExpired:
        raise ValueError("actionlint download timed out") from None
    except OSError, subprocess.CalledProcessError:
        raise ValueError("actionlint download failed") from None


def _extract_actionlint(archive: bytes, destination: Path) -> None:
    with tarfile.open(fileobj=io.BytesIO(archive), mode="r:gz") as tar:
        member = tar.getmember("actionlint")
        if not member.isfile() or (source := tar.extractfile(member)) is None:
            raise ValueError("actionlint archive does not contain a regular executable")
        # Never extract archive paths, links, permissions or other members.
        with source, destination.open("xb") as output:
            shutil.copyfileobj(source, output)


def download_actionlint(asset: str, expected_hash: str, destination: Path) -> None:
    """Verify the release archive before copying its single executable."""
    name = f"actionlint_{ACTIONLINT_VERSION}_{asset}.tar.gz"
    archive = _download_archive(name)
    if len(archive) > MAX_ARCHIVE:
        raise ValueError("actionlint download exceeds the size limit")
    if hashlib.sha256(archive).hexdigest() != expected_hash:
        raise ValueError(f"actionlint archive SHA-256 verification failed: {name}")
    try:
        _extract_actionlint(archive, destination)
    except EOFError, KeyError, ValueError, gzip.BadGzipFile, tarfile.TarError, zlib.error:
        raise ValueError("invalid actionlint archive") from None
    destination.chmod(0o755)
    print(f"Verified {name} (SHA-256 {expected_hash})", flush=True)


def _install(tooling: Path, scratch: Path, asset: tuple[str, str]) -> None:
    for name in ("home", "tmp", "cache"):
        (scratch / name).mkdir()
    # Do not inherit pip config, Python paths, proxy settings or user caches.
    env = {
        "HOME": str(scratch / "home"),
        "PATH": os.defpath,
        "TMPDIR": str(scratch / "tmp"),
        "XDG_CACHE_HOME": str(scratch / "cache"),
        "PIP_CONFIG_FILE": os.devnull,
        "PYTHONDONTWRITEBYTECODE": "1",
    }
    actionlint = scratch / "actionlint"
    download_actionlint(*asset, actionlint)
    python = tooling / "bin" / "python"
    venv.EnvBuilder(symlinks=True, with_pip=False).create(tooling)
    subprocess.run(  # noqa: S603 - explicit pinned Python, pip options and checkout manifest.
        [
            sys.executable,
            *STRICT_FLAGS,
            "-m",
            "pip",
            "--python",
            str(python),
            "--disable-pip-version-check",
            "--no-input",
            "--no-cache-dir",
            "--timeout",
            "30",
            "--retries",
            "2",
            "install",
            "--index-url",
            "https://pypi.org/simple",
            "--require-hashes",
            "--only-binary=:all:",
            "--no-compile",
            "-r",
            str(ROOT / "requirements-dev.txt"),
        ],
        env=env,
        check=True,
        timeout=300,
    )
    actionlint.replace(tooling / "bin" / "actionlint")


def bootstrap() -> None:
    """Create a fresh .tooling directory; retain failed installs for inspection."""
    if Path.cwd() != ROOT:
        raise ValueError("run bootstrap from the repository root")
    for name in MANIFESTS:
        manifest = ROOT / name
        if manifest.is_symlink() or not manifest.is_file():
            raise ValueError(f"bootstrap requires a regular {name} manifest")
    require_runtime()
    asset = ACTIONLINT_ASSETS.get((platform.system(), platform.machine()))
    if asset is None:
        raise ValueError("bootstrap supports macOS arm64 and glibc Linux amd64")
    tooling = ROOT / ".tooling"
    # Exclusive creation rejects every existing entry, including dangling links.
    try:
        tooling.mkdir(mode=0o700)
    except FileExistsError:
        raise ValueError(
            ".tooling already exists; inspect it and move it aside before retrying"
        ) from None
    with tempfile.TemporaryDirectory(prefix="bootstrap-", dir=tooling) as work:
        _install(tooling, Path(work), asset)


def main(argv: Sequence[str]) -> int:
    """Run fresh bootstrap with safe diagnostics and no fallback installer."""
    parser = argparse.ArgumentParser(prog="geofeed bootstrap", description=__doc__)
    parser.parse_args(argv)
    try:
        bootstrap()
    except ValueError as exc:
        print(f"bootstrap: {exc}", file=sys.stderr)
        return 1
    except OSError, subprocess.SubprocessError:
        print("bootstrap: install incomplete; inspect .tooling before retrying", file=sys.stderr)
        return 1
    return 0
