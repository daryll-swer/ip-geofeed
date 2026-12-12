"""Install hash-pinned developer tools from the repo root with Python -I -B."""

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
from http.client import HTTPMessage
from pathlib import Path
from typing import IO, override
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener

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
MAX_ARCHIVE = 4 * 1024 * 1024


class ReleaseRedirect(HTTPRedirectHandler):
    """Permit only GitHub's HTTPS release CDN as a redirect destination."""

    @override
    def redirect_request(
        self, req: Request, fp: IO[bytes], code: int, msg: str, headers: HTTPMessage, newurl: str
    ) -> Request | None:
        target = urlsplit(newurl)
        if target.scheme != "https" or target.netloc != "release-assets.githubusercontent.com":
            raise ValueError("unexpected actionlint download redirect")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def download_actionlint(asset: str, expected_hash: str, destination: Path) -> None:
    """Verify the release archive before copying its single executable."""
    name = f"actionlint_{ACTIONLINT_VERSION}_{asset}.tar.gz"
    url = f"https://github.com/rhysd/actionlint/releases/download/v{ACTIONLINT_VERSION}/{name}"
    opener = build_opener(ProxyHandler({}), ReleaseRedirect())
    with opener.open(url, timeout=30) as response:
        archive = response.read(MAX_ARCHIVE + 1)
    if len(archive) > MAX_ARCHIVE or hashlib.sha256(archive).hexdigest() != expected_hash:
        raise ValueError(f"actionlint archive SHA-256 verification failed: {name}")
    with tarfile.open(fileobj=io.BytesIO(archive), mode="r:gz") as tar:
        member = tar.getmember("actionlint")
        if not member.isfile() or (source := tar.extractfile(member)) is None:
            raise ValueError("actionlint archive does not contain a regular executable")
        # Never extract archive paths, links, permissions or other members.
        with source, destination.open("xb") as output:
            shutil.copyfileobj(source, output)
    destination.chmod(0o755)
    print(f"Verified {name} (SHA-256 {expected_hash})", flush=True)


def bootstrap() -> None:
    """Install into a new .tooling directory using the caller's trusted pip.

    An existing path is never reused. A failed install can leave a directory
    to inspect and move aside before retrying.
    """
    root = Path.cwd()
    tooling = root / ".tooling"
    manifests = Path(__file__).resolve().parents[1]
    if manifests != root or not (root / "requirements.txt").is_file():
        raise ValueError("run bootstrap from the repository root")
    version = (manifests / ".python-version").read_text(encoding="ascii").removesuffix("\n")
    if not sys.flags.isolated or not sys.dont_write_bytecode:
        raise ValueError("invoke bootstrap with python -I -B")
    if (
        sys.implementation.name != "cpython"
        or sys.version_info[3:] != ("final", 0)
        or ".".join(map(str, sys.version_info[:3])) != version
    ):
        raise ValueError("bootstrap requires the exact final CPython pinned in .python-version")
    asset = ACTIONLINT_ASSETS.get((platform.system(), platform.machine()))
    if asset is None:
        raise ValueError("bootstrap supports macOS arm64 and glibc Linux amd64")
    # Exclusive creation rejects every existing entry, including dangling links.
    try:
        tooling.mkdir(mode=0o700)
    except FileExistsError:
        raise ValueError(
            ".tooling already exists; inspect it and move it aside before retrying"
        ) from None
    with tempfile.TemporaryDirectory(prefix="bootstrap-", dir=tooling) as work:
        scratch = Path(work)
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
        subprocess.run(
            [
                sys.executable,
                "-I",
                "-B",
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
                str(manifests / "requirements-dev.txt"),
            ],
            env=env,
            check=True,
            timeout=300,
        )
        actionlint.replace(tooling / "bin" / "actionlint")


if __name__ == "__main__":
    try:
        bootstrap()
    except (OSError, ValueError, KeyError, tarfile.TarError, subprocess.SubprocessError) as exc:
        sys.exit(f"bootstrap: {exc}")
