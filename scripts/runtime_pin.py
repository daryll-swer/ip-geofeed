"""Read the repository's runtime pin and reject any other interpreter version."""

import re
import sys
from pathlib import Path

PIN = Path(__file__).resolve().parents[1] / ".python-version"
VERSION = r"(3)\.(0|[1-9][0-9]{0,2})\.(0|[1-9][0-9]{0,2})"
Version = tuple[int, int, int]


def read_pin() -> Version:
    """Return the exact Python 3 version, or raise a path-free ValueError."""
    try:
        with PIN.open("rb") as handle:
            value = handle.read(16).decode("ascii")
    except OSError, UnicodeError:
        raise ValueError("Cannot read a valid .python-version.") from None
    match = re.fullmatch(VERSION + r"\n?", value)
    if match is None:
        raise ValueError("Expected one exact Python 3 version in .python-version.")
    return int(match[1]), int(match[2]), int(match[3])


def require_runtime() -> None:
    """Stop the CLI with a safe diagnostic unless the interpreter is the final pin."""
    try:
        expected = read_pin()
    except ValueError as exc:
        raise SystemExit(f"Python runtime incomplete: {exc}") from None
    if sys.implementation.name != "cpython" or sys.version_info != (*expected, "final", 0):
        version = ".".join(map(str, expected))
        raise SystemExit(f"Python runtime incomplete: use CPython {version} (final).")


if __name__ == "__main__":
    require_runtime()
