"""Enforce the pinned interpreter and support isolated checkout entry points."""

import re
import sys
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
from typing import Literal

ROOT = Path(__file__).resolve().parents[2]
PIN = ROOT / ".python-version"
VERSION = r"(3)\.(0|[1-9][0-9]{0,2})\.(0|[1-9][0-9]{0,2})"
STRICT_FLAGS = ("-I", "-B", "-bb", "-X", "dev", "-X", "warn_default_encoding", "-W", "error")
STRICT_WARNING_OPTIONS = ["default", "error", "error::BytesWarning"]
Version = tuple[int, int, int]


def load_checkout_package(name: Literal["tools", "tests"]) -> None:
    """Load a developer package from the checkout without changing sys.path."""
    # Isolated directory execution exposes src only. Do not expose unrelated
    # top-level files to import resolution just to find these two packages.
    path = ROOT / name / "__init__.py"
    if name in sys.modules:
        if getattr(sys.modules[name], "__file__", None) != str(path):
            raise ImportError(f"Conflicting {name} package")
        return
    spec = spec_from_file_location(name, path, submodule_search_locations=[str(path.parent)])
    if spec is None or spec.loader is None:
        raise ImportError(f"Cannot load checkout package {name}")
    module = module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)


def read_pin() -> Version:
    """Read one bounded, exact version from the checkout's regular pin file."""
    try:
        if PIN.is_symlink() or not PIN.is_file():
            raise ValueError("Cannot read a valid .python-version.")
        with PIN.open("rb") as handle:
            value = handle.read(16).decode("ascii")
    except OSError, UnicodeError:
        raise ValueError("Cannot read a valid .python-version.") from None
    match = re.fullmatch(VERSION + r"\n?", value)
    if match is None:
        raise ValueError("Expected one exact Python 3 version in .python-version.")
    return int(match[1]), int(match[2]), int(match[3])


def require_runtime(*, no_site: bool | None = None) -> None:
    """Reject the wrong interpreter, strict flags or command-specific site mode."""
    try:
        expected = read_pin()
    except ValueError as exc:
        raise SystemExit(f"Python runtime incomplete: {exc}") from None
    if sys.implementation.name != "cpython" or sys.version_info != (*expected, "final", 0):
        version = ".".join(map(str, expected))
        raise SystemExit(f"Python runtime incomplete: use CPython {version} (final).")
    flags = sys.flags
    if not all(
        (
            flags.isolated,
            flags.dont_write_bytecode,
            flags.bytes_warning == 2,
            flags.dev_mode,
            flags.warn_default_encoding,
            __debug__,
            sys.warnoptions == STRICT_WARNING_OPTIONS,
        )
    ):
        raise SystemExit("Python runtime incomplete: use the strict geofeed launcher.")
    if no_site is not None and bool(flags.no_site) != no_site:
        raise SystemExit("Python runtime incomplete: incorrect site mode for this command.")
