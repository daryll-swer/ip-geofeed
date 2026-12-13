"""Enumerate Python sources without hiding inaccessible checkout entries."""

import stat
from collections.abc import Iterator
from pathlib import Path


def _walk_error(error: OSError) -> None:
    raise error


def python_sources(root: Path, *, label: str, relative_to: Path) -> Iterator[Path]:
    """Yield regular Python sources; reject symlinks, cached source and walk errors."""
    if not stat.S_ISDIR(root.lstat().st_mode):
        raise ValueError(f"{label} root must be a real directory")
    kind = label.removesuffix(" source")
    # Unlike glob, an unreadable subtree must fail rather than disappear.
    for directory, subdirs, names in root.walk(on_error=_walk_error):
        # Walk caches too: ignoring bytecode must not hide other source or links.
        in_cache = "__pycache__" in directory.relative_to(root).parts
        for name in sorted((*subdirs, *names)):
            path = directory / name
            mode = path.lstat().st_mode
            if stat.S_ISLNK(mode):
                raise ValueError(f"symlink in {label} inventory: {path.relative_to(relative_to)}")
            # Match *.py even when the basename is exactly .py.
            if name.endswith(".py"):
                if in_cache:
                    raise ValueError(
                        f"Python source in {kind} bytecode cache: {path.relative_to(relative_to)}"
                    )
                if not stat.S_ISREG(mode):
                    raise ValueError(f"invalid {kind} source: {path.relative_to(relative_to)}")
                yield path
