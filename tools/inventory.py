"""Enumerate Python sources without hiding inaccessible checkout entries."""

import stat
from collections.abc import Iterator
from pathlib import Path


def _walk_error(error: OSError) -> None:
    raise error


def python_sources(root: Path, *, label: str, relative_to: Path) -> Iterator[Path]:
    """Yield regular Python files; reject symlinks and propagate traversal errors."""
    if not stat.S_ISDIR(root.lstat().st_mode):
        raise ValueError(f"{label} root must be a real directory")
    # Unlike glob, an unreadable subtree must fail rather than disappear.
    for directory, subdirs, names in root.walk(on_error=_walk_error):
        for name in sorted((*subdirs, *names)):
            path = directory / name
            mode = path.lstat().st_mode
            if stat.S_ISLNK(mode):
                raise ValueError(f"symlink in {label} inventory: {path.relative_to(relative_to)}")
            if name == "__pycache__" and name in subdirs and stat.S_ISDIR(mode):
                subdirs.remove(name)
            elif path.suffix == ".py":
                if not stat.S_ISREG(mode):
                    kind = label.removesuffix(" source")
                    raise ValueError(f"invalid {kind} source: {path.relative_to(relative_to)}")
                yield path
