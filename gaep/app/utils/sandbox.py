"""Sandbox helpers for temporary repository operations."""

from __future__ import annotations

import shutil
from contextlib import contextmanager
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Iterator


@contextmanager
def temporary_clone_path() -> Iterator[Path]:
    """Yield a temporary directory path and clean it up afterwards."""

    with TemporaryDirectory(prefix="gaep-") as tmpdir:
        yield Path(tmpdir)


def ensure_directory(path: Path) -> None:
    """Ensure a directory exists."""

    path.mkdir(parents=True, exist_ok=True)


def copy_tree(source: Path, destination: Path) -> None:
    """Copy a directory tree."""

    if destination.exists():
        shutil.rmtree(destination)
    shutil.copytree(source, destination)
