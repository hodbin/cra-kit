"""Project-relative POSIX paths used as build evidence."""

from __future__ import annotations

from pathlib import PurePosixPath


def is_under(path: PurePosixPath, directory: str) -> bool:
    root = PurePosixPath(directory.strip("/"))
    return path == root or root in path.parents


def any_under(files: list[PurePosixPath], directory: str) -> bool:
    return any(is_under(f, directory) for f in files)
