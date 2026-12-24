"""Directories that look like third-party code but that cra-kit cannot
identify: starting points for cra-components.yaml (`cra-kit init`).

A candidate is a directory directly under a conventional container
(third_party, vendor, Middlewares, ...) that holds C/C++ sources and is not
already covered by a detected component (git submodule, known library).
Nothing is guessed about it: no version, no origin.
"""

from __future__ import annotations

import os
from pathlib import Path, PurePosixPath

from cra_kit.detect.paths import is_under
from cra_kit.detect.sources import source_components
from cra_kit.identity.known import SKIP_DIRS

CONTAINERS = {
    "third_party", "thirdparty", "third-party", "3rdparty", "vendor", "vendors", "external",
    "extern", "ext", "deps", "lib", "libs", "libraries", "middleware", "middlewares", "drivers",
    "components", "modules", "contrib",
}  # fmt: skip
SOURCE_SUFFIXES = (".c", ".h", ".cc", ".cpp", ".cxx", ".hpp", ".s", ".S")
MAX_DEPTH = 5


def _has_sources(directory: Path) -> bool:
    for _, dirnames, filenames in os.walk(directory):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        if any(name.endswith(SOURCE_SUFFIXES) for name in filenames):
            return True
    return False


def find_candidates(project_dir: Path, covered: list[str] | None = None) -> list[str]:
    """Project-relative paths of candidate directories, sorted.
    `covered` are paths that need no entry (default: what cra-kit detects)."""
    if covered is None:
        covered = [c.path for c in source_components(project_dir, None) if c.path]
    candidates: list[str] = []

    def is_covered(rel: str) -> bool:
        path = PurePosixPath(rel)
        return any(is_under(path, c) or is_under(PurePosixPath(c), rel) for c in covered)

    def walk(directory: Path, depth: int) -> None:
        if depth > MAX_DEPTH:
            return
        for child in sorted(p for p in directory.iterdir() if p.is_dir()):
            if child.name in SKIP_DIRS or child.name.startswith("."):
                continue
            rel = child.relative_to(project_dir).as_posix()
            if directory.name.lower() in CONTAINERS and directory != project_dir:
                if not is_covered(rel) and _has_sources(child):
                    candidates.append(rel)
                continue  # a candidate or covered component is not searched further
            walk(child, depth + 1)

    walk(project_dir, 0)
    return sorted(candidates)
