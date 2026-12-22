"""Git submodules: .gitmodules plus the commit the superproject pins.

Only local git commands are run (no fetch). Version, in order:
1. the tag at the submodule checkout's HEAD (`git describe --exact-match`);
2. the gitlink commit recorded in the superproject index;
3. the version file of a known library (identity/known.py), when the
   project is not a git repository (e.g. an exported source tree).
"""

from __future__ import annotations

import re
import subprocess
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class Submodule:
    path: str
    url: str


def read_gitmodules(project_dir: Path) -> list[Submodule]:
    path = project_dir / ".gitmodules"
    if not path.is_file():
        return []
    modules, current = [], {}
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line.startswith("[submodule"):
            if current:
                modules.append(current)
            current = {}
        elif "=" in line:
            key, _, value = line.partition("=")
            current[key.strip()] = value.strip()
    if current:
        modules.append(current)
    return [
        Submodule(path=m["path"].strip("/"), url=m["url"])
        for m in modules
        if "path" in m and "url" in m
    ]


# cra-kit may be run on a tree received from someone else: repository-local
# configuration must not be able to start programs (fsmonitor, hooks).
_SAFE = ("-c", "core.fsmonitor=false", "-c", "core.hooksPath=/dev/null")


def _git(cwd: Path, *args: str) -> str | None:
    try:
        result = subprocess.run(
            ["git", *_SAFE, *args], cwd=cwd, capture_output=True, text=True, timeout=30, check=False
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    return result.stdout.strip() if result.returncode == 0 else None


def checkout_tag(project_dir: Path, sub: Submodule) -> str | None:
    checkout = project_dir / sub.path
    if not (checkout / ".git").exists():
        return None
    return _git(checkout, "describe", "--tags", "--exact-match", "HEAD")


def gitlink_commit(project_dir: Path, sub: Submodule) -> str | None:
    out = _git(project_dir, "ls-files", "--stage", "--", sub.path)
    for line in (out or "").splitlines():
        m = re.match(r"^160000 ([0-9a-f]{40}) \d+\t(.+)$", line)
        if m and m.group(2) == sub.path:
            return m.group(1)
    return None
