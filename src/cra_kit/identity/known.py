"""Reviewed table of embedded C libraries whose version can be read from a
source file, and a scan that finds copies of them in a project tree.

Each entry names the file (relative to the library's root directory) that
carries the version. Only libraries listed here are detected; everything
else must be declared in cra-components.yaml.
"""

from __future__ import annotations

import os
import re
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

SKIP_DIRS = {".git", "build", ".venv", "node_modules", "__pycache__"}


def _quoted(macro: str) -> Callable[[str], str | None]:
    pattern = re.compile(rf'#define\s+{macro}\s+"([^"]+)"')

    def parse(text: str) -> str | None:
        m = pattern.search(text)
        return m.group(1) if m else None

    return parse


def _numbers(*macros: str, base: int = 10, hex_prefix: bool = False) -> Callable[[str], str | None]:
    number = r"\(?\s*(0x[0-9A-Fa-f]+|\d+)U?\s*\)?" if hex_prefix else r"\(?\s*(\d+)U?\s*\)?"
    patterns = [re.compile(rf"#define\s+{m}\s+{number}") for m in macros]

    def parse(text: str) -> str | None:
        parts = []
        for p in patterns:
            m = p.search(text)
            if not m:
                return None
            parts.append(str(int(m.group(1), 16 if m.group(1).startswith("0x") else base)))
        return ".".join(parts)

    return parse


@dataclass(frozen=True)
class KnownLibrary:
    name: str
    version_files: tuple[str, ...]  # relative to the library root
    parse: Callable[[str], str | None]


KNOWN_LIBRARIES = (
    KnownLibrary("FreeRTOS-Kernel", ("include/task.h",), _quoted("tskKERNEL_VERSION_NUMBER")),
    KnownLibrary(
        "lwip",
        ("src/include/lwip/init.h",),
        _numbers("LWIP_VERSION_MAJOR", "LWIP_VERSION_MINOR", "LWIP_VERSION_REVISION"),
    ),
    KnownLibrary(
        "CMSIS-Core",
        # CMSIS_5/6 layout; STM32CubeMX projects copy only Include/.
        ("Core/Include/cmsis_version.h", "Include/cmsis_version.h"),
        _numbers("__CM_CMSIS_VERSION_MAIN", "__CM_CMSIS_VERSION_SUB"),
    ),
    KnownLibrary(
        "stm32f4xx-hal-driver",
        ("Src/stm32f4xx_hal.c",),
        _numbers(
            "__STM32F4xx_HAL_VERSION_MAIN",
            "__STM32F4xx_HAL_VERSION_SUB1",
            "__STM32F4xx_HAL_VERSION_SUB2",
            hex_prefix=True,
        ),
    ),
)


@dataclass(frozen=True)
class FoundLibrary:
    library: KnownLibrary
    root: str  # project-relative POSIX path of the library directory
    version: str | None


def scan(project_dir: Path) -> list[FoundLibrary]:
    """Copies of known libraries. A library is reported only when its version
    macro is present: a file name alone (any project may have include/task.h)
    identifies nothing. Matches of one library nested inside another match of
    the same library (CMSIS ships Include/ inside Core/'s parent) collapse to
    the outermost root."""
    hits: dict[tuple[str, str], FoundLibrary] = {}
    for dirpath, dirnames, filenames in os.walk(project_dir):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
        rel_dir = Path(dirpath).relative_to(project_dir).as_posix()
        for filename in filenames:
            rel = filename if rel_dir == "." else f"{rel_dir}/{filename}"
            for lib in KNOWN_LIBRARIES:
                for version_file in lib.version_files:
                    suffix = "/" + version_file
                    if not rel.endswith(suffix):
                        continue
                    text = (Path(dirpath) / filename).read_text(encoding="utf-8", errors="replace")
                    version = lib.parse(text)
                    if version is None:
                        continue
                    root = rel.removesuffix(suffix)
                    hits.setdefault((lib.name, root), FoundLibrary(lib, root, version))

    found = []
    for (name, root), hit in sorted(hits.items(), key=lambda kv: (kv[0][0], len(kv[0][1]))):
        nested = any(
            other.library.name == name and (root + "/").startswith(other.root + "/")
            for other in found
        )
        if not nested:
            found.append(hit)
    return sorted(found, key=lambda f: f.root)
