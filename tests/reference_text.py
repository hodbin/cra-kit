"""Test-time access to the official texts in docs/reference/.

Used to check that every citation in the questionnaire points at an element
that exists and that its quote occurs verbatim in that element. Not part of
the installed package (which does not ship docs/reference).
"""

from __future__ import annotations

import re
import xml.etree.ElementTree as ET
from functools import cache
from pathlib import Path

REFERENCE = Path(__file__).parents[1] / "docs" / "reference"
XHTML = {
    "cra": REFERENCE / "cra-regulation-2024-2847-en.xhtml",
    "ir": REFERENCE / "implementing-regulation-2025-2392-en.xhtml",
}
GUIDANCE = REFERENCE / "commission-guidance-C-2026-6013-en.txt"


def normalize(text: str) -> str:
    """Letters and digits only, lower case: ignores layout, quotes and hyphenation."""
    return re.sub(r"[^0-9a-z]", "", text.lower())


@cache
def _elements(source: str) -> dict[str, str]:
    root = ET.parse(XHTML[source]).getroot()
    return {e.get("id"): normalize("".join(e.itertext())) for e in root.iter() if e.get("id")}


@cache
def _guidance_lines() -> list[str]:
    return GUIDANCE.read_text(encoding="utf-8").splitlines()


def _guidance_point(n: int) -> str:
    lines = _guidance_lines()
    starts = [i for i, line in enumerate(lines) if line.strip() == f"{n}."]
    if not starts:
        return ""
    start = starts[-1]
    end = next(
        (i for i in range(start + 1, len(lines)) if lines[i].strip() == f"{n + 1}."), len(lines)
    )
    return normalize("\n".join(lines[start:end]))


def element_text(source: str, element: str) -> str | None:
    if source == "guidance":
        m = re.fullmatch(r"point (\d+)", element)
        if m:
            return _guidance_point(int(m.group(1))) or None
        if re.fullmatch(r"section \d+(\.\d+)*", element):
            return normalize("\n".join(_guidance_lines()))
        return None
    return _elements(source).get(element)
