"""Test-time access to the official texts in docs/reference/.

`cited_text` returns the text of exactly the location a citation's `ref`
names (an article paragraph, an annex point or sub-point, a guidance
point), so a quote is only accepted where the label says it is. Not part of
the installed package (which does not ship docs/reference).
"""

from __future__ import annotations

import importlib.util
import re
import xml.etree.ElementTree as ET
from functools import cache
from pathlib import Path

ROOT = Path(__file__).parents[1]
REFERENCE = ROOT / "docs" / "reference"
XHTML = {
    "cra": REFERENCE / "cra-regulation-2024-2847-en.xhtml",
    "ir": REFERENCE / "implementing-regulation-2025-2392-en.xhtml",
}
GUIDANCE = REFERENCE / "commission-guidance-C-2026-6013-en.txt"

_spec = importlib.util.spec_from_file_location("extract_annex", ROOT / "tools" / "extract_annex.py")
extract_annex = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(extract_annex)


def normalize(text: str) -> str:
    """Letters and digits only, lower case: ignores layout, quotes and hyphenation."""
    return re.sub(r"[^0-9a-z]", "", text.lower())


@cache
def element_ids(source: str) -> frozenset[str]:
    root = ET.parse(XHTML[source]).getroot()
    return frozenset(e.get("id") for e in root.iter() if e.get("id"))


@cache
def _blocks(source: str, element: str) -> tuple[str, ...]:
    return tuple(extract_annex.blocks(XHTML[source], element))


@cache
def annex_points(source: str, element: str) -> dict[str, str]:
    """Map 'Annex I, Part II(1)', 'Annex II, 8(a)', 'Annex III, Class I, 13', ... to text."""
    annex = element.removeprefix("anx_")
    part = cls = point = None
    points: dict[str, list[str]] = {f"Annex {annex}": []}
    current = None
    for b in _blocks(source, element):
        points[f"Annex {annex}"].append(b)
        if m := re.match(r"^Part (I{1,3})\b", b):
            part, point, current = m.group(1), None, None
            continue
        if m := re.fullmatch(r"Class (I{1,2})", b):
            cls, point, current = m.group(1), None, None
            continue
        num = re.match(r"^\((\d+)\)(\s|$)", b) or re.match(r"^(\d+)\.(\s|$)", b)
        letter = re.match(r"^\(([a-z])\)\s", b)
        if num:
            point = num.group(1)
            current = _label(annex, part, cls, point, None)
        elif letter and point:
            current = _label(annex, part, cls, point, letter.group(1))
        if current:
            points.setdefault(current, []).append(b)
    return {k: normalize(" ".join(v)) for k, v in points.items()}


def _label(annex, part, cls, point, sub) -> str:
    sub = f"({sub})" if sub else ""
    if annex == "I":
        return f"Annex I, Part {part}({point}){sub}"
    if annex == "III":
        return f"Annex III, Class {cls}, {point}"
    if annex == "IV":
        return f"Annex IV, {point}"
    return f"Annex {annex}, {point}{sub}"


@cache
def _guidance_lines() -> tuple[str, ...]:
    return tuple(GUIDANCE.read_text(encoding="utf-8").splitlines())


def _guidance_point(n: int) -> str | None:
    lines = _guidance_lines()
    starts = [i for i, line in enumerate(lines) if line.strip() == f"{n}."]
    if not starts:
        return None
    start = starts[-1]
    end = next(
        (i for i in range(start + 1, len(lines)) if lines[i].strip() == f"{n + 1}."), len(lines)
    )
    return normalize("\n".join(lines[start:end]))


def _paragraph_id(article: int, paragraph: int) -> str:
    return f"{article:03d}.{paragraph:03d}"


def cited_text(citation) -> str | None:
    """Text of the location named by citation.ref, or None if the ref and the
    element disagree or the location does not exist."""
    source, ref, element = citation.source, citation.ref, citation.element
    if source == "guidance":
        m = re.fullmatch(r"point (\d+)", element)
        if not m or not re.search(rf"\bpoints? {m.group(1)}\b", ref):
            return None
        return _guidance_point(int(m.group(1)))

    if element.startswith("anx_"):
        label = re.sub(r"\s+", " ", ref).strip()
        return annex_points(source, element).get(label)

    m = re.search(r"Art\. (\d+)\((\d+)\)(?:\([a-z]\))?(?:-\((\d+)\))?$", ref) or re.search(
        r"Art\. (\d+)$", ref
    )
    if not m:
        return None
    article = int(m.group(1))
    paragraphs = []
    if m.lastindex and m.lastindex >= 2 and m.group(2):
        first = int(m.group(2))
        last = int(m.group(3)) if m.lastindex >= 3 and m.group(3) else first
        paragraphs = list(range(first, last + 1))

    if re.fullmatch(r"\d{3}\.\d{3}", element):
        if [_paragraph_id(article, p) for p in paragraphs] != [element]:
            return None
        return normalize(" ".join(_blocks(source, element)))
    if element != f"art_{article}":
        return None
    if not paragraphs:
        return normalize(" ".join(_blocks(source, element)))
    ids = element_ids(source)
    texts = []
    for p in paragraphs:
        pid = _paragraph_id(article, p)
        if pid in ids:
            texts.append(" ".join(_blocks(source, pid)))
        else:  # numbered points without ids, e.g. the definitions in Article 3
            blocks = _blocks(source, element)
            hit = [b for b in blocks if re.match(rf"^\(?{p}[.)]\s", b)]
            if not hit:
                return None
            texts.append(hit[0])
    return normalize(" ".join(texts))
