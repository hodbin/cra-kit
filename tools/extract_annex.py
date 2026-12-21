"""Text blocks of an element of an EUR-Lex XHTML (Regulation (EU) 2024/2847 etc.).

Text is copied verbatim; only layout (paragraph and table-row breaks) is
reconstructed. Produced docs/reference/cra-annex-*-en.md and is used by the
tests to locate a quote in the exact point a citation names.

Usage: python3 -I tools/extract_annex.py <xhtml> <element-id> <out.txt>
"""

from __future__ import annotations

import sys
import xml.etree.ElementTree as ET
from functools import cache
from pathlib import Path

NS = "{http://www.w3.org/1999/xhtml}"


@cache
def _tree(path: Path):
    root = ET.parse(path).getroot()
    parent = {c: p for p in root.iter() for c in p}
    return root, parent


def blocks(path: Path, element_id: str) -> list[str]:
    root, parent = _tree(Path(path))
    node = next(e for e in root.iter() if e.get("id") == element_id)

    def text(e):
        return " ".join("".join(e.itertext()).split())

    def nested_tables(tr, stop):
        out, n = [], parent.get(tr)
        while n is not None and n is not stop:
            if n.tag == NS + "table":
                out.append(n)
            n = parent.get(n)
        return out

    lines: list[str] = []

    def walk(e):
        tag = e.tag.replace(NS, "")
        if tag == "table":
            rows = [tr for tr in e.iter(NS + "tr") if not nested_tables(tr, e)]
            for tr in rows:
                prefix = []
                for td in tr:
                    if td.tag not in (NS + "td", NS + "th"):
                        continue
                    if td.find(".//" + NS + "table") is not None:
                        start = len(lines)
                        for c in td:
                            walk(c)
                        if prefix and len(lines) > start:
                            lines[start] = " ".join([*prefix, lines[start]])
                            prefix = []
                    else:
                        t = text(td)
                        if t:
                            prefix.append(t)
                if prefix:
                    lines.append(" ".join(prefix))
            return
        if tag in ("p", "span"):
            t = text(e)
            if t:
                lines.append(t)
            return
        for c in e:
            walk(c)

    walk(node)
    return lines


if __name__ == "__main__":
    src, element, out = sys.argv[1:4]
    result = blocks(Path(src), element)
    Path(out).write_text("\n\n".join(result) + "\n", encoding="utf-8")
    print(element, len(result), "blocks")
