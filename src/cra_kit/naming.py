"""File names derived from user-supplied product names."""

from __future__ import annotations

import re


def file_stem(*parts: str | None) -> str:
    """A safe file-name stem: no path separators, spaces or shell-unfriendly characters."""
    text = "-".join(p for p in parts if p)
    return re.sub(r"[^A-Za-z0-9._-]+", "-", text).strip("-.") or "cra-kit"
