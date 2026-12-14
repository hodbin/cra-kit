"""Helpers shared by tests."""

from __future__ import annotations

import json
from pathlib import Path

TESTS = Path(__file__).parent
FIXTURES = TESTS / "fixtures"
EXPECTED = TESTS / "expected"


def load_expected(project: str, name: str = "components.json") -> dict:
    data = json.loads((EXPECTED / project / name).read_text(encoding="utf-8"))
    data.pop("_comment", None)
    return data
