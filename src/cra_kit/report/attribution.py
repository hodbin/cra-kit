"""Who to credit for each vulnerability record."""

from __future__ import annotations

import re
from functools import cache
from importlib import resources

import yaml


@cache
def osv_sources() -> dict[str, dict]:
    text = resources.files(__package__).joinpath("osv_sources.yaml").read_text("utf-8")
    return yaml.safe_load(text)


def osv_record_ids(finding: dict) -> list[str]:
    """The OSV record ids a finding came from, from its osv.dev URLs."""
    return [
        m.group(1)
        for u in finding.get("urls", [])
        if (m := re.match(r"^https://osv\.dev/vulnerability/(.+)$", u))
    ]


def osv_attribution(record_id: str) -> dict | None:
    prefix = record_id.split("-", 1)[0]
    return osv_sources().get(prefix)
