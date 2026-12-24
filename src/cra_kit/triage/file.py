"""The triage file (cra-triage.yaml).

One decision per (component, record id). Statuses and justifications are
those of OpenVEX 0.2.0, plus `not_assessed` for records nobody has looked at
yet (never exported). The rules for required fields follow the OpenVEX
specification: `not_affected` needs a justification or an impact_statement,
`affected` needs an action_statement.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

import yaml

from cra_kit.errors import CraKitError
from cra_kit.i18n import t

FORMAT = "cra-kit-triage"
NOT_ASSESSED = "not_assessed"
VEX_STATUSES = ("under_investigation", "not_affected", "affected", "fixed")
STATUSES = (NOT_ASSESSED, *VEX_STATUSES)
JUSTIFICATIONS = (
    "component_not_present",
    "vulnerable_code_not_present",
    "vulnerable_code_not_in_execute_path",
    "vulnerable_code_cannot_be_controlled_by_adversary",
    "inline_mitigations_already_exist",
)
FIELDS = {
    "id",
    "component",
    "status",
    "justification",
    "impact_statement",
    "action_statement",
    "status_notes",
    "decided_by",
    "decided_on",
    "info",  # written by cra-kit to help the reader; ignored on load
}


class TriageError(CraKitError):
    pass


@dataclass
class Triage:
    author: str | None = None
    product: dict | None = None
    decisions: list[dict] = field(default_factory=list)

    def index(self) -> dict[tuple[str, str], dict]:
        return {(d["component"], d["id"]): d for d in self.decisions}


@dataclass
class Applied:
    counts: dict[str, int]
    by_key: dict[tuple[str, str], dict]
    stale: list[dict]  # decisions for records the lookup does not list

    def decision(self, component: str, record_id: str) -> dict | None:
        return self.by_key.get((component, record_id))


def load(path: Path) -> Triage:
    def fail(detail: str) -> TriageError:
        return TriageError(t("error_triage_invalid", path=path, detail=detail))

    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    except yaml.YAMLError as exc:
        raise TriageError(t("error_yaml", path=path, detail=" ".join(str(exc).split()))) from exc
    if not isinstance(data, dict) or data.get("format") != FORMAT:
        raise fail(f"format must be {FORMAT}")
    decisions = data.get("decisions") or []
    if not isinstance(decisions, list):
        raise fail("decisions must be a list")
    seen = set()
    for n, d in enumerate(decisions):
        where = f"decisions[{n}]"
        if not isinstance(d, dict) or not d.get("id") or not d.get("component"):
            raise fail(f"{where} needs id and component")
        where = f"{d['component']} {d['id']}"
        unknown = sorted(set(d) - FIELDS)
        if unknown:
            raise fail(f"{where}: unknown field(s) {', '.join(unknown)}")
        key = (str(d["component"]), str(d["id"]))
        if key in seen:
            raise fail(f"{where}: decided twice")
        seen.add(key)
        status = d.get("status")
        if status not in STATUSES:
            raise fail(f"{where}: status must be one of {', '.join(STATUSES)}")
        justification = d.get("justification")
        if justification is not None and justification not in JUSTIFICATIONS:
            raise fail(f"{where}: justification must be one of {', '.join(JUSTIFICATIONS)}")
        if status == "not_affected" and not (justification or d.get("impact_statement")):
            raise fail(f"{where}: not_affected needs a justification or an impact_statement")
        if status == "affected" and not d.get("action_statement"):
            raise fail(f"{where}: affected needs an action_statement")
    product = data.get("product")
    return Triage(
        author=data.get("author") or None,
        product=product if isinstance(product, dict) else None,
        decisions=decisions,
    )


def listed_records(vulns: dict) -> list[tuple[dict, dict]]:
    """(component, finding) for every record the lookup lists."""
    return [(c, f) for c in vulns.get("components", []) for f in c.get("findings", [])]


def apply(vulns: dict, triage: Triage) -> Applied:
    index = triage.index()
    counts = dict.fromkeys(STATUSES, 0)
    listed = set()
    for component, finding in listed_records(vulns):
        key = (component["name"], finding["id"])
        listed.add(key)
        decision = index.get(key)
        counts[decision["status"] if decision else NOT_ASSESSED] += 1
    stale = [d for key, d in index.items() if key not in listed]
    return Applied(counts, index, stale)


def _info(finding: dict) -> dict:
    scores = [
        f"{c['base_score']} ({c['type']})"
        for c in finding.get("cvss", [])
        if c.get("base_score") is not None
    ]
    summary = " ".join((finding.get("summary") or "").split())
    return {
        "summary": summary[:300],
        "cvss": ", ".join(scores) or None,
        "url": (finding.get("urls") or [None])[0],
    }


def sync(vulns: dict, triage: Triage) -> Triage:
    """Add a `not_assessed` entry for every listed record that has none.
    Existing decisions are kept as they are, including stale ones."""
    index = triage.index()
    decisions = list(triage.decisions)
    for component, finding in listed_records(vulns):
        key = (component["name"], finding["id"])
        if key in index:
            index[key]["info"] = _info(finding)
        else:
            decisions.append(
                {
                    "id": finding["id"],
                    "component": component["name"],
                    "status": NOT_ASSESSED,
                    "info": _info(finding),
                }
            )
    product = triage.product or vulns.get("sbom", {}).get("product")
    return Triage(author=triage.author, product=product, decisions=decisions)


HEADER = """\
# cra-kit triage file: your decision for each vulnerability record the lookup lists.
# status: not_assessed | under_investigation | not_affected | affected | fixed
# not_affected needs `justification` (component_not_present, vulnerable_code_not_present,
#   vulnerable_code_not_in_execute_path, vulnerable_code_cannot_be_controlled_by_adversary,
#   inline_mitigations_already_exist) or an `impact_statement`.
# affected needs an `action_statement`. Optional: status_notes, decided_by, decided_on.
# `info` is filled in by cra-kit for reading only. Re-run `cra-kit triage` after a new lookup.
"""


def save(path: Path, triage: Triage) -> None:
    data = {
        "format": FORMAT,
        "author": triage.author,
        "product": triage.product,
        "decisions": triage.decisions,
    }
    text = yaml.safe_dump(data, allow_unicode=True, sort_keys=False, width=100)
    path.write_text(HEADER + text, encoding="utf-8")
