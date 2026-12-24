"""OpenVEX 0.2.0 export of the decided records.

Only decisions the manufacturer made are exported; `not_assessed` records are
left out, because OpenVEX has no status for "nobody looked at it" and
`under_investigation` would be a statement the manufacturer did not make.
The output is validated against the official JSON schema in the tests.
"""

from __future__ import annotations

import hashlib
import json
import os
from datetime import UTC, datetime

from cra_kit import __version__
from cra_kit.i18n import t
from cra_kit.triage.file import NOT_ASSESSED, Triage, TriageError, listed_records

CONTEXT = "https://openvex.dev/ns/v0.2.0"


def _timestamp() -> str:
    epoch = os.environ.get("SOURCE_DATE_EPOCH")
    when = datetime.fromtimestamp(int(epoch), tz=UTC) if epoch else datetime.now(tz=UTC)
    return when.replace(microsecond=0).isoformat().replace("+00:00", "Z")


def to_openvex(vulns: dict, triage: Triage) -> dict:
    if not triage.author:
        raise TriageError(t("error_triage_author"))
    namespace = vulns.get("sbom", {}).get("document_namespace") or "urn:cra-kit:unknown-sbom"
    product_id = f"{namespace}#SPDXRef-Product"
    index = triage.index()
    statements = []
    for component, finding in listed_records(vulns):
        decision = index.get((component["name"], finding["id"]))
        if decision is None or decision["status"] == NOT_ASSESSED:
            continue
        identifiers = {}
        if component.get("purl"):
            identifiers["purl"] = component["purl"]
        if component.get("cpe"):
            identifiers["cpe23"] = component["cpe"]
        sub: dict = {"@id": f"{namespace}#{component.get('spdx_id') or component['name']}"}
        if identifiers:
            sub["identifiers"] = identifiers
        vulnerability: dict = {"name": finding["id"]}
        if finding.get("urls"):
            vulnerability["@id"] = finding["urls"][0]
        if finding.get("aliases"):
            vulnerability["aliases"] = finding["aliases"]
        statement: dict = {
            "vulnerability": vulnerability,
            "products": [{"@id": product_id, "subcomponents": [sub]}],
            "status": decision["status"],
        }
        for key in ("justification", "impact_statement", "action_statement", "status_notes"):
            if decision.get(key):
                statement[key] = decision[key]
        if decision.get("decided_on"):
            statement["timestamp"] = f"{decision['decided_on']}T00:00:00Z"
        statements.append(statement)
    digest = hashlib.sha256(json.dumps(statements, sort_keys=True).encode()).hexdigest()[:16]
    return {
        "@context": CONTEXT,
        "@id": f"{namespace}/vex-{digest}",
        "author": triage.author,
        "timestamp": _timestamp(),
        "version": 1,
        "tooling": f"cra-kit/{__version__}",
        "statements": statements,
    }
