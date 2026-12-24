"""Project -> CycloneDX 1.6 JSON.

The same content as the SPDX output, for tools that read CycloneDX. The
component values are first checked with the SPDX validation used for the
SPDX output, so both formats refuse the same bad input. `cra-kit vulns` and
`cra-kit report` read the SPDX file. Output is validated against the
official CycloneDX schema in the tests.
"""

from __future__ import annotations

import json
import re
import uuid
from pathlib import Path

from cra_kit import __version__
from cra_kit.model import Component, Project
from cra_kit.sbom.spdx import _namespace, check_valid, creation_time

SPEC_VERSION = "1.6"
ROOT_REF = "product"


def _ref(name: str, used: set[str]) -> str:
    base = "component-" + (re.sub(r"[^A-Za-z0-9.\-]+", "-", name).strip("-") or "unnamed")
    ref, n = base, 2
    while ref in used:
        ref, n = f"{base}-{n}", n + 1
    used.add(ref)
    return ref


def _org(actor: str | None) -> dict | None:
    return {"name": actor.partition(": ")[2]} if actor else None


def _component(c: Component, ref: str) -> dict:
    out: dict = {"type": "library", "bom-ref": ref, "name": c.name}
    if c.version:
        out["version"] = c.version
    if c.supplier:
        out["supplier"] = _org(c.supplier)
    if c.comment:
        out["description"] = c.comment
    if c.license_declared:
        out["licenses"] = [{"expression": c.license_declared}]
    if c.cpe:
        out["cpe"] = c.cpe
    if c.purl:
        out["purl"] = c.purl
    if c.download_location:
        kind = "vcs" if c.download_location.startswith("git+") else "distribution"
        out["externalReferences"] = [{"type": kind, "url": c.download_location}]
    properties = {
        "cra-kit:origin": str(c.origin),
        "cra-kit:usage": str(c.usage),
        "cra-kit:identity-source": str(c.identity_source),
    }
    if c.cpe_from_table:
        properties["cra-kit:cpe-source"] = "table"
    if c.version is None:
        properties["cra-kit:version"] = "unknown"
    out["properties"] = [{"name": k, "value": v} for k, v in properties.items()]
    return out


def build_bom(project: Project) -> dict:
    product = project.product
    used: set[str] = {ROOT_REF}
    components = [_component(c, _ref(c.name, used)) for c in project.components]
    return {
        "bomFormat": "CycloneDX",
        "specVersion": SPEC_VERSION,
        "serialNumber": f"urn:uuid:{uuid.uuid5(uuid.NAMESPACE_URL, _namespace(project))}",
        "version": 1,
        "metadata": {
            "timestamp": creation_time().isoformat().replace("+00:00", "Z"),
            "tools": {
                "components": [{"type": "application", "name": "cra-kit", "version": __version__}]
            },
            "manufacturer": {"name": product.manufacturer},
            "component": {
                "type": "firmware",
                "bom-ref": ROOT_REF,
                "name": product.name,
                "version": product.version,
                "supplier": {"name": product.manufacturer},
            },
        },
        "components": components,
        "dependencies": [{"ref": ROOT_REF, "dependsOn": [c["bom-ref"] for c in components]}],
    }


def write_cyclonedx_json(project: Project, path: Path) -> None:
    check_valid(project)
    text = json.dumps(build_bom(project), indent=2, ensure_ascii=False)
    path.write_text(text + "\n", encoding="utf-8")
