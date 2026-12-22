"""Components of an SPDX 2.x JSON SBOM (cra-kit's own or another tool's)."""

from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path

from cra_kit.errors import CraKitError
from cra_kit.i18n import t
from cra_kit.vulns.model import Target


class SbomInputError(CraKitError):
    pass


_USAGE = re.compile(r"cra-kit:usage=(\S+)")
_IDENTITY = re.compile(r"cra-kit:identity-source=(\S+)")


def read_sbom(path: Path) -> tuple[dict, list[Target]]:
    raw = path.read_bytes()
    try:
        doc = json.loads(raw)
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise SbomInputError(t("error_not_spdx", path=path)) from exc
    if not isinstance(doc, dict) or not str(doc.get("spdxVersion", "")).startswith("SPDX-2."):
        raise SbomInputError(t("error_not_spdx", path=path))
    described = {
        r["relatedSpdxElement"]
        for r in doc.get("relationships", [])
        if r.get("spdxElementId") == "SPDXRef-DOCUMENT" and r.get("relationshipType") == "DESCRIBES"
    } | set(doc.get("documentDescribes", []))
    packages = doc.get("packages", [])
    root = next((p for p in packages if p["SPDXID"] in described), None)

    targets = []
    for pkg in packages:
        if pkg["SPDXID"] in described:
            continue
        refs = {r["referenceType"]: r["referenceLocator"] for r in pkg.get("externalRefs", [])}
        usage = _USAGE.search(pkg.get("comment", ""))
        identity = _IDENTITY.search(pkg.get("comment", ""))
        location = pkg.get("downloadLocation")
        targets.append(
            Target(
                spdx_id=pkg["SPDXID"],
                name=pkg["name"],
                version=pkg.get("versionInfo"),
                purl=refs.get("purl"),
                cpe=refs.get("cpe23Type"),
                download_location=None if location in (None, "NOASSERTION", "NONE") else location,
                usage=usage.group(1) if usage else None,
                identity_source=identity.group(1) if identity else None,
            )
        )
    info = {
        "file": path.name,
        "sha256": hashlib.sha256(raw).hexdigest(),
        "document_namespace": doc.get("documentNamespace"),
        "product": {"name": root.get("name"), "version": root.get("versionInfo")} if root else None,
    }
    return info, targets
