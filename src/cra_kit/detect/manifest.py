"""cra-components.yaml: components that cannot be detected automatically.

Schema version 0; documented in schemas/cra-components.schema.json.
Every entry is shown in the SBOM; missing fields are reported as unknown,
never filled in.
"""

from __future__ import annotations

from pathlib import Path

import yaml

from cra_kit.errors import CraKitError
from cra_kit.i18n import t
from cra_kit.identity.purl import is_valid_purl
from cra_kit.model import Component, IdentitySource, Origin, Usage

MANIFEST_FILE = "cra-components.yaml"
SCHEMA_VERSION = 0
FIELDS = {
    "name",
    "version",
    "supplier",
    "path",
    "license",
    "download_location",
    "purl",
    "cpe",
    "comment",
}


class ManifestError(CraKitError):
    pass


def load_components(project_dir: Path) -> list[Component]:
    path = project_dir / MANIFEST_FILE
    if not path.is_file():
        return []

    def fail(detail: str) -> ManifestError:
        return ManifestError(t("error_components_invalid", path=path, detail=detail))

    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
    except yaml.YAMLError as exc:
        raise fail(str(exc)) from exc
    if not isinstance(data, dict) or data.get("schema_version") != SCHEMA_VERSION:
        raise fail(f"schema_version must be {SCHEMA_VERSION}")
    entries = data.get("components") or []
    if not isinstance(entries, list):
        raise fail("components must be a list")

    components = []
    for index, entry in enumerate(entries):
        where = f"components[{index}]"
        if not isinstance(entry, dict):
            raise fail(f"{where} must be a mapping")
        unknown = sorted(set(entry) - FIELDS)
        if unknown:
            raise fail(f"{where}: unknown field(s) {', '.join(unknown)}")
        for key, value in entry.items():
            if not isinstance(value, str) or not value.strip():
                # Unquoted YAML numbers such as 1.10 would silently become 1.1.
                raise fail(f"{where}.{key} must be a non-empty string (quote numbers)")
        if "name" not in entry:
            raise fail(f"{where}: field name is required")
        if "purl" in entry and not is_valid_purl(entry["purl"]):
            raise fail(f"{where}.purl is not a valid purl: {entry['purl']}")
        if "cpe" in entry and not entry["cpe"].startswith("cpe:2.3:"):
            raise fail(f"{where}.cpe must be a CPE 2.3 formatted string")
        supplier = entry.get("supplier")
        if supplier and not supplier.startswith(("Organization: ", "Person: ")):
            raise fail(f"{where}.supplier must start with 'Organization: ' or 'Person: '")
        has_identity = "purl" in entry or "cpe" in entry
        components.append(
            Component(
                name=entry["name"],
                version=entry.get("version"),
                supplier=supplier,
                download_location=entry.get("download_location"),
                license_declared=entry.get("license"),
                purl=entry.get("purl"),
                cpe=entry.get("cpe"),
                path=entry.get("path", "").strip("/") or None,
                comment=entry.get("comment"),
                origin=Origin.CRA_COMPONENTS,
                usage=Usage.USER_DECLARED,
                identity_source=(
                    IdentitySource.CRA_COMPONENTS if has_identity else IdentitySource.NONE
                ),
            )
        )
    return components
