"""Project -> SPDX 2.3 JSON, through the spdx-tools model and writer.

Output is deterministic: `created` comes from SOURCE_DATE_EPOCH when set, and
the document namespace is derived from the content, not from a random UUID.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
from datetime import UTC, datetime
from pathlib import Path

from spdx_tools.common.spdx_licensing import spdx_licensing
from spdx_tools.spdx.model import (
    Actor,
    ActorType,
    CreationInfo,
    Document,
    ExternalPackageRef,
    ExternalPackageRefCategory,
    ExtractedLicensingInfo,
    Package,
    PackagePurpose,
    Relationship,
    RelationshipType,
    SpdxNoAssertion,
)
from spdx_tools.spdx.validation.document_validator import validate_full_spdx_document
from spdx_tools.spdx.writer.json.json_writer import write_document_to_file

from cra_kit import __version__
from cra_kit.errors import CraKitError
from cra_kit.i18n import t
from cra_kit.model import Component, Project

NAMESPACE_PREFIX = "https://spdx.org/spdxdocs/cra-kit"
ROOT_ID = "SPDXRef-Product"
_LICENSE_REF = re.compile(r"LicenseRef-[A-Za-z0-9.\-]+")


def creation_time() -> datetime:
    epoch = os.environ.get("SOURCE_DATE_EPOCH")
    if epoch:
        return datetime.fromtimestamp(int(epoch), tz=UTC)
    return datetime.now(tz=UTC).replace(microsecond=0)


def _actor(value: str | None) -> Actor | SpdxNoAssertion:
    if not value:
        return SpdxNoAssertion()
    kind, _, name = value.partition(": ")
    actor_type = {"Organization": ActorType.ORGANIZATION, "Person": ActorType.PERSON}[kind]
    return Actor(actor_type, name)


def _spdx_id(name: str, used: set[str]) -> str:
    base = "SPDXRef-Package-" + (re.sub(r"[^A-Za-z0-9.\-]+", "-", name).strip("-") or "unnamed")
    spdx_id, n = base, 2
    while spdx_id in used:
        spdx_id, n = f"{base}-{n}", n + 1
    used.add(spdx_id)
    return spdx_id


def _comment(component: Component) -> str:
    fields = [
        f"cra-kit:origin={component.origin}",
        f"cra-kit:usage={component.usage}",
        f"cra-kit:identity-source={component.identity_source}",
    ]
    if component.cpe_from_table:
        fields.append("cra-kit:cpe-source=table")
    if component.version is None:
        fields.append("cra-kit:version=unknown")
    text = " ".join(fields)
    return f"{text}\n{component.comment}" if component.comment else text


def _package(component: Component, spdx_id: str) -> Package:
    refs = []
    if component.purl:
        refs.append(
            ExternalPackageRef(ExternalPackageRefCategory.PACKAGE_MANAGER, "purl", component.purl)
        )
    if component.cpe:
        refs.append(
            ExternalPackageRef(ExternalPackageRefCategory.SECURITY, "cpe23Type", component.cpe)
        )
    license_declared = (
        spdx_licensing.parse(component.license_declared)
        if component.license_declared
        else SpdxNoAssertion()
    )
    return Package(
        spdx_id=spdx_id,
        name=component.name,
        version=component.version,
        download_location=component.download_location or SpdxNoAssertion(),
        supplier=_actor(component.supplier),
        files_analyzed=False,
        license_concluded=SpdxNoAssertion(),
        license_declared=license_declared,
        copyright_text=SpdxNoAssertion(),
        external_references=refs,
        comment=_comment(component),
    )


def _namespace(project: Project) -> str:
    digest = hashlib.sha256(
        json.dumps(project.to_dict(), sort_keys=True).encode("utf-8")
    ).hexdigest()[:16]
    slug = re.sub(r"[^A-Za-z0-9.\-]+", "-", f"{project.product.name}-{project.product.version}")
    return f"{NAMESPACE_PREFIX}/{slug}-{digest}"


def build_document(project: Project) -> Document:
    product = project.product
    root = Package(
        spdx_id=ROOT_ID,
        name=product.name,
        version=product.version,
        download_location=SpdxNoAssertion(),
        supplier=Actor(ActorType.ORGANIZATION, product.manufacturer),
        files_analyzed=False,
        license_concluded=SpdxNoAssertion(),
        license_declared=SpdxNoAssertion(),
        copyright_text=SpdxNoAssertion(),
        primary_package_purpose=PackagePurpose.FIRMWARE,
    )
    used = {ROOT_ID}
    packages = [root]
    relationships = [Relationship("SPDXRef-DOCUMENT", RelationshipType.DESCRIBES, ROOT_ID)]
    for component in project.components:
        package = _package(component, _spdx_id(component.name, used))
        packages.append(package)
        relationships.append(Relationship(ROOT_ID, RelationshipType.CONTAINS, package.spdx_id))

    license_refs = sorted(
        {ref for c in project.components for ref in _LICENSE_REF.findall(c.license_declared or "")}
    )
    extracted = [
        ExtractedLicensingInfo(
            license_id=ref,
            extracted_text="License text not provided; declared in cra-components.yaml.",
        )
        for ref in license_refs
    ]

    creation_info = CreationInfo(
        spdx_version="SPDX-2.3",
        spdx_id="SPDXRef-DOCUMENT",
        name=f"{product.name}-{product.version}-sbom",
        document_namespace=_namespace(project),
        creators=[Actor(ActorType.TOOL, f"cra-kit-{__version__}")],
        created=creation_time(),
    )
    return Document(
        creation_info,
        packages=packages,
        relationships=relationships,
        extracted_licensing_info=extracted,
    )


class SbomError(CraKitError):
    pass


def check_valid(project: Project) -> Document:
    """The SPDX document, or an error naming the component value that would make it
    invalid. Values cra-kit detects are well-formed, so a problem comes from
    cra-components.yaml."""
    document = build_document(project)
    problems = validate_full_spdx_document(document)
    if problems:
        names = {p.spdx_id: p.name for p in document.packages}
        lines = []
        for problem in problems:
            ctx = problem.context
            name = names.get(ctx.parent_id) or names.get(ctx.spdx_id) or "?"
            line = f"{name}: {' '.join(problem.validation_message.split())}"
            if line not in lines:
                lines.append(line)
        raise SbomError(t("error_sbom_invalid", details="; ".join(lines)))
    return document


def write_spdx_json(project: Project, path: Path) -> None:
    write_document_to_file(check_valid(project), str(path), validate=False)
