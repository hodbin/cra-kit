"""Neutral internal model shared by detectors and writers."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import StrEnum


class Origin(StrEnum):
    """Where cra-kit learned about the component."""

    WEST_SPDX = "west-spdx"
    WEST_MANIFEST = "west-manifest"
    CRA_COMPONENTS = "cra-components"
    GIT_SUBMODULE = "git-submodule"
    COPIED_SOURCE = "copied-source"


class Usage(StrEnum):
    """What is known about the component being part of the firmware."""

    BUILT = "built"  # build output shows files of it were compiled
    DECLARED_UNVERIFIED = "declared-unverified"  # in a manifest, no build evidence
    USER_DECLARED = "user-declared"  # only in cra-components.yaml


class IdentitySource(StrEnum):
    """Where the PURL/CPE came from."""

    WEST_SPDX = "west-spdx"
    CRA_COMPONENTS = "cra-components"
    DERIVED = "derived"
    NONE = "none"


@dataclass(frozen=True)
class Product:
    name: str
    version: str
    manufacturer: str

    def to_dict(self) -> dict:
        return {"name": self.name, "version": self.version, "manufacturer": self.manufacturer}


@dataclass
class Component:
    name: str
    origin: Origin
    usage: Usage
    identity_source: IdentitySource
    version: str | None = None
    supplier: str | None = None  # SPDX actor, e.g. "Organization: Arm Limited"
    download_location: str | None = None
    license_declared: str | None = None  # SPDX license expression
    purl: str | None = None
    cpe: str | None = None
    path: str | None = None  # project-relative directory of the component, if known
    comment: str | None = None  # free text from cra-components.yaml
    cpe_from_table: bool = False  # CPE added from identity/cpe.py, not declared

    def to_dict(self) -> dict:
        return {
            "name": self.name,
            "version": self.version,
            "supplier": self.supplier,
            "download_location": self.download_location,
            "license_declared": self.license_declared,
            "purl": self.purl,
            "cpe": self.cpe,
            "origin": str(self.origin),
            "usage": str(self.usage),
            "identity_source": str(self.identity_source),
        }


@dataclass
class Project:
    project_type: str
    product: Product
    components: list[Component]
    warnings: list[str] = field(default_factory=list)

    def __post_init__(self) -> None:
        self.components.sort(key=lambda c: (c.name.casefold(), c.name))

    def to_dict(self) -> dict:
        return {
            "product": self.product.to_dict(),
            "components": [c.to_dict() for c in self.components],
        }
