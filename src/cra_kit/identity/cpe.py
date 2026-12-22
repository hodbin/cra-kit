"""Reviewed table of CPE names for libraries that carry no CPE of their own.

Every entry was checked against the NVD CPE dictionary (CPE API 2.0); the
responses are kept in tests/data/nvd-cpe-evidence/. Libraries without a
dictionary entry (CMSIS-Core, STM32 HAL drivers) are deliberately absent.
A CPE is added only when the component has a release version, never for a
commit id, and never replaces a CPE the component already has.
"""

from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import dataclass

from cra_kit.model import Component, IdentitySource

_COMMIT = re.compile(r"^[0-9a-f]{40}$")
# A release version usable as a CPE version component; "2.2.0 (patched)" is not.
_CPE_VERSION = re.compile(r"^[A-Za-z0-9._+~-]+$")


def _strip_v(version: str) -> str:
    return version[1:] if version[:1] in ("v", "V") and version[1:2].isdigit() else version


@dataclass(frozen=True)
class CpeEntry:
    part: str
    vendor: str
    product: str
    version: Callable[[str], str] = str

    def name(self, version: str) -> str:
        v = self.version(version).replace(":", "\\:")
        return f"cpe:2.3:{self.part}:{self.vendor}:{self.product}:{v}:*:*:*:*:*:*:*"


CPE_TABLE = {
    # NVD dictionary: cpe:2.3:o:amazon:freertos:11.1.0 (versions without "V").
    "freertos-kernel": CpeEntry("o", "amazon", "freertos", _strip_v),
    "lwip": CpeEntry("a", "lwip_project", "lwip"),
    "cjson": CpeEntry("a", "davegamble", "cjson", _strip_v),
}


def table_cpe(component: Component) -> str | None:
    entry = CPE_TABLE.get(component.name.casefold())
    version = component.version
    if entry is None or not version or _COMMIT.match(version):
        return None
    if not _CPE_VERSION.match(version):
        return None
    return entry.name(version)


def apply_cpe_table(components: list[Component]) -> None:
    for component in components:
        if component.cpe:
            continue
        cpe = table_cpe(component)
        if cpe:
            component.cpe = cpe
            component.cpe_from_table = True
            if component.identity_source == IdentitySource.NONE:
                component.identity_source = IdentitySource.DERIVED
