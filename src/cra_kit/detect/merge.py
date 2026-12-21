"""Combine detected components with cra-components.yaml entries.

An entry matches a detected component when the names are equal (ignoring
case) or the detected component's directory lies inside the entry's `path`.
The entry is authoritative: its values win, detected values only fill gaps.
A detected PURL/CPE is kept only if the entry gives no identity of its own
and does not declare a different version (an identity derived for one
version must not be shown next to another). Build evidence is never lost.
"""

from __future__ import annotations

from pathlib import PurePosixPath

from cra_kit.detect.paths import any_under, is_under
from cra_kit.model import Component, IdentitySource, Origin, Usage


def _matches(entry: Component, found: Component) -> bool:
    if entry.name.casefold() == found.name.casefold():
        return True
    return bool(entry.path and found.path and is_under(PurePosixPath(found.path), entry.path))


def _combine(
    entry: Component, base: Component | None, built_files: list[PurePosixPath] | None
) -> Component:
    def pick(attr: str):
        value = getattr(entry, attr)
        return value if value is not None or base is None else getattr(base, attr)

    if entry.purl or entry.cpe:
        purl, cpe, identity = entry.purl, entry.cpe, IdentitySource.CRA_COMPONENTS
    elif base is not None and entry.version in (None, base.version):
        purl, cpe, identity = base.purl, base.cpe, base.identity_source
    else:
        purl, cpe, identity = None, None, IdentitySource.NONE

    built = (base is not None and base.usage == Usage.BUILT) or bool(
        built_files and entry.path and any_under(built_files, entry.path)
    )
    return Component(
        name=entry.name,
        version=pick("version"),
        supplier=pick("supplier"),
        download_location=pick("download_location"),
        license_declared=pick("license_declared"),
        purl=purl,
        cpe=cpe,
        path=pick("path"),
        comment=entry.comment,
        origin=Origin.CRA_COMPONENTS,
        usage=Usage.BUILT if built else Usage.USER_DECLARED,
        identity_source=identity,
    )


def merge(
    detected: list[Component],
    declared: list[Component],
    built_files: list[PurePosixPath] | None,
) -> list[Component]:
    """`built_files` is None when there is no build output at all."""
    result = list(detected)
    for entry in declared:
        matched = [c for c in result if _matches(entry, c)]
        for c in matched:
            result.remove(c)
        base = matched[0] if len(matched) == 1 else None
        result.append(_combine(entry, base, built_files))
    return result
