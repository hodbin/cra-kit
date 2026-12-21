"""Combine detected components with cra-components.yaml entries.

An entry matches a detected component when the names are equal (ignoring
case) or the detected component's directory lies inside the entry's `path`.
The entry is authoritative: its values win, detected values only fill gaps.
A detected PURL/CPE is kept only if the entry gives no identity of its own
and does not declare a different version (an identity derived for one
version must not be shown next to another). Build evidence is never lost,
and neither is any component: see `merge`.
"""

from __future__ import annotations

from pathlib import PurePosixPath

from cra_kit.detect.paths import any_under, is_under
from cra_kit.i18n import t
from cra_kit.model import Component, IdentitySource, Origin, Usage


def _match_key(entry: Component, found: Component) -> tuple[int, int] | None:
    """How specifically `entry` matches `found`; higher is more specific."""
    if entry.name.casefold() == found.name.casefold():
        return (2, 0)
    if entry.path and found.path and is_under(PurePosixPath(found.path), entry.path):
        return (1, len(PurePosixPath(entry.path.strip("/")).parts))
    return None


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
) -> tuple[list[Component], list[str]]:
    """Return the combined components and warnings for the user.

    `built_files` is None when there is no build output at all. Entries are
    matched against detected components only, never against each other, so
    the order of entries does not matter and no declared entry is lost. A
    detected component goes to its most specific matching entry. An entry
    matching several detected components keeps them all and warns.
    """
    owner: dict[int, int] = {}
    for di, found in enumerate(detected):
        keys = [(k, ei) for ei, e in enumerate(declared) if (k := _match_key(e, found))]
        if keys:
            owner[di] = max(keys)[1]

    result = [c for di, c in enumerate(detected) if di not in owner]
    warnings = []
    for ei, entry in enumerate(declared):
        matched = [detected[di] for di, e in owner.items() if e == ei]
        if len(matched) == 1:
            result.append(_combine(entry, matched[0], built_files))
            continue
        if matched:
            result.extend(matched)
            warnings.append(
                t(
                    "warn_entry_matches_several",
                    name=entry.name,
                    matched=", ".join(sorted(c.name for c in matched)),
                )
            )
        result.append(_combine(entry, None, built_files))
    return result, warnings
