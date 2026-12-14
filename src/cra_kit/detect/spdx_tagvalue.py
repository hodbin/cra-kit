"""Minimal reader for the SPDX 2.x tag-value documents written by `west spdx`.

Only packages, file names and relationships are read. spdx-tools' full parser
is used for our own output, but it parses every file's license expression and
takes seconds per hundred files, which does not scale to real Zephyr builds.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

from cra_kit.errors import CraKitError
from cra_kit.i18n import t


class TagValueError(CraKitError):
    pass


@dataclass
class TVPackage:
    spdx_id: str
    name: str
    version: str | None = None
    supplier: str | None = None
    download_location: str | None = None
    purl: str | None = None
    cpe: str | None = None


@dataclass
class TVDocument:
    packages: dict[str, TVPackage] = field(default_factory=dict)
    files: dict[str, str] = field(default_factory=dict)  # SPDXID -> FileName
    relationships: list[tuple[str, str, str]] = field(default_factory=list)

    def contained_files(self, package_id: str) -> list[str]:
        return [
            self.files[b]
            for a, rel, b in self.relationships
            if a == package_id and rel == "CONTAINS" and b in self.files
        ]


def _none_if_noassertion(value: str) -> str | None:
    return None if value in ("NOASSERTION", "NONE", "") else value


def _pairs(text: str):
    """Yield (tag, value) pairs; <text>...</text> values may span lines."""
    lines = iter(text.splitlines())
    for line in lines:
        if not line.strip() or line.startswith("#") or ":" not in line:
            continue
        tag, _, value = line.partition(":")
        value = value.strip()
        if value.startswith("<text>"):
            buf = [value]
            while "</text>" not in buf[-1]:
                buf.append(next(lines, "</text>"))
            value = "\n".join(buf).removeprefix("<text>").split("</text>")[0]
        yield tag.strip(), value


def read(path: Path) -> TVDocument:
    doc = TVDocument()
    package: TVPackage | None = None  # package whose fields are being read
    owner: str | None = None  # last package seen; files after it belong to it
    pending_name: tuple[str, str] | None = None  # ("package"|"file", name)
    pairs = _pairs(path.read_text(encoding="utf-8"))
    first = next(pairs, (None, None))
    if first[0] != "SPDXVersion" or not first[1].startswith("SPDX-2."):
        raise TagValueError(t("error_spdx_version", path=path, found=first[1] or "?"))
    for tag, value in pairs:
        if tag == "PackageName":
            pending_name, package = ("package", value), None
        elif tag == "FileName":
            pending_name, package = ("file", value), None
        elif tag == "SPDXID" and pending_name:
            kind, name = pending_name
            pending_name = None
            if kind == "package":
                package = doc.packages[value] = TVPackage(spdx_id=value, name=name)
                owner = value
            else:
                doc.files[value] = name
                if owner is not None:
                    # Tag-value: a file following a package is contained in it.
                    doc.relationships.append((owner, "CONTAINS", value))
        elif tag == "Relationship":
            parts = value.split()
            if len(parts) == 3:
                doc.relationships.append((parts[0], parts[1], parts[2]))
        elif package is not None:
            if tag == "PackageVersion":
                package.version = _none_if_noassertion(value)
            elif tag == "PackageSupplier":
                package.supplier = _none_if_noassertion(value)
            elif tag == "PackageDownloadLocation":
                package.download_location = _none_if_noassertion(value)
            elif tag == "ExternalRef":
                parts = value.split()
                if len(parts) == 3 and parts[1] == "purl" and package.purl is None:
                    package.purl = parts[2]
                elif len(parts) == 3 and parts[1] == "cpe23Type" and package.cpe is None:
                    package.cpe = parts[2]
    return doc
