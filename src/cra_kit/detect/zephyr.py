"""Zephyr projects: resolved west manifest and `west spdx` output.

With build output (`<build>/spdx/`), a module is listed only if the build
compiled at least one of its files, and its identity (version, PURL, CPE) is
taken verbatim from `modules-deps.spdx`, which west takes from each module's
`zephyr/module.yml`. Without build output, every project of the resolved
manifest is listed as declared but unverified, with a PURL derived from its
URL and revision.
"""

from __future__ import annotations

from pathlib import Path, PurePosixPath

import yaml

from cra_kit.config import load_product
from cra_kit.detect import spdx_tagvalue
from cra_kit.detect.manifest import load_components
from cra_kit.errors import CraKitError
from cra_kit.i18n import t
from cra_kit.identity.purl import git_purl
from cra_kit.model import Component, IdentitySource, Origin, Project, Usage

RESOLVED_MANIFEST = "west-resolved.yml"


class ZephyrError(CraKitError):
    pass


def is_zephyr_project(project_dir: Path) -> bool:
    return (project_dir / "west.yml").is_file() or (project_dir / RESOLVED_MANIFEST).is_file()


def detect(
    project_dir: Path, build_dir: Path | None = None, west_manifest: Path | None = None
) -> Project:
    product = load_product(project_dir)
    declared = load_components(project_dir)
    spdx_dir = (build_dir or project_dir / "build") / "spdx"
    warnings: list[str] = []

    if (spdx_dir / "modules-deps.spdx").is_file() and (spdx_dir / "zephyr.spdx").is_file():
        modules = _modules_from_build(spdx_dir)
        built_files = _app_files(spdx_dir)
        for component in declared:
            if component.path and _any_under(built_files, component.path):
                component.usage = Usage.BUILT
    else:
        manifest = west_manifest or project_dir / RESOLVED_MANIFEST
        if not manifest.is_file():
            raise ZephyrError(t("error_manifest_missing"))
        modules = _modules_from_manifest(manifest)
        warnings.append(t("warn_no_build", path=spdx_dir))

    return Project(
        project_type="zephyr",
        product=product,
        components=_merge(modules, declared),
        warnings=warnings,
    )


def _modules_from_build(spdx_dir: Path) -> list[Component]:
    deps = spdx_tagvalue.read(spdx_dir / "modules-deps.spdx")
    sources = spdx_tagvalue.read(spdx_dir / "zephyr.spdx")

    built = {
        pkg.name.removesuffix("-sources")
        for pkg in sources.packages.values()
        if sources.contained_files(pkg.spdx_id)
    }
    components = []
    for pkg in deps.packages.values():
        name = pkg.name.removesuffix("-deps")
        if name not in built:
            continue
        has_identity = bool(pkg.purl or pkg.cpe)
        components.append(
            Component(
                name=name,
                version=pkg.version,
                supplier=pkg.supplier,
                download_location=pkg.download_location,
                purl=pkg.purl,
                cpe=pkg.cpe,
                origin=Origin.WEST_SPDX,
                usage=Usage.BUILT,
                identity_source=IdentitySource.WEST_SPDX if has_identity else IdentitySource.NONE,
            )
        )
    return components


def _app_files(spdx_dir: Path) -> list[PurePosixPath]:
    app = spdx_dir / "app.spdx"
    if not app.is_file():
        return []
    return [
        PurePosixPath(name.removeprefix("./")) for name in spdx_tagvalue.read(app).files.values()
    ]


def _any_under(files: list[PurePosixPath], directory: str) -> bool:
    root = PurePosixPath(directory.strip("/"))
    return any(f == root or root in f.parents for f in files)


def _modules_from_manifest(path: Path) -> list[Component]:
    data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    manifest = data.get("manifest", {})
    remotes = {r["name"]: r["url-base"].rstrip("/") for r in manifest.get("remotes", [])}
    default_remote = manifest.get("defaults", {}).get("remote")

    components = []
    for project in manifest.get("projects", []):
        name = project["name"]
        revision = str(project.get("revision", "master"))
        url = project.get("url")
        if not url:
            remote = project.get("remote", default_remote)
            if remote in remotes:
                url = f"{remotes[remote]}/{project.get('repo-path', name)}"
        purl = git_purl(url, revision) if url else None
        components.append(
            Component(
                name=name,
                version=revision,
                download_location=f"git+{url}@{revision}" if url else None,
                purl=purl,
                origin=Origin.WEST_MANIFEST,
                usage=Usage.DECLARED_UNVERIFIED,
                identity_source=IdentitySource.DERIVED if purl else IdentitySource.NONE,
            )
        )
    return components


def _merge(detected: list[Component], declared: list[Component]) -> list[Component]:
    """A cra-components.yaml entry with the same name overrides detected values."""
    by_name = {c.name.casefold(): c for c in detected}
    result = list(detected)
    for entry in declared:
        found = by_name.get(entry.name.casefold())
        if found is None:
            result.append(entry)
            continue
        for attr in ("version", "supplier", "download_location", "license_declared", "path"):
            if getattr(entry, attr) is not None:
                setattr(found, attr, getattr(entry, attr))
        if entry.purl or entry.cpe:
            found.purl, found.cpe = entry.purl, entry.cpe
            found.identity_source = IdentitySource.CRA_COMPONENTS
    return result
