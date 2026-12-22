"""Zephyr projects: resolved west manifest and `west spdx` output.

With build output (`<build>/spdx/`), a module is listed only if the build
compiled at least one of its files (`zephyr.spdx`); its identity comes from
`modules-deps.spdx`, which west takes from each module's `zephyr/module.yml`,
see `_modules_from_build`. Works with Zephyr 3.7 (LTS) and 4.x output.
Without build output, every project of the resolved
manifest is listed as declared but unverified, with a PURL derived from its
URL and revision.
"""

from __future__ import annotations

import re
from pathlib import Path, PurePosixPath

import yaml

from cra_kit.config import load_product
from cra_kit.detect import spdx_tagvalue
from cra_kit.detect.manifest import load_components
from cra_kit.detect.merge import merge
from cra_kit.errors import CraKitError
from cra_kit.i18n import t
from cra_kit.identity.purl import git_purl, normalize_git_url
from cra_kit.model import Component, IdentitySource, Origin, Project, Usage

RESOLVED_MANIFEST = "west-resolved.yml"


class ZephyrError(CraKitError):
    pass


_FIND_ZEPHYR = re.compile(r"find_package\s*\(\s*Zephyr\b", re.IGNORECASE)


def is_zephyr_project(project_dir: Path, build_dir: Path | None = None) -> bool:
    """West manifest repositories, and applications that only use Zephyr:
    workspace and freestanding applications have no west.yml of their own."""
    if (project_dir / "west.yml").is_file() or (project_dir / RESOLVED_MANIFEST).is_file():
        return True
    if ((build_dir or project_dir / "build") / "spdx" / "zephyr.spdx").is_file():
        return True
    cmakelists = project_dir / "CMakeLists.txt"
    return cmakelists.is_file() and bool(
        _FIND_ZEPHYR.search(cmakelists.read_text(encoding="utf-8", errors="replace"))
    )


def detect(
    project_dir: Path, build_dir: Path | None = None, west_manifest: Path | None = None
) -> Project:
    product = load_product(project_dir)
    declared = load_components(project_dir)
    spdx_dir = (build_dir or project_dir / "build") / "spdx"
    warnings: list[str] = []

    if (spdx_dir / "modules-deps.spdx").is_file() and (spdx_dir / "zephyr.spdx").is_file():
        modules = _modules_from_build(spdx_dir)
        built_files: list[PurePosixPath] | None = _app_files(spdx_dir)
        if not _includes_analyzed(spdx_dir):
            warnings.append(t("warn_no_analyze_includes", path=spdx_dir))
    else:
        built_files = None
        manifest = west_manifest or project_dir / RESOLVED_MANIFEST
        if not manifest.is_file():
            raise ZephyrError(t("error_manifest_missing"))
        modules = _modules_from_manifest(manifest)
        warnings.append(t("warn_no_build", path=spdx_dir))

    components, merge_warnings = merge(modules, declared, built_files)
    return Project(
        project_type="zephyr",
        product=product,
        components=components,
        warnings=warnings + merge_warnings,
    )


# Zephyr 3.7 writes its own PURL with the host name as type
# ("pkg:github.com/..."); the PURL types are "github", "gitlab", "bitbucket".
_HOST_PURL_TYPES = {
    "pkg:github.com/": "pkg:github/",
    "pkg:gitlab.com/": "pkg:gitlab/",
    "pkg:bitbucket.org/": "pkg:bitbucket/",
}


def normalize_west_purl(purl: str | None) -> str | None:
    if purl is None:
        return None
    for wrong, right in _HOST_PURL_TYPES.items():
        if purl.startswith(wrong):
            return right + purl.removeprefix(wrong)
    return purl


def _modules_from_build(spdx_dir: Path) -> list[Component]:
    """Modules with at least one compiled file.

    Version and download location come from the '-sources' package (the
    pinned revision). Any non-empty version, supplier, PURL or CPE on the
    matching '-deps' package (taken by west from the module's module.yml,
    and in Zephyr 4.x also the release version) takes precedence. Zephyr 3.7
    has no 'zephyr-deps' package, so Zephyr itself comes from 'zephyr-sources'.
    """
    sources = spdx_tagvalue.read(spdx_dir / "zephyr.spdx")
    deps = {
        pkg.name.removesuffix("-deps"): pkg
        for pkg in spdx_tagvalue.read(spdx_dir / "modules-deps.spdx").packages.values()
    }

    components = []
    for src in sources.packages.values():
        if not sources.contained_files(src.spdx_id):
            continue
        name = src.name.removesuffix("-sources")
        dep = deps.get(name)
        version = (dep and dep.version) or src.version
        supplier = (dep and dep.supplier) or src.supplier
        if dep and (dep.purl or dep.cpe):
            purl, cpe = dep.purl, dep.cpe
        else:
            purl, cpe = src.purl, src.cpe
        purl = normalize_west_purl(purl)
        if purl and _names_fetch_location(purl, src.download_location):
            # west built this PURL from the git remote; nothing declares it public.
            identity = IdentitySource.DERIVED
        else:
            identity = IdentitySource.WEST_SPDX if (purl or cpe) else IdentitySource.NONE
        components.append(
            Component(
                name=name,
                version=version,
                supplier=supplier,
                download_location=src.download_location,
                purl=purl,
                cpe=cpe,
                origin=Origin.WEST_SPDX,
                usage=Usage.BUILT,
                identity_source=identity,
            )
        )
    return components


def _repo_of(text: str | None) -> str | None:
    """'host-or-type/owner/repo' in lower case, from a PURL or a git download location."""
    m = re.search(r"(?:pkg:|://)([^/@\s]+)/([^/@\s]+)/([^/@?#\s]+)", text or "")
    if not m:
        return None
    host = m.group(1).lower().removesuffix(".com").removesuffix(".org")
    return f"{host}/{m.group(2).lower()}/{m.group(3).lower().removesuffix('.git')}"


def _names_fetch_location(purl: str, download_location: str | None) -> bool:
    """True when the PURL names the repository the code was fetched from. Such a
    PURL is what west derives on its own; a module.yml that maps a Zephyr fork to
    its upstream project (mbedtls -> Mbed-TLS/mbedtls) names another repository."""
    return download_location is None or _repo_of(purl) == _repo_of(download_location)


def _includes_analyzed(spdx_dir: Path) -> bool:
    """`west spdx --analyze-includes` lists headers; without it, modules used
    only through headers (e.g. CMSIS) have no files and would be missed."""
    files = spdx_tagvalue.read(spdx_dir / "zephyr.spdx").files.values()
    return any(name.endswith((".h", ".hpp", ".hh")) for name in files)


def _app_files(spdx_dir: Path) -> list[PurePosixPath]:
    app = spdx_dir / "app.spdx"
    if not app.is_file():
        return []
    return [
        PurePosixPath(name.removeprefix("./")) for name in spdx_tagvalue.read(app).files.values()
    ]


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
                download_location=(
                    f"git+{normalize_git_url(url) or url}@{revision}" if url else None
                ),
                purl=purl,
                origin=Origin.WEST_MANIFEST,
                usage=Usage.DECLARED_UNVERIFIED,
                identity_source=IdentitySource.DERIVED if purl else IdentitySource.NONE,
            )
        )
    return components
