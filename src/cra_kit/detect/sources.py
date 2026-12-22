"""Third-party code inside a source tree: git submodules and copies of
known libraries. Shared by the CMake and Makefile detectors."""

from __future__ import annotations

from pathlib import Path, PurePosixPath

from cra_kit.detect.gitmodules import checkout_tag, gitlink_commit, read_gitmodules
from cra_kit.detect.paths import any_under, is_under
from cra_kit.identity.known import scan
from cra_kit.identity.purl import generic_purl, git_purl, normalize_git_url
from cra_kit.model import Component, IdentitySource, Origin, Usage


def _usage(path: str, built_files: list[PurePosixPath] | None) -> Usage:
    if built_files is not None and any_under(built_files, path):
        return Usage.BUILT
    return Usage.DECLARED_UNVERIFIED


def source_components(
    project_dir: Path, built_files: list[PurePosixPath] | None
) -> list[Component]:
    found = scan(project_dir)
    components = []
    sub_paths = []
    for sub in read_gitmodules(project_dir):
        sub_paths.append(sub.path)
        lib = next((f for f in found if is_under(PurePosixPath(f.root), sub.path)), None)
        version = (
            checkout_tag(project_dir, sub)
            or gitlink_commit(project_dir, sub)
            or (lib.version if lib else None)
        )
        purl = git_purl(sub.url, version) if version else None
        url = normalize_git_url(sub.url)
        download = None
        if url:
            download = f"git+{url}@{version}" if version else f"git+{url}"
        components.append(
            Component(
                name=lib.library.name if lib else PurePosixPath(sub.path).name,
                version=version,
                download_location=download,
                purl=purl,
                path=sub.path,
                origin=Origin.GIT_SUBMODULE,
                usage=_usage(sub.path, built_files),
                identity_source=IdentitySource.DERIVED if purl else IdentitySource.NONE,
            )
        )

    for lib in found:
        if any(is_under(PurePosixPath(lib.root), p) for p in sub_paths):
            continue
        purl = generic_purl(lib.library.name.lower(), lib.version) if lib.version else None
        components.append(
            Component(
                name=lib.library.name,
                version=lib.version,
                purl=purl,
                path=lib.root,
                origin=Origin.COPIED_SOURCE,
                usage=_usage(lib.root, built_files),
                identity_source=IdentitySource.DERIVED if purl else IdentitySource.NONE,
            )
        )
    return components
