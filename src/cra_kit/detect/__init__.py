"""Project type detection: a project directory becomes a Project.

Order matters: a Zephyr application also has a CMakeLists.txt.
"""

from __future__ import annotations

from pathlib import Path

from cra_kit.errors import CraKitError
from cra_kit.i18n import t
from cra_kit.identity.cpe import apply_cpe_table
from cra_kit.identity.purl import strip_credentials
from cra_kit.model import Project


class DetectError(CraKitError):
    pass


def project_type(project_dir: Path, build_dir: Path | None = None) -> str | None:
    from cra_kit.detect import cmake, make, zephyr

    if zephyr.is_zephyr_project(project_dir, build_dir):
        return "zephyr"
    if cmake.is_cmake_project(project_dir):
        return "cmake"
    if make.is_make_project(project_dir):
        return "make"
    return None


def detect_project(
    project_dir: Path, build_dir: Path | None = None, west_manifest: Path | None = None
) -> Project:
    from cra_kit.detect import cmake, make, zephyr

    project_dir = Path(project_dir)
    if zephyr.is_zephyr_project(project_dir, build_dir):
        project = zephyr.detect(project_dir, build_dir=build_dir, west_manifest=west_manifest)
    elif cmake.is_cmake_project(project_dir):
        project = cmake.detect(project_dir, build_dir=build_dir)
    elif make.is_make_project(project_dir):
        project = make.detect(project_dir)
    else:
        raise DetectError(t("error_unknown_project", path=project_dir))
    apply_cpe_table(project.components)
    for component in project.components:
        component.download_location = strip_credentials(component.download_location)
    return project
