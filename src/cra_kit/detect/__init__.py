"""Project type detection: a project directory becomes a Project."""

from __future__ import annotations

from pathlib import Path

from cra_kit.errors import CraKitError
from cra_kit.i18n import t
from cra_kit.model import Project


class DetectError(CraKitError):
    pass


def detect_project(
    project_dir: Path, build_dir: Path | None = None, west_manifest: Path | None = None
) -> Project:
    from cra_kit.detect import zephyr

    project_dir = Path(project_dir)
    if zephyr.is_zephyr_project(project_dir):
        return zephyr.detect(project_dir, build_dir=build_dir, west_manifest=west_manifest)
    raise DetectError(t("error_unknown_project", path=project_dir))
