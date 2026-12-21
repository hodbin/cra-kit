"""Makefile-based bare-metal projects.

Makefiles carry no machine-readable build model, so nothing is marked as
built. Submodules and known library copies are still detected; everything
else comes from cra-components.yaml.
"""

from __future__ import annotations

from pathlib import Path

from cra_kit.config import load_product
from cra_kit.detect.manifest import load_components
from cra_kit.detect.merge import merge
from cra_kit.detect.sources import source_components
from cra_kit.model import Project

MAKEFILES = ("GNUmakefile", "makefile", "Makefile")


def is_make_project(project_dir: Path) -> bool:
    return any((project_dir / name).is_file() for name in MAKEFILES)


def detect(project_dir: Path) -> Project:
    product = load_product(project_dir)
    declared = load_components(project_dir)
    components, warnings = merge(source_components(project_dir, None), declared, None)
    return Project("make", product, components, warnings)
