"""CMake projects (e.g. FreeRTOS): CMake File API reply as build evidence.

The customer creates `<build>/.cmake/api/v1/query/codemodel-v2` before
configuring; CMake then writes the reply. A source file counts as built when
it belongs to an executable target or to a target the executable depends on,
directly or not.
"""

from __future__ import annotations

import json
from pathlib import Path, PurePosixPath

from cra_kit.config import load_product
from cra_kit.detect.manifest import load_components
from cra_kit.detect.merge import merge
from cra_kit.detect.sources import source_components
from cra_kit.i18n import t
from cra_kit.model import Project


def is_cmake_project(project_dir: Path) -> bool:
    return (project_dir / "CMakeLists.txt").is_file()


def built_files(reply_dir: Path) -> list[PurePosixPath] | None:
    indexes = sorted(reply_dir.glob("index-*.json"))
    if not indexes:
        return None
    index = json.loads(indexes[-1].read_text(encoding="utf-8"))
    codemodel_ref = index.get("reply", {}).get("codemodel-v2")
    if not codemodel_ref:
        return None
    codemodel = json.loads((reply_dir / codemodel_ref["jsonFile"]).read_text(encoding="utf-8"))
    source_root = PurePosixPath(codemodel["paths"]["source"])

    targets = {}
    for config in codemodel.get("configurations", [])[:1]:
        for ref in config.get("targets", []):
            data = json.loads((reply_dir / ref["jsonFile"]).read_text(encoding="utf-8"))
            targets[ref["id"]] = data

    reachable: set[str] = set()
    pending = [tid for tid, t_ in targets.items() if t_.get("type") == "EXECUTABLE"]
    while pending:
        tid = pending.pop()
        if tid in reachable or tid not in targets:
            continue
        reachable.add(tid)
        pending.extend(d["id"] for d in targets[tid].get("dependencies", []))

    files = []
    for tid in sorted(reachable):
        for source in targets[tid].get("sources", []):
            path = PurePosixPath(source["path"])
            if path.is_absolute():
                if source_root not in path.parents:
                    continue  # outside the project
                path = path.relative_to(source_root)
            files.append(path)
    return files


def detect(project_dir: Path, build_dir: Path | None = None) -> Project:
    product = load_product(project_dir)
    declared = load_components(project_dir)
    reply_dir = (build_dir or project_dir / "build") / ".cmake" / "api" / "v1" / "reply"
    built = built_files(reply_dir)
    warnings = [] if built is not None else [t("warn_no_cmake_reply", path=reply_dir)]
    components = merge(source_components(project_dir, built), declared, built)
    return Project("cmake", product, components, warnings)
