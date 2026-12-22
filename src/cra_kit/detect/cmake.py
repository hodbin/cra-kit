"""CMake projects (e.g. FreeRTOS): CMake File API reply as build evidence.

The customer creates `<build>/.cmake/api/v1/query/codemodel-v2` before
configuring; CMake then writes the reply. A source file counts as built when
it belongs to an executable target or to a target the executable depends on,
directly or not.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path, PurePosixPath

from cra_kit.config import load_product
from cra_kit.detect.manifest import load_components
from cra_kit.detect.merge import merge
from cra_kit.detect.sources import source_components
from cra_kit.i18n import t
from cra_kit.model import Project


def is_cmake_project(project_dir: Path) -> bool:
    return (project_dir / "CMakeLists.txt").is_file()


@dataclass
class BuildEvidence:
    files: list[PurePosixPath]  # project-relative, attributable to the source tree
    unattributed: list[str]  # directories of built files outside it or in the build dir


def read_reply(reply_dir: Path) -> BuildEvidence | None:
    indexes = sorted(reply_dir.glob("index-*.json"))
    if not indexes:
        return None
    index = json.loads(indexes[-1].read_text(encoding="utf-8"))
    codemodel_ref = index.get("reply", {}).get("codemodel-v2")
    if not codemodel_ref:
        return None
    codemodel = json.loads((reply_dir / codemodel_ref["jsonFile"]).read_text(encoding="utf-8"))
    source_root = PurePosixPath(codemodel["paths"]["source"])
    build_root = PurePosixPath(codemodel["paths"]["build"])

    targets = {}
    for config in codemodel.get("configurations", [])[:1]:
        for ref in config.get("targets", []):
            targets[ref["id"]] = json.loads((reply_dir / ref["jsonFile"]).read_text("utf-8"))

    reachable: set[str] = set()
    pending = [tid for tid, target in targets.items() if target.get("type") == "EXECUTABLE"]
    while pending:
        tid = pending.pop()
        if tid in reachable or tid not in targets:
            continue
        reachable.add(tid)
        pending.extend(d["id"] for d in targets[tid].get("dependencies", []))

    files: list[PurePosixPath] = []
    unattributed: set[str] = set()
    for tid in sorted(reachable):
        for source in targets[tid].get("sources", []):
            if source.get("isGenerated"):
                continue  # object files of OBJECT libraries, generated code: not third-party
            path = PurePosixPath(source["path"])
            absolute = path if path.is_absolute() else source_root / path
            if build_root == absolute or build_root in absolute.parents:
                # Generated or fetched (FetchContent) code: the tree scan skips build/.
                parts = absolute.relative_to(build_root).parent.parts[:2]
                unattributed.add("/".join(("<build>", *parts)))
            elif source_root in absolute.parents:
                files.append(absolute.relative_to(source_root))
            else:
                unattributed.add(str(absolute.parent))
    return BuildEvidence(files, sorted(unattributed))


def detect(project_dir: Path, build_dir: Path | None = None) -> Project:
    product = load_product(project_dir)
    declared = load_components(project_dir)
    reply_dir = (build_dir or project_dir / "build") / ".cmake" / "api" / "v1" / "reply"
    evidence = read_reply(reply_dir)
    built = evidence.files if evidence else None
    warnings = []
    if evidence is None:
        warnings.append(t("warn_no_cmake_reply", path=reply_dir))
    elif evidence.unattributed:
        warnings.append(t("warn_unattributed_built_files", dirs=", ".join(evidence.unattributed)))
    components, merge_warnings = merge(source_components(project_dir, built), declared, built)
    return Project("cmake", product, components, warnings + merge_warnings)
