"""CMake/FreeRTOS detection details: build evidence and git submodules."""

import shutil
import subprocess

from cra_kit.detect import detect_project

from helpers import FIXTURES, load_expected

FIXTURE = FIXTURES / "freertos-cmake-sample"


def copy_fixture(tmp_path, with_build=True):
    dst = tmp_path / "project"
    ignore = None if with_build else shutil.ignore_patterns("build")
    shutil.copytree(FIXTURE, dst, ignore=ignore)
    return dst


def git(cwd, *args):
    subprocess.run(
        ["git", "-c", "user.name=t", "-c", "user.email=t@example.invalid", *args],
        cwd=cwd,
        check=True,
        capture_output=True,
    )


def component(project, name):
    return next(c for c in project.components if c.name == name)


def test_without_build_output(tmp_path):
    project = detect_project(copy_fixture(tmp_path, with_build=False))
    assert project.to_dict() == load_expected("freertos-cmake-sample", "components-no-build.json")


def test_submodule_version_is_the_gitlink_commit(tmp_path):
    """In a git repository the superproject records the submodule commit."""
    root = copy_fixture(tmp_path)
    sha = "1234567890abcdef1234567890abcdef12345678"
    git(root, "init", "-q")
    git(root, "update-index", "--add", "--cacheinfo", f"160000,{sha},lib/FreeRTOS-Kernel")
    kernel = component(detect_project(root), "FreeRTOS-Kernel")
    assert kernel.version == sha
    assert kernel.purl == f"pkg:github/freertos/freertos-kernel@{sha}"
    assert kernel.download_location == f"git+https://github.com/FreeRTOS/FreeRTOS-Kernel.git@{sha}"
    assert str(kernel.origin) == "git-submodule"


def test_submodule_checkout_at_a_tag_uses_the_tag(tmp_path):
    root = copy_fixture(tmp_path)
    sub = root / "lib" / "FreeRTOS-Kernel"
    git(sub, "init", "-q")
    git(sub, "add", "-A")
    git(sub, "commit", "-q", "-m", "kernel")
    git(sub, "tag", "V11.1.0")
    sha = subprocess.run(
        ["git", "rev-parse", "HEAD"], cwd=sub, check=True, capture_output=True, text=True
    ).stdout.strip()
    git(root, "init", "-q")
    git(root, "update-index", "--add", "--cacheinfo", f"160000,{sha},lib/FreeRTOS-Kernel")
    kernel = component(detect_project(root), "FreeRTOS-Kernel")
    assert kernel.version == "V11.1.0"
    assert kernel.purl == "pkg:github/freertos/freertos-kernel@V11.1.0"


def test_only_sources_linked_into_an_executable_count_as_built(tmp_path):
    """A library target that no executable links is not build evidence."""
    root = copy_fixture(tmp_path)
    reply = root / "build" / ".cmake" / "api" / "v1" / "reply"
    firmware = next(reply.glob("target-firmware-*.json"))
    text = firmware.read_text()
    firmware.write_text(text.replace('"lwip::@', '"not-linked::@'))
    lwip = component(detect_project(root), "lwip")
    assert str(lwip.usage) == "declared-unverified"


def test_built_files_nobody_claims_are_reported(tmp_path):
    """Sources outside the project or under the build directory (e.g. FetchContent)
    cannot be attributed to a component; the user is told instead of silence."""
    root = copy_fixture(tmp_path)
    reply = root / "build" / ".cmake" / "api" / "v1" / "reply"
    lwip = next(reply.glob("target-lwip-*.json"))
    lwip.write_text(
        lwip.read_text().replace(
            '"third_party/lwip/src/core/init.c"', '"/opt/sdk/vendor-x/src/x.c"'
        )
    )
    kernel = next(reply.glob("target-freertos_kernel-*.json"))
    kernel.write_text(
        kernel.read_text().replace(
            '"lib/FreeRTOS-Kernel/tasks.c"', '"/work/build/_deps/kernel-src/tasks.c"'
        )
    )
    project = detect_project(root)
    text = "\n".join(project.warnings)
    assert "/opt/sdk/vendor-x/src" in text
    assert "_deps/kernel-src" in text


def test_generated_object_files_are_not_reported_as_unattributed(tmp_path):
    """CMake lists the object files of OBJECT libraries as generated sources of
    the consuming target (seen with the real FreeRTOS-Kernel V11.1.0 build)."""
    import json

    root = copy_fixture(tmp_path)
    reply = root / "build" / ".cmake" / "api" / "v1" / "reply"
    firmware = next(reply.glob("target-firmware-*.json"))
    data = json.loads(firmware.read_text())
    data["sources"].append(
        {
            "path": "/work/build/CMakeFiles/port.dir/port.c.o",
            "isGenerated": True,
            "sourceGroupIndex": 0,
        }
    )
    firmware.write_text(json.dumps(data))
    assert detect_project(root).warnings == []


def test_credentials_in_a_submodule_url_never_reach_the_sbom(tmp_path):
    """A token embedded in .gitmodules must not be copied into a document
    that is handed to customers and authorities."""
    from typer.testing import CliRunner

    from cra_kit.cli import app

    root = copy_fixture(tmp_path)
    gitmodules = root / ".gitmodules"
    gitmodules.write_text(
        gitmodules.read_text().replace(
            "https://github.com/", "https://oauth2:glpat-SECRETTOKEN@git.example.com/"
        )
    )
    out = tmp_path / "o.spdx.json"
    result = CliRunner().invoke(app, ["sbom", str(root), "-o", str(out)])
    assert result.exit_code == 0, result.output
    text = out.read_text()
    assert "SECRETTOKEN" not in text and "oauth2" not in text
    assert "git.example.com/FreeRTOS/FreeRTOS-Kernel" in text
