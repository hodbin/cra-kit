"""Component detection against hand-written expected outputs."""

import shutil

from cra_kit.detect import detect_project

from helpers import FIXTURES, load_expected


def test_zephyr_with_build_output():
    project = detect_project(FIXTURES / "zephyr-sample")
    assert project.to_dict() == load_expected("zephyr-sample")


def test_zephyr_without_build_output(tmp_path):
    src = FIXTURES / "zephyr-sample"
    dst = tmp_path / "zephyr-sample"
    shutil.copytree(src, dst, ignore=shutil.ignore_patterns("build"))
    project = detect_project(dst)
    assert project.to_dict() == load_expected("zephyr-sample", "components-manifest-only.json")


def test_zephyr_littlefs_fetched_but_not_built_is_not_listed():
    names = {c.name for c in detect_project(FIXTURES / "zephyr-sample").components}
    assert "littlefs" not in names


def test_freertos_cmake():
    project = detect_project(FIXTURES / "freertos-cmake-sample")
    assert project.to_dict() == load_expected("freertos-cmake-sample")


def test_baremetal_make():
    project = detect_project(FIXTURES / "baremetal-make-sample")
    assert project.to_dict() == load_expected("baremetal-make-sample")


ZEPHYR_4X_DEPS = """SPDXVersion: SPDX-2.3
SPDXID: SPDXRef-DOCUMENT

PackageName: zephyr-deps
SPDXID: SPDXRef-zephyr-deps
PackageDownloadLocation: git+https://github.com/zephyrproject-rtos/zephyr@aaaa
PackageVersion: 4.5.0
PackageSupplier: Organization: The Zephyr Project
ExternalRef: PACKAGE-MANAGER purl pkg:github/zephyrproject-rtos/zephyr@aaaa
ExternalRef: SECURITY cpe23Type cpe:2.3:o:zephyrproject:zephyr:4.5.0:-:*:*:*:*:*:*

PackageName: mbedtls-deps
SPDXID: SPDXRef-mbedtls-deps
PackageDownloadLocation: git+https://github.com/zephyrproject-rtos/mbedtls@bbbb
PackageVersion: 4.1.1
PackageSupplier: Organization: The Zephyr Project
ExternalRef: PACKAGE-MANAGER purl pkg:github/Mbed-TLS/mbedtls@v4.1.1
"""

ZEPHYR_4X_SOURCES = """SPDXVersion: SPDX-2.3
SPDXID: SPDXRef-DOCUMENT

PackageName: zephyr-sources
SPDXID: SPDXRef-zephyr-sources
PackageDownloadLocation: git+https://github.com/zephyrproject-rtos/zephyr@aaaa
PackageVersion: 4.5.0
ExternalRef: PACKAGE-MANAGER purl pkg:github/zephyrproject-rtos/zephyr@aaaa

FileName: ./zephyr/kernel/sched.c
SPDXID: SPDXRef-File-sched.c

PackageName: mbedtls-sources
SPDXID: SPDXRef-mbedtls-sources
PackageDownloadLocation: git+https://github.com/zephyrproject-rtos/mbedtls@bbbb
PackageVersion: bbbb

FileName: ./library/sha256.c
SPDXID: SPDXRef-File-sha256.c
"""


def test_zephyr_4x_output_shape(tmp_path):
    """Zephyr 4.x puts versions and suppliers on the -deps packages, and has a zephyr-deps."""
    (tmp_path / "west.yml").write_text("manifest: {}\n")
    (tmp_path / "cra-kit.yaml").write_text("product: {name: p, version: '1', manufacturer: M}\n")
    spdx = tmp_path / "build" / "spdx"
    spdx.mkdir(parents=True)
    (spdx / "modules-deps.spdx").write_text(ZEPHYR_4X_DEPS)
    (spdx / "zephyr.spdx").write_text(ZEPHYR_4X_SOURCES)
    components = {c.name: c.to_dict() for c in detect_project(tmp_path).components}
    assert components["zephyr"]["version"] == "4.5.0"
    assert components["zephyr"]["cpe"] == "cpe:2.3:o:zephyrproject:zephyr:4.5.0:-:*:*:*:*:*:*"
    assert components["zephyr"]["supplier"] == "Organization: The Zephyr Project"
    assert components["mbedtls"]["version"] == "4.1.1"
    assert components["mbedtls"]["purl"] == "pkg:github/Mbed-TLS/mbedtls@v4.1.1"
    assert components["mbedtls"]["download_location"] == (
        "git+https://github.com/zephyrproject-rtos/mbedtls@bbbb"
    )


def test_zephyr_37_purl_type_is_corrected():
    """Zephyr 3.7 writes pkg:github.com/...; the PURL type is 'github'."""
    from cra_kit.detect.zephyr import normalize_west_purl

    assert (
        normalize_west_purl("pkg:github.com/zephyrproject-rtos/zephyr@v3.7.2")
        == "pkg:github/zephyrproject-rtos/zephyr@v3.7.2"
    )
    assert normalize_west_purl("pkg:gitlab.com/a/b@1") == "pkg:gitlab/a/b@1"
    assert normalize_west_purl("pkg:github/a/b@1") == "pkg:github/a/b@1"


HEADER_ONLY_SOURCES = """SPDXVersion: SPDX-2.3
SPDXID: SPDXRef-DOCUMENT

PackageName: zephyr-sources
SPDXID: SPDXRef-zephyr-sources
PackageDownloadLocation: git+https://github.com/zephyrproject-rtos/zephyr@aaaa
PackageVersion: 3.7.2

FileName: ./zephyr/kernel/sched.c
SPDXID: SPDXRef-File-sched.c

PackageName: cmsis-sources
SPDXID: SPDXRef-cmsis-sources
PackageDownloadLocation: git+https://github.com/zephyrproject-rtos/cmsis@cccc
PackageVersion: cccc

FileName: ./CMSIS/Core/Include/core_cm4.h
SPDXID: SPDXRef-File-core-cm4.h
"""


def zephyr_project(tmp_path, sources):
    (tmp_path / "west.yml").write_text("manifest: {}\n")
    (tmp_path / "cra-kit.yaml").write_text("product: {name: p, version: '1', manufacturer: M}\n")
    spdx = tmp_path / "build" / "spdx"
    spdx.mkdir(parents=True)
    (spdx / "modules-deps.spdx").write_text("SPDXVersion: SPDX-2.3\nSPDXID: SPDXRef-DOCUMENT\n")
    (spdx / "zephyr.spdx").write_text(sources)
    return detect_project(tmp_path)


def test_zephyr_header_only_module_is_listed_as_built(tmp_path):
    """With 'west spdx --analyze-includes', a module used only through headers counts."""
    project = zephyr_project(tmp_path, HEADER_ONLY_SOURCES)
    cmsis = next(c for c in project.components if c.name == "cmsis")
    assert str(cmsis.usage) == "built"
    assert project.warnings == []


def test_zephyr_without_analyzed_includes_warns(tmp_path):
    no_headers = HEADER_ONLY_SOURCES.replace("core_cm4.h", "core_cm4.c")
    project = zephyr_project(tmp_path, no_headers)
    assert any("--analyze-includes" in w for w in project.warnings)


def test_zephyr_app_without_west_yml_is_still_a_zephyr_project(tmp_path):
    """Workspace and freestanding applications have no west.yml of their own.
    Treating them as plain CMake silently dropped Zephyr and every module."""
    dst = tmp_path / "app"
    shutil.copytree(FIXTURES / "zephyr-sample", dst)
    (dst / "west.yml").unlink()
    (dst / "west-resolved.yml").unlink()
    project = detect_project(dst)
    assert project.project_type == "zephyr"
    assert project.to_dict() == load_expected("zephyr-sample")


def test_zephyr_app_without_build_or_manifest_says_what_is_missing(tmp_path):
    import pytest

    from cra_kit.errors import CraKitError

    dst = tmp_path / "app"
    shutil.copytree(FIXTURES / "zephyr-sample", dst, ignore=shutil.ignore_patterns("build"))
    (dst / "west.yml").unlink()
    (dst / "west-resolved.yml").unlink()
    with pytest.raises(CraKitError, match="west manifest --resolve"):
        detect_project(dst)
