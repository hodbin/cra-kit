"""Component detection against hand-written expected outputs."""

import shutil

import pytest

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


@pytest.mark.xfail(reason="M2: CMake/FreeRTOS support", strict=True)
def test_freertos_cmake():
    project = detect_project(FIXTURES / "freertos-cmake-sample")
    assert project.to_dict() == load_expected("freertos-cmake-sample")


@pytest.mark.xfail(reason="M2: bare-metal Makefile support", strict=True)
def test_baremetal_make():
    project = detect_project(FIXTURES / "baremetal-make-sample")
    assert project.to_dict() == load_expected("baremetal-make-sample")
