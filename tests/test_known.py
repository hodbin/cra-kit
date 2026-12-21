"""Version files of known libraries: upstream text and fixture stubs."""

from pathlib import Path

import pytest

from cra_kit.detect.gitmodules import read_gitmodules
from cra_kit.identity.known import KNOWN_LIBRARIES, scan

from helpers import FIXTURES

UPSTREAM = Path(__file__).parent / "data" / "upstream-version-lines"
LIBS = {lib.name: lib for lib in KNOWN_LIBRARIES}


@pytest.mark.parametrize(
    "library, file, version",
    [
        ("FreeRTOS-Kernel", "FreeRTOS-Kernel-V11.1.0-task.h", "V11.1.0"),
        ("lwip", "lwip-STABLE-2_2_0_RELEASE-init.h", "2.2.0"),
        ("CMSIS-Core", "CMSIS_5-5.9.0-cmsis_version.h", "5.6"),
        ("CMSIS-Core", "CMSIS_6-main-cmsis_version.h", "6.4"),
        ("stm32f4xx-hal-driver", "stm32f4xx-hal-driver-v1.8.3-stm32f4xx_hal.c", "1.8.3"),
    ],
)
def test_parsers_on_upstream_text(library, file, version):
    assert LIBS[library].parse((UPSTREAM / file).read_text()) == version


def versions(root):
    return {(f.library.name, f.root): f.version for f in scan(root)}


def test_freertos_fixture_libraries():
    assert versions(FIXTURES / "freertos-cmake-sample") == {
        ("FreeRTOS-Kernel", "lib/FreeRTOS-Kernel"): "V11.1.0",
        ("lwip", "third_party/lwip"): "2.2.0",
    }


def test_baremetal_fixture_libraries():
    # CMSIS Core's own version (5.6) differs from the CMSIS pack release that
    # cra-components.yaml declares (5.9.0); the declaration wins in the SBOM.
    assert versions(FIXTURES / "baremetal-make-sample") == {
        ("CMSIS-Core", "Drivers/CMSIS"): "5.6",
        ("stm32f4xx-hal-driver", "Drivers/STM32F4xx_HAL_Driver"): "1.8.3",
    }


def test_a_file_name_alone_identifies_nothing(tmp_path):
    """Any project may have include/task.h; without the version macro it is not FreeRTOS."""
    (tmp_path / "app" / "include").mkdir(parents=True)
    (tmp_path / "app" / "include" / "task.h").write_text("/* application tasks */\n")
    assert scan(tmp_path) == []


@pytest.mark.parametrize(
    "files",
    [
        ["Drivers/CMSIS/Include/cmsis_version.h"],  # CubeMX project layout
        ["Drivers/CMSIS/Core/Include/cmsis_version.h"],  # CMSIS_5 layout
        [
            "Drivers/CMSIS/Include/cmsis_version.h",  # STM32CubeF4 ships both
            "Drivers/CMSIS/Core/Include/cmsis_version.h",
        ],
    ],
)
def test_cmsis_layouts_give_one_component_at_the_cmsis_root(tmp_path, files):
    text = (UPSTREAM / "CMSIS_5-5.9.0-cmsis_version.h").read_text()
    for rel in files:
        (tmp_path / rel).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / rel).write_text(text)
    assert versions(tmp_path) == {("CMSIS-Core", "Drivers/CMSIS"): "5.6"}


def test_read_gitmodules():
    [sub] = read_gitmodules(FIXTURES / "freertos-cmake-sample")
    assert (sub.path, sub.url) == (
        "lib/FreeRTOS-Kernel",
        "https://github.com/FreeRTOS/FreeRTOS-Kernel.git",
    )
