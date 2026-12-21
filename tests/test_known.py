"""Version files of known libraries, read from the fixture stubs."""

from cra_kit.detect.gitmodules import read_gitmodules
from cra_kit.identity.known import scan

from helpers import FIXTURES


def versions(project):
    return {(f.library.name, f.root): f.version for f in scan(FIXTURES / project)}


def test_freertos_fixture_libraries():
    assert versions("freertos-cmake-sample") == {
        ("FreeRTOS-Kernel", "lib/FreeRTOS-Kernel"): "V11.1.0",
        ("lwip", "third_party/lwip"): "2.2.0",
    }


def test_baremetal_fixture_libraries():
    # CMSIS Core's own version (5.6) differs from the CMSIS pack release that
    # cra-components.yaml declares (5.9.0); the declaration wins in the SBOM.
    assert versions("baremetal-make-sample") == {
        ("CMSIS-Core", "Drivers/CMSIS"): "5.6",
        ("stm32f4xx-hal-driver", "Drivers/STM32F4xx_HAL_Driver"): "1.8.3",
    }


def test_version_file_without_macros_gives_unknown_version(tmp_path):
    (tmp_path / "lib" / "include").mkdir(parents=True)
    (tmp_path / "lib" / "include" / "task.h").write_text("/* nothing here */\n")
    [found] = scan(tmp_path)
    assert (found.library.name, found.version) == ("FreeRTOS-Kernel", None)


def test_read_gitmodules():
    [sub] = read_gitmodules(FIXTURES / "freertos-cmake-sample")
    assert (sub.path, sub.url) == (
        "lib/FreeRTOS-Kernel",
        "https://github.com/FreeRTOS/FreeRTOS-Kernel.git",
    )
