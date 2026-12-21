# Upstream version lines

The `#define` lines that carry the version, copied verbatim on 2026-12-21
from the upstream files below (raw.githubusercontent.com). Tests run the
`identity/known.py` parsers on them, so the table is checked against real
upstream text and not only against the fixture stubs.

| File | Upstream |
|---|---|
| `FreeRTOS-Kernel-V11.1.0-task.h` | FreeRTOS/FreeRTOS-Kernel @ V11.1.0, `include/task.h` |
| `lwip-STABLE-2_2_0_RELEASE-init.h` | lwip-tcpip/lwip (GitHub mirror) @ STABLE-2_2_0_RELEASE, `src/include/lwip/init.h` |
| `CMSIS_5-5.9.0-cmsis_version.h` | ARM-software/CMSIS_5 @ 5.9.0, `CMSIS/Core/Include/cmsis_version.h` |
| `CMSIS_6-main-cmsis_version.h` | ARM-software/CMSIS_6 @ main, `CMSIS/Core/Include/cmsis_version.h` |
| `stm32f4xx-hal-driver-v1.8.3-stm32f4xx_hal.c` | STMicroelectronics/stm32f4xx-hal-driver @ v1.8.3, `Src/stm32f4xx_hal.c` |

STM32CubeF4 (master) ships `cmsis_version.h` both in
`Drivers/CMSIS/Core/Include/` and in `Drivers/CMSIS/Include/`; CubeMX
projects usually copy only the latter. Both locations are in the table.
