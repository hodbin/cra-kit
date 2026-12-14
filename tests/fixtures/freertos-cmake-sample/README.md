# freertos-cmake-sample (M2)

CMake firmware project with three kinds of third-party code:

| Path | How it got here | Version evidence |
|---|---|---|
| `lib/FreeRTOS-Kernel` | git submodule (`.gitmodules`) | `include/task.h`, `tskKERNEL_VERSION_NUMBER` |
| `third_party/lwip` | sources copied into the repository | `src/include/lwip/init.h`, `LWIP_VERSION_*` |
| `vendor/acme-sensor` | supplier source drop, proprietary | declared only in `cra-components.yaml` |

Library files are stubs that keep only what identifies a version.
Recorded CMake File API replies are added in M2.
