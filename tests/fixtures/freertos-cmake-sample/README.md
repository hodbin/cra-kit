# freertos-cmake-sample (M2)

CMake firmware project with three kinds of third-party code:

| Path | How it got here | Version evidence |
|---|---|---|
| `lib/FreeRTOS-Kernel` | git submodule (`.gitmodules`) | `include/task.h`, `tskKERNEL_VERSION_NUMBER` |
| `third_party/lwip` | sources copied into the repository | `src/include/lwip/init.h`, `LWIP_VERSION_*` |
| `vendor/acme-sensor` | supplier source drop, proprietary | declared only in `cra-components.yaml` |

Library files are stubs that keep only what identifies a version.

`build/.cmake/api/v1/reply/` is a real CMake File API reply recorded with
`tools/regen-cmake-fixture.sh freertos-cmake-sample <empty-dir>` (configure
only; absolute paths replaced with `/work/src` and `/work/build`).
A customer build needs `build/.cmake/api/v1/query/codemodel-v2` created
before running cmake.

The fixture is not a git repository of its own, so the FreeRTOS version
comes from `include/task.h`. In a real repository the gitlink commit (or the
tag at the submodule checkout) is used; `tests/test_detect_cmake.py` covers
both with temporary git repositories.
