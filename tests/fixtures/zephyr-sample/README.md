# zephyr-sample (M1)

Zephyr v3.7.2 (current LTS, "LTS3") application in the west T2 ("star")
topology: this directory is the manifest repository. Board for the recorded
build: `native_sim/native/64`.

| Component | How it got here | Used by the build? |
|---|---|---|
| zephyr | west project | yes |
| mbedtls | west project (name-allowlist) | yes (SHA-256) |
| littlefs | west project (name-allowlist) | **no**: fetched, never built |
| cJSON (stub) | copied into `src/third_party/cjson`, declared in `cra-components.yaml` | yes |

Recorded tool outputs (not written by hand, not produced by cra-kit):

- `west-resolved.yml`: `west manifest --resolve`
- `build/spdx/*.spdx`: `west spdx --analyze-includes` after the build (SPDX 2.3 tag-value;
  `build/spdx/RECORDED.txt` lists the Zephyr commit and west version)

Regenerate with `tools/regen-zephyr-fixture.sh <empty-dir>`.

Customer projects need the same as this fixture:
- `CONFIG_BUILD_OUTPUT_META=y`, and `west spdx --init` before `west build`;
- `west spdx --analyze-includes`, so header-only modules are listed;
- the application must be a git repository (Zephyr 3.7's meta output fails
  otherwise);
- the Zephyr checkout must have its release tag, or west spdx records no
  version, PURL or CPE for Zephyr itself.
