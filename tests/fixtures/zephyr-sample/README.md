# zephyr-sample (M1)

Zephyr v4.5.0 application in the west T2 ("star") topology: this directory
is the manifest repository. Board for the recorded build: `native_sim/native/64`.

| Component | How it got here | Used by the build? |
|---|---|---|
| zephyr | west project | yes |
| mbedtls, tf-psa-crypto | west projects (name-allowlist) | yes (PSA Crypto API) |
| littlefs | west project (name-allowlist) | **no**: fetched, never built |
| cJSON (stub) | copied into `src/third_party/cjson`, declared in `cra-components.yaml` | yes |

Recorded tool outputs (not written by hand, not produced by cra-kit):

- `west-resolved.yml`: `west manifest --resolve`
- `build/spdx/*.spdx`: `west spdx --spdx-version 2.3` after the build
  (`build/spdx/RECORDED.txt` lists the Zephyr commit and west version)

Regenerate with `tools/regen-zephyr-fixture.sh <empty-dir>`.
`west spdx` needs `CONFIG_BUILD_OUTPUT_META=y` and `west spdx --init` before
the build; customer projects need the same.
