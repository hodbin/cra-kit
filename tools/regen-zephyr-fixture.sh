#!/usr/bin/env bash
# Regenerate the recorded Zephyr outputs of tests/fixtures/zephyr-sample:
#   - west-resolved.yml   (west manifest --resolve)
#   - build/spdx/*.spdx   (west spdx, SPDX 2.3 tag-value)
#
# Needs network (GitHub, PyPI), host gcc, cmake, ninja and dtc
# (apt-get install device-tree-compiler). The board is native_sim/native/64,
# so no Zephyr SDK is needed.
#
# Usage: tools/regen-zephyr-fixture.sh <empty-work-dir>
set -euo pipefail

repo_root=$(cd "$(dirname "$0")/.." && pwd)
fixture="$repo_root/tests/fixtures/zephyr-sample"
work=${1:?usage: $0 <empty-work-dir>}
board=native_sim/native/64
export ZEPHYR_TOOLCHAIN_VARIANT=host

mkdir -p "$work"
work=$(cd "$work" && pwd)
app="$work/zephyr-sample"

# 1. Workspace: the application is the manifest repository.
rm -rf "$app"
mkdir -p "$app"
(cd "$fixture" && tar --exclude=./build --exclude=./west-resolved.yml -cf - .) | (cd "$app" && tar -xf -)
# A real application is a git repository; Zephyr 3.7's meta output
# (CONFIG_BUILD_OUTPUT_META) fails when the manifest repository is not one.
git -C "$app" init -q
git -C "$app" add -A
git -C "$app" -c user.name=cra-kit -c user.email=cra-kit@example.invalid \
  commit -q -m "zephyr-sample fixture"
python3 -m venv "$work/.venv"
# shellcheck disable=SC1091
. "$work/.venv/bin/activate"
pip install --quiet west
cd "$work"
[ -d .west ] || west init -l zephyr-sample
west update --narrow --fetch-opt=--depth=1
pip install --quiet -r zephyr/scripts/requirements-base.txt
# A shallow clone has no tags, but west spdx takes Zephyr's version (and so
# its PURL and CPE) from the tag at HEAD. A normal workspace has it.
zephyr_rev=$(west list -f '{revision}' zephyr)
zephyr_url=$(west list -f '{url}' zephyr)
if git ls-remote --exit-code --tags "$zephyr_url" "refs/tags/$zephyr_rev" >/dev/null; then
  git -C zephyr fetch -q --depth=1 "$zephyr_url" "refs/tags/$zephyr_rev:refs/tags/$zephyr_rev"
fi

# 2. Build with SPDX recording enabled.
west spdx --init -d "$app/build"
west build -p always -b "$board" -d "$app/build" "$app"
# Zephyr 4.x can emit SPDX 3; cra-kit reads SPDX 2.3. Zephyr 3.7 has no such
# option and always writes 2.3.
spdx_opts=()
if west spdx --help | grep -q -- --spdx-version; then
  spdx_opts=(--spdx-version 2.3)
fi
# --analyze-includes adds the headers each compiled file includes, so
# header-only modules are not missed.
west spdx -d "$app/build" "${spdx_opts[@]}" --analyze-includes \
  -n "https://example.invalid/cra-kit/zephyr-sample"
west manifest --resolve > "$app/west-resolved.yml"

# 3. Copy recorded outputs back and make them independent of $work.
rm -rf "$fixture/build"
mkdir -p "$fixture/build/spdx"
for f in "$app"/build/spdx/*.spdx; do
  sed -e "s#$work#/work#g" "$f" > "$fixture/build/spdx/$(basename "$f")"
done
cp "$app/west-resolved.yml" "$fixture/west-resolved.yml"

{
  echo "zephyr_revision: $(git -C "$work/zephyr" rev-parse HEAD)"
  echo "west_version: $(west --version | awk '{print $NF}')"
  echo "board: $board"
  echo "path_prefix_replaced_with: /work"
} > "$fixture/build/spdx/RECORDED.txt"

echo "Recorded outputs written to $fixture"
