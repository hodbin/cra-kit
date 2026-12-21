#!/usr/bin/env bash
# Regenerate the recorded CMake File API reply of a CMake fixture:
#   <fixture>/build/.cmake/api/v1/reply/*.json
#
# Only configures the project (no compiler run beyond CMake's checks).
# Absolute paths are replaced with /work/src (source tree) and /work/build.
#
# Usage: tools/regen-cmake-fixture.sh <fixture-name> <empty-work-dir>
set -euo pipefail

repo_root=$(cd "$(dirname "$0")/.." && pwd)
fixture="$repo_root/tests/fixtures/${1:?usage: $0 <fixture-name> <empty-work-dir>}"
work=${2:?usage: $0 <fixture-name> <empty-work-dir>}
mkdir -p "$work"
work=$(cd "$work" && pwd)
src="$work/src"
build="$work/build"

rm -rf "$src" "$build"
mkdir -p "$src"
(cd "$fixture" && tar --exclude=./build -cf - .) | (cd "$src" && tar -xf -)

# The query must exist before configuring; a customer build needs the same.
mkdir -p "$build/.cmake/api/v1/query"
touch "$build/.cmake/api/v1/query/codemodel-v2"
cmake -S "$src" -B "$build" -G Ninja >/dev/null

rm -rf "$fixture/build"
mkdir -p "$fixture/build/.cmake/api/v1/reply"
for f in "$build"/.cmake/api/v1/reply/*.json; do
  sed -e "s#$src#/work/src#g" -e "s#$build#/work/build#g" "$f" \
    > "$fixture/build/.cmake/api/v1/reply/$(basename "$f")"
done
{
  echo "cmake_version: $(cmake --version | head -1 | awk '{print $3}')"
  echo "paths_replaced_with: /work/src, /work/build"
} > "$fixture/build/.cmake/api/v1/RECORDED.txt"
echo "Recorded File API reply written to $fixture/build"
