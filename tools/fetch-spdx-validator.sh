#!/usr/bin/env bash
# Download the official SPDX validator (spdx/tools-java) at a pinned version
# and verify its checksum. Output: .cache/tools-java/<jar>
set -euo pipefail

version=2.0.7
sha256=2dc63c3399c5178058b1be8a3de6f13b9f24981cd86c4292ef98f4a7e90de36d
repo_root=$(cd "$(dirname "$0")/.." && pwd)
dir="$repo_root/.cache/tools-java"
zip="$dir/tools-java-$version.zip"
jar="$dir/tools-java-$version-jar-with-dependencies.jar"

mkdir -p "$dir"
if [ ! -f "$jar" ]; then
  curl -sSfL --retry 4 -o "$zip" \
    "https://github.com/spdx/tools-java/releases/download/v$version/tools-java-$version.zip"
  echo "$sha256  $zip" | sha256sum -c - >&2
  unzip -o -q "$zip" "tools-java-$version-jar-with-dependencies.jar" -d "$dir"
fi
echo "$jar"
