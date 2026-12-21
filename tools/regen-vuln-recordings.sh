#!/usr/bin/env bash
# Record real OSV, NVD and EUVD answers for the three fixture SBOMs into
# tests/data/vuln-cache/, which tests and CI then use with --offline.
#
# Needs network (api.osv.dev, services.nvd.nist.gov, euvdservices.enisa.europa.eu).
# Without CRA_KIT_NVD_API_KEY, NVD is queried at one request per six seconds.
# Only fixture components are queried; no customer data is involved.
#
# Usage: tools/regen-vuln-recordings.sh <empty-work-dir>
set -euo pipefail

repo_root=$(cd "$(dirname "$0")/.." && pwd)
work=${1:?usage: $0 <empty-work-dir>}
cache="$repo_root/tests/data/vuln-cache"
mkdir -p "$work"
export SOURCE_DATE_EPOCH=1767225600

rm -rf "$cache"
for p in zephyr-sample freertos-cmake-sample baremetal-make-sample; do
  cra-kit sbom "$repo_root/tests/fixtures/$p" -o "$work/$p.spdx.json"
  cra-kit vulns "$work/$p.spdx.json" --cache-dir "$cache" --max-age 0 -o "$work/$p.vulns.json"
done
python3 -I "$repo_root/tools/trim_euvd_cache.py" "$cache"
echo "Recorded answers written to $cache"
