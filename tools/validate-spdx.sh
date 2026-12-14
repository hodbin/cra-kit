#!/usr/bin/env bash
# Validate SPDX documents with the official SPDX validator (tools-java Verify).
# Exit status is non-zero if any document is invalid.
# The license list bundled in the jar is used, so no network access is needed.
set -euo pipefail

jar=$("$(dirname "$0")/fetch-spdx-validator.sh")
status=0
for doc in "$@"; do
  echo "== $doc"
  java -Dorg.spdx.useJARLicenseInfoOnly=true -jar "$jar" Verify "$doc" || status=1
done
exit $status
