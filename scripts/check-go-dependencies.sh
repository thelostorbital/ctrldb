#!/usr/bin/env bash
# Copyright 2026 CtrlBoard.dev
# SPDX-License-Identifier: Apache-2.0

set -euo pipefail
repo_root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
report=$(mktemp "${TMPDIR:-/tmp}/ctrldb-dependency-graph.XXXXXX")
trap 'rm -f "$report"' EXIT

# GO-2026-5932 has no fixed version. The module-level scanner exception is
# valid only while its affected packages are absent from EVERY target graph,
# including tests and transitive imports. Fail on empty/failed discovery too.
check_report() {
  local package_name rows=0
  while IFS= read -r package_name || [[ -n $package_name ]]; do
    [[ -z $package_name ]] && continue
    rows=$((rows + 1))
    case "$package_name" in
      golang.org/x/crypto/openpgp | golang.org/x/crypto/openpgp/* | golang.org/x/crypto/openpgp\ \[* | golang.org/x/crypto/openpgp.test)
        echo "unmaintained OpenPGP dependency is forbidden (GO-2026-5932)" >&2
        return 1
        ;;
    esac
  done
  [[ $rows -gt 0 ]]
}

for forbidden in 'golang.org/x/crypto/openpgp' 'golang.org/x/crypto/openpgp/packet' 'golang.org/x/crypto/openpgp [example.test]' 'golang.org/x/crypto/openpgp.test'; do
  if printf '%s\n' "$forbidden" | check_report >/dev/null 2>&1; then
    echo "dependency guard accepted forbidden fixture" >&2
    exit 1
  fi
done
if check_report </dev/null; then
  echo "dependency guard accepted an empty graph" >&2
  exit 1
fi
printf '%s\n' 'golang.org/x/crypto/pbkdf2' 'go.mongodb.org/mongo-driver/v2/mongo' | check_report

cd "$repo_root"
for target in linux/amd64 linux/arm64 darwin/amd64 darwin/arm64; do
  IFS=/ read -r goos goarch <<< "$target"
  if ! env GOOS="$goos" GOARCH="$goarch" CGO_ENABLED=0 GOWORK=off \
    go list -deps -test -f '{{.ImportPath}}' ./... >"$report"; then
    echo "dependency discovery failed for $target" >&2
    exit 1
  fi
  check_report <"$report"
done
echo "All four target dependency graphs exclude unmaintained OpenPGP; rejection fixtures passed"
