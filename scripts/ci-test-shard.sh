#!/usr/bin/env bash
# Copyright 2026 CtrlBoard.dev
# SPDX-License-Identifier: Apache-2.0

# Run one CI test shard. SHARD_PACKAGES selects the packages:
#   gcp        ./internal/gcp, narrowed by SHARD_RUN (a -run expression)
#   non-gcp    every other package
#   non-gcp-1  commands and the internal packages up to hostlock
#   non-gcp-2  the remaining non-gcp packages
# The non-gcp sets come from `go list ./...`, so a new package is never
# skipped. The arguments are passed to `go test` (flags only).
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."

first='/(cmd/[^/]+|internal/(app|archcheck|bootreview|cli|config|control|controllerkey|domain|host|hostannounce|hostcatalog|hostdocker|hostfs|hostinstall|hostlayout|hostlock))$'
mapfile -t others < <(go list ./... | grep -v '/internal/gcp$')
case "${SHARD_PACKAGES:-}" in
gcp) packages=(./internal/gcp) ;;
non-gcp) packages=("${others[@]}") ;;
non-gcp-1) mapfile -t packages < <(printf '%s\n' "${others[@]}" | grep -E "$first") ;;
non-gcp-2) mapfile -t packages < <(printf '%s\n' "${others[@]}" | grep -v -E "$first") ;;
*)
	echo "unknown SHARD_PACKAGES: ${SHARD_PACKAGES:-}" >&2
	exit 2
	;;
esac
if [ "${#packages[@]}" -eq 0 ]; then
	echo "shard ${SHARD_PACKAGES} selected no packages" >&2
	exit 1
fi

run=()
if [ -n "${SHARD_RUN:-}" ]; then
	run=(-run "$SHARD_RUN")
fi
go test "$@" "${run[@]}" "${packages[@]}"
