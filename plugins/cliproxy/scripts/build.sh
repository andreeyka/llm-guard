#!/usr/bin/env bash
# Production build of llm-guard.so: c-shared with the linker version script
# exports.map, then an export check — exactly cliproxy_plugin_init and no
# sqlite3_* symbol may be exported. -trimpath and an empty Go build ID make
# the output byte-identical for the same commit and toolchain wherever the
# tree is checked out (the build ID would hash the checkout path).
#
#   scripts/build.sh [OUTPUT]      default: ./llm-guard.so
set -euo pipefail
HERE=$(cd "$(dirname "$0")/.." && pwd)
OUT=${1:-$HERE/llm-guard.so}
cd "$HERE"
go build -buildmode=c-shared -trimpath \
	-ldflags "-buildid= -extldflags=-Wl,--version-script=$HERE/exports.map" \
	-o "$OUT" .
rm -f "${OUT%.so}.h"
exports=$(nm -D --defined-only "$OUT" | awk '$2 ~ /^[TDBVWRi]$/ {print $3}')
sqlite=$(grep -c '^sqlite3_' <<<"$exports" || true)
if [ "$sqlite" != 0 ] || [ "$exports" != cliproxy_plugin_init ]; then
	echo "build.sh: bad exports in $OUT (sqlite3_*: $sqlite)" >&2
	sed 's/^/  /' <<<"$exports" >&2
	exit 1
fi
echo "built $OUT: exports [$(paste -sd' ' <<<"$exports")], sqlite3_* exported: 0"
