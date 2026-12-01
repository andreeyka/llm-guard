#!/usr/bin/env bash
# Production build of llm-guard.so: c-shared with the linker version script
# exports.map, then an export check — exactly cliproxy_plugin_init and no
# sqlite3_* symbol may be exported. -trimpath and an empty Go build ID make
# the output byte-identical for the same commit and toolchain wherever the
# tree is checked out (the build ID would hash the checkout path).
#
#   scripts/build.sh [OUTPUT]      default: <plugin dir>/llm-guard.so
set -euo pipefail
HERE=$(cd "$(dirname "$0")/.." && pwd)
if [ $# -ge 1 ]; then
	case "$1" in
		/*) OUT=$1 ;;
		*) OUT=$PWD/$1 ;;
	esac
else
	OUT=$HERE/llm-guard.so
fi
cd "$HERE"
[ -f exports.map ] || { echo "build.sh: missing exports.map in $HERE" >&2; exit 1; }
# The external linker runs in its own directory. Keep its version script in
# a temporary directory outside the checkout, whose path may contain commas.
LINKDIR=$(mktemp -d "${GOTMPDIR:-${TMPDIR:-/tmp}}/llmguard-build.XXXXXX")
trap 'rm -rf "$LINKDIR"' EXIT
# Go splits linker flags on whitespace and quotes; -Wl splits on commas.
case "$LINKDIR" in
	*[[:space:],\'\"\\]*)
		echo 'build.sh: unsafe temporary path; set GOTMPDIR or TMPDIR to an absolute path without whitespace, commas, quotes or backslashes' >&2
		exit 1
		;;
esac
cp exports.map "$LINKDIR/exports.map"
go build -buildmode=c-shared -trimpath \
	-ldflags "-buildid= -extldflags=-Wl,--version-script=$LINKDIR/exports.map" \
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
