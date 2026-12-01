#!/usr/bin/env bash
# Сравнение скорости маскирования с базовой ревизией: холодный запрос
# (mask + observe) на корпусах кода, логов и русского текста 100 KiB и 1.6 MiB,
# BenchmarkMaskingCorpus/core из модуля engine.
#
#   scripts/bench-masking.sh [база] [раунды]
#
#   база     git-ревизия для сравнения (по умолчанию origin/main). База без
#            модуля engine (main 2069500) измеряется тем же корпусом через
#            internal/guard: обвязка в scripts/benchlegacy
#   раунды   сколько раз чередовать «база / текущая», целое > 0 (по умолчанию 3)
#
# Сравниваются минимумы CPU-времени потока (cpu-ns/op): так соседние процессы
# на общей машине почти не влияют на результат. Метрика есть только на Linux.
#
# Коды выхода:
#   0  каждый случай измерен с обеих сторон, замедление не больше MAX_SLOWDOWN
#   1  текущая версия медленнее базы больше чем на MAX_SLOWDOWN процентов
#      (по умолчанию 15) хотя бы на одном случае
#   2  измерить не удалось: не Linux, ошибка сборки или запуска, фильтр BENCH
#      ничего не выбрал, нет cpu-ns/op или у случая нет одной из сторон
#
# Переменные: BENCH (фильтр -bench), MAX_SLOWDOWN, GOCACHE, GOTMPDIR.
# BENCH_RAW=файл разбирает готовые строки «base|head Benchmark…» без сборки
# и запуска; так проверяется сам разбор (engine/bench_script_test.go).
set -euo pipefail

base=${1:-origin/main}
rounds=${2:-3}
bench=${BENCH:-BenchmarkMaskingCorpus/core}
max_slowdown=${MAX_SLOWDOWN:-15}

fail() {
	echo "bench-masking: $*" >&2
	exit 2
}

[[ $base != -* ]] || fail "invalid base revision: $base"

[[ $rounds =~ ^[1-9][0-9]*$ ]] || fail "rounds must be a positive integer, got '$rounds'"
[[ $max_slowdown =~ ^-?[0-9]+$ ]] || fail "MAX_SLOWDOWN must be an integer, got '$max_slowdown'"
compare() {
	awk -v max="$max_slowdown" '
		{
			name = $2; sub(/-[0-9]+$/, "", name)
			cpu = ""
			for (i = 3; i < NF; i++) if ($(i+1) == "cpu-ns/op") cpu = $i
			if (cpu == "" || cpu + 0 <= 0) { printf "no cpu-ns/op in: %s\n", $0; broken = 1; next }
			key = $1 SUBSEP name
			if (!(key in best) || cpu + 0 < best[key]) best[key] = cpu + 0
			if (!(name in seen)) { seen[name] = 1; order[++n] = name }
		}
		END {
			if (n == 0) { print "no benchmark matched; nothing was measured"; exit 2 }
			printf "%-36s %12s %12s %8s\n", "case", "base cpu ms", "head cpu ms", "change"
			slow = 0
			for (i = 1; i <= n; i++) {
				name = order[i]
				if (!(("base" SUBSEP name) in best) || !(("head" SUBSEP name) in best)) {
					printf "%-36s measured on one side only\n", name; broken = 1; continue
				}
				b = best["base" SUBSEP name]; h = best["head" SUBSEP name]
				change = (h / b - 1) * 100
				printf "%-36s %12.1f %12.1f %+7.1f%%\n", name, b / 1e6, h / 1e6, change
				if (change > max) slow = 1
			}
			if (broken) { print "some measurements are missing"; exit 2 }
			if (slow) { printf "slower than the base by more than %d%%\n", max; exit 1 }
		}' "$1"
}

if [[ -n ${BENCH_RAW:-} ]]; then
	compare "$BENCH_RAW"
	exit
fi

[[ $(uname -s) == Linux ]] || fail "thread CPU time (cpu-ns/op) needs Linux; this is $(uname -s)"

root=$(git rev-parse --show-toplevel)
base=$(git -C "$root" rev-parse --verify --end-of-options "$base^{commit}") || fail "unknown base revision"
work=$(mktemp -d "${GOTMPDIR:-${TMPDIR:-/tmp}}/bench-masking.XXXXXX")
cleanup() {
	git -C "$root" worktree remove --force "$work/base" >/dev/null 2>&1 || true
	rm -rf "$work"
}
trap cleanup EXIT

git -C "$root" worktree add --detach "$work/base" "$base" >/dev/null || fail "cannot check out $base"
# The benchmark reports cpu-ns/op from the current tree's helpers; the base
# gets the same corpus and helpers so both sides measure identical work.
helpers=(cputime_test.go cputime_linux_test.go cputime_other_test.go corpus_test.go corpus_ru_test.go)
if [[ -f $work/base/engine/go.mod ]]; then
	# An engine module: the same benchmark, its core imports adjusted when
	# the base keeps the core in public subpackages (before engine/internal).
	internal=engine/internal/
	[[ -d $work/base/engine/internal ]] || internal=engine/
	for f in bench_test.go "${helpers[@]}"; do
		sed "s#llm-guard/engine/internal/#llm-guard/$internal#" "$root/engine/$f" >"$work/base/engine/$f"
	done
	(cd "$work/base/engine" && go test -c -o "$work/base.test" .) || fail "cannot build the base benchmark"
else
	# A tree before the engine module (main 2069500): the same work through
	# its internal/guard Turn, see scripts/benchlegacy.
	for f in "${helpers[@]}"; do
		sed 's/^package engine$/package guard/' "$root/engine/$f" >"$work/base/internal/guard/benchcopy_$f"
	done
	cp "$root/scripts/benchlegacy/masking_legacy_test.go" "$work/base/internal/guard/"
	(cd "$work/base" && go test -c -tags benchlegacy -o "$work/base.test" ./internal/guard) || fail "cannot build the legacy base benchmark"
fi
(cd "$root/engine" && go test -c -o "$work/head.test" .) || fail "cannot build the current benchmark"

: >"$work/raw.txt"
for _ in $(seq "$rounds"); do
	for side in base head; do
		"$work/$side.test" -test.run '^$' -test.bench "$bench" -test.benchtime 3x -test.benchmem >"$work/out.txt" ||
			fail "the $side benchmark failed: $(tail -5 "$work/out.txt")"
		awk -v side="$side" '/^Benchmark/ { print side, $0 }' "$work/out.txt" >>"$work/raw.txt"
	done
done

compare "$work/raw.txt"
