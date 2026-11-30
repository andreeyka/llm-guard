#!/usr/bin/env bash
# Сравнение скорости маскирования с базовой ревизией: холодный запрос
# (mask + observe) на корпусах кода и логов 100 KiB и 1.6 MiB,
# BenchmarkMaskingCorpus/core из модуля engine.
#
#   scripts/bench-masking.sh [база] [раунды]
#
#   база     git-ревизия для сравнения (по умолчанию origin/main)
#   раунды   сколько раз чередовать «база / текущая» (по умолчанию 3)
#
# Сравниваются минимумы CPU-времени потока (cpu-ns/op): так соседние процессы
# на общей машине почти не влияют на результат. Скрипт завершается с кодом 1,
# если текущая версия медленнее базы больше чем на MAX_SLOWDOWN процентов
# (по умолчанию 15) хотя бы на одном корпусе.
#
# Переменные: BENCH (фильтр -bench), MAX_SLOWDOWN, GOCACHE, GOTMPDIR.
set -euo pipefail

base=${1:-origin/main}
rounds=${2:-3}
bench=${BENCH:-BenchmarkMaskingCorpus/core}
max_slowdown=${MAX_SLOWDOWN:-15}

root=$(git rev-parse --show-toplevel)
work=$(mktemp -d "${GOTMPDIR:-${TMPDIR:-/tmp}}/bench-masking.XXXXXX")
cleanup() {
	git -C "$root" worktree remove --force "$work/base" >/dev/null 2>&1 || true
	rm -rf "$work"
}
trap cleanup EXIT

git -C "$root" worktree add --detach "$work/base" "$base" >/dev/null
# The benchmark reports cpu-ns/op from the current tree's helpers; the base
# gets the same benchmark files so both sides measure identical work.
for f in bench_test.go cputime_test.go cputime_linux_test.go cputime_other_test.go corpus_test.go; do
	cp "$root/engine/$f" "$work/base/engine/$f"
done
(cd "$work/base/engine" && go test -c -o "$work/base.test" .)
(cd "$root/engine" && go test -c -o "$work/head.test" .)

for _ in $(seq "$rounds"); do
	for side in base head; do
		"$work/$side.test" -test.run '^$' -test.bench "$bench" -test.benchtime 3x -test.benchmem |
			awk -v side="$side" '/^Benchmark/ { print side, $0 }'
	done
done | tee "$work/raw.txt" | awk -v max="$max_slowdown" '
	{
		name = $2; sub(/-[0-9]+$/, "", name)
		for (i = 3; i < NF; i++) if ($(i+1) == "cpu-ns/op") cpu = $i
		key = $1 SUBSEP name
		if (!(key in best) || cpu < best[key]) best[key] = cpu
		if (!(name in seen)) { seen[name] = 1; order[++n] = name }
	}
	END {
		printf "%-36s %12s %12s %8s\n", "case", "base cpu ms", "head cpu ms", "change"
		fail = 0
		for (i = 1; i <= n; i++) {
			name = order[i]; b = best["base" SUBSEP name]; h = best["head" SUBSEP name]
			if (b == "" || h == "") continue
			change = (h / b - 1) * 100
			printf "%-36s %12.1f %12.1f %+7.1f%%\n", name, b / 1e6, h / 1e6, change
			if (change > max) fail = 1
		}
		if (fail) { printf "slower than the base by more than %d%%\n", max; exit 1 }
	}'
