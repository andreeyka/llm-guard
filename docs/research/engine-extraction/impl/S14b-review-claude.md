# S14b: рецензия кеша выражений стороны и ленивого DFA (Claude)

Дата: 2026-11-30. Объект: интеграционная ветка `spiderfish`, `f5e71f2` (в неё влит `e197afb` из `andreeyka/s14-rule-cost`). Код не менялся. Пробы лежат в `/home/user/llmguard-research/s14b-review-claude/` (`extra_test.go`, `overlay.json`, `overlay-codex.json`), логи: `codex-test.log`, `extra.log`, `budget.log`.

```sh
cd engine && GOCACHE=/home/user/llmguard-research/gocache-shared
go test -p 1 ./detect -count=1                                                    # ok (15.6 s)
go test -p 1 ./detect -run SideCache -v                                           # TestSideCacheSurvivesGC, TestSideCacheAcrossCollections, FuzzSideCacheAcrossCollections: PASS
go test -p 1 -overlay …/s14b-review-claude/overlay-codex.json ./detect -run TestReviewS14b -v -timeout 30m
#   TestReviewS14bGenerated PASS (24.8 s, 100 000 выражений), TestReviewS14bEdges PASS, TestReviewS14bCacheIdentity PASS (2000 итераций с runtime.GC)
go test -p 1 -overlay …/s14b-review-claude/overlay.json ./detect -run TestClaudeS14b -v
#   TestClaudeS14bUnicodeEdges PASS, TestClaudeS14bSideBudget PASS
```

Исходный overlay рецензента указывал на рабочую копию `s14-rule-cost`. Для интеграционной ветки я сделал копию с путём `spiderfish` (`overlay-codex.json`); сам тест не менялся.

## Вердикт: исправление корректно и полно, блокеров нет

| # | Важность | file:line | Суть | Предложение |
|---|---|---|---|---|
| 1 | — (подтверждение) | `engine/detect/anchor_sides.go:148-168` | Запись `sideEntry` хранит `nodes` (копию среза указателей). Пока запись в кеше, узлы живы, их адреса не могут достаться другому дереву, и ключ `%p` однозначен. Дополнительная проверка `slices.Equal(c.nodes, nodes) && c.left == left` при попадании делает ошибку ключа безвредной: при несовпадении строится новая сторона. Кеш живёт только на время сборки (`prepass.go:126`: `e.sideExpressions = nil`), поэтому удержание узлов ограничено построением одного `Engine`. Мутаций узлов после кеширования нет: `buildAnchor` разбирает своё дерево заново (`anchors.go:217`), а единственная мутация на месте, `addOpaqueAlternatives` (`layout.go:171-181`), работает с отдельно разобранным деревом (`layout.go:138`) | — |
| 2 | мелочь | `engine/detect/anchor_sides.go:136-145` | Ключ по `%p` кеширует только внутри одного разобранного дерева: деревья разных правил всегда разные, и попаданий между правилами быть не может. Значит, `slices.Equal` срабатывает только на ложный ключ, а он теперь невозможен. Код корректен, но комментарий «a hit must name the same nodes» можно читать так, будто попадания между правилами ожидаются | В комментарии уточнить: кеш делит сторону между свидетелями одного дерева, а проверка — страховка |
| 3 | — (поиск других) | `engine/detect/components.go:48,63` | Других карт по указателям или адресам в `engine/detect`, `engine/maskcore`, `protocol`, `payload`, `placeholder`, `alias`, `geocoord`, `catalog`, `state` нет. `grep 'map\[\*\|uintptr\|%p\|unsafe.Pointer'` находит только `components.go`: локальные `map[*componentGroup]bool` на время одного вызова, их указатели живы, пока жива карта. Кеши `sync.Pool` (scratch), `runeStarts`, `literals` и состояния DFA `sideExpr.states` ключуются индексами или содержимым (кодированные наборы pc), а не адресами | — |
| 4 | — (оплата работы) | `engine/detect/anchor_sides.go:358-379` (`exprBound`), `:301-335` (`longest`) | Сторона читает не больше `min(anchorSideCap, allowance+1)` байт и списывает ровно прочитанное (`ChargeScanBytes(read)`). Перерасход — не больше одной руны сверх остатка. Проверено (`budget.log`): при остатке меньше полной стоимости план отказывает с ошибкой бюджета и **не тратит ничего** (`plan_used=0`), полного результата нет. При достаточном остатке стоимость 729 байт на тексте 728 байт. Выход за `anchorSideCap` (`exhausted`) отправляет в полный поиск, который заранее резервирует свою стоимость (`fullSearch`) | — |
| 5 | мелочь (как в S1 N4) | `engine/detect/anchor_sides.go:243-295` (`step`/`state`) | Единица бюджета — байты, а не CPU. Шаг ленивого DFA стоит O(размер программы) до кеширования состояния, а после `sideStateCap=256` состояний — на каждой руне. Это ограничено компиляцией правил, бюджет этого не видит | Достаточно документации; при желании добавить вес программы к списанию |
| 6 | — (Unicode) | `extra_test.go` → `checkOracle` | Ложных пропусков нет; оракул — `regexp.FindAllStringSubmatchIndex` против `matcher.find` и `anchorPlan.find` при лимитах -1/0/1/3. Проверено на: `\b` внутри и рядом со стороной (такие стороны исключаются `sideAssertion` и уходят в полный поиск); `(?s)`; `(?i)` со спецсвёрткой (`ß/ẞ`, `ς/σ/Σ`, `İ/ı`, `ﬀ`, `K` из прежней пробы рецензента); комбинирующие знаки (`ё`, `́`, `\p{Mn}`); 4-байтные руны (`🙂`, `𝔸`, `[\x{10000}-\x{10FFFF}]`); `(?U)`; повторы на краях 127/128/129, 2047–2049 и 4096 байт. Левая сторона декодирует руны назад (`DecodeLastRuneInString`); на невалидном UTF-8 план не запускается (`scan.go`: только при `s.validUTF8`), поэтому расхождение прямого и обратного декодирования не возникает | — |

## Что осталось непроверенным

- Производительность после исправления (`slices.Clone` на каждую новую сторону): затраты только на сборку, но я их не мерил.
- Гонки чтения ленивого DFA под нагрузкой (`sync.RWMutex` + `atomic.Pointer` для ASCII-переходов): по коду корректно, `-race` в этой проверке не запускался из-за ограничения памяти машины.
