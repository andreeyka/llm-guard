# S1i. Вливание исправлений S1 в раскладку engine

Дата: 2026-11-30. Ветка `andreeyka/s1i-merge` от интеграционной `7375110` (Merge S5). Влита `andreeyka/s1-hotfix` до `466f1bd`: это коммиты `a8dd5be`, `6369a22` и `466f1bd` после прошлого слияния S1 (`859cf75`).

Коммиты:
- `dc668ec` — merge `--no-ff andreeyka/s1-hotfix` с разрешёнными конфликтами;
- коммит с этим отчётом.

Новой логики нет. Правки сверх слияния — только пути импортов и порядок импортов после `gofmt`.

## Как разрешены конфликты

| Файл | Конфликт | Разрешение |
|---|---|---|
| `internal/detect/meter.go`, `meter_test.go` | новые файлы S1 в каталоге, который S6 перенёс (file location) | git сам положил их в `engine/detect/`. Импорты `llm-guard/internal/{catalog,domain}` → `github.com/andreeyka/llm-guard/engine/{catalog,domain}` |
| `internal/guard/addon.go` | S6: `maskcore.Turn{…, Endpoint: …}`; S1: удалено поле `activeFlow.known` | структура S6 + логика S1: `turn := maskcore.Turn{Key, Endpoint: cmp.Or(endpoint.ID, endpoints.CompatibleID), Style}`, `activeFlow` без `known`. Допуск до чтения тела (`policy.Endpoints.Compatible`) и распознавание WebSocket-upgrade слиты автоматически |
| `internal/guard/decision.go` | S6: `x.turn.Budget`; S1: удалена ветка `!x.known && x.format == ""` | ветка удалена (S1), поле `x.turn.Budget` (S6). Все отказы идут через общий `unsupported` |

Автоматически слитые файлы, в которых правки S1 принесли старые импорты `llm-guard/internal/<pkg>` перенесённых пакетов: `engine/detect/matcher.go`, `engine/detect/run_filter_test.go`, `internal/guard/websocket_transport_test.go`. Импорты переведены на `github.com/andreeyka/llm-guard/engine/...`, блоки упорядочены `gofmt -w` (как в S6: один отсортированный блок).

### Сверка с diff S1 по смыслу

Для каждого `.go`/`.yaml` файла из `git diff 859cf75 466f1bd` сравнил набор добавленных и удалённых строк S1 с набором строк, которые слияние внесло в файл на новом месте (`internal/detect/*` → `engine/detect/*`, `internal/domain/*` → `engine/domain/*`, остальное на месте). Строки импортов `llm-guard/…` из сравнения исключены. Результат — совпадение для всех 27 файлов:

```
SAME internal/detect/{anchors_test,matcher,meter,meter_test,prepass,run_filter_test,scan}.go -> engine/detect/…
SAME internal/domain/{budget,work_policy}.go -> engine/domain/…
SAME internal/endpoints/{builtin.yaml,catalog.go,catalog_test.go,match.go}
SAME internal/guard/{addon,addon_test,admission,admission_e2e_test,admission_test,audit,audit_test,
     budget_e2e_test,decision,proxy_e2e_test,websocket_transport_test}.go
SAME config.example.yaml, third_party/go-mitmproxy/proxy/{entry,websocket}.go
```

Ни одна правка S1 не потерялась. Правки в scan, prepass, matcher и meter дошли до `engine/detect`, а compatible-пути — до `internal/endpoints`, который по решению S6 остался в хосте. Документация (`README.md`, `docs/configuration.md`, `config.example.yaml`, отчёт и рецензия S1) слилась без конфликтов. В `docs/configuration.md` нет ссылок на перенесённые пакеты: путь `internal/endpoints/builtin.yaml` по-прежнему верный. В отчётах S1 пути `internal/detect/...` остались как история, их я не правил.

Дополнительно: исходники `detect`, `domain`, `protocol`, `placeholder`, `alias`, `payload`, `state` и `catalog` (включая тесты) после слияния совпадают с веткой S1 построчно, не считая строк импорта. Файлы `engine/maskcore/{turn,fields,field_cache,fragment_cache,mask_cache,shadowed}.go` отличаются от `internal/guard/*` в S1 только переименованиями S6 (`budget` → `Budget`, `cache` → `Cache`, `discardCache` → `DiscardCache` и т. п.).

## Проверки

`GOCACHE=/home/user/llmguard-research/gocache-s1i`, `GOTMPDIR=/home/user/llmguard-research/gotmp-s1i`. Логи лежат в `/home/user/llmguard-research/s1i-logs/`.

```
# корень
$ gofmt -l engine internal cmd test console plugins     # пусто
$ go vet ./...                                          # без замечаний (только cgo-предупреждения sqlite3)
$ go vet -tags 'acceptance loadtest' ./test/acceptance/ # без замечаний
$ go test ./...
ok cmd/llm-guard 11.2s  ok access  ok acmeip  ok alerts  ok config  ok endpoints  ok gitleaks
ok internal/guard 36.2s  ok inspector  ok journal  ok rulebundle  ok rulehistory  ok rulesmgr 40.2s
$ go test -tags acceptance ./test/acceptance/
ok  llm-guard/test/acceptance 4.757s

# engine
$ go vet ./... && CGO_ENABLED=0 go build ./...          # OK
$ go test ./...
ok engine  ok alias  ok catalog  ok detect 5.6s  ok domain  ok geocoord  ok maskcore 5.3s
ok placeholder  ok protocol  ok ruleset  ok state   (payload, rules — без тестов)
$ go test -race ./detect/ ./maskcore/
ok  engine/detect 61.0s   ok  engine/maskcore 45.2s
$ go list -deps ./... | grep -E 'llm-guard/internal|^llm-guard|/config$|/journal$'   # пусто (222 пакета, корня нет)

# console
$ go vet ./... && go test ./...
ok  github.com/andreeyka/llm-guard/console

# plugins/cliproxy
$ gofmt -l . && go vet ./... && go test ./...
ok  plugins/cliproxy/internal/abi   ok  plugins/cliproxy/internal/guard

# патч mitmproxy (S1 R4)
$ cd third_party/go-mitmproxy && GOWORK=off go vet ./proxy/ && GOWORK=off go test ./proxy/
ok  github.com/lqqyt2423/go-mitmproxy/proxy
```

В `third_party/go-mitmproxy` нужен `GOWORK=off`: модуль не входит в `go.work`. Это было так и до слияния.

### Регрессионные тесты S1 в новой раскладке

`go test -count=1 -v`, по именам:

```
internal/guard:
--- PASS: TestCompatibleGatewayFailsClosed (1.72s)      # допуск совместимых путей, сквозной
--- PASS: TestUnsupportedDecision, TestEndpointAdmission, TestJournalSafeCapture
--- PASS: TestBudgetRefusalNeverReachesProvider (0.25s) # «0 байт провайдеру»
--- PASS: TestTwoMiBHistoriesMaskedByDefault (2.93s)
--- PASS: TestWebSocketUpgradeToEndpointRefused, TestWebSocketPassIsJournaled
--- PASS: TestWebSocketTransport (0.67s), TestWebSocketHeaderVariants   # ws/wss через настоящий прокси
engine/detect:
--- PASS: TestMatcherChargesEveryByte, TestEngineChargesRejectedRuns, TestMatcherStopsAtBudget
--- PASS: TestAnchorFallbackChargesWork, TestAnchorBudgetParity                  # бюджет matcher
internal/endpoints:
--- PASS: TestCompatiblePaths
```

### BenchmarkMaskingCorpus: ветка S1 и слияние

База — `git archive 466f1bd` в `/home/user/llmguard-research/s1i-bench`. Оба тестовых бинарника `internal/guard` собраны заранее. Прогоны чередовались по каждому корпусу (S1, слияние, S1, слияние…), 5 раундов, `-benchtime 5x -benchmem`, 4 CPU. Load average за время прогона снизился с 6.6 до 4.0: параллельно работали другие исполнители. Сырые строки — в `s1i-logs/bench2.txt`.

| Корпус | S1, мин | слияние, мин | S1, медиана | слияние, медиана | B/op S1 / слияние | allocs/op S1 / слияние |
|---|---:|---:|---:|---:|---:|---:|
| code 100 KiB | 43.1 мс | 43.6 мс | 45.6 мс | 46.1 мс | 2.63 M / 2.62 M | 13 111 / 13 036 |
| code 1600 KiB | 662 мс | 660 мс | 674 мс | 677 мс | 40.9 M / 40.9 M | 196 240 / 196 286 |
| logs 100 KiB | 91.0 мс | 90.7 мс | 94.4 мс | 95.1 мс | 11.6 M / 11.6 M | 76 757 / 76 843 |
| logs 1600 KiB | 1 468 мс | 1 461 мс | 1 482 мс | 1 559 мс | 200 M / 200 M | 1 223 286 / 1 223 153 |

Регрессии нет: минимумы совпадают в пределах ±1 %, память и аллокации тоже. Медиана logs 1600 KiB у слияния выше на 5 %, но разброс внутри серии слияния — 1461–1635 мс, а горячий путь побайтно тот же, что в S1 (см. сверку выше). Первый прогон (`s1i-logs/bench.txt`, load average около 8) дал паритет в первом раунде и всплески до ×3 в последующих раундах на обеих сторонах. Его я не учитывал.

## Ломающие изменения

Новых нет. Действуют ломающие изменения S1 (`docs/research/engine-extraction/impl/S1-hotfix.md`, раздел «Ломающие изменения и миграционная заметка») и S6 (пути пакетов). Для кода в новой раскладке: поле `activeFlow.known` и `guard.pathFormat` удалены, а `scanMeter` и `WorkBudget.ChargeScanBytes` находятся в `engine/detect` и `engine/domain`.

## Не сделано

- `-tags 'acceptance loadtest'` (10 и 32 MiB) не запускал, только `go vet` с этими тегами. Логика не менялась, скорость сравнивает бенчмарк.
- Логических правок не понадобилось.

## Открытые вопросы

Нет.
