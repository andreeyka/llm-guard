# S6. Перенос ядра в модуль engine (W1)

Дата: 2026-11-30. Ветка `andreeyka/s6-engine-move` от `ebc01a8` (слияние S1). Поведение не менялось: тот же код, другие пути, ядро отвязано от config и journal.

Коммиты (по слоям, чтобы ревью шло по шагам):

| Коммит | Что |
|---|---|
| `c36ff44` | `engine/go.mod` подключён к корню (require + replace), `go.work`; перенос domain, geocoord, placeholder, alias, payload, state |
| `7ddfdb0` | перенос protocol |
| `025922e` | перенос catalog и `rules/` → `engine/rules` |
| `71c2281` | перенос detect |
| `999d1a8` | Turn-файлы guard → `engine/maskcore`, снятие рёбер на config и journal, раскладка тестов |
| `bb009f4` | разрез rulesmgr: компиляция снимка → `engine/ruleset` |
| `19cc46b` | docs: configuration.md, running.md |
| последний | этот отчёт |

## Карта «старый путь → новый путь»

Импортный путь пакетов движка: `github.com/andreeyka/llm-guard/engine/<pkg>`.

| Было | Стало | Как |
|---|---|---|
| `internal/domain` | `engine/domain` | `git mv`, правка импортов |
| `internal/geocoord` | `engine/geocoord` | то же |
| `internal/placeholder` | `engine/placeholder` | то же |
| `internal/alias` | `engine/alias` | то же |
| `internal/payload` | `engine/payload` | то же |
| `internal/state` | `engine/state` | то же; вывод scope из HTTP (`internal/guard/scope.go`) остался в хосте |
| `internal/protocol` | `engine/protocol` | то же |
| `internal/catalog` | `engine/catalog` | то же |
| `rules/` (`embed.go` + YAML) | `engine/rules/` | то же; `rules.FS` теперь `github.com/andreeyka/llm-guard/engine/rules` |
| `internal/detect` | `engine/detect` | то же |
| `internal/guard/{turn,fields,field_cache,fragment_cache,mask_cache,shadowed,private_copy}.go` | `engine/maskcore/` | `git mv` + правки ниже; копий нет |
| `internal/rulesmgr.(*Manager).build`, `checkExamples`, `RunExamples`, поля `Snapshot` | `engine/ruleset`: `Compile`, `checkExamples`, `RunExamples`, `Set` | перенос кода; `rulesmgr.Snapshot` встраивает `ruleset.Set` |

Git распознаёт переносы как переименования (123 rename в `git diff -M --summary ebc01a8 HEAD`; например `detect/scan.go` 98 %, `detect/matcher.go` 100 %). `private_copy.go` переписан почти целиком, поэтому git видит его как удаление и создание.

### Новое API maskcore

| Было (guard, неэкспортировано или на типах хоста) | Стало (maskcore) |
|---|---|
| `Style`, `StyleFor(config.Config)` | `maskcore.Style`; `guard.StyleFor(config.Config) maskcore.Style` остался в хосте |
| `maskCache`, `newMaskCache(config.CacheConfig, now)`, `close()` | `maskcore.Cache`, `NewCache(CacheLimits, now)`, `Close()`; `CacheLimits{MaxBytes, MaxEntries, TTL}` |
| поля `Turn.endpoint`, `budget`, `cache`, `revision` | экспортированные `Turn.Endpoint`, `Budget`, `Cache`, `Revision` (их заполняет хост) |
| `publishCache()`, `discardCache()` | `PublishCache()`, `DiscardCache()` |
| `journal.ShadowedLimit` в `mergeShadowed` | `maskcore.ShadowedLimit` (64); тест хоста `TestShadowedLimitFitsJournal` следит, что журнал хранит не меньше |
| `privateCopy(ctx, engine, journal.Body, *Turn) journal.Body` | `maskcore.RevealsNothing(ctx, engine, body []byte, *Turn, limit int) bool`; обёртка `privateCopy` над `journal.Body` осталась в `guard/audit.go` и передаёт `limit = 2*journal.BodyLimit`, как раньше |

`Turn.Revision` (ключ кеша) и `Turn.RuleVersion` (provenance пар) по-прежнему два поля: аддон заполняет `Revision` всегда, а `RuleVersion` — только при журнале. Объединение изменило бы поведение, поэтому его оставил S9.

### ruleset

```go
type Input struct {
	Builtins fs.FS              // встроенный каталог (хост передаёт rules.FS)
	Layers   []catalog.LayerFile // бандлы, затем слои проекта
	Console  *catalog.LayerFile  // слой консоли, последний; nil — нет
	Bound    []any               // настройки хоста, входящие в ревизию (таблица endpoint)
}
func Compile(Input) (*Set, error)
func RunExamples(catalog.Rule, ...catalog.Exception) error
func (*Set) Rule(id) / Base(id)
```

Ревизия считается так же, как раньше. Сначала правила по порядку, затем исключения, затем элементы `Bound`. rulesmgr передаёт `Bound: []any{routes.Entries()}`. Проверил старым и новым кодом на одних входах:

```
            baseline ebc01a8                                                   S6
REV-empty   ba2fa5ee311e5ff7e6e328f6dad2814bf16de7a39f0d11dae31da28a8a53ebac   ba2fa5ee311e…53ebac
REV-layers  232bc824dba81e1f9a3a5d8e8bd2cd6cff15545394f3dcdb87fce35e4b877068   232bc824dba8…877068
```

(`REV-layers` — слой проекта с правилом и консольный патч действия.) Ревизии в журнале и истории правил после обновления не меняются.

## Что осталось в корне и почему

| Пакет | Почему |
|---|---|
| `internal/guard` (Addon, admission, audit, decision, encoding, scope, stream) | mitm-аддон, HTTP, сжатие, вывод scope из HTTP, журнал. Импортирует `engine/maskcore` |
| `internal/rulesmgr` | ФС (`rules.d`, `endpoints.d`, атомарная запись), бандлы и сеть (`rulebundle`), консольные операции, expiry, promote, watcher, SIGHUP. Позже S8 перенесёт его в console. Компилирует через `ruleset.Compile` |
| `internal/endpoints` | Решение «по факту»: это маршрутизация по `url.URL` (`Match`), то есть работа хоста. Движку нужен только ID endpoint как непрозрачная строка (`Turn.Endpoint`, `detect.FieldContext.Endpoint`) и формат, который хост уже выбрал. Таблица маршрутов входит в ревизию через `ruleset.Input.Bound` |
| `internal/rulebundle`, `internal/gitleaks` | сеть и подписи бандлов; CLI-инструмент импорта |
| `internal/config`, `access`, `acmeip` | конфигурация и сеть хоста |
| `internal/journal`, `rulehistory`, `alerts`, `inspector` | консоль и SQLite (поток S8) |

Пути по умолчанию от CWD (`./rules.d`, `./endpoints.d`) остались только в хосте: `rulesmgr.New`/`NewWithEndpoints` и `config`. В engine нет `os.Open`, `os.ReadFile`, `os.Getwd` и путей вида `./…` (`grep` по не-тестовым файлам пуст).

## Ядро без config, journal и глобального логгера

- `engine/` — отдельный модуль. Импортировать `llm-guard/internal/*` он не может, и в `go list -deps -test ./...` их нет.
- Замены: `StyleFor(config.Config)` → `maskcore.Style` и `guard.StyleFor`; `config.CacheConfig` → `maskcore.CacheLimits`, хост конвертирует так: `maskcore.CacheLimits(*cfg.Cache)`; `journal.ShadowedLimit` → `maskcore.ShadowedLimit`; `journal.Body` → `[]byte` в `RevealsNothing`. `PackConfig` и `RemoteConfig` нужны только источникам бандлов и остались в rulesmgr (хост).
- Логирование. В engine нет вызовов `slog.*` и `log`. Логгер не понадобился: всё, что писало в slog (rulesmgr: загрузка правил, бандлы, expiry, promote), осталось в хосте. `domain.SecretText`/`SessionKey` реализуют `slog.LogValuer` (маскируют значение при логировании хостом) — это интерфейс, а не запись в глобальный логгер.

## Граф зависимостей engine

```
alias      → domain geocoord
catalog    → domain rules                                  + gopkg.in/yaml.v3
detect     → alias catalog domain geocoord placeholder     + golang.org/x/net/{idna,publicsuffix}, golang.org/x/text/{cases,language,transform}
maskcore   → alias detect domain geocoord payload placeholder protocol state
payload    → domain placeholder
placeholder→ domain
protocol   → domain geocoord payload placeholder
ruleset    → catalog detect domain                         + gopkg.in/yaml.v3
state      → domain
domain, geocoord, rules → только stdlib
engine (контракт S2) → только stdlib, подпакеты пока не импортирует
```

`engine/go.mod`: `gopkg.in/yaml.v3 v3.0.1`, `golang.org/x/net v0.62.0`, `golang.org/x/text v0.44.0` (версии как в корне).

Замечание: `golang.org/x/net/publicsuffix` импортирует `net/http/cookiejar`, поэтому `net/http` попадает в `go list -deps` пакетов detect и maskcore. Так было и до переноса. Сеть движок не использует (слушателей и клиентов нет). Если S15 захочет убрать `net/http` из графа, придётся заменить publicsuffix.

## Корень и go.work

- `go.mod`: `require github.com/andreeyka/llm-guard/engine v0.0.0` и `replace github.com/andreeyka/llm-guard/engine => ./engine`.
- `go.work` (`go 1.26.0`): `use (. ./console ./engine)`. Плагин добавит себя сам в S7. Replace в корне совместим с go.work, сборка проходит в обоих режимах; `GOWORK=off go build ./...` в корне тоже проходит.
- console/ не менялся.

## Тесты

Тесты переехали вместе с пакетами. Тесты Turn, которым нужны внутренности (кеш, `mint`, `maskField`, `coverObserved`, `protectAliasSpans`), перешли в `engine/maskcore`: `turn_test`, `structures_test`, `tool_stream_test`, `coordinate_policy_test`, `geojson_text_test`, `implicit_mint_test`, `argument_fields_test`, `fragment_cache_test`, `field_cache_test` и модульная часть `observe_sweep_test`; туда же — `TestDSNAllCredentials` из `addon_test`. Где тест брал движок через `fixtureAddon`, теперь `testEngine` (тот же встроенный каталог, `catalog.Load` + `detect.New`). Небольшие тестовые помощники продублированы в `maskcore/helpers_test.go`: `wireDelta`, `markerIn`, `syntheticEmailMarker`, а также `quadraticCoveredBy`/`coveredBy` в обоих `observe_sweep_test`.

В guard остались тесты аддона на экспортированном API: потоки (`stream_test`), e2e, матрица провайдеров, `TestObserveRulesCoverageOnCorpus`. В новый `guard/cache_test.go` ушли `TestCacheCatalogReload` и `TestFragmentSignedRequestDiscards`. Последний раньше заглядывал во внутренности кеша (`fragmentKey`, `publishedFragment`). Теперь он проверяет то же поведение снаружи: после отказа `signed_body` тот же запрос без подписи сканируется заново (`engine.Costs()` растёт), то есть записи отказанного запроса не опубликованы.

Число тестов сохранилось: 97 функций Test/Benchmark из `internal/guard` до переноса = 97 в `internal/guard` + `engine/maskcore` после, плюс новый `TestShadowedLimitFitsJournal`. Новые тесты `engine/ruleset`: ревизия и `Bound`, консольный слой последним (`Configured`, `Rule`/`Base`), примеры с ошибкой `LayerError{File}` + `ConfigErrorExample`.

### Команды и вывод

`GOCACHE=/home/user/llmguard-research/gocache-s6`, `GOTMPDIR=/home/user/llmguard-research/gotmp-s6`.

```
# корень
$ gofmt -l cmd internal test engine console            # пусто
$ go vet ./...                                          # без замечаний (только предупреждения cgo sqlite3)
$ go test ./...
ok  llm-guard/cmd/llm-guard  ok internal/access  ok internal/acmeip  ok internal/alerts
ok  internal/config  ok internal/endpoints  ok internal/gitleaks  ok internal/guard
ok  internal/inspector  ok internal/journal  ok internal/rulebundle  ok internal/rulehistory
ok  internal/rulesmgr
$ go test -tags acceptance ./test/acceptance/
ok  llm-guard/test/acceptance 5.365s

# engine
$ cd engine && CGO_ENABLED=0 go build ./...             # OK (и с GOWORK=off)
$ go list -deps -test ./... | grep -E 'mitmproxy|sqlite|CLIProxyAPI|router-for-me|^llm-guard'   # пусто
$ go vet ./...                                          # OK
$ go test ./...
ok engine  ok alias  ok catalog  ok detect  ok domain  ok geocoord  ok maskcore
ok placeholder  ok protocol  ok ruleset  ok state   (payload, rules — без тестов)
$ go test -race ./maskcore/ ./protocol/
ok  engine/maskcore 57.8s   ok  engine/protocol 1.9s

# console
$ cd console && gofmt -l . && go vet ./... && go test ./...
ok  github.com/andreeyka/llm-guard/console
```

### Бенчмарк BenchmarkMaskingCorpus

`go test ./internal/guard/ -run '^$' -bench BenchmarkMaskingCorpus -benchtime 5x`, 4 CPU. Базовая версия — отдельная рабочая копия `ebc01a8`. Прогоны чередовались (база, S6, база, S6…), чтобы фоновая нагрузка машины влияла на обе стороны одинаково. Ниже медианы.

| Корпус | До (ebc01a8) | После (S6) | Δ |
|---|---:|---:|---:|
| code 100 KiB | 43.2 мс | 42.4 мс | −1.9 % |
| code 1600 KiB | 655.1 мс | 640.4 мс | −2.2 % |
| logs 100 KiB | 91.9 мс | 86.8 мс | −5.5 % |
| logs 1600 KiB | 1472.6 мс | 1430.4 мс | −2.9 % |

По 6 прогонов на сторону. Аллокации на операцию совпадают в пределах разброса: code 100 KiB — около 2.5–2.6 МБ и 12.8–13.1 тыс. аллокаций, logs 1600 KiB — около 200 МБ и 1.22 млн. Регрессии нет. Разница в пользу S6 — это шум общей машины: код горячего пути не менялся. В первом одиночном прогоне базы был выброс 3.4 с на logs 1600 KiB.

## Отклонения от плана

1. **endpoints остался в корне** (задание разрешало решить по факту). Причина — в разделе «Что осталось в корне».
2. **Компиляция — отдельный пакет `engine/ruleset`, а не catalog.** В catalog её не поместить: detect импортирует catalog, и получился бы цикл.
3. **Логгер в ядро не передаётся.** После разреза в ядре не осталось ни одной записи в лог, поэтому параметр logger был бы мёртвым. События для журнала и консоли — работа S9 (контракт `EventSink`).
4. **Коммиты переноса совмещают `git mv` и правку импортов.** Предупреждение координатора о раздельных коммитах пришло, когда переносы уже были сделаны. Похожесть переименований 98–100 % (импорты — 1–3 строки на файл), поэтому слияние правок S1 из `internal/detect/scan.go` и `matcher.go` пойдёт по переименованиям. `internal/guard/addon.go` и `decision.go` остались на месте, правки в них небольшие (`maskcore.` и экспортированные поля). Конфликты возможны только в строках импортов и в местах, которые S6 менял по смыслу.
5. **Контракт S2 (`engine/*.go`) и `docs/engine` не тронуты.** Чтобы его реализовать, правка не понадобилась. Для S9: `engine.Style` дублирует `maskcore.Style`, `engine.CacheOptions` — `maskcore.CacheLimits`, `PolicySpec.Layers/Builtins` ложатся на `ruleset.Input`; `Bound` нужен, чтобы ревизия покрывала настройки (`Revision identifies an immutable compiled policy including all its settings`).

## Ломающие изменения

Для пользователей прокси ломающих изменений нет: конфигурация, CLI, ревизии и поведение прежние.

Для разработчиков:
- пути пакетов ядра: `llm-guard/internal/<pkg>` → `github.com/andreeyka/llm-guard/engine/<pkg>`; `llm-guard/rules` → `github.com/andreeyka/llm-guard/engine/rules`;
- `guard.Turn`/`guard.Style` → `maskcore.Turn`/`maskcore.Style`;
- `rulesmgr.RunExamples` → `ruleset.RunExamples`;
- `rulesmgr.Snapshot` получает поля через встроенный `ruleset.Set`; составной литерал `Snapshot{Engine: …}` вне пакета больше не собирается (вне rulesmgr таких не было);
- тесты движка запускаются из `engine/` (`go test ./...` в корне их не включает).

## Не сделано

- `-tags 'acceptance loadtest'` (10 и 32 MiB) не запускал: это нагрузочный прогон S1, логика масок не менялась. Сравнение скорости даёт бенчмарк выше.
- Публичный API `engine` (Compile, Exchange и т. д.) — это S9. Перенос в `engine/internal` — S15.

## Открытые вопросы

1. `net/http` в графе engine приходит через `x/net/publicsuffix` → `cookiejar`. Допустимо ли это для S15 или publicsuffix стоит заменить?
2. `domain/work_policy.go` в комментарии ссылается на корпуса `internal/guard/corpus_test.go` из корневого модуля. Переносить ли генератор корпусов в engine — для S9 и S14, где нужны бенчмарки на уровне движка?
