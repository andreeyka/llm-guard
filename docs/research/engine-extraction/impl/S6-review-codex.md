# S6 — рецензия Codex

Дата: 2026-11-30. Проверены `andreeyka/s6-engine-move`, HEAD `b19f3ff2dedf6c5054c27341973788a2a5c3db5b`, diff `ebc01a8..b19f3ff` с `-M`, отчёт S6, раскладка и этапы плана 10, `docs/engine/contract.md`. Интеграционный `56ea3d2` отдельно не тестировался. Код не менялся, коммитов нет.

**Вердикт: блокеров и важных замечаний к переносу не обнаружено. S6 можно принимать.** Перенос сохраняет поведение проверенных путей; тестовые функции не потеряны, standalone engine и корневой хост работают без `go.work`. Ниже — два небольших замечания к описанию границ нового модуля, не функциональные регрессии.

## Таблица находок

| Важность | file:line | Суть | Предложение |
|---|---|---|---|
| мелочь | `docs/running.md:199–200` | «Чистый Go без cgo» можно прочитать как отсутствие cgo в любом графе сборки. При обычном `CGO_ENABLED=1` транзитивный stdlib `net` включает CgoFiles и `runtime/cgo`; при `CGO_ENABLED=0` весь engine действительно собирается и тестируется без них. Это не обязательная зависимость движка от C и не нарушение цели S6. | Уточнить формулировку: «не требует cgo; сборка без C — с CGO_ENABLED=0», привести соответствующую команду. Не заменять publicsuffix только ради этого транзитивного импорта. |
| мелочь | `engine/ruleset/ruleset.go:35–58`; `engine/maskcore/doc.go:1` | Временно публичные пакеты выглядят как обычный внешний API. `Set` назван immutable, но имеет доступные для записи map/slice/Catalog/Below; неизменяемость остаётся обязанностью потребителя, как ранее у снимка rulesmgr. Теперь этот договор особенно важен на межмодульной границе: изменение metadata без пересборки не обновляет Revision/Engine. Текущие потребители таких изменений не делают. | В package/type docs явно обозначить временный внутренний API до S15 и запрет мутации опубликованного Set, включая вложенные значения. В стабильном API S9 возвращать DTO/копии вместо этих структур; не принимать обязательство совместимости для `engine/<pkg>`. Переписывать контейнеры в рамках механического S6 не требуется. |

## 1. Механичность переноса

Автоматическое сравнение переименованных production Go-файлов после нормализации импортных путей, package guard → maskcore, переименованных cache-символов и выбранных полей Turn дало **80 совпадающих файлов**. Шесть оставшихся проверены вручную:

- `catalog/decode.go`, `catalog/load.go`: только перестановка импортов после изменения пути;
- `maskcore/fields.go`: `StyleFor` перенесён в хост без изменения выражения, `Endpoint` экспортирован;
- `maskcore/mask_cache.go`: новый независимый тип CacheLimits, экспорт Cache/NewCache/Close/PublishCache/DiscardCache, переименование полей; алгоритмы pin/retain/expire/publication не менялись;
- `maskcore/shadowed.go`: источник константы изменён, значение осталось 64;
- `maskcore/turn.go`: экспорт четырёх полей, комментарии и переименования вызовов, без изменения ветвлений, бюджетов, стадирования, alias handling и observe.

Это вспомогательное текстовое сравнение, а не формальное доказательство AST-эквивалентности. Его список сохранён в `/home/user/llmguard-research/s6-normalized-files.txt`; весь diff — `s6-full.diff` в том же каталоге. Остальные изменённые production-файлы хоста также просмотрены: замена импортов/квалификаторов, новые вызовы перенесённых функций и композиция Snapshot.

Все три YAML-файла встроенных правил и `embed.go` имеют **те же git blob IDs**, что до переноса. Детектор, matcher, domain budgets, protocol и state перенесены без новых алгоритмов. Уже известные замечания рецензии S1 к admission и matcher этот механический перенос не исправляет и не усугубляет; здесь они не объявляются новыми дефектами S6.

`ruleset.Compile` сохраняет последовательность старого `Manager.build`: builtins → bundles → project layers → clone → console → примеры → detect.New → EffectiveYAML → hash правил в порядке приоритета → exceptions → endpoints. Хост передаёт ровно один элемент `Bound: []any{in.routes.Entries()}`, поэтому сериализованный хвост хеша прежний. `nil` console и пустой, но ненулевой console по-прежнему различаются. `Configured`, Expires, Sources, Orphans, Catalog/Below и оборачивание ConfigError в LayerError сохранены.

Тела `RunExamples` и `checkExamples` сверены со старым кодом и совпадают буквально. Rule/Base изменили только получателя и названия полей. Совпадение ревизий, уже проверенное автором и координатором, согласуется с этим сравнением; отдельную старую сборку для третьего прогона hash parity не создавал.

## 2. Отвязка от config и journal

| Граница | До / после | Вывод |
|---|---|---|
| Cache | `config.CacheConfig` → `maskcore.CacheLimits`, те же MaxBytes/MaxEntries/TTL | Хост делает явное преобразование структуры; `NewCache` вызывается при тех же `cfg.Cache != nil && Mode == mask`, с тем же `time.Now`. Валидация конфигурации осталась в config. Новых defaults нет. |
| Style | `StyleFor(config.Config)` из fields.go → guard/addon.go | Та же проверка MaskStyleEnhanced и то же значение MaskDomain. |
| Shadowed | `journal.ShadowedLimit` → `maskcore.ShadowedLimit` | Оба равны 64; mergeShadowed не изменён. Новый host test проверяет вместимость журнала. |
| Private copy | journal.Body-обёртка в guard + `maskcore.RevealsNothing` | Сохранились ранний отказ для !Available/Truncated, all-member JSON walk, observer вместе с enforce, исключение issued aliases, единый WorkBudget и отказ при ошибке/находке. Хост передаёт прежний `2*journal.BodyLimit` = 256 KiB. Исходный journal.Body возвращается только при true. |
| Revision | `Turn.Revision` отдельно от `Turn.RuleVersion` | Прежняя семантика сохранена: первая заполняется для кеша всегда, вторая — provenance при журналировании. Их объединение было бы изменением поведения; S6 его не делает. |

В production engine нет импортов config/journal и root-модуля. Переданный `fs.FS` может читать файлы по воле хоста, но engine сам не выбирает CWD/каталоги и не вызывает `os.Open`, `os.ReadFile`, `os.Getwd`. Фраза «не читает файлы» у ruleset означает отсутствие ambient filesystem policy, а не отсутствие обращений к предоставленному fs.FS.

## 3. Граф зависимостей и net/http

Проверено `GOWORK=off CGO_ENABLED=0 go list -deps -test -json ./...` внутри engine: **262 записи графа** с тестовыми вариантами, **нет CgoFiles**, mitmproxy, SQLite, CPA, `llm-guard/internal/*`. Внешние импорты кода движка ограничены:

- `golang.org/x/net/idna`, `golang.org/x/net/publicsuffix`;
- `golang.org/x/text/cases`, `language`, `transform`;
- `gopkg.in/yaml.v3`.

Путь `publicsuffix → net/http/cookiejar → net/http` подтверждён графом. Это использование таблицы public suffix и совместимости с cookiejar, а не HTTP-клиента движка. Свои сетевые клиенты, слушатели, транспортные callbacks и журналирование в engine не добавлены. **Считаю эту зависимость допустимой**, в том числе для S15: требование — отсутствие транспортного поведения/обязательного cgo, а не запрет стандартного пакета по имени. Замена PSL-библиотеки ради пустого grep добавила бы риск различий в распознавании доменов.

При `CGO_ENABLED=1` обнаружены только стандартные cgo-узлы `net` и `runtime/cgo`; это объясняет первую мелочь в таблице. Подтверждены сборка и тесты с выключенным cgo, включая внешний consumer. Граф сохранён в `/home/user/llmguard-research/s6-engine-deps.json`.

## 4. Что осталось в корне

Оставить endpoints в хосте обоснованно: URL/scheme/port/path matching определяет, что транспорт перехватывает. В engine передаётся непрозрачный Endpoint ID для rule scope; путь HTTP и выбор wire format остаются хосту. Таблица endpoints по-прежнему участвует в общей ревизии через Bound.

В rulesmgr остались filesystem ownership, правила CWD, bundles/packs, remote acquisition, console mutations, watcher/expiry/promote, атомарная публикация Snapshot и SIGHUP-интеграция. Эти алгоритмы не удалены и не переписаны; build теперь делегирует чистую компиляцию. Сохранены `slices.Concat(in.bundles, in.layers)` и последний console layer. Перенос RunExamples сопровождается обновлением его потребителей в inspector. Ошибок с отсутствующим паком, потерей watcher либо изменением default paths по diff не обнаружено; соответствующие существующие root tests прошли.

## 5. Модули и сборка хостов

- Корневой `require engine v0.0.0` + `replace => ./engine` достаточны: `GOWORK=off go build ./...` и `go test ./...` прошли.
- Engine имеет собственные go.mod/go.sum, не требует корневого replace на mitmproxy; `GOWORK=off CGO_ENABLED=0 go build ./...` и `go test ./...` прошли.
- `go.work` объединяет root/engine/console; явная сборка `go build ./... ./engine/... ./console/...` также прошла. S7 добавит свой модуль отдельно, как предусмотрено планом.
- Дополнительно создан **вне репозитория** consumer `/home/user/llmguard-research/s6-consumer`: собственный go.mod, require engine + локальный replace, `GOWORK=off CGO_ENABLED=0 go run -mod=mod .`. Из чужого CWD он компилирует rules.FS через ruleset, создаёт кеш, маскирует JSON, проверяет RevealsNothing и публикует кеш. Вывод: `rules=310 findings=2 masked=true private_copy=true`.
- `go test ./...` из корня не включает вложенные модули даже с go.work; это верно описано в running.md. В общей release/CI-команде следует сохранять отдельные проверки модулей.

## 6. Экспорт и S15

Новые экспорты maskcore нужны действующему guard: Turn.Endpoint/Budget/Cache/Revision, CacheLimits/NewCache/Close, PublishCache/DiscardCache, RevealsNothing и ShadowedLimit. `StyleFor` остался с config в хосте. Независимого второго алгоритма/compatibility wrapper не введено.

В ruleset экспорт Catalog/Below нужен оставшейся управляющей части rulesmgr, а Bound позволяет включить host settings в revision без импорта endpoints. Большинство остальных полей Set уже были экспортированы у Snapshot. Постоянной зависимости **контракта `engine/*.go`** от этих временных пакетов не появилось: файлы S2 не менялись, их типы по-прежнему самостоятельны. Поэтому механическое закрытие пакетов на S15 возможно после миграций S8/S9/S11. Не следует объявлять нынешние подпакеты стабильными или выпускать потребителей, которых затем нельзя перевести на Evaluate/Policy/Exchange — это и есть вторая мелочь таблицы.

Публичные `engine.Compile/New/Exchange` остаются заглушками S2. Это предусмотренное состояние перед S9, не дефект S6; прохождение их stub tests не означает готовый runtime движка.

## 7. Сохранность тестов

Инвентаризация объявлений Test/Benchmark/Fuzz/Example по всем отслеживаемым `*_test.go`, кроме third_party, на обоих коммитах:

| Область | ebc01a8 | b19f3ff |
|---|---:|---:|
| Весь репозиторий | 370 Test + 2 Benchmark | 374 Test + 2 Benchmark |
| guard до / guard + maskcore после | 95 Test + 2 Benchmark | 96 Test + 2 Benchmark |
| Root module (все объявления) | 363 | 223 |
| Engine module (все объявления) | 3 | 147 |
| Console module | 6 | 6 |

**Исчезнувших имён нет.** Добавились только TestRevisionCoversRulesAndBound, TestConsoleLayerAppliesLast, TestExamplesGateTheSet и TestShadowedLimitFitsJournal. Инвентарь с путями: `/home/user/llmguard-research/s6-test-inventory.json`. Подтесты отдельно не подсчитывались.

Просмотрены изменения тестов, где простого сохранения имени недостаточно. TestDSNAllCredentials перенесён из addon_test в Turn-тест; TestCacheCatalogReload остался в guard; TestFragmentSignedRequestDiscards теперь проверяет rescan через Engine.Costs после отклонённого подписанного запроса, а не внутреннюю map кеша. Это содержательная внешняя проверка отсутствия публикации. Helpers и прежний quadratic oracle CoveredBy сохранены. Замена fixtureAddon на catalog.Load + detect.New даёт тот же встроенный каталог; проверки файловых слоёв остаются в rulesmgr/guard.

## Выполненные команды

Во всех Go-прогонах использованы `GOCACHE=/home/user/llmguard-research/gocache-review-s6` и `GOTMPDIR=/home/user/llmguard-research/gotmp-review-s6`. Все перечисленные команды завершились с exit 0.

| Где / команда | Результат | Лог в `/home/user/llmguard-research/` |
|---|---|---|
| root: `GOWORK=off go test ./...` | PASS; guard 42.848s, rulesmgr 131.517s | `s6-root-tests.log` |
| root: `GOWORK=off go build ./...` | PASS | `s6-root-build.log` |
| root: `GOWORK=off go vet ./...` | PASS | `s6-root-vet.log` |
| root: `go build ./... ./engine/... ./console/...` | PASS, workspace mode | `s6-workspace-build.log` |
| root: `GOWORK=off go test -tags acceptance ./test/acceptance/ -count=1` | PASS, 16.750s | `s6-acceptance.log` |
| engine: `GOWORK=off CGO_ENABLED=0 go test ./...` | PASS, все пакеты | `s6-engine-tests.log` |
| engine: `GOWORK=off CGO_ENABLED=0 go build ./...` | PASS | `s6-engine-build.log` |
| engine: `GOWORK=off CGO_ENABLED=0 go vet ./...` | PASS | `s6-engine-vet.log` |
| engine: `GOWORK=off go test -race ./maskcore ./protocol ./ruleset` | PASS: 67.156s / 2.182s / 18.126s | `s6-engine-race.log` |
| console: `GOWORK=off go test ./...` | PASS | `s6-console-tests.log` |
| внешний consumer: `GOWORK=off CGO_ENABLED=0 go run -mod=mod .` | PASS | `s6-consumer.log` |
| root: `GOWORK=off go test ./internal/guard -run '^$' -bench BenchmarkMaskingCorpus -benchtime 1x -count=1` | PASS, все четыре корпуса маскируются | `s6-review-bench.log` |

Одиночный benchmark при параллельной нагрузке дал code 100/1600 KiB: 160.4/1485.9 мс, logs 100/1600 KiB: 424.0/3639.7 мс. Он проверяет работоспособность сценариев; **не является парным perf-сравнением** с baseline, выводов об ускорении/регрессии по нему не делаю. Авторское чередующееся сравнение не повторял. Полная нагрузочная матрица 10/32 МиБ не запускалась. Предупреждения C-компилятора sqlite3 в root-сборке не относятся к графу engine.

## Итог для координатора

Блокеров: **нет**. Исправлений кода для принятия S6 не требуется. Остались две необязательные правки документации/договора потребителей; реализация публичного API и закрытие временных пакетов остаются задачами S9/S15.
