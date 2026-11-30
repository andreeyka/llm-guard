# S8. Модуль консоли (W6)

Дата: 2026-11-30. Ветка `andreeyka/s8-console` от `56ea3d2` (интеграционная ветка после S6/S7).

Управляющая плоскость переехала из корня в модуль `github.com/andreeyka/llm-guard/console`, и на ней реализован контракт S3. Прокси работает с прежней конфигурацией: консоль на `admin.listen` (:9081), `/api/v1`, вход по ключу и сессия на 30 дней. Новое: правка правил, примеры, фрагменты и прогоны теперь идут через публичный `engine.Evaluate`. Пока S9 не влит, эти функции отвечают 501, остальная консоль работает как раньше (подробнее в «Что не сделано»).

## Коммиты

| Коммит | Что |
|---|---|
| `eef83ca` | только `git mv`: `internal/{inspector,journal,alerts,rulehistory,rulesmgr,rulebundle,endpoints}` → `console/<pkg>` |
| `7b19256` | правка импортов, `console/go.mod`; разрез рёбер на корень (config, access) |
| `2bb4b17` | журнал через `engine.EventSink`; `guard.Audited` стал временным адаптером; запрет молчаливого сброса журнала |
| `e2b1657` | editor, examples, snippet, backtest и replay пакетов через `engine.Evaluate` (`console/evaluation`) |
| `1128c51` | фронтенд: базовый путь от транспорта, ассеты по точным путям, `RequireKey` с `SessionPolicy` |
| `92511ea` | сервисный слой S3, `Call`, HTTP-транспорт контракта, вход L, CAS |
| `cd766d8` | сборка консоли в `cmd/llm-guard`, документация |
| этот | отчёт |

## Что сделано

### 1. Перенос

Пакеты переехали через `git mv` вместе с тестами, отдельным коммитом. Импорты правились следующим коммитом, поэтому `git log --follow` и слияния идут по переименованиям.

| Было | Стало |
|---|---|
| `internal/inspector` (с Preact-фронтендом `web/`) | `console/inspector` |
| `internal/journal` | `console/journal` |
| `internal/alerts` | `console/alerts` |
| `internal/rulehistory` | `console/rulehistory` |
| `internal/rulesmgr` | `console/rulesmgr` |
| `internal/rulebundle` | `console/rulebundle` |
| `internal/endpoints` | `console/endpoints` — **вне зоны**, см. ниже |

Модуль console не импортирует `llm-guard/internal/*`: проверено через `go list -deps ./...` в `console/`, вывод пуст. Корень подключает его через `require` и `replace => ./console`. `go.work` уже содержал `./console`. Сборка проходит и с `GOWORK=off`.

Разрез рёбер на корень:
- `config.AlertsConfig` → `alerts.Config`, `DefaultConfig()`, `Validate()`. Тип живёт у потребителя, а `internal/config` встраивает его в YAML без изменений формата.
- `config.RemoteConfig`, `PackConfig`, `SourceInterval` → `rulebundle.Remote`, `Pack`, `Interval`. Проверка `validateRuleSources` осталась в `internal/config`.
- `access.Key` → интерфейс `inspector.Key{Match, Derive}`. `access.Key` его реализует, поэтому консоль не видит ключ и не импортирует прокси.
- `endpoints` переехал в console. `rulesmgr` управляет слоями `endpoints.d` на ФС так же, как `rules.d`, и включает таблицу маршрутов в ревизию. Если оставить пакет в корне, понадобилась бы прослойка-интерфейс для `Snapshot.Endpoints`, которую guard всё равно приводил бы к конкретному типу. Guard импортирует `console/endpoints` для `Match`.

### 2. Сервисный слой S3

`inspector.Services` реализует `JournalReader`, `RulesService`, `Analytics`, `Verdicts`, `Health`, `Capabilities`, `Alerts` и `console.UITransport` (`Call`). Его собирают теми же `inspector.Option`, что и HTTP L, поэтому представления журнала, privacy-фильтры, управление правилами и оценка общие, без второй копии логики. Зачем сервисы лежат в пакете `inspector`: они переиспользуют разбор диалога, представления `PrivateView`/`MetadataView`, отображение ошибок редактора и фрагменты.

- **Контракт в корневом пакете `console`:**
  - `ErrUnauthenticated`/`ErrForbidden`/… и `ServiceError`;
  - `ProblemFor` → код и HTTP-статус по таблице контракта; 504 на deadline, текст внутренних ошибок не выдаётся;
  - `CheckMeta`;
  - `UITransportConfig.Validate`;
  - `WithPrincipal`/`PrincipalFromContext` реализованы; `Principal.Validate` проверяет, что reveal и edit идут только с read, а promote — только с edit; `Principal.Allows`;
  - `LocalIdentity{Credential, Subject, InstanceID, Grants}` — рабочий вход L. Нулевое значение никого не пускает.
- **Авторизация в каждом вызове:**
  - schema и instance;
  - principal и его instance;
  - scopes операции из `console.Routes`;
  - `reveal=true` дополнительно требует scope `reveal`.
- **Privacy без reveal:** скрыты оригиналы, пути и `source_parts` находок, путь обмена, а также тела с оригиналами (`omission_reason: reveal_required`). Ещё скрыты примеры в исходниках, версиях и истории правил, значения и шаблоны исключений, примеры и пути в аналитике. `sent_request` без reveal отдаётся только для полностью просканированного masked, redacted или clean. Сохранить поверх правила с примерами без reveal нельзя: read-view не затирает скрытые примеры.
- **Мутации — CAS:**
  - `expected_revision` обязателен; сравнение идёт под замком rulesmgr через новые `rulesmgr.Audit.ExpectedRevision` и `ErrRevisionChanged` — в console, packs и promote;
  - Save и Delete дополнительно сверяют `expected_version`;
  - TTL 0 или 60…2592000;
  - `Audit.Actor` = `<model>:<subject>` из аутентификации; label хранится в причине как `[label]`.
- **Курсоры** непрозрачны, привязаны к instance и к хэшу запроса. Лимит: по умолчанию 50, не больше 500.
- **`Services.ContractHandler(base, Authenticator)`** монтирует session-маршруты manifest под любым base path. Запрос: строгий JSON до 2 MiB, проверка same-origin на записях, неизвестные или повторённые query-параметры отвергаются. Ответ — `ErrorResponse`. `inspector.BearerL(LocalIdentity)` — вход L по Bearer. В прокси этот wire **не смонтирован**: прежний JS работает на `/api/v1`, новый UI и вход L/M/S на этом wire — работа S13.

### 3. Журнал через движок

- `journal.Sink` реализует `engine.EventSink`. `journal.Translate` переводит `engine.Event` в запись журнала. Транспортные поля (метод, путь, endpoint, формат, статус прокси, стиль маркеров, исходники правил закреплённой ревизии) хост передаёт через `journal.WithExchange(ctx, *Exchange)` в контексте `Emit`. Публичного ingest нет.
- `journal.Fingerprinter` реализует `engine.Fingerprinter` на соли журнала.
- **Временный адаптер (удаляется в S11):** `guard.Audited` (`internal/guard/audit.go`, `guard.WithEvents`). Он собирает `engine.Event` из `Turn` и вызывает `Sink.Emit`. Логику записи он не дублирует: Record строит только `Translate`, лимиты и privacy применяет только `Writer`. В адаптере осталось то, что в S11 станет работой движка: findings из occurrences, захват тел и privateCopy через `maskcore.RevealsNothing`. По контракту S2 live-privateCopy — это `CaptureRedacted` внутри движка, а не `Evaluate`. В S11 адаптер удаляется вместе с путём через `Turn`.
- `journal.Open` больше не удаляет журнал с другой схемой: запуск останавливается с ошибкой (требование контракта S3).

### 4. Функции на Evaluate

`console/evaluation.Service` компилирует политики через `engine.Compile` (политика текущей ревизии кешируется) и вызывает `Engine.Evaluate`. Отказ, `Fault` или `Accepted=false` становится ошибкой, а не пустым успехом. `rulesmgr.Snapshot.Spec()` описывает слои как `engine.PolicySpec`. `rulesmgr.Draft` теперь несёт `Candidate`/`Current` и `Alone` (spec) вместо `detect.Engine`.

| Функция | Вызов |
|---|---|
| песочница редактора (`rule-drafts`, `Services.Draft`) | `EvaluateDraft`: кандидат и правило в одиночку против текущей политики; образец — `FieldSample` (selector-only без контекста, contextual с endpoint/path/key, либо `Document`) |
| имена групп захвата | `EvaluateEditor.CaptureNames` |
| backtest, прогон в предпросмотре набора | `EvaluateReplay` по сохранённым оригиналам, `IncludeObserve` |
| фрагмент для примера из аналитики (`hit-snippet`) | `EvaluateExamples.Hit` (`HitExampleRequest`, исторический YAML правила) |
| `Services.Examples` | `EvaluateExamples.Cases` на политике «правило в одиночку» |
| `Services.Validate` | `EvaluateEditor` + компиляция каталога rulesmgr; без движка решает компиляция |

Пакеты `detect` и `protocol` в этих путях больше не используются.

**Тесты на настоящем Evaluate.** `console/evaluation/evaluationtest.Service(t)` пропускает тест с причиной `needs engine.Evaluate (S9)…`, пока `engine.Compile`/`engine.New` отказывают. Как только они заработают, тесты запустятся без правок. Помечены:
- `TestEditorDraftPreviewsSample`, `TestEditorBacktestReplaysJournal`, `TestEditorDraftInObserveMode`, `TestEditorBacktestScope`;
- `TestSnippetUsesVerifiedNestedFieldAndWireCoordinates`;
- `TestPackPreviewEffectiveRulesAndJournal`, `TestReplayToolArgumentFields`.

`cmd/llm-guard` создаёт движок для оценки так же: после S9 функции включатся без правок кода. **Ветку S9 влить к себе не удалось:** на момент сдачи в `andreeyka/s9-engine-api` нет коммитов поверх `56ea3d2`. После её слияния нужен прогон помеченных тестов, см. открытые вопросы.

### 5. Фронтенд

- В JS нет `/api/v1`: все URL строятся через `api(path)` из `base_path`. Транспорт кладёт bootstrap (`console.UITransportConfig`, без секретов) в `<meta name="llm-guard-transport">` через `html/template`. Inline-скрипта нет, CSP `script-src 'self'` сохранена.
- Ассеты и favicon подключаются относительными путями.
- `inspector.WithTransport` монтирует API под `BasePath` (по умолчанию `/api/v1/`), а каждый файл интерфейса — по точному пути под `AssetBasePath` (по умолчанию `/`). Catch-all нет: неизвестный путь — 404, `index.html` напрямую не отдаётся. Это задел для M и S, их доставку делает S13.
- `RequireKey(*Handler, Key, now, console.SessionPolicy)`: путь сессии следует за base path, срок задаётся `LocalTTL`, по умолчанию 30 дней.

### 6. Корень

`cmd/llm-guard/console.go` собирает портал L из модуля console: журнал и его представления, управление правилами, история, алерты, оценка. Ключ консоли в публичном режиме и `/ca.pem` — как раньше. Конфигурация не менялась. `docs/configuration.md` описывает: где теперь код, bootstrap базового пути, точные пути ассетов, остановку на чужой схеме журнала и зависимость функций редактора от Evaluate.

## Что не сделано

- **Функции на Evaluate недоступны до S9:** песочница, backtest, прогон в предпросмотре набора, подсказка групп захвата, фрагменты из аналитики. Они отвечают 501 или `evaluation_unavailable`. Так требовало задание («код против API сразу»), но это регресс работающего прокси до слияния S9.
- **Схема редактора (`rule-schema`, `Services.Schema`) не на Evaluate.** `engine.RegistryEntry` не содержит категорию типа и группу проверки, а UI фильтрует по ним типы и проверки. Схема по-прежнему строится из `engine/catalog`, `engine/domain` и `detect.Macros()`. Это единственные импорты `engine/detect` в console вне тестов, вместе с `detect.CostSample` в `rulesmgr.Costs`. Компиляция в rulesmgr идёт через `engine/ruleset`, как и сказано в задании. После S15 эти места нужно перевести.
- **`Sessions` на новом wire нет:** L входит cookie через прежний `/api/v1/session`. M, S и билеты — S5 и S13.
- **Новый wire в прокси не смонтирован** (`ContractHandler` готов, решение за S13).
- Аудит отказанных мутаций и reveal не ведётся. `AuditID` в ответе мутации не сохраняется в истории, фильтр Audit по `operation` отвергается: в rulehistory нет этих полей.
- `Templates`/`Layouts` схемы пусты. `RequestID`, `AttemptID`, фазы Timing и счётчики Coverage, кроме `Complete`/`ObserveSkipped`, отдаются как nil, ноль или `complete=false`: в журнале их нет.
- Browser-тесты Playwright (`test/browser`) не запускал: в рабочей копии нет `node_modules`. Fixture компилируется (`go vet -tags browserfixture`). Синтаксис всех JS проверен `node --check`. Живой прогон прокси показан ниже.
- Тесты `TestCompoundSnippet*` (подбор контекста фрагмента по историческому шаблону) удалены вместе с кодом. Это теперь обязанность `EvaluateExamples.Hit` движка, их случаи стоит перенести в conformance S9, см. открытые вопросы.

## Проверки

`GOCACHE=/home/user/llmguard-research/gocache-s8`, `GOTMPDIR=/home/user/llmguard-research/gotmp-s8`. Вывод vet по cgo-предупреждениям sqlite3 отфильтрован (они были и до S8).

```
# корень
$ gofmt -l cmd internal test console engine plugins      # пусто
$ go vet ./...                                            # без замечаний
$ go test ./...
ok llm-guard/cmd/llm-guard   ok internal/access   ok internal/acmeip   ok internal/config
ok internal/gitleaks         ok internal/guard 15.1s
$ go test -tags acceptance ./test/acceptance/
ok  llm-guard/test/acceptance 4.5s
$ GOWORK=off go build ./...                               # OK

# console
$ cd console && gofmt -l . && go vet ./...                # пусто
$ go test ./...
ok console   ok console/alerts   ok console/endpoints   ok console/inspector
ok console/journal   ok console/rulebundle   ok console/rulehistory   ok console/rulesmgr
$ go test ./inspector -v | grep SKIP                      # 7 тестов ждут S9 (список выше)
$ go list -deps ./... | grep '^llm-guard/'                # пусто
$ GOWORK=off go build ./...                               # OK

# соседние модули (не менялись)
$ cd plugins/cliproxy && go vet ./... && go test ./...    # ok
$ cd engine && go vet ./... && go test ./...              # ok
```

Живой прогон собранного прокси (`rules.console: write`, admin на отдельном порту):

```
GET /api/v1/status  → {"store_originals":true,...,"rule_control":true,"console_auth":false}
GET /               → <meta name="llm-guard-transport" content="{&#34;schema&#34;:1,...,&#34;base_path&#34;:&#34;/api/v1/&#34;,...}">
GET /app.js 200     GET /nope.js 404
POST /api/v1/rule-drafts (с sample) → canonical yaml + "error":{"kind":"evaluation_unavailable",...}
log: INFO console rule evaluation unavailable reason=not_implemented
```

Новые тесты:
- `journal/sink_test.go`: перевод события с транспортными полями, nil-метрики непросканного запроса, отказ закрытого writer, отказ на чужой схеме без потери истории;
- `inspector/transport_test.go`: монтирование под другим base path, bootstrap, отсутствие абсолютных путей в JS, валидация путей;
- `inspector/service_test.go`: авторизация и meta, privacy, привязка курсоров, CAS и TTL, read-view исходников, 501 до S9, contract HTTP и `Call`;
- `console/identity_test.go`: вход L, principal, отображение ошибок.

## Правки вне зоны (минимальные)

- `internal/endpoints` → `console/endpoints` (причина в п. 1).
- `internal/config/{config,rule_sources}.go`: типы алертов и источников наборов берутся из console; `internal/config/alerts.go` переехал в `console/alerts/config.go`.
- `internal/guard/addon.go`: три присваивания полей записи заменены на поля адаптера (`event.Partial`, `requestBytes`, `requestFindings`). Остальные файлы `internal/guard` и тесты: только импорты и `WithJournal` → `WithEvents`.
- `go.mod`/`go.sum` корня, `test/acceptance/masking_limits_test.go`, `test/browser/fixture/main.go` — подключение модуля и новые сигнатуры.

## Ломающие изменения и миграция

Для пользователей прокси:
- конфигурация, адреса консоли (`/api/v1`, `/`), вход и срок сессии прежние;
- журнал с другой схемой таблиц больше не сбрасывается молча: запуск останавливается — перенесите `journal.db` или смените `journal.dir`;
- функции редактора на Evaluate недоступны до S9;
- в карточке обмена счётчик «Наблюдение» показывается и для каталога без правил в режиме наблюдения (0 вместо скрытого поля): в `engine.Event` нет признака «наблюдатели не запускались»;
- путь, отличный от файлов интерфейса и API, теперь 404, а не отдача `index.html`/файла по совпадению.

Для разработчиков:
- пути пакетов `llm-guard/internal/{inspector,journal,alerts,rulehistory,rulesmgr,rulebundle,endpoints}` → `github.com/andreeyka/llm-guard/console/<pkg>`;
- `config.AlertsConfig` → `alerts.Config`; `config.{RemoteConfig,PackConfig,SourceInterval}` → `rulebundle.{Remote,Pack,Interval}` (встроенное поле `RemoteConfig` → `Remote`);
- `guard.WithJournal(a, w, o, b)` → `guard.WithEvents(a, journal.NewSink(w), w.Fingerprinter(), o, b)`; `Writer.Fingerprint` → `Writer.Fingerprinter()`;
- `inspector.NewHandler` возвращает `*inspector.Handler`; `RequireKey(h *Handler, key inspector.Key, now, console.SessionPolicy)`;
- `rulesmgr.Draft{Engine,Alone,Current}` → `{Candidate, Current *Snapshot; Alone engine.PolicySpec}`;
- в контракте `console`: `LocalIdentity` получил поля, `WithPrincipal`/`PrincipalFromContext` больше не заглушки (contract-тесты обновлены).

## Открытые вопросы

1. **S9 (движок):**
   - `PolicySpec.Builtins` объявлен необязательным, но нынешний загрузчик отвергает пустой встроенный каталог. Политика «правило в одиночку» (`Draft.Alone`) рассчитывает на поддержку `Builtins=nil`.
   - Нужно поле `Group`/`Category` в `RegistryEntry`, чтобы схему редактора можно было отдавать из `EvaluateEditor`.
   - Какой span у находок `FieldSample`: console берёт `Decoded`, иначе `Source`.
   - Случаи удалённых `TestCompoundSnippet*` (контекст по ключевому слову без соседней находки; шаблон с макросом `{{known_city}}`) стоит добавить в conformance `EvaluateExamples.Hit`.
2. **После слияния S9:** влить интеграционную ветку в `andreeyka/s8-console` и прогнать 7 помеченных тестов. Возможна донастройка `evaluationtest.Service`, если `engine.New` потребует `Keys` даже для оценки.
3. **S11:**
   - удалить адаптер `guard.Audited`;
   - хост передаёт `journal.Exchange` в контексте Emit; нужно решить, где брать `RuleSources` — сейчас это `x.policy.RuleYAML` закреплённого снимка;
   - нужен признак «наблюдатели не запускались» для nil в `ObservedFindings`, либо принять 0;
   - `Document.Operation` в журнале не хранится, replay считает все записи прокси `generate`.
4. **S13:** смонтировать `ContractHandler` и перевести UI на новый wire, `Sessions` для L, M/S. Base path нового wire не должен пересекаться со старым `/api/v1` — пути совпадают (`status`, `flows`, …).
5. **S10:** `console/go.mod` у обоих потоков требует `go-sqlite3 v1.14.32` и engine; при слиянии конфликт только в порядке строк.
6. **S15:** заменить в console `engine/ruleset`, `engine/catalog`, `engine/domain` (типы записи журнала и rulehistory) и `detect.Macros`/`CostSample` публичным API, иначе после запечатывания модуль не соберётся.

## Слияние с интеграционной веткой

Влита `andreeyka/extract-masking-engine-module` @ `87e6b1d`: исправления S1 R1–R4 в новой раскладке (S1i), meter в `engine/detect`, исправления S7, мост MC S5.

- **endpoints.** Правки S1 (`builtin.yaml` с разделом `compatible:`, `catalog.go`, `match.go`, `catalog_test.go`) git перенёс в `console/endpoints` по переименованию, без конфликтов. Файлы в `console/endpoints` побайтно совпадают с `internal/endpoints` интеграционной ветки: S8 не менял в пакете ни строки, даже импорты. Поэтому следующие правки S1 в `internal/endpoints` (общая нормализация путей, политика методов) тоже лягут на новое место при слиянии. Сходство переименования 100 %, файлы и функции не делились. Новые файлы S1 в `internal/endpoints/` при слиянии нужно вручную положить в `console/endpoints/`: git переносит новые файлы только при переименовании всего каталога, и это стоит проверить в `git status` после слияния.
- **guard.** `addon.go`, `admission.go` и `decision.go` слились автоматически. Логика допуска S1 не тронута, мои три строки в `addon.go` (`event.Partial`, `requestBytes`, `requestFindings`) остались. Конфликт был только в `audit.go`: оставлен адаптер S8 (`engine.Event` → `journal.Sink`), в него перенесены правки S1 — удалены проверки `x.known`, поле удалено в S1, журналируются все допущенные потоки.
- **Тесты S1.** В `admission_e2e_test.go` и `websocket_transport_test.go` импорты переведены на `console/journal` и `console/rulesmgr`, а `WithJournal` заменён на тестовый `withJournal`, который подключает `WithEvents`.
- **S5.** Правка `console/identity.go` слилась автоматически.

Проверки после слияния (тот же GOCACHE и GOTMPDIR):

```
gofmt -l cmd internal test console engine plugins            # пусто
корень:  go vet ./...  — чисто; go test ./... — ok (cmd, access, acmeip, config, gitleaks, guard 19.4s)
         go test -tags acceptance ./test/acceptance/ — ok 14.5s
         регрессии S1: TestCompatibleGatewayFailsClosed, TestEndpointAdmission, TestRequestBudgetPassBlock,
         TestBudgetRefusalNeverReachesProvider, TestWebSocketUpgradeToEndpointRefused, TestWebSocketPassIsJournaled,
         TestWebSocketTransport, TestWebSocketHeaderVariants, TestContinuationStreamAdmission — PASS
console: go vet, go test ./... — ok (endpoints: TestCompatiblePaths PASS)
engine:  go vet, go test ./... — ok
plugins/cliproxy: go vet, go test ./... — ok
```

## Связка с настоящим Evaluate (после S9)

Влита интеграционная ветка @ `6f79b17`: API движка S9 и правки S1 (единая `path_normalize`, `uninspected_methods`, классификатор туннеля). Правки S1 в endpoints легли в `console/endpoints` по переименованию; файлы побайтно совпадают с `internal/endpoints` интеграционной ветки. Конфликт был только в импортах `internal/guard/admission_test.go`. Импорты новых тестов S1 переведены на `console/*`.

**Почему падал draft.** `engine.Compile` по контракту v1 требует полный бюджет, а консоль его не передавала. Ответ `invalid_policy` сопоставлялся с «evaluation refused» (503). Исправления:
- `evaluation.Service` подставляет `engine.DefaultBudget()`, если хост не задал бюджет; то же в `cmd/llm-guard` и `evaluationtest`;
- `PolicySpec.Builtins=nil` теперь означает встроенный каталог, поэтому политика «правило в одиночку» (`rulesmgr.aloneSpec`) несёт правило как собственный `Builtins` (однофайловая `fs.FS`), а исключения — отдельным слоем. Тест `TestIsolatedDraftAndExamplesApplyExceptions` проверяет через публичный `engine.Compile`/`Evaluate`, что в такой политике нет email и действуют исключения.

**Функции на Evaluate:**

| Функция | Что изменилось | Тест |
|---|---|---|
| editor: схема | `rule-schema` и `Services.Schema` строятся из реестров `EvaluateEditor`. `RegistryEntry.Group` даёт группу check и категорию entity type, `Templates[].Examples` — роли полей `layout.format`. Ушли последние импорты `engine/detect` в console вне тестов | `TestEditorSchemaFromEngineRegistries` (паритет с `catalog.LayoutFormatFields`; без движка — 501) |
| editor: черновик | Alone/Current/Candidate, shadowed/lost, captures | `TestEditorDraftPreviewsSample`, `TestEditorDraftInObserveMode`, `TestServicesEvaluateOnEngine` |
| FieldSample | selector-only без контекста, contextual с endpoint/path (scope применяется буквально) | `TestServicesEvaluateOnEngine` (`team` против `other`) |
| examples | `EvaluateExamples.Cases` на политике «правило в одиночку» | `TestServicesEvaluateOnEngine` |
| snippets | `EvaluateExamples.Hit`; Hit — span компонента (например, `email_local_part`), результат — всё совпадение | `TestSnippetUsesVerifiedNestedFieldAndWireCoordinates`, `TestServicesSnippet` |
| replay/backtest | `EvaluateReplay`; отказ движка на записи — пропуск с причиной | `TestEditorBacktestReplaysJournal`, `TestEditorBacktestScope`, `TestPackPreviewEffectiveRulesAndJournal`, `TestReplayToolArgumentFields`, `TestServicesBacktestSkipsUnknownParts` |
| privateCopy | `sent_request` без reveal показывается только после `EvaluatePrivateCopy{ContainsOnly}` по всем членам JSON; отказ или находка — `reveal_required` | `TestServicesSentRequestNeedsPrivateCopy` |

Все 7 ранее пропускавшихся тестов проходят на настоящем движке. `evaluationtest.Service` теперь **падает**, а не пропускает тест, если движок не стартует. «Тест ожидания S9» заменён на `TestServicesEvaluateOnEngine`. Хост без движка по-прежнему отвечает 501: это проверяется отдельно, на `Services` без `WithEvaluation`.

**Старые записи журнала и неизвестные типы частей.** Обходчик S9 отклоняет неизвестный тип части содержимого с кодом `unsupported_input`. Backtest и прогон пакетов теперь пропускают такую запись и считают причину: `skip_reasons` в прежнем `/api/v1` (поле добавлено) и `SkipReasons` в контракте. Запись не роняет весь прогон и не считается «чистой». Проверено записью с частью `future_part`: `skip_reasons = {unsupported_input: 1, original_unavailable: 1}`, находок из неё нет. Ограничение: записи старше S9 с такими частями в backtest больше не попадают.

**Ломающее изменение (фрагменты).** Для записи без декодированных координат находки (`decoded_start/end` = 0, старые журналы) пример больше не восстанавливается из wire-смещений: движок строит сниппет только по декодированному span и не угадывает. Ответ — 404 `snippet_unavailable`.

**Решения по вопросам к S9:**
- **Group/Category.** Есть в контракте как `RegistryEntry.Group`, используется.
- **ObservedFindings nil.** В контракте признака «наблюдатели не запускались» нет; оставлено решение S8. У просканированного запроса счётчик известен, 0 тоже, а nil только у запроса без сканирования.
- **Builtins=nil.** Решено в S9 как встроенный каталог; консоль задаёт свой `Builtins` для политики «правило в одиночку».

**Проверки:** gofmt пуст.
- корень: `go vet`, `go test ./...` — ok; acceptance — ok;
- регрессии S1 зелёные: admission e2e, tunnel e2e (`TestTunnel*`), WebSocket, budget e2e;
- console: vet ok, `go test ./...` — ok, 0 SKIP;
- engine и плагин: vet и test — ok.

Под нагрузкой машины (load average около 50 на 4 CPU, параллельные исполнители) один прогон дал `TestServicesEvaluateOnEngine` (лимит draft 5 с) и таймаут `rulesmgr` 10 мин. При обычной нагрузке оба зелёные: inspector 43 с, rulesmgr 124 с. `TestWebSocketTransport` S1 однажды упал в комбинированном прогоне и прошёл 5 из 5 при повторе. Это нестабильность под нагрузкой; к S8 тест не относится.

## Исправления по рецензии Codex

Рецензия: [S8-review-codex.md](S8-review-codex.md), проверен `783ff14`. Закоммичена вместе с исправлениями. Пробы рецензента превращены в регрессионные тесты.

| Находка | Решение | Тест |
|---|---|---|
| B1 — локальная консоль без ключа | Портал L всегда за `RequireKey`, loopback не исключение. Ключ: `LLM_GUARD_ADMIN_KEY`, иначе HMAC от ключа проекта (стабилен, отличается от ключа проекта), без ключа проекта — случайный на запуск. Ключ, который не задал оператор, печатается при старте. Описано в README, `docs/configuration.md` и миграционной заметке. Acceptance-тест Codex передаёт ключ | `cmd/llm-guard TestLocalConsoleRequiresKey` (сборка локального прокси: 401 без ключа на loopback, 200 с напечатанным ключом, ключ стабилен) |
| B2 — оригиналы observe-находок без reveal | `sent_request` без reveal выдаётся только как полный masked view: без observe-находок, без `observe_skipped`, с полным Coverage. Кроме того, он должен пройти `EvaluatePrivateCopy` по всем членам JSON под **текущей** политикой control (`WithSnapshots`). Иначе `reveal_required` для Body, Conversation и метаданных Flow. Находки, исключения, сниппеты и примеры аналитики уже требовали reveal | `TestServicesObservedOriginalsNeedReveal` (проба рецензента: observe-правило оставило e-mail; observe_skipped), `TestServicesSentRequestNeedsPrivateCopy` |
| I1 — зависимость от `engine/<pkg>` | Inspector больше не импортирует `detect` и `protocol`: схема редактора, сниппеты, replay, draft, examples и privateCopy идут через `Evaluate`. Остаются: `catalog` (19 файлов: разбор и патчи правил, слои, `Exception`, `Source`), `domain` (16: имена `RuleID`/`RuleAction`/`Category`, `Shadowed`, `WireFormat`), `ruleset` и `detect` в `rulesmgr/manager.go` (компиляция снимка control, `Engine()` для прокси, `CostSample`) | см. список ниже |
| I2 — `rule-action?rule=` и `rule-verdicts?rule=` | Явные адаптеры путевых идентификаторов: `rule` → `Rules=[rule]` и `Verdict.Rule`; расхождение с телом — `invalid` | `TestManifestQueryDecodesForEveryOperation` (все параметры manifest для всех операций, включая мутации), `TestPathAdaptersAndStrictBodies` |
| I3 — CAS у Reload и Verdict вне замка | `rulesmgr.ReloadAudited(audit)`: сравнение и перечитывание под одним замком. `rulesmgr.Guard(expected, f)`: compare-and-apply для изменений вне каталога (verdict). `Audit.Applied` получает ревизию, которую опубликовала сама операция, и её возвращает `ChangeResult.Revision` | `TestGuardHoldsCatalogChanges` (барьер: изменение не публикуется, пока держит Guard; устаревшая ревизия у reload) |
| I4 — поддельная личность в аудите | История правил v3 (миграция v2→v3 сохраняет историю): `principal` (проверенный `model:subject`) отдельно от `actor` (подпись). Старый HTTP L ставит principal `L:console-key` через `RequireKey`; заголовок `X-LLM-Guard-Actor` — только подпись. Audit берёт Provider/Subject только из principal | `TestServicesAuditIdentity` (проба рецензента `L:forged-admin` и подделка через `ChangeNote.Label`) |
| I5 — фиктивный AuditID, нет operation | `audit_id` и `operation` пишутся в историю. `ChangeResult.AuditID` — ID записи. `Audit` фильтрует по subject и operation в SQL (`rulehistory.Find`) | `TestServicesAuditIdentity` |
| I6 — потеря данных Event, ложная полнота | Record хранит Coverage целиком, RequestID/AttemptID, фазы Timing и CacheHit, `TotalBytes` всех тел (и у опущенных privacy), `SourceRevision`, `FingerprintKeyID`, `ShadowedTruncated`, `ConfirmedThrough`. Service берёт Coverage как есть; у старых записей — `complete=false`, `coverage_unknown` | `TestServicesKeepEngineEventData` (Event → Sink → store → Services) |
| I7 — PackPreview беднее legacy | DTO S3 расширен: `PackPreviewRequest.Flows`, `RuleChange.Fields`, `PackPreview.ExceptionsChanged`, `PackReplay` (available, flows, fields, skip_reasons, partial, reason, дельты masked/observed). Одна реализация `packPreviewResult` для обоих транспортов; `JournalHits` из журнала | `TestServicesPackPreviewParity`, `TestPackPreviewEffectiveRulesAndJournal` |
| I8 — Validate поглощал ошибки Evaluate | Любой отказ, Fault, `Accepted=false` или deadline editor-оценки — ошибка, а не `Valid=true`. Validate получил собственный deadline | `TestServicesValidateNeverHidesEngineRefusal` (fake evaluator: fault, budget, не-accepted, deadline) |
| I9 — skip на любой ошибке; удалённые compound-тесты | `evaluationtest.Service` падает, а не пропускает тест. Оба случая перенесены на `EvaluateExamples.Hit`: нужный keyword-контекст без соседнего секрета; шаблон с `{{known_city}}` | `TestSnippetCompoundContextOnEngine`, `TestSnippetCatalogMacroOnEngine` |
| I10 — лимиты не применялись | `limitsOf`: каждый лимит — минимум запроса и потолка сервера. `max_bytes` ограничивает sample и document, `max_findings` — CapturePolicy и результат (`complete=false`, `max_findings`), `max_flows` — backtest, `timeout_ms` — deadline всех операций, включая Validate. Не больше 2 одновременных replay, сверх — ожидание до deadline, затем `unavailable` с retry | `TestServicesApplyEvaluationLimits` |
| M1 — лишняя `}` после JSON | Второй `Decode` обязан вернуть `io.EOF` | `TestPathAdaptersAndStrictBodies` |
| M2 — пустая ревизия без RuleControl | Ревизия и политика для оценок берутся из `WithSnapshots`, его задаёт и сборка прокси | `TestServicesRevisionWithoutRuleControl` |

**Чего не хватает публичному API для S15 (I1, архитектору):**
1. **Интроспекция скомпилированной политики для control:** правила с action/configured, scope, tags и types, источники по слоям, версии, сроки, orphans, эффективные исключения. Сейчас это `ruleset.Set`, а у `engine.Policy` есть только `Revision`.
2. **Операции над исходниками правил:** `DecodeRule`, патч поверх нижних слоёв (overlay консоли), `EffectiveYAML`, `RuleVersion`, тип `Exception` и слои. Это либо публичный пакет схемы правил, либо control-API движка.
3. **Стоимость правил:** `Engine.Costs()` и частота выборки (`CostSample`).
4. **Имена `RuleID`, `RuleAction`, `Category`, `WireFormat`, `Shadowed`:** либо публичные типы engine, либо строки, которыми владеет console.

`Engine()` у rulesmgr нужен прокси до S11; после S11 его можно удалить. Перевод остальных мест — после того как эти операции появятся (S15).

**Не сделано:**
- аудит **отказанных** мутаций и операций reveal: история правил пишет только опубликованные изменения каталога, а verdict-разметка хранится в журнале без записи аудита. Это требует отдельного журнала операций;
- пространство имён отпечатков (`FingerprintKeyID`) хранится в журнале, но в DTO S3 такого поля нет.

**Проверки:** см. раздел ниже.

### Проверки после исправлений

`GOCACHE=/home/user/llmguard-research/gocache-s8`, `GOTMPDIR=…/gotmp-s8`; load average во время прогона 7–10.

```
gofmt -l cmd internal test console engine plugins   # пусто
корень:  go vet ./... и -tags acceptance — чисто
         go test ./... — ok (cmd 9.4s, guard 28.4s, …); go test -tags acceptance ./test/acceptance/ — ok 5.8s
console: gofmt/vet чисто; go test ./... — 8 пакетов ok; inspector -v: 0 SKIP
engine:  vet, test — ok
plugins/cliproxy: vet, test — ok
```

Регрессии S1 в полном прогоне `internal/guard` зелёные. Есть одна особенность, и она не связана с S8. Прогон только подмножества `go test ./internal/guard -run 'Tunnel|Admission|WebSocket|Budget|CompatibleGateway'` стабильно роняет `TestWebSocketTransport` (`registered upgrade: status 0, err EOF`). Ровно так же он падает в чистой интеграционной ветке — и на `6f79b17`, и на последнем `a577264`. Отдельно (`-run TestWebSocketTransport`, 5 из 5) и в полном прогоне пакета тест проходит. Это изоляция тестов S1, передаю координатору.
