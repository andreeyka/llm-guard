# S11. Перевод прокси на публичный API движка (W3)

Дата: 2026-11-30. Ветка `andreeyka/s11-proxy` от `9630c2b` (интеграционная ветка после S8 и S9).

Прокси (`internal/guard`, `cmd/llm-guard`) работает только через публичный пакет `engine`. В `internal/guard` нет ни одного импорта `engine/<pkg>`, это проверяет тест `TestHostUsesOnlyPublicEngineAPI`. Своей логики маскирования, восстановления, истории и сборки событий в корне не осталось. Временный адаптер S8 `guard.Audited` удалён.

## Коммиты

| Коммит | Что |
|---|---|
| `1885525` | engine: `Policy.Costs()` и Output находок в ObserveMode (минимальные правки, см. ниже) |
| `639f8d0` | console/journal: поля хоста `Reason`, `Partial` у `journal.Exchange` (вне зоны, минимально) |
| `b664cbb` | прокси на API движка: guard, cmd, config, тесты, acceptance; изоляция `TestWebSocketTransport` |
| этот | документация и отчёт |

## Что сделано

### 1. Обмен

`guard.Addon` ведёт каждый защищаемый HTTP-обмен через `engine.Exchange`.

| Хук прокси | Вызов движка | Как исполняется решение |
|---|---|---|
| `Requestheaders` | — | допуск S1 без изменений: каталог эндпоинтов, совместимые пути, методы, WebSocket. Таблица берётся из снимка на момент заголовков |
| `Request` | `Begin` (scope, формат, `Generate`, EndpointID, заявленный поток) → `Mask` | `Reject` → `on_unsupported` с `Fault.Code` как причиной (`block`: 422/413, `pass`: оригинал без маскирования). `ForwardProtected`/`ForwardObserved` → отправить ровно `Body` (с исходным сжатием). `signed_body` и `encoding_failed` — решения хоста после Mask |
| `Responseheaders` | — | `text/event-stream` у допущенного обмена → поток |
| `Response` | `Restore` (`Auto`, фактические статус и Content-Type) | `Deliver` → тело движка, сжатое заново; `PassUpstream` → байты апстрима без изменений; `Abort` → 502 `{"reason":…}`, ни байта ответа |
| `StreamResponseModifier` | `StartStream` (`RawSSE`) → `Push` на каждое чтение → `Stream.Finish` (`CleanEOF` либо `UpstreamFailure`) | `Hold` → читать дальше; `Deliver`/`PassUpstream` → ровно `Output`; `Abort` → ошибка транспорта. Сжатие снимается до движка, клиент получает ровно вывод движка |
| `FlowFinished(written, complete)` | `Exchange.Finish(Delivery)` | `Succeeded`/`Failed`, `Rejected` для неотправленного; `WrittenBytesKnown`, только когда клиент получил ровно вывод движка (без повторного сжатия). Публикация истории — здесь, после последней записи клиенту |
| `RequestError`, закрытие потока без `FlowFinished` | `Exchange.Finish` (`Failed`/`Canceled`) | очистка, без публикации |

Ответы режимов `observe` и `redact` тоже проходят через движок (`Deliver` без изменений, прозрачный поток). Так движок захватывает тела ответов для журнала в любом режиме.

**Политика.** `rulesmgr` по-прежнему владеет каталогом и таблицей эндпоинтов. Прокси компилирует `engine.Policy` из `Snapshot.Spec()` со своими Mode, Style, `cfg.Budget()` и CapturePolicy. На каждое `OnChange` он делает `Engine.Reload`. Пара «снимок + политика» закрепляется вместе с `Begin` под `RWMutex`, поэтому журнал получает исходники правил ровно той ревизии, по которой шёл обмен. Неудачная компиляция оставляет прежнюю политику и пишет `ERROR rules not applied to the proxy`.

### 2. Scope

`Scope{Tenant, Client, Backend}` строится только из HTTP и конфигурации (`internal/guard/scope.go`):

- **Tenant** — новый ключ `state.tenant`, по умолчанию `default`. Из ключа проекта он **не выводится**: раньше `Project = HMAC(ключ, "llm-guard/project")`, и смена ключа теряла историю.
- **Client** — `trusted_client`. Без него Client = `untrusted`, а хранилище движку не передаётся: продолжения выключены.
- **Backend** — `sha256:` с префиксами длины от метки `llm-guard/backend/v2`, формата, `scheme://host` провайдера и всех источников учётных данных из политики `credentials` реестра эндпоинтов (`console/endpoints/credentials.go`): заголовки, query-параметры, userinfo URL. Без учётных данных или при неоднозначных Backend пуст, и движок отклоняет продолжение (`backend_required`). После рецензии S11 (блокер B1, см. `S11-review-codex.md`). Идентичность учётных данных входит обязательно (`TestScopeKeepsCredentialFieldsSeparate`). Хэш не ключевой, чтобы Backend не зависел от сменяемых ключей. Хранилище S10 держит его только в зашифрованном конверте и HMAC-индексах, в событиях Scope нет.
- **Ключ маркеров** — `KeyProvider` с ID `project:<8 байт HMAC(ключ, домен)>`, для изоляции кеша.

**Миграция.** Существующая история в памяти не переносится: после обновления процесс стартует с пустой историей, а прежняя пропадает вместе со старым процессом. Персистентного файла до S11 не было, конвертировать нечего. Это описано в `docs/configuration.md`, раздел «Миграция: прокси на публичном API движка».

### 3. Журнал

Данные в журнал приходят только через события движка и `console` EventSink:

- `hostEvents` (`internal/guard/journal.go`) — `Dependencies.Events` движка. Каждое событие — кумулятивный снимок, а журнал хранит одну запись на обмен. Поэтому дальше уходит только итоговое событие `finish` из `Exchange.Finish`, вместе с полями хоста (`journal.WithExchange`: метод, путь, endpoint, формат, статус, стиль, исходники ревизии, причина и partial хоста). Из события `request` хост берёт одно: в observe-режиме статус `observed` без находок становится `clean`.
- Обмен, который прокси отклонил или пропустил **до** `Begin` (WebSocket, неподдерживаемое сжатие или media type, `invalid_json`, `format_conflict`, `body_limit` у потокового тела), движок не видел. Его записывает прокси: `engine.Event` с `Stage: "admission"`, причиной, размером, временем обработки и, при `CaptureOriginals`, исходным телом в пределах `MaxBodyBytes`.

Паритет журнала (тесты в скобках):

| Что | Откуда теперь | Тест |
|---|---|---|
| 4 тела | захват движка, `JournalCapture`: originals → `CaptureOriginals` + значения, без originals → `CaptureRedacted` (privateCopy движка), без тел → `CaptureMetadata`; лимиты 128 KiB и 512 находок | `TestJournalSafeCapture`, `TestJournalMetadataOnly`, `TestPrivateCopyChecksKeysAndUntouchedMetadata` |
| ConfirmedThrough | `Delivery.WrittenBytes` при известных координатах | `TestStreamConfirmsWrittenRestorations` |
| partial и reason | движок (`PassUpstream`, отказ Mask) + поля хоста | `TestWebSocketPassIsJournaled`, `TestJournalUninspectedResponse`, `TestJournalBlockedAndObserved`, `TestJournalSafeCapture` (refusal) |
| Shadowed | событие движка | `TestJournalMetadataOnly` |
| observe | best-effort проход движка, `CoveredBy` | `TestObserveRulesRecordWithoutMasking`, `TestObserveRulesCoverageOnCorpus` |
| размеры и тайминги | `CapturedBody.TotalBytes`, `Timing`; для отказов хоста — измерения хоста | `TestJournalDecodedRequestSize`, `TestJournalFindingCountBeforeCaptureLimits` |
| стиль маскирования | поле хоста | `TestJournalRecordsMaskStyle` |

### 4. Остальное через движок

- **privateCopy.** Это `CaptureRedacted` движка: тело сохраняется, только если проверка по всем именам и значениям JSON ничего не нашла. Тесты проверяют это через журнал и через `Engine.Evaluate(EvaluatePrivateCopy)` (`revealing` в `bbox_test`).
- **observe** — проход движка, по умолчанию best-effort (`ObserveSkipped`/`Reason`).
- **Бюджет.** `config.WorkConfig` — YAML-форма счётчиков `engine.BudgetPolicy`, значения по умолчанию берутся из `engine.DefaultBudget()`. Копии `domain.DefaultWorkPolicy` в конфигурации больше нет. `Config.Budget()` добавляет `max_body_bytes` как `MaxBodyBytes` и `min(max_body_bytes, 4 MiB)` как `MaxPendingStreamBytes` (прежний предел потока). Заводская конфигурация даёт ровно `DefaultBudget()` (`TestWorkConfigDefaultsAndOverrides`).
- **Кеш** — `engine.Options.Cache` из `cache:`. Стоимость правил для консоли — `Addon.RuleCosts()` поверх `Policy.Costs()`.

### 5. Постоянная история

`state.store: memory | sqlite` (`cmd/llm-guard/history.go`):

- `memory` (по умолчанию) — `engine.MemoryStore`, `Prune` раз в min(TTL, 1 мин).
- `sqlite` — `console/store.Open` по `state.path`, `Run` для обслуживания, ошибки уходят в лог. Ключи берутся из окружения: `LLM_GUARD_HISTORY_KEY` (данные, эпоха `h-<8 байт SHA-256>`), `LLM_GUARD_HISTORY_KEY_PREVIOUS` (только `Lookup`), `LLM_GUARD_HISTORY_INDEX_KEY` (индексы, не меняется). Все ключи и ключ маркеров обязаны различаться (`TestHistoryKeysMustDiffer`). Оба варианта хранилища проверяет `TestOpenHistory`.

### 6. WebSocket

Отказ сохранён: `websocket_unsupported` на заголовках, при `pass` — запись в журнал. Регрессии S1 зелёные: `TestWebSocketUpgradeToEndpointRefused`, `TestWebSocketPassIsJournaled`, `TestWebSocketTransport`, `TestWebSocketHeaderVariants`.

### 7. Старый код

Удалено: `guard.Audited`, `WithEvents`, `StyleFor`, захват тел, `privateCopy`, `completionReader`, `WireStream` в прокси, загрузка, сохранение и продление истории, работа с `maskcore.Turn`, копия бюджета в конфигурации. В `internal/guard` остались только транспорт (`encoding.go`), допуск (`admission.go`, `decision.go`), Scope и вызовы движка.

Тесты, которые проверяли внутренности ядра через прокси (`maskcore.Turn`, `protocol.NewWireStream`, `placeholder.Scan`), переписаны на уровень прокси. Токены получаются маскированием настоящего запроса, поток идёт через `engine.Stream`, находки берутся из события. Пример — `TestStreamWire`: все разрезы маркера на 4 форматах.

### 8. Тесты и изоляция `TestWebSocketTransport`

**Причина.** `x509.SetFallbackRoots` можно вызвать один раз за процесс, и выбор «заменять системные корни или нет» он делает в момент вызова, по `GODEBUG`. В полном прогоне первым его вызывает `TestProxyEndToEnd`, и `GODEBUG=x509usefallbackroots=1` уже стоит. В подмножестве `-run 'Tunnel|…|WebSocket…'` первым его вызывает туннельный тест через `websocketGuard`, без `GODEBUG`. Тогда пул фикстур так и не заменяет системные корни, и `wss` падает на `x509: certificate signed by unknown authority`. Это видно в логе прокси как `status 0, err EOF`. Минимальное воспроизведение — `-run 'Tunnel|WebSocketTransport'`.

**Исправление.** В `proxy_e2e_test.go` добавлена директива `//go:debug x509usefallbackroots=1`, она действует на весь тестовый бинарник. Лишние `t.Setenv("GODEBUG", …)` удалены. Исправление проверено и на базовом `9630c2b`: подмножество проходит 2 раза из 2, хотя раньше падало стабильно.

## Минимальные правки вне зоны

1. **engine** (`engine/costs.go`, `engine/exchange.go`), описано в `docs/engine/contract.md`, раздел «Правки S11»:
   - `Policy.Costs() RuleCosts`. Без этого аналитика стоимости правил в консоли показывала бы нули: запросы больше не идут через `detect.Engine` из rulesmgr.
   - В ObserveMode `Output` находки запроса равен `Source`. Раньше движок отдавал координаты предлагаемой маски, которой нет в отправленном теле. Прокси до перевода записывал `Output = Source`, а `TestJournalBlockedAndObserved` проверяет именно это.
2. **console/journal/sink.go**: у `journal.Exchange` появились поля `Reason` и `Partial` — решения хоста, которых движок не видел (`signed_body` после Mask, нераспаковываемый ответ, слишком большой ответ). `Translate`: `cmp.Or(x.Reason, ev.Reason)`, `ev.Partial || x.Partial`.
3. **test/acceptance**: новые сигнатуры. Нагрузочный тест берёт маркер из публичного `engine.Exchange`, а не из `placeholder`.

## Проверки

`GOCACHE=/home/user/llmguard-research/gocache-s11`, `GOTMPDIR=/home/user/llmguard-research/gotmp-s11`, тесты с `-p 1`.

```
# корень
$ gofmt -l cmd internal test engine console plugins         # пусто
$ go vet ./...                                               # чисто (кроме cgo-предупреждений sqlite3)
$ go vet -tags 'acceptance loadtest' ./test/acceptance/      # чисто
$ GOWORK=off go build ./...                                  # ok
$ go test -p 1 -count=1 ./...
ok llm-guard/cmd/llm-guard 7.6s   ok internal/access   ok internal/acmeip   ok internal/config
ok internal/gitleaks              ok llm-guard/internal/guard 45.6s
$ go test -p 1 -count=1 -tags acceptance ./test/acceptance/
ok  llm-guard/test/acceptance 7.4s
$ go test -p 1 -count=1 ./internal/guard -run 'Tunnel|Admission|WebSocket|Budget|CompatibleGateway'
ok  llm-guard/internal/guard 7.6s          # раньше стабильно падал TestWebSocketTransport/wss

# engine (правки 1885525)
$ gofmt -l . && go vet ./... && go test -p 1 -count=1 ./...
ok engine 19.7s, alias, catalog, detect, domain, geocoord, maskcore, placeholder, protocol, ruleset, state

# console (правка 639f8d0)
$ gofmt -l . && go vet ./... && go test -p 1 -count=1 ./...
ok console, alerts, endpoints, inspector 33.5s, journal, rulebundle, rulehistory, rulesmgr 27.4s, store

# plugins/cliproxy (зависит от engine)
$ go vet ./... && go test -p 1 -count=1 ./...   # ok
```

Регрессии S1 зелёные в полном прогоне и в подмножестве: `TestCompatibleGatewayFailsClosed`, `TestEndpointAdmission`,
`TestRequestBudgetPassBlock`, `TestBudgetRefusalNeverReachesProvider`, `TestTwoMiBHistoriesMaskedByDefault`,
`TestWebSocketUpgradeToEndpointRefused`, `TestWebSocketPassIsJournaled`, `TestWebSocketTransport`,
`TestWebSocketHeaderVariants`, `TestContinuationStreamAdmission` (новая семантика, см. ниже), `TestTunnel*`.

### Бенчмарк

`BenchmarkMaskingCorpus` — холодный запрос через `Addon` (Begin, Mask с observe-проходом, без журнала), заводская
конфигурация. Тестовые бинарники собраны один раз для базы (`9630c2b`, отдельная рабочая копия) и для S11; 6 раундов
поочерёдно base/S11, `-benchtime 5x`, сравниваются минимумы (load average 3–7, параллельные исполнители).
Скрипт: `/home/user/llmguard-research/s11-scripts/bench.sh`, сырые данные — `…/s11-bench/{base,s11}.txt`.

| Случай | base min, мс | S11 min, мс | Δ | B/op base → S11 | allocs base → S11 |
|---|---|---|---|---|---|
| code/100KiB | 40.3 | 40.4 | +0.3 % | 2.58 → 2.68 МБ | 12981 → 12931 |
| code/1600KiB | 629.1 | 623.3 | −0.9 % | 40.9 → 42.8 МБ | 196607 → 196276 |
| logs/100KiB | 83.2 | 83.8 | +0.7 % | 11.3 → 11.5 МБ | 76537 → 76388 |
| logs/1600KiB | 1366.9 | 1370.8 | +0.3 % | 199.9 → 202.0 МБ | 1222733 → 1222071 |

Регрессия в пределах шума, порог 5 % не превышен. Рост памяти на ~4 % — копия результата `Mask` (`Body`
отдаётся независимой копией) и SHA-256 digest; на время не влияет.

## Ломающие изменения

Подробно с миграцией — в `docs/configuration.md`, раздел «Миграция: прокси на публичном API движка». Кратко:

1. **Продолжение без истории родителя отклоняется** (`missing_parent`): после перезапуска с `store: memory`, после истечения TTL и без `trusted_client`. Раньше оно уходило провайдеру маскированным как новый разговор. Это семантика движка S9 (fail-closed), прокси её не смягчает.
2. **Scope истории** — `state.tenant`, клиент и Backend вместо HMAC от ключа проекта. История в памяти не переносится.
3. **Ревизия закрепляется при `Begin`, то есть при чтении тела**, а не на заголовках. Таблица эндпоинтов — по-прежнему на заголовках. `TestCacheCatalogReload` проверяет новую семантику.
4. **Журнал:**
   - версия правил записи — ревизия политики движка (SHA-256 правил и настроек). Активные правила консоль по-прежнему открывает по ревизии каталога, а исторические — по ревизии из записи;
   - без originals и без тел у находок нет значения замены (контракт `CaptureRedacted`/`CaptureMetadata`);
   - у заблокированного запроса больше нет тела локального ответа `{"reason":…}`;
   - у пропущенного (`pass`) — нет тел ответа;
   - ответ не 2xx помечается partial (`PassUpstream`).
5. **`unsupported_input`** — неизвестный тип части отклоняется реестром форматов S9.
6. **Кеш** может сохранить фрагменты запроса, отклонённого хостом после Mask (`signed_body`). Маркеры детерминированы, результат не меняется. `TestFragmentSignedRequestDiscards` переформулирован: проверяет отказ, отсутствие переписанного тела и маскирование того же запроса без подписи.
7. **Для разработчиков:**
   - `guard.New(cfg, rules, key []byte, guard.Services{State, Journal, Fingerprinter, Capture}) (*Addon, error)` вместо `New(cfg, rules, state.History, domain.SessionKey)` и `WithEvents`;
   - `guard.JournalCapture(originals, bodies)`, `Addon.RuleCosts()`;
   - `config.ProjectKey` возвращает `[]byte`, добавлен `config.SecretKey`;
   - `config.Work` теперь `config.WorkConfig` (uint64), `Config.Budget()`;
   - `config.State` теперь `config.StateConfig`.

## Не сделано

- **`cmd/llm-guard/rules.go`, `bundle.go` и `internal/gitleaks`** импортируют `engine/catalog`, `engine/domain`, `engine/detect`. Это команды разработчика правил (`llm-guard rules …`: конвертер gitleaks, сборка наборов), а не путь прокси. Публичного API схемы правил нет. S8 уже записал это для S15 (п. 2 «Операции над исходниками правил»). При запечатывании ядра эти команды нужно перевести на такой API, иначе корень не соберётся.
- `rulesmgr` по-прежнему компилирует собственный `ruleset.Set` для control (каталог, валидация). Политика прокси компилируется второй раз, по `Spec()`. На каждую перезагрузку правил это одна лишняя компиляция; на путь запроса не влияет.
- `journal.Exchange.Sent` (после рецензии, I2) сообщает, что хост отправил вместо результата Mask: ничего (отказ) или оригинал (`pass`). Если upstream не ответил (`RequestError`) после успешного Mask, `SentRequest` остаётся защищённым телом: доставка не подтверждена, но отправлялось именно оно.

## Открытые вопросы

1. **`missing_parent` для продолжений** — самое заметное изменение для пользователя. Клиенты Responses с `store: true` и `previous_response_id` после перезапуска прокси или истечения `session_ttl` получают 422, пока не начнут разговор заново. Варианты:
   - (а) оставить fail-closed, как сейчас;
   - (б) по умолчанию включить `store: sqlite`;
   - (в) ввести в движке явный режим «продолжение без родителя как новый разговор».

   Нужно решение владельца.
2. **Без `trusted_client` продолжения выключены**, и это тоже теперь 422. Делать ли `trusted_client` обязательным в локальном режиме или задать ему значение по умолчанию?
3. **Ревизия в журнале** — ревизия движка, а консоль показывает ревизию каталога. Нужна ли консоли связь «ревизия каталога ↔ ревизия политики» (например, в `rulesmgr.Change`) для фильтра «обмены этой версии»?
