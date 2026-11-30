# 01. Аналитик движка: что такое «движок» llm-guard сегодня и сколько стоит его выделение

Дата: 2026-11-30. Роль: аналитик движка. Коммит llm-guard `2069500` (рабочая копия `spiderfish`, без изменений). Пути без префикса указаны от корня llm-guard. **CPA** — снимок `/tmp/llmguard-research/CLIProxyAPI` (v8.1.8, `dbe641f`). Эксперименты лежат в `/tmp/llmguard-research/scratch-analyst-engine/`: копия репозитория через `git archive` и временный бенчмарк `repo/internal/guard/zz_scratch_bench_test.go`. В сам репозиторий бенчмарки не добавлялись.

Метки: **[П]** — проверено чтением кода или запуском; **[О]** — оценка или предположение. Уверенность: высокая (В), средняя (С), низкая (Н).

## TL;DR

1. **«Движок» сейчас не является одним пакетом.** Это три слоя. Чистое ядро — `detect`, `catalog`, `domain`, `placeholder`, `alias`, `geocoord`, `payload`, `state`; в них нет HTTP, прокси и журнала. Форматный слой — `protocol`, он тоже чистый. Третий слой — `guard.Turn` (около 1050 строк), а он лежит в одном пакете с mitm-аддоном `guard.Addon`/`Audited` (около 1120 строк). Поэтому `guard` целиком тянет за собой `go-mitmproxy`, `config`, `rulesmgr`, `journal` и `net/http` (`internal/guard/addon.go:9-18`, `internal/guard/audit.go`). [П, В]
2. **Рёбер от ядра к консоли или прокси почти нет.** Нашлось 6 точечных блокеров, все в `guard` (Turn) и `rulesmgr`:
   - `guard` → `config`: `StyleFor(config.Config)` в `internal/guard/fields.go:25`, `config.CacheConfig` в `internal/guard/mask_cache.go:22`;
   - `guard` → `journal`: `journal.ShadowedLimit` в `internal/guard/shadowed.go:23`, `journal.Body` в `internal/guard/private_copy.go:22`;
   - `rulesmgr` → `config` и сетевой `rulebundle` (`internal/rulesmgr/manager.go:149`, `internal/rulesmgr/packs.go:119`);
   - `Turn` и `Addon` живут в одном пакете.

   Сами `detect` и `protocol` чистые. [П, В]
3. **Восстановлению ответа хватает одной таблицы пар `state.Pairs` на запрос.** Маркер детерминирован: `HMAC(LLM_GUARD_PROJECT_KEY, category, type, original)` (`internal/placeholder/input.go:94-102`). Поэтому агент, который присылает всю историю заново (Chat, Claude), получает те же маркеры без хранилища. `MemoryHistory` нужна только для продолжений без повтора истории: `previous_response_id` в Responses и `thread` у Claude (`internal/guard/addon.go:190-216`). Время жизни — 24 ч в памяти процесса. Шифрования нет: ключ используется только для HMAC и для вывода scope, alias и ключа кэша. [П, В]
4. **Потоковое восстановление построено на pull-модели.** `protocol.WireStream` — это `io.Reader` поверх upstream (`internal/protocol/wire_stream.go:136`). Он держит кадры, пока в lane висит неполный маркер или alias, и отпускает их по терминальным событиям (`[DONE]`, `message_stop`, `response.completed`, `finish_reason`) либо по EOF (`internal/protocol/wire_stream.go:151-166`, `internal/protocol/wire_events.go:23-152`). Для хоста без сигнала конца потока (CPA `StreamChunkInterceptor`, `CPA sdk/pluginapi/types.go:1657-1701`) нужен push-API `Feed`/`End`. Это главный объём переработки. [П, В]
5. **Производительность на реальном коде и логах заметно хуже, чем показывает существующий бенчмарк.**
   - `BenchmarkMaskingHistory/1MiB` (синтетический текст, тёплый кэш): ≈136 мс, 3.8 MB/op, 5.2 тыс. allocs/op.
   - Мой бенчмарк на исходниках llm-guard и логах, без кэша: 100 KB ≈ 88–190 мс, 1.6 MB ≈ 4.3–11.6 с.
   - С тёплым кэшем: 100 KB ≈ 13 мс, 1.6 MB ≈ 0.93 с.
   - Около 70 % CPU уходит в NFA-путь `regexp`.
   - Около 30 % CPU тёплого пути уходит на квадратичный цикл `CoveredBy` в `Turn.ObserveRules` (`internal/guard/turn.go:262-273`).

   [П, В]
6. **Найден дефект безопасности в настройках по умолчанию.** 1.6 MB кода и логов при лимитах по умолчанию даёт `work_budget_exceeded`. При `on_unsupported: pass`, который включён по умолчанию (`internal/config/config.go:90`, `internal/guard/decision.go:29-31`), такой запрос уходит провайдеру **немаскированным**. Это вопрос к владельцу, независимый от выделения движка. [П, В]
7. **WebSocket сейчас не маскируется вообще.** `Addon.Requestheaders` пропускает всё, что не POST (`internal/guard/addon.go:85`), а хуков `WebSocketMessage` в `internal/` нет. Вендорный mitmproxy их предоставляет (`third_party/go-mitmproxy/proxy/websocket.go:147-187`). Для Codex Responses-over-WS это пробел уже сегодня. [П, В — пробел есть; Н — насколько часто клиенты реально ходят по WS через прокси]
8. **Барьер видимости.** Модуль называется `module llm-guard` (`go.mod:1`), путь без точки, а код лежит в `internal/`. Внешний модуль, включая плагин CPA, не может импортировать ни один пакет. Внутри того же модуля можно сделать публичный фасад `llm-guard/engine`, который импортирует `internal/...`. Это дешёвый шаг (а). Для внешнего плагина нужны переименование модуля и перенос пакетов (шаг б). [П, В]
9. **Оценка трудозатрат**, идеальные человеко-дни: а) фасад 4–7; б) перенос пакетов 5–9; в) перевод прокси 3–6; г) push-поток 5–10; д) тесты и бенчмарки 4–7. **Итого 21–39.** Отдельно стоит починить производительность и бюджет на больших контекстах: 2–5 дней. [О, С]

---

## 1. Сквозной путь запроса

Хост — вендорный go-mitmproxy (`third_party/go-mitmproxy`, `go.mod:30` replace). Аддон собирается в `cmd/llm-guard/main.go:100-113`:

- `guard.New(cfg, rules, history, key)`;
- `guard.WithJournal(...)`, если журнал включён.

### 1.1 Запрос

| Шаг | Где | Что происходит |
|---|---|---|
| Заголовки | `internal/guard/addon.go:83-105` (`Addon.Requestheaders`), `internal/guard/audit.go:123-143` | Отбор: только POST и не bypass. Берётся снимок правил `rules.Snapshot()` (атомарный указатель, `internal/rulesmgr/manager.go:116,184`). Endpoint ищется через `policy.Endpoints.Match`. Создаётся `activeFlow{turn: Turn{Key, endpoint, Style}}` и кладётся в `sync.Map` по `*proxy.Flow`. Audited заполняет `journal.Record` (ID, revision, endpoint). |
| Тело | `internal/guard/addon.go:123-163` (`Addon.Request`) | `decode` снимает gzip/br/zstd (`internal/guard/encoding.go:37`), лимит `MaxBodyBytes`. Читается `inputMeta`: `json.Unmarshal` только полей stream/store/previous/thread. `route(...)` выбирает формат (`internal/guard/admission.go:43-108`). |
| Форматы | `internal/domain/types.go:216-222`; разбор в `internal/protocol/request.go:90-117` | Маскируются `openai-chat`, `openai-responses`, `claude`, `gemini`. ChatGPT Codex — это `openai-responses` (`internal/endpoints/builtin.yaml`, `chatgpt-codex`). `openai-image`, `openai-video` и `gemini-cli` объявлены, но парсера запроса у них нет. Bedrock и Cohere имеют `support: unsupported`. |
| Предпроверка потока | `internal/guard/addon.go:164-175`, `internal/protocol/stream_request.go:9` | Для `stream:true` в режиме mask проверяется, умеет ли движок восстанавливать такой поток (`MaskedStreamSupport`). Если нет — `unsupported_stream`. |
| Бюджет | `internal/guard/addon.go:177-186`, `internal/domain/budget.go:7-27` | `domain.NewWorkBudget(cfg.Work)` создаётся на запрос. |
| История и scope | `internal/guard/addon.go:189-216`, `internal/guard/scope.go:14-38` | Scope = HMAC от ключа проекта, формата, host и заголовков авторизации (`Authorization`, `X-Api-Key` и т.д.). Родительский `state.Snapshot` загружается по `previous_response_id` (Responses) или `thread.previous_message_id` (Claude). |
| Маскирование | `internal/guard/turn.go:122-161` (`Turn.Mask` → `maskBody`) | 1) Путь кэша фрагментов `maskFragments` (`internal/guard/fragment_cache.go:38`), только при включённом кэше, classic-стиле и без scope. 2) Иначе `maskDocument` (`internal/guard/turn.go:171-185`): `protocol.PrepareRequestDocument` строит JSON со спанами, `doc.RedactFields(format, visitor)` обходит поля, на каждом поле вызывается `Turn.maskField` (`internal/guard/fields.go:44-89`). |
| Поиск | `internal/guard/field_cache.go:21-79` → `detect.(*Engine).DetectField` (`internal/detect/engine.go:125`) | Опциональный кэш поля, затем `detect` с `FieldContext{Endpoint, Path, Key, Structure}`. `protectAliasSpans` убирает alias, уже выданные в этом диалоге (`internal/guard/fields.go:120`). |
| Замена | `internal/guard/fields.go:93-102`, `internal/guard/turn.go:69-118` | `mask`: маркер `placeholder.ForValue` (HMAC) или alias `alias.Generate` с проверкой коллизий по `literalIndex` (suffix array, `internal/guard/turn.go:292-337`). `redact`: `[TYPE]` или нули для структур. Пара сохраняется через `Pairs.Remember`/`RememberAlias`. |
| Сборка тела | `internal/guard/turn.go:189-233`, `internal/protocol/request.go:47` | `ApplyBodyEdits` применяет точечные правки, остальные байты не трогаются. `finishOccurrences` нумерует находки и пишет `PairSource` (provenance для журнала). |
| Публикация | `internal/guard/addon.go:234-275` | Все изменения делаются на staged-копии `Turn` (`stage()` клонирует пары) и применяются только при полном успехе. Перекодирование, `Content-Length`, затем `stage.publishCache()`. |
| Observe-правила | `internal/guard/addon.go:280-292`, `internal/guard/turn.go:248-276` | Отдельный `Engine.Observer()` повторно прогоняет всё тело в режиме redact со своим бюджетом и **без кэша** (`stage.cache = nil`, `internal/guard/turn.go:255`). |
| Отказ | `internal/guard/decision.go:13-44` | `on_unsupported: pass` — запрос уходит как есть (по умолчанию). `block` — 422 или 413 с `{"reason":...}`. |

### 1.2 Обычный ответ

`Addon.Response` (`internal/guard/addon.go:293-335`):

1. `decode`;
2. `protocol.DemaskObserved(ctx, body, format, &x.turn)` (`internal/protocol/response.go:20-70`). Здесь `Turn` выступает как `payload.Resolver` (`internal/payload/text.go:11`) и `pairSource` (`PairOrigin`);
3. `encode`;
4. извлечение `id` и `status`/`stop_reason` для истории.

История сохраняется в `complete()` (`internal/guard/addon.go:336-354`) после фактической отдачи тела клиенту, через `completionReader` (`internal/guard/addon.go:356-397`).

### 1.3 Потоковый ответ (SSE)

1. `Addon.Responseheaders` (`internal/guard/stream.go:12-27`): для `text/event-stream` выставляется `f.Stream`, а Content-Type снимается, чтобы mitmproxy не записывал SSE.
2. `streamResponse` (`internal/guard/stream.go:41-87`): декодер сжатия, затем `protocol.NewWireStream` или `NewResponsesJSONStream`, обёрнутый в `completionReader`. По EOF вызывается `wire.CompletedID()`, затем `complete()`.
3. Устройство `WireStream` (`internal/protocol/wire_stream.go:75-435`):
   - `sseFramer` (`internal/protocol/sse.go:35-206`) режет поток на кадры;
   - `parseWireEvent` разбирает событие;
   - `inspect` (`internal/protocol/wire_events.go:13`) раскладывает текст по lanes (`choice/text`, `tool/N`, `index/text` и т.д.);
   - `add` вычисляет неполный суффикс маркера (`placeholder.IncompleteOwnSuffix`, `internal/placeholder/codec.go:168`) или alias (`AliasMatcher.PendingStart`, `internal/payload/aliases.go:153`);
   - пока суффикс не пуст или JSON-lane открыт, кадры копятся в `queue`;
   - `flush` (`:236-315`) делает `restore` по lane, раскладывает правки по исходным кадрам и пишет их в `out`.
4. Сбой (кадр больше лимита, больше `DefaultMaxCandidates` кадров в очереди, ошибка разбора, ошибка провайдера) приводит к `rollback()` (`:227-235`): удержанные кадры уходят как есть, поток переходит в pass-through. Пользователь может увидеть маркеры, но провайдер ничего лишнего не получает.

### 1.4 WebSocket

Не обрабатывается [П, В]. mitmproxy вызывает `Requestheaders` для upgrade-запроса (`third_party/go-mitmproxy/proxy/attacker.go:158-165`), а guard выходит на проверке `Method != POST` (`internal/guard/addon.go:85`). `WebSocketMessage` в `internal/` никто не реализует (`grep -rn WebSocket internal` пуст).

### 1.5 Журнал

`Audited.FlowFinished` (`internal/guard/audit.go:275-344`) вызывается из патча вендорного mitmproxy (`third_party/go-mitmproxy/proxy/attacker.go:525`) после последней записи клиенту.

- Собирается `journal.Record`: статус, причина, тела, `x.turn.Occurrences`, `Observed`, `Shadowed`.
- Для потока берётся `wire.ConfirmedThrough(written)` — только те восстановления, которые клиент реально получил.
- Сохраняется полный `RuleYAML` снимка.
- `writer.TryRecord(r)` кладёт запись в асинхронный канал на 32 записи; при переполнении запись теряется (`internal/journal/writer.go:30-31,84`).
- Без `store_originals` тело проверяется `privateCopy` (`internal/guard/private_copy.go:22-54`): повторный прогон движка, и если что-то найдено, тело в журнал не пишется.

## 2. Карта пакетов `internal/*`

LOC посчитаны командой `find <pkg> -name '*.go' ! -name '*_test.go' | xargs cat | wc -l`, тесты отдельно.

| Пакет | Назначение | Код / тесты | Класс |
|---|---|---:|---|
| `detect` | Компиляция и исполнение правил: якоря, prepass, regexp, validators, gates, exceptions, structures, стоимость правил | 5684 / 1279 | **ядро** |
| `domain` | Типы: Value, SecretText, SessionKey, Occurrence, Span, WireFormat, WorkBudget, ошибки | 707 / 25 | **ядро** |
| `placeholder` | Грамматика и кодек маркеров `[dlp:type:ID]`, `<LLMG_...>`, legacy; HMAC-выдача; неполные суффиксы | 379 / 143 | **ядро** |
| `alias` | Генерация правдоподобных псевдонимов (города со склонениями, часовые пояса, домены, координаты) | 501 / 195 | **ядро** |
| `geocoord` | Грамматики координат и сеток, канонизация | 1068 / 247 | **ядро** |
| `payload` | Restore-правки текста, `AliasMatcher`, `Resolver` | 253 / 0 | **ядро** |
| `state` | `Pairs` (маркер ↔ значение, alias-группы, provenance), `History`, `MemoryHistory` | 296 / 203 | **ядро** (состояние) |
| `guard`: Turn-часть (`turn`, `fields`, `field_cache`, `fragment_cache`, `mask_cache`, `shadowed`, `private_copy`) | Транзакция маскирования запроса, кэши | ≈1049 / (смешано) | **ядро**, но в хост-пакете |
| `protocol` | JSON со спанами, обход полей по форматам, restore ответа, SSE-framer, `WireStream` | 3382 / 435 | **адаптеры форматов** |
| `catalog` | YAML-модель правил, слои, enums, exceptions, examples; `catalog.Load` из `rules.FS` | 1717 / 289 | **модель правил** |
| `rules` (не internal) | `//go:embed *.yaml` (`rules/embed.go:8`) | — | **модель правил** (данные) |
| `rulesmgr` | Слои rules.d, консольный слой, паки, remote, hot-reload (watch, SIGHUP), expiry, promotion, costs | 2921 / 2048 | **модель правил и control**: смешанный |
| `rulebundle` | Подписанные бандлы, `Fetch` по сети | 326 / 152 | модель правил и control |
| `endpoints` | Каталог URL → формат (`//go:embed builtin.yaml`, `internal/endpoints/catalog.go:18-19`) | 217 / 42 | хост (маршрутизация), но ID endpoint входит в `FieldContext` движка |
| `gitleaks` | Импорт gitleaks.toml в YAML (CLI) | 347 / 162 | инструмент правил |
| `guard`: Addon-часть (`addon`, `admission`, `audit`, `decision`, `encoding`, `scope`, `stream`) | mitm-аддон, допуск, сжатие, scope из HTTP, аудит | ≈1124 / 3822 (все тесты guard) | **хост-прокси** |
| `config` | YAML-конфиг процесса, `ProjectKey` | 498 / 235 | хост-прокси |
| `access` | Ключ прокси, фильтр входа, egress dial control | 221 / 194 | хост-прокси |
| `acmeip` | ACME-сертификаты на IP | 455 / 196 | хост-прокси |
| `journal` | SQLite-журнал (cgo `go-sqlite3`), writer, аналитика | 1155 / 502 | **консоль и журнал** |
| `rulehistory` | SQLite-история ревизий правил | 302 / 192 | консоль и журнал |
| `alerts` | Детектор всплесков и webhook | 290 / 195 | консоль и журнал |
| `inspector` (+`web/`) | HTTP-консоль :9081 | 2646 / 1696 | **консоль** |
| `cmd/llm-guard` | Composition root и CLI | 675 / 983 | хост |

Итого по ядру и форматам (detect, domain, placeholder, alias, geocoord, payload, state, Turn-часть guard, protocol): около **13.3 тыс. строк кода**. Вместе с моделью правил (catalog и выделяемая часть rulesmgr) — около 16–17 тыс. [П]

### 2.1 Граф импортов internal

Команда: `go list -f '{{.ImportPath}}: {{join .Imports " "}}' ./internal/... ./cmd/... ./rules`, оставлены только рёбра `llm-guard/...`. [П]

```
detect      → alias catalog domain geocoord placeholder
protocol    → domain geocoord payload placeholder
payload     → domain placeholder
placeholder → domain
alias       → domain geocoord
state       → domain
catalog     → domain rules
journal     → catalog domain
config      → domain rulebundle
rulebundle  → catalog
rulesmgr    → catalog config detect domain endpoints rulebundle rules
guard       → alias config detect domain endpoints geocoord journal payload placeholder protocol rulesmgr state
inspector   → access alerts catalog detect domain endpoints journal protocol rulehistory rulesmgr
alerts      → config journal rulesmgr
gitleaks    → catalog detect domain
endpoints   → domain
acmeip      → config
cmd         → почти всё
```

Внешние зависимости ядра: `detect` → `golang.org/x/net/{idna,publicsuffix}`, `golang.org/x/text`; `catalog` → `yaml.v3`. `protocol`, `state`, `placeholder` и `payload` используют только stdlib. `guard` → `go-mitmproxy`, `brotli`, `zstd`. `journal` и `rulehistory` → `go-sqlite3` (cgo).

### 2.2 Рёбра от ядра к хосту и консоли (блокеры выделения)

| # | Ребро | Место | Чем снять |
|---|---|---|---|
| E1 | Turn → `config` | `internal/guard/fields.go:25` (`StyleFor(config.Config)`), `internal/guard/mask_cache.go:22,47` (`config.CacheConfig`) | Свои типы `Style` и `CacheLimits` в движке |
| E2 | Turn → `journal` | `internal/guard/shadowed.go:23-26` (`journal.ShadowedLimit`), `internal/guard/private_copy.go:22` (`journal.Body`) | Константа в движке; `privateCopy` работает на `[]byte` |
| E3 | Turn в одном пакете с `proxy.Flow` и `net/http` | `internal/guard/addon.go:9,18`, `internal/guard/decision.go`, `internal/guard/scope.go:14` | Вынести Turn-файлы в отдельный пакет |
| E4 | `rulesmgr` → `config`, `rulebundle` (сеть), файловая система, консольный слой | `internal/rulesmgr/manager.go:149`, `internal/rulesmgr/packs.go:119`, `internal/rulesmgr/pack_store.go:123-182` | Разделить на «компиляцию снимка» (движок) и «источники, watch, console, promotion» (control) |
| E5 | `rulesmgr.Snapshot` смешивает `detect.Engine`, `endpoints.Catalog` и метаданные консоли | `internal/rulesmgr/manager.go:36-56` | Engine-снимок отдельно, routing отдельно |
| E6 | Turn → endpoint ID: scope-правила зависят от `FieldContext.Endpoint` | `internal/guard/turn.go:43`, `internal/guard/fields.go:114-116` | Endpoint как непрозрачная строка во входе `Mask` |

`inspector` → `detect`/`protocol` (`internal/inspector/replay.go:33-37`, `internal/inspector/examples.go:113,246`, `internal/inspector/editor.go:99,267`) — это ребро в правильную сторону: консоль зависит от движка. Но порталу для CPA тоже понадобится публичный API replay, examples и macros. [П, В]

## 3. Состояние

| Что | Где | Ключ | Время жизни | Конкурентность |
|---|---|---|---|---|
| Пары маркер ↔ значение, alias-группы, provenance | `state.Pairs` (`internal/state/pairs.go:10-114`) внутри `Turn.Snapshot` | один запрос (`activeFlow`) | от `Requestheaders` до `release` (`internal/guard/addon.go:399`) | без блокировок: Turn принадлежит одному flow, staged-копия через `Clone` (`internal/guard/turn.go:164-169`) |
| История диалога | `state.MemoryHistory` (`internal/state/memory.go:35-182`) | `responseKey{Scope{Project, Upstream, Client}, responseID}` и цепочки `ChainID` | процесс; скользящий TTL `state.session_ttl`, по умолчанию 24 ч (`internal/config/config.go:94`); `Prune` по тикеру | `sync.Mutex`; `Load` отдаёт клон |
| Scope | `internal/guard/scope.go:14-38` | HMAC(project key, «llm-guard/project»); HMAC(формат, scheme+host, заголовки авторизации, `?key=`); `trusted_client` из конфига | — | — |
| Кэш маскирования | `guard.maskCache` (`internal/guard/mask_cache.go:18-210`) | HMAC(pepper процесса, project key, revision, format, selector), затем hash фрагмента или поля | процесс; TTL и лимиты из `cache:` (по умолчанию **выключен**, `config.example.yaml:27`) | `sync.Mutex`; pin/unpin для активных запросов; staged-публикация |
| Снимок правил | `rulesmgr.Manager.current` (`internal/rulesmgr/manager.go:116`) | — | до reload; запрос фиксирует снимок в `Requestheaders` | `atomic.Pointer`, reload под `mu` |
| Счётчики стоимости правил | `detect.Engine.calls`/`costs` (`internal/detect/engine.go:217,250`) | Engine | Engine | atomic; `sync.Pool` scratch |
| Состояние потока | `WireStream` (queue, lanes, tails, hits) | один ответ | ответ | однопоточный Reader |

**Ключ проекта** `LLM_GUARD_PROJECT_KEY` (base64, 32 байта; `internal/config/config.go:223-232`) — это ключ **HMAC, а не шифрования** [П, В]. В коде нет ни `crypto/aes`, ни `chacha` (`grep` пуст). Ключ используется:
- для маркера (`internal/placeholder/input.go:94-102`);
- для alias (`internal/alias/generate.go:35,48`);
- для scope (`internal/guard/scope.go:15`);
- в ключе кэша (`internal/guard/mask_cache.go:54`);
- для вывода ключа admin/proxy (`cmd/llm-guard/public.go:35-47`).

В режимах observe и redact ключ может быть пустым (`internal/config/config.go:224`).

**Согласованность между ходами** [П, В]:
- Маркеры детерминированы, поэтому при повторной отправке всей истории получаются те же маркеры и пары без хранилища.
- Для alias-стиля (`mask_style: enhanced`) повтор держится на `issued` и `literalIndex` (`internal/guard/turn.go:132`, `:91-118`). При коллизии номер попытки `n` может зависеть от текста запроса, поэтому без истории alias того же значения теоретически может смениться между ходами [О, С].
- Продолжения без истории (Responses `store`/`previous_response_id`, Claude `thread`) требуют `MemoryHistory`. Перезапуск процесса её теряет.

**Что нужно для восстановления ответа**: `Resolver` (Pairs текущего Turn), `AliasMatcher` по выданным alias и формат. Для потока дополнительно нужны состояние lane:
- `suffix` — неполный маркер, не длиннее `MaxOwnTokenBytes-1` (`internal/placeholder/codec.go:29,168-170`);
- `tail` — контекст alias (`internal/payload/aliases.go:81`);
- очередь удержанных кадров;
- для JSON-lane (tool arguments) — **все кадры до закрытия lane** (`internal/protocol/wire_stream.go:368-371`).

Ограничения потока:
- `limit = min(MaxBodyBytes, 4 MiB)` (`internal/guard/stream.go:67`);
- не больше `domain.DefaultMaxCandidates` = 8192 кадров в очереди — константа, а не конфигурация (`internal/protocol/wire_stream.go:196`);
- не больше 256 lanes (`internal/protocol/stream_request.go:5`).

## 4. Конфигурация: что нужно движку, а что прокси

`config.Config` — `internal/config/config.go:40-78`.

| Нужно движку | Только прокси или хост |
|---|---|
| `mode` (mask/redact/observe) | `listen`, `ca_dir`, `tls`, `egress`, `admin` |
| `mask_style`, `mask_domain` → `guard.Style` | `intercept.bypass`, `intercept.sniff_body` (допуск и маршрутизация) |
| `work` (`domain.WorkLimits`: scan bytes, tokens, `max_candidates`, hash/output/occurrence лимиты, accounting) | `max_body_bytes` (декодирование) — но он же задаёт лимит потока (`internal/guard/stream.go:67`) |
| `cache` (`CacheConfig`) | `on_unsupported` (решение хоста; движок должен вернуть причину) |
| `state.session_ttl` (если `MemoryHistory` в движке) | `trusted_client` (часть scope; источник — хост) |
| Правила: встроенный каталог `rules/*.yaml` + `rules.d` (`rules.extra_dir`), паки и remote (`rules.packs`, `rules.remote`), exceptions, observe/disabled-действия, expiry — всё через `rulesmgr` | `rules.console`, `rules.promote` (консоль); `journal.*`, `alerts.*` |
| Endpoint ID для scope-правил | `endpoints.extra_dir` (маршрутизация URL → формат) |
| Hot-reload: `rules.watch` (2 с), SIGHUP, `RunSources`, `RunExpiry` (`cmd/llm-guard/main.go:161-182`) — движку нужен только API «применить новый снимок» | Запуск горутин watch/reload — хост или control |

Отдельного «allowlist» в конфиге нет. Исключения задаются в YAML-слоях правил (`catalog.Exceptions`, `internal/detect/engine.go:48-53`) и редактируются консолью (`inspector.WithExceptions(rules.Exceptions)`, `cmd/llm-guard/main.go:133`). [П]

## 5. События для журнала и консоли

Сейчас **нет событийного интерфейса**. Аудит встроен в аддон через embedding и прямой доступ к приватным полям [П, В]:

- `Audited{*Addon}` читает `activeFlow`: `x.turn.Occurrences`, `Observed`, `Shadowed`, `status`, `reason`, `admitted`, `policy.RuleYAML` (`internal/guard/audit.go:17-46,275-344`).
- Поток: `capturedFlow.wire = *protocol.WireStream`, затем `ConfirmedThrough(written)` (`internal/protocol/wire_stream.go:114`).
- Тела (original/sent/received/client) захватываются `TeeReader` на уровне `proxy.Flow` (`internal/guard/audit.go:173-233`).
- Fingerprint значения — `journal.Writer.Fingerprint` (`internal/journal/writer.go:143`), то есть журнал участвует в формировании Hit.
- Доставка в хранилище — канал на 32 записи с отбрасыванием (`internal/journal/writer.go:30,84`).
- Правила → консоль: колбэки `rulesmgr.Change` (`cmd/llm-guard/main.go:58,71,209`), `OnReloadProblem(detector.Reload)` (`:105`), function options в `inspector.NewHandler` (`:133-138`): `Status`, `PreviewPack`, `Exceptions`, `Costs`, `RuleControl`.
- Логирование — глобальный `slog`: `internal/guard/addon.go:113,287,310,352`, `internal/guard/decision.go:24`, `internal/rulesmgr/manager.go:418,428,445`. В детекции (`detect`) логов и вызовов журнала нет [П, В].

Что движок фактически отдаёт наружу (модель `domain.Occurrence`, `internal/domain/occurrence.go`): RuleID, Type, Direction, Path, Source/Result/Decoded spans, SourceParts, Frames, Replacement, Original (SecretText), Origin (ExchangeID, OccurrenceID, RuleVersion), Observed, CoveredBy. Также `Shadowed`, статус и причину отказа (`domain.Error.Code`, `budget.Failure()`), revision, confirmed restorations потока, стоимость правил.

## 6. Производительность

Машина: Intel Xeon Gold 6448H, 4 vCPU, go1.26.8, linux/amd64.

### 6.1 Существующий бенчмарк

Есть один: `BenchmarkMaskingHistory`, `internal/guard/performance_test.go:22`. Размеры 1, 10 и 32 MiB. Вход синтетический: повторяющиеся абзацы прозы, один email на элемент, новое сообщение 20 KiB. Кэш включён и прогрет родителем. Лимиты в режиме measured подняты. Варианта на 100 KB и 1.6 MB нет.

```
GOCACHE=/tmp/llmguard-research/gocache-analyst-engine \
  go test ./internal/guard/ -run '^$' -bench BenchmarkMaskingHistory -benchmem -count 3 -benchtime 5x
```

| Размер | ns/op (3 прогона) | B/op | allocs/op |
|---|---|---:|---:|
| 1MiB | 138 999 891 / 136 334 951 / 134 975 634 | ≈3.78 M | ≈5 244 |
| 10MiB | 420 431 014 / 418 864 874 / 426 512 763 | ≈36.8 M | ≈47 500 |
| 32MiB | 870 583 806 / 934 770 206 / 909 828 990 | ≈120.5 M | ≈148 700 |

Сырой вывод: `/tmp/llmguard-research/scratch-analyst-engine/bench-existing.txt`.

### 6.2 Временный бенчмарк на коде и логах (только в scratch)

Корпус: все не-тестовые `.go` из `internal/`, около 600 KB синтетических логов (IP, host:port, email, `key=value`), затем снова код. Элементы Responses `input` по 8 KB плюс новый последний элемент с ключом `sk-proj-...` и email.

Варианты:
- **default** — `WorkLimits` по умолчанию, без кэша;
- **raised** — measured-лимиты как в `BenchmarkMaskingHistory`, без кэша;
- **raised-cache-warm** — то же с кэшем, прогретым тем же телом.

```
cd /tmp/llmguard-research/scratch-analyst-engine/repo && \
GOCACHE=/tmp/llmguard-research/gocache-analyst-engine \
  go test ./internal/guard/ -run '^$' -bench BenchmarkScratchCodeContext -benchmem -count 3 -benchtime 5x -v
```

| Вход | Вариант | ns/op (3 прогона) | B/op | allocs/op | Находок |
|---|---|---|---:|---:|---:|
| 100 KB (109 360 B) | default, без кэша | 87 990 651 / 89 251 123 / 90 335 467 | ≈2.7 M | ≈11 260 | 179 |
| 100 KB | raised, без кэша | 179 889 150 / 179 965 849 / 189 508 840 | ≈2.4 M | ≈11 000 | 179 |
| 100 KB | raised, тёплый кэш | 12 671 233 / 13 934 321 / 14 867 909 | ≈1.7 M | ≈7 180 | 179 |
| 1.6 MB (1 752 335 B) | default | **SKIP: `blocked: {"reason":"work_budget_exceeded"}`** | — | — | — |
| 1.6 MB | raised, без кэша | 11 641 330 885 / 4 321 753 673 / 6 673 347 603 | ≈119 M | ≈656 000 | 10 995 |
| 1.6 MB | raised, тёплый кэш | 898 905 792 / 963 853 290 / 966 623 912 | ≈60.5 M | ≈203 800 | 10 995 |

Сырой вывод: `/tmp/llmguard-research/scratch-analyst-engine/bench-scratch.txt`.

Распределение находок (`TestScratchRuleHistogram` в том же scratch-файле):
- 1.6 MB: `libpq_fields` 7053 (на `key=value` моих логов), `ipv4_address` 3516, `city_dictionary` 308, `explicit_host_port` 44 и т.д.;
- 100 KB (чистый Go-код): `city_dictionary` 153 — вероятно ложные срабатывания на код [О, Н].

Профиль CPU (`go tool pprof -top`, scratch `cpu.out`, `cpu-warm.out`):
- холодный 1.6 MB: около 70 % в `regexp.(*machine).match/add/step` (NFA-путь Go regexp), около 14 % flat в `Turn.ObserveRules`;
- тёплый 1.6 MB: `Turn.ObserveRules` **29.5 % flat**, 41 % cum; `maskFragments` 49 %; `maskDocument` 10.7 %.

Flat-время `ObserveRules` — это вложенный цикл поиска `CoveredBy` по всем `t.Occurrences` для каждой observe-находки (`internal/guard/turn.go:262-273`), O(observed × occurrences). Observe-правила в каталоге — `bare_domain` и `username_handle` (`rules/pii.yaml:1282-1298`). [П, В — место; С — доля, потому что профиль тёплого прогона включает холодную подготовку]

Выводы:
1. **Существующий бенчмарк недооценивает реальную нагрузку** в 2–10 раз: проза почти не будит regexp, а код и логи будят [П, В].
2. **Лимиты по умолчанию не выдерживают 1.6 MB кода и логов**. С `on_unsupported: pass` по умолчанию это **немаскированная отправка** (`internal/guard/decision.go:29-31`) [П, В]. Какой именно счётчик переполнился, я не выяснял (скорее всего `max_candidates` = 8192 при 10 995 находках) [О, С].
3. Observe-проход не кэшируется и квадратичен. Это дешёвый резерв скорости, порядка 30 % на тёплом пути [С].
4. Почему measured-учёт на 100 KB вдвое медленнее default, не выяснено [Н].
5. Разброс 4.3–11.6 с на 1.6 MB без кэша, вероятно, вызван GC и соседними процессами на 4 vCPU [О, Н].

Потоковое восстановление (`WireStream`) и `DemaskObserved` бенчмарками не покрыты.

## 7. Блокеры и риски выделения

| Блокер | Место | Комментарий |
|---|---|---|
| Видимость `internal/` и путь модуля без точки | `go.mod:1` (`module llm-guard`) | Внешний модуль не может ни `require`, ни импортировать `internal`. Фасад в том же модуле (`llm-guard/engine`) — можно. Для плагина нужен реальный путь (`github.com/andreeyka/llm-guard/...`) и вывод кода из `internal` [П, В] |
| `go:embed` правил | `rules/embed.go:8`, `internal/catalog/load.go:53-54` | Встроенный каталог должен переехать вместе с `catalog`. Плагин получит те же YAML. Обновление каталога без пересборки — через слои и паки [П, В] |
| `go:embed` endpoints | `internal/endpoints/catalog.go:18-19` | Маршрутизация — дело хоста. В движок передаётся только endpoint ID [П] |
| Глобальные переменные и `init` | `internal/alias/generate.go:169`, `internal/alias/cities.go:54`; таблицы и regexp в `internal/detect/validators.go:29`, `internal/detect/macros.go:22`, `internal/placeholder/codes.go:11-51`, `internal/placeholder/codec.go:41` | Только неизменяемые таблицы, изменяемого глобального состояния нет. Есть `panic` при инициализации, если у EntityType нет метки (`internal/placeholder/codec.go:61,68`, `codes.go:45`). В c-shared панику при загрузке нельзя поймать [П, В] |
| Фиксированный список EntityType в Go | `internal/domain/types.go:73`, `internal/placeholder/codes.go:11-39` | Новый тип сущности не добавить из YAML. Это расходится с принципом «YAML + реестры» [П, В] |
| Логирование через глобальный `slog` | `internal/guard/addon.go:113,287,310,352`; `internal/guard/decision.go:24`; `internal/rulesmgr/manager.go:418,428,445` | В плагине пишет в stderr процесса CPA. Нужен инъектируемый logger или события. `detect` и `protocol` не логируют [П, В] |
| HTTP-типы в сигнатурах «ядра» | Turn-файлы не используют HTTP. HTTP есть в `Addon`, `route`, `jsonMedia`, `signedBody`, `scope` (`internal/guard/admission.go:15,59`, `internal/guard/decision.go:45`, `internal/guard/scope.go:14`) | Разделение по файлам уже почти готово [П, В] |
| Вызовы журнала из детекции | Нет. Из Turn — только константа и тип (E2) | [П, В] |
| `Audited` читает приватные поля flow | `internal/guard/audit.go:116-344` | Без событийного API прокси не перевести; это основная часть работы в шаге (в) [П, В] |
| `rulesmgr` смешан | `internal/rulesmgr/*` (2921 строк) | Компиляция, слои, файловая система, сеть, консоль, promotion в одном пакете [П, В] |
| Pull-модель потока | `internal/protocol/wire_stream.go:136-185` | Для CPA нужен push. Простое `io.Pipe` на хук даёт deadlock или горутину на поток [П, В] |
| Константа `DefaultMaxCandidates` как лимит кадров | `internal/protocol/wire_stream.go:196` | Мелочь: должна идти из лимитов [П] |
| cgo в тестовой сборке guard | `go test ./internal/guard` собирает `go-sqlite3` через `journal` | Ядро без журнала будет без cgo; для c-shared cgo всё равно нужен [П] |
| WebSocket не маскируется | `internal/guard/addon.go:85` | Отдельный пробел, не блокер выделения [П, В] |

## 8. Оценка трудозатрат

Единицы — идеальные человеко-дни опытного Go-разработчика, знакомого с кодом. Допущения: поведение не меняется, кроме явно указанного; без UI и без CPA-специфики; существующие тесты guard остаются регрессионным набором.

| Шаг | Что входит | Дни | Допущения и риски |
|---|---|---:|---|
| а) Публичный API поверх текущих internal | Пакет `llm-guard/engine` (не internal, тот же модуль). Перенос Turn-файлов guard в `internal/mask` (или подобный) без зависимостей от config и journal (E1–E3). Типы `Policy`, `Engine`, `Exchange` (Mask → masked+report, Restore, Stream как Reader), `Report`. Абстракция `Scope` и `History`. Endpoint ID как строка | 4–7 | Scope и history пока остаются `state.MemoryHistory`; push-потока нет; rulesmgr не делится, фасад берёт `*detect.Engine` + revision |
| б) Перенос пакетов для внешнего модуля | Новый путь модуля (или вложенный `engine/go.mod`). Перенос ядра (`detect`, `catalog`, `domain`, `placeholder`, `alias`, `geocoord`, `payload`, `state`, `protocol`, `mask`, `rules` YAML) под `engine/...` с `engine/internal/...` для реализации. Переписывание импортов (механически, около 150 файлов). Разделение `rulesmgr` на compile-снимок и control (E4–E5). Инъекция logger | 5–9 | Модель правил становится публичной. Решение «один модуль или вложенный» влияет на релизы, но не на объём |
| в) Перевод прокси на новый API | `Addon` → `Exchange`; `Audited` → подписчик событий движка + транспортные поля; `privateCopy` через API; сохранение семантики журнала (`ConfirmedThrough`, partial, reason). Прогон 3822 строк тестов guard | 3–6 | Тесты guard в основном идут через `proxy.Flow` (`addon_test`, `audit_test`, `provider_matrix_test`, `stream_test`), поэтому остаются интеграционными |
| г) Push-переработка потока | `Stream.Feed(chunk) → out` и `Stream.End(kind)`; framer уже инкрементальный (`sseFramer.Feed`/`Finish`). Варианты кадрирования хоста: сырой SSE и «голый» JSON на чанк, как у CPA для openai и gemini — это из памяти о прошлой сессии, не перепроверено. Выдача нескольких удержанных кадров одним выходным чанком. Политика при отсутствии EOF: в штатном потоке lanes закрываются терминальными событиями (`internal/protocol/wire_events.go:23-25,89-92,106-111,143-152`), поэтому хвост нужен только при обрыве. Reader-обёртка для прокси | 5–10 | Главный риск — хост без `End`: при обрыве удержанные кадры (до 4 MiB) теряются. Для JSON-lane tool arguments удерживается весь вызов |
| д) Тесты и бенчмарки | Контрактные тесты движка по 4 форматам без прокси (перенос `turn_test`, `fragment_cache_test`, `tool_stream_test` и др.). Fuzz по разрезам чанков (split marker, UTF-8, CRLF). Бенчмарки 100 KB и 1.6 MB на коде и логах (холодный и тёплый), бенчмарк потока. Golden-паритет журнала | 4–7 | |
| **Итого а–д** | | **21–39** | |
| Вне а–д: производительность и бюджет | Снять квадратичность `ObserveRules`; кэш для observe-прохода; разобрать бюджет на 1.6 MB; проверить безопасность `pass` по умолчанию | 2–5 | Рекомендую сделать **до** выделения, иначе бенчмарки хоста-плагина будут мерить известные дефекты |

## Риски и блокеры (сводка)

| Риск | Вероятность | Влияние | Что делать |
|---|---|---|---|
| Хост без конца потока (CPA) теряет удержанный хвост при обрыве | высокая | среднее: маркеры у пользователя или потеря текста; провайдеру ничего не утекает | Push-API с `End`; при отсутствии `End` — cleanup по `request.complete`; запросить у CPA writable EOF |
| 1.6 MB кода превышает бюджет по умолчанию, а `pass` отправляет оригинал | высокая (воспроизведено) | **высокое** (утечка) | Решение владельца: `block` по умолчанию или новые лимиты; бенчмарк в CI |
| Реальная скорость на коде: 1.6 MB без кэша — секунды | высокая | высокое для UX | Профилирование regexp-правил (стоимость по правилам уже есть: `Engine.Costs`); кэш по умолчанию; исправить `ObserveRules` |
| Аудит завязан на приватные поля flow | высокая | среднее (объём в) | Событийный API (`Report`, `StreamReport`) |
| `rulesmgr` трудно разделить | средняя | среднее | Сначала фасад поверх `Snapshot.Engine`, деление вторым шагом |
| Паника при загрузке c-shared из-за `init` | низкая | высокое (падает CPA) | Тест, что инициализация не паникует, плюс `recover` в ABI-шиме |
| WebSocket не защищён ни в прокси, ни (вероятно) в плагине | средняя | высокое для Codex WS | Отдельная задача; проверить у аналитика интеграции |

## Открытые вопросы

**Владельцу:**
1. Оставлять ли `on_unsupported: pass` по умолчанию, если доказано, что большой контекст уходит немаскированным?
2. Какой бюджет и какая задержка допустимы на 1.6 MB?
3. Нужна ли согласованность диалога после перезапуска, то есть постоянная история?
4. Нужно ли маскирование WebSocket в v1?
5. Можно ли сделать встроенные EntityType данными YAML (ломающее изменение кодека маркеров)?

**Аналитику интеграции:**
1. Кадрирование чанков CPA для каждого формата: сырой SSE или «голый» JSON.
2. Можно ли вернуть несколько SSE-событий в одном `Body`.
3. Есть ли другой writable-хук конца потока.
4. Идёт ли Responses-over-WS через `intercept_before`.

**Аналитику портала:** консоли нужны движковые API replay, examples, macros и costs (`internal/inspector/replay.go`, `examples.go`, `editor.go`). Их нужно сделать публичными.

**Не проверено:**
- скорость `WireStream` и `DemaskObserved`;
- какой счётчик бюджета переполняется на 1.6 MB;
- причина медленного measured-учёта на 100 KB;
- точность находок на коде (вероятные ложные `city_dictionary`);
- поведение CPA по чанкам — взято из памяти прошлой сессии и `CPA sdk/pluginapi/types.go:1657-1701`, без запуска.

---

## Сверка с архитектором v1

Источник: `docs/research/engine-extraction/04-architect-design-v1.md`, §1 и §3.1.

### Тезисы §1.1 (слои)

| Тезис | Вердикт | Доказательство |
|---|---|---|
| `engine/rules`: YAML-модель, слои, валидация, checks/boundaries/macros/structures, компиляция; без ОС, скачивания, watch и console | **Подтверждаю, с уточнением.** Сейчас слои и чтение ФС смешаны в `rulesmgr` (`internal/rulesmgr/manager.go:239-320` — `directory`, `scanDir`, `readInputs`), а `catalog.LoadLayers(builtin, extra fs.FS)` уже принимает `fs.FS` (`internal/catalog/load.go:105`). Граница проходит по `fs.FS`: engine/rules берёт `fs.FS` и байты слоёв, control отдаёт их | см. слева |
| `engine`: поиск с бюджетом, mask/redact/observe, маркеры и alias, rollback, пары, кэши, жизненный цикл Exchange | **Подтверждаю.** Это `detect` + Turn-часть `guard` + `placeholder`/`alias`/`state.Pairs`. Уточнение: кэш (`internal/guard/mask_cache.go`) ключуется ключом проекта и revision, поэтому он должен жить внутри Engine (один на процесс), а не в Exchange | `internal/guard/mask_cache.go:52-62` |
| `engine/wire`: поля, JSON spans/edits, tool args, SSE и lanes; без routing и сжатия | **Подтверждаю.** Это пакет `protocol` целиком, он уже чистый (импорты: domain, geocoord, payload, placeholder). Уточнение: `route`/`pathFormat`/`inputMeta` (`internal/guard/admission.go:20-108`) — эвристика формата по телу (sniff); её разумно отдать в wire как необязательную функцию `Detect(body)`, иначе CPA и прокси продублируют её | `go list` (§2.1) |
| `engine/state`: Scope, snapshot, memory, TTL, publish/renew | **Подтверждаю, с уточнением.** Вывод Scope из HTTP-заголовков (`internal/guard/scope.go:14-38`) — дело хоста. В state остаётся только тип `Scope` и `History` (`internal/state/history.go:5-14`). `Project` сейчас HMAC от ключа, поэтому хост должен получать его из Engine | см. слева |
| `control`: конфиг, бандлы, атомарное применение, редактирование, preview, promote, история | **Подтверждаю.** Это `rulesmgr` минус compile, плюс `rulebundle`, `rulehistory`. Уточнение: «атомарное применение» уже есть (`atomic.Pointer`, `internal/rulesmgr/manager.go:116,440`); engine должен давать `Compile(layers) → *Policy`, control — его хранить и менять | — |
| `portal`+`journal`: не видят живую таблицу замен | **Уточняю.** Сейчас журнал получает `Original` через `Occurrence` (`internal/guard/audit.go:258-262`), а `privateCopy` вызывает движок (`internal/guard/private_copy.go:22`). Порталу нужны движковые replay, examples и editor (`internal/inspector/replay.go:33`). Таблицу пар он не видит, но публичный API движка ему нужен | см. слева |
| Хост-адаптер без regex | **Опровергаю частично.** В прокси сейчас есть regex маршрутизации (`internal/guard/admission.go:13,41`) — это routing, не чувствительность, так что по духу тезиса допустимо. Но `jsonMedia`/`route` по телу нужно оставить в одном месте (см. wire) | — |
| `rulesmgr.Snapshot` смешивает engine, routing и console metadata (`internal/rulesmgr/manager.go:36`) | **Подтверждаю** | `internal/rulesmgr/manager.go:36-56` |
| `detect.Engine` concurrent-safe (`internal/detect/engine.go:29`) | **Подтверждаю.** Комментарий на `:29`; `sync.Pool` и atomic-счётчики (`:39,46,217`) | — |
| §1.2: выносить только regex — опасно | **Подтверждаю** (см. ответ на вопрос 4 ниже) | — |

### §3.1: точки изменения в прокси

Все ссылки проверены, строки совпадают (`internal/guard/addon.go:25,56,83,137,157,189,203,234,269,308,326,336,399`, `internal/guard/stream.go:41,68`, `internal/guard/audit.go:16,34`, `cmd/llm-guard/main.go:100,111,138`). **Подтверждаю** с уточнениями:

- `internal/guard/addon.go:83` — сейчас `Requestheaders` фиксирует снимок до чтения тела. Exchange должен начинаться с уже закреплённой Policy, иначе reload между заголовками и телом изменит revision.
- `internal/guard/addon.go:280` (`observeRules`) не упомянут. Observe-проход — часть Exchange и главный кандидат на оптимизацию (§6).
- `internal/guard/decision.go:13-44` не упомянут. Решение pass или block и тело 422/413 — хостовые, но код причины (`domain.Error.Code`, `budget.Failure()`) должен приходить из движка.
- `internal/guard/private_copy.go` не упомянут. Для `store_originals: false` журнал вызывает движок; это должно стать операцией Engine (`Scan` или `Contains`).
- `internal/guard/addon.go:85` (WS) — сейчас пробел, в новой схеме нужен явный «unsupported».

### Ответы на вопросы архитектора

**1. Полная граница переносимых пакетов и кэшей.**

- Переносятся целиком:
  - `domain`, `placeholder`, `alias`, `geocoord`, `payload`, `detect`, `catalog`, `protocol` (→ wire), `state` (без scope-деривации);
  - `rules/*.yaml` + `embed.go`;
  - Turn-файлы `guard`: `turn.go`, `fields.go`, `field_cache.go`, `fragment_cache.go`, `mask_cache.go`, `shadowed.go`, `private_copy.go`, всего около 1050 строк, после снятия E1 и E2;
  - из `rulesmgr` — только `build`/компиляция снимка (`internal/rulesmgr/manager.go:491-556`) и `checkExamples` (`:792`).
- Переносятся, но вне ядра (control): остальной `rulesmgr`, `rulebundle`, `gitleaks` (инструмент), `endpoints` (routing хоста; движку нужен только ID).
- Не переносятся: `config`, `access`, `acmeip`, `journal`, `rulehistory`, `alerts`, `inspector`, Addon-файлы `guard`.
- Кэши:
  - `maskCache` — процесс, внутри Engine, общий для фрагментов и полей; ключ: pepper процесса + project key + revision + format + selector (`internal/guard/mask_cache.go:52`);
  - `sync.Pool` scratch в `detect.Engine` (`internal/detect/prepass.go:139`);
  - `literalIndex` — на запрос;
  - `MemoryHistory` — процесс, внутри engine/state, заменяемая реализация.

Уверенность высокая.

**2. Особые checks и structures — частные эвристики в Go.**

Именованные реестры уже есть:
- `validatorRegistry` — 29 checks (`internal/detect/validators.go:29-59`);
- `macros` — 14 (`internal/detect/macros.go:22-37`);
- structures `geo_point` и `geo_bbox` (`internal/domain/structure.go:11,14`).

Сами реестры принципу соответствуют. Частными эвристиками в Go выглядят:
- (а) **списки слов внутри валидаторов**: `noReplyLocalParts`, `patronymicSuffixes`, `cyrillicRoleWords`, `cyrillicNonSurnameWords`, `fqcnPattern` (`internal/detect/validators.go:61,267,423,456,460`). Это словари, место которым в YAML;
- (б) **словарь городов и часовых поясов**: `sourceCities` + `init` (`internal/alias/cities.go:32-68`), `realAbbreviations` (`internal/alias/generate.go:167-172`). Это одновременно данные детекции (макрос `known_city`) и генерации alias;
- (в) **специализированные файлы `detect`**: `azure_storage.go` (287 строк), `dsn.go` (97), `shell.go` (50), `uri.go` (169), `quoted_base64.go` (38), `python_digit.go` (149), `geography.go`, `map_point.go`, `structured.go`, `components.go` — всего 1276 строк вместе с `behaviors.go`. Беглый просмотр: это именованные layout/format (`catalog.LayoutFormats`, `internal/catalog/layout.go:148-151`: `bash_prompt`, `host_port`, `uri`, `pg_dsn`, `mysql_dsn`…), то есть реестр, но с реализацией в Go. `azure_storage.go` — кандидат на «частный случай», не проверено детально;
- (г) **фиксированный список EntityType и меток маркеров** (`internal/domain/types.go:73`, `internal/placeholder/codes.go:11-39`);
- (д) **сами форматы провайдеров**: обход полей захардкожен в Go `switch` (`internal/protocol/request.go:90-117`, `internal/protocol/wire_events.go:21-160`). Это wire-адаптеры, не правила чувствительности, так что по принципу допустимо;
- (е) **объекты «opaque members» и оси координат**: `opaqueMembers`, `axisMembers`, `geometryDepth` (`internal/protocol/fields.go:96`, `internal/protocol/structures.go:12,107`).

Уверенность средняя: валидаторы по отдельности я не аудировал.

**3. Совместимость маркеров и ключей с постоянным хранением и ротацией.**

- **Хранение.** `Pairs` хранит `SecretText` в открытом виде в памяти (`internal/state/pairs.go:11`). Шифрования нет. Для постоянного хранения нужно шифровать значения (AEAD) отдельным ключом или ключом, выведенным из project key. Сериализации `Pairs` нет: поля приватные, `MarshalJSON` у `SecretText` редактирует значение (`internal/domain/sensitive.go`), поэтому нужен явный кодек. Сама модель «маркер → значение» хранению не мешает: ключ пары — строка маркера, не зависящая от ключа после выдачи.
- **Ротация project key:**
  - (i) Маркеры тех же значений меняются (`internal/placeholder/input.go:94`). Внутри новых запросов это корректно, но модель увидит другой маркер того же значения, чем в своём сохранённом контексте (Responses `store`). Восстановление старых маркеров работает, пока снимок истории жив, потому что пары лежат в нём.
  - (ii) **Scope.Project = HMAC(key)** (`internal/guard/scope.go:15-18`), поэтому после ротации вся история становится недоступной (другой scope). При постоянной истории нужен стабильный project ID, не выводимый из ключа, или окно с двумя ключами.
  - (iii) Ключ кэша содержит key, и кэш инвалидируется сам — это корректно.
  - (iv) admin/proxy-ключи выводятся из project key (`cmd/llm-guard/public.go:35-47`), поэтому ротация меняет и доступ к консоли.

  Вывод: модель совместима при двух доработках — отдельный ID scope и шифрование значений. Ротации тогда нужен список «старых» ключей только для генерации маркеров, если важна стабильность маркеров между ходами. Уверенность высокая для (ii)–(iv), средняя для последствий (i).

**4. Что потеряется, если вынести только `detect`.**

В `detect` нет ничего, кроме «текст → находки». Хосту пришлось бы самому повторить:
1. обход полей по 4 форматам и точечные правки JSON со спанами (`protocol`, около 3.4 тыс. строк);
2. выдачу маркеров (HMAC-кодек) и alias с проверкой коллизий по тексту запроса (`internal/guard/turn.go:69-118,292-337`);
3. исключение уже выданных alias из находок (`internal/guard/fields.go:104-161`);
4. структуры (координаты из нескольких JSON-чисел, `Distribute`/`Parts`, `internal/guard/fields.go:74-86`);
5. транзакционность: staged-пары, откат при ошибке (`internal/guard/turn.go:122-169`);
6. бюджет всего запроса (`domain.WorkBudget`, проверка размера выхода, `internal/guard/turn.go:189-217`);
7. кэши фрагментов и полей;
8. observe-правила с `CoveredBy`;
9. restore ответа (JSON, tool arguments, Responses JSON output) и потоковый restore с lanes и split-маркерами;
10. provenance (`PairOrigin`, ID находок, `ConfirmedThrough`) для журнала;
11. `privateCopy`;
12. согласованность диалога (history, scope).

Это около 80 % логики. Вынос только `detect` даёт два независимых и расходящихся «движка». Уверенность высокая.

### Сравнение оценок

| Этап архитектора | Его дни | Мои шаги | Мои дни | Расхождение |
|---|---:|---|---:|---|
| 1. Engine module + правила | 5–8 | б (перенос, разделение rulesmgr) + часть а (снятие E1–E3) | ≈7–11 | У меня больше. Я отдельно считаю разделение `rulesmgr` (2.9 тыс. строк, смешанный) и инъекцию logger. Архитектор, вероятно, закладывает «переименование + чистый граф», но граф чистый уже сейчас, кроме E1–E6. Сама работа — разделение `rulesmgr` |
| 2. Exchange/state/stream | 6–10 | а (Exchange-фасад) + г (push-поток) | ≈7–14 | Совпадает по нижней границе. Верхняя у меня выше: неизвестно кадрирование CPA для «голого» JSON, и нужен fuzz по разрезам чанков |
| 3. Proxy migration | 3–5 | в | 3–6 | Практически совпадает. Мой верх выше: `Audited` читает приватное состояние и захватывает 4 тела (`internal/guard/audit.go`) |
| Тесты | внутри этапов | д | 4–7 | Архитектор включает тесты в этапы, я считаю отдельно. Сопоставимо: его 14–23 против моих 21–39 по а–д, или около 17–31 без д |
| — | — | производительность и бюджет | 2–5 | У архитектора этого нет. Это следствие моих замеров (§6): на 1.6 MB с лимитами по умолчанию запрос не маскируется, и `ObserveRules` квадратичен |

Итог: оценки согласуются в пределах ±30 %. Мои сдвинуты вверх по двум причинам: (1) отдельная стоимость разделения `rulesmgr`; (2) работа по скорости и бюджету, без которой большие контексты сегодня не проходят. Уверенность средняя.

---

## Проверка бюджета и скорости

Дата: 2026-11-30. Запрос координатора: свести цифры отчёта 01 с отчётом разработчика (`03-developer-spike.md`, E1 и E3) и проверить возможную утечку. Прежние разделы не менялись; уточнения к ним собраны в конце этого раздела.

Все прогоны выполнены в scratch-копии `/tmp/llmguard-research/scratch-analyst-engine/repo` (`git archive` коммита `2069500`). Временные тесты лежат в `internal/guard/zz_budget_test.go` этой копии. Данные разработчика читались из `/tmp/llmguard-research/scratch-dev/bench-data/` без изменений. Каталоги разработчика и репозиторий не менялись. Сырые выводы лежат в `/tmp/llmguard-research/scratch-analyst-engine/`: `budget-sweep*.txt`, `e2e-pass-leak.txt`, `matrix.txt`, `matrix-fastmeasured.txt`.

### П1. Бюджет по умолчанию и утечка при `on_unsupported: pass`

**Значения `DefaultWorkLimits`** (`internal/domain/budget.go:19-27`) [П, В]:
- `ScanBytes = 32 MiB` (33 554 432);
- `Tokens = 4096`;
- `Candidates = 8192`;
- `Accounting = ""` (legacy).

Остальные счётчики равны 0, и в legacy они не проверяются (`internal/domain/budget.go:38-45`, `:159-191`). `config.Read` подставляет эти лимиты (`internal/config/config.go:90`). Вывод теста: `cfg.Work={Accounting: ScanBytes:33554432 Tokens:4096 Candidates:8192 ...} unsupported="pass"`.

Что считают счётчики в legacy:
- **ScanBytes** — `(len(text)+1) × число выбранных правил` на каждое поле (`internal/detect/engine.go:154,211`, `internal/domain/budget.go:100-104`). Это виртуальная, а не физическая работа.
- **Candidates** — сырые совпадения regexp до разрешения перекрытий (`internal/detect/scan.go:57,113`, `internal/detect/structured.go:112`, `internal/detect/components.go:100`).
- **Tokens** — маркеры и alias, уже стоящие во входе (`internal/detect/engine.go:160-168`).

Бюджет общий на весь запрос (`internal/guard/addon.go:181`).

**Порог отказа и переполняемый счётчик.** Тест `TestScratchBudgetSweep`, конфигурация `{}` (заводские настройки), путь `Addon.Requestheaders` + `Addon.Request`, формат claude (ходы по 8 KiB) и responses. Префиксы файлов разработчика плюс мой корпус из отчёта 01.

```
cd /tmp/llmguard-research/scratch-analyst-engine/repo && \
GOCACHE=/tmp/llmguard-research/gocache-analyst-engine \
  go test ./internal/guard/ -run TestScratchBudgetSweep -v -count=1
# пороги точнее:
SWEEP_SIZES=55,60,65,70 SWEEP_CORPORA=log-1600k.txt,log-100k.txt  (та же команда)
SWEEP_SIZES=700,800,820,850,900,1000,1200,1600 SWEEP_CORPORA=code-1600k.txt  (та же команда)
```

| Контент | Последний размер, который маскируется | Первый размер с отказом | Счётчик и значения в момент отказа | Темп расхода |
|---|---|---|---|---|
| Логи разработчика (`log-100k` и `log-1600k`, access-логи с IP и `user=`) | 65 KB (7 767 кандидатов, 1 006 находок) | **70 KB** | `max_candidates`: used 8192, requested 3, limit 8192 | около 118 кандидатов на KB |
| Чистый Go-код (`code-1600k`, `code-all`) | 820 KB (scan 33 481 017) | **850 KB** | `max_scan_bytes`: used 33 386 785, requested 237 597, limit 33 554 432; кандидатов всего 3 803 | около 40 байт scan на байт входа, то есть около 40 правил на поле |
| Мой корпус (код llm-guard, затем 600 KB логов с IP, host:port, email и `key=value`) | 400 KB (ещё код) | **800 KB** (началась часть с логами) | `max_candidates`: used 8192 | — |

Формат (claude или responses) на результат не влияет: счётчики совпадают до байта. Счётчик `max_input_tokens` не переполнялся ни разу: максимум 29. [П, В]

Результат разработчика воспроизвёлся: логи 100 KB дают отказ, код 1.6 MB тоже, и именно на этих счётчиках. В отчёте 01 первое отказавшее измерение было на 1.6 MB, потому что первые около 640 KB моего корпуса — это код, а 100 KB вариант состоял только из кода. Разница между прогонами только в корпусе.

**Сквозная проверка утечки.** Тест `TestScratchPassLeaksE2E`:
- настоящий слушатель `proxy.NewProxy` и аддон `guard.New` с `config.Read("{}")`, то есть заводская конфигурация;
- апстрим — `httptest.Server`, который записывает тело запроса;
- клиент ходит через HTTP-прокси на `/v1/messages`;
- в конец истории дописаны канарейки `canary.person@corp-example.com` и `sk-proj-Zx9Q…`.

```
cd /tmp/llmguard-research/scratch-analyst-engine/repo && \
GOCACHE=/tmp/llmguard-research/gocache-analyst-engine \
  go test ./internal/guard/ -run TestScratchPassLeaksE2E -v -count=1
```

Вывод (sqlite-предупреждения cgo убраны):

```
=== RUN   TestScratchPassLeaksE2E/small-default
    zz_budget_test.go:211: RESULT small-default: upstream got 30231 bytes, identical=false, email_in_clear=false, key_in_clear=false, markers=388
=== RUN   TestScratchPassLeaksE2E/large-default
2026/11/30 01:07:30 INFO masking work limit reached counter=max_candidates used=8161 requested=32 limit=8192
    zz_budget_test.go:204: request=1656675 bytes, client status=200 body="{\"id\":\"msg_1\",...
    zz_budget_test.go:211: RESULT large-default: upstream got 1656675 bytes, identical=true, email_in_clear=true, key_in_clear=true, markers=0
=== RUN   TestScratchPassLeaksE2E/large-code-default
2026/11/30 01:07:30 INFO masking work limit reached counter=max_scan_bytes used=33386785 requested=237597 limit=33554432
    zz_budget_test.go:204: request=1503978 bytes, client status=200 body="{\"id\":\"msg_1\",...
    zz_budget_test.go:211: RESULT large-code-default: upstream got 1503978 bytes, identical=true, email_in_clear=true, key_in_clear=true, markers=59
=== RUN   TestScratchPassLeaksE2E/large-block
2026/11/30 01:07:30 INFO masking work limit reached counter=max_candidates used=8161 requested=32 limit=8192
    zz_budget_test.go:204: request=1656675 bytes, client status=422 body="{\"reason\":\"work_budget_exceeded\"}"
    zz_budget_test.go:206: RESULT large-block: upstream received nothing (blocked)
--- PASS: TestScratchPassLeaksE2E (1.18s)
```

В `large-code-default` счётчик `markers=59` — это строки `[dlp:` из исходников самого llm-guard (кодек маркеров), а не маскирование: `identical=true`, то есть тело байт в байт исходное.

**Вывод: утечка в текущем продукте подтверждена [П, В].** С заводской конфигурацией прокси отправляет апстриму исходное тело без маскирования, если история превышает:
- около **70 KB логов** — типичный вывод инструментов кодинг-агента;
- около **850 KB кода**.

Секреты и e-mail уходят открытым текстом. Клиент получает обычный 200, и единственный след — строка `INFO masking work limit reached` (`internal/guard/decision.go:24`) и запись журнала со статусом `passed`. Механика: `Request` → `unsupported(f, "work_budget_exceeded")` → при `Unsupported != "block"` только `status = "passed"` (`internal/guard/decision.go:29-31`). Тело остаётся исходным. С `on_unsupported: block` тот же запрос получает 422, и апстрим ничего не получает.

Порог зависит от плотности совпадений, а не от размера. Поэтому утечка наступает на обычных, не экзотических историях. Решение за владельцем:
- (а) `block` по умолчанию;
- (б) лимиты, масштабируемые от размера тела, вместо абсолютных 8192 кандидатов и 32 MiB scan;
- (в) деградация по полям вместо отказа всего запроса.

Я бы сделал (а) немедленно, независимо от выделения движка.

### П2. measured против legacy

**Что делает measured.** Под measured включаются дополнительные счётчики физической работы: `ChargeVerification`, хэши, новый текст, выход и occurrences (`internal/domain/budget.go:112-191`). Сами счётчики дешёвые, это сложения. Замедление даёт **смена алгоритма поиска** в `internal/detect/scan.go:25-45`:

```go
if plan != nil && s.validUTF8 { matches, complete, err := plan.find(...); if complete || err != nil { return ... } }
if err := budget.ChargeVerification(len(text), 1); err != nil { ... }
if opaque || budget.Measured() {
    // The measured path pays for a full retry once. ...
    return pattern.FindAllStringSubmatchIndex(text, limit), nil
}
return r.matcher.find(text, s, limit), nil
```

Если anchor-план правила не дал полного ответа, legacy вызывает `regexMatcher.find`. Он ищет только в окнах вокруг литеральных якорей и в «прогонах алфавита» (`internal/detect/matcher.go:120-233`; оптимизации коммитов `9be4a39` от 2026-11-22 и `4c3d7c1` от 2026-11-29). Measured вместо этого запускает stdlib `FindAllStringSubmatchIndex` по **всему полю**, для каждого такого правила. Это и есть 70 % CPU в `regexp.(*machine)` из профиля §6.2.

**Эксперимент.** Временная правка в scratch-копии: условие стало `opaque || (budget.Measured() && os.Getenv("SCRATCH_FAST") != "1")`, затем файл восстановлен. Сверка: `diff` с репозиторием выводит `identical`.

```
SCRATCH_FAST=1 GOCACHE=... go test ./internal/guard/ -run TestScratchMatrix -v -count=1
```

| Вход (claude, без кэша, только `Turn.Mask`) | legacy | measured | measured с быстрым matcher |
|---|---:|---:|---:|
| код 100 KB | 38.0 мс | 299.5 мс | **38.5 мс** |
| логи 100 KB | 68.5 мс | 187.7 мс | **69.8 мс** |
| мой корпус 100 KB | 75.3 мс | 155.0 мс | **73.1 мс** |
| код 1.6 MB | 445.9 мс | 3 135.8 мс | **454.8 мс** |
| логи 1.6 MB | 1 105.4 мс | 3 020.9 мс | **1 157.4 мс** |
| мой корпус 1.6 MB | 828.8 мс | 3 179.1 мс | **850.4 мс** |

Число находок совпало везде, кроме моего корпуса 1.6 MB: 10 985 против 10 994, то есть на 9 меньше (0.08 %). Причину не искал [Н]. С правкой падает один юнит-тест, `TestAnchorFallbackChargesWork` (`internal/detect/anchors_test.go:232`). Его фикстура строит `compiledRule` без `matcher` (nil pointer), и тест прямо проверяет полный повтор, а не результат поиска.

**Оценка: это дефект, а не ожидаемая цена учёта [С→В].**
1. Замедление в 2.5–8 раз целиком объясняется обходом matcher. После возврата matcher measured работает со скоростью legacy.
2. `regexMatcher` уже считает просмотренные байты (`s.examined`, `internal/detect/matcher.go:121-133,274-286`). Его работу можно списывать в `ChargeVerification` так же, как работу anchor-окон. Комментарий «pays for a full retry once» описывает упрощение учёта, а не требование безопасности.
3. Свежие ускорения matcher (2026-11-22, 2026-11-29) добавлялись только на legacy-путь. measured остался на исходном алгоритме.

Исправление: в measured вызывать `r.matcher.find` и списывать `s.examined`. Это около 0.5–1 дня с тестами учёта. Вопрос к владельцу: остаются ли расхождения в 9 находок допустимыми (тот же вопрос относится и к legacy-пути), или matcher где-то отличается от полного FindAll.

### П3. Сведение цифр: одна таблица

Отличия прогонов:

| Параметр | Мой отчёт 01, §6.2 | Разработчик, 03 E3 |
|---|---|---|
| Путь | `Addon.Requestheaders` + `Addon.Request`: Mask + **observe-проход** + JSON-meta + маршрутизация | фасад `Policy.Mask` → `Turn.Mask`, **без observe-прохода** (`/tmp/llmguard-research/scratch-dev/llm-guard/engine/engine.go:74-80`) |
| Корпус | код llm-guard `internal/` + 600 KB логов с IP, host:port, email, `key=value` (libpq) + снова код | код llm-guard + CPA `sdk/`; отдельно access-логи |
| Формат | Responses, элементы по 8 KB | claude, ходы по 8 KiB |
| «default» | `DefaultWorkLimits` = legacy | `DefaultWorkLimits` |
| «raised» / «Large» | measured, лимиты `BenchmarkMaskingHistory` | measured; legacy через `SPIKE_LEGACY=1` |
| Кэш | без кэша и тёплый | без кэша (у фасада его нет) |

Отсюда:
- мои «default 88 мс» на 100 KB — это **legacy + observe на моём корпусе**;
- мои «raised 180 мс» — это **measured + observe**;
- у разработчика 40 мс — это **legacy без observe на чистом коде**.

Формат на скорость и счётчики не влияет (П1).

**Согласованная таблица** (`TestScratchMatrix`, минимум из 3 холодных прогонов; mask — `Turn.Mask`; observe — `Turn.ObserveRules`, то, что `Addon.Request` добавляет после маскирования; лимиты «raised», то есть бюджет не мешает):

| Размер | Контент | Кэш | Учёт | Mask | Observe | Итого (как в прокси) | Находок / observe | При лимитах по умолчанию |
|---|---|---|---|---:|---:|---:|---|---|
| 100 KB | код | нет | legacy | 38.0 мс | 10.1 мс | 48.1 мс | 278 / 108 | маскируется |
| 100 KB | код | нет | measured | 299.5 мс | 10.6 мс | 310.1 мс | 278 / 108 | — |
| 100 KB | логи | нет | legacy | 68.5 мс | 7.9 мс | 76.4 мс | 1 556 / 0 | **отказ → pass без маскирования** |
| 100 KB | логи | нет | measured | 187.7 мс | 8.7 мс | 196.4 мс | 1 556 / 0 | — |
| 100 KB | мой (код) | нет | legacy | 75.3 мс | 9.6 мс | 84.9 мс | 178 / 126 | маскируется |
| 100 KB | мой (код) | нет | measured | 155.0 мс | 10.7 мс | 165.7 мс | 178 / 126 | — |
| 100 KB | мой (код) | тёплый | measured | — | — | 12.7–14.9 мс (§6.2) | 179 | — |
| 1.6 MB | код | нет | legacy | 445.9 мс | 185.8 мс | 631.7 мс | 1 271 / 2 065 | **отказ → pass** (`max_scan_bytes`) |
| 1.6 MB | код | нет | measured | 3 135.8 мс | 212.2 мс | 3 348.0 мс | 1 271 / 2 065 | — |
| 1.6 MB | логи | нет | legacy | 1 105.4 мс | 122.6 мс | 1 228.0 мс | 24 903 / 0 | **отказ → pass** (`max_candidates`) |
| 1.6 MB | логи | нет | measured | 3 020.9 мс | 132.2 мс | 3 153.0 мс | 24 903 / 0 | — |
| 1.6 MB | мой (код+логи) | нет | legacy | 828.8 мс | **718.0 мс** | 1 546.8 мс | 10 994 / 8 234 | **отказ → pass** (`max_candidates`) |
| 1.6 MB | мой (код+логи) | нет | measured | 3 179.1 мс | 722.7 мс | 3 901.8 мс | 10 994 / 8 234 | — |
| 1.6 MB | мой (код+логи) | тёплый | measured | — | — | 0.90–0.97 с (§6.2) | 10 995 | — |

```
cd /tmp/llmguard-research/scratch-analyst-engine/repo && \
GOCACHE=/tmp/llmguard-research/gocache-analyst-engine \
  go test ./internal/guard/ -run TestScratchMatrix -v -count=1
```

Сверка с разработчиком [П, В]:
- код 100 KB: legacy 38.0 против 40 мс, measured 299.5 против 318 мс;
- логи 100 KB: 68.5 против 63–65 мс и 187.7 против 189 мс;
- код 1.6 MB: 445.9 против 455–467 мс и 3.14 против 3.35–3.42 с;
- логи 1.6 MB: 1.11 против 1.04–1.07 с и 3.02 против 3.1 с.

Расхождение в пределах 10 %. Цифры **согласуются** после выравнивания пути и учёта. Мои прежние 4.3–11.6 с на 1.6 MB (§6.2) — это measured + observe + накладные `Addon` с большим разбросом прогонов. Минимум в этой серии — 3.9 с.

Observe-проход:
- на 100 KB занимает около 10 мс;
- на 1.6 MB — 120–720 мс, и он растёт с произведением «находки × observe-находки». На моём корпусе 10 994 × 8 234: квадратичный цикл `CoveredBy`, `internal/guard/turn.go:262-273`, см. §6.2;
- его не учитывают ни фасад разработчика, ни бенчмарки E3. Значит, оценка «фасад 455 мс на 1.6 MB кода» для прокси занижена примерно на 190 мс.

### Уточнения к прежним разделам отчёта

1. TL;DR п. 6 и §6.2, вывод 2. Отказ наступает не только на 1.6 MB. Для логов он начинается около **70 KB** (`max_candidates`), для кода около **850 KB** (`max_scan_bytes`). Мой корпус на 1.6 MB упирается в `max_candidates` (предположение «скорее всего max_candidates» подтверждено). Сквозная утечка теперь проверена тестом.
2. §6.2, вывод 4. Причина замедления measured найдена: обход `regexMatcher` в `internal/detect/scan.go:39`. Это дефект (П2).
3. §6.2 и TL;DR п. 5. «Холодное 100 KB 88–190 мс» относится к пути прокси с observe-проходом на моём корпусе. Чистое маскирование 100 KB кода в legacy — около 38 мс.
4. §8. К статье «производительность и бюджет» (2–5 дней) добавить исправление measured-пути (0.5–1 день) и решение по `on_unsupported` / масштабированию лимитов. Последнее стоит сделать до выделения движка, а приоритет — безопасность.

**Не проверено:**
- точный порог для других типов логов (JSON-логи, stack traces);
- поведение `redact` и `observe` при превышении бюджета;
- журнал (запись `passed` с причиной не проверялась тестом, только по коду `internal/guard/audit.go:296-302`);
- причина разницы в 9 находок у быстрого matcher.
