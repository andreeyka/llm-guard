# 02. Аналитик интеграции: маскирующий плагин в CLIProxyAPI

Источник истины — снимок `/tmp/llmguard-research/CLIProxyAPI` (v8.1.8, `dbe641f`). Пути в снимках даны от корня снимка, пути llm-guard — от корня репозитория. Сторонние плагины склонированы в `/tmp/llmguard-research/scratch-integration/repos/` (HEAD указан у каждого). Бенчмарк лежит в `/tmp/llmguard-research/scratch-integration/abibench/`, а сырой вывод — в `bench.txt` там же.

Уверенность: **В** — высокая (прочитан код), **С** — средняя (прочитан код, но путь не прослежен до конца или есть альтернативные ветки), **Н** — низкая (вывод или предположение).

## 1. TL;DR

1. **Плагин — это нативная разделяемая библиотека с C ABI.** Внутри процесса хост обменивается с ней JSON-конвертами, а `[]byte` передаются как base64. Писать можно на Go (`-buildmode=c-shared`), C или Rust. Хост делает `dlopen(RTLD_NOW|RTLD_LOCAL)` теневой копии файла, а перед этим запускает пробу в отдельном процессе. Выгрузить библиотеку нельзя: Go-рантайм плагина остаётся в процессе навсегда. ABIVersion=1, SchemaVersion=11. **В**
2. **Подходящие хуки есть, но их семантика неудобна для маскирования.** `request.intercept_before` получает тело в формате клиента до трансляции. Хуки `response.intercept_after` и `response.intercept_stream_chunk` видят ответ уже в формате клиента. Связь между ними даёт `RequestID`. **Чего нет:** вызова «конец потока», после которого можно дописать байты. Нет и способа выдать N чанков из одного: можно заменить чанк или отбросить его (`DropChunk`). **В**
3. **Хост работает fail-open.** Если интерсептор вернул ошибку или хост поймал panic в адаптере, исходный запрос уходит провайдеру без изменений. Обязательного (mandatory) плагина не бывает: если плагин не загрузился, запросы идут немаскированными. Fail-closed плагин должен обеспечить сам: ловить все свои ошибки и отвечать `Terminate`. Panic внутри Go-рантайма плагина роняет **весь процесс** CPA. **В / С**
4. **Существующий конкурент — `cpa-reductant` (Moraxyc, MIT, обновлён 2026-11-27).** Он уже делает обратимое маскирование и восстановление в JSON и SSE, включая WebSocket-вход, есть UI, превью и метрики. Главное: основной путь у него **не интерсепторы, а ModelRouter → собственный Executor → `host.model.execute_stream`**. Так он получает полный контроль над потоком, явный `Done` и `Finish()`, свободную нарезку чанков и естественный fail-closed. Интерсепторы он использует только как запасной путь (count_tokens, Gemini без стрима, interactions agent). **Этот паттерн стоит перенять.** **В**
5. **Цена границы ABI на 100 KB вполне терпима, на 1.6 MB заметна.** Для `intercept_before` с возвратом правок (`body_edits`) получилось 0.3 мс на 112 KiB и 4–8 мс на 1.8 MiB, если плагин декодирует через moego. Через stdlib выходит 1.3 и 18 мс. Если плагин возвращает всё тело целиком: 0.8/12 мс (moego) и 5/45 мс (stdlib). Сырой `patch_body_before` стоит 0.09/1.6 мс, но он не несёт RequestID. Неприятный сюрприз — `response.intercept_after` без стрима: хост повторно шлёт `OriginalRequest` и `RequestBody`, это ~36 мс на 1.8 MiB истории, и отказаться от этого нельзя. Поток стоит ~21 мкс на чанк. **В** (модель копий и сериализации, не живой cgo)
6. **Кадрирование потока зависит от формата.** `openai` (Chat) и `gemini` приходят в интерсептор как голый JSON одного события, `data: ` добавляет обработчик. `claude` приходит сырым SSE. `openai-response` тоже сырой SSE, но **фрагментированный**: после интерсептора стоят framer и валидатор. Один чанк, разрезанный пополам, тоже возможен. **В / С**
7. **UI в Management Center делается так:** плагин регистрирует точные GET-ресурсы под `/v0/resource/plugins/<id>/…` (без авторизации) и точные маршруты под `/v0/management/…` (с management key). MC показывает ресурс с `Menu` в iframe того же origin без sandbox. Потоковой отдачи нет (тела буферизуются целиком), шаблонов пути нет, отдельного каталога данных хост не даёт. **В**
8. **Схема `ConfigFields` слабая** (string/number/integer/boolean/enum/array/object, без вложенной схемы). Наши YAML-правила через неё не отредактировать, нужен собственный UI. **В**
9. **API меняется очень часто.** За 6 месяцев 32 коммита в `sdk/pluginabi` и 60 в `sdk/pluginapi`. Мажоры: v7 вышел 2026-05-10, v8 — 2026-09-27. SchemaVersion вырос с 1 до 11, но это аддитивно, с опт-ин по версии. Хост отвергает плагин, у которого schema выше хостовой. Значит, плагин должен **эхом отвечать min(своя, хостовая)**. Гарантий совместимости, кроме этого механизма, не нашёл. **В**
10. **Оценка:** спайк-плагин по паттерну reductant — 3–5 ид. чел.-дней. Продуктовый плагин с движком, всеми форматами, fail-closed, состоянием, UI-мостом и CI на 6 платформ — 20–35 ид. чел.-дней поверх выноса движка. **Н / С**

## 2. Основная часть

### 2.1. Модель плагинов

| Аспект | Факт | Источник | Ув. |
|---|---|---|---|
| Языки | Любой, что умеет C ABI: в examples есть Go, C, Rust | `examples/plugin/README.md` (Layout), `config.example.yaml:1406-1408` | В |
| Сборка Go | `go build -buildmode=c-shared`. Для релизов закрепляют `GOAMD64=v1`/`GOARM64=v8.0`, иначе SIGILL на старых CPU | `examples/plugin/README.md` (Build All Examples) | В |
| Экспорт | Один символ `cliproxy_plugin_init(host_api*, plugin_api*)`. Плагин заполняет `abi_version`, `call`, `free_buffer`, `shutdown` | `examples/plugin/simple/go/main.go:7-37,109-118`, `internal/pluginhost/loader_unix.go:195-237` | В |
| Вызов | `call(method, req, len, *resp_buf)`: JSON-конверт `{ok,result,error}`. Код возврата ≠0 вместе с конвертом ошибки считается RPC-ошибкой | `internal/pluginhost/loader_unix.go:248-283`, `sdk/pluginabi/types.go:206-210` | В |
| Обратные вызовы | `host_api.call(host_ctx, method, …)`: `host.log`, `host.http.*`, `host.model.execute[_stream]`, `host.stream.emit/close`, `host.auth.*`, `host.context.done/wait` | `sdk/pluginabi/types.go:144-166`, `internal/pluginhost/host_callbacks_unix.go:24` | В |
| Где лежат | `plugins.dir` (по умолчанию `plugins`) и подкаталоги `<goos>/<goarch>`, расширения `.so/.dylib/.dll`. ID плагина — имя файла | `internal/config/plugin_path.go:10-33`, `internal/pluginhost/platform.go:54-127` | С |
| Загрузка | Теневая копия, затем preflight-проба в дочернем процессе (тот же бинарник с env-переменной), затем `dlopen(RTLD_NOW\|RTLD_LOCAL)`, `init`, проверка `abi_version==1` | `internal/pluginhost/loader_unix.go:44-46,179-237,447-547` | В |
| Выгрузка | **Нет**: `close()` только логически отцепляет клиент, образ и Go-рантайм остаются в памяти. Каждая перезагрузка новой версии добавляет ещё один рантайм в процесс | `internal/pluginhost/loader_unix.go:188-192,294-324` | В |
| ABI/Schema | `ABIVersion=1` (не менялся с 2026-06-16), `SchemaVersion=11`. Хост отвергает плагин с `schema_version` выше своей, 0 трактует как 1 | `sdk/pluginabi/types.go:9-76`, `internal/pluginhost/rpc_client.go:139-156`; `git log -S"ABIVersion uint32 = "` → `87132e54 2026-06-16` | В |
| Конфигурация | `plugins.enabled` (глобально, по умолчанию false), `plugins.configs.<id>` (`enabled`, `priority` и произвольный YAML плагина). Поддерево целиком приходит плагину как `config_yaml` в `plugin.register/reconfigure` | `internal/config/config_types.go:30-53`, `internal/pluginhost/config.go:29-88`, `internal/pluginhost/rpc_schema.go:10-14`, `config.example.yaml:1406-1417` | В |
| Схема настроек | `Metadata.ConfigFields[]{Name,Type,Default,EnumValues,Description}` — плоский список для MC | `sdk/pluginapi/types.go:27-75` | В |
| Жизненный цикл | `plugin.register` при первом запуске. `plugin.reconfigure` при смене конфигурации у того же загруженного образа (состояние в памяти **сохраняется**). `plugin.quiesce` перед заменой или выгрузкой. `plugin.shutdown` | `internal/pluginhost/host.go:1427-1480,1217-1249`, `sdk/pluginabi/types.go:79-82` | В |
| Порядок | Активные записи сортируются по `priority` по убыванию. Тот же порядок действует для запроса и для ответа | `internal/pluginhost/snapshot.go:174-178` | В |
| Потоки | Хост вызывает `call` синхронно из горутины запроса, **без мьютекса** и параллельно. Плагин обязан быть потокобезопасным. `request.complete` уходит асинхронно в отдельной горутине | `internal/pluginhost/loader_unix.go:248-283`, `internal/pluginhost/adapters_interceptors.go:298-325` | В |
| Таймауты | **Нет**: контекст проверяется только до вызова. Если плагин завис, висит запрос. Для отмены есть `host.context.done/wait` (schema 11) | `internal/pluginhost/loader_unix.go:252-258`, `sdk/pluginabi/types.go:41-44` | В |
| Ошибки | Ошибка интерсептора → `log.Warnf` и `ok=false`: правка **игнорируется, запрос идёт дальше** | `internal/pluginhost/adapters_interceptors.go:22-39,60-96` | В |
| Panic | `recover()` на стороне хоста помечает плагин fused, после чего тот пропускается до перезагрузки. Это касается только panic в Go-коде хоста. Panic внутри c-shared рантайма плагина хостовый `recover` не ловит: процесс падает. Плагин должен ставить `recover` в каждой экспортированной функции | `internal/pluginhost/adapters_usage_translation.go:97-106`; про рантайм — свойство Go c-shared, в снимке не проверялось | С |
| Установка из pluginstore | Реестр JSON: официальный `https://raw.githubusercontent.com/router-for-me/CLIProxyAPI-Plugins-Store/main/registry.json` плюс `plugins.store-sources`. Тип установки `github_release` или `direct`, артефакты по GOOS/GOARCH с sha256, auth через env. MC: `/plugins/store`, `/plugins/store/<id>/install` | `internal/pluginstore/registry.go:17-21,41-81`, `internal/config/config_types.go:35-38`, `docs/management-api-v8.md:195-199` | В |

### 2.2. Каталог хуков

Все хуки получают тело в **формате клиента** (`SourceFormat` — входной протокол), если не сказано иное. Имена полей в JSON — это имена Go-полей без тегов (`Body`, `RequestID`), `[]byte` передаётся как base64 (`sdk/pluginapi/types.go:1501-1525`, `internal/pluginhost/rpc_schema.go:120-140`).

| Хук (метод) | Когда | Данные | Что можно вернуть | Корреляция | Ссылки |
|---|---|---|---|---|---|
| `request.intercept_before` | Один раз на исполнение, до выбора credential и **до трансляции**. Также на каждом follow-up ходе duplex WebSocket Codex | `RequestInterceptRequest`: RequestID, TraceID, SourceFormat, ToFormat="", Model, RequestedModel, Stream, Headers, Body (сырой JSON клиента), CallerScope, Metadata | `Body` (полная замена, если не пусто) **или** `body_edits/edits` (диапазоны байт), заголовки, `Path`, `Terminate`+`StatusCode`+`ResponseBody`. Заменённое тело становится и `Payload`, и `OriginalRequest` | RequestID | `sdk/api/handlers/handlers_interceptors.go:515-548,551-583`, `internal/pluginhost/adapters_interceptors.go:132-249`, `internal/runtime/executor/codex_websockets_duplex.go:318-357` |
| `request.intercept_after` | На каждую попытку с выбранным credential (ретраи и ротация), до трансляции; `ToFormat` известен | То же, Body всё ещё в формате клиента | То же плюс `TerminateScope="credential"` (пропустить credential) | RequestID | `sdk/cliproxy/auth/conductor_execution.go:933-985`, `sdk/pluginapi/types.go:1546-1553` |
| `request.patch_body_before/after` | Вместо или вместе с intercept, schema ≥8 | **Только сырые байты тела**, без RequestID, формата и scope | `edits[]` (диапазоны) | **Нет** | `sdk/pluginapi/types.go:1558-1582`, `internal/pluginhost/adapters_interceptors.go:153-171` |
| `request.complete` | Асинхронно после завершения: succeeded, failed, rejected, canceled. Для потока — после того как обработчик закончил отправку | RequestID, TraceID, Outcome, StatusCode, Error, StartedAt/CompletedAt, Metadata | Ничего (только наблюдение) | RequestID | `internal/pluginhost/adapters_interceptors.go:298-325`, `sdk/api/handlers/handlers_stream.go:218-232` |
| `response.intercept_after` | Успешный ответ без стрима: `Kind=execution`, `count_tokens` или `model_list` | Ответ в формате клиента + `OriginalRequest` + `RequestBody` + заголовки | `Body` (замена, если не пусто), заголовки | RequestID | `sdk/api/handlers/handlers_interceptors.go:671-706,745-790`, `sdk/pluginapi/types.go:1614-1655` |
| `response.intercept_stream_chunk` | Сначала `ChunkIndex=-1` (header-init, приходят `OriginalRequest` и `RequestBody`), затем на каждый непустой чанк от 0 | Тело чанка в формате клиента. При schema ≥3 и ≥5 тела запроса и история на payload-чанках не передаются | `Body` (замена, если не пусто), `DropChunk`, заголовки. **Один вход → не больше одного выхода**, но `Body` может содержать несколько SSE-событий там, где кадрирование сырое (claude, openai-response) | RequestID | `sdk/api/handlers/handlers_stream.go:179-195,283-317,502-571`, `internal/pluginhost/adapters_interceptors.go:364-407` |
| `websocket.response_event` | События upstream WebSocket | Payload события | **Только наблюдение** | RequestID | `sdk/pluginapi/types.go:1457-1460,1704-1718`, `internal/pluginhost/adapters_interceptors.go:275-296` |
| `model.route` | До разрешения модели и выбора auth | Body, SourceFormat, Metadata | `Handled`, `TargetKind=self/executor/provider` | — | `sdk/api/handlers/handlers_routing.go:368-386`, `sdk/pluginapi/types.go:887-940` |
| `executor.execute[_stream]` | Если маршрут указывает на плагин | `ExecutorRequest`: Payload **и** OriginalRequest (оба тела), Format, SourceFormat, Metadata, StreamID | Ответ или поток через `host.stream.emit/close`. Ошибка — структурированный `pluginabi.Error` со статусом | — (своя корреляция) | `sdk/pluginapi/types.go:1340-1410`, `sdk/pluginabi/types.go:212-245` |
| `host.model.execute[_stream]` (обратный вызов) | Из плагина. Полный конвейер CPA (трансляция, auth, ретраи), при этом **пропускаются собственные интерсепторы и роутер вызывающего** | `EntryProtocol`, `ExitProtocol`, Body, Headers, Path, CallerScope | Ответ, `stream_id` → `stream_read` (Payload, Done, Error) | host_callback_id | `sdk/pluginapi/types.go:960-1031`, `sdk/api/handlers/model_execution.go:25-26,129-130`, `examples/plugin/README.md` (Host Model Callback) |
| `usage.handle` | После завершения | `UsageRecord` | Ничего | RequestID | `sdk/pluginapi/types.go:1756-1758,1913` |
| `management.register/handle` | При применении конфигурации | см. §2.6 | — | — | `internal/pluginhost/management.go:40-100` |

**Конец запроса и конец потока.** `request.complete` гарантированно один на трекер (`sync.Once`, `sdk/api/handlers/handlers_interceptors.go:168-190`), но он асинхронный и ничего не возвращает. Синхронного «конца потока» нет: при `!ok` цикл просто возвращается (`sdk/api/handlers/handlers_stream.go:249-263,785-797`). **В**

**Кадрирование чанков по форматам** (что видит интерсептор и как это пишется клиенту):

| Формат | Что в `Body` | Как пишет обработчик | Ссылки | Ув. |
|---|---|---|---|---|
| `openai` (Chat) | Голый JSON одного `chat.completion.chunk` | `data: %s\n\n`, затем `data: [DONE]` от обработчика | `sdk/api/handlers/openai/openai_handlers.go:595,611,784` | В |
| `claude` | Сырой SSE (`event:`/`data:`), может быть несколько событий | `c.Writer.Write(chunk)` как есть | `sdk/api/handlers/claude/code_handlers.go:349,516` | В |
| `gemini` | Голый JSON (`alt=""`: обработчик добавляет `data: `) или сырой (`alt=sse`) | `data: ` + chunk + `\n\n` | `sdk/api/handlers/gemini/gemini_handlers.go:321-327,408` | В |
| `openai-response` | Сырой SSE, **может быть фрагментирован**. После интерсептора стоит `sseJSONValidationState`, ниже — `responsesSSEFramer` | Framer собирает кадры | `sdk/api/handlers/handlers_stream.go:214-217,318-332`, `sdk/api/handlers/openai/openai_responses_handlers.go:100-175` | С |

Один upstream-кадр после трансляции может дать несколько `StreamChunk`, и каждый станет отдельным вызовом интерсептора (`internal/runtime/executor/claude_executor_stream.go:514`). **С**

**Особые пути:**

- **count_tokens** (`/v1/messages/count_tokens`, Gemini `countTokens`) идёт через `ExecuteCountWithAuthManager`: проходит `intercept_before` и `response.intercept_after` с `Kind=count_tokens` (`sdk/api/handlers/handlers_execution.go:194-237`, `sdk/api/handlers/claude/code_handlers.go:130`). Маскировать нужно, иначе секреты утекают в токенайзер провайдера. **В**
- **WebSocket Responses** (`GET /v1/responses`) на каждый `response.create` вызывает `ExecuteStreamWithAuthManager`, то есть обычные хуки (`sdk/api/handlers/openai/openai_responses_websocket.go:1093-1095`). В duplex-режиме Codex follow-up ходы (`response.append`, `previous_response_id`) проходят через `RequestBeforeAuthInterceptor` **с тем же RequestID и инкрементальным телом** (`internal/runtime/executor/codex_websockets_duplex.go:318-372`, `sdk/api/handlers/handlers_interceptors.go:551-583`). Состояние диалога внутри одного RequestID должно накапливаться. **С**
- **Embeddings:** маршрута `/v1/embeddings` в снимке нет (`internal/api/server_routes.go:72-95`). Gemini `embedContent` уходит через `/v1beta/models/*action`, ветку не проследил. **С / Н**
- **Список моделей:** `response.intercept_after` с `Kind=model_list` (`sdk/api/handlers/handlers_interceptors.go:745-790`). Для маскирования не нужен.
- **Обходят интерсепторы:** `/v1/alpha/search` (сам выбирает auth и ходит по HTTP, `internal/api/server_routes.go:378-470`), realtime/live (WebRTC, `internal/api/server_routes.go:105-118`), musecode. Для кодинг-агентов это второстепенные пути, но в документации их надо указать как «не защищается». **С**

### 2.3. Цена границы ABI

**Как передаются данные.** Хост сериализует запрос через `MoeForge/moego/json` (`internal/pluginhost/rpc_client.go:320-345`). Это JSON, где `[]byte` кодируется в base64 (~×1.33). Далее `C.CBytes` (копия 1). Плагин делает `C.GoBytes` (копия 2) и декодирует JSON. Ответ: кодирование конверта (`result` — RawMessage, то есть двойная обёртка), `C.CBytes` (3), `C.GoBytes` (4), декодирование `Envelope`, затем `result` (`internal/pluginhost/loader_unix.go:259-283`). Вдобавок хост клонирует тела между плагинами цепочки (`bytes.Clone`, `internal/pluginhost/adapters_interceptors.go:340-347,383-394`).

**Измерение.** `/tmp/llmguard-research/scratch-integration/abibench/bench_test.go` моделирует ровно эти шаги: структуры повторяют поля SDK, хостовая сторона использует moego, плагинная — stdlib или moego. Сам cgo-вызов не учитывался, это порядка 100 нс. Тело — настоящий Go-код llm-guard в `messages[]`. Сериализованный запрос в 1.33–1.34 раза больше тела (`TestSizes`). Машина: Xeon Gold 6448H, 4 vCPU, шумно. Медиана из 3 прогонов, `-benchtime 2s`:

| Сценарий | 112 KiB | 1776 KiB |
|---|---|---|
| `intercept_before`, плагин на stdlib, возвращает всё тело | 5.0–5.9 мс | 43–49 мс |
| `intercept_before`, stdlib, возвращает `body_edits` | 1.3–1.5 мс | 18–20 мс |
| `intercept_before`, moego, возвращает всё тело | 0.80–0.90 мс | 11–13 мс |
| `intercept_before`, moego, `body_edits` | 0.30–0.34 мс | 4–8.6 мс |
| `patch_body_before` (сырые байты, 4 копии + маленький JSON правок) | 0.09–0.10 мс | 1.6 мс |
| `response.intercept_after`, без стрима, ответ 8 KiB, но с `OriginalRequest`+`RequestBody` | 2.8 мс | 36–37 мс |
| `response.intercept_stream_chunk`, чанк 200 B | 21 мкс/чанк | — |

Выводы:

- Для `intercept_before` нужно **отдавать правки, а не тело**, и декодировать быстрым парсером. Лучше вообще не делать полный `Unmarshal`, а сканировать base64-поле `Body` потоково. Так граница стоит ≤1% от маскирования на 100 KB. Ориентир по маскированию в llm-guard: `BenchmarkMaskingHistory/1MiB` ≈133 мс (`internal/guard/performance_test.go:22`; число из прошлого замера, не перепроверял, **Н**).
- `patch_body_before` в 3–5 раз дешевле, но без RequestID и формата. Для восстановления по RequestID он сам по себе не годится (§2.4).
- Без стрима `response.intercept_after` на большой истории стоит десятки миллисекунд, и **отключить передачу тел запроса нельзя** (для ответов нет omit-флага; `sdk/pluginapi/types.go:136-149` — флаги omit есть только у request-интерсептора).
- Путь route-to-self (как у reductant) передаёт тело 3–4 раза: `model.route` (Body), `executor.execute_stream` (Payload + OriginalRequest), `host.model.execute_stream` (замаскированное). На 1.6 MB это ориентировочно 15–40 мс в зависимости от парсера. Плюс по 2 RPC на чанк (`stream_read` и `stream.emit`), ~40–50 мкс. **Н** (не измерено, экстраполяция таблицы)

### 2.4. Что нужно маскирующему плагину и что даёт SDK

| Требование | Что есть | Пробел | Обходной путь | Ув. |
|---|---|---|---|---|
| Маскировать весь текст до трансляции (история, system, tool args) | `intercept_before`: сырой JSON клиента, `SourceFormat` | — | Разбор по схемам форматов клиента: openai, openai-response, claude, gemini, interactions. Правки диапазонами байт | В |
| Маскировать и в WS follow-up ходах | `RequestBeforeAuthInterceptor` на каждый ход | Тело инкрементальное, RequestID общий | Накапливать состояние по RequestID и `previous_response_id` | С |
| Восстанавливать ответ без стрима | `response.intercept_after` | Дорогие лишние тела | Терпимо, либо путь executor | В |
| Восстанавливать поток, включая маркер, разрезанный между чанками | `intercept_stream_chunk` и `DropChunk` | **Нет EOF-хука.** Хвост, удержанный на последнем чанке, теряется. Один вход — один выход. openai-response фрагментирован | (а) Удерживать хвост только до следующего чанка и **никогда** на терминальном событии: распознавать `[DONE]`, `message_stop`, `response.completed`, `finishReason` и сбрасывать хвост в этот же чанк. (б) **Надёжнее** — путь route-to-self executor, где есть `Done` и можно эмитить любое число чанков (`cpa-reductant/internal/adapter/cpa.go:945-1068`) | В |
| Fail-closed | `Terminate` в request-хуках | Ошибка или panic → fail-open. Mandatory-плагина нет | Любую внутреннюю ошибку превращать в `Terminate` с 5xx. `recover` во всех экспортах. Health-эндпоинт плюс внешний мониторинг «плагин загружен» | В |
| Состояние между ходами диалога | `CallerScope` (непрозрачный идентификатор вызывающего), Metadata (session id) | Хранилища хост не даёт | Держать хранилище в памяти плагина (переживает `reconfigure`, но не замену версии) или в своём файле. Ключ — scope плюс детерминированные маркеры (HMAC), как у reductant (`internal/engine/scope.go:20-60`) | С |
| Параллельные запросы | Хост вызывает плагин параллельно | — | Карта сессий под мьютексом, лимит размера и TTL (у reductant 1024 / 30 мин, `cpa.go:589-607`) | В |
| Несколько экземпляров CPA | — | Общего стора нет | Детерминированные маркеры (HMAC с общим ключом) позволяют восстанавливать без стора. Для произвольных маркеров нужен внешний стор или sticky-маршрутизация | Н |
| Перезапуск bootstrap-ретраев | header-init (`-1`) снова, `ChunkIndex` с 0, тот же RequestID | — | Сбрасывать потоковое состояние сессии на `ChunkIndex==-1` (`sdk/api/handlers/handlers_stream.go:672-690`) | В |
| Уникальность RequestID | UUID, либо из `metadata[request_id]`, либо `ContinuitySessionRequestID` | Может переиспользоваться внутри continuity-сессии | Ключ — RequestID плюс поколение (счётчик header-init) | С |
| Каталог данных и логи | `host.log` | Data dir не предоставляется. Плагин работает из теневой копии, относительные пути рядом с `.so` не работают (на это наткнулся pii-filter) | Поле `data_dir` в конфигурации, абсолютные пути | В |

**Рекомендуемая схема (Н, для архитектора).** Основной путь: `model.route` → self → `executor.execute_stream`. Внутри: маскирование `OriginalRequest`, `host.model.execute_stream(EntryProtocol=клиентский)`, push-восстановление с `Finish()` на `Done`, `host.stream.emit` и `close`. Интерсепторы нужны для count_tokens, Gemini без стрима, interactions agent и как страховка (`intercept_before` с `Terminate` для всего, что не прошло через роутер). Бонус: интерсепторы других плагинов во вложенном выполнении видят уже замаскированный запрос. Риски: конкуренция с другими ModelRouter-плагинами (кто первый вернул `Handled`), необходимость объявить все `executor_input/output_formats`, атрибуция usage во вложенном выполнении.

### 2.5. Существующие похожие плагины

В реестре 198 плагинов (`registry.json`, скачан 2026-11-30, `scratch-integration/dl/registry.json`). Релевантные:

| Плагин | Хуки | Устройство | Поток | Конфигурация / состояние / UI |
|---|---|---|---|---|
| [Moraxyc/cpa-reductant](https://github.com/Moraxyc/cpa-reductant) `ee8c19e` (2026-11-27), SDK v8.1.6 | model_router, executor (static, все протоколы), request_interceptor, request_lifecycle, response(_stream)_interceptor, management_api (`internal/adapter/cpa.go:207-223`) | Обратимые HMAC-маркеры (Magpie redact) и опциональная NER. Свой C-мост `cmd/plugin/abi.{h,c}`. Ручной диспетчер методов (`cpa.go:191-380`) | Executor: `host.model.stream_read` → StreamWriter → `Finish()` на `Done` → `host.stream.emit`. Интерсептор: сессия по RequestID и DropChunk (`cpa.go:741-795`) | Политики per-model и per-protocol, scope isolation по CallerScope (TTL 24 ч, 4096 скоупов), webhook-алерты, Prometheus `/metrics`, UI: дашборд, превью, debug capture, загрузка модели |
| [rheodev/cpa-plugin-privacyfilter](https://github.com/rheodev/cpa-plugin-privacyfilter) `8640e7d`, SDK v7 | request_interceptor | Правила Gitleaks, необратимая замена | Нет | Правила gitleaks.toml |
| [helixnebulatech/cpa-plugin-pii-filter](https://github.com/helixnebulatech/cpa-plugin-pii-filter) `10b6d18`, v8.0.49 | request_interceptor + `body_edits` (schema 8+) | Форк privacyfilter, точечные правки строк JSON, нормализация дублей ключей | Нет | Schema = min(хост, 10). Заметка о теневой копии и путях (README) |
| [DoingDog/cpa-plugin-censorship](https://github.com/DoingDog/cpa-plugin-censorship) `4dba663`, v7 | request_interceptor | Фильтр по ролям и форматам: block, strip, zero-width | Нет | — |
| [router-for-me/cpa-plugin-jshandler](https://github.com/router-for-me/cpa-plugin-jshandler) `3e22527`, v8.0.29 (официальный) | request, response и stream interceptors | Goja-скрипты. Учёт in-flight перед shutdown (`abi.go:255-285`) | Скрипт на каждый чанк | — |
| [markhuangai/cpa-plugin-prompt-rules](https://github.com/markhuangai/cpa-plugin-prompt-rules) `d00ebbe`, v7 | request_interceptor, management_api | Вставка и вырезание system/user до трансляции | — | UI правил |
| [cuteyuchen/cpa-plugin-request-rewrite](https://github.com/cuteyuchen/cpa-plugin-request-rewrite) `53ee566`, v7 | request_interceptor, lifecycle | Literal и regex по system/developer. `ConfigFields` с type array (`main.go:190-201`) | — | Конфигурация в YAML |
| [frankyw/cliproxyapi-headroom](https://github.com/frankyw/cliproxyapi-headroom) `f1fae39` | request_interceptor, management_api | Сжатие tool output | — | Отдельный дашборд |
| [dohwi/cliproxyapi-plugin-usage-audit](https://github.com/dohwi/cliproxyapi-plugin-usage-audit) `6c93958`, v8.0.72 | usage_plugin, management_api | Аудит без тел | — | Образцовое разделение: оболочка страницы и шрифты как публичный resource, данные — через `/v0/management/plugins/usage-audit/...` с ключом. Ключ берётся из MC (localStorage того же origin) (`internal/plugin/plugin.go:579-620`, `app.js:246-251`) |

Не разбирались подробно: `relaywarden`, `cliproxy-costs` (SQLite), `llm-tracing`/`cliproxy-tracing` (OTel), `client-guard`, `key-model-access`.

**Паттерны, которые стоит перенять:**
- Route-to-self executor для полного контроля потока и EOF (reductant).
- Отвечать `body_edits` вместо тела (pii-filter).
- Schema = min(своя, хостовая) (pii-filter).
- Fail-closed через `Terminate` с JSON-ошибкой в формате клиента (reductant, `cpa.go:632-646,671-680`).
- Сессии с жёстким лимитом и TTL на случай пропущенного `request.complete`.
- Учёт in-flight и отказ новых вызовов при shutdown (jshandler).
- Публичная только статика, данные — через авторизованные маршруты (usage-audit).
- CI с `upstream-watch` против новых тегов CPA (reductant `.github/workflows/upstream-watch.yml`).

**Анти-паттерны:**
- Пересериализовать всё тело: ломает порядок ключей и большие числа (privacyfilter v0.3, по README pii-filter).
- Возвращать error из интерсептора: это fail-open.
- Константа `pluginabi.SchemaVersion` в ответе register (так делает reductant, `cpa.go:210`): на хосте со schema ниже плагин отвергнут.
- Пути относительно `.so`.
- Держать данные в публичных resource-маршрутах.
- Ручной cgo-мост в каждом проекте (дублирование). Лучше один общий модуль-адаптер.

### 2.6. Управление и UI со стороны плагина

- **Маршруты.** `management.register` возвращает `Routes` (точные `METHOD path` под `/v0/management/…`, только если путь не занят хостом или плагином с большим приоритетом) и `Resources` (GET под `/v0/resource/plugins/<id>/…`). Запрещены `:`, `*`, у ресурсов ещё и `..` (`internal/pluginhost/management.go:121-155,190-226`). Сопоставление идёт по точному `r.URL.Path`, параметры — только через query (`management.go:233-243`). **В**
- **Авторизация.** Management-маршруты проходят middleware хоста: `Authorization: Bearer` или `X-Management-Key`, удалённый доступ — только при `allow-remote` (`internal/api/server_management.go:270-292`, `internal/api/handlers/management/handler.go:345-410`, `docs/management-api-v8.md:7-12`). Resource-маршруты **не авторизуются** (`server_management.go:294-311`, `management.go:296`). В Home-режиме оба вида отключены. **В**
- **Тела.** Запрос читается целиком (`io.ReadAll`), ответ — `[]byte`. Нет SSE, WebSocket и стриминга (`management.go:245-292`). Живую ленту журнала можно сделать только опросом. **В**
- **Management Center.** Список плагинов берёт `Logo`, `ConfigFields`, `menus`. Ресурс с `Menu` открывается во **iframe того же origin** без `sandbox` (`Cli-Proxy-API-Management-Center/src/features/plugins/PluginResourcePage.tsx:88,115-121`). Редактор `ConfigFields` — плоские поля и textarea для array/object (`src/features/plugins/components/PluginConfigSheet.tsx:161-268`). Описания не локализуются (комментарий в `usage-audit plugin.go:588-593`). **В**
- **Логи, метрики, события.** Есть `host.log`. Метрик хоста для плагинов нет: свой `/metrics` отдаётся как management-маршрут (так у reductant). `UsagePlugin` только наблюдает, свои события usage плагин писать не может. **С**
- **Схема настроек.** Только `ConfigFields`. Конфигурация сохраняется в `config.yaml` хоста (`/v8/management/config/plugins/configs/<id>`, `docs/management-api-v8.md:82`) и вызывает `reconfigure`. **В**

Для единого портала это значит: SPA консоли отдаётся как набор resource-файлов, каждый файл объявляется точным путём, данные идут через `/v0/management/plugins/<id>/api/...?flow=…`. Альтернатива — свой listener внутри плагина: технически возможен (Go-рантайм плагина живёт сколько угодно), но без auth хоста и с проблемами при перезагрузке (порт не освобождается, если старая версия не завершила listener в `shutdown`). **Н**

### 2.7. Стабильность API

- `git log` снимка (2026-06-06 … 2026-11-27): `sdk/pluginabi` — 32 коммита, `sdk/pluginapi` — 60. По месяцам: 12 / 2 / 3 / 19 / 17 / 14. Между v8.1.6 (2026-11-26) и v8.1.8 (+3 дня): `+79/−3` строк в SDK.
- Мажорные теги: v6.0.0 2025-09-25, v7.0.0 2026-05-10, v8.0.0 2026-09-27. Модульный путь меняется (`/v7` → `/v8`). examples в снимке до сих пор с `module …/v7` при импорте `/v8` (`examples/plugin/simple/go/go.mod`), а README показывает импорт `/v7`.
- **Механизм совместимости:** провод — JSON, поля добавляются, новое поведение включается флагами и по `schema_version` (`sdk/pluginabi/types.go:12-44`). Старые плагины на v7 SDK (privacyfilter, censorship, request-rewrite) стоят в реестре v8, то есть провод совместим назад. **С**
- **Что может сломаться:**
  1. Плагин со schema выше хостовой отвергается: плагин нужно собирать с эхом min.
  2. Семантика полей меняется без смены схемы: «Metadata — открытая карта», ключи добавляются в любой релизе (`sdk/pluginapi/types.go:1641-1643`).
  3. Новые пути исполнения, которые обходят интерсепторы (как alpha/search).
  4. Протоколы: появляются новые `SourceFormat` (`interactions`, `openai-image`, …), их надо отслеживать.
  5. Смена JSON-библиотеки хоста (2026-11-16 `508f8708`): поменялось экранирование. Бьёт по побайтовым правкам, если опираться на смещения после перекодирования хостом. Сейчас хост передаёт исходные байты тела.

  Формальных гарантий (semver на SDK, deprecation policy) не нашёл. **С**

## 3. Риски и блокеры

| Риск | Вероятность | Влияние | Что делать |
|---|---|---|---|
| Fail-open хоста: ошибка или panic → немаскированный запрос | Высокая, если не учтено | Критическое (утечка) | `Terminate` на любую ошибку, `recover` во всех экспортах, тест «ошибка движка → 5xx» |
| Плагин не загрузился → весь трафик без маскирования | Средняя | Критическое | Документировать. Health-маршрут. Как feature request к CPA — флаг `required` |
| Panic в рантайме плагина роняет CPA | Средняя | Высокое | `recover` на границе, fuzz по форматам |
| Нет EOF-хука → потеря хвоста или разрезанного маркера | Высокая | Маркеры у пользователя | Путь executor (reductant) или сброс на терминальном событии |
| Конфликт с другими ModelRouter-плагинами | Средняя | Обход маскирования для части трафика | `intercept_before` как страховка: маскировать, если запрос не прошёл через наш executor |
| Пути вне интерсепторов (alpha/search, realtime) | Низкая для агентов | Утечка в этих путях | Список в документации, тест маршрутов при апгрейде |
| Частые изменения SDK | Высокая | Ремонт плагина каждые 1–2 месяца | Тонкий адаптер, CI `upstream-watch`, матрица версий CPA |
| Утечка Go-рантаймов при перезагрузках | Средняя | Рост памяти | Не перезагружать без нужды, только `reconfigure` |
| Дорогой `response.intercept_after` без стрима на больших историях | Высокая | +30–40 мс на 1.6 MB | Путь executor |
| Публичные resource-маршруты | Средняя | Утечка, если положить туда данные | Только статика |

## 4. Оценки трудозатрат (идеальные чел.-дни)

Допущения: движок уже вынесен в публичный пакет с push-потоком и `Finish`. Один разработчик, который знает llm-guard.

| Работа | Оценка |
|---|---|
| Спайк: c-shared, register со схемой min, route-to-self executor, маскирование и восстановление openai/claude на фиктивном движке | 3–5 |
| Общий cgo-мост и типизированный диспетчер (переиспользуемый модуль) | 2–3 |
| Разбор и правки по форматам клиента: openai chat, responses (+WS append), claude, gemini, interactions | 5–8 |
| Fail-closed, сессии, TTL, bootstrap reset, страховочный `intercept_before`, count_tokens | 3–5 |
| Состояние между ходами (scope, детерминированные маркеры), конфигурация | 3–5 |
| Мост management и ресурсов для портала (без самого портала) | 3–5 |
| CI на 6 платформ, smoke против реального CPA, upstream-watch, релиз в store | 3–4 |
| **Итого плагин** | **22–35** |

## 5. Открытые вопросы

**Владельцу:**
1. Целимся ли мы в соответствие reductant или в превосходство над ним? Это определяет, тратить ли силы на NER, алерты и превью.
2. Достаточно ли HMAC-детерминированных маркеров (восстановление без стора, работает с несколькими экземплярами), или нужны «красивые» маркеры llm-guard со стором?
3. Какая минимальная поддерживаемая версия CPA? Предлагаю ≥ v8.0.47 (schema 8, body_edits); для `host.context` нужна v8.1.8 (schema 11).
4. Допустим ли путь route-to-self, который занимает роль ModelRouter?

**Другим ролям:**
- **Архитектору:** API движка должен принимать полные тела и выдавать правки диапазонами байт исходного JSON. Нужен push-поток с явным `Finish`. Нужен режим «маркер только на терминальном событии» для пути через интерсептор.
- **Аналитику портала:** UI внутри MC — это iframe того же origin, ресурсы задаются точными путями, данные идут через management-маршруты с ключом из localStorage MC.
- **Разработчику:** проверить в реальном CPA panic в плагине, перезагрузку новой версии, два ModelRouter-плагина и живой cgo-бенчмарк.

**Не проверено:** реальная сборка и загрузка плагина, поведение при panic внутри рантайма плагина, `embedContent` Gemini, полный путь фрагментации openai-response, интеракции между ModelRouter-плагинами, точная обработка отмены в `host.model.stream_read`.

## 6. Сверка с другими ролями

### 6.1. Тезисы архитектора (04, §3.3)

| # | Тезис | Вердикт | Источник |
|---|---|---|---|
| 1 | Нет синхронного вызова конца потока, который мог бы вернуть байты до закрытия | **Подтверждено.** При `!ok` цикл просто возвращается, `request.complete` приходит асинхронно из `defer`. **Уточнение:** такой сигнал есть в пути executor (`host.model.stream_read` → `Done`, затем `host.stream.emit` и `close`), и reductant его использует | `sdk/api/handlers/handlers_stream.go:249-263,785-797,218-232`; `internal/pluginhost/adapters_interceptors.go:298-325`; `cpa-reductant/internal/adapter/cpa.go:1027-1063` |
| 2 | При ошибке или panic перехватчика хост пропускает исходный запрос | **Подтверждено.** Ошибка → `ok=false`, правка игнорируется, цепочка продолжается. Panic, пойманный хостом, → fused, плагин пропускается до перезагрузки. **Уточнение:** panic внутри Go-рантайма плагина не ловится и роняет процесс. Fail-closed возможен только самим плагином через `Terminate` | `internal/pluginhost/adapters_interceptors.go:22-39,60-96,195-235`; `adapters_usage_translation.go:97-106` |
| 3 | Перезагрузка плагина посреди потока теряет соответствие по RequestID | **Уточнено.** Хост на каждом чанке заново выбирает активные записи («mid-stream plugin reloads stay correct»). `plugin.reconfigure` идёт в тот же загруженный образ, состояние в памяти сохраняется. Состояние теряется только при замене версии: новый образ, новый рантайм. Пока запись не текущая (quiesce или swap), чанки проходят **без** плагина | `handlers_stream.go:546-554`; `internal/pluginhost/host.go:1432-1438`; `adapters_interceptors.go:79-82`; `snapshot.go:74-85` |
| 4 | RequestID — для исполнения, TraceID — для входящего запроса; ретраи и bootstrap | **Подтверждено с уточнением.** RequestID создаётся один на трекер (UUID, либо `metadata.request_id`, либо `ContinuitySessionRequestID`) и **общий для всех попыток**. `intercept_after` вызывается на каждую попытку, `intercept_before` — один раз. Bootstrap retry повторяет header-init (`-1`) и сбрасывает `ChunkIndex` в 0 с тем же RequestID. Сессию надо сбрасывать на `-1`. В duplex WS follow-up ходы делят один RequestID | `handlers_interceptors.go:120-158`; `handlers_stream.go:672-690,502-524`; `sdk/cliproxy/auth/conductor_execution.go:933-956`; `codex_websockets_duplex.go:318-357` |
| 5 | Для WebSocket есть только observer, тело изменить нельзя | **Уточнено.** `websocket.response_event` — это только наблюдение. Но клиентский WS Responses на каждый `response.create` проходит обычные `intercept_before` и `intercept_stream_chunk`, а duplex follow-up ходы — через `RequestBeforeAuthInterceptor`. Менять нельзя только сырые события upstream WS | `sdk/pluginapi/types.go:1457-1460`; `openai_responses_websocket.go:1093-1095`; `codex_websockets_duplex.go:335-344` |
| 6 | В RequestCompletion нет подтверждения доставки клиенту | **Подтверждено.** Полей доставки нет. Outcome `succeeded` ставится, если цикл дошёл до конца без ошибки. Отмену при записи хост отмечает как `canceled` (`case <-done`), но байтового подтверждения нет | `sdk/pluginapi/types.go:1584-1612`; `handlers_stream.go:333-340` |
| 7 | PatchRequestBody не несёт RequestID, scope и формат | **Подтверждено.** Интерфейс — `PatchRequestBody(ctx, []byte)`, на проводе только сырые байты | `sdk/pluginapi/types.go:1558-1562`; `adapters_interceptors.go:153-171` |

### 6.2. Тезисы аналитика портала (05, §2.4)

| # | Тезис | Вердикт | Источник |
|---|---|---|---|
| 8 | Resource routes публичны и не проверяют management key | **Подтверждено.** Отключаются только в Home-режиме | `internal/api/server_management.go:294-311`; `internal/pluginhost/management.go:296` |
| 9 | Management routes — только точные пути под `/v0/management`, без `:` и `*` | **Подтверждено.** Уточнение: префикс `/v0/management/plugins/<id>` **не обязателен**, годится любой свободный путь под `/v0/management/`. Конфликт с маршрутами хоста или плагина с большим приоритетом → маршрут пропускается | `management.go:19,121-155,233-243,66-77` |
| 10 | ManagementRequest и ManagementResponse буферизуются целиком | **Подтверждено** (`io.ReadAll`, `[]byte`) | `management.go:245-292`; `sdk/pluginapi/types.go:1882-1911` |
| 11 | При schema_version < 6 JSON-строки HTML-экранируются | **Подтверждено** | `management.go:276-278,354-364`; `sdk/pluginapi/types.go:1905-1910`; `sdk/pluginabi/types.go:21-23` |
| 12 | GET-маршрут с Menu становится публичным ресурсом | **Подтверждено** (legacy) | `management.go:64-69,157-168` |

### 6.3. Ответы архитектору (04, «Аналитику интеграции»)

- **Формат, RequestID и CallerScope по путям исполнения.**
  - Обычный HTTP, count_tokens и WS create: формат клиента, есть RequestID и CallerScope (§2.2).
  - Duplex follow-up ходы: формат `openai-response`, тело — WS-событие, RequestID общий, CallerScope берётся из Metadata.
  - Путь executor: `SourceFormat` и `Format` в `ExecutorRequest`, CallerScope в Metadata.
  - alpha/search, realtime и musecode **обходят** интерсепторы. **С**
- **Ретраи и сброс bootstrap.** См. 6.1 №4. **В**
- **Гарантия delivery completion.** Нет (6.1 №6). **В**
- **Другой записываемый EOF-хук.** В интерсепторах его нет. Есть в пути executor (`Done` + `stream.emit` + `stream.close`). **В**
- **Конкурентность обратных вызовов.** Хост вызывает плагин параллельно без сериализации. Обратные вызовы из плагина многопоточны; в адаптере они ищутся через `sync.Map` (`loader_unix.go:210-213`, `host_callbacks_unix.go:24-39`). **С**
- **Минимальные schema и ABI.** ABI 1. Schema ≥8 нужна для `body_edits`/patch, ≥6 — для сырых management JSON, ≥11 — для `host.context.*`. Отвечать нужно min(своя, хостовая). **В**
- **Обязательный плагин при ошибке загрузки.** Механизма нет: плагин просто не активен, трафик идёт без него. **В** (флага `required` не нашёл: grep `mandatory|required` по `internal/pluginhost`, `internal/config/config_types.go`)

### 6.4. Ответы аналитику портала (05, «К роли интеграции/архитектору», 1–4)

1. **Гарантии хуков.** «Финальный отправленный запрос» в формате провайдера плагину не виден. `intercept_after` получает тело клиента до трансляции (`conductor_execution.go:943-955`). Восстановленный ответ клиента — это выход `intercept_stream_chunk` и `intercept_after`, но после плагина его ещё меняют framer и валидатор (openai-response) и плагины с меньшим приоритетом. Корреляция: RequestID на исполнение (общий для попыток). Отдельного attempt ID в интерсепторах нет. В Metadata и `UsageRecord` есть auth-данные, ключи не проверял. **С**
2. **Жизненный цикл при disable или reload.** Есть `quiesce` → `shutdown`, но образ не выгружается. Фоновые горутины и listener продолжают жить, если плагин их не остановит в `shutdown`. Новая версия загружается в **отдельный** рантайм, а старый может держать порт. SQLite-writer и listener держать можно, но остановку и drain плагин обязан сделать сам в `quiesce`/`shutdown`. Таймаут ожидания хоста зависит от ctx `ApplyConfig`, точное значение не проверял. **С**
3. **Durable data dir и миграции.** Хост data dir не даёт (`HostConfigSummary` содержит только AuthDir, ProxyURL и модели: `sdk/pluginapi/types.go:256-268`). Каталог и миграции — ответственность плагина, через поле конфигурации с абсолютным путём. Ограничений ABI на фоновые горутины и CGO внутри плагина не нашёл, плагин и так c-shared с cgo. SQLite через cgo в c-shared должен работать, но это **Н**: не проверено.
4. **schema ≥6 и минимальная версия CPA.** Гарантировать можно: плагин объявляет min(хост, своя), а при хостовой schema < 6 отказывается регистрировать management. Предлагаю минимум v8.1.x (schema 11 у v8.1.8). Schema 8 (patch/body_edits, `0fe38224`) появилась в v8.0.47, schema 11 (`7b4b3503`) — только в v8.1.8 (`git tag --contains … --sort=creatordate`). Значит, минимум v8.0.47 для body_edits; `host.context.*` требует v8.1.8. **В**
