# S16. Маскирование WebSocket в прокси

Дата: 2026-11-30. Ветка `andreeyka/s16-websocket` от `4e66931`, влита интеграционная ветка `andreeyka/extract-masking-engine-module` (`0ca1961`).

Codex и другие клиенты OpenAI Responses, работающие по WebSocket, теперь защищены так же, как HTTP. Раньше любой upgrade к защищаемой операции получал 422 `websocket_unsupported` (S1). Теперь сессия к операции, для которой каталог называет протокол WebSocket, маскируется сообщение за сообщением через публичный API движка. Остальные upgrade по-прежнему получают отказ.

Поток пережил перезагрузку машины (OOM) на 27-й минуте. Незакоммиченную работу первого исполнителя я восстановил, доделал и закоммитил. С нуля ничего не переписывалось.

## Коммиты

| Коммит | Что |
|---|---|
| `a80685a` | WIP первого исполнителя после восстановления: реестр, relay в go-mitmproxy, `internal/guard/websocket.go`, тесты; исправлена гонка в проверке журнала |
| `8e63437` | слияние интеграционной ветки (`0ca1961`), без конфликтов |
| `5cc9e7d` | `response.append` (действие `continue`) и `response.interrupt`; `BeginRequest.Continues`, `Completion.ResponseID`; документация |
| `45d2532` | отчёт |

## Что сделано

### 1. Политика в реестре endpoints (`console/endpoints`)

- Новый раздел каталога `websocket`: протоколы с полями `id`, `format`, `type_field`, `client` (тип сообщения → действие), `end` (события сервера, завершающие ответ) и `retains_responses`.
- Действия клиента:
  - `mask` — сообщение это запрос формата, он маскируется как потоковая генерация;
  - `continue` — то же, но без собственного родителя сообщение продолжает последний ответ сессии;
  - `forward` — модельного текста нет, сообщение проходит как есть.
  - Всё, что не названо, получает отказ.
- У записей `endpoints` и `compatible` появился ключ `websocket: <id>`. При загрузке проверяется:
  - ссылка на неизвестный протокол — ошибка;
  - формат записи и протокола должны совпадать;
  - протокол может лежать в другом файле или слое;
  - дубликат ID — ошибка;
  - пустые типы, неизвестное действие, `mask` без `end` и неизвестный формат — ошибки.
- Встроенный протокол `openai-responses`:
  - `response.create: mask`, `response.append: continue`, `response.interrupt: forward`;
  - `end: [response.completed, response.failed, response.incomplete, error]`;
  - `retains_responses: true`.
- Протокол назначен:
  - эндпоинтам `openai-responses`, `azure-responses`, `xai-responses`, `chatgpt-codex`;
  - совместимым путям `/v1/responses` и `/openai/v1/responses`.
- В Go нет частных случаев по типам событий: релей читает только `type_field` и действие из реестра.

### 2. Транспорт (`third_party/go-mitmproxy`, описано в GUARD-PATCH.md)

- Каждый upgrade обслуживает `webSocketHandler.serve`, будь он внутри CONNECT (ws и wss) или в абсолютной форме к прокси. Проверка `isWebSocketUpgrade` сравнивает списки токенов `Connection` и `Upgrade` без учёта регистра и по всем строкам заголовка.
- Аддоны решают по рукопожатию в `Requestheaders`. Затем необязательный интерфейс `WebSocketRelayer` отдаёт `WebSocketRelay`, и тот забирает все сообщения данных в обе стороны.
- Обработчик:
  - собирает фрагменты в целое сообщение;
  - ограничивает размер через `MaxMessageBytes`: сообщение больше лимита закрывает сессию кодом 1009 `message_too_big`;
  - сам отвечает на управляющие кадры.
- Релей закрывает сессию, возвращая `*WebSocketClose`. Клиент получает этот код и причину, сервер — нормальное закрытие, и само сообщение не пересылается.
- permessage-deflate не согласуется ни с одной стороной: `Sec-WebSocket-Extensions` не пересылается, upgrader отказывает в сжатии. Кадр с RSV1 — ошибка протокола, сессия закрывается, сообщение не прочитано.
- `forwardMessages` закрывает оба соединения, когда останавливается первое направление, и ждёт второе.

### 3. Релей (`internal/guard/websocket.go`)

- **Клиент → сервер.**
  - Сообщение `mask` или `continue` — это отдельный обмен: `Begin` (Streaming, `ProviderRetains` из реестра, `Continues`), затем `Mask` на теле события, затем `StartStream` (`JSONDocument`).
  - Провайдер получает ровно тело движка.
  - Scope берётся из рукопожатия, как у HTTP.
- **Сервер → клиент.**
  - События ответа идут в `Stream.Push` по одному сообщению. Вывод движка уходит клиенту по одному сообщению на элемент.
  - Событие из `end` вызывает `Stream.Finish(CleanEOF)`, затем `Exchange.Finish(Succeeded)`.
  - Маркер, разрезанный между `response.output_text.delta`, восстанавливается.
  - `Abort` закрывает сессию кодом 1011 с причиной, ни байта ответа клиенту не уходит.
  - Двоичное или пустое сообщение посреди ответа — это `UpstreamFailure`.
- **Продолжения.**
  - Мьютекс упорядочивает обмены: следующее сообщение клиента маскируется только после того, как предыдущий ответ опубликовал историю.
  - `previous_response_id` внутри сессии продолжает ответ через историю того же scope, в том числе при `store: false`, благодаря `retains_responses`.
  - `response.append` без родителя продолжает последний ответ сессии (`Completion.Completed`, после слияния с S11). Ответ без истории (нет учётных данных, ответ оборван, сообщение ушло по `pass`) не продолжается: `backend_required`/`missing_parent`.
  - История сессии привязана к учётным данным рукопожатия политикой `credentials` реестра (S11, Backend v2): `TestWebSocketCredentialsIsolateHistory`, `TestWebSocketAppendAfterUnknownAnswerRefused`.
- **fail-closed.** Отказ по `on_unsupported` получают:
  - неизвестный тип, отсутствие типа, два члена типа (в том числе отличающиеся регистром);
  - двоичное сообщение, не-JSON, отказ `Mask` или `StartStream`;
  - сообщение, пришедшее, пока ответ не закончен (`websocket_overlapping_message`).

  При `block` сессия закрывается кодом 1008 с причиной, провайдер не получает ни байта сообщения. При `pass` сообщение уходит как есть с записью «passed».
- **Журнал.** Каждое сообщение клиента — отдельная запись: метод `WEBSOCKET`, путь рукопожатия, ID `<flow>/<n>`, `HostRequestID` = flow. Маскированный обмен пишет событие движка, отказ — запись хоста `admission`. Код `refuse`/`complete`/`masked` вынесен из HTTP-пути и общий для обоих.

### 4. Минимальная правка ядра (`engine/exchange.go`)

Отдельный адаптер формата не понадобился. Событие WebSocket Responses — это то же JSON-событие, что `data:` в SSE, а поток `JSONDocument` уже принимает их по одному. Добавлены три поля:

- `BeginRequest.ProviderRetains` — провайдер хранит каждый ответ соединения независимо от `store`. Завершённый ответ публикует историю как сохранённый (`meta.keep ||= retains`).
- `BeginRequest.Continues` — родитель для тела, которое его не называет. `previous_response_id` из тела важнее. Родитель загружается обычным путём, без истории — `missing_parent`.
- `Completion.ResponseID` — ID, под которым Finish опубликовал или продлил историю.
- `Completion.Completed` (слияние с S11) — ID завершённого ответа, опубликован он или нет. Из него релей берёт следующий `Continues`, и движок отклоняет продолжение ответа без истории.

Конформанс-сценарии `provider_retains` и `transport_continues`, таблица — 62 сценария. Контракт описан в `docs/engine/contract.md`, раздел «Запрос».

### 5. Тесты (`internal/guard/websocket_session_test.go`)

Все тесты идут через настоящий прокси-листенер и настоящий WS echo-сервер Responses. Сервер отвечает дельтами по 5 байт, поэтому каждый маркер разрезан между событиями.

- `TestWebSocketResponsesMasked/{ws,wss}`, ws и wss внутри CONNECT:
  - у провайдера маркеры, у клиента оригиналы и в дельтах, и в `response.completed`;
  - продолжение по `previous_response_id` при `store: false` восстанавливает текст родителя;
  - журнал содержит два восстановленных обмена сессии.
- `TestWebSocketRefusesUnknownMessages`: неизвестный тип, нет типа, второй `Type`, повторный `type`, двоичное, не-JSON, неподдерживаемая часть. В каждом случае 1008 с причиной, у провайдера 0 сообщений, 7 записей журнала `Rejected`.
- `TestWebSocketPassForwardsUnknownMessages`: `on_unsupported: pass`.
- `TestWebSocketFramesAndCompression`:
  - сообщение, разбитое на кадры по 64 байта, маскируется;
  - сжатие не согласовано;
  - сырой кадр с RSV1 закрывает сессию, провайдер его не читает.
- `TestWebSocketAbsoluteFormRelayed`: абсолютная форма и варианты написания заголовков.
- `TestWebSocketAppendContinuesLastResponse`: `response.append` без родителя восстанавливает маркеры прошлого хода; `response.interrupt` проходит как есть.
- `console/endpoints`: `TestWebSocketProtocols` проверяет встроенные протоколы и ошибки конфигурации.
- Прежние тесты отказа (`TestWebSocketUpgradeToEndpointRefused`, `TestWebSocketHeaderVariants`, `TestTunnelHeaderNeverBypassesGuard` и др.) работают на операциях без протокола и проходят.

## Проверки

Все прогоны с `GOCACHE=/home/user/llmguard-research/gocache-shared`, `GOTMPDIR=/home/user/llmguard-research/gotmp-s16` и `-p 1`.

```
gofmt -l (корень без third_party, engine, console)          → пусто
go vet ./...  (корень, engine, console)                    → чисто
go vet / go test github.com/lqqyt2423/go-mitmproxy/proxy  → ok
go test -p 1 -count=1 ./...  (engine, console, корень)      → см. ниже
```

Результаты:

- `go test -p 1 -count=1 ./...` — exit 0 во всех трёх модулях: engine 11 пакетов ok, console 9 ok, корень 6 ok. Это прогон после слияния `0ca1961`.
- `-race` по заданию — одной командой `go test -p 1 -race -count=3 ./internal/guard -run 'TestWebSocket|TestTunnel'` — **не проходит по памяти, а не по тестам**:
  - первый прогон упёрся в таймаут 10 минут: машина свопилась, тест компилировал правила;
  - второй, с `-timeout 50m`, убит OOM-killer'ом на 5.0 ГБ RSS (`signal: killed`).

  Один процесс с `-race` копит память на каждом guard с 310 правилами. Видимо, на этом же прогоне машина упала у первого исполнителя.
- Поэтому `-race` прогнан бинарником `go test -race -c` по тестам, отдельным процессом на тест:
  - шесть новых тестов S16 (`TestWebSocketResponsesMasked`, `…RefusesUnknownMessages`, `…PassForwardsUnknownMessages`, `…FramesAndCompression`, `…AbsoluteFormRelayed`, `…AppendContinuesLastResponse`) — `-test.count=3`, все PASS, 0 `DATA RACE`, RSS 0.47–0.89 ГБ на процесс;
  - прежние `TestTunnel|TestWebSocketTransport|TestWebSocketHeaderVariants|TestWebSocketUpgradeToEndpointRefused|TestWebSocketPassIsJournaled` — одним процессом `-test.count=1`, PASS, 0 `DATA RACE`, RSS 1.46 ГБ.

`gofmt -l third_party/go-mitmproxy` показывает `addon.go`, `flow.go`, `sse.go`. Это файлы апстрима, они так и были, этот поток их не трогал.

## Ломающие изменения

Описаны в `docs/configuration.md`, раздел «Миграция: WebSocket Responses».

- WebSocket к эндпоинтам и совместимым путям Responses маскируется, а не отклоняется. Вернуть отказ настройкой нельзя.
- Внутри сессии неизвестное сообщение при `block` закрывает её кодом 1008.
- Новые ключи каталога. Ссылка на неизвестный протокол — ошибка загрузки.
- WebSocket в абсолютной форме обслуживает тот же обработчик.
- В движке только добавлены поля, прежние вызовы не меняются.

## Рецензия S16 (Claude): находка → решение → тест

Рецензия: `impl/S16-review-claude.md`, пробы `/home/user/llmguard-research/s16-review-claude/`. Интеграционная ветка влита (`8b153e9`): S11 уже связал WS с политикой `credentials` и добавил `Completion.Completed`. Исправления — коммит `d4420d8`.

| Находка | Решение | Тест |
|---|---|---|
| **W1** `forward` пересылал сообщение целиком | Действие клиента — объект `{action, members}`. У `forward` есть allowlist членов с видом значения (`id`, `boolean`, `number`; свободного текста нет). `WebSocket.Forwardable` проверяет каждый член, повторы (в том числе в другом регистре), вложенные объекты и хвост после объекта. Иначе отказ `websocket_unexpected_member` по `on_unsupported`. Встроенно: `response.interrupt: {action: forward, members: {response_id: id, event_id: id}}` | `TestWebSocketForwardable`, ошибки конфигурации в `TestWebSocketProtocols` (console); пробы `interrupt with text`, `interrupt with text id` в `TestWebSocketReviewProbes` |
| **W2** `metadata` уходила провайдеру открытой | Реестр формата `providerMembers` в `engine/protocol/registry.go` (члены «провайдеру, не модели»): `metadata` для `openai-responses` и `openai-chat`, `stringMapOf`. Каждое строковое значение и каждый ключ (их провайдер тоже хранит) читаются правилами как поле `/metadata/<ключ>`, другая форма — `unsupported_input`. Для ключей парсер хранит литерал ключа (`jsonObject.names`). Скорость на корпусе code 1600 KiB до и после правки в пределах шума: 255–270 и 256–270 мс/оп. Тест `TestPrivateCopyChecksKeysAndUntouchedMetadata` переписан в `TestPrivateCopyChecksKeysAndMaskedMetadata`: metadata теперь маскируется, а не-строковая отклоняется. Значения, которые правила находят только по имени ключа (geohash, coords), уходят как есть, и частная копия журнала их не хранит. Один walker для HTTP и WS. `user`, `safety_identifier`, `prompt_cache_key` не добавлены: координатор решил только по `metadata` | `TestRegistryCoversEveryFormat` (engine/protocol); `TestResponsesMetadataMasked/{websocket,http}`; пробы `metadata member`, `metadata not strings` |
| **W3** create после interrupt закрывал сессию | Сообщение `mask`/`continue` при открытом ответе ждёт его конца (`turn.done`) не дольше `turn_wait` протокола (встроенно 30s, `0` — отказ сразу), затем обрабатывается обычно. По таймауту — `websocket_overlapping_message`. Очередь ограничена одним сообщением: пока оно ждёт, направление клиента не читает | `TestWebSocketCreateAfterInterruptWaits`, `TestWebSocketTurnWaitTimesOut` |
| **W4** 1009 не попадал в журнал | `WebSocketClose.Client` (go-mitmproxy) сообщает, чьё сообщение превысило лимит. `End` пишет запись «blocked» с причиной `body_limit`, как HTTP. Событие сервера больше лимита обрывает ответ с той же причиной. Текст причины 1009 пустой: кадр закрытия шлёт сам gorilla | `TestWebSocketOversizedMessageJournaled` |
| **W5** события вне хода не восстанавливаются | Задокументировано (`configuration.md`, WebSocket). Утечки к провайдеру нет | — |
| **W6** `pass` пропускает целые ходы | Отказанное по `pass` сообщение журналируется после отправки: «passed», причина, `partial`, `Delivery` = `Succeeded`/`Failed` по факту отправки (раньше `Rejected`). Цена `pass` для WS описана в документации | `TestWebSocketPassJournalsPassedTurns` |
| HTTP/2 extended CONNECT (RFC 8441) не проверен | Не поддерживается, отказ явный. h2-сервер x/net по умолчанию не объявляет `ENABLE_CONNECT_PROTOCOL` и сбрасывает такой поток. С `GODEBUG=http2xconnect=1` `attacker.ServeHTTP` отвечает 501 `{"reason":"extended_connect_unsupported"}` до аддонов и апстрима | `TestExtendedConnectRefused` (go-mitmproxy/proxy, оба режима, второй — дочерним процессом) |
| Пробы рецензента | Все 13 стали регрессией с ожидаемым исходом. У каждой проверяется код и причина закрытия или ответ, число сообщений у провайдера и отсутствие канарейки в открытом виде | `TestWebSocketReviewProbes` (13 + 2 новых: `interrupt with text id`, `metadata not strings`) |

Ломающие изменения рецензии:
- строковая форма действия (`response.create: mask`) не загружается, нужен объект `{action: mask}`;
- `response.interrupt` с лишними членами закрывает сессию;
- `metadata` маскируется, а не-строковая отклоняется.

Всё это описано в `docs/configuration.md` («Миграция: WebSocket Responses»), реестр `providerMembers` — в `docs/engine/contract.md`.

Проверки после рецензии (все с `-p 1`; `internal/guard` с `-timeout 40m`):

```
gofmt -l (корень, engine, console)                → пусто
go vet ./... (корень, engine, console), go vet …/go-mitmproxy/proxy → чисто
go test ./... engine                              → ok (11 пакетов)
go test ./... console                             → ok (10 пакетов)
go test github.com/lqqyt2423/go-mitmproxy/proxy   → ok
go test ./internal/guard -timeout 40m             → ok (32 s)
go test -count=3 ./internal/guard -run 'TestWebSocket|TestResponsesMetadata' → ok
```

Первый полный прогон корня упал на `TestPrivateCopyChecksKeysAndUntouchedMetadata`. Тест фиксировал прежнее поведение (metadata не маскируется). После решения W2 он переписан, см. таблицу. Остальные пакеты корня (`cmd/llm-guard`, `internal/*`) прошли в том же прогоне. `-race` в этом цикле не гонялся: целевой прогон одним процессом ранее убивал OOM.

## Реестр членов верхнего уровня (решение координатора по `user`, `safety_identifier`, `prompt_cache_key`)

Интеграционная ветка влита (`0ba3e4d`). `providerMembers` заменён реестром `requestMembers` в `engine/protocol/registry.go`. Он объявляет каждый документированный член верхнего уровня OpenAI Responses и Chat, общий для HTTP и WS. Каждому члену назначен один вид:
- **разговор** — обходится как текст модели, как и раньше;
- **текст** — правила читают его как поле документа, найденное маскируется детерминированным маркером;
- **идентификатор** — проверяется форма, член не переписывается;
- **опция** — не читается.

Член, которого нет в реестре, читается целиком, ключи и значения. Новое или опечатанное поле не пронесёт текст мимо правил.

| Член | Формат | Вид | Обоснование |
|---|---|---|---|
| `input`, `instructions`, `tools`, `text` (`format.json_schema`) | Responses | разговор | видит модель; обходились и раньше |
| `messages`, `tools` | Chat | разговор | то же |
| `metadata` | оба | текст: ключи и строковые значения, другая форма — отказ | провайдер хранит и показывает в дашборде |
| `user` | оба | текст | часто e-mail или ID пользователя |
| `safety_identifier` | оба | текст | ID конечного пользователя, его выбирает клиент |
| `prompt_cache_key` | оба | текст | строка клиента: может содержать e-mail или путь. Маркер детерминирован, поэтому ключ стабилен и кеш провайдера работает (тест) |
| `client_metadata` | Responses | текст: все строки и ключи | расширение Codex/CPA, произвольная карта |
| `prompt` | Responses | `id`, `version` — идентификаторы; `variables` — текст или input-часть по реестру частей; прочее — отказ | переменные подставляются в промпт модели |
| `stop` | Chat | текст (строка или список строк) | произвольные строки клиента |
| `prediction` | Chat | текст (`content` как содержимое сообщения) | предсказанный вывод — обычно код пользователя |
| `web_search_options` | Chat | текст: все строки | `user_location` — город, регион, часовой пояс |
| `response_format` | Chat | текст: `description` в JSON-схеме | описания видит модель (как `text.format` в Responses) |
| `functions` | Chat | текст: `description` | устаревший аналог `tools` |
| `previous_response_id` | Responses | идентификатор (токен `[A-Za-z0-9._:-]`, ≤256) | по нему движок ищет историю: маскирование сломало бы продолжение, а текст внутри — отказ |
| `conversation` | Responses | идентификатор или `{id}` | ссылка на объект провайдера |
| `model` | оба | опция | имя модели, не данные пользователя |
| `stream`, `store`, `background`, `parallel_tool_calls`, `logprobs` | — | опция | флаги |
| `max_output_tokens`, `max_tool_calls`, `temperature`, `top_p`, `top_logprobs`, `max_tokens`, `max_completion_tokens`, `n`, `seed`, `frequency_penalty`, `presence_penalty`, `logit_bias` | — | опция | числа (у `logit_bias` ключи — ID токенов) |
| `include`, `service_tier`, `truncation`, `prompt_cache_retention`, `reasoning`, `reasoning_effort`, `verbosity`, `modalities`, `stream_options`, `tool_choice`, `function_call`, `audio` | — | опция | перечисления и объекты из перечислений. `tool_choice` и `function_call` называют функцию по имени из `tools` |

Тесты:
- `checkRequestMembers` в `TestRegistryCoversEveryFormat`. Для каждого члена реестра нужна фикстура, иначе тест падает. Текст маскируется, идентификатор и опция остаются как есть. Член вне реестра читается целиком. Проверяется null у текстовых членов и 20 отказов на неверную форму.
- `TestIdentityMembersMaskedAndStable/{http,websocket}`: `user`, `safety_identifier`, `prompt_cache_key` с e-mail в Responses и Chat у провайдера маскированы. `prompt_cache_key` даёт один и тот же маркер в разных запросах, форматах и WS-сессиях.

Проверки (`-p 1`, `internal/guard` с `-timeout 40m`):
- `gofmt -l` пуст, `go vet ./...` чисто в корне, engine и console;
- `go test ./...`: engine ok (11 пакетов), console ok (11), корень ok.

Первый прогон корня упал на `TestPrivateCopyChecksKeysAndMaskedMetadata`. Случай `tools_hint` (член вне реестра с e-mail в ключе) теперь уходит маскированным, и копия хранится. Ожидание обновлено, после этого `internal/guard` ok.

Ломающие изменения (`docs/configuration.md`, миграция, п. 3):
- найденные правилами значения перечисленных членов уходят маркерами;
- `previous_response_id`, `conversation` и `prompt.id`, которые не являются токеном, отклоняются;
- текстовый член неожиданной формы отклоняется (`unsupported_input`).

### Claude Messages и Gemini (включая Vertex AI)

Интеграционная ветка влита (`2cffa68`). `requestMembers` доведён до Claude и Gemini; у Gemini каждый член объявлен в обоих написаниях JSON-маппинга (camelCase и snake_case). Идентификатор теперь допускает `/` (`cachedContents/…`, `projects/…/templates/…`).

| Член | Формат | Вид | Обоснование |
|---|---|---|---|
| `messages`, `system`, `tools` | Claude | разговор | видит модель; обходились и раньше |
| `metadata` (`user_id`) | Claude | текст (ключи и строковые значения) | ID конечного пользователя; клиенты кладут туда e-mail или хеш |
| `stop_sequences` | Claude | текст | произвольные строки клиента |
| `mcp_servers` | Claude | текст: все строки | URL, имя и `authorization_token` MCP-сервера уходят провайдеру. Если правило узнаёт токен, он маскируется, и MCP-вызов не авторизуется. Это решение правил, а не реестра |
| `output_format`, `output_config` | Claude | текст: `description` в схеме | описания видит модель |
| `container` | Claude | идентификаторы (все строки — токены) | ID контейнера и навыков (`skill_id`, `version`) |
| `thread` | Claude | идентификаторы | `type` и `previous_message_id`: по ним движок ищет историю |
| `model`, `max_tokens`, `stream`, `temperature`, `top_k`, `top_p`, `tool_choice`, `thinking`, `service_tier`, `context_management`, `cache_control`, `inference_geo`, `anthropic_version` | Claude | опция | числа, флаги, перечисления, имена инструментов из `tools`, версия Vertex/Bedrock |
| `contents`, `systemInstruction` / `system_instruction`, `tools` | Gemini | разговор | видит модель |
| `labels` | Gemini (Vertex) | текст (ключи и значения) | метки биллинга и аудита Vertex: команда, пользователь, проект |
| `generationConfig` / `generation_config` | Gemini | `stopSequences` — текст; `responseSchema`, `responseJsonSchema` (оба написания) — описания; остальное — опция | стоп-строки и описания схемы — текст клиента, прочее — параметры генерации |
| `cachedContent` / `cached_content` | Gemini | идентификатор | имя кеша `cachedContents/…` |
| `modelArmorConfig` / `model_armor_config` | Gemini (Vertex) | идентификаторы | имена шаблонов Model Armor |
| `model`, `toolConfig` / `tool_config`, `safetySettings` / `safety_settings` | Gemini | опция | имя модели, режим вызова функций, пороги безопасности |

Тесты:
- `checkRequestMembers` в `TestRegistryCoversEveryFormat` обходит четыре формата. Для каждого члена Claude и Gemini есть фикстура, иначе тест падает. Член вне реестра читается целиком в каждом формате. 14 новых отказов по форме: metadata.user_id не строка, `container`/`thread` с текстом, labels не из строк, `cachedContent` с текстом или объектом, `generationConfig` не объект, Model Armor с текстом.
- `TestClaudeAndGeminiIdentityMembersStable`: `metadata.user_id` (Claude) и `labels.owner` (Gemini) с e-mail через прокси у провайдера маскированы, маркер одинаков в двух запросах.

Проверки (`-p 1`, `-timeout 40m`):
- `gofmt -l` пуст, `go vet ./...` чисто в корне, engine и console;
- `go test ./...`: engine ok (11 пакетов), console ok (11), корень ok (6).

Ломающие изменения (`docs/configuration.md`, миграция, п. 3):
- найденные правилами значения этих членов и любых неизвестных членов Claude/Gemini уходят маркерами;
- идентификатор с текстом и член неожиданной формы отклоняются (`unsupported_input`).

## Учётные данные для провайдера (`provider_credential`)

Решение координатора: `mcp_servers[].authorization_token` адресован самому провайдеру, как API-ключ в `Authorization`. Интеграционная ветка влита (`9dd0d45`).

**Роль в реестре.** `providerCredentials` (`engine/protocol/credentials.go`) объявляет места учётных данных, которыми провайдер пользуется сам. Член `requestMembers` с такими данными читается правилами, но без них (`exceptCredentials`).

| Формат | Член | Обоснование |
|---|---|---|
| Claude | `mcp_servers[].authorization_token` | токен удалённого MCP-сервера, к которому подключается Anthropic |
| Responses | `tools[type=mcp].authorization`, `tools[type=mcp].headers.*` | OAuth-токен и заголовки удалённого MCP-сервера или коннектора, которые вызывает OpenAI. Все значения заголовков — учётные данные, иначе ключ в `X-Api-Key` прошёл бы как текст |
| Gemini (Vertex) | `tools[].retrieval.externalApi.apiAuth.apiKeyConfig.apiKeyString` (оба написания) | API-ключ внешнего поискового бэкенда (Elasticsearch) для grounding. `apiKeySecret` — имя ресурса Secret Manager, это идентификатор |
| Chat | — | провайдер не вызывает внешних сервисов с учётными данными клиента |

Члены, которые реестр не объявил (например, будущий `headers` у другого типа инструмента), читаются целиком, как и раньше.

**Поведение.**
- Член уходит провайдеру как прислан: правила его не читают, маркера нет.
- Захваченные тела движка (исходный и отправленный запрос) получают `"[provider_credential]"` на месте каждого значения: `capturedStage.addRequest`. В режиме redacted частная проверка видит уже отмеченное тело. Находок по члену нет, потому что его не читают.
- Хост прокси сохраняет тело сам при отказе до движка, при `pass` и для WS-сообщений. Там действует та же отметка: `engine.RedactProviderCredentials`, с форматом или для всех форматов, если формат ещё не известен.
- Учётные данные находятся линейным сканированием ключей верхнего уровня. Ключи с `\u`-экранированием декодируются, полностью разбираются только `mcp_servers` и `tools`. Тело, где учётные данные нельзя найти (не JSON, но упоминает их имена или содержит `\u`), в журнал не сохраняется.
- Политика `provider_credentials: allow | block`: ключ конфигурации прокси и плагина CPA, `engine.PolicySpec.ProviderCredentials`, входит в ревизию политики. `block` — отказ `provider_credential` (HTTP 422, WS 1008). `on_unsupported: pass` его не обходит (`refuse` в `internal/guard/decision.go`).

**Тесты.**
- `TestProviderCredentials` (engine/protocol): поиск во всех форматах, включая экранированный ключ, нестроковое значение и формат «все». Отметка ставится, walker не меняет учётные данные, прочие члены MCP-сервера читаются. Не-JSON тело с именем учётных данных не сохраняется.
- Конформанс `provider_credentials` (теперь 63 сценария): токен, который правила узнают как секрет (`sk-proj-…`), уходит провайдеру без изменений. В захвате originals и redacted его нет, отметка есть, находок по нему нет. `block` отказывает, неизвестное значение политики не компилируется.
- `TestProviderCredentialsReachProviderNotJournal/{allow,block,block_pass}` (прокси, настоящий журнал): Claude и Responses через прокси. Провайдер получает токен как есть (1 и 2 раза), сериализованные записи журнала токена не содержат, исходное тело с отметкой. При `block`, в том числе с `on_unsupported: pass`, ответ 422 `provider_credential`, у провайдера 0 запросов, в журнале `blocked`.
- `TestWebSocketProviderCredentials`: `response.create` с MCP-инструментом по WS, токен у провайдера, в журнале его нет.
- `TestProviderCredentialsPolicy` (config): значение по умолчанию `allow`, неизвестное значение — ошибка.

**Скорость.** Поиск учётных данных на теле 1.6 MiB (корпус code) занимает около 7 мс (≈250 МБ/с), это `json.Valid` и сканирование ключей. Он нужен только при захвате тел или при `block`. Отправленный запрос ищется повторно только тогда, когда в исходном учётные данные были: маскирование меняет текст на маркеры и учётных данных создать не может. Итог — около 7 мс на запрос против примерно 260 мс маскирования того же тела.

**Проверки** (`-p 1`, `-timeout 40m`):
- `gofmt -l` пуст, `go vet ./...` чисто в корне, engine, console и plugins/cliproxy;
- `go test ./...`: engine ok, корень ok, plugins/cliproxy ok;
- console: 10 пакетов ok. `console/store TestMultiprocessCrash` упал один раз (`database operation failed`), отдельно прошёл 3 из 3. Console в этой правке не менялся, это флейк многопроцессного SQLite под нагрузкой.

**Ломающие изменения:**
- токен MCP-сервера Claude, который правило узнавало как секрет, больше не маскируется: раньше он уходил маркером, и MCP-вызов не авторизовался;
- новый ключ `provider_credentials`.

## Не сделано и открытые вопросы

1. ~~`response.interrupt: forward` пропускает сообщение целиком~~ — закрыто W1.
2. ~~Перекрывающиеся ответы закрывают сессию~~ — закрыто W3 (ожидание с `turn_wait`).
3. **События вне ответа** уходят клиенту как есть (W5, задокументировано). Утечки нет, но маркер в таком событии не восстанавливается.
4. ~~1009 не в журнале~~ — закрыто W4.
5. **`Sec-WebSocket-Protocol`** по-прежнему не пересылается провайдеру (так было до S16).
6. **Плагин CPA** (S12/S7) не затронут.
7. ~~`user`, `safety_identifier`, `prompt_cache_key`~~ — закрыто реестром `requestMembers`.
9. ~~Claude и Gemini без верхнеуровневого реестра~~ — закрыто.
10. ~~`mcp_servers.authorization_token` маскируется~~ — закрыто ролью `provider_credential`.
8. **Маркеры в `metadata` ответа** (`response.completed.response.metadata`) не восстанавливаются: walker ответа читает только текст модели.

## Нестабильный TestWebSocketOversizedMessageJournaled

Интеграционная ветка влита (`5b3de82`). Тест падал примерно раз в 20–30 прогонов; на `-count=50` воспроизводится дважды.

**Причина 1 — гонка в обработчике, а не только в тесте.** `forwardMessages` возвращал ошибку направления, которое остановилось первым. Клиентское направление при сообщении больше лимита возвращает `*WebSocketClose{1009, Client}`, но перед возвратом закрывает соединение с сервером. Серверное направление тогда иногда успевает раньше вернуть ошибку закрытого соединения. В итоге `End` релея получал её вместо 1009, и запись «blocked/body_limit» в журнал не попадала (`journal: []` после 5 с).

Исправление: `sessionError` ждёт оба направления и предпочитает решённое закрытие (`*WebSocketClose`). Тест `TestSessionErrorPrefersDecidedClose`.

**Причина 2 — тест.** Прокси перестаёт читать на заголовке кадра и закрывает сессию, а остаток 8 КБ остаётся непрочитанным. Поэтому клиент может получить сброс соединения (`connection reset by peer`) при записи или вместо кадра 1009. Тест принимает оба исхода.

Ожидание записи журнала теперь детерминированное, без опроса хранилища по часам:
- обёртка `notifySink` сигналит о каждом событии, переданном писателю;
- тест ждёт сигнал, затем `Writer.Close` сбрасывает очередь, и только после этого читается хранилище;
- граница в 30 с срабатывает только если записи нет вовсе.

Проверка: со старым `forwardMessages` новый тест зависает на ожидании записи — причина подтверждена.

**Попутно — утечка в тестовом процессе.** Прогон `-count=10 -run '^TestWebSocket'` убивался OOM-killer'ом. Профиль кучи показал, что живы скомпилированные политики всех закрытых прокси: `attackerListener.Accept` в go-mitmproxy никогда не возвращался, а `Proxy.Close` и `Shutdown` не останавливали attacker. Горутина держала прокси, аддоны и правила, примерно 300 МБ живой кучи на проход.

Исправление: listener закрывается (`Accept` возвращает `net.ErrClosed`, поздний коннект закрывается), `Close` и `Shutdown` останавливают и сервер attacker. Тест `TestCloseStopsAttacker`, описано в GUARD-PATCH.md. Живая куча после 1 и 3 проходов — 18–19 МБ (было 352 и 1018 МБ).

Проверки (`-p 1`):
- `go test -count=50 -run '^TestWebSocketOversizedMessageJournaled$' ./internal/guard` — ok;
- `go test -count=10 -run '^TestWebSocket' ./internal/guard` — ok (68 s, RSS 156 МБ);
- `checks.sh`: `gofmt`/`vet` чисто, `go test ./...` ok в engine, console, корне, plugins/cliproxy, acceptance ok, `check-engine-module.sh` ok.
