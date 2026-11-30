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

## Не сделано и открытые вопросы

1. **`response.interrupt: forward`** пропускает сообщение целиком. Решение о том, что в нём нет модельного текста, принято в YAML, и содержимое сообщения не проверяется. Если такой гарантии мало, нужно действие «пропустить, только если других членов нет» или отказ (тогда отмена в Codex закроет сессию).
2. **Перекрывающиеся ответы.** Протокол отвечает на одно сообщение за раз. Сообщение `mask` до конца предыдущего ответа получает отказ `websocket_overlapping_message`. Codex так не делает, но клиент, который шлёт `response.create` до `response.completed`, потеряет сессию.
3. **События вне ответа** (сервер прислал событие, пока ни один обмен не открыт) уходят клиенту как есть. Утечки нет, но маркер в таком событии не восстанавливается.
4. **Сообщение больше `max_body_bytes`** закрывает сессию кодом 1009, но в журнал не попадает: обработчик go-mitmproxy отказывает до релея.
5. **`Sec-WebSocket-Protocol`** по-прежнему не пересылается провайдеру (так было до S16). Если провайдеру нужен подпротокол, это отдельная правка.
6. **Плагин CPA** (S12/S7) не затронут. Там WebSocket Responses идёт через обычные интерсепторы CPA.
