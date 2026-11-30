# S16: рецензия маскирования WebSocket и изоляции по учётным данным (Claude)

Дата: 2026-11-30. Объект: интеграционная ветка в `spiderfish`, коммит `ab34b6b`, в неё влиты `andreeyka/s16-websocket` и `andreeyka/s11-proxy` (`c71e090`). Код не менялся. Пробы лежат во внешнем overlay `/home/user/llmguard-research/s16-review-claude/` (`probe_test.go`, `overlay.json`), лог `probe.log`.

```sh
GOCACHE=/home/user/llmguard-research/gocache-shared \
  go test -p 1 -overlay /home/user/llmguard-research/s16-review-claude/overlay.json ./internal/guard \
  -run TestClaudeS16Probes -v -count=1 -timeout 20m      # PASS, 0.9 s
```

Условия: настоящий прокси, `ws` через CONNECT, провайдер — эхо-сервер Responses WebSocket из `websocket_session_test.go`, заводская конфигурация `{}` (`block`), канарейка — e-mail.

```
PROBE control create             close=0    "answered"            provider_msgs=1 canary_in_clear=false
PROBE interrupt with text        close=0    "answered"            provider_msgs=1 canary_in_clear=true
PROBE nested response object     close=1008 "unsupported_stream"  provider_msgs=0 canary_in_clear=false
PROBE metadata member            close=0    "answered"            provider_msgs=1 canary_in_clear=true
PROBE prompt variables           close=1008 "unsupported_stream"  provider_msgs=0
PROBE duplicate input            close=1008 "unsupported_input"   provider_msgs=0
PROBE invalid utf8 in input      close=1008 "unsupported_input"   provider_msgs=0
PROBE escaped type key           close=0    "answered"            provider_msgs=1 canary_in_clear=false
PROBE unknown item type          close=1008 "unsupported_stream"  provider_msgs=0
PROBE append first in session    close=0    "answered"            provider_msgs=1 canary_in_clear=false
PROBE previous id unknown        close=1008 "missing_parent"      provider_msgs=0
PROBE no-credential continuation close=1008 "backend_required"
PROBE no-credential append       close=1008 "backend_required"
```

## Вердикт

Блокеров нет при условии, что W1 исправят до выпуска WebSocket-маскирования. W1 — единственный путь, где текст уходит провайдеру в открытом виде через событие, которое реестр считает «без текста».
- Маскирование `response.create`, разрез маркера между событиями, `Finish` на событии конца, отказы на неизвестные, бинарные и непрочитанные сообщения, отсутствие сжатия, изоляция продолжений по учётным данным — подтверждены пробами и чтением кода.
- `metadata` в открытом виде (W2) — общее поведение HTTP и WS, его нужно решить на уровне политики полей, а не в S16.

## Находки

| ID | Важность | file:line | Суть | Предложение |
|---|---|---|---|---|
| W1 | **важно (блокер для выпуска WS)** | `internal/guard/websocket.go:79-80`; `console/endpoints/builtin.yaml:51` (`response.interrupt: forward`) | `forward` отправляет сообщение целиком, без проверки содержимого. `{"type":"response.interrupt","input":"…канарейка…","note":"…"}` дошло до провайдера в открытом виде (проба). Утверждение «не несёт текста модели» нигде не проверяется, а любые лишние члены уходят как есть. Честный клиент так не пишет, но это обход принципа «неизвестное — отказ», и пройти может что угодно с этим типом | Для `forward`-событий в реестре задать **схему-allowlist** членов (например, `response.interrupt: {forward: [type, event_id, response_id]}` с типами-скалярами); всё остальное — `websocket_unknown_message` под `on_unsupported`. Это декларативно и соответствует принципу реестров. Регрессия — моя проба |
| W2 | важно (сквозное, не S16) | `internal/guard/websocket.go:157` → обход полей Responses в движке | `metadata` в `response.create` (и в HTTP POST тоже) уходит провайдеру в открытом виде: обход полей маскирует только видимое модели (`input`, `instructions`, описания инструментов). Провайдер хранит `metadata`, и её видно в дашборде. То же касается `user`, `safety_identifier`, `prompt_cache_key`. Решение «маскируем только видимое модели» сознательное, но в документации не названо | Решение владельца. Либо реестр полей «уходит провайдеру, но не модели» (маскировать как текст или отказывать при находке), либо явная строка в документации, что эти поля не защищены |
| W3 | важно (функционально) | `internal/guard/websocket.go:137-141` (`websocket_overlapping_message`) | Перекрывающийся `response.create` под `block` закрывает сессию. Типичный сценарий Codex: interrupt и сразу новый запрос. `response.interrupt` уходит, но новый `response.create` приходит раньше, чем провайдер прислал конец прерванного ответа (`response.incomplete`/`failed`), и сессия рвётся. Утечки нет: отказ без отправки | Не закрывать, а **ждать** окончания текущего хода: поток клиента и так последовательный, достаточно `sync.Cond` по `s.turn == nil` с ограничением по времени (например, `StreamIdleTimeout`) и отказом по таймауту. Тест: interrupt + create подряд |
| W4 | мелочь | `third_party/go-mitmproxy/proxy/websocket.go:207-209` (`ErrReadLimit` → 1009 до relay) | Сообщение больше `max_body_bytes` закрывает сессию до вызова relay, поэтому журнал отказа не пишется. Это единственный отказ без записи; в HTTP `body_limit` журналируется | Вызывать у relay `Refused(reason)` (или отдать `message_too_big` в `End` с отдельной записью `blocked/body_limit`). Отказ полезно видеть оператору |
| W5 | мелочь | `internal/guard/websocket.go:185-191` | События сервера вне хода (до первого `response.create` или после конца) проходят клиенту как есть, без восстановления. Утечки нет (направление к клиенту), но маркер в таком событии (например, `error` с эхом входа) клиент увидит как маркер | Задокументировать; при желании прогонять одиночные события через `Restore` с историей сессии |
| W6 | мелочь | `console/endpoints/builtin.yaml:41-55` | Под `on_unsupported: pass` отказанное сообщение уходит как есть (`refused` → `send`), включая `response.create` с неподдерживаемой формой. Это явная политика pass, но для WS её цена выше: одна сессия — много ходов | Отметить в документации S16, что `pass` для WS пропускает целые ходы без маскирования |

## Ответы на вопросы задания

| # | Пункт | Ответ |
|---|---|---|
| 1 | Маскирование клиентских событий | `response.create` и `response.append` маскируются до отправки (Begin, Mask, StartStream, затем `send(res.Body)`, `websocket.go:143-174`). Неизвестный тип, отсутствующий или повторный `type` (в том числе с другим регистром), бинарные данные, не-JSON, вложенный `response:{…}`, `prompt.variables`, неизвестный тип item, дубликат `input`, невалидный UTF-8 — отказ с закрытием 1008, провайдер не получил ни байта. Фрагменты склеивает gorilla до relay. Сжатие не согласуется ни с одной стороной (`Sec-WebSocket-Extensions` отбрасывается, `EnableCompression:false`), кадр с RSV1 даёт ошибку протокола. Исключения — W1 и W2 |
| 2 | Восстановление через Stream | Каждое событие ответа идёт через `Push`; разрез маркера между событиями проверен тестом автора (дельты по 5 байт). Событие из `end` вызывает `Finish(CleanEOF)`, после чего `Exchange.Finish` публикует историю. Небинарное или пустое событие приводит к `Finish(UpstreamFailure)`: удержанное отдаётся как байты апстрима (PassUpstream), потом сообщение. `acceptStream=false` закрывает сессию 1011 без вывода |
| 3 | Изоляция | Scope строится из заголовков handshake по политике `credentials:`. Без учётных данных `previous_response_id` и `response.append` после ответа дают `backend_required` (проба). Неизвестный `previous_response_id` даёт `missing_parent`. `append` после непрочитанного ответа (`lost`) отказывает (`websocket.go:145-149`, тест автора). Разные учётные данные не видят историю друг друга (`TestWebSocketCredentialsIsolateHistory`) |
| 4 | Открытые вопросы | interrupt: **да**, схема нужна (W1). Перекрытие: закрывать неприемлемо для interrupt-сценария, лучше ждать (W3). 1009: запись в журнал нужна, мелочь (W4) |
| 5 | WSS в CONNECT и патч relay | Все WS-upgrade (туннель и absolute-form) проходят через `webSocketHandler.serve`: `Requestheaders` аддонов, затем `WebSocketRelayer`. Без relay — прежний путь upstream. Цель апстрима — `req.Host`, а после `196de94` `Host` обязан совпадать с целью туннеля. Управляющие кадры relay не пересылает (ping/pong отвечаются на месте, close к провайдеру — нормальный, без текста причины клиента). Патч минимален (интерфейс из 4 методов, `pump`, `serve`); обхода я не нашёл. Не проверено запуском: WSS с HTTP/2 extended CONNECT (RFC 8441) — upgrader HTTP/1-only, при h2 ALPN такой путь, вероятно, просто не работает |
