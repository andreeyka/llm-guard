# PR 1: Техдолг MITM и `WireFormatJSON` (JSON-массивы верхнего уровня + HTTP/2 Trailers)

- **Ветка (рекомендуемая):** `feat/mitm-json-arrays-and-trailers`
- **Зависимости:** нет (базовая фаза)
- **Затрагиваемые модули:** `engine`, `internal/guard`, `third_party/go-mitmproxy`, `docs/configuration.md`, `docs/engine/contract.md`

---

## 1. Поддержка JSON-массивов верхнего уровня в `WireFormatJSON`

### 1.1. Проблема
Сейчас `format: json` (`engine.JSON` / `domain.WireFormatJSON`) принимает только JSON-объект `{...}` на верхнем уровне:
1. `engine/internal/protocol/request.go`: `PrepareRequestDocument` приводит корень `parseJSONSpans(body)` исключительно к `*jsonObject` и отклоняет `*jsonArray` с `ErrorCodeInvalidInput`.
2. `engine/requestmeta.go`: `readMeta(format, body)` вызывает `topLevel(body, ...)` для всех форматов, включая `engine.JSON`, что падает на массиве с `invalid_json`.
3. `internal/guard/addon.go`: перед вызовом движка выполняется `json.Unmarshal(body, &meta)` в структуру `inputMeta`, что отклоняет массив с `422 invalid_json` ещё до вызова `engine.Mask`.

Из-за этого не работают пакетные JSON-телеметрии с массивом на верхнем уровне (например, Datadog HTTP Logs `[{"message": "..."}]` и JSPB-подобные батчи).

### 1.2. Требуемые изменения

#### `engine/internal/protocol/request.go`
- Изменить `RequestDocument`: хранить `root any` (вместе с `*jsonObject` для быстрого доступа в модельных протоколах, либо через метод `d.object()`):
  - `PrepareRequestDocument(body []byte)` допускает в корне `*jsonObject` **или** `*jsonArray`.
  - Голые JSON-примитивы (`"str"`, `123`, `true`, `false`, `null`) по-прежнему отклоняются с `domain.ErrorCodeInvalidInput`.
- В `RequestDocument.RedactFields(format domain.WireFormat, visit FieldVisitor)`:
  - Для `domain.WireFormatJSON`:
    - если корень `*jsonObject` — поведение не меняется (`r.document(o.fields)` — обход всех строковых значений, ключи не читаются);
    - если корень `*jsonArray` — обойти элементы через уже существующий `visitStrings(a, ...)` (в `engine/internal/protocol/fields.go:281`), передавая `n.location.pointer()` (`/0/...`, `/1/...`).
  - Для всех остальных форматов (`openai-chat`, `openai-responses`, `claude`, `gemini`): если корень не `*jsonObject`, возвращать `domain.ErrorCodeInvalidInput` (строго fail-closed).
- В `RequestDocument.MaskedStreamSupport` / `ResponsesJSONOutput` (вызываются только для восстанавливаемых LLM-форматов): при отсутствии `*jsonObject` безопасно возвращать `false`.

#### `engine/requestmeta.go` и `engine/exchange.go`
- В `readMeta(format Format, body []byte)`:
  - Если `format == JSON`, не пытаться разбирать `topLevel` объекта — сразу проверять корректность синтаксиса (или вернуть пустую `requestMeta{}, nil`, т. к. `PrepareRequestDocument` далее полностью провалидирует JSON; важно лишь сохранить тот же код ошибки `invalid_json` при синтаксически битом JSON).
  - Убедиться, что `engine.JSON` по-прежнему никогда не допускает `Generate` или `Complete` (`exchange.go:169`).
- Обновить комментарий к `engine.JSON` в `engine/exchange.go`, `engine/internal/domain/types.go` и описание `format: json` в `docs/configuration.md` и `docs/engine/contract.md`: теперь принимается JSON-объект **или** JSON-массив.

#### `internal/guard/addon.go`
- В `Addon.Request(f *proxy.Flow)` (`addon.go:304-315`):
  - Если `fl.endpoint.Format == engine.JSON`: проверять валидность JSON через `json.Valid(body)` (при ошибке — `a.unsupported(f, "invalid_json")`), не выполняя `json.Unmarshal(body, &meta)` в структуру `inputMeta`.
  - Для остальных форматов и `format: auto` поведение `json.Unmarshal(body, &meta)` не меняется.

### 1.3. Тесты (часть 1)
- `engine/internal/protocol/document_test.go`:
  - Массив объектов: `[{"msg":"<secret>","nested":["<secret>"]}]` → все строки замаскированы, ключи не тронуты, пути `/0/msg`, `/0/nested/0`.
  - Массив массивов и пустой массив `[]` → валидно, `[]` проходит без правок (`clean`).
  - JSON-примитивы (`"secret"`, `42`, `true`, `null`) → `ErrorCodeInvalidInput`.
  - Массив `[{"role":"user","content":"hi"}]` для `WireFormatOpenAIChat`, `WireFormatOpenAIResponses`, `WireFormatClaude`, `WireFormatGemini` → `ErrorCodeInvalidInput`.
- `engine/conformance_test.go`: прогон `Exchange.Mask` с `Format: engine.JSON, Operation: engine.Store` для массива объектов (режимы `mask`, `redact`, `observe`).
- `internal/guard/addon_test.go` / `proxy_e2e_test.go`: e2e-запрос через MITM на `format: json, operation: store` с телом-массивом `[{"error":"token <secret>"}]` → маскируется и доходит до апстрима как валидный JSON-массив.

---

## 2. Проброс HTTP/2 Trailers в `third_party/go-mitmproxy` (фикс gRPC)

### 2.1. Проблема
В `third_party/go-mitmproxy`:
- В `proxy/flow.go` у `Response` отсутствует поле `Trailer http.Header`.
- В `proxy/attacker.go` (`reply(...)` и `attack(...)`) нигде не читается `proxyRes.Trailer` и не записывается в `http.ResponseWriter`.
- В gRPC статус вызова (`Grpc-Status`, `Grpc-Message`, `Grpc-Status-Details-Bin`) передаётся исключительно в HTTP/2 Trailers (кадр `HEADERS` с флагом `END_STREAM` после тела). В результате любой gRPC-запрос (включая `otlp-grpc` и Google gRPC), проходящий через MITM-перехват (даже для хостов вне каталога!), обрывается на клиенте ошибкой отсутствующего `grpc-status`.

### 2.2. Требуемые изменения

#### `third_party/go-mitmproxy/proxy/flow.go`
- В `type Response struct` добавить поле:
  ```go
  Trailer http.Header
  ```

#### `third_party/go-mitmproxy/proxy/attacker.go`
- В `attack(...)`:
  - После `proxyRes, err = ...` инициализировать `f.Response.Trailer = proxyRes.Trailer`.
  - Сохранить поддержку предварительно объявленных трейлеров (HTTP/1.1 `Trailer:` header и HTTP/2 trailers):
    - До `res.WriteHeader(response.StatusCode)` в `reply(...)`: если у `response.Trailer` есть предварительно объявленные ключи (как в `net/http`, когда апстрим прислал заголовок `Trailer: ...`), оставить объявление, **а после** полного чтения и копирования тела (`body`, `response.BodyReader`, `response.Body`) скопировать все пары из `response.Trailer` (включая появившиеся после `io.EOF` от `proxyRes.Body`!) в `res.Header()` с префиксом `http.TrailerPrefix`:
      ```go
      for key, values := range response.Trailer {
          for _, v := range values {
              res.Header().Add(http.TrailerPrefix+key, v)
          }
      }
      ```
    - **Важный нюанс порядка вызовов в `net/http` / `x/net/http2`:**
      - `res.Header().Add(http.TrailerPrefix+key, v)` должен вызываться **после** записи всего тела, но **до** возврата из `ServeHTTP` и **без** преждевременного `Flush` после трейлеров, чтобы `http2` корректно отправил финальный `HEADERS` frame с `END_STREAM`.
      - Если `response.Trailer` не пуст, проверить, что `delivery.FlushError()` перед записью трейлеров сбрасывает данные тела, а `http2.Server` дописывает трейлеры при завершении обработчика (проверить в тесте с реальным `http2.Transport`!).
  - В буферном пути (`!f.Stream`): к моменту вызова `reply(f.Response, resBody)` тело `proxyRes.Body` уже прочитано до `EOF`, поэтому `proxyRes.Trailer` уже заполнен; присвоить `f.Response.Trailer = proxyRes.Trailer` **после** `ReaderToBuffer` (либо использовать ту же карту, которую `net/http` заполняет in-place — но лучше переприсвоить после чтения, т. к. `http2.Transport` может инициализировать `proxyRes.Trailer` лениво при получении trailer-фрейма!).
  - В потоковом пути (`f.Stream == true`, например, при `StreamLargeBodies` или потоковом ответе): `proxyRes.Trailer` заполняется только **после** того, как `copyResponseStream(delivery, body)` дочитает `proxyRes.Body` до `io.EOF`. Поэтому в `reply(...)` нужно читать `proxyRes.Trailer` (или переданный callback `trailers func() http.Header` / объединение `response.Trailer` и `proxyRes.Trailer`) **после** `copyResponseStream`!
  - Проверить заголовки запроса при проксировании по HTTP/2: `TE: trailers` (обязательный для gRPC) должен доходить до апстрима (`http2.Transport` пропускает `TE: trailers`, но нужно убедиться, что `attacker.go` его не удаляет).
  - Также поддержать локально сгенерированный аддоном ответ с `f.Response.Trailer != nil` (потребуется в PR 4 для gRPC sinkhole с `Grpc-Status: 0`!).
  - При `Content-Type` начинающемся с `application/grpc`: убедиться, что буферный путь для непрофильных gRPC-запросов не портит заголовки/трейлеры и работает с пустым телом ответа (например, trailers-only gRPC error: HTTP `200`, `Content-Type: application/grpc`, пустое тело, `Grpc-Status: 7` в заголовках или трейлерах).

### 2.3. Тесты (часть 2)
- Новый файл `third_party/go-mitmproxy/proxy/trailers_test.go`:
  1. **Буферный HTTP/2 ответ с трейлерами:** апстрим HTTP/2 шлёт `Content-Type: application/grpc`, тело + трейлеры `Grpc-Status: 0`, `Grpc-Message: ok`. Клиент через MITM проверяет тело и `resp.Trailer.Get("Grpc-Status") == "0"`.
  2. **Потоковый HTTP/2 ответ с трейлерами** (превышающий `StreamLargeBodies` или при `f.Stream = true`): клиент получает всё тело и трейлеры после `io.EOF`.
  3. **Trailers-only gRPC-ответ** (пустое тело + `Grpc-Status: 14` в заголовках/трейлерах).
  4. **Локальный ответ аддона с `f.Response.Trailer`:** аддон перехватывает запрос в `Requestheaders` и выставляет `f.Response = &Response{StatusCode: 200, Header: ..., Body: ..., Trailer: http.Header{"Grpc-Status": {"0"}}}` → клиент получает HTTP 200, тело и трейлер `Grpc-Status: 0`.
  5. Проверка сохранения `TE: trailers` на стороне апстрима.

---

## 3. Верификация и критерии приёмки PR 1

```bash
go test ./engine/... ./internal/guard/... ./third_party/go-mitmproxy/...
scripts/check-engine-module.sh
```

- [ ] Все существующие тесты проходят без регрессий.
- [ ] `scripts/check-engine-module.sh` зелёный (0 новых зависимостей в `engine/go.mod`).
- [ ] JSON-массивы верхнего уровня маскируются в `format: json` и отклоняются в LLM-форматах.
- [ ] HTTP/2 Trailers (`Grpc-Status`, `Grpc-Message`) доходят через MITM в буферном, потоковом и локальном (addon) режимах.
