# План реализации PR 1: JSON-массивы верхнего уровня в `WireFormatJSON` + проброс HTTP/2 Trailers в `third_party/go-mitmproxy`

- **Спецификация:** [01-mitm-json-arrays-and-trailers.md](01-mitm-json-arrays-and-trailers.md)
- **Ветка:** `feat/mitm-json-arrays-and-trailers`
- **Зависимости:** нет (базовая фаза)

---

## 1. Аудит инвариантов и смежных подсистем (что проверено и не ломается)

1. **`ProviderCredentials` / `RedactProviderCredentials` (`engine/internal/protocol/credentials.go`, `engine/events.go:addRequest`, `internal/guard/journal.go:88`):**
   - Для `domain.WireFormatJSON`: `credentialPaths(domain.WireFormatJSON)` возвращает `nil` (`format != ""` и нет в `providerCredentials`), строка 159 сразу возвращает `nil, true`.
   - Для неизвестного формата (`format == ""`, напр. отказ до определения формата или `FormatMismatch`): строка 169 `if p.pos >= len(body) || body[p.pos] != '{' { return nil, true }` — валидный JSON-массив безопасно возвращает `nil, true`. Изменений не требуется.
2. **`maskcore` (`engine/internal/maskcore/`):**
   - **Фрагмент-кеш (`fragment_cache.go`, `protocol/fragments.go:VisitRequestFragments`):** работает только для `WireFormatOpenAIResponses` и `WireFormatClaude` (и проверяет `body[p.pos] != '{'`). Для `WireFormatJSON` всегда возвращает `false, nil` и идёт в `maskDocument`. Не ломается.
   - **Полевой кеш (`field_cache.go`):** ключует поля по `(f.Key, f.Structure, kind, f.Path, f.Text)`. Для строк внутри массива `f.Path` = `/0/msg`, `f.Key` = `""` — идентично `r.document` для объектов. Не ломается.
   - **`literalIndex` (`turn.go:331`):** вызывает `doc.RedactFields(format, ...)` — автоматически покроет все строки массива при генерации алиасов.
   - **`Reveals` / `CaptureRedacted` (`private_copy.go`, `protocol/fields.go:VisitJSON`):** `fieldWalker.walk` уже поддерживает `*jsonArray` (строки 29–34 `fields.go`).
   - **Метрики/тайминги/Coverage:** `turn.Fields`, `protectedFields(turn.Occurrences)`, `budget.Used()` считают поля по `FieldVisitor` и `Occurrence.Path` (`/0/msg`, `/0/nested/0`) — работают штатно.
3. **Прямые обращения к `doc.object` внутри пакета `protocol`:**
   - `registry_test.go:198` (`doc.object.field("contents")`) и `shapes_test.go:199,278,283,311` (`doc.object`) напрямую читают поле `object *jsonObject`. Поэтому `RequestDocument` следует расширить полем `root any`, **сохранив поле `object *jsonObject`** (заполняется для `*jsonObject`, `nil` для `*jsonArray`).

---

## 2. Найденные подводные камни и уточнения к спецификации

### 2.1. `engine/requestmeta.go`: сохранение кода ошибки `CodeUnsupported` (`Reason: "invalid_json"`)
В `engine/exchange.go:427-430`:
```go
meta, err := readMeta(x.format, body)
if err != nil {
    return &Fault{Code: CodeUnsupported, Stage: StageMask, Reason: "invalid_json"}
}
```
Если в `readMeta(JSON, body)` вернуть `requestMeta{}, nil` без валидации, то синтаксически битый JSON пройдёт в `maskDocument` → `PrepareRequestDocument` → `parseJSONSpans`, который вернёт не-`domain.Error` (`errInvalidJSON`), а `coreFault` (`engine/fault.go:110`) превратит его в `CodeInvalidInput` (вместо `CodeUnsupported` с `Reason: "invalid_json"`).

**Решение:** в `readMeta` для `format == JSON` явно проверять, что первый непробельный байт — `{` или `[`, и `json.Valid(body)` (иначе возвращать `requestMeta{}, errMeta`). Тогда битый JSON и примитивы (`"str"`, `42`, `true`, `null`) гарантированно сохраняют `Fault{Code: CodeUnsupported, Stage: StageMask, Reason: "invalid_json"}`.

### 2.2. `engine/evaluate.go`: `EvaluatePrivateCopy` для не-JSON форматов с массивом
В `engine/evaluate.go:339` `ev.document` вызывает `protocol.PrepareRequestDocument(d.Body)`. Для `EvaluatePrivateCopy` (`evaluate.go:580`) `RedactFields` не вызывается — сразу вызывается `maskcore.Reveals` (`VisitJSON`, который принимает массивы).

**Решение:** добавить метод `func (d RequestDocument) IsObject() bool { return d.object != nil }` и в `ev.document` проверять `if err != nil || (d.Format != JSON && !doc.IsObject())` → возвращать `&Fault{Code: CodeUnsupported, Stage: StageEvaluate, Reason: "invalid_document"}`.

### 2.3. `internal/guard/addon.go:304-315`: примитивы JSON на `format: json`
Если для `fl.endpoint.Format == engine.JSON` проверять только `json.Valid(body)`, примитивы (`"secret"`, `42`) пройдут в `engine.Mask` и вернут `reason = "unsupported_input"` вместо `invalid_json`.

**Решение:** проверять `trimmed := bytes.TrimSpace(body); len(trimmed) == 0 || (trimmed[0] != '{' && trimmed[0] != '[') || !json.Valid(body)` → `a.unsupported(f, "invalid_json")`.

### 2.4. Существующие тесты, требующие обновления
1. **`engine/internal/protocol/document_test.go:19-21`:** assert на отклонение массива `["..."]` в `PrepareRequestDocument` заменить на проверку маскирования массива под `WireFormatJSON` + отказ на примитивах и на массиве под LLM-форматами в `RedactFields`.
2. **`engine/conformance_test.go:87-89`:** при добавлении сценария в таблицу `TestConformance` обновить счётчик `len(cases)` (63 → 64) или вынести в отдельную `Test...` функцию.

### 2.5. Подводные камни HTTP/2 Trailers в `third_party/go-mitmproxy/proxy/attacker.go`
Проверено по `golang.org/x/net@v0.62.0/http2/{server,transport}.go` и Go 1.26.10 `net/http`:
1. **Ленивое выделение `proxyRes.Trailer` в `http2.Transport`:** при undeclared HTTP/2 trailers (весь gRPC) `proxyRes.Trailer == nil` до чтения `proxyRes.Body` до `io.EOF`; при pre-declared `Trailer:` оно уже не-`nil` до чтения тела. Поэтому клонируем `Trailer: proxyRes.Trailer.Clone()` при создании `upstreamResp`, а после `io.EOF` вызываем `mergeTrailers(&f.Response.Trailer, proxyRes.Trailer)` без дублирования.
2. **Утечка трейлеров при подмене `f.Response` аддоном (напр. `guard.Addon.abort` → 502):**
   - В буферном пути (`!f.Stream`): вызывать `mergeTrailers` **до** `addon.Response(f)`. Если аддон заменит `f.Response`, его `Trailer` останется чистым.
   - В потоковом пути (`f.Stream == true`): передавать в `reply` callback `lateTrailers` **только если `f.Response == upstreamResp`**.
3. **Порядок `FlushError()` → `http.TrailerPrefix` → возврат из `ServeHTTP`:**
   - В `reply`: сначала `delivery.FlushError()` (сбрасывает начальный `HEADERS` и `DATA`), затем `res.Header().Add(http.TrailerPrefix+http.CanonicalHeaderKey(key), v)` **без** последующего `Flush()`, чтобы `http2.Server` при возврате из `ServeHTTP` отправил финальный `HEADERS` с `END_STREAM` (без пустого `DATA`-фрейма).
4. **Канонизация ключа:** `net/textproto.CanonicalMIMEHeaderKey("Trailer:grpc-status")` не канонизирует суффикс после `':'`. Всегда вызывать `http.TrailerPrefix + http.CanonicalHeaderKey(key)` и пропускать ключи с `len(values) == 0`.
5. **Предварительно объявленные трейлеры (`Trailer:`):** не добавлять `Trailer:` для gRPC (undeclared trailers); объявлять только если `len(proxyRes.Trailer) > 0` ещё **до** чтения тела и ключа нет в `response.Header`.
6. **`TE: trailers`:** проверено, что `attacker.go` и `http2.Transport` его сохраняют без изменений.
7. **Отдельный Go-модуль `third_party/go-mitmproxy`:** `go.work` его не включает, поэтому его тесты нужно запускать отдельной командой `(cd third_party/go-mitmproxy && GOWORK=off go test -race ./...)`.

---

## 3. Пошаговый план изменений по файлам

### Часть A: JSON-массивы верхнего уровня в `WireFormatJSON`

1. **`engine/internal/protocol/request.go`**
   - `RequestDocument`: добавить поле `root any` (сохранить `object *jsonObject`).
   - `PrepareRequestDocument`: принимать `*jsonObject` (заполняя `root` и `object`) и `*jsonArray` (заполняя `root`, `object: nil`); примитивы отклонять с `domain.ErrorCodeInvalidInput`.
   - Добавить `(d RequestDocument) IsObject() bool { return d.object != nil }`.
   - `RedactFields`: для `WireFormatJSON` поддерживать `*jsonObject` (`r.document`) и `*jsonArray` (новый `r.documentArray` через `visitStrings`); для всех остальных форматов требовать `d.object != nil` (иначе `ErrorCodeInvalidInput`).
2. **`engine/internal/protocol/stream_request.go` & `request_responses.go`**
   - В `MaskedStreamSupport` и `ResponsesJSONOutput` в начале: `if d.object == nil { return false[, false] }`.
3. **`engine/requestmeta.go`**
   - В `readMeta`: для `format == JSON` проверять первый непробельный байт (`{` или `[`) и `json.Valid(body)`, иначе возвращать `errMeta`.
4. **`engine/evaluate.go`**
   - В `ev.document`: `if err != nil || (d.Format != JSON && !doc.IsObject())` → `Fault{Code: CodeUnsupported, Stage: StageEvaluate, Reason: "invalid_document"}`.
5. **`engine/exchange.go` & `engine/internal/domain/types.go`**
   - Обновить doc-комментарии `JSON` / `WireFormatJSON` (JSON object or array).
6. **`internal/guard/addon.go`**
   - В `Addon.Request` (строки 304–308): при `fl.endpoint.Format == engine.JSON` проверять `trimmed[0] == '{' || trimmed[0] == '['` и `json.Valid(body)` вместо `json.Unmarshal(body, &meta)`.
7. **`docs/configuration.md` & `docs/engine/contract.md`**
   - Обновить описание формата `json` (объект или массив).

### Часть B: Проброс HTTP/2 Trailers в `third_party/go-mitmproxy`

8. **`third_party/go-mitmproxy/proxy/flow.go`**
   - Добавить `Trailer http.Header` (`json:"trailer,omitempty"`) в `type Response struct`.
9. **`third_party/go-mitmproxy/proxy/attacker.go`**
   - Добавить приватный хелпер `mergeTrailers(dst *http.Header, src http.Header)`.
   - Расширить `reply(response *Response, body io.Reader, announced []string, lateTrailers func() http.Header)`:
     - объявление `announced` до `WriteHeader` (если отсутствуют в `response.Header`);
     - после записи тела и `delivery.FlushError()` — вызов `lateTrailers` (если задан) и запись `res.Header().Add(http.TrailerPrefix+http.CanonicalHeaderKey(k), v)` без последующего `Flush()`.
   - Локальные ответы аддонов вызывают `reply(f.Response, nil, nil, nil)` (поддержка `f.Response.Trailer` для PR 3/PR 4).
   - При создании `upstreamResp`: собрать отсортированные `announcedTrailers` (если `len(proxyRes.Trailer) > 0`), склонировать `Trailer: proxyRes.Trailer.Clone()`.
   - В буферном пути (`!f.Stream`): вызвать `mergeTrailers(&f.Response.Trailer, proxyRes.Trailer)` **до** `addon.Response(f)`.
   - В финальном `reply`: передавать `announced` и (при `f.Stream`) `lateTrailers` **только если `f.Response == upstreamResp`**.

---

## 4. Матрица тестов

1. **`engine/internal/protocol/document_test.go`:**
   - Объект (регрессия), массив объектов `[{"msg":"...","nested":["..."],"@@":"key"}]` (пути `/0/msg`, `/0/nested/0`, ключи не трогаются), массив массивов `[["..."],"..."]`, пустой `[]`.
   - Примитивы (`"..."`, `42`, `true`, `false`, `null`) → `ErrorCodeInvalidInput`.
   - Массив под `OpenAIChat` / `OpenAIResponses` / `Claude` / `Gemini` → `ErrorCodeInvalidInput`.
   - `MaskedStreamSupport` и `ResponsesJSONOutput` на массиве → `false` без паник.
2. **`engine/conformance_test.go`:**
   - `Format: engine.JSON, Operation: engine.Store` с массивом объектов в `MaskMode`, `RedactMode`, `ObserveMode`, пустой `[]`, битый `[` и примитив (`CodeUnsupported`, `invalid_json`), массив на LLM-форматах (`CodeUnsupported`), `EvaluatePrivateCopy` с массивом под `OpenAIChat` (`CodeUnsupported`).
3. **`internal/guard/addon_test.go` & E2E (`proxy_e2e_test.go` / `s19_e2e_test.go`):**
   - MITM-прогон `format: json, operation: store` с массивом `[{"error":"..."}]` → апстрим получает валидный замаскированный JSON-массив; `[]` → clean; `[{` и `"str"` → `422 invalid_json`, апстрим 0 запросов.
4. **`third_party/go-mitmproxy/proxy/trailers_test.go` (новый, реальный HTTP/2 over TLS через MITM):**
   - Буферный HTTP/2 gRPC-ответ (`Grpc-Status: 0`, `Grpc-Message: ok`).
   - Потоковый HTTP/2 ответ (`> StreamLargeBodies` и `f.Stream = true`) с трейлерами после `io.EOF`.
   - Trailers-only gRPC-ответ (пустое тело + `Grpc-Status: 14` в headers и в trailers).
   - Локальный ответ аддона (`Requestheaders` / `Request`) с `f.Response.Trailer` (с телом и с `Body: nil`), апстрим не вызывается.
   - Сохранение `TE: trailers` на апстриме.
   - Подмена ответа аддоном (`abort` → 502) не утекает апстримными трейлерами.
   - Предварительно объявленные трейлеры (`Trailer: X-Checksum`) по HTTP/2 и HTTP/1.1 без дублирования.

---

## 5. Команды верификации

```bash
go test -race ./engine/... ./internal/guard/...
(cd third_party/go-mitmproxy && GOWORK=off go test -race ./...)
go test ./...
# Запускать после коммита изменений в engine/:
scripts/check-engine-module.sh
```
