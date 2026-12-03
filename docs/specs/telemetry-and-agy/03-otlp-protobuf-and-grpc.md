# PR 3: Маскирование OTLP Protobuf (`application/x-protobuf`) и unary OTLP/gRPC

- **Ветка (рекомендуемая):** `feat/otlp-protobuf-and-grpc`
- **Зависимости:** PR 1 (`go-mitmproxy` HTTP/2 Trailers для gRPC; `WireFormatJSON` массивы)
- **Затрагиваемые модули:** `engine`, `internal/guard`, `console/endpoints`, `testdata/providers/`, `docs/configuration.md`, `docs/engine/contract.md`

---

## 1. Проблема и цель

1. **Codex CLI** по умолчанию отправляет встроенный OTLP на `https://ab.chatgpt.com/otlp/v1/{metrics,traces,logs}` в бинарном формате **`application/x-protobuf`** → сейчас прокси отклоняет его с `422 unsupported_media_type`.
2. **Claude Code** (`CLAUDE_CODE_ENABLE_TELEMETRY=1`, `OTEL_LOG_USER_PROMPTS=1`), **Codex CLI** (`[otel]`, `log_user_prompt = true`) и **AGY** (через GCP `telemetry.googleapis.com` или хуки) отправляют телеметрию по OTLP/HTTP (`application/x-protobuf`, `application/json`) и OTLP/gRPC (`application/grpc`). При включённом логировании промптов туда уходят **сырые промпты и ответы**.
3. `engine` должен остаться без внешних protobuf-зависимостей (`scripts/check-engine-module.sh`).

**Цель PR 3:**
- Реализовать в `engine` компактный zero-dep schema-aware wire-парсер/реврайтер **OTLP v1 Protobuf** для Logs, Metrics и Traces с теми же гарантиями `WorkBudget`, `Coverage.Complete` и каноническими JSON-pointer путями, что и у OTLP JSON.
- Добавить разбор **unary gRPC-фрейминга** (5-байтовый префикс + `grpc-encoding: gzip/deflate`) в `internal/guard`.
- Обновить `builtin.yaml` (`ab.chatgpt.com`, `statsig.anthropic.com`, `telemetry.googleapis.com`) и добавить шаблон `endpoints.d/telemetry.example.yaml`.

---

## 2. Детальный дизайн: `engine` (OTLP v1 Protobuf, 0 новых зависимостей)

### 2.1. Публичный API движка (`engine/exchange.go`, `engine/internal/domain/types.go`)
- Новые константы `engine.Format` (и соответствующие `domain.WireFormat`):
  - `OTLPLogs Format = "otlp-logs"`
  - `OTLPMetrics Format = "otlp-metrics"`
  - `OTLPTraces Format = "otlp-traces"`
- Инвариант операций: все три формата допускают **только** невосстанавливаемые операции (`operation: store`; `r.Format.isOTLP() && r.Operation.restored()` отклоняется в `Begin` и при загрузке каталога `console/endpoints`).
- В `engine.Document` добавить опциональное поле:
  ```go
  // MediaType selects the wire encoding for formats that carry more than one
  // (OTLP accepts application/json and application/x-protobuf). Empty means JSON.
  MediaType string
  ```
- **Диспетчеризация внутри `Exchange.mask`:**
  - Если `x.format` — `otlp-*` и `MediaType` пустой / `application/json` / `*+json`: используется существующий JSON-обход (`WireFormatJSON`), тело должно быть валидным JSON-объектом.
  - Если `x.format` — `otlp-*` и `MediaType == "application/x-protobuf"`:
    - `readMeta` пропускается (не пытается читать JSON).
    - `ProviderCredentials` для `otlp-*` возвращает `nil, true` (нет provider credentials).
    - Вызывается `protocol.RedactOTLPProtobuf(wf, body, visit)`.
  - Если `x.format` — НЕ `otlp-*` и `MediaType != ""` (не JSON): отказ `CodeInvalidInput`.
- **Захват тела в событиях/журнале (`x.capture`):**
  - Бинарный protobuf не является читаемым UTF-8 текстом для поля `journal.Body.Text`.
  - Для `MediaType == "application/x-protobuf"` в `capturedStage`: **измерять размер** (`measure(len(body))`), но не записывать сырые бинарные байты в текстовое поле тела (либо не сохранять `Text`, оставляя `Available: false`, while keeping `Findings` / `Hits` с путями и зашифрованными оригиналами/заменами полностью рабочими!). Зафиксировать это поведение в `docs/engine/contract.md`.

### 2.2. Wire-парсер и реврайтер (`engine/internal/protocol/otlp_proto.go`, `otlp_schema.go`)

#### Протокол Protobuf Wire Format
Реализуются стандартные операции без сторонних библиотек (~200 строк):
- Чтение/запись `varint` (до 10 байт, защита от overflow и усечённых varint).
- Тег поля: `fieldNum = tag >> 3`, `wireType = tag & 7`. `fieldNum == 0` → `ErrorCodeInvalidInput`.
- Wire types:
  - `0` (Varint) — 1..10 байт.
  - `1` (64-bit / I64) — ровно 8 байт.
  - `2` (Length-delimited / LEN) — varint длины `n` + ровно `n` байт (проверка `n <= remaining`).
  - `5` (32-bit / I32) — ровно 4 байта.
  - `3`, `4` (deprecated SGROUP/EGROUP) и `6`, `7` — немедленный отказ `ErrorCodeInvalidInput`.
- При изменении любой строки внутри вложенного сообщения длина родительского LEN-поля рекурсивно пересчитывается и кодируется минимальным varint. Если внутри сообщения правок не было — исходный срез байт копируется без переаллокаций.

#### Таблица схемы OTLP v1 (`opentelemetry-proto` v1.x)

Каждое сообщение описывается декларативной таблицей полей: `fieldNum → {name, kind, targetMsg}`:
- `kindString` — маскируемая UTF-8 строка (`utf8.Valid` обязательна, иначе `ErrorCodeInvalidInput`), прогоняется через `visit(Field{Path, Text})`.
- `kindImmutableString` — строка-ключ/идентификатор (например, `KeyValue.key`, `schema_url`): проверяется через `immutableText` / не переписывается (или читается в зависимости от политики; для `KeyValue.key` — оставляем ключом как в `WireFormatJSON`, чтобы не ломать имена атрибутов вроде `user.email`, но проверяем валидный UTF-8).
- `kindMessage` — вложенное сообщение (рекурсивный обход с увеличением `depth`, лимит `maxProtoDepth = 64`).
- `kindScalar` — числа, bool, enum (`varint`, `I32`, `I64`, packed repeated scalars) — копируются без изменений.
- `kindOpaqueID` — фиксированные бинарные ID (строго ограничены известными полями: `trace_id` [16 байт], `span_id` [8 байт], `parent_span_id` [8 байт]) — копируются без изменений.
- `kindForbiddenBytes` — `AnyValue.bytes_value` (field 7): если длина > 0 → отказ `ErrorCodeUnsupportedInput` (нечитаемый бинарный payload может скрывать текст).

**Реестр сообщений OTLP v1 (сверять номера полей по официальным `.proto` файлам `opentelemetry/proto/*/v1/*.proto`):**

1. **`common/v1/common.proto`:**
   - `KeyValue`: `1: key (immutableString)`, `2: value (AnyValue)`
   - `AnyValue`: `1: string_value (string — MASKED)`, `2: bool_value (scalar)`, `3: int_value (scalar)`, `4: double_value (scalar)`, `5: array_value (ArrayValue)`, `6: kvlist_value (KeyValueList)`, `7: bytes_value (forbiddenBytes)`
   - `ArrayValue`: `1: values (repeated AnyValue)`
   - `KeyValueList`: `1: values (repeated KeyValue)`
   - `InstrumentationScope`: `1: name (string)`, `2: version (string)`, `3: attributes (repeated KeyValue)`, `4: dropped_attributes_count (scalar)`
   - `EntityRef` (OTLP 1.5+): `1: schema_url (immutableString)`, `2: type (immutableString)`, `3: id_keys (repeated immutableString)`, `4: description_keys (repeated immutableString)`
2. **`resource/v1/resource.proto`:**
   - `Resource`: `1: attributes (repeated KeyValue)`, `2: dropped_attributes_count (scalar)`, `3: entity_refs (repeated EntityRef)`
3. **`logs/v1/logs.proto` & `collector/logs/v1/logs_service.proto`:**
   - `ExportLogsServiceRequest`: `1: resource_logs (repeated ResourceLogs)`
   - `ResourceLogs`: `1: resource (Resource)`, `2: scope_logs (repeated ScopeLogs)`, `3: schema_url (immutableString)`
   - `ScopeLogs`: `1: scope (InstrumentationScope)`, `2: log_records (repeated LogRecord)`, `3: schema_url (immutableString)`
   - `LogRecord`: `1: time_unix_nano (scalar)`, `2: severity_number (scalar)`, `3: severity_text (string)`, `5: body (AnyValue)`, `6: attributes (repeated KeyValue)`, `7: dropped_attributes_count (scalar)`, `8: flags (scalar)`, `9: trace_id (opaqueID)`, `10: span_id (opaqueID)`, `11: observed_time_unix_nano (scalar)`, `12: event_name (string)`
4. **`trace/v1/trace.proto` & `collector/trace/v1/trace_service.proto`:**
   - `ExportTraceServiceRequest`: `1: resource_spans (repeated ResourceSpans)`
   - `ResourceSpans`: `1: resource (Resource)`, `2: scope_spans (repeated ScopeSpans)`, `3: schema_url (immutableString)`
   - `ScopeSpans`: `1: scope (InstrumentationScope)`, `2: spans (repeated Span)`, `3: schema_url (immutableString)`
   - `Span`: `1: trace_id (opaqueID)`, `2: span_id (opaqueID)`, `3: trace_state (string)`, `4: parent_span_id (opaqueID)`, `5: name (string)`, `6: kind (scalar)`, `7: start_time_unix_nano (scalar)`, `8: end_time_unix_nano (scalar)`, `9: attributes (repeated KeyValue)`, `10: dropped_attributes_count (scalar)`, `11: events (repeated Event)`, `12: dropped_events_count (scalar)`, `13: links (repeated Link)`, `14: dropped_links_count (scalar)`, `15: status (Status)`, `16: flags (scalar)`
   - `Span.Event`: `1: time_unix_nano (scalar)`, `2: name (string)`, `3: attributes (repeated KeyValue)`, `4: dropped_attributes_count (scalar)`
   - `Span.Link`: `1: trace_id (opaqueID)`, `2: span_id (opaqueID)`, `3: trace_state (string)`, `4: attributes (repeated KeyValue)`, `5: dropped_attributes_count (scalar)`, `6: flags (scalar)`
   - `Status`: `2: message (string)`, `3: code (scalar)`
5. **`metrics/v1/metrics.proto` & `collector/metrics/v1/metrics_service.proto`:**
   - `ExportMetricsServiceRequest`: `1: resource_metrics (repeated ResourceMetrics)`
   - `ResourceMetrics`: `1: resource (Resource)`, `2: scope_metrics (repeated ScopeMetrics)`, `3: schema_url (immutableString)`
   - `ScopeMetrics`: `1: scope (InstrumentationScope)`, `2: metrics (repeated Metric)`, `3: schema_url (immutableString)`
   - `Metric`: `1: name (string)`, `2: description (string)`, `3: unit (string)`, `5: gauge (Gauge)`, `7: sum (Sum)`, `9: histogram (Histogram)`, `10: exponential_histogram (ExponentialHistogram)`, `11: summary (Summary)`, `12: metadata (repeated KeyValue)`
   - `Gauge`: `1: data_points (repeated NumberDataPoint)`
   - `Sum`: `1: data_points (repeated NumberDataPoint)`, `2: aggregation_temporality (scalar)`, `3: is_monotonic (scalar)`
   - `Histogram`: `1: data_points (repeated HistogramDataPoint)`, `2: aggregation_temporality (scalar)`
   - `ExponentialHistogram`: `1: data_points (repeated ExponentialHistogramDataPoint)`, `2: aggregation_temporality (scalar)`
   - `Summary`: `1: data_points (repeated SummaryDataPoint)`
   - `NumberDataPoint`: `2..6 (scalars)`, `7: attributes (repeated KeyValue)`, `5: exemplars (repeated Exemplar)`, `8: flags (scalar)` *(номера всех полей `NumberDataPoint`, `HistogramDataPoint`, `ExponentialHistogramDataPoint`, `SummaryDataPoint`, `Exemplar` сверить 1-в-1 с `opentelemetry/proto/metrics/v1/metrics.proto` при реализации!)*
   - `Exemplar`: `1: filtered_attributes (repeated KeyValue)`, `2,3,6: scalars`, `4: span_id (opaqueID)`, `5: trace_id (opaqueID)`

#### Правила fail-closed для неизвестных полей
- Неизвестное поле с wire type `0` (varint), `1` (64-bit), `5` (32-bit): скалярное число, не несёт текста → сохраняется побайтово.
- Неизвестное поле с wire type `2` (length-delimited): может содержать строку или новое подсообщение со строками → **отказ `ErrorCodeUnsupportedInput`**.
- Повторяющиеся (repeated) поля получают индекс в пути по порядку появления: `/resourceLogs/0/scopeLogs/0/logRecords/0/body/stringValue`, совпадая с OTLP JSON (`protojson` camelCase имена!).

---

## 3. Детальный дизайн: MITM-слой (`internal/guard`)

### 3.1. Unary gRPC-фрейминг (`internal/guard/grpc.go`)
- Распознавание `Content-Type`:
  - `application/x-protobuf` → `protoMedia(h)` (допускается только для `otlp-*` форматов).
  - `application/grpc` и `application/grpc+proto` → `grpcMedia(h)` (допускается только для `otlp-*` форматов).
- Разбор unary gRPC-тела:
  - Требуется минимум 5 байт: `compressed = body[0]` (только `0` или `1`, иначе `invalid_encoding`), `frameLen = binary.BigEndian.Uint32(body[1:5])`.
  - Строгая проверка `int64(len(body)) == 5 + int64(frameLen)` (иначе — streaming/multi-frame или обрезанный фрейм → `unsupported_media_type` / `invalid_encoding`).
  - Если `compressed == 1`: читается заголовок `Grpc-Encoding`:
    - `""` или `"identity"` → ошибка `invalid_encoding` (флаг сжатия выставлен без кодировки);
    - `"gzip"` / `"deflate"` → распаковка с лимитом `a.cfg.MaxBodyBytes` (повторно используя `decode` из `internal/guard/encoding.go`);
    - любая другая кодировка → `unsupported_encoding`.
  - Если `compressed == 0`: payload = `body[5:]` (HTTP `Content-Encoding` для gRPC не применяется; если указан нестандартный `Content-Encoding`, проверять как обычно).
  - Передача в `engine.Exchange.Mask` с `engine.Document{Format: format, Operation: engine.Store, MediaType: "application/x-protobuf", Body: payload}`.
  - При `res.Changed`:
    - если исходно `compressed == 1` — сжать `res.Body` тем же `Grpc-Encoding`;
    - собрать 5-байтовый заголовок `[compressed, len(out)...]` + `out`;
    - обновить `req.Body` и `Content-Length` (если заголовок `Content-Length` присутствовал в исходном запросе; в HTTP/2 gRPC `Content-Length` часто опускается — не добавлять принудительно, если не было, либо выставлять корректно).
- Отказы на gRPC-эндпоинте (`a.unsupported`):
  - Если исходный запрос был `application/grpc`, возвращать валидный gRPC-отказ (HTTP `200`, `Content-Type: application/grpc`, пустое тело, `Trailer: Grpc-Status: 3` (`INVALID_ARGUMENT`) или `7` (`PERMISSION_DENIED`) + `Grpc-Message: <reason>`), либо HTTP 422 если gRPC-клиент умеет оба (gRPC-спека переводит HTTP 422 в `UNKNOWN`, а `Grpc-Status` даёт клиенту точную причину!). В спеке фиксируем: для `grpcMedia(req.Header)` формируем gRPC-совместимый отказ с `Grpc-Status` и `Grpc-Message`.

### 3.2. Изменения в `console/endpoints/catalog.go` и `builtin.yaml`
- В `console/endpoints/catalog.go`:
  - Добавить `engine.OTLPLogs`, `engine.OTLPMetrics`, `engine.OTLPTraces` в допустимые `Entry.Format`.
  - Проверять, что для `otlp-*` `Operation` не является `Generate` или `Complete` (как для `engine.JSON`).
- В `console/endpoints/builtin.yaml`:
  - Обновить существующие Codex OTLP:
    - `chatgpt-codex-otlp-metrics`: `format: otlp-metrics, operation: store`
    - `chatgpt-codex-otlp-traces`: `format: otlp-traces, operation: store`
    - `chatgpt-codex-otlp-logs`: `format: otlp-logs, operation: store`
  - Добавить `statsig.anthropic.com`:
    - `anthropic-statsig`: `url: 'https://statsig.anthropic.com/v1/*'`, `format: json, operation: store`
  - Добавить `telemetry.googleapis.com` (OTLP/HTTP + OTLP/gRPC):
    - `google-telemetry-otlp-traces`: `url: 'https://telemetry.googleapis.com/v1/traces'`, `format: otlp-traces, operation: store`
    - `google-telemetry-otlp-metrics`: `url: 'https://telemetry.googleapis.com/v1/metrics'`, `format: otlp-metrics, operation: store`
    - `google-telemetry-otlp-logs`: `url: 'https://telemetry.googleapis.com/v1/logs'`, `format: otlp-logs, operation: store`
    - `google-telemetry-grpc-traces`: `url: 'https://telemetry.googleapis.com/opentelemetry.proto.collector.trace.v1.TraceService/Export'`, `format: otlp-traces, operation: store`
    - `google-telemetry-grpc-metrics`: `url: 'https://telemetry.googleapis.com/opentelemetry.proto.collector.metrics.v1.MetricsService/Export'`, `format: otlp-metrics, operation: store`
    - `google-telemetry-grpc-logs`: `url: 'https://telemetry.googleapis.com/opentelemetry.proto.collector.logs.v1.LogsService/Export'`, `format: otlp-logs, operation: store`
- Создать пример-шаблон `endpoints.d/telemetry.example.yaml` (закомментированный, не загружается по умолчанию):
  - Корпоративный OTLP-коллектор (HTTP + gRPC + напоминание про `egress.ports: [443, 4317, 4318]`).
  - Datadog Logs (`http-intake.logs.datadoghq.com`, `browser-intake-us5-datadoghq.com`, `format: json, operation: store` — работает благодаря PR 1!).
  - Sentry (`*.ingest.sentry.io`, `support: unsupported`).
  - Google Clearcut (`play.googleapis.com/log`, `support: unsupported`).

---

## 4. Тесты и критерии приёмки PR 3

- **Golden / Oracle тесты для OTLP Protobuf:**
  - Заранее сгенерированные (или собираемые эталонным тестовым хелпером) валидные бинарные сообщения `ExportLogsServiceRequest`, `ExportMetricsServiceRequest`, `ExportTraceServiceRequest` с вложенными `ArrayValue`, `KeyValueList`, `trace_id`/`span_id`, числами `double`/`int64`, длинными строками (чтобы при маскировании менялась длина varint: например, переход границы `127 → 128` байт!).
  - Проверка, что после маскирования получившийся protobuf валидно декодируется обратно, все секреты заменены, а бинарные ID / числа / ключи атрибутов идентичны оригиналу.
  - Проверка совпадения `scope.paths` между OTLP JSON и OTLP Protobuf (одно YAML-правило со `scope.paths` ловит секрет в обоих форматах).
- **Fuzz-тест `FuzzOTLPProtobuf`** в `engine/internal/protocol/`:
  - Никаких паник, бесконечных циклов и OOM на произвольном бинарном мусоре, лимит глубины `maxProtoDepth = 64` срабатывает корректно.
- **Security / Fail-closed тесты:**
  - Неизвестное поле wire type 2 → `unsupported_input`.
  - Непустое `AnyValue.bytes_value` → `unsupported_input`.
  - Невалидный UTF-8 в string-поле → `invalid_input`.
  - Multi-frame gRPC → отказ.
- **E2E-тесты в `internal/guard`:**
  - `ab.chatgpt.com/otlp/v1/metrics` с `Content-Type: application/x-protobuf` + `Content-Encoding: gzip` → маскируется и доходит до апстрима.
  - `telemetry.googleapis.com/.../LogsService/Export` по HTTP/2 `application/grpc` с `Grpc-Encoding: gzip` → маскируется, клиент получает ответ и `Grpc-Status: 0` в трейлере.
- **Проверки:**
  ```bash
  go test ./engine/... ./console/endpoints/... ./internal/guard/...
  go test -fuzz=FuzzOTLPProtobuf -fuzztime=15s ./engine/internal/protocol/
  scripts/check-engine-module.sh
  ```
- [ ] `engine/go.mod` не получил новых внешних зависимостей.
- [ ] Codex OTLP Protobuf (`ab.chatgpt.com`) проходит и маскируется без `422`.
- [ ] Обновлены `docs/configuration.md` (раздел «Телеметрия Codex (OTLP)» и таблица эндпоинтов) и `docs/engine/contract.md`.
