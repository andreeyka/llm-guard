# План реализации PR 3: OTLP v1 Protobuf (`engine`) + Unary OTLP/gRPC (`internal/guard`) + Каталог и шаблон `endpoints.d`

- **Спецификация:** [03-otlp-protobuf-and-grpc.md](03-otlp-protobuf-and-grpc.md)
- **Ветка:** `feat/otlp-protobuf-and-grpc`
- **Зависимости:** PR 1 (`proxy.Response.Trailer` в `go-mitmproxy`, `IsObject()` в `RequestDocument`)

---

## 1. Найденные подводные камни и исправления к спецификации

### 1.1. Ошибки и нюансы в номерах полей OTLP v1 (сверено по `open-telemetry/opentelemetry-proto`)
1. **`Exemplar.filtered_attributes` — поле `7`, а НЕ `1`!** (Поле `1` — `reserved 1;` в `metrics.proto`.)
2. **`NumberDataPoint`**: поле `5` — `repeated Exemplar` (LEN), а не скаляр (`2: start_time_unix_nano`, `3: time_unix_nano`, `4: as_double`, `6: as_int`, `7: attributes`, `8: flags`, `reserved 1`).
3. **Packed repeated scalars (wire type `2`!):** в proto3 поля `HistogramDataPoint.bucket_counts` (`6`, `repeated fixed64`), `HistogramDataPoint.explicit_bounds` (`7`, `repeated double`) и `ExponentialHistogramDataPoint.Buckets.bucket_counts` (`2`, `repeated uint64`) по умолчанию кодируются packed (wire type `2`). Нужны явные `kindPackedFixed64` (wire type `1` или `2` с `len%8 == 0`) и `kindPackedVarint` (wire type `0` или `2` с валидацией всех varint без остатка).
4. **Разные wire types у `flags`:** `fixed32` (wire type `5`) в `LogRecord.flags (8)`, `Span.flags (16)`, `Span.Link.flags (6)`, но `uint32` (wire type `0`) в `*DataPoint.flags`.
5. **Новые поля OTLP 1.x:** `Span.type (17, string)` как `kindString`; `AnyValue.string_value_strindex (8, int32)` и `KeyValue.key_strindex (3, int32)` как `kindVarint`.
6. **Ограничение длины `kindOpaqueID`:** `trace_id` строго `0` или `16` байт, `span_id`/`parent_span_id` строго `0` или `8` байт — иначе `ErrorCodeInvalidProtobuf`.

### 1.2. Коды ошибок `domain.ErrorCode` и `engine/fault.go`
В `engine/internal/domain/errors.go` нет `ErrorCodeUnsupportedInput`, а `ErrorCodeInvalidInput` мапится в `engine.CodeUnsupported` (на это завязан `engine/budget_test.go:193-197`).
- Добавить `domain.ErrorCodeUnsupportedInput` → в `engine/fault.go:105` мапится на `engine.CodeUnsupported` (для неизвестных LEN-полей, непустого `bytes_value` и секрета в `immutableString`).
- Добавить `domain.ErrorCodeInvalidProtobuf` → попадает в `default` → `Fault{Code: CodeInvalidInput, Reason: "invalid_protobuf"}` (для битого protobuf, невалидного UTF-8, wire types 3/4/6/7, глубины > 64).

### 1.3. Интеграция с `maskcore` (`ProtoRedactResult`, `literalIndex.readProto`, `coverObserved`)
`BodyEdit` с плоским сдвигом `shift` не подходит для protobuf (правка длины листа меняет varint-длины всех родительских LEN-сообщений).
- `protocol.RedactOTLPProtobuf` возвращает `ProtoRedactResult{Body []byte, Changed bool, Spans []ProtoSpan}` с точными `Source` и `Result` смещениями (при рекурсивном подъёме в родителе к `Result` ребёнка прибавляется смещение начала `childOut` в буфере родителя).
- Это сохраняет `coverObserved` (по `Source`), `finishOccurrences` (точные `Result` без перезаписи плоским `shift`) и полевой кеш.
- В `maskProtoDocument` обязательно подключить `t.literals = &literalIndex{fill: func(l *literalIndex) error { return l.readProto(ctx, format, body, budget) }}` (иначе `mask: {mode: alias}` не проверит коллизии с текстом запроса!).
- Контролировать `budget.CheckOutput` как в процессе записи буфера, так и на итоговом `len(res.Body)`.

### 1.4. Три места утечки бинарного protobuf в `journal.Body.Text`
1. **`Exchange.mask` (`engine/exchange.go:420`):** `x.capture[stageOriginalRequest].addRequest` вызывается **до** проверки формата. Классифицировать `isProto` из `d.MediaType` до строки 420 и для protobuf вызывать `.measure(len(...))` вместо `.addRequest` / `.add` (для обоих request-этапов) — сохраняются `TotalBytes`, `TotalBytesKnown: true`, `Available: false`, `BodiesOmitted: true`, а `Findings`/`Hits` работают полностью.
2. **`Exchange.Restore` (`engine/exchange.go:803,809`):** для `isBinaryMedia(info.MediaType)` (`application/x-protobuf`, `application/grpc`, `application/grpc+proto`) вызывать `.measure(len(...))` вместо `.add(...)`.
3. **`internal/guard/addon.go:301-303`:** короткий валидный protobuf может оказаться валидным UTF-8! Для `protoMedia` и `grpcMedia` **не** заполнять `fl.original` (оставлять `nil`, заполняя только `fl.requestBytes`).

### 1.5. `provider_matrix_test.go` и ловушка `endpoints.d/telemetry.example.yaml`
1. `TestSyntheticProviderMatrix` требует строгого 1-в-1 соответствия с `testdata/providers/*/*/exchange.json` → обновить `format` в 3 существующих фикстурах `chatgpt/codex-otlp-*` и добавить 7 новых (`anthropic/statsig` + 6 `google/telemetry-*`).
2. `console/endpoints/catalog.go:236` загружает все `*.yaml` → закомментированный `endpoints.d/telemetry.example.yaml` уронит старт с `EOF`! В `catalog.go:236` нужно пропускать `strings.HasSuffix(file.Name(), ".example.yaml")` + покрыть тестом.

---

## 2. Проверенная таблица полей OTLP v1 (`opentelemetry-proto` v1.x)

Wire types: `0` = Varint, `1` = I64 (8B), `2` = LEN, `5` = I32 (4B). Имена — строго `protojson` camelCase для совпадения `scope.paths` с OTLP JSON.

### 2.1. `common/v1` и `resource/v1`
| Сообщение | № | `protojson` имя | Wire | Kind | Repeated |
|---|---:|---|---|---|---|
| `KeyValue` | 1 | `key` | `2` | `kindImmutableString` | нет |
| | 2 | `value` | `2` | `kindMessage(AnyValue)` | нет |
| | 3 | `keyStrindex` | `0` | `kindVarint` | нет |
| `AnyValue` | 1 | `stringValue` | `2` | **`kindString`** | нет |
| | 2 | `boolValue` | `0` | `kindVarint` | нет |
| | 3 | `intValue` | `0` | `kindVarint` | нет |
| | 4 | `doubleValue` | `1` | `kindFixed64` | нет |
| | 5 | `arrayValue` | `2` | `kindMessage(ArrayValue)` | нет |
| | 6 | `kvlistValue` | `2` | `kindMessage(KeyValueList)` | нет |
| | 7 | `bytesValue` | `2` | **`kindForbiddenBytes`** (`len>0` → `unsupported_input`) | нет |
| | 8 | `stringValueStrindex` | `0` | `kindVarint` | нет |
| `ArrayValue` | 1 | `values` | `2` | `kindMessage(AnyValue)` | да |
| `KeyValueList` | 1 | `values` | `2` | `kindMessage(KeyValue)` | да |
| `InstrumentationScope` | 1 | `name` | `2` | **`kindString`** | нет |
| | 2 | `version` | `2` | **`kindString`** | нет |
| | 3 | `attributes` | `2` | `kindMessage(KeyValue)` | да |
| | 4 | `droppedAttributesCount` | `0` | `kindVarint` | нет |
| `EntityRef` | 1 | `schemaUrl` | `2` | `kindImmutableString` | нет |
| | 2 | `type` | `2` | `kindImmutableString` | нет |
| | 3 | `idKeys` | `2` | `kindImmutableString` | да |
| | 4 | `descriptionKeys` | `2` | `kindImmutableString` | да |
| `Resource` | 1 | `attributes` | `2` | `kindMessage(KeyValue)` | да |
| | 2 | `droppedAttributesCount` | `0` | `kindVarint` | нет |
| | 3 | `entityRefs` | `2` | `kindMessage(EntityRef)` | да |

### 2.2. `logs/v1`
| Сообщение | № | `protojson` имя | Wire | Kind | Repeated |
|---|---:|---|---|---|---|
| `ExportLogsServiceRequest` | 1 | `resourceLogs` | `2` | `kindMessage(ResourceLogs)` | да |
| `ResourceLogs` | 1 | `resource` | `2` | `kindMessage(Resource)` | нет |
| | 2 | `scopeLogs` | `2` | `kindMessage(ScopeLogs)` | да |
| | 3 | `schemaUrl` | `2` | `kindImmutableString` | нет |
| `ScopeLogs` | 1 | `scope` | `2` | `kindMessage(InstrumentationScope)` | нет |
| | 2 | `logRecords` | `2` | `kindMessage(LogRecord)` | да |
| | 3 | `schemaUrl` | `2` | `kindImmutableString` | нет |
| `LogRecord` *(res. 4)* | 1 | `timeUnixNano` | `1` | `kindFixed64` | нет |
| | 2 | `severityNumber` | `0` | `kindVarint` | нет |
| | 3 | `severityText` | `2` | **`kindString`** | нет |
| | 5 | `body` | `2` | `kindMessage(AnyValue)` | нет |
| | 6 | `attributes` | `2` | `kindMessage(KeyValue)` | да |
| | 7 | `droppedAttributesCount` | `0` | `kindVarint` | нет |
| | 8 | `flags` | `5` | `kindFixed32` | нет |
| | 9 | `traceId` | `2` | `kindOpaqueID(16)` | нет |
| | 10 | `spanId` | `2` | `kindOpaqueID(8)` | нет |
| | 11 | `observedTimeUnixNano` | `1` | `kindFixed64` | нет |
| | 12 | `eventName` | `2` | **`kindString`** | нет |

### 2.3. `trace/v1`
| Сообщение | № | `protojson` имя | Wire | Kind | Repeated |
|---|---:|---|---|---|---|
| `ExportTraceServiceRequest` | 1 | `resourceSpans` | `2` | `kindMessage(ResourceSpans)` | да |
| `ResourceSpans` | 1/2/3 | `resource` / `scopeSpans` / `schemaUrl` | `2` | `Resource` / rep `ScopeSpans` / `immutableString` | — |
| `ScopeSpans` | 1/2/3 | `scope` / `spans` / `schemaUrl` | `2` | `InstrumentationScope` / rep `Span` / `immutableString` | — |
| `Span` | 1 | `traceId` | `2` | `kindOpaqueID(16)` | нет |
| | 2 | `spanId` | `2` | `kindOpaqueID(8)` | нет |
| | 3 | `traceState` | `2` | **`kindString`** | нет |
| | 4 | `parentSpanId` | `2` | `kindOpaqueID(8)` | нет |
| | 5 | `name` | `2` | **`kindString`** | нет |
| | 6 | `kind` | `0` | `kindVarint` | нет |
| | 7, 8 | `startTimeUnixNano`, `endTimeUnixNano` | `1` | `kindFixed64` | нет |
| | 9 | `attributes` | `2` | `kindMessage(KeyValue)` | да |
| | 10, 12, 14 | `dropped*Count` | `0` | `kindVarint` | нет |
| | 11 | `events` | `2` | `kindMessage(SpanEvent)` | да |
| | 13 | `links` | `2` | `kindMessage(SpanLink)` | да |
| | 15 | `status` | `2` | `kindMessage(Status)` | нет |
| | 16 | `flags` | `5` | `kindFixed32` | нет |
| | 17 | `type` | `2` | **`kindString`** | нет |
| `Span.Event` | 1/2/3/4 | `timeUnixNano`/`name`/`attributes`/`droppedAttributesCount` | `1`/`2`/`2`/`0` | `Fixed64`/`kindString`/rep `KeyValue`/`Varint` | — |
| `Span.Link` | 1/2/3/4/5/6 | `traceId`/`spanId`/`traceState`/`attributes`/`dropped*`/`flags` | `2`/`2`/`2`/`2`/`0`/`5` | `OpaqueID(16)`/`OpaqueID(8)`/`kindString`/rep `KeyValue`/`Varint`/`Fixed32` | — |
| `Status` *(res. 1)* | 2, 3 | `message`, `code` | `2`, `0` | **`kindString`**, `kindVarint` | нет |

### 2.4. `metrics/v1`
| Сообщение | № | `protojson` имя | Wire | Kind | Repeated |
|---|---:|---|---|---|---|
| `ExportMetricsServiceRequest` | 1 | `resourceMetrics` | `2` | `kindMessage(ResourceMetrics)` | да |
| `ResourceMetrics` | 1/2/3 | `resource` / `scopeMetrics` / `schemaUrl` | `2` | `Resource` / rep `ScopeMetrics` / `immutableString` | — |
| `ScopeMetrics` | 1/2/3 | `scope` / `metrics` / `schemaUrl` | `2` | `InstrumentationScope` / rep `Metric` / `immutableString` | — |
| `Metric` *(res. 4,6,8)* | 1, 2, 3 | `name`, `description`, `unit` | `2` | **`kindString`** | нет |
| | 5/7/9/10/11 | `gauge`/`sum`/`histogram`/`exponentialHistogram`/`summary` | `2` | соответствующие `kindMessage` | нет |
| | 12 | `metadata` | `2` | `kindMessage(KeyValue)` | да |
| `Gauge` / `Summary` | 1 | `dataPoints` | `2` | rep `NumberDataPoint` / `SummaryDataPoint` | да |
| `Sum` | 1/2/3 | `dataPoints` / `aggregationTemporality` / `isMonotonic` | `2`/`0`/`0` | rep `NumberDataPoint` / `Varint` / `Varint` | — |
| `Histogram` / `ExpHistogram` | 1/2 | `dataPoints` / `aggregationTemporality` | `2`/`0` | rep `HistogramDataPoint` (`ExpHistogramDataPoint`) / `Varint` | — |
| `NumberDataPoint` *(res. 1)* | 2,3,4,6 | `startTimeUnixNano`, `timeUnixNano`, `asDouble`, `asInt` | `1` | `kindFixed64` | нет |
| | 5 | `exemplars` | `2` | `kindMessage(Exemplar)` | да |
| | 7 | `attributes` | `2` | `kindMessage(KeyValue)` | да |
| | 8 | `flags` | `0` | `kindVarint` | нет |
| `HistogramDataPoint` *(res. 1)* | 2,3,4,5,11,12 | `startTime*`, `time*`, `count`, `sum`, `min`, `max` | `1` | `kindFixed64` | нет |
| | 6, 7 | `bucketCounts`, `explicitBounds` | `1` или `2` | **`kindPackedFixed64`** | да |
| | 8 | `exemplars` | `2` | `kindMessage(Exemplar)` | да |
| | 9 | `attributes` | `2` | `kindMessage(KeyValue)` | да |
| | 10 | `flags` | `0` | `kindVarint` | нет |
| `ExponentialHistogramDataPoint` | 1 | `attributes` | `2` | `kindMessage(KeyValue)` | да |
| | 2,3,4,5,7,12,13,14 | `startTime*`, `time*`, `count`, `sum`, `zeroCount`, `min`, `max`, `zeroThreshold` | `1` | `kindFixed64` | нет |
| | 6, 10 | `scale`, `flags` | `0` | `kindVarint` | нет |
| | 8, 9 | `positive`, `negative` | `2` | `kindMessage(ExpBuckets)` | нет |
| | 11 | `exemplars` | `2` | `kindMessage(Exemplar)` | да |
| `ExpBuckets` | 1 | `offset` | `0` | `kindVarint` | нет |
| | 2 | `bucketCounts` | `0` или `2` | **`kindPackedVarint`** | да |
| `SummaryDataPoint` *(res. 1)* | 2,3,4,5 | `startTime*`, `time*`, `count`, `sum` | `1` | `kindFixed64` | нет |
| | 6 | `quantileValues` | `2` | `kindMessage(ValueAtQuantile)` | да |
| | 7 | `attributes` | `2` | `kindMessage(KeyValue)` | да |
| | 8 | `flags` | `0` | `kindVarint` | нет |
| `ValueAtQuantile` | 1, 2 | `quantile`, `value` | `1` | `kindFixed64` | нет |
| `Exemplar` *(res. 1)* | 2, 3, 6 | `timeUnixNano`, `asDouble`, `asInt` | `1` | `kindFixed64` | нет |
| | 4, 5 | `spanId`, `traceId` | `2` | `kindOpaqueID(8)`, `kindOpaqueID(16)` | нет |
| | 7 | `filteredAttributes` | `2` | `kindMessage(KeyValue)` | да |

---

## 3. Пофайловый план изменений

### `engine` (0 новых зависимостей в `engine/go.mod`)
1. **`engine/internal/domain/types.go` & `errors.go`:** `WireFormatOTLP{Logs,Metrics,Traces}`, `(w WireFormat) IsOTLP() bool`, `ErrorCodeUnsupportedInput`, `ErrorCodeInvalidProtobuf`.
2. **`engine/fault.go`:** добавить `domain.ErrorCodeUnsupportedInput` в `case` для `CodeUnsupported`.
3. **`engine/internal/protocol/otlp_schema.go` (новый):** декларативная таблица всех сообщений раздела 2 + `otlpRootMessage(wf)`.
4. **`engine/internal/protocol/otlp_proto.go` (новый):** wire-примитивы (`readVarint`, `appendVarint`, `validatePackedVarints`, `validatePackedFixed64`, `maxProtoDepth = 64`), `RedactOTLPProtobuf` (с zero-copy fast path и точными `ProtoSpan{Source, Result}`), `VisitOTLPProtobuf`.
5. **`engine/internal/protocol/request.go`:** в `RedactFields` для `format.IsOTLP()` требовать `*jsonObject` и обходить `r.document(o.fields)`.
6. **`engine/internal/maskcore/turn.go`:** `Protobuf bool` в `Turn`, `maskProtoDocument`, `literalIndex.readProto`, сохранение точных `Result`-спанов в `finishOccurrences`.
7. **`engine/exchange.go` & `requestmeta.go` & `evaluate.go`:**
   - `OTLPLogs`, `OTLPMetrics`, `OTLPTraces`, `Document.MediaType`, `parseRequestMedia`.
   - В `Begin`: отклонять `r.Format.isOTLP() && r.Operation.restored()`.
   - В `Exchange.mask`: классифицировать `isProto` до захвата, использовать `.measure(...)` для бинарных тел (и в `Restore` для `isBinaryMedia`), пропускать `readMeta` для protobuf, выставлять `turn.Protobuf = true`.
   - В `Exchange.Verify`: сверять `d.MediaType` с `x.proto`.
   - В `evaluate.go`: поддержка `VisitOTLPProtobuf` в `ev.fields` и отказ `privateCopy`/`hitExample` на бинарном `MediaType`.

### `console/endpoints` и `endpoints.d/`
8. **`console/endpoints/catalog.go`:** пропускать `*.example.yaml` в `Load`; разрешить `otlp-{logs,metrics,traces}` только для невосстанавливаемых операций.
9. **`console/endpoints/builtin.yaml`:** перевести 3 записи `ab.chatgpt.com/otlp/v1/*` на `format: otlp-*`; добавить `anthropic-statsig` (`https://statsig.anthropic.com/v1/*`, `format: json, operation: store`) и 6 записей `telemetry.googleapis.com` (HTTP `/v1/{traces,metrics,logs}` + gRPC `/opentelemetry.proto.collector.{trace,metrics,logs}.v1.*Service/Export`).
10. **`endpoints.d/telemetry.example.yaml` (новый):** закомментированный шаблон для корпоративного OTLP-коллектора (с пояснением `egress.ports: [443, 4317, 4318]`), Datadog Logs, Sentry, Google Clearcut.

### `internal/guard`
11. **`internal/guard/grpc.go` (новый):** `protoMedia`, `grpcMedia`, `isOTLPFormat`, `unwrapUnaryGRPC` (5-байтовый фрейм, `Grpc-Encoding: gzip/deflate`, отказ на multi-frame и `MaxBodyBytes`), `wrapUnaryGRPC`, `grpcRefusal` (HTTP `200`, `Content-Type: application/grpc`, `Trailer: Grpc-Status` + `Grpc-Message`).
12. **`internal/guard/decision.go`:** в `unsupported` и `abort` для `grpcMedia(f.Request.Header)` отдавать `grpcRefusal`.
13. **`internal/guard/addon.go`:** диспетчеризация `grpcMedia` / `protoMedia` / `jsonMedia` в `Addon.Request` (для `grpcMedia` запрещать HTTP `Content-Encoding`, для `grpcMedia`/`protoMedia` оставлять `fl.original = nil`, при `res.Changed` на gRPC обновлять `Content-Length` только если он был).

### Фикстуры и документация
14. **`testdata/providers/`:** обновить `format` в 3 фикстурах `chatgpt/codex-otlp-*` и добавить 7 новых (`anthropic/statsig`, 6 `google/telemetry-*`).
15. **`docs/engine/contract.md` & `docs/configuration.md`:** описать `otlp-*`, `Document.MediaType`, fail-closed правила, бинарный capture, поддержку Codex OTLP Protobuf и шаблон `endpoints.d/telemetry.example.yaml`.

---

## 4. Матрица тестов и команды верификации

1. **`engine/internal/protocol/otlp_proto_test.go` (новый):**
   - Round-trip для Logs, Metrics (все 5 типов + packed buckets + `Exemplar.filtered_attributes = 7`), Traces (`Span`, `Event`, `Link`, `Status`, `type = 17`), `Resource`/`EntityRef`, `ArrayValue`/`KeyValueList`.
   - Переход границ varint (`127 → 128`, `16383 → 16384`), сохранность бинарных ID/чисел/`KeyValue.key`.
   - Fail-closed: неизвестный wire type `2` → `UnsupportedInput`; неизвестный `0/1/5` → сохранён; непустой `bytes_value` → `UnsupportedInput`; секрет в `KeyValue.key`/`schema_url` → `UnsupportedInput`; битый UTF-8 / wire types `3,4,6,7` / `fieldNum==0` / неверная длина `trace_id`/`span_id` / глубина > 64 / битый packed → `InvalidProtobuf`.
   - `FuzzOTLPProtobuf` по всем 3 сигналам.
2. **`engine/otlp_test.go` (новый):** паритет `scope.paths` между OTLP JSON и Protobuf, `MaskMode` (токены и алиасы с `literalIndex`), `RedactMode`, `ObserveMode`, `ObserveRules` (`CoveredBy`), бинарный capture (`Available: false`, `TotalBytesKnown: true`, рабочие `Findings`), `WorkBudget`.
3. **`console/endpoints/catalog_test.go`:** `otlp-*` валидация, игнорирование `*.example.yaml`, матчинг новых URL.
4. **`internal/guard/grpc_test.go` (новый):** unit-тесты `unwrapUnaryGRPC`/`wrapUnaryGRPC`; E2E `ab.chatgpt.com/otlp/v1/metrics` (`application/x-protobuf` + `gzip`); E2E HTTP/2 gRPC `telemetry.googleapis.com/.../LogsService/Export` (`application/grpc` + `Grpc-Encoding: gzip` + `TE: trailers` + `Grpc-Status: 0` и отказ с `Grpc-Status != "0"`).
5. **`internal/guard/provider_matrix_test.go`:** все 10 обновлённых/новых фикстур зелёные.

```bash
go test -race ./engine/... ./console/endpoints/... ./console/policyctl/... ./console/inspector/... ./internal/guard/...
go test -fuzz=FuzzOTLPProtobuf -fuzztime=15s ./engine/internal/protocol/
(cd plugins/cliproxy && go test ./...)
# После коммита изменений в engine/:
scripts/check-engine-module.sh
```
