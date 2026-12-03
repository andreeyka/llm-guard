# План реализации PR 4: Политика `telemetry` (`mask | drop | block`), тихий sinkhole и статус `dropped`

- **Спецификация:** [04-telemetry-policy-and-sinkhole.md](04-telemetry-policy-and-sinkhole.md)
- **Ветка:** `feat/telemetry-policy-and-sinkhole`
- **Зависимости:** PR 1 (`f.Response.Trailer` в `go-mitmproxy`), PR 2 (AGY-метрики), PR 3 (OTLP Protobuf / gRPC и `grpcMedia`/`protoMedia`)

---

## 1. Найденные подводные камни и уточнения к спецификации

1. **Legacy `policy.db`, `DecodeImport` и встроенный профиль `strict` (`console/policystore`):**
   - В `console/policystore/store_test.go:366` есть тест импорта YAML без поля `telemetry`, а в существующих `policy.db` поле `telemetry` отсутствует и в `p.Security`, и в `p.Profiles[strict].Security`.
   - SQLite-хранилище находится в `console/policystore/store.go` (файла `sqlite.go` нет).
   - **Решение:** `validateSecurity` строго требует `mask | drop | block`, а `normalizeLegacySecurity(&p)` (заполняет `"" → "mask"` и в `p.Security`, и во всех `p.Profiles[i].Security != nil`) вызывается в `Store.load()` (после проверки digest сырого JSON!) и в `DecodeImport()`, но **не** в `policyctl.Mutate` / `SetSecurity`.
2. **Обязательная правка `plugins/cliproxy/internal/guard/config.go:85-88`:**
   - `(b BootstrapConfig) Security()` должен возвращать `Telemetry: policystore.TelemetryMask`, иначе `policyctl.Open` упадёт на `Validate` при каждом запуске CPA.
3. **WebSocket upgrade на telemetry-эндпоинт (`internal/guard/addon.go:206`):**
   - Заменить `if unregistered || endpoint.Support == endpoints.SupportFiles` на `if fl.status != ""`, иначе upgrade-запрос к telemetry-эндпоинту при `drop`/`block` провалится в `websocket_unsupported` и перезапишет решение.
4. **Условие валидации `telemetry: true` в `console/endpoints/catalog.go:343-381`:**
   - Пустое `e.Operation` нормализуется в `engine.Generate` на строках 354–356. Поэтому запрещать `Generate`/`Complete` нужно строго при `e.Support == SupportSupported` (чтобы не сломать `support: unsupported, telemetry: true` для Clearcut/Sentry). Также запретить `e.Telemetry && e.Support == SupportFiles` и `e.Telemetry && e.WebSocket != ""`.
5. **Уточнение по `audit_required` в `internal/guard/journal.go:59-77`:**
   - `a.refusal(ctx, fl, d)` вызывается в `FlowFinished` (уже после ответа клиенту) и сейчас шлёт в асинхронную очередь `a.journal.Emit(...)`. Для соответствия `audit_required` можно дополнительно вызывать `EmitDurable` (у `*journal.Sink` метод уже есть) при `fl.bundle.Security.AuditRequired`, логируя ошибку (при этом ответ клиенту уже отправлен — так же, как для всех остальных host-level отказов).
6. **Счётчик `flows` в `console/journal/analytics.go:451` (`Store.Report`):**
   - `SELECT COUNT(*) FROM flows WHERE finished>?` используется в UI (`analytics.js:388`) для порога `< 50` «молчащих» правил. Чтобы фоновые погашенные пинги не раздували знаменатель, считать `WHERE finished>? AND status<>'dropped'`.
7. **7 мест инициализации MITM `HostCapabilities`** (во всех нужно выставить `SupportsTelemetryPolicy: true`):
   - `cmd/llm-guard/control.go:71-72`
   - `internal/guard/harness_test.go:130-131`
   - `console/policyctl/policyctl_test.go:96`
   - `console/inspector/service_test.go:64`
   - `console/portal/testdata/browser.go:38`
   - `test/browser/fixture/main.go:172`
   - `test/acceptance/masking_limits_test.go:74`

---

## 2. Пошаговый план изменений по слоям

### Слой 1: Каталог (`console/endpoints`, `console/policy.go`)
1. **`console/endpoints/catalog.go`:**
   - Добавить `Telemetry bool `yaml:"telemetry,omitempty"`` в `Entry`.
   - В `Load()` валидировать: запрет `e.Telemetry && e.Support == SupportSupported && (e.Operation == engine.Generate || e.Operation == engine.Complete)`, запрет `e.Telemetry && e.Support == SupportFiles`, запрет `e.Telemetry && e.WebSocket != ""`.
2. **`console/endpoints/builtin.yaml` и `endpoints.d/telemetry.example.yaml`:**
   - Проставить `telemetry: true` только на реальных эндпоинтах телеметрии:
     - **Anthropic:** `anthropic-event-logging`, `anthropic-event-logging-v2`, `anthropic-claude-code-metrics`, `anthropic-claude-code-feedback`, `anthropic-statsig`. *(БЕЗ `telemetry: true`: `anthropic-feature-flags*`, `oauth/*`, `onboarding*`, `privacy-consents`.)*
     - **OpenAI / Codex:** `chatgpt-codex-analytics`, `chatgpt-codex-turn-costs`, `chatgpt-codex-otlp-{metrics,traces,logs}`. *(БЕЗ `telemetry: true`: `wham/*`, `chatgpt-codex-tasks*`, `codex/memories/*`, `chatgpt-codex-record`, `runtime*`, `plugins*`, `openai-conversations*`.)*
     - **Google / AGY:** 6 записей `telemetry.googleapis.com`, `antigravity*-record-metrics`, `antigravity*-record-client-event`. *(БЕЗ `telemetry: true`: `loadCodeAssist`, `onboardUser`, `fetchAvailableModels`, `*CodeAssistGlobalUserSetting`.)*
   - В `endpoints.d/telemetry.example.yaml`: добавить `telemetry: true` на Datadog, Sentry, Clearcut и корпоративный OTLP.
3. **`console/policy.go`:** добавить `SupportsTelemetryPolicy bool `json:"supports_telemetry_policy"`` в `HostCapabilities`.

### Слой 2: Хранилище политик и control plane (`console/policystore`, `console/policyctl`)
4. **`console/policystore/model.go`:**
   - Константы `TelemetryMask = "mask"`, `TelemetryDrop = "drop"`, `TelemetryBlock = "block"`.
   - Поле `Telemetry string `json:"telemetry,omitempty" yaml:"telemetry,omitempty"`` в `SecurityPolicy`.
   - Дефолт `Telemetry: TelemetryMask` в `DefaultSecurity()` и в профиле `ProfileStrict`.
5. **`console/policystore/validate.go` & `store.go`:**
   - `ValidTelemetry(v string) bool` + проверка в `validateSecurity`.
   - `normalizeLegacySecurity(p *RuntimePolicy)` — вызывать в `Store.load()` (после проверки digest) и в `DecodeImport()`.
6. **`console/policyctl/compile.go`:**
   - В `checkHost`: если `!h.SupportsTelemetryPolicy && p.Security.Telemetry != "" && p.Security.Telemetry != policystore.TelemetryMask` → `invalidf(...)`.
7. **Проставить `SupportsTelemetryPolicy: true`** во всех 7 местах MITM `HostCapabilities`.

### Слой 3: Конфиг, CLI и `plugins/cliproxy`
8. **`internal/config/config.go`:**
   - Константы `TelemetryMask/Drop/Block`, поле `Bootstrap.Telemetry`, проброс в `Bootstrap.Security()`, дефолт `"mask"`, валидация в `Read()`.
   - Добавить `# telemetry: mask  # mask (default) | drop | block` в `config.example.yaml`, `config.public.example.yaml`, `config.production.example.yaml`.
9. **`plugins/cliproxy/internal/guard/config.go` & `engine.go`:**
   - В `BootstrapConfig.Security()`: добавить `Telemetry: policystore.TelemetryMask`.
   - В `hostCapabilities`: `SupportsTelemetryPolicy: false`.

### Слой 4: MITM-прокси (`internal/guard`)
10. **`internal/guard/decision.go`:**
    - `statusDropped = "dropped"`, `reasonTelemetryDropped = "telemetry_dropped"`, `reasonTelemetryBlocked = "telemetry_blocked"`.
    - В `refuse`: добавить `reason == reasonTelemetryBlocked` в `policy := ...` (`on_unsupported: pass` его не обходит).
    - `blockTelemetry(f, fl)` → `a.unsupported(f, reasonTelemetryBlocked)`.
    - `dropTelemetry(f, fl)`: выставляет `fl.status = statusDropped`, `fl.reason = reasonTelemetryDropped`, `fl.forwarded = false`, `fl.record.Sent = journal.SentNothing`, `fl.original = nil`, и формирует синтетический `f.Response` (всегда с non-nil `Header`):
      - `grpcMedia` → `200`, `Content-Type: application/grpc`, `Body: []byte{0, 0, 0, 0, 0}`, `Trailer: {"Grpc-Status": {"0"}}`;
      - `protoMedia` → `200`, `Content-Type: application/x-protobuf`, `Body: nil`;
      - `jsonMedia` → `200`, `Content-Type: application/json`, `Body: []byte("{}")`;
      - прочее → `200`, `Header: http.Header{}`, `Body: nil`.
11. **`internal/guard/addon.go`:**
    - В `Requestheaders`: после `SupportFiles` добавить ветки `TelemetryDrop` → `dropTelemetry` и `TelemetryBlock` → `blockTelemetry`; заменить `if unregistered || endpoint.Support == endpoints.SupportFiles` (строка 206) на `if fl.status != ""`.
    - В `StreamRequestModifier` (строка 247): добавить `|| fl.status == statusDropped`.
12. **`internal/guard/journal.go`:** при `fl.bundle.Security.AuditRequired` в `a.refusal` использовать `EmitDurable` (если поддерживается sink).

### Слой 5: Журнал и UI консоли (`console/journal`, `console/ui/web`)
13. **`console/journal/sink.go` & `analytics.go`:**
    - Обновить комментарий `Exchange.Status` (`dropped`).
    - В `Store.Report` (`analytics.go:451`): `WHERE finished>? AND status<>'dropped'`.
14. **`console/ui/web/policy.js`:** при `caps.supports_telemetry_policy` добавить в «Безопасность хоста» карточку «Телеметрия агентов» с 3-позиционным `<Segmented>` (`mask` / `drop` / `block`).
15. **`console/ui/web/lib.js`, `style.css`, `flows.js`, `flow.js`:**
    - `lib.js`: `dropped: ['Погашено', 'dropped']` в `statuses` + `reasonLabel` для `telemetry_dropped` и `telemetry_blocked`.
    - `style.css`: нейтральный `.badge.dropped` + корректный wrap для `.security-card .segmented`.
    - `flows.js`: `dropped` не получает класс `attention`, автоматически появляется в фильтре статусов.
    - `flow.js`: использовать `reasonLabel(flow.reason)`, для `status === 'dropped'` показывать нейтральный `<Notice>` и открывать вкладку `'detail'` по умолчанию.
16. **`docs/configuration.md`:** описать `bootstrap.telemetry`, `telemetry: true`, `telemetry_dropped`/`telemetry_blocked`, статус `dropped` и карточку в консоли.

---

## 3. Матрица тестов и команды верификации

1. **`console/endpoints/catalog_test.go`:** валидация `telemetry: true` (`store` и `unsupported` — OK; `generate`/`complete`/`files`/`websocket` — ошибка) + проверка точного списка `Telemetry == true/false` в `Builtin`.
2. **`console/policystore/store_test.go`:** чтение legacy `policy.db` (без `security.telemetry` и без `telemetry` в профиле `strict`) → `Current()`, `GetRevision()`, `Update()`, `Rollback()`, `DiffRevisions()` без ложного диффа; `Validate` (`mask/drop/block` vs `""`/неизвестное); `DecodeImport` legacy YAML/JSON.
3. **`console/policyctl/policyctl_test.go`:** `HostCapabilities`: MITM принимает `mask/drop/block`, CPA отклоняет `drop/block` с `console.ErrInvalid`.
4. **`internal/config/config_test.go` & `examples_test.go`:** дефолт `"mask"`, валидация `bootstrap.telemetry`, парсинг всех `config*.example.yaml`.
5. **`plugins/cliproxy/internal/guard/guard_test.go` & `control_test.go`:** `Bootstrap.Security().Telemetry == "mask"`, отказ `SetSecurity` с `drop`/`block`.
6. **`internal/guard/telemetry_e2e_test.go` (новый):**
   - Матрица `(mask | drop | block) × (JSON | OTLP Protobuf | OTLP gRPC | support: unsupported) × (on_unsupported: block | pass)`.
   - `drop`: upstream == 0, клиент получает `200` (`{}` / пустой protobuf / `{0,0,0,0,0}` + `Grpc-Status: 0` / пустое тело), журнал: `status: "dropped"`, `reason: "telemetry_dropped"`, `OriginalRequest.Available == false`, `SentRequest.Available == false`.
   - `block`: upstream == 0, `422 telemetry_blocked` (или gRPC error), `on_unsupported: pass` НЕ обходит.
   - Функциональные `store`-эндпоинты (`chatgpt-codex-tasks`, `openai-conversations`, `anthropic-feature-flags`, `antigravity-load-code-assist`) НЕ затрагиваются `drop`/`block`.
   - Hot-reload `mask → drop → block → mask` без перезапуска; WebSocket upgrade на telemetry-эндпоинт.
7. **`console/journal/store_test.go`, `analytics_test.go`, `console/inspector/service_test.go`:** статус `dropped` в `Facets`/`Flows`, исключение из `Report` `flows`, `GET /policy` и `PUT /policy/security`.
8. **UI / Browser тесты (`console/portal/testdata/browser.go`, `test/browser/fixture/main.go`, `console/ui/browser.mjs`):** переключатель «Телеметрия агентов» на `#/policy?section=security` и бейдж/фильтр «Погашено» (`dropped`) на `#/flows` + `node --test console/ui/transport.test.mjs`.

```bash
go test ./...
(cd engine && go test ./...)
(cd console && go test ./...)
(cd plugins/cliproxy && go test ./...)
node --test console/ui/transport.test.mjs
# После коммита изменений в engine/:
scripts/check-engine-module.sh
```
