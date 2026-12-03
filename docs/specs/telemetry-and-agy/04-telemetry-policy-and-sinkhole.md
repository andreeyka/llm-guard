# PR 4: Политика `telemetry` (`mask | drop | block`), тихий sinkhole и статус `dropped`

- **Ветка (рекомендуемая):** `feat/telemetry-policy-and-sinkhole`
- **Зависимости:** PR 1 (`f.Response.Trailer` в `go-mitmproxy`), PR 2 (AGY-метрики), PR 3 (OTLP Protobuf / gRPC)
- **Затрагиваемые модули:** `console/endpoints`, `console/policystore`, `console/policyctl`, `console/journal`, `console/inspector`, `console/ui/web`, `internal/config`, `internal/guard`, `plugins/cliproxy`, `docs/configuration.md`

---

## 1. Проблема и цель

Некоторым пользователям и компаниям нужно **полностью запретить отправку телеметрии агентов наружу** (включая проприетарные форматы вроде Google Clearcut `play.googleapis.com/log` и Sentry Envelope, добавленные через `endpoints.d/`), но так, чтобы:
- агенты не спамили ошибками и ретраями из-за `422`;
- лента журнала консоли не смешивала погашенную телеметрию с реальными `blocked` (422) отказами на LLM-запросах;
- функциональные `operation: store` запросы (облачные задачи Codex `wham/tasks`, OpenAI `conversations`, онбординг и фичефлаги Claude Code `eval/*`) **никогда** не затрагивались политикой телеметрии;
- политику можно было переключать на лету в консоли («Безопасность хоста») с ревизиями и откатом, аналогично `file_operations`.

**Цель PR 4:** ввести разметку `telemetry: true` в каталоге, политику `SecurityPolicy.Telemetry` (`mask | drop | block`), «тихий sinkhole» (`drop`) и отдельный статус журнала `dropped`.

---

## 2. Детальный дизайн изменений

### 2.1. Разметка каталога (`console/endpoints`)
- В `endpoints.Entry` (`console/endpoints/catalog.go`):
  ```go
  // Telemetry marks provider telemetry/analytics endpoints governed by the
  // runtime telemetry policy (mask, drop, block). Functional store operations
  // (conversations, cloud tasks, onboarding, feature flags) leave this false.
  Telemetry bool `yaml:"telemetry,omitempty"`
  ```
- Валидация при загрузке (`Catalog.Load`):
  - Если `e.Telemetry == true` и `e.Support == SupportSupported` и `e.Operation` восстанавливаемая (`Generate` или `Complete`) → ошибка загрузки каталога (телеметрия не может быть генерацией).
  - `e.Telemetry == true` допустимо в сочетании с `support: unsupported` (например, Clearcut / Sentry в `endpoints.d/` — тогда при `telemetry: drop` они тихо гасятся с `200 OK`, а при `telemetry: mask` идут через `on_unsupported`).
- В `console/endpoints/builtin.yaml` проставить `telemetry: true` **только** на эндпоинтах телеметрии/аналитики:
  - **Anthropic:** `anthropic-event-logging`, `anthropic-event-logging-v2`, `anthropic-claude-code-metrics`, `anthropic-claude-code-feedback`, `anthropic-statsig`.
    - *Осознанно БЕЗ `telemetry: true`:* `anthropic-feature-flags` (`/api/eval/*`), `anthropic-feature-flags-authed` (`/api/eval-authed/*`), все `oauth/*`, `onboarding*`, `privacy-consents` — чтобы `drop` не ломал работу фичефлагов и аккаунта Claude Code.
  - **OpenAI / Codex:** `chatgpt-codex-analytics`, `chatgpt-codex-turn-costs`, `chatgpt-codex-otlp-metrics`, `chatgpt-codex-otlp-traces`, `chatgpt-codex-otlp-logs`.
    - *Осознанно БЕЗ `telemetry: true`:* `chatgpt-codex-tasks*`, `wham/*`, `codex/memories/*`, `runtime*`, `plugins*`, `record`, `openai-conversations*`.
  - **Google / AGY:** `telemetry.googleapis.com` (все 6 OTLP/HTTP + gRPC записей), `antigravity*-record-metrics` (`/v1internal:recordCodeAssistMetrics`), `antigravity*-record-client-event` (`/v1internal:recordClientEvent`).
    - *Осознанно БЕЗ `telemetry: true`:* `loadCodeAssist`, `onboardUser`, `fetchAvailableModels`, `*CodeAssistGlobalUserSetting`.
- Обновить шаблон `endpoints.d/telemetry.example.yaml`, проставив `telemetry: true` на Datadog, Sentry, Clearcut и корпоративном OTLP.

### 2.2. Политика безопасности (`console/policystore`, `console/policyctl`, `console`, `internal/config`, `plugins/cliproxy`)
- Константы значений в `console/policystore/model.go`:
  - `TelemetryMask = "mask"` *(по умолчанию)*
  - `TelemetryDrop = "drop"` *(тихий sinkhole)*
  - `TelemetryBlock = "block"` *(жёсткий 422)*
- В `SecurityPolicy` (`console/policystore/model.go:71-77`):
  ```go
  Telemetry string `json:"telemetry,omitempty" yaml:"telemetry,omitempty"` // "mask" | "drop" | "block"
  ```
  - В `DefaultSecurity()`: `Telemetry: TelemetryMask`.
  - В встроенном профиле `strict` (если в нём задаётся `Security`): `Telemetry: TelemetryMask` (либо `TelemetryDrop`? Оставить `TelemetryMask`, чтобы не менять неожиданно поведение существующих пользователей строгого профиля).
  - **Обратная совместимость со старыми `policy.db`:** при десериализации ревизии, в которой `security.telemetry == ""`, нормализовать в `TelemetryMask` до валидации. При явной передаче через API/YAML валидировать: `mask`, `drop` или `block` (пустое при обновлении не допускается, кроме legacy-чтения из БД).
- В `console/policy.go` (`HostCapabilities`):
  ```go
  SupportsTelemetryPolicy bool `json:"supports_telemetry_policy"`
  ```
  - MITM-прокси (`cmd/llm-guard/control.go` и тестовые harness): `SupportsTelemetryPolicy: true`.
  - CLIProxyAPI plugin (`plugins/cliproxy`): `SupportsTelemetryPolicy: false`.
  - В `console/policyctl/compile.go` (`checkHost`): если `!h.SupportsTelemetryPolicy && p.Security.Telemetry != "" && p.Security.Telemetry != policystore.TelemetryMask` → отказ валидации (`security.telemetry: cliproxy does not handle telemetry endpoints`).
- В `internal/config/config.go`:
  - В `BootstrapConfig` добавить `Telemetry string` (`yaml:"telemetry"`), по умолчанию `"mask"`, валидация `mask | drop | block`, проброс в `policyctl.Bootstrap`.
  - Обновить `config.example.yaml`, `config.public.example.yaml`, `config.production.example.yaml`.

### 2.3. Обработка в MITM-прокси (`internal/guard`)

Решение по `telemetry` принимается **в `Requestheaders`** (до чтения/парсинга тела, сразу после `unregistered` и `fileOperation`):

```go
case endpoint.Telemetry && fl.bundle.Security.Telemetry == config.TelemetryDrop:
    a.dropTelemetry(f, fl)
case endpoint.Telemetry && fl.bundle.Security.Telemetry == config.TelemetryBlock:
    a.blockTelemetry(f, fl)
```

#### Матрица поведения

| `security.telemetry` | Поддерживаемый формат | `support: unsupported` / неподдерживаемый формат | Ответ клиенту | В апстрим | Журнал |
|---|---|---|---|---|---|
| `mask` *(дефолт)* | Маскируется через `engine` | Обычный `on_unsupported` (`422` при `block`, пропуск при `pass`) | Реальный ответ / `422` | Маскированное тело / ничего | `masked` / `clean` / `blocked` |
| `drop` | **Sinkhole** | **Sinkhole** | Синтетический `200 OK` / `Grpc-Status: 0` | Ничего (`SentNothing`) | `dropped`, `reason: telemetry_dropped` |
| `block` | Отказ `422` (или gRPC error) | Отказ `422` (или gRPC error); `on_unsupported: pass` **не** обходит! | `422 {"reason":"telemetry_blocked"}` | Ничего (`SentNothing`) | `blocked`, `reason: telemetry_blocked` |

#### Формат синтетического ответа `dropTelemetry(f, fl)`
Выбор ответа по `Content-Type` запроса:
1. `grpcMedia(req.Header)` (`application/grpc*`):
   - `StatusCode: 200`
   - `Header: {"Content-Type": ["application/grpc"]}`
   - `Body: []byte{0, 0, 0, 0, 0}` *(валидный пустой 5-байтовый protobuf-фрейм `Export*ServiceResponse`)*
   - `Trailer: {"Grpc-Status": ["0"]}` *(работает благодаря PR 1!)*
2. `protoMedia(req.Header)` (`application/x-protobuf`):
   - `StatusCode: 200`
   - `Header: {"Content-Type": ["application/x-protobuf"]}`
   - `Body: nil` *(пустое тело — валидный пустой protobuf-ответ OTLP)*
3. `jsonMedia(req.Header)` (`application/json` / `*+json`):
   - `StatusCode: 200`
   - `Header: {"Content-Type": ["application/json"]}`
   - `Body: []byte("{}")`
4. Всё прочее (Sentry Envelope, Clearcut, `text/plain`, `application/octet-stream`, без `Content-Type`):
   - `StatusCode: 200`
   - `Body: nil`

> **Примечание про `blockTelemetry`:** аналогично `file_operations: block` и `provider_credentials: block`, `on_unsupported: pass` **не** пропускает `telemetry: block` — это осознанное решение политики, а не невозможность маскирования.

### 2.4. Статус журнала `dropped` и Консоль UI (`console/journal`, `console/inspector`, `console/ui/web`)

#### Журнал (`internal/guard/journal.go`, `console/journal`)
- В `internal/guard/decision.go`:
  - `statusDropped = "dropped"`
  - `reasonTelemetryDropped = "telemetry_dropped"`
  - `reasonTelemetryBlocked = "telemetry_blocked"`
- В `dropTelemetry`:
  - `fl.status = statusDropped`
  - `fl.reason = reasonTelemetryDropped`
  - `fl.forwarded = false`
  - `fl.record.Sent = journal.SentNothing`
  - Тела запроса/ответа в `fl.original` **не сохраняются** даже при `store_bodies: true` / `store_originals: true` (минимальная нагрузка на SQLite-журнал).
  - Запись в журнал идёт через стандартный путь `a.refusal(ctx, fl, d)` (уважает `audit_required`!).
- В `console/journal/analytics.go`:
  - Убедиться, что `dropped` учитывается отдельно (не увеличивает счётчик `blocked` и не ломает расчёт процентов/графиков).
  - В `FlowFilters` (`Statuses`) `dropped` автоматически появляется из SQLite `DISTINCT status`, но проверить все места, где статусы перечислены статически.

#### Консоль UI (`console/ui/web/`)
- `policy.js`:
  - В секции «Безопасность хоста» при `caps.supports_telemetry_policy` добавить элемент управления «Телеметрия агентов» с 3 вариантами (`mask` — «Маскировать», `drop` — «Гасить локально (200 OK)», `block` — «Блокировать (422)»).
- `flows.js`, `flow.js`, `lib.js`, `analytics.js`, `style.css`:
  - Добавить отображение статуса `dropped` (отдельный нейтральный бейдж, например «Погашен» / `dropped`, отличный от красного `blocked`), фильтр по статусу `dropped` и человекочитаемое описание причин `telemetry_dropped` и `telemetry_blocked`.

---

## 3. Тесты и критерии приёмки PR 4

- **`console/endpoints`:**
  - Валидация `telemetry: true` (отказ при `operation: generate`/`complete`, разрешение при `store` и `support: unsupported`).
- **`console/policystore` & `console/policyctl`:**
  - Чтение legacy `policy.db` без поля `security.telemetry` → нормализуется в `mask`.
  - Валидация `mask | drop | block`, отказ на неизвестном значении.
  - `HostCapabilities`: MITM принимает все 3 значения, `cliproxy` отклоняет `drop` и `block`.
- **`internal/guard`:**
  - Полная матрица тестов `(mask | drop | block) × (JSON | OTLP Protobuf | OTLP gRPC | unsupported) × (on_unsupported: block | pass)`.
  - Проверка, что при `drop` апстрим получает **0 запросов**, клиент получает `200` (и `Grpc-Status: 0` для gRPC), а журнал получает запись `status: "dropped"`, `reason: "telemetry_dropped"`, `OriginalRequest.Available == false`.
  - Проверка, что функциональные `store`-эндпоинты (`chatgpt-codex-tasks`, `openai-conversations`, `anthropic-feature-flags`, `antigravity-load-code-assist`) **не** дропаются при `telemetry: drop`.
- **`console/journal` & UI:**
  - Аналитика и фильтрация по статусу `dropped`.
  - Обновить browser/UI тесты консоли (если применимо, см. `docs/console/browser-tests.md`).
- **Проверки:**
  ```bash
  go test ./...
  (cd engine && go test ./...)
  (cd console && go test ./...)
  (cd plugins/cliproxy && go test ./...)
  scripts/check-engine-module.sh
  ```
- [ ] Все модули (`root`, `engine`, `console`, `plugins/cliproxy`) зелёные.
- [ ] Переключение `telemetry: mask ↔ drop ↔ block` в консоли работает на лету без перезапуска прокси.
- [ ] Обновлена документация `docs/configuration.md` и примеры конфигов.
