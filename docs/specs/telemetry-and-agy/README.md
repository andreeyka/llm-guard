# Спецификация: Телеметрия агентов (OTLP Protobuf / gRPC, Sinkhole), поддержка AGY и техдолг MITM/Engine

Набор спецификаций разбит на **4 независимых PR (фазы)**. Каждая фаза самодостаточна, имеет свой набор автотестов, security-инвариантов и критериев приёмки и может реализовываться в отдельной ветке/сессии.

## Контекст исследования

По итогам аудита агентов (Claude Code, OpenAI Codex CLI, Google Antigravity / AGY), MITM-прокси (`third_party/go-mitmproxy`, `internal/guard`, `engine`) и `CLIProxyAPI v8.1.8` (`plugins/cliproxy`):

1. **Claude Code** — 1st-party JSON на `api.anthropic.com` (`event_logging`, `claude_code/metrics`, `eval`, `feedback`) уже в `console/endpoints/builtin.yaml`. Не покрыты: `statsig.anthropic.com`, внешние стоки (Datadog — JSON-массив, Sentry — NDJSON envelope) и пользовательский OTLP (`http/protobuf`, `http/json`, `grpc`), куда при `OTEL_LOG_USER_PROMPTS=1` уходят сырые промпты.
2. **Codex CLI** — 1st-party JSON (`analytics-events`, `turn-costs`, `record`) и `ab.chatgpt.com/otlp/v1/*` уже в каталоге, но `ab.chatgpt.com` по умолчанию отправляет **OTLP Protobuf (`application/x-protobuf`)**, который сейчас падает с `422 unsupported_media_type`. Пользовательский `[otel]` (`otlp-http` / `otlp-grpc`) при `log_user_prompt = true` также отправляет промпты.
3. **AGY (Antigravity)** — сейчас в каталоге **отсутствует полностью**. Инференс на `cloudcode-pa.googleapis.com` и `daily-cloudcode-pa.googleapis.com` (`/v1internal:streamGenerateContent`, `:generateContent`, `:countTokens`) и телеметрия (`:recordCodeAssistMetrics`, `:recordClientEvent`) проходят сквозь MITM-прокси **без маскирования и без записи в журнал**.
4. **CLIProxyAPI (`plugins/cliproxy`) — вне скоупа.** В CPA v8.1.8 нет маршрутов телеметрии (отвечает `404`), плагин работает только с 4 модельными форматами (`openai`, `openai-response`, `claude`, `gemini`) и операциями `generate`/`count_tokens`, а внешние стоки телеметрии идут мимо `BASE_URL`. В `plugins/cliproxy` сохраняется только совместимость с `HostCapabilities` (отказ на неподдерживаемой политике `telemetry: drop/block` в Фазе 4).

## Порядок фаз и зависимости

```mermaid
flowchart LR
    P1["PR 1: Техдолг MITM и WireFormatJSON"] --> P2["PR 2: Поддержка AGY (v1internal)"]
    P1 --> P3["PR 3: OTLP Protobuf и unary gRPC"]
    P2 --> P4["PR 4: Политика telemetry, sinkhole и статус dropped"]
    P3 --> P4
```

> PR 2 (AGY) и PR 3 (OTLP Protobuf / gRPC) независимы между собой — после PR 1 их можно вести последовательно (рекомендуется сначала PR 2, т. к. он закрывает незащищённый инференс AGY) либо параллельно в разных worktree. PR 4 объединяет телеметрийные эндпоинты всех трёх агентов под единую политику управления в консоли.

| PR | Спецификация | Основные модули | Ключевой результат |
|---|---|---|---|
| **PR 1** | [01-mitm-json-arrays-and-trailers.md](01-mitm-json-arrays-and-trailers.md) | `engine`, `internal/guard`, `third_party/go-mitmproxy` | JSON-массивы верхнего уровня в `format: json`; проброс HTTP/2 `Trailer` (фикс gRPC) |
| **PR 2** | [02-agy-v1internal.md](02-agy-v1internal.md) | `engine`, `internal/guard`, `console/endpoints`, `testdata`, `docs` | Маскирование и потоковое восстановление AGY `v1internal` (`request`/`response` конверты) + метрики и служебные RPC |
| **PR 3** | [03-otlp-protobuf-and-grpc.md](03-otlp-protobuf-and-grpc.md) | `engine`, `internal/guard`, `console/endpoints`, `testdata`, `docs` | Zero-dep OTLP v1 Protobuf в `engine`, unary gRPC в MITM, `ab.chatgpt.com` / `statsig.anthropic.com` / `telemetry.googleapis.com` + шаблон `endpoints.d/` |
| **PR 4** | [04-telemetry-policy-and-sinkhole.md](04-telemetry-policy-and-sinkhole.md) | `console/endpoints`, `console/policystore`, `console/policyctl`, `console/journal`, `console/inspector`, `console/ui/web`, `internal/config`, `internal/guard`, `plugins/cliproxy` | Флаг `telemetry: true`, политика `telemetry: mask \| drop \| block`, тихий sinkhole (`200 OK` / `Grpc-Status: 0`), статус журнала `dropped` и UI консоли |

## Общие инварианты всех фаз

1. **Чистота модуля `engine`:** `scripts/check-engine-module.sh` обязан проходить на каждом PR (`CGO_ENABLED=0`, 0 новых внешних protobuf-зависимостей в `engine/go.mod`, закрытый `engine/internal/...`).
2. **Fail-closed по умолчанию:** любые повреждённые, неизвестные или нечитаемые структуры, способные скрывать пользовательский текст, отклоняются движком (`Coverage.Complete == false` / `Fault`).
3. **Защита от побочного эффекта «хоста провайдера»:** общие SaaS-хосты (`play.googleapis.com`, `http-intake.logs.datadoghq.com`, `*.ingest.sentry.io`) и произвольные OTLP-коллекторы **не** добавляются в `builtin.yaml`, а оформляются шаблоном в `endpoints.d/`.
4. **Обратная совместимость БД и конфигов:** существующие `policy.db` и `journal.db` обязаны открываться и работать без ручной миграции.
