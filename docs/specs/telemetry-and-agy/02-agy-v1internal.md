# PR 2: Полная поддержка AGY (Antigravity / Cloud Code `v1internal`) через MITM

- **Ветка (рекомендуемая):** `feat/agy-v1internal-mitm`
- **Зависимости:** рекомендуется после PR 1 (технически независим от PR 1 и PR 3)
- **Затрагиваемые модули:** `engine`, `internal/guard`, `console/endpoints`, `testdata/providers/antigravity`, `docs/clients.md`, `docs/configuration.md`

---

## 1. Проблема и цель

Сейчас трафик дефолтного **Google Antigravity (AGY IDE / `agy` CLI)** на `cloudcode-pa.googleapis.com`, `daily-cloudcode-pa.googleapis.com` и `daily-cloudcode-pa.sandbox.googleapis.com` проходит сквозь MITM-прокси `llm-guard` **без маскирования и без записи в журнал**, потому что:
1. Этих хостов нет в `console/endpoints/builtin.yaml`, а путь `/v1internal:streamGenerateContent` не совпадает с секцией `compatible` (`/v1/models/*:...`).
2. Протокол `v1internal` оборачивает стандартное тело Gemini в конверт:
   - **Запрос:** `{"project": "...", "model": "...", "userAgent": "antigravity", "requestType": "...", "requestId": "...", "request": { <Gemini GenerateContentRequest> }}`
   - **Ответ (буфер и SSE):** `{"response": { <Gemini GenerateContentResponse> }, "traceId": "..."}`
3. В `engine` сейчас поддерживаются только обёртки `generateContentRequest` и `requests`, но не `request` (вход) и не `response` (выход).

**Цель PR 2:** защитить весь трафик AGY через MITM — инференс (буферный и SSE с восстановлением маркеров/псевдонимов), `countTokens`, телеметрию (`recordCodeAssistMetrics`, `recordClientEvent`) и служебные RPC (`loadCodeAssist`, `onboardUser`, `fetchAvailableModels`, `getCodeAssistGlobalUserSetting`).

---

## 2. Детальный дизайн изменений

### 2.1. Расширение `WireFormatGemini` в `engine`

Выбрана стратегия расширения существующего `WireFormatGemini` (без создания отдельного публичного `Format`), т. к. внутри `request`/`response` используется 100% стандартный Gemini protocol (`contents`, `systemInstruction`, `tools`, `generationConfig`, `candidates`, `thoughtSignature`, `functionCall`/`functionResponse`), а различать трафик в журнале и политиках маршрутов позволяет `EndpointID`.

#### Запрос: `engine/internal/protocol/credentials.go` и `registry.go`
- В `nestedRequests[domain.WireFormatGemini]` (`credentials.go:40`):
  ```go
  domain.WireFormatGemini: {
      "generateContentRequest|generate_content_request": false,
      "request":  false,
      "requests": true,
  },
  ```
  Это автоматически:
  1. Подключает рекурсивный обход `nestedRequest("request")` в `geminiRequestMembers()` (`registry.go:499-507`), сохраняя все закрытые формы Gemini внутри `request` с путями `/request/contents/...`, `/request/systemInstruction/...`, `/request/tools/...`.
  2. Подключает обнаружение `provider_credentials` (`tools[].retrieval.externalApi.apiAuth.apiKeyConfig.apiKeyString`) внутри `request` автоматически!
- В `geminiRequestMembers()` (`registry.go:466-510`) зарегистрировать внешние и сессионные поля `v1internal`-конверта (чтобы они не читались как произвольный текст `readWhole` и не давали ложных срабатываний на ID-строках, но при этом проверялись по типу):
  - `project`: `identifierOf("project")`
  - `userAgent`, `user_agent`: `token(...)`
  - `requestType`, `request_type`: `token(...)`
  - `requestId`, `request_id`: `identifierOf(...)`
  - `sessionId`, `session_id`: `identifierOf(...)` (встречается как на верхнем уровне, так и внутри `request`)
- **Проверка `readWhole` для новых неизвестных полей конверта:** любые неожиданные поля верхнего уровня (не из списка выше) по-прежнему попадают под `readWhole` в `members()` — никакой текст не обойдёт правила незамеченным.

#### Проверка поддержки потокового маскирования: `engine/internal/protocol/stream_request.go`
- В `RequestDocument.MaskedStreamSupport(format)` (`stream_request.go:9-14`):
  - Для `domain.WireFormatGemini`: если `d.object.field("request")` является `*jsonObject`, проверять `supportsMaskedTextStream` и `validStreamFunctionTools` на **внутреннем** объекте `request` (а также убедиться, что на внешнем уровне нет неожиданных `tools`/`functions`).
  - Проверить поведение для `v1internal:streamGenerateContent` с `tools` (`functionDeclarations`) и без `tools`.

#### Восстановление буферного ответа: `engine/internal/protocol/response.go`
- В `responseRestorer.gemini(root *jsonObject)` (`response.go:158-165`):
  - Поддержать оба варианта:
    - канонический Gemini: `candidates` на верхнем уровне;
    - `v1internal`-конверт: объект `"response"` на верхнем уровне, внутри которого `candidates` (путь `/response/candidates/...`).
  - Пример:
    ```go
    func (r *responseRestorer) gemini(root *jsonObject) error {
        geminiCandidates := shape{"candidates": listHandler("candidates", func(w *redaction, candidate *jsonObject, path string) bool {
            if content := object(candidate.field("content")); content != nil {
                return w.object(geminiContent, content, joinPath(path, "content"))
            }
            return false
        })}
        if resp := object(root.field("response")); resp != nil && root.field("candidates") == nil {
            return r.walk(domain.WireFormatGemini, shape{"response": objectOf("response", geminiCandidates)}, root)
        }
        return r.walk(domain.WireFormatGemini, geminiCandidates, root)
    }
    ```
  - Внешние поля ответа (`traceId` и др.) остаются нетронутыми.

#### Восстановление потокового SSE-ответа: `engine/internal/protocol/wire_events.go`
- В `WireStream.inspect(f *heldFrame)` (`wire_events.go:49-86`, `case domain.WireFormatGemini`):
  - Если `o.field("candidates") == nil` и `resp := object(o.field("response")); resp != nil`, работать с `target = resp` и `basePath = "/response/candidates/"` (вместо `"/candidates/"`).
  - Все механизмы потокового восстановления (дельта-лейны `k+"/text"`, `geminiFragments` для `functionCall`/`functionResponse`, `r.part` для `executableCode`/`codeExecutionResult`, `signedPart` для `thoughtSignature`, определение терминального кадра по `finishReason` / `finish_reason`) продолжают работать без дублирования.
  - Внутрипотоковые ошибки `{"error": ...}` на верхнем уровне и `{"response": {"error": ...}}` должны корректно переводить поток в ошибку (`wire_events.go:17`).

### 2.2. Валидация формы запроса в `internal/guard/admission.go`
- В `inputMeta` (`admission.go:17-41`) добавить:
  ```go
  Request struct {
      Contents []struct {
          Parts []json.RawMessage `json:"parts"`
      } `json:"contents"`
      CachedContent string `json:"cachedContent"`
  } `json:"request"`
  ```
- В `route()` (`admission.go:60-78`) для `engine.Gemini`:
  - `hasWrappedContents := len(m.Request.Contents) > 0 && len(m.Request.Contents[0].Parts) > 0`
  - `wrappedCached := len(m.Request.Contents) == 0 && m.Request.CachedContent != ""`
  - `consistent = (hasContents || cached || hasWrappedContents || wrappedCached) && !hasMessages && !hasInput`
- Для `v1internal:countTokens` (`operation: count_tokens`): `route()` уже пропускает проверку формы `generate` (строка 57) и сразу отдаёт `engine.Gemini`.

### 2.3. Регистрация эндпоинтов AGY в `console/endpoints/builtin.yaml`

Для каждого из 3 хостов:
- `https://cloudcode-pa.googleapis.com` (`id` префикс: `antigravity-*`)
- `https://daily-cloudcode-pa.googleapis.com` (`id` префикс: `antigravity-daily-*`)
- `https://daily-cloudcode-pa.sandbox.googleapis.com` (`id` префикс: `antigravity-sandbox-*`)

Регистрируемые операции на каждом хосте:

| Путь | `format` | `operation` | `stream` | Назначение |
|---|---|---|---|---|
| `/v1internal:generateContent` | `gemini` | `generate` | `false` | Синхронная генерация |
| `/v1internal:streamGenerateContent` | `gemini` | `generate` | `true` | Потоковая генерация (SSE `?alt=sse`) |
| `/v1internal:countTokens` | `gemini` | `count_tokens` | `false` | Подсчёт токенов |
| `/v1internal:recordCodeAssistMetrics` | `json` | `store` | `false` | Метрики/телеметрия (в PR 4 получит `telemetry: true`) |
| `/v1internal:recordClientEvent` | `json` | `store` | `false` | Клиентские события (в PR 4 получит `telemetry: true`) |
| `/v1internal:loadCodeAssist` | `json` | `store` | `false` | Инициализация сессии, проект, tier |
| `/v1internal:onboardUser` | `json` | `store` | `false` | Онбординг пользователя |
| `/v1internal:fetchAvailableModels` | `json` | `store` | `false` | Список доступных моделей и квот |
| `/v1internal:getCodeAssistGlobalUserSetting` | `json` | `store` | `false` | Глобальные настройки пользователя |
| `/v1internal:setCodeAssistGlobalUserSetting` | `json` | `store` | `false` | Изменение глобальных настроек |

> **Напоминание про `credentials`:** AGY передаёт OAuth Bearer-токен в заголовке `Authorization` — он уже входит в `credentials.headers` в `builtin.yaml`, поэтому изоляция `Backend` для кеша и истории работает из коробки.

---

## 3. Живой smoke-прогон AGY (обязательный этап до мёрджа!)

Поскольку `cloudcode-pa.googleapis.com` и `daily-cloudcode-pa.googleapis.com` после регистрации становятся fail-closed «хостами провайдера», любой неучтённый `POST /v1internal:*` вернёт `422 unregistered_operation`.

Перед мёрджем PR 2 необходимо:
1. Поднять локальный `llm-guard` в режиме `mask` (с `on_unsupported: block` и включённым журналом).
2. Запустить `agy` CLI (и при наличии — Antigravity IDE) с `HTTPS_PROXY=http://127.0.0.1:8080` и доверием к локальному MITM CA (`NODE_EXTRA_CA_CERTS` / `SSL_CERT_FILE`).
3. Выполнить типовой сценарий: старт сессии → запрос с тестовым секретом (например, тестовым API-ключом или email) → tool call → получение потокового ответа → завершение.
4. Проверить в журнале консоли:
   - Нет ли `unregistered_operation` на `cloudcode-pa.googleapis.com` / `daily-cloudcode-pa.googleapis.com` (если обнаружатся новые `v1internal:*` методы — классифицировать и добавить в `builtin.yaml`).
   - В `SentRequest` к Google секрет заменён маркером/псевдонимом, а клиент получил восстановленный оригинал.
5. Задокументировать подключение AGY в `docs/clients.md` (раздел `### Antigravity (AGY)`) и добавить таблицу эндпоинтов в `docs/configuration.md`.

---

## 4. Тесты и критерии приёмки PR 2

- **Unit-тесты `engine`:**
  - `engine/internal/protocol/`: маскирование `{"project":"p","model":"m","userAgent":"antigravity","request":{"contents":[...],"systemInstruction":...,"tools":[...]}}` (вкл. `thoughtSignature`, `functionCall`, `functionResponse`, `provider_credentials`).
  - Восстановление буферного `{"response":{"candidates":[...]},"traceId":"t1"}` и потокового SSE (вкл. маркер, разрезанный между двумя SSE-чанками, и `functionCall` с аргументами).
  - Негативные тесты: `format_conflict`, невалидный `request` (`"request": "bad"`), неизвестный тип части внутри `request.contents`.
- **Фикстуры и матрица провайдеров:**
  - `testdata/providers/antigravity/` (по образцу `testdata/providers/vertex/` и `chatgpt/`): `generate`, `stream`, `count-tokens`, `record-metrics`, `record-client-event`, `load-code-assist`, `onboard-user`, `fetch-models`, `user-settings`, плюс daily/sandbox варианты.
  - Прогон `internal/guard/provider_matrix_test.go`.
- **Проверки:**
  ```bash
  go test ./engine/... ./console/endpoints/... ./internal/guard/...
  scripts/check-engine-module.sh
  ```
- [ ] Секреты в запросах AGY `v1internal` маскируются, ответы (буфер и SSE) восстанавливаются.
- [ ] Живой smoke-прогон `agy` через MITM проходит без `unregistered_operation`.
- [ ] `docs/clients.md` и `docs/configuration.md` обновлены.
