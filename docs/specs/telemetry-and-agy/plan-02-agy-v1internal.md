# План реализации PR 2: Полная поддержка AGY (Antigravity / Cloud Code `v1internal`) через MITM

- **Спецификация:** [02-agy-v1internal.md](02-agy-v1internal.md)
- **Ветка:** `feat/agy-v1internal-mitm`
- **Зависимости:** рекомендуется после PR 1 (технически независим от PR 1 и PR 3)

---

## 1. Найденные подводные камни и уточнения к спецификации

### 1.1. `responseRestorer.gemini` (`engine/internal/protocol/response.go:158-165`) — НЕ использовать `objectOf`!
В черновом сниппете спеки было `objectOf("response", geminiCandidates)`, что внутри вызывает `w.object(...)`, который отправляет **любые неперечисленные поля** (`usageMetadata`, `modelVersion`, `responseId`, `createTime`, `promptFeedback`) в `readWhole`, нарушая инвариант `responseRestorer.walk` (*«provider metadata is not model text»*).

**Правильная реализация:** передавать `resp` напрямую в `r.walk(domain.WireFormatGemini, s, resp)` (как сделано для OpenAI Responses в `wire_events.go:149`):
```go
func (r *responseRestorer) gemini(root *jsonObject) error {
	s := shape{"candidates": listHandler("candidates", func(w *redaction, candidate *jsonObject, path string) bool {
		if content := object(candidate.field("content")); content != nil {
			return w.object(geminiContent, content, joinPath(path, "content"))
		}
		return false
	})}
	if resp := object(root.field("response")); resp != nil && root.field("candidates") == nil {
		return r.walk(domain.WireFormatGemini, s, resp)
	}
	return r.walk(domain.WireFormatGemini, s, root)
}
```
`r.walk` сам берёт базовый путь из `resp` (`"/response"`), проходит только `candidates` и не трогает метаданные провайдера.

### 1.2. `inputMeta.Request` (`internal/guard/admission.go:17-41`) — использовать `json.RawMessage`!
Если объявить типизированную структуру `Request struct{...}` прямо в `inputMeta`, то `addon.go:304-308` (`json.Unmarshal(body, &meta)`) упадёт с `UnmarshalTypeError` (`invalid_json`) на любом `format: json` эндпоинте, где `"request"` окажется строкой/массивом, а также на негативном тесте `{"request": "bad"}` (вернёт `invalid_json` вместо `format_conflict`).

**Правильная реализация:** объявить `Request json.RawMessage `json:"request"`` и декодировать его во временную структуру **только внутри `case engine.Gemini:` в `route()`** (поддерживая и `cachedContent`, и `cached_content`).

### 1.3. Скрытые блокеры в `stream_request.go` (`supportsGeminiTextRequest`, `isPlainGeminiContent`, `validStreamFunctionTools`)
При `:streamGenerateContent` (`stream: true`) `exchange.go:441-451` вызывает `doc.MaskedStreamSupport(WireFormatGemini)`. Без правок реальный трафик AGY упадёт с `422 unsupported_stream` в трёх местах:
1. **`supportsGeminiTextRequest` (`stream_request.go:134-153`):** whitelist `generationConfig` не содержит `thinkingConfig`/`thinking_config` (а AGY / Gemini 2.5+ шлёт его почти всегда!), а также `responseMimeType`, `responseSchema`, `responseJsonSchema`, `responseModalities`, `seed`, `presencePenalty`, `frequencyPenalty`, `mediaResolution`, `responseLogprobs`, `logprobs` (все уже есть в `registry.go:1129-1150`).
2. **`isPlainGeminiContent` (`stream_request.go:179-204`):** допускает только `text`, `functionCall`, `functionResponse` — вложения скриншотов (`inlineData`/`fileData`) или `executableCode`/`codeExecutionResult` в истории AGY IDE вызовут `422 unsupported_stream`, хотя `registry.go` и `wire_events.go` их поддерживают.
3. **`validStreamFunctionTools` (`stream_request.go:28-31,42-87,115-126`):** пустой `"tools": []` сейчас возвращает `false` → `422 unsupported_stream`; плюс проверить допустимые символы `streamToolName` для Gemini (`.` / `:`, если AGY использует namespaced MCP-имена).

### 1.4. `userAgent` в `geminiRequestMembers()` (`registry.go:466-510`)
`token(...)` запрещает пробелы и скобки (вызывает `identifierText`), поэтому `"antigravity/1.15.8 (darwin; arm64)"` получит `422 unsupported_input`.

**Правильная реализация:** использовать `optionString("userAgent")` / `optionString("user_agent")` (проверяет строку/null + `immutableText`, но допускает пробелы и скобки). И обязательно добавить все новые ключи в `memberFixtures[domain.WireFormatGemini]` в `engine/internal/protocol/registry_test.go` (иначе упадёт `TestRegistryCoversEveryFormat`).

### 1.5. Фикстуры `testdata/providers/antigravity/` и согласование ID с PR 4
- `TestSyntheticProviderMatrix` (`internal/guard/provider_matrix_test.go:221-233`) требует строгого 1-в-1 соответствия всех ID `builtin.yaml` и `testdata/providers/*/*/exchange.json`.
- Для 10 операций × 3 хоста нужно создать **все 30 директорий** (разделив `get-user-setting` и `set-user-setting`).
- Суффиксы ID для совместимости с PR 4: `*-record-metrics`, `*-record-client-event`, `*-load-code-assist`.

### 1.6. Проверенные подсистемы, НЕ требующие изменений
- **Фрагмент-кеш (`fragments.go`)** пропускает `gemini`, а **полевой кеш (`field_cache.go`)** работает для `/request/...` из коробки, изолируясь по `Authorization` (`credentials.headers`).
- **`conversationOrder` (`request.go:106-127`)** автоматически работает внутри `nestedRequest("request")`.
- **`internal/guard/stream.go` и `match.go`**: корректно матчат `/v1internal:streamGenerateContent?alt=sse` (и `%3A`, и любой регистр) и снимают `Content-Encoding` на `text/event-stream`.
- **`console/inspector/messages.go:108-110`** уже разворачивает `case "request":` для отображения диалога в UI.
- **`signedPart` (`request.go:219-222`)**: части с `thoughtSignature`/`thought: true` не редактируются и не восстанавливаются (проверить на живом smoke-прогоне, не вешает ли AGY `thoughtSignature` на `functionCall` с замаскированными аргументами).

---

## 2. Пофайловый план изменений

1. **`engine/internal/protocol/credentials.go`**
   - В `nestedRequests[domain.WireFormatGemini]` (строка 40) добавить `"request": false`. Автоматически включает обход `request` в `geminiRequestMembers()` и поиск `provider_credentials` внутри `/request/tools/...`.
2. **`engine/internal/protocol/registry.go`**
   - В `geminiRequestMembers()` (строки 466–510) добавить:
     - `"project"`: `identifierOf("project")`
     - `"userAgent"`, `"user_agent"`: `optionString(name)`
     - `"requestType"`, `"request_type"`: `token(name)`
     - `"requestId"`, `"request_id"`: `identifierOf(name)`
     - `"sessionId"`, `"session_id"`: `identifierOf(name)`
3. **`engine/internal/protocol/stream_request.go`**
   - В `MaskedStreamSupport(format)`: для `WireFormatGemini` при наличии `inner := object(d.object.field("request"))` проверять отсутствие конфликтующих внешних `tools`/`functions`/`function_call`/`tool_choice`/`contents` и запускать `supportsMaskedTextStream(format, inner)` + `validStreamFunctionTools(format, inner.field("tools"))`. Отклонять вложенный `request.request` и не-объект `request`.
   - В `supportsGeminiTextRequest`: расширить whitelist `generationConfig` (добавить `thinkingConfig`, `responseMimeType`, `responseSchema`, `responseJsonSchema`, `_responseJsonSchema`, `responseModalities`, `seed`, `presencePenalty`, `frequencyPenalty`, `mediaResolution`, `responseLogprobs`, `logprobs` в обоих написаниях).
   - В `isPlainGeminiContent`: допустить `inlineData`/`inline_data`, `fileData`/`file_data`, `executableCode`/`executable_code`, `codeExecutionResult`/`code_execution_result`.
   - В `supportsMaskedTextStream` / `validStreamFunctionTools`: корректно обрабатывать пустой `"tools": []` и проверить символы `streamToolName` (`.` / `:`) для Gemini.
4. **`engine/internal/protocol/response.go`**
   - В `responseRestorer.gemini(root)`: разворачивать `resp := object(root.field("response"))` через `r.walk(domain.WireFormatGemini, s, resp)` при `root.field("candidates") == nil`.
5. **`engine/internal/protocol/wire_events.go`**
   - В `WireStream.inspect` (`case domain.WireFormatGemini:`):
     - при наличии `resp := object(o.field("response"))`: если `resp.field("error") != nil` → вернуть ошибку потока; если `o.field("candidates") == nil` → переключить `target = resp`, `basePath = "/response/candidates/"`.
     - В `r.part(...)` использовать `basePath + strconv.Itoa(i) + "/content/parts/" + strconv.Itoa(pos)`.
6. **`internal/guard/admission.go`**
   - В `inputMeta`: добавить `Request json.RawMessage `json:"request"`` и `CachedContentSnake string `json:"cached_content"``.
   - В `route()` (`case engine.Gemini:`): если `len(m.Request) > 0 && m.Request[0] == '{'`, распарсить внутренние `contents`/`cachedContent`/`cached_content` и допустить их в `consistent` (при `!hasMessages && !hasInput`).
7. **`console/endpoints/builtin.yaml`**
   - Добавить **30 записей** (10 операций × 3 хоста: `cloudcode-pa.googleapis.com` → `antigravity-*`, `daily-cloudcode-pa.googleapis.com` → `antigravity-daily-*`, `daily-cloudcode-pa.sandbox.googleapis.com` → `antigravity-sandbox-*`):
     - `<p>-generate` (`/v1internal:generateContent`, `format: gemini`)
     - `<p>-stream` (`/v1internal:streamGenerateContent`, `format: gemini, stream: true`)
     - `<p>-count-tokens` (`/v1internal:countTokens`, `format: gemini, operation: count_tokens`)
     - `<p>-record-metrics` (`/v1internal:recordCodeAssistMetrics`, `format: json, operation: store`)
     - `<p>-record-client-event` (`/v1internal:recordClientEvent`, `format: json, operation: store`)
     - `<p>-load-code-assist` (`/v1internal:loadCodeAssist`, `format: json, operation: store`)
     - `<p>-onboard-user` (`/v1internal:onboardUser`, `format: json, operation: store`)
     - `<p>-fetch-models` (`/v1internal:fetchAvailableModels`, `format: json, operation: store`)
     - `<p>-get-user-setting` (`/v1internal:getCodeAssistGlobalUserSetting`, `format: json, operation: store`)
     - `<p>-set-user-setting` (`/v1internal:setCodeAssistGlobalUserSetting`, `format: json, operation: store`)
8. **Документация (`docs/clients.md`, `docs/configuration.md`)**
   - `docs/clients.md`: раздел `### Antigravity (AGY)` + пример alias (обновить список проверенных клиентов после smoke-прогона).
   - `docs/configuration.md`: строка в таблице `## Эндпоинты`, упоминание `:streamGenerateContent` и `provider_credentials` для Antigravity.

---

## 3. Матрица тестов и фикстур

1. **`engine/internal/protocol/registry_test.go`:** 10 новых ключей в `memberFixtures[WireFormatGemini]` (вкл. `userAgent` с пробелами/скобками) + негативные кейсы в `refused[WireFormatGemini]`.
2. **`engine/internal/protocol/credentials_test.go` & `engine/request_shapes_test.go`:** `provider_credentials` внутри `request.tools`, `Coverage.Complete == true`, маскирование `request.contents`/`systemInstruction`/`tools`/`functionCall`/`functionResponse`, неизменность `thoughtSignature`, `readWhole` на неизвестных полях конверта.
3. **Тесты `stream_request` (`tools_test.go` / новый `agy_test.go`):** `MaskedStreamSupport` для `v1internal` (без tools, с tools, с `thinkingConfig`, с `inlineData`, пустой `tools: []`, негативные: `request: "bad"`, `request.request`, внешний `tools`/`contents`).
4. **`response_shapes_test.go` & `wire_stream_test.go`:**
   - Буферное восстановление `{"response":{"candidates":[...]},"traceId":"..."}` с проверкой, что `response.modelVersion`/`responseId` и `traceId` **не** восстанавливаются, и пути находок `/response/candidates/0/...`.
   - Потоковое SSE-восстановление: разрезанный маркер, разрезанный алиас, `functionCall`/`partialArgs`, `finishReason: "STOP"` + usage-only фрейм, ошибки `{"error":...}` и `{"response":{"error":...}}`.
5. **`console/endpoints/catalog_test.go`:** нормализация `/v1internal:streamGenerateContent?alt=sse`, `/V1INTERNAL%3AstreamGenerateContent`, fail-closed `Unregistered` на неизвестном `/v1internal:unknownMethod`, автоматическая проверка `TestCatalogStreamFlag`.
6. **`internal/guard/admission_test.go`:** `route` для `request.contents`, `request.cachedContent`, `request: "bad"` → `format_conflict`, конфликт `request` + `messages`; `format: json` с `"request": "not-an-object"` → не падает с `invalid_json`.
7. **`testdata/providers/antigravity/` (30 директорий):** по 10 `exchange.json` на каждый из 3 хостов для `TestSyntheticProviderMatrix` / `TestSyntheticProviderMatrixNative`.

---

## 4. Чеклист живого smoke-прогона AGY (до мёрджа)

1. Поднять локальный `llm-guard` (`mode: mask`, `on_unsupported: block`, `journal.enabled: true`, `store_originals: true`, `store_bodies: true`).
2. Запустить `agy` CLI (и при наличии Antigravity IDE) с `HTTPS_PROXY=http://127.0.0.1:8080` и доверием к локальному MITM CA (`NODE_EXTRA_CA_CERTS` / `SSL_CERT_FILE`).
3. Пройти сценарий: старт сессии → потоковый запрос с тестовым секретом → tool call / `functionResponse` (и по возможности thinking + `inlineData`) → завершение сессии.
4. Проверить журнал консоли:
   - **0 отказов `unregistered_operation`** на `cloudcode-pa.googleapis.com` / `daily-cloudcode-pa.googleapis.com` (если всплывут новые `v1internal:*` методы — добавить в `builtin.yaml` + фикстуры).
   - **0 отказов `unsupported_stream` / `unsupported_input`** (проверить фактические поля `userAgent`, `project`, `sessionId`, `generationConfig`, `tools`, `thoughtSignature`).
   - В `SentRequest` секрет замаскирован, в `ClientResponse` восстановлен, диалог рендерится в инспекторе.
5. Обновить `docs/clients.md` точными переменными окружения по результатам прогона.

---

## 5. Команды верификации

```bash
go test -race ./engine/... ./console/endpoints/... ./console/inspector/... ./internal/guard/...
# После коммита изменений в engine/:
scripts/check-engine-module.sh
```
