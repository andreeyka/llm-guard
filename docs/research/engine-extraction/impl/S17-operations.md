# S17. Операции провайдеров вне реестра

Дата: 2026-11-30. Ветка `andreeyka/s16-websocket`, влита интеграционная ветка `andreeyka/extract-masking-engine-module` (`d4fa48e`, ядро в `engine/internal`).

Закрывает блокер B1 финальной рецензии безопасности (`/home/user/llmguard-research/final-review-claude/final-security-review.md`) и мелочь M2. Раньше любой запрос с телом к операции провайдера, которой нет в реестре, уходил апстриму как есть. Пробы `ops.log` показали канарейку открытым текстом и ответ 200 для `count_tokens`, `responses/compact`, `input_tokens`, `batches`, `conversations`, `completions`, `embeddings` и Gemini `:countTokens`.

## Решения

### 1. Отказ по умолчанию: хост провайдера

- **Хост провайдера** — схема, хост (с маской, как в записи) и порт любой записи `endpoints`, встроенной или своей. Отдельного списка хостов нет, решение выводится из реестра: `Catalog.Unregistered`. Записи `compatible` хост провайдером не делают: шлюз на произвольном хосте защищают его пути.
- **Что отклоняется.** Запрос к хосту провайдера с телом (`requestHasBody`) или WebSocket-upgrade, если путь не совпал ни с записью, ни с совместимым путём. Причина `unregistered_operation`, через общий `unsupported`: при `block` — 422 и 0 байт провайдеру, при `pass` — пересылка с записью «passed». Решение принимается в `Requestheaders`, до чтения тела. Запрос без тела проходит, как и раньше (`GET /v1/models`, `DELETE`, `POST …/cancel` без тела).
- **`uninspected_operations`** — новый раздел реестра: `{id, url, methods}`. Перечисленные операции хоста провайдера проходят без проверки с названными методами, с телом или без. Методы обязательны: `GET models/*` не должен пропускать `POST models/x:embedContent`. Встроенный список — `GET` моделей OpenAI, Anthropic и Gemini (на случай `GET` с телом). Слои дополняют список.
- **WebSocket** к незарегистрированной операции хоста провайдера (`/v1/realtime`) отклоняется так же, до upgrade апстрима.
- **Частных случаев в Go нет.** Есть одно общее правило по операции: проверка формы тела (`format_conflict` в `route`) действует только для `generate`. Тела других операций разбирает реестр членов формата целиком.

### 2. Операции в реестре

У записи `endpoints` и `compatible` появилось поле `operation` (`engine.Operation`). В движке добавлены `Complete`, `Embed`, `Store` и `Operation.Valid` (были `Generate`, `CountTokens`). Маскирование у всех операций одинаковое. Восстанавливается только `generate`, ответы остальных доставляются как есть: `restores()` в движке был таким и раньше. Минимальная правка ядра: проверка восстановимости потока (`unsupported_stream`) применяется только к `Generate`, поток другой операции прозрачный.

| Запись | URL | Формат | operation |
|---|---|---|---|
| `openai-responses-compact`, `chatgpt-codex-compact`, `azure-responses-compact` | `…/responses/compact` | openai-responses | generate (ответ восстанавливается как Responses; если форма другая — PassUpstream) |
| `openai-responses-input-tokens` | `/v1/responses/input_tokens` | openai-responses | count_tokens |
| `openai-conversations`, `openai-conversation-items` | `/v1/conversations`, `/v1/conversations/*/items` | openai-responses (`items` — элементы input) | store |
| `openai-completions`, `azure-completions`, `deepseek-fim`, `mistral-fim` | completions, FIM | openai-chat (`prompt`, `suffix`) | complete |
| `openai-embeddings`, `azure-embeddings`, `mistral-embeddings` | embeddings | openai-chat (`input`) | embed |
| `anthropic-count-tokens` | `/v1/messages/count_tokens` | claude | count_tokens |
| `gemini-count-tokens`, `vertex-count-tokens` | `*:countTokens` | gemini (`contents` или `generateContentRequest`) | count_tokens |
| `gemini-embed`, `gemini-batch-embed` | `*:embedContent`, `*:batchEmbedContents` | gemini (`content`, `requests`) | embed |
| `vertex-claude`, `vertex-claude-stream`, `vertex-claude-count-tokens` | Claude на Vertex AI (`rawPredict`, `streamRawPredict`, `count-tokens:rawPredict`) | claude | generate / count_tokens |
| `gemini-openai-chat`, `vertex-openai-chat`, `xai-chat` | OpenAI-совместимый Chat | openai-chat | generate |
| `xai-messages`, `deepseek-anthropic` | Anthropic-совместимый Messages | claude | generate |

Совместимые пути (любой хост): `/v1/messages/count_tokens`, `/v1/responses/compact`, `/v1/responses/input_tokens`, `/v1/completions`, `/v1/embeddings`, `/v1/models/*:countTokens`, `/v1beta/models/*:countTokens`.

**Vertex AI global.** Глобальная точка `aiplatform.googleapis.com` (локация `global`, без регионального префикса; её использует Claude Code на Vertex с регионом `global`) не подходила под `*-aiplatform.googleapis.com`. Она не была хостом провайдера, и запросы к ней уходили немаскированными — это было и до S17. Теперь для неё добавлены те же семь операций, что и для региональных точек: `vertex-global-*`.

Записи сверх списка задания (xAI Chat и Messages, Gemini и Vertex OpenAI-совместимый Chat, Claude на Vertex, FIM DeepSeek и Mistral, embeddings и completions Azure) добавлены потому, что отказ по умолчанию иначе сломал бы их у агентов. До S17 они уходили немаскированными.

**Адаптеры формата (реестр `requestMembers`, `engine/internal/protocol`).** Новых форматов нет, члены добавлены в реестры существующих:
- Responses `items` — разговор, обходится как `input`;
- Chat `prompt` и `input` (`promptTextOf`: строка или список строк; список токенов отклоняется), `suffix` (текст), `echo`, `best_of`, `dimensions`, `encoding_format` (опции);
- Gemini `generateContentRequest` (вложенный запрос, `nestedRequest`), `content` (элемент), `requests` (список вложенных запросов), `title` (текст), `taskType`, `outputDimensionality` (опции), в обоих написаниях.

Реестр собирается в `init`, потому что вложенный запрос обходится тем же реестром.

### 3. Файлы и пакеты

`support: files` у записи — загрузка или пакет, содержимое которых прокси прочитать не может (multipart, ссылки на загруженные файлы):
- OpenAI: `files`, `uploads`, `uploads/*/parts`, `batches`;
- Anthropic: `files`, `messages/batches`;
- Gemini: `upload/v1beta/files`, `*:batchGenerateContent`.

Политика `file_operations: block | allow` (по умолчанию `block`) — ключ конфигурации прокси:
- `block` — отказ `file_operation`; `on_unsupported: pass` его не обходит, как и `provider_credential`;
- `allow` — пропуск без маскирования с записью «passed».

Разбор multipart в объём не входит. Пакеты с встроенными запросами (Anthropic `messages/batches`) тоже отнесены к `files`: маскирование вложенных `params` — возможная следующая правка.

### 4. Тесты (через настоящий прокси)

- `TestProviderOperationsMaskedOrRefused` — регрессия проб рецензента (`ops.log`) и новые случаи. Маскированные: канарейки нет в теле у провайдера, ровно 1 запрос. Отклонённые: 422 с причиной, 0 запросов. Это `messages/batches`, Codex `compact` и `embedContent` на хосте без такой записи, `conversations`, `realtime/sessions`, а также `completions` со списком токенов (`unsupported_input`).
- `TestRealtimeUpgradeRefused`: WS `/v1/realtime` на хосте провайдера — 422 `unregistered_operation`, 0 запросов.
- `TestUnregisteredOperationScope` (`block`/`pass`):
  - хост вне реестра получает запрос как раньше;
  - `uninspected_operations` с `POST` проходит;
  - `GET /v1/models` проходит;
  - неизвестная операция при `block` отклоняется, при `pass` пересылается.
- `TestSyntheticProviderMatrix` и `…Native` (TLS с обеих сторон): фикстура на **каждую** запись встроенного каталога (58), 42 новые в `testdata/providers`. Проверяется точное тело у провайдера (каждый e-mail стал маркером), ответ клиенту (generate — восстановлен, прочие — как есть), операция и support записи, `files` при `block` (0 запросов, `file_operation`) и `allow` (как есть).
- Реестры:
  - `TestRegistryCoversEveryFormat`: фикстуры новых членов и 10 новых отказов по форме;
  - `TestWebSocketProtocols` и тесты каталога.
- Обновлены по смыслу два теста: случай `tracker` в `TestUnsupportedNeverReachesUpstream` (другой путь того же хоста теперь отклоняется) и `TestWebSocketTransport` (upgrade к неизвестному пути хоста провайдера отклоняется, к другому хосту ретранслируется).

## Проверки

Все прогоны с `-p 1`, `GOCACHE=/home/user/llmguard-research/gocache-shared`, `internal/guard` с `-timeout 40m`. Скрипт — `/home/user/llmguard-research/s17-scripts/checks.sh`, логи — `s16-logs/s17-*.log`.

| Проверка | Результат |
|---|---|
| `gofmt -l` (корень без third_party, engine, console, plugins/cliproxy) | пусто |
| `go vet ./...` в четырёх модулях, `go vet -tags 'acceptance loadtest' ./test/acceptance/` | чисто |
| `go test ./...` engine | ok (12 пакетов) |
| `go test ./...` console | ok (11) |
| `go test ./...` корень | ok (6, `internal/guard` ≈ 40 s) |
| `go test ./...` plugins/cliproxy | ok (4) |
| `go test -tags acceptance ./test/acceptance/` | ok |
| `scripts/check-engine-module.sh` | ok (223 пакета, внешний модуль без replace маскирует 310 правилами, `engine/internal` закрыт) |

Первый полный прогон нашёл два теста, исправленных по смыслу:
- конформанс `operation_mismatch` использовал `"embed"` как неизвестную операцию — теперь `"translate"`;
- `TestWebSocketAppendAfterUnknownAnswerRefused` читал журнал до записи. После W6 сообщение, пропущенное по `pass`, журналируется после отправки, и тест теперь ждёт запись (5 прогонов подряд — ok).

`-race` в этом потоке не гонялся.

## Ломающие изменения

Описаны в `docs/configuration.md` («Операции провайдера и отказ по умолчанию», «Миграция: операции вне каталога (S17)») и в `MIGRATION.md` (п. 1.9):
- операция вне каталога на хосте провайдера отклоняется;
- файлы и пакеты отклоняются (`file_operations: allow` возвращает пропуск);
- новые ключи каталога `operation`, `support: files`, `uninspected_operations`;
- в движке новые операции, проверка потока только для `Generate`.

## Открытые вопросы

1. **Весь хост — провайдер.** `chatgpt.com` стал хостом провайдера из-за записи Codex. POST веб-интерфейса ChatGPT и прочие операции Codex вне `codex/responses` (например `wham/tasks`) через прокси теперь отклоняются. Если это нежелательно, нужен префикс области в записи или пункты `uninspected_operations`.
2. **Телеметрия Claude Code** (`POST api.anthropic.com/api/event_logging/batch`) теперь отклоняется. Пользовательских промптов в ней нет, но и проверить её нельзя. Если отказ мешает, владелец может внести её в `uninspected_operations`.
3. **Пакеты со встроенными запросами** (Anthropic `messages/batches`, OpenAI batches через `.jsonl`) — только политика `file_operations`. Маскирование `params` внутри Anthropic batches — отдельная задача.
4. **Ответы `complete` не восстанавливаются**: маркер в тексте completion клиент увидит маркером. Восстановление устаревших completions потребовало бы адаптера ответа.
5. **I1 рецензии** (маршруты CPA `alpha/search`, `realtime`, `live` мимо плагина) в объём S17 не входил.

## Продолжение: решения координатора по открытым вопросам

Интеграционная ветка влита (`f11cebe`, «Merge S17»).

### Операции Codex CLI на chatgpt.com

Список взят из бинарника Codex CLI на машине: `@openai/codex-linux-x64`, строки вызовов к `https://chatgpt.com/backend-api`. Codex обращается к:
- `codex/responses` (HTTP и WS) и `codex/responses/compact` — были;
- `wham/*` — облачные задачи `tasks`, `tasks/list`, usage-запросы `usage/thread_usage/query` и `usage/thread-estimates/query`, `settings/user`, `rate-limit-reset-credits/consume`, `accounts/check`, `accounts/send_add_credits_nudge_email`, `workspace-messages`, `security-setup`, а также `GET`-ресурсы `environments`, `profiles/me`, `config/bundle`, `agent-identities/jwks`;
- `codex/memories/*`, `codex/analytics-events/events`, `connector_openaisupplied_history`;
- `/codex-backend/agent-identity`.

Все операции с телом объявлены в реестре с форматом `json` и операцией `store`; для облачных задач — `wham/tasks`, `wham/tasks/*` и `wham/tasks/*/*`. `GET`-операции без тела проходят по `uninspected_methods`. Остальной веб ChatGPT получает отказ.

`intercept.bypass` работает по хосту и снимает защиту со всего `chatgpt.com`, включая Codex. Поэтому в `configuration.md` («ChatGPT в браузере») описаны оба варианта, а также рекомендация исключать `chatgpt.com` в настройках прокси браузера.

Не объявлены, потому что по строкам бинарника неясны метод и тело: `/backend-api/record`, `/backend-api/runtime`, `/backend-api/plugins/…`, OTLP-метрики и `…/v1/analytics/codex/turn-costs`. Если Codex шлёт туда тело, запрос получит `unregistered_operation`, и путь можно добавить одной записью.

### Телеметрия Claude Code

По строкам бинарника Claude Code объявлены с форматом `json`:
- `api/event_logging/batch` и `api/event_logging/v2/batch` — события;
- `api/eval/*` и `api/eval-authed/*` — флаги GrowthBook с атрибутами пользователя, включая e-mail;
- `api/claude_code/metrics`;
- `api/claude_cli_feedback` — отзыв, может содержать фрагмент разговора.

Каждое строковое значение проверяется правилами, так что Claude Code работает, а секреты из событий не уходят.

### Формат `json` (минимальная правка ядра)

- `engine.JSON` / `domain.WireFormatJSON`: JSON-объект без протокола модели. `redaction.document` читает каждое строковое значение на любой глубине в порядке ключей; ключи не читаются.
- Тело, которое не является объектом, отклоняется (`unsupported_input`).
- Ответ не восстанавливается: `Begin` отказывает `json` с `generate` или `complete`, каталог тоже.
- Реестр членов для `json` не нужен: формат и есть «прочитать всё».

### Ответы completions и FIM восстанавливаются

`Operation.restored()` — это `Generate` и `Complete`: `restores()` в движке и проверка восстановимости потока. Restorer Chat читает `choices[].text`, а потоковый — `choices[].text` чанков в отдельной полосе `<index>/completion`. Маркер, разрезанный между чанками, восстанавливается.

### Тесты (настоящий прокси)

- `TestCodexTasksAndClaudeTelemetryMasked`: облачная задача Codex и пакет событий Claude Code уходят провайдеру без e-mail и ключа, ответ проходит как есть. POST веба ChatGPT (`/backend-api/conversation`) на том же хосте — 422 `unregistered_operation`, 0 запросов.
- `TestCompletionAnswersRestored`: ответ completion восстанавливается одним телом и в потоке из чанков по 3 байта, где каждый маркер разрезан.
- Матрица на все записи каталога, теперь 79, локально и через TLS. 21 новая фикстура `json`. Фикстуры completions/FIM переделаны: ответ несёт e-mail и восстанавливается, есть SSE-случай.
- `TestJSONDocumentReadsEveryString` (engine/protocol): все строки на любой глубине, ключи не тронуты, корень не объект — отказ.

### Проверки продолжения

`/home/user/llmguard-research/s17-scripts/checks.sh`, все с `-p 1`, `internal/guard` с `-timeout 40m`:
- `gofmt -l` пуст в четырёх модулях, `go vet` чисто, в том числе `-tags 'acceptance loadtest'`;
- `go test ./...` ok: engine (12 пакетов), console (11), корень (6), plugins/cliproxy (4);
- acceptance ok;
- `scripts/check-engine-module.sh` ok.

`-race` не гонялся.

## Продолжение 2: оставшиеся вызовы Codex и Claude Code

Интеграционная ветка влита (`19af6c8`). Точные адреса — по строкам бинарника Codex CLI на машине.

| Адрес | Что | Решение |
|---|---|---|
| `https://chatgpt.com/backend-api/record` | фрагменты транскрипта realtime («realtime transcript chunk») | json |
| `https://chatgpt.com/backend-api/runtime`, `runtime/*` | регистрация и авторизация runtime | json |
| `https://chatgpt.com/backend-api/plugins/*`, `plugins/*/*` | маркетплейс и экспорт плагинов (`plugins/export/curated`) | json |
| `https://chatgpt.com/backend-api/wham/remote/control/environments` | удалённое управление | json |
| `https://api.chatgpt.com/v1/analytics/codex/turn-costs` | стоимость ходов | json; `api.chatgpt.com` стал хостом провайдера |
| `https://ab.chatgpt.com/otlp/v1/metrics` (и `traces`, `logs`) | встроенный экспорт OTLP Codex | json при `application/json`; protobuf — отказ `unsupported_media_type` общим правилом `jsonMedia`, без частного случая |
| `https://gov.chatgpt.com/backend-api/runtime` | Codex для ChatGPT Gov | json. Хост стал хостом провайдера, поэтому объявлены и его `codex/responses` (с WS) и `compact`, иначе Codex Gov получил бы отказ |

Claude Code: вызовы с телом в обычной работе по строкам его бинарника — `api/oauth/claude_cli/create_api_key`, `oauth/account/settings`, `oauth/local_pairing`, `organizations/*/claude_code/onboarding` и `/*`, `oauth/organizations/*/overage_credit_grant`, `referral/redemptions`, `admin_requests`, `plugin_ratings`, `v1/privacy-consents`. Все с форматом json. `GET`-вызовы (`hello`, `claude_code/settings`, `policy_limits`, `oauth/usage`, `profile`, …) проходят без тела, как и прежде. Обмен OAuth-токенов идёт на `console.anthropic.com` и `claude.ai`; это не хосты провайдера, прокси их не меняет.

Телеметрию Codex можно выключить: `[analytics] enabled = false` в `~/.codex/config.toml` (строка из справки бинарника). Описано в `configuration.md` («Телеметрия Codex (OTLP)»).

Тесты:
- `TestCodexRecordAndOTLP` (настоящий прокси): транскрипт `record` и OTLP в JSON уходят без канарейки, OTLP в protobuf с канарейкой — 422 `unsupported_media_type`, 0 запросов у провайдера;
- матрица — все 103 записи каталога, 24 новые фикстуры, локально и через TLS.

Проверки (`checks.sh`, `-p 1`, `internal/guard` с `-timeout 40m`):
- `gofmt` пуст, `go vet` чисто;
- `go test ./...` ok в engine (12), console (11), корне (6), plugins/cliproxy (4);
- acceptance ok, `scripts/check-engine-module.sh` ok.
