# Финальная рецензия безопасности (Claude)

Дата: 2026-11-30. Ветка `andreeyka/extract-masking-engine-module`, HEAD `d4fa48e` (162 коммита от `main 2069500`). Рабочая копия не менялась, коммитов нет. Пробы — во внешнем overlay `/home/user/llmguard-research/final-review-claude/`: `paths_test.go` и `joints_test.go`, логи `ops.log`, `joints.log`, `ws.log`. WS-пробы взяты из `/home/user/llmguard-research/s16-review-claude/`.

```sh
GOCACHE=/home/user/llmguard-research/gocache-shared
go test -p 1 -overlay …/final-review-claude/overlay.json  ./internal/guard -run TestFinalReviewOperations -v -timeout 40m   # PASS (вывод ниже)
go test -p 1 -overlay …/final-review-claude/overlay2.json ./internal/guard -run TestFinalReviewJoints -v -timeout 40m       # PASS
go test -p 1 -overlay …/s16-review-claude/overlay.json    ./internal/guard -run TestClaudeS16Probes -v -timeout 40m        # PASS
cd plugins/cliproxy && go test -p 1 ./internal/guard/ -count=1                                                            # ok (8.3 s)
```

Все пробы шли через настоящий listener прокси с заводской конфигурацией `{}` (`on_unsupported: block`, `mode: mask`) и записывающим провайдером. Канарейка — e-mail `canary.person@corp-example.com`.

## Итоговый вердикт

**В нынешнем виде отдавать владельцу с обещанием «нет пути утечки при настройках по умолчанию» нельзя.**

Есть один блокер — B1: операции провайдеров вне реестра уходят провайдеру как есть. Среди них операции, которыми пользуются целевые агенты: `POST /v1/messages/count_tokens` (Claude Code) и `POST /v1/responses/compact` / `…/codex/responses/compact` (сжатие истории Codex; CPA реализует этот маршрут именно для Codex, `CLIProxyAPI internal/api/server_routes.go:92`). Канарейка у провайдера в открытом виде, ответ клиенту 200.

Всё остальное, что я проверил, закрыто на отказ.

**Исправление B1 небольшое.** После него и после записи в документацию границ CPA (I1) работу можно отдавать.

## Пробы: операции вне реестра (`ops.log`)

Провайдер зарегистрирован с `/v1/messages`, `/v1/responses`, `/backend-api/codex/responses`; остальные пути — compatible или ничьи.

```
OP control /v1/messages           status=200 provider_requests=1 canary_in_clear=false
OP /v1/messages?beta=true         status=200 provider_requests=1 canary_in_clear=false
OP /v1/messages/count_tokens      status=200 provider_requests=1 canary_in_clear=true
OP /v1/messages/batches           status=200 provider_requests=1 canary_in_clear=true
OP /v1/responses/compact          status=200 provider_requests=1 canary_in_clear=true
OP /v1/responses/input_tokens     status=200 provider_requests=1 canary_in_clear=true
OP codex /responses/compact       status=200 provider_requests=1 canary_in_clear=true
OP /v1/completions                status=200 provider_requests=1 canary_in_clear=true
OP /v1/embeddings                 status=200 provider_requests=1 canary_in_clear=true
OP gemini :countTokens            status=200 provider_requests=1 canary_in_clear=true
OP /v1/conversations              status=200 provider_requests=1 canary_in_clear=true
OP responses metadata             status=200 provider_requests=1 canary_in_clear=false
```

## Пробы: стыки потоков (`joints.log`, `ws.log`)

| Стык | Результат |
|---|---|
| S1 бюджет × S14 matcher: история Claude 1.6 MB (логи с IP и код) | маскировано, канарейки нет |
| S9 реестр членов: неизвестный item или часть Responses, неизвестный блок Claude | 422 `unsupported_input`, 0 запросов |
| S9: `function_call_output`, `reasoning.summary`, `tool_result` вложенный, `system[]`, `document` text, `tool_use.input`, `instructions`, описания tools | маскировано |
| S9 × S16 W2: `metadata`, `user`, `prompt_cache_key`, `safety_identifier`, Claude `metadata.user_id` | маскировано |
| S16: `response.interrupt` с текстом | 1008 `websocket_unexpected_member`, 0 сообщений (W1 закрыт) |
| S16: вложенный `response`, `prompt.variables`, дубликат `input`, невалидный UTF-8, неизвестный item | 1008, 0 сообщений |
| S1 допуск × S11 учётные данные × S16 WS: продолжение и `append` без учётных данных, неизвестный `previous_response_id` | 1008 `backend_required` / `missing_parent` |

## Находки

| ID | Важность | file:line | Суть | Предложение |
|---|---|---|---|---|
| **B1** | **блокер** | `internal/guard/addon.go:155-163` (`!known → return`); `console/endpoints/builtin.yaml:1-34` | Защищаются только операции из реестра (точный путь или compatible). Любой другой POST на тот же хост провайдера или на compatible-шлюз — `count_tokens`, `responses/compact`, `responses/input_tokens`, `messages/batches`, `conversations`, `completions`, `embeddings`, Gemini `:countTokens`/`:embedContent` — не попадает в допуск и уходит как есть (`ops.log`). Это не `on_unsupported`, а отсутствие решения, поэтому `block` его не ловит. То же для WebSocket к незарегистрированной операции зарегистрированного хоста, например `wss://api.openai.com/v1/realtime`: upgrade не попадает в допуск, и сессия ретранслируется без маскирования (по коду; запуском не проверено). Claude Code использует `count_tokens`, Codex — `compact`; оба несут всю историю | (1) Добавить в реестр маскируемые операции того же формата: `/v1/messages/count_tokens` (claude), `/v1/responses/compact` и `/v1/responses/input_tokens` (openai-responses, ответ compact восстанавливать как Responses), `…/codex/responses/compact`, Gemini `*:countTokens` (gemini), а также compatible-варианты. (2) **Запрет по умолчанию для хостов провайдеров:** POST с телом или WS-upgrade на хост, у которого есть хоть одна запись реестра, но путь не совпал, — `unsupported` (под `block` отказ), если путь не указан явно в новом списке реестра `uninspected_operations` (например, `/v1/models`, `/v1/files` по решению владельца). Это декларативно, в духе `uninspected_methods`. Регрессия — `paths_test.go` |
| I1 | важно | CPA `internal/api/server_routes.go:93` (`/v1/alpha/search` → `codexAlphaSearch`, `:376-440`); `:94-107` (`/v1/live`, `/v1/realtime`, `internal/client/codex/live`) | В CPA эти маршруты не проходят через `intercept_before` и исполнитель плагина: alpha search сам выбирает учётную запись и шлёт тело к Codex, realtime и live — отдельный клиент. Поисковые запросы Codex и realtime-сессии идут мимо плагина даже с `required` и в строгом режиме. В `docs/plugins/cliproxy.md` этого нет | Записать в документацию плагина как границу защиты. В патч CPA (S4) — вызов перехватчиков для `alpha/search`, либо отключать эти маршруты в развёртывании с плагином. Проверить на стенде |
| I2 | важно (известное, по умолчанию) | `internal/config/config.go:96` (`StoreOriginals: true`, `StoreBodies: true`) | Журнал по умолчанию хранит оригиналы и тела на диске в SQLite открытым текстом (30 дней). Портал отдаёт их только с `reveal` (`console/inspector/service_journal.go:27-66`, `:102-115` — проверил), но файл журнала — копия всех секретов на машине. Так же было и в `main` | Решение владельца: по умолчанию `store_originals: false`, или шифровать тела журнала ключом, отдельным от маркерного (как в постоянной истории S10) |
| M1 | мелочь | `internal/guard/addon.go:418-425` (`uninspected_stream_response`) | Ответ больше `max_body_bytes` без SSE доходит клиенту как байты апстрима без восстановления (отмечено `partial`). Утечки к провайдеру нет, клиент видит маркеры | Документировать |
| M2 | мелочь | `docs/configuration.md` | Граница «защищается только операция из реестра» в пользовательской документации явно не сформулирована | После B1 записать правило запрета по умолчанию и список `uninspected_operations` |

## Что проверено и в порядке (кратко)

- **Прокси, путь запроса.** Допуск по заголовкам до чтения тела; все ошибки — в `unsupported`, `block` по умолчанию (`config.go:94`). `forwardable` принимает только полный `ForwardProtected` без `Fault` (`addon.go:337-348`). Тело заменяется только при `Changed`. Подписанное тело отказывается. PassUpstream — только если `bytes.Equal` с исходным ответом апстрима, иначе 502 `abort`. WS — по реестру, неизвестное закрывается. Туннель (S1 N1, C1, H1 — коммит `196de94`) закрыт прежними проверками.
- **Ключи.** Маркерный, ключ истории, индексный, прокси и админ обязаны отличаться (`cmd/llm-guard/history.go:115`, `public.go:45,52`). Fingerprint журнала — собственный ключ хранилища журнала.
- **Портал.** Вход требует ключ и на loopback (`cmd/llm-guard/console.go:43-49`). Тела и оригиналы находок — только со scope `reveal` (`service_journal.go:59-60,109-114`). L, M и S и CSRF/Origin подробно не перепроверял: опираюсь на S13 и S5 (без блокеров).
- **Плагин CPA.** Before-хук отказывает на неизвестный формат и операцию, без RequestID, при draining/not-ready/overload. Строгий режим без аттестации даёт 403. `count_tokens` в `required` — 501 (`plugins/cliproxy/internal/guard/request.go:55-160`). Тесты плагина проходят. `/v1/responses/compact` на стоковом CPA определяется как `generate` и маскируется в before-хуке, отказа нет (`metadata.go:82-96`).
- **audit_required.** Синхронная долговечная запись `EmitDurable` → `RecordDurable` (`console/journal/sink.go:81-84`); блокер S12 закрыт по коду, запуском не проверял.
- **Постоянная история.** Зашифрована (S10, моя повторная проверка с `SIGKILL`).

## Не проверено

- Вход L/M/S, билеты, CSRF и Origin запуском (только чтение и прежние рецензии S13/S5).
- Патченный CPA на стенде (`s7-stand`) с плагином: стенд не поднимал из-за ограничения памяти; опирался на юнит-тесты плагина и чтение кода CPA `dbe641f`.
- WS к незарегистрированной операции зарегистрированного хоста (`/v1/realtime`) — по коду, без запуска.
- Гонки (`-race`) и длинные прогоны.
