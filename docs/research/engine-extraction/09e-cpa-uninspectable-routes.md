# 09e. Патч CPA: маршруты мимо проверки плагина при `required`

Поток S4e, по итогам финальной рецензии безопасности (I1). Дата: 2026-11-30.

## TL;DR

1. **Коммит** `06d80c90 feat(plugins): close routes that bypass plugin inspection under required` поверх `a8b4e247` в ветке `llmguard/required-and-selected-executor` (`/home/user/llmguard-research/cpa-patches`). Автор Andreeyka, push нет. Размер: +118/−22 строк кода, +117 строк тестов, три файла.
2. **Выбор — закрывать, а не пропускать через перехватчики.** Пока хотя бы один плагин настроен с `plugins.configs.<id>.required: true`, клиентские маршруты, чьё содержимое уходит апстриму мимо перехватчиков и исполнителей плагина, отвечают **403** с `"type": "uninspectable_route"`. Без `required` поведение прежнее (проверено на стенде).
3. **Список явный** (`UninspectableRoutes`, сверен по коду v8.1.8), 19 шаблонов:
   - Codex Alpha Search: `/v1/alpha/search`, `/backend-api/codex/alpha/search`;
   - Codex live и realtime: `/v1/live`, `/v1/live/:call_id` и 13 маршрутов `/v1/realtime*`;
   - туннель `/v1/tunnel`;
   - Muse Code: `/muse-code/search`, `/muse-code/browser_open`.
4. **Осознанное исключение:** `plugins.allow-uninspectable-routes: ["/v1/realtime/sessions", …]` оставляет выбранный маршрут открытым, если владелец сознательно принимает этот путь без защиты.
5. **Защита от тихих обходов при обновлении CPA.** Тест инвентаризации `TestClientRouteInventory` падает, если CPA регистрирует клиентский маршрут, не отнесённый к проверяемым, к маршрутам без пользовательского содержимого или к непроверяемым.
6. **Сквозная проверка на стенде:** с `required` все 11 опрошенных маршрутов получили 403 `uninspectable_route`, апстрим — 0 запросов. Без `required` ответы те же, что на стоковом CPA. Исключение работает (2 маршрута открыты), обычный трафик (8 форматов) маскируется как раньше.
7. Тесты CPA зелёные (`-p 1`). Экспорт обновлён: 9 `.patch` и bundle. В §6 — точный текст для `docs/plugins/cliproxy.md`.

## 1. Инвентаризация маршрутов (v8.1.8)

Источник: `internal/api/server_routes.go:55-155`, обработчики в `sdk/api/handlers/**`, `internal/api/server_routes.go:255-480` (alpha search), `internal/client/codex/live`, `internal/client/musecode`, `internal/wsrelay`. Список клиентских маршрутов взят из живого Gin-движка тестового сервера: 67 регистраций. Управление (`/v0`, `/v8`) и ресурсы плагинов в него не входят.

| Класс | Маршруты | Почему |
|---|---|---|
| **Проверяются плагином** (22) | `/v1/chat/completions`, `/v1/completions`, `/v1/messages`, `/v1/messages/count_tokens`, `/v1/responses` (POST и WS), `/v1/responses/compact`, `/backend-api/codex/responses` (+`/compact`), `/v1/images/generations`, `/v1/images/edits`, `/v1/audio/speech`, `/v1/tts`, `/v1/videos*` (5), `/openai/v1/videos*` (3), `/v1beta/models/*action`, `/v1beta/interactions` | Обработчики доходят до `Execute*WithAuthManager` / `ExecuteProtocol*` / `ExecuteImage*` → `executeWithAuthManagerFormats` и аналоги: гейт `required`, маршрутизация, перехватчики, исполнители плагинов. Проверено по цепочке вызовов каждого обработчика |
| **Без пользовательского содержимого** | `/`, `/healthz`, `/management.html`, `/v1/models`, `/v1/models/*model`, `/v1beta/models`, OAuth-колбэки (5), `/muse-code/models` (собирается локально), `/muse-code/config` (GET без тела) | Промпта нет |
| **Транспорт хоста, не клиентский путь** | `/v1/ws` (`wsrelay`, регистрируется сервисом) | По нему хост отдаёт подключённым клиентам Gemini-запросы, которые уже прошли исполнение и хуки |
| **Мимо проверки плагина** (19) | см. ниже | — |

Маршруты мимо проверки:

| Маршрут | Как идёт мимо плагина |
|---|---|
| `POST /v1/alpha/search`, `POST /backend-api/codex/alpha/search` | `codexAlphaSearch` спрашивает у `model.route` только модель. Принимается лишь цель `provider/codex`, иначе 503 (`server_routes.go:300-305`). Дальше обработчик сам выбирает credential Codex и отправляет тело HTTP-запросом |
| `/v1/live`, `/v1/live/:call_id`, `/v1/realtime`, `/v1/realtime/calls`, `/v1/realtime/calls/:call_id`, `…/hangup`, `…/accept`, `…/reject`, `…/refer`, `/v1/realtime/client_secrets`, `/v1/realtime/sessions`, `/v1/realtime/transcription_sessions`, `/v1/realtime/translations` (GET и POST), `/v1/realtime/translations/client_secrets` | Отдельный клиент `codexlive`: WebRTC/SDP, WebSocket, создание сессий с инструкциями |
| `/v1/tunnel` (все методы) | Туннель WebSocket ретранслирует непрозрачные пакеты между устройствами арендатора (`docs/websocket-tunnel.md`) |
| `POST /muse-code/search`, `POST /muse-code/browser_open` | `musecode` пересылает тело в апстрим Meta напрямую |

## 2. Что сделано

**Почему закрывать, а не пропускать через перехватчики.** У этих маршрутов нет форматов, которые понимает движок: поиск Codex, SDP/WebRTC, бинарные туннельные пакеты, Muse Code. Вызов перехватчиков дал бы плагину тело, которое он не умеет маскировать, и всё равно закончился бы отказом. Для realtime, кроме того, данные идут медиапотоком, а не HTTP-телом. Закрытие честно и одинаково для всех случаев, исключение задаёт владелец.

**Код:**
- `internal/api/uninspectable_routes.go`:
  - `UninspectableRoutes` — шаблон и причина;
  - `inspectionGate(pattern)` — Gin-обработчик;
  - `requiredPluginIDs(cfg)`.
- Гейт читает **текущую конфигурацию** (`getConfig()`), так что учитывается перезагрузка.
- `required` считается по конфигу, а не по активности плагина: недоступный обязательный плагин тоже закрывает эти маршруты.
- Ответ `403`:

  ```json
  {"error":{"type":"uninspectable_route","code":"uninspectable_route","route":"/v1/alpha/search",
   "message":"/v1/alpha/search bypasses plugin request interceptors and executors, so it is disabled while a required plugin is configured (allow it with plugins.allow-uninspectable-routes)"}}
  ```

  ID плагинов в ответ не попадают: `/v1/tunnel` аутентифицирует только внутри обработчика, и раскрывать конфигурацию без ключа незачем.
- `internal/api/server_routes.go`: гейт вставлен в 22 регистрации. Для realtime — после промежуточного обработчика аутентификации: без ключа, как и раньше, 401.
- `internal/config/config_types.go`: `plugins.allow-uninspectable-routes` (список шаблонов, по умолчанию пуст).

## 3. Тесты

- `TestClientRouteInventory` — каждый зарегистрированный клиентский маршрут отнесён к одному из трёх классов, и каждый шаблон списка действительно зарегистрирован.
- `TestUninspectableRoutesRejectedWhileRequiredPluginConfigured`:
  - по всем регистрациям из списка (с учётом методов) с `required` — 403 `uninspectable_route`;
  - без `required` гейта нет;
  - `/v1/chat/completions` не затронут.
- `TestUninspectableRouteAllowList` — исключение открывает только указанный маршрут.

```
$ go test -p 1 ./internal/api/ ./internal/config/ ./internal/pluginhost/ ./sdk/api/handlers/
ok  internal/api 4.5s   ok  internal/config 8.5s   ok  internal/pluginhost 13.0s   ok  sdk/api/handlers 0.6s
$ go build ./... ; go vet ./internal/api/ ./internal/config/ ; gofmt -l       # чисто
```

## 4. Сквозная проверка

Скрипт `scratch-dev/scripts/uninspectable-e2e.sh`, вывод `scratch-dev/uninspectable-e2e.txt`. Тело POST содержит секрет.

| Маршрут | Сток, `required` | Патч, без `required` | Патч, `required` | Патч, `required` + исключение `/v1/realtime/sessions`, `/muse-code/search` |
|---|---|---|---|---|
| POST `/v1/alpha/search` | 503 (нет credential Codex — дошёл бы до Codex) | 503, как сток | **403** `uninspectable_route` | **403** |
| POST `/backend-api/codex/alpha/search` | 503 | 503 | **403** | **403** |
| POST `/v1/live` | 400 (разбор тела realtime) | 400 | **403** | **403** |
| GET `/v1/live/call-1` | 426 | 426 | **403** | **403** |
| POST `/v1/realtime/sessions` | 400 | 400 | **403** | 400 (открыт исключением) |
| POST `/v1/realtime/client_secrets` | 400 | 400 | **403** | **403** |
| POST `/v1/realtime/calls` | 400 | 400 | **403** | **403** |
| GET `/v1/realtime` | 426 | 426 | **403** | **403** |
| GET `/v1/tunnel` | 400 (роль) | 400 | **403** | **403** |
| POST `/muse-code/search` | 503 (нет credential Meta) | 503 | **403** | 503 (открыт исключением) |
| POST `/muse-code/browser_open` | 503 | 503 | **403** | **403** |
| POST `/v1/chat/completions` (контроль) | обрабатывается плагином | то же | то же | то же |

На стоковом CPA непроверяемые маршруты доходят до своих обработчиков. На стенде нет credential Codex и Meta, поэтому 503/400/426, но с настоящими credential тело ушло бы апстриму мимо плагина. На патченном CPA с `required` они отклоняются до обработчика. Ключ `allow-uninspectable-routes` из YAML читается (последняя колонка).

Контроль после патча (патч + `required`, `ALLFMT=1 matrix.sh`): 8/8 форматов — 200, апстрим получил маркеры, клиент — исходные значения. Ответ 422 на `/v1/chat/completions` в таблице — артефакт пробного тела с лишним полем `query`: плагин стенда отказал (fail-closed), это не связано с патчем.

## 5. Совместимость и риски

- **Без `required`** маршруты не меняются: гейт пропускает запрос дальше, проверено тестом и стендом. Старые плагины ничего не замечают.
- **С `required`** развёртывания, которым нужны realtime, туннель, поиск Codex или Muse Code, теряют эти функции, пока владелец не перечислит их в `allow-uninspectable-routes`. Так и задумано: `required` теперь означает, что всё содержимое к моделям либо проходит через плагин, либо отклонено.
- **Риск при обновлении CPA — средний.** Новый маршрут мимо `Execute*` не закроется сам. Его поймает `TestClientRouteInventory`: тест упадёт и потребует классификации. Новые маршруты, которые идут через `Execute*`, достаточно добавить в список проверяемых.
- **Чего патч не покрывает.** WebSocket-продолжения `/v1/responses` проверяются: каждый ход вызывает `RequestBeforeAuthInterceptor` (03, утверждение a4). Но поддержка WS в самом плагине — отдельный вопрос плагина, а не этого патча.

## 6. Текст для `docs/plugins/cliproxy.md`, раздел «Известные ограничения»

Вставить пунктом в список «Известные ограничения» (рядом с пунктом «Без патча (а) `required` …»):

```markdown
- **Маршруты CPA мимо плагина.** Часть клиентских маршрутов CPA отправляет содержимое апстриму, не вызывая перехватчики и исполнитель плагина: Codex Alpha Search (`/v1/alpha/search`, `/backend-api/codex/alpha/search`), Codex live и realtime (`/v1/live*`, `/v1/realtime*`, WebRTC и WebSocket), туннель `/v1/tunnel` и Muse Code (`/muse-code/search`, `/muse-code/browser_open`). Плагин не видит эти запросы и защитить их не может.
  - **Стоковый CPA:** маршруты работают как обычно, содержимое уходит провайдеру без маскирования, даже в строгом режиме. Если они не нужны, закройте их на стороне развёртывания (обратный прокси, фильтр путей) или не выдавайте клиентам ключи, которые ими пользуются.
  - **Патченный CPA (ветка `llmguard/required-and-selected-executor`, коммит `06d80c90`):** пока llm-guard настроен с `required: true`, эти маршруты отвечают `403` с `"type": "uninspectable_route"` до обработчика. Без `required` поведение как на стоковом CPA. Если функция нужна и владелец принимает, что она идёт без маскирования, маршрут можно открыть явно: `plugins.allow-uninspectable-routes: ["/v1/realtime/sessions"]` (шаблоны путей как в CPA).
  - Список сверен с CPA v8.1.8. После обновления CPA тест `TestClientRouteInventory` в ветке патчей падает на каждом новом неклассифицированном маршруте.
```

И строку в таблицу «Что даёт каждый патч»:

```markdown
| S4e маршруты без проверки (`06d80c90`) | с `required` маршруты мимо плагина (alpha search, live/realtime, туннель, Muse Code) отвечают 403 `uninspectable_route`, исключения — `plugins.allow-uninspectable-routes` |
```

## 7. Ветка и экспорт

```
06d80c90 feat(plugins): close routes that bypass plugin inspection under required   ← этот патч
a8b4e247 feat(plugins): report management route registration outcomes
0da3b96c … fdc4eaba (09, 09b, 09c, 09d)
```

Вся ветка: 40 файлов, +2395/−179. Экспорт: `/home/user/llmguard-research/cpa-patches-export/0001…0009-*.patch` и `llmguard-cpa-patches.bundle` (`git bundle verify` — ок).
