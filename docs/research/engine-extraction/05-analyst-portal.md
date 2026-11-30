# 05. Единый портал llm-guard и CLIProxyAPI

Дата: 2026-11-30. Роль: аналитик портала. Метод: статическое чтение локальных исходников, без сети и без изменений продукта.

Обозначения ссылок: **LG** — корень llm-guard `/home/user/orca/workspaces/llm-guard/spiderfish` (заданный снимок 2069500); **CPA** — `/tmp/llmguard-research/CLIProxyAPI` (v8.1.8, dbe641f); **MC** — `/tmp/llmguard-research/Cli-Proxy-API-Management-Center` (v1.29.2, 3866a16). Все пути ниже относительно соответствующего корня. Проверенные свойства отделены от предложений. Оценки — экспертные, не результаты прототипирования.

## TL;DR

1. **Портал уже достаточно самостоятельный, но не является только статикой.** В LG это 3 348 строк собственного frontend и 2 646 строк production Go в inspector; редактор и backtest зависят от rulesmgr, detect, protocol, catalog. Перенос одного HTML не перенесёт функциональность. Уверенность высокая; LG `internal/inspector/server.go:24`, `internal/inspector/replay.go:33`; подсчёт в §1.7.
2. **В MC уже есть полноценное управление плагинами:** список, enable, настройки по metadata.ConfigFields, магазин, удаление и страницы в iframe. Форк MC для появления пункта LLM Guard не обязателен. Уверенность высокая; MC `src/router/MainRoutes.tsx:33`, `src/features/plugins/PluginsPage.tsx:276`, `src/features/plugins/PluginResourcePage.tsx:115`.
3. **Критическая граница безопасности:** resource routes плагина публичны, management routes защищены ключом. В HTML-ресурс нельзя вкладывать записи журнала, оригинальные значения или серверные вызовы раскрытия данных без собственной проверки доступа. Уверенность высокая; CPA `internal/api/server_management.go:293`, `internal/pluginhost/management.go:296`.
4. **Встраивание не означает SSO:** iframe MC не получает Authorization или auth bridge; у LG CSP `frame-ancestors 'none'`. Нужны явное решение по авторизации и отдельная политика CSP для встраивания. Уверенность высокая; MC `src/features/plugins/PluginResourcePage.tsx:88`, LG `internal/inspector/server.go:188`.
5. **CPA v8 сохраняет plugin management API под /v0/management, с точными маршрутами.** Параметры `/{flow}`, `/{rule}` нельзя просто перенести; нужны фиксированные endpoints с query/body либо внутренний dispatcher. Ответы буферизованы, произвольный SSE здесь не предоставлен. Уверенность высокая; CPA `sdk/pluginapi/types.go:1855`, `internal/pluginhost/management.go:237`.
6. **Рекомендуется единый portal backend + единый набор UI-ресурсов**, с адаптерами standalone и CPA, локальным журналом каждого экземпляра и возможностью открытия внутри MC. Это предложение; уверенность средняя. Оценка 22–38 идеальных человеко-дней для портальной части при готовой интеграции движка.
7. **Для больших контекстов есть уже существующий функциональный пробел:** тело журнала ограничено 128 KiB, backtest пропускает truncated. Запрос около 1,6 MB нельзя полностью исследовать/перепроверить из текущего журнала. Уверенность высокая; LG `internal/journal/writer.go:13`, `internal/inspector/replay.go:125`.
8. **Центральный портал нескольких экземпляров — отдельный объём работ**, а не автоматический эффект извлечения движка: identity, транспорт, права, агрегация, retention и доставка событий. Предложение; оценка отдельного сервиса 40–65 дней, §4.

## 1. Консоль llm-guard сегодня

### 1.1. Функции и ограничения

| Функция | Проверенное поведение и источник |
|---|---|
| Журнал обменов | Список с cursor/limit, фильтрами status, endpoint, findings; детали обмена, состояние, причина, длительности/размеры. LG `internal/inspector/handlers.go:115`, `internal/journal/record.go:89`. |
| Что пришло и что ушло | Четыре тела: OriginalRequest, SentRequest, ReceivedResponse, ClientResponse; исходящий запрос после обработки и ответ после восстановления. Захват в proxy addon: LG `internal/guard/audit.go:164`, `:204`, `:301`; модель `internal/journal/record.go:107`. |
| Диалог и raw body | Отдельные endpoints body и conversation; сообщения порционно, последние ходы по before/limit. LG `internal/inspector/handlers.go:189`, `:206`; UI `internal/inspector/web/app.js:94`. |
| Найденные значения | RuleID/revision, Original/Replacement, direction/path, offsets, SSE frames, source flow, observed/covered_by и fingerprint. LG `internal/journal/record.go:16`. |
| Каталог, режимы правил | Категория, scope, tags, source/pack/set/file/version, active/configured/expires; одиночные и массовые действия, временные переключения, reload. LG `internal/journal/record.go:50`, `internal/inspector/server.go:155`. |
| Редактор и проверка | Source/model, schema, создание draft, тестирование примеров, backtest по журналу, save/delete. Schema включает checks, boundaries, macros, structures и endpoints. LG `internal/inspector/editor.go:105`, `:326`, `:462`, `:518`. |
| Паки | Preview diff, apply, rollback; preview доступен и в read-only режиме. LG `internal/inspector/server.go:83`, `:132`, `:151`. |
| Исключения | Список и добавление/удаление через control API. LG `internal/inspector/server.go:126`, `:153`. |
| Promote | Просмотр/export patch и запись выбранных изменений в проектный слой; запись ограничивается отдельным capability. Remote rule source отключает promote в wiring. LG `internal/inspector/server.go:158`, `cmd/llm-guard/main.go:136`. |
| История правил | SQLite rules-history.db; история изменений, reason/actor; actor приходит от клиента и не является удостоверенной личностью. LG `cmd/llm-guard/main.go:65`, `internal/inspector/handlers.go:271`, `internal/rulehistory/store.go:61`. |
| Аналитика | По правилу и общий report, уникальные значения/fingerprints, verdicts, примеры/snippets, sampled rule costs, статистика объёма и processing time. LG `internal/inspector/analytics.go:13`, `internal/journal/analytics.go:156`, `internal/journal/record.go:75`. |
| Алерты | Reload failure, spike/drop hit rate, false-positive share, observe_skipped; текущие/разрешённые состояния и webhook subsystem. LG `internal/alerts/alerts.go:138`, `:159`, `:202`; просмотр `internal/inspector/web/app.js:110`. |
| Состояние эксплуатации | Retention, privacy flags, размер БД, dropped records, доступность редактирования/promote/auth, состояние ACME TLS. LG `internal/inspector/server.go:35`, `cmd/llm-guard/main.go:124`. |

Это уже рабочая специализированная консоль контроля маскирования, не аналог общего logs viewer CPA. Отдельных пользователей, RBAC и удостоверенного персонального аудита в рассмотренном auth/control контракте нет: один ключ и общий runtime write/read mode. Уверенность высокая; LG `internal/inspector/auth.go:30`, `internal/config/config.go:154`.

### 1.2. Frontend и доставка

Go `embed.FS` включает `web/`; обычный FileServerFS обслуживает ресурсы. Страница — Preact + htm, browser ES modules, hash navigation; не серверные HTML-шаблоны и не React/TypeScript build. Вендорный `preact-htm.js` взят из htm 3.1.1. Node/build step для `go build` не нужен. Источники: LG `internal/inspector/server.go:21`, `:171`; `internal/inspector/web/app.js:1`, `:69`; `internal/inspector/web/vendor/README.md:3`.

API и favicon адресуются абсолютными путями (`/api/v1/...`, `/favicon.svg`), поэтому размещение в подпапке CPA требует base URL/transport adapter. UI статически входит в бинарник: самостоятельного механизма обновления UI текущий handler не содержит. Уверенность высокая; LG `internal/inspector/web/app.js:53`, `:73`, `internal/inspector/server.go:175`.

### 1.3. Backend endpoints

Полная таблица зарегистрированных endpoint приведена в приложении A; главный реестр — LG `internal/inspector/server.go:112`. Опциональные группы: alerts, exceptions, rule-status, pack preview, history, analytics, costs. Mutations и редактор регистрируются только при RuleControl; write promote — ещё при promote=true. Отсутствующий capability означает отсутствие маршрута, не только скрытую кнопку (LG `internal/inspector/server.go:114`, `:138`, `:150`).

Session endpoint существует в auth wrapper: POST/DELETE `/api/v1/session` (LG `internal/inspector/auth.go:21`, `:102`). Статика GET / и GET существующих файлов; неизвестные API GET возвращают 404 (LG `internal/inspector/server.go:169`). В public wiring дополнительно подключается выдача CA certificate; это эксплуатационная функция хоста, не движка (LG `cmd/llm-guard/main.go:141`).

### 1.4. Данные, состояние, правила

- **Журнал:** SQLite `journal.db`, WAL, один connection, owner-only directory 0700 и file 0600, таблицы flows/hits/versions; тела записываются как данные SQLite, прикладного шифрования здесь нет. Версия schema=2, несовпадающая схема сбрасывает диагностические flows/hits/versions. Это важно для обещаний о сохранности истории при обновлении. LG `internal/journal/store.go:29`, `:45`, `:73`, `:94`.
- **Асинхронная запись:** очередь 32, не блокирует завершение обмена при переполнении; dropped counter, TTL prune; 128 KiB на тело, 512 hits, отдельный budget hit details. LG `internal/journal/writer.go:13`, `:30`, `:82`, `:111`. Риск потерь отражается в UI, а не скрывается.
- **Privacy:** store_originals=false удаляет оригиналы/ответы и потенциально чувствительный path, сохраняет только допустимую masked copy; store_bodies=false убирает все тела. Inspector повторно накладывает privacy views на чтение. LG `internal/journal/writer.go:91`, `cmd/llm-guard/main.go:117`. Это не криптографическое обещание, что детектор найдёт все секреты в оставшемся masked body.
- **Аналитика/разметка:** verdicts и устойчивый keyed fingerprint salt находятся в journal DB; история правил — отдельная SQLite DB. LG `internal/journal/analytics.go:18`, `:40`, `internal/rulehistory/store.go:32`.
- **Каталог:** актуальный rulesmgr snapshot дополняет исторический журнал; console overlay `console-rules.yaml` накладывается поверх файлов правил и содержит patch либо полное новое правило. Изменения rebuild/compile и запись файла — часть rulesmgr, не SQL CRUD. LG `internal/catalog/load.go:18`, `internal/rulesmgr/console.go:21`, `:185`, `:202`.
- **Состояние восстановления:** отдельный MemoryHistory с TTL 24h по умолчанию; непосредственно Reader API консоли не читает mapping store. История происхождения значений материализуется в journal hits. LG `cmd/llm-guard/main.go:100`, `internal/config/config.go:94`, `internal/inspector/server.go:24`, `internal/journal/record.go:26`.
- **Backtest не равен replay реального HTTP-запроса:** повторно разбирает сохранённое тело и запускает detection по protocol fields; пропускает unavailable/truncated bodies и ограничен временем/количеством. LG `internal/inspector/replay.go:92`, `:125`. При выключенных оригиналах или телах replay скрывается: LG `internal/inspector/analytics.go:31`.

### 1.5. Авторизация и сеть

По умолчанию proxy=127.0.0.1:8080, admin=127.0.0.1:9081, journal включён с originals/bodies и retention 30 дней, правила в read mode. Без TLS config запрещены нелокальные listen addresses; локальная консоль не обёрнута RequireKey. LG `internal/config/config.go:90`, `:163`, `cmd/llm-guard/main.go:139`.

Public mode: TLS, отдельный `LLM_GUARD_ADMIN_KEY`, отличающийся от proxy/project keys. Bearer либо HMAC session cookie `__Host-llmguard`, Secure/HttpOnly/SameSite=Strict, 30 дней. Статика публична для login, данные требуют ключ даже с loopback. LG `cmd/llm-guard/public.go:33`, `internal/inspector/auth.go:20`, `:70`, `:113`.

Изменяющие запросы проверяют sameOrigin, JSON content type, лимит тела; защита браузерных сессий не переносится автоматически при смене auth на bearer/iframe. CSP запрещает iframe ancestors, внешние scripts, objects; no-store/no-referrer. LG `internal/inspector/editor.go:161`, `internal/inspector/auth.go:145`, `internal/inspector/server.go:188`.

### 1.6. Процесс и связность

Admin — отдельный TCP listener, но тот же Go process и те же store/rules/detector. Создаётся только при journal.enabled. Прокси регистрирует Audited addon, listener и inspector handler в main; при выключенном журнале порт отсутствует. LG `cmd/llm-guard/main.go:109`, `:148`.

Хорошие уже имеющиеся швы: Reader, RuleControl, RuleHistory, Analytics и функции status/alerts/costs. Но DTO содержат journal/rulesmgr/catalog/domain types, RuleControl возвращает *rulesmgr.Snapshot и *rulesmgr.Draft, replay напрямую вызывает detect.Engine/protocol, editor строит schema из Go registry. Это связность на уровне внутренних пакетов; внешний модуль не может просто импортировать LG internal. LG `internal/inspector/server.go:24`, `:53`, `internal/inspector/analytics.go:14`, `internal/inspector/replay.go:33`, `internal/inspector/editor.go:105`.

**Вывод (высокая):** извлекать нужно два слоя: чистое ядро обработки и сервис управления/диагностики. Хранение, HTTP, auth и браузер не должны становиться обязательными зависимостями горячего пути движка.

### 1.7. Размер LOC

Физические строки, включая пустые и комментарии; не SLOC. Web исключает vendor, LICENSE, SVG/README. Тесты отдельно. Команда из корня LG: Python pathlib rglob, `len(file.read_text().splitlines())`, production Go исключает `*_test.go`.

| Область | Production Go (files / lines) | Go tests (files / lines) | Собственный JS/CSS/HTML |
|---|---:|---:|---:|
| internal/inspector | 12 / 2 646 | 11 / 1 696 | 19 / 3 348 |
| internal/journal | 5 / 1 155 | 3 / 502 | — |
| internal/rulesmgr | 10 / 2 921 | 8 / 2 048 | — |
| internal/rulehistory | 1 / 302 | 1 / 192 | — |
| internal/alerts | 2 / 290 | 2 / 195 | — |

Собственно console handler+frontend = **5 994 LOC** без тестов/vendor; вместе с перечисленными соседними production-пакетами = **10 662 LOC**, тесты этих областей = **4 633 LOC**. Это не «всё надо переписать»: большая часть backend должна переиспользоваться. В подсчёт не входят audit addon, catalog/detect/protocol, config, cmd wiring и их тесты. Уверенность высокая; результат команды воспроизведён при исследовании.

## 2. Управление в CLIProxyAPI

### 2.1. Management API: включение, маршруты, auth

На том же Gin engine/listener, что API моделей, host:port из config; отдельный порт 9081 штатно не нужен. Management включается при config secret, MANAGEMENT_PASSWORD или local management password; Home.Enabled отключает management availability. Источники CPA `internal/api/server.go:281`, `:296`, `internal/api/server_management.go:213`.

Текущий v8 YAML использует `management.allow-remote`, `secret-key`, `disable-control-panel`, `disable-auto-update-panel`, `panel-github-repository`; legacy remote-management поддерживается. CPA `config.example.yaml:114`, `:1473`. Пустой secret отключает API при отсутствии других способов включения, но публичный plugin resource path проверяется отдельно и **не наследует managementAvailable** (CPA `internal/api/server_management.go:293`).

Auth: Authorization Bearer либо X-Management-Key; требуется и для localhost; remote запрещён без allow-remote, но установленный MANAGEMENT_PASSWORD включает remote override. 5 ошибок → блок IP на 30 минут, config secret проверяется auth cache, env/local secret — constant-time comparison. Нет обнаруженной роли «только журнал» в этом middleware. CPA `internal/api/handlers/management/handler.go:77`, `:351`, `:418`. Наличие ключа не требует TLS на уровне этого middleware: deployment должен обеспечить HTTPS/ограничение сети. CORS глобально `*`, методы включая запись и Authorization разрешены: CPA `internal/api/server_middleware.go:435`.

Важные группы v8 (полный статический реестр в приложении B):

| Группа | Возможности | Источник CPA |
|---|---|---|
| /v8/management/config | GET/PUT/PATCH root, GET/PUT YAML, GET/PUT/PATCH/DELETE /config/*path; включает plugins configs | `internal/api/server_management_v8.go:21` |
| /server, /routing, /models, /requests | server ID/version, model definitions refresh, cooldown reset, api-call | `internal/api/server_management_v8.go:30` |
| /observability | logs list/delete, error files/download, request log by ID, API-key usage, usage queue, in-flight | `internal/api/server_management_v8.go:38` |
| /credentials, /oauth | credentials CRUD/download/refresh/verify, OAuth sessions/URLs/import/SIWC | `internal/api/server_management_v8.go:47` |
| /plugins | list/delete, store/install, quota GET/POST/DELETE | `internal/api/server_management_v8.go:65` |
| /v0/management | Большой legacy API: config, provider keys, logs, routing/retry, auth-files/OAuth, plugins config/enable | `internal/api/server_management.go:28` |

OAuth callback маршруты регистрируются вне общего key middleware с availability; нельзя приравнивать весь namespace к одной политике (CPA `internal/api/server_management_v8.go:14`, `internal/api/server_management.go:25`). Проверка OAuth callback security вне объёма этого исследования.

### 2.2. Доставка Management Center и функции

**Это отдельный frontend repo, обычно доставляемый файлом самим CPA**, а не встроенный в Go compile-time bundle. CPA GET `/management.html` отдаёт локальный файл; если его нет — пытается скачать latest. Updater проверяет раз в 3 часа, берёт release asset management.html из GitHub, допускает другой repository и fallback cpamc.router-for.me. Есть выключение auto-update. CPA `internal/api/server_routes.go:58`, `internal/api/server_management.go:312`, `internal/managementasset/updater.go:29`, `:62`, `:108`.

Обычный release digest проверяется при наличии; fallback явно без digest verification. Для журнала секретов это значимый supply-chain фактор: новая версия JS получает доступ к читаемым данным и management credential. CPA `internal/managementasset/updater.go:234`, `:294`. Рекомендация: фиксируемая версия + контролируемая доставка, не бесконтрольный latest.

MC — React 19, TypeScript, Vite + singlefile, React Router hash routes, Zustand, Axios, i18next, Sass, CodeMirror YAML. Build `tsc && vite build`, packageManager bun; конечный single HTML со встроенными assets. MC `package.json:6`, `:18`, `vite.config.ts:39`, `:65`, `src/App.tsx:37`.

Что показывает: dashboard состояния и трафика, провайдеры/credentials, OAuth, routing, quota, конфигурация, logs/errors и request log download, system, plugins/store и plugin pages. MC `src/router/MainRoutes.tsx:18`, `src/features/dashboard/DashboardPage.tsx:44`, `src/features/logs/LogsPage.tsx:54`. Usage/logging CPA не содержат по определению llm-guard RuleID/revision/original→replacement: для этих данных нужен собственный journal contract; существующие host observability endpoints лишь дополняют его (сравнить CPA v8 routes и LG `internal/journal/record.go:16`).

Отдельно размещённый MC технически может обращаться к выбранному apiBase: Axios хранит apiBase/managementKey, CPA разрешает CORS. Это статически подтверждённая возможность, но отдельный deployment и browser flow не запускались. MC `src/services/api/client.ts:39`, CPA `internal/api/server_middleware.go:435`.

### 2.3. Расширяемость и существующий UI плагинов

**Есть, подтверждено кодом, уверенность высокая.**

- Backend ListPlugins возвращает configured/registered/enabled/effective_enabled, priority, metadata, config_fields, menus. CPA `internal/api/handlers/management/plugins.go:21`, `:76`.
- UI показывает installed/store, enable/configure/delete/install; настройки берёт из ConfigFields, рендерит boolean, enum, scalar и JSON textarea для array/object. Это схема общих настроек, а не готовый DSL editor с draft/backtest/history. MC `src/features/plugins/PluginsPage.tsx:276`, `:318`, `src/features/plugins/components/PluginConfigSheet.tsx:127`.
- Изменение enabled — PUT `/v8/management/config/plugins/configs/{id}/enabled`; get/set config — по пути экземпляра, с сохранением других полей. MC `src/services/api/plugins.ts:346`.
- ManagementAPI capability возвращает Routes и Resources. ResourceRoute.Menu формирует пункт меню MC; много ресурсов одного плагина группируются. CPA `sdk/pluginapi/types.go:1832`; MC `src/features/plugins/pluginResources.ts:87`, `src/components/layout/MainLayout.tsx:562`.
- UI маршрут `/plugin-pages/:pluginId/:menuIndex` загружает resource в iframe. **Это не подключение React-компонента плагина в runtime дерева MC.** В рассмотренном extension контракте предоставлен iframe/metadata, не JS component API. MC `src/router/MainRoutes.tsx:35`, `src/features/plugins/PluginResourcePage.tsx:115`.
- В iframe нет sandbox; есть no-referrer и clipboard permissions. Нет postMessage/auth/theme bridge в компоненте. При same origin это не изоляционная граница от parent; при другом origin доступ к parent запрещён браузером. Не следует строить SSO на чтении чужого localStorage. MC `src/features/plugins/PluginResourcePage.tsx:115`; auth persist сохраняет key лишь при rememberPassword: `src/stores/useAuthStore.ts:257`.

### 2.4. Ограничения extension API, влияющие на портал

1. Plugin APIs остаются `/v0/management/...`, хотя core API и MC используют v8. Маршруты exact method+path, ':' и '*' запрещены; нельзя зарегистрировать `/flows/:id` или wildcard поддерево. CPA `internal/pluginhost/management.go:18`, `:121`, `:237`.
2. ManagementRequest/Response содержат целые byte slices: handler не получает ResponseWriter/Flusher. Предпочтительны pagination/polling и фиксированные query endpoints; live SSE требует другого транспорта или listener. CPA `sdk/pluginapi/types.go:1881`.
3. Legacy GET ManagementRoute с Menu становится **публичным resource**, а не «защищённым GET с подписью меню». CPA `internal/pluginhost/management.go:64`, `:157`. Menu следует указывать только для HTML shell.
4. Для schema_version <6 JSON strings подвергаются HTML escaping. Для журнала, YAML/diff и точных секретных значений это может нарушить отображение; следует требовать schema>=6 и проверить round-trip специальных символов. CPA `sdk/pluginapi/types.go:1906`, `internal/pluginhost/management.go:276`.
5. Конфликт с зарезервированным/более приоритетным маршрутом приводит к skip; нужен namespace вроде `/llm-guard/v1/...`. CPA `internal/pluginhost/management.go:70`.
6. Resource dispatch не проверяет remote management flag/secret, но проверяет Home mode/plugin host; API и HTML имеют разный жизненный цикл доступности. CPA `internal/api/server_management.go:293`. Нельзя считать отключение management достаточным для защиты динамического resource.

## 3. Матрица соответствия и нужные контракты

Здесь — **предлагаемая архитектура**, а не утверждение о готовой интеграции. «MC» означает custom resource в iframe с собственным backend API; полноценная native React-интеграция требует изменений MC.

| Функция LG | В MC | Listener плагина | Отдельный сервис | Данные/условия |
|---|---|---|---|---|
| Flows/filter/details | Да, custom UI + exact management endpoints | Да, текущий HTTP API близок к переиспользованию | Да, remote reader/ingest | flow/instance/request/attempt IDs, pagination, summaries, timestamps |
| Originals/findings/replacements | Да, только защищённый API | Да, отдельный admin auth | Да, scoped auth и политика копирования | hit provenance, offsets, privacy flags, revisions; не host textual logs |
| «Что ушло провайдеру» | Условно | Условно | Условно | Host должен дать **финальное** отправленное тело после translation и всех mutations; engine output может отличаться |
| Восстановленный ответ/SSE | Условно | Условно | Условно | upstream/client payload snapshots, finish/cancel/partial, frames/source linkage |
| Rules/source/action/CRUD | Да, dedicated API; ConfigFields только bootstrap | Да | Да, control RPC на выбранный экземпляр | один rules service, validated YAML + version/precondition + atomic publish |
| Draft/examples/backtest | Да; буферизованный response/polling | Да | Да, задания ближе к данным | isolated compile/evaluate, schema registries, ограничение CPU/таймаутов |
| Packs/exceptions/promote | Да, при capability | Да | Да; promote выполняется локально на агенте | source IDs, digest, rollback, project write permission; export patch без произвольного доступа к FS |
| Analytics/verdicts/history | Да, собственный storage/API | Да | Да, нужна область instance/rule/version | fingerprints, labels, history and audit; retention согласован с raw data |
| Alerts | Да, polling | Да | Да, агрегатор | reload/errors, journal aggregates, delivery state; webhook credentials server-side |
| Proxy/host настройки | Native MC уже умеет CPA | Нужен host-specific раздел | Нужны отдельные adapters | feature flags/capabilities; общая консоль не должна выдавать CPA settings за LG settings |
| Login/logout | Нет готового SSO в iframe | Собственная модель | Единая session модель сервиса | bearer/session bridge, audience/origin, read/write/reveal права |
| Несколько экземпляров | Не доказано как fleet UI; сейчас выбран apiBase | Разные адреса/порты | Основной сценарий | stable instance ID, version matrix, per-instance keys и деградация offline |

Источники ограничений: LG `internal/journal/record.go:89`, `internal/inspector/server.go:53`; CPA `sdk/pluginapi/types.go:1881`; MC `src/features/plugins/PluginResourcePage.tsx:115`, `src/services/api/client.ts:39`. Корректность wire-level capture должна подтвердить роль интеграции; portal analyst не проверял порядок всех interceptors/translation/retry.

### 3.1. Минимальный общий интерфейс управления

Предлагается вынести из inspector зависимости в версионированный контракт:

- **Capabilities/Status:** instance_id, host_kind, engine/api/UI versions, rule revision, read/write/promote/replay/stream capabilities, retention/body policy, health/dropped/queue lag. Недоступность функции показывается одинаково в обоих хостах.
- **JournalReader + JournalSink:** записи и фильтры, bodies/conversation/hits, immutable rule versions; sink получает терминальное событие и ограниченные capture buffers. Не синхронный удалённый вызов из mask loop.
- **RulesService:** effective catalog/schema с именованными checks/boundaries/macros/structures, read source, validate draft, test examples, bounded backtest, set action/TTL, save/delete overlay, exceptions, pack preview/apply/rollback, promote preview/commit с revision/digest.
- **Analytics/Labels/Audit:** агрегаты, costs, verdicts, атрибуция и history. Authenticated actor и произвольная подпись пользователя — разные поля.
- **HostAdapter:** lifecycle/start-stop, filesystem/data-directory ownership, конфигурация и атомарный reload; request IDs/attempts/provider metadata, финальный wire capture, cancellation/error; auth и сетевой endpoint. Хост не должен переопределять семантику правил private Go cases.
- **UITransport:** standalone /api/v1 и CPA exact routes/query; единые DTO/errors, credential provider и base paths. Предпочтительнее менять общую схему endpoint на query IDs, чем эмулировать тысячи динамических регистраций.

Основание выбора швов — уже существующие LG Reader/RuleControl/RuleHistory/Analytics interfaces (`internal/inspector/server.go:24`, `:53`, `:70`; `internal/inspector/analytics.go:14`). Детальные имена новых методов — проектное предложение, уверенность средняя.

### 3.2. События и хранение

Для каждого обмена нужны: stable instance ID; logical request ID и отдельные attempt IDs; request/response directions и wire format; timestamps/status/reason; effective rule revision; counts/timings; original/masked upstream/restored client snapshots; findings с source spans и provenance; final/partial/canceled/error marker. Одного detection event недостаточно для сравнения отправленного и восстановленного текста. Основание: LG `internal/journal/record.go:16`, `:89`, `internal/guard/audit.go:301`.

Не нужно давать UI прямой доступ к session mappings или внутренним pointers движка. Публиковать диагностические immutable DTO с privacy filtering до persistence/transport. Для SQLite нужна одна определённая сторона-владелец записи, migration policy и shutdown drain. Прежний «сброс диагностической БД при смене схемы» нельзя незаметно перенести на централизованный журнал (LG `internal/journal/store.go:94`).

Для 100 KB / 1,6 MB: ограниченные capture buffers и счётчики полного объёма должны сохраниться; увеличение BodyLimit до 2 MB — отдельное продуктовое решение с дисковым, памятью и privacy бюджетом. При 1,6 MB показывать «обрезано», не «полностью проверено повторно». Измерять не только маскирование, но overhead capture/copies, очередь и latency при конкурентном backtest. Здесь benchmarks не запускались; основание для риска — фактические лимиты LG `internal/journal/writer.go:13`, `:31`, `internal/inspector/replay.go:125`.

## 4. Варианты единого портала

Диапазоны — идеальные человеко-дни одного опытного Go/frontend инженера, включая интеграционные и browser/security проверки, без ожидания upstream review. **Не включают** собственно извлечение движка, перенос всех proxy interception semantics, SSO организации, юридический аудит и production rollout. Считается, что host adapter уже отдаёт необходимые события. Варианты альтернативны, суммы не складывать.

### A. Общий портал на собственном listener в обоих хостах — 16–28 дней

Переиспользовать backend/UI LG, отделить управляющие интерфейсы; standalone и CPA plugin запускают один HTTP handler на выделенном адресе.

Плюсы: максимально одинаковый вид и flow, существующие REST paths и auth подходят, нет зависимости от plugin route matcher/iframe. Поддерживаются обычные streaming/long-running HTTP механизмы. Минусы: дополнительный порт, TLS/config/lifecycle, коллизии при нескольких экземплярах; пользователь выходит из MC. Открытие из MC может быть ссылкой через plugin resource, а не бесшовной встроенной страницей.

Безопасность: loopback по умолчанию; для сети отдельный admin key и TLS, не inherit public CPA bind. Не переиспользовать proxy credential. Для нескольких instances — разные адреса и явный selector, без автоматической fleet агрегации. UI обновляется с plugin/binary, либо нужен отдельный asset loader (добавка 3–5 дней). Уверенность оценки средняя: listener lifecycle возможности конкретного ABI необходимо подтвердить интеграционной роли.

Основание: LG уже реализует отдельный listener и Handler (`cmd/llm-guard/main.go:114`); limitations CPA resource API в §2.4.

### B. Общий UI как resource в MC + management backend adapter — 22–38 дней

Тот же портал в standalone и HTML resource CPA; данные через exact authenticated management endpoints, UI скрывает повторяющийся header в embedded mode. Не требуется переписывать frontend в React.

Плюсы: один набор экранов, появление меню из metadata без native MC feature patch, один CPA port; UI/плагин можно выпускать отдельно от CPA host. Минусы: нужны base-path adapter, замена route parameters, auth решение, настройка frame-ancestors, двойная навигация/темизация и iframe тесты. Management handler целиком буферизует ответы; большие тела требуют pagination.

**Без auth bridge** первый рабочий вариант потребует отдельного ввода management key внутри портала (хранение только в памяти). Это даёт функциональное равенство, но не единый login. Для seamless UX предлагается небольшой upstream MC bridge: parent проверяет origin/source + plugin ID, исполняет только allowlisted plugin API operations либо выдаёт ограниченную сессию; не передавать главный management key в URL и не копировать его всем plugins. Такой bridge отсутствует в снимке; его upstream принятие не гарантировано. В диапазон включено 3–6 дней на bridge/prototype+проверки, ожидание upstream исключено.

Безопасность: публичный ресурс строго статический; no-store для API; доступ по ключу; origins/frame policy явные. Same-origin iframe без sandbox нельзя считать защитой от иных доверенных плагинов. Несколько экземпляров — selector подключения/раздельные ключи, агрегатор не входит. Независимый UI update возможен через версионированный asset artifact/load path; сам механизм надо создать, ресурсы plugin metadata его не дают автоматически.

Основание: CPA `sdk/pluginapi/types.go:1832`; MC `src/features/plugins/PluginResourcePage.tsx:115`; LG CSP `internal/inspector/server.go:188`. Уверенность архитектуры высокая, effort средняя.

### C. Родные React-страницы внутри MC + общий UI package для LG — 32–52 дня

Перенести/переписать основные экраны в общий React component package и подключить его к MC и отдельной shell LG. Backend contracts всё равно нужны.

Плюсы: полная нативная навигация/темизация MC, использование parent credential transport без iframe, лучшее единообразие с остальным MC. Минусы: Preact→React/TypeScript packaging, больше регрессионной работы и coupling к MC releases; плагин не может штатно inject React components, значит нужен patch/fork либо upstream новая capability.

Безопасность: секреты и privileged key в том же JS trust domain, что MC; нужны read/reveal/write rights и контроль frontend supply chain. Multihost UI надо отдельно делать; existing apiBase только одно активное подключение. UI обновляется отдельно от CPA бинарника как management.html, но синхронизация с backend/API version необходима. Риск затрат выше из-за внешней codebase и поддержки fork. Основание: различие стеков §1.2/2.2 и фактический iframe extension contract §2.3. Уверенность оценки средняя-низкая.

### D. Отдельный portal service для обоих хостов — 40–65 дней

Единый web backend с auth/session и registry экземпляров; локальные adapters экспортируют события либо предоставляют reader/control RPC. Аггрегировать можно metadata, получать оригиналы по требованию; полную централизацию секретов не считать обязательной.

Плюсы: один адрес/UX, естественная fleet картина, независимые UI/backend deployments, server-side хранение host credentials, единые роли. Минусы: отдельная эксплуатационная система; транспорт/доставка/дедупликация, offline behaviour, schema evolution, управление удалёнными изменениями и правила согласованности.

Безопасность: TLS/mTLS между сервисом и adapters, отдельные read/reveal/write scopes, partition по instance; retention для копий и бэкапов, аудит раскрытия originals, отсутствие секретов в обычных logs сервиса. При недоступности сервиса маскирование продолжает работу, events буферизуются ограниченно или теряются с явным счётчиком. Это требует утверждения политики best-effort vs durable audit. Самый сильный multihost вариант; самые большие deployment и access-control расходы.

Основание: нынешний LG process-local wiring/SQLite §1.4–1.6 и выбранный apiBase MC §2.2; это новая система, не готовая возможность snapshots. Уверенность оценки средняя-низкая.

### 4.1. Рекомендация и этапы

**Выбрать B как целевой способ доставки, A как резервный режим того же портала.** Вынести общий portal service contract и сохранить существующий Preact frontend на первом этапе; не блокировать извлечение на косметическом React rewrite. Portal backend и UI должны версионироваться отдельно от engine API, а host adapters реализовывать один контракт.

Первым вертикальным прототипом проверить: (1) resource shell без данных; (2) authenticated status + flow list через exact routes; (3) iframe login/bridge без ключа в URL; (4) один CRUD rules action с optimistic version; (5) отображение одного большого truncated exchange. Критерий выбора B: приемлемая авторизация внутри MC. Если для неё требуется неподдерживаемый fork/небезопасное чтение parent state, выпускать A с тем же UI, не ослаблять доступ к журналу.

Ориентировочная разбивка B: контракт/DTO и разделение backend 5–8; маршруты/ресурсы/UI transport 4–6; auth/embed integration 3–6; перенос management функций и capabilities 5–8; совместные regression/performance/privacy проверки 5–10 = 22–38 дней. Это оценка портальной интеграции, не всей инициативы извлечения. Если fleet — обязательное требование первого релиза, выбирать D осознанно и не прятать его стоимость в B.

## Риски и блокеры

| Риск | Вероятность / влияние | Мера и основание |
|---|---|---|
| Секреты в публичном plugin resource | Высокая при наивном переносе / критическое | Resource только статика; auth API отдельно. CPA `internal/pluginhost/management.go:296`. |
| Iframe есть, SSO нет; CSP блокирует embed | Достоверно для текущего кода / высокое | Auth bridge либо отдельный login/listener, allowlisted frame policy. MC PluginResourcePage:115; LG server.go:188. |
| Смена UI upstream исполняет новый JS с доступом к ключу/журналу | Средняя / критическое | Pin/review frontend artifacts; disabled auto update; fallback digest issue. CPA updater.go:294. |
| В journal «sent request» записан не final host wire body | Средняя, ещё не проверено / высокое | Согласовать capture stage и attempts с интеграционной ролью; честный label «engine output» до доказательства. LG audit.go:167 задаёт желаемую семантику. |
| Backtest бесполезен на 1,6 MB по текущему journal limit | Высокая / высокое | UI показывает skips/truncation; отдельная политика полного capture или выборочных fixtures. LG writer.go:13; replay.go:125. |
| Backtest/аналитика мешают masking latency | Средняя / высокое | Отдельные concurrency/CPU budgets, замеры 100 KB/1,6 MB, bounded queue; не RPC из mask loop. LG replay.go:103; writer.go:82. |
| Потери journal при queue saturation/schema reset | Достоверная возможность / среднее-высокое | health counters, drain, явная retention/migration policy; не обещать compliance audit. LG writer.go:87; store.go:94. |
| Управляющий ключ CPA имеет больше прав, чем journal reader | Высокая / высокое | Scoped portal session/service gateway или отдельный admin credential; не считать readonly UI enforcement. CPA handler.go:351. |
| Same-origin плагины получают общий frontend trust domain | Высокая для несandbox iframe / высокое | Доверенные плагины, origin isolation и constrained bridge; origin isolation проверять в браузере. MC PluginResourcePage:115. |
| Promote пишет не тот FS/instance, гонки редакторов | Средняя / высокое | Capability + allowlisted source IDs, version/digest, атомарная запись и audit. LG server.go:53; console.go:202. |
| Drift CPA API v8 vs plugin v0 | Высокая при прямой подстановке prefix / среднее | Отдельный транспорт, contract tests версии и raw JSON schema>=6. CPA pluginhost/management.go:18; sdk/pluginapi/types.go:1906. |

## Открытые вопросы

К владельцу:

1. Единый портал означает одинаковые экраны LLM Guard или единый login/навигацию со всем Management Center? От этого зависит приемлемость A/B.
2. Fleet/агрегированная аналитика нужны в первом релизе или достаточно одинакового UI для каждого экземпляра?
3. Должны ли original secrets храниться по умолчанию и насколько полный журнал нужен на 1,6 MB? Best-effort диагностика или гарантированный аудит?
4. Нужны ли роли read/reveal/edit/promote и корпоративный identity provider? Текущие single-key модели этого не дают.
5. Кто владеет YAML: локальный проект, централизованный bundle либо config CPA? Нужен ли promote там, где нет project filesystem?
6. Допустим ли небольшой upstream patch MC для auth bridge; допустим ли временный отдельный login?

К роли интеграции/архитектору:

1. Какие hooks гарантируют final sent request и restored client response после translations/retries/stream termination, и как коррелируются request/attempt IDs?
2. Каков lifecycle native plugin при disable/reload: можно ли безопасно держать SQLite writer/listener, дождаться drain и освободить порт?
3. Кому принадлежит durable data dir плагина и кто мигрирует БД? Есть ли ограничения ABI на background workers/CGO SQLite?
4. Можно ли гарантировать schema>=6 для raw management JSON и какую минимальную версию CPA фиксируем?
5. Выносим ли rules management/replay в companion module или в отдельный control-plane package, чтобы core engine не зависел от SQLite/HTTP?
6. Какие production лимиты памяти/очереди для больших запросов принимает владелец?

### Что не проверено экспериментально

Не запускались CPA, MC и LG, browser flow iframe/auth, сборки, сетевые загрузки assets, native plugin lifecycle, профили производительности и нагрузка SQLite. Не проводился полный security audit host OAuth/config/TLS и не доказана wire-stage точность интеграции движка. Факты основаны на прочитанных snapshots; вывод «можно реализовать» и сроки не являются результатом работающего prototype. Изменён только этот отчёт.

## Приложение A. Полный реестр console API LG

Ниже автоматически извлечены literal регистрации из `internal/inspector/server.go`; условия регистрации описаны в §1.3. Session добавлен отдельно.

| Метод и путь | Источник LG |
|---|---|
| `GET /api/v1/status` | `internal/inspector/server.go:113` |
| `GET /api/v1/alerts` | `internal/inspector/server.go:115` |
| `GET /api/v1/stats` | `internal/inspector/server.go:117` |
| `GET /api/v1/facets` | `internal/inspector/server.go:118` |
| `GET /api/v1/flows` | `internal/inspector/server.go:119` |
| `GET /api/v1/flows/{flow}` | `internal/inspector/server.go:120` |
| `GET /api/v1/flows/{flow}/bodies/{kind}` | `internal/inspector/server.go:121` |
| `GET /api/v1/flows/{flow}/conversation/{kind}` | `internal/inspector/server.go:122` |
| `GET /api/v1/rules` | `internal/inspector/server.go:123` |
| `GET /api/v1/rules/{rule}/hits` | `internal/inspector/server.go:124` |
| `GET /api/v1/rules/{rule}/versions/{revision}` | `internal/inspector/server.go:125` |
| `GET /api/v1/exceptions` | `internal/inspector/server.go:127` |
| `GET /api/v1/rule-status` | `internal/inspector/server.go:130` |
| `POST /api/v1/rule-packs/preview` | `internal/inspector/server.go:133` |
| `GET /api/v1/rule-history` | `internal/inspector/server.go:136` |
| `GET /api/v1/rules/{rule}/analytics` | `internal/inspector/server.go:139` |
| `GET /api/v1/rule-report` | `internal/inspector/server.go:140` |
| `PUT /api/v1/rules/{rule}/verdicts` | `internal/inspector/server.go:142` |
| `GET /api/v1/rules/{rule}/verdicts` | `internal/inspector/server.go:143` |
| `GET /api/v1/flows/{flow}/hits/{hit}/snippet` | `internal/inspector/server.go:144` |
| `GET /api/v1/rule-costs` | `internal/inspector/server.go:148` |
| `POST /api/v1/rule-packs/apply` | `internal/inspector/server.go:151` |
| `POST /api/v1/rule-packs/rollback` | `internal/inspector/server.go:152` |
| `POST /api/v1/exceptions` | `internal/inspector/server.go:153` |
| `DELETE /api/v1/exceptions` | `internal/inspector/server.go:154` |
| `PUT /api/v1/rules/{rule}/action` | `internal/inspector/server.go:155` |
| `PUT /api/v1/rule-actions` | `internal/inspector/server.go:156` |
| `POST /api/v1/rule-reload` | `internal/inspector/server.go:157` |
| `GET /api/v1/rule-promote` | `internal/inspector/server.go:158` |
| `POST /api/v1/rule-promote` | `internal/inspector/server.go:160` |
| `GET /api/v1/rule-schema` | `internal/inspector/server.go:162` |
| `GET /api/v1/rules/{rule}/source` | `internal/inspector/server.go:163` |
| `POST /api/v1/rule-drafts` | `internal/inspector/server.go:164` |
| `POST /api/v1/rule-drafts/backtest` | `internal/inspector/server.go:165` |
| `PUT /api/v1/rules/{rule}` | `internal/inspector/server.go:166` |
| `DELETE /api/v1/rules/{rule}` | `internal/inspector/server.go:167` |
| `GET /api/` | `internal/inspector/server.go:169` |
| `GET /` | `internal/inspector/server.go:176` |
| `POST, DELETE /api/v1/session` | `internal/inspector/auth.go:102` |

## Приложение B. Полный статический реестр management API CPA

Пути внутри v8/v0 групп дополнены префиксом. Dynamic plugin paths регистрируются отдельно, см. §2.4.

### /v8/management

| Метод и путь | Источник CPA |
|---|---|
| `GET /v8/management/config` | `internal/api/server_management_v8.go:21` |
| `PUT /v8/management/config` | `internal/api/server_management_v8.go:22` |
| `PATCH /v8/management/config` | `internal/api/server_management_v8.go:23` |
| `GET /v8/management/config.yaml` | `internal/api/server_management_v8.go:24` |
| `PUT /v8/management/config.yaml` | `internal/api/server_management_v8.go:25` |
| `GET, PUT, PATCH, DELETE /v8/management/config/*path` | `internal/api/server_management_v8.go:27` |
| `GET /v8/management/server/server-id` | `internal/api/server_management_v8.go:30` |
| `GET /v8/management/server/latest-version` | `internal/api/server_management_v8.go:31` |
| `POST /v8/management/requests/api-call` | `internal/api/server_management_v8.go:32` |
| `POST /v8/management/routing/cooldown/reset` | `internal/api/server_management_v8.go:33` |
| `GET /v8/management/routing/model-definitions/:channel` | `internal/api/server_management_v8.go:34` |
| `POST /v8/management/routing/model-definitions/refresh` | `internal/api/server_management_v8.go:35` |
| `POST /v8/management/models/refresh` | `internal/api/server_management_v8.go:36` |
| `GET /v8/management/observability/logs` | `internal/api/server_management_v8.go:38` |
| `DELETE /v8/management/observability/logs` | `internal/api/server_management_v8.go:39` |
| `GET /v8/management/observability/logs/errors` | `internal/api/server_management_v8.go:40` |
| `GET /v8/management/observability/logs/errors/:name` | `internal/api/server_management_v8.go:41` |
| `GET /v8/management/observability/logs/requests/:id` | `internal/api/server_management_v8.go:42` |
| `GET /v8/management/observability/usage/api-keys` | `internal/api/server_management_v8.go:43` |
| `GET /v8/management/observability/usage/queue` | `internal/api/server_management_v8.go:44` |
| `GET /v8/management/observability/requests/in-flight` | `internal/api/server_management_v8.go:45` |
| `GET /v8/management/credentials` | `internal/api/server_management_v8.go:47` |
| `POST /v8/management/credentials` | `internal/api/server_management_v8.go:48` |
| `DELETE /v8/management/credentials` | `internal/api/server_management_v8.go:49` |
| `GET /v8/management/credentials/models` | `internal/api/server_management_v8.go:50` |
| `GET /v8/management/credentials/download` | `internal/api/server_management_v8.go:51` |
| `PATCH /v8/management/credentials/status` | `internal/api/server_management_v8.go:52` |
| `PATCH /v8/management/credentials/fields` | `internal/api/server_management_v8.go:53` |
| `POST /v8/management/credentials/refresh` | `internal/api/server_management_v8.go:54` |
| `POST /v8/management/credentials/verify` | `internal/api/server_management_v8.go:55` |
| `POST /v8/management/oauth/import` | `internal/api/server_management_v8.go:56` |
| `GET /v8/management/oauth/auth-url` | `internal/api/server_management_v8.go:57` |
| `POST /v8/management/oauth/auth-url` | `internal/api/server_management_v8.go:58` |
| `POST /v8/management/oauth/siwc/bind` | `internal/api/server_management_v8.go:59` |
| `GET /v8/management/oauth/siwc/status` | `internal/api/server_management_v8.go:60` |
| `GET /v8/management/credentials/siwc/status` | `internal/api/server_management_v8.go:61` |
| `GET /v8/management/oauth/status` | `internal/api/server_management_v8.go:62` |
| `DELETE /v8/management/oauth/session` | `internal/api/server_management_v8.go:63` |
| `GET /v8/management/plugins` | `internal/api/server_management_v8.go:65` |
| `DELETE /v8/management/plugins/:id` | `internal/api/server_management_v8.go:66` |
| `GET /v8/management/plugins/store` | `internal/api/server_management_v8.go:67` |
| `POST /v8/management/plugins/store/:id/install` | `internal/api/server_management_v8.go:68` |
| `GET /v8/management/plugins/:id/quota` | `internal/api/server_management_v8.go:69` |
| `POST /v8/management/plugins/:id/quota` | `internal/api/server_management_v8.go:70` |
| `DELETE /v8/management/plugins/:id/quota` | `internal/api/server_management_v8.go:71` |
| `GET, POST /v8/management/oauth/callback` | `internal/api/server_management_v8.go:14` |

### /v0/management

| Метод и путь | Источник CPA |
|---|---|
| `GET /v0/management/config` | `internal/api/server_management.go:31` |
| `GET /v0/management/config.yaml` | `internal/api/server_management.go:32` |
| `PUT /v0/management/config.yaml` | `internal/api/server_management.go:33` |
| `GET /v0/management/latest-version` | `internal/api/server_management.go:34` |
| `GET /v0/management/plugins` | `internal/api/server_management.go:35` |
| `GET /v0/management/plugin-store` | `internal/api/server_management.go:36` |
| `POST /v0/management/plugin-store/:id/install` | `internal/api/server_management.go:37` |
| `DELETE /v0/management/plugins/:id` | `internal/api/server_management.go:38` |
| `PATCH /v0/management/plugins/:id/enabled` | `internal/api/server_management.go:39` |
| `GET /v0/management/plugins/:id/config` | `internal/api/server_management.go:40` |
| `PUT /v0/management/plugins/:id/config` | `internal/api/server_management.go:41` |
| `PATCH /v0/management/plugins/:id/config` | `internal/api/server_management.go:42` |
| `GET /v0/management/plugins/:id/quota` | `internal/api/server_management.go:43` |
| `POST /v0/management/plugins/:id/quota` | `internal/api/server_management.go:44` |
| `DELETE /v0/management/plugins/:id/quota` | `internal/api/server_management.go:45` |
| `POST /v0/management/plugins/:id/quota/reset` | `internal/api/server_management.go:46` |
| `GET /v0/management/debug` | `internal/api/server_management.go:48` |
| `PUT /v0/management/debug` | `internal/api/server_management.go:49` |
| `PATCH /v0/management/debug` | `internal/api/server_management.go:50` |
| `GET /v0/management/logging-to-file` | `internal/api/server_management.go:52` |
| `PUT /v0/management/logging-to-file` | `internal/api/server_management.go:53` |
| `PATCH /v0/management/logging-to-file` | `internal/api/server_management.go:54` |
| `GET /v0/management/logs-max-total-size-mb` | `internal/api/server_management.go:56` |
| `PUT /v0/management/logs-max-total-size-mb` | `internal/api/server_management.go:57` |
| `PATCH /v0/management/logs-max-total-size-mb` | `internal/api/server_management.go:58` |
| `GET /v0/management/error-logs-max-files` | `internal/api/server_management.go:60` |
| `PUT /v0/management/error-logs-max-files` | `internal/api/server_management.go:61` |
| `PATCH /v0/management/error-logs-max-files` | `internal/api/server_management.go:62` |
| `GET /v0/management/usage-statistics-enabled` | `internal/api/server_management.go:64` |
| `PUT /v0/management/usage-statistics-enabled` | `internal/api/server_management.go:65` |
| `PATCH /v0/management/usage-statistics-enabled` | `internal/api/server_management.go:66` |
| `GET /v0/management/proxy-url` | `internal/api/server_management.go:68` |
| `PUT /v0/management/proxy-url` | `internal/api/server_management.go:69` |
| `PATCH /v0/management/proxy-url` | `internal/api/server_management.go:70` |
| `DELETE /v0/management/proxy-url` | `internal/api/server_management.go:71` |
| `POST /v0/management/api-call` | `internal/api/server_management.go:73` |
| `GET /v0/management/quota-exceeded/switch-project` | `internal/api/server_management.go:75` |
| `PUT /v0/management/quota-exceeded/switch-project` | `internal/api/server_management.go:76` |
| `PATCH /v0/management/quota-exceeded/switch-project` | `internal/api/server_management.go:77` |
| `GET /v0/management/quota-exceeded/switch-preview-model` | `internal/api/server_management.go:79` |
| `PUT /v0/management/quota-exceeded/switch-preview-model` | `internal/api/server_management.go:80` |
| `PATCH /v0/management/quota-exceeded/switch-preview-model` | `internal/api/server_management.go:81` |
| `POST /v0/management/reset-quota` | `internal/api/server_management.go:82` |
| `GET /v0/management/quota/providers` | `internal/api/server_management.go:84` |
| `POST /v0/management/quota/fetch` | `internal/api/server_management.go:85` |
| `POST /v0/management/quota/reset` | `internal/api/server_management.go:86` |
| `GET /v0/management/api-keys` | `internal/api/server_management.go:88` |
| `PUT /v0/management/api-keys` | `internal/api/server_management.go:89` |
| `PATCH /v0/management/api-keys` | `internal/api/server_management.go:90` |
| `DELETE /v0/management/api-keys` | `internal/api/server_management.go:91` |
| `GET /v0/management/api-key-usage` | `internal/api/server_management.go:92` |
| `GET /v0/management/usage-queue` | `internal/api/server_management.go:93` |
| `GET /v0/management/gemini-api-key` | `internal/api/server_management.go:95` |
| `PUT /v0/management/gemini-api-key` | `internal/api/server_management.go:96` |
| `PATCH /v0/management/gemini-api-key` | `internal/api/server_management.go:97` |
| `DELETE /v0/management/gemini-api-key` | `internal/api/server_management.go:98` |
| `GET /v0/management/interactions-api-key` | `internal/api/server_management.go:100` |
| `PUT /v0/management/interactions-api-key` | `internal/api/server_management.go:101` |
| `PATCH /v0/management/interactions-api-key` | `internal/api/server_management.go:102` |
| `DELETE /v0/management/interactions-api-key` | `internal/api/server_management.go:103` |
| `GET /v0/management/logs` | `internal/api/server_management.go:105` |
| `DELETE /v0/management/logs` | `internal/api/server_management.go:106` |
| `GET /v0/management/request-error-logs` | `internal/api/server_management.go:107` |
| `GET /v0/management/request-error-logs/:name` | `internal/api/server_management.go:108` |
| `GET /v0/management/request-log-by-id/:id` | `internal/api/server_management.go:109` |
| `GET /v0/management/request-log` | `internal/api/server_management.go:110` |
| `PUT /v0/management/request-log` | `internal/api/server_management.go:111` |
| `PATCH /v0/management/request-log` | `internal/api/server_management.go:112` |
| `GET /v0/management/ws-auth` | `internal/api/server_management.go:113` |
| `PUT /v0/management/ws-auth` | `internal/api/server_management.go:114` |
| `PATCH /v0/management/ws-auth` | `internal/api/server_management.go:115` |
| `GET /v0/management/request-retry` | `internal/api/server_management.go:117` |
| `PUT /v0/management/request-retry` | `internal/api/server_management.go:118` |
| `PATCH /v0/management/request-retry` | `internal/api/server_management.go:119` |
| `GET /v0/management/max-retry-credentials` | `internal/api/server_management.go:120` |
| `PUT /v0/management/max-retry-credentials` | `internal/api/server_management.go:121` |
| `PATCH /v0/management/max-retry-credentials` | `internal/api/server_management.go:122` |
| `GET /v0/management/max-retry-interval` | `internal/api/server_management.go:123` |
| `PUT /v0/management/max-retry-interval` | `internal/api/server_management.go:124` |
| `PATCH /v0/management/max-retry-interval` | `internal/api/server_management.go:125` |
| `GET /v0/management/force-model-prefix` | `internal/api/server_management.go:127` |
| `PUT /v0/management/force-model-prefix` | `internal/api/server_management.go:128` |
| `PATCH /v0/management/force-model-prefix` | `internal/api/server_management.go:129` |
| `GET /v0/management/routing/strategy` | `internal/api/server_management.go:131` |
| `PUT /v0/management/routing/strategy` | `internal/api/server_management.go:132` |
| `PATCH /v0/management/routing/strategy` | `internal/api/server_management.go:133` |
| `GET /v0/management/claude-api-key` | `internal/api/server_management.go:135` |
| `PUT /v0/management/claude-api-key` | `internal/api/server_management.go:136` |
| `PATCH /v0/management/claude-api-key` | `internal/api/server_management.go:137` |
| `DELETE /v0/management/claude-api-key` | `internal/api/server_management.go:138` |
| `GET /v0/management/codex-api-key` | `internal/api/server_management.go:140` |
| `PUT /v0/management/codex-api-key` | `internal/api/server_management.go:141` |
| `PATCH /v0/management/codex-api-key` | `internal/api/server_management.go:142` |
| `DELETE /v0/management/codex-api-key` | `internal/api/server_management.go:143` |
| `GET /v0/management/xai-api-key` | `internal/api/server_management.go:145` |
| `PUT /v0/management/xai-api-key` | `internal/api/server_management.go:146` |
| `PATCH /v0/management/xai-api-key` | `internal/api/server_management.go:147` |
| `DELETE /v0/management/xai-api-key` | `internal/api/server_management.go:148` |
| `GET /v0/management/meta-api-key` | `internal/api/server_management.go:150` |
| `PUT /v0/management/meta-api-key` | `internal/api/server_management.go:151` |
| `PATCH /v0/management/meta-api-key` | `internal/api/server_management.go:152` |
| `DELETE /v0/management/meta-api-key` | `internal/api/server_management.go:153` |
| `GET /v0/management/openai-compatibility` | `internal/api/server_management.go:155` |
| `PUT /v0/management/openai-compatibility` | `internal/api/server_management.go:156` |
| `PATCH /v0/management/openai-compatibility` | `internal/api/server_management.go:157` |
| `DELETE /v0/management/openai-compatibility` | `internal/api/server_management.go:158` |
| `GET /v0/management/vertex-api-key` | `internal/api/server_management.go:160` |
| `PUT /v0/management/vertex-api-key` | `internal/api/server_management.go:161` |
| `PATCH /v0/management/vertex-api-key` | `internal/api/server_management.go:162` |
| `DELETE /v0/management/vertex-api-key` | `internal/api/server_management.go:163` |
| `GET /v0/management/oauth-excluded-models` | `internal/api/server_management.go:165` |
| `PUT /v0/management/oauth-excluded-models` | `internal/api/server_management.go:166` |
| `PATCH /v0/management/oauth-excluded-models` | `internal/api/server_management.go:167` |
| `DELETE /v0/management/oauth-excluded-models` | `internal/api/server_management.go:168` |
| `GET /v0/management/oauth-model-alias` | `internal/api/server_management.go:170` |
| `PUT /v0/management/oauth-model-alias` | `internal/api/server_management.go:171` |
| `PATCH /v0/management/oauth-model-alias` | `internal/api/server_management.go:172` |
| `DELETE /v0/management/oauth-model-alias` | `internal/api/server_management.go:173` |
| `GET /v0/management/oauth-request-scoped-errors` | `internal/api/server_management.go:175` |
| `PUT /v0/management/oauth-request-scoped-errors` | `internal/api/server_management.go:176` |
| `PATCH /v0/management/oauth-request-scoped-errors` | `internal/api/server_management.go:177` |
| `DELETE /v0/management/oauth-request-scoped-errors` | `internal/api/server_management.go:178` |
| `GET /v0/management/auth-files` | `internal/api/server_management.go:180` |
| `GET /v0/management/auth-files/models` | `internal/api/server_management.go:181` |
| `GET /v0/management/model-definitions/:channel` | `internal/api/server_management.go:182` |
| `GET /v0/management/auth-files/download` | `internal/api/server_management.go:183` |
| `POST /v0/management/auth-files` | `internal/api/server_management.go:184` |
| `DELETE /v0/management/auth-files` | `internal/api/server_management.go:185` |
| `PATCH /v0/management/auth-files/status` | `internal/api/server_management.go:186` |
| `PATCH /v0/management/auth-files/fields` | `internal/api/server_management.go:187` |
| `POST /v0/management/auth-files/refresh` | `internal/api/server_management.go:188` |
| `POST /v0/management/vertex/import` | `internal/api/server_management.go:189` |
| `GET /v0/management/anthropic-auth-url` | `internal/api/server_management.go:191` |
| `GET /v0/management/codex-auth-url` | `internal/api/server_management.go:192` |
| `GET /v0/management/antigravity-auth-url` | `internal/api/server_management.go:193` |
| `GET /v0/management/kimi-auth-url` | `internal/api/server_management.go:194` |
| `GET /v0/management/kimi-ai-auth-url` | `internal/api/server_management.go:195` |
| `GET /v0/management/xai-auth-url` | `internal/api/server_management.go:196` |
| `GET /v0/management/devin-auth-url` | `internal/api/server_management.go:197` |
| `GET /v0/management/meta-auth-url` | `internal/api/server_management.go:198` |
| `GET /v0/management/get-auth-status` | `internal/api/server_management.go:199` |
| `DELETE /v0/management/oauth-session` | `internal/api/server_management.go:200` |
| `GET, POST /v0/management/oauth-callback` | `internal/api/server_management.go:25` |

## Приложение C. Воспроизведение подсчёта LOC

```python
from pathlib import Path
for root in ["internal/inspector", "internal/journal", "internal/rulesmgr",
             "internal/rulehistory", "internal/alerts"]:
    files = list(Path(root).rglob("*"))
    groups = {
        "Go production": [f for f in files if f.suffix == ".go" and not f.name.endswith("_test.go")],
        "Go tests": [f for f in files if f.name.endswith("_test.go")],
        "web own": [f for f in files if f.suffix in (".js", ".css", ".html") and "vendor" not in f.parts],
    }
    for name, group in groups.items():
        if group:
            print(root, name, len(group), sum(len(f.read_text().splitlines()) for f in group))
```


## Сверка и рекомендация v2

Дополнение от 2026-11-30; прежние разделы сохранены. **Эта рекомендация уточняет порядок поставки из §4.1.** Прочитаны 04, §5–6 и 02, §2.4–2.6, §6.2, §6.4; дополнительно проверены исходники двух плагинов. Обозначения: **UA** — `/tmp/llmguard-research/scratch-integration/repos/cliproxyapi-plugin-usage-audit`, commit `6c93958`; **R** — `/tmp/llmguard-research/scratch-integration/repos/cpa-reductant`, commit `ee8c19e`. Коммиты проверены `git rev-parse --short HEAD`. CPA/MC/LG — те же корни, что в начале отчёта. Плагины и браузер не запускались; кроме чтения кода выполнена синтетическая проверка формата хранения ключа.

### V2.1. Расхождения с архитектором и согласованный результат

Не путать буквы: мой A = собственный listener = B архитектора; мой B = resource/iframe MC = C архитектора.

| Пункт | Разница | Чьи допущения точнее и почему | Итог v2 |
|---|---|---|---|
| Порядок поставки | У меня MC — основной целевой mount с listener как резервом; у архитектора listener сначала, MC после него | **Архитектор точнее для первого релиза без изменения MC и с ограниченными правами портала:** reusable handler уже есть, scoped SSO отсутствует. Но обязательное строительство двух mounts подряд не оправдано, если владелец принимает отдельный вход с полным management key. R уже показывает этот путь без listener | По умолчанию **listener первым**, если допустим дополнительный порт и нужны отдельные права. При запрете второго порта и допустимом повторном admin login — сразу MC resource. Не требовать listener как обязательный промежуточный этап |
| Авторизация | Мой первый вариант допускает ввод management key в iframe; архитектор требует отдельный ограниченный token либо scoped ticket | **Архитектор точнее для минимальных привилегий:** management key общий для всего host API. Мой вариант технически реализуем, но это выбор общей admin trust zone, не «ограниченная сессия». Автоподхват localStorage UA не решает разграничение прав и в заданных snapshots несовместим | Не читать MC storage по умолчанию. Выбрать явно: отдельный portal credential; полный CPA admin credential с повторным входом; либо scoped ticket с изменениями интеграции |
| Надёжность listener | Архитектор называет его первым надёжным путём; я рассматривал lifecycle как непроверенное допущение | **Интеграционная роль уточняет обоих:** библиотеки логически отключаются, но не выгружаются; порт и writer обязан закрыть сам плагин. Listener проще по HTTP reuse, но не автоматически проще по hot replacement | Перед обещанием hot-update проверить quiesce → drain → close → повторный bind и rollback. До проверки допустим deployment с обновлением через restart CPA; data_dir задаётся абсолютным путём |
| Оценка 13–22 против 22–38 | Архитектор: этап 5 = 8–13, этап 8 = 5–9. У меня 22–38 на портальную часть как отдельный пакет работы | **Обе оценки имеют разный учёт зависимостей.** У архитектора уже отдельные этапы 0–4 и 7 для spike, engine/control prerequisites, proxy migration, CPA adapter и общего hardening. Моя оценка включает portal DTO separation, auth/embed prototype, parity и portal regression. Поэтому 13–22 — нижняя incremental оценка внутри общего проекта, не альтернативная цена всего портала | Для владельца оставить **16–28** listener-only; **18–30** MC с отдельным полным admin login; **22–38** MC со scoped session/ticket. 13–22 допустимо записывать лишь как этапы 5+8 при оплаченных prerequisites и проверенном lifecycle, не как самостоятельную цену |
| Роли/reveal в сроках | Архитектор включает «базовые auth/role/reveal guarantees» в 8–13; мой первый текст перечислял права как необходимый дизайн без полной IAM-спецификации | **Архитектор точнее формулирует acceptance**, но без модели principal/scope оценка оптимистична: текущий LG имеет один admin key и read/write config, без удостоверенного пользователя. Полный RBAC/IdP нельзя считать уже реализованным | В ценах ниже — небольшой фиксированный набор portal scopes/read-reveal-write и один локальный deployment; организационные роли/SSO, пользовательский каталог и fleet не входят. Для MC с полным ключом разграничение scopes не обещается |

Основания таблицы: 04 `docs/research/engine-extraction/04-architect-design-v1.md:326`, `:335`, `:339`, `:356`, `:360`, `:365`, `:368`; LG `internal/inspector/server.go:107`, `internal/inspector/auth.go:30`; CPA `internal/api/handlers/management/handler.go:351`, `internal/pluginhost/loader_unix.go:293`, `:309`, `internal/pluginhost/host.go:340`; R `internal/adapter/cpa.go:312`, `internal/adapter/assets/portal.html:1122`. **Уверенность:** высокая в различиях кода и объёма этапов; средняя-низкая в оценках до прототипа.

**Поправка к слову «надёжный»:** наличие shutdown callback не освобождает порт автоматически. CPA вызывает функцию shutdown, оставляет runtime mapped и удаляет host callbacks; забытый HTTP server может продолжать жить, в том числе с устаревшей конфигурацией. Это риск и доступности, и отзыва доступа. Принудительное завершение такого runtime хост не предоставляет в показанном коде. Нужны отрицательные проверки disable/replacement и явная restart-политика; data dir для журнала не следует выводить из AuthDir или пути shadow .so. CPA `internal/pluginhost/loader_unix.go:293`, `:305`; `sdk/pluginapi/types.go:256`. Уверенность высокая по жизненному циклу, средняя по последствиям, которые требуют runtime воспроизведения.

### V2.2. Авторизация внутри MC: проверка usage-audit

#### Фактическая последовательность

UA сначала читает собственный `sessionStorage['cpa_usage_audit_mgmt_key']`; если ключа нет — пытается прочитать `localStorage['cli-proxy-auth']`. Затем показывает форму отдельного входа при отсутствии/ошибке ключа. Из MC берётся `saved.state.managementKey` либо `saved.managementKey`, при `rememberPassword === false` ключ не используется; проверяется совпадение origin сохранённого apiBase с origin страницы. UA `internal/plugin/app.js:1373`, `:1380`, `:1404`, `:1448`.

Ключ отправляется как Bearer; fetch использует `cache: 'no-store'`, `credentials: 'omit'`, `redirect: 'error'`. Первый успешный ответ сохраняет **даже заимствованный ключ** в собственный sessionStorage. Поэтому комментарий «read-only reuse» означает «не переписываем host localStorage», а не отсутствие своей копии и не read-only полномочия. UA `internal/plugin/app.js:1382`, `:1555`. После отказа прекращается polling и отвергнутый host key не пробуется повторно; до первой успешной проверки запросы идут последовательно, чтобы неправильный ключ не тратил несколько попыток host IP-ban. UA `internal/plugin/app.js:1375`, `:1414`, `:1441`.

MC сохраняет ключ только при rememberPassword, имя записи — cli-proxy-auth, данные обфусцируются, а не защищаются от same-origin JS. MC `src/utils/constants.ts:32`, `src/stores/useAuthStore.ts:248`, `:255`; `src/utils/encryption.ts:5`, `:22`.

#### Найденная несовместимость: rememberPassword недостаточно

**Для конкретной пары UA 6c93958 + MC 3866a16 автоматическое чтение современной v2-записи сломано по формату.** MC создаёт XOR key bytes `salt + "|" + location.host`. UA для enc::v2:: использует `salt + "|v2|" + location.host`. Префикс enc::v2:: одинаков, но ключи декодирования различны. UA ловит ошибку JSON и возвращает null. Источники: MC `src/utils/encryption.ts:8`, `:22`, `:62`; UA `internal/plugin/app.js:1393`. Уверенность высокая.

Синтетическая проверка без настоящих credentials: JSON с `managementKey="SYNTHETIC-TEST-KEY"`, host `127.0.0.1:8317`, повторяющийся XOR с двумя строками выше. Выполнено Python 3; алгоритм `bytes(v ^ key[i % len(key)] for i, v in enumerate(data))`; сначала encode форматом MC, затем decode форматом UA. Вывод:

```text
MC v2 -> usage-audit decoder: equal = False
JSON parse: failed; readHostStore catches and returns null
MC v2 -> matching decoder: equal = True
```

Таким образом, тезис интеграционного отчёта «берёт ключ из MC» верен как **намерение и реализованный fallback**, но не как доказательство совместимости именно закреплённых версий. Текущий MC также удаляет pre-v2 auth записи без миграции, поэтому поддержка plain/v1 в UA не делает этот путь штатно работающим: MC `src/stores/useAuthStore.ts:237`. Ничего в сторонних snapshots не исправлялось.

**Когда паттерн работает:** есть сохранённый ключ, совместимый формат его кодирования, доступен storage origin ресурса, apiBase проходит origin check, credential ещё действителен и remote policy хоста разрешает доступ. Даже исправленный декодер не покрывает rememberPassword=false. Если MC размещён отдельно от CPA, iframe resource имеет origin CPA, а запись MC — origin отдельного сайта: оно не разделяется; возможная старая запись на CPA origin — иной случай, не автоматическая передача ключа текущей сессии. MC `src/features/plugins/PluginResourcePage.tsx:88`, `src/features/plugins/pluginResources.ts:27`; UA `internal/plugin/app.js:1409`. Уверенность высокая.

#### Какие права получает страница

Полный management credential позволяет вызывать не только plugin endpoints, но и config/credentials/plugin administration по тем же правилам хоста. Scope на usage-audit в Authorization отсутствует. Это особенно наглядно: UA сам обращается к `/v0/management/auth-files` для деталей auth routing. UA `internal/plugin/app.js:1370`, `:1532`; CPA `internal/api/handlers/management/handler.go:351`, `internal/api/server_management_v8.go:21`, `:47`.

Это не обход key authentication: пользователь уже доверил ключ origin. Но новая same-origin страница становится ещё одним местом исполнения кода с административной возможностью. Iframe MC не sandboxed; reversible obfuscation не ограничивает доступ скрипта. Скрипт с сохранённым UA session key не обязан забыть его при logout MC: в UA есть собственное состояние/key storage, host key остаётся bearer до смены/отзыва на сервере. Для общего портала требуется согласовать logout и expiry. MC `src/features/plugins/PluginResourcePage.tsx:115`; UA `internal/plugin/app.js:1380`, `:1446`. Последнее — вывод из независимых состояний, не результат browser теста; уверенность средняя.

| Способ входа | UX и совместимость | Полномочия и безопасность | Решение |
|---|---|---|---|
| Чтение сохранённого MC key | Нет повторного ввода только при наличии совместимой записи; зависит от приватного storage format и origin | Весь management key; постоянный секрет уже лежит в browser storage, UA создаёт session copy | Не делать обязательным/дефолтным контрактом. В текущей паре версий несовместимо |
| Отдельный ввод CPA key в iframe | Работает без rememberPassword и без изменений MC; второй login | Всё ещё весь admin key; использование только памяти уменьшает persistence, но не права | Допустимый быстрый вариант при явном выборе владельца, как отдельная admin console |
| Отдельный portal credential | Ещё один вход; нужен auth handler/credential management | Можно ограничить только журналом/reveal/edit; собственный listener не зависит от management middleware | Предпочтение для изоляции прав без изменений MC |
| Одноразовый ticket → scoped portal session | Бесшовный UX требует выдачи ticket из доверенного parent/host | Короткий TTL, single-use, audience/instance/origin/nonce; после обмена — ограниченная session | Цель для SSO, но это **новый протокол**, а не функция snapshots |

Сравнение способов — проектная оценка на основе указанных auth/storage handlers; билет пока нигде в рассмотренном MC/UA/R не найден. Источники отсутствия bridge в текущем MC: `src/features/plugins/PluginResourcePage.tsx:32`, `:115`; отдельного входа R: `internal/adapter/assets/portal.html:1122`.

**Можно ли получить доступ без правок MC, если ключ не сохранён?**

- **Да, с явным действием пользователя:** ввести CPA key в форме плагина, затем отправлять Bearer на management API. Это подтверждённый путь UA и R. Он не требует чтения Zustand parent и не является SSO: UA `internal/plugin/app.js:1457`; R `internal/adapter/assets/portal.html:1122`.
- **Нет готового автоматического пути через текущий контракт iframe:** MC не передаёт memory-only key, management middleware не принимает browser login cookie MC, iframe navigation не добавляет Authorization. Источники MC `src/features/plugins/PluginResourcePage.tsx:115`, CPA `internal/api/handlers/management/handler.go:361`. Извлечение приватного runtime state parent не является поддерживаемым API.
- **Возможен новый plugin-owned ticket endpoint без модификации MC**, если ticket получает внешний доверенный клиент/оператор по Bearer, а затем вручную открывает портал и обменивает ticket. Это новый код и дополнительное действие, не автоматическая передача текущей MC-сессии. Если обмен идёт через обычный management route, CPA всё равно требует полный key; для последующих запросов только с portal session понадобится listener либо plugin-owned resource endpoint с собственной обязательной auth и явным согласованием методов/API. Resource endpoint публичен **на уровне хоста**; перенос туда private API без реализации auth запрещён. CPA `internal/api/server_management.go:278`, `:293`; `sdk/pluginapi/types.go:1870`. Предложение, уверенность средняя.

Отдельная важная оговорка: **ticket не изолирует iframe от соседних same-origin плагинов сам по себе.** Без раздельного origin/согласованного sandbox все такие scripts остаются общей browser trust zone. Не обещать изоляцию по scopes, если общий host management key всё ещё доступен тому же origin через MC storage. Для сильной границы нужны origin policy и отказ от хранения полного ключа в доступной дочерним приложениям зоне. MC `src/features/plugins/PluginResourcePage.tsx:115`, `src/stores/useAuthStore.ts:255`.

### V2.3. UI cpa-reductant: что есть и что перенять

**Доставка — resource, не собственный UI listener.** Регистрируется `/v0/resource/plugins/<PluginID>/ui` с Menu; публичный handler вызывает renderPortalHTML без engine status. Данные обслуживаются фиксированными защищёнными `/v0/management/cpa-reductant/...` routes. Дополнительно есть authenticated HTML dashboard `/ui` и status `?format=html`, JSON status и Prometheus metrics. R `internal/adapter/cpa.go:22`, `:312`, `:356`, `:386`, `:411`; `internal/adapter/ui.go:145`. Уверенность высокая для этого пути UI; отрицательное утверждение не распространяется на любые возможные иные сетевые функции плагина.

Frontend — embedded CSS/HTML с vanilla JS в portal.html и серверный html/template для dashboard.html. Публичная оболочка содержит стили/i18n/login, а не runtime telemetry. `Cache-Control: no-store` выставляется для shell/dashboard и debug capture responses. R `internal/adapter/ui.go:17`, `:107`, `:145`, `:173`; `internal/adapter/cpa.go:474`.

| Экран/блок | Что реализовано | Источник R |
|---|---|---|
| Login/status | Password input, sign out, health/version, policy chips/errors, refresh/auto-refresh, JSON/metrics | `internal/adapter/assets/portal.html:19`, `:37` |
| Локальная модель | Статус, параметры, progress/guide, команда download weights | `internal/adapter/assets/portal.html:61`, `internal/adapter/cpa.go:352` |
| KPI/распределения | Mask/block/cache rates, bytes masked/restored, hit kinds/finders, protocol/model breakdown | `internal/adapter/ui.go:192`, `internal/adapter/assets/portal.html:83` |
| Recent events | Таблица, фильтр action, bounded events query | `internal/adapter/assets/portal.html:135`, `:758`; `internal/adapter/cpa.go:392` |
| Debug capture | Enable/disable с TTL, refresh, clear, raw/masked payloads; API-фильтры id/protocol/model/limit | `internal/adapter/assets/portal.html:148`; `internal/adapter/cpa.go:455` |
| Preview | Text/JSON, model, words, allow, shape option; POST preview на активной policy | `internal/adapter/assets/portal.html:174`; `internal/adapter/cpa.go:436` |
| Настройки интерфейса | EN/ZH locale, collapse cards, embedded mode | `internal/adapter/assets/portal.html:202`, `:248`, `:1131` |

**Авторизация:** отдельный ввод полного management key, `sessionStorage['cpa_reductant_mgmt_key']`, Bearer на защищённые маршруты; status 401/403 возвращает auth screen. Ключ сохраняется уже до успешной верификации (в отличие от UA); автоматического чтения cli-proxy-auth в рассмотренном portal.html нет. LocalStorage используется для языка/свёрнутых карточек. R `internal/adapter/assets/portal.html:211`, `:758`, `:1122`, `:1171`, `:259`, `:1131`. Это доказательство жизнеспособной структуры **повторного входа**, не SSO, scoped credential или security audit готового продукта.

**Полезно перенять:**

1. Публичный shell + закрытые status/preview/capture; fixed routes и query filters показывают, что отсутствие wildcard не блокирует полноценный экран. R `internal/adapter/cpa.go:312`, `:455`.
2. Один компактный обзор здоровья с причинами деградации, счётчиками и переходом к детальным данным. У LG сохранить полные editor/packs/history; конкурентный dashboard не заменяет эту parity. R `internal/adapter/ui.go:175`, `:192`; LG `internal/inspector/server.go:132`, `:150`.
3. Debug capture как **явно включаемый диагностический режим** с временным окном и bounded memory. В R default TTL=5 минут, max=30 минут, capacity=30/max=100, 128 KiB на поле; для больших тел head+tail полезнее одного начала. R `internal/engine/capture.go:14`, `:336`, `:392`. Для LG это дополнительная функция, не молчаливая смена постоянного журнала.
4. Обязательно развести «TTL приёма новых записей» и «TTL удаления секретов». У R expiry выключает capture, но **не очищает уже захваченные записи**; clear выполняется отдельно. Не переносить формулировку «временный capture» как обещание удаления данных через 5 минут. R `internal/engine/capture.go:117`, `:242`, `:263`. Уверенность высокая.
5. Preview text/JSON без изменения production state и непосредственный просмотр результата; у нас связать его с YAML drafts и registry schema, не дублировать чувствительные признаки ad hoc в Go. R `internal/adapter/cpa.go:332`, `:444`; LG `internal/inspector/editor.go:105`, `:326`.

Не копировать inline script/onclick буквально: это потребует ослабить нынешний LG `script-src 'self'`; перенести UI-паттерн в отдельные модули с сохранением CSP. Источники R `internal/adapter/assets/portal.html:49`, `:202`; LG `internal/inspector/server.go:188`. Паттерны preview/capture — продуктовые предложения; включение нового timed capture/head-tail экрана сверх нынешней parity ориентировочно ещё **2–4 дня**, без изменения capture policy всего proxy.

### V2.4. Итоговая рекомендация владельцу и точки выбора

**Сначала выбрать требуемую модель доступа, затем способ встраивания.** «Портал важнее всего» означает сохранить полную консоль и предсказуемый доступ, а не обязательно первым выпускать iframe. Один UI/backend contract остаётся общим во всех трёх вариантах; форк frontend MC и переписывание Preact на React не требуются для первых двух. Основания reuse: LG `internal/inspector/server.go:107`; MC `src/features/plugins/PluginResourcePage.tsx:115`; R `internal/adapter/cpa.go:356`.

| Ответ владельца | Выбор и поставляемый результат | Стоимость портальной части |
|---|---|---:|
| «Второй порт допустим; хочу отдельный доступ к журналу, без полного CPA admin key» | **Собственный защищённый listener первым**, общий портал LG/CPA, отдельный portal credential/scopes; явный data_dir и управляемый restart при upgrade до доказанного hot replacement | **16–28 идеальных дней** |
| «Второй порт не нужен; второй ввод admin key допустим, все пользователи портала — администраторы CPA» | **Сразу MC resource + authenticated management API**, по структуре R; собственный login, key только в памяти по умолчанию, fixed routes, общий UI; без зависимости от MC localStorage. Это сознательная общая admin trust zone | **18–30 идеальных дней** |
| «Нужен один login MC, без передачи постоянного admin key, с отдельными правами на originals/edit» | **MC со scoped session/ticket и согласованным origin/auth bridge**; prototype MC+host/plugin gateway является блокирующим этапом. При same-origin storage полного ключа сильную изоляцию не обещать | **22–38 идеальных дней**, ожидание upstream отдельно |

Это уточнённые оценки, **не обещание реализованного решения**. Основания затрат: shared handlers/внутренние DTO LG `internal/inspector/server.go:24`, `:53`; exact buffered CPA contract `sdk/pluginapi/types.go:1855`, `:1881`; отсутствующий iframe bridge MC `src/features/plugins/PluginResourcePage.tsx:115`; обязательный lifecycle CPA `internal/pluginhost/loader_unix.go:293`.

Разбивка для сопоставимости: общая portal parity/control separation + базовые проверки **12–20**; далее listener auth/lifecycle/deployment **4–8**, либо MC routes/base-path/manual login **6–10**, либо MC routes + ограниченная session/origin bridge/security checks **10–18**. Поэтому суммы — 16–28 / 18–30 / 22–38. Если дополнительно к MC нужен и поддерживаемый listener, оценивать ещё **3–5** дней после общего слоя, а не бесплатно включать второй deployment. Эти инженерные диапазоны — оценка автора, уверенность средняя-низкая.

Предпосылки: один Linux deployment, engine/events adapter готов и выдаёт корректные данные, исходный UI переиспользуется, нет fleet и корпоративного IdP, роли ограничены небольшим фиксированным набором capabilities. Не включены затраты на извлечение движка/EOF/fail-closed, ожидание изменений CPA/MC, full IAM и новая capture функциональность. Для сравнения 13–22 архитектора относится к двум этапам **внутри** его 43–73 дней с вынесенными prerequisite/hardening этапами (04 `docs/research/engine-extraction/04-architect-design-v1.md:360`–`:369`). Нельзя ни заменять его общую сумму на 22–38, ни механически добавлять к ней весь мой диапазон: сначала распределить общие работы по одной WBS.

**Моя рекомендация v2 по умолчанию совпадает с последовательностью архитектора, но условно:** listener-first при допустимом порте и требовании ограниченного portal доступа; MC — следующий mount того же портала. Если владелец выбирает admin-only повторный вход и один порт, разумнее сразу вариант 2: R подтверждает структуру решения, а listener создаёт лишнюю lifecycle работу. Если обязательны одновременно бесшовный login и ограниченные права, выбрать вариант 3 и не объявлять его готовым на основании UA localStorage.

Перед фиксацией срока — **portal spike 2–3 дня**, включённый в указанные диапазоны, а в общем плане может быть частью этапа 0 архитектора: одна авторизованная запись flow с original reveal, одна rule mutation с version check, анонимный отказ, rememberPassword=false, отдельный origin MC, restart/replacement и освобождение listener. Для scoped варианта дополнительно одноразовость/expiry/audience ticket и отказ соседнему iframe. Если spike не подтверждает выбранную модель auth/lifecycle, пересчитать scope, а не ослаблять публичность API. Основания негативных проверок — CPA `internal/api/server_management.go:293`, MC `src/stores/useAuthStore.ts:255`, CPA `internal/pluginhost/loader_unix.go:293`.

**Осталось непроверенным:** реальные browser flow и reload/bind/SQLite drain, работоспособность cpa-reductant в целевом host, ticket prototype и его origin isolation, нагрузка больших контекстов. Синтетический тест доказал конкретную несовместимость encoding UA/MC, но не является полноценным browser integration test.
