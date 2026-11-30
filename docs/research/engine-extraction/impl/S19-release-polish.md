# S19. Доводка к выпуску по финальной архитектурной рецензии

Дата: 2026-11-30. Ветка `andreeyka/s19-polish` от `e0c052e` (интеграционная
ветка после S18). Основание — [final-architecture-review.md](final-architecture-review.md):
находки I1–I5, M1–M3 и §6 «Короткий список решений владельца».

## Коммиты

| Коммит | Что |
|---|---|
| `e9e5faa` | I1: публичные имена всех типов модели `engine/rules`, `TestPublicSurface`, внешний потребитель объявляет правила в Go |
| `a530a75` | I2: `docs/engine/contract.md` вокруг текущего API, `TestContractDefaultBudget`; хронология → `engine-contract-history.md` |
| `30d153b` | M1, M2: legacy-only определения inspector в `_test.go`; удалены `ManagementIdentity`, `ScopedIdentity` |
| `56666a9` | I4, M3: вход в консоль по коду (README, configuration, MIGRATION); ограничения старых записей журнала |
| `2f0bb22` | п. 7: `config.production.example.yaml` (sqlite) с тестом ключей; `policy_revision` в статусе консоли |
| `c2327dc` | п. 7: раздел «Решения владельца» в MIGRATION.md |
| `858831d` | I5: развёртывание плагина с чистого checkout |
| `c26cdc5` | I3: единый текущий контракт консоли; история → `console-contract-history.md`, `console-engine-boundary-s3.md` |
| `578fa3c` | п. 8: `docs/release.md` (не выполнялось) |
| `749d2e0` | ссылки на разделы нового контракта движка |
| `2b5515e` | gofmt `HealthStatus` |
| этот | отчёт |

## Что сделано

### I1. Поверхность `engine/rules` (решение координатора для v0)

Псевдонимы остаются, поверхность принята сознательно.

- **Публичные имена.** Добавлены `Document`, `Structure` (`GeoPoint`, `GeoBox`),
  `RegexFlag` (+2 константы), `Boundary` (+12), `Specificity` (+2), `KeywordBoundary` (+4),
  `Check`, `CheckID` (`CheckAssignmentValue`), `AssignmentValue`, `Examples`,
  `FieldPolicy`, `KeepCapture`, `Literal`, `Version`, все 12 `ConfigError*`.
  Остальные имена проверок задаются строкой YAML, реестр — `Evaluate(EvaluateEditor)`.
- **Снимок поверхности** — `engine/rules/surface_test.go`, `testdata/api.txt`
  (215 строк). AST перечисляет экспортированные имена пакета, они обязаны
  совпасть со списком теста. Отражение обходит все достижимые типы: поля с
  тегами, методы значения и указателя, сигнатуры функций, значения констант.
  Тест падает, если:
  - изменилась любая строка снимка;
  - у достижимого типа ядра нет публичного имени в `rules`.

  Проверено вручную: метод `func (l Layout) Probe() int` в `internal/catalog`
  даёт `+ method (Layout) Probe() int` и FAIL. Обновление снимка:
  `go test ./rules -run TestPublicSurface -update-surface`.
- **Внешний потребитель.** `scripts/check-engine-module.sh` теперь не только
  маскирует, но и объявляет в Go три правила:
  - флаги, граница, специфичность, ключевое слово с guard, scope;
  - `Check` без параметров и с `AssignmentValue`, примеры, `FieldSelector{Structure: GeoPoint}`;
  - раскладка с `Literal` и `Capture("$1")`.

  Он выполняет `yaml.Marshal(rules.Document)`, `Rule.Validate`, `rules.Compile`,
  `engine.Compile`, а `errors.As` для `*rules.ConfigError` даёт `ConfigErrorInvalidRegex`.
  Импорта internal нет.
- **Полный method set** перечислен в `docs/engine/contract.md`, «engine/rules:
  модель правил». План v0.2 (собственные DTO, функции вместо методов ядра)
  описан там же и не реализован.

### I2. Контракт движка

`docs/engine/contract.md` переписан вокруг текущего API. Разделы:
- версии (модуль, `EventSchema`, YAML);
- пакеты, жизненный цикл, действия, политика;
- бюджет, запрос, ответ и поток, конкурентность;
- история и ключи, события, Evaluate, коды;
- `engine/rules`, две ревизии, проверки, вне v0.

Прежний текст целиком — [engine-contract-history.md](engine-contract-history.md),
с пометкой про устаревшие 48 KiB.

Таблица значений по умолчанию стоит между маркерами `<!-- defaults:begin/end -->`.
`TestContractDefaultBudget` (`engine/contract_test.go`) сверяет её с
`DefaultBudget()`:
- каждое поле `BudgetPolicy` есть ровно одной строкой;
- значение совпадает, единицы — MiB/KiB для байтов и Ki для счётчиков;
- лишних строк нет.

Подмена `per_kib 64 KiB` на `48 KiB` даёт FAIL. Если документа нет рядом с
модулем (zip модуля), тест пропускается. Число сценариев conformance в
документе больше не дублируется.

### I3. Контракт консоли

`docs/console/contract.md` — один текущий контракт. В нём:
- версии (модуль, wire `schema=1`, ABI CPA ≥ 6, схема SQLite 3) и пакеты;
- правила wire, сервисы, данные журнала из движка, мутации, оценка и backtest;
- приватность после S18 и транспорт с прежней таблицей маршрутов;
- вход L/M/S и **точки сборки** L (прокси и плагин), M и S — таблицей;
- **ограничения**: logout L, bearer S, M = ключ CPA, нет SSE, старые записи,
  две ревизии, самопроверка регистрации, выгрузка `.so`.

Устаревший «оставшийся список» S3/S8 удалён из нормативного текста:
`Templates`/`Layouts` заполнены, аудит операций есть, метрики журнала есть.
Архив — [console-contract-history.md](console-contract-history.md).
`docs/console/engine-boundary.md` перенесён в
[console-engine-boundary-s3.md](console-engine-boundary-s3.md) с пометкой, что
все пункты закрыты.

### I4. Инструкции входа

Сверено с `cmd/llm-guard/console.go`, `console/localauth/session.go`,
`console/inspector/auth.go`. В README, `docs/configuration.md` (таблица
переменных и раздел консоли с таблицей «режим → ключ → когда печатается») и
MIGRATION.md 3.1 записано:
- ключ — `LLM_GUARD_ADMIN_KEY` или `ca_dir/console.key` (0600). Из ключа
  проекта он выводится, без него — случайный, но сохраняется между перезапусками;
- ключ печатается только при создании или смене файла; повторно его показывает
  `cat <ca_dir>/console.key`;
- по HTTP на loopback — bearer в памяти вкладки, после перезагрузки вход заново;
  по HTTPS — cookie `__Host-llmguard` на 30 дней и `X-CSRF-Token`;
- logout удаляет cookie только из браузера; копия действует до TTL или смены
  ключа. Серверного отзыва в v0 нет, отозвать всё можно сменой ключа.

Пример curl в MIGRATION читает ключ из файла. Прежнее утверждение
configuration «без ключа проекта ключ случайный на каждый запуск» было неверным
и исправлено.

### I5. Развёртывание плагина с чистого checkout

Новый раздел «Развёртывание с чистого checkout» в `docs/plugins/cliproxy.md`:
1. `git clone` CPA, `checkout dbe641f`, `git am` 0001–0009, `go build ./cmd/server`;
2. сборка `.so` только через `build.sh`, установка, SHA-256;
3. продакшн-конфигурация: `required: true`, `strict: required` (или `auto`),
   `provider_credentials: block`, sqlite-история, журнал;
4. ожидаемые состояния таблицей: `history.identity`, `portal_registration`
   (`host_confirmed` / `unconfirmed` → `self_checked` / `route_conflict`),
   `incompatible_plugin_schema`, обходные маршруты;
5. переменные стенда `CPA_STOCK_REPO/REF`, `CPA_PATCHED_REPO/REF`, `STAND`,
   `GOCACHE`, `GOTMPDIR`, порты;
6. рецепт патча MC для S: `3866a16` + `git am`, `npm run build`,
   `static/management.html`, `disable-auto-update-panel: true`.

Явно разделены минимальный хост для истории (0001–0007) и полный проверенный
(0001–0009). Таблица патчей дополнена номерами файлов, S4d (0008) и S4e (0009).
Текст §6 из 09e стоит в «Известных ограничениях»: ссылка на исследовательскую
ветку дополнена номером патча 0009. В «Требованиях» ссылка на локальную ветку
заменена набором патчей из репозитория.

**Проверено:**
- `git am` 0001–0009 на клоне `dbe641f` даёт дерево `332f5eb`, равное дереву
  ветки `llmguard/required-and-selected-executor`;
- `go build ./cmd/server` — exit 0, 41 с;
- `git am` патча MC на `3866a16` проходит, 7 файлов, +864/−2.

Стенд `e2e.sh` в S19 заново не гонялся. Сборка MC (`npm`) не запускалась.

### M1, M2, M3

- **M1.** В `console/inspector/legacy_transport_test.go` перенесены `number`,
  `flowSummary`/`summarize`, `page`, `bodyInfo`, `flowDetail`,
  `conversationPage`, `changeNote`, `switchRequest`, `switchDuration`. В
  `handlers.go` остались `handlers`, `bodies` (production, `service_journal.go`)
  и `maxAuditBody` (`service_rules.go`).
- **M2.** `console.ManagementIdentity` и `console.ScopedIdentity` удалены вместе
  с методами. В `identity.go` теперь комментарий о реализациях моделей: L —
  `LocalIdentity`, M — `portal.CPA.Management`, S — `portal.Broker`.
  `TestStubsFailClosed` проверяет оставшиеся заглушки.
- **M3.** MIGRATION 3.3 «Что не работает на сохранённых записях»:
  - schema 2 не переносится;
  - фрагмент без декодированных координат — 404 `snippet_unavailable`;
  - backtest и предпросмотр пакета пропускают записи с причинами
    `original_unavailable`, `truncated`, `unsupported_input` в `skip_reasons`/`skipped`.

### П. 7. Решения владельца

Раздел «6. Решения владельца» в MIGRATION.md. По каждому пункту рецензии в нём
есть поведение выпуска и рекомендация: `missing_parent`, `trusted_client`,
memory/sqlite, две ревизии, aliases, `provider_credentials`, logout L, журнал,
профиль CPA, производительность.

Сделано в коде:
- **профиль sqlite** `config.production.example.yaml`:
  - публичный режим, `state.store: sqlite`, `provider_credentials: block`,
    `trusted_client: owner` (один владелец на прокси);
  - в комментариях — все ключи и их резервное копирование.

  `TestProductionProfileRequiresKeys` проверяет, что `config.example.yaml`
  остаётся на `memory`, а профиль продакшна читается и не стартует без ключей,
  без индексного ключа, с равными ключами и с ключом истории, равным ключу
  проекта. С правильными ключами он открывает `console/store` и создаёт файл 0600.
  Проверка ключей при старте уже была (`loadHistoryKeys`); новый код —
  профиль и тест;
- **две ревизии**: `console.HealthStatus.PolicyRevision` (`policy_revision`)
  рядом с `revision` (ревизия исходников). Её заполняют прокси
  (`Addon.PolicyRevision` из той же `generation`, что снимок) и плагин
  (`ControlStatus`). Журнал по-прежнему хранит в записи ревизию политики.
  Тест — `TestLocalConsoleRequiresKey` (обе ревизии в `/api/v1/status`).

### П. 8. Выпуск

`docs/release.md` описывает:
- порядок тегов `engine/v0.1.0` → `console/v0.1.0` → `plugins/cliproxy/v0.1.0`;
- коммиты публикации: `go mod edit -require …@v0.1.0 -dropreplace …`,
  `GOWORK=off go mod tidy`, сборку и тесты, артефакт `.so` с SHA-256;
- прокси — по решению владельца; `go.work` остаётся.

Ничего не тегировалось и не публиковалось.

Симуляция без сети: копия ветки, файловый GOPROXY с engine и console v0.1.0 из
`git archive`, отдельный GOMODCACHE, `GOWORK=off`. Console, plugin и корень
собираются без replace, `build.sh` собрал `.so` (экспорт только
`cliproxy_plugin_init`). С тем же `go.mod` и `go.work` модули берутся из
соседних каталогов.

## Проверки

Окружение: `GOCACHE=/home/user/llmguard-research/gocache-shared`,
`GOTMPDIR=TMPDIR=/home/user/llmguard-research/gotmp-s19`. Скрипт —
`/home/user/llmguard-research/s19-logs/checks.sh`, лог — `checks.log` рядом.

| Проверка | Результат |
|---|---|
| `gofmt -l cmd internal test engine console plugins scripts` | первый прогон нашёл `console/observability.go` (выравнивание моего поля), исправлено в `2b5515e`; теперь пусто |
| `go vet -p 1 ./...` в engine, console, plugins/cliproxy, корне; `go vet -tags 'acceptance loadtest' ./test/acceptance/` | чисто (только предупреждения C-компилятора sqlite3) |
| `go -C engine test -p 1 ./...` | ok, 12 пакетов (engine 11.7 s, detect 13.6 s, rules ok) |
| `go -C console test -p 1 ./...` | ok, 11 пакетов (inspector 22.6 s, rulesmgr 29.5 s) |
| `go -C plugins/cliproxy test -p 1 ./...` | ok, 4 пакета (guard 9.6 s) |
| `go test -p 1 -timeout 40m ./...` (корень) | cmd, access, acmeip, config, gitleaks — ok; `internal/guard` — **FAIL** `TestWebSocketOversizedMessageJournaled` (`write: connection reset by peer`); повтор пакета целиком — ok (38.4 s) |
| `go test -p 1 -tags acceptance ./test/acceptance/` | ok (5.4 s) |
| `GOFLAGS=-p=1 scripts/check-engine-module.sh` | ok: 223 пакета без запрещённых; `masked with 310 rules …; declared 3 typed rules in Go`; `engine/internal` закрыт |
| `git am` 0001–0009 на `dbe641f` + `go build ./cmd/server` | tree `332f5eb` = ветка патчей; сборка exit 0 |
| `git am` патча MC на `3866a16` | применяется |
| симуляция выпуска (`docs/release.md`) | console, plugin, корень собираются от v0.1.0 без replace; `.so` через build.sh |

**Нестабильный тест (не регрессия S19).** `TestWebSocketOversizedMessageJournaled`
(`internal/guard/websocket_review_test.go`) на HEAD падает 1 раз из 20
(`-count=20`): прокси закрывает сессию 1009, пока клиент ещё пишет сообщение
8 KiB, и запись получает reset. На базе `e0c052e` — 1 из 30, с другой причиной
(`journal: []`, запись журнала не дождалась). Код WebSocket в S19 не менялся.
Тесту нужно игнорировать ошибку записи после закрытия и ждать запись журнала с
дедлайном; это зона S16, оставлено открытым вопросом.

`-race` в S19 не гонялся: изменения — документация, тесты и подача строки
ревизии в статус.

## Ломающие изменения

- `console.ManagementIdentity`, `console.ScopedIdentity` удалены (MIGRATION 5.2).
- В `engine/rules` только добавления. Поверхность закреплена: любое её
  изменение, включая новый метод типа ядра, требует обновить снимок и MIGRATION.
- `console.HealthStatus` получила поле `policy_revision` (добавление).
- Документы: `docs/console/engine-boundary.md` перенесён в impl; якорь
  «Публичная поверхность (S15)» контракта движка исчез, ссылки обновлены.

## Правки вне зоны и пересечения

- `cmd/llm-guard`, `internal/guard/policy.go`, `plugins/cliproxy/internal/guard/portal.go`
  — подача `PolicyRevision` в статус (п. 7).
- `docs/configuration.md` и `MIGRATION.md` параллельно правит S17. Мои правки
  точечные:
  - configuration: список примеров, строка `LLM_GUARD_ADMIN_KEY`, раздел консоли,
    абзац про memory/sqlite;
  - MIGRATION: 3.1, 3.3, 5.2, 5.3, оглавление и новый раздел 6.
- Комментарии в `plugins/cliproxy/internal/guard/{config,request}.go` ссылаются
  на новые разделы контракта.

## Открытые вопросы

1. **Сопоставление ревизий в журнале.** В статусе теперь видны обе ревизии.
   Запись журнала хранит только ревизию политики, ревизии исходников в ней нет:
   столбец в schema 3 потребовал бы миграции журнала. Если владельцу нужен
   фильтр журнала по ревизии исходников, это отдельная правка схемы.
2. **`trusted_client` в профиле продакшна** — фиксированное имя `owner`, то есть
   один владелец на прокси. Для общего прокси нужна доверенная идентичность
   клиента; её нет, и рекомендация «прокси на человека» описана в профиле и в
   MIGRATION.
3. **Патч MC и Bun.** Рецепт собирает MC через npm. `bun.lock` в патче не
   обновлён (S5). Сборка MC в S19 не запускалась.
4. **Стенд e2e** в S19 не гонялся: код плагина изменился только в статусе
   портала, тесты плагина зелёные. Перед тегом стенд из `docs/release.md`, шаг 0.
5. **Числа в `DefaultBudget` против комментария.** Комментарий к
   `DefaultBudget` говорит про 8 и 21 KiB на KiB, а `DefaultWorkPolicy` — про
   12 и 24 KiB. Значения от этого не меняются, но формулировки стоит сверить.
6. **Нестабильный `TestWebSocketOversizedMessageJournaled`** (см. «Проверки»):
   падает и на базе. Исправление — в тесте, зона S16.

## Дополнение: замечания финальной релизной проверки

Ветка влита из `andreeyka/extract-masking-engine-module` (`d349dd4`, перемотка
вперёд). Отчёт проверки — `/home/user/llmguard-research/final-release-check.md`,
раздел «Н1» и таблица «Мелкие расхождения документации».

**Н1. Публичный режим и `trusted_client`** (решение координатора — вариант 1).
- `scripts/run-public.sh` пишет `trusted_client`. Имя задаётся
  переменной `TRUSTED_CLIENT` (по умолчанию `owner`), запоминается между
  перезапусками и показывается в `info`.
- `config.public.example.yaml` задаёт `trusted_client: owner`, как профиль
  продакшна: один владелец на прокси.
- Переменная описана в `docs/running.md`.
- `TestPublicProfileContinues` (`internal/guard/public_profile_test.go`) берёт
  оба публичных профиля: пример и конфиг из here-document скрипта с образцовыми
  значениями переменных. Если скрипт начнёт использовать новую переменную, тест
  упадёт и попросит для неё значение.
- Что проверяет тест:
  - продолжение по HTTP проходит и маскируется;
  - продолжение по `previous_response_id` внутри WebSocket-сессии (wss)
    проходит, ответ восстановлен;
  - другие учётные данные провайдера получают `missing_parent` (HTTP 422,
    WebSocket 1008), и провайдер их сообщение не читает;
  - контроль: тот же профиль без `trusted_client` отклоняет продолжение.
- Мутационная проверка: без `trusted_client` в примере тест падает, в том числе
  на WS (`missing_parent`).
- Для этого `socketGuardWith` разделён: новая `socketGuardConfig` принимает
  готовый конфиг и не подменяет клиента.
- MIGRATION §2.1 и строка `trusted_client` в §6 теперь верны: все готовые
  профили задают имя явно, а тест назван.

**Д1–Д8.**

| ID | Исправление |
|---|---|
| Д1 | `.so` — около 26 MB (25 882 736 байт на `d349dd4`) |
| Д2 | `journal.key_dir` и `journal.key_epoch` в справочнике конфигурации плагина |
| Д3 | заголовки «(S19)» и «(S18)» в `docs/configuration.md` → «(S17, продолжение 2)» и «(S17, продолжение)» |
| Д4 | шифрование журнала перенесено из §5 в MIGRATION §3.3: оглавление и подразделы 3.3.1–3.3.5 в формате «было → стало» (schema 2 → 4, ключи вне каталога журнала с таблицей значений по умолчанию, доступ к телам и Go API, содержимое записей, сохранённые записи); строка в общем оглавлении |
| Д5 | в таблице причин отказа добавлены `unregistered_operation`, `file_operation`, `provider_credential`, `backend_required`; фраза про трафик вне каталога описывает хост провайдера и остальные хосты отдельно |
| Д6 | README, MIGRATION §4.3 и `docs/plugins/cliproxy.md` называют патченный хост «`dbe641f` + `git am` 0001–0009» (ветка `llmguard`, tree `332f5eb`) вместо исследовательской ветки |
| Д7 | шапка `e2e.sh`: `EXPECT=mask` по умолчанию, полный список из 14 `SCENARIOS`. Путей `/home/user` нет: `CPA_STOCK_REPO` и `STAND` обязательны, патченный хост по умолчанию — ветка `llmguard` того же клона, `GOCACHE` и `GOTMPDIR` не переопределяются. `selftest` работает без переменных. Документация стенда обновлена |
| Д8 | блок «Предложение конфигурации S11/S12» в `docs/console/state.md` заменён таблицей фактических ключей прокси и плагина |

Ссылки и якоря изменённых документов проверены скриптом финальной проверки:
битых 0.

**Проверки на `a782b54`** (логи: `/home/user/llmguard-research/s19-logs/*2*.log`):
- `gofmt -l` пуст;
- `go vet ./...` в `engine`, `console`, `plugins/cliproxy` и корне, а также
  `vet -tags 'acceptance loadtest'` — rc 0;
- `go test -p 1 -count=1 ./...` во всех четырёх модулях — ok, падений нет;
- `go test -p 1 -tags acceptance ./test/acceptance/` — ok;
- `scripts/check-engine-module.sh` — ok (`masked with 310 rules`; `engine/internal`
  закрыт);
- `e2e.sh selftest` — passed; без `CPA_STOCK_REPO` скрипт выходит с кодом 2 и
  подсказкой.

Стенд CPA целиком не гонялся: изменилась только шапка и значения по умолчанию
`e2e.sh`, тела сценариев те же.
