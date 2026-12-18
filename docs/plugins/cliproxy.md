# Плагин llm-guard для CLIProxyAPI

Модуль `github.com/andreeyka/llm-guard/plugins/cliproxy` — c-shared плагин для CLIProxyAPI (CPA) v8.1.8 (`linux/amd64`, `darwin/arm64`, `darwin/amd64`). Он маскирует секреты и персональные данные в запросах к моделям через публичный API движка `engine/` ([контракт](../engine/contract.md)) и восстанавливает их в ответах, в том числе потоковых.

Статус: плагин работает на настоящем движке (потоки S7 и S12) и на том же control plane, что и прокси (`console/policyctl`): правила приходят только из внешних YAML rule-sets (`rulesets`) и правил консоли, политика времени работы хранится в `data_dir/policy.db`, бюджет по умолчанию — `engine.DefaultBudget()`. Если включённых rule-sets нет или хотя бы один из них не загрузился и не прошёл проверку, плагин отказывает во всём трафике (fail-closed, запасного каталога нет). На стоковом и патченном CPA провайдер видит маркеры, клиент получает исходные значения во всех четырёх протоколах, буферно и в потоке.

## Содержание

- [Требования](#требования)
- [Развёртывание с чистого checkout](#развёртывание-с-чистого-checkout)
- [Установка](#установка)
- [Схема](#схема)
  - [Владение обменом](#владение-обменом)
  - [Строгий режим](#строгий-режим)
- [Правила отказа](#правила-отказа)
- [Конфигурация](#конфигурация)
  - [История (продолжения диалога)](#история-продолжения-диалога)
  - [Попытки](#попытки)
  - [События](#события)
- [Политика и правила (control plane)](#политика-и-правила-control-plane)
- [Management API](#management-api)
- [Quiesce и shutdown](#quiesce-и-shutdown)
- [Известные ограничения](#известные-ограничения)
- [Сквозной стенд](#сквозной-стенд)
- [Миграция](#миграция)
  - [Единый control plane (policy.db и rule-sets)](#единый-control-plane-policydb-и-rule-sets)
  - [Аудит v0.1.0](#аудит-v010)
  - [Рецензия S12 и контур правил](#рецензия-s12-и-контур-правил)
  - [Идентичность credential (S4c)](#идентичность-credential-s4c)
  - [S12 → после рецензии S9 и S8](#s12--после-рецензии-s9-и-s8)
  - [S7 → S12](#s7--s12)
- [Портал L, M и S (S13)](#портал-l-m-и-s-s13)
  - [Подтверждение регистрации](#подтверждение-регистрации)

## Требования

| Что | Требование |
| --- | --- |
| CPA | v8.1.8 (`dbe641f`), linux/amd64. Другие версии SDK меняются часто (02 §2.7) и не проверялись |
| Сборка | Go 1.26.10+, cgo (gcc) |
| Обязательная защита | CPA `dbe641f` с набором патчей `plugins/cliproxy/patches/cpa/0001–0009` (см. «Развёртывание с чистого checkout»). На стоковом CPA выгруженный или сломанный плагин пропускает трафик без маскирования |
| Память | около 26 MB `.so` и около 50 MB в простое; маскирование 1.6 MB тела — сотни мегабайт пиковой памяти |

Что даёт каждый патч (файлы `plugins/cliproxy/patches/cpa/`, применяются по порядку поверх `dbe641f`):

| Файл | Патч | Что даёт плагину |
| --- | --- | --- |
| 0001 | (а) `required` | отказ 503, если плагин не загружен, выключен, сломан или его хук упал |
| 0002 | (б) аттестация маршрута | строгий режим, `execution_attempt` для `BindAttempt` |
| 0003 | (г) пропуск цепочки вызывающих | совместная работа с другим плагином «роутер + исполнитель» без бесконечного пинг-понга |
| 0004 | (б') `route_operation` | маскирование Gemini countTokens вместо 501 |
| 0005 | (в) `EndOfStream`/`Bodies` | хвост потока в запасном пути |
| 0006 | (г') вложенный вызов не возвращается в исполнителя вызывающего | дополнение (г) |
| 0007 | S4c идентичность credential (`0da3b96c` в исследовательской ветке) | история продолжений без ручной настройки: Backend = `credential_namespace#credential_id` выбранного credential |
| 0008 | S4d результаты регистрации management-маршрутов (`a8b4e247`) | `portal_registration=host_confirmed`: хост сам подтверждает каждый маршрут портала M/S |
| 0009 | S4e маршруты без проверки (`06d80c90`) | с `required` маршруты мимо плагина (alpha search, live/realtime, туннель, Muse Code) отвечают 403 `uninspectable_route`, исключения — `plugins.allow-uninspectable-routes` |

Минимальный хост для истории без ручной аттестации — 0001–0007. Полный проверенный хост для портала и закрытия обходных маршрутов — 0001–0009. Стоковый v8.1.8 идентичность не сообщает (см. «История»).

## Развёртывание с чистого checkout

Рецепт для владельца: от пустого каталога до CPA с плагином в режиме защиты. Патчи
лежат в этом репозитории, публикация в upstream не нужна и не выполнялась. Ниже
`$LLMGUARD` — checkout llm-guard, `$WORK` — рабочий каталог.

**1. Хост CPA: `dbe641f` + патчи.**

```sh
git clone https://github.com/router-for-me/CLIProxyAPI.git "$WORK/cpa"
cd "$WORK/cpa"
git checkout -b llmguard dbe641f              # v8.1.8, единственный проверенный хост
git am "$LLMGUARD"/plugins/cliproxy/patches/cpa/00*.patch   # 0001…0009 по порядку
git log --oneline dbe641f..HEAD | wc -l       # 9
go build -o "$WORK/bin/cli-proxy-api" ./cmd/server
```

После `git am` ветка `llmguard` содержит 9 коммитов поверх `dbe641f`, её дерево —
tree `332f5eb` (`git rev-parse HEAD^{tree}`); сборка хоста проходит (проверено
в S19 и в финальной релизной проверке, Go 1.26.10).
Минимальный хост для истории — `git am` только 0001–0007: тогда нет
подтверждения регистрации портала (0008) и закрытия обходных маршрутов (0009),
см. «Известные ограничения». Для продакшна применяйте все девять.

**2. Плагин.** Сборка только через `build.sh` (version script, без экспорта
`sqlite3_*`, воспроизводимый `.so`); Go и cgo — см. «Требования».

```sh
cd "$LLMGUARD/plugins/cliproxy"
scripts/build.sh "$WORK/llm-guard.so"
install -D -m 0644 "$WORK/llm-guard.so" /srv/cpa/plugins/linux/amd64/llm-guard.so
install -d -m 0700 /srv/llm-guard
sha256sum "$WORK/llm-guard.so"                # запишите рядом с версией CPA и Go
```

**3. Конфигурация CPA: `required` и `strict`.** Профиль продакшна — патченный
хост, обязательный плагин и строгий режим:

```yaml
plugins:
  enabled: true
  dir: /srv/cpa/plugins
  # allow-uninspectable-routes: []   # 0009: открыть маршрут мимо плагина только осознанно
  configs:
    llm-guard:
      enabled: true
      required: true          # 0001: без готового плагина — 503; 0009: обходные маршруты — 403
      data_dir: /srv/llm-guard
      strict: required        # только аттестованный маршрут в наш исполнитель (0002); count_tokens — 501
      # strict: auto          # совместимость: строгий режим при аттестации, иначе консервативная схема
      rulesets:               # засевают пустой policy.db; токен — в окружении процесса CPA
        - {id: core-secrets, type: remote, url: 'https://raw.githubusercontent.com/andreeyka/llm-guard-rules/main/rules/core-secrets.yaml', token_env: LLM_GUARD_RULES_TOKEN, update_interval: 6h, enabled: true}
        - {id: pii-ru, type: remote, url: 'https://raw.githubusercontent.com/andreeyka/llm-guard-rules/main/rules/pii-ru.yaml', token_env: LLM_GUARD_RULES_TOKEN, update_interval: 6h, enabled: true}
      bootstrap: {provider_credentials: block}
      history: {store: sqlite, ttl: 24h}
      journal: {store: console, capture: originals, max_body_bytes: 131072, max_findings: 512, include_finding_values: true}
```

`strict: required` даёт строгую гарантию, но отдаёт 501 на `count_tokens`;
`strict: auto` маскирует и его в before-хуке. Последующие хуки других плагинов
должны быть доверенными (см. «Граница доверия»). Процессу CPA нужна переменная
`LLM_GUARD_RULES_TOKEN` (токен GitHub с чтением `andreeyka/llm-guard-rules`):
первый старт скачивает и проверяет rule-sets, дальше они читаются из кеша
`data_dir/rulesets/`. Ключи `data_dir/keys/*` создаются при первом старте;
сохраняйте их в резервной копии отдельно от баз.

**4. Ожидаемое состояние после старта.** `GET /v0/management/llm-guard/status`
(с ключом управления CPA; при включённом портале — `/plugin-status`):

| Хост | `ready` | История (`history.identity`) | Портал (`portal_registration`) | Обходные маршруты |
| --- | --- | --- | --- | --- |
| 0001–0009, `required: true` | true | `host` после первого запроса с аттестацией credential (до него `none`) | `host_confirmed` (0008), health 200 | 403 `uninspectable_route` |
| 0001–0007 | true | `host`, как выше | `unconfirmed` → после первого management-запроса `self_checked`, при расхождении `route_conflict` | открыты, как на стоковом |
| стоковый `dbe641f` | true | `manual` с `history.backend`, иначе `none` с предупреждением | как у 0001–0007 | открыты |
| любой, ABI schema < 6 | true | — | M и S закрыты, `incompatible_plugin_schema`; L работает | — |

Без `required` выгруженный плагин на любом хосте пропускает трафик без
маскирования — это проверяет сценарий `required-missing` стенда.

**5. Стенд.** Сквозная проверка того же набора (см. «Сквозной стенд»):

```sh
export CPA_STOCK_REPO="$WORK/cpa" STAND="$WORK/stand"   # обязательны
# по умолчанию: CPA_STOCK_REF=dbe641f, CPA_PATCHED_REPO=$CPA_STOCK_REPO, CPA_PATCHED_REF=llmguard
export GOCACHE="$WORK/gocache" GOTMPDIR="$WORK/gotmp"   # необязательно
"$LLMGUARD"/plugins/cliproxy/scripts/e2e.sh      # EXPECT=mask, все сценарии: all checks passed
```

Стенд собирает CPA через `git archive` из указанных ref и деревья не меняет.
Порты — `CPA_PORT` (18717) и `UP_PORT` (18700), набор — `SCENARIOS` (по
умолчанию все 14 сценариев; список — в шапке `e2e.sh`).

**6. Management Center для модели S.** Мост билетов S — отдельный патч MC
`plugins/cliproxy/patches/mc/0001-feat-plugins-bridge-scoped-console-portal-with-one-t.patch`
поверх Cli-Proxy-API-Management-Center `3866a16`:

```sh
git clone https://github.com/router-for-me/Cli-Proxy-API-Management-Center.git "$WORK/mc"
cd "$WORK/mc" && git checkout -b llmguard 3866a16
git am "$LLMGUARD"/plugins/cliproxy/patches/mc/0001-*.patch
npm install --package-lock=false && npm run test:portal-s && npm run build   # dist/index.html
install -D -m 0644 dist/index.html /srv/cpa/static/management.html
```

CPA отдаёт `static/management.html` рядом с конфигом (или каталог
`MANAGEMENT_STATIC_PATH`). Чтобы хост не заменил патченную страницу
стоковой из GitHub, задайте `remote-management.disable-auto-update-panel: true`.
Без патча MC модели L и M работают, а меню «LLM Guard · Scoped» показывает
инструкцию обновления. `bun.lock` в патче не обновлён (Bun не проверялся,
отчёт S5): сборка — через npm, как выше.

## Установка

```sh
cd plugins/cliproxy
scripts/build.sh                   # linux -> llm-guard.so, macOS -> llm-guard.dylib
# Linux:
install -D -m 0644 llm-guard.so /srv/cpa/plugins/linux/amd64/llm-guard.so
# macOS (Apple Silicon / Intel):
# install -D -m 0644 llm-guard.dylib /srv/cpa/plugins/darwin/$(go env GOARCH)/llm-guard.dylib
install -d -m 0700 /srv/llm-guard            # data_dir: ключи, policy.db, кеш rule-sets
```

`scripts/build.sh` — единственная продовая сборка (на Linux использует version script `exports.map` и `nm -D`, на macOS — `-Wl,-S,-exported_symbol,_cliproxy_plugin_init` и `nm -gU`). Сборка воспроизводима (`-trimpath`, пустой Go build ID) и статически включает SQLite (постоянная история S10), не экспортируя ни одного символа `sqlite3_*`. Обычный `go build -buildmode=c-shared` экспортирует их, и два плагина с собственным SQLite могут конфликтовать в одном процессе CPA. При загрузке `.dylib` через браузер на macOS перед запуском снимите карантин: `xattr -d com.apple.quarantine llm-guard*.dylib`.

На GitHub Actions workflow `.github/workflows/release-plugin.yml` при публикации тега `plugins/cliproxy/v*` (или ручном `workflow_dispatch`) автоматически собирает и прикладывает к GitHub Release артефакты для `linux/amd64`, `darwin/arm64` и `darwin/amd64` (прямые `.so`/`.dylib` + архивы `llm-guard_<ver>_<os>_<arch>.zip` и `checksums.txt` для CPA Plugin Store).

Затем добавьте секцию `plugins.configs.llm-guard` (см. «Конфигурация») и перезапустите CPA или дождитесь перечитывания конфига. Модуль требует `github.com/router-for-me/CLIProxyAPI/v8 v8.1.8`; движок и консоль подключаются через `go.work` в корне репозитория при разработке и опубликованными версиями модулей в выпуске ([docs/release.md](../release.md)).

**Обновление на лету.** Положите новую версию рядом под именем `llm-guard-v<версия>.so` и измените конфиг. CPA вызовет `plugin.quiesce` у старой копии, плагин дождётся текущих обменов и потоков (до `limits.drain_timeout`) и только тогда подтвердит замену. Если не дождался — отвечает ошибкой, и CPA оставляет старую копию. Проверено стендом: медленный поток во время замены доходит до клиента целиком.

## Схема

```text
model.route         → self для 4 форматов и операции generate; count_tokens → Handled:false
intercept_before    → Begin + Mask; Exchange и sha256 выданного тела по (caller_scope, request_id)
intercept_after     → ничего, тело не запрашивается (omit_body_after)
executor.execute*   → найти Exchange по Metadata["request_id"], сверить формат и sha256, Verify;
                      второй Mask запрещён; host.model.execute[_stream] с замаскированным телом;
                      Restore либо Push → emit 0..N кадров → Stream.Finish → emit хвоста → close
response-хуки       → запасное восстановление, только если исполнитель не забрал обмен
request.complete    → Exchange.Finish(outcome) после окончания потока, очистка
```

Это консервативная схема: маскирование в before-хуке закрывает обходы исполнителя (наш `Handled:false`, сбой роутера, победу чужого роутера). В этих случаях запрос уходит к провайдеру уже замаскированным.

**Граница доверия.** Гарантия относится к телу на выходе нашего before-хука. Тело, которое приходит в наш исполнитель, дополнительно сверяется по sha256 и `Verify`. Но в запасном пути (исполнитель не вызван) и во вложенном вызове хуки других плагинов, идущие после нашего, всё ещё могут изменить тело, и плагин его больше не проверяет. Допущение консервативной схемы: доверенные плагины после маскирования не добавляют в тело новых чувствительных значений. Строгая гарантия даёт только аттестованный маршрут в наш исполнитель (`strict`) вместе с запретом изменяющих плагинов на хосте.

Объявлены все четыре формата исполнителя: `openai`, `openai-response`, `claude`, `gemini`. Если формат не объявить, CPA транслирует тело и передаёт исполнителю непомеченный оригинал (03 E5.4). Формат, фрейминг потока и форма ошибки клиента для каждого протокола заданы одной таблицей — `internal/guard/formats.go`.

### Владение обменом

У каждого обмена есть внутренний автомат: `prepared` → `executor` или `fallback`. Переход атомарный, поэтому ответ не восстанавливается дважды. Исполнитель, которому достался обмен в состоянии `fallback`, отказывает с 409. Каждый пользователь обмена держит ссылку на него: вызов хука, исполнитель, пересылка потока и **каждая операция движка, которая ещё выполняется**, в том числе после того, как хосту уже отдан отказ по дедлайну. Обмен становится терминальным по `request.complete`, по отказу плагина или по `limits.exchange_ttl`. Терминальный обмен без ссылок завершается ровно один раз: `Stream.Finish` запасного потока, затем `Exchange.Finish`, затем освобождается слот admission. `Exchange.Finish` никогда не идёт параллельно с операцией движка.

### Строгий режим

Патч (б) локальной ветки CPA добавляет в metadata `selected_executor`, `route_target_kind` и `route_id`. Если хост их прислал, плагин сам включает строгий режим для запроса:

- before-хук не маскирует, а только проверяет аттестацию и закрепляет политику (`Begin`). Если маршрут ведёт не в наш исполнитель, запрос получает 403;
- исполнитель сверяет `route_id` и маскирует `Payload` ровно один раз;
- запасное восстановление для таких обменов не работает.

Настройка `strict`:

| Значение | Поведение |
| --- | --- |
| `auto` (по умолчанию) | строгий режим при аттестации, иначе консервативная схема |
| `off` | всегда консервативная схема |
| `required` | before-хук без тела (`omit_body_before`), запрос без аттестации — 403. Только для патченного CPA; на стоковом все запросы получают 403 |

`count_tokens` всегда идёт по консервативной схеме: тело маскируется в before-хуке. В режиме `required` тела в before-хуке нет, поэтому `count_tokens` получает 501.

## Правила отказа

| Точка | Отказ |
| --- | --- |
| register / reconfigure | Регистрация проходит всегда. При ошибке конфигурации или движка плагин отказывает во всём трафике, а при неудачном reconfigure остаётся прежний рабочий runtime без изменения политики, журнала и истории; `policy.db` reconfigure не трогает никогда. Если бы регистрация упала, CPA выгрузил бы плагин и пропустил трафик без маскирования |
| model.route | Только `Handled:false`, без RPC-ошибки |
| intercept_before / after | Только `Terminate` с 4xx/5xx и телом в формате клиента. RPC-ошибку CPA считает «пропустить» (03 F1) |
| executor | `pluginabi.Error` с кодом `request_scoped`: CPA не охлаждает и не ротирует credential из-за решения плагина |
| поток после заголовков | `host.stream.close` с `error_detail`. Обрыв апстрима закрывается с `stream_truncated` и никогда не выдаётся за успешный конец |
| response-хуки | Ответ остаётся как есть. В нём только маркеры, оригиналов нет |
| panic | `recover` в каждой экспортируемой функции, в диспетчере, в каждой горутине и в cleanup-колбэках. Ответ — отказ этого метода. Последний барьер ABI отдаёт заранее отрендеренный отказ метода, поэтому request-хук и тогда отвечает `Terminate`, а не error-конвертом. От сбоев нативной памяти (`C.free` по чужому указателю) `recover` не защищает |

Все фоновые горутины плагина запускаются через единый хелпер; перехваченная им паника учитывается как `panic:<name>`, когда запуску передан счётчик.

Дедлайны: на `Begin`, `Mask` и `Verify` — `limits.mask_timeout`, на `Restore`, `StartStream` и операции запасного потока — `limits.restore_timeout`. Поток исполнителя ограничен `stream_idle_timeout` (сбрасывается только полезным прогрессом, пустые keep-alive чтения его не продлевают) и `stream_timeout`. Если срок вышел, хост сразу получает отказ, но операция движка продолжает принадлежать обмену: слот и обмен освобождаются, только когда она действительно вернулась, в том числе после поздней panic. Движок не прерывается принудительно: его дедлайны кооперативные, а фоновая работа ограничена слотами (одна операция на обмен). Поток при отмене, дедлайне и panic всегда закрывает `host.model.stream_close`. Отмена, пришедшая, пока вложенный поток ещё открывается, не теряется.

Результаты движка проверяет один валидатор: `Deliver` и `Hold` допустимы только без `Fault`, `Hold` — без байтов и только для `Push`. Единственное исключение — `PassUpstream`. Всё прочее, включая неизвестные действия, — отказ. Единственное допустимое действие запроса при успехе — `ForwardProtected`.

Неизвестный протокол получает 415, неизвестная операция — 501. Режима «пропустить без защиты» нет.

## Конфигурация

Секция `plugins.configs.llm-guard` в config.yaml CPA. Ключи хоста `enabled`, `priority` и `required` плагин не читает.

```yaml
plugins:
  enabled: true
  dir: /srv/cpa/plugins
  configs:
    llm-guard:
      enabled: true
      priority: 100
      required: true            # только патченный CPA (патч (а)); стоковый молча игнорирует
      data_dir: /srv/llm-guard  # обязательно, только чистый абсолютный путь: ключи, policy.db, кеш rule-sets
      strict: auto              # auto | off | required
      fallback: true            # запасное восстановление в response-хуках
      tenant: cliproxy
      rulesets:                 # подписки, которыми засевается пустой policy.db (дальше — портал)
        - id: core-secrets
          type: remote          # remote | local
          url: https://raw.githubusercontent.com/andreeyka/llm-guard-rules/main/rules/core-secrets.yaml
          token_env: LLM_GUARD_RULES_TOKEN   # приватный репозиторий: bearer-токен из окружения
          update_interval: 6h   # 0 — только вручную
          auto_apply: false     # true — применять проверенные обновления сразу
          enabled: true
      bootstrap:                # засевает пустой policy.db; дальше этим владеет портал
        # group_actions: {'*': observe} # потолок действий по группам: enforce | observe | disabled
        # group_masks: {'*': alias}     # режим маскирования групп: token | alias | redact
        provider_credentials: allow  # allow | block: учётные данные, которые провайдер использует сам (токен MCP-сервера); в журнал не попадают
        observe_strict: false   # false (по умолчанию): сбой observe-правил записывается, маскирование остаётся; true — отказ
        audit_required: false   # true: каждое событие долговечно записано в журнал до продолжения обмена; требует journal.store: console
      cache: {max_bytes: 0, max_entries: 0, ttl: 0}   # кеш маскирования; все три > 0 включают
      history:
        store: memory           # memory | sqlite | off
        ttl: 24h
        max_bytes: 268435456     # только memory: предел оценки памяти, 256 MiB по умолчанию; > 0
        backend: ""             # пространство имён истории; пусто — продолжения не работают
        path: history-v2.sqlite # только для sqlite: абсолютный или относительно data_dir
        epoch: "1"              # только для sqlite: текущая эпоха ключа хранилища
        readers: 0              # эти пять лимитов >= 0; 0 — значения хранилища по умолчанию
        max_pairs: 0
        max_snapshot_bytes: 0
        max_entries_per_chain: 0
        max_entries_per_scope: 0
      journal:
        store: "off"            # off | console — журнал консоли S8 в dir
        dir: journal            # абсолютный или относительно data_dir; каталог 0700
        key_dir: keys/journal   # ключи шифрования и fingerprint.key (по умолчанию data_dir/keys/journal): абсолютный или относительно data_dir, вне dir; каталог 0700, ключи 0600
        key_epoch: "1"          # базовая эпоха ключа журнала, 1–64 символа [A-Za-z0-9_-]; смена — ротация (docs/console/journal.md)
        ttl: 720h               # хранение записей журнала; отрицательные значения запрещены, 0 — 30 дней
        capture: metadata       # metadata | redacted | originals
        max_body_bytes: 0       # при включённом store: 0 для metadata, 131072 по умолчанию для redacted/originals
        max_findings: 512       # при включённом store: 512 по умолчанию
        include_finding_values: true  # при включённом store: true по умолчанию для metadata/originals (зашифрованные оригинал и замена находки), false для redacted
        queue: 1024             # очередь событий на каждый подключённый приёмник
        audit_timeout: 5s       # audit_required: дедлайн долговечной записи одного события
        audit_concurrency: 4    # audit_required: одновременных долговечных записей
      limits:
        max_exchanges: 1024
        mask_timeout: 30s
        restore_timeout: 30s
        stream_idle_timeout: 5m
        stream_timeout: 60m
        drain_timeout: 30s
        exchange_ttl: 2h
        cleanup_timeout: 5s
        budget:                 # поверх engine.DefaultBudget(); 0 — значение движка
          max_body_bytes: 33554432
          scan_bytes: {base: 0, per_kib: 0, hard_cap: 0}
```

Бюджет берётся из `engine.DefaultBudget()` (единый источник, [контракт, «Бюджет»](../engine/contract.md#бюджет)); заданные поля переопределяют только себя. `mask_timeout` и `stream_idle_timeout` из `limits` передаются и движку как кооперативные дедлайны.

EndpointID для правил со `scope.endpoints` — реестр движка `engine.DefaultEndpoint`: `openai-chat`, `openai-responses`, `anthropic-messages`, `gemini-generate`/`gemini-stream`, для count_tokens — `compatible`. Правило, написанное для прокси, выбирает тот же трафик и в CPA.

Ключи `mode`, `style`, `rules`, `failure` и `provider_credentials` верхнего
уровня удалены: конфигурация с ними отклоняется с подсказкой (`config: rules was
removed; use rulesets (subscriptions) and console custom rules` и т. п.), а
плагин отказывает во всём трафике. Подсказка попадает в лог хоста CPA и в поле
`config_errors` статуса (см. «Диагностика отказа» ниже). `bootstrap` и `rulesets` действуют только
на пустой `policy.db`: после первого старта безопасность, действия и способы
замены групп и правил, правила конструктора, исключения и подписки меняются в
портале (`policy.db`, схема v2), и reconfigure их не перезаписывает.
CLIProxyAPI всегда отказывает в том, что нельзя замаскировать, и в файловых
операциях и не поддерживает смену политики телеметрии хоста: `on_unsupported: pass`,
`file_operations: allow` и `telemetry != mask` плагин не принимает.

Каталоги файлов БД (включая `data_dir` для `policy.db`) не должны
разрешать запись группе и остальным (рекомендуется `chmod 700 <data_dir>`);
для `journal.dir` требуются права не шире `0700`. Эти каталоги и файлы БД не могут быть симлинками.
Файлы БД должны иметь права не шире `0600`; при нарушении открытие
отклоняется, права автоматически не исправляются. Все каталоги на пути до БД,
включая предков родительского каталога, должны быть недоступны на запись
группе и другим пользователям. Помощник проверяет только непосредственного
родителя; SQLite повторно открывает путь, поэтому доступный для чужой записи
предок оставляет окно подмены (TOCTOU).

В `data_dir/keys/marker.key` хранится ключ маркеров: 32 байта, права 0600. Каталог `data_dir/keys` должен быть настоящим каталогом с правами не шире 0700; симлинки на каталог и файлы ключей отвергаются. Ключ создаётся при первом старте и не попадает ни в статус, ни в события.

Management Center видит только начальные настройки через `ConfigFields`: `data_dir`, `strict`, `fallback`, `tenant`. Rule-sets, лимиты и бюджеты задаются в YAML; политика (безопасность, группы и правила, исключения) — в портале.

### История (продолжения диалога)

По умолчанию подключён `engine.MemoryStore` с уборкой раз в min(TTL, 1 мин).
`history.max_bytes` ограничивает оценку удерживаемой памяти истории (по умолчанию
268435456 байт, 256 MiB). При `store: memory` явно заданные ноль и отрицательные
значения недопустимы. Учитываются снимки пар, метаданные, ID ответов и продлений
с фиксированными накладными расходами; это не предел всей памяти процесса.
При переполнении целиком вытесняются цепочки с самым ранним сроком истечения
(давнее всего опубликованные или продлённые); их продолжения получают
`missing_parent`. Если обновлённая цепочка сама больше бюджета, Publish/Renew
возвращает `history_unavailable`, не меняя хранилище.
Бюджет общий для экземпляра хранилища: квот по scope или tenant нет. Один
клиент может исчерпать его и вытеснить старые цепочки остальных клиентов,
после чего их продолжения получат `missing_parent`.

Публикация и загрузка истории требуют `Backend` — пространства имён провайдера
и credential, чтобы ответы одного аккаунта не продолжались в другом.

**Патченный CPA (S4c).** После каждого выбора credential хост сообщает `credential_id` (`cred_` + 128 бит HMAC-SHA256 от seed credential под ключом хоста, без секрета), `credential_provider` и `credential_namespace` (провайдер, имя OpenAI-совместимого провайдера, base URL). After-хуки получают их в metadata, а наш исполнитель — в ответе `host.model.execute*` (поле `credential` последней попытки). Backend обмена — `credential_namespace#credential_id/<формат>`:

- Credential выбирается после Mask, поэтому перед Mask плагин привязывает временный Backend, а обёртка StateStore разрешает его по обмену. Загрузка родителя ищет ответ среди аттестованных Backend этого клиента и формата: ровно одно совпадение, иначе отказ, без угадывания. Найденный Backend закрепляется как Backend родителя.
- История публикуется под credential **последней** попытки. При переборе (`sk-bad` → `sk-fake`) у каждой попытки своя идентичность, пары другой попытки не смешиваются.
- Продолжение, обслуженное другим credential, чем его родитель, — терминальный отказ 409 `continuation_credential_mismatch`. В исполнителе ответ не восстанавливается и не отдаётся. В запасном пути after-хук отказывает с `TerminateScope: credential`, и CPA пробует следующий credential.
- Аттестованные Backend (несекретные: namespace и keyed hash) запоминаются в `data_dir/history-backends`, поэтому продолжения работают после перезапуска с `history.store: sqlite`.

**Стоковый CPA.** Идентичности нет. Явный откат — `history.backend: <имя>`: аттестация оператора, что все upstream-credential этого CPA делят одно пространство ID ответов (например, один аккаунт провайдера). Статус показывает `history.identity: manual` и предупреждение. Без `history.backend` ответы не публикуются, а продолжения отклоняются (`identity: none`, предупреждение в статусе).

**Ключ идентичности хоста.** CPA хранит его в `<auth-dir>/credential-identity.key` (256 бит, 0600, создаётся при первом старте). Включайте этот файл в резервные копии вместе с файлами авторизации. При его потере или замене все `credential_id` сменятся, и сохранённая история станет недоступной: продолжения старых диалогов получат отказ, как при ротации ключа. То же произойдёт, если upstream CPA изменит состав seed идентичности (например, при обновлении, меняющем `selected_auth_index`). Перед обновлением CPA проверьте это в заметках к патчу 09c, иначе считайте обновление ротацией истории.

`history.store: sqlite` — постоянное хранилище S10 (`console/store`, [state.md](../console/state.md)): SQLite, AES-256-GCM, эпохи ключей, HMAC-индексы, квоты по scope. На диске нет открытых Tenant, Client, Backend, ID ответов и значений пар. Фоновое обслуживание (Prune, Rewrap) запускает плагин, ошибки видны в статусе как `history_maintenance_error`. Код `history_key_rotation_required` означает исчерпание бюджета эпохи при Publish/Renew: нужна ротация ключа истории. История переживает перезапуск CPA и горячую замену плагина.

Ключи не берутся из YAML. Три независимых случайных 32-байтовых ключа лежат в `data_dir/keys`, каждый в своём обычном файле 0600, создаются при первом старте. Каталог должен иметь права не шире 0700, симлинки на каталог и ключи отвергаются. Тип, права и длина файла проверяются на открытом дескрипторе, в том числе при конкурентном создании ключа:

| Файл | Назначение |
| --- | --- |
| `marker.key` | HMAC маркеров (движок) |
| `history-index.key` | индексный master-ключ инсталляции; менять нельзя без offline-перестроения |
| `history-epoch-<epoch>.key` | ключ хранилища одной эпохи |

Ротация: задайте новый `history.epoch`. Плагин создаст ключ, хранилище перешифрует живые цепочки в фоне, а старый файл эпохи остаётся для чтения. Удалять его можно, только когда на эпоху не осталось ссылок (`EpochReferences` хранилища). Резервная копия базы бесполезна без файлов ключей и опасна вместе с ними.

Другие хранилища подключаются через `guard.RegisterStateStore(name, factory)`.

### Попытки

`execution_attempt` из after-хука (патч (б)) привязывается через `Exchange.BindAttempt`. Повтор с другим номером (перебор credential в запасном пути) оставляет первую привязку и считается в `attempt_unbound:attempt_mismatch`: обмен маскировался один раз.

### События

Движок отдаёт события `request`, `response` и `finish` в EventSink плагина. Плагин раздаёт их подключённым приёмникам (`(*guard.Plugin).AddEventSink(name, sink)`).

`journal.store: console` подключает журнал консоли S8 (`console/journal`) как один из приёмников: записи обменов со статусом, эндпоинтом, форматом, временем, версиями правил и находками (до `max_findings`, по умолчанию 512), значения находок — через отпечатки журнала (Fingerprinter) и, при `include_finding_values: true` (по умолчанию для `metadata` и `originals`), зашифрованные оригиналы и подмены для раскрытия (`reveal`) без сохранения тел в режиме `metadata`. Тела запросов и ответов сохраняются только при `capture: originals` / `redacted` (по умолчанию до 128 КиБ каждое). Журнал подключается к приёмникам только при принятии кандидата конфигурации; отклонённый кандидат не направляет в него события. Журнал открывается один раз на процесс; смена `journal.dir` вступает в силу после перезапуска CPA (счётчик `journal_reconfigure_ignored`), смена `journal.capture` и `include_finding_values` применяется на лету при `reconfigure`, а `journal.store: off` закрывает открытый журнал сразу, дождавшись его очереди. Если журнал не открылся, трафик продолжает идти (fault `journal_unavailable` в статусе). Каждый приёмник получает свою ограниченную очередь `journal.queue`; при переполнении событие отбрасывается со счётчиком. Что попадает в событие, решает `journal.capture` (по умолчанию только метаданные и находки, без тел).

**Аудит (`audit_required`: `bootstrap.audit_required` или «Безопасность хоста» в портале).** Обмен продолжается только после того, как каждое его событие зафиксировано в журнале: синхронная транзакция SQLite с `synchronous=FULL` (коммит на стабильном носителе). Одновременно не больше `journal.audit_concurrency` записей, каждая в пределах `journal.audit_timeout`. Не успела — запрос получает отказ, ответ — Abort (контракт EventSink). Режим требует `journal.store: console` (для `bootstrap.audit_required` иначе ошибка конфигурации), а любой подключённый приёмник без долговечного режима делает аудит невыполнимым — отказ. Журнал без аудита пишет асинхронно, но тоже с `synchronous=FULL`: подтверждённый коммит не теряется при сбое питания.

## Политика и правила (control plane)

Плагин открывает тот же control plane, что и прокси (`console/policyctl`), с
`host_kind=cliproxy`:

| Путь | Содержимое |
| --- | --- |
| `data_dir/policy.db` | единый документ `policy_state` схемы v2 (`console/policystore`): оптимистическая блокировка по `expected_version`, экспорт/импорт YAML v2 |
| `data_dir/rulesets/` | кеш YAML rule-sets по SHA-256, индекс `current`/`previous`/`available`, ETag |
| `data_dir/keys/` | ключ маркеров и ключи истории |

Слои политики: rule-sets в порядке подписок, затем слой консоли
`console-custom.yaml` (правила конструктора и исключения). Перекрытия правил
решаются по `tier`/`priority`/`merge` схемы v4 и не зависят от порядка слоёв
([контракт движка](../engine/contract.md#схема-правил-v4)), а действия правил
вычисляются по 3-уровневому приоритету (явное правило > явное переопределение
группы > действие YAML с потолком `group_overrides["*"]`, включая
`bootstrap.group_actions`). Каждое изменение — правка в портале, импорт,
применённое обновление rule-set — компилирует единую политику движка и
публикуется в **работающие** движки (`policyctl.Engines`): история, кеш и ключи
сохраняются, а каждый обмен остаётся на политике, с которой начался (`Begin`
её закрепляет). Ошибка компиляции или публикации оставляет прежнюю политику
(счётчик `policy_not_applied:<код>`, успешная публикация — `policy_published`).

EndpointID для правил со `scope.endpoints` — значения реестра движка `engine.DefaultEndpoint` (см. «Конфигурация»).

**Rule-sets.** Планировщик проверяет подписки с `update_interval > 0`;
найденное обновление ждёт в разделе «Правила → Наборы правил» портала
(`#/rules?view=rulesets`, предпросмотр с diff и аудитом каталога, применение,
откат), а с `auto_apply: true` применяется сразу.
Офлайн-перезапуск читает проверенный кеш; холодный старт без сети или без
`LLM_GUARD_RULES_TOKEN` (при `token_env`) не загружает правила, и плагин
отказывает во всём трафике.

Параметры `portal.*` проверяются до изменения движка и журнала: неверный кандидат
при reconfigure отклоняется со счётчиком `reconfigure_rejected:portal_invalid`,
а прежние runtime, политика, журнал и портал продолжают работать. При первом
старте ошибка портала оставляет LLM-трафик с маскированием включённым и отмечается
как `portal_unavailable`. Сбой активации после принятия кандидата (например,
недоступность сервиса консоли или занятый порт) закрывает прежний портал с отдельным
бюджетом `limits.drain_timeout`; затем оставшиеся соединения закрываются принудительно.

TLS-сертификат и `portal.tls_key` читаются однократно при подготовке кандидата,
каждый не больше 1 MiB. Ключ должен быть обычным файлом без записи для группы
и без любых прав для остальных (`perm & 0o027 == 0`): `0600` и `0640` допустимы,
`0644` и `0660` отвергаются. Симлинки TLS-файлов разрешены, проверяется открытый
конечный файл; это поддерживает симлинки certbot и Kubernetes Secrets. Для
Kubernetes Secret стандартный `defaultMode: 0644` не подходит для `tls_key`:
задайте `defaultMode` или `items[].mode` равным `0400`, `0440`, `0600` или `0640`
и обеспечьте процессу доступ от владельца или разрешённой группы. Меняйте режим
в манифесте Secret volume, а не через `chmod` внутри read-only mount. Например,
фрагмент Pod spec с группой, которой разрешено читать ключ:

```yaml
spec:
  securityContext:
    runAsUser: 1000
    runAsGroup: 1000
    fsGroup: 1000
  containers:
    - name: cliproxy
      image: your-cliproxy-image
      volumeMounts:
        - name: portal-tls
          mountPath: /etc/llm-guard/tls
          readOnly: true
  volumes:
    - name: portal-tls
      secret:
        secretName: portal-tls
        defaultMode: 0440
```

Укажите `portal.tls_cert: /etc/llm-guard/tls/tls.crt` и
`portal.tls_key: /etc/llm-guard/tls/tls.key`. Пара сертификата
и ключа проверяется до принятия кандидата и используется без повторного чтения.

**Диагностика отказа.** При `config_invalid` ищите строку `configuration rejected`
в логе хоста CPA или поле `config_errors` в статусе: по строке на ошибку с
именем ключа и причиной, для удалённых ключей — с подсказкой замены
(`config: bootstrap.mode was removed; use ...`). Значения конфигурации туда не
попадают: ни URL и пути, ни секрет, по ошибке вставленный не в тот ключ
(например, токен в `token_env`). При первом старте плагин с такой
конфигурацией отказывает во всём трафике. Отклонённый reconfigure оставляет
прежнюю конфигурацию (счётчик `reconfigure_rejected:config_invalid`), а
`config_errors` объясняет, почему новая не применилась. Поле пропадает, как
только CPA пришлёт конфигурацию без ошибок.

При `engine_unavailable` ищите строку `engine unavailable` в логе хоста CPA:
она содержит код отказа и причину ошибки файлов/истории БД (например,
подсказку `chmod 700`); для ошибок правил и компиляции записывается только код,
а при наличии ошибки слоя — отдельное поле `layer` с именем файла без текста
диагностики и значений правил.

**Reconfigure.** CPA вызывает `plugin.reconfigure` при каждом применении своей конфигурации. Reconfigure меняет только настройки хоста и ресурсы процесса и **никогда не перезаписывает `policy.db`**: `bootstrap` и `rulesets` засевают лишь пустую базу. Если процессные ресурсы не изменились (`data_dir`, `history.*`, `cache`, `journal.store`/`dir`), движки переиспользуются: текущая политика `policy.db` компилируется заново с новыми бюджетом (`limits.budget`) и захватом (`journal.capture` и лимиты) через `policyctl.PrepareSettings` и публикуется, продолжения из памяти не теряются. Смена ресурсов строит новый control plane и движки над тем же `data_dir`; старые закрываются, когда закреплённые за ними обмены закончились. Если политика не компилируется с новыми настройками, кандидат отклоняется целиком (`reconfigure_rejected:<код>`), прежний runtime продолжает работать. Успешная публикация политики, cfg, runtime и подключения журнала выполняется под общей блокировкой допуска обменов.

## Management API

Только management-маршруты, они требуют ключ администратора CPA. Resource-маршруты CPA не защищены (03 F3), плагин их не регистрирует.

| Метод | Путь | Ответ |
| --- | --- | --- |
| GET | `/v0/management/llm-guard/status` | готовность, причина отказа, ошибки последней присланной конфигурации (`config_errors`), версия и ревизия политики, аттестация, активные обмены (плагина и движка), история, счётчики (отказы по кодам, `partial`, `pass_upstream_bytes`, `stream_hold`, `stream_pending_bytes_max`, `attempt_bound`), время операций (`begin`, `mask`, `verify`, `restore`, `start_stream`, `stream`: count, avg_ms, max_ms) и события (по видам, находки, приёмники с отброшенными). Без секретов |
| GET | `/v0/management/llm-guard/health` | 200, если плагин готов и не в дренаже, иначе 503 |

Точка расширения для портала (S13) — `(*guard.Plugin).AddManagement(guard.ManagementEndpoint{...})` до `plugin.register`.

## Quiesce и shutdown

Проверка дренажа и захват слота — одно решение под одним замком: после начала quiesce ни один обмен не стартует. `plugin.quiesce` ждёт до `limits.drain_timeout`, пока освободятся все слоты текущего и выведенных из работы runtime: обмены, потоки, поздние операции движка. Если дождаться не удалось, quiesce возвращает ошибку `quiesce_timeout`, и CPA не продолжает замену плагина (nil-ответ CPA считает подтверждением). Повторная регистрация снимает дренаж.

`shutdown` (экспорт C и `plugin.shutdown`) окончателен. После неудачного дренажа он завершает оставшиеся обмены как failed, отменяет их потоки и ждёт ещё `cleanup_timeout`. Движок закрывается, только если работа действительно закончилась, иначе остаётся открытым. Движок runtime, выведенного из работы при reconfigure, закрывается после завершения закреплённых за ним обменов, без дедлайна.

## Известные ограничения

- **Обмен на границе reconfigure.** Обмен, допущенный до коммита, может вызвать `Begin` уже после него и получить новую целостную политику со старыми настройками runtime (`strict`, `tenant`, `limits`, `history`). Закрепление `Begin` за ревизией runtime требует отдельного изменения API движка.

- **На стоковом CPA запасной путь теряет хвост потока.** Если запрос прошёл мимо исполнителя, удержанный хвост теряется: у интерсепторов стокового CPA нет события конца потока (03 F2). Секрет не утекает, но текст обрезается. Патч (в) локальной ветки CPA добавляет вызов `EndOfStream` и поле `Bodies`. Плагин объявляет `response_stream_interceptor_end`, отдаёт хвост на этом вызове, а кадры — по одному через `Bodies`. Для стокового хоста те же кадры дублируются склеенными в `Body`. `EndOfStream` приходит и при чистом конце, и перед ошибкой апстрима, причины в нём нет. Поэтому движку сообщается консервативный конец `UpstreamFailure` (`end_cause_unknown`): удержанные байты апстрима отдаются как есть, но чистый конец не заявляется и история не публикуется. Нужна причина конца в патче (в).
- **Gemini countTokens** на стоковом CPA получает 501: в `model.route` его не отличить от генерации (09 G7). Когда хост присылает `route_operation`, запрос считается count_tokens и маскируется в before-хуке.
- **Два плагина «роутер + исполнитель»** на стоковом CPA гоняют вложенный вызов друг другу бесконечно (09 G2): секрет не утекает, но запрос не завершается. Патч (г) это исправляет. В строгом режиме маршрут, аттестованный в чужой исполнитель, получает 403 — это политика строгого режима; с `strict: off` запрос маскируется и восстанавливается запасным путём.
- **Неизвестные типы частей содержимого отклоняются** (изменение ядра S9): часть неизвестного типа получает 422, раньше её текст уходил провайдеру непрочитанным. Claude `document` с текстовым источником и вложенный текст `tool_result` после исправлений S9 читаются и маскируются (проверено стендом). Новый медиа-тип без текста добавляется в реестр `protocol.mediaParts`.
- **История на стоковом CPA требует `history.backend`** (см. «История»). На патченном CPA с S4c ручная аттестация не нужна.
- **Клиенты без API-ключа** (пустой `caller_scope`) не имеют доверенной области истории: ответы не публикуются, а продолжения отклоняются (`backend_required`), вместо общей анонимной истории.
- **Статус предупреждает** о неизвестных ключах конфигурации (опечатки вроде `audit_requird` игнорируются, но видны в `warnings`) и о несовпадении `id` с ID плагина у CPA (две копии: `id` должен совпадать с именем `.so`, `data_dir` — разными).
- **Смена ключа или seed идентичности credential** в CPA делает старую историю недоступной.
- **Две копии llm-guard в одном CPA** — это два плагина «роутер + исполнитель». На стоковом CPA они рекурсивно вызывают друг друга, пока не кончатся слоты admission: через 12–18 с запрос получает 503, утечки нет. На патченном CPA (патч (г)) две копии работают, если у обеих `strict: off`.
- **Строгий режим не ускоряет маскирование**: Mask выполняется один раз в любом режиме, только в разных местах. В `auto` тело ещё и пересекает ABI в before-хуке. `strict: required` убирает только эту передачу тела (единицы миллисекунд на 100 KB). Замеры — в отчёте S12, раздел «Скорость».
- **Чужие плагины** с более высоким приоритетом видят исходное тело до нашего before-хука (03 E5(е)).
- **Без патча (а) `required`** выгруженный или сломанный плагин пропускает трафик без маскирования. Это решается только на стороне хоста.
- **Маршруты CPA мимо плагина.** Часть клиентских маршрутов CPA отправляет содержимое апстриму, не вызывая перехватчики и исполнитель плагина: Codex Alpha Search (`/v1/alpha/search`, `/backend-api/codex/alpha/search`), Codex live и realtime (`/v1/live*`, `/v1/realtime*`, WebRTC и WebSocket), туннель `/v1/tunnel` и Muse Code (`/muse-code/search`, `/muse-code/browser_open`). Плагин не видит эти запросы и защитить их не может.
  - **Стоковый CPA:** маршруты работают как обычно, содержимое уходит провайдеру без маскирования, даже в строгом режиме. Если они не нужны, закройте их на стороне развёртывания (обратный прокси, фильтр путей) или не выдавайте клиентам ключи, которые ими пользуются.
  - **Патченный CPA (`git am` 0001–0009 по рецепту «Развёртывание с чистого checkout», патч 0009):** пока llm-guard настроен с `required: true`, эти маршруты отвечают `403` с `"type": "uninspectable_route"` до обработчика. Без `required` поведение как на стоковом CPA. Если функция нужна и владелец принимает, что она идёт без маскирования, маршрут можно открыть явно: `plugins.allow-uninspectable-routes: ["/v1/realtime/sessions"]` (шаблоны путей как в CPA).
  - Список сверен с CPA v8.1.8. После обновления CPA тест `TestClientRouteInventory` из патча 0009 падает на каждом новом неклассифицированном маршруте.

## Сквозной стенд

```sh
plugins/cliproxy/scripts/e2e.sh              # EXPECT=mask (по умолчанию): все сценарии
EXPECT=refuse plugins/cliproxy/scripts/e2e.sh  # только проверка отказов (сломанный движок)
plugins/cliproxy/scripts/e2e.sh selftest     # самопроверка валидаторов, без CPA
plugins/cliproxy/scripts/e2e.sh bench        # сквозная надбавка 100 KB / 1.6 MB
```

Скрипт собирает `.so`, фейковый апстрим (`internal/e2e/fakeup`) и CPA из снимка `dbe641f` и из ветки патчей. Обязательны `CPA_STOCK_REPO` (клон CPA) и `STAND` (каталог сборки и запуска); патченный хост по умолчанию — ветка `llmguard` того же клона (см. «Развёртывание с чистого checkout», шаг 5). Самопроверке `selftest` переменные не нужны. Исходники извлекаются через `git archive`, сами деревья не меняются. Затем скрипт прогоняет сценарии:

- 8 форматов (4 протокола, буферно и в потоке) на стоковом и патченном CPA;
- claude count_tokens и gemini countTokens;
- фрагментированный поток без финального события и обрыв внутри маркера;
- `strict: required` на стоковом CPA;
- патченный CPA с `required`, отсутствующий обязательный плагин;
- чужой after-хук, изменяющий тело (пробел и повторная вставка секрета);
- пинг-понг двух роутеров на стоковом и патченном CPA;
- горячая замена `.so` во время медленного потока;
- management-маршруты.

Каждый случай проверяет: секрет не дошёл до апстрима, провайдер видит маркеры, текст ответа, собранный по протоколу, равен исходному.

## Миграция

### Единый control plane (policy.db и rule-sets)

- Удалены ключи `mode`, `style`, `provider_credentials`, `failure` и `rules` (вместе с `rules.builtin`, `rules.layers`, паками и удалённым источником). Плагин отклоняет конфигурацию с ними. Замена: `rulesets` (подписки на внешние YAML rule-sets) и `bootstrap.{group_actions, group_masks, provider_credentials, observe_strict, audit_required}`; `style.aliases: true` → `bootstrap.group_masks: {'*': alias}`. Ключ `bootstrap.mode` удалён в v0.6.0; для него и для `mode`: `observe` → `bootstrap.group_actions: {'*': observe}`, `redact` → `bootstrap.group_masks: {'*': redact}`, а `mask` — поведение по умолчанию, ключ просто удалите. Ключи `bootstrap.mask_style`, `bootstrap.alias_domain` и `bootstrap.profile` тоже удалены: действия и способы замены задаются группам и правилам, суффикс вымышленных доменов — параметром `domain_suffix` генератора в правиле.
- `bootstrap` и `rulesets` засевают только пустой `data_dir/policy.db`. Существующую политику меняйте в портале или импортом (`POST policy/import`); правка YAML и reconfigure её не меняют.
- Встроенного каталога больше нет: без включённого и проверенного rule-set плагин отказывает во всём трафике. Задайте `LLM_GUARD_RULES_TOKEN` в окружении CPA для приватного репозитория `andreeyka/llm-guard-rules`.
- Файлы `data_dir/rules/*.yaml`, `data_dir/mask-style`, история правил в `data_dir` и `(*guard.Plugin).Rules()` больше не используются; свои правила создаются в конструкторе портала или публикуются собственным YAML rule-set.
- Portal API v2: API listener L/S — `/api/` (вместо прежнего префикса с версией), M — `/v0/management/llm-guard/`.

### Аудит v0.1.0

- `plugins/cliproxy/scripts/build.sh ./out.so` теперь записывает результат относительно текущего каталога вызывающего, а не каталога `plugins/cliproxy`. Для прежнего расположения передайте `./plugins/cliproxy/out.so` из корня репозитория. Сборка поддерживает пути checkout с пробелами и запятыми.
- PL-6: атомарный reconfigure через `guard.Engine.Prepare` и ленивую функцию `Resources.Fingerprinter`. Публикацию политики теперь выполняет `policyctl.Controller` (`SetPublisher`, `PrepareSettings`).
- Неверный `portal.*` при reconfigure теперь отклоняет весь кандидат до изменения runtime, политики и журнала (`reconfigure_rejected:portal_invalid`); прежний портал остаётся доступным. При первом старте сохраняется `portal_unavailable` без отключения LLM-трафика.
- Отрицательные `journal.ttl`, `history.readers`, `history.max_pairs`, `history.max_snapshot_bytes`, `history.max_entries_per_chain` и `history.max_entries_per_scope` теперь дают ошибку конфигурации.
- Проверьте права `portal.tls_key`: допустимы `0600` и `0640`, запрещены запись группой и любой доступ остальных (`perm & 0o027 != 0`). Для обычного файла при необходимости выполните `chmod 640 <tls_key>` или `chmod 600 <tls_key>`. Для Kubernetes Secret задайте `defaultMode`/`items[].mode` `0400`, `0440`, `0600` или `0640` в манифесте volume (пример выше): стандартный `0644` отвергается, `chmod` внутри read-only mount не подходит. Симлинки TLS-файлов менять не требуется.

- Каталог `data_dir/keys` с доступом группы или остальных пользователей теперь отвергается: перед обновлением выполните `chmod 700 <data_dir>/keys`. Для `marker.key`, `history-index.key` и `history-epoch-*.key` требуются обычные файлы по 32 байта с правами не шире 0600. Симлинки на каталог и файлы ключей замените настоящими каталогом и файлами, сохранив исходные байты ключей; не генерируйте новые ключи для существующей истории.

- Самопроверка на stock CPA проверяет все зарегистрированные маршруты; один конфликт закрывает management- и resource-маршруты M/S с `503`, включая запросы с `X-Management-Key`.

### Рецензия S12 и контур правил

- `audit_required` (тогда `failure.audit_required`, теперь `bootstrap.audit_required`) означает долговечную синхронную запись и требует `journal.store: console`; прежде он лишь ставил событие в очередь. Новые ключи `journal.audit_timeout`, `journal.audit_concurrency`.
- `plugin.reconfigure` больше не пересоздаёт движок при неизменных ресурсах.
- Клиенты без API-ключа больше не делят общую историю.
- Ключи с правами шире 0600 отвергаются.

### Идентичность credential (S4c)

- Backend истории — идентичность credential, которую аттестует хост. `history.backend` теперь только откат для стокового CPA; на патченном CPA он используется, лишь пока хост не прислал идентичность.
- Диалоги, опубликованные раньше под `history.backend`, после перехода на патченный CPA продолжить нельзя: родитель найдётся под ручным Backend, но обслужит его аттестованный credential, и продолжение получит 409. Считайте переход ротацией истории. Новые ответы публикуются под идентичностью credential.
- Продолжение на другом credential теперь 409 `continuation_credential_mismatch`.

### S12 → после рецензии S9 и S8

- `failure.observe_best_effort` удалён. Вместо него `observe_strict` (сейчас `bootstrap.observe_strict` и настройка безопасности в портале) с обратным смыслом и обратным значением по умолчанию: observe теперь по умолчанию best-effort (сбой observe-правил фиксируется в Coverage и событии, маскирование остаётся в силе). Кто полагался на строгость по умолчанию, задаёт `observe_strict: true`. Старый ключ отклоняется как ошибка конфигурации (плагин не готов и отказывает), чтобы смена смысла не прошла незаметно: удалите его.
- Новый `journal.store: console` (по умолчанию `off`) с `journal.dir` и `journal.ttl`.
- Claude `document` с текстовым источником и `tool_result` больше не дают 422.

### S7 → S12

- Плагин маскирует (раньше заглушка движка отказывала во всём).
- Бюджет — `engine.DefaultBudget()` плюс переопределения; EndpointID — реестр движка.
- История продолжений требует `history.backend`; `history.store: sqlite` — постоянное хранилище.
- Продовая `.so` собирается только `scripts/build.sh`.

## Портал L, M и S (S13)

Общий UI доступен через listener L, страницу M на resource routes CPA и iframe S
с одноразовым билетом. Конфигурация в plugins.configs.llm-guard:

```yaml
journal:
  store: console
portal:
  enabled: true
  instance_id: production-a
  management_origin: https://cpa.example.org
  remember_login: false        # true — включить галочку «Запомнить ключ» по умолчанию в M
  listen: 127.0.0.1:9082
  listener_url: https://console.example.org/console/
  key_env: LLM_GUARD_CONSOLE_KEY
  tls_cert: /etc/llm-guard/console.crt
  tls_key: /etc/llm-guard/console.key
  scoped: true
  scopes: [read]
  mc_origins: [https://mc.example.org]
```

L требует отдельный ключ environment длиной не менее 32 байт даже на loopback.
URL должен соответствовать TLS; S требует HTTPS и отдельный origin MC. Для M-only
listen можно опустить. L UI: /console/, API: /api/ (Portal API v2). M открывается через меню
LLM Guard по точному /v0/resource/plugins/llm-guard/console/index.html; каждый
ассет зарегистрирован отдельно. Данные идут через /v0/management/llm-guard/… .
Ключ CPA вводится в M и по умолчанию остаётся только в памяти страницы; при
отметке «Запомнить ключ» на форме входа (или `portal.remember_login: true` по
умолчанию) проверенный ключ сохраняется в `localStorage` браузера до нажатия
«Выйти» или ответа `401`/`403`. Меню LLM Guard · Scoped
использует marker llmguard.portal_s.v1 и мост S5; старый MC показывает инструкцию
обновления. Ключ CPA не передаётся iframe. Subject общего администратора CPA —
cpa-management; список scopes S ограничивает делегирование (по умолчанию read).

Портал обслуживает Portal API v2 поверх control plane плагина
(`inspector.WithPolicy` с `policyctl.Controller` рабочего runtime): безопасность,
действия и способы замены групп и правил, конструктор, исключения и rule-sets
меняют `policy.db` (схема v2) и публикуются в работающие движки (см. «Политика
и правила»); во встроенном iframe S шапка консоли переходит в компактный
режим `.embedded` без кнопки «Выйти». Remount не добавляет повторных подписок.
`guard.Options.Console` позволяет заменить сборку сервисов.

При замене runtime портал прекращает приём, отзывает сессии, дожидается HTTP и
management-операций, освобождает listener и только затем разрешает rebind. Timeout
drain запрещает закрытие engine/journal. При включённом портале статус плагина
переносится на /plugin-status; /status теперь S3 status. /health учитывает портал.

### Подтверждение регистрации

Патч CPA S4d вызывает management.registered по capability
management_registration_results. Плагин хранит наибольшее generation и исход
каждого маршрута. В /plugin-status доступны portal_registration=host_confirmed,
portal_generation, portal_routes, portal_fault. Отказ, отсутствие результата
или несовпадение полного пути закрывает M/S, отзывает S и даёт health 503;
причина и конфликтующий plugin ID видны в статусе, ошибка записывается в журнал.

На stock CPA сначала unconfirmed / route_check_pending / health 503. Первый
management-запрос, аутентифицированный CPA через `Authorization` или
`X-Management-Key`, запускает самопроверку всех зарегистрированных management-
и resource-маршрутов, включая содержимое ассетов и `portal-s`, через
management_origin с общим timeout 15 секунд. Ключ передаётся management-пробам
в том же заголовке (при наличии обоих приоритет у `Authorization`) и не хранится;
redirect запрещён, proxy environment
не используется, TLS проверяется обычным trust store. Probe не выполняет
пользовательских операций. Успех — self_checked, а не подтверждение хоста;
конфликт — route_conflict до reconfigure: все management- и resource-маршруты
M/S отвечают `503` независимо от способа аутентификации, брокер S выключен.
До первой проверки ресурсы M доступны для ввода ключа, а брокер S выключен;
management-запрос без обоих заголовков получает `503`. Временные ошибки проб
допускают повторную проверку с backoff. Будущие изменения таблиц stock CPA эта
проверка не доказывает, для этого нужен S4d. Management origin должен быть
доверенным и достижимым из плагина. Для M/S требуется JSON bridge schema >=6;
при старом ABI доступен L и статус incompatible_plugin_schema.
