# 09d. Патч CPA: результат регистрации маршрутов управления

Поток S4, продолжение [09c](09c-cpa-credential.md). Дата: 2026-11-30.

## TL;DR

1. **Коммит** `a8b4e247 feat(plugins): report management route registration outcomes` поверх `0da3b96c` в ветке `llmguard/required-and-selected-executor` (`/home/user/llmguard-research/cpa-patches`). Автор Andreeyka, push нет. Размер: +168/−14 строк кода, +152 строки тестов.
2. **При каждой пересборке таблиц** маршрутов (`RegisterManagementRoutes`) хост фиксирует исход каждого объявленного маршрута и ресурса:
   - **принят** — с полным путём, который хост обслуживает;
   - **отклонён** с причиной: `host_conflict`, `plugin_conflict` (с ID плагина-владельца), `duplicate` или `invalid_route`.

   Ошибка самого `management.register` передаётся полем `error`.
3. **Доставка.** Хост хранит исход последней пересборки с номером поколения (`Host.ManagementRegistrationResults`). После активации новых таблиц он вызывает `management.registered` у плагинов, объявивших capability `management_registration_results`. Схема одобрена координатором: обратный вызов после каждой пересборки, только по явному запросу.
4. **Совместимость.** Плагины без capability новых вызовов не получают (проверено на стенде). Остальное поведение регистрации прежнее: те же маршруты принимаются, те же предупреждения в журнале. Схема RPC не повышалась.
5. **Сквозная проверка** (стенд, `routes-e2e.sh`). На патченном CPA llm-guard получил:
   - `/llm-guard/stats` — `plugin_conflict`, `conflict=observer`;
   - `/config` — `host_conflict`;
   - `/llm-guard/*any` и `/../escape` — `invalid_route`;
   - `POST /llm-guard/rules` и ресурс `/console` — приняты с полными путями.

   Фактическая маршрутизация совпадает с отчётом: `/llm-guard/stats` обслуживает observer. На стоковом CPA плагин ничего этого не узнаёт.
6. **Тесты** затронутых пакетов CPA зелёные (`-p 1`). Экспорт обновлён: 8 `.patch` и bundle.

## 1. Что сделано

**SDK (`sdk/pluginapi`, `sdk/pluginabi`):**
- `Capabilities.ManagementRegistrationObserver` и интерфейс `ManagementRegistrationObserver { ManagementRegistered(ctx, ManagementRegistrationResult) error }`.
- `ManagementRegistrationResult{Generation uint64; Routes []ManagementRouteResult; Error string}`.
- `ManagementRouteResult{Kind, Method, Path, FullPath, Accepted, Reason, ConflictPluginID}`. `Kind` — `management` или `resource`; `Method` и `Path` — как объявил плагин; `FullPath` — нормализованный путь, пустой для недопустимых.
- Коды причин: `host_conflict`, `plugin_conflict`, `duplicate`, `invalid_route`.
- Метод ABI `management.registered`, capability `management_registration_results` в регистрации.

**Хост (`internal/pluginhost`):**
- `RegisterManagementRoutes` обходит плагины в порядке приоритета, как и раньше, и для каждого маршрута записывает исход.
  - Порядок в результате совпадает с порядком объявления: сначала `routes`, затем `resources`.
  - Устаревшие GET-маршруты с `Menu`, которые хост регистрирует как ресурсы, попадают в результат с `kind=resource`.
  - `plugin_conflict` значит, что маршрут уже занят плагином с большим приоритетом (или с тем же приоритетом и меньшим ID), а `duplicate` — что сам плагин объявил его дважды, в том числе после нормализации (`llm-guard/rules/` = `/llm-guard/rules`).
- Таблицы, результаты и номер поколения меняются под одним мьютексом. Затем наблюдатели вызываются вне блокировки; паника наблюдателя переводит плагин в fused, как в других хуках.
- `ManagementRegistrationResults(pluginID)` отдаёт исход последней пересборки любого плагина, в том числе без capability. Это задел для API управления или статуса плагина в MC; в HTTP он пока не выведен.
- `registerResourceRoute` теперь возвращает исход, а не `bool`. Прежде конфликт ресурса молча считался «успехом».

**Файлы:**
- код: `internal/pluginhost/{management,host,rpc_client,rpc_schema}.go`, `sdk/pluginapi/types.go`, `sdk/pluginabi/types.go`;
- тесты: новый `internal/pluginhost/management_results_test.go`.

## 2. Тесты

- `TestRegisterManagementRoutesReportsPerRouteOutcome` — восемь объявлений плагина с наблюдателем против плагина с большим приоритетом и зарезервированного маршрута хоста. Проверяются `host_conflict`, `plugin_conflict` с владельцем, `invalid_route` для `*` и `..`, `duplicate` после нормализации, устаревший ресурс через `Menu`, полные пути, хранение результатов у обоих плагинов. При пересборке растёт поколение и снимается конфликт с хостом, если маршрут больше не зарезервирован.
- `TestRegisterManagementRoutesReportsRegistrarFailure` — ошибка `management.register` приходит полем `error`.
- `TestRPCManagementRegistrationResultsCapability` — наблюдатель появляется только с capability.
- `TestRPCManagementRegisteredSendsResult` — адаптер шлёт `management.registered` с JSON-результатом.
- Существующий `TestRegisterManagementRoutesSkipsReservedAndUsesPriority` и остальные тесты управления не менялись и проходят.

```
$ go test -p 1 ./internal/pluginhost/ ./internal/api/ ./sdk/pluginapi/ ./sdk/pluginabi/ ./sdk/api/handlers/ ./sdk/cliproxy/
ok  internal/pluginhost 12.8s   ok  internal/api 5.1s   ok  sdk/pluginapi   ok  sdk/pluginabi
ok  sdk/api/handlers 0.49s      ok  sdk/cliproxy 15.2s
$ go build ./... ; go vet (затронутые) ; gofmt -l      # чисто, кроме известного host_test.go:1684 из dbe641f
```

## 3. Сквозная проверка

Скрипт `scratch-dev/scripts/routes-e2e.sh`, вывод `scratch-dev/routes-e2e.txt`.
- **llm-guard** (priority 100, с capability) объявляет `GET /llm-guard/stats`, `GET /config`, `GET /llm-guard/*any`, `POST /llm-guard/rules` и ресурсы `/console` и `/../escape`.
- **observer** (priority 200, без capability) объявляет `GET /llm-guard/stats` и ресурс `/console`.

Патченный CPA, журнал плагина:

```
[llm-guard] -> management.registered generation=1 error=""
   route management GET  /llm-guard/stats  accepted=false reason=plugin_conflict conflict=observer full=/v0/management/llm-guard/stats
   route management GET  /config           accepted=false reason=host_conflict   full=/v0/management/config
   route management GET  /llm-guard/*any   accepted=false reason=invalid_route
   route management POST /llm-guard/rules  accepted=true  full=/v0/management/llm-guard/rules
   route resource   GET  /console          accepted=true  full=/v0/resource/plugins/llm-guard/console
   route resource   GET  /../escape        accepted=false reason=invalid_route
… generation=2, 3, 4 — тот же результат (CPA пересобирает таблицы при старте и перезагрузке конфигурации)
observer received management.registered calls: 0
```

Что реально обслуживается (одинаково на стоковом и патченном CPA):

```
GET  /v0/management/llm-guard/stats        -> served by observer  [200]
POST /v0/management/llm-guard/rules        -> served by llm-guard [200]
GET  /v0/resource/plugins/llm-guard/console -> served by llm-guard [200]
GET  /v0/resource/plugins/observer/console  -> served by observer  [200]
```

На стоковом CPA журнал плагина содержит только `management.register`. О том, что `/llm-guard/stats` перехвачен observer, плагин узнать не может.

Вывод (высокая уверенность):
- Плагин может доказать, какие маршруты портала обслуживаются, и показать в статусе, какие нет и почему. Этого требует контракт консоли S3.
- Считать актуальным нужно результат с наибольшим `generation`: CPA пересобирает таблицы несколько раз при старте и при каждой перезагрузке конфигурации, и каждый раз плагин получает полный результат.

## 4. Совместимость со старыми плагинами

- Новый вызов отправляется только плагинам с `management_registration_results: true`. Старый плагин на патченном CPA получает прежнюю последовательность `management.register`/`management.handle` — observer на стенде новых вызовов не получил.
- Новый плагин на стоковом CPA просто не получает `management.registered`. Отсутствие результата он должен трактовать как «хост не подтверждает регистрацию», а не как успех.
- Поведение регистрации не изменилось: те же правила приоритета, нормализации и резервирования, те же предупреждения в журнале. Добавлены только исходы.

## 5. Риски при обновлении CPA

| Риск | Оценка | Что делать |
|---|---|---|
| Upstream меняет `RegisterManagementRoutes` (новые виды маршрутов, иной порядок) | средний: функция переписана целиком | после rebase: `management_results_test.go` и `routes-e2e.sh` |
| Новые причины отказа в upstream (например, ограничения методов) | низкий | добавить код причины; плагин должен считать неизвестную причину отказом |
| Частые пересборки дают поток вызовов наблюдателю | низкий: несколько вызовов при старте и на каждую перезагрузку | плагин хранит последнее поколение, вызов дешёвый |

## 6. Ветка и экспорт

```
a8b4e247 feat(plugins): report management route registration outcomes      ← этот патч
0da3b96c feat(plugins): attest the selected credential to hooks and nested callers
a7e56f67 … fdc4eaba (09, 09b)
```

Вся ветка: 37 файлов, +2160/−157. Экспорт: `/home/user/llmguard-research/cpa-patches-export/0001…0008-*.patch` и `llmguard-cpa-patches.bundle` (`git bundle verify` — ок).

## 7. Для потоков консоли и плагина

- Плагин объявляет `management_registration_results` и обрабатывает `management.registered`: сохраняет результат с наибольшим поколением и выставляет его в статус портала (принятые маршруты, отклонённые с причиной и владельцем).
- Строгий режим консоли можно строить так: если отклонён хотя бы один обязательный маршрут портала, консоль показывает «портал неполон» и называет конфликтующий плагин.
- На стоковом CPA подтверждения нет. Портал должен честно показывать «регистрация не подтверждена хостом».
