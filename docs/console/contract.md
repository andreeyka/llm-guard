# Контракт консоли

Модуль `github.com/andreeyka/llm-guard/console`, Go 1.26.0. Документ описывает
**текущий** контракт консоли — единый control plane (`policyctl`,
`policystore`, `ruleset`), DTO, сервисы, Portal API v2, вход L/M/S и
приватность — и то, как его собирают хосты.

Смежные документы: [session-s.md](session-s.md) (протокол билета S),
[journal.md](journal.md) (журнал и шифрование), [state.md](state.md)
(постоянная история), [browser-tests.md](browser-tests.md),
[контракт движка](../engine/contract.md),
[конфигурация](../configuration.md#правила-и-rule-sets).

## Содержание

- [Версии](#версии)
- [Пакеты](#пакеты)
- [Control plane: `policyctl`](#control-plane-policyctl)
- [Политика времени работы: `policystore`](#политика-времени-работы-policystore)
- [Rule-sets: `ruleset`](#rule-sets-ruleset)
- [Общие правила wire](#общие-правила-wire)
- [Сервисы](#сервисы)
- [Журнал и данные движка](#журнал-и-данные-движка)
- [Rule-sets, конструктор и здоровье каталога](#rule-sets-конструктор-и-здоровье-каталога)
- [Приватность и reveal](#приватность-и-reveal)
- [Транспорт и маршруты: Portal API v2](#транспорт-и-маршруты-portal-api-v2)
- [Вход: L, M и S](#вход-l-m-и-s)
- [Точки сборки](#точки-сборки)
- [Ограничения](#ограничения)
- [Проверки](#проверки)

## Версии

- **Версия модуля** — тег `console/vX.Y.Z`, первый выпуск `console/v0.1.0`.
- **Версия wire** — `SchemaV1 = 1` в `Meta.schema` каждого запроса и ответа.
  Нулевая и неизвестная версия — `unsupported_schema`. Тег модуля v0.x не
  означает schema 0.
- **Версия ABI плагина CPA** для M/S — negotiated plugin ABI schema ≥ 6
  (`console.MinCPAPluginSchema`, см. «Транспорт»). Это третья, независимая версия.
- **Документ политики** — `policystore.SchemaVersion = 2` (`schema_version` в
  `policy.db` и в YAML-экспорте `llm-guard-policy`; старые `policy.db` v1 и
  импорт с `schema_version != 2` отклоняются явной ошибкой без миграции).
- **Формат rule-set** — `ruleset.FormatVersion = 1` (YAML-наборы и `manifest.yaml`);
  правила внутри — схема движка `version: 4`.
- **Схема SQLite журнала** — 5 ([journal.md](journal.md)); старая схема не
  сбрасывается, запуск останавливается.

## Пакеты

| Пакет | Что |
| --- | --- |
| `console` (корень) | DTO, сервисные интерфейсы, manifest операций `Routes`, вход (`IdentityProvider`, `Principal`, `LocalIdentity`, `TicketBroker`), ошибки |
| `console/policyctl` | **единый control plane** каждого хоста (прокси, плагин CPA): владеет `policy.db` и кешем rule-sets, компилирует единый `CompiledBundle` (`DefaultPolicy *engine.Policy`), публикует через `Publisher` хоста; `Engines` держит текущий `*engine.Engine` (закреплённые обмены доживают на прежнем движке) |
| `console/policystore` | документ политики времени работы `RuntimePolicy` (`SchemaVersion = 2`) в SQLite `policy.db`: одна строка состояния `policy_state`, CAS по `expected_version`, экспорт/импорт YAML v2; рецепты конструктора (`CompileRecipe`), исключения |
| `console/ruleset` | внешние YAML rule-sets (HTTPS с `token_env` или локальный файл/директория), `manifest.yaml`, кеш по содержимому с ETag, `current`/`available`/`previous`, планировщик обновлений |
| `console/inspector` | `Services` — реализация всех сервисов и `UITransport.Call` поверх журнала и `policyctl`; `BearerL` (вход L) |
| `console/portal` | адаптеры доставки: `Portal` (HTTP listener L/S и M), `CPA` (маршруты management и resource), `Listener` (TLS, drain, rebind), `Broker` (билеты и сессии S) |
| `console/localauth` | сессия L: cookie, CSRF, same-origin |
| `console/journal` | журнал SQLite, `engine.EventSink`, `engine.Fingerprinter`, шифрование оригиналов |
| `console/endpoints` | таблица эндпоинтов прокси (встроенная и `endpoints.extra_dir`) |
| `console/alerts` | алерты |
| `console/store` | постоянная история продолжений (`engine.StateStore`) |
| `console/ui` | общий UI (Preact) для L, M и S |
| `console/cmd/journal-maintain` | обслуживание журнала: `clear-legacy`, `rewrap`, `epochs` |

Подпакеты зависят от публичного `engine` и `engine/rules`. cgo — только SQLite.

## Control plane: `policyctl`

`policyctl.Open(ctx, Config)` открывает (или создаёт) `DataDir/policy.db` и
кеш `DataDir/rulesets/`, засевает пустой store из `Config.Bootstrap`
(подписки rule-sets, `group_actions`, `group_masks`, безопасность),
загружает каждый включённый rule-set и компилирует единую политику бандла
(`CompiledBundle.DefaultPolicy`).

- **Cold start fail-closed.** Без включённых rule-sets `Open` возвращает
  `ErrNoRuleSets`; если хотя бы один включённый rule-set не дал проверенного
  артефакта (из проверенного кеша или, на холодном старте, из источника),
  `Open` возвращает его ошибку (`ruleset.Manager.Load` строгий). Встроенного запасного каталога нет: база движка —
  `EmptyBuiltins()` без встроенных правил, все правила приходят из
  rule-sets и конструктора.
- **Публикация.** Любое изменение — правка в портале, импорт, применённое
  обновление rule-set — сначала компилирует полный бандл,
  передаёт его `Publisher` хоста и только после успеха делает текущим.
  Некомпилируемый бандл не публикуется; если публикация упала, store
  возвращает прежнее содержимое `Policy`.
- **Возможности хоста.** `HostCapabilities{host_kind, supports_on_unsupported,
  supports_file_operations, supports_telemetry_policy}`. Настройка, которую хост
  не исполняет, отклоняется (`invalid`), а не молча игнорируется. Прокси
  (`mitmproxy`) исполняет `on_unsupported`, `file_operations` и `telemetry`;
  у плагина (`cliproxy`) `on_unsupported: pass`, `file_operations: allow` и
  не-`mask` политика телеметрии запрещены.
- **Настройки хоста** (бюджет и захват журнала, `HostSettings`) применяются
  к политике бандла и меняются через `PrepareSettings` без записи в `policy.db`.
- **Фоновая работа** (`Controller.Run`): планировщик rule-sets (тик 30 s,
  минимальный интервал 1 мин).

Слои политики бандла: rule-sets в порядке подписок (каждый рендерится
слоем `<id>@<version>.yaml` с эффективными действиями и режимами маскирования),
затем `console-custom.yaml` — правила конструктора и включённые исключения
политики.

**Эффективное действие и режим маскирования правила (3 уровня).**

1. Базовый дефолт правила из YAML rule-set (пусто — `enforce`), ограниченный
   сверху вниз (`min`: `enforce` > `observe` > `disabled`) параметром
   `default_action` группы в артефакте и глобальным wildcard `group_overrides["*"]`
   (потолок вниз не включает YAML-`disabled` правила).
2. Явный `group_overrides[group]` или `group_overrides[ruleset]` — **прямое
   переопределение**: переводит все правила группы (без индивидуального
   `rule_overrides`) в выбранное действие, включая правила с YAML `observe`
   или `disabled`. `group_masks[group|ruleset|"*"]` задаёт режим маскирования
   (`token` | `alias` | `redact`); `alias` группы достаётся только правилам с
   источником псевдонима.
3. Индивидуальные `rule_overrides[id]` и `rule_masks[id]` имеют наивысший
   приоритет.

## Политика времени работы: `policystore`

`RuntimePolicy` (`SchemaVersion = 2`) — плоский документ текущего состояния:

| Поле | Что |
| --- | --- |
| `schema_version` | `2` (обязательно; v1 не поддерживается) |
| `security` | `provider_credentials` (`allow`/`block`), `on_unsupported` (`block`/`pass`), `file_operations` (`block`/`allow`), `telemetry` (`mask`/`drop`/`block`), `observe_strict`, `audit_required` |
| `group_overrides`, `rule_overrides` | `map[string]string` со значениями `enforce` \| `observe` \| `disabled`; ключ `group_overrides` — группа, rule-set или `"*"` |
| `group_masks`, `rule_masks` | `map[string]string` со значениями `token` \| `alias` \| `redact`; ключ `group_masks` — группа, rule-set или `"*"` |
| `custom_rules` | правила конструктора: метаданные (`id`, `group`, `title`, `category`, `action`, `tier`, `priority`, `tags`, `mask_mode`) и типизированный `recipe` одного из шести видов: `token_prefix`, `key_value`, `phrase_value`, `json_field`, `dictionary`, `custom_regex`. `CompileRecipe` детерминированно строит правило `version: 4` |
| `exceptions` | `PolicyException{id, value \| pattern, types, rules, endpoints, paths, note, enabled}` |
| `rulesets` | подписки `ruleset.Subscription` |

Состояние хранится в одной строке SQLite-таблицы `policy_state (id INTEGER
PRIMARY KEY CHECK (id = 1), version INTEGER NOT NULL, updated_at TEXT NOT NULL,
policy TEXT NOT NULL)`. При обнаружении старой таблицы `policy_revisions` без
`policy_state` или `schema_version != 2` `Open` возвращает явную ошибку с
подсказкой пересоздать `policy.db`. `Update` — compare-and-swap по
`expected_version` (иначе `conflict`; no-op не увеличивает `version`).
`Export` отдаёт YAML (`format: llm-guard-policy`, `schema_version: 2`), `Import`
принимает YAML/JSON строго с `schema_version: 2` (`KnownFields(true)`, до
8 MiB). `Validate` проверяет перечисления, уникальность ID, ссылки между
разделами, regexp, рецепты и подписки.

## Rule-sets: `ruleset`

Rule-set — YAML-документ `{format: 1, id, name, version, description,
min_engine_version, wordlists, groups[], rules[], exceptions[]}` до 16 MiB (для
локальных источников также принимается обычный `version: 4` YAML или
директория YAML-файлов). Подписка `Subscription{id, type: remote|local, url,
path, token_env, update_interval, auto_apply, enabled}`. Доступ к приватным
репозиториям контролируется учётными данными Git через `token_env`
(`Authorization: Bearer`).

- **Кеш** `rulesets/<id>/<sha256>.yaml|index.json`: `current`, `previous`,
  `available`, ETag, время и ошибка последней проверки. Перезапуск читает
  кеш и работает без сети; источник запрашивается синхронно только
  на холодном старте.
- **`token_env`** — имя переменной окружения с bearer-токеном для всех
  запросов подписки (приватные репозитории, например
  `andreeyka/llm-guard-rules` и `LLM_GUARD_RULES_TOKEN`). Пустая переменная
  закрывает загрузку (fail-closed); у `local` подписки `token_env` нет.
- **Транспорт.** `http://` запрещён (кроме тестов и loopback с
  `AllowPlainHTTP`), учётные данные в URL запрещены, условный GET с
  `If-None-Match`.
- **Обновления.** `CheckUpdate` кладёт новый проверенный артефакт в
  `available` (с `auto_apply` и не понижением версии — сразу в `current`).
  `PreviewUpdate` — diff правил, `ApplyUpdate(id, expected_digest)` — только
  просмотренный digest, `Rollback` меняет местами `current` и `previous`.
- **Manifest.** `manifest.yaml` (или JSON) (`format`, `updated_at`,
  `rulesets[]{id, name, version, url, sha256, rule_count, default_enabled}`) —
  каталог репозитория для подписки из UI.

## Общие правила wire

- Каждый верхнеуровневый запрос и ответ содержит `Meta{schema, instance_id}`.
  Instance берётся из конфигурации сервера и сверяется с запросом и principal:
  подменой JSON на другой экземпляр не переключиться. Повторяющиеся или
  противоречивые schema/instance/идентификаторы в query, body и заголовке
  отвергаются.
- Время — RFC3339Nano UTC; длительности с суффиксами seconds/ms/ns. Счётчики —
  int64, Coverage/Work и Shadowed.Count — uint64 движка. Неизвестное значение —
  nil, а не 0.
- Диапазоны координат — полуоткрытые UTF-8 byte offsets.
- Страницы: `limit` по умолчанию 50, не больше 500 (журнал отдаёт до 200 за раз и
  курсор продолжения). Курсор непрозрачен и привязан к instance, фильтрам и
  порядку; чужой — `invalid`. Усечённый или partial результат полным не считается.
- Ошибки: `ErrorResponse{schema, instance_id, error:{code, message, field, rule, retryable}}`.
  HTTP: `invalid`/`unsupported_schema` 400, `unauthenticated` 401, `forbidden`
  403, `not_found` 404, `conflict` 409, `budget_exceeded` 422,
  `not_implemented` 501, `unavailable` 503, дедлайн 504. Внутренние ошибки,
  пути с секретами, ключи и stack trace клиенту не выдаются.
  `ErrNotImplemented` — всегда 501, никогда пустой 200.
- **Мутации политики** (`PolicyMutation`): `expected_version` — целая
  `version` `policy.db`, прочитанная клиентом (CAS; операции, которые политику
  не меняют, принимают и игнорируют её).
- В диалоге `Part.Text` для структурированных значений содержит компактный JSON без отступов; исходные строки сохраняются.
- Общий предел входного JSON — 2 MiB. HTTP-операции с телом требуют
  `Content-Type: application/json` (параметры вроде `charset=utf-8` допустимы).

## Сервисы

Все интерфейсы реализует `inspector.Services`; `UnimplementedServices` и
`UnimplementedTicketBroker` — fail-closed заглушки для тестов и встраивания.

| Сервис | Что |
| --- | --- |
| `PolicyService` | Portal API v2: политика, безопасность, экспорт/импорт YAML v2; rule-sets (список, подписка, удаление, проверка, предпросмотр с аудитом, применение, откат, manifest); каталог правил по группам, действия и маски групп и правил, здоровье каталога (`engine.AuditCatalog`); конструктор (реестры, список, предпросмотр с песочницей, прогон по журналу, сохранение, удаление); исключения |
| `JournalReader` | статистика, flows и facets, детали, тела и разговор, находки, версия исходника правила, фрагмент находки |
| `Analytics`, `Verdicts` | агрегаты, пути и примеры с фильтром приватности, keyed fingerprints, стоимость правил, разметка |
| `Health`, `Capabilities`, `Alerts` | состояние хоста (`host_kind`, `compiled_revision`, `policy_version`, `rulesets_updates_available`, `host_capabilities`, `rule_control`), capture policy, потери очереди, размер БД, TLS; доступные операции; алерты |
| `Sessions`, `TicketBroker` | вход L; билеты и сессии S |

Сервис получает context с проверенным principal (`WithPrincipal` /
`PrincipalFromContext`). Principal из JSON запрещён. Права проверяются на
сервере при каждом вызове; capability-кнопки UI не авторизация. Хост без
`inspector.WithPolicy(controller)` отвечает на операции политики `not_found`.

Хост владеет listener, отменой и drain, `data_dir`, единственным писателем
SQLite и атомарной публикацией бандла. Остановка: прекратить новые операции,
отменить задачи, дождаться писателя с дедлайном, закрыть listener и БД,
отозвать сессии S.

## Журнал и данные движка

- Записи поступают только через `journal.Sink` (`engine.EventSink`); транспортные
  поля хост передаёт через `journal.WithExchange` в контексте Emit. Обычная
  запись асинхронна (ограниченная очередь, потери видны в `dropped`),
  `AuditRequired` — синхронная долговечная.
- Из события движка журнал хранит: находки с decoded/source/output spans,
  `Shadowed`, Coverage, `Timing` (фазы и cache hit), `TotalBytes` по стадиям
  захвата до усечения, `HostRequestID` и `AttemptID`, keyed fingerprints
  (`journal.Fingerprinter`, без оригиналов), ревизию политики движка, которой
  маскировался обмен, и YAML правил этой политики (`CompiledBundle.RuleSources`).
- Неизвестная метрика — nil и `complete=false`, а не ноль.
- Оригиналы, пути находок, HTTP-путь, четыре тела и YAML-версии правил
  зашифрованы (AES-256-GCM, [journal.md](journal.md)).

## Rule-sets, конструктор и здоровье каталога

**Rule-sets.** `rulesets.upsert` и `rulesets.delete` — мутации политики
(версия `policy.db`); последний включённый rule-set удалить нельзя.
`rulesets.check` проверяет одну подписку или все включённые remote; обновление
с `auto_apply` публикуется сразу (`system:ruleset`). `rulesets.preview` — diff
доступного артефакта и `engine.AuditCatalog` каталога, который получится после
применения. `rulesets.apply` требует `expected_digest` просмотренного
артефакта; `rulesets.apply` и `rulesets.rollback` меняют артефакт, а не
документ политики, и если новый бандл не компилируется или не публикуется,
возвращают прежний артефакт. `rulesets.manifest` читает `manifest.yaml`
(с `token_env`) для подписки из UI.

**Каталог и здоровье.** `rules.catalog` отдаёт группы
(`CatalogGroup{id, title, category, ruleset_id, default_action,
effective_action, override, counts, mask_mode, mask_override, mask_counts{token,
alias, redact, alias_capable}, hits}`) и правила
(`CatalogRule{…, tier, priority, ruleset_id, custom, default_action,
effective_action, override, default_mask_mode, mask_mode, mask_modes,
alias_capable, mask_override, entity_types, has_examples, hits}`).
`rules.group_action` и `rules.action` ставят или снимают (`action: ""`)
строковое переопределение; `rules.group_mask` и `rules.mask` — то же
для режима маскирования (`mask_mode: token|alias|redact|""`); правило
отклоняет режим, которого не поддерживает (`alias` без источника псевдонима).
`rules.detail` (`rule`) — `RuleDetail`: запись каталога, группа, шаблон или
`lexicon`, флаги, граница, проверки, `mask`, наборы данных (`DatasetInfo{name,
use, arity, entries, preview}`) и словари, примеры и YAML правила.
`rules.playground` (`sample`, `endpoint_id`, `path`, `key`, до четырёх `rules`)
прогоняет текст через текущий каталог: находки с заменой в режиме своего
правила, `masked` (что получит провайдер), `restored` (восстановленный ответ) и
разбор названных правил отдельно (`shadowed`/`merged`/`type_mismatch`).
Необязательный `mask_mode: token|alias|redact` включает маскирование для
этого прогона и задаёт способ замены для правил, которые его поддерживают.
Остальные правила используют свой текущий способ замены.
`rules.health` — `engine.AuditCatalog` текущей политики по умолчанию
(`include_disabled`, `run_cost`); ожидаемые уступки уровней — в `fallbacks` и
`summary.fallback_count`, отдельно от предупреждений; `sample` — проба целиком.

**Конструктор.** `builder.meta` — реестры (виды рецептов, категории, уровни,
действия, границы, типы сущностей, проверки, флаги, наборы символов,
словари, группы, эндпоинты). `builder.preview` компилирует рецепт и
возвращает сгенерированный pattern, имена групп захвата, проверку примеров и
**песочницу** на образце: находки правила, находки каталога и конфликты
(`shadowed`, `merged`, `type_mismatch`). `builder.backtest` (read+edit+reveal)
прогоняет до 500 последних обменов журнала через текущую политику и политику с
правилом, не дольше 30 s, и отдаёт изменения срабатываний по правилам и до 50
примеров; без доступных оригиналов — `partial` с причиной. `builder.save` и
`builder.delete` — мутации политики.

**Исключения.** `exceptions.list` показывает исключения политики (`source:
policy`, `editable: true`) и исключения rule-sets (`source: ruleset`,
`ruleset_id`, только чтение). `exceptions.save` (пустой `id` — создать) и
`exceptions.delete` меняют только исключения политики.

## Приватность и reveal

Scope `read` даёт метаданные и маскированные представления журнала; `reveal` —
оригиналы, пути находок, сырые тела, фрагменты и YAML-версии правил из
журнала. С reveal нельзя получить то, чего нет в хранилище или что запрещает
capture policy. Без reveal скрыты: оригиналы, пути и `source_parts` находок,
путь обмена, **все четыре тела** (включая `sent_request`; без reveal они не
расшифровываются), `journal.rule_version`, фрагменты находок
(`journal.snippet`) и примеры аналитики. Прогон конструктора по журналу
требует read+edit+reveal.

Документ политики — конфигурация, а не данные журнала: правила конструктора
(включая примеры) и исключения (включая значения и шаблоны) видны с `read`, а
меняются с `edit`. Не храните в примерах и исключениях настоящие секреты.

Capture по умолчанию — оригиналы и тела, 128 KiB на тело, до 512 подробных
находок. `Capture.kind` — `original_request`, `sent_request`,
`received_response`, `client_response`; `stage` — `engine_input`,
`engine_output`, `provider_wire`, `upstream_received`, `client_generated`,
`client_delivered`. `provider_wire` сообщает только хост после всех
преобразований. `OriginalsOmitted`, `BodiesOmitted` и `omission_reason`
объясняют отсутствие данных. Текст отдаётся экранированным, не HTML. UI не
получает пары замен, снимки истории, ключи и bearer.

Журнал: Store возвращает метаданные по умолчанию; сервис добавляет
WithOriginals только после проверки reveal. Ошибка обслуживания журнала
отражается в HealthStatus: healthy=false и
problems[].code=journal_maintenance_error.

## Транспорт и маршруты: Portal API v2

`Operation` — стабильный ID вызова, `console.Routes` — декларативный manifest
для адаптеров (копировать перед фильтрацией). Пути относительны `base_path`
без ведущего `/`; query перечисляет все GET-поля DTO, включая `schema` и
`instance_id`. Bool — `true`/`false` (`findings=1` принимается как true). GET
без тела. Динамических сегментов в путях нет. Базовые пути:

| Поверхность | `base_path` | UI (`asset_base_path`) |
| --- | --- | --- |
| L прокси (`admin.listen`) | `/api/` | `/` |
| L/S listener плагина (`portal.listen`) | `/api/` | `/console/` |
| M (management CPA) | `/v0/management/llm-guard/` | `/v0/resource/plugins/llm-guard/console/` |

Все маршруты, кроме оговорённых, доступны на обеих поверхностях (listener и
management) с аутентификацией `session`.

| Метод и путь | Операция | Сервис | Query (кроме `schema`, `instance_id`) | Scopes |
| --- | --- | --- | --- | --- |
| `GET status` | `health.status` | `Health.Status` | — | read |
| `GET alerts` | `alerts.list` | `Alerts.Alerts` | — | read |
| `GET stats` | `journal.stats` | `JournalReader.RequestSizeStats` | — | read |
| `GET facets` | `journal.facets` | `JournalReader.Facets` | — | read |
| `GET flows` | `journal.flows` | `JournalReader.Flows` | `limit`, `cursor`, `status`, `endpoint`, `findings` | read |
| `GET flow` | `journal.flow` | `JournalReader.Flow` | `flow`, `reveal` | read |
| `GET flow-body` | `journal.body` | `JournalReader.Body` | `flow`, `reveal`, `kind`, `stage` | read |
| `GET flow-conversation` | `journal.conversation` | `JournalReader.Conversation` | `flow`, `reveal`, `kind`, `stage`, `limit`, `cursor`, `before` | read |
| `GET rule-hits` | `journal.hits` | `JournalReader.Hits` | `rule`, `limit`, `cursor`, `reveal` | read |
| `GET rule-version` | `journal.rule_version` | `JournalReader.RuleVersion` | `rule`, `revision` | read,reveal |
| `GET hit-snippet` | `journal.snippet` | `JournalReader.HitSnippet` | `flow`, `reveal`, `hit` | read,reveal |
| `GET rule-analytics` | `analytics.rule` | `Analytics.RuleAnalytics` | `rule`, `top`, `reveal` | read |
| `GET rule-report` | `analytics.report` | `Analytics.Report` | — | read |
| `GET rule-costs` | `analytics.costs` | `Analytics.Costs` | — | read |
| `GET rule-verdicts` | `verdicts.list` | `Verdicts.MarkedValues` | `rule`, `limit`, `cursor` | read |
| `PUT rule-verdicts` | `verdicts.set` | `Verdicts.SetVerdict` | `rule` | read,edit |
| `POST session` | `session.login` | `Sessions.Login` | — | аутентификация `credential` |
| `DELETE session` | `session.logout` | `Sessions.Logout` | — | read |
| `GET capabilities` | `capabilities.get` | `Capabilities.Capabilities` | — | read |
| `POST ticket` | `ticket.issue` | `TicketBroker.Issue` | — | только management, аутентификация `management` |
| `POST ticket/exchange` | `ticket.exchange` | `TicketBroker.Exchange` | — | только listener, аутентификация `ticket` |
| `POST ticket/revoke` | `ticket.revoke` | `TicketBroker.Revoke` | — | read, `session_or_management` |
| `GET policy` | `policy.get` | `PolicyService.Policy` | — | read |
| `PUT policy/security` | `policy.security_set` | `PolicyService.SetSecurity` | — | read,edit |
| `GET policy/export` | `policy.export` | `PolicyService.Export` | — | read |
| `POST policy/import` | `policy.import` | `PolicyService.Import` | — | read,edit |
| `GET rulesets` | `rulesets.list` | `PolicyService.RuleSets` | — | read |
| `POST rulesets` | `rulesets.upsert` | `PolicyService.UpsertRuleSet` | — | read,edit |
| `DELETE rulesets` | `rulesets.delete` | `PolicyService.DeleteRuleSet` | `id` | read,edit |
| `POST rulesets/check` | `rulesets.check` | `PolicyService.CheckRuleSets` | — | read,edit |
| `POST rulesets/preview` | `rulesets.preview` | `PolicyService.PreviewRuleSet` | — | read |
| `POST rulesets/apply` | `rulesets.apply` | `PolicyService.ApplyRuleSet` | — | read,edit |
| `POST rulesets/rollback` | `rulesets.rollback` | `PolicyService.RollbackRuleSet` | — | read,edit |
| `POST rulesets/manifest` | `rulesets.manifest` | `PolicyService.RuleSetManifest` | — | read |
| `GET rules` | `rules.catalog` | `PolicyService.Catalog` | — | read |
| `PUT rules/group-action` | `rules.group_action` | `PolicyService.SetGroupAction` | — | read,edit |
| `PUT rules/action` | `rules.action` | `PolicyService.SetRuleAction` | — | read,edit |
| `PUT rules/group-mask` | `rules.group_mask` | `PolicyService.SetGroupMask` | — | read,edit |
| `PUT rules/mask` | `rules.mask` | `PolicyService.SetRuleMask` | — | read,edit |
| `GET rule-detail` | `rules.detail` | `PolicyService.RuleDetail` | `rule` | read |
| `POST playground` | `rules.playground` | `PolicyService.Playground` | — | read |
| `GET rules/health` | `rules.health` | `PolicyService.RulesHealth` | `include_disabled`, `run_cost` | read |
| `GET builder/meta` | `builder.meta` | `PolicyService.BuilderMeta` | — | read |
| `GET custom-rules` | `builder.list` | `PolicyService.CustomRules` | — | read |
| `GET custom-rule` | `builder.get` | `PolicyService.CustomRule` | `id` | read |
| `POST builder/preview` | `builder.preview` | `PolicyService.PreviewCustomRule` | — | read,edit |
| `POST builder/backtest` | `builder.backtest` | `PolicyService.BacktestCustomRule` | — | read,edit,reveal |
| `PUT custom-rule` | `builder.save` | `PolicyService.SaveCustomRule` | — | read,edit |
| `DELETE custom-rule` | `builder.delete` | `PolicyService.DeleteCustomRule` | `id` | read,edit |
| `GET exceptions` | `exceptions.list` | `PolicyService.Exceptions` | — | read |
| `POST exceptions` | `exceptions.save` | `PolicyService.SaveException` | — | read,edit |
| `DELETE exceptions` | `exceptions.delete` | `PolicyService.DeleteException` | `id` | read,edit |

Пример (L прокси, ключ консоли в `$KEY`):

```bash
curl -s -H "Authorization: Bearer $KEY" \
  'http://127.0.0.1:9081/api/policy?schema=1&instance_id=local'
curl -s -X PUT -H "Authorization: Bearer $KEY" -H 'Content-Type: application/json' \
  -d '{"schema":1,"instance_id":"local","expected_version":7,"group":"people","action":"observe"}' \
  http://127.0.0.1:9081/api/rules/group-action
```

Scopes в manifest — необходимый минимум, а не обход проверок reveal, владения и
read-only. `Route.Authentication`: `session` — текущая identity модели (в M —
ключ управления CPA на каждый запрос), `credential` — вход, `management` —
выпуск билета, `ticket` — одноразовый proof, `session_or_management` — отзыв;
нулевое значение регистрацию запрещает. `Route.Surfaces`: `ticket.issue` только
на management CPA, `ticket.exchange` только на listener. В read-only
развёртывании маршруты записи не регистрируются (404); отсутствие scope на
существующем маршруте — 403. Logout доступен всегда.

`UITransportConfig{base_path, asset_base_path, model, updates, poll_interval_ms}`:
оба пути — same-origin абсолютные, с завершающим `/`, без query, `..` и схемы.
UI строит URL из bootstrap `base_path` и относительного пути manifest. Обновления
— только polling (по умолчанию 5 s, экспоненциальная задержка на временные
ошибки, пауза скрытой вкладки); SSE нет, CPA буферизует ответ. На 401 опрос
останавливается, credential стирается из памяти, показывается вход;
автоматический повтор того же ключа запрещён (IP-ban CPA).

Listener задаёт `no-store`, `no-referrer`, CSP `script-src 'self'`,
`frame-ancestors` (allowlist MC для S, иначе none), `nosniff`; входы, reveal и
мутации политики проверяют размер тела. Неудачные входы L (POST session и
Bearer) и обмены билетов S ограничены десятью проверками за фиксированную минуту
на IPv4-адрес или IPv6-префикс /64 из RemoteAddr (без зоны). После десяти неудач новые попытки, включая верный ключ,
получают 429 с Retry-After до конца окна; успешные проверки лимит не расходуют.
Карта содержит не больше 1024 ключей. При заполнении сначала удаляются истёкшие
окна, затем незаблокированные; действующие блокировки сохраняются. Если все
ключи заблокированы, новые ключи получают 429 через общее окно переполнения.
Неразбираемый RemoteAddr использует общий ключ unknown. Первая неудача
пишется в лог сразу, последующие объединяются не чаще раза в 10 секунд с
счётчиком suppressed; повторные заблокированные запросы не пишут отдельные
строки. X-Forwarded-For не учитывается: за reverse proxy клиенты делят IP
прокси, поддержка такого развёртывания не предусмотрена. Generic JSON никогда не
сериализует Credential/Bearer/Ticket.Token (`json:"-"`); их содержат только
отдельные wire-типы защищённых auth-маршрутов.

HSTS выставляют только собственный TLS listener портала и `RequireKey` для
запросов с TLS. Встраиваемый `Portal` не задаёт HSTS на маршрутах CPA.
Общий `console.ValidBrowserOrigin` допускает HTTPS origin без пути, query,
fragment и userinfo, в каноническом URL-представлении; разделители CSP запрещены.
Хост — IP-литерал (IPv6 в скобках, без зоны) либо имя из букв ASCII, цифр,
дефисов и точек без пустых меток. Порт — непустой десятичный; wildcard запрещён.
Для management origin разрешён HTTP только с литеральным loopback-IP;
`localhost` не разрешён. Origin MC и брокера требуют HTTPS.

**ABI CPA.** Для M и для выпуска/отзыва билетов S обязательна negotiated plugin
ABI schema ≥ 6: старый хост HTML-экранирует строки JSON и перекодирует числа.
При меньшей M-маршруты не регистрируются, статус — `incompatible_plugin_schema`,
L работает, вход S по билету — нет. Префикс M и issuer S —
`/v0/management/llm-guard/`.

## Вход: L, M и S

Scopes: `read`; `reveal`, `edit` — дополнения к read; `promote` — к read+edit
(сохранён в наборе прав L, ни одна операция Portal API v2 его не требует).
Пустая identity, неизвестный scope, чужой instance, истёкшая или отозванная
сессия — отказ. `CapabilitySet` — пересечение прав, установленных сервисов и
политики развёртывания.

**L — `console.LocalIdentity`.** Отдельный ключ консоли, не ключ прокси, проекта
или CPA; обязателен и на loopback; явные grants, без анонимной роли.

- Скрипты: `Authorization: Bearer <ключ>`.
- Браузер по **HTTP на loopback**: ключ только в памяти вкладки, bearer, без
  cookie; после перезагрузки страницы вход заново. HTTP вне loopback запрещён.
- Браузер по **HTTPS**: `POST session` выдаёт cookie `__Host-llmguard` (Secure,
  HttpOnly, SameSite=Strict, Path=/) на 7 дней и `X-CSRF-Token`; `GET session`
  восстанавливает вход после перезагрузки. Мутации по cookie требуют `X-CSRF-Token` (HMAC к cookie) и
  same-origin; запросы с собственным bearer cookie/CSRF не используют.
- Cookie подписана производным ключом консоли и случайным поколением менеджера
  сессий процесса. Аутентифицированный `DELETE session` (cookie с CSRF либо
  верный Bearer) меняет поколение и отзывает **все cookie-сессии** этого
  менеджера, включая скопированные cookie. Неаутентифицированный выход только
  удаляет cookie браузера; cookie без CSRF получает 403 и не отзывает сессии.
  После перезапуска, пересоздания портала или смены ключа требуется новый вход.
- Ключ консоли прокси хранится в `ca_dir/console.key` (0600) и печатается только при
  создании или смене ([configuration](../configuration.md#журнал-и-консоль)).

**M — ключ управления CPA.** Вводится в UI и по умолчанию хранится только в
памяти страницы (без URL, cookie, файлов); с отметкой «Запомнить ключ» (или
`portal.remember_login: true` у плагина) проверенный ключ остаётся в
`localStorage` до выхода или ответа 401/403. CPA проверяет его на каждом management-запросе;
плагин получает principal от хоста (`portal.CPA.Management`, субъект
`cpa-management`). Logout стирает ключ из памяти. Scopes портала сужают UI, но
не полномочия полного ключа CPA вне портала. CORS этих маршрутов принадлежит
CPA. Читать хранилище MC (`cli-proxy-auth`) запрещено.

**S — `portal.Broker` (`TicketBroker` и `IdentityProvider`).** MC выпускает
одноразовый билет через management CPA (`ticket.issue`, TTL 60 s), страница
портала на отдельном HTTPS-origin listener обменивает его на ограниченную
сессию (`ticket.exchange`, `ScopedSessionTTL` 15 мин, только memory bearer,
Origin привязан). Делегируемые scopes — `portal.scopes` (по умолчанию `read`).
Протокол, продление и отзыв — [session-s.md](session-s.md).

## Точки сборки

| Модель | Хост | Сборка | Маршруты |
| --- | --- | --- | --- |
| L | прокси (`cmd/llm-guard/console.go`, `consolePortal`) | `policyctl.Open` (`host_kind=mitmproxy`) → `inspector.NewServices(instance, "mitmproxy", reader, status, WithPolicy(ctl), WithAnalytics, WithAlerts, WithTransport)` → `portal.New(portal.Config{Local: console.LocalIdentity{…}, Model: L})` | `admin.listen` (по умолчанию `127.0.0.1:9081`): UI `/`, API `/api/`, в публичном режиме `/ca.pem` |
| L | плагин CPA (`plugins/cliproxy/internal/guard/portal.go`) | `policyctl.Open` (`host_kind=cliproxy`) → `inspector.NewServices` → `portal.New(Model: L)` → `portal.NewListener` | `portal.listen`: UI `/console/`, API `/api/`; ключ из `portal.key_env` (≥ 32 байт) |
| M | плагин CPA | `portal.New(Model: M)` → `Portal.CPA(abiSchema)`; хост регистрирует `CPA.ManagementRoutes()` и `CPA.ResourceRoutes()` | `/v0/management/llm-guard/…`, ассеты `/v0/resource/plugins/llm-guard/console/…` |
| S | плагин CPA + патч MC | `portal.NewBroker` + `portal.New(Model: S, Broker)` на listener; issuer — на management | listener HTTPS `portal.listener_url` (UI `/console/`, API `/api/`); MC — меню «LLM Guard · Scoped» |

Прокси и плагин собирают один и тот же control plane: `policy.db` (схема v2),
кеш rule-sets и `CompiledBundle` устроены одинаково, различается только
`HostCapabilities` (прокси — `mitmproxy` с поддержкой `on_unsupported`,
`file_operations`, `telemetry`; плагин — `cliproxy`, где эти опции
фиксированы). Плагин может заменить сервисы через
`guard.Options.Console`. Регистрацию M/S подтверждает хост (патч CPA 0008,
`host_confirmed`) или самопроверка (`self_checked`) —
[docs/plugins/cliproxy.md](../plugins/cliproxy.md).

## Ограничения

- **Bearer S** — секрет до отзыва или истечения (15 мин), в том числе для
  HTTP-клиента без Origin; Origin binding ограничивает только браузер.
- **M** — полномочия общего ключа CPA: аудит удостоверяет ключ, а не человека.
- **Нет SSE**: обновления только polling.
- **Старые записи и старый policy.db.** Журнал schema 2 не открывается (явная
  очистка `journal-maintain --action clear-legacy`); `policy.db` v1 (таблица
  `policy_revisions`) не мигрируется и возвращает ошибку при открытии; фрагмент
  без декодированных координат — 404 `snippet_unavailable`.
- **Версия и ревизия.** `policy_version` в статусе и `expected_version` мутаций —
  целая версия `policy.db`; ревизия в записях журнала и `compiled_revision` —
  строковая ревизия скомпилированной политики движка. Они не взаимозаменяемы
  ([контракт движка, «Две ревизии»](../engine/contract.md#две-ревизии)).
- **Холодный старт без сети** невозможен без проверенного кеша rule-sets:
  fail-closed без запасного каталога.
- **Самопроверка регистрации** на стоковом CPA проверяет группы маршрутов, а не
  каждую регистрацию; полное подтверждение даёт только патч 0008.
- **Выгрузка `.so`** при активной работе запрещена: замена — через quiesce и
  drain.

## Проверки

В `console/`: `gofmt -l . && go vet ./... && go test ./...`. Контрактные тесты
(`contract_test.go`, `review_contract_test.go`) проверяют точную и уникальную
маршрутизацию manifest, перенос query-параметров, наличие методов сервисов,
fail-closed заглушек, отсутствие credentials в generic JSON и CAS мутаций;
`policyctl`, `policystore` и `ruleset` покрыты своими тестами (fail-closed
старт, публикация, явное переопределение группы vs wildcard-потолок, отказ на
v1 `policy.db`, подпись, кеш, токен). Браузерные проверки —
[browser-tests.md](browser-tests.md).
