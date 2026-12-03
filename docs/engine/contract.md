# Контракт движка

Модуль `github.com/andreeyka/llm-guard/engine`, Go 1.26.0. Документ описывает
**текущий** API и обязателен для хостов (прокси, плагин CPA, консоль).

## Версии

- **Версия модуля** — тег `engine/vX.Y.Z`. Первый выпуск — `engine/v0.1.0`:
  поверхность ещё развивается, в v0 возможны ломающие изменения.
- **Версия схемы событий** — `EventSchema = 1`, поле `Event.Schema`. Это версия
  формы событий для приёмников, а не модуля: тег v0.x не означает schema 0, и
  schema 1 не требует модуля v1.
- **Версия файла правил** — `version: 4` в YAML (`rules.Version`), см.
  [«Схема правил v4»](#схема-правил-v4). Другие версии не загружаются
  (`invalid_version`): совместимости с v2/v3 нет.

## Пакеты

| Пакет | Назначение |
|---|---|
| `engine` | путь данных: политика, обмен, поток, история, события, Evaluate, реестр эндпоинтов, аудит каталога (`AuditCatalog`), выбор политики по маршруту (`PolicyRouter`) |
| `engine/rules` | модель исходников правил для control и инструментов: эталонный каталог, YAML-модель схемы v4, словари, наборы данных, маскирование правил, слои, control-снимок `Set` |
| `engine/internal/…` | ядро (`alias`, `builtin`, `catalog`, `detect`, `domain`, `geocoord`, `maskcore`, `payload`, `placeholder`, `protocol`, `ruleset`, `state`); из других модулей импортировать нельзя |

Сторонние зависимости — только `gopkg.in/yaml.v3`, `golang.org/x/net`,
`golang.org/x/text`; cgo нет. `net/http` приходит транзитивно через
`x/net/publicsuffix`, транспортного поведения у движка нет. Чистоту проверяет
`scripts/check-engine-module.sh`.

Детектор, обходчики форматов, маркеры и бюджет доступны только через `engine`.
Поэтому любой путь к данным проходит лимиты, Coverage и fail-closed.

## Жизненный цикл

```text
Compile(PolicySpec) → *Policy            неизменяемая политика, Revision
New(Policy, Options, Dependencies)       движок; кеш принадлежит ему
  Reload(Policy)                         меняет только будущие обмены
  Status(), Close()
  Begin(BeginRequest) → Exchange         закрепляет ревизию до чтения тела
    BindBackend(backend)                 один раз; см. «История»
    BindAttempt(attempt)                 один раз, до Finish
    Mask(Document) → RequestResult       ровно один раз
    Verify(Document), Body(), Digest()
    Restore(ResponseInfo, body)          буферный ответ
    | StartStream(ResponseInfo) → Stream
        Push(chunk)… Finish(StreamEnd)
    Finish(Delivery) → Completion        всегда; идемпотентен
  Evaluate(Policy, EvaluationRequest)    изолированные операции портала
```

- `Begin` требует доверенные `Scope.Tenant` и `Scope.Client`, `Format`,
  `Operation` и `EndpointID`. `Document.Format/Operation` в Mask сверяются с
  Begin (`format_mismatch`, `operation_mismatch`), а `Document.MediaType` задаёт
  кодировку для форматов с несколькими wire-кодировками (для `otlp-*` —
  `application/json` или пусто для JSON и `application/x-protobuf` для бинарного
  OTLP v1 Protobuf; несовместимый `MediaType` даёт `invalid_input`).
- После Mask вызывается либо `Restore`, либо `StartStream`/`Push`/`Stream.Finish`.
  Повторный Mask — терминальный `invalid_state`: обмен больше не отдаёт Body и
  Digest, Verify/Restore/StartStream отказывают, Finish выполняет очистку.
- `Body()` — независимая копия результата; `Digest()` — SHA-256 тела.
  `Verify(ctx, Document)` сверяет формат, операцию, `MediaType` и digest (сравнение
  constant-time). Digest не аутентификация и не заменяет доверенный Scope,
  привязку Backend и владение исполнителем.
- `Exchange.Finish` не выдаёт байтов: сообщает доставку, публикует или продлевает
  историю, выполняет очистку. Незавершённый поток закрывается без вывода и без
  публикации. После Finish `Body()` возвращает nil.
- `Close` идемпотентен: останавливает приём, сбрасывает кеш; начатые обмены
  доживают без кеша. Host-owned зависимости Close не закрывает.
- `New`/`Reload` отказывают, если зависимости не обслуживают политику: mask без
  `Keys`, `AuditRequired` без `Events`, кеш без положительного TTL.

## Действия

Нулевые значения безопасны. Неизвестные действия хост обязан трактовать как отказ.

| Направление | Действие | Правило |
|---|---|---|
| Запрос | `Reject` = 0 | не отправлять байты |
| Запрос | `ForwardProtected` | Coverage.Complete, nil Fault; отправить ровно `Body` |
| Запрос | `ForwardObserved` | только при явном `ObserveMode` и успешной проверке; защиты не обещает, `FieldsProtected` = 0 |
| Ответ | `Abort` = 0 | не отдавать байты, завершить транспорт |
| Ответ | `Deliver` | отдать результат; Fault nil |
| Поток | `Hold` | пустой вывод, ждать следующий chunk |
| Ответ/поток | `PassUpstream` | отдать ровно возвращённые байты апстрима; `Partial` = true; Fault может быть диагностическим |

`ForwardObserved` — осознанный режим наблюдения, а не fail-open: при любой ошибке
запроса остаётся `Reject`. `ForwardUnprotected` в движке нет.

## Политика

`PolicySpec` копируется и проверяется `Compile`:

| Поле | Смысл |
|---|---|
| `RevisionSalt []byte` | необязательная соль экземпляра, только для хеша Revision; nil и пустой срез сохраняют прежнюю ревизию байт в байт |
| `Layers []Layer` | YAML-слои поверх базового каталога `Builtins`, в порядке применения; `Layer.Name` обязателен (это File в диагностике) |
| `Builtins fs.FS` | базовый каталог под слоями. nil — эталонный каталог модуля (`rules.FS`); свой fs.FS — изолированный каталог, в том числе пустой (`fstest.MapFS{}`): тогда все правила приходят слоями rule-sets и консоли, правило-заглушка не нужно |
| `IgnoreExceptions bool` | true — компиляция без исключений каталога для превью без права видеть исключения; false сохраняет прежнее поведение |
| `Mode` | `MaskMode` — каждое правило маскирует по своему `mask` (маркер, псевдоним или вымарывание); `RedactMode` и `ObserveMode` — аварийные режимы шлюза для всех правил сразу |
| `Failure` | `ObserveStrict` (по умолчанию observe best-effort), `AuditRequired` |
| `Budget` | см. «Бюджет»; нулевые и неполные бюджеты отклоняются |
| `Capture` | см. «События и захват» |
| `ProviderCredentials` | `allow` (пусто) или `block`; см. «Запрос» |

Compile никогда не читает рабочий каталог и не скачивает правила: загрузку,
проверку подписи и кеш rule-sets выполняет хост (`console/ruleset`), а движок
получает готовые YAML-слои. Имя `rules.ConsoleFile` зарезервировано: слой с
этим именем допустим только последним в `Layers` (иначе `invalid_policy`);
`policyctl` его не использует, его слой правил консоли — `console-custom.yaml`.
Проверка примеров
при `Compile(ctx, spec)` учитывает отмену и дедлайн контекста перед каждым
правилом и примером; отмена возвращает код контекста, а не `invalid_policy`.
`Policy.Revision()` — SHA-256 правил по порядку, исключений и **всех** настроек
политики (Mode, Failure, Budget, Capture, ProviderCredentials, IgnoreExceptions) и наборы данных, с добавлением непустой RevisionSalt. Это
ревизия политики данных. Ревизия документа политики консоли — целое число
`policy.db`, см. «Две ревизии». `Policy.Mode()` — режим; `Policy.Costs()` — выборочная
стоимость правил этой политики (`RuleCosts`: только ID правил и измерения).

`RevisionSalt` добавляется в Bound только при ненулевой длине. Соль не хранится
в Policy, не возвращается в событиях/диагностике и не влияет на маскирование,
исключения или Evaluate. Хост отвечает за её случайность, секретность и
стабильное хранение; без соли ревизия может служить оракулом перебора скрытого
содержимого. Изменение соли меняет ревизию, но не поведение политики.
Непустая соль задаёт формат `s1-<sha256>`: префикс позволяет хостам отличать
солёные ревизии от старых. Пустая соль сохраняет формат без префикса.

`IgnoreExceptions=true` удаляет исключения всех слоёв (rule-sets и слой
консоли) после загрузки, до проверки примеров и
построения детектора. Это распространяется и на `EvaluateEditor`; ревизия
отличается даже при пустом списке исключений. Ошибки разбора слоёв по-прежнему
возвращаются из `Compile`.

Observe-правила по умолчанию best-effort: сбой observe-прохода (бюджет, ошибка)
не отменяет готового маскирования, запрос проходит с `Coverage.ObserveSkipped=1`
и `Coverage.Reason="observe_skipped: <код>"`. `ObserveStrict=true` отклоняет такой
запрос (`observe_failed`). Отмена контекста запроса отклоняет всегда.

## Схема правил v4

Файл правил (`rules.Document`) — `version`, необязательные `wordlists`,
`datasets` и `rules`. Слой rule-set (YAML-набор, рендер `console/ruleset.ToEngineLayerYAML`) и
слой консоли — такие же документы `version: 4`; слой проекта и слой консоли
могут ещё содержать `groups` (ниже).

```yaml
version: 4
wordlists:
  test_hosts: [localhost, example.invalid]
datasets:
  towns:
    arity: 6                      # форм у каждой записи: 1 — неизменяемый пул
    templates: {f_a: [а, ы, е, у, ой, е], m_0: ['', а, у, '', ом, е]}
    entries:
      - {stem: Москв, template: f_a}
      - {template: m_0, stems: [Омск, Томск]}
      - {forms: [Нижний Новгород, Нижнего Новгорода, Нижнему Новгороду, Нижний Новгород, Нижним Новгородом, Нижнем Новгороде]}
      - {forms: [Сочи]}           # одна форма — для всех позиций
    guess: [m_0]                  # шаблоны для значения не из таблицы, по окончанию
    slot_hints: {из: 1, в: 5}     # слово перед значением выбирает позицию среди равных форм
rules:
  - id: acme_api_key
    title: Ключ API Acme
    group: cloud-ai-keys          # семейство правил; консоль переключает его целиком
    category: SECRETS
    action: enforce
    tier: vendor                  # structured | vendor | contextual | generic; пусто — выводится
    priority: 10                  # -1000…1000, решает внутри уровня
    merge: none                   # auto (пусто) | none
    pattern: 'acme_[A-Za-z0-9]{32}'
    boundary: word
    allowlist: [$test_hosts]      # ссылка на словарь
    layout: {value: $match, parts: [{hide: {capture: $value, type: secret}}]}
    mask: {mode: redact}          # token (пусто) | alias | redact
    examples: {match: ['key=acme_0123456789abcdef0123456789abcdef'], skip: ['acme_short']}
  - id: town
    category: PII
    action: enforce
    lexicon: towns                # вместо pattern: все формы набора без учёта регистра
    boundary: identifier
    layout: {value: $match, parts: [{hide: {capture: $value, type: city}}]}
    mask: {mode: alias, pool: town_aliases}
```

| Поле | Смысл |
|---|---|
| `group` | семейство правил (`[a-z0-9_-]`), например `cloud-ai-keys`. Rule-set описывает группы в `groups[]` (`title`, `category` `SECRETS`/`PII`/`MIXED`, `default_action`); консоль показывает каталог по группам и меняет действие и режим маскирования группы одним переключателем |
| `tier` | грубый класс приоритета при перекрытии: `structured` (400) > `vendor` (300) > `contextual` (200) > `generic` (100). Пустой уровень выводится из формы правила (`Rule.EffectiveTier`): `layout.format` или `field` — `structured`; `specificity: explicit-context` или `keywords` — `contextual`; иначе `vendor` |
| `priority` | целое от `rules.MinPriority` (−1000) до `rules.MaxPriority` (1000), по умолчанию 0; решает внутри одного уровня, больше — сильнее |
| `merge` | `auto` (пусто — то же): перекрывающиеся находки объединяются в один span, если оба правила это разрешают и совпадают уровень, категория и тип сущности. `none`: никогда не объединять, находка старшего правила сохраняет точный span |
| `wordlists` | именованные списки слов документа (`name: [слова]`, имя `[a-z0-9_-]{1,64}`). Правило ссылается на список записью `$name` в `context_dampeners`, `negative_keywords`, `banlist`, `stopwords` и `allowlist`; при загрузке ссылка заменяется словами (`rules.ExpandWordlists`). Список не может ссылаться на другой список; ссылка на неизвестный список — `unknown_wordlist`. Поздний слой может добавить списки или переопределить список: все правила любого слоя, которые на него ссылаются, читают новые слова |
| `datasets` | именованные таблицы записей по `arity` форм (`rules.Dataset`). Запись — `stem` + `template`, `stems` + `template` (каждая основа — своя запись) или явные `forms`. Шаблоны разворачиваются один раз при загрузке YAML; движок не знает грамматики. `guess` — шаблоны для значения не из таблицы, `slot_hints` — слово перед значением выбирает позицию среди равных форм, `case_variants` и `translit` — у пула: регистрировать варианты регистра и писать замену латиницей для латинского исходника. Ошибка — `invalid_dataset`, ссылка на неизвестный набор — `unknown_dataset`. Поздний слой переопределяет набор целиком |
| `lexicon` | вместо `pattern`: правило ищет все формы набора автоматом Ахо–Корасик без учёта регистра, самую длинную слева, в пределах `boundary`. Находка несёт запись и позицию формы (`Lexeme`), маскирование их не ищет повторно. Нельзя вместе с `flags`, `context`, `field`, `layout.format` и `opaque_tokens` |
| `not_preceded_by` | регулярное выражение: совпадение отбрасывается, если выражение совпадает с текстом своей строки прямо перед ним (не дальше 256 байт), например присваивание пароля перед значением |
| `mask` | как правило заменяет найденное (`rules.MaskSpec`). `mode`: `token` (по умолчанию) — обратимый маркер `[dlp:…]`; `alias` — обратимое правдоподобное значение того же вида; `redact` — необратимое имя типа (`[SECRET]`, нули для структуры), пара не сохраняется. Источник псевдонима: `pool: <набор>` (запись пула той же формы, что исходник; `source: <набор>` — где искать формы значения, найденного не через `lexicon`) или `generator: <id>` с `params` (реестр: `username`, `domain`, `email`, `ipv4`, `ipv6`, `uri`, `phone`, `timezone`, `coordinates`, `bbox`; параметр `domain_suffix` у `domain`, `email`, `uri`). `types: {<тип>: {generator|pool…}}` задаёт источник по типу для правил с несколькими компонентами. `mode: alias` без источника — `invalid_mask`; структуру (`field.structure`) нельзя маскировать маркером. Источник без `mode: alias` лишь разрешает псевдоним — консоль включает его |
| `groups` (слой) | `- {id, action?, mask_mode?, expires?}` — действие и/или режим маскирования всех правил группы. Запись правила того же слоя с `action`/`mask`/`mask_mode` сильнее группы; `mask_mode: alias` достаётся только правилам с источником псевдонима. `expires` — только в слое консоли (`Catalog.GroupExpires`), с `action` только `disabled`/`observe` |
| `mask_mode` (запись слоя) | `- {id, override: true, mask_mode: token\|alias\|redact, expires?}` меняет только режим, сохраняя источники. `rules.Set.ConfiguredMask` хранит режим под слоем консоли для правил, чей режим консоль изменила (правилом или группой), как `Configured` для действий |

Остальные поля правила (`scope`, `field`, `pattern`, `flags`, `boundary`,
`layout`, `context`, `specificity`, `keywords`, `min_length`, `min_entropy`,
`max_input_runes`, `checks`, `examples`, `title`, `description`, `tags`) не
изменились; их описание — [configuration, «Схема правил»](../configuration.md#схема-правил-v3).
Неизвестные поля правила, в том числе прежний `origin`, отклоняются.

**Разрешение перекрытий детерминировано** и не зависит ни от порядка правил в
YAML, ни от порядка слоёв (`engine/internal/detect/resolve.go`). Кандидаты
упорядочены строго и полностью:

1. выше ранг уровня (`tier`);
2. выше `priority`;
3. `SECRETS` раньше `PII`;
4. длиннее span;
5. меньше ID правила (затем начало span и тип).

На одинаковом span в пределах одного уровня и приоритета побеждает правило с
явным контекстом (`specificity: explicit-context`). Перекрывающиеся находки
объединяются по правилу `merge` (выше). Два правила с одинаковым ID в разных
слоях — `duplicate_rule`, кроме патча `override: true` формата прежних
слоёв.

## Аудит каталога

`engine.AuditCatalog(ctx, *Policy, AuditOptions) (AuditReport, error)`
исследует, как правила скомпилированной политики взаимодействуют: каждое
правило прогоняется отдельно и в составе полного каталога на своих примерах,
встроенном корпусе проб и `AuditOptions.ExtraProbes` — никогда не на трафике.

| `AuditOptions` | Смысл |
|---|---|
| `IncludeDisabled` | проверять выключенные правила как включённые: какие конфликты они принесут |
| `ExtraProbes []string` | дополнительные тексты к корпусу проб |
| `RunCostBench` | замерить стоимость каждого правила на синтетическом тексте (`Costs`: `ns`, `ns_per_kib`, `candidates`) |

`AuditReport` содержит счётчики правил по действиям, `dead_rules` (правило не
компилируется, не выигрывает ни одного своего примера или все его значения
перекрыты), `shadowed` (значения, которые правило находит само, но отдаёт
другому; `same_type`, `same_category`, `observe`), `conflicts` с видами
`type_mismatch`, `category_mismatch`, `partial_overlap`, `duplicate_pattern`,
`example_failures` (пример не выполняется в полном каталоге),
`missing_metadata`, `fallbacks` и `summary{critical_count, warning_count, fallback_count}`. Критичны мёртвые
правила, падающие примеры и `duplicate_pattern` с полностью одинаковой
детекцией; остальное — предупреждения. Ожидаемый откат по уровням — значение,
которое правило отдаёт правилу той же категории и более высокого уровня
(например `generic_api_key` — правилу поставщика), — не предупреждение: оно
идёт в `fallbacks` и `fallback_count`, а правило, проигрывающее только так, не
считается мёртвым. `AuditReport.Summarize()` пересчитывает `summary` по
спискам — хост вызывает её, если отфильтровал отчёт. `AuditReport.HasCritical()` — есть ли
критичная проблема.

Пользователи: `llm-guard rules audit` (`-strict` — код выхода 1 при критичной
проблеме), операция консоли `rules.health` (`GET rules/health`) и предпросмотр
обновления rule-set (`rulesets.preview`), который аудирует каталог с
обновлением до его применения.

## Маршрутизация политик

`engine.PolicyRouter` выбирает политику обмена. Он неизменяем и безопасен для
конкурентного использования; чтобы поменять маршруты, хост публикует новый
роутер.

```go
router, err := engine.NewPolicyRouter(defaultPolicy, []engine.RouteEntry{
    {ID: "gpt-observe", Match: engine.RouteMatcher{Models: []string{"gpt-*"}}, Policy: observePolicy},
})
pol, routeID := router.Select(engine.RouteContext{EndpointID: "openai-chat", Model: "gpt-5"})
```

- `RouteContext{EndpointID, Host, Provider, Model, Operation, Caller}` — что
  хост знает об обмене; любое поле может быть пустым.
- `RouteMatcher{Endpoints, Hosts, Providers, Models, Operations, Callers}` —
  списки шаблонов без учёта регистра, `*` — любая последовательность символов.
  Пустой список подходит к любому значению; каждый непустой список должен
  совпасть со своим полем.
- `Select` возвращает политику **первого** подходящего маршрута в порядке
  `routes` и его ID, иначе политику по умолчанию и `""`. nil-роутер ничего не
  выбирает. `Default()` и `Routes()` (копия в порядке приоритета) — для статуса.
- `NewPolicyRouter` проверяет уникальность и непустоту ID, непустые шаблоны и
  скомпилированную политику каждого маршрута; ошибка — `invalid_policy` с
  диагностикой `invalid_route`.

Control plane `console/policyctl` строит из включённых маршрутных политик
`policy.db` по одной скомпилированной политике на маршрут, упорядочивает их по
убыванию `priority` и публикует роутер вместе с политикой по умолчанию.
Хосты заполняют то, что знают: прокси — `EndpointID`, `Host`, `Operation`;
плагин CLIProxyAPI — `EndpointID`, `Provider` (исходный формат), `Model`,
`Operation`, `Caller` (область API-ключа клиента).

## Бюджет

Учёт один: measured с быстрым matcher. Масштабируются только `Candidates` и
`ScanBytes`: `min(HardCap, Base + PerKiB·ceil(decodedBytes/1024))`, арифметика с
насыщением. Остальные лимиты абсолютные и положительные. `ScanBytes` включает
работу verifier, отдельного VerificationBytes нет. Лимиты действуют на весь
запрос, а не на поле. `MaxBodyBytes` проверяется до захвата и разбора тела:
при `body_limit` событие содержит только размер, без тела. Этот отказ имеет
приоритет перед несовпадением формата или операции. Отмена и терминальное
состояние проверяются ещё раньше и не захватывают тело.

`engine.DefaultBudget()` — единственный источник значений по умолчанию. Хост
начинает с него и переопределяет поля. Правила «ноль = по умолчанию» нет:
Compile отклоняет нулевой лимит, поэтому конфигурация без бюджета остаётся
fail-closed. Таблицу ниже сверяет с `DefaultBudget()` тест
`TestContractDefaultBudget` (engine/contract_test.go):

<!-- defaults:begin -->
| Поле | Значение по умолчанию |
|---|---|
| ScanBytes | base 4 MiB, per_kib 64 KiB, hard_cap 256 MiB |
| Candidates | base 8192, per_kib 256, hard_cap 512 Ki |
| InputMarkers | 4096 |
| ItemHashBytes | 64 MiB |
| FieldHashBytes | 64 MiB |
| NewTextBytes | 64 MiB |
| Occurrences | 256 Ki |
| OutputBytes | 64 MiB |
| MaxBodyBytes | 32 MiB |
| MaxPendingStreamBytes | 4 MiB |
| MaxPendingFrames | 8192 |
| MaskTimeout | 0 |
| StreamIdleTimeout | 0 |
<!-- defaults:end -->

Ki/KiB/MiB — степени 1024. Ноль у таймаутов — дедлайн не добавляется.
`InputMarkers` — маркеры во входе, не токены модели; `OutputBytes` — пиковый
размер вывода. Абсолютные лимиты — независимые потолки работы, а не обещание,
что любое тело меньше `MaxBodyBytes` уложится во все счётчики. Попадание кеша
списывает фактическую работу хеширования и вывода и воспроизводимые логические
расходы, но не несостоявшийся физический скан.

Context-дедлайны кооперативны: regexp посреди вызова не прерывается.
`MaskTimeout` покрывает весь вызов Mask, включая fingerprint-callback, захват и
событие; отменённый или истёкший контекст после callback даёт Reject
(`canceled`/`deadline_exceeded`), даже если маскирование успело завершиться.

## Запрос

### Операции и эндпоинты

`Operation`: `generate`, `count_tokens`, `complete`, `embed`, `store`
(`Operation.Valid`). Маскирование у всех операций одинаковое — по реестру
формата. Восстанавливается только `generate`; ответы остальных доставляются как
есть, проверка восстановимости потока (`unsupported_stream`) — тоже только для
`generate`.

`EndpointID` — имя в **том же пространстве имён, что `scope.endpoints`
YAML-правил**: 1–128 байт печатного ASCII без пробелов и `*`, иначе отказ в Begin
и Evaluate. Движок использует его как контекст поля для правил со scope и для
изоляции кеша; маршрутизации не делает и из payload его не читает.

- Хост со своей таблицей маршрутов (прокси, `endpoints`) передаёт ID записи
  таблицы, а для принятых запросов вне таблицы — `engine.CompatibleEndpoint`
  (`compatible`).
- Хост без таблицы (плагин CPA) берёт ID из реестра `engine.Endpoints()` /
  `engine.DefaultEndpoint(format, operation, streaming)`:

| Format | Operation | Streaming | EndpointID |
|---|---|---|---|
| openai-chat | generate | любой | `openai-chat` |
| openai-responses | generate | любой | `openai-responses` |
| claude | generate | любой | `anthropic-messages` |
| gemini | generate | нет / да | `gemini-generate` / `gemini-stream` |
| любой | другая операция | — | `compatible` |

ID реестра совпадают со встроенной таблицей прокси, поэтому
`scope.endpoints: [anthropic-messages]` выбирает один и тот же трафик в прокси и
в CPA.

### Реестр форматов и Coverage

Четыре модельных формата описаны закрытыми формами (`shape`) в
`engine/internal/protocol/registry.go`, общими для HTTP и WebSocket. Пятый
формат — `json` (`engine.JSON`): произвольный JSON-объект или JSON-массив без
протокола модели (телеметрия, облачные задачи); правила читают каждое строковое
значение на любой глубине (ключи не читаются), примитивы в корне отклоняются, а
операции с восстановлением (`generate`, `complete`) запрещены. Форматы
`otlp-logs` (`engine.OTLPLogs`), `otlp-metrics` (`engine.OTLPMetrics`) и
`otlp-traces` (`engine.OTLPTraces`) описывают экспорт OpenTelemetry v1 без
восстановления (`store`) и принимают либо JSON-объект (`application/json`),
либо бинарный OTLP v1 Protobuf (`Document.MediaType: "application/x-protobuf"`).
Обходчик Protobuf реализован без сторонних зависимостей, формирует канонические
`protojson`-пути (совпадающие с OTLP JSON для `scope.paths`), ограничивает
вложенность (`64`), сохраняет неизвестные скалярные поля (wire types `0`, `1`,
`5`) и действует fail-closed: неизвестные length-delimited поля (wire type `2`),
непустой `AnyValue.bytes_value` и находки в неизменяемых строках (`KeyValue.key`,
`schema_url`, `EntityRef`) отклоняются с `unsupported_input`, а битый wire
format, невалидный UTF-8, неподдерживаемые wire types (`3`, `4`, `6`, `7`) и
некорректная длина `trace_id`/`span_id` — с `invalid_input` (`invalid_protobuf`).
Формы модельных форматов задают виды членов запросов, сообщений, частей, элементов Responses и
настроек Gemini. Каждый член выбирается ровно одним обработчиком:

- **текст** — строка, содержимое (строка или список частей), аргументы
  (JSON-объект либо JSON в строке); правила читают текст и структуры координат;
- **идентификатор** — непустой токен из ASCII-букв, цифр и `._:-/` до 256 байт,
  иначе отказ; ссылки читаются правилами, находка даёт отказ, а не замену;
- **scalar** — только число, флаг или `null` (`temperature`, `max_tokens`,
  `stream` и другие числовые/булевы опции);
- **token** — рекурсивно только такие токены, числа, флаги и `null`; ключи
  объектов тоже должны быть токенами (`model`, `reasoning`, `tool_choice`,
  `safetySettings` и другие перечисления или структурные опции); все ключи и
  строковые листья читаются правилами, находка даёт отказ;
- **option-string** — строка без ограничения на символы токена; читается
  правилами, находка даёт отказ. Используется, например, для имён говорящих
  и голосов Gemini TTS (пробелы допустимы);
- **вложенная форма / список форм** — объект или список объектов, которые
  проверяются и читаются по своим формам; `null` означает отсутствие значения;
- **opaque** — медиа или подпись, которые не читаются и не переписываются;
- **учётные данные провайдера** (`provider_credential`, реестр
  `providerCredentials`) — значение для самого провайдера: Claude
  `mcp_servers[].authorization_token`; Responses `tools[type=mcp].authorization`
  и `.headers.*`; Gemini/Vertex `…apiKeyConfig.apiKeyString`. Не читается и не
  переписывается; в захваченных телах заменяется на `"[provider_credential]"`.
  `ProviderCredentials: block` отказывает с кодом `provider_credential`.
  Вложенные Gemini-запросы `generateContentRequest`, `generate_content_request`
  и элементы `requests` наследуют тот же реестр, включая дальнейшее вложение.
  `RedactProviderCredentials(format, body)` использует эти же пути.

Каждый строковый лист и ключ объекта формы читается правилами, кроме явно
объявленных opaque-значений и учётных данных провайдера. Текстовые члены можно
маскировать, а находка в синтаксисе, опциях и идентификаторах даёт отказ
`unsupported_input`: переписывание изменило бы смысл запроса. Проверка
допустимых символов token дополняет чтение правилами, а не заменяет его.
Неизменяемые значения (опции, токены, идентификаторы и URL-ссылки) читаются
только правилами с применимостью к таким значениям. По умолчанию она включена
для категории `SECRETS` и выключена для остальных категорий. Поле каталога
`scope.immutable: true|false` явно переопределяет это умолчание для любого
правила; отсутствие поля сохраняет умолчание категории. Это дополнительный
фильтр, не отменяющий `scope.endpoints/paths/exclude_paths`.
Текстовые значения по-прежнему читаются всеми применимыми правилами и маскируются.
Остаточный риск: PII внутри идентификаторов, URL-ссылок и строковых опций
(например, имён говорящих Gemini speaker и voiceName) по умолчанию не выявляется;
для нужного правила можно включить `scope.immutable: true`, принимая риск
ложных отказов на доменах, путях и числовых частях идентификаторов провайдеров.
Применимость входит в ключ кэша полей, включая наблюдающие правила.
Встроенное смешанное правило `uri_components` явно задаёт
`scope.immutable: false`: оно размечает также несекретные домены и пути.
Пароли и секретные query-параметры в ссылках проверяются существующими
`basic_auth_url`, `oauth_query_secret` и правилами API-ключей; новое узкое
`url_query_signature` читает только значение query-параметра `sig` (от 12 символов, со смешанными
символами и энтропией не менее 3,5 бит/символ).
В тексте сохраняется прежняя разметка URI, дополнительно маскируется `sig`.
Другие встроенные правила не исключены.

Необъявленный член формы читается целиком: ключи, строки и структуры
`GeoPoint`/`GeoBox`, на любой глубине. Например, читаются Chat `messages[].name`,
Claude `citations[].cited_text`, Responses `results[].name` и Gemini
`toolConfig.retrievalConfig.latLng`. Непрозрачность действует только в явно объявленной позицией формы строке:
например, подпись Claude thinking, Gemini thoughtSignature, encrypted_content
в Responses reasoning/compaction и в результатах веб-поиска Claude. Такие же
имена в необъявленных членах читаются обычным образом. Медиа-контейнеры имеют
вложенные формы: filename читается, бинарные data/file_data и data:-URL
непрозрачны только при корректном алфавите и длине base64/base64url
(без пробелов, с необязательным padding). В data:-URL требуется `;base64`.
Некорректная кодировка в opaque-позициях и небазовые data:-URL
отклоняются с `unsupported_input` как нарушение формата;
прочие URL также проверяются правилами для неизменяемых значений.
Инструменты всех четырёх форматов также используют закрытые формы: имена
функций и дискриминаторы — неизменяемые токены, MCP server_url — неизменяемая
URL-ссылка. Gemini retrieval.externalApi.endpoint (также external_api)
проверяется как неизменяемая URL-ссылка; описания и необъявленные члены читаются
как текст. Неизвестный
тип инструмента и неизвестный член Gemini tools читаются целиком с исключением
учётных данных из того же реестра providerCredentials; сами по себе они не
вызывают отказ. Это исключение из отказа на неизвестный тип части сообщения.
Исключение учётных данных действует только в объявленных реестром позициях
запроса; разговорные additional_tools такого исключения не наследуют.

Вид **schema** рекурсивно обходит JSON Schema. Все ключи, включая имена
свойств и определений, и значения синтаксических ключевых слов (type, format,
$ref, pattern, required и другие из schemaKeywords) неизменяемы и проверяются
правилами с применимостью scope.immutable. Числовые и булевы ключевые слова
проверяются как scalar, type/format/contentEncoding/contentMediaType — как token.
Строка вместо схемы отклоняется; исключение — массив имён свойств внутри
legacy dependencies. Вложенные схемы properties, $defs,
items, anyOf/allOf/oneOf, if/then/else и другие используют тот же обход.
Значения title, description, default, const, enum, examples, $comment и
неизвестных ключевых слов читаются как текст, включая ключи и координатные
структуры внутри этих значений. Находки маскируются даже в enum/const:
провайдер получает схему с маркерами.

Этот обход применяется к параметрам инструментов, Chat functions и
response_format, Responses text.format и объявлениям mcp_list_tools /
additional_tools, Claude output_format / output_config.format, Gemini
generationConfig.responseSchema / responseJsonSchema и их snake_case-формам.
Responses text читается целиком по форме и при format.type=text/json_object.
Responses namespace рекурсивно использует те же формы для вложенных tools:
синтаксис схем сохраняется, описания маскируются.
Полный и фрагментный обход инструментов вызывают один обработчик toolsOf.

Члены Gemini объявлены в camelCase и snake_case. Неверная форма члена или
нетокенное значение опции — `unsupported_input`; `systemInstruction` принимает
только объект или `null`. Имя функции — токен; Chat `tool_calls` требует
`type: function` либо `type: custom`. Неизвестный тип части/элемента или член
union Gemini также даёт отказ. Подписанные части (`thought`,
`thoughtSignature`, `signature`) читаются, но не переписываются: находка в них —
`invalid_opaque_component`.

Для ключа `Path` равен пути именуемого члена плюс `/~key`; для значения
остаётся обычный JSON Pointer. Например, `/messages/0/content/~key` обозначает
имя `content`, а `/messages/0/content` — его значение. Сегмент `~key` зарезервирован:
в обычном JSON Pointer символ `~` экранируется как `~0`, поэтому коллизии нет.
Это различие сохраняется во фрагментах, событиях и Evaluate.

Внутри объектов поля обходятся в порядке JSON. Верхний уровень сохраняет
порядок вычислений фрагментного кеша; полный и фрагментный обходы выбирают
одинаковые поля в одинаковом порядке. Реестры покрыты фикстурами
`TestRegistryCoversEveryFormat` и тестами форм.

`Coverage`: `Complete` ставится, только если обойдено всё текстовое в формате;
`FieldsVisited` — поля, прочитанные правилами (включая кешированные фрагменты);
`FieldsProtected` — число различных путей с заменой; `FieldsSkipped` = 0 (обходчик
отказывает вместо пропуска); `Work` — фактические счётчики. Что чувствительно в
обойдённом тексте, решают YAML-правила.

### Продолжения и поток

- Mask читает из тела только верхнеуровневые `stream`, `previous_response_id`,
  `store`, `thread` — однопроходным сканером; дубликаты этих ключей — отказ.
  Родитель: Responses `previous_response_id`, Claude `thread.previous_message_id`
  при `thread.type=continue`. Публикация: Responses при `store` ≠ false, Claude
  при `thread.type` create/continue; иначе Renew предка.
- `BeginRequest.ProviderRetains` — транспорт хранит каждый ответ независимо от
  `store` (Responses WebSocket): завершённый ответ публикует историю как
  сохранённый. `BeginRequest.Continues` — ID родителя для тела, которое его не
  называет; собственный `previous_response_id` тела важнее.
- Поток заявлен, если `BeginRequest.Streaming` или `"stream": true`. Для
  заявленного потока в mask-режиме Mask проверяет, что ответ можно восстановить
  (`unsupported_stream`). StartStream на незаявленном потоке отказывает.
- Кеш замен работает только в mask-режиме и только при привязанном Backend; ключ
  записи включает ревизию, Tenant, Client, Backend и ID ключа маркеров; части
  кодируются с длинами, поэтому встроенный NUL не смешивает пространства кэша.

## Ответ и поток

Буферный ответ и готовые элементы потока обходятся теми же формами сообщений,
частей, элементов Responses, инструментов и JSON Schema, что запрос.
Конверты выбирают только данные разговора (`choices[].message/text`, `output[]`,
Claude `content`, Gemini `candidates[].content`); метаданные провайдера, включая
`usage`, `id`, `model` и расширения конверта, не переписываются.
Форма ответа Chat дополняет запросную форму `audio` текстом `transcript`:
он восстанавливается и в буфере, и в дельтах; `id`, `expires_at` и бинарное
`data` сохраняются. Запросные audio-ссылки остаются неизменяемыми.
Восстановление заменяет только выданные маркеры и целые выданные алиасы, включая
структуры координат. Необъявленные члены читаются целиком — ключи, значения и
структуры. Неизвестный дискриминатор части, элемента или вложенного источника
не вызывает отказ: объект читается целиком. Неизвестная альтернатива Gemini
также читается целиком; соседние известные альтернативы сохраняют свои формы.
Нет общего исключения по именам `signature`, `encrypted_content` и подобных.

Неизменяемые позиции известных форм (синтаксические ключи, опции,
идентификаторы, URL-ссылки) и объявленные opaque-позиции в ответе сохраняются
без изменений, даже если содержат строку, совпавшую с выданным маркером или
алиасом. Запрос не мог выдать замену в этих позициях: для неизменяемых значений
находка по `scope.immutable` приводит к отказу, а opaque требует допустимого
base64/base64url. Восстановитель не применяет правила чувствительности и не
проверяет повторно кодировку ответа. Подписанные части Claude `thinking` с
`signature` и Gemini с `thought: true`, `thoughtSignature` или
`thought_signature` сохраняются целиком, включая неизвестные члены.
Неожиданный вид значения в объявленном текстовом поле или контейнере
(например, объект вместо строки `text`) также сохраняется: в такой позиции
запрос не мог выдать замену. Это не распространяется на необъявленные члены.

JSON в строке аргументов разбирается явно; ошибка JSON остаётся ошибкой
восстановления. Для Responses с `text.format.type=json_schema` это относится
также к непустому `output_text.text`. Пустой `output_text` не содержит замен
и сохраняется без ошибки, включая завершённый JSON-вывод и потоковые дельты.
Для аргументов инструментов пустая строка разрешена только в `.added`, когда
поле ещё не заполнено; в готовом элементе это некорректный JSON-объект.
Строковые листья внутри аргументов не разбираются повторно как JSON.
Ключи внутри аргументов и необъявленных объектов восстанавливаются, а их
`Path` сохраняет суффикс `/~key`; синтаксические ключи форм и схем неизменяемы.

Потоковые фрагменты описаны таблицами семейств событий: текст, отказ и audio.transcript Chat,
`function_call.arguments`, обычные/custom tool calls; текст и JSON-аргументы
Claude; Responses `output_text`, `refusal`, `reasoning_text`,
`reasoning_summary_text`, `function_call_arguments`, `mcp_call_arguments`,
`custom_tool_call_input`, `code_interpreter_call_code`. Фрагменты одного поля
соединяются до восстановления; Gemini сохраняет текстовые каналы и
`partialArgs`/`partial_args`. Claude `citations_delta.citation` обходит общую
форму цитаты: `cited_text` и заголовки восстанавливаются, URL и opaque-поля
сохраняются. Responses `output_text.annotation.added.annotation` читается
целиком, как `output_text.annotations` в буфере, включая URL, заголовки и ключи.
Эти события содержат готовые значения, не фрагменты текста.
Готовые части используют общий обход форм без
повторного восстановления полей, уже назначенных потоковому каналу.
Метаданные восстановлений содержат исходный `Path`, `Original` и все
`SourceParts`, в том числе при разрезе маркера между кадрами.

`ResponseInfo` содержит фактические `Format`, `StatusCode`, `MediaType`,
`Framing`. Отсутствующий или неверный статус/framing, несовпадение формата,
нарушение порядка, отмена и сбой обязательного аудита дают `Abort`.
`FramingInvalid` = 0; `Auto` — явный opt-in. Движок не переводит форматы.

- **Без восстановления.** `count_tokens` и прочие не-`generate`, redact и observe
  — для 2xx `Deliver` без изменений при любом media type в обоих путях.
  Non-2xx, а при восстановлении также media type вне JSON/SSE — `PassUpstream`
  без Fault; пустой MediaType считается non-JSON. Тело больше `MaxBodyBytes` —
  `PassUpstream` с `body_limit`.
- **Framing.** `RawSSE` принимает любые разрезы байтов. `JSONDocument` — одно
  полное bare JSON-событие на Push (CPA chat/gemini). `Auto` решает по первому
  значащему байту после начального BOM и пробелов: `{`/`[` — JSONDocument, `:` или строчная
  буква — RawSSE, иначе PassUpstream; ожидание ограничено `MaxPendingStreamBytes`.
  Это одно решение для `Restore` и `StartStream`, включая тело, не совпадающее
  с media type. При восстановлении в Auto пробелы и начальный BOM (в том числе разрезанный между
  Push) не завершают определение. Только на чистом EOF без значащих байтов
  media type служит подсказкой: JSON для JSON media type, SSE для SSE.

  | Условие | Restore и StartStream |
  |---|---|
  | Non-2xx | PassUpstream |
  | 2xx, обмен без восстановления | Deliver при любом media type |
  | Восстанавливающий обмен, media type вне JSON/SSE | PassUpstream |
  | Допущенный ответ, RawSSE | Восстановление SSE, в том числе при JSON media type |
  | Допущенный ответ, JSONDocument | Восстановление JSON, в том числе при SSE media type |
  | Допущенный ответ, Auto | Определение по байтам, описанное выше |

  Явное framing определяет разбор; media type разрешает обработку. Несовместимое
  с framing тело возвращается через PassUpstream с `restore_failed`.
  Непустой JSON-блок из одних пробелов не содержит события: Restore и поток
  возвращают его без изменений с Deliver.

- **Вывод Push.** Каждый элемент `Output` — один или несколько целых кадров либо
  точные байты апстрима после отката. `Stream.Finish` выдаёт 0..N кадров; повтор
  их не выдаёт. Payload вместе с Done сначала проходит Push.
- **Откат.** Ошибка разбора, ошибка/отказ провайдера, `response.failed`,
  превышение лимитов удержания, незавершённый маркер на чистом EOF переводят
  поток в `PassUpstream`. Граница отката — то, что API уже вернул хосту:
  невыданный вывод заменяется исходными байтами апстрима **с первого ещё не
  выданного входного байта**, следующие Push отдают вход без преобразования.
  Восстановленный префикс не повторяется; хост не подставляет свой буфер
  оригинала. Буферный Restore с откатом возвращает точную копию всего тела.
  `Partial` = true до конца. Только действие `PassUpstream` разрешает выдачу при
  Fault.
- **Сбой и отмена.** `UpstreamFailure` может сбросить удержанные байты, не
  синтезируя успешный EOF. `ClientCanceled`/`DeadlineExceeded` хвост не выдают.
  Истёкший idle и отмена контекста — `Abort` навсегда.
- **Idle.** Прогресс — непробельный байт строки, которая не комментарий (`:`);
  состояние строки SSE переносится между Push. Для JSONDocument прогресс — любой
  непробельный байт. Проверка — при Push по `Dependencies.Clock`; таймера у
  движка нет. Keep-alive, пробелы, табуляции и ещё не определённый Auto
  idle не продлевают при восстановлении. В прозрачном режиме и PassUpstream
  байты Auto не классифицируются: BOM считается обычным непробельным вводом.
  Это защита от отсутствия прогресса, а не от медленной отдачи.
- Partial, pass-through, failed и canceled ответы историю не публикуют. Уже
  выданные восстановления сохраняются в событиях при любом исходе.

## Конкурентность и доставка

`Exchange` содержит mutex; `Stream` использует тот же lock. Несовместимый
повторный вызов — `invalid_state`; Finish идемпотентен. После Finish ссылки на
захваченные тела и потоковый восстановитель освобождаются, Body пуст, Digest
нулевой; повторный Stream.Finish не возвращает ранее выданные кадры. Порядок chunk/EOF
определяет хост — mutex транспортный порядок не восстанавливает. Копировать
Exchange и Stream нельзя. `Engine`, `StateStore`, `KeyProvider`, `EventSink`,
`Fingerprinter` должны быть конкурентно-безопасны. Входные буферы неизменяемы во
время вызова, выходные срезы независимы.

`Delivery.WrittenBytesKnown` передаёт фактически записанный префикс в
координатах конкатенации вывода движка, включая SSE framing. Движок оставляет
только восстановления внутри записанного. После перевода или перекодирования
хостом без точного отображения offset задаётся unknown (CPA обычно так и
делает); `Event.ConfirmationKnown` сохраняет неопределённость. Записанные байты
сами по себе не разрешают публикацию истории.

Хост владеет маршрутизацией, повторами, закрытием транспорта, доступностью
плагина и доступом к журналу. Для очистки после отмены хост даёт отдельный
ограниченный context.

## Backend, история, ключи

**Backend.** `Scope{Tenant, Client, Backend}` задаёт хост, никогда не JSON
запроса. Backend включает провайдера, формат и идентичность credential (не
секрет). Begin допускает пустой Backend (before-хук CPA). `BindBackend`
привязывает его один раз: до Mask либо после Mask для запроса **без** parent ID,
до ответа и публикации. Тот же Backend — no-op, другой — терминальный
`backend_mismatch`. Запрос с parent ID и неизвестным Backend отклоняется до
загрузки истории (`backend_required`). Пока Backend не задан, история и
scope-зависимый кеш выключены.

**Попытка.** `Correlation.AttemptID` — непрозрачный ID хоста: задаётся в Begin или
один раз через `BindAttempt` (до Finish, иначе `invalid_state`). Повтор того же —
no-op, другой — `attempt_mismatch`, обмен продолжает работать. Пустой — неизвестно;
из TraceID или порядка событий не выводится. Новая попытка — новый обмен.

**Ключи маркеров.** `KeyProvider.Current` может получить пустой Backend: допустим
стабильный tenant/client или глобальный ключ; провайдер с обязательным backend
обязан отказать. `KeyMaterial.Bytes` — ровно 32 байта, иначе `key_unavailable`.
Ключ не меняется посреди обмена; ID ключа изолирует кеш.

**StateStore.** Семантика обязательна для любой реализации — `MemoryStore` и
постоянного хранилища консоли:

1. `Load` возвращает независимую копию и TTL не продлевает. Пустой компонент
   Scope или ID — ошибка, а не промах. Отсутствие родителя — `missing_parent`
   (fail-closed: продолжение без mappings не начинается как новый разговор),
   сбой хранилища — `history_unavailable`.
2. `Publish` — атомарный put-if-absent-or-identical: mapping и alias group
   сравниваются без порядка и provenance. Пустые пары — известный родитель без
   подмен (чистый ответ тоже продолжается). Конфликт — ошибка.
3. TTL у **цепочки**: все ответы делят срок; новая публикация и Renew продлевают
   цепочку, идентичный повтор — нет. Истёкшая цепочка удаляется целиком; Load не
   видит ни одного её члена. `MemoryStore.Prune()` удаляет истёкшие цепочки, хост
   вызывает его по таймеру.
4. `Renew` продлевает только загруженного родителя и может републиковать ровно
   его снимок после истечения; пары потомка не сохраняет. Повтор того же
   completedID — no-op.

`engine.DefaultMemoryStoreMaxBytes` задаёт рекомендуемые для хостов 256 MiB;
конструктор не подставляет это значение автоматически.
`MemoryStoreOptions` требует положительные `TTL` и `MaxBytes`; нулевой или
отрицательный предел даёт `CodeInvalidOptions`. `MaxBytes` ограничивает оценку
удерживаемых строк пар и их метаданных, ключей, ID ответов и продлений с
фиксированными накладными расходами на записи. Временные копии снимков и вся
память процесса этим пределом не ограничиваются. При переполнении хранилище
вытесняет целые цепочки по самому раннему сроку истечения (последней публикации
или продлению), а продолжение вытесненной цепочки получает `missing_parent`.
Если изменяемая цепочка сама не помещается в бюджет, Publish/Renew возвращает
`CodeHistory` без изменения состояния. Повторные публикации/продления остаются
идемпотентными и не расходуют дополнительный бюджет. `Prune` снимает истёкшие
цепочки с головы очереди, не обходя остальные; пользовательский `Clock` должен
быть монотонным.

Бюджет `MemoryStore` общий для всего экземпляра, отдельных квот по scope или
tenant нет. Один клиент может исчерпать общий бюджет и вытеснить старые цепочки
других клиентов; их продолжения получат `missing_parent`. Изоляция ключей по
scope не означает изоляцию квот памяти.

В `MemoryStore` обычное продолжение `Load` → добавление пар → `Publish`
сохраняет только новые пары и ссылку на базовый узел. Ветвление от старого ID
сохраняет его набор пар, без пар последующих ходов. Хранилище держит одну
полную материализацию последнего опубликованного узла на цепочку; она и все
дельты входят в `MaxBytes`. При фиксированном числе новых пар на ход удерживаемая
память растёт линейно по числу ходов. Загрузка старого ID собирает снимок одним
проходом по узлам, без копирования полного набора на каждом предке.

Внешние `StateStore` могут использовать `StateSnapshot.WithBase(scope, id)` в
`Load` и `StateSnapshot.Base(scope)` в `Publish`. Это аддитивные методы API;
`WithBase` возвращает копию, привязывая подсказку к scope и текущему ChainID.
`Base` не возвращает подсказку при несовпадении scope или изменении ChainID.
Подсказка проходит через Exchange, но не даёт права наследовать пары: хранилище
обязано искать базу в собственном scope/цепочке и проверить включение всех
девяти полей пар, включая provenance. Подсказка не удерживает узлы хранилища.

Подсказка базового ID передаётся внутри снимка от `Load` и не является доверенной:
проверяются scope, цепочка, наличие живой базы и совпадение её пар/метаданных.
При неверной или отсутствующей подсказке, удалении либо изменении базовых пар
сохраняется самостоятельный полный снимок без изменения результата операции.
Прямое создание или сериализация снимка вместо продолжения полученного `Load`
снимка может потерять эту оптимизацию. Вытеснение удаляет цепочку целиком вместе
с базами и потомками; отдельного удаления нужной потомку базы нет. Независимый
снимок уже начатого обмена можно опубликовать после вытеснения как новую базу.

`Completion.ResponseID` — ID, под которым Finish опубликовал или продлил историю.
`Completion.Completed` — ID ответа, завершённого провайдером, опубликован он или
нет; транспорт с неявным продолжением берёт его как следующий `Continues`.

`ReplacementPair.Original` помечен `json:"-"`, но это не безопасный для логов
DTO. Постоянное хранилище использует явный кодек, AEAD и Scope как associated
data; `MemoryStore` кодека не требует.

## События и захват

Три вида события, каждое — **кумулятивный снимок** обмена; потребитель хранит
последнее на `ExchangeID` и события не складывает:

| Kind | Когда | Что добавляется |
|---|---|---|
| `request` | после Mask, успешного или нет | находки запроса и observe, Shadowed, Coverage, Timing, тела запроса |
| `response` | после Restore или Stream.Finish | восстановления, тела ответа, Partial |
| `finish` | после Exchange.Finish | Delivery; при WrittenBytesKnown — только подтверждённые восстановления и ConfirmedThrough |

- `Event` несёт Mode/RequestAction, счётчики `RequestFindings`,
  `ObservedFindings`, `ResponseFindings` до усечения, `Shadowed{Rule,By,Count}`
  и признак усечения. Списки ограничены `Capture.MaxFindings`; `ShadowedTruncated`
  ставится и при пределе ядра (64 пары).
- `Finding.ID` уникален в обмене: `q<n>` запрос, `o<n>` observe, `r<n>` ответ.
  Spans: Source — вход, Output — выход движка (в ObserveMode для запроса равен
  Source), Decoded — внутри текста поля; nil — координаты нет.
- **Захват.** `CaptureMetadata` (0) не хранит ничего чувствительного.
  `CaptureRedacted` сохраняет только тела, прошедшие проверку всех JSON-членов
  (PrivateCopy), без значений находок; ошибка проверки опускает тело.
  `CaptureOriginals` с `IncludeFindingValues` разрешают оригиналы и замены.
  `MaxBodyBytes` ограничивает **каждое** из четырёх тел; нулевые лимиты не
  захватывают ничего. Лимиты применяются до копирования и очереди.
  `CapturedBody.TotalBytes/TotalBytesKnown` — декодированный размер стадии до
  усечения, передаётся и без тела. Бинарные тела (`application/x-protobuf`,
  `application/grpc`, `application/grpc+proto`) всегда только измеряются
  (`TotalBytesKnown=true`, `Available=false`, `BodiesOmitted=true`), чтобы
  сырые байты не попадали в текстовые поля журнала; `Findings` и их спаны
  сохраняются в полном объёме.
- **Отпечатки.** `Dependencies.Fingerprinter` вызывается синхронно для каждой
  сохраняемой находки **до удаления Original**, даже при metadata/redacted, и один
  раз на находку. Callback не имеет права сохранять или логировать оригинал.
  `Finding.Fingerprint/FingerprintKeyID/FingerprintKnown`: значения сравнимы
  только при одинаковом KeyID; nil callback, ошибка или пустой результат —
  `Known=false`, маскирование не становится fail-open. Без EventSink события и
  отпечатки не строятся. Evaluate callback не вызывает.
- **Timing.** Необязательные длительности Processing/Mask/Observe/Cache и CacheHit;
  интервалы могут вкладываться, складывать их нельзя. nil — неизвестно.
- **Аудит.** `AuditRequired` — синхронный долговечный sink: ошибка в `request` —
  Reject, в `response` — Abort без байтов, в `finish` — `Completion{Done:false}`.
  Ошибка обычного (асинхронного, с видимыми потерями) sink ни на что не влияет.
  fsync обычного sink движок не обещает.

## Evaluate

`Engine.Evaluate(ctx, policy, EvaluationRequest)` — пять изолированных операций
портала; `policy == nil` — текущая политика. Evaluate не делает Reload и не
трогает историю. Ровно один вариант (`EvaluationKind`), нулевой — отказ.

| Kind | Вход | Результат |
|---|---|---|
| `EvaluateReplay` | Document, EndpointID, политика Against, IncludeObserve | обе ревизии и находки по полям |
| `EvaluateExamples` | Cases (Document/EndpointID или FieldSample, WantMatch) либо HitExampleRequest | совпадения; сниппет находки с контекстом без чужих находок |
| `EvaluateDraft` | скомпилированный Draft, Cases | сравнение с текущей политикой |
| `EvaluatePrivateCopy` | Document | содержит ли тело секреты по всем JSON-членам; чистое тело целиком либо только ответ |
| `EvaluateEditor` | RuleYAML, IncludeRegistries | валидация, развёрнутый pattern, имена captures, `Diagnostics`; реестры templates/macros/checks/boundaries/layouts/structures/categories/actions/specificities/flags/keywords/entity types |

- Поля извлекает движок; `EvaluationField` — только вывод (Path, Key, Structure,
  EndpointID). Текст полей и сниппеты — только при `CaptureOriginals`, значения
  находок — при `IncludeFindingValues`.
- `FieldSample{Text, EndpointID, Path, Key, Mode}`: `ContextualSample` (0)
  применяет scope буквально; `SelectorOnlySample` — без контекста, с
  `SampleSelector{Keys,Structure}` правила, scope не применяется. Смешение
  Document и Sample — `invalid_input`. Образцы тратят бюджет политики.
- `RuleYAML` в Editor и HitExampleRequest ограничен `Budget.MaxBodyBytes`;
  превышение — `invalid_input`. Examples и Draft проверяют отмену контекста
  перед каждым кейсом. Поиск составного совпадения для сниппета ограничен
  окном вокруг находки, размер которого определяется лимитом контекста.
- PrivateCopy и проверка захвата без оригиналов тратят бюджет политики,
  рассчитанный по размеру тела; основной детектор и наблюдатель получают
  независимые бюджеты, каждый общий для всех JSON-полей тела.
- Поле, чей бюджет кончился, получает `Coverage{Complete:false}`; в Examples это
  отказ операции с исходным кодом причины, а не всегда `work_budget_exceeded`.
  `Accepted=false` или Fault запрещают считать пустые находки
  отсутствием секретов.
- `Diagnostic{Code, Field, Rule, File, Detail, Message}` — в
  `EditorResult.Diagnostics` и `Fault.Diagnostics` (Compile/New/Reload). Message и
  Detail без исходных секретов и сырых ошибок зависимостей.

## Коды отказа

`Fault.Code` — константы `engine.Code*`, `Fault.Stage` — `engine.Stage*`
(`compile`, `new`, `reload`, `status`, `close`, `begin`, `bind`, `mask`,
`verify`, `restore`, `stream`, `finish`, `evaluate`). `Reason` — безопасная
деталь (имя счётчика бюджета, причина отката).

| Код | Когда |
|---|---|
| `invalid_policy`, `invalid_options` | Compile/New/Reload |
| `engine_unavailable` | нулевой, nil или закрытый движок |
| `invalid_input`, `invalid_state`, `invalid_framing` | аргументы, порядок, framing |
| `format_mismatch`, `operation_mismatch`, `digest_mismatch` | сверка с Begin, Verify |
| `backend_mismatch` (терминальный), `backend_required`, `attempt_mismatch` | привязки |
| `key_unavailable` | KeyProvider упал или дал не 32 байта |
| `body_limit`, `work_budget_exceeded` | бюджет (Reason — счётчик) |
| `unsupported_input`, `unsupported_stream` | обходчик не покрывает вход; поток нельзя восстановить |
| `provider_credential` | учётные данные провайдера при `ProviderCredentialsBlock` |
| `missing_parent`, `history_unavailable` | история |
| `observe_failed`, `audit_failed` | строгий observe; обязательный аудит |
| `canceled`, `deadline_exceeded`, `idle_timeout`, `client_canceled` | контексты и поток |
| `restore_failed`, `upstream_failure` | диагностика при PassUpstream |

## `engine/rules`: модель правил

Кому нужен: control plane консоли (`console/policyctl`, конструктор правил
`console/policystore`), CLI `llm-guard rules audit` и `llm-guard rules
import-gitleaks`, инструменты сборки rule-sets. Это **исходники**
правил, а не исполнение: пакет ничего не маскирует и не сканирует. `rules.Set`
не содержит детектора — прямого `Detect` в обход бюджета, Coverage и Begin нет.

### Поверхность v0 (принята сознательно)

Типы модели — типы ядра под публичными именами (псевдонимы). Перевода между
двумя моделями нет, поэтому нет и расхождений. `internal` запрещает только
**импорт**: методы и поля псевдонима видны снаружи. Поэтому для v0 поверхность
перечислена целиком и закреплена тестом `TestPublicSurface`
(`engine/rules/surface_test.go`, снимок `engine/rules/testdata/api.txt`). Тест
падает при любом изменении: новом экспортированном имени в `rules`, новом поле
или **новом экспортированном методе типа из `engine/internal`**, достижимого
через модель. Тот же тест требует, чтобы у каждого достижимого типа ядра было
публичное имя в `rules`. Изменение поверхности — осознанный шаг: обновить
снимок (`go test ./rules -run TestPublicSurface -update-surface`) и этот раздел.

Внешний потребитель без доступа к `internal` (`scripts/check-engine-module.sh`)
объявляет в Go правила со всеми типизированными значениями — флагами,
границами, специфичностью, ключевыми словами, проверками с параметрами,
примерами, структурой, раскладкой с литералом — и компилирует их через
`rules.Compile` и `engine.Compile`.

**Имена и константы.**

| Группа | Имена |
|---|---|
| Эталонный каталог | `FS fs.FS` (каталог модуля; рабочие политики `policyctl` его не используют); `Version` = 3; `ConsoleFile` (зарезервированное имя последнего слоя, см. «Политика») |
| Идентификаторы | `RuleID`, `RuleAction` (`Enforce`, `Observe`, `Disabled`), `Category` (`CategoryPII`, `CategorySecrets`), `EntityType` |
| Файл и каталог | `Document{Version, Wordlists, Rules}`, `Catalog{Rules, Exceptions, Wordlists, Sources, Expires, Orphans}`, `Source`, `LayerFile{Pack, Name, Data}` |
| Правило | `Rule`, `PriorityTier` (`TierInferred`, `TierStructured`, `TierVendor`, `TierContextual`, `TierGeneric`), `MergePolicy` (`MergeDefault`, `MergeAuto`, `MergeNone`), `MinPriority`/`MaxPriority`, `Scope`, `FieldSelector`, `Structure` (`GeoPoint`, `GeoBox`), `RegexFlag` (`RegexFlagIgnoreCase`, `RegexFlagMultiline`), `Boundary` (`BoundaryNone` … `BoundaryAuthority`, 12), `Specificity` (`SpecificityDefault`, `SpecificityExplicitContext`), `Keyword`, `KeywordBoundary` (`KeywordBoth`, `KeywordLeading`, `KeywordTrailing`, `KeywordNone`), `Check`, `CheckID` (`CheckAssignmentValue`), `AssignmentValue`, `Examples` |
| Раскладка | `Layout`, `LayoutPart`, `FieldPolicy`, `KeepCapture`, `Hide`, `Literal`, `Capture` (`CaptureMatch`, `CaptureValue`) |
| Исключения | `Exception{Value, Pattern, Types, Rules, Endpoints, Paths, Note}` |
| Ошибки | `ConfigError`, `ConfigErrorKind` (все 13 видов `ConfigError*`, включая `ConfigErrorUnknownWordlist`), `LayerError` |
| Control-снимок | `Input`, `Set` |

Имена проверок, кроме `CheckAssignmentValue`, задаются строкой YAML
(`CheckID("luhn")`); реестр проверок с группами отдаёт `Evaluate(EvaluateEditor)`.
Закрытые реестры типов сущностей (`EntityType`) и структур расширяются только
кодом движка.

Поля `Exception.Endpoints` и `Exception.Paths` используют тот же синтаксис,
что и `Scope.Endpoints` и `Scope.Paths`. Пустой список означает отсутствие
ограничения. Если заданы оба списка, должны совпасть эндпоинт и путь.
Исключения с этими ограничениями применяются при проверке полей с контекстом.

**Функции.**

| Функция | Назначение |
|---|---|
| `Load() (Catalog, error)` | встроенный каталог |
| `LoadLayers(builtin, extra fs.FS) (Catalog, error)` | встроенный каталог со слоями каталога extra |
| `ReadLayers(extra fs.FS, excluded ...string) ([]LayerFile, error)` | слои каталога в порядке применения |
| `ExpandWordlists(Rule, map[string][]string) (Rule, error)` | заменить ссылки `$name` правила словами списков |
| `DecodeRule([]byte) (Rule, error)`, `DecodeException([]byte) (Exception, error)` | строгий разбор одного правила / исключения |
| `DecodeStrictDocument[T any]([]byte, *T) error` | строгий YAML: неизвестные поля и лишние документы — ошибка |
| `Diff(base, next Rule) (*yaml.Node, error)` | патч верхнего слоя |
| `RuleVersion(string) string` | короткий хеш YAML правила |
| `PreserveMultilineText(*yaml.Node)` | многострочный текст литеральными блоками |
| `Validate(Catalog) error` | компиляция как у политики, без сохранения результата |
| `Compile(Input) (*Set, error)` | control-снимок: та же валидация, что `engine.Compile`, включая примеры |

**Методы.** Полный набор методов типов модели:

| Тип | Методы |
|---|---|
| `Catalog` | `Clone() Catalog`, `Index(RuleID) int`, `EffectiveYAML() (map[RuleID]string, error)`, `(*Catalog) Apply(LayerFile) error` |
| `Rule` | `Validate() error` (семантика без компиляции regexp), `EntityTypes() []EntityType`, `EffectiveTier() PriorityTier`, `HasWordlistRefs() bool` |
| `Exception` | `Compile(index int) (*regexp.Regexp, error)` (проверка записи и её regexp), `MarshalYAML() (any, error)` |
| `Check` | `MarshalYAML() (any, error)`, `(*Check) UnmarshalYAML(*yaml.Node) error` |
| `Examples` | `MarshalYAML() (any, error)` |
| `Scope` | `IsZero() bool` |
| `RuleAction`, `Category` | `Description() string`, `Validate() error` |
| `EntityType` | `Description() string`, `Validate() error`, `Category() Category` |
| `PriorityTier` | `Description() string`, `Rank() int` |
| `RegexFlag`, `Boundary`, `Specificity`, `KeywordBoundary`, `CheckID`, `Structure`, `MergePolicy`, `ConfigErrorKind` | `Description() string` |
| `*ConfigError` | `Error() string` |
| `*LayerError` | `Error() string`, `Unwrap() error` |
| `*Set` | `Rule(RuleID) (Rule, bool)`, `Base(RuleID) (Rule, bool)` |

`Set{Revision, RuleYAML, ExceptionsYAML, Versions, Configured, Expires, Sources,
Orphans, Catalog, Below}` — каждый Compile возвращает свежие map и каталоги.
Изменение `Rule` или `Catalog` ничего не меняет в работающей политике, пока YAML
не скомпилирован снова. `Exception.Compile` — обычный regexp, не доступ к обмену.

**Чего в `engine/rules` нет:** детектора, `Turn`, обходчиков, маркеров;
изменяемых реестров (`LayoutFormatFields` и т. п. — редактор получает их копией
через `Evaluate(EvaluateEditor)`); стоимости правил (`Policy.Costs()`).

### План v0.2: собственные DTO

Псевдонимы закрепляют внутреннюю модель как публичную. В v0.2 планируется
рекурсивно публичная модель `rules` с собственными типами-данными без методов
ядра и явные операции над исходниками (`Apply`, `Clone`, `EffectiveYAML`,
`Validate` — функциями `rules`), с преобразованием в `catalog` только при
компиляции. Это ломающее изменение для потребителей методов; в v0.1 оно не реализуется.

## Две ревизии

| Ревизия | Где | Что покрывает | Для чего |
|---|---|---|---|
| ревизия политики движка | `Policy.Revision()`, `Exchange.Revision()`, `Event`, журнал; в статусе консоли `compiled_revision` | правила, исключения и все настройки скомпилированной политики (своя у каждой маршрутной политики) | аудит обменов: какой политикой маскировался запрос |
| ревизия `policy.db` | `console/policystore`, в статусе консоли `policy_revision`, в Portal API v2 `revision`/`expected_revision` | весь документ политики времени работы (целое число, растёт с каждой правкой) | CAS-мутации консоли, история ревизий, откат |

Строки не взаимозаменяемы: одна ревизия `policy.db` при разных настройках
хоста (бюджет, захват) или разных версиях rule-sets даёт разные ревизии
политики движка. `rules.Set.Revision` — ревизия исходников control-снимка
`rules.Compile`; control plane `policyctl` её не использует. Хост показывает
ревизии под явными именами.

## Проверки

- `TestConformance` (`engine/conformance_test.go`) — исполняемые сценарии
  контракта; их число закреплено в самом тесте, а не здесь.
- `FuzzStreamCuts` режет поток в любой позиции (маркер, UTF-8, JSON-экранирование,
  CR/LF/CRLF, `data:` без пробела).
- `TestContractDefaultBudget` сверяет таблицу «Бюджет» с `DefaultBudget()`.
- `TestPublicSurface` закрепляет поверхность `engine/rules`.
- `scripts/check-engine-module.sh` — сборка без cgo, граф зависимостей, внешний
  модуль без replace (маскирование и объявление правил в Go), закрытость
  `internal`.
- `BenchmarkMaskingCorpus` и `scripts/bench-masking.sh` — скорость на корпусах.

Из `engine/`: `gofmt -l . && go vet ./... && go test ./...`, перед выпуском
`go test -race ./...`.

## Вне v0

`Correlation.Generation/ParentID`, уровни доставки, `KeyProvider.Lookup`,
`ConfigProvider.Watch` (control остаётся снаружи), `DeleteChain`, кодек и эпоха
в снимке истории, универсальный `RedactWholeField`, `Coverage.Fields`, второй
режим учёта, публичный view исполняемого каталога.

### Телефонные алиасы

Генератор `phone` заменяет весь номер международным алиасом. Параметр
`countries` задаёт разрешённые коды и национальные шаблоны. Каждый знак
`#` заменяется цифрой. Нужны хотя бы два различных кода. Для номеров с
`+` или `00` генератор исключает исходный код автоматически. Для правила,
принимающего местные номера, укажите `domestic_code`. При пользовательском
списке стран местный номер без этого параметра не получает телефонный алиас.

```yaml
mask:
  mode: alias
  generator: phone
  params:
    domestic_code: "+7"
    countries: "+33:1########,+44:20########,+81:3########"
```

По умолчанию используются французский и британский шаблоны.
