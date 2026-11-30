# S2 — контракт публичного API движка

Дата: 2026-11-30. Ветка: `andreeyka/s2-engine-contract`.

Ниже до раздела «Исправления после рецензии» сохранён исторический отчёт первого
коммита 785fc3b. Текущие решения (включая PassUpstream, Observe и внутреннюю
сериализацию) имеют приоритет над этим первоначальным описанием.

## Сделано

- Создан вложенный модуль `github.com/andreeyka/llm-guard/engine`, Go 1.26.0
  (та же версия, что в корневом go.mod), без внешних зависимостей и подпакетов.
- Корневой пакет содержит Policy/Compile/New/Reload/Status/Close, Exchange,
  RequestResult/ResponseResult, Stream, Budget/Coverage, StateStore/KeyProvider,
  EventSink/Event/Finding/Capture и пять вариантов Evaluate.
- Все операции — безопасные заглушки: `not_implemented`, nil объект либо нулевое
  действие и пустые bytes. RequestAction.Reject=0; ResponseAction.Abort=0;
  Hold — отдельное ненулевое действие. Нет panic и data-path `(result,error)`.
- PolicySpec содержит Style; только Candidates/ScanBytes масштабируются через
  Base/PerKiB/HardCap, остальные лимиты абсолютны; единственный measured-учёт.
- StateSnapshot типизирован, сохраняет aliases/groups и полный Origin
  (ExchangeID/OccurrenceID/RuleVersion). Publish/Renew сохраняют нынешнюю
  семантику History, включая no-op повторов без продления TTL. TTL остаётся
  настройкой реализации store, а не аргументом каждого вызова.
- Body/Digest поддерживают handoff before → executor; описан запрет второго Mask.
  Push/Finish возвращают 0..N frames, Framing=Auto допустим, удержание явно.
- Evaluate точно покрывает replay двух compiled policies по полям, examples,
  draft/alone backtest, privateCopy/Contains, editor pattern/templates/macros.
  PrivateCopy следует текущему коду: проверяет все JSON names/values и опускает
  чувствительное тело, а не просто заменяет известные пары.
- `engine/doc.go` описывает lifecycle, ownership, конкурентность и обязанности
  хоста; `docs/engine/contract.md` содержит ссылки на 06/07/08/00/10, таблицы
  миграции старых типов и соответствия budget-счётчиков.
- `conformance_test.go`: 37 сценариев, каждый с `t.Skip("not implemented")`.
  `stub_test.go`: активная проверка отказа заглушек на nil/zero receivers и
  отсутствия выдаваемых тел/frames; S9 удаляет/заменяет этот stub-specific тест.

## Что не сделано

Реализация алгоритмов, store, cache и Evaluate намеренно отсутствует (S6/S9/S10).
Пропущенные conformance-сценарии не доказывают работоспособность движка.
Подпакеты, root go.mod/go.work, хост-прокси, консоль и плагин не изменялись.
Зона соблюдена; единственный файл вне `engine/*.go`, `engine/go.mod`,
`docs/engine/` — этот отчёт, прямо предусмотренный заданием.

## Проверки

Из каталога `engine/` выполнено:

```text
gofmt -l .
# пустой вывод, exit 0
go vet ./...
# пустой вывод, exit 0
go test ./...
ok  github.com/andreeyka/llm-guard/engine  0.003s
go test -race ./...
ok  github.com/andreeyka/llm-guard/engine  1.025s
go test -run TestConformance -v ./...
# 37 SKIP (not implemented), PASS, exit 0
ok  github.com/andreeyka/llm-guard/engine  0.004s
```

`git diff --check` — пустой вывод. Корневой модуль не затронут; его тесты не
запускались. GOCACHE override не потребовался. Race-проверка относится только к
заглушкам; реальные конкурентные сценарии остаются в таблице S9.

## Ломающие решения и миграция

Это новый API без compatibility wrappers. В сравнении с предварительным 06:

- Общие Action/BodyResult разделены по направлениям; ответный ноль — Abort.
- Нет ForwardUnprotected/Open/PassOriginal внутри engine.
- Snapshot содержит typed pairs, не EncodedPairs; Save переименован Publish.
- StateStore TTL задаётся реализацией; NewMemoryStore возвращает `(StateStore,error)`.
- Tokens называется InputMarkers (это не model tokens); Accounting и отдельный
  VerificationBytes отсутствуют.
- CaptureMetadata — безопасный ноль; прежние originals/128 KiB выбираются хостом
  явно. Секретные строки снимка нельзя сериализовать обычным JSON для persistence.
- Нет Correlation.Generation/ParentID, delivery levels, KeyProvider.Lookup,
  ConfigProvider.Watch, DeleteChain, универсального RedactWholeField.

Хостам нужно проверять действия/coverage/fault, не повторять Mask и не выдавать
оригинал при отказе. Полная миграционная заметка — `docs/engine/contract.md`.

## Открытые вопросы и передача

Блокеров S2 нет. Отчёт S1 отсутствовал в рабочей копии: имена согласованы таблицей
с текущим domain.WorkLimits; ключевое соответствие Tokens → InputMarkers,
ChargeVerification → ScanBytes. Калиброванные значения по умолчанию переносит S9
из S1, контракт не придумывает собственные значения.

S9 должен реализовать переходы состояния/контексты и включить 37 conformance
сценариев; S10 — явный codec и encryption typed snapshots; S7/S11 — host-level
проверки actions, handoff digest и credential-scoped Backend. Отдельная проверка
другой моделью перед интеграцией остаётся у координатора по правилу плана 10.

## Исправления после рецензии Claude

Основание: `S2-review-claude.md`, полученный от координатора; исходный текст
рецензии включён в коммит без редактирования. Нумерация ниже соответствует порядку
строк рецензии: два блокера, девять важных и семь мелких замечаний.

| Находка | Решение | Место в коде/документации |
|---|---|---|
| Б1: Abort теряет ошибки/refusal провайдера, non-2xx не определён | Исправлено: PassUpstream, Partial, diagnostic Fault; buffered copy и точный rollback первого невыданного upstream byte; non-2xx/non-JSON (включая отсутствующий Content-Type) проходят без restore; cancellation/identity/audit faults по-прежнему Abort; child history при partial запрещена | `engine/exchange.go`: ResponseAction, ResponseInfo/Result, StreamResult/Finish; `engine/doc.go`; conformance response_passthrough_* |
| Б2: Evaluate требует внутренних полей, Selector/Role неверны | Исправлено: Replay/ExampleCase/EvaluationCase принимают Document+EndpointID; walker работает внутри engine; EvaluationField — output с Key/Structure/SourceParts | `engine/evaluate.go`; conformance evaluate_document_walker |
| В1: пять measured counters также растут с body | Предложение сменить их тип на ScalingLimit отклонено: явное решение 00/10 и исходного задания оставляет только Candidates/ScanBytes scalable; рост расхода не делает absolute work caps бессмысленными, они ограничивают повторный hash/findings/expansion независимо от размера input; добавлено обязательство совместной калибровки с MaxBodyBytes и структурой корпуса, без обещания принять всякий body ниже cap | `engine/policy.go`: BudgetPolicy; `docs/engine/contract.md`: Бюджет и Coverage |
| В2: S1 legacy units нельзя переносить в measured | Исправлено нормативно: только физическая работа measured fast matcher; legacy units не используются; defaults должны иметь единственный источник в перенесённом S1, контракт собственных чисел не вводит; таблица на семь scalable counters отклонена по В1 | `engine/policy.go`; `docs/engine/contract.md`: таблица budget mapping |
| В3: credential Backend неизвестен в before | Исправлено: BindBackend до истории; parentless Mask допускает deferred binding, parent без Backend отклоняется; изменение credential namespace после binding терминально отклоняется, включая retry; при отсутствии аттестации CPA отключает continuity/persistence, не использует общий scope | `engine/exchange.go`: BeginRequest, BindingResult, BindBackend; `engine/state.go`: KeyProvider; conformance deferred_backend |
| В4: Observe ошибочно выглядит защищённым | Исправлено: ForwardObserved только при явном ObserveMode и успешной проверке; FieldsProtected=0; никакой error fallback; Mode/RequestAction в Event | `engine/exchange.go`, `engine/policy.go`, `engine/events.go`; conformance observe_action |
| В5: unknown fields не определены | Исправлено: format registry задаёт model-visible content/parts/input containers; unknown item type внутри них uncovered; scalar config вне них не поле; privateCopy отдельно проверяет все members | `engine/policy.go`: Coverage; conformance coverage_configuration |
| В6: snippet, editor schema, observer replay | Исправлено без шестой top-level операции: Examples.Hit принимает Document/EndpointID/Path/decoded span/RuleID/optional RuleYAML; editor принимает whole YAML и возвращает capture names и все реестры; Replay.IncludeObserve | `engine/evaluate.go`; conformance evaluate_hit_snippet/evaluate_full_editor |
| В7: WrittenBytes и journal parity | Исправлено: optional WrittenBytes/Known в координатах engine output; полностью записанные spans фильтруют findings даже при отмене; CPA unknown; Event.ConfirmationKnown не позволяет выдавать processed за delivered | `engine/exchange.go`: Delivery; `engine/events.go`: ConfirmedThrough; conformance written_findings |
| В8: mutex Exchange | Исправлено в контракте: приватный sync.Mutex в Exchange, общий для методов Stream; validation под lock, повторные несовместимые вызовы invalid_state, Finish идемпотентен; хост отвечает за порядок chunks, но не за отсутствие data races | `engine/exchange.go`: Exchange; `engine/doc.go`; conformance concurrent_engine |
| В9: Shadowed и полные counters | Исправлено: Shadowed{Rule,By,Count}, ShadowedTruncated, RequestFindings/ObservedFindings до усечения; обе коллекции ограничены MaxFindings | `engine/events.go`; conformance shadowed_totals |
| М1: Fault.Error nil panic | Исправлено: pointer receiver с nil guard; отдельно указано возвращать literal nil error на success (nil guard не устраняет typed-nil interface) | `engine/exchange.go`; `engine/stub_test.go`: TestNilFaultDiagnostic |
| М2: Auto не должен быть неявным | Исправлено: FramingInvalid=0, Auto отдельный opt-in; Auto сохранён по 07 и исходному заданию | `engine/exchange.go`: Framing; conformance invalid_framing |
| М3: Verify общий для двух хостов | Исправлено: Verify(ctx, Document) → VerificationResult, constant-time digest comparison после hash, проверка format/operation; bool недостаточно для безопасной диагностики, поэтому результат с Fault | `engine/exchange.go`; stub/conformance verify_handoff |
| М4: длина ключа | Исправлено: ровно 32 bytes, иначе Begin отказывает | `engine/state.go`: KeyMaterial; conformance key_length |
| М5: fingerprint key не определён | Исправлено: Fingerprint удалён из Finding; journal adapter считает его своим устойчивым ключом, как текущий writer | `engine/events.go`; `docs/engine/contract.md`: События |
| М6: PendingBytes int | Исправлено: uint64 | `engine/exchange.go`: StreamResult |
| М7: лишние v0 metadata/audit/key scope/CaptureRedacted/Auto | Частично исправлено: CaptureRedacted определён как all-member privateCopy без finding values; Auto opt-in; остальное сохранено: TraceID/InstanceID — optional metadata без семантики admission, AuditRequired — уже запрошенный явный opt-in контракта 06, Current(Scope) совместим с global key и нужен для tenant/client; откладывание всех полей с искусственным отказом не даёт выигрыша | `engine/events.go`, `engine/state.go`, `engine/exchange.go`; `docs/engine/contract.md` |

### Ограничения и передача

Реальные алгоритмы и lifecycle-переходы остаются заглушками S2. Mutex уже есть в
типе Exchange; стобы не читают/не меняют state, поэтому блокировка в их телах не
нужна. S9 обязан использовать lock для настоящего состояния и общего Stream.
Таблица conformance расширена до 50 skipped сценариев; существующие ожидания
Abort-only исправлены под точный PassUpstream rollback.

Открытый интеграционный риск: BindBackend не создаёт credential callback в CPA.
S7/S12 должны либо доказать доступность выбранного namespace до history access,
либо отключить persistence и отклонять запросы с parent ID. Свободная смена
credential после binding не разрешена этим контрактом.

Scope правок: прежний корневой engine, docs/engine и отчёт; дополнительно включён
предоставленный файл рецензии, как прямо требует координатор. Root module не менялся.

### Проверки исправленной версии

Из `engine/` выполнено `gofmt -l . && go vet ./... && go test ./... && go test -race ./...`:

```text
gofmt -l .        # пустой вывод, exit 0
go vet ./...     # пустой вывод, exit 0
go test ./...
ok  github.com/andreeyka/llm-guard/engine  0.004s
go test -race ./...
ok  github.com/andreeyka/llm-guard/engine  1.018s
```

`git diff --check` — пустой вывод. Проверяется компилируемый контракт и безопасность
заглушек, не работа восстановителя: 50 conformance-сценариев остаются skipped до S9.

## Продолжение S2: граница с консолью S3

Подготовка: `git merge --ff-only andreeyka/extract-masking-engine-module` успешно
обновил ветку с e27c341 до 4aa82a5, включая контракт S3. Проверен точный список
из `docs/console/engine-boundary.md` и семантика текущего DetectSample.

| Требование | Решение и граница ответственности | Место |
|---|---|---|
| 1. FieldSample | Добавлен отдельный `*FieldSample` в ExampleCase/EvaluationCase (Draft.Cases), включая пустой текст; EndpointID/Path/Key literal в ContextualSample; явный SelectorOnlySample воспроизводит DetectSample с первым key/structure из SampleSelector и без contextual scopes; Document XOR Sample, никакого synthetic JSON | `engine/evaluate.go`; conformance field_sample_context/selector_only/union |
| 2. Fingerprint до удаления Original | Добавлен Dependencies.Fingerprinter — синхронный trusted host callback до redaction/queue; отдельный journal key остаётся у хоста, Original не сохраняется; Finding.Fingerprint/KeyID/Known работают и при metadata/redacted capture; nil/error остаётся unavailable, не нулевой distinct count | `engine/events.go`, `engine/policy.go`; conformance fingerprint_before_redaction/unavailable |
| 3. Тайминги и cache hit | Event.Timing с optional Processing/Mask/Observe/Cache durations и CacheHit; request-side Mask timing, явно определён nesting фаз и cumulative event semantics; nil означает неизвестность/отсутствие lookup, не ноль | `engine/events.go`; conformance request_timings |
| 4. Bytes до обрезки | CapturedBody.TotalBytes/TotalBytesKnown по каждому stage до privacy/truncation, сохраняются без Body при metadata-only; streaming partial отражает наблюдённый префикс, не предполагаемый полный ответ | `engine/events.go`; conformance capture_stage_totals |
| 5. AttemptID | Добавлен host-supplied Correlation.AttemptID, pinned в Begin и unchanged в Event; пустое неизвестно; не выводится из TraceID/sequence; скрытые retries CPA без host signal остаются неизвестными | `engine/exchange.go`; conformance attempt_identity |
| 6. Effective Policy introspection | Явно отнесена к control: хранить принятый catalog/source snapshot с успешной Policy.Revision и публиковать атомарно; UI показывает принятую конфигурацию, не притворяется executable compiled view; общая модель resolution в S6/S8, без второго интерпретатора в UI; неизвестные compiler-only значения не угадываются | `engine/policy.go`: Policy docs; `docs/engine/contract.md`: Effective Policy; conformance control_policy_revision |
| 7. Typed diagnostics | Diagnostic{Code,Field,Rule,File,Detail,Message}; EditorResult.Diagnostics теперь []Diagnostic, Fault.Diagnostics для ошибок Compile/Reload и других операций; неизвестные locators пусты, строки sanitized, S8 не парсит Message | `engine/exchange.go`, `engine/evaluate.go`; conformance typed_diagnostics |

Уточнение к предыдущей таблице М5: вычисление fingerprint по-прежнему принадлежит
хосту с ключом журнала, но откладывать его до EventSink нельзя при запрете originals.
Поэтому добавлен явный callback **до** удаления значений, а не включение CaptureOriginals.
Fingerprint availability не означает полноту distinct analytics за пределами
усечённого MaxFindings. Callback не вызывается для Evaluate без trusted Scope.

Новые DTO не реализуют алгоритмы: существующие fail-closed заглушки не изменены.
Conformance теперь содержит 60 skipped сценариев; реализация и включение тестов — S9.
S8 отображает console Sample/Text без контекста в явный SelectorOnlySample, с
контекстом — в ContextualSample, source selector получает из pinned control model.
Изменений console не сделано, потребительское обновление остаётся S8. Смена
EditorResult.Diagnostics с []string на []Diagnostic — намеренное изменение API.

Ограничения соблюдены: engine/go.mod не менялся, подпакеты не создавались, root и
console modules не затронуты. Host fingerprint key rotation/namespace, реальная
аттестация AttemptID и consistency control source/revision требуют реализации на
стороне соответствующего адаптера, engine не выдумывает недоступные сведения.

### Проверки продолжения S3

Из `engine/` выполнены команды (оба каталога предварительно созданы на диске):

```sh
gofmt -l .
GOCACHE=/home/user/llmguard-research/gocache-s2 GOTMPDIR=/home/user/llmguard-research/gotmp-s2 go vet ./...
GOCACHE=/home/user/llmguard-research/gocache-s2 GOTMPDIR=/home/user/llmguard-research/gotmp-s2 go test ./...
GOCACHE=/home/user/llmguard-research/gocache-s2 GOTMPDIR=/home/user/llmguard-research/gotmp-s2 go test -race ./...
```

gofmt и vet: пустой вывод, exit 0; test:
`ok github.com/andreeyka/llm-guard/engine 0.008s`; race:
`ok github.com/andreeyka/llm-guard/engine 1.030s`, exit 0.
`git diff --check` — пусто; `git diff -- engine/go.mod` — пусто.
Другие модули не менялись и не проверялись. Проверки подтверждают контракт и
безопасность заглушек, а не реализацию новых conformance-сценариев.
