# История контракта engine (S2 → S9 → S11 → S15)

> Архив. Это текст `docs/engine/contract.md` до S19: контракт S2 с поздними
> уточнениями S9, S11 и S15 в порядке их появления. Действующий контракт —
> [docs/engine/contract.md](../../../engine/contract.md); при расхождении верен он.
> Здесь сохранены обоснования решений и таблицы «что изменилось против S2».
> Значение ScanBytes PerKiB = 48 KiB ниже устарело: в коде 64 KiB.


Статус: **реализация, ядро запечатано** (S9, S15). Заглушки S2 заменены настоящим
движком поверх ядра `engine/internal/<pkg>`. Решения и уточнения S9 собраны в разделе
[«Реализация S9»](#реализация-s9-решения-и-уточнения), публичная поверхность модуля —
в разделе [«Публичная поверхность (S15)»](#публичная-поверхность-s15) в конце
документа; при расхождении с ранними разделами действуют они.

Модуль `github.com/andreeyka/llm-guard/engine`, Go 1.26.0. Публичных пакетов два:
`engine` (обмен, поток, история, события, Evaluate) и `engine/rules` (модель
правил для control). Ядро — `engine/internal/<pkg>`, вне модуля его импортировать
нельзя. Сторонние зависимости — только yaml.v3, x/net, x/text; cgo нет.

## Источники и приоритет решений

Основа: [10](../10-execution-plan.md),
[00](../00-summary.md),
[06 §3–4](../06-architect-design-v2.md),
[07 §3.2](../07-review-developer.md),
[08 §1](../08-review-engine.md).
Уточнения этой версии: [рецензия Claude](../impl/S2-review-claude.md)
и задание координатора на устранение двух блокеров. Полная таблица решений по
всем замечаниям — [отчёт S2](../impl/S2-engine-contract.md).

## Действия и жизненный цикл

`Compile` создаёт immutable Policy со Style/Budget/Capture, `New` владеет кешем.
`Begin` закрепляет ревизию до чтения тела; Reload меняет только будущие обмены.
Document.Format/Operation сверяются с Begin: повторение декларации намеренно
проверяет фактический payload, а не позволяет взять чужой OriginalRequest.

| Направление | Действие | Правило |
|---|---|---|
| Запрос | Reject=0 | Не отправлять bytes |
| Запрос | ForwardProtected | Complete, nil Fault; отправить ровно Body |
| Запрос | ForwardObserved | Только явно выбранный ObserveMode, Complete, nil Fault; защиты не обещает |
| Ответ | Abort=0 | Не отдавать bytes, завершить transport |
| Ответ | Deliver | Отдать результат с nil Fault |
| Stream.Push | Hold | Пустой output, nil Fault; ждать следующий chunk |
| Ответ/поток | PassUpstream | Отдать ровно возвращённые upstream bytes; Partial=true; Fault может быть диагностическим |

ForwardObserved — осознанный режим наблюдения, не fail-open при ошибке.
Успешный observe имеет FieldsProtected=0; Event.Mode/RequestAction позволяют
консоли отличить его от защиты. При любой ошибке запроса остаётся Reject.
Никакого ForwardUnprotected или Open в движке нет. Неизвестные действия отказывают.

После одного Mask вызывается Restore либо StartStream/Push/Stream.Finish.
Повторный Mask запрещён, в том числе после ошибки первого. Body возвращает
независимую копию результата; Digest — SHA-256. Verify(ctx, Document) сверяет
format/operation и digest (constant-time сравнение digest), возвращает
VerificationResult без пары result/error. Проверка не заменяет trusted scope,
backend binding и ownership executor. Digest не является аутентификацией.

### Паритет ответа с прокси

ResponseInfo содержит фактические Format, StatusCode, MediaType, Framing.
Отсутствующие/невалидные status/framing, несовпадение protocol identity, неправильный
lifecycle, cancellation и обязательный audit failure дают Abort.
FramingInvalid=0; Auto — явный opt-in. RawSSE принимает произвольные разрезы bytes;
JSONDocument — один полный bare JSON event на Push. Auto ограниченно буферизует
определение framing. Engine не переводит форматы.

Non-2xx и non-JSON buffered responses проходят как PassUpstream без восстановления.
Пустой MediaType означает отсутствующий/неразобранный Content-Type и также non-JSON.
Поток non-2xx или с media type вне SSE/JSON сразу работает в pass-through.
Восстановление с parse error, provider error/refusal, response.failed, превышением
pending limits либо незавершённым маркером переключается на PassUpstream.

Buffered Body — точная копия входа. В потоке rollback выдаёт **удержанные байты
апстрима с первого ещё не выданного входного байта**, а следующие Push продолжают
отдавать вход без преобразования. Уже отправленный восстановленный префикс не
повторяется; запрещено реконструировать upstream bytes из восстановленного текста.
Partial=true сохраняется до конца. Fault объясняет деградацию, но только действие
PassUpstream разрешает выдачу при Fault. Хост не подставляет свой original buffer.

Upstream failure может сбросить удержанные upstream bytes, не синтезируя успешный
EOF/SSE done. ClientCanceled/DeadlineExceeded не выдают хвост. Payload вместе с
Done сначала проходит Push. Stream.Finish выдаёт 0..N кадров; повтор не выдаёт их
снова. Exchange.Finish не выдаёт bytes, сообщает доставку и выполняет cleanup.
Partial/pass-through, failed/canceled response не публикует child history.

### Конкурентность и доставка

Exchange содержит внутренний mutex; Stream использует тот же lock. State validation
внутри lock защищает от гонок Mask/Restore/Finish/cleanup. Повторный несовместимый
вызов после захвата lock даёт invalid_state; Finish идемпотентен. Хост по-прежнему
определяет порядок chunk/EOF — mutex не восстанавливает транспортный порядок.
Копировать Exchange/Stream нельзя. Engine, Store, Keys, Sink конкурентны.
Input buffers неизменяемы во время вызова, retained/output slices независимы.

Delivery.WrittenBytesKnown разрешает передать фактически записанный префикс
в координатах **конкатенации engine output**, включая SSE framing. Engine
фильтрует restored findings до полностью записанных spans, как нынешний
WireStream.ConfirmedThrough(written). После host translation/re-encoding без
корректного отображения offset задаётся unknown; CPA обычно передаёт unknown.
Event.ConfirmationKnown сохраняет эту неопределённость. Delivery levels не вводятся.
Наличие written bytes само по себе не разрешает публикацию истории.

Context deadlines кооперативны, не прерывают regexp посреди вызова. MaskTimeout и
StreamIdleTimeout дополняют host deadline; keep-alive без прогресса idle не продлевает.
Для cleanup после отмены хост предоставляет отдельный ограниченный context.
Хост владеет routing, retries, transport closure, availability плагина и доступом
к журналу; Close не закрывает host-owned зависимости.

## Backend, история, ключи

Begin требует доверенные Tenant/Client, но допускает пустой Backend для before-hook.
BindBackend привязывает реальный namespace provider/format/credential один раз:
до Mask либо после Mask для запроса **без parent ID**, до response и persistence.
Повтор с тем же Backend — no-op, другой — terminal backend_mismatch, включая retry
с другим credential. Request с parent ID и неизвестным Backend отклоняется до
history Load; угаданный shared backend недопустим. Если CPA не может аттестовать
выбранный credential, continuity/persistence должны быть отключены. Этот контракт
не доказывает наличие нужного callback в CPA: S7/S12 должны проверить host API.
Scope-dependent replacement cache при незаданном Backend отключён.

KeyProvider.Current может получить пустой Backend: допустим стабильный tenant/client
или существующий global key; provider с обязательным backend обязан отказать.
После binding ключ не меняется посреди обмена. KeyMaterial.Bytes — ровно 32 bytes,
иначе Begin отказывает. ID ключа изолирует cache; Tenant/Backend не выводятся из
сменяемого marker key. Storage encryption keys — ответственность S10.

StateSnapshot содержит ChainID и typed ReplacementPair с Original, alias type/group
и полным Origin. Load возвращает копию, TTL не продлевает. Publish — атомарный
put-if-absent-or-identical: сравнивает mapping/alias group без порядка и provenance.
Пустые пары — известный родитель без подмен (S11: чистый ответ тоже продолжается). Пустой ChainID создаёт цепочку; идентичный повтор с пустым или
равным ChainID не продлевает TTL; новая публикация продлевает цепочку; конфликт — ошибка.
Renew продлевает только исходный loaded parent, может восстановить его после expiry,
не сохраняет child secrets. Уже renewed/published completedID — no-op без renewal.
TTL задаётся store, как state.History. Snapshot всегда изолирован полным Scope.

Original имеет json:"-" для защиты от случайного JSON, но не является безопасным
логируемым DTO. Durable store использует явный codec/schema, AEAD и scope associated
data; generic json.Marshal не сохраняет originals. Memory store codec не требует.

## Бюджет и Coverage

Сохранено решение 00/10: масштабируются только Candidates и ScanBytes:
`min(HardCap, Base + PerKiB*ceil(decodedBytes/1024))`, арифметика с насыщением.
MaxBodyBytes проверяется до allocations; все absolute limits и HardCap положительны.
Нет Accounting и отдельного VerificationBytes. Единственный учёт — measured с
fast matcher; legacy scan units `(len+1)*rules` нельзя переносить как measured defaults.

| Старый domain.WorkLimits | Контракт | Тип |
|---|---|---|
| Candidates | Candidates | ScalingLimit |
| ScanBytes / ChargeVerification | ScanBytes | ScalingLimit, физическая работа verifier |
| Tokens | InputMarkers | Абсолютный, не model tokens |
| ItemHashBytes | ItemHashBytes | Абсолютный |
| FieldHashBytes | FieldHashBytes | Абсолютный |
| NewTextBytes | NewTextBytes | Абсолютный |
| Occurrences | Occurrences | Абсолютный |
| OutputBytes | OutputBytes | Абсолютный; usage — peak |

Замечание о росте пяти measured-счётчиков справедливо; предложение изменить их тип
отклонено как противоречащее принятому объёму. Абсолютный лимит не становится
бесполезным, если допускает большой body: он ограничивает суммарные повторные hash,
число findings и expansion независимо от InputBytes. MaxBodyBytes не обещает, что
любая структура меньшего размера вместится во все остальные budgets.
S1/S9 обязаны калибровать absolute caps вместе с MaxBodyBytes, field count/cache и
replacement expansion на 100 KB/1.6 MB. Значения по умолчанию должны иметь один
источник в перенесённом S1 коде, а не дублироваться здесь. Контракт defaults не задаёт.
Cache hit списывает фактические hash/output и replayable logical charges, но не
несостоявшиеся физические scan. Observe best-effort не превращает незавершённое
основное наблюдение в успех.

Coverage.Complete относится к полям, определённым format walker registry.
Неизвестный item type внутри model-visible content/parts/input контейнеров —
непокрытый input, отказ. Члены верхнего уровня всех четырёх форматов
описывает реестр `requestMembers` (см. «Запрос»): текст читается, идентификаторы
проверяются по форме, опции не читаются, а член вне реестра читается целиком.
Проверка — реальные
provider fixtures плюс unknown item mutations. PrivateCopy намеренно строже:
он сканирует все JSON names/values.

## Evaluate: пять операций без утечки walker в консоль

Все document-based inputs принимают Document и EndpointID; извлечение полей,
числовых структур и SourceParts делает engine. EvaluationField — только output:
Path по синтаксису protocol walker, Key, Structure и EndpointID вместо Selector/Role.
Text возвращается только по явной capture policy.

1. EvaluateReplay: Document, EndpointID, compiled Against; IncludeObserve включает
   observer обеих политик. Результат — обе ревизии и findings по извлечённым полям.
2. EvaluateExamples: либо Cases с Document/EndpointID и WantMatch, либо HitExampleRequest
   с Document/EndpointID/Path/decoded Hit span/RuleID/ContextBytes и optional RuleYAML.
   Второй вариант строит hit snippet с расширением контекста без чужих находок.
   Ошибочные/неоднозначные координаты отказывают. HitExampleResult учитывает capture.
3. EvaluateDraft: compiled Draft/alone и corpus Cases с Document/EndpointID,
   сравнение с current без Reload/history side effects.
4. EvaluatePrivateCopy: все JSON names/values по mask/observe правилам, issued aliases
   не считаются секретами; ContainsOnly без копирования либо выдача чистого тела
   целиком. Ошибка не означает Contains=false success.
5. EvaluateEditor: целое RuleYAML, включая flags/macros/selectors; результат validation,
   expanded pattern, capture names и registries templates/macros/checks/boundaries/
   layouts/structures/categories/actions/specificities/flags/keywords/entity types.
   Пустой YAML — metadata only; IncludeRegistries включает реестры.

Invalid tagged union отказывает. Accepted=false/Fault запрещает интерпретировать
пустые findings как отсутствие секретов. Compile не повторяет полный каталог на
каждый preview; Evaluate использует compiled policies, кроме isolated draft YAML.

## События и capture

Event хранит Mode/RequestAction, полные RequestFindings/ObservedFindings до усечения,
Shadowed{Rule,By,Count} и признак усечения списка. Shadowed и Findings ограничены
MaxFindings независимо; counters не усечены. Finding сохраняет source/output/decoded
spans, SourceParts/Frames, source revision, observe/CoveredBy.

Fingerprint вычисляет host-owned Fingerprinter собственным устойчивым ключом
до удаления Original; контракт этого callback уточнён ниже для границы с S3.
TraceID/InstanceID остаются optional metadata без влияния на безопасность.
AuditRequired остаётся явным opt-in durable synchronous sink; обычный sink —
bounded async с видимыми drops. Engine никогда не обещает fsync обычного sink.

CaptureMetadata=0 ничего чувствительного не хранит. CaptureRedacted сохраняет только
тела, прошедшие all-member privateCopy, без finding values; ошибка проверки опускает
тело. CaptureOriginals и IncludeFindingValues разрешают originals/replacements.
Лимиты каждого из четырёх тел и privacy применяются до копирования/очереди.
Для старого defaults host явно выбирает originals и 128 KiB; нули не раскрывают bytes.

## Старый код → контракт и миграция

| Старый код | Контракт |
|---|---|
| guard.Turn | Exchange/Mask/Restore/Finish, внутренний lifecycle lock |
| protocol.WireStream | Stream Push/Finish, 0..N, Hold, PassUpstream rollback |
| state.History/Pairs | StateStore/StateSnapshot/ReplacementPair; Save → Publish |
| domain.WorkBudget | BudgetPolicy/ScalingLimit/WorkCounters |
| journal.Hit/Record/Body | Finding/Event/CapturedBody, fingerprint остаётся у sink |
| guard.Style | PolicySpec.Style |
| rulesmgr.Manager.build | Compile + Reload |
| inspector replay/examples/editor | Пять Evaluate variants с Document |

Новый API не compatibility wrapper. Хосты обязаны обрабатывать ForwardObserved,
PassUpstream, deferred backend, Verify, explicit framing и optional written offsets.
Коррекция рецензии меняет первоначальную семантику Abort-only ответа и Fields-based
Evaluate; потребители S7/S8/S9/S11 должны брать эту ревизию.

Вне v0: Correlation.Generation/ParentID, delivery levels, KeyProvider.Lookup,
ConfigProvider.Watch (control остаётся снаружи), DeleteChain, codec/epoch в snapshot,
универсальный RedactWholeField, Coverage.Fields и второй accounting mode.

## Граница с консолью S3 (продолжение S2)

Эти уточнения закрывают список из
[docs/console/engine-boundary.md](../../../console/engine-boundary.md) для версии S3
4aa82a5. Они имеют приоритет над прежней формулировкой «fingerprint только у sink».
Модуль console здесь не меняется: преобразования выполняет S8, реализацию — S9.

### Свободный образец и диагностика

ExampleCase.Sample и EvaluationCase.Sample принимают `*FieldSample`, включая
пустой текст. Input union: либо Document с Format/Operation и outer EndpointID,
либо Sample с нулевым Document и пустым outer EndpointID. Смешение — invalid input.
Replay и HitSnippet продолжают принимать полный Document; synthetic Chat JSON
для sample недопустим. FieldSample имеет Text/EndpointID/Path/Key и явный Mode:

- ContextualSample (ноль) буквально сохраняет context и применяет scope; недостающие
  значения не выводятся из URL/текста, Selector должен быть nil.
- SelectorOnlySample — явный legacy DetectSample: context strings пусты, вместо них
  optional SampleSelector{Keys,Structure} из pinned rule. Как старый DetectSample,
  используется первый key либо structure; nil selector — plain text. Scope-фильтры
  endpoint/path не применяются, но checks/boundaries/budget сохраняются. Числовые
  JSON-структуры реального запроса всё равно требуют Document/walker.

S8 отображает отсутствие console Endpoint/Path/Key в **явный** SelectorOnlySample;
при заданном контексте выбирает ContextualSample. Mode не угадывается движком.
Для draft/current/candidate используется одна семантика input; sample не доказывает
production HTTP coverage. Rule selector control берёт из того же pinned source,
а не синтезирует в браузере.

`Diagnostic{Code,Field,Rule,File,Detail,Message}` используется в EditorResult.Diagnostics
и Fault.Diagnostics (включая ошибки Compile/New/Reload). Code стабилен, Field — путь
поля схемы, Rule — ID, File — логическое Layer.Name. Неизвестные locators пусты.
Message/Detail безопасны: без исходных секретов, stack trace и raw dependency error.
S8 копирует их в console.Problem без разбора текста; host auth/IO ошибки остаются
ответственностью control. Fault.Code/Stage/Reason сохранены для data-path.

### Отпечатки без сохранения originals

Dependencies.Fingerprinter — доверенный concurrency-safe callback хоста:
`Fingerprint(ctx, FingerprintRequest{Scope,Original}) (ValueFingerprint,error)`.
Он вызывается синхронно для сохраняемых live-event findings **до удаления Original**
и до передачи EventSink, даже при metadata/redacted capture. Callback не имеет права
сохранять, логировать, сериализовать или ставить original в очередь; engine не включает
CaptureOriginals ради fingerprint. Отдельный ключ журнала остаётся у хоста, marker
key и обычный unkeyed hash не подходят.

Finding содержит Fingerprint/FingerprintKeyID/FingerprintKnown. KeyID включает
namespace и epoch: значения сравнимы только при одинаковом KeyID. При deferred
Backend хост выбирает стабильный tenant/client namespace либо возвращает unavailable.
Nil callback, ошибка или пустой результат дают Known=false; analytics показывает
недоступность, не «ноль distinct». Raw ошибки callback наружу не попадают, masking
не превращается в fail-open и обязательный audit не обходится. Evaluate не имеет
trusted scope и callback не вызывает. Усечение findings ограничивает полноту distinct
аналитики; нельзя объявлять её полной за пределами retained данных.

### Метрики и attempts

Event.Timing содержит optional duration Processing/Mask/Observe/Cache и CacheHit.
Processing — wall-time всего вызова Mask, включая fingerprint callback, без чтения
тела, ожидания провайдера, restore и Finish. Mask — enforcing work, Observe — observer
work, Cache — суммарные cache lookup/replay/store внутри этих фаз. Времена могут
вкладываться: их нельзя складывать как непересекающиеся интервалы. Nil — неизвестно,
измеренный ноль — ноль. CacheHit=true при хотя бы одном hit, false при всех misses,
nil без lookup/при disabled cache. В последующих событиях это повторяемый итог
request, не дельта для суммирования. S8 конвертирует Duration в nanoseconds.

CapturedBody.TotalBytes/TotalBytesKnown — decoded bytes данного stage **до** privacy
и truncation. Known zero отличается от не посещённого stage. Даже при metadata-only
Capture передаёт измеренные totals без Body; nil Capture означает неизвестность.
При обрыве потока totals отражают реально прочитанный/выданный префикс, Event.Partial
не даёт принять его за предполагаемый полный ответ. ProtectedRequest — engine output,
не provider wire после перевода хостом. S8 не вычисляет totals как len(усечённого Body).

Correlation.AttemptID — непрозрачный ID хоста, pinned в Begin и неизменный в Event.
Пустое значение неизвестно. Оно не выводится из TraceID, RequestID или sequence.
Один Exchange — один lifecycle; повторная выдача его события не новая попытка.
Для отдельной атрибуции retries хост создаёт отдельные exchanges, соблюдая запрет
повторного Mask уже преобразованного body и правила Backend. Engine не придумывает
ID скрытых credential attempts CPA; такие attempts без host signal неизвестны.

### Effective Policy принадлежит control

Публичный view внутреннего executable catalog не добавляется: resolution/provenance,
редактирование layers и публикация принадлежат control. Control сохраняет immutable
snapshot источников и catalog metadata вместе с успешной Policy.Revision; candidate
при неудаче Compile/Reload не становится видимым current. Source и policy публикуются
атомарно в control, а уже начавшиеся exchanges используют pinned revision.

Catalog UI показывает **принятую конфигурацию** (action/scope/tags/source из того же
snapshot), не заявляет интроспекцию внутренних regexp/оптимизаций/default expansion.
Resolution строится на общей модели rules/control при S6/S8, а не повторной реализации
семантики в UI. Control обязан передавать в Compile ровно те layers, которым соответствует
snapshot, и учитывать validation engine. Если данных об эффективном значении нет в
принятой модели, оно unknown; UI не угадывает результат компилятора. Таким образом,
Revision доказывает соответствие принятого source, но не раскрывает внутренний план
исполнения. Будущая потребность показывать именно executable normalized rules требует
отдельного compiled view; она не имитируется вторым компилятором в консоли.

## Проверки

Все 60 сценариев `TestConformance` (engine/conformance_test.go) — исполняемые
тесты; таблица проверяет, что их ровно 60. `FuzzStreamCuts` режет поток в любой
позиции (маркер, UTF-8, JSON-экранирование, CR/LF/CRLF, `data:` без пробела).
`BenchmarkMaskingCorpus` сравнивает публичный API с прямым maskcore.
Из engine/: `gofmt -l . && go vet ./... && go test ./... && go test -race ./...`.

## Реализация S9: решения и уточнения

Этот раздел — нормативная часть для v1. Он закрывает три пробела, найденные
плагином (S7), фиксирует семантику истории для S10 и описывает каждое место, где
реализация уточняет или минимально меняет контракт S2.

### Пробел 1. `DefaultBudget` — единый источник значений по умолчанию

`engine.DefaultBudget() BudgetPolicy` возвращает откалиброванные S1 значения
(единицы measured, быстрый matcher):

| Поле | Значение |
|---|---|
| ScanBytes | base 4 MiB, per_kib 48 KiB, hard_cap 256 MiB |
| Candidates | base 8192, per_kib 256, hard_cap 512 Ki |
| InputMarkers | 4096 |
| ItemHashBytes, FieldHashBytes, NewTextBytes, OutputBytes | 64 MiB |
| Occurrences | 256 Ki |
| MaxBodyBytes | 32 MiB |
| MaxPendingStreamBytes | 4 MiB |
| MaxPendingFrames | 8192 |
| MaskTimeout, StreamIdleTimeout | 0 (дедлайн не добавляется) |

Источник счётчиков работы — `domain.DefaultWorkPolicy()` (S1); три лимита тела и
потока заданы здесь же, в одном месте. Правило «ноль = значение по умолчанию»
**не** вводится: `Compile` по-прежнему отклоняет нулевые и неполные бюджеты, а хост
начинает с `DefaultBudget()` и переопределяет отдельные поля. Так конфигурация
без бюджета остаётся fail-closed, а значения по умолчанию не дублируются в хостах.
Прокси (S11) и плагин (S12) берут значения отсюда; копии в `internal/config`
удаляются при переводе прокси.

### Пробел 2. AttemptID после Begin: `Exchange.BindAttempt`

Патч CPA (б) сообщает `execution_attempt` только after-хукам, а Begin вызывается
в before-хуке. Добавлен метод по аналогии с BindBackend:

```go
func (x *Exchange) BindAttempt(ctx context.Context, attempt string) BindingResult
```

- AttemptID задаётся в Begin или **один раз** позже через BindAttempt; позже
  Finish привязать нельзя (invalid_state).
- Повтор того же ID — no-op; другой ID — `attempt_mismatch`, обмен остаётся
  рабочим: новая попытка — это новый обмен, как и раньше.
- События, выданные до привязки, несут пустой AttemptID («неизвестно»); события
  после — привязанный. События кумулятивны, поэтому последнее событие обмена
  всегда содержит итоговый AttemptID. Движок по-прежнему не выводит попытку из
  TraceID или порядка событий.

### Пробел 3. Реестр EndpointID и форматов

EndpointID — имя эндпоинта в **том же пространстве имён, что `scope.endpoints`
YAML-правил**. Движок использует его только как контекст поля для правил со scope
и для изоляции кеша; маршрутизацию не делает, Format/Operation из него не выводит
и из payload его не читает. Требования: 1–128 байт печатного ASCII без пробелов и
без `*` (glob-символ scope). Пустой или иной ID — отказ в Begin и Evaluate.

Откуда хост берёт ID:
- хост со своей таблицей маршрутов (прокси, `endpoints.d`) — ID этой таблицы,
  а для принятых запросов вне таблицы — `engine.CompatibleEndpoint` (`compatible`);
- хост без таблицы (плагин CPA) — реестр движка `engine.Endpoints()` /
  `engine.DefaultEndpoint(format, operation, streaming)`:

| Format | Operation | Streaming | EndpointID |
|---|---|---|---|
| openai-chat | generate | любой | `openai-chat` |
| openai-responses | generate | любой | `openai-responses` |
| claude | generate | любой | `anthropic-messages` |
| gemini | generate | нет / да | `gemini-generate` / `gemini-stream` |
| любой | count_tokens | — | `compatible` |

ID реестра совпадают со встроенной таблицей прокси, поэтому правило со
`scope.endpoints: [anthropic-messages]` выбирает один и тот же трафик в прокси и
в CPA. Шаблоны маршрутов gin (`/v1beta/models/*action`), которые S7 передаёт
сейчас, этому реестру не принадлежат: S12 переходит на `DefaultEndpoint`.

### История: TTL цепочки, Prune, отсоединённые копии, Renew

Эта семантика обязательна для **любой** реализации StateStore — памяти и
постоянного хранилища S10:

1. **TTL у цепочки, не у ответа.** Все ответы цепочки делят один срок. Новая
   публикация и Renew продлевают срок всей цепочки; идентичный повтор — нет.
2. **Истёкшая цепочка удаляется целиком.** Load не видит ни одного её члена;
   Publish под тем же ID начинает новую цепочку. Удаление ленивое (при доступе) и
   периодическое: `MemoryStore.Prune()` удаляет все истёкшие цепочки, хост вызывает
   его по таймеру (например, раз в min(TTL, 1 мин)). S10 делает то же своей уборкой.
3. **Exchange держит отсоединённую копию.** Load возвращает независимый снимок;
   обмен закрепляет его в Mask и не зависит от последующих Prune/перезаписи.
4. **Renew восстанавливает предка после истечения.** Если продолжение без
   сохранения (`store:false`) завершилось после истечения цепочки, Renew
   републикует ровно тот снимок родителя, который обмен загрузил, и не сохраняет
   пары потомка. Повторный Renew того же completedID — no-op без продления.

Load, Publish и Renew с пустым компонентом Scope или пустым ID возвращают
ошибку, а не промах: это ошибка хоста, а не отсутствие истории.

`engine.NewMemoryStore` теперь возвращает `(*MemoryStore, error)` с методом Prune
(было: `(StateStore, error)`); `*MemoryStore` реализует StateStore. Память
реализована над `engine/internal/state.MemoryHistory` (Scope → Project=Tenant,
Upstream=Backend, Client=Client).

### Политика и движок

- `PolicySpec.Builtins == nil` — встроенный каталог (`rules.FS`, go:embed в `engine/internal/builtin`).
  Хост, которому нужен изолированный каталог (alone-превью), передаёт свой fs.FS.
- `Layer.Name` обязателен: это File в диагностике. `rules.yaml` — консольный слой.
- Revision = SHA-256 правил по порядку, исключений и **всех настроек политики**
  (Mode, Style, Failure, Budget, Capture). Одинаковый вход — одинаковая ревизия.
- `Policy.Mode()` возвращает режим (для хоста и статуса).
- New/Reload отказывают, если зависимости не обслуживают политику: mask без Keys,
  AuditRequired без Events, кеш без положительного TTL.
- Close идемпотентен: останавливает приём, сбрасывает кеш; начатые обмены
  доживают без кеша.
- Observe-правила по умолчанию **best-effort** (решение координатора): сбой
  observe-прохода (бюджет, ошибка) не отменяет готовое маскирование — запрос
  проходит, `Coverage.ObserveSkipped=1`, `Coverage.Reason="observe_skipped: <код>"`.
  Строгий режим — явный opt-in `FailurePolicy.ObserveStrict=true`: тогда сбой
  отклоняет запрос (`observe_failed`). Отмена контекста запроса отклоняет всегда.
  Поле `ObserveBestEffort` из S2/v1-черновика заменено на `ObserveStrict`.

### Коды отказа

`Fault.Code` — стабильные константы `engine.Code*`, `Fault.Stage` — `engine.Stage*`.
Reason — безопасная деталь (имя счётчика бюджета, `invalid_json`, причина отката).

| Код | Когда |
|---|---|
| `invalid_policy`, `invalid_options` | Compile/New/Reload |
| `engine_unavailable` | нулевой, nil или закрытый движок/обмен |
| `invalid_input`, `invalid_state`, `invalid_framing` | аргументы, порядок жизненного цикла, framing |
| `format_mismatch`, `operation_mismatch`, `digest_mismatch` | сверка Document/ResponseInfo/Verify |
| `backend_mismatch` (терминальный), `backend_required`, `attempt_mismatch` | привязки |
| `key_unavailable` | KeyProvider упал или дал не 32 байта |
| `body_limit`, `work_budget_exceeded` (Reason = счётчик) | бюджет |
| `unsupported_input`, `unsupported_stream` | walker не покрывает вход; поток нельзя восстановить |
| `missing_parent`, `history_unavailable` | история |
| `observe_failed`, `audit_failed` | observe без best effort; обязательный аудит |
| `canceled`, `deadline_exceeded`, `idle_timeout`, `client_canceled` | контексты и поток |
| `restore_failed`, `upstream_failure` | диагностика при PassUpstream |

### Запрос

- Mask читает из тела только верхнеуровневые `stream`, `previous_response_id`,
  `store`, `thread` — однопроходным сканером без разбора остального; дубликаты
  этих ключей — отказ. Parent ID: Responses `previous_response_id`, Claude
  `thread.previous_message_id` при `thread.type=continue`. Публикация: Responses
  при `store` ≠ false, Claude при `thread.type` create/continue; иначе Renew предка.
- Транспорт может сообщить о продолжении то, чего нет в теле (S16, WebSocket
  Responses). `BeginRequest.ProviderRetains` — провайдер хранит каждый ответ
  соединения независимо от `store`: завершённый ответ публикует историю как
  сохранённый. `BeginRequest.Continues` — ID родителя для тела, которое родителя
  не называет (`response.append` шлюза продолжает последний ответ сессии);
  собственный `previous_response_id` тела важнее. Родитель из `Continues`
  загружается так же, как из тела: без истории — `missing_parent`.
- `Completion.ResponseID` — ID, под которым Finish опубликовал или продлил
  историю; пусто, если публикации не было.
- `Completion.Completed` — ID ответа, завершённого провайдером в этом обмене,
  опубликован он или нет. Транспорт, продолжающий неявно (провайдер хранит
  каждый ответ), берёт его как следующий `Continues`: продолжение ответа без
  истории тогда отклоняется (`backend_required`/`missing_parent`), а не
  начинает новый разговор.
- Верхний уровень всех четырёх форматов описывает реестр `requestMembers`
  (`engine/internal/protocol/registry.go`), общий для HTTP и WebSocket. Каждый член —
  одно из четырёх:
  - разговор — обходится как текст модели. Responses: `input`,
    `instructions`, `tools`, `text`. Chat: `messages`, `tools`. Claude:
    `messages`, `system`, `tools`. Gemini: `contents`, `systemInstruction`,
    `tools`;
  - текст — правила читают его как поле документа:
    - `metadata` (ключи и строковые значения), `user`, `safety_identifier`,
      `prompt_cache_key`;
    - в Responses — `client_metadata` и переменные `prompt`;
    - в Chat — `stop`, `prediction`, `web_search_options`, описания в
      `response_format` и `functions`;
    - в Claude — `metadata.user_id`, `stop_sequences`, `mcp_servers`
      (в том числе `authorization_token`, если правила его узнают), описания
      в `output_format` / `output_config`;
    - в Gemini — `labels` (ключи и значения), а в `generationConfig`
      `stopSequences` и описания `responseSchema` / `responseJsonSchema`;
  - идентификатор — токен из букв, цифр и `._:-/` до 256 байт, иначе отказ;
    не переписывается. Это `previous_response_id`, `conversation`,
    `prompt.id` / `version`, Claude `container` и `thread`, Gemini
    `cachedContent` и `modelArmorConfig`;
  - опция — числа, флаги, перечисления, имя модели; не читается;
  - учётные данные для провайдера (`provider_credential`, реестр
    `providerCredentials` в `engine/internal/protocol/credentials.go`). Это значение,
    которым провайдер пользуется сам: Claude
    `mcp_servers[].authorization_token`; Responses `tools[type=mcp]`
    `.authorization` и `.headers.*`; Gemini/Vertex
    `tools[].retrieval.externalApi.apiAuth.apiKeyConfig.apiKeyString`. Оно не
    читается и не переписывается. Во всех захваченных телах (`Capture`) на
    его месте стоит `"[provider_credential]"`, поэтому в событиях нет ни
    оригинала, ни находки. Тело, в котором учётные данные нельзя найти (не
    JSON, но упоминает их имена), не сохраняется. `PolicySpec.ProviderCredentials`:
    `allow` (по умолчанию) или `block` — тогда Mask отказывает с кодом
    `provider_credential`. `engine.RedactProviderCredentials(format, body)`
    ставит ту же отметку в теле, которое хост сохраняет сам; пустой формат
    означает учётные данные всех форматов.

  Члены Gemini объявлены в обоих написаниях, camelCase и snake_case. Член вне
  реестра читается целиком, ключи и значения. Неверная форма
  текстового члена — отказ `unsupported_input`. Маркеры детерминированы в
  scope, поэтому `prompt_cache_key` с найденным значением остаётся
  стабильным, и кеш промптов провайдера продолжает работать.
- Поток считается заявленным, если `BeginRequest.Streaming` или `"stream": true`.
  Для заявленного потока в mask-режиме Mask проверяет, что потоковый ответ можно
  восстановить (`unsupported_stream` иначе). StartStream на обмене, поток которого
  не был заявлен, отказывает `unsupported_stream`.
- Coverage: FieldsVisited — поля, прочитанные правилами (включая поля фрагментов из
  кеша); FieldsProtected — число различных путей полей с заменой; FieldsSkipped — 0
  (walker отказывает вместо пропуска). **Complete ставится только если обойдено всё
  текстовое в формате**; см. «Реестр форматов» ниже.
- Кеш используется только в mask-режиме и только при привязанном Backend; ключ
  записи включает ревизию, Tenant, Client, Backend и ID ключа маркеров.
- MaskTimeout покрывает **весь** вызов Mask, включая fingerprint-callback, захват
  и событие. После host-callback проверяется контекст: отменённый или истёкший
  контекст даёт Reject (`canceled`/`deadline_exceeded`), даже если маскирование
  успело завершиться. Ошибка Fingerprinter без отмены контекста — по-прежнему
  только `FingerprintKnown=false`.
- Повторный Mask — **терминальный** `invalid_state`: обмен больше не отдаёт Body и
  Digest, Verify/Restore/StartStream отказывают; Finish выполняет очистку.

### Реестр форматов

Обходчик запроса (`engine/internal/protocol/registry.go`) знает каждый тип элемента и части
каждого формата. Каждая запись либо **текстовая** — обходит все места, где тип несёт
текст для модели, — либо **медиа/opaque** — явно объявляет, что текста нет. Всё
незарегистрированное отклоняется (`unsupported_input`). Что именно чувствительно в
обойдённом тексте, по-прежнему решают YAML-правила.

| Формат | Контейнер | Текстовые | Медиа/opaque |
|---|---|---|---|
| Chat | `messages[].content` части (`type`) | `text`, `refusal` | `image_url`, `input_audio`, `file` |
| Chat | поля сообщения | `content`, `refusal`, `tool_calls[].function.arguments` (JSON), `tool_calls[].custom.input`, устаревший `function_call.arguments` (JSON) | — |
| Responses | части (`type`) в `content`, `instructions`, `output`, `summary` | `input_text`, `output_text`, `summary_text`, `reasoning_text`, `refusal` | `input_image`, `input_file`, `input_audio` |
| Responses | элементы `input[]` (`type`) | без type / `message`; `function_call` (arguments JSON); `function_call_output`, `custom_tool_call`(_output); `reasoning` (summary, content); `mcp_call`, `mcp_approval_request` (arguments JSON + строки); `mcp_approval_response` (reason); `mcp_list_tools`, `additional_tools` (описания); `web_search_call`, `computer_call`, `local_shell_call`(_output), `shell_call`(_output), `apply_patch_call`(_output), `file_search_call`, `code_interpreter_call` — все строки элемента, кроме технических (`id`, `type`, `call_id`, `status`, `name`, `server_label`, `container_id`, `encrypted_content`, …); семейство `*_call` с объектом `action` — так же все строки | `image_generation_call`, `computer_call_output`, `item_reference`, `compaction`, `configuration_update` |
| Claude | части (`type`) в `system`, `content`, `tool_result.content` | `text`, `thinking`, `tool_use`/`server_tool_use`/`mcp_tool_use` (input), `tool_result`/`mcp_tool_result` (content рекурсивно), `document` (title, context; source `text` → data, `content` → части рекурсивно), `search_result` (title, source, content), `web_search_tool_result` (строки, кроме url и encrypted_content) | `image`, `redacted_thinking`, `container_upload`; `document` с source `base64`/`url`/`file` |
| Gemini | части `parts[]` — union по имени члена | `text`, `functionCall`/`function_call` (args), `functionResponse`/`function_response` (response), `executableCode`/`executable_code` (code), `codeExecutionResult`/`code_execution_result` (output) | `inlineData`, `fileData`, `videoMetadata`, `thought`, `thoughtSignature`, `partMetadata` (и snake_case) |

Подписанные части (thought/thoughtSignature/signature) читаются, но не
переписываются: находка в них — `invalid_opaque_component`. Тест
`TestRegistryCoversEveryFormat` требует фикстуру на каждую запись реестра и
проверяет, что ни один текст зарегистрированного типа не уходит немаскированным.
### Ответ

- Restore: count_tokens, redact и observe не восстанавливаются — Deliver без
  изменений. Non-2xx и media type вне JSON/SSE — PassUpstream без Fault.
  Тело больше MaxBodyBytes — PassUpstream с `body_limit`. SSE media type при
  framing RawSSE или Auto восстанавливается как завершённый поток.
- Stream: каждый элемент `Output` — один или несколько **целых** кадров (SSE-блок с
  разделителем или один JSON-документ) либо точные байты апстрима после отката.
  JSONDocument: один Push — одно полное JSON-событие (CPA chat/gemini). Auto решает
  по первому значащему байту после BOM и пробелов: `{`/`[` — JSONDocument, `:` или
  строчная буква (имя поля SSE) — RawSSE, иначе PassUpstream; пробелы удерживаются
  в пределах MaxPendingStreamBytes, сверх — PassUpstream.
- Чистый EOF с незавершённым маркером или JSON-аргументом в незакрытой полосе —
  PassUpstream с точными удержанными байтами. Это поведение общее с прокси
  (`protocol.WireStream`), см. отчёт S9.
- **Граница отката — то, что API уже вернул хосту.** Выход, ещё не возвращённый
  вызовом (тот же Push или буферный Restore), при откате заменяется исходными
  байтами апстрима; восстановления в нём забываются. Буферный Restore с откатом
  возвращает точную копию всего тела. Push, в котором хороший кадр и затем
  испорченный, отдаёт оба кадра как байты апстрима.
- Idle: прогрессом считается байт строки, которая не комментарий (`:`) и не пустая;
  состояние строки SSE переносится между Push, поэтому разрезанный комментарий
  (`: keep-` + `alive\n\n`) — не прогресс. Для JSONDocument прогресс — любой
  непробельный байт. Проверка — при Push по `Dependencies.Clock`; таймера у движка
  нет. Истёкший idle, отмена контекста — Abort навсегда.
- Уже выданные восстановления сохраняются в событиях при любом исходе потока
  (PassUpstream, UpstreamFailure, ClientCanceled, незакрытый поток при
  Exchange.Finish). Partial по-прежнему запрещает Publish/Renew.
- Exchange.Finish, если поток не завершён, закрывает его без вывода и без
  публикации. После Finish Body() возвращает nil: пары и тело освобождены.

### События

Три вида, каждый — **кумулятивный снимок** обмена (потребитель хранит последнее
событие на ExchangeID и не складывает события):

| Kind | Когда | Что добавляется |
|---|---|---|
| `request` | после Mask (успех или отказ) | находки запроса и observe, Shadowed, Coverage, Timing, захват двух тел запроса |
| `response` | после Restore или Stream.Finish | находки восстановления (все выданные), захват тел ответа, Partial |
| `finish` | после Exchange.Finish | Delivery; при WrittenBytesKnown — только подтверждённые восстановления и ConfirmedThrough |

- Добавлено поле `Event.ResponseFindings` — число восстановлений до усечения и
  фильтра доставки (аналог RequestFindings/ObservedFindings).
- `Finding.ID` уникален в обмене: `q<n>` — запрос, `o<n>` — observe, `r<n>` — ответ.
  Spans: Source — вход, Output — выход движка, Decoded — внутри текста поля;
  nil — координата отсутствует.
- Fingerprinter вызывается один раз на сохраняемую находку, до удаления Original;
  результат переиспользуется в следующих событиях обмена. Без EventSink движок не
  строит события и fingerprint не вызывает.
- ShadowedTruncated выставляется и при усечении списка MaxFindings, и когда ядро
  достигло своего предела 64 пар (`maskcore.ShadowedLimit`).
- AuditRequired: ошибка sink в `request` — Reject, в `response` — Abort без байтов,
  в `finish` — `Completion{Done:false}`. Ошибка обычного sink ни на что не влияет.

### Evaluate

- `p == nil` — текущая политика движка.
- Без `Capture.Mode=CaptureOriginals` текст полей и сниппеты не возвращаются;
  значения находок — только с `IncludeFindingValues`.
- Поле, чей бюджет кончился, получает `Coverage{Complete:false, Reason}`;
  в Examples это отказ всей операции (нельзя считать «нет совпадения»).
- Hit-сниппет: Hit — span **компонента** находки (как в журнале: `email_local_part`
  и т. д.). Контекст расширяется от совпадения правила, содержащего Hit, пока
  правило находит ровно этот span; чужая находка, перекрывающая совпадение за
  пределами Hit, — отказ. Правило с непарсящимся шаблоном — слово вокруг Hit.
- Оба режима FieldSample, hit-сниппет и examples редактора тратят **бюджет
  политики** (`Limits` от размера образца; examples — потолки политики), а
  `Coverage.Work` образца сообщает фактическую работу. Для этого в detect добавлен
  `DetectSampleWithBudget`, в ruleset — `RunExamplesWithin`.
- Editor: пустой RuleYAML — только реестры, `Valid=false` без диагностик.
  Проверка правила: декодирование, компиляция в одиночку и его examples с
  исключениями основной политики. `RegistryEntry.Group` (добавлено) — группа
  check (value/context/recover) или категория entity type. Templates и Layouts —
  грамматики `layout.format` с ролями полей в Examples. Список checks берётся из
  нового реестра `catalog.Checks()`, а не из списка в консоли.

### Сводка изменений контракта S2 → v1

| Изменение | Тип |
|---|---|
| `DefaultBudget()` | добавлено |
| `Exchange.BindAttempt` | добавлено |
| `Endpoints()`, `DefaultEndpoint()`, `CompatibleEndpoint`, `Endpoint` | добавлено |
| `NewMemoryStore` → `(*MemoryStore, error)`, `MemoryStore.Prune`; Load отклоняет пустой Scope/ID | ломающее (тип результата) |
| `FailurePolicy.ObserveBestEffort` → `ObserveStrict` (best-effort по умолчанию) | ломающее (имя и умолчание) |
| Повторный Mask терминален | уточнение |
| Реестр форматов: неизвестный тип элемента/части — отказ | ломающее (поведение) |
| `Event.ResponseFindings`, `EventRequest/EventResponse/EventFinish`, `EventSchema` | добавлено |
| `RegistryEntry.Group` | добавлено |
| `Code*`, `Stage*`, `Policy.Mode()` | добавлено |
| `PolicySpec.Builtins == nil` — встроенный каталог | уточнение |
| `Correlation.ExchangeID` пустой — движок назначает случайный | уточнение |
| AttemptID «pinned at Begin» → «Begin или BindAttempt один раз» | уточнение |
| `Policy.Costs()`, `RuleCosts`, `RuleCost` (S11) | добавлено |
| Output находки запроса в ObserveMode = Source (S11) | исправление |

### Правки S11 (перевод прокси)

Прокси — первый хост, работающий только через этот пакет. Ему понадобились
две минимальные правки:

- **`Policy.Costs() RuleCosts`.** Аналитика консоли показывает выборочную
  стоимость каждого правила. Раньше её снимали с `detect.Engine` снимка
  rulesmgr, через который шли запросы; теперь запросы идут через политику
  движка, и счётчики живут в ней. `RuleCosts{SampleRate, Calls, ObserveCalls,
  Rules[]RuleCost{Rule, Observe, Scans, NS, Candidates}}` — только идентификаторы
  правил и измерения, без данных запросов. Хост сам выбирает политику (обычно
  текущую) и момент «с какого времени».
- **Output находок в ObserveMode.** В режиме наблюдения движок отдаёт хосту
  исходное тело (ForwardObserved), а находки нёс Output предлагаемой маски —
  координаты тела, которого никто не видел. Теперь Output находки запроса
  (не observe-правила) в ObserveMode равен Source: координаты в фактически
  отправленном теле. Так было в журнале прокси до перевода.

## Публичная поверхность (S15)

После S15 вне модуля видны только два пакета. Всё остальное — `engine/internal/…`:
`alias`, `builtin` (вшитые YAML), `catalog`, `detect`, `domain`, `geocoord`, `maskcore`,
`payload`, `placeholder`, `protocol`, `ruleset`, `state`. Компилятор Go запрещает
импортировать их из другого модуля и из корня репозитория, это проверяет
`scripts/check-engine-module.sh`.

### `engine` — данные

Без изменений против v1: Compile/Policy, New/Engine, Exchange, Stream, State,
Events, Evaluate, Endpoints. Детектор, бюджет и маркеры доступны только через них,
поэтому любой путь к данным проходит лимиты, Coverage и fail-closed.

### `engine/rules` — модель правил для control

Кому нужен: менеджер правил консоли (`console/rulesmgr`), редактор и пакеты
консоли (`console/inspector`, `console/rulebundle`, `console/rulehistory`, журнал),
CLI правил (`llm-guard rules convert`, `bundle`) и конвертер gitleaks. Это
**исходники** правил, а не исполнение: пакет ничего не маскирует и не сканирует.

| Что | Состав | Почему так |
|---|---|---|
| Встроенный каталог | `FS fs.FS` | тот же набор файлов, что берёт `PolicySpec{Builtins: nil}`; переприсвоение переменной в чужом модуле не меняет встроенный каталог движка |
| Имена | `RuleID`, `RuleAction` (`Enforce`, `Observe`, `Disabled`), `Category` (`CategoryPII`, `CategorySecrets`), `EntityType` | общие имена правил, находок и состояния консоли |
| Модель исходников | `Catalog`, `Rule`, `Exception`, `Source`, `Scope`, `FieldSelector`, `Keyword`, `Layout`, `LayoutPart`, `Hide`, `Capture` (`CaptureMatch`, `CaptureValue`), `LayerFile`, `ConsoleFile` | разбор, патч и запись YAML: консоль правит верхний слой поверх нижних |
| Ошибки | `ConfigError` (+ `ConfigErrorKind`: `InvalidYAML`, `InvalidRule`, `Example`), `LayerError` | диагностика с файлом и правилом |
| Операции над исходниками | `Load`, `LoadLayers`, `ReadLayers`, `DecodeRule`, `DecodeException`, `DecodeStrictDocument`, `Diff`, `RuleVersion`, `PreserveMultilineText` | то, что раньше консоль брала из `engine/catalog` |
| Проверка | `Validate(Catalog) error` | компилирует правила как политика (шаблоны, флаги, проверки, раскладки) и ничего не сохраняет; так конвертер gitleaks отбрасывает непереносимые правила |
| Control-снимок | `Compile(Input) (*Set, error)`; `Set{Revision, RuleYAML, ExceptionsYAML, Versions, Configured, Expires, Sources, Orphans, Catalog, Below}`, `Set.Rule`, `Set.Base` | интроспекция для консоли (S8, I1, п. 1): источник по слоям, версии, сроки, сироты, действие под консольным слоем. Валидация та же, что у `engine.Compile`, включая примеры правил |

Типы модели — те же типы ядра под публичными именами (псевдонимы типов), а не
копии: перевода между двумя моделями нет. Это данные. Изменение `Rule` или
`Catalog` ничего не меняет в работающей политике, пока YAML не скомпилирован
снова через `engine.Compile` (данные) или `rules.Compile` (control).

**Чего в `engine/rules` намеренно нет**, чтобы не обходить инварианты:

- детектора (`detect.Engine`), `Turn`, обходчиков форматов и маркеров. Раньше
  `ruleset.Set.Engine` давал прямой `Detect` без бюджета, Coverage и Begin;
  `rules.Set` его не содержит;
- изменяемых реестров (`LayoutFormatFields` и т. п.). Реестры редактора отдаёт
  `Evaluate(EvaluateEditor)` копиями;
- стоимости правил. Её считает политика, через которую идут обмены:
  `Policy.Costs()`. Хост сам переводит её в формат консоли (`rulesmgr.CostsOf`).

### Кто что импортирует

| Потребитель | `engine` | `engine/rules` |
|---|---|---|
| прокси, путь данных (`internal/guard`) | да | нет, проверяет `TestHostUsesOnlyPublicEngineAPI` |
| плагин CPA (`plugins/cliproxy`) | да | только тесты (имена правил) |
| консоль (`console/...`) | да | да: control, журнал, редактор |
| CLI правил, gitleaks (`cmd/llm-guard`, `internal/gitleaks`) | — | да |

### Правки S15

- `rulesmgr.Snapshot` встраивает `rules.Set` вместо `ruleset.Set`. `Manager.Engine()`
  и `Manager.Costs()` удалены: первым после S11 никто не пользовался, вторая
  мерила детектор снимка control, через который не идёт ни один обмен. В плагине
  CPA это давало нули на странице стоимости правил портала. Теперь прокси и
  плагин отдают `rulesmgr.CostsOf(policy.Costs(), compiled)` опубликованной политики.
- `journal.Record.Shadowed` — собственный тип журнала `journal.Shadowed` с тем же
  JSON (`rule`, `by`, `count`).
- `endpoints` консоли использует `engine.Format` вместо внутреннего `WireFormat`;
  значения те же.
