# Контракт engine v0 (S2, после рецензии Claude)

Статус: компилируемый контракт, **не реализация защиты**. Все операции возвращают
`not_implemented` и нулевое отказное действие; конструкторы — nil и ошибку.
Accessor-методы возвращают пустые значения. Реализация — S9 после S6.

Модуль `github.com/andreeyka/llm-guard/engine`, Go 1.26.0, только stdlib.
Root go.mod/go.work и подпакеты в S2 не меняются.

## Источники и приоритет решений

Основа: [10](../research/engine-extraction/10-execution-plan.md),
[00](../research/engine-extraction/00-summary.md),
[06 §3–4](../research/engine-extraction/06-architect-design-v2.md),
[07 §3.2](../research/engine-extraction/07-review-developer.md),
[08 §1](../research/engine-extraction/08-review-engine.md).
Уточнения этой версии: [рецензия Claude](../research/engine-extraction/impl/S2-review-claude.md)
и задание координатора на устранение двух блокеров. Полная таблица решений по
всем замечаниям — [отчёт S2](../research/engine-extraction/impl/S2-engine-contract.md).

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
Пустые пары — no-op. Пустой ChainID создаёт цепочку; идентичный повтор с пустым или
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
непокрытый input, отказ. Незнакомые scalar config members вне этих контейнеров —
не поля; metadata/cache config сами по себе не дают отказ. Проверка — реальные
provider fixtures плюс unknown item mutations. PrivateCopy намеренно строже:
он сканирует все JSON names/values, включая metadata.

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
[docs/console/engine-boundary.md](../console/engine-boundary.md) для версии S3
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

60 под-тестов conformance пока `Skip("not implemented")`: это обязательства S9,
не доказательство реализации. Активные tests проверяют fail-closed stubs (включая
BindBackend/Verify) и nil-safe Fault.Error. S9 заменяет stub-specific тест.
Из engine/: `gofmt -l . && go vet ./... && go test ./... && go test -race ./...`.
