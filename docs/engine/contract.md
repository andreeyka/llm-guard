# Контракт engine v0 (S2)

Статус: компилируемый контракт, **не реализация защиты**. Все исполняемые операции
возвращают `Fault{Code: "not_implemented"}` и отказ. Конструкторы возвращают nil и
ошибку; accessor-методы возвращают пустое значение. Реализация — поток S9 после S6.

Модуль: `github.com/andreeyka/llm-guard/engine`, Go 1.26.0, как в корне.
Только стандартная библиотека. Корневой пакет не импортирует хост, SQLite, CPA,
HTTP-сервер, файловую конфигурацию или будущие временно публичные подпакеты.
`go.work`, root `replace` и перенос подпакетов выполняются другими потоками.

## Основания и принятые уточнения

Приоритет: [план реализации 10](../research/engine-extraction/10-execution-plan.md),
[итоговый API 00](../research/engine-extraction/00-summary.md), затем
[архитектура 06 §3–4](../research/engine-extraction/06-architect-design-v2.md),
[рецензия 07 §3.2](../research/engine-extraction/07-review-developer.md) и
[рецензия 08 §1](../research/engine-extraction/08-review-engine.md).

| Решение | Контракт | Основание |
|---|---|---|
| Действия по направлению | `RequestAction`: `Reject=0`, `ForwardProtected`; `ResponseAction`: `Abort=0`, `Deliver`, `Hold` | 08 §1; устраняет двусмысленность пустого output |
| Fail-closed | Никаких `ForwardUnprotected`, `Open`, `PassOriginal`; Fault запрещает выдачу тела | 07 §3.2, 00; fail-open исключительно в адаптере |
| Стиль | `PolicySpec.Style{Aliases, AliasDomain}` | 08 §1 |
| Policy pin | `Compile` → immutable `Policy`; `Begin` закрепляет её до чтения тела, `Reload` только для новых обменов | 06 §3.1 |
| Body handoff | `Exchange.Body()` возвращает копию, `Digest()` — SHA-256 выданного тела | 07 §3.2, 06 §2.2 |
| Типизированная история | `StateSnapshot{ChainID, Pairs []ReplacementPair}`, без обязательного кодека | 08 §1 |
| Scope | `Tenant`, `Client`, `Backend`; Backend включает credential identity | 08 §1; 06 §3.4 |
| Поток | `Push`/`Finish`, 0..N кадров; `Auto=0` | 07 §3.2; 06 §3.2 |
| Coverage v0 | Complete, field/observe counters, Work, Reason; без массива всех полей | 00; 08 §1 |
| Evaluate сейчас | Пять вариантов запросов, без изменения live policy/history | 00, 10; уточнение отложенного Evaluate из 07 |
| Deadline | context на каждой операции; MaskTimeout и StreamIdleTimeout как дополнительные ограничения | 08 §1 |
| События | Независимые Event/Finding/Capture, без journal imports | 06 §3.4 |

Нулевой `ResponseAction` назван `Abort`, а не `Reject`: он прекращает уже начатый
ответ. `Hold` разрешён только у `Stream.Push`, всегда без кадров и без Fault.
`Restore` и `Stream.Finish` возвращают Deliver или Abort. Завершённый пустой поток
может вернуть Deliver с нулём кадров. Abort не отдаёт удержанный оригинальный хвост:
это консервативный вариант response-closed из 06 §3.2. После ошибки нельзя
синтезировать успешный SSE done или заменить ответ исходным body.

## Жизненный цикл и ответственность хоста

1. Control компилирует слои YAML и именованные реестры через `Compile`. Полная
   компиляция не выполняется на каждый preview. `New` получает immutable policy,
   параметры кеша и host-owned зависимости; после `Reload` старые обмены продолжают
   использовать закреплённую политику, включая budget/style/capture.
2. Хост вызывает `Begin` с доверенными Scope/Correlation/Format/Operation.
   Отсутствие Exchange или любой Fault означает отказ. Пустые обязательные данные,
   неподдерживаемые операции и недоступная история продолжения не разрешают отправку.
3. `Mask` получает распакованный Document с теми же Format/Operation. Формат
   указан и в Begin, и в Document намеренно: первая запись закрепляет ожидаемый
   протокол до чтения тела, вторая проверяет фактическое тело. Несовпадение — отказ.
   Parse validation обязан обнаруживать известные несовпадения схемы; декларация
   формата не даёт права произвольно интерпретировать чужой OriginalRequest.
4. Только `ForwardProtected` + `Coverage.Complete` + nil Fault разрешает передать
   **ровно возвращённый Body**, даже при `Changed=false`. Другие/неизвестные действия
   запрещают отправку. Нельзя при ошибке подставлять исходный payload.
5. При before → executor передаётся тот же Exchange. Хост сверяет digest фактических
   защищённых bytes, формат, operation, scope и собственную execution identity.
   Digest не является аутентификацией. Повторный Mask запрещён даже после неудачи
   первого. Изменение payload после before в v0 означает отказ, не новый Mask.
6. Выполняется либо один `Restore`, либо `StartStream`/`Push`/`Stream.Finish`.
   Payload, пришедший одновременно с EOF/Done, сначала передаётся в Push. RawSSE
   допускает произвольные разрезы bytes; JSONDocument означает целый bare JSON
   event на вызов. Auto ограниченно буферизует распознавание, отказывает при
   неоднозначности и не смешивает framing внутри потока. Choice/tool lanes изолированы.
7. После `Stream.Finish` хост отдаёт разрешённые кадры и закрывает upstream transport.
   При отмене клиента выдавать кадры уже некуда, но cleanup обязателен. Затем вызывается
   `Exchange.Finish` с фактическим Delivery. Только успешная обработка и доставка
   разрешает publish/renew. Exchange.Finish не выдаёт потоковые байты.
8. Finish идемпотентны: повтор не отдаёт frames повторно и не меняет TTL ещё раз.
   Другие операции после терминального состояния отказывают. При отменённом ctx
   хост предоставляет отдельный ограниченный cleanup context для освобождения ресурсов.

Engine конкурентен. Exchange и его Stream — один последовательный автомат;
сериализацию Push/Finish/cancel выполняет хост. Store/Keys/Events конкурентны.
Input buffers нельзя изменять во время вызова; удержанные данные копируются;
возвращённые slices принадлежат получателю. `Close` прекращает admission; хост
сначала завершает активные обмены, затем закрывает собственные зависимости.

Context deadlines кооперативны: они не прерывают Go regexp посреди вызова.
MaskTimeout ограничивает Mask дополнительно к host deadline; StreamIdleTimeout
сбрасывается только полезным прогрессом. Ноль не добавляет stage timeout и не
отменяет context. Пять таймеров из предварительного 06 в v0 не вводятся.

## Бюджет и соответствие S1

Единственный учёт — measured с быстрым matcher. Нет переключателя accounting.
Кандидаты и scan bytes: `min(HardCap, Base + PerKiB*ceil(decodedBytes/1024))` с
насыщением арифметики. Сначала MaxBodyBytes, затем вычисление лимитов и большие
allocations. HardCap и абсолютные рабочие лимиты положительны; ноль не unlimited.
Compile отказывает на неполной/невалидной политике. Калибровка значений — S1/S9,
этот контракт не выбирает новые значения по умолчанию.

| Счётчик старого domain.WorkLimits | BudgetPolicy / WorkCounters | Учёт |
|---|---|---|
| Candidates | Candidates | Единственный масштабируемый счётчик количества |
| ScanBytes, ChargeVerification | ScanBytes | Масштабируемые фактически просмотренные bytes; отдельного VerificationBytes нет |
| Tokens / max_input_tokens | InputMarkers | Абсолютное число входных маркеров, не LLM tokens |
| ItemHashBytes | ItemHashBytes | Абсолютный |
| FieldHashBytes | FieldHashBytes | Абсолютный |
| NewTextBytes | NewTextBytes | Абсолютный |
| Occurrences | Occurrences | Абсолютный |
| OutputBytes | OutputBytes | Абсолютный; usage — пик размера, не сумма повторных CheckOutput |
| Accounting | Отсутствует | Один measured-режим |

Отчёт S1 отсутствовал в этой рабочей копии при сдаче. Таблица задаёт явное
соответствие именам исходного кода; `InputMarkers` намеренно не называется Tokens.
Если S1 хранит масштабирование отдельно от WorkLimits, S9 вычисляет абсолютный
WorkLimits перед созданием WorkBudget. В контракт не переносится legacy-учёт.
Кеш учитывает фактический hash/output и воспроизводимые logical charges; не
воспроизводит физический scan, которого на cache hit не было. BudgetFailure
попадает в безопасный Fault/Reason, а не в частичный успешно выданный запрос.

## История и долговременное хранение

Store TTL задаётся реализацией (`MemoryStoreOptions.TTL`), как в текущем History,
без per-call TTL из предварительного 06. Load не продлевает TTL; возвращает
независимый снимок. Publish — атомарный put-if-absent-or-identical, identity
сравнивается по marker/original/alias type/group, не по provenance и порядку slice.
Пустые пары — no-op. Пустой ChainID создаёт цепочку для новой публикации; при
повторе допустим пустой либо равный существующему ChainID. Идентичный повтор
не продлевает TTL. Новая запись продлевает всю цепочку; конфликт живой записи — ошибка.

Renew принимает **загруженный исходный снимок родителя** и ID завершённого child.
Он может восстановить этот родитель после истечения TTL, но не сохранить пары
несохранённого child. Повторный completedID или уже опубликованный child в живой
цепочке — no-op без продления. Это семантика `state.MemoryHistory`, включая
сравнение alias groups и отсутствие provenance в проверке идентичности.

Все три компонента Scope участвуют в ключе. Backend включает credential identity
и namespace провайдера/формата; один host name недостаточен. Идентификатор не
должен раскрывать API-ключ. Tenant стабилен при ротации marker key. При неизвестном
scope нельзя объединять anonymous history: продолжение отказывает. Маркерный
`KeyMaterial.ID` участвует в кеше, но не меняет scope; исторические originals уже
находятся в парах и не восстанавливаются обратным HMAC.

ReplacementPair содержит чувствительный Original (`json:"-"` — дополнительная
защита от случайного JSON, не полноценный секретный контейнер). Нельзя логировать
снимки или отдавать их порталу. Durable adapter S10 отдельно определяет явный
codec/schema, AEAD, associated scope, ключи хранения и ротацию. Он не должен
пытаться получить originals обычным `json.Marshal(StateSnapshot)`: поле пропущено.
MemoryStore не обязан сериализовать данные. KeyProvider.Current нужен только для
выдачи новых маркеров; Lookup и ключи шифрования storage не часть engine v0.

## События, privacy и портал

Event/Finding переносят finding provenance, source/output/decoded spans,
cross-frame SourceParts/Frames, observe/CoveredBy, keyed fingerprint, revision,
processing stage и частичность. `ConfirmedThrough` — обработанный contiguous
response prefix, не подтверждение socket delivery. Capture различает четыре тела,
Available/Truncated, omitted originals/bodies и обрезанный список находок.

CaptureMetadata — безопасный ноль. Original/Replacement находок разрешены только
при CaptureOriginals и IncludeFindingValues. Privacy filtering и лимит на каждое
тело применяются **до** передачи sink/очереди. Для прежнего journal default хост
явно задаёт CaptureOriginals и 128 KiB на тело; нулевая policy не сохраняет секреты.
Обычный sink допускает bounded async с видимым drop count. AuditRequired требует
durable synchronous acceptance; ошибка — отказ, а не тихая потеря обязательного
аудита. Хост отвечает за доступ к originals, retention и transport outcome.

Evaluate принимает tagged union ровно из пяти операций:

1. **EvaluateReplay**: primary/current и `Replay.Against` по одним contextual fields;
   возвращает результаты обеих политик по полям.
2. **EvaluateExamples**: positive/negative cases с optional RuleID, фактическая
   находка и сравнение с ожидаемым результатом.
3. **EvaluateDraft**: заранее скомпилированная Draft (в том числе alone-rule) и
   current по corpus cases; изолированный backtest, без live Reload.
4. **EvaluatePrivateCopy**: сканирование **всех JSON member names и values** правилами
   mask/observe, а не только allowlist протокола. Выданные aliases исключаются.
   ContainsOnly возвращает флаг; privateCopy отдаёт копию целиком лишь если чисто,
   иначе Body.Available=false. Ошибка/budget не превращается в Contains=false success.
5. **EvaluateEditor**: validation/expansion Pattern и metadata именованных templates
   и macros. Пустой Pattern позволяет запросить только metadata.

Публичного `(result,error)` здесь нет: `Accepted=false` и Fault запрещают трактовать
пустые findings как отсутствие секретов. Capture для evaluation задаётся явно;
политика и её budget остаются закреплёнными, history publish/renew запрещены.

## Старый код → тип контракта

| Старый код | Тип/операция контракта | Что меняется |
|---|---|---|
| `guard.Turn` | `Exchange`, `Mask`, `Restore`, `Finish` | Один Mask, policy pin, явное действие без error-пары |
| `protocol.WireStream` | `Stream`, `Push`, `Finish`, `StreamResult` | 0..N output, Hold отдельно, Auto framing, abort вместо rollback pass-through |
| `state.History` / `state.Snapshot` / `state.Pairs` | `StateStore` / `StateSnapshot` / `ReplacementPair` | Save → Publish; типизированные экспортируемые пары, scope names, без codec в memory |
| `domain.WorkBudget` / `WorkLimits` | `BudgetPolicy`, `ScalingLimit`, `WorkCounters` | Два scalable limits, InputMarkers вместо Tokens, один measured учёт |
| `journal.Hit` / `Record` / `Body` | `Finding` / `Event` / `CapturedBody` | Нет зависимости ядра от journal; ID хранения добавляет consumer |
| `guard.Style` | `PolicySpec.Style` | Style входит в immutable policy и revision |
| `rulesmgr.Manager.build` | `Compile` + `Reload` | Компиляция отделена от файлового control и live publication |
| `inspector.replay/examples/editor`, `rulesmgr.Alone/Current`, `guard.privateCopy` | Пять вариантов `Evaluate` | Портал больше не импортирует внутренний detector |

## Миграционная заметка и исключения v0

Это новый API, не compatibility wrapper. Хосты должны проверять типизированные
действия, передавать context, перестать повторно маскировать и выдавать оригинал
после ошибки, корректно завершать поток и сообщать delivery. Старые callers не
получают защиты простой заменой import path. Типы request/response результатов
разделены вместо общего BodyResult/Action из 06. ConfigProvider вообще остаётся
на стороне control: движку нужны Compile/Reload, а не Watch/Load конфигурации.

В v0 нет Correlation.Generation/ParentID, уровней доставки/предполагаемых byte
counts, KeyProvider.Lookup, ConfigProvider.Watch, DeleteChain, поля codec/key epoch
в снимке, общего RedactWholeField, подробного Coverage.Fields и второго accounting.
Никакой fail-open policy внутри engine. Добавление реализаций store, detector,
memory cache и codec — S6/S9/S10, не часть S2.

## Проверка

`engine/conformance_test.go` содержит 37 сценариев S9 с `t.Skip("not implemented")`.
Это список обязательств, а не зелёные проверки алгоритма. Отдельный активный
`TestContractStubsFailClosed` проверяет отказ для nil/zero объектов, отсутствие
body/frames и непригодность конструкторов; S9 заменяет его при реализации API.

Команды из `engine/`: `gofmt -l .`, `go vet ./...`, `go test ./...`,
`go test -race ./...`. Root module не меняется и отдельно не проверяется.
