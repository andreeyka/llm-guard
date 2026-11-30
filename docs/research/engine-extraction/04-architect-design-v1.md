# Целевая архитектура llm-guard: независимая v1

Дата: 2026-11-30. Роль: архитектор. Статус: исследовательское предложение, не согласованный контракт и не реализация.

Источники: llm-guard `2069500`; **CPA** ниже означает снимок `/tmp/llmguard-research/CLIProxyAPI`, v8.1.8, `dbe641f`; **MC** — `/tmp/llmguard-research/Cli-Proxy-API-Management-Center`, v1.29.2, `3866a16`. Пути после CPA/MC относительны соответствующему снимку, остальные — корню llm-guard. Сеть и чужие отчёты не использовались. «Проверено» означает чтение кода, не экспериментальное подтверждение. Сигнатуры, оценки и решения с пометкой «предлагаю» — проектирование; их нельзя выдавать за существующий API.

## TL;DR

1. **Выносить не только `detect.Engine`, а весь безопасный обмен:** каталог/компиляцию правил, поиск, маркеры и пары, маскирование документа, восстановление JSON/SSE, continuity и лимиты. Сейчас эта логика распределена между `guard.Turn`, `protocol`, `state` и HTTP-addon (`internal/guard/turn.go:26`, `internal/guard/addon.go:189`, `internal/protocol/wire_stream.go:75`). Уверенность: высокая.
2. **Форматные адаптеры входят в библиотеку движка, но отдельным слоем `wire`.** Они знают расположение текста, tool arguments и потоковых lanes; хост выбирает формат и снимает транспортное сжатие. Не нужно переводить запрос в ещё один канонический формат: CPA уже переводит форматы, а before-auth принимает исходный payload (`CPA sdk/api/handlers/handlers_interceptors.go:520`). Уверенность: высокая для before-auth, средняя для полного покрытия всех маршрутов CPA.
3. **Единица работы — `Exchange`, а не глобальная таблица замен.** Он закрепляет revision правил, scope, пары и один response stream. `Engine` конкурентный, операции одного `Exchange` сериализованы, история живёт отдельно от журнала. Это развивает уже имеющиеся snapshot и scope (`internal/guard/addon.go:88`, `internal/state/history.go:5`). Уверенность: высокая.
4. **CPA уже имеет RequestID, CallerScope и terminal lifecycle event.** Не надо проектировать их с нуля. Но нет синхронного end-of-stream hook, возвращающего хвост в ответ; асинхронный completion это не заменяет (`CPA sdk/pluginapi/types.go:1442`, `:1658`; `CPA sdk/api/handlers/handlers_stream.go:785`). Полная потоковая эквивалентность без изменения хоста пока не доказана. Уверенность: высокая.
5. **Fail-closed нельзя обещать только силами плагина.** Ошибки/panic interceptor хост пропускает, а response hook не имеет terminate. Нужна политика обязательного security plugin на стороне CPA, иначе только явно ограниченный режим (`CPA internal/pluginhost/adapters_interceptors.go:22`, `:60`, `:79`). Уверенность: высокая.
6. **Рекомендую отдельный вложенный Go-модуль `github.com/andreeyka/llm-guard/engine` в этом репозитории**, отдельные control/portal/plugin модули, локальную совместную разработку через workspace, выпуск движка независимо от бинарников. Текущий `module llm-guard` и `internal/*` не являются внешним SDK (`go.mod:1`, `internal/guard/addon.go:11`). Уверенность: высокая; окончательное имя согласовать.
7. **Портал — отдельный переиспользуемый продуктовый слой с теми же assets и API, не переписанный второй UI.** Первый надёжный вариант для CPA — собственный защищённый listener плагина; целевой вариант при подтверждённом auth bridge — тот же портал в resource iframe MC. MC уже поддерживает iframe, но resources публичны и не получают автоматически management-аутентификацию (`MC src/features/plugins/PluginResourcePage.tsx:115`; `CPA sdk/pluginapi/types.go:1877`). Уверенность: высокая по ограничению, средняя по рекомендуемому пути.
8. **Оценка базового полного перехода: 43–73 идеальных человеко-дня**, включая общий портал и необходимые изменения CPA, без распределённого portal service и без смены всей семантики правил. Сначала 3–5 дней на технические ворота: split-token/EOF, host fail-closed, auth портала, большие контексты. Это оценка, не результат измерений.

## 1. Граница движка

### 1.1. Предлагаемое разделение

| Слой | Входит | Не входит / владелец |
|---|---|---|
| `engine/rules` | YAML-модель, слои и детерминированное разрешение, валидация, checks/boundaries/macros/structures, компиляция, source/revision metadata | Чтение каталогов ОС, скачивание bundles, watcher, запись console overrides — `control` |
| `engine` | Поиск с бюджетом, приоритеты/перекрытия, observe/redact/mask, генерация маркеров/alias, rollback, пары, revision-aware caches, жизненный цикл Exchange | HTTP, MITM, сертификаты, авторизация, API keys провайдера — хост |
| `engine/wire` | Выделение полей документа, JSON spans/edits, вложенные структуры, tool arguments, response paths, SSE framing и восстановление через границы чанков/lanes | Provider routing и translation; gzip/br/zstd, content-length/signature handling — адаптер хоста |
| `engine/state` | Scope, контракт snapshot, memory implementation, TTL/лимиты, правила publish/renew | Конкретные SQL/KV драйверы, ключи шифрования, backup — подключаемый storage adapter |
| `control` | Загрузка конфигурации и bundles, атомарное применение revision, редактирование/preview/backtest/promote, источники и история правил | Не выполняет поиск на пути каждого токена; вызывается обоими хостами |
| `portal` + `journal` | Общий DTO/API, assets, запросы журнала/аналитики, управление правилами через control, retention | Не получает доступ к живой таблице замен; не определяет алгоритм маскирования |
| Host adapter | Выбор операции/формата, доверенный scope, envelope, lifecycle, доставка и ошибки, adapter событий/конфигурации | Не содержит regex и частных правил чувствительности |

Основания: `detect.Engine` уже отдельный скомпилированный каталог и объявлен concurrent-safe (`internal/detect/engine.go:29`); `Turn.Mask` и staged publish отделяют преобразование от исходного состояния (`internal/guard/turn.go:122`, `:164`, `internal/guard/addon.go:234`); текущий `rulesmgr.Snapshot` смешивает engine, endpoint routing и console metadata (`internal/rulesmgr/manager.go:36`). Это разрез зависимостей, а не механическое переименование `internal` в `pkg`.

Уверенность: высокая в необходимости разделения; средняя в точном числе модулей. На первой итерации `control` и `portal` могут быть одним модулем с отдельными пакетами, но движок не должен зависеть от него.

### 1.2. Почему форматные адаптеры общие

Движок «поиск строки → замена строки» недостаточен: текущий путь знает request fields, подготовленный JSON document, режим Responses JSON output и stream lanes (`internal/guard/turn.go:171`, `internal/guard/addon.go:165`, `internal/protocol/wire_stream.go:43`, `:200`). Если вынести только regex, оба хоста начнут независимо решать, какие строки JSON можно изменять, как склеивать tool arguments и как вернуть исходные координаты в журнал. Это наиболее опасное дублирование.

Предлагаю публичный высокоуровневый API на **распакованных wire bytes + явный format**, ниже него внутренний API полей/edits. `wire` должен сохранять исходные байты вне целевых spans; нормализация всего JSON и повторное marshal не нужны. Не помещать `pluginapi`/`proxy.Flow` в engine. Возможность дополнительного `wire.Adapter` оставить для новых форматов, но не включать расширяемый ABI адаптеров в v0 до двух работающих хостов.

В CPA брать before-auth `SourceFormat`; не выбирать parser по `ToFormat` только потому, что он известен after-auth. Проверенное before-auth: `Body=req.Payload`, replacement попадает также в `opts.OriginalRequest` (`CPA sdk/api/handlers/handlers_interceptors.go:520`, `:533`). Для ответа использовать формат фактического downstream payload: streaming hook получает `responseProtocol` (`CPA sdk/api/handlers/handlers_stream.go:535`). Входной и выходной формат нужно хранить раздельно; утверждение «они всегда совпадают» недопустимо. Проверка всех passthrough/native/custom executor веток — задача спайка, а не доказанное свойство v1.

Именованные примитивы правил остаются декларативным выбором YAML. В Go допустима реализация общего check/boundary/structure, но не правило «этот конкретный API key/город всегда секрет». Уже есть YAML `Checks`, именованные enums и macro registry (`internal/catalog/rule.go:45`, `internal/catalog/enums.go:261`, `internal/detect/macros.go:39`). Не обещаю, что текущий код уже полностью удовлетворяет принципу владельца: миграция частных эвристик в registry — отдельный аудит, не обязательная одновременная перепись алгоритмов.

## 2. Единый Go-API хоста

Ниже **предлагаемые сигнатуры**, не готовый компилируемый файл. Публичные value types (`Ruleset`, `Policy`, `Finding`, `Limits`) должны быть определены в engine, не alias к старому `internal`. Их конкретная схема фиксируется после спайка. Не следует делать SDK абстрактнее, чем требуют два хоста.

### 2.1. Создание, конфигурация и reload

```go
type Revision string
type Format string
type Mode string // mask, redact, observe
type ErrorMode uint8
const (
    FailClosed ErrorMode = iota
    FailOpen
)
type FailurePolicy struct {
    Request, Response, State ErrorMode
    AuditRequired bool // отдельное решение, не побочный эффект sink error
}
type Policy struct {
    Mode Mode
    Failure FailurePolicy
    Limits Limits // bytes, candidates, output growth, stream hold, active exchanges
    Capture CapturePolicy // metadata / findings / bodies, размеры и originals
}
type SourceFile struct { Name string; Data []byte }
type Bundle struct {
    Version string
    Policy Policy
    Layers []SourceFile // фиксированный порядок; includes не читают ОС неявно
}
type ConfigProvider interface {
    Load(context.Context) (Bundle, error)
    Watch(context.Context) (<-chan BundleChange, error)
}
type BundleChange struct { Version string; Err error } // invalidation, затем Load

type Dependencies struct {
    State StateStore
    Events EventSink
    Keys KeyProvider
    Clock func() time.Time
}
func Compile(context.Context, Bundle) (*Ruleset, error)
func New(context.Context, Policy, *Ruleset, Dependencies) (*Engine, error)
func (e *Engine) Reload(context.Context, Policy, *Ruleset) (Revision, error)
func (e *Engine) Begin(context.Context, BeginRequest) (*Exchange, error)
func (e *Engine) Status() Status
func (e *Engine) Close(context.Context) error
```

`ConfigProvider` живёт на границе `control`: сам engine не запускает watcher и не скачивает YAML. Host/control получает bundle, полностью валидирует/компилирует вне request locks, затем атомарно публикует **policy+rules**. Неуспешный reload оставляет старый snapshot и создаёт diagnostic event. `Begin` pin-ит revision до `Finish`, старый snapshot освобождается после последнего exchange. Это развитие существующего `Snapshot()` через atomic pointer и build-before-publication (`internal/rulesmgr/manager.go:184`, `:385`, `:491`). Caches должны учитывать digest правил, политику/режим, scope и key epoch; нельзя разделять готовые секретные mappings между principals. Нынешний `Turn` уже получает revision (`internal/guard/addon.go:188`).

### 2.2. Exchange и явная доставка

```go
type Scope struct {
    Tenant, Client, Backend string // доверенные непрозрачные идентификаторы
}
type BeginRequest struct {
    ID, TraceID string
    Scope Scope
    RequestFormat Format
    Operation string
    Streaming bool
}
type Decision uint8
const (
    Proceed Decision = iota
    Bypass // явное разрешение оригинала, всегда с reason
    Reject
    AbortStream
)
type Result struct {
    Decision Decision
    Body []byte // valid, даже если пустой; не sentinel "не менять"
    Changed bool
    Reason string
}
type ResponseInfo struct {
    Format Format
    StatusCode int
    Framing string // json, sse; не HTTP Content-Encoding
}
type Outcome uint8 // succeeded, failed, rejected, canceled
type Delivery struct {
    ConfirmedBytes int64 // только если измерение доступно
    Known bool
    Outcome Outcome
}
func (x *Exchange) Mask(context.Context, []byte) (Result, error)
func (x *Exchange) Restore(context.Context, ResponseInfo, []byte) (Result, error)
func (x *Exchange) StartStream(context.Context, ResponseInfo) (*Stream, error)
func (x *Exchange) Finish(context.Context, Delivery) error
```

`Begin` создаёт дешёвый handle; `Mask` извлекает continuity metadata через wire adapter и загружает parent перед генерацией маркеров. К caller-provided `previous_response_id` нельзя обращаться вне `Scope`. `Mask` транзакционен: либо возвращает полный безопасный документ и коммитит локальные пары, либо исходный input не изменён и пары не опубликованы. В observe изменения отсутствуют; в redact обратимые пары не нужны. После успешного Mask допускается ровно один путь ответа — Restore **или** Stream. Повторный Mask на том же Exchange возвращает ошибку состояния; retry/dedup решает host adapter.

`Result.Decision` определяет обязательное действие хоста; `error` — структурированная диагностика (`Code`, `Stage`, `Retryable`), не разрешение автоматически послать исходный запрос. Это важно из-за fail-open SDK CPA. `Begin`/`New` failures без Result хост обрабатывает по заранее известной failure policy. Техническая panic на ABI boundary конвертируется в отказ, насколько SDK это допускает; отказ самого SDK требует host enforcement.

`Finish` идемпотентен и освобождает ресурсы при любом Outcome. Только успешный, семантически завершённый ответ с подтверждённой хостом доставкой допускает publish/renew continuity. При неизвестной доставке журнал помечает её unknown; политика по умолчанию не публикует continuation как гарантированно доставленную. В текущем прокси это приблизительно реализовано `completionReader`, но EOF чтения ещё не является доказательством получения клиентом (`internal/guard/addon.go:336`, `:362`); уже существующий audit документирует завершение записи (`internal/guard/audit.go:16`). В новом контракте различать generated, written-to-transport и client-acknowledged; последнего обычный HTTP не даёт.

### 2.3. Поток: feed, flush и abort

```go
type EndKind uint8
const (
    CleanEOF EndKind = iota
    UpstreamError
    ClientCanceled
)
type StreamEnd struct { Kind EndKind; Reason string }
type StreamResult struct {
    Decision Decision
    Output []byte // ноль байтов значит удержание, а не pass-through
    PendingBytes int
    Reason string
}
func (s *Stream) Feed(context.Context, []byte) (StreamResult, error)
func (s *Stream) End(context.Context, StreamEnd) (StreamResult, error)
```

`Feed` принимает **произвольные** границы bytes, а не обещание одного JSON/SSE event. Он хранит ограниченные framing buffers и суффиксы маркеров по семантическим lanes (choice/tool/content index), не объединяет разные tool calls. Один вход может дать ноль, один или несколько событий в `Output`. UTF-8, JSON escapes, SSE CRLF и split marker должны переживать любой разрез. `End(CleanEOF)` flush-ит возможный легальный хвост до закрытия транспорта; malformed/truncated suffix решается failure policy. При upstream error/cancel нельзя объявить незавершённый JSON успешным; cleanup и события выполняются, данные возвращаются только если политика/транспорт ещё допускают доставку.

`End` ровно один раз, повтор возвращает пустой результат; `Feed` после End — ошибка. `Finish` не подменяет End, поскольку его уже поздно использовать для возврата output. Не адаптировать текущий `io.Reader` через `io.Pipe` с горутиной на каждый hook: вызов может ждать будущие байты, которые хост пришлёт только после возврата hook, то есть deadlock. Лучше выделить уже существующий framer/state machine в push API и поверх него оставить Reader adapter для нашего прокси. Основание: `WireStream.Read` действительно читает до появления output и flush-ит при EOF (`internal/protocol/wire_stream.go:136`, `:151`, `:173`). Уверенность: высокая.

При fail-open **ответа** пропускаются ещё не выпущенные исходные upstream bytes и поток переходит в bypass; ранее восстановленные байты не откатываются. Это может оставить пользователю маркеры, но не отправляет новые оригинальные секреты провайдеру. При fail-closed поток останавливается; новый HTTP status после отправки заголовков невозможен. При fail-open **запроса** наружу уходит весь оригинальный запрос: только явная настройка и видимое событие. Рекомендую request/state fail-closed по умолчанию, response configurable с отметкой partial, observe допускает fail-open. Текущее поведение response уже ориентировано на pass/rollback (`internal/guard/addon.go:303`, `internal/protocol/wire_stream.go:155`); изменение defaults требует отдельного migration note.

### 2.4. StateStore: не journal

```go
type Snapshot struct {
    Schema uint32
    KeyID string
    ChainID string
    Revision Revision
    Payload []byte // versioned encoded pairs/aliases/provenance; не публичный JSON API
}
type StateStore interface {
    Load(context.Context, Scope, string) (Snapshot, bool, error)
    Publish(context.Context, Scope, string, Snapshot, time.Duration) error
    Renew(context.Context, Scope, string, string, Snapshot, time.Duration) error
    DeleteChain(context.Context, Scope, string) error
}
type MemoryOptions struct { MaxBytes, MaxEntries int; TTL time.Duration }
func NewMemoryStore(MemoryOptions) StateStore

type KeyProvider interface {
    Current(context.Context, Scope) (KeyMaterial, error)
    Lookup(context.Context, Scope, string) (KeyMaterial, error)
}
type KeyMaterial struct { ID string; Bytes [32]byte }
```

`Publish` — атомарный put-if-absent-or-identical по `(Scope,responseID)`, конфликт других mappings — ошибка, не last writer wins. Два branch ответа имеют разные response IDs и неизменяемые snapshots общего предка. `Renew(parentID, completedID, parentSnapshot)` идемпотентен по completedID, продлевает **исходного предка**, не добавляет пары unstored child. Это сохраняет семантику текущего `History.Renew` (`internal/state/history.go:13`, `internal/state/memory.go:86`). Backend обязан реализовать операцию атомарно и TTL на цепь, копирование/ownership payload, лимиты памяти, scoped deletion. TTL pruning не должен удалять pinned exchange snapshot.

Memory default достаточен для одного процесса, но рестарт теряет continuation. Persistent adapter хранит шифрованный Payload (envelope encryption/AEAD со scope+schema в associated data), индексы scope/hash/expiry и транзакционную уникальность. Ключи и mappings не появляются в journal events, ошибках или метриках. Постоянство mappings бесполезно без сохранения key epoch и совместимого codec: Lookup старого KeyID обязателен до истечения TTL. Ротация и окончательное удаление — ответственность deployment/control. Требование шифрования — предложение, не утверждение о текущем store.

Отдельный distributed store не превращает живой Stream в переносимый: буферы/порядок событий принадлежат одному процессу, нужен sticky routing. `StateStore` не сохраняет активный socket и не обещает продолжить поток после аварии.

### 2.5. События, журнал, управление

```go
type Event struct {
    Schema uint32
    InstanceID, ExchangeID string
    Seq uint64
    At time.Time
    Kind string // started, masked, restored, degraded, finished, reload
    Revision Revision
    ScopeRef string // opaque, не credential
    Findings []Finding // координаты, rule/revision, origin, action
    Capture *CapturedText // только по CapturePolicy; лимит до выделения копии
    Reason string
}
type EventSink interface {
    Emit(context.Context, Event) error
}
```

Для обычного журнала host sink неблокирующий: bounded queue, dropped counter, сбой диска не останавливает masking. `Emit` принимает immutable owned snapshot; sink не держит ссылку на изменяемый input. При `AuditRequired` нужен отдельный bounded synchronous acceptance/durable-spool режим; не обещать durable journal при обычном async Emit. Нужны schema version, `(instance, exchange, seq)` dedup и явные partial/dropped. События хоста дополняют engine findings транспортными сведениями, но не выдают generated response за доставленный. По умолчанию не копировать тела и originals; это уже важная оптимизация `WithJournal` (`internal/guard/audit.go:25`).

Для общего портала мало одного `EventSink`. Требуются независимые `JournalReader` (flows/facets/body/hits/analytics), `RuleControl` (sources/effective catalog/draft/backtest/versioned update/exceptions/pack preview/promote), `HealthReader`. Вынести их DTO из internal-пакетов; не возвращать наружу `*detect.Engine` и живой `rulesmgr.Snapshot`. Уже имеющиеся интерфейсы — хорошее начало, но связаны внутренними типами (`internal/inspector/server.go:24`, `:53`, `:71`). Для writes использовать expected revision, actor и audit record; readonly deployment объявляет capabilities, UI не скрывает отказ под видимостью успешного сохранения.

### 2.6. Конкурентность

`Engine.Begin/Reload/Status` thread-safe; нет общей блокировки вокруг большого scan. `Exchange` и его `Stream` однопоточные: host adapter сериализует по RequestID, lifecycle/cancel проходят через тот же guard. Разные exchanges параллельны. `Finish` защищён once/state transition, может быть инициирован cleanup, но не уничтожает буфер посреди Feed. StateStore и EventSink concurrent-safe; callbacks никогда не вызываются под engine global lock. Статистика sampling и bounded caches общие, но не mappings. Это согласуется с concurrent detect (`internal/detect/engine.go:29`) и mutex store (`internal/state/memory.go:20`); безопасность существующего `Turn` для параллельного доступа не предполагается.

## 3. Адаптеры обоих хостов

### 3.1. llm-guard proxy: конкретные точки изменения

| Сегодня | После выделения |
|---|---|
| `internal/guard/addon.go:25`, `:56` — cfg/rules/history/key и flows | Тонкий Addon с `*Engine`, routing/transport policy и `Flow → Exchange`; cfg хоста не экспортировать |
| `internal/guard/addon.go:83` — snapshot/routing/context/Done | Match остаётся хосту; после admission `Begin`; Flow.Done/RequestError вызывают Finish, не только удаляют map |
| `internal/guard/addon.go:137`, `:157` — decode и формат | Decode/encode, signature validation и content-length остаются адаптеру; формат передаётся явно |
| `internal/guard/addon.go:189`, `:203` — parent history и scope | Scope derivation в adapter; чтение parent/keep/renew через wire+exchange; никаких shared pairs между Flow |
| `internal/guard/addon.go:234`, `:269` — staged Mask и установка Body | `Exchange.Mask`; adapter исполняет Decision, кодировку/заголовки и только после успеха подменяет body |
| `internal/guard/addon.go:308`, `:326` — demask и completion ID | `Exchange.Restore`; ID/terminal state вычисляет wire, HTTP eligibility выбирает adapter |
| `internal/guard/stream.go:41`, `:68` — Reader WireStream | Reader wrapper над Feed/End; EOF, error, cancel различны; header cleanup остаётся хосту |
| `internal/guard/addon.go:336`, `:399` — Save/Renew/release | Finish с outcome/delivery; state ownership внутри exchange |
| `internal/guard/audit.go:16`, `:34` — audit смешан с Flow | Engine emits findings; host добавляет транспорт и write outcome; journal adapter собирает прежний Record |
| `cmd/llm-guard/main.go:100`, `:111`, `:138` — сборка history/addon/portal | Composition root создаёт engine/control/journal/portal; текущие CLI и transport остаются |

Нельзя просто перенести `guard` целиком: он импортирует proxy/config/rulesmgr и хранит proxy.Flow, что затянет весь MITM в c-shared (`internal/guard/addon.go:9`). Сохранить e2e fixtures и поведение четырёх тел журнала, но обозначить transport-specific недоступность полей: plugin видит не все upstream wire bytes.

### 3.2. CPA plugin: отображение hooks

| Hook CPA | Действие adapter |
|---|---|
| `plugin.register` / `plugin.reconfigure` | Control Load/Compile/New либо Reload; не сбрасывать активные exchanges при обычном reload правил |
| `InterceptRequestBeforeAuth` | Фильтр поддерживаемой операции; Begin(RequestID, CallerScope, SourceFormat), Mask(Body), cache exchange; Reject → `Terminate:true`, status/body, **nil error** |
| `InterceptRequestAfterAuth` | По умолчанию no-op для masking: не маскировать дважды; собирать доверенную backend identity/проверять её совместимость только если есть доказанный контракт |
| `InterceptResponse` | Только `Kind=execution` + найденный RequestID; Restore с фактическим форматом; model_list/count_tokens отдельно, без ложных matches |
| `InterceptStreamChunk`, index=-1 | StartStream, удалить Content-Length/несовместимые headers; header-init не Feed |
| `InterceptStreamChunk`, index>=0 | Feed; пустой Output → `DropChunk:true`; непустой → Body, может содержать несколько событий |
| `HandleRequestComplete` | Finish + удаление map, outcome из completion; **не** flush в уже закрытый HTTP поток |
| `ManagementAPI` | Bridge к общему portal API или status/settings + ссылка на отдельный listener |
| shutdown | Остановить admission, drain активных запросов с дедлайном, Finish(canceled), закрыть store/sink/listener |

Доказательства SDK: `CPA sdk/pluginapi/types.go:1437`, `:1501`, `:1541`, `:1598`, `:1624`, `:1658`, `:1698`, `:1833`; пример ABI register/reconfigure/shutdown: `CPA examples/plugin/request-lifecycle/go/main.go:137`, `:144`.

BeforeAuth здесь означает до **выбора upstream credential**, не обещание «до пользовательской авторизации»: границу доверия CallerScope устанавливает host. Не брать scope из произвольного JSON metadata клиента. Если CallerScope пуст и нет доверенного project identity, отключать continuity либо Reject, не использовать общий anonymous scope. В текущем прокси scope включает HMAC endpoint+credentials (`internal/guard/scope.go:14`); CPA credential failover требует явно определить стабильную логическую backend identity. Не привязывать её к случайно выбранному API key, иначе повторный ход после failover не найдёт mappings; но и не объединять реально разные upstream state namespaces. Это открытый design вопрос, уверенность средняя.

### 3.3. Пробелы CPA и необходимые изменения

1. **Flush EOF — блокер полного streaming parity.** В SDK есть correlation и completion, но нет writable EOF; при закрытии upstream chunks хост Finish-ит только свой validator и выходит (`CPA sdk/api/handlers/handlers_stream.go:785`). Нужен синхронный `stream.end` / `Final` с возвратом bytes **до** close(dataChan), с error/cancel kind. Semantic terminal event позволяет выпустить некоторые хвосты раньше, но не гарантирует clean EOF без такого события. TTL лишь очистит память, не вернёт удержанные байты. Ограниченный pilot может разрешать только доказанные форматы с terminal event и явно считать abrupt EOF partial; это не полная поддержка.
2. **Fail-closed host enforcement.** Request Terminate работает для ожидаемых engine errors, но plugin error/panic/fused/unloaded обходят plugin (`CPA internal/pluginhost/adapters_interceptors.go:22`). Предлагаю mandatory capability policy: нет security interceptor/timeout/fused → отказ до upstream; response/stream должны уметь abort с понятным кодом. Обновить SDK/schema и все affected handlers. Без этого рекламировать режим как best effort, а не обязательную защиту.
3. **Reload бинарника в середине потока.** Хост пересматривает interceptors каждый chunk (`CPA sdk/api/handlers/handlers_stream.go:546`); новый экземпляр может не иметь RequestID mapping. Нужен pin plugin generation на lifecycle или запрет unload/reload при active exchanges + drain. Reload правил внутри engine безопасен с pinned revision; это другая операция.
4. **Retry/attempt identity.** RequestID относится model execution, а `TraceID` — inbound request (`CPA sdk/pluginapi/types.go:1502`). Для повторного hook adapter должен использовать идемпотентный cache по RequestID+digest input и вернуть тот же masked body; несовпадающий повтор не маскировать поверх старых пар молча. Bootstrap retry в stream code существует (`CPA sdk/api/handlers/handlers_stream.go:682`), но v1 не установила все его вызовы и reset semantics. Нужны AttemptID/reset hook либо доказанная сериализация/неповторяемость before-auth.
5. **WebSocket.** Observer `ObserveWebSocketResponseEvent` не может вернуть изменённый body (`CPA sdk/pluginapi/types.go:1457`). Не объявлять поддержку восстановления WS; для защищённого режима запретить этот путь или добавить mutating hook. Только HTTP JSON/SSE входит в базовую оценку.
6. **Точное подтверждение доставки.** Lifecycle позволяет cleanup и terminal outcome; побайтового write ACK в `RequestCompletion` нет (`CPA sdk/pluginapi/types.go:1598`). Не вычислять его из HistoryChunks. Нужны outcome/bytes от HTTP writer либо честный delivery=unknown и консервативная continuity policy. Проверить фактический `streamDeliveryCompletion` в спайке.
7. **Raw body patching пока не основной путь.** `PatchRequestBody(ctx, []byte)` не несёт RequestID/scope/format (`CPA sdk/pluginapi/types.go:1558`), значит stateful masking нельзя безопасно связать с response через goroutine-local/global last request. Сначала обычный interceptor; затем расширить raw patch request метаданными или доказать безопасную композицию. Иначе экономия JSON/Base64 не оправдывает риск неправильного восстановления.

## 4. Упаковка и выпуск

### 4.1. Рекомендуемый вариант

```text
go.mod                           module llm-guard (на первом шаге допустимо сохранить)
engine/go.mod                    module github.com/andreeyka/llm-guard/engine
engine/                          public lifecycle API
engine/rules, engine/wire, engine/state
engine/internal/...              compiler/scan/placeholder internals
control/go.mod                   module github.com/andreeyka/llm-guard/control
portal/go.mod                    module github.com/andreeyka/llm-guard/portal
plugins/cliproxy/go.mod           module github.com/andreeyka/llm-guard/plugins/cliproxy
plugins/cliproxy/cmd/llmguard/     package main + cgo ABI shim
```

Фактический origin получен read-only командой `git remote -v`: `git@github.com:andreeyka/llm-guard.git`. Это подтверждает путь репозитория, но не публичную доступность и не согласие владельца на имя SDK. Текущий `go.mod:1` — `module llm-guard`, зависимости включают SQLite/cgo и локальный replace MITM (`go.mod:21`, `go.mod:26`). Engine не должен наследовать их: only YAML/regex/text/необходимые чистые библиотеки. Journal SQLite остаётся в portal/storage module; возможно cgo в plugin уже есть, но оно не должно быть условием использования engine другими Go-хостами.

В корне временно `require engine v0.x`, локальный `go.work` для разработки; release без локальных `replace` на машину автора. Внешние потребители импортируют публичные engine packages, а не старые `internal`. Для вложенного модуля version tags `engine/v0.1.0`, для portal `portal/v0.1.0`; Go major v2 добавляет `/v2` в module path. Эти правила — предлагаемый release workflow, в этой задаче никакие go.mod/branches/tags не менялись.

Plugin module pin-ит engine/control/portal и CPA SDK версии. Engine semver, rule bundle schema, persisted state codec, portal API version и CPA ABI/schema version — **пять разных договоров**; не склеивать в один номер. v0 допускает ломающие API изменения, но миграции состояния должны быть явными. v1 после conformance matrix обоих хостов, perf gate и проверки portal parity.

### 4.2. c-shared

Библиотека engine статически включается в plugin shared library; отдельный engine `.so` не нужен. Предлагаемая команда релизной сборки из plugin module:

```sh
CGO_ENABLED=1 GOAMD64=v1 go build -buildmode=c-shared -o dist/llmguard.so ./cmd/llmguard
```

Это **пример, не выполненная команда**; нужны C toolchain, согласованные OS/arch/libc и реальные поддерживаемые CPA platforms. Экспортировать только ABI entrypoints и owned byte buffers; не передавать Go pointers через C, освобождать ответы через `free_buffer`. Пример копирует C input и имеет отдельный free/shutdown (`CPA examples/plugin/request-lifecycle/go/main.go:94`, `:118`, `:129`); baseline CPU описан в `CPA examples/plugin/README.md:175`. Для каждой платформы manifest с engine/plugin/SDK/schema versions, checksums, build provenance и smoke test load/call/shutdown. Сам факт Go compilation ещё не доказывает динамическую загрузку и правильный release buffers.

## 5. Единый портал — приоритетный результат

### 5.1. Что значит «один портал»

Предлагаю один набор HTML/CSS/JS assets, один versioned backend API/DTO и одну реализацию business handlers. Различаются base URL, auth adapter и доступные capabilities. Должны совпадать журнал, четыре представления тела, findings с оригиналом/заменой, фильтры, детализация, effective YAML/revision, rule editor/backtest, exceptions, reload status, retention и ошибки. Не выдавать «одинаковую таблицу запросов» за parity полной консоли: уже существующий сервер имеет editor, packs, promote, analytics, examples, историю (`internal/inspector/server.go:113`, `:132`, `:150`).

CPA plugin видит client-format запрос/ответ; поля «sent upstream»/«received upstream» в его portal должны называться точно по точке перехвата или иметь unavailable reason. Нельзя показывать клиентский payload как провайдерный wire. Сохранить layout, но expose `capture_stage` и capabilities. Это следует из `OriginalRequest` replacement before-auth и downstream responseProtocol (`CPA sdk/api/handlers/handlers_interceptors.go:535`, `CPA sdk/api/handlers/handlers_stream.go:537`).

### 5.2. Варианты

| Вариант | Плюсы | Минусы и безопасность | Решение v1 |
|---|---|---|---|
| **A. Общий portal module, оба хоста монтируют Handler на свои HTTP endpoints** | Максимум повторного использования; один UI/API; existing proxy уже строит NewHandler | CPA предоставляет serializable ManagementRequest/Response, не произвольный net/http handler и не streaming response. Нужен bridge, base paths и auth; exact routes затрудняют `/flows/{id}`. Журнал только через защищённые management endpoints | Целевая форма reuse; прямое подключение к CPA требует спайка |
| **B. Общий portal module, plugin поднимает собственный listener** | Полная совместимость текущих HTTP handlers; минимальная зависимость от MC; тот же портал сразу, можно жить без management UI | Второй порт, lifecycle/drain, конфликт binding, отдельные auth/TLS/session и конфигурация. По умолчанию loopback; внешний доступ только через аутентифицированный TLS/reverse proxy. Loopback сам по себе не авторизация | **Первый поставляемый вариант**, если владелец допускает второй listener |
| **C. Те же assets как Resource + iframe MC, данные через authenticated ManagementAPI** | Вход из существующего меню MC; та же консоль внутри оболочки; не надо переписывать UI на React | Resource routes **публичны**; iframe не передаёт bearer из parent автоматически; нет доказанного SSO bridge, Home mode выключает resources. Same-origin iframe увеличивает общую XSS поверхность и доверие к плагинам | **Предпочтительная UX-цель после B/спайка**, но только при безопасной авторизации |
| **D. Переписать консоль native React-страницами MC** | Единые навигация/тема/login MC; глубокая интеграция | Две реализации консоли либо принудительная миграция proxy UI; fork/upstream maintenance MC; потеря функций редактора/журнала при догонянии. Management key даёт широкий доступ; нужен role/scope model | Отвергнуть для первой миграции: дорого и против максимальной идентичности |
| **E. Отдельный portal service принимает события нескольких engines** | Единый fleet portal, хранение и доступ вне процесса хоста; engine остаётся лёгким | Новый сервис, сеть, spool/backpressure, auth/tenant isolation, доставка/порядок, управление конфигурациями; реальные секреты пересекают дополнительную границу. Одна большая зона компрометации | Отложить до явного multi-instance требования; строить позже поверх EventSink/Reader |

Доказательства возможностей/ограничений: общий Handler и embed assets — `internal/inspector/server.go:21`, `:107`; ManagementAPI exact route и сериализованный response — `CPA sdk/pluginapi/types.go:1856`, `:1901`; resources unauthenticated — `:1877`, фактический bypass management middleware — `CPA internal/api/server_management.go:263`, `:278`, `:293`; Home restriction — `:301`; MC iframe без передачи auth в этом компоненте — `MC src/features/plugins/PluginResourcePage.tsx:88`, `:115`. Уверенность в этих фактах высокая. Оценка вариантов — архитектурное суждение.

### 5.3. Рекомендация и путь без развилки UI

Сначала выделить portal/control contract и поставить **B**: proxy и plugin используют один `portal.NewHandler`, две deployment-конфигурации. Затем включить **C как дополнительный mount того же bundle**, если спайк подтверждает безопасный путь входа. Не закладывать native MC fork в критический путь. Если владелец категорически против второго порта, C становится обязательным этапом и его auth/API bridge блокирует поставку plugin portal.

Для C предлагаю публичный shell без данных; никакой server-side вставки журнала в HTML. Защищённый fixed route management API может принимать query `resource/id` и внутренне диспетчеризовать общий service API: это позволяет не надеяться, что exact route поддерживает Go-style `{id}`. Альтернатива — добавить wildcard/prefix mount в CPA. Assets регистрировать точно по списку embed FS, UI использует runtime base URL, никаких абсолютных `/api/v1` в JS.

Авторизация C: либо пользователь отдельно входит в portal через ограниченный token, либо host/MC выдают **короткоживущий одноразовый portal session ticket** со scope только llm-guard. Для postMessage обязательно проверять origin, source window, nonce; не передавать постоянный management key в URL/hash/localStorage дочернего приложения. Ticket protocol — новое проектирование, **в снимке не доказан**. Потребуется изменение MC/host для бесшовного SSO; второй login допустим как промежуточный, но должен быть явно согласован. Не читать приватное состояние React/Zustand parent из iframe.

Portal backend по умолчанию возвращает metadata и masked values, originals только отдельной роли/явному reveal, с аудитом просмотра и `Cache-Control: no-store`. Capture originals остаётся опциональным. Хранилище, backup и экспорт считать секретными. Engine events не должны неявно включать originals, даже если UI их умеет показать. Основание риска конкретно: `journal.Hit.Original` и четыре bodies несут реальные значения (`internal/journal/record.go:24`, `:107`). Текущая RequireKey оставляет public только assets, остальное защищает, без loopback bypass (`internal/inspector/auth.go:26`); этот инвариант сохранить во всех mounts.

Дополнительно нужны same-origin/CSRF проверки для cookie writes, CSP без произвольного inline script, text rendering секретов без HTML, явный frame-ancestors allowlist для C, запрет кэширования body endpoints, limits на export/backtest. Это требования нового общего портала, не заявление, что всё уже реализовано. У C iframe сейчас не sandboxed (`MC src/features/plugins/PluginResourcePage.tsx:115`); либо все same-origin plugin pages считаются доверенным admin code, либо вводится отдельный origin/sandbox с согласованным auth bridge. Публичный shell не должен становиться обходом защищённого API.

### 5.4. Требования портала к engine/control API

* Stable exchange/rule/revision/source IDs и координаты input/output/decoded/frames; source provenance для восстановлений. Сейчас эти поля есть в Hit (`internal/journal/record.go:16`).
* Снимок версии YAML и registry metadata, с которыми выполнен запрос; reload не меняет объяснение исторического finding (`internal/rulesmgr/manager.go:40`).
* События partial/unsupported/fail-open, длительность именно engine обработки, размеры до/после, dropped audit и capability availability; текущий Record уже хранит size/processing metrics (`internal/journal/record.go:104`).
* Read API не трогает live mappings; dry-run/backtest использует отдельный Exchange и ограниченный budget, не меняет production state.
* Expected revision на writes, preview before apply, аудит actor; file promotion реализует control, engine не пишет в YAML.
* Не делать engine синхронно зависимым от браузера/SQLite/network portal: общий интерфейс событий допускает local writer и будущий remote sender.

## 6. План перехода, оценки, первые проверки

Оценки — **идеальные человеко-дни опытного Go-разработчика**, с переиспользованием существующего кода/fixtures, одним основным Linux deployment и HTTP JSON/SSE. Не календарное обещание. Включены инженерная реализация и проверки; ожидание upstream review/release CPA, закупка infra и координация не включены. Уверенность средняя-низкая до спайка. UI не переписывается; смена алгоритма поиска и полная миграция registry semantics не входят.

| Этап | Результат / критерий выхода | Идеальные дни |
|---|---|---:|
| 0. Spike и контрактные ворота | Реальная c-shared загрузка; split marker/EOF/drop; обязательный отказ; portal auth/resource bridge; измерение 100 KB/1.6 MB | 3–5 |
| 1. Engine module + правила | Независимый go.mod, чистый import graph, Compile/New/Reload, pinned snapshots; тесты существующих правил перенесены без изменения результатов | 5–8 |
| 2. Exchange/state/stream | Transactional Mask, push Feed/End, memory store с лимитами, events/provenance; conformance tests | 6–10 |
| 3. Proxy migration | Старый host использует новый API, parity journals/continuity/abort; убрать дублирующий engine path | 3–5 |
| 4. CPA plugin + необходимые host изменения | ABI shim, correlation, scope/retry, mandatory protection и writable end; JSON/SSE end-to-end | 6–10 |
| 5. Общий control/portal и deployment B | Те же экраны/API, базовые auth/role/reveal guarantees, редактор/история/аналитика, listener lifecycle | 8–13 |
| 6. Persistent state adapter | Один локальный backend, transaction/TTL/key persistence/encryption/restart tests | 3–6 |
| 7. Hardening/release | Perf+race/soak, shutdown/reload, migration docs, platform artifact smoke test и пилот | 4–7 |
| 8. Portal C mount/SSO | Безопасный вход из MC и тот же asset bundle; exact-route bridge, негативные auth tests | 5–9 |
| **Итого полный базовый переход (с B и C)** | | **43–73** |

Порядок: 0 → 1 → 2 → 3; после стабилизации events/control interfaces этапы 4 и 5 могут идти параллельно разными людьми. Не предполагаю, что сумма человеко-дней равна календарной длительности. Memory-only pilot без C и durable state: **35–58** дней. Если spike покажет неприемлемую host fork стоимость, сохранять proxy и общий engine/portal, не объявлять plugin production-ready.

Дополнительные альтернативы вне суммы: fleet portal service E +12–22 дней; native MC rewrite D +15–25 дней вместо части portal mount work, зависит от feature parity; дополнительные OS/arch/cgo матрицы +2–5; WebSocket mutating integration отдельная оценка после трассировки. Эти цифры — ориентиры, не оценка по измеренной скорости команды.

### Что спайк должен проверить в первую очередь

1. **Доставка хвоста.** Один маркер разрезан в каждой позиции между chunks, SSE event разрезан между `data:`/JSON/CRLF, tool JSON из нескольких deltas и перемежение lanes. Feed даёт пусто → DropChunk, затем несколько событий одним Body; terminal event отсутствует, clean EOF и upstream error. Критерий: либо полное восстановление и конец до close, либо воспроизводимый host gap с минимальным patch. Нельзя ограничиться полным маркером в одном chunk.
2. **Настоящий fail-closed.** Engine reject, plugin returned error, panic/fuse, disabled plugin, timeout, binary reload; счётчик upstream должен остаться нулём для обязательной защиты. Запуск happy path этого не доказывает. Основание: `CPA internal/pluginhost/adapters_interceptors.go:22`.
3. **Scope/retry.** Два callers с одинаковым response ID и параллельными запросами, credential failover, empty CallerScope, retry before first token, reload правил во время SSE. Никакого cross-tenant restore; старый exchange остаётся на старой revision.
4. **Портал.** Те же assets реально открываются как listener и MC resource; анонимные body/hits/editor API не доступны; iframe получает ограниченную сессию, не management key; exact routes, base URLs и Home mode проверены. Проиграть хотя бы rule edit/preview и original reveal, не только static index.
5. **Большие контексты.** 100 KB и около 1.6 MB кода/логов: no hits, sparse hits, many hits, warm repeated history, incremental tail; request formats JSON/tool args, concurrency 1/8/32. Замерить отдельно direct engine, proxy adapter, CPA ABI/copies; ns/op, allocs/op, B/op, peak RSS, p50/p95/throughput, задержку первого SSE output. Сравнить journal off/metadata/originals. Никаких обещаний процентов без baseline. Предлагаемый gate: отсутствие существенной регрессии direct engine на том же corpus (например ≤10% median, окончательно утвердить); ABI overhead показать отдельно, не приписывать его detector.
6. **Состояние и lifecycle.** Клиентский disconnect после частичной записи, queue full, store unavailable, TTL во время долгого запроса, restart при persisted mappings, shutdown без terminal event; число live exchanges возвращается к нулю.

Benchmark infrastructure уже есть (`internal/guard/performance_test.go`), но архитектурная v1 её не запускала: цифры производительности в этом документе отсутствуют намеренно.

## 7. Рассмотренные альтернативы и причины отказа

### 7.1. Упаковка

1. **Вложенный модуль в текущем repo — рекомендован.** Атомарные изменения engine+двух adapters+portal contracts, проще сравнение старого и нового поведения, независимые version tags. Цена: multi-module CI и workspace. Основание текущей связности — `internal/guard/addon.go:11`, `internal/rulesmgr/manager.go:36`.
2. **Отдельный repository engine — отложен.** Чистая ownership/release boundary, но в фазе нестабильного API требует синхронизировать несколько PR/releases и плодит временные replace. Переносить после v1, если появятся внешние владельцы/клиенты; не путать отдельный модуль и отдельный repo.
3. **Сделать весь repo публично импортируемым модулем и экспортировать `pkg/engine` — отвергнут как основной путь.** Меньше go.mod, но module dependency graph и релизный цикл связаны с MITM/SQLite/control-plane; root replace не переносится автоматически во внешний consuming module. Это не означает, что импорт чистого пакета обязательно линкует все драйверы. Internal restrictions всё равно требуют осмысленного API, смены имени модуля недостаточно (`go.mod:1`, `go.mod:26`). Может быть кратким механическим шагом, но не конечной архитектурой.
4. **Скопировать код движка в plugin — отвергнут.** Быстрый proof of concept, но две семантики правил/restoration и исправлений; нарушает цель единого engine. Копия только в /tmp для throwaway spike допустима.
5. **Engine как отдельный RPC-service — отвергнут для основного hot path.** Изоляция сбоев и независимый rollout полезны, но сетевые copies больших историй, потоковый backpressure и дополнительная доступность против приоритета скорости. Portal service E не требует делать удалённым сам detector.

### 7.2. Портал

Сравнение A–E приведено в §5.2. Отвергнуты как основной первый релиз: native MC rewrite D (двойной UI и дорогой parity), central service E (необоснованный пока fleet scope), public resource page с journal data (обход auth), прямое копирование `inspector/web` без общего backend contract (дрейф API/редактора). A/C не отвергнуты окончательно: остаются целевым mount после auth/route спайка. B выбран как доставляемый общий портал, а не временная отдельная реализация UI.

## Риски и блокеры

| Риск | Вероятность | Влияние | Мера / критерий решения |
|---|---|---|---|
| Нельзя flush EOF в CPA | Высокая: пробел виден в SDK | Потеря удержанных bytes, нет полного parity | Synchronous stream end API; gate этапа 0; §3.3.1 |
| Security plugin ошибся/выгружен, host пропускает оригинал | Высокая при fault injection | Утечка в fail-closed deployment | Host mandatory policy, reject-on-unavailable; §3.3.2 |
| Portal resource обошёл auth | Высокая при наивном reuse | Реальные секреты доступны анонимно | Public shell only, protected API, scoped session; §5.3 |
| Неправильный tenant/backend scope | Средняя | Cross-user restoration | Trusted CallerScope, scoped keys, isolation tests; §3.2 |
| Несовпадение реальной доставки и completion | Средняя | Ложный audit / публикация continuation | Delivery known/unknown, writer outcome, conservative commit; §2.2 |
| Plugin binary reload теряет pairs | Средняя | Повреждение текущих ответов | Pin generation/drain, TTL cleanup не замена continuity; §3.3.3 |
| cgo/JSON copies съедают выигрыш extraction | Высокая на 1.6 MB, величина не измерена | Latency/RSS | Benchmark direct vs ABI; raw path только с correlation metadata; §3.3.7 |
| Полная console parity недооценена | Средняя-высокая | Владелец не получает главный результат | Feature inventory + shared handlers, отдельный этап 5 |
| Persistent mappings + потерянные key epochs | Средняя | Невозможность restore после рестарта | Versioned codec, key retention/rotation tests; §2.4 |
| Upstream не принимает SDK patch | Неизвестна | Fork maintenance / срок | Ранний минимальный patch, отдельная стоимость поддержки; pilot без гарантий не заменяет защищённый релиз |

## Открытые вопросы и границы проверки v1

**Владельцу (решения, не блокирующие этот отчёт):** допустим ли второй listener для первого plugin deployment; обязательна ли бесшовная SSO MC; означает ли «единый портал» одинаковый интерфейс или один fleet URL; нужен ли persistent continuity сразу; допускается ли небольшой fork CPA ради EOF/mandatory interceptor; какие роли имеют право видеть originals и менять правила; минимальный OS/arch набор и latency budget; приемлемо ли ограничить v1 HTTP JSON/SSE без WebSocket.

**Аналитику движка:** подтвердить полную границу переносимых пакетов и caches, текущие особые checks/structures, совместимость marker/key model с persist/rotation, полный список поведения, которое потеряет тонкий `detect` extraction.

**Аналитику интеграции:** подтвердить format/RequestID/CallerScope по всем executor paths, retry semantics и bootstrap reset, фактическую гарантию delivery completion, наличие либо отсутствие другого writable EOF hook, concurrency callbacks, schema/ABI minimum, поведение mandatory plugin при загрузочной ошибке.

**Аналитику портала:** составить feature parity matrix существующей консоли, проверить fixed/prefix routes bridge, MC origin/auth/storage/CSP и Home restrictions; оценить scoped ticket login против отдельного listener.

**Разработчику спайка:** реальные c-shared load/free/shutdown, DropChunk+несколько events, EOF без terminal marker, стоимость ABI на 100 KB/1.6 MB, negative auth scenario с originals.

**Не проверено экспериментально в v1:** сборка/загрузка plugin, тесты и benchmarks, браузер/SSO, все CPA execution/WS paths, race/retry/load generation semantics и persistent adapter. Это независимый code-informed design; отчёты других ролей не были прочитаны. Для v2 сохранить эту v1 неизменной и добавить таблицу «тезис v1 → подтверждение/опровержение → изменение API/плана → источник», прежде всего для EOF, failure policy, portal mount/auth и оценок.
