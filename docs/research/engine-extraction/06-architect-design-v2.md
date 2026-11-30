# Архитектура v2: общий движок, executor-плагин и единая консоль

Дата: 2026-11-30. Статус: сведение исследования, проектный контракт, не реализация. V1 сохранена без изменений.

Источники в этом документе: **01** — [аналитик движка](01-analyst-engine.md); **02** — [аналитик интеграции](02-analyst-cliproxyapi.md); **03** — [спайк](03-developer-spike.md); **04** — [архитектура v1](04-architect-design-v1.md); **05** — [аналитик портала](05-analyst-portal.md). Разделы «Сверка», «Проверка бюджета и скорости», E5 и «Сверка и рекомендация v2» имеют приоритет над предварительными выводами тех же отчётов. **CPA** — `/tmp/llmguard-research/CLIProxyAPI`, v8.1.8/dbe641f; **MC** — `/tmp/llmguard-research/Cli-Proxy-API-Management-Center`, v1.29.2/3866a16; llm-guard — 2069500. Проверенные эксперименты ниже выполнены авторами отчётов, не повторно архитектором. Дополнительное чтение CPA отмечено путями. Сеть не использовалась.

## TL;DR

1. **Основной CPA-путь меняется с перехватчиков на route-to-self Executor.** Он получает `Done`, возвращает удержанный хвост и несколько SSE-кадров без хака. E5 подтвердил это для Chat/Claude; Responses/Gemini в executor ещё нельзя считать проверенными по E2, который тестировал другой путь. Уверенность: высокая, 03 §E5.0–E5.2.
2. **Страховка нужна до executor, а не после него.** `intercept_before` вызывается раньше executor; условие «нет созданной executor-сессии → отказ» заблокирует нормальный запрос. Пока нет доказанного признака выбранного маршрута, безопасный вариант — маскировать в before-hook всегда и передавать Exchange executor-у, либо добавить в CPA доверенный selected-executor marker для дешёвого gate. Эту часть E5 не реализовал. Уверенность: высокая по порядку, средняя по будущей оптимизации.
3. **Fail-closed разделяется на engine decision, hook response и обязательность плагина.** `Terminate` с успешным RPC закрывает отказ перехватчика; executor использует предусмотренный ABI error/status, который закрывается 500. Ошибка router или отсутствие/выгрузка всего плагина всё ещё могут обойти защиту: `required` остаётся запросом к CPA. Уверенность: высокая, 03 F1/E5; 02 §6.3.
4. **Маскировать Payload в его объявленном Format; OriginalRequest — не запасной вход наугад.** E5 воспроизвёл утечку при несовпадении `SourceFormat=openai` и original Responses. В контракте engine payload всегда неразрывно связан с форматом, framing и operation. Уверенность: высокая, 03 §E5.4.
5. **До выделения исправить небезопасный default бюджета.** Сквозной тест подтвердил исходный секрет у upstream на больших историях; пороги исследованных корпусов — около 70 KB логов и 850 KB кода. Масштабируемые лимиты не заменяют fail-closed. Уверенность: высокая, 01 «Проверка бюджета и скорости», П1.
6. **Сохранить вложенный engine module; общий portal/control обязательны.** Фасад в 112 строк доказал шов, но не включил производственные caches, observe, историю, deadlines и портал. `replace llm-guard` — локальная проверка, не публичный module path. Уверенность: высокая, 03 E1; 01 «Сверка».
7. **Принимаю три портальные модели 05:** listener с отдельным доступом; MC с повторным полным admin login; MC с ограниченной сессией и новым auth/origin bridge. Не читать приватное MC storage как SSO. Отдельные assets можно регистрировать точными путями: inline-only не является ограничением SDK. Уверенность: высокая по контрактам, средняя по стоимости.
8. **Единая WBS: MVP/pilot с listener — 48–82 ид. чел.-дня; MC admin-only вместо listener — 50–84; полный со scoped MC, persistent state и обязательностью CPA — 60–104.** Это оставшаяся производственная работа с использованием спайка, не сумма оценок ролей. Для MVP без `required` гарантия ограничена активным плагином и проверенными маршрутами; полноценную обязательную защиту так называть нельзя.

## 1. Что изменилось относительно v1

| Тезис v1 | Вердикт v2 | Изменение API/плана | Источник |
|---|---|---|---|
| В CPA нет writable EOF | **Уточнено:** нет в StreamChunkInterceptor, есть `stream_read.Done` в executor | Основной transport adapter executor; End/Finish остаётся в engine. PR `stream_end` не блокирует основной путь | 03 F2, E5.2(а–б); 02 §6.1 №1 |
| Для полного streaming parity обязательно менять CPA | **Опровергнуто для основного executor-пути**, подтверждено для универсального interceptor fallback | Убрать обязательный EOF/N-output PR из MVP, добавить executor trampoline и stream-close ownership | 03 E5.0, E5.5 |
| Ошибки перехватчика хост игнорирует | **Подтверждено запуском**; panic внутри c-shared не fused, а падение процесса | Request hooks всегда возвращают корректный Result/Terminate; recover у каждого export и каждой goroutine; собственный deadline | 03 F1; 02 §6.1 №2 |
| Только plugin не даёт обязательный fail-closed | **Подтверждено**: executor закрывает engine failure, но не router bypass/неактивность | `required` остаётся; gate страховки отдельно от executor. Health monitoring — не атомарная защита | 03 E5.2(в), E5.4; 02 §6.3 |
| BeforeAuth → Mask, response hooks → Restore | **Уточнено:** основной restore внутри executor; before-hook — admission/страховка | Консервативно Mask before + reuse Exchange в executor; оптимизация omit body только после доказанного route gate | 03 E5.1, E5.2(е); дополнительная проверка CPA ниже |
| Форматные адаптеры общие, хост сообщает format | **Подтверждено**, но нельзя связывать OriginalRequest с executor SourceFormat | `Document{Format, Body}`; payload-format validation; не переводить форматы внутри движка | 03 E5.4 «Необъявленный формат»; 01 «Сверка», §1.1 |
| RequestID достаточен для exchange | **Уточнено:** внешний/вложенный IDs различны, retries/WS могут повторять ID | `ExchangeID` свой; Correlation включает parent/execution/generation; запрет WS до conformance | 02 §6.1 №4; 03 E5.2(е) |
| WS observer не может менять ответ, значит WS путь не поддерживается CPA | **Частично опровергнуто:** клиентские WS create/follow-up проходят обычные hooks | Не приравнивать raw upstream observer и клиентский WS; поддержку отдельно доказать; proxy сегодня WS не защищает | 02 §6.1 №5; 03 таблица a4; 01 §1.4 |
| Engine owns cache, immutable rules revision, state отдельно от journal | **Подтверждено**; cache у spike façade отсутствует | Cache в Engine, Policy immutable; Begin pin до body; observe и privateCopy включить в API/план | 01 «Сверка», §3.1 и ответы 1/4; 03 E1/E3 |
| Scope может следовать нынешней key derivation | **Уточнено:** key rotation меняет scope и теряет доступ к истории | Stable tenant/project ID отдельно от key epoch; continuity не равна детерминированным маркерам | 01 «Сверка», ответ 3 |
| Listener — первый надёжный портал | **Уточнено:** HTTP reuse простой, но порт не закрывается самим unload | Restart при binary upgrade до доказанного quiesce/drain; mount выбирается по модели доступа | 05 V2.1/V2.4; 02 §6.4 №2 |
| RequireKey защищает консоль без loopback exemption | **Уточнено важное умолчание v1:** wrapper так работает, но локальный wiring сегодня его не включает | Для нового portal listener auth явно обязателен, даже loopback; это изменение default, не перенос готового RBAC | 05 §1.5; `cmd/llm-guard/main.go:139` |
| MC resource публичен, SSO bridge отсутствует | **Подтверждено**, плюс сломан decoder storage UA/MC | Только shell на resource; manual admin login либо отдельный scoped gateway. Не обещать изоляцию через один ticket на общем origin | 03 E4/F3; 05 V2.2 |
| 43–73 дня, portal этапы 13–22 | **Уточнено вверх по общему объёму:** parity/auth больше, появляются дефекты производительности; EOF PR снят | Одна WBS §6; выбрана конкретная auth model, scope платформ и fallback guarantees | 01 §8/П2; 02 §4; 03 §6/E5.5; 05 V2.4 |

Доверие к фактам с запуском — высокое; к переносу результата с четырёх E5 случаев на все CPA routes — низкое до этапа 0. Старую гипотезу 02 о stateless восстановлении из HMAC не принимаю буквально: HMAC необратим; без повторно присланного оригинала или сохранённых пар восстановить произвольный секрет нельзя (01 §3 и «Сверка», ответ 3).

## 2. Итоговая схема CPA-плагина

### 2.1. Основной путь и граница доверия

Предлагаемая схема:

```text
inbound request
  → model.route (supported operation/format → self)
  → intercept_before (admission + fail-closed страховка)
  → executor.execute / executor.execute_stream
      → acquire Exchange, validate payload+format, Mask если ещё не Masked
      → host.model.execute[_stream](только безопасный payload)
          → обычные routing/translation/auth/retry CPA, наши hooks пропущены
      → Restore либо stream_read → Push → emit
      → stream_read Done/Error → Stream.Finish → emit допустимого хвоста → close
  → outer request.complete → Exchange.Finish(delivery outcome), cleanup
```

Основные capabilities: ModelRouter, Executor static, RequestInterceptor, RequestLifecycle; response hooks — только для явно выбранного fallback, не повторное восстановление результата executor. Input/output formats перечислены явно: engine `openai-chat/claude/openai-responses/gemini` отображаются в SDK `openai/claude/openai-response/gemini`. Не объявлять interactions, images, videos, gemini-cli, если wire adapter их не поддерживает. Пример E5 объявлял лишь openai/claude; E2 8/8 не доказывает executor 8/8 (03 E1/E2/E5.4).

Консервативный baseline помечает exchange как `prepared` в before и атомарно как `executor-owned` при входе executor; внешние response hooks такого exchange пропускают его. Если executor не забрал entry, response hook работает только как явно разрешённый fallback. Это внутренний автомат плагина, а не клиентский metadata флаг. До terminal cleanup держать ownership/tombstone, иначе поздний внешний hook может попытаться восстановить ответ второй раз.

Внешние иные плагины всё ещё могут видеть оригинал до нашего before-hook и восстановленный ответ после executor. Это доверенные расширения одного процесса, а не изолированные tenants. Nested execution запускает чужие hooks с уже замаскированным body; свои пропускает автоматически. Поэтому в executor нельзя отложить защиту на nested before-hook: он не придёт (03 E5.2(е)).

### 2.2. Страховка: исправление недоказанного допущения E5

**Отклоняю формулировку «before-hook просто проверит наличие executor-сессии».** E5 лог показывает `model.route → intercept_before → intercept_after → executor`: сессии executor в before ещё нет. В `ModelRouteRequest` нет самостоятельного RequestID; `Metadata` — clone, изменения не передаются обратно; `ModelRouteResponse` не содержит пользовательских metadata. В просмотренном before-hook input не нашёл документированного selected-executor identity. `newRequestLifecycleTracker` добавляет request_id после route. Источники: CPA `sdk/pluginapi/types.go:887`, `:928`; `sdk/api/handlers/handlers_execution.go:390`; `sdk/api/handlers/handlers.go:333`; `sdk/api/handlers/handlers_interceptors.go:120`; `internal/pluginhost/model_router.go:45`.

**Рекомендованный безопасный baseline без ожидания большого upstream PR:** before-hook получает тело и всегда выполняет Begin+Mask для защищаемых операций. В map сохраняются Exchange и digest **выданного безопасного тела**, scope, policy revision и execution identity; executor забирает этот Exchange, сверяет фактический Payload и формат и не маскирует его повторно. Не вызывать второй Mask на тех же markers с пустой таблицей пар. При несовпадении digest/формата не брать пары другого запроса; либо контролируемо повторно проверить изменённые поля с тем же Exchange через будущий контракт, либо (в v0) Reject. Предлагаю v0 Reject: не усложнять transactional API до подтверждённой потребности.

Это не самый дешёвый ABI-вариант. Он **закрывает немаскированную отправку** при Handled:false, сбое router и победе чужого router, если наш before-hook активен и этот маршрут действительно его вызывает. Не закрывает обход самих hooks, отсутствие плагина и злонамеренный plugin после нас. Издержки полного before body измерить отдельно, не применять к нему цифры «только executor» E5.

Для fallback есть два честных продуктовых режима:

* **Pilot security fallback:** запрос маскируется before-hook; nonstream response восстанавливается обычным hook, stream — interceptor path с F2 ограничением хвоста. В журнале `execution_path=interceptor_fallback`, `restore_guarantee=partial`; в статусе deployment это явно ограниченный режим, не parity. `count_tokens` допускается в этом пути. Ошибки request Mask всегда Terminate. Такая страховка сохраняет основную цель не отправлять найденные секреты, но не обещает безупречный ответ.
* **Production strict-route (рекомендован):** защищаемый запрос допускается только при host-attested `SelectedExecutorID=llm-guard` или явно разрешённой nonstream operation. Иначе Terminate. Нужен доказанный existing signal либо **малый patch CPA: выбранный executor + generation в request hook**, сформированный host после окончательного route resolution. В этой точке before-hook может стать `omit_body_before=true`, а Mask переедет в executor. Не использовать клиентский header, совпадение model name, goroutine ID, body-hash как разрешение пропустить оригинал или mutable global «последний route».

Stage 0 решает, есть ли безопасный route signal. Если его нет и владелец не принимает patch, можно поставить только ограниченный pilot, а не незаметно переименовать его в strict MVP. WBS включает работу над gate; принятие patch внешним проектом не включено в календарный срок. Нельзя положиться только на максимальный priority: это настройка порядка, не гарантия доступности плагина.

### 2.3. Правила отказа и отображение hooks

| Точка | Действие engine/adapter | Что возвращается CPA при отказе |
|---|---|---|
| register/reconfigure | Load → Compile immutable Policy → New/Reload; ошибка оставляет старую revision | Ошибка конфигурации/неуспешная регистрация допустима, но трафик закрывается host required или deployment admission; не загружать permissive policy |
| model.route | Чистая проверка operation/declared format → self; count_tokens исключение | Не бросать Go error. Неподдержанное → Handled:false, затем обязательный reject в before. Ошибка route не считается разрешением |
| before, conservative baseline | Begin и Mask; outcome в local registry; scope из доверенного CallerScope | Успешный RPC с Terminate=true, 4xx/5xx и безопасной причиной; nil Go error |
| before, strict optimized | Проверить selected executor/operation/health/policy; engine Begin можно закрепить здесь до body | Terminate; не ожидать executor-сессию, которая появится позже |
| after | Только проверенные метаданные; omit body, если не нужен digest validation | Terminate на нарушение admission; без второго Mask |
| executor.execute | Consume prepared Exchange либо Begin+Mask; nested execute; Restore | Структурированный terminal `pluginabi.Error{HTTPStatus:...}`; не Handled:false и не исходный body |
| executor.execute_stream | До открытия nested потока закончить Mask; StartStream; Push outputs; Finish на Done/Error | До начала ответа — ABI terminal error; после начала — emit error/close, не переключение на исходный запрос |
| response / stream hooks | Для primary no-op; для зарегистрированного fallback Restore/Push; -1 сбрасывает только stream attempt | Не возвращать RPC error как «отказ»; строгий режим не допускает этот streaming fallback без end/abort контракта |
| request.complete | Finish идемпотентно, remove registry, delivery unknown/failed/canceled | Cleanup не пишет хвост в уже закрытый response |
| quiesce/shutdown | Запрет admission, deadline drain, nested stream_close, writer/listener close | До drain completion runtime не заменять; restart предпочтительнее бесконечных `.so` reload |

**Точная формулировка «плагин никогда не возвращает хосту error»:** для request/router hooks запрещён Go/RPC error как механизм защиты, поскольку это pass-through. Для executor blanket запрет на любой error-конверт неверен: E5 доказал штатный fail-closed именно через `pluginabi.Error`. Adapter ловит внутренний Go error/panic и выдаёт **валидный протокольный terminal outcome**: OK+Terminate в request hook, предусмотренный Error envelope в executor, error_detail+close в потоке. Не путать ошибку исполнения модели с поломанным ABI/JSON. Это уточнение, а не отмена требования fail-closed (03 F1, E5.2(в–г)).

В `count_tokens`: по request_path router возвращает Handled:false, before маскирует документ, response Kind=count_tokens не подвергается бессмысленному восстановлению чисел; unexpected execution в этом режиме блокировать. Колбэка host.model.count_tokens нет, поэтому внутри своего executor возвращать явный 501 вместо самостоятельного HTTP обхода CPA. Цена: число токенов относится к замаскированному тексту, это показать в capability/documentation. Поддержать после негативного теста этой ветки; исходный секрет count endpoint-у не передавать (03 E5.2(д)).

### 2.4. Форматы, память, retry, доставка

`Payload` интерпретируется только по `Format`; `OriginalRequest` — диагностический snapshot с отдельно сохранённым исходным format из admission, не fallback input. Все поддерживаемые native inputs объявить, затем проверить, что host не выполнил неожиданную предварительную translation. Если Format/SourceFormat/operation расходятся с admission receipt, закрыть запрос. Не считать пустой список findings признаком корректного format: адаптер должен проверить структуру операции и coverage полей. Предложение, основание — воспроизведённая утечка 03 E5.4.

Вложенный call получает только MaskResult body, корректные EntryProtocol/ExitProtocol и CallerScope. Формат ответа фиксируется отдельно. Adapter нормализует bare JSON stream item в SSE frame, если это контракт данного SDK path; engine работает с явным framing. Никакого `"\n\ndata: "` hack. Обработать Payload и Done в одном read в правильном порядке: Push payload, затем Finish(kind), emit всё разрешённое, затем close.

Состояния outer/inner разделены; engine exchange ID генерируется адаптером, а RequestID/TraceID/host_callback_id — correlation, не секрет и не разрешение. map ключ включает instance + caller scope + execution generation; дубликат активного ключа с другим body блокировать. HTTP retries обычно повторяют after, не before; bootstrap повторяет -1 с тем же RequestID. В fallback перед новым attempt discard незавершённых stream buffers, сохраняя исходные pairs. WS follow-up с общим RequestID пока не допускается без отдельного turn identity и теста (02 §6.1/6.3).

Nested stream отменяется отдельно: `context.WithoutCancel` у CPA означает, что плагин обязан вызвать `host.model.stream_close`, в том числе на timeout/recover/client cancel. У каждого export и goroutine — recover, но SIGSEGV/OOM/fatal runtime это не лечит. Ограничить concurrent exchanges, буферы, callbacks и wall time; не создавать бесконечные фоновые goroutines при timeout (03 E5.4; 02 §2.1).

`host.stream.emit` подтверждает передачу хосту, не клиенту. `RequestCompletion` не содержит bytes-written; journal delivery = host-completed/unknown, не client-ack. Continuity commit требует принятой политики доставки: консервативный strict режим при unknown не публикует «доказанно доставленное», обычный режим может публиковать provider-completed state с явно указанной семантикой. Этот выбор отдельно от privacy: не публиковать snapshots aborted/incomplete ответа (02 §6.1 №6).

### 2.5. Что просить у CPA

1. **Required security capability** до routing/admission: отсутствует, fused, quiescing, несовместима версия/формат, ошибка вызова → отказ, включая пути без interceptors. Проверять не только startup; запретить bypass через SkipInterceptorPluginID кроме доказанного защищённого nested call. Это остаётся необходимым для обязательной защиты.
2. **Trusted selected-executor/generation/operation** в request hook (либо документированный эквивалент): нужен для strict gate и omit body. Это более короткий, но пока не подтверждённый patch; не заменяется «нет сессии».
3. **Stream_end + abort + N outputs** желательны для полноценного interceptor fallback/композиции. **Не нужны для основного executor EOF**; исключены из обязательного MVP и базовой полной оценки. Если owner требует равное восстановление при чужом router, это снова обязательный scope.
4. Callback deadlines/cancellation и attempt/turn IDs, delivery accounting, body-omit для ненужных envelope fields — последующие improvements. Передача arbitrary host errors в security plugin не должна приводить к обходу.

## 3. Обновлённый единый Go-API

Ниже проектные сигнатуры. Это не 112 строк готового SDK: фасад E1 доказал возможность повторного использования ядра, а этот контракт добавляет семантику эксплуатации. Выбираю **Push/Finish для Stream**, **Finish для Exchange**; v1 Feed/End — те же операции по смыслу, не дублирующиеся публичные методы.

### 3.1. Policy, Engine, payload и результат

```go
type Revision string
type Format string
type Operation string
type Scope struct { Tenant, Client, Backend string } // stable IDs, не HMAC project key
type Correlation struct {
    ExchangeID, HostRequestID, TraceID, ParentID string
    Generation uint64
}
type Document struct {
    Format Format
    Operation Operation
    Body []byte // read-only для engine; результат не алиасит изменяемый caller buffer
}
type Layer struct { Name string; YAML []byte }
type PolicySpec struct {
    Layers []Layer
    Builtins fs.FS
    Mode Mode // mask/redact/observe
    Failure FailurePolicy
    Budget BudgetPolicy
    Capture CapturePolicy
}
type Policy struct { /* immutable compiled rules + registries + all policy settings */ }
func Compile(context.Context, PolicySpec) (*Policy, error)
func (p *Policy) Revision() Revision

type Dependencies struct {
    State StateStore
    Events EventSink
    Keys KeyProvider
    Clock func() time.Time
}
type Options struct { Cache CacheOptions; MaxActiveExchanges int }
func New(*Policy, Options, Dependencies) (*Engine, error)
func (e *Engine) Reload(context.Context, *Policy) error
func (e *Engine) Status() Status
func (e *Engine) Close(context.Context) error

type BeginRequest struct {
    Scope Scope
    Correlation Correlation
    Format Format
    Operation Operation
    EndpointID string // scope rules; URL routing остаётся хосту
    Streaming bool
}
type Action uint8
const (
    Reject Action = iota // zero value безопасен
    ForwardProtected
    ForwardUnprotected  // только явно настроенный fail-open, всегда audit reason
    Abort
)
type Fault struct { Code, Stage, Reason string } // безопасно показывать; без secret
type BeginResult struct { Exchange *Exchange; Fault *Fault } // nil exchange = отказ
type BodyResult struct {
    Action Action
    Body []byte
    Changed bool
    Coverage Coverage
    Fault *Fault
}
func (e *Engine) Begin(context.Context, BeginRequest) BeginResult
func (x *Exchange) Revision() Revision
func (x *Exchange) Mask(context.Context, Document) BodyResult
type ResponseInfo struct { Format Format; StatusCode int; Framing Framing }
func (x *Exchange) Restore(context.Context, ResponseInfo, []byte) BodyResult
```

Control компилирует YAML, immutable Policy атомарно публикуется внутри Engine. Begin pin-ит Policy до чтения body, как текущий Requestheaders; Reload не меняет exchange. В E1 Policy одновременно была hot-swappable manager и точкой Mask; разделение на immutable Policy + live Engine устраняет смешение. Нельзя `Options.Large` и env `SPIKE_LEGACY` переносить в SDK: лимиты и учёт — явная policy (03 E1; 01 «Сверка»).

На data path нет пары `result,error`, которую host может случайно проигнорировать как «ничего не поменялось»: обязательный Action и Fault, zero action Reject. Compile/New/Reload и storage interfaces могут возвращать обычные Go errors: Engine превращает их в terminal outcome. Это не защищает от пропуска Result неправильным адаптером; conformance tests обязательны. Все непроверенные поля Document должны отражаться в Coverage, а не давать ложный `ForwardProtected`.

### 3.2. Поток, конец обмена и policy ошибок

```go
type Framing uint8 // RawSSE, JSONDocument; bare event adapter нормализует в RawSSE
type StreamStart struct { Stream *Stream; Fault *Fault }
type EndKind uint8 // CleanEOF, UpstreamFailure, ClientCanceled, DeadlineExceeded
type StreamEnd struct { Kind EndKind; Fault *Fault }
type StreamResult struct {
    Action Action
    Output [][]byte // 0..N ordered frames/byte blocks; empty = удержание
    PendingBytes int
    Fault *Fault
}
func (x *Exchange) StartStream(context.Context, ResponseInfo) StreamStart
func (s *Stream) Push(context.Context, []byte) StreamResult
func (s *Stream) Finish(context.Context, StreamEnd) StreamResult

type Delivery struct {
    Outcome Outcome // succeeded/failed/rejected/canceled
    Level DeliveryLevel // generated, hostAccepted, hostCompleted, transportWritten
    WrittenBytes int64
    WrittenBytesKnown bool
}
func (x *Exchange) Finish(context.Context, Delivery) Completion

type FailureMode uint8 // Closed (zero), Open (явно)
type DegradeMode uint8 // RejectRequest (zero), RedactWholeField
type FailurePolicy struct {
    Request, State, Response FailureMode
    OnFieldBudget DegradeMode
    ObserveBestEffort bool
    AuditRequired bool
}
```

Один Mask, затем Restore **или** Stream; Finish каждого объекта идемпотентен. Exchange.Finish ничего не отдаёт в stream. Stream.Finish сначала flush допустимого хвоста и signal fault, затем adapter закрывает transport. На upstream failure можно вернуть удержанный оригинальный response suffix, пометив partial; это не открывает исходный request провайдеру. При response Closed — abort без подделки завершённого события; после headers нельзя обещать новый HTTP status. Отмена клиента не требует emit, но требует cleanup. Bytes разрезаются в любой позиции UTF-8/SSE/JSON/маркера; lanes tool/choice не смешиваются.

Engine concurrent-safe; один Exchange/Stream последователен, adapter сериализует методы и terminal event. Store/sink thread-safe. `Finish` не уничтожает pinned state посреди Push. Не возлагать эту гарантию на map mutex, который защищает лишь поиск entry.

**Дедлайны:** каждый вызов принимает context, действующий deadline = min(host deadline, policy stage limit). Есть отдельно MaskTimeout, RestoreTimeout, StreamIdleTimeout, StreamLifetime, CleanupTimeout; idle reset только на полезном прогрессе, не бесконечных keep-alive. Checkpoints в поле/правиле/candidate/emit, bounded regex input. Go regexp нельзя жёстко прервать в середине вызова только context-ом: deadline кооперативный. Не запускать зависший Mask в новой goroutine на каждом запросе и делать вид, что время ограничено. ABI host не обеспечивает preemption (03 F1); для hard kill требуется процессная изоляция, не этот c-shared дизайн.

### 3.3. Бюджет и частичная деградация без утечки

```go
type ScalingLimit struct { Base, PerKiB, HardCap uint64 }
type BudgetPolicy struct {
    ScanBytes, Candidates, InputMarkers ScalingLimit
    VerificationBytes, OutputBytes, Occurrences ScalingLimit
    MaxBodyBytes, MaxFieldBytes, MaxPendingStreamBytes uint64
    MaxPendingFrames int
    MaskTimeout, RestoreTimeout, StreamIdleTimeout, StreamLifetime time.Duration
    CleanupTimeout time.Duration
}
type FieldCoverage struct { Path, Status, Reason string }
type Coverage struct {
    Complete bool
    Fields []FieldCoverage // protected, whole-field-redacted, rejected, observe-skipped
}
```

Лимит вычисляется по **распакованному допустимому размеру**: `min(HardCap, Base + PerKiB*ceil(n/1024))`, saturating arithmetic; body cap проверяется до умножений/крупных allocations. Значения калибровать на 100 KB/1.6 MB corpus, а не просто в 100 раз поднять MaxCandidates. Есть общий request cap и локальные field caps: иначе миллионы полей обойдут ограничение. Cached hit не делает потреблённый output/hash/memory бесплатным. Учёт измеренной работы matcher сохраняется и на быстрых путях.

**Частичная деградация не значит пропустить непроверенное поле.** Предлагаю:

* Observe budget исчерпан — отметить observe-skipped, основное успешно выполненное masking сохранить.
* Необязательное текстовое поле не удалось полностью проверить — только при явно разрешённой YAML policy заменить **всё** поле типизированным redaction; rollback staged pairs этого поля, другие проверенные поля сохранить. Registry определяет разрешённые field categories/redaction, Go не выбирает частные секреты.
* Для tool argument JSON/числовой структуры/обязательного поля, где такая замена нарушает схему, либо при parse failure — Reject весь запрос. Не делать небезопасный текстовый splice на неизвестной структуре.
* При исчерпании общего бюджета до обхода всех полей reject, если нельзя доказать безопасную whole-field redaction оставшихся полей в зарезервированном небольшом бюджетe. Никаких false `Coverage.Complete`.

MVP включает RejectRequest и best-effort observe; универсальное RedactWholeField — последующий opt-in, оценён отдельно (§6). Тем самым уже исправляется утечка без рискованной перестройки атомарности. Default Request/State Closed; Open оставлен только явным выбранным режимом с `ForwardUnprotected` и заметной диагностикой (01 П1).

**Cache в Engine**, не Policy/Exchange: bounded bytes/entries/TTL, ключи включают scope/key epoch, revision, mode/style, format, selector/FieldContext. Сохранять ограничения текущего cache eligibility, не включать fragment cache для scope-dependent правил вслепую. Cached detection и cached replacement различать; pairs импортировать транзакционно. Observe требует своего revision-aware cache либо эффективного interval join CoveredBy; это часть performance work, а не скрытое отсутствие observe как в façade E1 (01 «Сверка», П3).

### 3.4. История, события и control boundary

```go
type StateSnapshot struct {
    Schema uint32
    ChainID, KeyEpoch string
    Revision Revision
    EncodedPairs []byte // explicit codec, sensitive, не journal DTO
}
type StateStore interface {
    Load(context.Context, Scope, string) (StateSnapshot, bool, error)
    Publish(context.Context, Scope, string, StateSnapshot, time.Duration) error
    Renew(context.Context, Scope, string, string, StateSnapshot, time.Duration) error
    DeleteChain(context.Context, Scope, string) error
}
func NewMemoryStore(MemoryStoreOptions) StateStore
type KeyProvider interface {
    Current(context.Context, Scope) (KeyMaterial, error)
    Lookup(context.Context, Scope, string) (KeyMaterial, error)
}
type EventSink interface { Emit(context.Context, Event) error }
type Event struct {
    Schema uint32
    InstanceID string
    Correlation Correlation
    Sequence uint64
    Revision Revision
    Kind, Stage, Reason string
    Coverage Coverage
    Findings []Finding
    Capture *Capture // лимит и privacy filtering ДО копирования/очереди
    Delivery Delivery
}
type ConfigProvider interface {
    Load(context.Context) (PolicySpec, string, error)
    Watch(context.Context) (<-chan ConfigChange, error)
}
// Для portal replay/examples/privateCopy: изолированное выполнение без history publish.
func (e *Engine) Evaluate(context.Context, *Policy, EvaluationRequest) EvaluationResult
```

State scoped `(Tenant, Client, Backend, responseID)`; stable Tenant/Backend назначаются config/host, а не derivation от сменяемого project key. CallerScope не выбирается пользователем JSON body. Если trusted scope недоступен — не объединять anonymous continuity: отключить continuation или reject запрос с parent ID. Backend — namespace provider-stored history; credential failover не всегда означает тот же namespace, это проверяется отдельно.

Publish put-if-absent-or-identical, конфликт mappings — ошибка; Renew идемпотентен по completed child ID и не сохраняет секреты unstored child. Memory хранит пары в памяти; durable implementation имеет явный codec (SecretText.MarshalJSON редактирует значение), AEAD+associated scope/schema, отдельные encryption keys/epoch, транзакции TTL и retention. Старые mappings уже содержат original: ключ HMAC не нужен для «обратного вычисления», он нужен для стабильной выдачи новых маркеров; encryption key нужен для расшифрования persisted snapshot. Не смешивать две роли ключей (01 «Сверка», ответ 3).

EventSink обычного журнала — bounded async adapter, dropped visible; AuditRequired отдельно включает synchronous durable acceptance с дедлайном. Не считать Emit(nil error) доказательством disk persistence без такого контракта. Event включает processing stage и delivery level, чтобы UI не называл client-format body «финальным provider wire». ConfigProvider живёт в control; engine получает fs.FS/bytes, не читает CWD, не скачивает bundles и не пишет YAML.

## 4. Упаковка

Подтверждаю `engine/go.mod: module github.com/andreeyka/llm-guard/engine`, публичный façade плюс `engine/internal/{detect,protocol,...}`, `engine/rules`/`state` contracts; engine не зависит от CPA/mitmproxy/SQLite/net listener. Turn-файлы и cache переносятся, не копируются навсегда. Разрезать `rulesmgr` по Compile vs OS/network/edit/watch, убрать `config.CacheConfig`, `StyleFor(config.Config)` и journal constants из core (01 «Сверка»; 03 E1).

`control` и `portal` — отдельные пакеты общего внешне импортируемого companion-модуля на первом этапе; **не настаиваю на двух отдельных go.mod**, как в схеме v1: API пока синхронно меняется, избыточные release units не полезны. Plugin имеет свой module и c-shared package main, pin-ит engine/companion/CPA SDK. Позже control/portal можно развести по lifecycle. Точное имя companion согласовать; архитектурная граница важнее числа go.mod.

E1 с `require llm-guard v0.0.0` + replace доказал доступность **публичного пакета**, лежащего внутри разрешённого internal parent, и CGO_ENABLED=0 после переноса Turn. Он не доказал возможность публичного go get короткого `llm-guard`, не требует сразу отдельного repo. Внешний module imports real path; local go.work/replace только dev; release без scratch paths. Версии `engine/v0.x.y`, позже `/v2` при major break; rule schema, state codec, portal API и CPA schema version независимы. Сборка `.so` включает engine статически; CGO только в ABI/storage зависимостях plugin, engine остаётся pure Go (03 E1/E2).

Минимально проверяемая CPA версия — pinned v8.1.8, ABI1/schema11 для cancellation callbacks; отвечать min(supported,host), но **при недостаточной capability отказываться от защищённого deployment**, а не молча терять cancellation/auth. Другие версии/6 платформ — отдельное расширение CI, не обещание MVP (02 §6.3/6.4).

## 5. Портал: принимаем три модели доступа

Принимаю сведение 05 V2.4 с двумя уточнениями: отдельный listener сам не является безопасным без auth/drain, а scoped session на общем origin с доступным полным admin key не создаёт сильную изоляцию.

| Модель | Что поставляется | Оценка портальной части из 05 | Выбор |
|---|---|---:|---|
| L: listener, отдельный portal credential | Тот же UI/API, scopes read/reveal/edit, явный data_dir, auth даже loopback, restart при смене `.so` до проверки drain | 16–28 | По умолчанию при допустимом втором порте |
| M: MC resource + management API, повторный admin login | Тот же UI с base-path adapter, fixed routes/query, полный CPA admin key в памяти; один порт | 18–30 | Если все пользователи портала — CPA admins; не строить L обязательно сначала |
| S: MC scoped session/ticket + origin bridge | Ограниченные права и единый вход, новый доверенный gateway/MC integration, TTL/revoke и origin isolation | 22–38 | Полная целевая модель, если SSO и отдельные права обязательны |

Цены уже включают общий portal/control слой 12–20 (в том числе portal spike 2–3) и deployment 4–8 / 6–10 / 10–18; в WBS они разложены один раз. При реализации и L, и S дополнительно оплачивать второй mount 3–5, а не суммировать L+S целиком. Native React rewrite 32–52 и fleet service 40–65 не выбраны: потеря быстрых преимуществ общего UI и неоправданный scope (05 §4, V2.4).

Не переносить неудачное чтение usage-audit `cli-proxy-auth`: decoder enc::v2:: несовместим с MC snapshot, rememberPassword=false и отдельный origin не работают даже после исправления decoder; скопированный key остаётся полноценным admin bearer. Повторный ручной ввод — рабочая модель без SSO, а не ошибка дизайна, если владелец выбрал M. S требует host/gateway, принимающего ограниченную session вместо полного key: обычный management middleware продолжит требовать CPA key. Resource GET-only не годится для незаметного переноса write API; новый gateway — явная часть S (05 V2.2).

Resource отдаёт только shell/assets; можно зарегистрировать каждый asset exact path и сохранить CSP `script-src 'self'`. Утверждение 03 E4 «только inline assets» слишком сильное: отсутствие wildcard не запрещает конечный список файлов. Данные на authenticated API, polling/pagination там, где response буферизуется. Для listener возможен SSE, но он не является обязательным условием parity нынешней консоли. Frame ancestors allowlist, session Origin/CSRF, no-store, bounded exports, secret text escaping, отдельные reveal scopes обязательны; новый полноценный enterprise RBAC/IdP не входит (05 §2.4/V2.1/V2.3).

**Контракт к engine:** immutable rule revision/source, findings offsets/provenance, полные счётчики bytes/findings до truncation, Coverage/observe-skipped/budget reason, timing mask vs observe/cache, stage-aware captures, output-generated vs delivered, Evaluate для drafts/examples/replay/privateCopy без production state. Не отдавать UI Pairs. Body capture лимитировать до allocations; off означает не «собрать всё и удалить потом» (01 §5; 05 §3).

**Контракт к control:** effective YAML+registry schema, source/version compare-and-set, draft/validate/examples/backtest с отдельными budget/deadline, actions/TTL/exceptions, pack preview/apply/rollback, promotion preview/commit и history/audit actor. `ConfigFields` CPA только bootstrap, не редактор YAML-реестров. Общие JournalReader/Analytics/RulesService/Health+Capabilities и UITransport для L/M/S; authenticated actor отдельно от пользовательского комментария. Readonly реально не регистрирует writes. Миграция journal schema не должна молча удалять историю; capture completeness управляет backtest eligibility (05 §1.3–1.6, §3.1–3.2).

## 6. Одна WBS и сценарии без двойного счёта

Единица — идеальный человеко-день опытного разработчика; это **оставшаяся** работа с использованием одноразовых спайков. Один Linux/amd64 deployment, HTTP JSON/SSE 4 форматов после conformance, без WS/interactions/native React/fleet/IdP; scoped права небольшого фиксированного набора. Пункты содержат локальные тесты. Отдельный W8 — только межмодульные regression/race/load/release проверки, не повторное написание всех unit tests. Ожидание upstream review не включено. Уверенность оценки средняя-низкая до этапа 0.

| WBS | Работа и выход | Дни |
|---|---|---:|
| W0 | Непроверенные ворота §9; gate routing proof, format regression, portal negative flow; в том числе **2–3 дня portal spike** | 3–5 |
| W1 | Реальный engine module, public types/immutable Policy, разрез rulesmgr compile/IO, registry/schema metadata и pure Go deps | 7–11 |
| W2 | Exchange/Push/Finish, transactional pairs/MemoryState, stable scope/key epoch contracts, Engine cache, события/capture/coverage API | 5–8 |
| W3 | Proxy migration: Addon/Audited/privateCopy/observe/FlowFinished, отсутствие старой дублирующей engine ветки | 3–6 |
| W4 | Срочный budget fail-closed, scale/hard caps, observe join/cache, perf budgets; measured fix **0.5–1 уже внутри** | 2.5–6 |
| W5 | CPA ABI+executor+before safety+route gate, 4 formats, count_tokens, cancellation/recover/reconfigure/drain, history binding; малый route-metadata patch при необходимости | 10–16 |
| W6 | Общий portal/control: остальная separation, JournalReader/RulesService DTO, parity UI/editor/history/packs/analytics, privacy/audit/retention (portal spike уже W0) | 10–17 |
| W7-L | Listener auth/scopes/TLS wiring/bind/drain deployment | 4–8 |
| W7-M | **Вместо L:** MC exact routes/base URL/admin login, browser tests | 6–10 |
| W7-S | **Вместо L/M:** MC scoped gateway/tickets/origin policy + browser security tests | 10–18 |
| W8 | Общая conformance matrix, large-context/race/soak, Linux c-shared artifact/load/shutdown и release/migration docs | 3–5 |
| W9 | Опционально durable history: codec, AEAD/key lifecycle, SQL transactions/TTL/rotation/restart | 3–6 |
| W10 | Required capability в CPA, inactive/error/route bypass admission и tests; не stream_end | 3–6 |

W1–W3+W8 = **18–30**, вместо 21–39 аналитика: E1 доказал механический шов и reuse framer; это не разрешение уместить production в 112 строк. W4 = **2–5 + 0.5–1**, как уточнил 01. Work по registry metadata не включает полный перевод всех словарей/EntityType в YAML: для такого отдельного redesign нужно 3–6 дней после inventory; при новых изменениях запрещать ad hoc Go sensitivity cases уже сейчас.

| Исходная оценка | Почему нельзя складывать | Куда отнесено |
|---|---|---|
| 01 engine 21–39 | Фасад/перенос/прокси/push/тесты уже встречаются в developer и v1 | W1–W3, W8; пересчитано 18–30 после E1, state API в W2 |
| 01 скорость 2–5 + measured 0.5–1 | Отсутствовали как отдельный production fix в developer minimum | Один W4; измерения baseline W0/W8, без второго «performance этапа» |
| 03 13–22 без портала/CPA PR | Узкий технический перенос, smoke plugin; не полная console parity/route guarantee/control migration | Его 1–3 → W1–W3; 4+E5 +2–3 → W5; 5 → W8. Простой splice Push не приравнивается к fuzz/conformance |
| 03 20–35 «со всем» | Portal 4–7 — мост/страница без общего portal ядра; старый PR включает ненужный primary EOF | Мост оплачивается в W7; portal parity W6, EOF PR снят; required вынесен W10 |
| 02 plugin 22–35 | Содержит spike 3–5, portal bridge 3–5, CI 6 платформ, WS/interactions и историю, частично уже посчитанные другими | Выполненный spike не оплачивать повторно; новые ворота W0, state semantics W2, host binding W5, UI bridge W7, Linux CI W8. WS/6 платформ исключены |
| 05 16–28 / 18–30 / 22–38 | Общие 12–20 и spike пересекаются с v1 control/QA и W0 | Portal slice W0(2–3)+W6(10–17)+один W7 = **ровно 16–28 / 18–30 / 22–38**; compiler W1 не входит в W6 |
| 04 43–73 | Включала оба mounts и обязательный EOF PR, но недостаточно явные portal parity и дефекты | Не прибавлять ни к одной строке; заменена новой WBS. Убраны EOF PR/двойной mount, увеличены portal/control, perf/gate доказательства |

**Итоги** (сумма нижних/верхних границ, нижние половины округлены вверх):

| Сценарий | Состав | Идеальные дни | Гарантии/ограничения |
|---|---|---:|---|
| **MVP/pilot + L** | W0–W6 + W7-L + W8 | **48–82** (47.5–82 до округления) | Общий engine/proxy, executor с request safety baseline, memory history, полная console parity на listener. Strict-route при доказанном gate/малом patch; без W10 — не защита при отсутствии plugin |
| **MVP admin-only MC** | То же, W7-M вместо L | **50–84** (49.5–84) | Один порт, повторный admin login, общая admin trust zone; не scoped SSO |
| **Полный scoped MC + durable + required** | W0–W6 + W7-S + W8 + W9 + W10 | **60–104** (59.5–104) | Scoped portal, persistence/rotation, mandatory host enforcement; при добавлении поддерживаемого listener ещё **3–5** → 63–109 |

Если владелец требует строго защищённый первый релиз, добавить W10 к MVP: **51–88**, не считать загрузку plugin гарантированной самим `.so`. Если нужен лишь публичный library prototype без portal parity, возможны меньшие сроки 03, но это не выполняет главный приоритет владельца.

Дополнительно, не спрятано в суммах: универсальная безопасная whole-field degradation +2–4; interceptor streaming parity через stream_end/abort/N-output +3–6; остальные 5 платформ +2–4; увеличение capture с head/tail/timed UI +2–4. Расследование расхождения 9 matcher findings включено в W4 до простого fix gate; если понадобится смена matcher algorithm, диапазон пересмотреть после минимального reproducer, не считать +0.5–1 достаточным независимо от результата.

Последовательность: W0 и срочная часть W4 → W1 → W2 → W3; W5/W6 идут после фиксации engine events/control DTO, не раньше. Выбрать только один W7. W8 подтверждает всё вместе. W9/W10 обязательны для полного сценария. Календарный срок зависит от состава команды и upstream принятия; складывать человеко-дни как календарные недели нельзя.

## 7. Найденные дефекты текущего продукта и когда исправлять

| Находка | Статус/основание | Решение и место в плане |
|---|---|---|
| Budget exhaustion + `on_unsupported: pass` отправляет оригинал | **Подтверждено E2E**, 01 П1: 1 656 675 B identical=true, email/key_in_clear=true; block →422, upstream nothing. Пороги ~70 KB logs/~850 KB code зависят от corpus | **До extraction**, W4: block для защищаемых операций по умолчанию, явный migration note; тест upstream zero. Scale limits и coverage позже не отменяют отказ |
| WS proxy не маскирует | Код: Method!=POST, нет WebSocketMessage; 01 §1.4 | **До выпуска нового engine**, W4/W3: запрещать защищаемые WS upgrades или явно требовать HTTP fallback и показать unsupported. Полная WS masking implementation отдельно после extraction; не просто документация «поддерживаем Codex» |
| measured обходит быстрый matcher | `internal/detect/scan.go:39`; 01 П2: 100 KB code 299.5→38.5 ms, 1.6 MB code 3135.8→454.8 ms в scratch | **До perf baseline финализации**, W4: charge examined bytes на fast matcher, tests limits/equivalence. Найденные 9 различий расследовать: не менять условие вслепую ради скорости |
| Observe CoveredBy квадратичен | `internal/guard/turn.go:262`; 01 П3: mixed 1.6 MB Mask828.8 + Observe718 ms, 10 994×8 234 | W4 до заявления speed parity: interval indexing/sweep по полям, preserve exact precedence, optional observer cache. Извлекать observe вместе с exchange, не выбрасывать его из benchmark |
| Журнал обрезает тела до 128 KiB | 01 §1.5, 05 §1.4/§3.2; backtest пропускает truncated | **Ограничение, не дефект маскирования.** W6: честные full size/truncated/coverage labels, не обещать replay 1.6 MB. Сохранить default cap; увеличение/выборочные captures отдельно по решению владельца |
| Scope = HMAC project key, rotation обрывает history | `internal/guard/scope.go:15`; 01 «Сверка», ответ3 | W2 **при новом API**, до W9: stable project/tenant/backend IDs, key epoch отдельно. Старую in-memory history можно drain/expire с предупреждением; durable migration не притворяется прозрачной |

Также две **ошибки интеграционного спайка, не дефекты llm-guard core**: ошибочный parser для OriginalRequest при несовпадении declared format (E5.4) и raw patch capability, отключающий before-hook (таблица 03 d). Их regression cases — обязательны в W0/W5; raw patch режим в v0 не использовать.

Для baseline использовать согласованную 01 П3: code 100 KB legacy Mask+Observe ~48 ms, code 1.6 MB ~632 ms; logs 1.6 MB ~1228 ms; это с поднятыми лимитами, не заводской safe throughput. E5 ~679 ms на 1.6 MB code — end-to-end другого пути без полного proxy observe, поэтому не «доказательство, что весь новый продукт 0.7 s». ABI-only echo +119 ms там измерен запуском; старые 02 15–40 ms были модельной экстраполяцией, не итоговым host overhead.

## 8. Решения владельца

Каждый пункт — отдельный выбор; рекомендации автора, не уже согласованные требования.

1. **Какой доступ к порталу нужен в первом релизе?** L: отдельный порт/credential; M: один порт/повторный полный admin login; S: scoped SSO с gateway. **Рекомендую L**, если порт допустим; при обязательном одном порте и admin-only — M сразу, без лишнего listener этапа.
2. **Какая гарантия отказа нужна от CPA?** Pilot с активным плагином; strict-route со selected-executor patch; mandatory deployment с required. **Рекомендую mandatory для production**, а pilot явно ограничить; не обещать strict fail-closed без W10.
3. **Допустима ли небольшая поддерживаемая patch-ветка CPA до принятия upstream?** Да с pinned version; ждать upstream; только stock CPA с pilot ограничениями. **Рекомендую временную минимальную patch-ветку** для required/route signal, если выпуск обязательной защиты важнее отсутствия fork.
4. **Что делать при исчерпании бюджета?** Reject; целиком безопасно redact поле; pass оригинала. **Рекомендую Reject сейчас**, whole-field redact позже opt-in; pass только осознанный небезопасный режим, не default.
5. **Как поступать с WebSocket до полноценной поддержки?** Блокировать защищаемые upgrades и использовать HTTP; расширить scope сейчас; пропускать без защиты. **Рекомендую блокировку/HTTP**, не молчаливый bypass.
6. **Нужна ли continuity после рестарта сразу?** Memory TTL с потерей после restart; durable store с key lifecycle; внешний distributed store. **Рекомендую memory для pilot, W9 для production**, distributed пока не нужен.
7. **Какой объём оригинальных тел хранить?** Metadata only; текущий bounded capture 128 KiB; полный 1.6 MB+ capture. **Рекомендую metadata по умолчанию для нового deployment и opt-in bounded originals** с reveal scope; не выдавать изменение privacy default за совместимость со старой конфигурацией.
8. **Какая семантика подтверждения для сохранения continuation допустима?** Только measured write; host/provider-completed без byte ACK; запрет continuity при неизвестной доставке. **Рекомендую явно host/provider-completed для CPA**, с unknown delivery в журнале; strict diagnostic режим может запрещать publish.
9. **Что делать с расхождением 9 matcher findings?** Исправить/объяснить до measured fast-path; принять отличие как новую семантику; оставить медленный путь. **Рекомендую расследовать и добавить equivalence corpus**, не принимать 0.08% как автоматически допустимые false negatives.
10. **Какую release-матрицу поддерживать сначала?** Linux/amd64+CPA8.1.8; 6 платформ; несколько CPA minor одновременно. **Рекомендую pinned Linux/amd64 первым** с reproducible build и upgrade tests, затем расширять по реальным deployments.
11. **Нужен ли полный перенос словарей чувствительности в YAML одновременно?** Только граница registry сейчас; отдельная миграция данных; общий большой redesign. **Рекомендую отдельную миграцию данных после inventory**, при этом новые sensitivity exceptions не добавлять в host Go и проверять существующие именованные registry contracts уже в W1.

## 9. Что осталось непроверенным и критерии этапа 0

| Остаточный риск | Вероятность / влияние | Как закрывается |
|---|---|---|
| Неправильный gate допускает raw body либо блокирует все self requests | Высокая без проверки / критическое | Первым проверить порядок и trusted route identity; безопасный before-Mask до оптимизации |
| Missing/fused plugin или route вне hooks обходит защиту | Подтверждённая возможность / критическое | W10 required плюс маршрутная negative matrix; health checks недостаточно |
| Подменённая пара payload/format даёт zero hits вместо защиты | Подтверждено в E5 / критическое | Payload+Format, strict admission receipt, regression из upstream-034 |
| Same-origin portal ticket ошибочно объявлен изоляцией | Средняя / утечка admin/оригиналов | S gateway/origin prototype, не заимствовать MC storage |
| Fast matcher теряет находки | Наличие различий подтверждено, причина неизвестна / потенциально критическое | Reproducer девяти различий до принятия measured fix |
| Replacement оставляет старый listener/runtime | Средняя / старые права и недоступность порта | Restart policy до quiesce/drain/rebind tests |
| Полный portal/control стоит больше минимального ABI plugin | Высокая / срок и главный результат владельца | Отдельные W6/W7, одна auth model и parity matrix, не считать страницу статуса полноценной консолью |

Не повторять уже доказанное только ради числа тестов; перенести fixtures E1–E5/F1–F3 в воспроизводимый стенд и проверить незакрытые границы:

1. **Route gate — главный новый blocker.** Два router с priority выше/ниже, Handled:false/error, invalid route, fused/unloaded, nested skip, count_tokens. Проверить наличие доверенного selected-executor signal; если нет, сделать минимальный patch или явно выбрать conservative before-Mask pilot. Проверить передачу Exchange из before в executor с реальным metadata request_id, scope и digest, включая изменение Body чужим after-hook. Любой тест «оригинал пошёл upstream» запрещает production admission.
2. **Format confusion regression.** E5 Responses secret case; объявить и проверить 4 input/output формата, client→provider translations, passthrough, explicit mismatch, unknown operation. Маскируется Payload в известном формате; wrong OriginalRequest не может стать outbound body. count_tokens маскируется и не вызывает unsupported nested callback.
3. **Stream ownership.** Done с непустым Payload, upstream Error с удержанным suffix, multi-lane tool args, long stream/backpressure, client disconnect, host.model.stream_close и outer.close exactly once, panic внутри forwarding goroutine. WS и interactions остаются unsupported, пока отдельные tests не подтвердят их.
4. **Portal access spike (2–3 дня уже W0).** Один реальный flow с original reveal, version-checked rule mutation, anonymous denial, rememberPassword=false, MC на другом origin, logout/expiry; для S ticket single-use/audience/source/origin и отказ соседнему iframe. Listener quiesce/close/rebind и SQLite drain при replacement; restart fallback явен.
5. **Budget/matcher correctness.** Reproduce утечку как failing security acceptance, затем block; разобраться с 9 findings; проверить scan examined charging и limits на 100 KB/1.6 MB code/log. Не принимать один минимум из трёх за latency SLO; p50/p95, alloc/RSS и concurrency отдельно, Mask+Observe+capture включены.
6. **Scope/history.** Два CallerScope с одинаковым responseID, unknown caller, key rotation, provider credential failover, TTL во время запроса, store outage; детерминированный marker не заменяет mappings. Начальная поддержка памяти не доказывает durable correctness.
7. **Пакеты/ABI.** Реальный module consumer без scratch replace, CGO_ENABLED=0 engine; pinned CPA Linux shared load/reconfigure/drain/free; согласованный schema reject. Проверить, что compiler/rules move не тянет portal/SQLite в core.

Stage 0 заканчивается таблицей pass/fail с raw logs, перечнем обязательных host patches и выбранной auth model; сроки W5/W7 уточняются именно по ней. Функциональный 4/4 executor happy path уже доказан, но **production страховка, scoped login, четыре executor-формата и delivery semantics ещё не доказаны**. Это оставшиеся границы исследования, а не причины снова переписывать весь engine.
