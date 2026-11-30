# S7 — рецензия Codex

Дата: 2026-11-30. Проверена рабочая копия `s7-plugin`, HEAD
`fdb9efd1ccdae66a0a4237e7e0f2945c93872ae1` (ветка `andreeyka/s7-plugin`).
Код не изменялся, коммитов нет. Этот файл — единственное изменение рабочей копии.

**Итог: два блокера жизненного цикла; девять важных замечаний и две мелочи.**
Каркас соответствует основному route-to-self замыслу, но пока не готов к безопасному
drain/unload и настоящему движку, который может завершиться после deadline.
Отказ движка-заглушки не доказывает эти свойства. Утечку исходного запроса на
обычном проверенном executor-пути не обнаружил; общую гарантию для произвольных
чужих after-hook изменений в fallback этот код не обеспечивает.

Основания: 06 §2–3, 09-stage0, контракт engine этой ветки, исходники стокового CPA
в `/home/user/llmguard-research/CLIProxyAPI`, патчи в
`/home/user/llmguard-research/cpa-patches`. `09b-cpa-patches.md` в S7 отсутствует;
прочитана копия из `/home/user/orca/workspaces/llm-guard/spiderfish/docs/research/engine-extraction/09b-cpa-patches.md`.

## Находки

Все относительные ссылки ниже — от корня проекта. «Запуск» означает отдельный
probe поверх исходников через Go overlay, без записи тестов в рабочую копию.

| ID / важность | file:line | Суть и доказательство | Предложение |
|---|---|---|---|
| **B1 / блокер** | `plugins/cliproxy/internal/guard/bounded.go:50`, `executor.go:60`, `executor.go:82`, `request.go:128` | **Deadline не сохраняет владение продолжающейся операцией.** В strict Mask/Verify/Restore передан `late=nil`; при timeout caller освобождает entry ref, а request.complete может вызвать Exchange.Finish, пока операция ещё выполняется. Probe: `finishes_while_mask_running=1 active=0`. С mutex настоящего Exchange это вместо гонки может заблокировать synchronous complete/cleanup за зависшим Mask. В before другой дефект той же схемы: late panic пропускает callback из-за `!r.panicked`, entry ещё не в table, поэтому slot и Exchange теряются навсегда; probe: `active=1 table=0 finishes=0`. TTL их не найдёт. Паника Begin после acquire тоже не имеет rollback-defer. | Учитывать каждую in-flight engine operation отдельным ref/slot до фактического завершения, независимо от возврата timeout вызывающему. Late cleanup выполнять и после panic; acquire/release оформлять гарантированным ownership transfer. Не вызывать Finish/Close параллельно незавершённой операции. Ограничить количество фоновых работ, не создавать видимость preemption через goroutine. Добавить тесты late success/panic для before, strict Mask, Verify, Restore и Begin panic. |
| **B2 / блокер** | `plugins/cliproxy/internal/guard/plugin.go:254`, `plugin.go:272`, `runtime.go:73` | **Quiesce заявляет успешный drain, хотя он завершился по deadline.** `p.drain` возвращает bool, оба вызывающих его игнорируют. Shutdown останавливает reaper и закрывает engine, оставляя live entries/forwarders; retire делает Close с уже истёкшим context после неуспешного drain. Probe: quiesce вернул nil RPC error при `active=1`. Это не просто метрика: CPA `internal/pluginhost/host.go:1247` считает nil error подтверждением quiesced и разрешает продолжить замену. Кроме того, admission читает draining отдельно от acquire, поэтому запрос, прошедший check до quiesce, может добавить работу после начала Wait. | Сделать admission/drain единым gate; при deadline отменить активные streams/operations и дождаться реального выхода либо вернуть structured quiesce error, не подтверждая безопасную замену. Не закрывать pinned engine до завершения его работы. Охватить retired runtimes, late workers и reaper; отдельные bounded cleanup contexts. Проверить host hot-reload при медленном stream, пропущенном complete и запросе одновременно с quiesce. |
| V1 / важно | `plugins/cliproxy/internal/guard/stream.go:153`, `stream.go:228`, `fallback.go:118` | Stream принимает Deliver с Fault и отдаёт Output; Hold с Fault также продолжает работу. Контракт допускает Fault+bytes только для PassUpstream. Probe непосредственно на deliver: `continued=true emitted="forbidden"`. Buffered execute проверяет Fault, потоковые ветки — нет. | Единый валидатор результатов для Push/Finish/fallback: Deliver/Hold требуют nil Fault, Hold не имеет bytes, PassUpstream — единственное исключение; неизвестное/противоречивое состояние Abort. Отрицательные тесты на обе точки и Finish. |
| V2 / важно | `plugins/cliproxy/internal/guard/stream.go:33`, `stream.go:49`, `table.go:143` | **Отмена может потеряться во время открытия stream.** request.complete ставит delivery, когда refs>0 и e.cancel ещё nil. После возврата host.model.execute_stream новый context создаётся от Background и e.cancel назначается без проверки уже записанного delivery. В итоге отменённый клиент оставляет upstream работать до idle/total deadline. | Под e.mu атомарно устанавливать cancel и читать terminal delivery; немедленно отменять старт при уже полученном failed/canceled complete. Контекст открывающего callback также привязать к lifecycle. Тест complete во время заблокированного execute_stream, до установки cancel. |
| V3 / важно | `plugins/cliproxy/internal/guard/stream.go:111`, `stream.go:93`, `plugin.go:287` | Утверждение «recover в каждой goroutine» не выполнено. `context.AfterFunc(f.ctx, f.closeNested)` запускает callback с HostCall без recover; defer `f.closeNested()` в run выполняется **после** обработчика recover этой goroutine, его panic уже не ловится. `drain` запускает WaitGroup waiter без recover; race Add/Wait при неполном admission gate способен дать panic. Init/call/shutdown имеют guards, free_buffer просто вызывает C.free. | Защитить каждую асинхронную границу и cleanup callback отдельно; сначала устранить lifecycle/Add/Wait гонку, а не только глотать panic. Тест с паникующим close transport запускать отдельным subprocess: процесс CPA не должен погибать. Не обещать recovery от native memory fault C.free. |
| V4 / важно | `plugins/cliproxy/main.go:86`, `plugins/cliproxy/internal/abi/dispatch.go:110` | Последний recover ABI возвращает error envelope для **любого** метода; safeRefuse при panic отказного builder тоже деградирует в error envelope. Для request.before/after стоковый CPA трактует такой ответ как пропуск, что противоречит главному инварианту 03 F1. Комментарий «every host path treats as a failure» неверен. Обычный handler panic dispatcher обрабатывает правильно, проблема именно последнего барьера. | Иметь минимальный статический successful Terminate envelope для request методов даже при отказе нормального renderer/dispatcher; остальные методы — Error. Тест panic refusal-builder и panic между ABI decode/dispatch. Не считать rc=0 достаточным: важен ok/result.Terminate. |
| V5 / важно | `plugins/cliproxy/internal/guard/request.go:177`, `executor.go:96`, `plugin.go:244`; `docs/plugins/cliproxy.md`, раздел «Схема» | Digest/Verify защищает только вход **своего executor**. В conservative fallback (Handled:false/чужой executor/count) after — no-op с omit_body_after; если другой trusted transforming hook повторно вставляет чувствительное поле, плагин больше его не проверяет до upstream. Аналогично, внутри nested execution свои hooks пропускаются, чужие hooks всё ещё могут менять body. Это граница модели доверия, а не доказанная утечка от обычного клиента; но текст о безусловном masked fallback слишком широк. | Для строгой гарантии — аттестованный исполнитель плюс host final-payload gate/ограничение изменяющих plugins; для pilot явно перечислить допущение «после masking никто не добавляет новые чувствительные значения». Простая проверка в своём after не защищает от hooks после него. Добавить стенд с чужим mutating after и отдельными own-executor/fallback/nested случаями. |
| V6 / важно | `plugins/cliproxy/internal/guard/fallback.go:112` | Любой EndOfStream превращается в CleanEOF. По 09b §3 патч вызывает EndOfStream и при чистом завершении, и **перед ошибкой upstream**; поле не сообщает причину. Так engine видит ложное clean completion, а partial может остаться false до позднего request.complete. Хост сам ещё может выдать ошибку, поэтому это не утверждение, что S7 обязательно скрывает её от клиента, но StreamEnd-контракт нарушен. | Расширить patch/end metadata причиной завершения либо использовать консервативный unknown/failure outcome до появления доказанного clean end. Сохранить выдачу разрешённого upstream хвоста, но не сообщать движку CleanEOF по одному bool. Тест чистый EOF vs upstream error при одинаковом EndOfStream. |
| V7 / важно | `plugins/cliproxy/scripts/e2e.sh:162`, `scripts/e2e.sh:180`, `internal/e2e/fakeup/main.go:105` | EXPECT=mask имеет неверный общий oracle: count_tokens обязан вернуть числа, не исходный secret, но case_one требует client_secret=yes для всех успешных случаев. Поэтому исправный Claude/Gemini count завалит стенд. Ещё grep по сырому SSE не восстанавливает текст из дельт: секрет, разрезанный между JSON events, отсутствует как непрерывная строка. FRAG делит **полный** текст на чанки и лишь убирает terminal event: это не тест хвоста, обрезанного внутри маркера, несмотря на имя frag-tail. | Раздельные validators generate/count/stream-error; парсить client protocol и собирать текст/lane; проверять required upstream count для generate и успешный Mask по counter/fake engine для локального count. Добавить реальное обрезание маркера и точное сравнение хвоста, а не отсутствие `dlp:` в raw SSE. |
| V8 / важно | `plugins/cliproxy/internal/guard/request.go:92`, `stream.go:64`, `stream.go:116`, `fallback.go:116`, `table.go:198` | Покрытие дедлайнами неполное: Plugin.Call использует Background, Begin и StartStream не получают отдельного deadline, fallback Push/Finish идут напрямую с этим context; cleanup только передаёт deadline без wall-clock ограничения (с mutex из B1 может зависнуть). В executor idle сбрасывается после любого read, даже пустого keep-alive, а контракт требует полезного прогресса. StreamTimeout ограничивает суммарную жизнь, но не исправляет idle семантику. | Единая политика lifecycle contexts и bounded resource accounting с B1; checkpoint/timeout для admission/start/fallback, полезный progress для idle, тест бесконечных пустых read и slow Begin/StartStream/Finish. Для непрерываемого кода честно не обещать жёсткий kill внутри процесса. |
| V9 / важно | `plugins/cliproxy/internal/guard/request.go:157`, `executor.go:88` | ForwardObserved разрешается без проверки pinned cfg.Mode. Контракт допускает это действие только в явно выбранном ObserveMode; на ошибочный/несовместимый engine результат «observed» в режиме mask хост отправит исходный body. С настоящим корректным движком это не штатный путь, но проверка разрешающего action — обязанность адаптера. | `forwardable(result, pinnedMode)` и разрешение ForwardObserved только при ObserveMode; в маскирующем/редактирующем режиме — Terminate/request_scoped error. Негативный тест для before и strict executor. |
| M1 / мелочь | `plugins/cliproxy/main.go:94`, `main.go:138` | ABI copying использует `C.int(size_t)` без проверки длины; ответ host освобождается после GoBytes, а не через defer. При превышении диапазона int32 возможны неверная длина/panic, а при recover копирования — потеря host buffer. Нормальный путь C.CBytes/free_buffer организован правильно. | Проверить входные/ответные размеры и ptr/len до GoBytes; установить defer host_free сразу после получения ptr. Добавить boundary tests ABI lengths; не обещать защиту Go recover от недействительного C pointer. |
| M2 / мелочь | `plugins/cliproxy/internal/guard/fallback.go:35`, `fallback.go:79` | FallbackEnabled берётся из текущего runtime, а exchange pin-ит предыдущий. Reconfigure с fallback=false меняет обработку уже открытого fallback-потока (и может потерять удержанные данные), вопреки общему runtime pinning. | После lookup/claim использовать e.rt.cfg; capabilities host при reconfigure тоже учитывать в drain plan. Проверка toggle fallback во время активного stream. |

## Что соответствует схеме

- Mask в before для conservative; strict mode только при аттестации выбранного
  executor, route_id сверяется ещё раз; `strict:required` без аттестации отказывает.
  Patch (б) перезаписывает metadata на стороне хоста; это не клиентский header.
- На own-executor conservative пути проверяются оба Format/SourceFormat, затем
  SHA-256 digest constant-time и Verify. Второго Mask нет; OriginalRequest не
  используется как запасной payload. Strict Mask вызывается один раз в executor.
- Карта ключуется caller_scope+request_id, переход ownerNone → executor/fallback
  находится под mutex; executor повторно claim запрещён. Entry остаётся до complete,
  а не удаляется перед внешними response hooks. Это правильная защита от double restore.
- `route_operation` authoritative; unknown operation отклоняется. Count маршрутизируется
  Handled:false; strict-required честно отказывает, поскольку before body omitted.
  Stock Gemini count не различим по шаблону маршрута и остаётся 501 — соответствует 09.
- `Bodies`/`EndOfStream` названы в соответствии с JSON патча (в); Body для stock
  параллельно заполнен. JSONDocument joinFrames учитывает host SSE wrapping.
  Executor обрабатывает Payload до Done/Error и отдаёт 0..N frames.
- Обычные request handler/decode/panic отказы dispatcher превращает в Terminate,
  executor business refusal — request_scoped pluginabi.Error; нет возврата исходного
  запроса как fallback после неуспешного Mask. Исключения последнего барьера — V4.
- `StateStore=nil` и отсутствие BindBackend — корректное временное отключение
  continuity, а не объединение неизвестных provider credentials. При parent ID
  S9 должен отказать. Импорта `engine/<pkg>` не обнаружено: используется корневой API
  через узкие интерфейсы/realEngine adapter.
- Память обычного ABI пути: вход C → GoBytes copy; выход Go → C.CBytes, освобождает
  host через plugin free_buffer; host callback result копируется и освобождается
  через host.free_buffer. g_host хранит копию struct, не Go pointer. Нужны оговорки M1
  и реальный drain до повторного init/смены host_ctx.

## Пробелы контракта и готовность к S9/S12

Три замечания автора обоснованы. Плагин пока **честно отказывает**, а не придумывает
unsafe defaults, но подключения S9 автоматически недостаточно:

1. Budget defaults: `config.go:281` сохраняет нули; NewEngine сразу передаёт их в
   Compile. После публичного DefaultBudget либо нормализации S9 нужно явно связать
   loader с этой семантикой; конфиг стенда сейчас не содержит положительных budgets.
2. AttemptID: before обычно не получает execution_attempt; `attemptOf` передаёт
   только имеющееся значение и не выдумывает связь. Узкий Exchange interface пока
   не имеет метода обновления attribution; если S9 его вводит, S7 adapter должен
   измениться. Нельзя использовать это как разрешение второй Mask/новых pairs.
3. EndpointID: gin template или имя протокола — временное отображение, не гарантия
   совпадения с selectors каталога. Вынести canonical mapping на утверждённый S9
   registry и проверить реальные scoped YAML rules для всех четырёх протоколов.
4. Builtins отсутствуют; Events/Fingerprinter/Capture не подключены. Это заявленные
   границы S7, не отдельные блокеры каркаса, но обязательные acceptance criteria S12.
   Нужна положительная проверка обнаружения секрета реальным каталогом, иначе
   Compile/New ready ещё не доказывает защиту.
5. StatusCode=0 не подменяется в executor; это честный отказ контракта. Fallback
   предполагает 200 по своему host stage. Проверить реальные status/media type
   вложенного stream с настоящим движком: doubles их семантику моделируют неполно.

## Проверки и пределы доказательства

В `plugins/cliproxy` выполнено с дисковыми
`GOCACHE=/home/user/llmguard-research/gocache-s2`,
`GOTMPDIR=/home/user/llmguard-research/gotmp-s2`:

```text
gofmt -l .                         # пусто
go vet ./...                       # пусто, exit 0
go test -race ./...                 # exit 0
ok .../internal/abi   1.035s
ok .../internal/guard 1.795s
```

Дополнительные regression probes созданы **вне репозитория**:
`/home/user/llmguard-research/s7-review-codex/probe_test.go`,
`/home/user/llmguard-research/s7-review-codex/overlay.json`.
Команда (с теми же GOCACHE/GOTMPDIR):

```text
go test -overlay /home/user/llmguard-research/s7-review-codex/overlay.json ./internal/guard -run TestReview -v -count=1
FAIL TestReviewLatePanicLeaksSlot
  terminate=true active=1 table=0 finishes=0
FAIL TestReviewQuiesceReportsSuccessWithLiveEntry
  rpc_error=<nil> active=1
FAIL TestReviewStrictLateMaskFinishedEarly
  execute_error=mask_timeout finishes_while_mask_running=1 active=0
FAIL TestReviewDeliverFaultStillEmits
  continued=true emitted="forbidden"
FAIL .../internal/guard 0.240s (exit 1)
```

Это проверки нарушенных свойств, поэтому FAIL — воспроизведение находок, не
ошибка запуска. Fake Exchange не имеет production mutex; для B1 доказано нарушение
ordering со стороны адаптера, а зависание реального mutex — следствие по коду,
не отдельный проведённый эксперимент на S9.

`scripts/e2e.sh` в этой рецензии прочитан, **не перезапускался**. Заявленные автором
26 отказов на stock/patched CPA принимаются только как отчёт автора. При EXPECT=refuse
они доказывают регистрацию/маршруты вызова отказа, отсутствие upstream bytes, живой
CPA и auth management. before выходит на rt.ready=false раньше проверки строгого
маршрута, Begin/Mask и executor; attestation_seen лишь показывает наличие metadata.
Следовательно, это не интеграционные проверки Verify, route_id mismatch, restore,
EndOfStream/Bodies, drain или panic forwarding. Required-missing отдельно проверяет
host patch (а), а не успешную защиту S7.

Для S12 необходимы: исправленный EXPECT=mask oracle (V7), положительная матрица
4×2 с реальным каталогом, forced fallback со вторым router/executor, mutating after
и Format mismatch, две credentials/retry, обязательные late-operation/drain probes,
EOF с payload/error, настоящий разрез маркера и interleaved tool/choice lanes,
client cancel во время открытия и чтения, panic в каждом callback/cleanup, stock
vs patched fallback tail, non-2xx и provider refusal. Сейчас существующие unit tests
не заменяют стенд: fake engine заменяет строку, а не проверяет protocol parse,
media type, budget, scoped rules или реальные mutex/deadline semantics.

## Рекомендация координатору

Вернуть автору B1 и B2 до объявления каркаса готовым к безопасному hot reload и
подключению S9. Включить probes в постоянные тесты после исправления. V1–V9 учесть
до S12 parity gate; в особенности не выдавать зелёный EXPECT=refuse за доказательство
маскирования. Рецензия не требует менять архитектуру движка или откатывать модульный
перенос; основная работа — ownership фоновых операций и точные host boundary semantics.
