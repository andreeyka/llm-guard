# S11: рецензия перевода прокси на API движка

Проверен коммит `0426d2283aa624997f18f55c83e1ee4280e61e84`, ветка `andreeyka/s11-proxy`. Рецензент: Codex. Код не менялся, отчёт не закоммичен.

**Один блокер: разные HTTP Basic credentials из URL userinfo получают одну область истории.** Это воспроизведено через настоящий listener прокси: апстрим видит alice/key-a и bob/key-b, но запрос Bob использует родительскую историю Alice. Ещё четыре важных замечания и одно мелкое приведены ниже. Штатные тесты зелёные; дополнительные пробы показывают случаи, которых в них нет.

## Таблица находок

| ID | Важность | file:line | Суть | Предложение |
|---|---|---|---|---|
| B1 | **Блокер** | `internal/guard/scope.go:46`, `third_party/go-mitmproxy/proxy/attacker.go:591` | Backend включает scheme/host и явные auth headers, но игнорирует `URL.User`. Дальше HTTP client создаёт Authorization Basic из userinfo, если header отсутствует. Два raw proxy-запроса с `http://alice:key-a@host/v1/responses` и `http://bob:key-b@host/v1/responses` получают один Scope. Проба: `same_scope=true`, Bob загружает две пары Alice, continuation не блокируется; сквозной тест подтверждает разные реальные Basic credentials у апстрима и 200 для второго запроса. | Привязать Scope к **эффективной** аутентификации транспорта: учитывать userinfo при отсутствии Authorization либо отклонять userinfo до Begin. Нормализация должна соответствовать net/http, а не только списку входных headers. Добавить wire-test двух пользователей; неизвестные способы credential selection не должны включать continuity без аттестации хоста. |
| I1 | важно | `engine/exchange.go:688`, `engine/state/memory.go:58`, `console/store/store.go:335`, вызов `internal/guard/addon.go:265` | Missing-parent ломает не только рестарт/TTL: обычный **чистый первый ответ** не создаёт историю. В no-restoration ветке нет completedID, а оба Store считают пустые Pairs no-op. На живом прокси с trusted_client и memory: `input:"hello"` → 200 completed id=A; следующий `previous_response_id:"A"` → 422 missing_parent. SQLite сам по себе этот случай также не исправит. Это интеграционный пробел S9/контракта, обнаруженный через S11, а не основание вернуть fail-open. | Согласовать в engine/StateStore представление «известный доставленный родитель с пустым mapping» отдельно от отсутствующего. Сохранять completion/TTL и для чистых mask-запросов; добавить memory/sqlite и stream/buffered tests. Пока нет поддержки, явно описать ограничение уже второго запроса, а не только рестарта. |
| I2 | важно | `internal/guard/addon.go:290`, `internal/guard/journal.go:40`, `console/journal/sink.go:112` | После успешного Mask хост может отвергнуть результат (`signed_body`) или отправить оригинал в явном pass-режиме, но финальный event сохраняет ProtectedRequest; Translate называет его SentRequest. Проба: actual upstream body `{"input":"ada@lab.test"}`, status=passed, а reported SentRequest — тело с двумя маркерами, Available=true. При block это вообще не отправленное тело. Это сильнее описанного автором случая неизвестной доставки при RequestError: здесь хост **знает**, что результат Mask не отправлялся. | Отделить generated protected body от реально выбранного outbound body. Передавать подтверждённый исход отправки через host DTO/Delivery и корректировать SentRequest на границе журнала с соблюдением capture policy. Для pass фиксировать реальный original только если политика захвата разрешает; для block не помечать protected body как отправленное. |
| I3 | важно | `internal/guard/addon.go:351`, `internal/guard/stream.go:135`, `engine/exchange.go:897` | Диагностическая причина PassUpstream теряется в итоговом журнале. Buffered ветка только пишет Debug, streaming take сохраняет Fault.Code только при Abort. Engine.Event.Reason хранит request reason, а response Fault не переносится туда. Malformed JSON ответ воспроизводимо даёт EventFinish.Partial=true и Reason="". Аналогично причина деградации stream пропадает. | Сохранять безопасный Fault.Code/Reason результата в fl.reason для PassUpstream, либо исправить cumulative Event.Reason в движке и проверить адаптер. Non-2xx без diagnostic Fault может оставаться без причины ошибки восстановления, но явный restore_failed терять нельзя. |
| I4 | важно | `internal/guard/stream.go:135`, `internal/guard/addon.go:266`, `internal/guard/addon.go:338` | Host dispatch не полностью выполняет отказ по умолчанию: take отвергает только Abort, любой иной/неизвестный action выдаёт Output. Синтетический `StreamResult{Action:99,Output:["forbidden"]}` попал в очередь без ошибки. Также forward branches не проверяют nil Fault/Complete, Deliver не проверяет nil Fault. Текущий engine корректные пары соблюдает, поэтому это не доказанная утечка на штатном результате, но обязательная защита host boundary отсутствует. | Явный switch: Deliver с nil Fault, PassUpstream с Partial и допустимым diagnostic Fault, Hold без output/fault; default Abort. Для запроса проверять Complete+nil Fault, а ForwardObserved допускать только в ObserveMode. Добавить отрицательную таблицу комбинаций action/fault/output/coverage. |
| M1 | мелочь | `internal/guard/journal.go:35`, `internal/guard/addon.go:275` | «Observe без находок → clean» не работает: request event синхронно приходит внутри Mask, когда fl.status ещё пуст; после его возврата Request безусловно присваивает observed. Проба input=hello даёт status_after_mask=observed и journal_status=observed при нуле находок. | Сохранить count/result request event до возврата Mask или определять итоговый status в EventFinish по pinned mode и finding counts. Не ставить observed заранее, если последующий Mask может отказать. |

## Минимальный воспроизводитель блокера

Условия: локальный прокси с явным `trusted_client` и StateStore, обычный защищённый compatible path `/v1/responses`. Raw absolute-form HTTP, **без Authorization header**:

```http
POST http://alice:key-a@127.0.0.1:PORT/v1/responses HTTP/1.1
Host: 127.0.0.1:PORT
Content-Type: application/json
Content-Length: 24

{"input":"ada@lab.test"}
```

Content-Length в реальном тесте рассчитывается через len(body), а не фиксируется вручную. Апстрим возвращает `{"id":"A","status":"completed","output":[]}`. Затем другое соединение отправляет:

```text
URL: http://bob:key-b@127.0.0.1:PORT/v1/responses
Body: {"input":"hello again","previous_response_id":"A"}
Authorization header: отсутствует
```

Сквозная проба `TestReviewUserinfoWire`:

```text
upstream auth=alice/key-a ok=true body={"input":"[dlp:login:AiQVYhCy]@[dlp:domain:djrYAJOD]"}
request 0 response=200 {"id":"A","status":"completed","output":[]}
upstream auth=bob/key-b ok=true body={"input":"hello again","previous_response_id":"A"}
request 1 response=200 {"id":"A","status":"completed","output":[]}
```

Отдельная API-проба проверяет именно store, а не только статус HTTP: scopes равны, `Load(scopeBob,"A")` возвращает две пары Alice, содержащие её оригиналы. Нарушена граница credentials, даже если конкретный провайдер позднее отвергнет чужой response ID. Для исправного scope второй запрос должен получить missing_parent **до обращения к апстриму**. Клиентский `http.Client` часто заранее превращает userinfo в Authorization, скрывая дефект; поэтому тест использует raw proxy request.

## Жизненный цикл и допуск

Положительные результаты чтения и тестов:

- Requestheaders сохраняет допуск S1: protected registry/compatible paths, method/body admission, normalized paths через endpoints, bypass как явная настройка, WebSocket отказ. StreamRequestModifier останавливает слишком большой request до передачи. Бюджетная ошибка не выдаёт оригинал при заводском `on_unsupported: block`.
- Begin → ровно один Mask; повторного маскирования в executor/response нет. При успешном изменении request используется Body движка с исходным content coding. Неизменённый request оставляется в прежних wire bytes; в текущем engine Changed=false означает равенство decoded body.
- Buffered Restore: Deliver возвращает преобразованный результат, Abort становится локальным 502, non-2xx/pass-through не публикует child history. Buffered PassUpstream оставляет исходные wire bytes; это эквивалентно текущему обещанию engine о точной копии decoded input, но привязывает adapter к этому обещанию. При изменении контракта нельзя игнорировать Body результата.
- Stream: `(n>0, err)` сначала Push, затем Finish; Hold не выдаёт данных и продолжает чтение; полученные кадры выдаются последовательно. UpstreamFailure не превращается в успешный EOF. Abort удаляет ещё не выданный output и возвращает ошибку reader. Неизвестные actions — I4.
- FlowFinished вызывается библиотекой синхронно после downstream write/flush; f.Done закрывается позже. LoadAndDelete обеспечивает один Finish между нормальным завершением, RequestError и fallback по Done. Публикация идёт после подтверждения доставки, а не при получении заголовков.
- WrittenBytesKnown ставится только для тождественных координат engine output: обычный uncompressed buffered и поток после снятия compression. При re-encoding buffered response координаты неизвестны, что корректнее ложного ConfirmedThrough.
- Decode failure/слишком большой response обходят восстановление как host-level degradation: partial+reason, без публикации engine history. Это response compatibility policy, а не передача немаскированного request.

**Оговорка к формулировке «без fail-open»:** явный `on_unsupported: pass` сохранён намеренно и по-прежнему передаёт оригинал при отказе, включая missing_parent и work budget. Это режим хоста, не action движка; по умолчанию block. Удаления этой существующей настройки задание не требует. Утверждение «продолжение всегда отклоняется» в миграционной документации следует читать с исключением явного pass; как способ исправить missing_parent этот режим рекомендовать нельзя.

## Scope и последствия missing_parent

Обычный header-based путь сделан правильно: Tenant задаётся state.tenant, Client берётся только из доверенной конфигурации; user payload не выбирает их. Backend использует length-prefixed поля, включая формат/origin и отдельные auth headers, organization/project и query key. Разные Authorization/X-Api-Key не склеиваются разделителями. Смена ключа маркеров не меняет исторический Scope; key epoch меняет cache namespace.

Без trusted_client движку **не передают StateStore** (`addon.go:64`), хотя служебное имя Client равно untrusted. Это не общая анонимная история: Load/Publish для таких обменов не выполняются. Назначать один общий trusted_client публичной многопользовательской установке автоматически нельзя. Основной дефект аттестации credentials — B1.

Отказ на **действительно неизвестный** parent правилен по контракту. Без mapping нельзя обещать восстановление старых маркеров; молча начать новый разговор означает потерять семантику и возможную изоляцию. Это относится к перезапуску memory, TTL, смене credential namespace, отсутствию trusted_client, а также к provider ID, созданному вне данного прокси.

Последствия зависят от протокола клиента, а не от названия программы:

| Запрос клиента | Последствие |
|---|---|
| Codex/другой Responses client передаёт previous_response_id | При потерянном parent — 422 до апстрима; повтор того же запроса не помогает. Нужен новый conversation либо поддерживаемый клиентом повтор полного контекста без parent. Отдельно устранить I1: сегодня может падать уже второй запрос после чистого root. |
| Клиент передаёт полный input/messages без parent | Сам факт продолжения разговора в UI не вызывает missing_parent; это новый engine exchange с переданным контекстом. Не следует объявлять любой resume Codex сломанным без wire fixture конкретной версии. |
| Claude Code/другой Messages client передаёт полную messages[] историю без thread continuation | Не зависит от parent StateStore по этому пути. Cache-control и история в messages сами по себе не являются thread.previous_message_id. |
| Claude thread.type=continue + previous_message_id | Требует того же Scope и живой истории; при отсутствии parent — 422. Чистый root/thread create также нуждается в исправлении I1. |

Для локального доверенного профиля sqlite вместе с явным стабильным trusted_client сохраняет **имеющуюся** историю через рестарт. SQLite не исправляет отсутствующие/неопубликованные root IDs, TTL, I1 и неверный scope. Безопасное решение — хранить факт известного пустого mapping в том же изолированном scope, не смягчать missing_parent глобально. Это изменение следует согласовать с S9/S10 и контрактом StateStore (сейчас пустой Publish по контракту no-op).

## Журнал и privateCopy

Journal получает один cumulative finish event; request/response snapshots в Writer не дублируются. Admission до Begin отдельно оформляется host event со Stage=admission, что необходимо для WebSocket/unsupported media/encoding и не является обходом маскирования.

| Данные | Результат проверки |
|---|---|
| 4 тела | Engine Capture переносится в original/sent/received/client, лимиты соблюдаются. Семантика sent после отказа хоста — I2. Локальный refusal body до Begin не захватывается, это явно описанное изменение. |
| ConfirmedThrough | Только известные engine-output byte offsets, включая stream; тест TestStreamConfirmsWrittenRestorations проходит. |
| Partial/Reason | Host Partial объединяется OR, host Reason имеет приоритет; host decoder/size failures видны. Diagnostic PassUpstream reason теряется — I3. |
| Shadowed, observe, CoveredBy | Перенос из финального Event, без повторного подсчёта; штатные tests проходят. Нулевой observe status — M1. |
| Размеры и тайминги | TotalBytesKnown/TotalBytes до усечения сохраняются в DTO, phases берутся из engine Timing. Для admission — host processing/измеренные bytes, непрочитанное тело не объявляется полностью измеренным. |
| Originals=false | JournalCapture выбирает CaptureRedacted; private-copy сканирование остаётся в engine по всем member names/values, а не только по полям формата. StoreBodies=false выбирает CaptureMetadata. |

Признанное автором ограничение SentRequest при неизвестной доставке после RequestError надо отличать от I2: generated output и отправленный body — разные факты, и adapter уже знает, когда он сознательно выбрал другое тело.

## Конфигурация, хранилище и правки вне зоны

- Config.Budget начинает с DefaultBudget и подставляет только конфигурационные work limits/max body/pending bound. Отдельной копии domain.DefaultWorkPolicy в прокси нет; defaults/overrides тесты проходят. В этой версии engine использует ObserveStrict opt-in, поэтому отсутствие Failure override в proxy compile действительно даёт best-effort observe.
- MemoryStore обслуживается Prune; SQLite подключается через публичный StateStore console/store. Storage/index/marker keys проверяются на различие, current/previous epochs задаются отдельно; TTL и namespace не выводятся из сменяемого marker key. Ошибки открытия store останавливают запуск, не превращаются в memory fallback. Включение sqlite без trusted_client всё равно не включает continuity.
- Policy.Costs — оправданное дополнение публичного read-only API. В DTO только IDs, counters и sampled time, внутренние detect types не экспортируются. Nil Observer.Costs поддерживается. Это сохраняет аналитику после переноса data path из rulesmgr Engine.
- ObserveMode Output=Source корректно: отправленное тело не содержит предложенную замену, поэтому координаты proposed mask нельзя показывать как координаты отправленного текста. Origin/Replacement при разрешённом capture остаются пояснением предложения.
- journal.Exchange Reason/Partial — обоснованные host fields для signed_body/decode/admission. Приоритет host reason и OR partial корректны; сами по себе эти поля не устраняют I2/I3.

## Прямые импорты ядра для S15

Проверка production Go-кода корневого модуля:

| Файл | Прямой импорт | Назначение / перенос |
|---|---|---|
| `cmd/llm-guard/rules.go:17` | engine/catalog, engine/domain | Загрузка catalog и валидация RuleAction для rules/gitleaks CLI; нужен public control/source API. |
| `cmd/llm-guard/bundle.go:15` | engine/catalog | Сборка LayerFile из bundle; заменить DTO/API control, не прокидывать internal catalog наружу. |
| `internal/gitleaks/convert.go:13` | engine/catalog, engine/detect, engine/domain | Конвертация правил/allowlists и compile validation через detect.New; перенести в консоль/control или дать public rule-source operation. |
| `internal/gitleaks/convert_test.go` | engine/catalog | Тесты конвертера перевести вместе с production API. |

В internal/guard прямых engine/<pkg> импортов не осталось. Собственных Turn/маскирования/восстановления/privateCopy в data path корня не найдено; guard оставляет routing, content coding, admission и transport lifecycle, как и должен хост. Правила и их sensitivity в Go прокси не дублируются. Console по своему плану S15 ещё использует подпакеты — это за пределами проверки «корневого proxy data path».

## Проверки

Окружение: `GOCACHE=/home/user/llmguard-research/gocache-s11`, `GOTMPDIR=/home/user/llmguard-research/gotmp-review-s11`. Все тесты с `-p 1`.

| Команда | Результат |
|---|---|
| root: `go test -p 1 ./...` | PASS всех 6 пакетов; cmd 5.896s, guard 31.699s |
| root: `go vet -p 1 ./...` | exit 0, пустой вывод |
| root: `go test -p 1 -tags acceptance ./test/acceptance` | PASS, 7.020s |
| engine: `go test -p 1 .` | PASS, 12.564s |
| console: `go test -p 1 ./journal` | PASS, 0.423s |
| gofmt по tracked Go-файлам guard/config/cmd и рассмотренным engine/console changes | пустой вывод |

Внешние диагностические пробы лежат в `/home/user/llmguard-research/s11-review-codex/review_test.go`, overlay — `overlay.json`, основной вывод — `probes.txt`. Они не добавлялись в source tree:

```sh
go test -p 1 -overlay /home/user/llmguard-research/s11-review-codex/overlay.json ./internal/guard -run TestReview -v -count=1
go test -p 1 -overlay /home/user/llmguard-research/s11-review-codex/overlay.json ./internal/guard -run TestReviewSignedCapture -v -count=1
```

Это **диагностические** тесты с логированием фактического поведения; exit 0 не означает отсутствия дефектов. Результаты: clean parent → 422; userinfo scopes equal и две чужие пары; настоящий upstream получил разные Basic credentials; observe zero findings → observed; malformed response → partial без reason; unknown StreamAction → output в очереди без error; signed pass → SentRequest не равно actual outbound.

Race suite, полноценный прогон console/store и performance benchmark повторно не запускались: код не менялся, проверены релевантные публичные границы и штатная acceptance suite. Текущая рецензия относится только к указанному коммиту, а не к последующим исправлениям интеграционной ветки.

## Решения по находкам

Исправления в ветке `andreeyka/s11-proxy` поверх слияния интеграционной ветки (b85e450, затем 0ca1961 с S12). Пробы рецензента переведены в регрессионные тесты `internal/guard/review_s11_test.go`.

| ID | Решение | Тест |
|---|---|---|
| B1 | Идентичность учётных данных задаёт политика `credentials` реестра endpoints (`console/endpoints/builtin.yaml`, `credentials.go`): заголовки, query-параметры (`key`), userinfo URL с указанием заголовка, который транспорт из него строит. Backend (`llm-guard/backend/v2`) — SHA-256 с префиксами длины по всем источникам. Нет учётных данных или они неоднозначны (повтор заголовка/параметра, userinfo вместе с `Authorization`) — Backend пуст, продолжение отклоняется движком (`backend_required`) до апстрима, история не публикуется. Слой `endpoints.d/` заменяет политику целиком; `userinfo` обязан называть один из `headers`. | `TestUserinfoCredentialsIsolateHistory` (wire, настоящий listener: Bob получает 422 `missing_parent`, апстрим его не видит, Alice продолжает), `TestCredentialSourcesBindTheScope`, `TestScopeKeepsCredentialFieldsSeparate`, `endpoints.TestCredentialSources` |
| I1 | Пустой snapshot — известный родитель без подмен: `MemoryHistory`, `console/store` и контракт `StateStore` сохраняют его (Publish и Renew), codec принимает n=0. Документы контракта и state обновлены. | `TestCleanParentContinues` (buffered и stream), `storetest` контракт, `engine` conformance `publishIdentical`, `state.TestHistoryIsolationAndReplay` |
| I2 | `journal.Exchange.Sent`: `SentNothing` при отказе хоста, `SentOriginal` при явном `pass`; `Translate` подставляет пустое тело или оригинал (с той же политикой захвата), а не неотправленный ProtectedRequest. | `TestJournalSentRequestIsWhatWasSent` (signed_body, block и pass), `journal.TestSinkSentFollowsHostOutcome` |
| I3 | Fault.Code результата PassUpstream (buffered и stream) сохраняется в `fl.reason`, если хост не задал свою причину. | `TestPassUpstreamKeepsReason` (malformed JSON buffered, битый кадр stream → partial + `restore_failed`) |
| I4 | Явная проверка на границе: Mask — только complete и без Fault, `ForwardProtected` вне observe, `ForwardObserved` только в observe и без изменений; Restore — `Deliver` без Fault, `PassUpstream` только partial и с телом, равным декодированному входу; stream — `Deliver` без Fault, `PassUpstream` partial, `Hold` без output/fault; всё прочее, включая неизвестные action, — отказ/обрыв без вывода (`invalid_stream_result`). | `TestMaskResultsCheckedAtHostBoundary`, `TestStreamResultsCheckedAtHostBoundary` (отрицательные таблицы) |
| M1 | Итоговый статус observe определяется в `EventFinish` по числу находок запроса, а не по событию внутри Mask. | `TestObserveWithoutFindingsIsClean` |

Совместимость: продолжение без учётных данных теперь `backend_required` (раньше общий Backend для всех анонимных клиентов). Тесты `cmd/llm-guard` и acceptance передают `Authorization`. Ограничение `RequestError` после Mask остаётся: `SentRequest` — защищённое тело, доставка не подтверждена.

Проверки исправлений (GOCACHE общий, `-p 1`): root `go vet` и `go test ./...`, acceptance, engine, console и plugins/cliproxy — PASS. `-race`: root PASS (internal/guard с `-timeout 40m`, 316 s; с таймаутом по умолчанию 10 мин пакет не успевает на этой машине), engine/state, console/store, endpoints, journal — PASS.

### Слияние с S16 (WebSocket)

| Находка | Решение | Тест |
|---|---|---|
| B1 для WebSocket | Scope сообщения строится из рукопожатия той же политикой `credentials`. Релей берёт следующий `Continues` из нового `Completion.Completed` (ID завершённого ответа, опубликован он или нет), поэтому `response.append` без учётных данных доходит до движка как продолжение и получает `backend_required`, а не маскируется как новый разговор. Ответ, ID которого релей не узнал (`pass`, оборванный ответ), помечает сессию: следующий `continue` в mask-режиме — `missing_parent`. | `TestWebSocketCredentialsIsolateHistory` (без учётных данных: append и previous_response_id → 1008 `backend_required`, провайдер не читает; Bob → `missing_parent` на ответ Alice; Alice продолжает), `TestWebSocketAppendAfterUnknownAnswerRefused`, конформанс `provider_retains` |
| I3/I4 для WebSocket | `deliver` релея проверяет результат потока той же `acceptStream`, что и HTTP-поток: недопустимая комбинация или неизвестный action закрывает сессию 1011 без вывода, диагностика сохраняется в reason. | `TestStreamResultsCheckedAtHostBoundary`, `TestWebSocket*` |
| I2/I4 в общем коде | `refuse` (общий для HTTP и WS) ставит `journal.Exchange.Sent`; `masked` сначала проверяет `forwardable`. | `TestJournalSentRequestIsWhatWasSent`, `TestMaskResultsCheckedAtHostBoundary` |
