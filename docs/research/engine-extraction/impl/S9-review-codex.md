# S9: рецензия реализации API движка

Проверен коммит `9dcff894bdf19ddd514f3e0f4b5ec6b94c08b1b5`, ветка `andreeyka/s9-engine-api`. Рецензент: Codex, автор контракта S2. Код не менялся, рецензия не закоммичена.

**Вывод: три блокера — обход допускает немаскированный текст в Responses, Gemini и legacy Chat, возвращая `ForwardProtected` и `Coverage.Complete=true`.** Есть нарушения семантики отката, журнала и бюджета Evaluate. Отказ на неизвестный тип правильный, но известные текстовые части нужно обходить. Зелёные штатные тесты этих пробелов не исключают.

## Находки

Пути относительно корня репозитория. «Блокер» означает возможность выдать защищённый допуск с исходным секретом; «важно» — нарушение контракта/совместимости, требующее исправления до приёмки.

| ID | Важность | file:line | Суть и воспроизведение | Предложение |
|---|---|---|---|---|
| B1 | **Блокер** | `engine/protocol/request.go:171`, `engine/protocol/request_responses.go:135` | В `item` нет отказа по неизвестному типу Responses input. Непотоковый `input:[{type:"future_text",payload:"canary.person@corp-example.com"}]` получает ForwardProtected, Complete=true, исходный email в Body. Ограничение streaming preflight не защищает buffered путь. Автор честно отметил этот пробел, но это не отложенный вопрос после решения координатора об unknown fail-closed. | Один именованный реестр input item types и обязательный проход в обеих ветках; известные text-bearing items обходить, известные opaque явно описать, неизвестные Reject. Не копировать более узкий streaming allowlist как весь реестр. |
| B2 | **Блокер** | `engine/protocol/request.go:220`, `engine/protocol/request.go:249` | У Gemini тип части определяется ключом union, а не `type`. Нераспознанные части попадают в `case ""`, отсутствие `text` считается нормальным. `executableCode.code`, `codeExecutionResult.output`, произвольный `futureText` проходят с исходным email и Complete=true. Все три подтверждены через API в buffered режиме. | Отдельный Gemini Part registry по union-key: обход кода/результата, явные media/opaque, отказ для неизвестных и некорректных комбинаций. Streaming preflight согласовать с тем же реестром, сохранив отдельные ограничения восстановления. |
| B3 | **Блокер** | `engine/protocol/request.go:146` | Chat обходит только `messages[].tool_calls`, но не `messages[].function_call.arguments`. Валидный, хотя deprecated, assistant function_call с email в JSON arguments получает ForwardProtected/Complete=true без маскирования. Это существующий пробел ядра, который публичный контракт теперь неверно сертифицирует как Complete. Проверка root `function_call` в stream preflight не проверяет history message. | Обходить legacy arguments тем же toolArguments; если поддержка сознательно исключена, обнаруживать и Reject, а не молча пропускать. Добавить fixture и для истории в streaming запросе. |
| I1 | важно | `engine/protocol/request.go:250`, `engine/protocol/request.go:264` | Claude `document` всегда Reject, включая `source:{type:"text",media_type:"text/plain",data:...}`. Закрытие прежней утечки верное, но обычный текстовый документ теперь неработоспособен. `tool_result.content` с вложенным text работает; тот же документ внутри tool_result будет отклонён. | Реализовать текстовый source и рекурсивный `source.type=content`, включая model-visible title/context; media/opaque варианты документа перечислить отдельно. Добавить реальные fixtures Claude Code. Не добавлять весь document в mediaParts. |
| I2 | важно | `engine/policy.go:49`, `engine/policy.go:198`, `engine/exchange.go:412` | Нулевой FailurePolicy оставляет ObserveBestEffort=false: исчерпание observe-бюджета отвергает уже успешно замаскированный запрос. Это против решения координатора и 06 §3.3. В test helper значение принудительно true (`helpers_test.go:153`), поэтому тест по имени observe_best_effort не проверяет default. | Сделать default best-effort (например, явный ObserveStrict opt-in), сохранить ObserveSkipped/Reason и успешный Mask; отдельно тестировать Compile с нулевой FailurePolicy. Отмена самого request context по-прежнему отказ. |
| I3 | важно | `engine/exchange.go:705`, `engine/stream.go:131`, `engine/protocol/wire_stream.go:308` | Buffered SSE: полный маркер в первом кадре + незавершённый во втором даёт PassUpstream/Partial, но Body содержит восстановленный первый кадр, не точную копию входа. Проба: exact=false, restored=true. Аналогично один Push с хорошим кадром и затем malformed JSON отдаёт в PassUpstream преобразованный префикс, ещё не возвращавшийся хосту предыдущим Push. | Для buffered rollback возвращать clone исходного body. Для Push определить границу «выдано» по возврату API, а не `ws.emit`; сохранить raw provenance для всей ещё не возвращённой порции либо явно пересмотреть контракт смешанного batch. Нынешние docs обещают только unmodified bytes в PassUpstream. |
| I4 | важно | `engine/stream.go:296`, `engine/stream.go:215`, `engine/exchange.go:793` | При partial/abort теряются уже доставленные восстановления: hits/confirmed сохраняются только если финальный action Deliver. Проба: первый Push выдал восстановленный email, второй удержал часть маркера, CleanEOF дал Partial, EventFinish.ResponseFindings=0. При ClientCanceled/upstream failure та же проблема; WrittenBytes уже не может восстановить подтверждённые findings. | Снимать Restored/ConfirmedThrough и для деградировавших/прерванных потоков, сохраняя только действительно выданные восстановления; Partial продолжает запрещать Publish/Renew. Добавить тест отмены до успешного Stream.Finish, а не лишь DeliveryCanceled после clean finish. |
| I5 | важно | `engine/evaluate.go:436`, `engine/evaluate.go:726`, `engine/detect/engine.go:132` | SelectorOnlySample и editor examples используют DetectSample с DefaultWorkLimits, а не pinned Policy.Budget. Контракт обещает обход scopes, но сохранение budget. Это описанное автором отклонение, документация не делает его соответствием контракту. Контекстный sample также не переносит Used в Coverage.Work. | Дать sample detection явный WorkBudget, созданный из выбранной policy и размера образца; вернуть фактическую работу. Проверить low candidates/scan лимит одинаковым текстом в contextual/selector-only режимах. |
| I6 | важно | `engine/stream.go:118`, `engine/stream.go:164` | Idle определяется по сырым chunks, без сохранения состояния SSE строки. `: keep-` + `alive\n\n` считается useful на втором Push. При idle=1s пары каждые 800ms сохраняют поток живым за 4s, хотя все данные — комментарии. | Продвигать progress по распознанным полезным событиям/данным, а не по фрагменту строки; test каждого разреза keep-alive и CRLF. |
| I7 | важно | `engine/exchange.go:292`, `engine/exchange.go:302` | Документированный terminal отказ второго Mask не устанавливает x.terminal. После invalid_state старый protected Body успешно проходит Verify. Второго маскирования действительно нет, но состояние автомата не terminal. | Установить terminal при повторном Mask и проверять Verify/Restore/StartStream после него. Если повтор — намеренно нетерминальная ошибка, согласованно изменить контракт; сейчас тест фиксирует лишь отсутствие второй выдачи Body. |
| I8 | важно | `engine/exchange.go:335`, `engine/exchange.go:314`, `engine/exchange.go:837` | MaskTimeout создан внутри mask и отменяется до fingerprint/capture/event работы. После emit нет ctx.Err checkpoint. Callback Fingerprinter, отменивший переданный context, возвращает ошибку, но Mask всё равно выдаёт ForwardProtected с nil Fault; воспроизведено. Дорогой CaptureRedacted/кооперативный sink также не получают MaskTimeout. | Держать deadline на всю операцию Mask, включая подготовку событий и обязательный sink; проверять cancellation после host callbacks перед положительным результатом. Optional fingerprint failure без отмены запроса остаётся best-effort. |
| I9 | важно | `engine/bench_test.go:21`, `engine/bench_test.go:72`, `docs/research/engine-extraction/impl/S9-engine-api.md:140` | Утверждение «API около 1%, <=5% выполнено» не следует из измерений: paired wall-time даёт около +5–6% на logs/1600, а разность cumulative CPU `Exchange.mask - Turn.Mask` не включает Begin, внешнюю Mask (копия результата/emit), Finish. Микробенч руками перечисляет часть операций и не измеряет весь API. | Оставить числа как предварительные, убрать заключение о прохождении порога; повторить сравнение полного API с эквивалентным ядром на тихом CPU, несколько длительных серий/benchstat, интервалы. Отдельно no-sink/no-cache и production capture/fingerprint/cache. |
| M1 | мелочь | `engine/state.go:115`, `engine/state/memory.go:31` | StateStore требует ошибку при пустых scope/ID; MemoryStore.Load делегирует без валидации и возвращает обычный miss. Save/Renew валидируют. Это не cross-scope утечка, но неверная классификация ошибки хоста. | Общая валидация ключа для Load/Publish/Renew и отрицательный тест. |
| M2 | мелочь | `engine/conformance_test.go:1231`, `engine/conformance_test.go:1446`, `engine/stream_fuzz_test.go:43` | Названия сценариев шире проверок: coverage_configuration не содержит unknown input, selector-only не испытывает budget; fuzz меняет только cuts/line endings фиксированного Chat stream. Green «60» не покрывает всю заявленную матрицу. | Добавить отрицательные fixtures B1–B3 и I1–I8, multi-format/rollback fuzz; число кейсов не считать самостоятельным критерием полноты. |

## Таблица частей и элементов запросов

Ниже фактический dispatch обходчика этого коммита, не обещание поддержки всех текущих API. Общий switch применён ко всем форматам: формально он принимает и чужие формату имена типов. Это следует заменить именованными форматными реестрами; чувствительность внутри посещённых полей по-прежнему определяют YAML/registries, а не Go-исключения.

| Формат/контейнер | Обходится | Media/opaque без обхода | Отклоняется или пропускается: пробелы |
|---|---|---|---|
| Chat `messages[].content` | Строка; части `text`, `refusal`; общий switch также читает `input_text`, `output_text`, `summary_text`, `reasoning_text` и пустой type при text. Tool calls: function.arguments как JSON; custom.input как текст. | `image_url`, `input_audio`, `file`; глобальный mediaParts также разрешает image/input_image/input_file/redacted_thinking, даже если это не Chat part. | Любой иной непустой part.type Reject. Отсутствующий type/text молча пустой. `messages[].function_call.arguments` не посещается (B3). Scalar config допускается намеренно, но это не основание считать незнакомую текстовую ветку безопасной. |
| Responses `instructions`, `input` message | Instructions строка/части; input строка; item.content строка/части `input_text`/`output_text`; общий switch text/summary_text/reasoning_text/refusal. | `input_image`, `input_file` и остальные элементы общего mediaParts без проверки формы. | Неизвестный content part.type Reject. Неизвестный **input item.type** НЕ Reject (B1). В streaming `validResponsesTextParts` разрешает только перечисленные текстовые типы; media input, проходящий buffered, там Reject. |
| Responses специальные input items | `function_call.arguments`; `custom_tool_call.input`; `function_call_output`/`custom_tool_call_output.output` строка или части; `reasoning.summary` плюс обычный item.content; `additional_tools.tools` описания; `*_call` с action — visitToolAction. | `reasoning.encrypted_content` не читается как plaintext. Неизвестные items сейчас фактически opaque без объявления, что недопустимо. | Для code-interpreter/MCP/прочих text-bearing input типов нет полного реестра: нужны отдельные fixtures. `configuration_update` и reference/opaque items должны иметь явную схему. Streaming имеет собственный существенно более узкий allowlist и default false. |
| Claude `system`, `messages[].content` | Строка; text; tool_use.input — рекурсивные значения/структуры; tool_result.content — рекурсивная строка/части (вложенный text **уже работает**); thinking.thinking; общий refusal. | image, redacted_thinking. Общий mediaParts формально принимает и имена других форматов. Signed/thought/signature части: если потребовалась правка, Reject invalid_opaque_component. | document любого source (text/content/base64/URL) Reject; server_tool_use, web_search_tool_result и остальные неизвестные непустые types Reject. Для известных текстовых разновидностей нужен обход, прежде всего document (I1); signed данные нельзя просто переписывать. |
| Gemini `contents[].parts`, `systemInstruction.parts` (также snake_case) | text; functionCall.args и functionResponse.response — рекурсивные значения/структуры, варианты snake_case. | inlineData/fileData сейчас проходят **не через media registry**, а через пустой type и отсутствие text; значит разрешение не доказано проверкой известного union-key. | executableCode.code, codeExecutionResult.output и неизвестный union-key молча проходят buffered (B2). Streaming isPlainGeminiContent допускает text либо functionCall/functionResponse, поэтому отвергает отдельные code/media части. Это безопасный отказ, но несовместимость для известного текста. Signed изменяемые части отклоняются. |
| Все форматы | Описания в tools; Responses text.format json_schema descriptions; tool argument leaf strings и именованные структуры через FieldContext. | Технические scalar config/IDs не считаются текстом модели автоматически. | Общий mediaParts (`request.go:280`) = image_url, image, input_image, input_audio, input_file, file, redacted_thinking. Нельзя расширять этот список whole-container типом, содержащим plaintext. |

Известность форматов сверена с первичными схемами: [Gemini Content/Part](https://aistudio.google.com/api-reference/caching) перечисляет executableCode/codeExecutionResult как части, [OpenAI Chat create](https://developers.openai.com/api/reference/resources/chat/subresources/completions/methods/create) сохраняет deprecated function_call.arguments, [Claude citations](https://platform.claude.com/docs/en/build-with-claude/citations) описывает document sources text/content. [Responses create](https://developers.openai.com/api/reference/resources/responses/methods/create) — источник для полного input registry. Runtime-вызовы провайдеров не выполнялись.

## Контракт и жизненный цикл

Положительные результаты проверки:

- RequestAction.Reject и ResponseAction.Abort остаются нулевыми; на пути Begin/Mask/Verify/Restore/Push/Finish нет `(result,error)`. Управление policy/store использует обычные error отдельно.
- Body возвращает копию; digest и Verify проверяют ровно защищённые bytes, format/operation; второго Mask нет. Terminal-семантика повторного вызова — I7.
- BindBackend запрещает смену credential namespace, continuation требует backend до Mask. BindAttempt допускает ровно одну позднюю привязку, предыдущие события остаются с неизвестным AttemptID; это документировано. Mutex общий для Exchange и Stream.
- Policy pinned; Reload влияет на новые Begin. State использует полный Scope, detached Pairs; Publish одинаковых mapping не продлевает TTL; Renew восстанавливает **загруженного предка**, не child, после expiry. Это подтверждается штатными snapshot_ownership/renew_unstored_child/publish_identical и чтением MemoryHistory. Ошибка валидации Load — M1.
- Fingerprinter получает original до выдачи редактированного finding, callback error не раскрывается в Event; fingerprint кэшируется на находку. Capture ограничен до очереди, totals считаются до отсечения, metadata-only не хранит body. Shadowed и totals есть. Отдельные дефекты deadlines/partial events — I4/I8.
- Полный buffered non-2xx/non-JSON возвращает exact bytes с Partial и без истории. На корректных streaming тестах Hold не спутан с Abort, Finish идемпотентен и выдаёт 0..N кадров.

### EOF с незавершённым маркером

Изменение принципиально верное: незавершённый marker/JSON в lane на чистом EOF должен дать PassUpstream/Partial для удержанного хвоста, не успешную публикацию. Уже выданный восстановленный префикс повторять нельзя. `wire_stream.go:284` и сценарий finish_incomplete_marker это обеспечивают для обычного последовательного потока.

Но граница должна быть внешней: buffered Restore ещё **ничего не выдавал хосту**, поэтому обязан откатить весь body. Один Push тоже может ещё не вернуть преобразованные frames, когда происходит ошибка в следующем frame. Пробы I3 показывают, что внутренняя очередь `ws.out` сейчас ошибочно считается уже доставленной. Отдельно Partial не означает «раньше ничего не восстановили»: I4 теряет журнал выданного префикса. Прокси, использующий старый pull WireStream, нужно проверить на ту же границу read/emit в интеграционных тестах S11.

### Открытые вопросы автора

- Реестр Responses нужен сейчас; решение об unknown fail-closed уже дано. Закрыть B1, не перекладывать определение coverage на хост.
- Default observe **ещё не best-effort**: I2. Новый контракт/Compile и миграция хостов должны согласованно это изменить.
- DefaultEndpoint соответствует YAML namespace (`openai-chat`, `openai-responses`, `anthropic-messages`, `gemini-generate`/`gemini-stream`). Переход S12 с gin templates правилен; CountTokens сейчас явно `compatible`. Отдельного блокера в этом решении не найдено. Нужен adapter test scoped rule для Generate и CountTokens, чтобы не вернуть HTTP path вместо ID.

## Что доказывают 60 сценариев и fuzz

Все 60 сценариев исполняются без Skip. Большинство проверяет публичные результаты, а не приватные детали: побайтовые разрезы, marker lanes, fault/action, detached ownership, TTL, capture, audit refusal. Это существенная проверка контракта.

Однако таблица не является полной conformance-сертификацией:

- `coverage_unknown_fields` — только два неизвестных content part Chat; `coverage_configuration` — только положительные fixtures четырёх форматов, несмотря на текст requirement об unknown items.
- `observe_best_effort` явно задаёт true/false, нулевую конфигурацию не проверяет.
- `response_passthrough_exact` проверяет buffered non-2xx/non-JSON и ошибку после **отдельного** Push, но не buffered SSE/mixed single Push.
- `written_findings` сначала успешно завершает поток, затем сообщает DeliveryCanceled; отмены/partial самого потока нет.
- `second_mask_forbidden` проверяет отказ второй выдачи, но не дальнейший Verify/Restore; `idle_deadline` использует целые comments; `field_sample_selector_only` не исчерпывает budget.
- `concurrent_engine` гоняет Begin/Reload/Status/Evaluate и lifecycle одного Exchange; Close вызывается после Wait, поэтому название про concurrent Close шире реальной проверки. `control_policy_revision` проверяет Engine revision, не полный control source snapshot (последнее правильно вынести в console).
- FuzzStreamCuts полезен как свойство независимости от chunk boundaries, но payload фиксирован: Chat, две известные находки, успешный EOF, четыре варианта SSE line framing. Нужны seeds/свойства для остальных форматов, ошибок после prefix, partial marker, media/unknown parts, cancellation и capture provenance. Не следует считать существующий fuzz проверкой произвольного протокола.

## Скорость

Парный BenchmarkMaskingCorpus выбран разумно для базовой стоимости: один corpus/policy, cold Mask + Observe, no-cache/no-sink, Begin/Finish включены в API. Проверка canary не позволяет незаметно измерить отказ. Но это не production-профиль с capture и fingerprint.

Вывод автора о 1% слишком сильный (I9): различие cumulative CPU дочерних функций не равно overhead полного жизненного цикла, короткие 5x запуски на занятом четырёхъядерном узле имеют большой шум. Собственные числа двух серий (+5.0–6.1% logs/1600KiB, +9.5% code/100KiB в первой) не подтверждают порог <=5%. Рецензия не утверждает, что API медленный: пока **нет достаточного измерения для заявленной гарантии**. Микробенч отдельных копий/hash полезен для объяснения затрат, но не заменяет сравнение полного API/core.

## Проверки и воспроизведение

Рабочий каталог команд: `s9-engine-api/engine`. Окружение всех Go-команд:

```sh
export GOCACHE=/home/user/llmguard-research/gocache-s2
export GOTMPDIR=/home/user/llmguard-research/gotmp-s2
```

- `gofmt -l .` — пустой вывод.
- `go vet ./...` — exit 0, пустой вывод.
- `go test ./...` — PASS всех пакетов; engine 24.871s.
- `go test -race ./...` — PASS всех пакетов, race reports нет; engine 229.558s.
- `GOMAXPROCS=2 go test . -run '^$' -fuzz '^FuzzStreamCuts$' -fuzztime=10s -parallel=2` — PASS, 6697 executions, 36 новых interesting inputs, 10.694s. Corpus сохранялся в Go cache, исходники не менялись.

Дополнительные пробы не меняли исходники: внешний файл подключён `go test -overlay` в package engine_test. Файлы `/home/user/llmguard-research/s9-review-codex/{review_test.go,overlay.json,probes.txt}`. Команда:

```sh
go test -overlay /home/user/llmguard-research/s9-review-codex/overlay.json -run TestReview -v .
```

Exit 0 означает успешное выполнение **диагностических проб**, не исправность проверяемого поведения. Результаты:

```text
responses_unknown / gemini_executable / gemini_result / gemini_unknown / chat_legacy_function:
  action=1 complete=true original=true fault=nil
claude_document: action=0 complete=false fault=unsupported_input
claude_nested_text: action=1 complete=true original=false
buffered SSE rollback: action=3 partial=true exact=false restored=true
second Mask: invalid_state; verified_after_second=true
split keep-alive: 5 rounds/4s with idle=1s, no Abort
partial stream: response_findings=0 partial=true
callback cancellation: context=canceled action=1 fault=nil
single-Push rollback: action=3 exact=false contains_restored=true
```

`1=ForwardProtected` для request, `3=PassUpstream` для response. Исходники, ветка и коммит автора сохранены без изменений; единственный файл в репозитории от рецензии — этот отчёт.
