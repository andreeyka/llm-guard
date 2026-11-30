# S8: рецензия реализации консоли (Codex)

Проверен **783ff1450d3447182bc33b278f359b2e3578bb78**, база S8 — `56ea3d2`.
Дата: 2026-11-30. Текущее слияние автора **не включено** в эту рецензию.
Все `file:line` ниже относятся к 783ff14. Код и коммиты автора не менялись.
Для воспроизводимости использован отдельный `git archive` в
`/home/user/llmguard-research/s8-review-783ff14`.

**Итог: 2 блокера, 10 важных замечаний, 2 мелких.** Перенос legacy-консоли
в целом сохранён, базовые тесты проходят. Однако модель L в сборке прокси
остаётся без авторизации на loopback, а privacy нового service layer допускает
раскрытие observe-оригиналов без reveal. Считать реализацию S3 законченной пока
нельзя. Ожидаемое отсутствие рабочего Evaluate до S9 само по себе не замечание.

## Таблица находок

| ID / важность | file:line | Суть | Предложение |
|---|---|---|---|
| B1 — **блокер** | `cmd/llm-guard/console.go:58`; `cmd/llm-guard/public.go:37` | `pub == nil` возвращает голый `portal`; `loadPublic` возвращает nil в local mode. Поэтому локальная консоль с журналом доступна без credential, несмотря на обязательную авторизацию L даже на loopback. Сам `RequireKey` корректен, но в этом deployment вообще не вызывается. Отчёт автора также показывает anonymous status с `console_auth:false`. | Отделить console credential от public/TLS mode и всегда оборачивать listener L авторизацией; отсутствие ключа должно явно останавливать запуск/доступ, а не открывать журнал. Добавить тест именно сборки local proxy, а не только вызова RequireKey в изоляции. |
| B2 — **блокер** | `console/inspector/service_journal.go:28`; `internal/guard/audit.go:195`; `internal/guard/addon.go:303` | `maskedView` считает любой полный `masked/redacted/clean` безопасным без reveal. При originals=true сохраняется настоящий protected request без privateCopy; observe-правила не заменяют свои значения, и статус masked/clean не удостоверяет их отсутствие. `Body` и `Conversation` возвращают эти оригиналы read-пользователю. `ObserveSkipped` также не учитывается. Воспроизведено: read+edit без reveal получает `{"email":"<EMAIL_1>","observed":"123-45-6789"}`. | Хранить доказанный redacted/private-copy capture отдельно от raw protected request либо требовать reveal для последнего. Решение о безопасном read-view должно опираться на проверку движка, включая observe, полноту и capture policy, а не имя статуса или список отдельных типов секретов. Добавить mixed enforce+observe и observe-skipped negative tests для Body/Conversation. |
| I1 — **важно, несовместимость с S15** | `console/rulesmgr/manager.go:29`; `console/inspector/editor.go:101`; `console/journal/record.go:6`; `console/rulehistory/store.go:20` | Console всё ещё зависит от закрываемых `engine/catalog`, `domain`, `detect`, `ruleset`. В production Go-файлах: catalog — 19 файлов, domain — 16, detect — 2, ruleset — 1 (файлы пересекаются). После перемещения под engine/internal это не соберётся. Кроме того, Schema продолжает использовать hardcoded checks/boundaries и detect.Macros, Templates/Layouts пусты: слияние S9 само эти места не переключит на editor API. | Перевести snapshots/compile/introspection/editor на публичный engine API; DTO хранения определить у console, без domain/catalog. Если публичному API не хватает control-операции — перечислить точные недостающие операции архитектору сейчас. `engine/rules` с embedded YAML — отдельное предусмотренное планом исключение, его не считаю нарушением. |
| I2 — **важно** | `console/inspector/service_transport.go:47`, `:120`; `console/transport.go:118`, `:126`; `console/rules.go:241`; `console/observability.go:129` | Объявленные точные PUT `rule-action?rule=email` и `rule-verdicts?rule=email` всегда дают invalid/unknown query parameter `rule`: ActionsRequest имеет `rules`, а VerdictRequest — вложенное `verdict.rule`; reflect decoder ищет только верхнеуровневые/anonymous поля. Это подтверждено через Services.Call. Одиночный action не преобразуется в список длины 1, как требует S3. | Добавить явные wire-adapters для этих двух операций: query.rule → Rules[0] или Verdict.Rule с проверкой конфликтов с body. Проверять соответствие DTO/query не только для GET; покрыть все mutation routes manifest. |
| I3 — **важно** | `console/inspector/service_rules.go:612`; `console/rulesmgr/manager.go:372`; `console/inspector/service_obs.go:186` | CAS у Reload и SetVerdict — отдельная проверка snapshot до операции. `ReloadBy` берёт mutex уже после проверки и не получает expected_revision; SetVerdict пишет другой store после проверки. Между сравнением и применением конкурентный запрос может сменить ревизию, а операция всё равно завершится успехом. Заявление «CAS всех мутаций под замком» неверно для этих веток. | Добавить транзакционную control-операцию compare-and-apply с expected_revision для reload и согласованный atomic guard для verdict. Возвращать ревизию реально выполненной операции, а не поздний независимый Snapshot. Нужен concurrency test с барьером между чтением и применением. |
| I4 — **важно** | `console/inspector/service_obs.go:50`; `console/inspector/handlers.go:276`; `console/inspector/service_rules.go:109` | `auditOf` объявляет Actor с префиксом L:/M:/S: проверенным principal. Но тот же Actor заполняется произвольным legacy-заголовком X-LLM-Guard-Actor, в том числе для уже записанной истории. Клиент может прислать `L:forged-admin`, и новый History/Audit покажет Provider=L, Subject=forged-admin вместо untrusted label. Воспроизведено на реальном history store. | Хранить verified provider/subject отдельно от пользовательского label, с явной версией/признаком доверенной записи. Старые actor-строки никогда не повышать до authenticated identity по текстовому префиксу. |
| I5 — **важно** | `console/inspector/service.go:134`; `console/inspector/service_rules.go:112`, `:825`; `console/rulehistory/store.go:61` | AuditID в ChangeResult — случайная строка, нигде не записанная; Audit возвращает ID из seq и пустую Operation. Reveal, отказанные изменения и verdict не имеют полноценной записи аудита, `operation` filter отвергается. Это описано автором, но остаётся невыполненной частью S3, а не задачей UI S13. Нельзя проследить ответ мутации до записи аудита. | Ввести запись audit operation с тем же ID, verified principal, outcome, reason/label и correlation; использовать её и для denied/reveal/verdict. Не возвращать фиктивный AuditID. Фильтровать operation/subject на уровне запроса хранилища. |
| I6 — **важно** | `console/journal/sink.go:67`, `:107`; `console/inspector/service_journal.go:95` | Translate необратимо теряет доступные поля engine.Event: RequestID/AttemptID, Coverage (кроме ObserveSkipped), Mask/Observe/Cache timing и CacheHit, totals трёх остальных bodies, SourceRevision/FingerprintKeyID, ShadowedTruncated и сведения о подтверждении доставки. Особенно опасно: Coverage.Complete=false + FieldsVisited>0 даёт ненулевой RequestFindings, после чего service синтезирует Complete=true при Partial=false. Воспроизведено. Это может влиять и на privacy B2; отсутствие полей в старой схеме не повод терять данные нового контракта. | Расширить Record/store/DTO conversion с сохранением unknown/known и точной completeness; не восстанавливать coverage из наличия счётчика. Добавить round-trip Event → Sink/store → Services с неполной coverage, attempt ID, timing, totals, source revision и truncation flags. Для namespace fingerprints нужно также согласованное поле DTO S3. |
| I7 — **важно, часть пробела уже в S3 DTO** | `console/inspector/service_rules.go:722`; `console/rules.go:269`; `console/inspector/packs.go:68` | Новый PackPreview отдаёт только added/removed/changed и actions; теряет Fields, ExceptionsChanged, requested flows и replay before/after/observe, которые имеются в legacy packPreview. JournalHits остаётся нулём. Через текущий transport-neutral контракт S13 не сможет восстановить прежнюю функцию проверки пака, даже после реализации Evaluate в S9. | Расширить PackPreviewRequest/Result контрактными полями diff/replay/availability и использовать общий preview/replay result в обоих transport adapters. Здесь нужна поправка S3 DTO, не только перенос интерфейса S13. Пока Evaluate отсутствует, явно unavailable для replay, но catalog/exception diff сохранить. |
| I8 — **важно** | `console/inspector/service_rules.go:217` | validate поглощает **любую** ошибку EvaluateEditor и возвращает nil error/Valid=true, если compile через старый Draft удался. После S9 deadline, budget/refused или внутренняя ошибка editor всё так же будут выглядеть как успешная валидация без полной диагностики. Это противоречит требованию не превращать отказ Evaluate в успех. | Если временный fallback нужен до S9, ограничить его явным not_implemented и помечать отсутствие editor-оценки; остальные ошибки передавать в Problem/ошибку. Проверить Accepted=false, Fault и deadline fake-evaluator'ом независимо от готовности S9. |
| I9 — **важно** | `console/evaluation/evaluationtest/evaluationtest.go:22`; удаление в `console/inspector/examples_test.go` относительно eef83ca | Helper делает Skip при **любой** ошибке Compile/New. После S9 regression в builtins, зависимостях/Keys или compile оставит suite зелёным вместо падения. Дополнительно удалены два TestCompoundSnippet* без переноса эквивалентных случаев в engine conformance; это именно проверки required context и нераскрытия соседней находки. | Skip только для подтверждённого not_implemented, все остальные ошибки Fatal; после S9 убрать временный skip. До удаления закрыть обе проверки через публичный EvaluateExamples.Hit (в console или S9 conformance с конкретным тестом/коммитом). |
| I10 — **важно** | `console/inspector/service_rules.go:255`, `:326`, `:403`; `console/inspector/replay.go:44` | Положительные EvaluationLimits.MaxBytes/MaxFindings только проверяются на неотрицательность и далее не используются: Evaluate получает фиксированный replayCapture. Validate вообще не применяет TimeoutMS/собственный deadline. Поэтому caller не может уменьшить разрешённые объёмы, как обещает контракт; отдельной квоты параллельности backtest тоже нет. | Применять min(request, server ceiling) до анализа/захвата и к результату, задавать deadline всем evaluation операциям, добавить bounded concurrency для replay. Когда параметр нельзя соблюсти, возвращать явную ошибку, а не молча игнорировать. |
| M1 — **мелочь** | `console/inspector/service_transport.go:114` | Decoder.More проверяет следующий элемент массива/объекта, а не EOF. JSON body с лишней закрывающей `}` проходит strict decode и исполняет мутацию; воспроизведено через Call. | После первого Decode выполнить второй Decode и требовать io.EOF; добавить trailing garbage/closing-delimiter cases. |
| M2 — **мелочь** | `console/inspector/service_rules.go:81`; `console/inspector/service_obs.go:249` | revision() возвращает пустую строку при read-only wiring без RuleControl, даже если reader.WithCatalog и RuleStatus знают активную ревизию. Catalog/Health получают пустой revision в штатном read-only deployment. | Читать revision из отдельного read-only snapshot/status provider, не связывать доступность metadata с разрешением на запись. |

## Паритет и перенос: что подтверждено

1. Автоматическая сверка деклараций маршрутов старого server.go из `56ea3d2`
   и нового server.go: **36 API method/path пар совпали без пропусков**, плюс
   POST/DELETE session дают все **38**. Условное включение control/history/
   analytics/alerts сохранено. Это проверка регистрации, не доказательство всех
   пользовательских сценариев; проблемы нового wire I2/I7 проверены отдельно.
2. Старые handlers журнала, тел, conversation, analytics, exceptions и promote
   почти не менялись, кроме импортов/wiring. Новые Services не просто сериализуют
   ответы старых handlers: местами есть отдельные реализации, поэтому паритет
   legacy suite не доказывает паритет Services (пример — pack preview).
3. BasePath/AssetBasePath передаются через escaped JSON meta bootstrap, ссылки
   index относительные, JS использует api(path). Exact assets имеют отдельные
   регистрации; index по /index.html и неизвестные файлы дают 404, fallback SPA
   отсутствует. CSP listener L сохраняет script/style self, frame-ancestors none,
   object/base/form запреты; credential в bootstrap не появляется. M/S framing
   policy и перевод UI на новый wire остаются явно за S13.
4. RequireKey не имеет loopback exemption, cookie Secure/HttpOnly/SameSiteStrict,
   default TTL 30 дней, LocalTTL настраивается через SessionPolicy. Однако это
   не исправляет B1: proxy local wiring обходит middleware. Reveal/scopes нового
   wire проверяются, оригинальные тела и hit.Original обычно скрываются; B2 —
   конкретный обход через protected body, а не отсутствие всей privacy модели.
5. Прямой journal.EventSink существует, Translate единственный конвертер event
   в record, Writer применяет storage privacy/лимиты/очередь. guard.Audited
   по-прежнему захватывает тела и собирает Event из Turn, но отдельного нового
   детектора/алгоритма masking не вводит: вызывает прежний RevealsNothing.
   Это оправданный временный host adapter до S11. I6 относится к потере данных
   после EventSink, которую S11 сам по себе не устранит.
6. Коммит `eef83ca` действительно чистый rename: **86 файлов, 0 insertions,
   0 deletions**. Сравнены имена 120 прежних тестов семи переносимых пакетов:
   два TestCompoundSnippet* удалены (I9); TestRequestSizeStatsAcrossJournalVersions
   заменён TestRequestSizeStats, а старый auto-reset журнала теперь отдельно
   проверяется TestOpenRefusesForeignLayoutWithoutDroppingHistory. Остальные
   прежние именованные тесты обнаружены после переноса.
7. Правки вне зоны оправданы механикой разрезания зависимостей: config aliases
   стали consumer-owned типами alerts/rulebundle, YAML формат сохраняется;
   endpoints — каталог выбора маршрута хоста, нужен и rulesmgr для общего
   snapshot/revision, и guard для Match. Размещение в console не идеально для
   будущего независимого host package, но новой логики маршрутизации здесь нет.
   В addon.go реально **четыре места присваивания** (Partial, bytes и две ветки
   findings), а не три строки; изменение только адресата полей, плюс импорты.
   Перенос endpoints допустим, его зависимость от domain входит в I1.

## Проверки и воспроизведения

Команды выполнялись в архивном снимке 783ff14, не в изменяемой ветке автора.
Кеш/временные файлы на постоянном диске:

```sh
export GOCACHE=/home/user/llmguard-research/gocache-s8
export GOTMPDIR=/home/user/llmguard-research/gotmp-s8-review
cd /home/user/llmguard-research/s8-review-783ff14/console
gofmt -l .
go vet ./...
go test ./...
go test -json ./inspector
cd ..
go test ./cmd/llm-guard ./internal/guard ./internal/config
```

Gofmt пуст, vet exit 0. Все console packages прошли; inspector 14.888 s,
journal 0.613 s, rulesmgr 66.799 s. Root: cmd 9.271 s, guard 32.659 s,
config 0.024 s. Повторный inspector JSON-run использован для проверки skips:

- TestEditorDraftPreviewsSample
- TestEditorBacktestReplaysJournal
- TestEditorDraftInObserveMode
- TestEditorBacktestScope
- TestSnippetUsesVerifiedNestedFieldAndWireCoordinates
- TestPackPreviewEffectiveRulesAndJournal
- TestReplayToolArgumentFields

Эти **7 skipped**, а не успешно проверенные Evaluate-сценарии. Browser/CSP runtime,
Playwright, race и полный live proxy run в этой рецензии не выполнялись.

Отдельная программа вне репозитория
`/home/user/llmguard-research/s8-review-probe.go` вызывает экспортированные
Services, journal.Translate/store и rulehistory на синтетических данных:

```sh
cd /home/user/llmguard-research/s8-review-783ff14/console
go run /home/user/llmguard-research/s8-review-probe.go
```

Подтверждённый вывод (сокращён, время и случайные пути убраны):

```text
query rules.action => Code:invalid Message:unknown query parameter Field:rule
query verdicts.set => Code:invalid Message:unknown query parameter Field:rule
read-without-reveal => available=true text={"email":"<EMAIL_1>","observed":"123-45-6789"} err=<nil>
legacy supplied Actor => Subject:forged-admin Provider:L ... Outcome:applied
event coverage false => DTO complete=true err=<nil>
```

Данные probe синтетические; privacy-сценарий воспроизведён на service/store,
не выдаётся за новый live engine тест. Допустимость такого mixed observe capture
подтверждена кодом addon/audit (originals=true не запускает privateCopy).
Логи: `s8-review-tests.log`, `s8-review-vet.log`, `s8-review-root-tests.log`,
`s8-review-inspector.jsonl`, `s8-review-probe.log` в `/home/user/llmguard-research/`.

## Границы сдачи

Создан только этот файл рецензии в рабочей копии S8, без коммита. Реализацию,
контракт и merge автора не менял. Ожидаемая дельта слияния/S9 требует отдельной
проверки; она не считается исправляющей перечисленные проблемы автоматически.
