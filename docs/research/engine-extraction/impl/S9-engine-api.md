# S9. Реализация публичного API движка (W2)

Дата: 2026-11-30. Ветка `andreeyka/s9-engine-api` от `56ea3d2` (интеграционная ветка после S6 и S7). Исполнитель — Claude.

## Итог

Заглушки `engine/*.go` заменены настоящим движком поверх ядра `engine/<pkg>`. Работают:
- политика и движок: `Compile`, `DefaultBudget`, `New`, `Reload`, `Status`, `Close`;
- обмен: `Begin`, `BindBackend`, `BindAttempt` (новый), `Mask`, `Body`, `Digest`, `Verify`, `Restore`, `Finish`;
- поток: `StartStream`, `Push`, `Stream.Finish` с Hold, Deliver, PassUpstream и Abort;
- события, история (`MemoryStore`) и `Evaluate` (пять операций).

Все 60 сценариев проверки соответствия — исполняемые тесты, ни одного `Skip`. К ним добавлены fuzz разрезов потока и прогон `-race`. Надбавка публичного API над прямым maskcore — в пределах шума, ниже 5 % (раздел «Скорость»).

Нормативное описание решений — в [docs/engine/contract.md](../../../engine/contract.md), раздел «Реализация S9: решения и уточнения».

## Что сделано

### 1. Политика и движок (`engine/policy.go`, `engine/fault.go`)

- `Compile` строит неизменяемую `Policy` через `ruleset.Compile`. В неё входят Mode, Style, Failure, Budget и Capture.
- Ревизия покрывает правила и все настройки: настройки передаются в `ruleset.Input.Bound`.
- `PolicySpec.Builtins == nil` означает встроенный каталог `engine/rules`. Без этого плагин S7, который `Builtins` не задаёт, получал бы пустой каталог.
- Бюджет проверяется целиком, все ошибки сразу, с типизированной диагностикой (`Field: budget.<имя>`). Ошибки каталога переводятся в `Diagnostic{Code, Rule, Field, File, Detail, Message}` по той же схеме, что `rulesmgr.Describe`.
- `Engine`:
  - политика хранится в `atomic.Pointer`; `Begin` закрепляет её в обмене;
  - кеш (`maskcore.Cache`) живёт в движке;
  - `Close` идемпотентен;
  - `New` и `Reload` проверяют, что зависимости обслуживают политику: mask без Keys и AuditRequired без Events отклоняются.
- Коды отказа — стабильные константы `Code*` и `Stage*`. Ошибки зависимостей наружу не попадают.

### 2. Обмен (`engine/exchange.go`, `engine/stream.go`, `engine/requestmeta.go`)

- **Begin** проверяет Tenant/Client, формат, операцию и EndpointID, затем получает ключ (ровно 32 байта, только в mask-режиме).
- **Mask** выполняется один раз и под внутренним mutex. Порядок шагов:
  1. сверка Format и Operation, затем MaxBodyBytes — до любых аллокаций;
  2. MaskTimeout;
  3. чтение `stream`, `previous_response_id`, `store` и `thread` однопроходным сканером, без `json.Unmarshal` всего тела;
  4. проверка восстановимости потока;
  5. загрузка родителя: нужны State и Backend, нужен живой снимок, иначе отказ;
  6. `maskcore.Turn.Mask`, затем observe-проход со своим бюджетом;
  7. Coverage и Timing;
  8. событие `request`.

  Результат — `ForwardProtected` или `ForwardObserved` (только ObserveMode), либо Reject.
- **Body, Digest, Verify.** Body и Digest — отсоединённая копия и SHA-256 результата. Verify сверяет формат, операцию и digest (`subtle.ConstantTimeCompare`) и никогда не маскирует повторно.
- **Restore** работает с JSON-телом, а буферизованный SSE восстанавливает как поток. Non-2xx и чужой media type отдаются как PassUpstream; ошибка разбора — PassUpstream с `restore_failed`; отмена — Abort. count_tokens, redact и observe отдаются без изменений.
- **Поток** работает поверх `protocol.WireStream` в push-режиме (изменение ядра описано ниже).
  - JSONDocument: одно JSON-событие на Push.
  - RawSSE: произвольные разрезы.
  - Auto решает по первому значащему байту.
  - Hold — когда нет вывода. При откате выдаются точные удержанные байты апстрима, Fault сообщается один раз, дальше идёт pass-through.
  - idle-таймаут: keep-alive его не продлевает.
  - Finish: CleanEOF, UpstreamFailure (сброс удержанного, без синтеза конца), ClientCanceled и DeadlineExceeded (Abort). Повтор не выдаёт кадров.
- **Finish** идемпотентен. История публикуется только для доставленного, полного и не частичного ответа с ID, при State, Backend и mask-режиме. При `store:false` с родителем вызывается Renew. Затем идёт событие `finish`; пары и тело освобождаются. Незакрытый поток закрывается без вывода.
- **BindBackend** — по контракту, другой backend даёт терминальный `backend_mismatch`. **BindAttempt** — новый метод (пробел 2).

### 3. События (`engine/events.go`)

Три вида событий: `request`, `response` и `finish`. Каждое — кумулятивный снимок обмена.

- Находки запроса (`q<n>`), observe (`o<n>`) и ответа (`r<n>`) обрезаются по MaxFindings. Значения попадают в событие только при CaptureOriginals вместе с IncludeFindingValues.
- Fingerprinter вызывается один раз на находку, до удаления оригинала. Результат хранится в обмене. Ошибки и пустые ответы дают `FingerprintKnown=false`.
- Shadowed, полные счётчики (добавлен `ResponseFindings`) и Timing:
  - Processing — весь Mask, включая fingerprint;
  - Mask и Observe — фазы;
  - Cache и CacheHit — по новому `maskcore.CacheUse`;
  - nil означает «неизвестно».
- Четыре тела capture ограничиваются до передачи в sink:
  - totals до усечения;
  - known zero отличается от непосещённой стадии;
  - Redacted хранит тело только после all-member проверки `maskcore.Reveals`, вердикт кешируется по стадии.
- ConfirmedThrough и фильтр подтверждённых восстановлений работают только при `WrittenBytesKnown`.
- AuditRequired: ошибка sink даёт Reject, Abort или `Done=false`.

### 4. История (`engine/state.go`)

`NewMemoryStore` работает над `state.MemoryHistory`, Scope отображается целиком. Семантика, общая для S10, записана в контракт («История: TTL цепочки, Prune, отсоединённые копии, Renew»):
- TTL у цепочки;
- Prune удаляет истёкшие цепочки;
- Exchange держит отсоединённую копию;
- Renew восстанавливает предка после истечения срока.

Перевод `StateSnapshot` в ядро и обратно идёт через новые `state.Entries` и `state.PairsFromEntries`. Они проверяют уникальность маркеров, согласованность групп alias и provenance группы.

### 5. Evaluate (`engine/evaluate.go`)

| Операция | Как | Замена в консоли |
|---|---|---|
| Replay | walker ядра по Document, обе политики, IncludeObserve — observer обеих (Observed/CoveredBy), бюджет политики на каждую сторону | `inspector.compareReplay` |
| Examples, Cases | Document или FieldSample, фильтр RuleID, Matched/Passed | — (раньше только `ruleset.RunExamples`) |
| Examples, Hit | перенос `hitSnippet`/`compoundExample`/`matchingContext`/`fallbackExample`; соседние находки берутся детектором, а не из журнала | `inspector.hitSnippet` |
| Draft | current и draft/alone (alone = Compile с собственным Builtins) по корпусу | `ruleDraft` (sample) и `ruleBacktest` (документы) |
| PrivateCopy | `maskcore.Reveals` по всем членам JSON, issued aliases из Snapshot исключены, ошибка — отказ | `privateCopy` журнала |
| Editor | DecodeRule, компиляция в одиночку, examples с исключениями политики; ExpandedPattern, CaptureNames, все реестры | `ruleSchema`, `captureNames`, `ruleDraft` (валидация) |

FieldSample поддерживает оба режима. Contextual работает с бюджетом политики и буквальным контекстом, SelectorOnly — через `DetectSample`.

### 6. Три пробела контракта

| Пробел | Решение |
|---|---|
| Значения бюджета по умолчанию | `engine.DefaultBudget()` — единый источник. Счётчики работы берутся из `domain.DefaultWorkPolicy()` (калибровка S1), лимиты тела и потока заданы здесь. «Ноль = по умолчанию» не вводится: Compile отклоняет неполный бюджет, хост берёт `DefaultBudget()` и переопределяет поля |
| AttemptID после Begin | `Exchange.BindAttempt(ctx, id)`: привязка один раз; повтор — no-op; другой ID — `attempt_mismatch` без порчи обмена; события после привязки несут ID |
| Реестр EndpointID | EndpointID принадлежит пространству имён `scope.endpoints`. Хост с таблицей маршрутов передаёт её ID, хост без таблицы — `engine.DefaultEndpoint(format, op, streaming)`. Это ID встроенной таблицы прокси, плюс `compatible`. Движок только передаёт ID правилам со scope и в ключ кеша |

### 7. Проверка соответствия

`engine/conformance_test.go`: 60 сценариев, каждый — отдельная функция, а таблица проверяет число 60. Помощники лежат в `engine/helpers_test.go`.

- `marker_split_every_byte` прогоняет каждую позицию разреза (LF и CRLF, кириллица, `\"`, `\t`, ✓) и вариант по одному байту.
- `concurrent_engine` гоняет Begin/Reload/Status/Evaluate/Close параллельно и шесть горутин на одном обмене; Mask проходит ровно один раз.

`engine/stream_fuzz_test.go` — `FuzzStreamCuts`. Поток режется на куски по 1–17 байт в варианте LF, CRLF, CR или `data:` без пробела. В потоке маркер целиком в одном кадре и маркер, разрезанный между двумя SSE-кадрами, UTF-8 и JSON-экранирование. Проверяется, что восстановленный текст полосы не зависит от разрезов.

### 8. Скорость

`engine/bench_test.go` — `BenchmarkMaskingCorpus` с подтестами `api/…` и `core/…`:
- `api`: Begin, Mask, Finish публичного API без sink и без кеша;
- `core`: `maskcore.Turn.Mask` и `ObserveRules` с тем же Engine, бюджетом и телом.

Корпус — побайтная копия `internal/guard/corpus_test.go` (`engine/corpus_test.go`).

Машина общая: 4 CPU, load average 5–7 (параллельно работают другие исполнители). Прогоны чередовались (api, core, api, core…), каждый — отдельный процесс, `-benchtime 5x`. Сырые строки лежат в `/home/user/llmguard-research/s9-bench/` (`raw.txt`, `summary2.txt`).

Серия 1 (6 прогонов, медианы):

| Корпус | api | core | Δ | B/op api / core | allocs api / core |
|---|---:|---:|---:|---:|---:|
| code 100 KiB | 48.3 мс | 44.1 мс | +9.5 % | 2.61 / 2.52 MB | 12 881 / 12 973 |
| code 1600 KiB | 655.4 мс | 647.2 мс | +1.3 % | 41.0 / 39.1 MB | 195 845 / 195 960 |
| logs 100 KiB | 94.6 мс | 107.0 мс | −11.5 % | 11.8 / 11.5 MB | 76 891 / 76 779 |
| logs 1600 KiB | 1603.8 мс | 1511.2 мс | +6.1 % | 201.2 / 198.2 MB | 1 222 802 / 1 222 667 |

Серия 2 (8 прогонов): code 100 KiB — медиана +0.8 %, минимум −1.5 %; logs 100 KiB — +4.0 % / +6.1 %; logs 1600 KiB — +5.0 % / +4.1 %.

Разброс между сериями (от −11.5 % до +9.5 % на одних и тех же входах) — это шум нагрузки, а не надбавка API. Чтобы не опираться на шум, надбавку измерил двумя способами, которые от нагрузки не зависят:

1. **`BenchmarkExchangeOverhead`.** Изолированно измерена вся детерминированная работа, которую API добавляет к ядру: скан метаданных, копия тела, SHA-256, вторая копия для результата, сравнение. Результат: 0.22 мс на 100 KiB (≈0.5 % от 44 мс маскирования кода и ≈0.25 % от логов) и 4.1 мс на 1.6 MiB (≈0.6 % кода, ≈0.3 % логов).
2. **CPU-профиль** `api/logs/1600KiB`. `engine.(*Exchange).mask` занимает 5.76 с, `maskcore.(*Turn).Mask` внутри него — 5.72 с, остальное — ядро (detect). Собственная доля API — 0.7 % CPU. SHA-256 — 1 %, но эти 1 % входят в разницу 5.76 − 5.72.

Аллокации совпадают (±0.1 %), памяти на операцию больше на 2–3 MB. Это две копии тела: внутренняя и отдаваемая вызывающему, как требует «returned data is detached». Вывод: надбавка API — около 1 %, требование «не больше 5 %» выполнено. На 100 KiB кода прогоны S1 и S6 давали 42–47 мс, на 1.6 MiB логов — 1.43–1.48 с; движок через API укладывается в тот же диапазон.

## Изменения ядра (каждое меняет или открывает поведение)

| Пакет | Изменение | Почему |
|---|---|---|
| `protocol/wire_stream.go` | Push-режим `NewPushStream`, `Feed`, `End`, `Take`; вывод — список целых кадров вместо `bytes.Buffer`; `StreamOptions{MaxPendingBytes, MaxPendingFrames, Bare, JSONOutput}`; `PassThrough`, `Cause`, `Pending`, `Restored`, `Truncated`, `Terminal`, `Frames`. `Read` остался для прокси и работает поверх того же механизма | Контракт Push/Finish/`Output [][]byte`; лимит кадров был константой |
| `protocol/wire_stream.go` | **Поведение:** при чистом EOF с незакрытой полосой, которая ждёт продолжения маркера или JSON-аргумента, поток откатывается на точные удержанные байты. Раньше удержанные кадры сбрасывались через restore, и незавершённый маркер уходил как есть, а JSON-аргумент давал откат | Сценарий `finish_incomplete_marker`. Прокси получает то же; секреты не раскрываются |
| `protocol/stream_sse.go` | `parseBareEvent` — одно JSON-событие без SSE-обёртки | Framing JSONDocument (CPA chat и gemini) |
| `protocol/request.go` | **Поведение:** неизвестный тип части содержимого — отказ walker (`invalid_input`). Исключение — именованный реестр медиа-частей `mediaParts` (`image_url`, `image`, `input_image`, `input_audio`, `input_file`, `file`, `redacted_thinking`). Часть `refusal` теперь читается | Раньше такие части пропускались молча, их текст уходил к провайдеру непрочитанным при Coverage=Complete. Это утечка, которую закрывает сценарий `coverage_unknown_fields`. Claude `document` (с текстовым `source`) теперь отказывает |
| `protocol/field.go` | `Field.PartSpans()` | `EvaluationField.SourceParts` для числовых структур |
| `maskcore` | `Turn.Fields` (вместе с полями фрагментов из кеша, `fragmentRecord.fields`); `CacheUse` (lookups, hits, время) в `cacheBatch` | Coverage.FieldsVisited, Timing.Cache/CacheHit |
| `maskcore/private_copy.go` | `Reveals(...) (bool, error)`; `RevealsNothing` — обёртка над ним, `ErrRevealLimit` | PrivateCopy: ошибка не должна выглядеть как «чисто» |
| `state/pairs.go` | `Entry`, `Pairs.Entries`, `PairsFromEntries`, `SameMappings`, `Len` | Типизированный StateSnapshot ↔ Pairs |
| `catalog/registry.go` | `Checks()` с группами, `Boundaries()`, `Specificities()`, `RegexFlags()`, `KeywordBoundaries()` | Реестры редактора. Раньше список checks жил только в консоли (`inspector.allChecks`) |

`detect` и `matcher` не тронуты (их правит S1).

## Ломающие изменения и миграция

1. `engine.NewMemoryStore` возвращает `(*MemoryStore, error)` вместо `(StateStore, error)`. `*MemoryStore` реализует StateStore. Хост периодически вызывает `Prune()`.
2. Плагин и любой хост должны передавать полный бюджет. Конфигурация без бюджета даёт отказ `Compile` (`invalid_policy`), то есть отказ во всём трафике. Миграция: начать с `engine.DefaultBudget()`.
3. Walker отклоняет неизвестные типы частей содержимого. Прокси получит 422 `unsupported_or_mask_failed` или `invalid_input` там, где раньше текст уходил непрочитанным. Если появится новый медиа-тип без текста, его добавляют в реестр `protocol.mediaParts`.
4. `FailurePolicy.ObserveBestEffort=false` (нулевое значение) отклоняет запрос при сбое observe-правил. Прокси, чтобы сохранить поведение, задаёт `true`.
5. Поток с незавершённым маркером на чистом EOF отдаётся как точные байты апстрима (PassUpstream, Partial). Это касается и прокси.
6. EndpointID обязателен и проверяется по синтаксису. Шаблоны gin из S7 (`/v1beta/models/*action`) содержат `*` и отклоняются: S12 переходит на `engine.DefaultEndpoint`.
7. Удалён `engine/stub_test.go` (тест заглушек); его утверждения о нулевых значениях перенесены в сценарий `zero_and_unknown_actions`.

## Правки вне зоны

- `plugins/cliproxy/internal/guard/guard_test.go`, `TestStubEngineRefusesEverything`: ожидание `Fault == "not_implemented"` заменено на «любой Fault». Комментарий объясняет, что с конфигурацией по умолчанию (без бюджета) настоящий движок не компилирует политику. Смысл теста прежний: плагин зарегистрирован и всё отклоняет. Переписать его под рабочий движок — задача S12.

## Проверки

`GOCACHE=/home/user/llmguard-research/gocache-s9`, `GOTMPDIR=/home/user/llmguard-research/gotmp-s9`.

```
# корень (llm-guard), после последнего изменения ядра
$ gofmt -l cmd internal test          # пусто
$ go vet ./...                        # без замечаний (кроме cgo-предупреждений sqlite3)
$ go test ./...
ok cmd/llm-guard  ok internal/access  ok internal/acmeip  ok internal/alerts  ok internal/config
ok internal/endpoints  ok internal/gitleaks  ok internal/guard 15.8s  ok internal/inspector
ok internal/journal  ok internal/rulebundle  ok internal/rulehistory  ok internal/rulesmgr

# engine
$ gofmt -l .                          # пусто
$ go vet ./...                        # без замечаний
$ go test ./...
ok engine 9.3s  ok alias  ok catalog  ok detect  ok domain  ok geocoord  ok maskcore
ok placeholder  ok protocol  ok ruleset  ok state
$ go test -race ./ ./maskcore ./protocol ./state
ok engine 67.4s  ok maskcore 22.6s  ok protocol 1.5s  ok state 1.0s
$ go test -race -count=2 . ./state ./protocol          # отдельный прогон, тоже ok (engine 139.5s)
$ go test -run '^$' -fuzz FuzzStreamCuts -fuzztime 60s .
fuzz: elapsed: 1m15s, execs: 53294, new interesting: 63 — PASS

# plugins/cliproxy (после правки теста вне зоны)
$ gofmt -l . && go vet ./... && go test ./...          # ok abi, ok guard

# console (не менялся)
$ gofmt -l . && go vet ./... && go test ./...          # ok
```

Сводная выдача — `/home/user/llmguard-research/s9-bench/checks.txt`.

## Не сделано

- **Перевод прокси и консоли на API** — потоки S11 и S8. Прокси по-прежнему ходит в ядро напрямую. Значения по умолчанию в `internal/config` пока дублируют `DefaultBudget` до S11.
- **Цельный Responses item-реестр.** Отказ на неизвестный тип введён для частей содержимого (content parts). Верхнеуровневые элементы Responses `input` с неизвестным `type` walker по-прежнему пропускает, если у них нет `content`/`parts`. Это тот же класс пробела; его стоит закрыть отдельным шагом вместе с фикстурами провайдеров (вопрос 2).
- **SelectorOnlySample и бюджет политики.** `DetectSample` берёт потолки `DefaultWorkLimits`, а не бюджет политики: правка detect отложена из-за параллельной работы S1. Отклонение описано в контракте.
- **`docs/console/engine-boundary.md`** не обновлён: это зона консоли. Для S8 нужные изменения — в разделе контракта «Реализация S9».

## Открытые вопросы

1. **Шаблоны EndpointID у плагина.** Реестр движка повторяет встроенную таблицу прокси. Нужно ли плагину различать ещё и пути CPA (например, отдельный ID для `/v1/messages/count_tokens`)? Сейчас count_tokens получает `compatible`, как в прокси.
2. **Неизвестные элементы Responses `input`** (см. «Не сделано»). Закрывать ли их сразу отказом (возможна поломка клиентов с новыми типами элементов) или с реестром известных элементов без текста?
3. **ObserveBestEffort по умолчанию.** Нулевое значение строже прежнего поведения прокси: сбой observe-правила отклоняет запрос. Оставить строгий ноль (fail-closed) или инвертировать поле (`ObserveStrict`)?
4. **Копия генератора корпусов** в `engine/corpus_test.go` (вопрос 2 из S6). Когда прокси перейдёт на API (S11), копию в `internal/guard` можно удалить. Нужно ли до этого общее место?
