# S1. Горячее исправление утечки и скорости (W4a + W4b)

Дата: 2026-11-30. Ветка `andreeyka/s1-hotfix` от `29b8483`. Код остаётся в старой раскладке (`internal/*`), перенос в `engine/` — задача S6.

Коммиты:
- `443cf9d` fix(detect): measured accounting uses the fast matcher — быстрый matcher в measured и тест паритета находок, пока legacy ещё существует;
- `275db24` fix(guard)!: refuse instead of leaking, size-scaled work budget — всё остальное;
- коммит с этим отчётом.

## Что сделано

### 1. Отказ вместо утечки

- `on_unsupported` по умолчанию — `block` (`internal/config/config.go`, константы `UnsupportedBlock`/`UnsupportedPass` в `internal/config/work.go`).
- `Addon.unsupported` теперь закрыт по умолчанию: пропускает только явный `pass`; любое другое значение, включая пустую `Config{}` в тестах, даёт отказ (`internal/guard/decision.go`).
- `pass` всегда заметен:
  - при запуске `WARN on_unsupported: pass forwards every request that cannot be masked to the provider unmasked`;
  - на каждый такой запрос `WARN request forwarded unmasked reason=… on_unsupported=pass`;
  - в журнале, как и раньше, статус `passed` с причиной.

### 2. Лимиты от размера тела

- Новый тип `domain.ScalingLimit{Base, PerKiB, HardCap}`: `For(n) = min(HardCap, Base + PerKiB × ceil(n/1024))` с насыщением, проверено на `math.MaxInt` (`internal/domain/work_policy.go`).
- `domain.WorkPolicy` — конфигурация бюджета. `max_scan_bytes` и `max_candidates` — `ScalingLimit`, остальные счётчики абсолютные. `WorkPolicy.Limits(len(body))` вызывается в `Addon.Request` от размера **распакованного** тела. Тот же расчёт идёт в отдельный бюджет observe-прохода.
- `domain.WorkLimits` стал рабочей структурой без YAML-тегов. `DefaultWorkLimits()` = потолки политики по умолчанию: ими ограничены бюджеты без запроса (нулевой `WorkBudget` в консоли, `privateCopy`, replay инспектора).
- Схема конфигурации. Выбрал вариант «старые абсолютные ключи убрать с понятной ошибкой». Имена `max_scan_bytes`/`max_candidates` остались: они же — имена счётчиков в `BudgetFailure` и в логах. Значение теперь — отображение. `checkRemovedWork` (`internal/config/work.go`) до строгого разбора объясняет:
  - `work.accounting was removed: work is always measured; delete the key …`;
  - `work.max_candidates is now a size-scaled limit {base, per_kib, hard_cap}; the absolute number was removed …`.

  Трактовать старое число как потолок не стал: при новых единицах `max_scan_bytes` (физические байты вместо «длина × число правил») старое число как потолок означало бы другое ограничение под тем же именем.

Значения по умолчанию и запас:

```yaml
work:
  max_scan_bytes: {base: 4194304, per_kib: 49152, hard_cap: 268435456}
  max_candidates: {base: 8192, per_kib: 256, hard_cap: 524288}
  max_input_tokens: 4096
  max_new_text_bytes: 67108864
  max_item_hash_bytes: 67108864
  max_field_hash_bytes: 67108864
  max_occurrences: 262144
  max_output_bytes: 67108864
```

Калибровка — только в единицах measured, по замечанию координатора. Корпуса детерминированные (`internal/guard/corpus_test.go`), тело Claude Messages ходами по 8 KiB. Расход измерен на коде 2 MiB (тело 2 280 425 байт) и логах 2 MiB (2 151 375 байт), холодный путь `Addon.Request`. Хэш-счётчики — с включённым кешем.

| Счётчик | Правило лимита | Расход: код 2 MiB | Расход: логи 2 MiB | Лимит на этом теле | Запас |
|---|---|---:|---:|---:|---|
| `max_scan_bytes` | 4 MiB + 48 KiB/KiB, потолок 256 MiB | 18.4 M | 44.3 M | 113 M / 107 M | ×6.2 / ×2.4 |
| `max_candidates` | 8192 + 256/KiB, потолок 512 Ki | 17 071 | 189 412 | 524 288 (потолок) | ×31 / ×2.8 |
| `max_input_tokens` | абсолютный 4096 | 0 | 0 | 4096 | см. ниже |
| `max_new_text_bytes` | абсолютный 64 MiB | 2.10 M | 2.10 M | 67.1 M | ×32 |
| `max_item_hash_bytes` | абсолютный 64 MiB | 2.28 M (≈ тело) | 2.15 M | 67.1 M | ×29 |
| `max_field_hash_bytes` | абсолютный 64 MiB | ≤ 1.54 M (≈ текст) | ≤ 1.54 M | 67.1 M | ×43 |
| `max_occurrences` | абсолютный 256 Ki | 5 657 | 35 353 | 262 144 | ×46 / ×7.4 |
| `max_output_bytes` | абсолютный 64 MiB | 2.37 M | 2.38 M | 67.1 M | ×28 |

Темп расхода на KiB тела: код — около 8.3 KiB scan и 7.7–8.7 кандидатов; логи — около 21 KiB scan и 90 кандидатов.

Почему пять счётчиков абсолютные, хотя растут линейно:
- байтовые счётчики (`new_text`, `item_hash`, `field_hash`, `output`) по построению не превышают примерно одного размера распакованного тела. Распакованное тело ограничено `max_body_bytes` = 32 MiB, поэтому 64 MiB не срабатывают раньше `max_body_bytes` и ловят только многократную обработку;
- `max_occurrences`: 256 Ki покрывают около 15 MiB плотных логов;
- `max_input_tokens` считает маркеры и alias, **уже стоящие** во входе. В `mask` история приходит с восстановленными значениями (на корпусах 0). Повторная отправка 2 MiB истории в `redact` тоже дала 0: redact-маркеры не считаются входными токенами. Абсолютные 4096 оставлены.

Патологический вход ограничен потолком: 256 KiB коротких адресов `a@b.co ` дают около 288 кандидатов на KiB и получают отказ на заводских настройках. Это проверено и юнит-прогоном, и сквозным тестом.

Проверка в нагрузочном acceptance-тесте (`-tags 'acceptance loadtest'`) с заводскими лимитами:
- 10 MiB уникального текста — маскируется за 1.8 с; раньше был отказ;
- 32 MiB — маскируется за 5.7 с;
- `dense` 1 MiB — отказ, как и раньше.

### 3. Один режим учёта

- `internal/detect/scan.go`: после неполного anchor-плана вызывается `r.matcher.find`, а прочитанные байты (`s.examined`) списываются через `ChargeVerification`. Полный `FindAll` остаётся только для opaque-шаблонов.
- До удаления legacy (коммит `443cf9d`) тест `TestMeasuredAccountingFindsWhatLegacyFinds` сравнил множества `rule|type|span|observed` на одном корпусе 1.6 MiB:

  ```
  accounting_parity_test.go:58: code 1600 KiB: legacy=6641 measured=6641 only-legacy=0 only-measured=0
  accounting_parity_test.go:58: logs 1600 KiB: legacy=35161 measured=35161 only-legacy=0 only-measured=0
  --- PASS: TestMeasuredAccountingFindsWhatLegacyFinds (8.52s)
  ```

  Во втором коммите тест удалён вместе с legacy: сравнивать стало не с чем.
- Удалены `WorkLimits.Accounting`, `WorkBudget.Measured()`, `ChargeScans` (виртуальный legacy-счёт «длина × число правил»), legacy-ветки `Replay`/`Delta` и `outputOverflow`. Все счётчики проверяются всегда.
- `TestAnchorFallbackChargesWork` теперь строит настоящий `regexMatcher` (`compileMatcher`). Тест проверяет, что повтор после неполного окна списывает ровно `examined + 1` байт, сколько прочитал matcher, и возвращает то же, что `FindAll`.
- `TestAnchorLegacyBudgetParity` переименован в `TestAnchorBudgetParity`. Anchor-план читает меньше байт, чем обычный matcher, поэтому `ScanBytes` расходятся по замыслу. Находки, ошибки и прочие счётчики сравниваются, если ни одна сторона не упёрлась в `max_scan_bytes`: 13 сравнений из 24.

### 4. Observe за один проход

`Turn.ObserveRules` → `coverObserved` (`internal/guard/turn.go`):
- hits обходятся по возрастанию `Source.Start`;
- для каждого направления — свой курсор по applied-находкам, уже отсортированным по началу в `finishOccurrences`;
- находка, кончающаяся до начала текущего hit, отбрасывается навсегда.

Семантика прежняя: «первая в порядке среза находка того же направления, которая пересекается». Сложность — O(n log n + m·d) вместо O(n·m).

Эквивалентность проверяют два теста:
- `TestCoverObservedMatchesPairwise` — 3000 случайных наборов: перекрывающиеся и пустые span, равные начала, два направления, наполовину неотсортированные hits; сравнение со старым попарным циклом;
- `TestObserveRulesCoverageOnCorpus` — сравнение с попарным циклом на настоящем проходе по корпусам (код: 355 observed / 115 covered, логи: 1195 / 1016).

### 5. WebSocket

- `Addon.Requestheaders` распознаёт upgrade по токенам `Connection: upgrade` и `Upgrade: websocket`.
- Защищаемым считается то, что определяет реестр эндпоинтов: `policy.Endpoints.Match`. Upgrade к хостам вне реестра и к угаданным compatible-путям не перехватывается.
- Для зарегистрированного эндпоинта вызывается общий `unsupported(f, "websocket_unsupported")`:
  - при `block` — 422 `{"reason":"websocket_unsupported"}`, `third_party/go-mitmproxy` отвечает до `handleWSS`, и провайдер соединения не видит;
  - при `pass` — сессия проходит, `WARN` в лог.
- После upgrade у mitmproxy нет ни `Request`, ни `FlowFinished`. Поэтому `Audited.Requestheaders` закрывает запись журнала сразу: статус `passed`/`blocked`, причина, `Partial` для пропущенной сессии.

### 6. Тесты

Новые, в `internal/guard/`:

| Тест | Что проверяет |
|---|---|
| `TestBudgetRefusalNeverReachesProvider` | настоящий прокси (`proxy.NewProxy` + аддон), заводская конфигурация `{}`, провайдер — записывающий `httptest.Server`. Плотный ввод сверх бюджета: клиент получает 422 с `"reason":"work_budget_exceeded"`, провайдер — 0 запросов и 0 байт |
| `TestTwoMiBHistoriesMaskedByDefault` | через настоящий прокси 2 MiB кода и 2 MiB логов с канарейками (`canary.person@corp-example.com`, `sk-proj-…`) получают 200, провайдер получил маскированное тело без канареек. Пропускается при `-short` |
| `TestWebSocketUpgradeToEndpointRefused` | handshake через настоящий прокси: 422 `websocket_unsupported`, провайдер — 0 запросов |
| `TestWebSocketPassIsJournaled` | `pass`: upgrade не отвечается локально, журнал содержит `passed` + `websocket_unsupported` + `Partial`; upgrade к хосту вне реестра не перехватывается |
| `TestCoverObservedMatchesPairwise`, `TestObserveRulesCoverageOnCorpus` | см. п. 4 |
| `internal/domain`: `TestWorkLimits`, `TestScalingLimit`, `TestDefaultWorkPolicy` | насыщение, валидация, потолки нулевого бюджета |
| `internal/config`: `TestRemovedWorkKeys`, обновлённые `TestWorkConfigDefaultsAndOverrides`, `TestUnsupportedPolicy` | понятные ошибки на старые ключи, частичное переопределение, `block` по умолчанию |

Корпус генерируется детерминированно: PCG с фиксированным seed, `corpusText(kind, size)`, без `/tmp` и без чтения исходников репозитория.
- Код — Go-подобные файлы: импорты, типы, комментарии, строки, URL, hex-константы.
- Логи — access-логи с IP, строки сервисов с `client=IP:port`, `upstream=host:port`, `user=e-mail`, `key=value`, ошибки dial.

Корпус воспроизводит исходную утечку: на старом коде логи 100 KiB дают 9 197 кандидатов при лимите 8 192, код около 900 KiB упирается в `max_scan_bytes`.

### 7. Бенчмарк

`BenchmarkMaskingCorpus` (`internal/guard/performance_test.go`): заводская конфигурация, холодный кеш (кеш выключен), полный путь `Addon.Requestheaders` + `Addon.Request`, то есть Mask + observe.

```
go test ./internal/guard/ -run '^$' -bench BenchmarkMaskingCorpus -benchtime 5x -count 3
```

«До» — тот же бенчмарк в копии `29b8483` (`git archive` во временный каталог, после прогона удалён) с legacy-учётом и поднятыми лимитами: при заводских лимитах вход сверх бюджета ушёл бы немаскированным. Прогоны шли поочерёдно «до/после» по каждому случаю на одной машине (4 CPU). Load average был около 4: параллельно работали другие исполнители. В таблице медианы из трёх; сырые строки — в `/home/user/llmguard-research/s1-bench/s1-bench-interleaved.txt`.

| Вход | до: ns/op | после: ns/op | до: B/op | после: B/op | до: allocs/op | после: allocs/op |
|---|---:|---:|---:|---:|---:|---:|
| код 100 KiB | 42 396 154 | 47 156 198 | 2 562 228 | 2 601 049 | 12 893 | 13 007 |
| код 1.6 MiB | 756 873 496 | 702 722 745 | 40 888 462 | 40 962 651 | 196 190 | 196 394 |
| логи 100 KiB | 93 232 365 | 144 555 807* | 11 558 640 | 11 512 312 | 76 700 | 76 661 |
| логи 1.6 MiB | 3 812 633 555 | **1 478 978 288** | 199 787 182 | 200 331 516 | 1 222 477 | 1 223 181 |

\* Шум нагрузки. Отдельный прогон `-bench 'BenchmarkMaskingCorpus/logs/100KiB' -benchtime 10x -count 3` дал 92.6 / 90.5 / 93.8 мс, то есть паритет с «до».

Для справки, «до» в measured-учёте (тот же код, ещё без быстрого matcher): код 100 KiB — 134 мс, код 1.6 MiB — 2.19 с, логи 100 KiB — 211 мс, логи 1.6 MiB — 5.34 с. Новый единственный режим работает со скоростью legacy или быстрее.

Выводы:
- логи 1.6 MiB ускорились в 2.6 раза: квадратичный `CoveredBy` занимал около 2.3 с;
- на коде выигрыш небольшой, около 7 % на 1.6 MiB;
- память и аллокации не изменились;
- на 100 KiB разница в пределах шума.

### 8. Документация

- `docs/configuration.md`:
  - раздел «Если запрос не удалось обработать»: `block` по умолчанию, предупреждения `pass`, таблица причин, WebSocket;
  - новый раздел «Бюджет работы» вместо «Производительность длинных историй»: схема, формула, таблица счётчиков с запасом, калибровка, скорость, кеш;
  - подраздел «Миграция: бюджет и политика по умолчанию».
- `config.example.yaml`: `on_unsupported: block` и закомментированные значения `work` по умолчанию в новой схеме.
- `config.public.example.yaml`: явный `on_unsupported: block` с пометкой про `pass`.
- `README.md`: пункт «Если замаскировать нельзя».

## Ломающие изменения и миграционная заметка

1. **`on_unsupported` по умолчанию — `block`.** Раньше запрос сверх бюджета (около 70 KB логов или 850 KB кода) уходил провайдеру немаскированным с ответом 200. Прежнее поведение — только явным `on_unsupported: pass`; прокси предупреждает о каждом таком запросе.
2. **`work.accounting` удалён.** Учёт всегда физический (бывший `measured`) с быстрым matcher. Конфигурация с этим ключом не загружается и объясняет причину.
3. **`work.max_scan_bytes` и `work.max_candidates` — отображения `{base, per_kib, hard_cap}`.** Число не загружается и даёт понятную ошибку. Прежнее `N` соответствует `{base: N, per_kib: 0, hard_cap: N}`, но обычно ключ достаточно удалить. Единицы `max_scan_bytes` изменились: прочитанные байты вместо «длина × число правил».
4. **Счётчики `max_item_hash_bytes`, `max_field_hash_bytes`, `max_new_text_bytes`, `max_occurrences`, `max_output_bytes` действуют всегда** и имеют значения по умолчанию.
5. **WebSocket к зарегистрированным эндпоинтам** отклоняется (`websocket_unsupported`). Раньше любой не-POST молча проходил.
6. Для кода: удалены `domain.WorkLimits.Accounting`, `WorkBudget.Measured`, `WorkBudget.ChargeScans`, `domain.DefaultMaxScanBytes`, `domain.DefaultMaxCandidates`. `config.Config.Work` теперь `domain.WorkPolicy`. `domain.DefaultMaxTokens` оставлен: им же ограничено восстановление ответа в `payload`.

## Соответствие ключей контракту S2 (`engine/policy.go`, `BudgetPolicy`)

Сверено с веткой `andreeyka/s2-engine-contract`:

| Ключ конфигурации S1 (`work.*`) | Поле Go S1 (`domain.WorkPolicy`) | Поле S2 (`engine.BudgetPolicy`) | Замечание |
|---|---|---|---|
| `max_scan_bytes: {base, per_kib, hard_cap}` | `ScanBytes ScalingLimit` | `ScanBytes ScalingLimit` | S2: `uint64`, у меня `int`. Формула и насыщение совпадают; верификация входит в ScanBytes, как в S2 |
| `max_candidates: {…}` | `Candidates ScalingLimit` | `Candidates ScalingLimit` | то же |
| `max_input_tokens` | `Tokens` | `InputMarkers` | разные имена; S6/S9 стоит выбрать одно |
| `max_item_hash_bytes` | `ItemHashBytes` | `ItemHashBytes` | — |
| `max_field_hash_bytes` | `FieldHashBytes` | `FieldHashBytes` | — |
| `max_new_text_bytes` | `NewTextBytes` | `NewTextBytes` | — |
| `max_occurrences` | `Occurrences` | `Occurrences` | — |
| `max_output_bytes` | `OutputBytes` | `OutputBytes` | — |
| `max_body_bytes` (корень конфигурации) | `config.Config.MaxBodyBytes` | `MaxBodyBytes` | — |
| — | `protocol.maxHeldFrames = 8192` | `MaxPendingFrames` | раньше здесь ошибочно использовался `DefaultMaxCandidates` |
| `on_unsupported` | `config.Config.Unsupported` | `FailurePolicy` | — |

## Проверки

`GOCACHE`/`GOTMPDIR` на диске (`/home/user/llmguard-research/gocache-s1`, `gotmp-s1`), после последнего кодового коммита:

```
$ gofmt -l internal cmd test          # пусто
$ go vet ./...                        # без замечаний (только cgo-предупреждения sqlite)
$ go vet -tags 'acceptance loadtest' ./test/acceptance/   # без замечаний
$ go test ./... -count=1
ok  llm-guard/cmd/llm-guard        ok  llm-guard/internal/access   ok  llm-guard/internal/acmeip
ok  llm-guard/internal/alerts      ok  llm-guard/internal/alias    ok  llm-guard/internal/catalog
ok  llm-guard/internal/config      ok  llm-guard/internal/detect   ok  llm-guard/internal/domain
ok  llm-guard/internal/endpoints   ok  llm-guard/internal/geocoord ok  llm-guard/internal/gitleaks
ok  llm-guard/internal/guard 18.5s ok  llm-guard/internal/inspector ok llm-guard/internal/journal
ok  llm-guard/internal/placeholder ok  llm-guard/internal/protocol ok  llm-guard/internal/rulebundle
ok  llm-guard/internal/rulehistory ok  llm-guard/internal/rulesmgr ok  llm-guard/internal/state
$ go test -tags acceptance ./test/acceptance/ -skip TestMaskingLoadTLS -count=1
ok  llm-guard/test/acceptance 3.7s
$ LOAD_MIB=… LOAD_KIND=… LOAD_REV=… go test -tags 'acceptance loadtest' ./test/acceptance/ -run TestMaskingLoadTLS
  base/10/unique, base/32/unique, base/1/dense, published/1/dense, published-block/1/dense, base/1/unique — ok
```

## Правки вне зоны

- `internal/protocol/wire_stream.go`: удерживаемые SSE-кадры ограничивались `domain.DefaultMaxCandidates`, хотя к бюджету кандидатов они не относятся. Константа удалена; введена локальная `maxHeldFrames = 8192`, поведение то же.
- `test/acceptance/masking_limits_test.go`: профиль переведён на новую схему `work`, значения те же.
- `test/acceptance/masking_load_test.go`:
  - `rev=published` теперь явно включает `pass`, потому что опубликованный пример блокирует;
  - ожидания переписаны под масштабируемые заводские лимиты: unique до 32 MiB маскируется, а не отклоняется;
  - пропуск `pass` проверяется на `dense`.
- `internal/detect/azure_storage.go`, `internal/detect/quoted_base64.go`: только `gofmt`, порядок импортов. Они были неотформатированы ещё до S1.

## Что не сделано и открытые вопросы

1. **Observe-кэш (W4b)** не делался: после sweep observe на 1.6 MiB логов перестал доминировать. Дальше нужна работа над стоимостью правил (S14): около 70 % CPU уходит в NFA `regexp`.
2. **Списание scan после matcher.** `ChargeVerification(s.examined)` вызывается после `matcher.find`, а не до него. Одно поле может прочитать больше остатка бюджета; отказ всё равно наступает до использования результата. Внутренний предел `attempt` (`len(text)`) ограничивает перерасход одним полем. Если для движка нужен строгий предварительный контроль, это вопрос к S9.
3. **`max_input_tokens` / `InputMarkers` абсолютный.** Его стоит масштабировать, если появятся клиенты, которые хранят маркеры в истории (например, если восстановление ответа отключено). На текущих путях mask и redact расход 0.
4. **WebSocket только отклоняется.** Полное маскирование — S16. GET к зарегистрированным эндпоинтам без upgrade по-прежнему не инспектируется: тела запроса нет.
5. **Имена `Tokens` и `InputMarkers`** различаются между S1 и S2. Предлагаю в S6/S9 привести конфигурацию к `max_input_markers`, если владелец согласен на ещё одну смену ключа.
