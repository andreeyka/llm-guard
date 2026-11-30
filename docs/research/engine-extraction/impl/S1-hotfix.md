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
  max_scan_bytes: {base: 4194304, per_kib: 65536, hard_cap: 268435456}  # было 49152 до исправлений R2–R3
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
| `max_scan_bytes` | 4 MiB + 64 KiB/KiB, потолок 256 MiB | 27.1 M | 50.6 M | 150 M / 142 M | ×5.5 / ×2.8 (после R2–R3, см. ниже) |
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

## Исправления по рецензии Codex (S1-review-codex.md)

Рецензия: `docs/research/engine-extraction/impl/S1-review-codex.md`, она закоммичена вместе с исправлениями. Перед правками воспроизводители рецензента (overlay `/home/user/llmguard-research/s1-review-overlay.json`) подтвердили все дефекты:
- R1: совместимый `/v1/chat/completions` при превышении размера, gzip, повреждённом gzip, неизвестной кодировке и битом JSON — 200, канарейка у провайдера;
- R2: `examined=2` на поле 1 MiB, 100 правил укладывались в 3 MiB;
- R3: при лимите 1 прочитан 1 MiB.

После правок воспроизводители R2/R3 больше не воспроизводят дефект (их утверждения о наличии дефекта падают), а все 16 случаев R1 дают 413/422 и 0 запросов провайдеру, кроме маленького запроса — он маскируется.

| Находка | Исправление | Регрессионный тест |
|---|---|---|
| **R1** (блокер): совместимый шлюз признавался защищаемым только после разбора тела, ошибки до этого молча отпускали оригинал | Допуск решается до чтения тела. Совместимые пути перенесены из Go (`pathFormat`, `azureChat`, `geminiPath` удалены) в реестр: новый раздел `compatible:` в `internal/endpoints/builtin.yaml`, `Catalog.Compatible`. Пути можно расширять через `endpoints.d/`, есть проверка формата и пересечений. POST на такой путь к любому хосту защищён так же, как эндпоинт каталога. Ветка `!x.known && x.format == ""` удалена из `unsupported`, `Request` и журнала: каждая ошибка идёт в общий `unsupported`. Тело другой формы — `format_conflict`, не-JSON — `unsupported_media_type`; это решение координатора о полном fail-closed. Не-AI сервисы на таких путях исключаются через `intercept.bypass` | `TestCompatibleGatewayFailsClosed` (настоящий прокси с журналом: маленький запрос маскируется; fixed, chunked и gzip сверх распакованного лимита — 413; повреждённый gzip, неизвестная кодировка, битый JSON, конфликт формата и не-JSON — 422; провайдер — 0 запросов, журнал — `blocked` с причиной); `TestCompatiblePaths`. Переписаны под новую семантику (не удалены): `TestUnsupportedDecision` (conflicting gateway: 422 при block, пропуск при pass; gateway media: 422), `TestJournalSafeCapture` (отказ виден в журнале как `blocked`/`format_conflict`, `SentRequest` пуст), `TestEndpointAdmission` (incompatible → отказ) |
| **R2** (важно): `s.examined` не учитывал выделение серий, индексацию начала рун и пропуск префиксов | `scanMeter` (`internal/detect/meter.go`) списывает каждый прочитанный matcher байт: проход выделения серий (в том числе отвергнутые участки), индексацию начала рун (резерв полной длины, платит первое правило), пропуск префиксов (прочитанные байты или `firstRun`), окна regexp и повторы. Новый `WorkBudget.ChargeScanBytes` списывает точное число байт | `TestMatcherChargesEveryByte` — независимый ориентир: списано не меньше длины поля для каждой стратегии (серии, начала рун, пропуск префиксов, полный поиск) на входах с 1 MiB отвергнутых байт; `TestEngineChargesRejectedRuns` — 100 правил по 1 MiB не укладываются в 3 MiB и оплачивают ≥ 100 × поле при большом бюджете. В `TestAnchorFallbackChargesWork` ожидание больше не берётся из самого matcher: повтор должен стоить от `len` до `3·len` поля |
| **R3** (важно): работа списывалась после `matcher.find` | Остаток бюджета передаётся внутрь поиска (`find(text, s, limit, budget)`). Чтения списываются порциями до `scanChunk` = 4 KiB, и при исчерпании поиск останавливается. Окно regexp читает не больше `allowance()` через `matchReader`. Полный повтор (`fullSearch`) и индексация рун резервируются до запуска. Перерасход документирован: не больше одной порции 4 KiB на правило, а не размер поля | `TestMatcherStopsAtBudget`: для всех стратегий при лимите 1 и 64 KiB — ошибка бюджета, `Used ≤ limit`, regexp прочитал не больше `limit + 4 KiB` |
| **R4** (мелочь): WebSocket проверялся вызовом аддона, без транспорта | Настоящий WS echo-сервер, `ws` и `wss` через CONNECT. Тест **нашёл реальный обход**: нешифрованный `ws://` внутри CONNECT-туннеля к зарегистрированному адресу получал 101, потому что `entry.go` отдавал его прямо в `webSocketHandler.handle` и аддоны не вызывались. Исправлено минимальным патчем `third_party/go-mitmproxy`: `answeredTunnelUpgrade` предлагает handshake аддонам до upgrade (описано в `GUARD-PATCH.md`). Также WebSocket к совместимым путям теперь отклоняется (следствие R1) | `TestWebSocketTransport` (`ws`/`wss`: зарегистрированный адрес — 422 и 0 upgrade у провайдера; `/socket` и явный `pass` — 101 и эхо кадра); `TestWebSocketHeaderVariants` (списки токенов, регистр, несколько строк `Connection`, `Upgrade: h2c, websocket`) |

Следствие R2–R3 для калибровки: учёт стал полным, и расход вырос. Код — около 12 KiB scan на KiB тела (было 8.3), логи — около 24 KiB (было 21). Чтобы сохранить запас на 2 MiB логов, `max_scan_bytes.per_kib` поднят с 48 до 64 KiB. Запас на 2 MiB: код ×5.5, логи ×2.8; `TestTwoMiBHistoriesMaskedByDefault` проходит с умолчаниями.

Бенчмарк после исправлений: поочерёдно «до» (859cf75, `git archive`) и «после», `-benchtime 5x`. Машина была сильно загружена (load average 8–14 при 4 CPU), поэтому в таблице — минимум и медиана. Сырые строки — в `/home/user/llmguard-research/s1-bench/r2r3-interleaved.txt`.

| Вход | до, мин | после, мин | до, медиана | после, медиана | B/op до / после | allocs/op до / после |
|---|---:|---:|---:|---:|---:|---:|
| код 100 KiB | 91.3 мс* | 53.6 мс | 98.2 мс* | 64.4 мс | 2.58 M / 2.63 M | 12 962 / 12 978 |
| код 1.6 MiB | 662 мс | 659 мс | 670 мс | 664 мс | 40.9 M / 40.9 M | 196 260 / 196 280 |
| логи 100 KiB | 87.2 мс | 92.4 мс | 87.8 мс | 92.8 мс | 11.4 M / 11.6 M | 76 561 / 76 805 |
| логи 1.6 MiB | 1 426 мс | 1 464 мс | 1 516 мс | 1 698 мс | 200 M / 200 M | 1 223 161 / 1 223 029 |

\* Прогон «до» на коде 100 KiB пришёлся на пик нагрузки; в первом раунде S1 тот же код давал 42–47 мс.

Вывод: стоимость полного учёта — в пределах 3–6 % по минимумам, на фоне шума машины. Выигрыш быстрого matcher сохранён: measured с полным `FindAll` стоил 2.2 с на коде и 5.3 с на логах 1.6 MiB.

Проверки после исправлений (`GOCACHE`/`GOTMPDIR` на диске):
```
gofmt -l internal cmd test                                    # пусто; третьесторонние addon.go, flow.go, sse.go не форматированы и до S1, не трогал
go vet ./...                                                  # ok
go vet -tags 'acceptance loadtest' ./test/acceptance/         # ok
go test ./... -count=1                                        # все пакеты ok (guard 86.9s под нагрузкой)
go test -tags acceptance ./test/acceptance/ -skip TestMaskingLoadTLS -count=1   # ok
(cd third_party/go-mitmproxy && go vet ./proxy/ && go test -race ./proxy/)        # ok
go test -race ./internal/detect -run 'TestMatcher|TestEngineCharges|TestAnchor|TestRunFilter'   # ok
go test -race ./internal/guard -run 'TestCompatibleGateway|TestWebSocket|TestBudgetRefusal|TestUnsupportedDecision|TestEndpointAdmission|TestJournalSafeCapture|TestProxyEndToEnd|TestCoverObserved'  # ok
go test -race ./internal/endpoints                            # ok
```

Новые правки вне зоны: `third_party/go-mitmproxy/proxy/entry.go` и `websocket.go`, а также `GUARD-PATCH.md` — для R4 без этого не обойтись. В тестовом хелпере `setTestRoots` заменён на `trustForTest`: общий пул резервных корней, потому что `x509.SetFallbackRoots` можно вызвать один раз на процесс.

## Исправления по повторной проверке (Claude)

Раздел «Повторная проверка (Claude)» в `S1-review-codex.md` закоммичен вместе с исправлениями. Перед правками воспроизводитель рецензента (`/home/user/llmguard-research/s1-review-claude/`, overlay) подтвердил N1:
- заголовок больше 4 KiB и заголовок в двух записях внутри CONNECT — 200, канарейка у провайдера открытым текстом;
- WS-апгрейды с такими заголовками доходили до провайдера.

После исправления: POST проходит через аддоны и маскируется (канарейки нет), все WS-варианты получают 422 и 0 апгрейдов. Вывод сохранён в `/home/user/llmguard-research/s1-bench/n1-repro-after.txt`.

| Находка | Исправление | Регрессионный тест (настоящий прокси, провайдер — 0 байт) |
|---|---|---|
| **N1** (блокер): не-TLS трафик внутри CONNECT классифицировался по первой записи (≤ 4096 байт); неполный заголовок уходил в сырой `transfer()` мимо аддонов | `third_party/go-mitmproxy/proxy/tunnel.go`. `plainHTTP` дочитывает поток, пока байты не выйдут из формы строки запроса HTTP: пустые строки, токен метода, пробел. Поток, который ещё может оказаться HTTP, считается HTTP. Такой туннель обслуживает HTTP-сервер атакующего: он читает заголовок любой длины до `MaxHeaderBytes`, а WS-upgrade проходит через `ServeHTTP` и `Requestheaders`. Сырой туннель остаётся только для потока, который не может быть HTTP (SSH и т. п.). `handleWSS` для нешифрованного туннеля набирает `ws://`, а не `wss://`. Мой прежний `answeredTunnelUpgrade` удалён: он стал не нужен. **Почему не вариант «весь не-TLS трафик в HTTP-сервер»:** перехват в прокси действует для всех хостов вне `intercept.bypass`, и такой вариант сломал бы любые не-HTTP туннели. Выбранный вариант остаётся fail-closed: сомнение решается в пользу HTTP, клиент, ушедший до решения, туннеля не получает, а сырой туннель не может нести запрос, который HTTP-сервер провайдера разобрал бы. Патч описан в `GUARD-PATCH.md` | `TestTunnelHeaderNeverBypassesGuard`: CONNECT, затем битый JSON с заголовком > 4 KiB, в двух записях и с методом, разрезанным пополам, — 422 `invalid_json`; WS с заголовком > 4 KiB, в двух записях, с двумя строками `Connection` и `Upgrade: h2c, WebSocket` — 422 `websocket_unsupported`; провайдер — 0 запросов и 0 апгрейдов; валидные запросы с длинным и разрезанным заголовком маскируются. `TestTunnelKeepsOtherProtocols`: SSH-баннер через CONNECT проходит сырым туннелем. `TestPlainHTTP` (third_party): классификация по частям, CRLF в начале, длинный токен, бинарные данные, обрыв до решения. `TestWebSocketTransport` (`ws`/`wss`, echo, `pass`) проходит на новом пути |
| **N2** (важно): совместимые пути сравнивались точно | Нормализация задаётся политикой реестра: `compatible_normalize` в `builtin.yaml`. Именованные шаги (`decode_percent`, `resolve_dots`, `collapse_slashes`, `trim_trailing_slash`, `fold_case`) применяются по порядку; неизвестный шаг не загружается; слой может задать список заново целиком. Нормализация влияет только на сравнение, провайдер получает путь как есть. Префиксные пути (`/api/v1/...`) по-прежнему добавляются явно через `endpoints.d/` | `TestCompatiblePathVariantsStayProtected`: `/v1/chat/completions/`, `/v1//chat/completions`, `/V1/Chat/Completions`, `/v1/chat/./completions`, `/v1/chat%2Fcompletions`, `/v1/%63hat/completions` — 422, провайдер 0 запросов. Без нормализации тест падает: проверено временным `compatible_normalize: []` — 200 и 1 запрос. `TestCompatibleNormalization`: варианты, отрицательные случаи, пустая политика, неизвестный шаг |
| **N3** (мелочь): легитимные формы без основного поля давали `format_conflict` | В `route` допускаются только продолжения: Responses без `input`, но с `previous_response_id`, `prompt` или `conversation`; Gemini без `contents`, но с `cachedContent`. Чужие формы (например `{"tracker":…}` или `messages` на `/v1/responses`) по-прежнему получают отказ, как решил координатор | `TestRouteContinuations` |
| **N4** (мелочь): единица бюджета — байт, а не CPU | Ограничение записано в `docs/configuration.md` («Бюджет работы»). Вес правил в оплату не вводил: это отдельная работа над стоимостью правил (S14) | — |
| **N5** (мелочь): варианты заголовков WS не проверялись внутри CONNECT | Покрыто вместе с N1 | случаи WS в `TestTunnelHeaderNeverBypassesGuard` |

Бенчмарк: поочерёдно «до» (466f1bd) и «после», `-benchtime 5x -count 3`, load average около 3.5–6. Горячий путь маскирования эти правки не затрагивают.

| Вход | до, медиана | после, медиана | B/op до / после | allocs/op до / после |
|---|---:|---:|---:|---:|
| код 100 KiB | 53.5 мс | 52.9 мс | 2.57 M / 2.54 M | 12 903 / 12 830 |
| код 1.6 MiB | 738 мс | 767 мс | 40.7 M / 40.8 M | 195 779 / 196 001 |
| логи 100 KiB | 108.7 мс | 90.7 мс | 11.6 M / 11.5 M | 76 768 / 76 659 |
| логи 1.6 MiB | 1 506 мс | 1 488 мс | 200.0 M / 200.2 M | 1 222 725 / 1 223 178 |

Сырые строки — в `/home/user/llmguard-research/s1-bench/n1n2-interleaved.txt`. Расхождения в пределах шума.

Проверки:
```
gofmt -l internal cmd test + изменённые файлы third_party   # пусто
go vet ./... ; go vet -tags 'acceptance loadtest' ./test/acceptance/ ; (cd third_party/go-mitmproxy && go vet ./...)   # ok
go test ./... -count=1                                          # все пакеты ok
go test -tags acceptance ./test/acceptance/ -skip TestMaskingLoadTLS -count=1   # ok
(cd third_party/go-mitmproxy && go test -race ./proxy/)         # ok
go test -race ./internal/guard -run 'TestTunnel|TestCompatible|TestWebSocket|TestRouteContinuations|TestProxyEndToEnd'   # ok
go test -race ./internal/endpoints                              # ok
```

Правки вне зоны: `third_party/go-mitmproxy/proxy/tunnel.go` (новый), `tunnel_test.go` (новый), `entry.go`, `websocket.go`, `GUARD-PATCH.md`. `helper.GetTunnelType` и `webSocketHandler.handle` остались в коде upstream, но прокси их больше не вызывает.

## Исправления по повторной проверке 2 (Claude)

Раздел «Повторная проверка 2 (Claude)» в `S1-review-codex.md` закоммичен вместе с исправлениями. Все три решения задаёт политика реестра endpoints, а не частные случаи в Go.

| Находка | Исправление | Регрессионный тест (настоящий прокси, провайдер — 0 байт) |
|---|---|---|
| **N2b** (важно): нормализация действовала только для `compatible:`; `chatgpt-codex`, `deepseek-chat` и другие зарегистрированные адреса с хвостовым слэшем, `//` или другим регистром уходили как есть | Одна политика `path_normalize` (бывшая `compatible_normalize`) для всего сопоставления с реестром: `Catalog.Match` и `Catalog.Compatible` сравнивают путь после одних и тех же шагов (`requestPath`). Хост и раньше сравнивался без регистра | `TestMethodsAndRegisteredPathsStayProtected`: зарегистрированный `/backend-api/codex/responses` в вариантах `/…/responses/`, `/Backend-api/…`, `//codex/./responses`, `/BACKEND-API/…/` — 422, 0 запросов. `TestRegisteredPathNormalization`: встроенные `chatgpt-codex`, `deepseek-chat`, `openai-responses` с вариантами пути и хоста |
| **C1** (важно): таб после метода или пробел в начале строки отправляли поток в сырой туннель | `plainHTTP` по RFC 9112 допускает ведущие пробельные символы и разделитель SP, HTAB, VT, FF или голый CR после метода. Сырой туннель остаётся, только если первый значимый байт не байт токена или первый токен завершает строку (баннер SSH). Описано в `GUARD-PATCH.md` | `TestTunnelLenientRequestLines`: внутри CONNECT строки ` POST`, `\tPOST`, `POST\t`, `post`, `PUT`, `PATCH`, `/v1/responses/`, `/V1//responses` — провайдер прочитал **0 байт из сокета** (счётчик на слушателе провайдера) и 0 запросов. С прежним классификатором тест падает: 156 байт дошли сырым туннелем. `TestPlainHTTP`: новые случаи пробелов, VT/FF/CR, CR LF после токена |
| **C2** (важно): защищался только точный `POST`; `post`, `PUT`, `PATCH` с телом уходили с канарейкой | Политика методов в реестре: `uninspected_methods: [GET, HEAD, OPTIONS]`. `Catalog.Inspects(method, hasBody)`: запрос с телом (ненулевая или неизвестная длина, `Transfer-Encoding`) к защищаемой операции проверяется всегда; без тела пропускаются только методы из списка, сравнение без регистра. Любой другой метод проверяется и отклоняется, если его нельзя замаскировать | `TestMethodsAndRegisteredPathsStayProtected`: `post`, `Post`, `PUT`, `PATCH`, `DELETE`, `GET` с битым телом — 422, 0 запросов; GET без тела проходит. `TestInspectedMethods`: таблица метод × тело, пустая политика, недопустимый метод |

Проверки:
```
gofmt -l internal cmd test + изменённые файлы third_party   # пусто
go vet ./... ; go vet -tags 'acceptance loadtest' ./test/acceptance/ ; (cd third_party/go-mitmproxy && go vet ./...)   # ok
go test ./... -count=1                                          # все пакеты ok
go test -tags acceptance ./test/acceptance/ -skip TestMaskingLoadTLS -count=1   # ok
(cd third_party/go-mitmproxy && go test -race ./proxy/)         # ok
go test -race ./internal/guard -run 'TestTunnel|TestMethodsAndRegistered|TestCompatible|TestWebSocket|TestProxyEndToEnd|TestUnsupportedDecision'   # ok
go test -race ./internal/endpoints                              # ok
```

Бенчмарк: эти правки не трогают маскирование. Поочерёдный прогон «до» (53aa2af) и «после», `-benchtime 5x -count 2`, load average около 6–7. Сырые строки — в `/home/user/llmguard-research/s1-bench/c-interleaved.txt`.

| Вход | до (2 прогона) | после (2 прогона) | allocs/op до / после |
|---|---|---|---:|
| код 100 KiB | 45.2 / 47.7 мс | 44.4 / 44.0 мс | 12 958 / 12 899 |
| код 1.6 MiB | 910 / 1055 мс | 754 / 705 мс | 196 805 / 196 177 |
| логи 100 KiB | 88.2 / 95.1 мс | 88.2 / 91.8 мс | 76 685 / 76 792 |
| логи 1.6 MiB | 1525 / 1530 мс | 1608 / 1523 мс | 1 222 851 / 1 222 296 |

Расхождения в пределах шума нагруженной машины.

## Исправления по финальной проверке (Claude)

Раздел «Финальная проверка (Claude)» в `S1-review-codex.md` закоммичен вместе с исправлениями.

| Находка | Исправление | Регрессионный тест |
|---|---|---|
| **H1** (важно, унаследовано): внутри CONNECT аддон решал о защите по `Host`, а запрос уходил на цель CONNECT. `Host: other.example` к зарегистрированному незащищённому пути доставлял канарейку | `ConnContext.Authority` хранит authority из CONNECT. `attacker.ServeHTTP` до аддонов и до любой записи апстриму отвечает 421 Misdirected Request `{"reason":"misdirected_request"}`, если `Host` или URL в абсолютной форме называют другой authority. Сравнение без регистра, без завершающей точки и с портом по умолчанию для схемы (`canonicalAuthority`). Описано в `GUARD-PATCH.md` и `docs/configuration.md`. Воспроизводитель рецензента (`final_test.go`): оба вектора H1 — 421 и 0 запросов; заодно h2c prior knowledge (`PRI *` без `Host`) получает 421 вместо лишнего запроса к провайдеру | `TestTunnelHostMustMatchAuthority` (настоящий прокси, зарегистрированный путь вне `compatible:`): другой хост, другой порт, порт по умолчанию вместо порта CONNECT, абсолютный URL на другой хост, `localhost` вместо `127.0.0.1` — 421, провайдер прочитал **0 байт из сокета**; свой хост — 200, тело замаскировано. `TestCanonicalAuthority` (third_party) |
| **Нестабильный тест в `internal/guard`** | Найдено прогоном `-count=3` под искусственной нагрузкой на CPU (6 циклов на 4 CPU поверх load average ~40 от соседних исполнителей). Падали `TestSyntheticProviderMatrixNative` (13 из 57 подтестов) и `TestProxyEndToEnd`: `Client.Timeout exceeded while awaiting headers`. Изолированно под той же нагрузкой подтест идёт ≤ 0.4 с, а в общем прогоне — секунды. Причина — ожидания по настенным часам (клиентские таймауты 5–10 с, дедлайны соединений и опроса), а не зависание. Вторая недетерминированность — выбор порта: тесты закрывали слушатель и отдавали адрес прокси, а между закрытием и повторным прослушиванием порт мог занять параллельный процесс. Исправление: (1) в `third_party` добавлен `Proxy.Serve(ln)`, и тесты держат слушатель открытым с самого начала (`serveTestProxy`), без опроса готовности; (2) все ожидания ограничены контекстом теста (`testClient`, `dialTest`, `DialContext(t.Context())`), а не часами. Настоящее зависание по-прежнему ловит `go test -timeout` с дампом горутин. Таймауты не увеличены, а убраны | Те же тесты: `TestProxyEndToEnd`, `TestUnsupportedNeverReachesUpstream`, `TestSyntheticProviderMatrixNative`, e2e-тесты S1 и `TestCacheExpiresWhileIdle` переведены на `serveTestProxy`/`testClient`/контекст теста |
| Мелочь: GET с данными в query не проверяется | Записано в `docs/configuration.md` как осознанное решение: маскируются тела, провайдеры принимают промпт в теле, а GET без тела к защищаемой операции читает сохранённое. Если нужно, `GET` убирается из `uninspected_methods` | — |
| Мелочь: баннер SSH с пробелом распознаётся как HTTP | Оставлено, как решил координатор: это безопасная сторона (fail-closed), SSH через CONNECT на перехватываемый хост в этом случае ломается | — |

Нагрузочная проверка исправления: повторный прогон `guard.test -test.count=3` с той же искусственной нагрузкой примерно через 3 минуты остановила система (на машине кончилась память, процесс снят средой, а не тестом). До остановки падений не было; повторно в фоне я его не запускал. Без искусственной нагрузки, но на общей загруженной машине:

```
go test -p 1 ./... -count=3                                     # все пакеты ok (guard 86.8 s за три прогона)
go vet ./... ; go vet -tags 'acceptance loadtest' ./test/acceptance/ ; (cd third_party/go-mitmproxy && go vet ./...)   # ok
go test -tags acceptance ./test/acceptance/ -skip TestMaskingLoadTLS -count=1   # ok
(cd third_party/go-mitmproxy && go test -race ./proxy/)         # ok
go test -race ./internal/guard -run 'TestTunnel|TestMethodsAndRegistered|TestCompatible|TestWebSocket|TestProxyEndToEnd|TestUnsupportedNeverReachesUpstream|TestSyntheticProviderMatrixNative|TestCacheExpiresWhileIdle'   # ok
gofmt -l internal cmd test + изменённые файлы third_party      # пусто
```

Бенчмарк «до» (12701f7) / «после», по одному прогону, в мс: код 100 KiB — 46.7 / 48.6; код 1.6 MiB — 775 / 762; логи 100 KiB — 207 / 166; логи 1.6 MiB — 1672 / 1699. Маскирование эти правки не затрагивают, расхождения — шум. Сырые строки — в `/home/user/llmguard-research/s1-bench/h1-interleaved.txt`.

## Ломающие изменения и миграционная заметка

1. **`on_unsupported` по умолчанию — `block`.** Раньше запрос сверх бюджета (около 70 KB логов или 850 KB кода) уходил провайдеру немаскированным с ответом 200. Прежнее поведение — только явным `on_unsupported: pass`; прокси предупреждает о каждом таком запросе.
2. **`work.accounting` удалён.** Учёт всегда физический (бывший `measured`) с быстрым matcher. Конфигурация с этим ключом не загружается и объясняет причину.
3. **`work.max_scan_bytes` и `work.max_candidates` — отображения `{base, per_kib, hard_cap}`.** Число не загружается и даёт понятную ошибку. Прежнее `N` соответствует `{base: N, per_kib: 0, hard_cap: N}`, но обычно ключ достаточно удалить. Единицы `max_scan_bytes` изменились: прочитанные байты вместо «длина × число правил».
4. **Счётчики `max_item_hash_bytes`, `max_field_hash_bytes`, `max_new_text_bytes`, `max_occurrences`, `max_output_bytes` действуют всегда** и имеют значения по умолчанию.
5. **WebSocket к зарегистрированным эндпоинтам и к совместимым путям** отклоняется (`websocket_unsupported`) по любому транспорту, включая `ws://` внутри CONNECT. Раньше любой не-POST молча проходил.
6. **Совместимые пути защищаются до чтения тела** (R1). Раньше POST на `/v1/chat/completions`, `/v1/responses`, `/v1/messages` и пути Gemini у хоста вне каталога становился защищаемым, только если тело оказывалось JSON нужной формы. Слишком большое, нераспаковываемое, битое тело или JSON другой формы уходили провайдеру как есть. Теперь:
   - список путей задаётся разделом `compatible:` каталога эндпоинтов (`internal/endpoints/builtin.yaml`) и расширяется через `endpoints.d/`;
   - всё, что на этих путях нельзя замаскировать, получает отказ с записью в журнал: `format_conflict`, `unsupported_media_type`, `body_limit`, `invalid_json` и другие;
   - сервисы, не являющиеся AI API, на таких путях нужно исключить через `intercept.bypass`;
   - для кода удалены `guard.pathFormat` и поле `activeFlow.known`.
   - путь сравнивается после шагов `path_normalize` (политика в реестре), поэтому `/v1/chat/completions/`, `/V1//chat/completions` и подобные варианты тоже защищены;
   - Responses без `input`, но с `previous_response_id`, `prompt` или `conversation`, и Gemini с одним `cachedContent` не считаются конфликтом формы.
7. **Обычный HTTP внутри CONNECT** всегда проходит через проверки прокси, какого бы размера ни был заголовок и как бы клиент его ни разбил. Сырым туннелем идёт только поток, который не может быть HTTP. Нешифрованный WebSocket внутри CONNECT обслуживается тем же HTTP-сервером прокси.
   Пробел перед методом и табуляция (VT, FF, голый CR) после него тоже считаются HTTP.
   Запрос внутри туннеля, чей `Host` или абсолютный URL называет другой адрес, чем цель `CONNECT`, получает HTTP 421 `misdirected_request` и провайдеру не уходит.
8. **Политика сопоставления общая для всего реестра.** Ключ `compatible_normalize` переименован в `path_normalize`, и он действует и для `endpoints`, и для `compatible`: `/Backend-api/codex/responses/` — это `chatgpt-codex`.
9. **Защищается любой метод с телом.** Раньше проверялся только точный `POST`. Теперь метод сравнивается без учёта регистра, запрос с телом к защищаемой операции проверяется всегда, а без тела пропускаются только методы из `uninspected_methods` (по умолчанию `GET`, `HEAD`, `OPTIONS`).
10. Для кода: удалены `domain.WorkLimits.Accounting`, `WorkBudget.Measured`, `WorkBudget.ChargeScans`, `domain.DefaultMaxScanBytes`, `domain.DefaultMaxCandidates`. `config.Config.Work` теперь `domain.WorkPolicy`. `domain.DefaultMaxTokens` оставлен: им же ограничено восстановление ответа в `payload`.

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

0. **Классификация туннеля** (`GetTunnelType` при неполном заголовке) — исправлено по повторной проверке (N1), см. выше.
1. **Observe-кэш (W4b)** не делался: после sweep observe на 1.6 MiB логов перестал доминировать. Дальше нужна работа над стоимостью правил (S14): около 70 % CPU уходит в NFA `regexp`.
2. **Списание scan после matcher** — исправлено по рецензии (R3): поиск списывает чтения порциями до 4 KiB и резервирует повторы заранее, см. раздел «Исправления по рецензии Codex».
3. **`max_input_tokens` / `InputMarkers` абсолютный.** Его стоит масштабировать, если появятся клиенты, которые хранят маркеры в истории (например, если восстановление ответа отключено). На текущих путях mask и redact расход 0.
4. **WebSocket только отклоняется.** Полное маскирование — S16. GET к зарегистрированным эндпоинтам без upgrade по-прежнему не инспектируется: тела запроса нет.
5. **Имена `Tokens` и `InputMarkers`** различаются между S1 и S2. Предлагаю в S6/S9 привести конфигурацию к `max_input_markers`, если владелец согласен на ещё одну смену ключа.
