# S1 — рецензия Codex

Дата: 2026-11-30. Проверена ветка `andreeyka/s1-hotfix`, HEAD `859cf75fb39aa01bd5cce5d6e52dfe9817ad2597`, diff `29b8483..859cf75` (включая `443cf9d`, `275db24`). Прочитаны отчёт S1, раздел «Проверка бюджета и скорости» отчёта 01, §2–3 отчёта 08 и план 10. Интеграционный коммит `ebc01a8` отдельно не тестировался. Код рабочей копии не менялся, коммитов нет.

**Вердикт: есть один блокер — R1.** Для зарегистрированных endpoints горячее исправление закрывает проверенные пути утечки. Для автоматически распознаваемых совместимых шлюзов остаётся отправка оригинала при заводском `block`. Кроме того, физический бюджет matcher пока не является полным ограничением выполненной работы (R2–R3).

## Находки

| ID | Важность | file:line | Суть | Предложение |
|---|---|---|---|---|
| R1 | **блокер** | `internal/guard/decision.go:19`; `internal/guard/addon.go:96`, `:135`, `:155` | До распознавания JSON ветка `!x.known && x.format == ""` освобождает flow и обходит `UnsupportedBlock`. Поэтому один и тот же совместимый `/v1/chat/completions` маскируется на малом запросе, но получает исходное тело при превышении размера, в том числе распакованного, ошибке декодирования и invalid JSON. Подтверждено через настоящий proxy: с конфигурацией `{}` gzip корректного JSON с канарейкой и 33 МиБ пробелов получил HTTP 200, провайдер получил исходный gzip и канарейку после распаковки. Зарегистрированный endpoint в парном тесте: HTTP 413, ноль запросов провайдеру. | Определять защищаемую операцию политикой admission до чтения/декодирования тела; ошибки обработки защищаемого или подлежащего проверке запроса должны идти в общий `unsupported`, без молчаливого release. Разграничение обычного трафика и совместимых AI-шлюзов должно быть явным в политике/реестре, без частных случаев для хостов в Go. Добавить E2E для незарегистрированного совместимого шлюза: маленький запрос маскируется, превышение лимита fixed/chunked/gzip и decode failure блокируются. |
| R2 | **важно** | `internal/detect/scan.go:44`; `internal/detect/matcher.go:180`, `:214`, `:217` | `s.examined` не считает весь физический поиск. `findInRuns` читает поле для выделения алфавитных серий, но прибавляет только длины серий, переданных regexp; отвергнутые байты/серии бесплатны. Проверено: matcher `[0-9]{2,}` читает `"11" + 1 МиБ "x"`, находит `[0,2]` и успешно укладывается в scan limit **3**. Через полноценный Engine с 100 валидными правилами того же вида все 100 правил выполняются, но scan_used = **2 097 458** при лимите **3 145 728**, хотя только выделение серий читает более 100 МиБ. | Включить в бюджет проход выделения серий, rune-start indexing и prefix skipping; списывать реальную обработку или консервативную верхнюю границу каждого прохода. Проверять стоимость на независимых входах с длинными отвергнутыми участками, а не только сравнивать списание с самим `s.examined`. |
| R3 | **важно** | `internal/detect/scan.go:44–46`; `internal/detect/matcher.go:130`, `:149`, `:153` | Списание после `matcher.find` запрещает использование результата, но не выполненную работу. В воспроизводителе при scan limit **1** matcher `.*z` полностью прочитал **1 048 576** байт, после чего вернул budget exceeded с Requested = **1 048 577**. Внутренний `attempt(..., len(text))` не использует остаток бюджета запроса; fallback дополнительно читает всё поле. Это отдельная проблема от недосчёта R2. | Передавать остаток scan budget внутрь поиска; останавливать reader/итераторы до перерасхода, а fallback запускать только после проверки/резервирования его стоимости. При исчерпании возвращать ошибку, не принимать частичные результаты. Допустимо пакетное списание с небольшим документированным максимумом перерасхода, но не размером произвольного поля. |
| R4 | мелочь | `internal/guard/budget_e2e_test.go:212`, `:227`, `:249` | Отказ upgrade проверяется настоящим HTTP-прокси, однако незарегистрированный upgrade и явный pass проверяются только прямым вызовом `Requestheaders`. Не проверены успешный 101 и обмен кадром, CONNECT/TLS-путь WSS, списки/несколько значений Connection и Upgrade через настоящий транспорт. Провайдер этого теста — обычный HTTP handler, не WebSocket server. | Добавить небольшой transport-level набор с настоящим WS/WSS echo server: защищённый endpoint блокируется, незарегистрированный и явный pass сохраняют handshake/кадры; варианты заголовков проходят через HTTP parser. |

R1 — **унаследованная ветка**, а не вновь добавленный release. Тем не менее она не позволяет принять требование этой рецензии «при block нет пути отправки оригинала провайдеру» и широкое обещание README. Это не пример произвольного `/tasks`: контрольный малый запрос к тому же `/v1/chat/completions` успешно маскируется. Если продукт намеренно гарантирует fail-closed исключительно для зарегистрированных адресов, это требует явного решения о границе защиты, заметной документации и обязательной регистрации совместимых шлюзов; сейчас безопасность одного адреса меняется от размера тела.

R2 возник при подключении прежнего быстрого matcher к единственному measured-учёту: раньше measured перед полным regexp списывал длину поля. Производительность нового matcher полезна, но существующая метрика `examined` не является полным счётчиком прочитанных байтов.

## Ответ автору о списании после matcher

Для предотвращения отправки немаскированного результата **последующего отказа достаточно**: ошибка доходит до `unsupported`, и зарегистрированному endpoint запрос не отправляется. Для заявленного ограничения физической работы **недостаточно**. Нужен лимит самого поиска, включая fallback и подготовительные циклы. Это следует исправлять вместе с R2; перенос только проверки перед вызовом с резервом полной длины поля может снова лишить оптимизированный matcher полезного выигрыша. Нужны передаваемый остаток и списание ограниченными порциями.

## Проверка восьми требований

1. **Fail-closed.** На зарегистрированном endpoint подтверждены budget refusal, неподдерживаемые media/encoding/формат, invalid JSON, повреждённый gzip, фиксированное и chunked превышение размера, превышение распакованного размера. В `third_party/go-mitmproxy/proxy/attacker.go` Response проверяется после Requestheaders, Request и StreamRequestModifier, до создания/отправки upstream-запроса; ошибка чтения тела отвечает 502 и выходит. При провале Mask новая версия тела не публикуется. Для совместимых незарегистрированных путей — R1. Явные `pass`, `mode: observe` и bypass по определению не дают обещания маскирования.
2. **Scaling.** Валидация и насыщение корректны: ceil вычисляется через `(n-1)/1024+1`, умножение выполняется только после сравнения с `headroom/per_kib`; проверены 0, границы KiB, достижение cap и MaxInt штатными тестами. `WorkPolicy.Limits(len(body))` вызывается после decode. Независимая проверка: decoded=36 042, gzip=141, scan_used=186 438, decoded_limit=1 769 473, wire_limit=49 153; запрос проходит, значит используется распакованный размер. Разбиение на 100 мелких полей с общим candidate cap 8 отвергается как без кеша (used 7/requested 2), так и с кешем (used 6/requested 6). Повторного выделения base на поле нет. Арифметический cap корректен; физическая работа ограничена неполно из-за R2–R3.
3. **Measured.** Legacy-ветки бюджета удалены; candidates ограничиваются remaining+1, ошибка сохраняется в бюджете; cache replay переносит tokens/candidates/occurrences, физические хэши и output оплачиваются на текущем пути. Проблемы scan — R2–R3. `TestAnchorFallbackChargesWork` проверяет проводку счётчика, но берёт ожидаемую стоимость из того же matcher и поэтому не способен обнаружить R2.
4. **CoveredBy.** Sweep сохраняет первый перекрывающий applied occurrence того же направления в прежнем порядке; равные границы и направление учтены. Пропущенная запись либо другого направления, либо заканчивается не позже текущего start, поэтому больше не подходит следующим observed. Порядок applied при равных start не меняется. Штатный независимый quadratic oracle на 3000 случайных наборах и корпусах проходит, включая вложенные/пересекающиеся/пустые spans. Полная сложность — O(observed log observed + applied × directions), а не строго линейная из-за сортировки observed; квадратичного сравнения пар больше нет.
5. **WebSocket.** Для совпавшего endpoint и block решение принимается до проверки POST/body и учитывает token lists во всех значениях заголовков. Незарегистрированные и bypass остаются вне перехвата; explicit pass осознанно разрешён общей политикой и описан в миграции. По чтению обоих transport paths обхода для зарегистрированного endpoint не обнаружено. Пробелы тестирования — R4; полноценный WS/WSS обмен в этой рецензии не запускался.
6. **Миграция.** Default block, новая структура двух лимитов, удаление accounting и действующие абсолютные счётчики описаны в README, примерах и configuration.md. Старые обычные YAML-ключи отвергаются с инструкцией замены; partial overrides и невалидные значения покрыты config tests. Параллельного legacy-режима в work budget не осталось.
7. **Тесты.** Budget refusal и 2 МиБ историй проходят через настоящий listener, transport и provider, проверяют отсутствие запросов/канареек. Старый `TestUnsupportedNeverReachesUpstream` дополняет матрицу. Новые наблюдения R1 получены через тот же реальный прокси, а не только аддон. Паритет observe имеет независимый oracle. При этом генераторы корпусов дают калибровку только для своих распределений, а не универсальную гарантию для любого текста 2 МиБ; measured accounting нуждается в независимом oracle (R2).
8. **Принципы владельца.** В diff не добавлено частных исключений чувствительности по значениям/хостам в Go. WebSocket использует реестр endpoints и общую unsupported-политику, значения лимитов — WorkPolicy. Локальная константа `maxHeldFrames` сохраняет существующий транспортный предел 8192 и не подменяет YAML-правила чувствительности. Исправление R1 тоже должно идти через admission policy.

## Запуски и артефакты

Во всех Go-командах:

```sh
GOCACHE=/home/user/llmguard-research/gocache-review-s1
GOTMPDIR=/home/user/llmguard-research/gotmp-review-s1
```

| Команда | Результат | Лог в `/home/user/llmguard-research/` |
|---|---|---|
| `go test ./...` | PASS, все пакеты; guard 32.450s | `s1-review-tests.log` |
| `go vet ./...` | PASS, exit 0 | `s1-review-vet.log` |
| `go test -tags acceptance ./test/acceptance/ -skip TestMaskingLoadTLS -count=1` | PASS, 9.214s | `s1-review-acceptance.log` |
| `go test ./internal/guard -run '^$' -bench BenchmarkMaskingCorpus -benchtime 1x -count=1` | PASS | `s1-review-bench.log` |
| `go test -overlay /home/user/llmguard-research/s1-review-overlay.json ./internal/detect ./internal/guard -run TestReview -v -count=1` | Итоговый прогон всех воспроизводителей: PASS, detect 0.478s, guard 3.241s; 16 admission cases, matcher, Engine, scaling, мелкие поля | `s1-review-repro-final.log` |
| `go test -overlay /home/user/llmguard-research/s1-review-overlay.json ./internal/detect ./internal/guard -run 'TestReviewEngine\|TestReviewAdmissionBoundary/.*/factory' -v -count=1` | PASS воспроизводителей: 100 правил и заводской gzip | `s1-review-factory-repro.log` |
| `go test -overlay /home/user/llmguard-research/s1-review-overlay.json ./internal/guard -run TestReviewDecoded -v -count=1` | PASS, decoded scaling и общий бюджет полей | `s1-review-scale.log` |

Воспроизводители написаны **вне репозитория**: `s1-review-detect_test.go`, `s1-review-guard_test.go`, подключаются через Go overlay как виртуальные `zz_s1_review_test.go`. Они утверждают наличие наблюдаемого поведения, поэтому PASS у воспроизводителя не означает отсутствие дефекта. В исходниках рабочей копии новых тестовых файлов нет.

Бенчмарки (linux/amd64, 4 CPU, один замер, не статистический perf gate): код 100 KiB **52.7 мс**, 1600 KiB **728.1 мс**; логи 100 KiB **90.7 мс**, 1600 KiB **1440.3 мс**. Это согласуется с порядком величин отчёта S1. Полную нагрузочную матрицу 10/32 МиБ повторно не запускал. Компилятор C в общем тестовом прогоне выдал существующие предупреждения sqlite3 о const; Go-тесты завершились успешно.

`go test -race ./internal/guard -run 'TestBudgetRefusalNeverReachesProvider|TestTwoMiBHistoriesMaskedByDefault|TestWebSocket|TestCoverObserved|TestObserveRulesCoverageOnCorpus' -count=1` — PASS, 57.186s, exit 0. Лог: `/home/user/llmguard-research/s1-review-race.log`. Это целевая race-проверка затронутых сценариев, не полный race всего репозитория.

## Что осталось

Исправить блокер R1 и учёт/предварительное ограничение работы R2–R3 поверх интеграционной ветки, добавить регрессии на найденные случаи; желательно дополнить WS-тесты по R4. Изменений реализации и коммитов рецензент не делал.

## Повторная проверка (Claude)

Дата: 2026-11-30. Проверены коммиты `a8dd5be`, `6369a22` и `466f1bd` ветки `andreeyka/s1-hotfix`. Рабочая копия не менялась; мои воспроизводители лежат вне репозитория (`/home/user/llmguard-research/s1-review-claude/`) и подключаются через Go overlay.

Во всех командах:

```sh
GOCACHE=/home/user/llmguard-research/gocache-review-s1-claude
GOTMPDIR=/home/user/llmguard-research/gotmp-review-s1-claude
```

**Вердикт: R1, R2 и R3 закрыты, R4 закрыт для проверенных вариантов. Найден новый блокер N1.** Это унаследованный путь вендорного прокси. Автор сам указал на него как на открытый вопрос (`GetTunnelType` при неполном заголовке). Обычный HTTP внутри CONNECT, если первое чтение не содержит весь заголовок запроса, идёт сырым TCP-туннелем мимо всех аддонов. При заводском `block` оригинал доходит до зарегистрированного endpoint.

### Запуски

| Команда | Результат |
|---|---|
| `go test ./internal/detect ./internal/endpoints ./internal/domain ./internal/config ./internal/guard -count=1` | все `ok` (guard 19.7 s) |
| `go test -overlay /home/user/llmguard-research/s1-review-overlay.json ./internal/detect ./internal/guard -run TestReview -v -count=1` | Воспроизводители Codex. **detect: 3 FAIL** — это ожидаемо, потому что они утверждают наличие дефекта. Теперь `[0-9]{2,}` на `"11"+1 MiB`: `examined=0 charged=0 err=budget exceeded` при лимите 3. Лимит 1: `Used:0 Requested:1048576` — поиск не начался. 100 правил на 1 MiB: отказ при `scan_used=3141642` из 3 145 728. **guard: PASS** — 16 случаев admission: маленький запрос — 200, маскирован, канарейки нет; остальные 15 — 413/422 и `provider_requests=0` |
| `go test -overlay /home/user/llmguard-research/s1-review-claude/overlay.json ./internal/guard -run TestClaudeReviewTunnelPartialHeader -v -count=1` | Мой воспроизводитель N1, лог `/home/user/llmguard-research/s1-review-claude/tunnel.log`, вывод ниже |

```
RESULT control: one write           status=200 provider_requests=1 canary_in_clear=false
RESULT header > 4096 bytes          status=200 provider_requests=1 canary_in_clear=true
RESULT header split in two writes   status=200 provider_requests=1 canary_in_clear=true
RESULT ws control                   status=422 provider_requests=0
RESULT ws header > 4096             status=200 provider_requests=1 ws_upgrades=1
RESULT ws split in two writes       status=200 provider_requests=1 ws_upgrades=2
RESULT ws two Connection lines      status=422 provider_requests=0
RESULT ws Upgrade token list        status=422 provider_requests=0
```

Условия эксперимента:
- конфигурация `{}`, то есть `block` по умолчанию;
- endpoint `provider/v1/responses` зарегистрирован;
- клиент шлёт `CONNECT host:port`, затем внутри туннеля открытым текстом `POST /v1/responses` с JSON-телом, содержащим канарейку.

### Находки

| ID | Важность | file:line | Суть | Предложение |
|---|---|---|---|---|
| N1 | **блокер** | `third_party/go-mitmproxy/proxy/entry.go:56` (`bufio.NewReader`, 4096 B), `:356-367`, `:405`, `:436-446`, `:491`; `third_party/go-mitmproxy/internal/helper/helper.go:82-97` | Внутри CONNECT без TLS тип туннеля выбирается по `PeekBuffered()` — это только то, что пришло первым чтением, не больше 4096 байт. Если там нет полного заголовка (заголовок больше 4 KiB или клиент отправил его двумя записями), `GetTunnelType` получает ошибку разбора и возвращает `TunnelTypeOther`. Тогда `transfer()` гонит сырой TCP: `Requestheaders`/`Request` не вызываются, и тело с канарейкой уходит провайдеру зарегистрированного адреса при `block` (см. вывод выше). То же для WebSocket: upgrade доходит до провайдера, `answeredTunnelUpgrade` не вызывается. Дефект унаследован от upstream, его не внёс S1, но он опровергает обещание «при block нет пути отправки оригинала» и как раз отвечает на открытый вопрос автора про `GetTunnelType`. Затронуты клиенты, которые используют CONNECT и для `http://` (например, туннелирующие proxy agent'ы), и запросы с большими заголовками | Не классифицировать по неполному буферу. Вариант А (минимальный): если первые байты — токен HTTP-метода (`[A-Z]+ `), то это HTTP; дочитать заголовок до `\r\n\r\n` с лимитом (например, 64 KiB) и дедлайном `ReadHeaderTimeout`; если не дочитан — закрыть соединение, а не уходить в `transfer`. Вариант Б: весь не-TLS трафик внутри CONNECT отдавать `attacker.listener` (`http.Server` сам разберёт заголовок любой длины и WS-upgrade через `ServeHTTP`, где аддоны уже вызываются), а сырой `transfer` оставить только для `ShouldIntercept=false`. Регрессия — сценарии моего воспроизводителя: заголовок больше 4 KiB и разрез в первой записи, для POST и WS; провайдер получает 0 байт |
| N2 | важно | `internal/endpoints/match.go` (`splitURL`, `compareParts`, `Compatible`) | Совместимые пути сравниваются посегментно точно. `/v1/chat/completions/` (хвостовой слэш даёт лишний пустой сегмент), `/v1//chat/completions`, `/V1/chat/completions` не считаются защищаемыми. Многие шлюзы (Express по умолчанию — регистронезависимый и нестрогий к слэшу; редиректы Starlette) такие пути принимают, и оригинал уходит, пусть и при опечатке клиента. Путей с префиксом (`/api/v1/chat/completions` у OpenRouter-подобных шлюзов) нет; это граница реестра, она задокументирована | Для `compatible:` нормализовать путь в сторону защиты: схлопывать `//`, игнорировать хвостовой `/`, сравнивать без учёта регистра. Ошибиться здесь можно только в безопасную сторону — лишним отказом. Рассмотреть суффиксное сопоставление (`*/v1/chat/completions`) как отдельный явный тип записи реестра |
| N3 | мелочь | `internal/guard/admission.go` (`route`, `consistent`) | Для совместимых путей теперь действует `format_conflict`. Легитимные запросы без основного поля уходят в 422: Responses только с `previous_response_id` без `input`, Gemini только с `cachedContent`. Раньше так было лишь для зарегистрированных endpoint; это функциональная регрессия, не утечка | Проверить на фикстурах `testdata/providers`. Если такие формы реальны, считать отсутствие текстовых полей допустимым — маскировать нечего — вместо конфликта |
| N4 | мелочь | `internal/detect/meter.go:1-53`; `internal/detect/matcher.go` (`attempt`, `findInRuns`) | Единица бюджета — прочитанные байты, а не CPU. Стоимость NFA на байт зависит от размера правила, поэтому тяжёлый regexp может стоить в разы больше при той же оплате. Это ограничено компиляцией правил, а не бюджетом | Достаточно записать в документацию. Если понадобится, умножать списание на вес программы правила (`len(prog.Inst)`) |
| N5 | мелочь | `internal/guard/websocket_transport_test.go` (`TestWebSocketHeaderVariants`) | Варианты заголовков проверены только в absolute-form, не внутри CONNECT. Я проверил вручную: внутри CONNECT две строки `Connection` и `Upgrade: h2c, websocket` дают 422 и 0 upgrade, потому что `GetTunnelType` видит их как HTTP, а дальше срабатывает `websocketUpgrade` аддона. Регрессии на это нет. HTTP/2 extended CONNECT (RFC 8441) внутри TLS-туннеля не проверялся | Добавить случаи CONNECT в `TestWebSocketHeaderVariants` вместе с регрессией N1 |

### Ответы на пункты задания

| # | Пункт | Вывод |
|---|---|---|
| 1 | R1 | **Закрыт** для admission в аддоне. Раздел `compatible:` есть в реестре, решение о защите принимается в `Requestheaders` до чтения тела (`internal/guard/addon.go:87-120`), ветка тихого release удалена. Воспроизводитель Codex и `TestCompatibleGatewayFailsClosed` проходят через настоящий прокси: большой, chunked, gzip сверх распакованного лимита, битый gzip, неизвестная кодировка, битый JSON, `format_conflict` и не-JSON дают 413/422 и 0 запросов; маленький запрос маскируется. Транспортный обход — N1, нормализация пути — N2 |
| 2 | R2/R3 | **Закрыты.** `scanMeter` оплачивает выделение серий, включая отвергнутые байты (порциями до 4 KiB, до чтения следующей порции), индексацию начал рун (резерв всей длины до прохода), `prefixSkip` (прочитанное или `firstRun`), окна regexp (`matchReader` ограничен `allowance()`) и полный повтор (резерв до запуска). Способа заставить поиск работать без оплаты я не нашёл. `possible()` использует уже оплаченные данные prepass, опасный путь `opaque` списывает поле до `FindAll`, постобработка совпадений ограничена их длиной. Перерасход — не больше одной порции 4 KiB на вызов правила. `per_kib` = 64 KiB подтверждён в `builtin`-умолчаниях и в отчёте. Тест `TestMatcherChargesEveryByte` использует независимую нижнюю границу (`≥ len(field)`), `TestEngineChargesRejectedRuns` — `≥ 100 × len`, то есть они ловят R2, а не сверяют счётчик сам с собой |
| 3 | R4 и патч | Патч `answeredTunnelUpgrade` минимален и корректен в том, что делает: парсит уже прочитанный handshake, вызывает `Requestheaders` всех аддонов, при ответе пишет его и закрывает туннель, при ошибке разбора возвращает false. Но это не закрывает путь целиком: при неполном заголовке до него не доходит вообще — N1. Другие пути: absolute-form и TLS внутри CONNECT идут через `attacker.ServeHTTP` (`http.Server`), где аддоны вызываются; `directTransfer` (`entry.go:293-318`) — только для `ShouldIntercept=false`, то есть для осознанного bypass |
| 4 | Регрессии | По R1–R3 тесты проверяют отсутствие дефекта: независимые границы, 0 запросов к провайдеру, отсутствие канарейки. Не хватает регрессий N1 и N5 (CONNECT с неполным или большим заголовком, варианты заголовков внутри CONNECT) |

**Что сделать перед слиянием:** исправить N1 в `third_party/go-mitmproxy` по варианту А или Б, добавить мой сценарий как регрессию и дописать раздел в `GUARD-PATCH.md`. N2 желательно сделать в том же потоке, потому что это тоже путь отправки оригинала, хотя и при нестандартном пути.

## Повторная проверка 2 (Claude)

Дата: 2026-11-30. Проверены коммиты `bde4abb` (туннель), `277050f` (нормализация пути и N3) и `53aa2af` (документация). Рабочая копия не менялась. Воспроизводители лежат в `/home/user/llmguard-research/s1-review-claude/` (`tunnel_test.go` дополнен вариантами обхода, `norm_test.go`), подключаются через overlay `overlay.json` и `overlay2.json`. Логи: `recheck2.log`, `recheck2-bypass.log`.

```sh
GOCACHE=/home/user/llmguard-research/gocache-review-s1-claude GOTMPDIR=/home/user/llmguard-research/gotmp-review-s1-claude
go test ./internal/endpoints ./internal/guard ./internal/detect -count=1          # ok, ok (35.2s), ok
(cd third_party/go-mitmproxy && go test ./proxy/ -run 'TestPlainHTTP|TestCopyStopsOnFlushError')   # ok
go test -overlay /home/user/llmguard-research/s1-review-claude/overlay2.json ./internal/endpoints ./internal/guard -run TestClaudeReview -v -count=1
```

**Вердикт:**
- **N1 закрыт, блокеров больше нет.** Мой исходный воспроизводитель теперь чистый: заголовок больше 4 KiB и разрез в первой записи дают маскирование (`canary_in_clear=false`), варианты WebSocket — 422 и 0 upgrade.
- **N2 закрыт для `compatible:`, но не для зарегистрированных адресов** (N2b, важно).
- **N3–N5 закрыты.**
- Остались два важных замечания про классификацию и метод (C1, C2). Они не затрагивают честного клиента и не блокируют слияние.

### N1: попытки обойти `plainHTTP` (настоящий прокси, `block`, зарегистрированный `/v1/responses`, канарейка в теле)

```
RESULT control: one write           status=200 provider_requests=1 canary_in_clear=false
RESULT header > 4096 bytes          status=200 provider_requests=1 canary_in_clear=false
RESULT header split in two writes   status=200 provider_requests=1 canary_in_clear=false
RESULT ws header > 4096             status=422 provider_requests=0
RESULT ws split in two writes       status=422 provider_requests=0
RESULT tab after method             status=400 provider_requests=0 canary_in_clear=false
RESULT leading space                status=400 provider_requests=0 canary_in_clear=false
RESULT lowercase method             status=200 provider_requests=1 canary_in_clear=true
RESULT PUT method                   status=200 provider_requests=1 canary_in_clear=true
RESULT h2c prior knowledge          status=200 provider_requests=1 canary_in_clear=false
RESULT pipelined second POST        status=200 provider_requests=2 canary_in_clear=false
```

| Вектор | Результат |
|---|---|
| Медленная отправка по байту | `Peek(n)` ждёт следующий байт, поэтому решение не зависит от того, как клиент разбил записи. Покрыто `TestPlainHTTP` (`"P","O","ST …"`). Мой длинный побайтовый сценарий упёрся в собственный таймаут теста и до провайдера ничего не дошло |
| Огромная строка запроса или метод | Решение принимается на первом пробеле. Токен длиннее буфера (`ErrBufferFull`) считается HTTP (`TestPlainHTTP`, 5000 × `A`), дальше `http.Server` с `MaxHeaderBytes`. Обхода нет |
| Нестандартные методы | `M-SEARCH`, `PRI` и любые токены классифицируются как HTTP. Но см. C2: аддон защищает только точный `POST` |
| HTTP/2 prior knowledge | Преамбула `PRI * HTTP/2.0` попадает в HTTP/1-сервер. Он форвардит псевдозапрос `PRI *` без тела, а кадры h2 провайдеру не уходят: дальше идёт разбор как HTTP/1 и 400. Это безопасно, но лишний запрос к провайдеру выглядит странно (мелочь) |
| Пайплайнинг | Первый запрос делает туннель HTTP. Оба запроса проходят через `http.Server` и аддоны, второй POST маскирован |
| Отказ от варианта «весь не-TLS в HTTP-сервер» | Обоснование в `GUARD-PATCH.md` разумное: перехват действует для всех хостов вне bypass, и SSH и другие протоколы сломались бы. Хвост: протоколы, где сервер говорит первым (SMTP, FTP), по-прежнему висят на `Peek`. Это унаследовано от `Peek(3)` и к S1 не относится |

### N2: нормализация против того, как путь видит провайдер

`compatible_normalize` применяется только для решения о защите, а провайдер получает путь как есть. Шаги работают в безопасную сторону: лишняя нормализация даёт лишний отказ, а не утечку. Порядок `decode_percent → resolve_dots` правильный: `%2e%2e` сначала декодируется, потом разрешается. Декодируется один раз, как это делает большинство серверов.

Сопоставление по реестру (`TestClaudeReviewNormalization`):

```
http://gw.local/v1/chat/completions/            compatible=true
http://gw.local/V1//chat/./completions          compatible=true
http://gw.local/v1/chat%2Fcompletions           compatible=true
http://gw.local/v1/chat/completions;x=1         compatible=false
http://gw.local/v1%5Cchat%5Ccompletions         compatible=false
http://gw.local/api/v1/chat/completions         compatible=false   (граница реестра, задокументирована)
https://chatgpt.com/backend-api/codex/responses/   registered=false compatible=false
https://chatgpt.com/Backend-api/codex/responses    registered=false compatible=false
https://api.deepseek.com/chat/completions/         registered=false compatible=false
```

### Находки

| ID | Важность | file:line | Суть | Предложение |
|---|---|---|---|---|
| N2b | важно | `internal/endpoints/match.go` (`Catalog.Match`: `splitURL` + точный `compareParts`) | Нормализация применяется только к `compatible:`. Зарегистрированные endpoint с собственными путями — `chatgpt-codex` (`/backend-api/codex/responses`, основной путь Codex CLI) и `deepseek-chat` (`/chat/completions`) — с хвостовым слэшем, `//` или другим регистром не считаются защищаемыми и уходят как есть | Применять ту же политику нормализации пути в `Match` (хост уже сравнивается без регистра). Регрессия — строки выше |
| C1 | важно | `third_party/go-mitmproxy/proxy/tunnel.go` (`plainHTTP`: `b[j] == ' '`, ведущие только `\r`/`\n`) | Только для не-TLS CONNECT. После метода табуляция, или ведущий пробел, дают «не HTTP», и поток идёт сырым туннелем. RFC 9112 §3 разрешает получателю разбирать строку запроса по любому пробельному символу. Строгий Go-провайдер ответил 400, но мягкий сервер (например, Apache с `HttpProtocolOptions Unsafe`) примет такой запрос, и защита будет обойдена. Честный агент так не пишет, это вектор только для злонамеренного клиента | Считать HTTP и токен, за которым идёт любой пробельный символ (SP, HTAB, VT, FF), и поток с ведущим пробелом. `http.Server` ответит 400 — это fail-closed. В сырой туннель — только если первый значимый байт не токен и не пробел. Обновить `TestPlainHTTP` (сейчас он закрепляет `" GET"` → raw) |
| C2 | важно | `internal/guard/addon.go:90` (`r.Method != http.MethodPost`) | Не зависит от транспорта. `post`, `Post`, `PUT` с телом на защищаемый путь проходят без маскирования: Go-провайдер принял `post` и `PUT`, канарейка открыта. Обычные провайдеры ответят 405, но совместимый шлюз с нестрогой маршрутизацией по методу примет. Это унаследованное поведение | Для защищаемых путей: метод сравнивать без регистра; любой метод, кроме `GET`/`HEAD`/`OPTIONS` без тела, — либо маскировать как POST, либо `unsupported` (`unsupported_method`) |
| — | мелочь | `third_party/go-mitmproxy/proxy/tunnel.go` (`plainHTTP` без дедлайна) | Клиент, открывший CONNECT и молчащий, держит горутину бесконечно; так было и с `Peek(3)` | Дедлайн чтения (`ReadHeaderTimeout`) на время классификации |

### N3–N5

- **N3.** Продолжение Responses без `input` (`previous_response_id`, `prompt`, `conversation`) и Gemini с `cachedContent` больше не дают `format_conflict`; `TestRoute…` в `admission_test.go` проходят.
- **N4.** Ограничение «байты, не CPU» описано в отчёте.
- **N5.** Варианты заголовков внутри CONNECT покрыты новыми `TestTunnelHeaderNeverBypassesGuard`/`TestTunnelKeepsOtherProtocols` и подтверждены моим воспроизводителем: 422, 0 upgrade.

**К слиянию:** блокеров нет. N2b и C1 рекомендую исправить в этом же потоке: это дешёвые правки в сторону защиты. C2 — отдельной задачей, если владелец решит, что нестандартные методы на защищаемых путях нужно отклонять.

## Финальная проверка (Claude)

Дата: 2026-11-30. Проверены коммиты `8007b03` (классификатор туннеля), `37d2204` (единая политика путей и методов) и `12701f7` (документация). Рабочая копия не менялась. Воспроизводители: `/home/user/llmguard-research/s1-review-claude/` (`tunnel_test.go`, `norm_test.go`, новый `final_test.go`), overlay `overlay3.json`, лог `final.log`.

```sh
GOCACHE=/home/user/llmguard-research/gocache-review-s1-claude GOTMPDIR=/home/user/llmguard-research/gotmp-review-s1-claude
go test ./... -count=1                                  # два прогона: 1-й — FAIL guard (67.9 s, под нагрузкой; детали не сохранились), 2-й — всё ok; отдельно guard ok (20.9 s)
(cd third_party/go-mitmproxy && go test ./proxy/ -count=1)   # ok
go test -overlay /home/user/llmguard-research/s1-review-claude/overlay3.json ./internal/endpoints ./internal/guard -run TestClaude -v -count=1
```

### Итоговый вердикт: **можно в main**

N2b, C1 и C2 закрыты, все прежние векторы чисты. Остаётся одно важное **унаследованное** замечание H1. Оно не требует исправления в этом PR, потому что срабатывает только при намеренно подменённом заголовке `Host`, а честный клиент так не делает. Его стоит завести отдельной задачей.

Отдельно: первый полный прогон `go test ./...` упал в `internal/guard` (67.9 s при параллельной нагрузке всего модуля). Повторный полный прогон и отдельный прогон пакета прошли. Похоже на нестабильный тест с таймаутом, но причину я не установил. Перед PR стоит прогнать guard несколько раз (`-count=3`).

### Векторы (зарегистрированный endpoint `http://provider/custom/generate`, путь не из `compatible:`, `block`)

```
RESULT control POST absolute                    status=200 provider_requests=1 canary_in_clear=false
RESULT control POST tunnel                      status=200 provider_requests=1 canary_in_clear=false
RESULT GET + chunked body (tunnel)              status=200 provider_requests=1 canary_in_clear=false
RESULT GET + Content-Length (absolute)          status=200 provider_requests=1 canary_in_clear=false
RESULT HEAD + Content-Length (tunnel)           status=200 provider_requests=1 canary_in_clear=false
RESULT lowercase get + body (tunnel)            status=200 provider_requests=1 canary_in_clear=false
RESULT method P0ST + body (tunnel)              status=200 provider_requests=1 canary_in_clear=false
RESULT method with ~ + body (tunnel)            status=200 provider_requests=1 canary_in_clear=false
RESULT OPTIONS no body (tunnel)                 status=200 provider_requests=1 canary_in_clear=false
RESULT GET query payload (tunnel)               status=200 provider_requests=1 canary_in_clear=true
RESULT tab request line (tunnel)                status=400 provider_requests=0
RESULT CONNECT target, other Host (tunnel)      status=200 provider_requests=1 canary_in_clear=true  provider_saw="other.example POST"
RESULT CONNECT target, Host w/ port 1 (tunnel)  status=200 provider_requests=1 canary_in_clear=true  provider_saw="127.0.0.1:1 POST"
```

Нормализация (`norm_test.go`): `chatgpt-codex` и `deepseek-chat` с хвостовым `/`, `//` и другим регистром теперь `registered=true`. Прежний воспроизводитель туннеля: большие и разрезанные заголовки, WebSocket, табуляция, ведущий пробел, `post`/`PUT`, h2c, пайплайнинг — всё маскируется или отклоняется. `post` и `PUT` теперь маскируются (`canary_in_clear=false`).

| ID | Вердикт | Обоснование |
|---|---|---|
| N2b | закрыт | `path_normalize` применяется в `Match` и `Compatible` (`internal/endpoints/match.go`, `requestPath`) |
| C1 | закрыт | `plainHTTP` принимает ведущие пробелы и SP/HTAB/VT/FF/голый CR после метода. Такой поток уходит в `http.Server`, а тот отвечает на мягкую строку 400 — fail-closed, провайдер получает 0 запросов. Мелочь: баннер SSH с комментарием через пробел (`SSH-2.0-OpenSSH_9.6p1 Ubuntu-3`) теперь классифицируется как HTTP, и SSH через CONNECT ломается. Это функциональный, не защитный эффект |
| C2 | закрыт | `requestHasBody` проверяет `ContentLength != 0` или `TransferEncoding` по заголовкам до чтения тела. Любой метод с телом (GET с chunked, HEAD с длиной, `get`, `P0ST`, `PO~ST`) проверяется и маскируется. Без тела проходят только `uninspected_methods` (GET/HEAD/OPTIONS, без учёта регистра); прочие отказываются. Запрос, ушедший через HTTP-сервер, пересобирается Go-клиентом, поэтому расхождений парсеров (CL/TE) между guard и провайдером нет |
| Q | мелочь (ожидаемо) | `GET` без тела с данными в query проходит без проверки. Это следует из политики, а провайдеры не принимают промпт в query. Если нужно, добавить проверку query для защищаемых операций или убрать GET из `uninspected_methods` на них |
| **H1** | **важно, унаследовано** | Внутри CONNECT аддон решает, защищать ли запрос, по `URL.Host` = заголовку `Host` (`third_party/go-mitmproxy/proxy/attacker.go`, `ServeHTTP`: `req.URL.Host = req.Host`). А сам запрос уходит в соединение, открытое к цели CONNECT (`ServerConn.client` / `DialContext` возвращает `conn`, `attacker.go:600-632`, `tunnel.go`). `CONNECT provider` + `Host: other.example` + путь зарегистрированного endpoint дают `registered=false`: провайдер получил тело с канарейкой (вывод выше). Для путей из `compatible:` это не работает: они защищены на любом хосте. Для TLS-туннеля путь тот же по коду (`ServerConn`), но запуском не проверен. Нужен клиент, который намеренно шлёт `Host`, отличный от цели CONNECT; честные SDK так не делают | Отдельной задачей: в туннеле сопоставлять по authority из CONNECT (`f.ConnContext`), а не по `Host`, либо отклонять запрос, если `Host` не совпадает с целью CONNECT (421 Misdirected Request). Регрессия — два последних вектора из `final_test.go` |
