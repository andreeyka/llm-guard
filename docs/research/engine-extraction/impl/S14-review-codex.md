# S14: рецензия стоимости правил

Проверен `887a146e6f62ef66f83e009124dbedb7e27f571d`, ветка `andreeyka/s14-rule-cost`, изменения относительно `38a0704`. Рецензент: Codex. Код автора не менялся, отчёт не закоммичен.

**Блокеров с воспроизводимым пропуском совпадения не найдено.** Проверка общих механизмов и дополнительный дифференциальный тест на генерируемых regex не выявили расхождений с `regexp.FindAllStringSubmatchIndex`. Это не доказательство отсутствия любых контрпримеров. Есть два важных замечания: дополнительная проверка оболочек маркеров не получила отдельного учёта scan bytes; CI-сравнение может успешно завершиться без единого измерения. Есть одно замечание к полноте постоянных тестов.

В рабочей копии во время проверки автор продолжил работу: появились временные тесты и изменения anchors/geocoord/rules. Они **не входят в эту рецензию**. Для окончательных проверок сделан отдельный снимок через `git archive 887a146 engine scripts/bench-masking.sh` в `/home/user/llmguard-research/s14-review-codex/snapshot`, без создания ветки/worktree и без изменения исходной рабочей копии.

## Таблица находок

| ID | Важность | file:line в 887a146 | Суть | Предложение |
|---|---|---|---|---|
| I1 | важно | `engine/placeholder/codec.go:179`, `engine/placeholder/codec.go:184`; вызывающий код `engine/detect/engine.go:158` | Новый findEnvelopes отдельно ищет стартовый байт, затем запускает anchored regexp для каждого кандидата. Но ScanBounded не принимает meter, а detect по-прежнему резервирует только `len(text)+1` для всей операции. Например, на повторениях `<GODLP_EMAIL_AAAAAAA!` regexp читает длинный невалидный префикс, после отказа pos увеличивается лишь на 1 и IndexAny повторно читает тот же участок. Это дополнительное чтение вне прежнего единственного FindAll, не отражённое в ScanBytes. Сопоставление остаётся bounded/линейным; это не найденная утечка или бесконечная работа, а несоответствие заявленному measured-учёту отдельных проходов и проверок. | Передавать meter/бюджет в metered вариант envelope scan и оплачивать поиск и проверки, как regexMatcher; либо доказать и резервировать консервативную суммарную границу для обоих проходов. Добавить тест большого числа near-miss оболочек с малым ScanBytes. Не возвращать частичный список токенов как успех при исчерпании. |
| I2 | важно | `scripts/bench-masking.sh:49`, `scripts/bench-masking.sh:59`, `scripts/bench-masking.sh:64` | Проверка CI молча успешна без измерений: пустой результат `BENCH`/нулевые rounds либо строки без cpu-ns/op дают exit 0 и только заголовок таблицы. `cpu` не сбрасывается между строками, неполные пары base/head просто пропускаются. Реальный awk из скрипта воспроизведён на пустом вводе и двух строках без CPU — оба exit 0. Таким образом CI не гарантирует, что порог вообще проверялся. | Проверять rounds>0, наличие положительной метрики в каждой строке, непустой ожидаемый набор кейсов и обе стороны каждого кейса; отсутствие измерений — ошибка, а не PASS. Сбрасывать cpu перед разбором строки. На платформах без threadCPU явно сообщать unsupported/skip с отдельной политикой CI. |
| M1 | мелочь | `engine/detect/matcher_parity_test.go:83`, `engine/detect/matcher_parity_test.go:90`; `engine/maskcore/field_cache_test.go:264` | Постоянный matcher fuzz генерирует только тексты при фиксированном built-in catalog. Поэтому новый общий анализатор AST проверен на ограниченном наборе форм выражения; пользовательские YAML могут содержать другие finite alternatives/квантификаторы/flags. Новый observe-cache тест хорошо проверяет разделение enforce/observe, но не отдельную матрицу revision/endpoint/path/TTL именно observer. | Добавить генератор небольших regex и текстов с oracle FindAll, включая captures, assertions, scoped flags, Unicode, пустые ветви, limits 0/1/3/-1. Расширить cache tests сменой revision и scoped field context для observe. Внешний тест этой рецензии даёт стартовый набор без изменения production-кода. |

## Проверка консервативности механизмов

| Механизм | Почему отбор должен сохранять совпадения | Проверено / ограничения |
|---|---|---|
| Стартовые байты оболочек | Каждая текущая ветка grammar начинается с `<`, `~` либо `[`. `\A` добавлен в noncapturing wrapper, номера групп сохранены. Совпадения ASCII, без assertions и пустых ветвей; максимальная длина ограничена maxTokenBytes. После успеха переход к match.end сохраняет non-overlap FindAll. | Сверены все ветки compileEnvelope, включая foreign Python suffix до 19 цифр, typed/readable/legacy/tilde; существующие guard-проверки ограничивают длину имён. Паритет и fuzz проходят. Доказательство опирается на **текущую** grammar: при новых стартовых байтах/форматах нужна синхронная правка и тест. Учёт — I1. |
| exactStrings и отмена факторизации | Literal folding использует тот же foldRune, что automaton.scanFolded. Concat — произведение finite sets, alternate — объединение, bounded repeat — объединение степеней; превышение лимита возвращает unknown, а не урезанное множество. Наличие пустой строки даёт score=0, поэтому такой набор не объявляется обязательным литералом. Assertions и неизвестные операции не превращаются в пустую строку. | Общий префикс альтернатив, optional suffix, finite классы, вложенные группы, case folding проверены чтением и внешним generated parity. Case-sensitive literal тоже folded в prefilter: это может добавить ложных кандидатов, но окончательный regexp сохраняет чувствительность к регистру. |
| Выбор bounded anchor | betterAnchor меняет приоритет уже выведенных обязательных literals; не делает необязательное обязательным. Prefix distance складывается через addWidth; unbounded/overflow остаётся -1. Склеенный literal получает расстояние до начала склейки, не до её конца. | Проверены finite и unbounded альтернативы, соседние finite подвыражения. Для folded Unicode location восстанавливается по числу исходных рун; проверены K/k, ſ/s, é/É, кириллица/не-ASCII. |
| Alphabet runs | Алфавит — надмножество всех consuming runes AST. compileAlphabet отказывается от `^`, `$`, `\b`, `\B`, любых контекстных assertions и AnyChar: regexp по изолированному run не получает искусственную границу. minLen=0 остаётся на full-search пути. Invalid UTF-8 тоже идёт через исходный regexp. | Расширение на bounded/no-strong-anchor безопасно при этих guard-условиях. Проверены границы окон, Unicode и invalid bytes, greedy/lazy, captures. Limits сравнивались с FindAll. |
| Фильтры ветвей | alternativeBranches распределяет только первую top-level альтернативу через concat, не вынимает ветку из optional/repeat. Скобки Capture можно удалить для анализа необходимых условий, не для окончательного match. При >16 ветвей анализируется исходное выражение целиком. Внутри run достаточно выполнения **любой** ветви; inventory — всего run, что даёт только дополнительные кандидаты. | minimum width, нижняя граница числа digit groups и requiredPresence консервативны; существующий minDigitGroups учитывает возможное слияние соседних числовых групп. Нулевые/optional части не завышают обязательное число. Прогоны с Unicode/ASCII цифрами и альтернативными ветками проверены. |
| Banlist при компиляции | Каждый entry ранее вычислялся как pythonLower(entry) при проверке; теперь эта же чистая функция вызывается один раз в compileRule. Новый срез отделён от catalog.Rule. Сравнение lower и normalized value не поменялось. | Единственный production-вызов banned использует compiledRule. ASCII fast path применим только когда **весь** текст ASCII; при первом non-ASCII возвращается к прежнему caser. Сохраняются Unicode context-sensitive lowercase и различие lowercase/simple-fold. Тест caser equivalence проходит. |
| Automaton byte classes | Все встречающиеся folded bytes имеют отдельные классы; отсутствующие в любом pattern могут иметь общий класс 0, поскольку ни один trie edge по ним не существует. ASCII uppercase получает класс lowercase до построения trie. Failure/output links строятся тем же BFS. | uint8 не переполняется: ASCII folding объединяет 26 пар, число различных folded byte values не больше 230 (+нулевой столбец). UTF-8 bytes не склеиваются произвольно; Unicode folding остаётся отдельным этапом. Parity проверяет в том числе prefilter possible, а не только конечный regexp. |
| Batch charge anchorBounds | Перед обходом берётся RemainingScanBytes. Каждый исследуемый байт стороны увеличивает examined; за предел allowance чтение не продолжается. Все выходы после обхода вызывают ChargeScanBytes. Конец по width/cap не превращает недоказанное окно в успех. | На успехе стоимость основного прохода равна старой сумме единичных списаний. На отказе Failure.Requested теперь aggregate, это описано автором. Существующая коррекция позиции к RuneStart после основного прохода сама не измеряется; она не добавлена S14, поэтому это не регрессия пакетного списания, но буквальное утверждение «каждое чтение» шире текущей реализации. |

### Бюджет scanMeter

В `findInRuns` новый inventory проход оплачивается отдельно (`matcher.go:269`); исходное разбиение runs списывает свой pos-charged, включая отвергнутые участки. Regexp по принятому run отдельно резервирует его длину (`:280`), fallback по всему полю также резервируется до вызова. Выход при лимите совпадений списывает хвост накопленного чтения. В новых фильтрах не найден путь, где целый отвергнутый run выпадает из scanMeter. Тесты TestMatcherChargesEveryByte/StopsAtBudget/EngineChargesRejectedRuns проходят.

Учет WorkBudget — стоимость проходов и окон, не подсчёт внутренних переходов Go regexp NFA. I1 относится именно к **новому внешнему** циклу поиска и отдельных regexp-вызовов; его нельзя обосновать только тем, что каждый вызов внутри имеет bounded window. Запас бюджета из других фаз не заменяет явное списание этой фазы.

## Observe cache: ключ и инвалидация

Проверены `field_cache.go`, `mask_cache.go`, staging и ObserveRules:

- Ключ включает cache pepper, SessionKey, Revision, wire format, selector. Для observer используется отдельный selector `observe-field`/`observe-scoped-field:<Endpoint>`. Поэтому cache miss enforce не может стать hit observer с пустыми findings, и наоборот.
- Field.Key и Structure кодируются с длинами; при scope добавляется Path, Endpoint включён в selector. Здесь нет неоднозначности разделителей в произвольном JSON text/key.
- ObserveRules копирует Turn, сбрасывает pending, создаёт собственный бюджет и batch. Ошибка Mask вызывает DiscardCache; успех публикует только observer batch. Findings копируются в fieldRecord, source/result occurrence offsets и CoveredBy создаются заново для текущего запроса, не кэшируются как готовые события.
- Mode из field key убран обоснованно: кэшируется сырой DetectField, не готовые replacement pairs/redaction. Выдача алиасов и current snapshot обрабатываются после чтения findings.
- Revision задаётся хостом/public Engine; новый ruleset revision меняет key, прежние записи недоступны и удаляются обычным TTL/лимитами. В public Engine revision также связывается со scope/key epoch. Сам Turn не проверяет, что вызывающий действительно сменил Revision при смене движка — это уже существующий контракт ядра, не новая изоляция по одному bool Observing.
- Физическое чтение cache key оплачивается FieldHashBytes; replay сохраняет logical candidates/tokens/occurrences, не начисляет неисполненный regexp scan. Не найдено пропуска чувствительного enforce finding из-за нового observer key.

## Дополнительные контрпримерные тесты

Внешний файл: `/home/user/llmguard-research/s14-review-codex/review_test.go`. Подключён через Go overlay, в репозиторий не добавлен.

`TestReviewGenerated`: детерминированный seed 721, 100 000 сгенерированных выражений глубины 3 (невалидные Go regexp пропускаются), до 12 текстов на выражение. Использует exampleMatch только как генератор; oracle — исходный Go regexp. Проверяется реальный compileMatcher + compilePrepass + prepare + possible + find, включая submatch byte offsets. Тексты содержат соседний ASCII, цифровой контекст, K/ſ/é/中, newline, дублирование совпадения и invalid UTF-8. Внешний matcher-test **без** possible также отдельно прошёл до этого.

`TestReviewFeatureCases`: отдельная матрица `(?m)`/`(?s)`, scoped `(?i)` и `(?-i)`, `\b`, пустые совпадения, captures, общие префиксы, вложенные альтернативы и lazy quantifiers; limits -1/1/3. Все сравнения прошли в снимке 887a146.

Ни один из этих результатов не позволяет обещать «анализатор не может ошибиться»: это сильное экспериментальное покрытие вместе с разбором условий, но не формальное доказательство для любого AST. Постоянный fuzz, изменяющий также pattern, полезнее для дальнейшего развития механизма (M1).

## Скорость и пределы вывода

Результаты автора согласованы между wall-time и thread CPU: выигрыш порядка 1.7–1.9 раза намного больше обычного шума коротких прогонов; общий характер изменений соответствует профилю. Самостоятельный полный before/after benchmark и повтор 69 696-строчного дампа в эту рецензию не входили. Проверялись код harness, parity tests, текущая suite и дополнительные adversarial tests.

Thread CPU с LockOSThread исключает ожидание планировщика, но не является всей CPU-стоимостью процесса: параллельные GC workers в этот счётчик не входят. Поэтому его разумно показывать вместе с wall-time/allocations, как сделано в отчёте. Minimum-of-rounds не даёт доверительного интервала; для подтверждения узких процентов нужны более длинные серии. Это не опровержение большого выигрыша S14.

Сравнение benchmark-скрипта должно сначала гарантировать, что оно что-то измерило (I2). Внешняя проба выполнила **точный awk из снимка** на пустом вводе и строках `base/head BenchmarkX-2 3 100 ns/op`: оба раза exit=0, только шапка таблицы. Исправление не требует менять сами matcher-оптимизации.

## Команды и результаты

Все Go-команды запускались с `-p 1`; cache/temp на диске:

```sh
export GOCACHE=/home/user/llmguard-research/gocache-review-s14
export GOTMPDIR=/home/user/llmguard-research/gotmp-review-s14
```

Первая suite в рабочей копии (до выявления параллельных изменений): `go test -p 1 ./...` — PASS всех пакетов (engine 20.167s, detect 9.074s, maskcore 5.422s); `go vet -p 1 ./...` — exit 0; gofmt по tracked Go files — пусто. Race detect/maskcore/placeholder — PASS (93.380s/38.789s/1.911s), но эти запуски перекрылись с работой автора, поэтому окончательный вывод опирается на закреплённый снимок ниже. Один первоначальный fuzz/build столкнулся с изменением anchors.go, один запуск — с удалением временного zz_addr_test.go; это не дефекты 887a146.

В снимке `snapshot/engine`, с `GOWORK=off`:

```sh
go test -p 1 -overlay /home/user/llmguard-research/s14-review-codex/snapshot-overlay.json ./detect -run TestReview -count=1
# PASS, 19.491s
```

Окончательные результаты в закреплённом снимке:

- `go test -p 1 ./...` — PASS всех пакетов, engine 21.687s, detect 9.050s, maskcore 4.104s.
- `go vet -p 1 ./...` — exit 0; `gofmt -l .` — пусто.
- `GOMAXPROCS=2 go test -p 1 ./detect -run '^$' -fuzz '^FuzzMatcherEqualsFindAll$' -fuzztime=30s -parallel=1` — PASS, 607 executions, 31.449s. Большая часть — baseline seeds (520), поэтому это короткая дополнительная проверка, не широкое исследование fuzz-пространства.
- `GOMAXPROCS=2 go test -p 1 ./placeholder -run '^$' -fuzz '^FuzzFindEnvelopes$' -fuzztime=10s -parallel=1` — PASS, 42 543 executions, 11.218s.
- `go test -p 1 -race ./detect ./maskcore ./placeholder` — PASS, race reports нет; 120.531s / 31.507s / 2.182s.

Исходники и временные файлы автора не удалялись и не редактировались; добавлен только этот Markdown.
