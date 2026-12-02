# План исправлений аудита: движок маскирования `engine`

> Аудит: [`docs/audit/02-masking-engine.md`](../02-masking-engine.md), ревизия `55c3157` (`v0.1.0`).
> План построен на ветке `andreeyka/app-audit` (`9c44083`). Каждая находка и каждый
> её под-дефект проверены по текущему коду. Ссылки `файл:строка` даны относительно
> корня репозитория и относятся к `9c44083`.

## §1. Сводка

### Вердикты

| ID | Вердикт | Приоритет | Поток | Суть после проверки |
|---|---|---|---|---|
| `BUG-ENG-01` | CONFIRMED | P1 | EN-1 | JSON-дорожка `WireStream.restore` требует правок по возрастанию `Start`, а `pointOf`/`positionOf`/`fieldWalker.object` дают их не по порядку. Правка выпадает или маркер обрезается до головы, при этом `Restored()` ложно считает его восстановленным |
| `BUG-ENG-02` | CONFIRMED | P2 (аудит: P1) | EN-1 | `close()` при сбое upstream теряет кадр, завершённый одиночными `\r`. В трафике провайдеров не встречается |
| `SEC-ENG-03` | PARTIAL | P2 (аудит: P1) | EN-5 | (a) верно: при `format_mismatch` захват идёт по формату из `Begin`, но хосты передают одинаковый формат. (b) порядок верен частично: лишний O(n)-проход. (c) «дедупликация/детерминизм» — не дефект |
| `SEC-ENG-04` | CONFIRMED | P1 | EN-2, EN-3 | Все 7 под-векторов подтверждены. Общая причина: правило «член вне реестра читается целиком» действует только на верхнем уровне (см. §2.1) |
| `SEC-ENG-05` | PARTIAL | P3 (аудит: P2) | EN-5 | Склейка через `\x00` неинъективна, но поля `Scope` у всех хостов доверенные, а записи кэша детерминированы. Это укрепление, а не утечка |
| `SEC-ENG-06` | CONFIRMED | P3 (аудит: P2) | EN-7 | Регулярка тильды принимает 25 неизвестных кодов. Сам формат `~g…~` с `849126b` никто не выпускает: удаляем его целиком |
| `DOS-ENG-07` | PARTIAL | P3 (аудит: P2) | EN-5 | Пробельные строки и неопределённые байты `Auto` считаются прогрессом. Но idle-таймер никогда не защищал от медленной отдачи: это соответствие контракту, а не DoS. BOM-часть аудита — не дефект |
| `DOS-ENG-08` | PARTIAL | P2 | EN-8 | Суффиксный массив (~4N) строится без учёта памяти и без `ctx`, только при алиасах или структурах. Исправление из аудита (`ChargeNewText` + `ChargeScanBytes` по чанкам) ломает большие запросы: заменено |
| `DOS-ENG-09` | CONFIRMED | P2 | EN-9 | `MemoryStore` — хранилище плагина CPA по умолчанию, у него нет общего предела. Снимок цепочки копируется целиком на каждый ход |
| `BUG-ENG-10` | CONFIRMED | P2 | EN-6 | `Reveals` работает с нулевым `WorkBudget`, который лениво становится потолком `DefaultWorkLimits()` |
| `DOS-ENG-11` | PARTIAL | P3 (аудит: P2) | EN-6 | `compoundSnippet` ищет по всему полю. `Compile` не передаёт `ctx` в проверку примеров. Размеры `RuleYAML`/`Cases` консоль уже ограничивает |
| `SEC-ENG-12` | NOT-A-BUG | — | (EN-5, гигиена) | После `Finish` ни один хост не держит `Exchange`. Обнуление в Go ничего не гарантирует, ключ — копия ключа процесса. Берём только дешёвый сброс ссылок |
| `BUG-ENG-13` | NOT-A-BUG | — | (EN-5, комментарий) | Запись кэша — детерминированная мемоизация (`placeholder.ForValue(key, v)`). Предложенная аудитом правка держит пины кэша на время `Emit` и теряет их на пути отказа |
| `BUG-ENG-14` | CONFIRMED | P2 | EN-7 | В `reserved` нет `[`/`]`. Захват `opaque_tokens` глотает `[dlp:…]`, и на следующих ходах запрос отказывается с `invalid_opaque_component`. Репро из аудита неверно |
| `LOW-ENG-15` | CONFIRMED | P3 | EN-7 | `protectAliasSpans` режет находку структуры. Тогда `maskField` отказывает с `invalid_input` |
| `LOW-ENG-16` | CONFIRMED | P3 | EN-4 | Ответы: `refusal`, `function_call`, `server_tool_use`/`mcp_tool_use`, `mcp_call`, `code_interpreter_call`, `executableCode`. Причина общая с SEC-ENG-04: второй, ручной обход тех же форм |
| `LOW-ENG-17` | CONFIRMED | P3 | EN-1 | После `fail` не сбрасывается `s.size`, а `framer.pending` остаётся удержанным |
| `LOW-ENG-18` | CONFIRMED | P3 | EN-5 | `Restore` и `StartStream` классифицируют media type × framing по-разному. Doc-комментарий неверен. Аудит пропустил пару SSE+`JSONDocument` |
| `LOW-ENG-19` | PARTIAL | P3 | EN-5 (19.1), EN-6 (19.2–19.4) | 19.1–19.4 подтверждены. 19.5 (`time.Now()` для `Timing`) — не дефект: длительности меряются монотонными часами |

Итого: **CONFIRMED — 11**, **PARTIAL — 6**, **NOT-A-BUG — 2**, **DUPLICATE — 0**.

### Потоки

| Поток | ID | Модуль(и) | Владение файлами | Зависит от | Размер | Тяжёлые тесты | Риск фильтра |
|---|---|---|---|---|---|---|---|
| EN-1 | BUG-ENG-01, BUG-ENG-02, LOW-ENG-17 | engine | `engine/internal/protocol/{wire_stream.go,sse.go}`, новый `wire_stream_test.go` | — | S | нет | нет |
| EN-2 | SEC-ENG-04 §4.1, 4.3–4.7 | engine | `engine/internal/protocol/{registry.go,request.go,credentials.go,fragments.go}`, тесты протокола, `docs/engine/contract.md` §«Реестр форматов» | — | L | bench-masking | нет |
| EN-3 | SEC-ENG-04 §4.2 | engine | те же `registry.go`/`request.go`/`fragments.go` + `fields.go` (`descriptions`) | EN-2 | M | bench-masking | нет |
| EN-4 | LOW-ENG-16 | engine | `engine/internal/protocol/{response.go,wire_events.go,request_responses.go}` | EN-1, EN-3 | M | нет | нет |
| EN-5 | SEC-ENG-03, SEC-ENG-05, DOS-ENG-07, LOW-ENG-18, LOW-ENG-19.1, SEC-ENG-12 (гигиена), BUG-ENG-13 (комментарий) | engine | `engine/{exchange.go,events.go,stream.go}`, `docs/engine/contract.md` §§ запрос/поток/восстановление | — | M | bench-masking | нет |
| EN-6 | BUG-ENG-10, DOS-ENG-11, LOW-ENG-19.2–19.4 | engine | `engine/{evaluate.go,policy.go}`, `engine/internal/maskcore/private_copy.go`, `engine/internal/ruleset/*`, `engine/internal/catalog/exception.go`, одна строка `engine/exchange.go` | EN-5 (одна строка `exchange.go`) | M | нет | нет |
| EN-7 | SEC-ENG-06, BUG-ENG-14, LOW-ENG-15 | engine | `engine/internal/placeholder/*`, `engine/internal/detect/layout.go`, `engine/internal/maskcore/fields.go` | — | S | bench-masking | нет |
| EN-8 | DOS-ENG-08 | engine | `engine/internal/maskcore/turn.go` (`literalIndex`), `engine/bench_test.go` | — | S | bench-masking + новый `BenchmarkMaskingAliases` | нет |
| EN-9 | DOS-ENG-09 | engine, plugins/cliproxy | `engine/internal/state/memory.go`, `engine/state.go`, `plugins/cliproxy/internal/guard/{engine.go,config.go}`, `docs/plugins/cliproxy.md`, `MIGRATION.md` | (с планом плагина — порядок по `config.go`) | M | нет | нет |
| EN-10 (необязательный) | — (`SEC-CON-08`, план консоли) | engine | `engine/policy.go`, `engine/internal/ruleset/ruleset.go` | EN-6; потребитель — CO-4 консоли | S | нет | нет |

### Порядок и параллельность

- **Волна P1:** EN-1 ∥ EN-2, затем EN-3 после EN-2.
- **Волна P2:** EN-5, EN-7, EN-8, EN-9 ∥ (их файлы не пересекаются). EN-6 идёт после EN-5. EN-4 идёт после EN-1 и EN-3.
- **Одновременно:** до 4 потоков подсистемы (EN-1, EN-2, EN-5, EN-7 или EN-8). Ограничение — машина (одна команда `go` за раз на воркер, `bench-masking` занимает CPU на 2–3 минуты), а не файлы. Замеры `bench-masking` разных потоков запускать по очереди, иначе соседние замеры шумят.
- **Обязательные цепочки:** EN-2 → EN-3 → EN-4 (общий `registry.go` и общая модель форм). EN-1 → EN-4 (оба трогают JSON-дорожку ответа). EN-5 → EN-6 (`exchange.go`).
- **Тестовые файлы:** каждый поток кладёт регрессионные тесты в **новый** файл со своим именем, а не в `engine/conformance_test.go`. Так потоки не конфликтуют при слиянии. Править существующие тесты можно, если меняется задокументированное поведение.

## §2. Межмодульные изменения

### 2.1. Главный архитектурный вопрос: SEC-ENG-04 и LOW-ENG-16 — одна причина

Проверка подтверждает: это не 7 + 4 отдельных случая, а два системных разрыва.

1. **Полнота обхода объявлена только для верхнего уровня.** `requestMembers` (`engine/internal/protocol/registry.go:288-397`) и `redaction.members` (`registry.go:515-530`) реализуют модель «каждый член объявлен, необъявленный читается целиком». Ниже верхнего уровня модели нет:
   - обработчики сообщений, частей, элементов и инструментов (`chatMessage` `registry.go:807`, `item` `request.go:161`, `textOf`/`contentOf`, `descriptions` `fields.go:150`) читают только известные им ключи и **молча пропускают** все остальные. Отсюда `messages[].name` (4.3), всё в `tools[]` кроме `description` (4.2), не-объект `systemInstruction` (4.5);
   - вид `option` (`registry.go:534`) ничего не проверяет (4.6), в том числе `toolConfig` (4.1);
   - `stringsOf` пропускает «технические» имена на любой глубине (`registry.go:96`, 4.7);
   - реестр учётных данных знает только члены верхнего уровня (`credentials.go:66-83`). Вложенный запрос того же формата (`generateContentRequest`) в него не попадает (4.4);
   - `everyString` читает только строки, без структур `GeoPoint`/`GeoBox`. Поэтому координаты в необъявленном члене не распознаются как структура.
2. **Ответ обходится вторым, независимым кодом.** `responseRestorer` (`response.go:82-234`) и `WireStream.inspect` (`wire_events.go`) заново, вручную выбирают подмножество тех же частей и элементов, которые запросная сторона уже описала в `partRegistry`/`responsesItems`/`geminiMembers`. Паритет ничем не обеспечен. Каждый тип, добавленный в запросный реестр, забывается в ответе (LOW-ENG-16).

**Решение — «закрытые формы» (shapes).** Модель верхнего уровня распространяется на каждый объект, который обходчик знает:

- `shape` — именованная таблица `член → вид` для одного вида объекта: сообщение формата, часть данного `type`, элемент Responses данного `type`, инструмент данного `type`, `toolConfig`, `generationConfig` и т. д.;
- **член, которого нет в форме, читается целиком** (`readWhole`: ключи, строки и структуры через `fieldWalker`). Так покрытие полно по построению: новый или неизвестный член провайдера не проходит мимо правил, а `Coverage.Complete` остаётся честным без ложных отказов;
- **неизвестный дискриминатор** (неизвестный `type` части или элемента, неизвестный член union Gemini) по-прежнему даёт отказ `unsupported_input`. Без формы не известно, где в объекте ссылки и подписи, которые нельзя переписывать (`TestUnknownContentPartsRefuse` сохраняется);
- виды членов — закрытый набор: `text`, `content`, `arguments` (JSON-объект), `encodedArguments` (JSON в строке), `identifier` (не читается, токен, иначе отказ), `scalar` (null/bool/number, иначе отказ), `token` (рекурсивно только токены-идентификаторы и скаляры, ключи — токены, иначе отказ), `opaque` (медиа и подписи, текста нет), `credential` (реестр `providerCredentials`), `schema` (JSON Schema, EN-3), вложенная форма или список форм, `readWhole`;
- **ответ обходится теми же формами** в режиме восстановления (EN-4): сообщение Chat, части Claude, элементы Responses и части Gemini в ответе — это те же формы, что в запросе. Различие одно: в ответе неизвестный дискриминатор не отказ, а `readWhole`, потому что восстановление заменяет только выданные маркеры и алиасы.

**Что остаётся точечным.** Потоковые дельты (`delta.refusal`, `response.refusal.delta`, `response.mcp_call_arguments.delta` и т. п.) — это события, а не формы объектов. Их описывает отдельная декларативная таблица семейств событий в EN-4, а не код в `switch`.

**Разбивка.** Каркас форм и все члены, кроме инструментов и схем, делает EN-2 (L). Инструменты и JSON Schema — EN-3 (M). Ответ на тех же формах — EN-4 (M). Так каждый поток умещается в одну сессию, а общий `registry.go` правится строго последовательно.

### 2.2. Публичный API и вызывающие

| Поток | Изменение публичного API | Вызывающие вне `engine` | Кто правит |
|---|---|---|---|
| EN-1…EN-8 | нет. Снимок `engine/rules/testdata/api.txt` не меняется. Сигнатуры `engine.Compile`, `Evaluate`, `rules.Compile`, `Exchange.*` сохраняются | — | — |
| EN-7 | ломающее **поведение**: формат маркера `~g<код><id>~` больше не распознаётся (ни восстановление, ни защита от повторной детекции) | хостов нет; форматом владеет только движок | EN-7, запись в `MIGRATION.md` |
| EN-2/EN-3 | ломающее **поведение**: опции с не-токенными значениями и необъявленные члены внутри сообщений, частей и инструментов теперь отказываются или читаются правилами | хосты не меняются; меняется отказ `unsupported_input` для нестандартных тел | EN-2/EN-3, `MIGRATION.md` + `docs/engine/contract.md` |
| EN-9 | `engine.MemoryStoreOptions` получает обязательное поле `MaxBytes int64`; ноль → `CodeInvalidOptions` из `NewMemoryStore` | `plugins/cliproxy/internal/guard/engine.go:121` (единственный продуктовый вызов); тесты `engine/helpers_test.go:146`, `engine/review_test.go:175`, `engine/conformance_test.go:557,588,625` | EN-9 правит всех. Новый ключ `history.max_bytes` в конфиге плагина со значением по умолчанию |

Корневой модуль (`internal/guard`, `cmd/llm-guard`) и `console/` не затронуты ни одним потоком. Тег `engine` выпускается первым, затем `plugins/cliproxy` (EN-9) — по `docs/release.md`.

### 2.3. Требования к другим подсистемам

- **Плагин (`docs/audit/plan/04-*.md`):** EN-9 правит `plugins/cliproxy/internal/guard/config.go` (новый `history.max_bytes`, значение по умолчанию, валидация `> 0`). План плагина `BUG-PLG-06` тоже правит валидацию этого файла. Координатору нужно упорядочить EN-9 и поток плагина по `config.go` (рекомендую: EN-9 первым, правка у него маленькая).
- **Прокси:** изменений нет. Корневой прокси уже ограничивает тело запроса тем же лимитом (`internal/guard/addon.go:274`) и использует долговременное хранилище истории, а не `MemoryStore`.
- **Консоль:** изменений нет. Ограничения на `RuleYAML` и `Cases` (`console/inspector/editor.go:26`, `service_rules.go:252,459`) остаются; EN-6 добавляет защиту на стороне движка.

### 2.4. Ломающие изменения (сводно, для `MIGRATION.md`)

1. **EN-2/EN-3.** Члены-опции (`temperature`, `reasoning`, `tool_choice`, `safetySettings`, `toolConfig` …) проверяются по виду. Числовые принимают только число/булево/null, перечисления и структурные — только токены. Иначе отказ `unsupported_input`. Необъявленные члены внутри сообщений, частей и инструментов читаются правилами (раньше игнорировались). Не-объект `systemInstruction` — отказ.
2. **EN-3.** Правила читают все строковые значения JSON Schema (`title`, `default`, `const`, `enum`, `examples`, `$comment`, …), кроме синтаксиса (имена свойств, `type`, `format`, `$ref`, `pattern`, `required`). Находка в `enum`/`const` маскируется маркером, и маркер восстанавливается в ответе.
3. **EN-7.** Устаревший формат маркера `~g…~` удалён.
4. **EN-9.** `MemoryStoreOptions.MaxBytes` обязателен. В плагине `history.max_bytes` (по умолчанию 256 MiB) ограничивает память истории; при переполнении вытесняются самые старые цепочки, и их продолжения получают `missing_parent`.
5. **EN-5.** `Restore`/`StartStream` классифицируют ответ одинаково. Пара «JSON media type + `RawSSE`» теперь восстанавливается как SSE (раньше — молча пропускалась). Пара «SSE + `JSONDocument`» в буфере — по той же таблице.

### 2.5. Оценка флага `PolicySpec.IgnoreExceptions` для `SEC-CON-08` (по запросу координатора; поток необязательный)

**Вписывается в модель, дёшев (S, ~1 ч) и чище фильтрации YAML в консоли.** Обоснование по коду:

- **Одна точка сборки.** Все исключения всех слоёв (встроенные, слои, паки, консольный слой) собираются в одно поле `catalog.Catalog.Exceptions` (`engine/internal/catalog/load.go:22,219`). `ruleset.Compile` (`engine/internal/ruleset/ruleset.go:62-125`) получает полный каталог `full` и только потом вызывает `checkExamples` и `detect.New`. Флаг сводится к одной строке перед ними: `if in.IgnoreExceptions { full.Exceptions = nil }`. Консольному плану, наоборот, нужно чинить YAML каждого слоя через `yaml.Node` и помнить о паках.
- **Evaluate покрыт автоматически.** Проверка примеров в редакторе берёт исключения из скомпилированного набора (`engine/evaluate.go:804`, `ev.primary.set.Catalog.Exceptions`), а `Set.ExceptionsYAML` станет пустым. Других потребителей исключений в `engine` нет (`grep -i exception engine/*.go`).
- **Ревизия различается.** Флаг добавляется в `settings` из `Bound` (`engine/policy.go:225`). Политика без исключений получает свою `Revision`, поэтому её кэш и кэш оценки консоли не смешиваются с полной политикой.
- **Чего флаг не закрывает.** Ошибки разбора слоя исключений (неверный YAML) по-прежнему возвращает `Compile`. Это не оракул значений, но консольный план должен это учесть. `Orphans` и `Expires` относятся к консольным правкам правил, а не к исключениям, их не трогаем.
- **API.** Новое поле `PolicySpec.IgnoreExceptions bool` в пакете `engine`, нулевое значение означает прежнее поведение. Снимок `engine/rules/testdata/api.txt` не затрагивается (он описывает `engine/rules`). Вызывающий — только консоль (`console/evaluation`, `console/inspector`, `console/rulesmgr`); её правит поток консольного плана CO-4.
- **Куда ложится.** Отдельный поток **EN-10** после EN-6: оба правят `engine/policy.go` и `engine/internal/ruleset/ruleset.go`. Набросок брифа — в конце §4. Если владелец выберет фильтрацию в консоли, EN-10 не нужен.

## §3. Отклонённые и частичные находки

- **SEC-ENG-03 (PARTIAL).**
  - (a) Подтверждено в коде: `engine/exchange.go:392` вызывает `addRequest(x.format, body)` до проверки формата. `credentialPaths(OpenAIChat)` возвращает `nil` (`credentials.go:51-54`), поэтому `mcp_servers[].authorization_token` Claude-тела попадает в событие. Но все продуктовые хосты передают одну переменную в `Begin` и `Document.Format` (`internal/guard/addon.go:300,308`, `websocket.go:171`, `plugins/cliproxy/internal/guard/request.go:207`, `executor.go:89`). Утечка возможна только при неверном использовании API, поэтому Medium/P2.
  - (b) Порядок `addRequest` до `MaxBodyBytes` неверен (`exchange.go:392` против `:400`), но это один O(n)-проход `validJSONWire` по телу, которое уже лежит в памяти хоста. Корневой прокси обрезает тело раньше. Low.
  - (c) «Детерминированный порядок и дедупликация span'ов» — не дефект: `ApplyBodyEdits` сортирует (`request.go:50-51`), а пути форматов не пересекаются.
- **SEC-ENG-05 (PARTIAL).** Неинъективность ключа (`exchange.go:447`, `mask_cache.go:79-89`) реальна. Но `Tenant`/`Client`/`Backend`/`keyID` у прокси и плагина берутся из конфигурации или хэшей, а не из тела (`internal/guard/scope.go:27`, `plugins/cliproxy/internal/guard/request.go:108`). Запись кэша — детерминированная функция ключа сессии (он входит в HMAC) и входа. Аудит предлагает новые поля `Turn.CacheParts` и переделку `hasher`. Заменено на однострочное: `Revision` = hex SHA-256 от частей с префиксом длины.
- **DOS-ENG-07 (PARTIAL).** Механика подтверждена (`engine/stream.go:116-126,179-183`), но idle-таймер по контракту (`docs/engine/contract.md:285-288`) — защита от тишины, а не от медленной отдачи: любой байт `x` — прогресс. BOM-машину состояний не делаем: BOM в середине потока — обычная строка поля, а первый BOM продлевает таймер не больше одного раза.
- **DOS-ENG-08 (PARTIAL).** Память и отсутствие `ctx` подтверждены (`maskcore/turn.go:355-357`). Предложение аудита отклонено:
  - `ChargeNewText` на копию текста — двойной учёт: текст полей уже учтён в `detect/engine.go:162`. Запрос около 32 MiB с алиасами начнёт отказывать;
  - `ChargeScanBytes` по чанкам на логах 1.6 MiB исчерпывает `ScanBytes` примерно после 50 алиасов (документированный расход на 2 MiB логов — 42.9 MB из ~132 MB). Будет ложный `work_budget`.
- **DOS-ENG-11 (PARTIAL).** `compoundSnippet` и `Compile` без `ctx` подтверждены. Ограничения `RuleYAML` и числа `Cases` уже есть в единственном вызывающем (консоль). В движке добавляем дешёвую защиту (`len(RuleYAML) > MaxBodyBytes` → отказ, `ctx.Err()` на каждый case), а не новые константы лимитов.
- **SEC-ENG-12 (NOT-A-BUG).** Ни один хост не держит `Exchange` после `Finish`: плагин удаляет запись (`plugins/cliproxy/internal/guard/table.go:228-247`), прокси держит его в пределах flow (`internal/guard/addon.go:510`), WebSocket обнуляет `s.turn` (`internal/guard/websocket.go:282`). `clear()` в Go не даёт гарантии (`SecretText` — строка, GC мог скопировать). `x.key` — копия ключа проекта, который живёт весь процесс. Берём только сброс ссылок (`x.capture`, `x.stream.ws`, `s.final.Output`): он бесплатен и уменьшает удержание для будущих хостов. Обнуление, `Release()` и сброс ключа не делаем.
- **BUG-ENG-13 (NOT-A-BUG).** Публикуется мемоизация `HMAC(key, scope, revision, format, selector, raw) → результат`, и результат детерминирован (`placeholder.ForValue(t.Key, v)`, `maskcore/turn.go:93`). Запрос, отклонённый позже (`ObserveRules`, `ctx`, `AuditRequired`), опубликовал ровно то, что вычислил бы принятый. Следующий запрос всё равно сам маскируется, логируется и аудируется. Исправление аудита вредно: пины и резервации живут на время `Emit`/`Fingerprinter` (медленный I/O под `AuditRequired`), а путь отказа `exchange.go:368` пересоздаёт `x.turn` и теряет `pending`, то есть пины кэша протекают. В EN-5 только уточняем комментарий `exchange.go:387`.
- **BUG-ENG-02 (приоритет).** Подтверждён, но нужны кадры, завершённые одиночными `\r`, на уже падающем потоке. Понижен до P2, исправляется в EN-1 вместе с LOW-ENG-17 тем же помощником.
- **BUG-ENG-14 (репро аудита).** Правило `[^@\s]+` уже отклоняется сегодня (оно допускает `<`). Воспроизводит класс, исключающий `<>~`, но не `[]`, например `[^@\s<>~]+`.
- **LOW-ENG-19.5 (NOT-A-BUG).** `time.Since` использует монотонные часы. `Dependencies.Clock` — источник отметок времени и TTL (`policy.go:322`), а не длительностей. Подменённые часы сделали бы `Timing` нулевым или отрицательным.
- **SEC-ENG-06 (замена исправления).** Сужать класс букв не нужно: формат `~g…~` не выпускается с `849126b` (до `v0.1.0`), а значит не мог попасть в историю ни одного выпуска. Удаляем ветку тильды целиком. Это убирает и удержание потока на каждом `~` в коде (`~/`-пути).
- **LOW-ENG-18 (расширение).** Аудит исправляет только JSON+`RawSSE`. Пропущена пара SSE+`JSONDocument` (`StartStream` восстанавливает, `Restore` пропускает). Делаем один общий классификатор.

## §4. Брифы потоков

Общее для всех брифов:

- **Окружение:** перед любой командой `go` выполнить `source /home/user/llmguard-research/env-audit.sh <имя-потока>` (например `en-1`). Одновременно — не больше одной команды `go`. `go clean -modcache` не запускать, `GOCACHE` не удалять. Тяжёлые файлы не класть в `/tmp`.
- **Обязательная проверка модуля:** `./scripts/check-engine-module.sh` из корня. Скрипт проверяет **закоммиченный** `HEAD`, поэтому сначала коммит. Модуль `engine` — `CGO_ENABLED=0`, без сети и без новых зависимостей.
- **Замер скорости** (там, где указан): `MAX_SLOWDOWN=10 scripts/bench-masking.sh <база> 3`. Здесь `<база>` = `git merge-base HEAD andreeyka/app-audit`. Скрипт сам создаёт временный worktree базы и копирует в него текущий `engine/bench_test.go`. Он сравнивает минимумы `cpu-ns/op` по случаям `core/{code,logs,ru}/{100,1600}KiB`: «100 KB кода» — это `core/code/100KiB`, «1.6 MB логов» — `core/logs/1600KiB`. Код выхода 1 означает замедление больше 10% хотя бы на одном случае; такой результат без согласования не принимается. Время прогона — около 2–3 минут. Таблицу «до/после» приложить к отчёту.
- **Тесты:** новые регрессионные тесты — в новом файле потока (имена указаны в брифе). Тест обязан падать до исправления и проходить после: сначала напишите тест и убедитесь, что он падает.
- **Коммиты:** на английском, `git -c user.name='Andreeyka' -c user.email='3373442+andreeyka@users.noreply.github.com' commit`. Ветки не пушить.
- Код, комментарии и сообщения — на английском; документация в `docs/` и `MIGRATION.md` — на русском.

---

## Поток EN-1: целостность потокового восстановления (`WireStream`)

**Цель.** Потоковое восстановление не теряет и не обрезает маркеры в JSON-дорожках. Завершённый кадр отдаётся при сбое upstream. Счётчики после отката честные.

**ID:**
- [`BUG-ENG-01`](../02-masking-engine.md#bug-eng-01);
- [`BUG-ENG-02`](../02-masking-engine.md#bug-eng-02);
- [`LOW-ENG-17`](../02-masking-engine.md#low-eng-17).

**Что из аудита НЕ делаем:**
- не меняем порядок частей в `pointOf`/`positionOf`/`boxOf`: порядок частей — это порядок компонентов `Field.Text`, у него есть смысл;
- не добавляем проверку перекрытий в `restore`: правки идут из разных JSON-узлов и не пересекаются, а `ApplyBodyEdits` уже проверяет каждый кадр;
- не делаем `bytes.Clone`/`clear` в новом помощнике;
- не проверяем `s.framer == nil`: `framer` не бывает `nil`, потому что `MaxPendingStreamBytes > 0` (`engine/policy.go:262-263`).

**Владение:**
- `engine/internal/protocol/wire_stream.go`, `engine/internal/protocol/sse.go`;
- новый `engine/internal/protocol/wire_stream_test.go`.

**Только чтение:**
- `fields.go`, `structures.go`, `string_edits.go`, `response.go`;
- `engine/stream.go`, `docs/engine/contract.md` (§ «Продолжения и поток», ~с. 275).

**Дизайн:**
1. **BUG-ENG-01.** В `WireStream.restore` (`wire_stream.go:533-591`), в ветке `l.json`, после того как собраны `edits` (`r.edits`) и `hits`, один раз упорядочить пары «правка + её hit» по `Start`. Цикл по `l.pieces` (`:560-591`) полагается на возрастание `Start`, и это его инвариант. Остальные потребители сортируют сами.
   ```go
   // edits and hits are index-aligned; the piece loop below needs ascending Start.
   order := make([]int, len(edits))
   for i := range order { order[i] = i }
   sort.SliceStable(order, func(a, b int) bool { return edits[order[a]].Start < edits[order[b]].Start })
   // permute edits and hits by order
   ```
   Текстовую ветку не трогать: `payload.RestoreEditsWithAliases` уже возвращает правки по порядку. Сортировка выполняется один раз на закрытую JSON-дорожку (единицы правок), а не на каждый кусок.
2. **BUG-ENG-02 + LOW-ENG-17.** В `sse.go` добавить метод фреймера, который отдаёт владение удержанными байтами:
   ```go
   // takePending hands over the retained bytes; the framer is dead afterwards.
   func (f *sseFramer) takePending() []byte { p := f.pending; f.pending = nil; f.scan = sseScanState{}; return p }
   ```
   (Имена типа и поля сканера уточнить по `sse.go`.) В `WireStream.close` (`wire_stream.go:266-280`): при `err != io.EOF` **не** вызывать `framer.Finish`, а вызвать `s.fail(err)` и затем `s.emit(s.framer.takePending())`. Путь EOF не меняется. В `consume` (`:321`, `:327`) заменить клон `framer.pending` на `takePending()`. В `fail` (`:375-396`) добавить `s.size = 0`.
3. **Инварианты:**
   - выходные байты при откате потока — ровно удержанные байты upstream (контракт: «exact retained bytes»);
   - `Pending()` после `fail` возвращает `0, 0`;
   - `hits[i]` соответствует `edits[i]`.

**Регрессионные тесты** (`wire_stream_test.go`, эскизы — в отчёте проверки, см. §3 и ниже):
- `TestStreamedArgumentsRestoreOutOfOrderEdits` — таблица на Chat `tool_calls[].function.arguments`, резолвер с маркером домена и точкой. Случаи:
  - `{"host":"[dlp:domain:XXXXXXXX]",` | `"lon":…,"lat":…}`;
  - маркер, разрезанный между кусками, за ним `lat`/`lon`;
  - `{"lon":…,` | `"lat":…}`;
  - GeoJSON `{"type":"Point","coordinates":[lon,` | `lat]}`.

  Проверяет итоговые `arguments` и `len(Restored())`. Сегодня второй случай даёт обрезанный маркер.
- `TestCRFrameSurvivesUpstreamFailure` — `NewPushStream`, `Feed("data: …\r\r")`, затем `End(ctx, io.ErrUnexpectedEOF)`. Байты кадра отданы ровно, `PassThrough()` = true, `Pending()` = `0, 0`.
- `TestPendingIsZeroAfterRollback` — удержанный кадр с началом маркера, затем `data: {not json}` и хвост. После отката выход равен входу, `Pending()` = `0, 0`.

**Документация:** нет (поведение приводится к контракту).

**Проверка:**
```bash
source /home/user/llmguard-research/env-audit.sh en-1
cd engine
go test ./internal/protocol -run 'TestStreamedArgumentsRestoreOutOfOrderEdits|TestCRFrameSurvivesUpstreamFailure|TestPendingIsZeroAfterRollback' -v
go test ./internal/protocol ./internal/maskcore -run 'Stream|Tool|Alias|Hosted' 
go test -race ./internal/protocol
go test . -run 'TestConformance' 
cd .. && ./scripts/check-engine-module.sh
```

**Приёмка:**
- три новых теста проходят и падают на базе;
- `go test ./internal/protocol ./internal/maskcore .` зелёные;
- `check-engine-module.sh` проходит.

**Риски:** нет. Публичный API не меняется.

---

## Поток EN-2: закрытые формы запросного обходчика (каркас, опции, сообщения, учётные данные)

**Цель.** Сделать покрытие запроса полным по построению. Правило «член вне реестра читается целиком» действует на каждом уровне, который знает обходчик, а опции проверяются по виду. Это закрывает SEC-ENG-04 §4.1, 4.3, 4.4, 4.5, 4.6, 4.7 одним механизмом, без семи частных правок. Обоснование — в §2.1 плана; это главное архитектурное решение подсистемы.

**ID:** [`SEC-ENG-04`](../02-masking-engine.md#sec-eng-04), под-векторы 4.1, 4.3, 4.4, 4.5, 4.6, 4.7. Под-вектор 4.2 (инструменты и JSON Schema) — в потоке EN-3.

**Что из аудита НЕ делаем:**
- не пишем отдельный `geminiToolConfigOf`, не правим `chatMessage` точечно и не расширяем `credentialPath` сегментами `[]`. Всё это следствия общего механизма ниже;
- не разрешаем `@` в токенах: имя модели с `@` встречается только в URL Vertex (см. «Риски»).

**Владение:**
- `engine/internal/protocol/registry.go`, `request.go`, `credentials.go`, `fragments.go` (только ветка `walk`, если меняется сигнатура `item`);
- тесты: `registry_test.go`, `credentials_test.go`, `parts_test.go`, новый `engine/internal/protocol/shapes_test.go`;
- `docs/engine/contract.md` (только § «Реестр форматов и Coverage», ~с. 193-236), `MIGRATION.md` (новый пункт в § 5 «Для разработчиков» или § 1).

**Только чтение:**
- `fields.go` (`fieldWalker`, `VisitJSON`, `descriptions` — их меняет EN-3), `response.go`, `wire_events.go`;
- `engine/internal/maskcore/*` (вызывают `RedactFields` и `VisitRequestFragments`).

**Дизайн:**

1. **Форма и обход.** `requestMembers` уже имеет нужный вид `map[string]partHandler`. Обобщить его:
   ```go
   // shape names every member of one kind of object. A member the shape does
   // not list is read whole: keys, strings and structures (readWhole).
   type shape map[string]partHandler

   // object walks o with s in wire order.
   func (r *redaction) object(s shape, o *jsonObject, path string) bool {
       changed := false
       for _, key := range o.keys {
           h, listed := s[key]
           if !listed {
               h = readWhole(key)
           }
           if h != nil {
               changed = h(r, o.fields, path) || changed
           }
       }
       return changed
   }
   ```
   `members` (`registry.go:515`) становится частным случаем. Порядок верхнего уровня (`slices.Sorted`) можно сохранить, но внутри объектов идти в порядке `o.keys`: это без аллокаций, а правки и так сортирует `ApplyBodyEdits`. Обработчикам, которым нужен `*jsonObject`, а не `map`, передать объект. Сигнатуру `partHandler` можно поменять (пакет внутренний).
2. **Виды членов** — закрытый набор конструкторов в `registry.go`. Каждый проверяет форму значения; `null` значит «нет значения»:
   - `stringOf`/`text` — строка, читается правилами;
   - `contentOf` — строка или список частей;
   - `argumentsOf`/`requiredArguments` — JSON-объект, обход через `fieldWalker`;
   - `encodedArgumentsOf` — JSON в строке;
   - `identifierOf` — токен `identifier()`, не читается, иначе отказ;
   - **новый `scalar(key)`** — `nil`/`jsonNull`/`bool`/`*jsonNumber`, иначе `r.invalid()`;
   - **новый `token(key)`** — рекурсивно: скаляры, строки с `identifier()`, ключи объектов с `identifier()`; иначе `r.invalid()`. Это `identifiersOf` (`registry.go:497`) плюс проверка ключей и отказ на нестроковых листьях неизвестного вида;
   - `opaque` (сегодняшний `media`) — текста нет;
   - `exceptCredentials(h)`;
   - **новые `objectOf(shape)` / `listOf(shape)`** — вложенная форма; не-объект → отказ;
   - **`readWhole(key)`** — замена `everyString`. Обход `fieldWalker{text: r.field, structure: r.structure, member: <читает имя ключа как текст>}`, чтобы ловить и `GeoPoint`/`GeoBox`. Члены из реестра непрозрачных токенов `opaqueTokens = {"encrypted_content", "signature"}` не читаются на любой глубине. Не путать с `opaqueMembers` в `fields.go`: тот возвращает `ErrOpaque` для `VisitJSON`.

   Вид `option` удалить.
3. **Таблицы.** Перевести на формы:
   - **верхний уровень** (`requestMemberRegistry`): каждый бывший `option` → `scalar` (числа и флаги: `temperature`, `top_p`, `top_k`, `seed`, `max_*`, `n`, `stream`, `store`, `background`, `echo`, `best_of`, `dimensions`, `logprobs`, `top_logprobs`, `parallel_tool_calls`, `frequency_penalty`, `presence_penalty`, `outputDimensionality`) или `token` (`model`, `service_tier`, `truncation`, `reasoning`, `reasoning_effort`, `verbosity`, `include`, `stream_options`, `tool_choice`, `function_call`, `audio`, `modalities`, `logit_bias`, `thinking`, `context_management`, `cache_control`, `inference_geo`, `anthropic_version`, `encoding_format`, `prompt_cache_retention`, `taskType`, `safetySettings`).

     Члены «разговора» (сегодня `nil` + отдельный `modelPayload`) превратить в обычные виды: `messages`/`input`/`items`/`contents` → `itemsOf`, `system`/`instructions` → `contentOf`, `systemInstruction` → `objectOf(geminiContent)`. Это само закрывает **4.5**: не-объект → отказ, `null` допустим. Ветка `tools` остаётся `descriptionsOf("tools")` до EN-3, `text` (Responses) — как сегодня, его переделывает EN-3. Если полное удаление `modelPayload` раздувает дифф, допустимо оставить его тонкой обёрткой, но каждый член верхнего уровня обязан иметь ровно одну запись в форме;
   - **Gemini `toolConfig`/`tool_config`** → `objectOf(geminiToolConfig)`, где
     `geminiToolConfig = shape{"functionCallingConfig": token, "function_calling_config": token}`,
     а `retrievalConfig` не объявлять: он читается целиком через `readWhole`, и `latLng` распознаётся как `GeoPoint` (**4.1**). `generationConfig` → форма: `stopSequences` → `stopOf`, `responseSchema*` → `descriptionsOf` (EN-3 заменит на `schema`), числовые → `scalar`, `responseMimeType`/`responseModalities`/`thinkingConfig`/`speechConfig`/`mediaResolution` → `token`, прочее → `readWhole` по умолчанию;
   - **сообщения:**
     - Chat: `chatMessageShape = shape{"role": token, "content": contentOf, "name": stringOf, "refusal": stringOf, "function_call": objectOf(chatFunctionCall), "tool_calls": listOf(chatToolCall), "tool_call_id": identifierOf, "audio": token}`, где `chatFunctionCall = shape{"name": token, "arguments": encodedArgumentsOf}`. Это закрывает **4.3**;
     - Claude: `shape{"role": token, "content": contentOf}`;
     - Gemini content: `shape{"role": token, "parts": listOf(part)}`.

     Логику `chatMessage` (`registry.go:807-834`) перенести в формы `chatToolCall` (по `type`: `function` → `{id: identifier, type: token, function: chatFunctionCall}`, `custom` → `{…, custom: {name: token, input: stringOf}}`);
   - **части и элементы:** записи `partRegistry` и `responsesItems` из обработчиков стать формами, например `"text": shape{"type": token, "text": stringOf, "cache_control": token}`. Не перечисленный член (`citations` у Claude `text`, `annotations` у `output_text`, `logprobs`) читается целиком, а не пропускается. `claudeDocument` → форма с `source: objectOf(…по type…)`. Поведение «подписанная часть читается, но не переписывается» (`request.go:193-212`) сохранить как есть;
   - **hosted-элементы Responses** (`web_search_call`, `file_search_call`, `computer_call`, `shell_call*`, `local_shell_call*`, `apply_patch_call*`, `code_interpreter_call`, `mcp_call`, а также `*_call` с `action`) — общая форма `hostedCall = shape{"id": identifierOf, "type": token, "call_id": identifierOf, "status": token, "server_label": token, "name": token, "container_id": identifierOf, "approval_request_id": identifierOf, "encrypted_content": opaque}`, всё остальное — `readWhole` на любой глубине. Это закрывает **4.7**: `results[].name` читается. `technical` и `stringsOf` удалить. `mcp_call` = `hostedCall` + `"arguments": encodedArgumentsOf`.

     Внимание: сегодня `technical` пропускает `name`/`id`/`status` верхнего уровня **без проверки**. Теперь это `token`/`identifier`: произвольный текст там — отказ;
   - **union Gemini** (`geminiMembers`, `geminiPart`) остаётся союзом: неизвестный член → отказ. Значения `functionCall`/`executableCode`/… → формы (`{name: token, args: argumentsOf, id: identifierOf}`, `{language: token, code: stringOf}`, `{outcome: token, output: stringOf}`).
4. **Учётные данные (4.4).** Реестр `providerCredentials` остаётся единственным источником путей. Добавить декларацию «вложенный запрос формата»: `nestedRequests = map[WireFormat][]string{Gemini: {"generateContentRequest|generate_content_request", "requests"}}`. Её же использует `requestMemberRegistry` для `nestedRequest`/`nestedRequests`, чтобы не было второго списка. `credentialNodes` и `ProviderCredentials` при встрече такого члена рекурсивно применяют пути формата к вложенному объекту (для `requests` — к каждому элементу). `credentialMember` возвращает true и для вложенных членов. `exceptCredentials` внутри вложенного запроса работает уже сегодня, потому что `nestedRequest` вызывает `r.payload` (`registry.go:432`): проверить тестом.
5. **Фрагменты.** `VisitRequestFragments` (`fragments.go:28`) обязан выбирать **те же поля в том же порядке**, что полный обход (комментарий `:25`). Ветка `walk` (`fragments.go:208-231`) вызывает `r.item` и `r.content` — после правки это те же формы. Добавить в тест сравнение «полный обход == фрагментный» на новых фикстурах, по образцу `TestFragmentSelection`.
6. **Инварианты:**
   - каждый член каждой формы покрыт фикстурой в `registryFixtures`; `TestRegistryCoversEveryFormat` расширить так, чтобы он требовал фикстуру на каждую форму;
   - `Coverage.FieldsSkipped == 0`;
   - неизвестный `type`/член union → `unsupported_input`;
   - подписанные части не переписываются;
   - учётные данные провайдера не читаются, а в захвате заменяются меткой;
   - публичный API не меняется.

**Регрессионные тесты** (`shapes_test.go`, вход — минимальные валидные тела, `@@` — место канареечного email, как в `registry_test.go`):
- `TestGeminiToolConfigLocationIsRead` — `toolConfig.retrievalConfig.latLng` и `tool_config.retrieval_config.lat_lng` → посещается структура `GeoPoint` (визитор видит `Field.Structure != ""`); `functionCallingConfig.mode: "AUTO"` не читается.
- `TestChatMessageNameIsRead` — `messages[].name` с `@@` → правка; `name: 1` → `unsupported_input`.
- `TestGeminiSystemInstructionShape` — строка/массив/число в `systemInstruction` и `system_instruction` → `unsupported_input`; `null` и объект — допустимы.
- `TestOptionMembersAreTyped` — `temperature: "x y"`, `reasoning: {"summary":"free text here"}`, `tool_choice: {"type":"function","name":"a b"}`, `safetySettings: [{"category":"x y"}]` → `unsupported_input`. Валидные `reasoning: {"effort":"high"}`, `tool_choice: "auto"`, `model: "models/gemini-2.5-pro"`, `ft:gpt-4o:org:custom:id` → принимаются без правок.
- `TestHostedCallNestedMembersAreRead` — `file_search_call.results[].name` и `web_search_call.action.sources[].title` с `@@` → правка; верхний `id` с пробелами → `unsupported_input`; `encrypted_content` не читается.
- `TestUnlistedMemberIsReadWhole` — неизвестный член в Chat-сообщении, в Claude `text`-части (`citations[].cited_text`) и в `generationConfig` → правка; координаты в нём → структура.
- `TestNestedRequestCredentials` (`credentials_test.go`) — `ProviderCredentials(Gemini, …)` находит `apiKeyString` в `generateContentRequest.tools[]`, в `generate_content_request` и в `requests[].tools[]`. `RedactProviderCredentials` ставит метку. Обходчик не читает значение (визитор его не видит).
- Расширить `TestRegistryCoversEveryFormat`, `TestFragmentSelection`.

Проверить на уровне `engine` (новый `engine/request_shapes_test.go`): `ProviderCredentialsBlock` + Gemini `countTokens` с вложенным ключом → `CodeProviderCredential`.

**Документация:**
- `docs/engine/contract.md`, § «Реестр форматов и Coverage»: формы на всех уровнях; виды `scalar`/`token` вместо «опция — не читается»; необъявленный член внутри формы читается целиком; вложенный запрос наследует учётные данные формата;
- `MIGRATION.md`: ломающее изменение 1 из §2.4 плана.

**Скорость.** Обходчик посещает больше строк (метаданные частей, необъявленные члены), а аллокация на `slices.Sorted` внутри объектов исчезает. Обязательный замер `bench-masking` до/после. Корпус — Claude `messages`, это путь фрагментного кэша. Деградация > 10% — остановиться и сообщить.

**Проверка:**
```bash
source /home/user/llmguard-research/env-audit.sh en-2
cd engine
go test ./internal/protocol -run 'Shape|Registry|Credential|Unknown|Fragment|Option|Hosted|Unlisted|Nested' -v
go test ./internal/protocol ./internal/maskcore
go test . -run 'TestConformance|TestReview|Shapes'
go test -race ./internal/protocol
cd .. && MAX_SLOWDOWN=10 scripts/bench-masking.sh "$(git merge-base HEAD andreeyka/app-audit)" 3
./scripts/check-engine-module.sh
```
Плюс сборка вызывающих модулей без запуска их тестов: `go build ./... && (cd plugins/cliproxy && go build ./...)`.

**Приёмка:**
- все тесты выше зелёные; новые падают на базе;
- `option`, `technical`, `stringsOf`, `everyString` удалены;
- каждый член и тип объявлен в форме;
- замер — не хуже 10%;
- контракт и `MIGRATION.md` обновлены.

**Риски и вопросы:**
- **Совместимость с SDK.** `token` отказывает на значении вне `[A-Za-z0-9._:-/]`. Известный случай — имя модели с `@` (Vertex `claude-…@2024…`), но оно передаётся в URL, а не в теле. Если существующая фикстура или e2e падает, сообщить координатору, а не расширять набор символов молча.
- **Ложные срабатывания `readWhole`.** Правило может сработать на технической строке в необъявленном члене; маскирование там ломает только этот член у провайдера, утечки нет. Если в существующих тестах сработает правило на служебном поле, объявить это поле в форме как `token`/`identifier`, а не ослаблять `readWhole`.
- Поток большой (L). Если он не укладывается в сессию, допустимо выделить «переход на формы без изменения поведения» отдельным коммитом, а затем «новые виды и строгие опции». Оба коммита — в этом потоке.

---

## Поток EN-3: инструменты и JSON Schema на формах

**Цель.** `tools[]` во всех форматах и все JSON Schema (параметры функций, `text.format`, `response_format`, `functions`, `output_format`, `output_config`, `generationConfig.responseSchema`) обходятся формами EN-2 и видом `schema`. Текст, который читает модель или хранит провайдер, проходит через правила.

**ID:** [`SEC-ENG-04`](../02-masking-engine.md#sec-eng-04), под-вектор 4.2.

**Что из аудита НЕ делаем:**
- не перечисляем все hosted-инструменты Responses и Claude по полям. Объявляем только синтаксис (`type`, `name`, ссылки, скаляры), всё остальное читается `readWhole`;
- неизвестный `type` инструмента **читается целиком через `exceptCredentials(readWhole)`**, а не отказывается. Инструменты — декларации без подписей, а набор hosted-инструментов у провайдеров быстро растёт.

**Зависит от:** EN-2 (каркас форм, `readWhole`, `token`).

**Владение:**
- `engine/internal/protocol/registry.go` (формы инструментов);
- `fields.go` (замена `descriptions` на `schema`);
- `request.go` (`modelPayload`: `tools`, `text`);
- `fragments.go` (ветка `f.Field == "tools"`);
- тест `engine/internal/protocol/tools_shapes_test.go` (новый);
- `docs/engine/contract.md` (§ «Реестр форматов»), `MIGRATION.md`.

**Только чтение:**
- `request_responses.go` (`validResponsesOutputFormat` — валидация потоковой поддержки; не менять, но проверить, что не расходится);
- `stream_request.go`, `credentials.go`.

**Дизайн:**
1. **Вид `schema(key)`** — обход JSON Schema. Ключи (имена свойств) — синтаксис, не читаются. Значения ключевых слов из реестра синтаксиса не читаются:
   `schemaSyntax = {"type", "format", "$ref", "$schema", "$id", "$anchor", "$defs"(ключи), "pattern", "required", "additionalProperties"(bool), "minimum", …}`.
   Все остальные строки читаются: `description`, `title`, `default`, `const`, `enum[]`, `examples[]`, `$comment` и неизвестные ключевые слова. Вложенные схемы (`properties.*`, `items`, `anyOf[]`, `allOf[]`, `oneOf[]`, `$defs.*`, `definitions.*`, `not`, `if/then/else`, `prefixItems[]`) обходятся рекурсивно. Структуры (`GeoPoint` в `default`/`examples`) ловить через `fieldWalker`. `descriptions` (`fields.go:150`) удалить; `descriptionsOf` заменить на `schemaOf`.
2. **Формы инструментов** по формату, с дискриминатором `type`:
   - **Chat:** `function` → `{type: token, function: {name: token, description: stringOf, parameters: schema, strict: scalar}}`; `custom` → `{type, custom: {name: token, description: stringOf, format: readWhole}}`;
   - **Responses:** `function` → `{type, name: token, description: stringOf, parameters: schema, strict: scalar}`; `custom` → `{type, name, description, format: readWhole}`; `mcp` → `exceptCredentials` + `{type, server_label: token, connector_id: identifierOf, require_approval: readWhole, allowed_tools: readWhole}`, прочее (`server_url`, `server_description`, `headers` кроме учётных) — `readWhole`; `web_search*`, `file_search`, `code_interpreter`, `image_generation`, `computer_use_preview`, `local_shell`, `shell`, `apply_patch` → `{type: token}` + `readWhole` для остального (`user_location`, `filters`, `container` …);
   - **Claude:** без `type` или `custom` → `{name: token, description: stringOf, input_schema: schema, cache_control: token, type: token}`; серверные (`web_search_*`, `web_fetch_*`, `bash_*`, `text_editor_*`, `computer_*`, `code_execution_*`, `memory_*`) → `{type: token, name: token, cache_control: token, max_uses: scalar}` + `readWhole`;
   - **Gemini** (элемент `tools[]` — union): `functionDeclarations`/`function_declarations` → список `{name: token, description: stringOf, parameters: schema, parametersJsonSchema: schema, response: schema, responseJsonSchema: schema, behavior: token}`; `retrieval` → `exceptCredentials(readWhole)`; `googleSearch`, `googleSearchRetrieval`, `codeExecution`, `urlContext`, `googleMaps`, `enterpriseWebSearch`, `computerUse`, `fileSearch` → `readWhole`. Union Gemini `tools[]`: неизвестный член → `exceptCredentials(readWhole)`, а не отказ.

   Неизвестный `type` у Chat, Responses и Claude → `exceptCredentials(readWhole)`.
3. **Responses `text`** → форма `{format: objectOf(по type: text → {type}; json_object → {type}; json_schema → {type, name: token, description: stringOf, schema: schema, strict: scalar}), verbosity: token}`. Сейчас при `type != json_schema` формат не читается (`request.go:108-111`).
4. **Прочие схемы:**
   - Chat `response_format` → та же форма, что `text.format`, обёрнутая в `json_schema: {…}` — по документации OpenAI;
   - Chat `functions[]` → список форм функции;
   - Claude `output_format`/`output_config` → `{type: token, schema: schema}` + `readWhole`;
   - Gemini `generationConfig.responseSchema*` → `schema`;
   - `mcp_list_tools.tools` и `additional_tools.tools` в Responses → список форм функции/инструмента.
5. **Фрагменты.** `fragments.go:224` (`f.Field == "tools"`) вызывает тот же обработчик формы `tools`, что полный обход.
6. **Инварианты:**
   - учётные данные (`tools[type=mcp].authorization`, `.headers.*`, `retrieval…apiKeyString`) не читаются правилами;
   - фрагментный и полный обходы совпадают;
   - каждая форма инструмента имеет фикстуру.

**Регрессионные тесты** (`tools_shapes_test.go`):
- `TestResponsesToolsAreRead` — `web_search.user_location.city`, `mcp.server_url`, `mcp.server_description`, `file_search.filters` с `@@` → правки; `mcp.authorization` и `headers.X` — не посещаются визитором.
- `TestClaudeServerToolsAreRead` — `web_search_*.user_location.city`, `allowed_domains[]` → правки.
- `TestSchemaTextIsRead` — `parameters.properties.x.{title,default,const,enum[0],examples[0],$comment}` с `@@` → правки; имена свойств, `type`, `required[]`, `pattern` не посещаются. Повторить для `text.format` (`json_schema`), `response_format`, `functions`, `generationConfig.responseSchema`, `output_format`.
- `TestUnknownToolTypeIsReadWhole` — неизвестный `type` инструмента с `@@` → правка, без отказа.
- `TestToolsFragmentMatchesFullWalk` — тело Claude/Responses с инструментами: множество путей визитора одинаково через `VisitRequestFragments` и через `RedactFields`.

**Документация:** `docs/engine/contract.md` (виды `schema`, формы инструментов, неизвестный инструмент читается целиком); `MIGRATION.md` (ломающее изменение 2 из §2.4).

**Скорость.** Схемы инструментов агентов бывают десятки килобайт; теперь читается больше строк. Обязательный замер `bench-masking`. Корпус без инструментов, поэтому дополнительно разово измерить `go test . -run '^$' -bench 'BenchmarkMaskingCorpus/core/code/100KiB' -benchtime 5x` на теле с 40 инструментами по ~1 KiB схемы. Тело собрать во временном бенчмарке и не коммитить, если не нужен.

**Проверка:**
```bash
source /home/user/llmguard-research/env-audit.sh en-3
cd engine
go test ./internal/protocol -run 'Tool|Schema|Fragment|Registry|Credential' -v
go test ./internal/protocol ./internal/maskcore
go test . -run 'TestConformance|TestReview'
go test -race ./internal/protocol
cd .. && MAX_SLOWDOWN=10 scripts/bench-masking.sh "$(git merge-base HEAD andreeyka/app-audit)" 3
./scripts/check-engine-module.sh
```

**Приёмка:**
- тесты зелёные, новые падают на базе;
- `descriptions` удалён;
- замер — не хуже 10%;
- документы обновлены.

**Риски:**
- Маркер в `enum`/`const` меняет схему. Модель может вернуть маркер, и он восстановится в ответе (EN-4 и текущий `jsonObjectText`). Для `strict` structured outputs провайдер проверяет ответ по схеме с маркером — это корректно.
- Если провайдер отклонит маркер в `enum` из-за формата, это отказ без утечки.

---

## Поток EN-4: восстановление ответа на тех же формах

**Цель.** Буферный ответ и готовые элементы потока восстанавливаются обходом тех же форм, что запрос (EN-2/EN-3), а не вторым ручным списком. Потоковые дельты описаны декларативной таблицей семейств событий. Паритет «что маскируем → то восстанавливаем» обеспечен построением и тестом.

**ID:** [`LOW-ENG-16`](../02-masking-engine.md#low-eng-16).

**Что из аудита НЕ делаем:** не добавляем по одному `case` в `responseRestorer.chat/claude/gemini` и в `switch` `wire_events.go`.

**Зависит от:** EN-3 (формы), EN-1 (JSON-дорожка `restore`).

**Владение:**
- `engine/internal/protocol/response.go`, `wire_events.go`, `request_responses.go` (`itemKind`);
- `registry.go` — только экспорт или переиспользование форм. Новые записи форм, нужные лишь ответу (например `mcp_call.output`, `error`), добавляются в формы EN-2 — они уже `readWhole`;
- тест `engine/internal/protocol/response_shapes_test.go` (новый).

**Только чтение:** `wire_stream.go` (после EN-1), `fields.go`, `payload/*`.

**Дизайн:**
1. **Общий обходчик с режимом.** Тип `redaction` уже содержит всё нужное: `visit FieldVisitor`, `record`, `structure`, `invalid`. Ввести режим:
   ```go
   type walkMode uint8
   const (
       maskRequest walkMode = iota // unknown discriminator refuses
       restoreResponse             // unknown discriminator is read whole; invalid() is ignored except for encoded arguments
   )
   ```
   В режиме восстановления:
   - `visit` — функция, которая возвращает правки восстановления: `payload.RestoreEditsWithAliases` для текста, восстановление структуры по `geocoord.Canonical` — как `responseRestorer.structure`;
   - hits накапливаются как `domain.Occurrence`, через хук записи;
   - подписанные части (Claude `thinking` с `signature`, Gemini `thought`/`thoughtSignature`) пропускаются целиком;
   - `exceptCredentials` не нужен.

   `responseRestorer.{chat,responses,claude,gemini}` сводятся к обходу **конверта** ответа:
   - Chat: `choices[].text` — текст, `choices[].message` — `chatMessageShape`;
   - Responses: `output[]` — `responsesItems`;
   - Claude: `content[]` — `partRegistry[Claude]`;
   - Gemini: `candidates[].content` — форма content.

   Конверт описать маленькими формами, чтобы `usage`/`id`/`model` были `token`/`opaque`, а не `readWhole`: метаданные провайдера не трогаем.
2. **JSON-вывод Responses** (`jsonOutput`, `outputText`) сохранить: при `text.format=json_schema` `output_text.text` — это `encodedArguments`.
3. **Поток.**
   - `response.output_item.added/.done` и `response.completed` уже идут через `r.responses` и получают формы автоматически;
   - Claude `content_block_start` → форма части по `type`. Так `server_tool_use`/`mcp_tool_use` (`input`) покрыты построением. Дельты `input_json_delta` по `index` работают уже сейчас;
   - Gemini: потоковая часть идёт через форму части в режиме восстановления (вместо дублирующего кода `wire_events.go:70-92`), плюс текстовая дорожка и `partialArgs`, как сейчас.

   Дельты описать таблицами:
   ```go
   // responsesDeltaFamilies: event family → lane kind and the member its .done event repeats.
   var responsesDeltaFamilies = map[string]struct{ json bool; done string }{
       "output_text":                {false, "text"},   // json when jsonOutput
       "refusal":                    {false, "refusal"},
       "reasoning_text":             {false, "text"},
       "reasoning_summary_text":     {false, "text"},
       "function_call_arguments":    {true, "arguments"},
       "mcp_call_arguments":         {true, "arguments"},
       "custom_tool_call_input":     {false, "input"},
       "code_interpreter_call_code": {false, "code"},
   }
   // chatDeltaLanes: delta member → lane kind (content, refusal, function_call.arguments, tool_calls[].function.arguments, tool_calls[].custom.input).
   ```
   `response.content_part.added/.done` → форма части Responses (`output_text`, `refusal`, …).
4. **Паритет как тест.** `TestResponseParityWithRequestRegistry`: для каждой фикстуры `registryFixtures` и `geminiFixtures`, где `media == false` и тип допустим в ответе, построить ответ того же формата с маркером на месте `@@` (через небольшой адаптер конверта). Проверить, что `Demask` восстанавливает каждое место. Новый тип в запросном реестре без восстановления уронит этот тест.
5. **Инварианты:**
   - подписанные блоки не меняются;
   - `usage`/`id` не трогаются;
   - ошибки резолвера не раскрывают диагностику (`ResponseFailure`);
   - порядок `occurrences()` прежний;
   - восстановление заменяет только выданные маркеры и целые алиасы (`TestDemaskRecognizesOnlyIssuedWholeAliases` зелёный).

**Регрессионные тесты** (`response_shapes_test.go`):
- `TestResponseParityWithRequestRegistry` (см. п. 4).
- `TestBufferedResponseRestoresAllShapes` — таблица:
  - Chat: `message.refusal`, `content[type=refusal]`, `message.function_call.arguments`;
  - Responses: `content[type=refusal]`, `mcp_call.arguments`/`output`, `mcp_approval_request.arguments`, `code_interpreter_call.code` без `action`;
  - Claude: `server_tool_use.input`, `mcp_tool_use.input`;
  - Gemini: `executableCode.code`, `codeExecutionResult.output`.
- `TestStreamDeltaFamiliesRestore` — маркер, разрезанный на две дельты, для `delta.refusal`, `delta.function_call.arguments`, `response.refusal.delta/.done`, `response.mcp_call_arguments.delta/.done`, `response.code_interpreter_call_code.delta/.done`; Claude `content_block_start` с `server_tool_use.input`.
- `TestSignedBlocksAreNotRestored` — Claude `thinking`+`signature`, Gemini `thought: true`/`thoughtSignature` с маркером → байты без изменений.

**Документация:** `docs/engine/contract.md`, § восстановления ответа: «ответ обходится теми же формами; неизвестный тип читается целиком; подписанные блоки не меняются».

**Проверка:**
```bash
source /home/user/llmguard-research/env-audit.sh en-4
cd engine
go test ./internal/protocol -run 'Response|Parity|Stream|Delta|Signed|Alias|Hosted' -v
go test ./internal/protocol ./internal/maskcore
go test . -run 'TestConformance|TestReview|Fuzz' 
go test -race ./internal/protocol
cd .. && ./scripts/check-engine-module.sh
```
Горячий путь маскирования не затронут, `bench-masking` не обязателен. Потоковое восстановление текста не должно замедлиться: таблица семейств — это поиск в map вместо цепочки сравнений.

**Приёмка:**
- тесты зелёные, новые падают на базе;
- `responseRestorer.chat/claude/gemini` больше не перечисляют типы вручную.

**Риски:** восстановление в `readWhole`-членах ответа. Восстанавливаются только выданные маркеры и целые алиасы, поэтому ложные замены возможны только для текста, совпадающего с выданным алиасом. Этот риск уже принят для текста.

---

## Поток EN-5: жизненный цикл `Exchange`/`Stream`

**Цель.** Захват события на отказе не раскрывает учётные данные провайдера. Тело сверх лимита не разбирается. Ключ кэша инъективен. Пробельные строки не продлевают idle. `Restore` и `StartStream` классифицируют ответ одинаково. `Verify` не хэширует до проверок. После `Finish` не удерживаются тела.

**ID:**
- [`SEC-ENG-03`](../02-masking-engine.md#sec-eng-03) (части a, b);
- [`SEC-ENG-05`](../02-masking-engine.md#sec-eng-05);
- [`DOS-ENG-07`](../02-masking-engine.md#dos-eng-07);
- [`LOW-ENG-18`](../02-masking-engine.md#low-eng-18);
- [`LOW-ENG-19`](../02-masking-engine.md#low-eng-19) п. 19.1;
- гигиена по [`SEC-ENG-12`](../02-masking-engine.md#sec-eng-12);
- комментарий по [`BUG-ENG-13`](../02-masking-engine.md#bug-eng-13).

**Что из аудита НЕ делаем:**
- SEC-ENG-03 (c);
- новый `recordWithheld`;
- поле `Turn.CacheParts` и переделку `hasher`;
- BOM-машину состояний;
- обнуление `x.key`, `clear()` и `WireStream.Release`;
- перенос `PublishCache` (BUG-ENG-13 — не дефект).

**Владение:**
- `engine/exchange.go` (`mask`, `Restore`, `Verify`, `Finish`), `engine/events.go` (`addRequest`/`capturedStage`), `engine/stream.go`;
- новый `engine/lifecycle_test.go`;
- `docs/engine/contract.md` (§§ «Запрос», «Продолжения и поток», «Ответ»).

**Только чтение:** `engine/internal/protocol/credentials.go`, `engine/internal/maskcore/mask_cache.go`, `engine/policy.go`.

**Дизайн:**
1. **SEC-ENG-03.** В `mask()` (`exchange.go:~360-400`) новый порядок:
   1. `terminal`/`ctx.Err()` — отказ без захвата;
   2. `len(body) > MaxBodyBytes` — захватить только размер и вернуть `body_limit`;
   3. `addRequest(capFormat, body)`, где `capFormat = x.format`, если `d.Format == x.format`, иначе `""`. Пустой формат уже означает «пути всех форматов» (`credentials.go:51-60`);
   4. проверки `format_mismatch`/`operation_mismatch`.

   Для п. 2 выделить из `!ok`-ветки `addRequest` (`events.go:261-264`) помощник `measure(n)` и переиспользовать. Опционально: в `CaptureRedacted` тело длиннее лимита захвата никогда не сохраняется, поэтому `addRequest` сразу вызывает `measure` и не разбирает тело. Это экономит один проход на 1.6 MB.
2. **SEC-ENG-05.** `exchange.go:447`:
   ```go
   turn.Revision = revisionKey(string(p.revision), x.scope.Tenant, x.scope.Client, x.scope.Backend, x.keyID)
   // revisionKey: hex(SHA-256(len-prefixed parts)), as add() in internal/guard/scope.go:44-49
   ```
   `maskcore` не трогать.
3. **DOS-ENG-07.**
   - В `lines.useful` (`stream.go:~170-185`) не считать `' '`/`'\t'` полезными байтами в обеих ветках;
   - в `Push` (`stream.go:116-126`) обновлять `s.progress` только после того, как `Auto`-режим принял решение: путь «ещё не решено» прогресс не продлевает.
4. **LOW-ENG-18.** Один классификатор для `Exchange.Restore` (`exchange.go:747-760`) и `StartStream` (`stream.go:63-73`):
   ```go
   type responseShape uint8 // passResponse, jsonResponse, sseResponse
   func classifyResponse(info ResponseInfo) responseShape
   ```
   Таблица:
   - не-2xx и прочие media type → pass;
   - `RawSSE` → SSE (при любом media type);
   - `JSONDocument` → JSON;
   - `Auto` → SSE для `text/event-stream`, JSON для JSON-типов, иначе pass.

   Исправить doc-комментарий `Restore` (`exchange.go:709-717`) и одну строку в контракте. Изменение поведения: JSON + `RawSSE` с телом, которое не является SSE, даёт pass + `restore_failed` вместо молчаливого pass. Записать в `MIGRATION.md`.
5. **LOW-ENG-19.1.** В `Verify` (`exchange.go:613`) хэшировать `d.Body` после проверок состояния, `ctx`, формата и операции, прямо перед `ConstantTimeCompare`.
6. **SEC-ENG-12 (гигиена).**
   - `stream.go:333`: хранить `s.final` без `Output`; проверку `:281-284` упростить;
   - в `Exchange.Finish` после `emitFinish`: `x.capture = [4]capturedStage{}`, `x.stream.ws = nil` (если `x.stream != nil`), `x.masked = false`, чтобы `Digest()` после `Finish` был пуст, как и `Body()` (`exchange.go:568-569`).
7. **BUG-ENG-13.** Комментарий `exchange.go:387`: кэш процесса — детерминированная мемоизация, он не входит в транзакцию `Exchange`.
8. **Инварианты:**
   - `ForwardProtected` только при `Complete` и `nil` Fault;
   - события не содержат учётных данных провайдера ни при каком сочетании форматов;
   - порядок фолтов для клиента прежний (кроме `body_limit` раньше `format_mismatch`).

**Регрессионные тесты** (`lifecycle_test.go`, на хелперах `newWorld`/`doc`/`fault` из существующих тестов пакета):
- `TestFormatMismatchCaptureRedactsCredential` — `Begin(OpenAIChat)`, `Mask(Claude-тело с mcp_servers[].authorization_token)` при `CaptureOriginals` → `format_mismatch`, в захваченном теле нет значения токена, есть `"[provider_credential]"`.
- `TestBodyLimitIsCheckedBeforeCapture` — тело > `MaxBodyBytes` → `body_limit`; событие содержит размер и не содержит тела; `testing.AllocsPerRun` не растёт с размером тела.
- `TestCacheScopeIsInjective` — `Scope{Tenant:"t\x00c",Client:"d"}` и `Scope{Tenant:"t",Client:"c\x00d"}` с одинаковым телом при включённом кэше → второй запрос без попадания в кэш (`Timing.CacheHit` false).
- `TestWhitespaceIsNotStreamProgress` — `StreamIdleTimeout = 1s`, часы подвинуты на 3 × 600 мс, в поток идёт `" \n"`. Для `RawSSE` и для `Auto`+`text/event-stream` → `Abort` с `CodeIdleTimeout`.
- `TestRestoreAndStreamClassifyAlike` — матрица media type × framing × статус: `Restore` и `StartStream` дают одинаковую классификацию.
- `TestVerifyChecksStateBeforeHashing` — `Verify` после `Finish` → отказ состояния. Через счётчик-обёртку или по коду фолта: фолт состояния, а не несовпадение дайджеста.
- `TestFinishDropsCapturedBodies` — после `Finish`: `Digest()` пуст; повторный `Stream.Finish` не возвращает `Output`.

**Документация:**
- `docs/engine/contract.md`:
  - прогресс потока — непробельный байт строки, не комментарий;
  - таблица классификации ответа;
  - `body_limit` проверяется до захвата;
- `MIGRATION.md` — ломающее изменение 5 из §2.4.

**Скорость.** `mask()` на горячем пути: перестановка проверок и SHA-256 от ~100 байт на запрос. Обязательный `bench-masking`. Ожидается без изменений или быстрее (опциональный пропуск разбора для захвата).

**Проверка:**
```bash
source /home/user/llmguard-research/env-audit.sh en-5
cd engine
go test . -run 'TestFormatMismatchCaptureRedactsCredential|TestBodyLimitIsCheckedBeforeCapture|TestCacheScopeIsInjective|TestWhitespaceIsNotStreamProgress|TestRestoreAndStreamClassifyAlike|TestVerifyChecksStateBeforeHashing|TestFinishDropsCapturedBodies' -v
go test . 
go test -race . -run 'TestConformance|Lifecycle|Stream'
cd .. && MAX_SLOWDOWN=10 scripts/bench-masking.sh "$(git merge-base HEAD andreeyka/app-audit)" 3
./scripts/check-engine-module.sh
go build ./... && (cd plugins/cliproxy && go build ./...)
```

**Приёмка:**
- новые тесты падают на базе и проходят;
- `go test .` и `./internal/...` модуля `engine` зелёные;
- замер — не хуже 10%;
- контракт обновлён.

**Риски:** e2e прокси с `Framing: RawSSE` на JSON-ответе — проверить, что `internal/guard` не задаёт `RawSSE` для JSON (`grep -n RawSSE internal/guard`). Если задаёт, сообщить координатору.

---

## Поток EN-6: бюджеты `Reveals`, `Evaluate` и `Compile`

**Цель.** Проверка «тело ничего не раскрывает» работает в бюджете политики. `Evaluate` и `Compile` ограничены и отменяемы. Мелкие дефекты `Evaluate`, `DecodeException` и `ConsoleFile` исправлены.

**ID:**
- [`BUG-ENG-10`](../02-masking-engine.md#bug-eng-10);
- [`DOS-ENG-11`](../02-masking-engine.md#dos-eng-11);
- [`LOW-ENG-19`](../02-masking-engine.md#low-eng-19) пп. 19.2, 19.3, 19.4.

**Что из аудита НЕ делаем:**
- переписывание `compoundSnippet` в итеративный цикл с общим бюджетом;
- новые константы лимитов `RuleYAML`/`Cases`;
- 19.5 (`time.Now()` — не дефект).

**Зависит от:** EN-5 (одна строка в `exchange.go:1012`; брать ветку после слияния EN-5).

**Владение:**
- `engine/internal/maskcore/private_copy.go`;
- `engine/evaluate.go`, `engine/policy.go` (`Compile`, doc `ConsoleFile`);
- `engine/internal/ruleset/{ruleset.go,examples.go}`;
- `engine/internal/catalog/exception.go`;
- одна строка `engine/exchange.go:1012`;
- `engine/internal/maskcore/argument_fields_test.go` (вызовы `RevealsNothing`);
- новые `engine/budget_test.go`, `engine/internal/catalog/exception_trailing_test.go`.

**Только чтение:** `engine/internal/domain/budget.go`, `docs/engine/contract.md` (§ Evaluate).

**Дизайн:**
1. **BUG-ENG-10.** `maskcore.Reveals`/`RevealsNothing` (`private_copy.go:38-44`) принимают `limits domain.WorkLimits`. Каждый движок (основной и наблюдатель) получает свой `domain.NewWorkBudget(limits)`, как в `turn.go:256`. Вызывающие передают `p.work.Limits(len(body))` (`exchange.go:1012`) и `ev.primary.work.Limits(len(body))` (`evaluate.go:579`).

   Первопричина — ленивое умолчание `WorkBudget.ready()` (`domain/budget.go:62-65`), которое превращает забытый бюджет в потолок. Его в этом потоке **не** удаляем: на нём держатся десятки тестов. Но в doc-комментарии `ready()` записать, что продуктовый код обязан создавать бюджет через `NewWorkBudget`.
2. **DOS-ENG-11:**
   - `compoundSnippet` (`evaluate.go:686-748`): `FindAllStringIndex` по окну `text[max(0,end-limit):min(len(text),start+limit)]` со сдвигом смещений. Каждый кандидат и так перепроверяется `DetectSampleWithBudget`;
   - `hitRule`/`editor`: `len(RuleYAML) > MaxBodyBytes` → `invalid_input`;
   - цикл по `Cases`: `ctx.Err()` на каждой итерации;
   - `Compile`: внутреннее поле `ruleset.Input.Context`; `policy.go:225` передаёт `ctx`; `checkExamples`/`RunExamplesWithin` используют его вместо `context.Background()` (`ruleset/examples.go:33`). `rules.Compile` оставляет `nil` → `context.Background()`.
3. **19.2.** `evaluate.go:530-532`: `Code: cmp.Or(fe.Coverage.Reason, CodeWorkBudget)`.
4. **19.3.** `catalog/exception.go:70-76`: декодер с `KnownFields`, как в `decode.go:36-38`, плюс проверка, что следующий `Decode` возвращает `io.EOF`.
5. **19.4.** `policy.go:41`: doc «`console-rules.yaml`» (`catalog.ConsoleFile`). В `Compile` (`policy.go:212-219`): слой с именем `ConsoleFile` допустим только последним, иначе `invalid_policy` с причиной.

**Регрессионные тесты:**
- `TestPrivateCopyHonorsPolicyBudget` (`budget_test.go`) — `ScanBytes{Base:64,HardCap:64}`, `EvaluatePrivateCopy` на теле ~6 KB → `work_budget`. Сегодня принимается.
- `TestCompileHonorsContext` — отменённый `ctx` → `Compile` возвращает фолт контекста, не дойдя до конца проверки примеров (через счётчик в тестовом слое с примерами или по времени на большом наборе).
- `TestEvaluateSnippetIsWindowed` — поле в 8 MiB с одним составным совпадением в конце → результат тот же, что в коротком поле. Проверка через `Coverage.Work`: работа не растёт пропорционально полю.
- `TestEvaluateExamplesReportsReason` — поле с `Coverage.Reason = unsupported` → `Fault.Code == unsupported`, а не `work_budget`.
- `TestConsoleLayerMustBeLast` — `Layers` с `ConsoleFile` не последним → `invalid_policy`.
- `TestDecodeExceptionRejectsTrailingDocument` (`exception_trailing_test.go`) — `"value: a\n---\nvalue: b\n"` → ошибка.

`review_test.go` `I5_samples_spend_the_policy_budget` должен остаться зелёным.

**Документация:** `docs/engine/contract.md` (§ Evaluate: `RuleYAML ≤ MaxBodyBytes`, отмена `Compile` по `ctx`, слой консоли последний).

**Проверка:**
```bash
source /home/user/llmguard-research/env-audit.sh en-6
cd engine
go test . ./internal/maskcore ./internal/ruleset ./internal/catalog -run 'PrivateCopy|Compile|Snippet|Examples|ConsoleLayer|DecodeException|Reveals' -v
go test . ./internal/...
go test -race . ./internal/maskcore ./internal/ruleset -run 'PrivateCopy|Compile|Evaluate'
cd .. && ./scripts/check-engine-module.sh
go build ./... && (cd console && go build ./...) && (cd plugins/cliproxy && go build ./...)
```
Горячий путь маскирования не затронут; `bench-masking` не обязателен.

**Приёмка:**
- новые тесты падают на базе и проходят;
- консоль собирается;
- публичный API не изменён (`TestPublicSurface` зелёный).

**Риски:** консольные примеры с `Coverage.Reason` начнут показывать точный код вместо `work_budget`. Проверить `console/inspector` тестом-сборкой; поведение UI не меняется.

---

## Поток EN-7: маркеры и раскладки

**Цель.** Единственный формат маркера — `[dlp:<метка>:<id>]`. Разделители маркеров берутся из одного места, и раскладка `opaque_tokens` их не поглощает. Алиас не обрезает находку структуры.

**ID:**
- [`SEC-ENG-06`](../02-masking-engine.md#sec-eng-06);
- [`BUG-ENG-14`](../02-masking-engine.md#bug-eng-14);
- [`LOW-ENG-15`](../02-masking-engine.md#low-eng-15).

**Что из аудита НЕ делаем:**
- не строим класс букв из `entityNames`: формат удаляется целиком;
- не добавляем дополнительный проход `geocoord.Canonical` в `protectAliasSpans`: формы алиаса уже включают каноническое отображение (`alias/generate.go:113-116`).

**Владение:**
- `engine/internal/placeholder/{codec.go,codes.go}` и их тесты (`codec_test.go`);
- `engine/internal/detect/layout.go`, `engine/internal/detect/components_test.go`;
- `engine/internal/maskcore/fields.go`, `engine/internal/maskcore/turn_test.go` (строка 41);
- новые `engine/internal/detect/opaque_layout_test.go`, `engine/internal/maskcore/structure_alias_test.go`;
- `MIGRATION.md`.

**Только чтение:** `engine/internal/protocol/wire_stream.go` (вызывает `placeholder.IncompleteOwnSuffix`), `engine/internal/payload/*`.

**Дизайн:**
1. **SEC-ENG-06.** Удалить ветку тильды:
   - выражение `|~g([A-Za-z])(…)~` (`codec.go:87`);
   - `legacyCategory`/`legacyID` в `tokenAt`;
   - ветку `~`/`~g` в `IncompleteOwnSuffix` (`codec.go:257-265`);
   - `~` из `envelopeStarts` (`codec.go:50`);
   - таблицу кодов в `codes.go`, если она больше нигде не используется (проверить `grep -rn codeTypes`).

   Тесты, которые считают `~gZ12345678~` валидным (`codec_test.go:47,148,212`, `detect/components_test.go:55`, `maskcore/turn_test.go:41`), переписать на «не маркер».
2. **BUG-ENG-14.** В `placeholder` экспортировать `const Delimiters = "<>[]"` рядом с `envelopeStarts`; после удаления тильды `~` в нём не нужен. Проверить, используется ли ещё формат `<…>`: если в `ownFormats` его нет, оставить только `[]`. Не гадать: брать из `ownFormats`. Лучше вычислять множество из `ownFormats` (первый и последний байт каждого формата), а не держать литерал. `layout.go:147`: `reserved := []rune(placeholder.Delimiters)`. Сообщение об ошибке `layoutError` должно называть запрещённый разделитель.
3. **LOW-ENG-15.** В `Turn.read` (`maskcore/fields.go:102-108`): если `f.Structure != ""`, не вызывать `protectAliasSpans`. Найти спаны алиасов (`t.issued.Spans`). Если один спан равен `[0, len(f.Text))`, структура — это выданный алиас целиком, находки отбросить. Иначе вернуть находки без изменений. Для текстовых полей поведение прежнее.
4. **Инварианты:**
   - выданные маркеры `[dlp:…]` распознаются, восстанавливаются и не детектируются повторно;
   - поток не удерживает текст на `~`;
   - структура маскируется целиком или не маскируется.

**Регрессионные тесты:**
- `TestTildeIsNotAMarker` (`codec_test.go`) — для всех 52 букв `Parse("~g"+c+"AbCdEf12~")` → не маркер; `IncompleteOwnSuffix("path ~g")` = `len(text)`.
- `TestOpaqueCaptureCannotSwallowReadableToken` (`opaque_layout_test.go`) — правило `(?P<value>(?P<user>[^@\s<>~]+)@(?P<host>[a-z]+\.test))` с `opaque_tokens: true`. Сегодня компилируется, и `Detect("prefix[dlp:user:AbCdEf12]@lab.test")` даёт `invalid_opaque_component`. После исправления компиляция отклоняет правило.
- `TestBoxSharingAnIssuedPointIsMaskedWhole` (`structure_alias_test.go`) — первый ход маскирует точку алиасом, второй — `bbox` с углом, равным выданной точке. Маскирование проходит, а не даёт `invalid_input`. Эскиз — в отчёте проверки, использует `testEngine(t)` и `Turn.Mask`.

**Документация:** `MIGRATION.md` — ломающее изменение 3 из §2.4. `docs/engine/contract.md` — если там упомянут формат тильды (`grep -n '~g' docs/`), удалить.

**Скорость.** `envelopeStarts` используется при поиске маркеров в каждом поле. Удаление `~` уменьшает число попыток регулярки на коде. Обязательный `bench-masking` (ожидается ускорение на `core/code/*`).

**Проверка:**
```bash
source /home/user/llmguard-research/env-audit.sh en-7
cd engine
go test ./internal/placeholder ./internal/detect ./internal/maskcore -run 'Tilde|Marker|Envelope|Opaque|Layout|Box|Structure|Alias' -v
go test ./internal/placeholder ./internal/detect ./internal/maskcore ./internal/protocol ./internal/payload
go test -race ./internal/placeholder ./internal/maskcore
cd .. && MAX_SLOWDOWN=10 scripts/bench-masking.sh "$(git merge-base HEAD andreeyka/app-audit)" 3
./scripts/check-engine-module.sh
```

**Приёмка:**
- новые тесты падают на базе и проходят;
- в коде нет `~g`;
- замер — не хуже 10%.

**Риски.** Маркер `~g…~` мог остаться в истории разговора из сборки до `849126b` (до `v0.1.0`; ни один выпуск его не выпускал). После удаления он будет просто текстом. Вопрос владельцу §5.3.

---

## Поток EN-8: проверка «алиас не встречается в запросе» без суффиксного массива по умолчанию

**Цель.** Проверка выданного алиаса на совпадение с текстом запроса (`literalIndex.contains`) не выделяет ~4N памяти на типичных запросах. Если индекс всё же строится, это происходит с проверкой `ctx`. Новых отказов по бюджету нет.

**ID:** [`DOS-ENG-08`](../02-masking-engine.md#dos-eng-08).

**Что из аудита НЕ делаем:**
- `ChargeNewText` на копию текста (двойной учёт);
- `ChargeScanBytes` по чанкам: на логах 1.6 MiB это исчерпывает `ScanBytes` примерно после 50 алиасов;
- порог в 1 MiB.

**Владение:**
- `engine/internal/maskcore/turn.go` (только `literalIndex`, `turn.go:319-367`);
- `engine/bench_test.go` (новый бенчмарк);
- новый `engine/internal/maskcore/literal_index_test.go`.

**Только чтение:** `engine/internal/maskcore/fields.go`, `implicit_mint_test.go`, `scripts/bench-masking.sh`.

**Дизайн:**
```go
type literalIndex struct {
    fill     func(*literalIndex) error
    text     []byte
    scanned  int               // bytes scanned linearly so far
    suffixes *suffixarray.Index
}

// contains scans linearly while the total scanned stays under
// linearScanFactor*len(text); after that it builds the suffix array once.
const linearScanFactor = 8

func (r *literalIndex) contains(ctx context.Context, forms map[string]string) (bool, error) {
    // fill as before
    for form := range forms {
        word := []byte(strings.ToLower(form))
        if r.suffixes == nil && r.scanned+len(r.text) > linearScanFactor*len(r.text) && len(r.text) > 2048 {
            if err := ctx.Err(); err != nil { return false, err }
            r.suffixes = suffixarray.New(r.text)
        }
        if r.suffixes != nil { if len(r.suffixes.Lookup(word, 1)) > 0 { return true, nil }; continue }
        r.scanned += len(r.text)
        if bytes.Contains(r.text, word) { return true, nil }
    }
    return false, nil
}
```
Передать `ctx` от вызывающего `alias()` (`turn.go:113`). Опционально (решение исполнителя по замеру): жёсткий потолок на размер тела, выше которого суффиксный массив не строится и сканирование всегда линейное. Нового учёта бюджета нет: линейный проход — это `bytes.Contains` (SIMD), около 0.2–2 мс на 1.6 MB.

**Бенчмарк.** Добавить в `engine/bench_test.go` `BenchmarkMaskingAliases`: `maskcore.Turn{…, Style: maskcore.Style{Aliases: true}}` на `corpusCode`/`corpusLogs` × 100/1600 KiB, через `measureCPU`. Эскиз — в отчёте проверки, см. §3. `bench-masking.sh` копирует `bench_test.go` в базу, поэтому сравнение «до/после» работает:
```bash
BENCH=BenchmarkMaskingAliases MAX_SLOWDOWN=10 scripts/bench-masking.sh "$(git merge-base HEAD andreeyka/app-audit)" 3
MAX_SLOWDOWN=10 scripts/bench-masking.sh "$(git merge-base HEAD andreeyka/app-audit)" 3
```
Если корпус не порождает алиасов (нет находок), добавить в бенчмарк канарейки, которые порождают несколько десятков различных алиасов, и указать их число в отчёте. Сравнить и `-benchmem` (B/op): ожидается заметное падение памяти на 1600 KiB.

**Регрессионные тесты** (`literal_index_test.go`):
- `TestLiteralIndexLinearBeforeSuffixArray` — текст 64 KiB, 3 формы → `suffixes == nil` после проверок, результаты верны (есть и нет).
- `TestLiteralIndexBuildsAfterManyLookups` — много форм → индекс построен, результаты совпадают с линейными.
- `TestLiteralIndexHonorsContext` — отменённый `ctx` в момент построения → ошибка контекста, а не построение.
- `TestCollisionWithLiteralInAnotherField` (существующий, `implicit_mint_test.go`) — зелёный.

**Документация:** нет (внутреннее).

**Проверка:**
```bash
source /home/user/llmguard-research/env-audit.sh en-8
cd engine
go test ./internal/maskcore -run 'LiteralIndex|Collision|Alias' -v
go test ./internal/maskcore .
go test -race ./internal/maskcore -run 'LiteralIndex|Alias'
cd .. && (два замера выше)
./scripts/check-engine-module.sh
```

**Приёмка:**
- тесты зелёные, новые падают на базе там, где проверяют поведение (`suffixes == nil`, `ctx`);
- оба замера — не хуже 10% по CPU;
- B/op на `aliases/*/1600KiB` ниже базы.

---

## Поток EN-9: предел памяти `MemoryStore`

**Цель.** Процессное хранилище истории (`MemoryStore`, по умолчанию у плагина CPA) имеет общий предел памяти. Превышение вытесняет старейшие цепочки, а не растит процесс. Истечение по TTL стоит O(истёкших).

**ID:** [`DOS-ENG-09`](../02-masking-engine.md#dos-eng-09).

**Что из аудита НЕ делаем:**
- кольцо продлений на цепочку;
- отдельный `MaxEntries`: идентификаторы продлений учитываются в общем байтовом бюджете.

**Владение:**
- `engine/internal/state/memory.go`, `engine/state.go` (`MemoryStoreOptions`, `NewMemoryStore`);
- тесты `engine/internal/state/memory_test.go`; вызовы `NewMemoryStore` в `engine/helpers_test.go:146`, `engine/review_test.go:175`, `engine/conformance_test.go:557,588,625`;
- `plugins/cliproxy/internal/guard/engine.go:121`, `plugins/cliproxy/internal/guard/config.go` (`HistoryConfig`, умолчания ~с. 246, валидация ~с. 303);
- `docs/plugins/cliproxy.md`, `docs/engine/contract.md` (§ история, ~с. 333-357), `MIGRATION.md`.

**Только чтение:** `engine/internal/state/pairs.go`, `engine/exchange.go` (публикация).

**Дизайн:**
1. **API (ломающее).** `MemoryStoreOptions{TTL time.Duration; MaxBytes int64; Clock func() time.Time}`. `MaxBytes <= 0` → `CodeInvalidOptions` (как `TTL`). Doc: «MaxBytes bounds the retained pairs, response IDs and renewal IDs; the oldest chains are evicted first; a continuation of an evicted chain fails as missing_parent».
2. **Учёт.** `MemoryHistory` ведёт `used int64` — оценку байт:
   - сумма длин строк пар снимка (оригинал + замена + ключи);
   - ID ответов;
   - ID продлений;
   - фиксированная накладная на запись.

   Оценку вычислять при `Publish`/`Renew`, хранить в цепочке и вычитать при удалении.
3. **Порядок.** Цепочки в `container/list` по сроку истечения. TTL одинаков, часы монотонны, поэтому «обновил — в конец» сохраняет порядок. `Prune` снимает с головы, пока голова истекла. `Run` (`memory.go:153-164`) не используется в продукте — удалить.
4. **Вытеснение.**
   - после вставки, пока `used > MaxBytes`, удалять голову (самую старую цепочку), кроме только что изменённой;
   - если одна публикация больше `MaxBytes` — ошибка `CodeHistory`, состояние не меняется.
5. **Плагин.** `history.max_bytes` (байты; по умолчанию 256 MiB) в `HistoryConfig`; `setDefault`; валидация `> 0` при `store: memory`; передать в `engine.NewMemoryStoreOptions`.
6. **Инварианты:**
   - семантика `Publish`/`Renew`/`Load` из `StateStore` (`state.go:60-76`) не меняется, кроме вытеснения;
   - отказ закрыт: вытесненный родитель даёт `missing_parent`, а не продолжение без пар.

**Регрессионные тесты:**
- `memory_test.go`:
  - `TestMemoryStoreEvictsOldestChainOverBudget` — `MaxBytes` на ~3 цепочки, публикуются 5 → первые две не загружаются, последние три загружаются, `used <= MaxBytes`;
  - `TestMemoryStoreRejectsSnapshotOverBudget` — одна публикация больше бюджета → ошибка, хранилище пусто;
  - `TestRenewalsCountAgainstBudget` — много продлений одной цепочки при малом `MaxBytes` → вытеснение старых цепочек, а не рост;
  - `TestPruneRemovesExpiredInOrder`.
- `engine/state_options_test.go` (новый): `NewMemoryStore(MemoryStoreOptions{TTL: time.Hour})` → `CodeInvalidOptions`.
- Плагин (`plugins/cliproxy/internal/guard/config_history_test.go`, новый): умолчание `max_bytes`, отказ на `max_bytes: 0` при `store: memory`.

**Документация:**
- `docs/plugins/cliproxy.md` — новый ключ `history.max_bytes` и поведение вытеснения;
- `docs/engine/contract.md` — `MemoryStoreOptions.MaxBytes`;
- `MIGRATION.md` — ломающее изменение 4 из §2.4 (раздел «Плагин CPA» и «Для разработчиков»).

**Проверка:**
```bash
source /home/user/llmguard-research/env-audit.sh en-9
cd engine
go test ./internal/state -run 'MemoryStore|Renewal|Prune|SlidingTTL|Unstored' -v
go test . ./internal/state
go test -race ./internal/state
cd ../plugins/cliproxy && go test ./internal/guard -run 'Config|History' -v
go build ./...
cd ../.. && ./scripts/check-engine-module.sh
```
Не горячий путь (вызывается раз на `Finish`); `bench-masking` не обязателен.

**Приёмка:**
- тесты зелёные, новые падают на базе;
- плагин собирается и его тесты конфигурации проходят;
- документы обновлены.

**Риски.** Пересечение с потоком плагина по `config.go` (§2.3) — порядок задаёт координатор. Оценка байт приблизительная; это допустимо, предел защитный.

## Поток EN-10 (необязательный, решение владельца): `PolicySpec.IgnoreExceptions`

**Цель.** Политика может быть скомпилирована без исключений каталога. Консоль собирает такую политику для пользователя без права reveal (`SEC-CON-08`), и результаты `Validate`/`Draft`/`Examples`/`Save` не зависят от скрытых исключений. Оценка — в §2.5.

**Зависит от:** EN-6 (общие `engine/policy.go`, `engine/internal/ruleset/ruleset.go`). Потребитель — поток CO-4 консольного плана, который выходит после EN-10.

**Владение:**
- `engine/policy.go` (`PolicySpec`, `settings`, вызов `ruleset.Compile`);
- `engine/internal/ruleset/ruleset.go` (`Input.IgnoreExceptions`);
- новый `engine/ignore_exceptions_test.go`;
- `docs/engine/contract.md` (§ политика), `MIGRATION.md` (§ 5, новое поле).

**Дизайн:**
- `PolicySpec.IgnoreExceptions bool`. Doc: «compiles the rules without any catalog exception; for previews by principals who may not see exceptions».
- Значение передаётся в `ruleset.Input` и в `settings` (в `Bound`, чтобы различалась `Revision`).
- В `ruleset.Compile` после `Apply` консольного слоя и до `checkExamples`: `full.Exceptions = nil`.

**Тесты** (`ignore_exceptions_test.go`):
- `TestIgnoreExceptionsDetectsExceptedValue` — слой с исключением для значения X. При обычной политике X не маскируется, при `IgnoreExceptions` маскируется.
- `TestIgnoreExceptionsChangesRevision` — у двух политик разная `Revision`.
- `TestIgnoreExceptionsEvaluateEditor` — `Evaluate(EvaluateEditor)` с примером, который проходит только благодаря исключению, при флаге даёт тот же результат, что без слоя исключений.

**Проверка:**
```bash
source /home/user/llmguard-research/env-audit.sh en-10
cd engine && go test . ./internal/ruleset -run 'IgnoreExceptions|Compile|Revision' -v
cd .. && ./scripts/check-engine-module.sh && (cd console && go build ./...)
```

**Приёмка:** тесты падают на базе (поля нет, тест не компилируется) и проходят после; консоль собирается. Размер S.

## §5. Вопросы

1. **(владельцу) Строгость опций в EN-2.** План делает опции типизированными с отказом: число/флаг — только скаляр; перечисление, модель или структура — только токены `[A-Za-z0-9._:-/]`. Альтернатива — читать строки опций правилами (полнота без отказов, но риск ложного маскирования имени модели или перечисления и, как следствие, 400 от провайдера). Рекомендую отказ. Подтвердите, или укажите допустимые символы сверх набора (например `@` в `model`).
2. **(владельцу) Неизвестный тип инструмента (EN-3).** План читает его целиком (`exceptCredentials(readWhole)`), а не отказывает. Для частей и элементов разговора неизвестный тип по-прежнему отказывается. Согласны с асимметрией? Инструменты — декларации без подписей, а новые hosted-инструменты появляются часто.
3. **(владельцу) Удаление формата `~g…~` (EN-7).** Ни один выпуск его не выпускал (`849126b` раньше `v0.1.0`). Если у кого-то есть живые истории из сборок до `849126b`, маркеры в них станут обычным текстом. Подтвердите удаление.
4. **(координатору) Порядок EN-9 и потока плагина по `plugins/cliproxy/internal/guard/config.go`.** Рекомендую EN-9 первым.
5. **(координатору) EN-2 — самый крупный поток (L).** Если исполнитель не уложится, бриф разрешает два коммита в одном потоке. Отдавать его лучше сильнейшему исполнителю. Риска фильтра ни у одного потока нет: тесты проверяют, что значения на заданных входах читаются, маскируются или восстанавливаются.
6. **(владельцу) `SEC-CON-08`: флаг движка или фильтрация в консоли?** Рекомендую флаг `PolicySpec.IgnoreExceptions` (EN-10, S, после EN-6, см. §2.5). Исключения собираются в движке в одной точке, флаг автоматически покрывает `Evaluate` и паки и даёт отдельную `Revision`. Цена — порядок выпуска: EN-10 → тег `engine` → CO-4.
