# S15. Запечатывание ядра, публичный API правил и релизная проверка (W8)

Дата: 2026-11-30. Ветка `andreeyka/s15-release` от `0c47154` (интеграционная ветка после S16).

Ядро движка перенесено в `engine/internal/`. Вне модуля engine видны только пакет `engine` и
новый маленький пакет модели правил `engine/rules`. Консоль, прокси, плагин CPA, CLI правил и
конвертер gitleaks переведены на них. Компилятор Go больше не даёт импортировать ядро
снаружи, а `scripts/check-engine-module.sh` проверяет это на внешнем модуле без replace.

## Коммиты

| Коммит | Что |
|---|---|
| `ff4191f` | перенос ядра в `engine/internal` — только `git mv` |
| `6e2fcac` | импорты внутри engine; вшитый каталог — пакет `builtin` |
| `64fbb5f` | публичный пакет модели правил `engine/rules` |
| `0513b88` | console, прокси, плагин, CLI правил и gitleaks — только `engine` и `engine/rules` |
| `5283866` | тесты `engine/rules`; `scripts/check-engine-module.sh`; база main в `bench-masking.sh`; контракт |
| `67fce4d` | `TestMultiprocessCrash`: причина нестабильности устранена |
| `f92c3da` | README, MIGRATION.md, пути встроенного каталога в документации |
| `36bfcbe` | побайтно воспроизводимая `.so` (пустой Go build ID) |
| этот | отчёт |

## 1. Запечатывание

### Механика

1. `ff4191f` — только `git mv`: `engine/{alias,catalog,detect,domain,geocoord,maskcore,payload,placeholder,protocol,ruleset,state}`
   → `engine/internal/…`, `engine/rules` (вшитые YAML) → `engine/internal/builtin`.
2. `6e2fcac` — только импорты внутри engine (`sed` по путям, пакет `rules` → `builtin`).
3. `64fbb5f` — новый публичный `engine/rules`.
4. `0513b88` — перевод потребителей.

Встроенные YAML переехали в `engine/internal/builtin`, потому что ядро (`catalog.Load`)
читает их само, а публичный `engine/rules` импортирует ядро: пакет с данными внутри
`engine/rules` дал бы цикл импорта. Снаружи каталог доступен как `rules.FS`.

### Кто импортировал подпакеты ядра (до S15)

| Потребитель | Что брал из ядра | Чем заменено |
|---|---|---|
| `console/rulesmgr` | `ruleset.Compile/Set` (с `detect.Engine`), `catalog.*`, `domain.*`, `detect.CostSample`, `rules.FS` | `rules.Compile/Set` (без детектора), `rules.*`; `Manager.Engine()` и `Manager.Costs()` удалены |
| `console/inspector` | `catalog.*` (редактор, примеры, пакеты, исключения), `domain.RuleID/RuleAction` | `rules.*` |
| `console/journal` | `domain.Shadowed`, `catalog.Scope`, `domain.RuleID` | собственный `journal.Shadowed` (тот же JSON), `rules.Scope`, `rules.RuleID` |
| `console/endpoints` | `domain.WireFormat*` | `engine.Format` — те же строки |
| `console/rulebundle`, `console/rulehistory` | `catalog.DecodeStrictDocument`, `catalog.Rule` | `rules.*` |
| `cmd/llm-guard` (`rules convert`, `bundle`) | `catalog.Load`, `catalog.LayerFile`, `domain.RuleAction` | `rules.*` |
| `internal/gitleaks` | `catalog.*`, `domain.*`, `detect.New` для проверки правила | `rules.*`, `rules.Validate` |
| `plugins/cliproxy` (портал) | `rulesmgr.Manager.Costs` (детектор control) | `realEngine.RuleCosts` от опубликованной политики |
| тесты консоли и плагина | `domain.*`, `catalog.*`, `Snapshot.Engine.Detect`, `catalog.LayoutFormatFields` | `rules.*`, `engine.Evaluate(EvaluateDraft)`, реестр редактора |

### Публичный API: `engine/rules`

Подробно — в `docs/engine/contract.md`, раздел «Публичная поверхность (S15)». Решения:

- **Один подпакет, а не несколько.** Всё, что нужно control, — исходники правил: модель
  YAML, слои, патчи, ошибки, версии и описание скомпилированного набора. Это один предмет.
- **Псевдонимы типов ядра, а не копии.** `rules.Rule = catalog.Rule` и т. д. Перевода между
  двумя моделями нет, значит нет и расхождений. Публична только явно перечисленная часть:
  остальные типы ядра снаружи не назвать.
- **`rules.Set` без детектора.** Прежний `ruleset.Set.Engine` давал прямой `Detect` без
  бюджета, Coverage и Begin — дыра в обход инвариантов. `rules.Compile` валидирует ровно как
  `engine.Compile` (детектор строится и выбрасывается), но наружу отдаёт только метаданные.
- **Стоимость правил — у политики данных.** `Manager.Costs()` мерил детектор control, через
  который после S11 не шёл ни один обмен. В прокси это уже было исправлено (`Addon.RuleCosts`),
  а в плагине CPA портал показывал нули. Теперь оба хоста отдают
  `rulesmgr.CostsOf(policy.Costs(), compiled)` опубликованной политики.
- **Изменяемые реестры не экспортируются.** `catalog.LayoutFormatFields` — общая map; редактор
  и так получает реестры копией через `Evaluate(EvaluateEditor)`.
- **`rules.Validate(Catalog)`** — для конвертера gitleaks вместо `detect.New`.

Чего нет и почему: `Turn`, обходчики, маркеры, `detect.Engine` — только через `engine`.

## 2. Проверки чистоты

Скрипт `scripts/check-engine-module.sh [ревизия]` (новый) делает все три проверки и не
требует сети:

```
$ scripts/check-engine-module.sh
== CGO_ENABLED=0 go build ./... (engine)
== go list -deps (engine)
223 packages, none forbidden; third-party: golang.org/x/net golang.org/x/text gopkg.in/yaml.v3
== external module without replace (github.com/andreeyka/llm-guard/engine@v0.0.0-check from HEAD)
masked with 310 rules, revision 9cea1a289ca3
engine/internal is closed: internalimport/x.go:3:8: use of internal package github.com/andreeyka/llm-guard/engine/internal/domain not allowed
ok
```

- **cgo.** `GOWORK=off CGO_ENABLED=0 go build ./...` в engine — ok.
- **Зависимости.** `go list -deps` не содержит mitmproxy, SQLite, CPA (`router-for-me`),
  `llm-guard/console|plugins` и корневой модуль. Сторонние — только x/net, x/text, yaml.v3.
  `net/http` по-прежнему приходит транзитивно через `x/net/publicsuffix → cookiejar`
  (решение рецензии S6: допустимо, транспортного поведения нет).
- **Внешний модуль.** `GOWORK=off`, без replace. Engine берётся как версия
  `v0.0.0-check` из файлового `GOPROXY` (`git archive <rev>:engine` в формате module zip),
  зависимости — из `GOMODCACHE/cache/download`. Отдельный кеш модулей удаляется в конце, так
  что фиктивная версия не попадает в общий кеш. Потребитель компилирует политику, маскирует
  запрос Claude с токеном GitHub через `Begin/Mask` и строит `rules.Compile`. Импорт
  `engine/internal/domain` из него обязан падать с `use of internal package` — падает.

## 3. Нестабильные тесты

Все модули прогнаны последовательно с `-count=3 -p 1` (лог
`/home/user/llmguard-research/s15-logs/count3.log`), load average 1–2:

| Модуль | Результат | Самые долгие пакеты (3 прогона) |
|---|---|---|
| engine | ok, 13 пакетов | detect 49 s, engine 33 s |
| plugins/cliproxy | ok, 4 пакета | guard 25 s |
| корень | ok, 6 пакетов | internal/guard 100 s, cmd 12 s |
| console | ok, 11 пакетов | rulesmgr 85 s, inspector 64 s, store 5 s |
| acceptance (`-tags acceptance`) | ok | 15 s |

**`console/store TestMultiprocessCrash` — устранена причина.** Дочерний процесс-писатель
крутил `Publish` в плотном цикле и сразу снова брал write-lock SQLite. Родитель ждал свой lock
через busy handler (`_busy_timeout=5000`) и под нагрузкой мог не получить его за 5 секунд:
`database operation failed`. Так SQLite и работает, отсутствие starvation не обещается
(см. S10). Тест проверял не это. Теперь писатели чередуются по рукопожатию через
stdin/stdout ребёнка: `one` → `DONE`, восемь раз, с записью родителя после каждой. Затем
`loop` → `LOOPING`, и ребёнок убит посреди непрерывных записей. Проверки прежние
(integrity_check, счётчики квот и эпох) и одна новая: зафиксированные строки **обоих**
процессов на месте. Таймауты не менялись. Прогоны: `-count=3`, полный `-count=3` модуля,
`-race` — ok.

**`internal/guard` и `-timeout 40m`.** На тихой машине `internal/guard` с `-race` проходит
за 254 s, без `-race` — за 33 s на прогон, то есть в пределах стандартных 10 минут.
Сорок минут понадобились раньше под load average 7–14 от параллельных исполнителей. Это
не нестабильность теста: таймаут не увеличивался, но и уменьшать флаг в скриптах я не стал.

Другие кандидаты. Поиск `time.Sleep` в тестах нашёл 34 места. Почти все — циклы ожидания
с дедлайном или проверки «за это время ничего не случилось» (плагин: `review_test.go`,
`rulesmgr`): ложного падения они дать не могут. Портов с фиксированным номером, на которых
кто-то слушает, нет. За count=3 и `-race` других падений не было.

## 4. Релизная проверка

Все прогоны — последовательно, `-p 1`, `GOCACHE=/home/user/llmguard-research/gocache-shared`,
`GOTMPDIR=…/gotmp-s15`. Логи — в `/home/user/llmguard-research/s15-logs/`.

| Проверка | Команда | Результат |
|---|---|---|
| gofmt | `gofmt -l cmd internal test engine console plugins scripts` | пусто |
| vet | `go vet ./...` в engine, console, plugins/cliproxy, корне; `go vet -tags 'acceptance loadtest' ./test/acceptance/` | чисто (только предупреждения C-компилятора sqlite3) |
| сборка без go.work | `GOWORK=off go build ./...` в корне | ok |
| тесты | `go test -p 1 -count=3 ./...` в каждом модуле | ok, см. раздел 3 |
| гонки | `go test -race -p 1 -count=1 -timeout 40m ./...` в каждом модуле | ok: engine 258 s, plugin 83 s, console 376 s, корень 297 s (guard 254 s) |
| acceptance | `go test -p 1 -count=3 -tags acceptance ./test/acceptance/`, и он же с `-race` | ok (15 s) |
| loadtest | `LOAD_*=… go test -tags 'acceptance loadtest' -run TestMaskingLoadTLS` | ok, таблица ниже |
| чистота engine | `scripts/check-engine-module.sh` | ok, раздел 2 |
| скорость | `scripts/bench-masking.sh <база> 3` | таблица ниже, код 0 |
| `.so` | `plugins/cliproxy/scripts/build.sh`, дважды и из `git archive` с пустым GOCACHE | побайтно одинаково, экспорт только `cliproxy_plugin_init` |
| стенд CPA | `SCENARIOS="stock patched" scripts/e2e.sh` | all checks passed |

### Loadtest (заводские лимиты, `LOAD_MODE=cold`)

| rev / MiB / kind / клиентов | ok | blocked | passed | медиана, ms | CPU, ms | RSS, MiB |
|---|---|---|---|---|---|---|
| base / 1 / unique / 2 | 6 | 0 | 0 | 92 | 97 | 82 |
| base / 10 / unique / 1 | 3 | 0 | 0 | 823 | 866 | 162 |
| base / 32 / unique / 1 | 2 | 0 | 0 | 2446 | 2525 | 387 |
| published-block / 1 / dense / 1 | 0 | 3 | 0 | 728 | 855 | 162 |
| published / 1 / dense / 1 (`pass`) | 0 | 0 | 3 | 733 | 879 | 172 |

32 MiB уникального текста маскируются за 2.4 с (S1: 5.7 с). Плотный вход по-прежнему
упирается в потолок кандидатов и при `block` отклоняется. Первый пробный прогон с
`LOAD_KIND=history` упал с 422 — это моя ошибка: `history` используется только для тёплой
цепочки, а не как основной вид тела.

### Скорость маскирования

`BenchmarkMaskingCorpus/core`: холодный запрос, mask + observe, без кеша. Минимум CPU-времени
потока из трёх чередующихся раундов. Корпуса: код, логи, русский текст; 100 KiB и 1.6 MiB.

**Против main 2069500 — исходной точки, она же начало инициативы.** `29b8483` — первый коммит
инициативы — меняет только документацию поверх 2069500, код тот же. В main нет модуля
engine, поэтому `bench-masking.sh` теперь сам распознаёт такую базу. Он копирует в
`internal/guard` базы корпус и хелперы CPU-времени (`package guard`) и обвязку
`scripts/benchlegacy/masking_legacy_test.go` (build tag `benchlegacy`). Обвязка выполняет ту
же работу через `guard.Turn` main: Mask + ObserveRules, legacy-учёт с поднятыми лимитами.
С заводскими лимитами main эти тела ушли бы немаскированными — это та самая утечка.

| Случай | main, ms | S15, ms | Δ |
|---|---|---|---|
| code 100 KiB | 40.0 | 16.2 | −59.4 % |
| code 1.6 MiB | 641.0 | 248.4 | −61.2 % |
| logs 100 KiB | 84.2 | 44.7 | −46.9 % |
| logs 1.6 MiB | 3246.0 | 716.0 | −77.9 % |
| ru 100 KiB | 100.0 | 30.2 | −69.8 % |
| ru 1.6 MiB | 1662.6 | 482.9 | −71.0 % |

**Против первой точки модуля engine с бенчмарком (`9dcff89`, S9, до оптимизаций S14):**

| Случай | 9dcff89, ms | S15, ms | Δ |
|---|---|---|---|
| code 100 KiB | 40.7 | 16.8 | −58.8 % |
| code 1.6 MiB | 605.5 | 247.5 | −59.1 % |
| logs 100 KiB | 85.0 | 43.0 | −49.4 % |
| logs 1.6 MiB | 1382.2 | 711.8 | −48.5 % |
| ru 100 KiB | 105.1 | 31.3 | −70.2 % |
| ru 1.6 MiB | 1798.9 | 488.3 | −72.9 % |

Разница main и 9dcff89 на логах 1.6 MiB (3246 против 1382 ms) — квадратичный observe-проход
main, который S1 заменил одним проходом.

**Регрессия самого запечатывания (против `0c47154`):** −3.2…+4.5 %, в пределах шума
(code 100 KiB −3.2 %, 1.6 MiB −1.4 %; logs +2.7 / −0.3 %; ru +4.5 / +0.1 %). Горячий путь не менялся.

`bench-masking.sh` для базы с публичными подпакетами ядра (до S15) переписывает в
скопированном `bench_test.go` пути `engine/internal/` → `engine/`.

### Сборка `.so`

```
$ scripts/build.sh …/llm-guard-1.so; scripts/build.sh …/llm-guard-2.so
built …: exports [cliproxy_plugin_init], sqlite3_* exported: 0
$ nm -D --defined-only llm-guard-1.so | awk '$2 ~ /^[TDBVWRi]$/'
00000000007d9f60 T cliproxy_plugin_init
```

Первая проверка воспроизводимости — сборка из `git archive HEAD` в другом каталоге с пустым
GOCACHE — дала другой sha256. Все 40 различных байт лежали в `.note.gnu.build-id` и
`.note.go.buildid` (смещения 640–695), а content ID Go совпадал. Различался только action ID:
он хэширует путь к исходникам. В `build.sh` добавлен `-ldflags=-buildid=`. После этого сборка
в рабочей копии с общим кешем и сборка из архива с пустым кешем побайтно совпадают:
`de8c0615…0fda` (25.7 MB, go1.26.10 linux/amd64, коммит `f92c3da` + правка build.sh).

### Стенд CPA

`STAND=/home/user/llmguard-research/s15-stand CPA_PORT=18917 UP_PORT=18900 SCENARIOS="stock patched" scripts/e2e.sh`,
по одному процессу CPA. Стоковый `dbe641f`, патченный — `a8b4e247` (последний коммит
`llmguard/required-and-selected-executor`).

| CPA | Случаи | Итог |
|---|---|---|
| стоковый | 8 форматов (4 протокола × буфер/поток), count_tokens, фрагментированный поток, обрыв в маркере Chat и Claude, Claude document и tool_result | `leaks=0` везде, клиент без маркеров; Gemini countTokens — 501 (нужен патч б'), аттестации нет |
| патченный, `strict: auto, required: true` | те же | `leaks=0`, Gemini countTokens — 200, аттестация хоста есть |

`== e2e: all checks passed (EXPECT=mask)`; процессы CPA и фейкового апстрима остановлены.

## 5. Документация

- **README** — разделы «Устройство» (четыре модуля, кто кого использует, `go.work` только
  для разработки) и «Плагин для CLIProxyAPI» (сборка `build.sh`, установка, `data_dir`,
  патченный CPA для обязательной защиты); ссылки на контракты, миграцию, плагин. Число
  включённых правил исправлено: 127 и 2 в observe, а не 97.
- **MIGRATION.md** (новый, корень) — все ломающие изменения инициативы с конфигурацией
  «было → стало»: block и масштабируемые лимиты, только measured, совместимые пути и
  `path_normalize`/`uninspected_methods`, 421 на CONNECT, WebSocket (отказ и маскирование
  Responses), реестр членов запроса, `provider_credentials`, observe best-effort и
  `observe_strict` плагина, scope истории (`state.tenant`, `trusted_client`, бэкенд),
  `backend_required`, `missing_parent`, ключ локальной консоли, API консоли S3, журнал,
  ревизия при чтении тела, координаты, путь встроенных правил, изменения плагина CPA и
  таблица «старый пакет/тип → новый API» для разработчиков. Примеры сверены с
  `docs/configuration.md` и кодом main 2069500.
- **docs/engine/contract.md** — статус и заголовок (ядро запечатано), раздел «Публичная
  поверхность (S15)»: два пакета, состав `engine/rules`, чего в нём нет и почему, кто что
  импортирует, правки S15. Пути `engine/<pkg>` → `engine/internal/<pkg>`.
- **docs/configuration.md** — путь встроенного каталога (`engine/internal/builtin`, снаружи
  `rules.FS`). **docs/plugins/cliproxy.md** — `rules.FS` вместо `engine/rules`,
  воспроизводимость `.so`.
- Согласованность: `grep` по docs (кроме research), README, MIGRATION и конфигам не находит
  путей `engine/<pkg>` ядра и старых `internal/<pkg>` консоли (одна историческая ссылка в
  `docs/console/contract.md` на `internal/inspector/server.go` main оставлена намеренно).

## 6. Предложения по версиям модулей

Теги не создавались и не отправлялись. Сейчас модули ссылаются друг на друга как
`v0.0.0` с `replace` на соседние каталоги.

| Тег | Модуль | Почему |
|---|---|---|
| `engine/v0.1.0` | `github.com/andreeyka/llm-guard/engine` | первая публичная поверхность (`engine`, `engine/rules`); `v0`, потому что контракт ещё меняется (поля S16, открытые вопросы S11) |
| `console/v0.1.0` | `…/console` | требует `engine v0.1.0`; API S3 и SQLite (cgo) |
| `plugins/cliproxy/v0.1.0` | `…/plugins/cliproxy` | требует `engine v0.1.0`, `console v0.1.0`, CPA SDK v8.1.8; `.so` сообщает CPA `version=0.1.0` — совпадает |
| `v0.x` корня | `llm-guard` | корневой модуль не импортируется извне, тег — только метка выпуска прокси |

Порядок: сначала `engine/v0.1.0`. Затем в `console/go.mod` и `plugins/cliproxy/go.mod`
заменить `v0.0.0` на `v0.1.0`; `replace` можно оставить для разработки или убрать в
выпускном коммите. Затем `console/v0.1.0`, затем `plugins/cliproxy/v0.1.0`. Внешний модуль
с тегом `engine/v0.1.0` соберётся так же, как в `check-engine-module.sh`: проверена именно
такая раскладка (module zip из `HEAD:engine`). Расхождение `go 1.26.0` (engine, console,
корень) и `go 1.26.10` (плагин) намеренное: плагин требует патч-версию Go, с которой
проверялся CPA.

## 7. Оставшиеся ограничения и открытые вопросы

1. **Псевдонимы в `engine/rules` выставляют методы типов ядра.** Например, `Catalog.Apply`,
   `Clone`, `Index`, `EffectiveYAML`. Это операции над исходниками без исполнения, и
   инвариантов они не обходят. Но они становятся частью совместимости `engine/rules`. Если
   владелец захочет строго минимальную поверхность, следующий шаг — собственные DTO в
   `engine/rules`. Это большая правка консоли: поля `Rule` и `Exception` используют десятки её файлов.
2. **Двойная компиляция правил.** `rulesmgr` компилирует `rules.Set` (control), а хост —
   `engine.Policy` из того же `Spec()`: одна лишняя компиляция на перезагрузку, на путь
   запроса не влияет (было и до S15, см. S11). Объединение потребует, чтобы Policy отдавала
   control-описание, а rulesmgr знал настройки хоста.
3. **`net/http` в графе engine** — через `x/net/publicsuffix` (решение S6 — допустимо).
4. **Ревизия журнала и ревизия каталога.** Открытый вопрос S11 №3 не решался.
5. **`missing_parent` и `trusted_client`** (вопросы S11 №1–2) — описаны в MIGRATION.md как
   текущее поведение. Решение владельца не принималось.
6. **Gemini countTokens на стоковом CPA** — 501. Нужна ветка патчей (б').
7. **Нагрузка.** Loadtest — короткие прогоны (до 32 MiB, 1–2 клиента). Многочасовых и
   4-клиентских прогонов на 32 MiB не было: машина общая, и 7 GiB уже дважды кончались.

## Правки вне зоны

Зона S15 — весь репозиторий, параллельных потоков нет. Отмечу содержательные изменения
поведения:
- `rulesmgr.Manager.Engine()` и `Manager.Costs()` удалены, добавлен `rulesmgr.CostsOf`;
- в плагине CPA стоимость правил на портале теперь от опубликованной политики (была от
  неиспользуемого детектора control — нули);
- `journal.Record.Shadowed` — тип `journal.Shadowed` (JSON тот же);
- `console/endpoints` — `engine.Format` вместо `domain.WireFormat`;
- `plugins/cliproxy/scripts/build.sh` — `-buildid=`.

## Ломающие изменения S15

Для пользователей — нет: конфигурация, правила, API и журнал те же (JSON `shadowed` прежний).
Для разработчиков — пакеты ядра закрыты, таблица замен в MIGRATION.md, раздел 5.2.
