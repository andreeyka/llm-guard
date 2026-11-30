# S12. Подключение плагина CPA к настоящему движку (W5b)

Поток S12, исполнитель Claude (автор плагина S7). Дата: 2026-11-30. Ветка `andreeyka/s7-plugin`. В неё влита интеграционная ветка: сначала `38a0704` (S9, API движка), затем `0148057` (S10, постоянная история).

## Итог

Плагин работает на настоящем движке. На стоковом CPA (`dbe641f`) и на патченном (`a7e56f67`, ветка `llmguard/required-and-selected-executor`) прошли все сценарии стенда с `EXPECT=mask`:
- провайдер видит маркеры;
- клиент получает исходные значения, текст ответа, собранный по протоколу, совпадает с отправленным байт в байт;
- секрет не дошёл до апстрима ни в одном из 51 запроса стенда.

Изменения ядра S9 сквозных сценариев не сломали. Отказ на неизвестный тип части содержимого воспроизведён и описан ниже с примером тела.

Что сделано:
- постоянная история S10 подключена как `history.store: sqlite`, ключи раздельные, история переживает перезапуск;
- продовая `.so` собирается с linker version script: экспортирован только `cliproxy_plugin_init`, `sqlite3_*` — 0;
- события движка выходят через EventSink с точкой подключения приёмников;
- статус показывает реальные счётчики и время операций.

## Что сделано

### 1. Настоящий движок

| Пункт | Решение | Где |
|---|---|---|
| Compile | Встроенный каталог `engine/rules` (`Builtins=nil`; `rules.builtin: false` — только слои) плюс слои из конфига. Бюджет: `engine.DefaultBudget()`, поля конфига переопределяют только себя. Плюс Style, Failure (`observe_best_effort`, `audit_required`), Capture (`journal.*`), Cache | `internal/guard/engine.go`, `config.go` |
| EndpointID | `engine.DefaultEndpoint(format, op, streaming)` вместо шаблонов gin (S9 отклоняет `*`) | `request.go` |
| BindBackend | Из `history.backend` (`<имя>/<формат>`), в before-хуке до Mask. CPA не сообщает выбранный credential ни request-хукам, ни исполнителю, в том числе патченный: after-хуки получают только `execution_attempt`. Угадывать Backend контракт запрещает, поэтому имя — явная аттестация оператора. Без него продолжения отклоняются (`backend_required`) | `request.go`, `config.go` |
| BindAttempt | По `execution_attempt` в after-хуке (патч (б)). Повтор с другим номером — `attempt_mismatch`, первая привязка остаётся (счётчик `attempt_unbound:attempt_mismatch`) | `request.go` |
| История | По умолчанию `engine.MemoryStore` с Prune раз в min(TTL, 1 мин). `history.store: sqlite` — S10 (см. п. 4). `off` — без продолжений. Реестр `guard.RegisterStateStore` | `engine.go`, `internal/history` |

Интерфейс `guard.Exchange` расширен методами `BindBackend` и `BindAttempt`. `Factory` теперь получает `Resources` (EventSink и счётчик проблем).

### 2. Стенд `EXPECT=mask`

`plugins/cliproxy/scripts/e2e.sh`. `EXPECT=mask` теперь режим по умолчанию.

Для сценариев с чужими плагинами написан плагин-наблюдатель `internal/e2e/observer`. Он умеет быть роутером с любой целью, сквозным исполнителем и after-хуком, который изменяет тело.

| Сценарий | CPA | Результат |
|---|---|---|
| openai, claude, responses, gemini × буферно/поток | сток, патч | 8/8 200; провайдер видит маркеры; текст клиента равен отправленному |
| claude count_tokens | сток, патч | 200, число токенов, Mask выполнен (`masked_before` вырос), апстрим 0 (CPA считает локально) |
| gemini countTokens | сток | 501 (09 G7, ожидаемо) |
| gemini countTokens | патч (`route_operation`) | 200, Mask в before-хуке |
| Фрагментированный поток без финального события (7-байтные записи) | сток, патч | текст целиком |
| Обрыв внутри маркера (`CUT:4`), openai и claude | сток, патч | клиент получил ровно удержанные байты апстрима: полные маркеры восстановлены, неполный — как есть |
| Маркер, разрезанный в любой позиции | юнит-тест на настоящем движке | дельты по 3 байта во всех 4 протоколах, восстановлено; полное покрытие разрезов — `FuzzStreamCuts` S9 |
| Чужой after-хук: пробел и повторная вставка секрета | сток | 500 (digest), апстрим 0, утечек 0 |
| Пинг-понг двух роутеров | сток | запрос не завершается, апстрим 0, утечек 0 (09 G2, блокер хоста) |
| Пинг-понг, `strict: auto` | патч | 403: аттестованный маршрут ведёт в чужой исполнитель, это политика строгого режима |
| Пинг-понг, `strict: off` | патч | 200 буферно и в потоке, замаскировано, восстановлено (патч (г) + запасной путь) |
| Горячая замена `.so` во время медленного потока | сток | quiesce дождался потока (около 2 с), поток целиком, `plugin hot reloaded active_version=0.1.1`, следующий запрос замаскирован новой копией |
| required-плагин работает | патч | 200, замаскировано (сценарий patched с `required: true`) |
| required-плагин отсутствует | патч | 503 от хоста, апстрим 0 |
| `strict: required` без аттестации | сток | 403 |
| Две копии продовой `.so` с SQLite | патч, `strict: off` | обе зарегистрированы, 12/12 замаскированы, в базах нет открытого секрета |
| Management | сток | без ключа 401, с ключом 200, health 200 |

Подробные результаты — в разделе «Проверки».

**Изменения ядра S9.** Сценарии стенда они не задевают. Воспроизведён отказ на неизвестный тип части (изменение 3 в отчёте S9) — `TestRealEngineRefusesUnknownContentPart`. Тело:

```json
{"model":"echo","max_tokens":10,"messages":[{"role":"user","content":[
  {"type":"document","source":{"type":"text","media_type":"text/plain","data":"token ghp_…"}}]}]}
```

Ответ клиенту — 422 в формате Claude:

```json
{"type":"error","error":{"type":"invalid_request_error","message":"llm-guard could not protect the request"}}
```

Апстрим 0. Это fail-closed: раньше текст документа уходил непрочитанным. Клиенты Claude, которые шлют документы, получат отказ, пока walker не научится читать `document`, а это решение S9 и владельца.

Две находки стенда относятся к хосту, а не к движку:
- в CPA вложенный поток приходит с `Content-Type: text/event-stream` (двойник без заголовка уводил движок в pass-through, исправлено в двойнике);
- без `"stream": true` в теле движок справедливо отклоняет `StartStream` (`unsupported_stream`).

### 3. Скорость

Метод E3/E5: буферный OpenAI Chat, фейковый апстрим возвращает весь текст, медиана из 6 запросов после прогрева. Подкоманда `scripts/e2e.sh bench`.

Тело генерирует `internal/e2e/benchbody`: Go-код, на каждые ~5 KB — GitHub-токен и e-mail. На 1.6 MB это около 650 находок. Тело плотнее корпуса E5 по находкам, поэтому абсолютные цифры маскирования выше.

Машина общая, 4 CPU, load average 3.7–6 во время замера (в первом прогоне было 12–35, его цифры отброшены).

| Конфигурация | 100 KB | 1.6 MB | RSS |
|---|---:|---:|---:|
| CPA без плагина | 14.7 мс | 135 мс | 67–87 MB |
| Консервативная схема (сток) | 100.0 мс (+85) | 2590 мс (+2455) | 133–253 MB |
| Строгий режим (патч, аттестован) | 96.1 мс (+81) | 2536 мс (+2401) | 134–227 MB |
| Только движок, in-process Mask (`BenchmarkEngineMaskBenchBody`) | 61 мс | 2182 мс | — |

Разложение надбавки консервативной схемы на 1.6 MB: 2455 мс = Mask около 2180 + Restore около 130 (по статусу плагина, max) + плагин/ABI/хост около 150. На 100 KB: 85 = 61 + около 5 + около 20.

Сравнение с E5 и 07:

| Путь | 100 KB | 1.6 MB |
|---|---:|---:|
| E5: плагин-эхо, только ABI | +10 мс | +119 мс |
| 07: консервативная схема, надбавка к E5 | +9 мс | +85 мс |
| S12: плагин и ABI без работы движка | около +20 мс | около +150 мс |

Цифры S12 «без движка» укладываются в E5 + 07 (+19/+204): накладные расходы плагина не выросли.

Абсолютная надбавка определяется движком на плотном теле: 2.2 с на 1.6 MB против 0.66 с маскирования кода в S9 (там меньше находок на килобайт). Скорость движка — зона S1, S9 и S14.

Строгий режим не быстрее: Mask выполняется один раз в любом режиме, а в `strict: auto` тело всё равно передаётся в before-хук. Разница −4 мс и −54 мс в пределах шума.

### 4. Постоянная история (S10) и сборка

- `internal/history`:
  - фабрика `history.store: sqlite` поверх `console/store`;
  - путь базы — абсолютный или относительно `data_dir`;
  - три независимых ключа в `data_dir/keys`: `marker.key`, `history-index.key`, `history-epoch-<epoch>.key`, каждый случайный, 0600;
  - ротация через `history.epoch`, старые эпохи остаются для `Lookup`;
  - `Run` в фоне, его ошибки — счётчик `history_maintenance_error`;
  - закрытие останавливает `Run` и закрывает базу после `Close` движка.
- `main.go` регистрирует хранилище. Пакет `guard` остаётся без cgo и SQLite.
- `exports.map` и `scripts/build.sh` — продовая сборка с `-Wl,--version-script`. Скрипт проверяет экспорты: только `cliproxy_plugin_init`, `sqlite3_*` — 0. Обычная сборка без map экспортирует символы SQLite (проверено `nm -D`). Стенд собирает `.so` только через `build.sh`.
- Smoke S10 на финальном бинарнике: две копии продовой `.so`, каждая со своим SQLite, работают в одном CPA (сценарий `durable`).

### 5. Журнал и портал

`eventHub` — EventSink плагина:
- считает события по видам и находки;
- раздаёт события приёмникам, подключённым через `(*guard.Plugin).AddEventSink(name, sink)` — это точка подключения журнала консоли S8/S13;
- у каждого приёмника своя ограниченная очередь `journal.queue`, при переполнении событие отбрасывается со счётчиком;
- с `failure.audit_required` доставка синхронная, ошибка приёмника становится отказом движка;
- что попадает в событие, решает `journal.capture` (по умолчанию только метаданные).

Портал на listener'е — S13; точка расширения management-маршрутов (`AddManagement`) осталась из S7.

### 6. Наблюдаемость

`GET /v0/management/llm-guard/status`, без секретов:
- готовность, ревизия политики, активные обмены плагина и движка;
- история: хранилище, привязан ли Backend, TTL;
- счётчики: отказы по кодам, `partial`, `pass_upstream_bytes`, `stream_hold`, `stream_pending_bytes_max`, `attempt_bound`, `history_maintenance_error`, `quiesce_timeout`;
- время операций: `begin`, `mask`, `mask_executor`, `verify`, `restore`, `start_stream`, `stream` — count, avg_ms, max_ms;
- события: по видам, находки, приёмники с отброшенными.

`health` — 200 или 503.

### 7. Документация

`docs/plugins/cliproxy.md` переписан под рабочий движок:
- требования к версии CPA и таблица «какой патч что даёт»;
- установка, продовая сборка, обновление на лету;
- конфигурация (бюджет, EndpointID, история, ключи и ротация, события);
- режимы, наблюдаемость, известные ограничения, стенд.

## Проверки

`GOCACHE=/home/user/llmguard-research/gocache-s7`, `GOTMPDIR=/home/user/llmguard-research/gotmp-s7`, из `plugins/cliproxy`.

```
$ gofmt -l .                          # пусто
$ go vet ./...                        # без замечаний (кроме C-предупреждений сборки go-sqlite3)
$ go test ./...                       # ok abi, ok guard, ok history
$ go test -race -count=3 ./...        # ok abi, ok guard (53 s), ok history (26 s)
$ scripts/build.sh                    # exports [cliproxy_plugin_init], sqlite3_* exported: 0
$ scripts/e2e.sh                      # EXPECT=mask, сток dbe641f и патч a7e56f67
  stock:   13 случаев 200 (gemini countTokens 501), провайдер видит маркеры, текст = отправленному; attestation false
  stock strict: required        2/2 403
  patched strict: auto, required 13/13 200 (gemini countTokens 200); attestation true
  patched required missing      2/2 503 от хоста
  management                    401 / 200, health 200
  mutating after-hook           4/4 500, апстрим 0 (пробел и вставка секрета, буферно и поток)
  ping-pong stock               не завершается, апстрим 0, утечек 0
  ping-pong patched             strict auto 403; strict off 200 буферно и поток
  hot reload                    медленный поток целиком, plugin hot reloaded 0.1.0 → 0.1.1, затем 200
  durable (2 копии, SQLite)     12/12 200, базы 64 KiB, открытого секрета нет
  51 запрос, утечек 0           == e2e: all checks passed (EXPECT=mask)
$ scripts/e2e.sh bench                # таблица выше
```

Новые юнит-тесты:
- на настоящем движке — `TestRealEngine*`: 4 формата буферно и в потоке, обрыв внутри маркера, count_tokens, неизвестная часть, битый слой, история с Backend и без, BindAttempt, события;
- на SQLite — `TestDurableContinuityAcrossRestart` (на диске нет открытых секрета, ID ответа и scope), `TestKeysAreSeparate`, `TestEpochRotation`, `TestInvalidHistoryConfigRefuses`.

Под общей нагрузкой (load около 5) один из регрессионных тестов S7, `TestReviewLatePanicLeaksSlot`, ловил честную гонку: воркер Mask паниковал раньше, чем срабатывал таймер дедлайна, и вызывающий получал 500 вместо 504. Проверяемое свойство (слот и обмен освобождаются ровно один раз) выполнялось. Тест теперь принимает оба статуса.

## Не сделано

- **Продолжения через CPA на стенде.** Фейковый апстрим говорит на OpenAI Chat, CPA транслирует Responses в Chat и `previous_response_id` не доходит до провайдера в той же форме. Продолжение проверено юнит-тестами на уровне плагина: память и SQLite, включая рестарт.
- **Порог ответа на hot reload при долгом потоке.** Если поток длиннее `drain_timeout`, quiesce честно возвращает `quiesce_timeout`, и CPA оставляет старую копию. На стенде проверен только поток короче порога.
- **Абсолютная скорость движка** на плотных телах (2.2 с на 1.6 MB) — зона S14 и S1.

## Ломающие изменения

- `EXPECT=mask` — режим стенда по умолчанию.
- `guard.Factory` получает третий аргумент `Resources`.
- `guard.Exchange` требует `BindBackend` и `BindAttempt`.
- Стенд собирает `.so` только через `scripts/build.sh`.
- Модуль плагина зависит от `console` (SQLite, cgo).
- Конфиг без `history.backend` продолжений не поддерживает. Раньше история была выключена целиком, так что поведение то же.

## Открытые вопросы

1. **Аттестация credential.** Для истории без ручной аттестации нужен патч CPA: идентичность выбранного credential (provider/auth ID) в метаданных исполнителя или вложенного вызова. Сейчас `history.backend` — ответственность оператора.
2. **Неизвестные части содержимого.** Claude `document` с текстовым источником сейчас отклоняется (см. выше). Учить ли walker читать `document.source.data`?
3. **Причина конца в `EndOfStream`** (патч (в)) — по-прежнему консервативно `UpstreamFailure` (рецензия S7 V6).
4. **Две копии llm-guard на стоковом CPA** рекурсивно вызывают друг друга до исчерпания слотов (503 через 12–18 с). Нужно ли плагину распознавать вложенный вызов своей же копии? Сигнала для этого у хоста нет, решение — патч (г).

## Дополнение: слияние с исправлениями S9 и модулем консоли S8

Влита интеграционная ветка `9630c2b`: исправления рецензии S9 (`58fcc72`) и модуль консоли S8.

| Изменение | Решение в плагине | Проверка |
|---|---|---|
| `engine.FailurePolicy.ObserveBestEffort` удалён, вместо него `ObserveStrict`: observe по умолчанию best-effort (решение координатора) | Ключ `failure.observe_strict` (по умолчанию false = best-effort). Старый `failure.observe_best_effort` отклоняется ошибкой конфигурации, чтобы инверсия смысла не прошла незаметно. Миграционная заметка — в docs/plugins/cliproxy.md, раздел «Миграция» | `TestObserveStrictConfig` |
| Claude `document` с текстовым источником и вложенный текст `tool_result` теперь читаются walker'ом | Случай, дававший 422, перепроверен: оба маскируются. Неизвестный тип части по-прежнему отклоняется (422) | `TestRealEngineClaudeDocumentAndToolResult`; стенд `claude-document`, `claude-tool_result` (сток и патч): 200, провайдер видит маркеры, утечек 0 |
| S8: приёмник журнала консоли `console/journal.Sink` | Пакет `internal/journal` регистрирует `journal.store: console` (по умолчанию `off`): Store, Writer, Sink и Fingerprinter журнала. Подключается к разветвителю событий как приёмник `journal` с ограниченной очередью. Поля хоста (время, путь, эндпоинт, формат) передаются через `guard.Options.Annotate` → `journal.WithExchange` в контексте всех вызовов движка одного обмена. Очередь событий теперь хранит контекст без отмены. Журнал открывается один раз на процесс и закрывается после движка при shutdown. Без журнала трафик идёт, кроме `audit_required` | `TestConsoleJournalRecordsExchanges` (запись с endpoint/format/findings; при `capture: metadata` секрета в базе нет), `TestJournalUnavailableKeepsTrafficUnlessAudit` |

Портал на listener'е, читающий журнал, — S13. Точки для него: `journal.Store()` пакета плагина и `AddManagement`.

Проверки после слияния (из `plugins/cliproxy`):

```
$ gofmt -l .                     # пусто
$ go vet ./...                   # без замечаний (кроме C-предупреждений go-sqlite3)
$ go test ./...                  # ok abi, guard, history, journal
$ go test -race -count=2 ./...   # ok abi, guard (37 s), history, journal
$ scripts/e2e.sh                 # EXPECT=mask, сток dbe641f и патч a7e56f67: все сценарии,
                                 # плюс claude-document и claude-tool_result на обоих CPA;
                                 # 55 запросов, утечек 0, == e2e: all checks passed
```

## Дополнение: идентичность credential (патч CPA S4c, 09c)

Влита интеграционная ветка (`9eaeb46`). Патченный CPA теперь — `0da3b96c`. После каждого выбора credential он публикует `credential_id`, `credential_provider` и `credential_namespace`, а `host.model.execute*` возвращают поле `credential` последней попытки.

**Задача и ограничение контракта.** Backend должен быть привязан до Mask, если у запроса есть parent ID: движок грузит родителя при маскировании. Но credential выбирается после Mask, во вложенном вызове или при after-хуке. Движок не отдаёт хосту ни parent ID, ни ID ответа.

**Решение** (`internal/guard/credential.go`):
- Перед Mask привязывается временный Backend `cliproxy-credential-pending`. Движок передаёт его в StateStore, а обёртка `credentialStore` разрешает его по обмену: сам обмен едет в контексте каждого вызова движка.
- **Load** ищет родителя среди аттестованных Backend этого формата (и ручного `history.backend`, если он задан). Нужно ровно одно совпадение, иначе отказ без угадывания. Найденный Backend становится Backend родителя обмена.
- **Идентичность обслужившей попытки:**
  - в исполнителе — из `reply.Credential` (`host.model.execute`) или `up.Credential` (`execute_stream`);
  - в запасном пути — из metadata after-хука каждой попытки, побеждает последняя.

  Backend — `credential_namespace#credential_id/<формат>`.
- **Publish и Renew** идут под Backend обслужившей попытки. Если он неизвестен (стоковый CPA без `history.backend`), публикации нет.
- **Смена credential у продолжения** — терминальный отказ 409 `continuation_credential_mismatch`:
  - исполнитель не восстанавливает и не отдаёт ответ;
  - after-хук отказывает с `TerminateScope: credential`, и CPA пробует следующий credential.
- Аттестованные Backend несекретны и сохраняются в `data_dir/history-backends`, поэтому продолжения работают после перезапуска.
- На стоковом CPA остаётся явный откат к `history.backend`. Статус показывает `history.identity` (`host`, `manual` или `none`) и предупреждение для `manual` и `none`.

Ручной `history.backend` на патченном CPA — только запасной вариант на время, пока хост не прислал идентичность. Диалоги, опубликованные под ним раньше, после перехода на S4c продолжить нельзя: это ротация истории (миграционная заметка в docs/plugins/cliproxy.md).

| Проверка | Где | Результат |
|---|---|---|
| Два credential — изолированные истории, продолжение на чужом credential — 409, на своём — восстановлено | `TestCredentialIsolatesHistory`; стенд `credential`: ключи `sk-fake` и `sk-fake2`, round robin | 409 на `sk-fake2`; на `sk-fake` клиент получил исходный секрет |
| Перебор credential: история под последней попыткой | `TestCredentialFailoverKeepsLastAttempt`; стенд: `sk-bad` (503) → `sk-fake` | апстрим видел оба ключа; продолжение восстановлено; в `history-backends` ровно один Backend |
| Запасной путь: смена credential у продолжения | `TestCredentialMismatchOnInterceptorPathTerminatesCredential` | `Terminate` 409 с `TerminateScope: credential`, credential родителя принят |
| Перезапуск CPA с SQLite | стенд: перезапуск только CPA (`credential-identity.key` и `data_dir` сохраняются) | на ключе родителя — 200 и восстановление; на другом ключе — 409 |
| Стоковый CPA: откат к `history.backend` с предупреждением | `TestManualBackendFallbackOnStockCPA`, `TestRealEngineContinuity/no_backend` | `identity: manual` и предупреждение; без backend продолжение отклонено |
| Известные Backend переживают перезапуск | `TestKnownBackendsPersist` | — |

Для стенда фейковый апстрим получил режим `RECALL`: он отвечает последним текстом, который видел этот API-ключ. Это провайдер, хранящий состояние диалога по аккаунту. Ключ каждого запроса пишется в `key-NNN.txt`.

## Исправления по рецензии S12 (Claude)

Рецензия — [S12-review-claude.md](S12-review-claude.md), закоммичена вместе с исправлениями. Влита интеграционная ветка `4e66931` (S11).

| Находка | Решение | Тест |
|---|---|---|
| **Блокер.** `audit_required` + журнал консоли ставил событие в канал на 32 записи: успех до долговечной записи, массовые отказы под нагрузкой | Настоящий долговечный приём. **Правка вне зоны** (`console/journal`, минимальная): общая подготовка записи `Writer.prepare`, синхронный `Writer.RecordDurable(ctx)` (транзакция `Put` в пределах ctx), `Sink.EmitDurable`, `Store.SetDurable()` (`PRAGMA synchronous=FULL`, у журнала одно соединение). В плагине хаб в режиме аудита вызывает `EmitDurable` у каждого приёмника. Параллельность ограничена (`journal.audit_concurrency`, 4), на каждую запись — дедлайн (`journal.audit_timeout`, 5 с). Не успела — ошибка, движок отказывает. Приёмник без долговечного режима делает аудит невыполнимым. `audit_required` без `journal.store` — ошибка конфигурации. Журнал плагина всегда с `synchronous=FULL` | `console/journal TestRecordDurableIsVisibleOnReturn`; `TestAuditIsDurableOnReturn` (запись видна в базе сразу после ответа before-хука); `TestAuditDeadlineRefuses` (журнал не успел — отказ; успел — проход; недолговечный приёмник — отказ); `TestAuditRequiresJournal` |
| Важно 1. MemoryStore и кеш пересоздавались при каждом reconfigure | Ядро движка (`realEngine`) держит процессные ресурсы: ключ маркеров, хранилище истории, кеш, менеджер правил. `Engine.Reconfigure`: при том же `resourceKey` (`data_dir`, `history.*`, `cache`, `journal.store`/`dir`, `rules.packs`/`remote`) политика перекомпилируется и публикуется через `engine.Reload`, ресурсы переживают reconfigure. Иначе строится новый движок. Общий движок соседних runtime закрывается только когда ни один runtime его не использует и все его обмены закончились | `TestReconfigureKeepsHistory` (продолжение после reconfigure; счётчик `engine_reloaded`); стенд `reconfigure`: правка `config.yaml` → ApplyConfig → продолжение из памяти восстановлено |
| Важно 2. `journal.store: off` не закрывал открытый журнал | `applyJournal` после принятого reconfigure закрывает журнал с дренажом очереди (`eventHub.remove` ждёт доставку). Статус показывает фактическое состояние (`journal.open`) | `TestJournalOffClosesOpenJournal` |
| Важно 3. `events.sync` переключался для кандидата до решения о замене | Режим аудита и судьба журнала применяются только после принятия runtime (`applyJournal` в `register`) | `TestRejectedReconfigureKeepsAuditMode` |
| Важно 4. Стенд искал один литерал | Утечка ищется и в байтах, и во всех декодированных строках JSON апстрима (`jq '.. \| strings'`). Новые сценарии: `multiturn` — истории со всеми ролями, вызовами и аргументами инструментов для 4 протоколов плюс `\u`-экранированный секрет; `journal` — журнал через CPA, записи есть, секрета в базе нет; `reconfigure` — продолжение из памяти после ApplyConfig; `credential` — продолжения через CPA с SQLite после перезапуска. Фейковый апстрим выдаёт уникальные ID ответов. Не покрыто стендом: WebSocket `/v1/responses`, параллельная нагрузка, поток длиннее `drain_timeout`, заголовки и query | стенд (см. ниже) |
| Важно 5. Клиенты без API-ключа делили одну область истории | Без `caller_scope` Backend не привязывается: ответы не публикуются, продолжение отклоняется движком (`backend_required`); счётчик `history_anonymous` | `TestAnonymousCallersHaveNoHistory` |
| Важно (риск ручного backend) | Учтено в S4c: на патченном CPA Backend — идентичность credential. Ручной `history.backend` — откат с предупреждением в статусе; анонимные клиенты исключены | `TestManualBackendFallbackOnStockCPA` |
| Мелочь: 429 без `Retry-After` | Для 429: код `transient_rate_limit` и `RetryAfterSeconds` из заголовка | `TestRateLimitKeepsRetryAfter` |
| Мелочь: `build.sh` проверял только наличие init | Экспорт должен быть ровно `cliproxy_plugin_init` | `scripts/build.sh` в стенде |
| Мелочь: ключи без fsync, права не проверялись | `tmp.Sync()` и fsync каталога после `link`; ключ с правами шире 0600 отвергается (маркеров и истории) | существующие тесты ключей |
| Мелочь: `BindAttempt` без теста публикации | Не добавлен: на настоящем движке публикация идёт под Backend обслужившего credential (S4c), а не под AttemptID. Перебор покрыт `TestCredentialFailoverKeepsLastAttempt` | — |
| Мелочь: `id` ≠ ID плагина в CPA | `model.route` запоминает `PluginID` хоста; несовпадение — предупреждение в `status.warnings`. В документации: у двух копий разные `data_dir` | `TestUnknownKeysAndPluginIDWarnings` |
| Мелочь: опечатки в ключах молча игнорируются | Неизвестные ключи (рекурсивно по yaml-тегам, кроме ключей хоста) — предупреждение в `status.warnings`. Отказом не сделано: CPA может добавить свои ключи | `TestUnknownKeysAndPluginIDWarnings` |

## Контур управления control → engine

Правила плагина ведёт `console/rulesmgr`, как в прокси (S11). Каталоги — в `data_dir`: `rules/` (слои проекта и слой портала) и `endpoints.d/`; паки — `rules.packs`/`rules.remote`.

`realEngine` подписан на изменения менеджера. Каждое изменение компилируется с настройками плагина (`Snapshot.Spec()` плюс `rules.layers` из конфига перед слоем портала) и публикуется в работающий движок через `engine.Reload`:
- правка в портале;
- promote в слои проекта;
- обновление пака;
- истечение временного действия;
- ручная правка при `plugin.reconfigure`.

`Begin` закрепляет ревизию, поэтому обмен, начатый до изменения, доживает на своей. Фоновые `RunExpiry` и `RunSources` запускает ядро и останавливает при `Close`. Ошибка компиляции оставляет прежнюю политику (`policy_not_applied:<код>`), статус показывает ревизию.

**Точка подключения publisher для S13** — `(*guard.Plugin).Rules() *rulesmgr.Manager`. Все операции записи менеджера применяются к рабочему движку. **Контур готов: S13 может включать write capabilities.**

Проверка: `TestControlLoopPublishesRuleEdits`:
- `SetActionsFor(github_token, disabled)` через менеджер публикует новую ревизию;
- обмен, начатый до правки, остался на старой ревизии;
- новый обмен получил новую;
- правка лежит в `data_dir/rules` и переживает reconfigure.

Журнал изменений правил (`rulehistory`) к плагину не подключён: это решение S13 (прокси пишет его в каталог журнала).

Проверки (`GOCACHE=/home/user/llmguard-research/gocache-shared`, `-p 1`):

```
plugins/cliproxy:
$ gofmt -l .                                   # пусто
$ go vet ./...                                 # без замечаний (кроме C-предупреждений go-sqlite3)
$ go test ./...                                # ok abi, guard, history, journal
$ go test -race -count=2 ./...                 # ok abi, history, journal; guard не уложился в 10 мин при нагрузке около 39:
                                               # тест, на котором сработал таймер, шёл 6 с — это не зависание
$ go test -p 1 -race -count=1 ./internal/guard # ok (47 s), повтор при нагрузке около 8
console/journal (правка вне зоны):
$ gofmt -l . ; go vet ; go test -race ./journal   # ok
$ scripts/e2e.sh                               # EXPECT=mask, сток dbe641f и патч a8b4e247: все сценарии,
                                               # включая multiturn, journal, reconfigure, credential;
                                               # 70 запросов, == e2e: all checks passed
```
