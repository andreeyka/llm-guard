# S7. Каркас плагина CLIProxyAPI (W5a)

Поток S7, исполнитель Claude. Дата: 2026-11-30. Ветка `andreeyka/s7-plugin`, база — интеграционная ветка. В ветку влит `372d1af` (расширенный контракт S2b).

## Итог

Готов модуль `plugins/cliproxy` (`github.com/andreeyka/llm-guard/plugins/cliproxy`): c-shared плагин для CPA v8.1.8, консервативная fail-closed схема по контракту `engine/`. Движок пока заглушка, поэтому плагин регистрируется и отказывает во всём защищаемом трафике. Апстрим не получает ни одного запроса. Это проверено юнит-тестами и сквозным стендом на стоковом и патченном CPA (результаты — в разделе «Проверки»).

Документация: [docs/plugins/cliproxy.md](../../../plugins/cliproxy.md).

## Что сделано

| Пункт задания | Где | Как |
|---|---|---|
| 1. Модуль | `go.mod`, `main.go` | require `engine v0.0.0` (replace `../../engine`) и `CLIProxyAPI/v8 v8.1.8` из proxy.golang.org (хеш `dbe641f`, совпадает со снимком), `gopkg.in/yaml.v3`. C ABI: `cliproxy_plugin_init`, call, free_buffer, shutdown. `recover` во всех экспортах; `call` всегда отдаёт конверт с rc=0. Хост-трамплин копирует `host_api` |
| | `guard/plugin.go` | `schema_version = min(хост, pluginabi.SchemaVersion)`. Metadata: Name, Version, Author, GitHubRepository, ConfigFields |
| 2. Диспетчер | `internal/abi` | `abi.Handle[Req, Resp](d, method, refusal, fn)` — одна типизированная регистрация на метод. Ошибки декодирования, ошибки обработчика и panic превращаются в отказ этого метода. Отказ, который сам паникует, деградирует в error-конверт. Неизвестный метод → `unknown_method` (CPA считает это «не поддерживается»). `abi.HostCall[Resp]` — типизированный вызов хоста |
| 3. Консервативная схема | `guard/request.go`, `executor.go`, `stream.go`, `fallback.go`, `table.go` | `model.route` → self для 4 форматов и операции generate. before: Begin + Mask; Exchange и sha256 выданного тела хранятся по `(caller_scope, request_id)`. Исполнитель: формат на обеих сторонах == формат admission, constant-time сверка sha256, `Verify`, без второго Mask, `host.model.execute[_stream]`, Restore или Push → 0..N emit → `Stream.Finish` → хвост → `host.stream.close`. `host.model.stream_close` вызывается на любом пути. Автомат владения `prepared → executor\|fallback` не даёт восстановить ответ дважды. Финализация ровно один раз: после `request.complete` и окончания потока, `Stream.Finish` раньше `Exchange.Finish`. Уборщик закрывает обмены без `request.complete` по `exchange_ttl`. quiesce и shutdown: новые обмены получают 503 `draining`, текущие доливаются до `drain_timeout`; затем `Close` движка. Старый runtime при reconfigure дренируется и закрывается в фоне |
| 4. Строгий режим | `request.go`, `executor.go` | `strict: auto` (по умолчанию): строгий режим включается по запросу, если в metadata есть `selected_executor` и `route_target_kind`. before только закрепляет политику, при маршруте не в нас — 403. Исполнитель сверяет `route_id` и маскирует один раз. `off` отключает строгий режим. `required` — `omit_body_before`, без аттестации 403 |
| 5. Отказы | `refusal.go` | Request-хуки возвращают только Terminate с телом в формате клиента (openai, responses, claude, gemini). Исполнитель — `pluginabi.Error` с кодом `request_scoped`, чтобы CPA не охлаждал и не ротировал credential. PassUpstream/Partial: отдаются ровно байты апстрима (маркеры), обмен помечается partial. Non-2xx не восстанавливается. Дедлайны: `bounded()` отвечает в срок, а запоздавший результат движка закрывается в фоне. Для потока — idle, total, отмена через `request.complete` |
| 6. count_tokens | `metadata.go`, `executor.go` | Claude: route → `Handled:false`, before маскирует с `Operation=CountTokens`, response kind=count_tokens не трогается. Gemini на стоковом CPA: `executor.count_tokens` → 501 `not_implemented`. Если хост прислал `route_operation`, он имеет приоритет, а неизвестное значение отклоняется |
| 7. Конфигурация | `config.go`, `keys.go` | Из `config_yaml`: mode, `data_dir` (только чистый абсолютный путь), слои правил (inline или файл внутри `data_dir`), style, limits, budget → `engine.BudgetPolicy`, strict, fallback, tenant. Ключ маркеров хранится в `data_dir/keys/marker.key` (32 байта, 0600, создаётся атомарно). ConfigFields для MC: `data_dir`, `mode`, `strict`, `fallback`, `tenant` |
| 8. Management | `management.go` | `GET /v0/management/llm-guard/status` и `/health`, только management-маршруты: resource-маршруты в CPA публичные (03 F3). Точка расширения для S13 — `AddManagement(ManagementEndpoint)` |
| 9. Тесты | `internal/abi/abi_test.go`, `internal/guard/*_test.go`, `scripts/e2e.sh`, `internal/e2e/fakeup` | См. ниже |

Двойники движка подключаются через узкие интерфейсы на стороне плагина (`guard.Engine`, `Exchange`, `Stream`, `Factory`). Боевой адаптер — `realEngine`, тонкая обёртка над `*engine.Engine`. Контракт `engine/` не менялся.

### Сценарии 03, 07 и 09 в тестах

| Сценарий | Юнит-тест | Стенд |
|---|---|---|
| E2 / G5: 8 форматов через исполнитель | `TestConservativeExecutorPath` (4 формата, nonstream), `stream_test.go` (claude, openai) | `matrix` |
| E5(в): ошибка движка → 500, апстрим 0 | `TestStubEngineRefusesEverything` | все сценарии |
| E5(г), G6e: panic в экспорте и горутине | `TestDispatcherRefusals`, `TestStreamPanicRecovered` | — |
| E5.4: необъявленный и транслированный формат | `TestRegisterMetadataAndCapabilities`, `TestExecutorRefusals/format mismatch` | — |
| F1: ошибка before-хука не fail-open | все before-тесты проверяют, что RPC-ошибки нет | — |
| F2 / G6b: удержанный хвост при обрыве | `TestStreamHeldTailFlushedAtEOF`; запасной путь с патчем (в) — `TestFallbackStreamChunks` (`EndOfStream`, `Bodies`), без патча — `TestFallbackStreamWithoutEndIsFinishedAtCompletion` | `openai-frag-tail` |
| 07 D: чужой after-хук меняет тело | `TestExecutorRefusals/digest mismatch` | — |
| 07 B/C, G3: исполнитель не вызван, запасной путь | `TestFallbackRestoresUnclaimedExchange` | — |
| G4: повторный before / ретрай | `TestDuplicateBeforeReplacesUnclaimed` | — |
| G6a: Done вместе с payload | `forwarder.run`: сначала Push, потом Finish | — |
| G6c / G6d: отключение клиента, отмена | `TestStreamClientGone`, `TestCompletionWaitsForStream`, `TestStreamIdleTimeoutClosesNested` | — |
| G7: count_tokens | `TestCountTokens`, `TestRoute` | `claude-count_tokens`, `gemini-countTokens` |
| B1–B3: строгий режим | `TestStrictAutoAttested`, `TestStrictRefusals` | `strict-required`, `patched` |
| A2: обязательный плагин отсутствует | — | `required-missing` |
| F3: management только с ключом | `TestStatusAndHealth` | `management` |

Пока движок — заглушка, сквозные сценарии ожидают отказа (`EXPECT=refuse`). Поток S12 запускает их с `EXPECT=mask`.

## Проверки

Все команды выполнены из `plugins/cliproxy` с `GOCACHE=/home/user/llmguard-research/gocache-s7` и `GOTMPDIR=/home/user/llmguard-research/gotmp-s7`.

```
$ gofmt -l .                      # пусто
$ go vet ./...                    # без замечаний
$ go test ./...
ok   github.com/andreeyka/llm-guard/plugins/cliproxy/internal/abi
ok   github.com/andreeyka/llm-guard/plugins/cliproxy/internal/guard
$ go test -race -count=3 ./...    # ok, гонок нет (до этого -count=5 тоже зелёный)
$ go build -buildmode=c-shared -o llm-guard.so .   # 7.5 MB, около 43 с без кеша
```

Сквозной стенд: `scripts/e2e.sh`, `EXPECT=refuse`. Плагин собран из этой ветки, CPA — стоковый `dbe641f` и патченный `a7e56f67`.

```
== stock CPA, conservative scheme       host: plugin registered plugin_id=llm-guard version=0.1.0
  openai / openai-stream / claude / claude-stream / responses / responses-stream /
  gemini / gemini-stream / claude-count_tokens / openai-frag-tail / gemini-countTokens
                                        http=503 upstream+=0 leaks=0   (11/11)
  host attestation seen: false;  cpa alive
== stock CPA, strict: required          http=503 upstream+=0 leaks=0   (2/2)
== patched CPA, strict: auto, required  те же 11 случаев: http=503 upstream+=0 leaks=0
  host attestation seen: true;  cpa alive
== patched CPA, required plugin missing http=503 (от хоста) upstream+=0  (2/2)
== management                           status: без ключа 401, с ключом 200 {"ready":false,"fault":"not_implemented",…}; health 503
== e2e: all checks passed (EXPECT=refuse)
```

Всего 26 запросов. Ни один не дошёл до апстрима, процесс CPA жив. Плагин регистрируется на обоих хостах, хотя движок — заглушка: регистрация не зависит от готовности движка.

## Что не сделано

- **Журнал и события.** `EventSink` не подключён (`Events` = nil). Метки `execution_path` (executor или fallback) и `restore_guarantee=partial` (07) пока есть только в счётчиках. Журнал подключат S12 и S13.
- **Непрерывность истории.** Выключена, `StateStore` = nil, `BindBackend` не вызывается. CPA выбирает credential во вложенном вызове и не аттестует его плагину.
- **Встроенный каталог правил.** `PolicySpec.Builtins` не задан: `engine/rules` появится после S6. Пока работают только слои из конфига.
- **Строгий режим `auto`** получает тело в before-хуке даже на патченном CPA. Ему нужны данные для count_tokens и для отката на стоковом хосте, а `omit_body_before` объявляется при регистрации, а не на каждый запрос. Экономию из 09 B1 даёт только `strict: required`.
- **Стенд не охватывает** чужие роутеры и исполнители (G1, G2), `Handled:false` и `routeerr`: для этого нужен второй плагин-наблюдатель. Эти пути покрыты юнит-тестами с двойниками. Перенос наблюдателя спайка — задача S12.

## Ломающие изменения

Нет: модуль новый. Отказ от неизвестных протоколов (415) и неизвестных операций (501) — осознанное поведение по умолчанию, режима «пропустить без защиты» нет.

## Чего не хватает в контракте engine (для архитектора)

1. **Нет значений бюджета по умолчанию.** Контракт говорит, что у значений по умолчанию должен быть один источник в коде S1, и что Compile отклоняет нули. Но публичной `engine.DefaultBudget()` (или аналога) нет. Плагин значений не придумывает: пустой `limits.budget` после S9 даст отказ Compile, то есть fail-closed, но конфигурацию по умолчанию это ломает. Нужна публичная функция или правило «ноль = значение по умолчанию» в Compile.
2. **AttemptID.** Патч (б) кладёт `execution_attempt` только в after-хуки, а Begin вызывается в before. Поэтому в консервативной схеме AttemptID почти всегда пуст. Плагин передаёт его, если хост прислал. Чтобы атрибутировать попытки, нужно либо `Exchange.SetAttempt`, либо отдельный обмен на попытку (по контракту AttemptID «pinned at Begin»).
3. **EndpointID.** Плагин передаёт шаблон маршрута gin из `request_path` (например, `/v1beta/models/*action`), а если пути нет — имя протокола. Реестр EndpointID у движка не описан. S9 нужно зафиксировать имена, на которые могут ссылаться селекторы правил.
4. **StatusCode=0 от хоста.** Если CPA вернёт `StatusCode` 0 в `host.model.execute[_stream]`, движок по контракту даст Abort. Плагин код не подставляет. S12 должен проверить это на стенде.

## Открытые вопросы

1. Нужен ли режим `on_unsupported: pass` для протоколов вне реестра (images, interactions, gemini-cli)? Сейчас они получают 415. Это строже прокси, но соответствует принципу «block по умолчанию».
2. Сбой ответного хука в запасном пути пропускает ответ с маркерами — это вопрос 3 из 09 §5. Плагин делает так же, как CPA без строгого режима.
3. Ветка патчей за время работы ушла с `e47e1c0a` на `a7e56f67`: S4 добавил `route_operation`, `EndOfStream`/`Bodies` и защиту от рекурсии. Плагин сверен с ними: значения `execute`, `stream`, `count`; `response_stream_interceptor_end`; `Bodies`. Стенд собран на `a7e56f67`. Сценарии G1 и G2 с двумя роутерами на стенде пока не прогонялись (см. «Что не сделано»).
