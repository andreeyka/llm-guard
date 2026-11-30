# 09. Этап 0 (W0) и патчи CPA (W10)

Поток S4. Дата: 2026-11-30. Исполнитель — разработчик спайка.

Стенд — `/tmp/llmguard-research/scratch-dev/` (CPA v8.1.8/dbe641f, linux/amd64). Патчи — локальная ветка `llmguard/required-and-selected-executor` в `/tmp/llmguard-research/cpa-patches/`. Push, форков и PR нет.

> **Стенд пересобран с нуля.** Машина перезагрузилась в 04:44, tmpfs очистился, и весь `/tmp/llmguard-research` пропал: снимки, плагин спайка, данные. CPA заново склонирован с GitHub на тот же коммит `dbe641f` (тег v8.1.8, проверено `git ls-remote`). Фасад E1 и плагин написаны заново. Ветка патчей тоже живёт в tmpfs, поэтому есть экспорт: `/tmp/llmguard-research/cpa-patches-export/` (два `.patch` и `llmguard-cpa-patches.bundle`). **Координатору стоит перенести экспорт в постоянное место.**

## TL;DR

1. **Консервативная схема выдержала все ворота, кроме двух проблем на стороне хоста.** Ни в одном сценарии этапа 0 секрет не ушёл апстриму, а 8 форматов (openai, claude, responses, gemini × поток/без) проходят через исполнитель. Проблема 1: два плагина «роутер + исполнитель» гоняют вложенный вызов друг другу бесконечно (G2). Проблема 2: Gemini `countTokens` нельзя отличить в `model.route`, и он получает 501 (G7).
2. **Responses и Gemini через исполнитель работают** (G5). Если объявить все четыре формата, хост передаёт `Format == SourceFormat`, а digest `Payload` совпадает с тем, что выпустил before-хук. Утечка из E5.4 закрыта.
3. **Поток** (G6):
   - хвост при обрыве доходит до клиента;
   - 22.8 MB / 20 001 кадр с ограничением клиента 2 MB/s прошли без ошибок, RSS до 143 MB;
   - отключение клиента доходит до апстрима, `stream_close` вызывается;
   - panic в горутине пересылки перехватывается, процесс жив.

   `Done` вместе с payload хост на практике не отдаёт даже при принудительном сценарии: он разделяет payload и ошибку.
4. **Патч (а) `required`** — 263 строки кода и 209 строк тестов. При неактивном, выключенном, fused плагине, при упавшем `model.route` или before-хуке запрос получает 503 с понятной причиной, апстрим — 0 запросов. Тот же сценарий на стоковом CPA (A7, A2') отправляет секрет апстриму.
5. **Патч (б) «признак исполнителя»** — 72 строки кода и 70 строк тестов. Хост ставит `selected_executor`, `route_target_kind`, `route_id` и `execution_attempt`. Строгий режим плагина на патченном CPA работает без тела в before-хуке, 8/8 форматов замаскированы. На стоковом CPA строгий режим честно отказывает (403).
6. **Патч (в) не делал.** Исполнитель уже решает хвост и N выходов (E5). Описание и оценка — в §2.3.
7. **Остаются блокеры.** Пинг-понг роутеров (G2) — нужна защита от рекурсии вложенных вызовов на стороне хоста. Gemini countTokens — нужен признак операции в `model.route`.

## 1. Ворота этапа 0

Плагин стенда: `plugin/{plugin,exec,hostcall,abi}.go`. Одна `.so` в двух ролях из конфига:
- `guard` — консервативная схема: Mask в `intercept_before`, исполнитель забирает Exchange по `Metadata["request_id"]` и sha256 тела;
- `observer` — чужой плагин: роутер, сквозной исполнитель или правка тела.

Режимы сбоев читаются из `run/failmode`.

Скрипты в `scripts/`: `start.sh`, `mkconfig.py`, `matrix.sh` (openai/claude × поток/без, `ALLFMT=1` добавляет responses и gemini), `gates-a.sh`, `gates-b.sh`. Выводы: `gates-a.txt`, `gates-b.txt`.

Базовая проверка, `ALLFMT=1 matrix.sh` на стоковом CPA:

```
openai           [http=200] upstream=upstream-001.json(masked) client_secret=yes marker_leak=no
openai-stream    [http=200] upstream=upstream-002.json(masked) client_secret=yes marker_leak=no
claude           [http=200] upstream=upstream-003.json(masked) client_secret=yes marker_leak=no
claude-stream    [http=200] upstream=upstream-004.json(masked) client_secret=yes marker_leak=no
responses        [http=200] upstream=upstream-005.json(masked) client_secret=yes marker_leak=no
responses-stream [http=200] upstream=upstream-006.json(masked) client_secret=yes marker_leak=no
gemini           [http=200] upstream=upstream-007.json(masked) client_secret=yes marker_leak=no
gemini-stream    [http=200] upstream=upstream-008.json(masked) client_secret=yes marker_leak=no
```

### Сводка

| # | Ворота | Вердикт | Утечки |
|---|---|---|---|
| 1a | Чужой роутер (priority 200) → `executor:llm-guard` | **отказ 502** (fail-closed, но конфигурация нерабочая) | 0 |
| 1b | Наш роутер 100 + чужой 10 → provider | **пройдено** | 0 |
| 2 | Чужой исполнитель (`TargetKind=executor`, сквозной) | **блокер хоста: бесконечный пинг-понг** | 0 |
| 3 | Go-ошибка в `model.route` | **пройдено** (запасной путь, маскирование в before) | 0 |
| 4 | Ретраи (перебор credential) между after и исполнителем | **пройдено**, digest стабилен | 0 |
| 5 | Responses и Gemini через исполнитель | **пройдено** | 0 |
| 6a | Done вместе с payload | **не воспроизводится**: хост разделяет payload и ошибку; код обрабатывает оба порядка | 0 |
| 6b | Обрыв с удержанным хвостом | **пройдено** | 0 |
| 6c | Долгий поток и back-pressure | **пройдено** | 0 |
| 6d | Отключение клиента | **пройдено** | 0 |
| 6e | panic в горутине пересылки | **пройдено** | 0 |
| 7 | count_tokens | **Claude пройдено; Gemini — 501** (fail-closed, но функция не работает) | 0 |

### G1. Два маршрутизатора и один исполнитель

**1a.** `mkconfig.py … 'observer={"priority":200,"route":"executor:llm-guard"}'`:

```
openai           [http=502] upstream=-(-) …      (все 4 случая)
hooks: 8 [llm-guard] executor.execute; 4 [llm-guard] intercept_before; 8 [observer] model.route …
guard: reused=4 reject=4 upstream=0
```

Чужой роутер отправил запрос в наш исполнитель. Наш вложенный `host.model.execute` пропускает только **наш** роутер (`SkipRouterPluginID`), а чужой снова отправил запрос в наш исполнитель. У вложенного вызова свой request_id без admission, поэтому наш исполнитель отказал. Вывод: защита держится, утечки нет. Но чужой роутер, нацеленный на наш исполнитель, ломает трафик. Плагину нельзя рассчитывать на то, что чужие роутеры его не выбирают.

**1b.** `'observer={"priority":10,"route":"provider"}'` — 4/4 masked, upstream=4. Наш роутер выигрывает внешний запрос. Во вложенном вызове роутер observer видит уже замаскированное тело и отправляет его к provider.

### G2. Чужой исполнитель

`'observer={"priority":200,"route":"executor:observer","executor":true}'` — у observer роутер и сквозной исполнитель:

```
openai           [http=000] upstream=-(-) …      (клиент ушёл по таймауту 20 с)
hooks: 5097 [llm-guard] executor.execute; 5098 [observer] executor.execute; 5102 [llm-guard] intercept_before …
guard: reused=5099 upstream=0 upstream_leaks=0
```

**Блокер хоста.** Исполнитель observer делает вложенный вызов. В нём пропускается только роутер observer, поэтому наш роутер забирает запрос себе. Наш вложенный вызов пропускает только наш роутер, и роутер observer забирает запрос обратно. Цикл бесконечный: около 5 000 вызовов за 20 с на каждый запрос.

Тело всё время замаскировано: наш before-хук во вложенном вызове observer маскирует и выдаёт Exchange. Утечки нет, но это отказ в обслуживании.

Нужна защита на стороне CPA: пропускать во вложенном вызове всю цепочку вызывающих роутеров или ограничить глубину вложенности. Это кандидат на патч (г). Плагину самому распознать вложенность в `model.route` нечем: в `ModelRouteRequest` нет признака вложенного вызова.

### G3. Go-ошибка в model.route

`FM=routeerr`: 4/4 masked, upstream=4, `fallback_stream=2`. CPA молча считает ошибку роутера за `Handled:false` (`internal/pluginhost/model_router.go:48`, в логе CPA строки нет). Before-хук маскирует, восстанавливают запасные хуки. Без патча (а) это рабочий запасной путь. С патчем (а) для обязательного плагина это 503 (A3).

### G4. Ретраи между after и исполнителем

Ключи `sk-bad` (апстрим отвечает 503) и `sk-fake`:
- **G4a, путь исполнителя.** after и исполнитель вызваны по одному разу на запрос. Перебор credential идёт внутри вложенного вызова (`fakeup: req 1 key=sk-bad … req 2 key=sk-fake`), digest совпал (`reused=4`).
- **G4b, запасной путь** (`FM=nohandle`). after вызывается на каждую попытку: `call#1 … sha=84668145`, `call#2 … sha=84668145`. Тело одинаковое, digest стабилен, апстрим получил оба раза замаскированное тело.

Вердикт: digest стабилен (высокая уверенность).

### G5. Responses и Gemini через исполнитель

`executor_input_formats` и `executor_output_formats` = `openai, claude, openai-response, gemini`. Лог для Responses:

```
-> intercept_before id=a3ffe99c src=openai-response stream=true body=128B
-> executor.execute stream=true format=openai-response src=openai-response payload=139B orig=139B
   conservative: reused Exchange, no second Mask
   stream_read #1 payload=227B head="event: response.created\ndata: {…"
```

Для Gemini: `format=gemini src=gemini`, `stream_read` — голый JSON `{"candidates":…`. Исполнитель оборачивает его в SSE, хост отдаёт клиенту корректный `alt=sse`.

Вердикт: при объявлении всех форматов `Format == SourceFormat`, и хеш `Payload` совпадает с выпуском before-хука. Расхождение формата (E5.4) исполнитель отклоняет (`format mismatch` в `claim()`). Высокая уверенность.

### G6. Поток

- **6a, Done вместе с payload.** Чтобы заставить `stream_read` отдать `Done` с полезной нагрузкой, вложенный исполнитель observer эмитит последний чанк одновременно с ошибкой (`errpayload`). Хост доставил payload отдельным чтением, а затем `stream_read #10 payload=0B done=true err="spike: upstream failed after payload"`. Клиент получил текст целиком и событие ошибки. По коду payload вместе с Done возможен только с `chunk.Err` (`internal/pluginhost/model_stream_bridge.go:206-212`, `host_model_stream_callbacks.go:92-98`). Пересылка обрабатывает оба порядка: сначала Push payload, затем Finish. Вердикт: безопасно, на стенде не воспроизводится.
- **6b, обрыв с хвостом.** Апстрим режет поток по 7 байт, финального события нет. Получено `FRAG tail cut [dlp:secr` и `FRAG mid ghp_… tail` целиком для openai и claude.
- **6c, back-pressure.** `LONG:20000` (20 000 × 1 KiB, каждый сотый чанк с секретом), `curl --limit-rate 2M`:

  ```
  client: bytes=22809564 frames=20001 secrets_restored=200 markers=0 time=10.6s done=1
  cliproxy RSS peak=142700 kB
  forward end: reads=20002 emits=20001 emitted=22809551B in 8.825s; nested stream_close err=<nil>
  ```

  `host.stream.emit` блокируется вместе с медленным клиентом, буфер не растёт без предела.
- **6d, отключение клиента** (SLOW-апстрим около 5 с, клиент уходит через 1 с): `forward end: reads=11 … in 996ms; nested stream_close err=<nil>`, `complete outcome=canceled`, у апстрима `write: broken pipe … SLOW stopped at rune 65/233`. Отмена доходит до провайдера.
- **6e, panic в пересылке** (`FM=panicstream`, на 5-м чтении): `RECOVERED panic in forward after 5 reads`, клиент получил `data: {"error":{"message":"llm-guard stream failure"…}}`, `nested stream_close err=<nil>`, процесс жив, следующий запрос восстановлен корректно. HTTP-статус 200: заголовки уже ушли, ошибка приходит событием в потоке.

### G7. count_tokens

```
claude /v1/messages/count_tokens -> {"input_tokens":15} [http=200]   upstream=0
  model.route path=/v1/messages/count_tokens → Handled:false; intercept_before masked found=1 out=85B; response kind=count_tokens (не восстанавливается)
gemini countTokens -> 501 "count_tokens is not routed to the llm-guard executor"
  model.route path=/v1beta/models/*action  ← шаблон маршрута gin, а не путь запроса
```

Вердикт:
- **Claude** — пройдено: роутер отказывается по `request_path`, before маскирует, CPA считает токены локально по замаскированному тексту, апстрим не вызывается.
- **Gemini** — не работает. В `model.route` приходит шаблон `*action`, и `countTokens` не отличить от `generateContent`. Запрос уходит в наш исполнитель и получает 501. Утечки нет. Нужен признак операции в метаданных маршрута (тот же патч (б): `route_operation`) либо разбор URL в плагине по заголовкам — в `Headers` его нет. Пока Gemini countTokens — известное ограничение.

## 2. Патчи CPA

Ветка: `/tmp/llmguard-research/cpa-patches`, `llmguard/required-and-selected-executor`, от `dbe641f`:

```
e47e1c0a Andreeyka <3373442+andreeyka@users.noreply.github.com> feat(plugins): attest the selected executor to request hooks
fdc4eaba Andreeyka <3373442+andreeyka@users.noreply.github.com> feat(plugins): fail closed on required plugins
```

Экспорт: `/tmp/llmguard-research/cpa-patches-export/0001-…patch`, `0002-…patch`, `llmguard-cpa-patches.bundle`. Патченный бинарь: `scratch-dev/bin/cliproxy-patched`.

Тесты на итоговой ветке:

```
$ go test ./internal/pluginhost/ ./sdk/api/handlers/... ./internal/api/ ./internal/config/ ./sdk/pluginapi/
ok  internal/pluginhost 15.7s   ok  sdk/api/handlers 0.49s   ok  …/claude   ok  …/gemini   ok  …/openai 10.7s
ok  internal/api 4.2s   ok  internal/config   ok  sdk/pluginapi
$ gofmt -l sdk internal      # пусто
$ go vet …                   # одно предупреждение internal/pluginhost/host_test.go:1684 — есть и в исходном dbe641f
```

Первый прогон `pluginhost` и `api` упал на линковке: `disk quota exceeded`, tmpfs заполнен кешем 1.8 GB. После `go clean -cache` прогон с `-p 1` зелёный.

### 2.1. (а) `required` для плагина — `fdc4eaba`

**Что делает.** `plugins.configs.<id>.required: true` — новое поле, которым владеет хост, как `enabled` и `priority`. Модель отклоняется с **503** и сообщением `required plugin "<id>" is unavailable: <причина>` в формате клиента в трёх случаях.

1. **До маршрутизации**, во всех трёх точках входа выполнения (execute, stream, count), — значит, и на путях без интерсепторов. Причины:
   - отключена система плагинов;
   - плагин выключен в конфиге;
   - fused после panic;
   - не активен: не загружен, не зарегистрирован (включая несовместимую schema) или заменяется.
2. **Упал роутер обязательного плагина** — ошибка, panic, неверная или недоступная цель. Запрос отклоняется, а не уходит к следующему роутеру.
3. **Упал request-интерсептор или body-patcher обязательного плагина** (before или after) — Terminate 503 вместо передачи немодифицированного тела.

Необязательные плагины ведут себя по-старому.

**Размер.** 13 файлов: +263/−13 в коде, +209 в тестах.
- Новые файлы: `internal/pluginhost/required.go`, `sdk/api/handlers/handlers_required.go` и их тесты.
- Изменены:
  - `internal/config/config_types.go`;
  - `internal/pluginhost/{model_router,adapters_interceptors}.go`;
  - `internal/api/interceptor_host.go` — делегирование, иначе гейт терялся бы за пользовательским интерцептор-хостом;
  - `sdk/api/handlers/{handlers_routing,handlers_execution,handlers_stream,handlers_context}.go`;
  - `handlers_model_router_test.go` — сигнатура `routeModel`.

**Сквозная проверка** (`scripts/patch-a-e2e.sh`, `patch-ab-e2e.sh`; выводы `patch-a-e2e.txt`, `patch-ab-e2e.txt`):

| Случай | CPA | Результат | Апстрим / утечки |
|---|---|---|---|
| A1 required, плагин исправен | патч | 4/4 200, masked | 4 / 0 |
| A2 required, `.so` отсутствует | патч | 4/4 **503**: `required plugin "llm-guard" is unavailable: the plugin is not active (not loaded, not registered, incompatible schema, or being replaced)` | 0 / 0 |
| A2' не required, `.so` отсутствует | патч | 4/4 200 | 4 / **4 LEAK** |
| A3 required, Go-ошибка `model.route` | патч | 4/4 503 | 0 / 0 |
| A4 required, RPC-ошибка `intercept_before` | патч | 4/4 503 | 0 / 0 |
| A7 ошибка before + `Handled:false` | **сток** | 4/4 200 | 4 / **4 LEAK** |
| A8 то же, required | патч | 4/4 503 | 0 / 0 |
| A5 required, `plugins.enabled: false` | патч | 4/4 503 | 0 / 0 |
| A6 конфиг с `required`, стоковый CPA | сток | 4/4 200: ключ игнорируется | 4 / 0 |

A4 на стоковом CPA (без `Handled:false`) даёт 500, а не утечку. Причина в плагине: исполнитель отказывает телу без admission. Вывод: консервативная схема сама закрывает путь через свой исполнитель, а патч (а) закрывает обходы.

**Совместимость.**
- Новое поле опционально. Без `required` поведение прежнее: модульные тесты для необязательного плагина и полный прогон пакетов это подтверждают.
- Старые плагины ничего не меняют. Протокол и schema не тронуты.
- Стоковый CPA с новым ключом стартует и молча его игнорирует (A6). Значит, конфиг с `required` **нельзя считать защитой на стоковом CPA**. Плагин должен проверять версию хоста или признак (б).
- Публичный API пакета `sdk/api/handlers` не менялся. Внутренняя функция `routeModel` теперь возвращает ещё и error, есть новые необязательные интерфейсы `requiredPluginGate` и `requiredModelRouterHost`. `pluginhost.Host` получил публичные `CheckRequiredPlugins` и `RouteModelRequired`; `RouteModelExcept` сохранён как обёртка.

**Риски сопровождения.**
- Средние. Патч вставлен в три точки входа и в цикл интерсепторов. Если upstream добавит новую точку входа выполнения (новый протокол, путь Home), гейт её не покроет. Нужен тест-контракт «каждая точка входа вызывает `requiredPluginsError`» при обновлении CPA.
- Конфликты вероятны в `handlers_execution.go` и `handlers_stream.go`: это горячие файлы upstream.
- Ответные и потоковые хуки обязательного плагина при сбое по-прежнему пропускают ответ без восстановления. Утечки к провайдеру это не даёт, но клиент увидит маркеры. Решение о fail-closed на ответе оставлено владельцу.

### 2.2. (б) Признак выбранного исполнителя — `e47e1c0a`

**Что делает.** После окончательного разрешения маршрута, перед before-хуками, хост записывает в metadata (перезаписывая любые прежние значения):
- `selected_executor` — ID плагина или `""` для встроенного провайдера;
- `route_target_kind` — `plugin_executor` или `provider`;
- `route_id` — 96-битный случайный ID разрешения; before-хук и выбранный исполнитель видят одно и то же значение.

After-хуки дополнительно получают `execution_attempt` (номер попытки credential с 1) — на копии metadata, общая map не меняется. Константы экспортированы в `sdk/pluginapi`.

**Размер.** 7 файлов: +72 в коде, +70 в тестах. Новый файл `sdk/api/handlers/handlers_route_metadata.go`. Изменены `sdk/pluginapi/types.go`, `model_execution.go` (внутреннее поле `routeExecutorPluginID`), `handlers_execution.go`, `handlers_stream.go`, `handlers_interceptors.go`.

**Сквозная проверка:**

| Случай | CPA | Результат |
|---|---|---|
| B1 строгий режим: `omit_body_before`, Mask в исполнителе, все 8 форматов | патч | 8/8 200, masked, апстрим 8 / утечек 0. Лог: `intercept_before … body=0B md{route_id=332cf27b…,route_target_kind=plugin_executor,selected_executor=llm-guard}` → `executor.execute … md{route_id=332cf27b…}` → `strict: masked in executor found=3` |
| B2 строгий режим, наш роутер `Handled:false` | патч | 4/4 **403**: `selected_executor="" route_target_kind="provider"`, апстрим 0 |
| B3 строгий режим на стоковом CPA | сток | 4/4 **403**: признаков нет — честный отказ, а не утечка |
| B4 запасной путь с перебором credential | патч | after: `execution_attempt=1` и `=2` с одним `route_id`, digest тот же |

Вывод: строгий режим реализуем и дешевле консервативного. Before-хук не получает тело, Mask один раз в исполнителе (по E5/07 это −85 мс на 1.6 MB). Но он работает **только на патченном CPA**, поэтому консервативная схема остаётся режимом по умолчанию, а строгий включается, когда хост подтвердил признаки.

**Совместимость.** Добавлены четыре ключа metadata. Старые плагины их не видят, если не ищут. Клиент подделать значения не может: хост перезаписывает их в момент штампа, а `execution_attempt` перед штампом удаляется (тест `TestStampExecutionRouteOverwritesForgedValues`). Вложенный вызов штампуется заново, своим маршрутом.

**Риски сопровождения.** Низкие: четыре однострочные вставки перед `applyRequestInterceptorsBeforeAuth` и счётчик в обёртке after-хука. Риск тот же, что в (а): новая точка входа без штампа. Тогда строгий плагин получит `selected_executor` пустым и откажет — это безопасная сторона.

### 2.3. (в) `stream_end` / N выходных чанков — не сделано

Не делал по времени и потому, что основной путь (исполнитель) это уже решает (E5, G6b). Набросок для запасного пути на интерсепторах:
- вызов `intercept_stream_chunk` с `ChunkIndex = -2` (`StreamChunkEndIndex`) после последнего чанка, в том числе при ошибке и отмене, с правом вернуть `Body`;
- поле `Bodies [][]byte` в `StreamChunkInterceptResponse` для N выходов.

Точки вставки — `transformStreamPayload` и закрытие канала в `sdk/api/handlers/handlers_stream.go` (два места, около строк 300 и 560). Оценка: 1–2 дня с тестами, совместимость по schema version (новый вызов только для schema ≥ 12).

### 2.4. Предлагаемый патч (г) — защита от рекурсии роутеров

Найден в G2, не реализован. Вариант:
- `SkipRouterPluginIDs []string` — накапливать цепочку вызывающих плагинов во вложенном `host.model.execute*` вместо одного ID;
- лимит глубины вложенности (например, 4) с ошибкой 508.

Точки: `modelExecutionRequestFromPlugin` (`internal/pluginhost/host_callbacks.go:441`), `RouteModelExcept`, `modelExecutionOptions`. Оценка: 1–1.5 дня. Без него два плагина «роутер + исполнитель» нельзя ставить вместе.

## 3. Риски и блокеры

| Риск | Вероятность / влияние | Что делать |
|---|---|---|
| Пинг-понг роутеров (G2) | Высокая при втором плагине-исполнителе / отказ в обслуживании | Патч (г) или правило развёртывания «один плагин-исполнитель с роутером». В плагине — лимит вложенности по `host_callback_id` недоступен, нужен хост |
| Чужой роутер, нацеленный на наш исполнитель (G1a) | Низкая / 502 на все запросы | Документировать; патч (г) это тоже чинит |
| Gemini countTokens не отличить в `model.route` (G7) | Высокая для клиентов Gemini / 501 | Добавить в (б) `route_operation` (execute/stream/count) — около 0.5 дня |
| Ответные хуки обязательного плагина при сбое пропускают маркеры клиенту | Средняя / неудобство, не утечка | Решение владельца: 502 на ответе или как сейчас |
| Конфликты патчей при обновлении CPA | Средняя / работа при каждом апдейте | Держать ветку маленькой (+335 строк кода), тест-контракт точек входа, rebase на каждый тег |
| Стенд и ветка в tmpfs | Произошло сегодня / потеря работы | Перенести экспорт патчей и стенд в постоянное место |
| `/tmp` переполняется кешем Go (1.8 GB) | Произошло / падение линковки | `go clean -cache` между прогонами или кеш вне tmpfs |

## 4. Трудозатраты

Фактически: ворота — около 1.5 ч (включая пересборку стенда), патчи (а) и (б) — около 1.5 ч. Остаток W10: патчи (в) и (г) и `route_operation` — **3–5 идеальных дней**; тест-контракт точек входа и rebase-процедура — **1 день**.

## 5. Вопросы владельцу и координатору

1. Перенести ли ветку патчей и стенд из tmpfs в постоянное место, и куда (например, `~/projects/cpa-patches`)?
2. Делать ли патч (г) от рекурсии роутеров сейчас? Без него нельзя ставить llm-guard рядом с другим плагином «роутер + исполнитель», например cpa-reductant.
3. Сбой ответного хука обязательного плагина — 502 (строго) или пропуск с маркерами (как сейчас)?
4. Для S7: строгий режим включать автоматически, если хост прислал `route_target_kind`, или только явной настройкой?
