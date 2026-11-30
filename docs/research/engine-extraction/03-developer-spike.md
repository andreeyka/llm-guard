# 03. Технический спайк разработчика: отделение движка и плагин CLIProxyAPI

Роль: разработчик. Дата: 2026-11-30. Базовый коммит llm-guard: 2069500 (main). Снимок CLIProxyAPI: v8.1.8, dbe641f.
Весь код одноразовый, лежит в `/tmp/llmguard-research/scratch-dev/` (пути в разделе 7). Рабочая копия llm-guard не менялась, кроме этого файла.
Машина: Intel Xeon Gold 6448H, 4 vCPU, linux/amd64, go1.26.8 (для CLIProxyAPI go сам скачал go1.26.10 и 1.26.11: снимок требует `go >= 1.26.10`).

## 1. TL;DR

1. **Движок отделяется без переписывания** (уверенность высокая). Публичный фасад `engine/` занял 112 строк. Кроме него понадобились 57 строк адаптеров и копия 6 файлов `internal/guard` (около 1000 строк) в новый пакет `internal/maskcore`. Отдельный Go-модуль с `replace llm-guard => ../llm-guard` импортирует фасад, маскирует запрос, восстанавливает ответ и поток. Сборка проходит с `CGO_ENABLED=0`.
2. Единственное серьёзное препятствие в коде: `Turn` (ядро маскирования) живёт в `internal/guard` вместе с mitmproxy-аддоном и журналом. Поэтому фасад поверх `guard` тянет `go-mitmproxy` и cgo `go-sqlite3`. Перенос `Turn` в отдельный пакет убирает обе зависимости, и для этого хватило одной константы (`journal.ShadowedLimit`). Циклов импорта, cgo и тяжёлого `init()` в ядре нет. Есть `go:embed` (rules, endpoints), он работает и из чужого модуля.
3. **Путь через плагин CLIProxyAPI работает** (высокая). Проверено 8 случаев: OpenAI Chat, Anthropic Messages, OpenAI Responses и Gemini, каждый с потоком и без. Во всех апстрим получил маркеры `[dlp:…]`, а клиент получил исходный секрет и e-mail. Хуки вызываются так: `intercept_before → intercept_after → (stream_chunk idx=-1, 0..N | response.intercept_after) → request.complete`. RequestID один на всю цепочку.
4. **Главная проблема безопасности: при сбое плагина хост пропускает оригинал** (F1, высокая). Если хук возвращает ошибку, error-конверт или битый JSON, апстрим получает тело с секретом, а клиент — 200. Паника в плагине **роняет весь процесс CLIProxyAPI**. У нативного вызова нет таймаута: медленный плагин держит запрос сколько угодно. Если клиент отвалился, запрос отменяется и до апстрима ничего не доходит.
5. **Удержанный хвост в конце потока теряется** (F2, высокая). У потокового хука нет вызова «конец потока». Если поток оборвался, пока движок держит префикс, похожий на маркер (`t [dlp:secr`), клиент эти байты не получает. Секрет не утекает, но текст портится. Маркеры, разрезанные между чанками, восстанавливаются полностью, в том числе без финального события. Хост собирает фрагменты апстрима в целые события ещё до плагина.
6. **Ограничение «один чанк на входе — не больше одного на выходе» реально и требует хака для openai/gemini** (голый JSON). Движок отпускает несколько удержанных кадров разом, и спайк склеивает их через `"\n\ndata: "`, полагаясь на то, что хост сам допишет обёртку SSE. Это работает, но держится на деталях реализации хоста.
7. **Замеры** (E3). Конверт ABI: 4 мс на 100 KB и 69 мс на 1.6 MB за полный круг (туда и обратно, JSON+base64). Сквозная надбавка плагина-эха на запрос: +7 мс на 100 KB и +100 мс на 1.6 MB. Холодное маскирование через фасад: 40 мс на 100 KB кода и около 460 мс на 1.6 MB кода (у логов с 25 тыс. находок — около 1 с). Размер .so: 14.6 MB (10.9 MB со `-s -w`). RSS CLIProxyAPI: 60 → 109 MB в простое и 84 → 203 MB после запросов на 1.6 MB.
8. Попутная находка по производительности. `work.accounting: measured` (так настроен `BenchmarkMaskingHistory`) замедляет маскирование в 3–8 раз по сравнению с legacy на тех же лимитах: 100 KB кода — 318 мс против 40 мс. Плюс у фасада нет кеша фрагментов, поэтому каждый запрос маскируется «холодным». Цифра 133 мс из утверждения (e) относится к тёплому кешу.
9. **Портал** (E4, F3). Собственный HTTP-листенер из .so работает: curl и SSE проходят. Management-маршруты плагина требуют management key и без него отвечают 401. Resource-маршруты **публичные**: без ключа отвечают 200. Пути только точные, без `*` и подпутей (404), ответ целиком буферизуется, resource-маршруты принимают только GET. SPA-консоль через маршруты хоста возможна только с инлайн-ассетами и опросом. Живые обновления (SSE) — только через свой листенер.
10. `request.patch_body_before` получает сырые байты без RequestID (подтверждено). Если включить его без `omit_body_before`, хост **перестаёт вызывать `intercept_before`** для этого плагина. В спайке это привело к утечке секрета к апстриму.

## 2. Основная часть

### E1. Граница движка

**Что сделано** (в копии `/tmp/llmguard-research/scratch-dev/llm-guard`, git-история там же: `git log`, `git diff HEAD~1`):

```
 engine/engine.go                    | 112 +   публичный фасад
 internal/guard/export_spike.go      |   8 +   конструктор Turn (первый вариант)
 internal/maskcore/*.go              | ~1000 + копия turn.go, fields.go, field_cache.go, fragment_cache.go, mask_cache.go, shadowed.go
 internal/maskcore/limits.go         |   2 +   const shadowedLimit = 64 (вместо journal.ShadowedLimit)
 internal/protocol/push_stream.go    |  49 +   push-режим для WireStream: Push(chunk) / Finish()
```

API фасада (`engine/engine.go`):

```go
func NewPolicy(o Options) (*Policy, error)            // rulesmgr.NewWithEndpoints(...) + style + limits
func (p *Policy) Mask(ctx, body []byte, f Format) ([]byte, *Exchange, error)
func StreamSupported(body []byte, f Format) bool
func (x *Exchange) Restore(ctx, body []byte) ([]byte, error)   // protocol.Demask
func (x *Exchange) Stream(ctx, limit int) *Stream
func (s *Stream) Push(raw []byte) []byte; func (s *Stream) Finish() []byte
```

Отдельный модуль-потребитель `/tmp/llmguard-research/scratch-dev/consumer` (`go.mod`: `require llm-guard v0.0.0`, `replace llm-guard => ../llm-guard`):

```
$ CGO_ENABLED=0 go run .
policy built in 294.246111ms revision ba2fa5ee311e…
masked: {"model":"m","messages":[{"role":"user","content":"token [dlp:secret:re9qtsIv] mail [dlp:login:AiQVYhCy]@[dlp:domain:djrYAJOD]"}]} found 3
restored: {… "content":"token ghp_A1b2…abcdef mail ada@lab.test"…}
restored has secret: true
stream restored has secret: true        # SSE нарезан по 7 байт
```

**Что ломается и почему:**

| Проблема | Что видно | Вывод |
|---|---|---|
| Видимость `internal/` | `main.go:2:8: use of internal package llm-guard/internal/guard not allowed` (модуль `consumer-internal`) | Нужен публичный пакет: фасад внутри модуля llm-guard или вынос в отдельный модуль. Подтверждено. |
| Фасад поверх `internal/guard` тянет mitmproxy и cgo | `go list -deps ./engine` → `github.com/lqqyt2423/go-mitmproxy/proxy`, `github.com/mattn/go-sqlite3`. Цепочки: `guard → journal → go-sqlite3`, `guard → go-mitmproxy` (`internal/guard/addon.go:9`, `internal/guard/audit.go`) | `Turn` нужно вынести из `guard`. В `turn.go`, `fields.go`, `*_cache.go` и `shadowed.go` нет ни mitmproxy, ни journal, кроме `journal.ShadowedLimit` (`internal/guard/shadowed.go:23`). |
| После выноса в `maskcore` | `CGO_ENABLED=0 go build ./engine` → OK. В `go list -deps` нет sqlite и mitmproxy. Внешние зависимости: только `gopkg.in/yaml.v3`, `golang.org/x/net/{idna,publicsuffix}`, `golang.org/x/text/*` | Ядро — чистый Go. |
| Циклы импорта | не возникли | — |
| `init()` и глобальное состояние | `init()` только в `internal/alias/cities.go:54` и `internal/alias/generate.go:169`: заполняют справочники, микросекунды. Глобальные переменные — `regexp.MustCompile` (detect, geocoord, alias, payload, catalog) и `alias.sourceByForm`: неизменяемы после init | Безопасно, в том числе для нескольких экземпляров Policy. |
| `go:embed` | `rules/embed.go:8` (`*.yaml`, около 300 KB) и `internal/endpoints/catalog.go:18`: из чужого модуля работают | Встроенный каталог едет вместе с модулем; это плюс для плагина. |
| Неявные пути от CWD | `rulesmgr.New` по умолчанию читает `./rules.d` и `./endpoints.d` (`internal/rulesmgr/manager.go:141-143`) | В плагине CWD — каталог CLIProxyAPI. Пути надо передавать явно (спайк передаёт `rules_dir` из конфига плагина). |
| Push-поток | `WireStream` работает только в pull-режиме, через `io.Reader` (`internal/protocol/wire_stream.go:136`) | Понадобились 49 строк `Push/Finish` поверх существующих `consume/flush/rollback`. Логика не дублируется. |
| Лимиты работы | `domain.DefaultWorkLimits()` (`internal/domain/budget.go:25`) отказывает уже на 100 KB логов и 1.6 MB кода: `Request protection work budget exceeded` | Фасаду нужна настройка лимитов; спайк добавил `Options.Large`. |

**Минимальный набор пакетов для движка** (строки без тестов): domain 707, geocoord 1068, alias 501, catalog 1717, rulebundle 326, config 498 (нужен из-за `PackConfig`/`CacheConfig`; лучше разрезать), placeholder 379, detect 5684, payload 253, protocol 3431, state 296, maskcore 1005, endpoints 217, rulesmgr 2921, плюс `rules/` (YAML). Итого около 19 000 строк Go. Остаются в прокси: `guard` (аддон mitmproxy, аудит), journal, inspector, access, acmeip, alerts, rulehistory, rulesmgr-консольные операции (если их отделять).

**Сложность** (по факту): компиляцию фасада удалось получить за 30 минут. Настоящая работа — в выносе `Turn` из `guard` без копии: `Addon` будет импортировать `maskcore`, `StyleFor(config.Config)` и `newMaskCache(config.CacheConfig)` надо отвязать от `config`, кеш масок надо поднять в Policy. Плюс решить, где живёт публичный API: пакет `llm-guard/engine` в том же модуле или отдельный модуль (тогда `internal/*` движка переезжают внутрь нового модуля).

### E2. Плагин CLIProxyAPI

**Что сделано:**
- Плагин `/tmp/llmguard-research/scratch-dev/plugin` (c-shared, свой go.mod с `replace` на копии CLIProxyAPI и llm-guard). Файлы: `abi.go` (96 строк, C ABI как в `examples/plugin/request-lifecycle/go/main.go`) и `plugin.go` (около 350 строк).
- Объявленные capabilities: `request_interceptor`, `request_lifecycle_plugin`, `response_interceptor`, `response_stream_interceptor`, `management_api`. Опционально, через переменную окружения: `request_interceptor_patch_body_before` и `request_interceptor_omit_body_before`.
- `intercept_before`: `engine.Mask`, состояние кладётся в `map[RequestID]*flow`. `response.intercept_after`: `Exchange.Restore`. `intercept_stream_chunk`: `Stream.Push`; пустой вывод превращается в `DropChunk`; голый JSON оборачивается в SSE и разворачивается обратно. `request.complete`: удаление состояния.
- Фейковый апстрим `/tmp/llmguard-research/scratch-dev/fakeup`: OpenAI-совместимый, эхо последнего user-текста, обычный ответ и SSE с дельтами по 5 рун (маркеры режутся между чанками). Тела запросов пишет в `run/upstream-log/`.
- CLIProxyAPI собран из копии: `go build -o bin/cliproxy ./cmd/server`, 2 мин 26 с, 107 MB. Конфиг `run/config.yaml`: `openai-compatibility` с `base-url: http://127.0.0.1:18400/v1`, модель `echo`, `plugins.enabled: true`, `plugins.configs.llm-guard`.

Сборка плагина:

```
$ go build -buildmode=c-shared -o run/plugins/linux/amd64/llm-guard.so .   # real 0m29.9s
```

Первая регистрация не прошла: `pluginhost: plugin llm-guard returned invalid metadata or no capabilities`. Хост требует непустые `Name`, `Version`, `Author` и **`GitHubRepository`** (`internal/pluginhost/host.go:1642-1654`). После исправления: `plugin registered plugin_id=llm-guard … version=0.0.1-spike`. Пример `examples/plugin/request-lifecycle/go/go.mod` объявляет модуль `…/v7`, а импортирует `…/v8`: пример устарел.

**Результат** (`scripts/e2.sh` и второй прогон для responses/gemini):

```
openai-nostream    upstream(upstream-001.json): secret=no marker=yes | client: secret=yes mail=yes marker_leak=no
openai-stream      upstream(upstream-002.json): secret=no marker=yes | client: secret=yes mail=yes marker_leak=no
claude-nostream    upstream(upstream-003.json): secret=no marker=yes | client: secret=yes mail=yes marker_leak=no
claude-stream      upstream(upstream-004.json): secret=no marker=yes | client: secret=yes mail=yes marker_leak=no
responses-nostream     up=upstream-005.json up_secret=no client_secret=yes client_marker=no
responses-stream       up=upstream-006.json up_secret=no client_secret=yes client_marker=no
gemini-nostream        up=upstream-007.json up_secret=no client_secret=yes client_marker=no
gemini-stream          up=upstream-008.json up_secret=no client_secret=yes client_marker=no
```

Тело у апстрима (поток, openai): `{"model":"echo-model","stream":true,"messages":[{"role":"user","content":"deploy with token [dlp:secret:re9qtsIv] and mail [dlp:login:AiQVYhCy]@[dlp:domain:djrYAJOD] please"}],"stream_options":{"include_usage":true}}`.

**Критерий выполнен для всех 8 случаев.** Claude-клиент проверялся через трансляцию claude→openai, потому что фейковый апстрим говорит только на OpenAI Chat. Пути без трансляции (passthrough, например claude-клиент к claude-апстриму) не проверены.

Порядок хуков (выдержка из `run/hooks.log`, поток openai):

```
-> intercept_before id=c7202552… src=openai to="" stream=true caller="e12b2149…" body=159B
   masked in 498µs found=3 out=170B
-> intercept_after  id=c7202552… src=openai to=openai model=echo-model body=170B head="…token [dlp…"
-> stream_chunk id=c7202552… idx=-1 body=0B orig=170B        # header-init; OriginalRequest уже замаскирован
-> stream_chunk … idx=0 body=151B head="{\"choices\":[{\"delta\":{\"content\":\"\",\"role\"…"   # голый JSON
-> stream_chunk … idx=1..20  (5 рун в каждом)
   5 frames released by one chunk; joining (framing hack)   # ×3
-> stream_chunk … idx=21 finish_reason=stop
-> complete id=c7202552… outcome=succeeded status=200 had_state=true live_flows=0
```

Для claude каждый чанк — сырое SSE-событие `event: content_block_delta\ndata: {…}\n\n`. Для openai-response — сырое SSE `event: response.output_text.delta…`. Для gemini — голый JSON `{"candidates":…}`. `[DONE]` через плагин не проходит: хост дописывает его сам (`sdk/api/handlers/openai/openai_handlers.go:595,771,936`). Счётчики после прогона: `masked=4 restored=2 chunks=49 dropped=24 merged=3`. То есть 24 чанка удержаны (DropChunk) и позже отпущены, 3 раза пришлось склеивать несколько кадров в один выходной чанк.

### E3. Замеры

Все бенчмарки: `/tmp/llmguard-research/scratch-dev/plugin/bench/bench_test.go`. Сквозной прогон: `scripts/e3.sh`. Сырые выводы: `bench-history.txt`, `bench-e3.txt`, `bench-e3b.txt`, `bench-e3c.txt`, `bench-e3-e2e.txt`.

Данные: `code-100k` и `code-1600k` — исходники Go из llm-guard (`internal/`, `third_party/`) и CLIProxyAPI (`sdk/`). `log-100k` и `log-1600k` — синтетические access-логи, секрет и e-mail в каждой 500-й строке. Тело запроса — история в формате claude из ходов по 8 KiB (13 и 205 сообщений).

**Маскирование через фасад** (холодное: у фасада нет кеша, каждый вызов делает новый `Turn`):

| Вход | legacy-учёт, лимиты как в BenchmarkMaskingHistory | `accounting: measured`, те же лимиты | DefaultWorkLimits | находок |
|---|---|---|---|---|
| code 100 KB | **40 мс** | 318 мс | 40 мс | 278 |
| code 1.6 MB | **455–467 мс** | 3.35–3.42 с | бюджет превышен | 1275 |
| log 100 KB | **63–65 мс** | 189 мс | бюджет превышен | 1556 |
| log 1.6 MB | **1.04–1.07 с** (178 MB аллокаций) | 3.1 с | бюджет превышен | 25 496 |

Восстановление ответа 100 KB логов (`Exchange.Restore`): 10.5 мс. На ответ 1.6 MB одним полем тест упал на этапе маскирования: `work budget exceeded`, лимиты не подобраны. Не проверено.

`BenchmarkMaskingHistory/1MiB` (тёплый кеш, нов только последний ход 20 KiB, `measured`) на этой машине: **140–187 мс/op**. Вывод: `10  177705982 ns/op`, `10  187336690 ns/op`, `10  140164405 ns/op`.

**Конверт ABI** (`encoding/json`, `[]byte` в base64):

| Операция | 100 KB (тело 117 KB) | 1.6 MB (тело 1.87 MB) |
|---|---|---|
| marshal запроса (хост) | 0.14 мс | 2.1 мс |
| unmarshal запроса (плагин) | 0.9 мс | 14.5 мс |
| одна копия буфера (CBytes/GoBytes) | 0.06 мс | 1.0 мс |
| **полный круг** intercept_before: запрос и ответ с телом того же размера, 4 копии | **4.0 мс** (1.6 MB аллокаций) | **69 мс** (31 MB аллокаций) |

**Сквозь CLIProxyAPI** (медиана из 6 запросов, тело openai chat, апстрим отвечает коротко):

| Конфигурация | 100 KB | 1.6 MB | RSS после |
|---|---|---|---|
| плагины выключены | 6.3 мс | 78 мс | 84 MB (простой: 60 MB) |
| плагин-эхо (разбирает и возвращает тело, без маскирования) | 13.0 мс (**+7 мс**) | 180 мс (**+102 мс**) | 203 MB (простой: 109 MB) |
| плагин с маскированием (legacy-учёт) | 56 мс (+50 мс) | 656 мс (+578 мс) | 205 MB |

Надбавка границы плагина больше одного конверта. На каждом запросе тело пересекает ABI минимум 3–4 раза: `intercept_before` и обратно с телом, `intercept_after` с телом (спайк не ставит `omit_body_after`), а `response.intercept_after` получает `OriginalRequest` и `RequestBody`, то есть ещё две копии полного запроса (`sdk/api/handlers/handlers_interceptors.go:685-686`). Флаг, отключающий их для response-перехватчика, я не нашёл (уверенность средняя). Если считать в процессе: маскирование 40/460 мс, плюс граница 7/100 мс, итого около 15–20 % сверху.

**Размер .so:** 14 631 464 байт; со `-ldflags="-s -w"` — 10 899 992 байт. **Память:** второй рантайм Go и скомпилированные правила добавляют около 49 MB RSS в простое. Под нагрузкой 1.6 MB RSS растёт до 203 MB в обоих режимах плагина (эхо и маскирование), против 84 MB без плагина.

### E4. Портал из плагина

```
$ curl -s 127.0.0.1:18501/                       # листенер, поднятый из .so в plugin.register
llm-guard console from .so
masked=4 restored=2 chunks=49 dropped=24 merged=3 completed=5 live_flows=0
$ curl -sN 127.0.0.1:18501/events                # SSE из .so работает
data: masked=4 … (×3 с интервалом 200 мс)
$ curl -s 127.0.0.1:18317/v0/management/llm-guard/stats -H "Authorization: Bearer spike-mgmt-secret"
masked=4 … path=/v0/management/llm-guard/stats  [200]
$ curl -s 127.0.0.1:18317/v0/management/llm-guard/stats
{"error":"missing management key"} [401]
$ curl -s 127.0.0.1:18317/v0/resource/plugins/llm-guard/console
masked=4 … path=/v0/resource/plugins/llm-guard/console  [200]     # без ключа
$ curl -s -o /dev/null -w "[%{http_code}]" 127.0.0.1:18317/v0/resource/plugins/llm-guard/console/app.js
[404]
$ curl -s 127.0.0.1:18317/v8/management/plugins -H "Authorization: Bearer …"
… "menus":[{"path":"/v0/resource/plugins/llm-guard/console","menu":"LLM Guard","description":"spike console"}] …
```

Выводы (высокая уверенность, всё подтверждено запуском и кодом):
- Свой листенер из .so работает. Его авторизацию, TLS и порт плагин делает сам; хост о нём ничего не знает.
- Management-маршруты: точное совпадение method+path (`internal/pluginhost/management.go:237`), `*` и `:` запрещены (`management.go:151`). Тело ответа буферизуется целиком через ABI (`management.go:264-291`), потоков и SSE нет.
- Resource-маршруты: только GET (`management.go:301`), **без аутентификации** (комментарий в `sdk/pluginapi/types.go:1877` и запуск выше), запрещены `*`, `:` и `..` (`management.go:222`). Хост показывает их в меню.
- Для консоли «как в llm-guard» это значит одно из двух. Либо SPA одним HTML с инлайн-ассетами плюс JSON API через management-маршруты с query-параметрами (`/llm-guard/api?op=…`) и опросом вместо SSE. Либо свой листенер. Но во втором случае это отдельный порт со своей авторизацией, не встроенный в Management Center.

## 3. Дополнительные проверки (F1–F3, по запросу координатора)

### F1. Fail-closed при сбое request-хука

Плагин перед `intercept_before` читает `run/failmode`. Скрипт: `scripts/f1.sh`. Перед каждым режимом `upstream-log/` очищается. Секрет — `ghp_A1b2…abcdef`.

```
== mode=none    client: {… "content":"token ghp_A1b2…abcdef" …} [http=200]
   upstream requests=1   {"model":"echo-model","messages":[{"role":"user","content":"token [dlp:secret:re9qtsIv]"}]}  secret_in_upstream=no
== mode=error   (плагин вернул rc=1 и error-конверт через ошибку Go)  [http=200]
   upstream requests=1   {"model":"echo-model","messages":[{"role":"user","content":"token ghp_A1b2C3d4E5A1b2C3d4E5A1b2C3d4E5abcdef"}]}  secret_in_upstream=YES
== mode=errenv  (ok:false, rc=0)  [http=200]
   upstream requests=1   … "content":"token ghp_A1b2…abcdef" …  secret_in_upstream=YES
== mode=badjson (ответ не JSON)  [http=200]
   upstream requests=1   … "content":"token ghp_A1b2…abcdef" …  secret_in_upstream=YES
== mode=sleep:6s, клиент ждёт 2 с     [http=000 t=2.0s]
   upstream requests=0
== mode=panic                          [http=000 t=0.02s]
   upstream requests=0
   cpa.log: panic: spike: forced panic … goroutine 36 [running, locked to thread]: main.interceptBefore(…) plugin.go:183
   CLIPROXY PROCESS DEAD
== mode=sleep:20s, клиент ждёт 60 с   [http=200 t=20.03s]
   upstream requests=1   … "content":"token [dlp:secret:re9qtsIv]" …  secret_in_upstream=no
```

Хост логирует: `pluginhost: request interceptor llm-guard failed: spike: forced error` / `… forced error envelope` / `… decode plugin envelope …` / `… context canceled`.

Заключение (высокая уверенность):
- **Ошибка, error-конверт или битый ответ — fail-open: оригинал с секретом уходит апстриму, клиент получает 200.** Архитектор прочитал код верно: `internal/pluginhost/adapters_interceptors.go:32-36` логирует ошибку и возвращает пустой ответ с `ok=false`, после чего цепочка идёт дальше с текущим телом.
- **Паника — fail-stop всего процесса.** `recover()` хоста (`adapters_interceptors.go:26`) панику из Go-рантайма плагина не ловит: у c-shared свой рантайм, процесс аварийно завершается. До апстрима ничего не дошло, но упали все остальные запросы и сам сервис.
- **Таймаута нет.** `dynamicLibraryClient.Call` проверяет `ctx` только до вызова и дальше синхронно вызывает C (`internal/pluginhost/loader_unix.go:248-283`). Медленный хук держит запрос: 20 с ожидания, потом нормальная отправка с маркерами. Когда клиент отключился, хост вернул `context canceled`, и запрос до апстрима не дошёл. Это fail-closed, но только из-за отмены запроса.
- Что из этого следует для движка. Плагин обязан сам гарантировать fail-closed: никогда не возвращать ошибку из `intercept_before` и вместо неё отвечать `Terminate: true` с 4xx/5xx (в спайке это `fail_closed: true`). Ставить `recover()` в каждой экспортируемой функции. Ставить свои дедлайны с ответом Terminate. Плюс просьба к апстриму CLIProxyAPI о настройке «fail-closed для плагина» (`plugins.configs.<id>.required: true`).

### F2. Разрезанный маркер и конец потока без финального события

Фейковый апстрим (если в тексте есть `FRAG`) отдаёт дельты по 3 руны, а весь SSE-поток пишет кусками по 7 байт с `Flush`, то есть режет внутри `data:` и внутри JSON. Финального события с `finish_reason` и `[DONE]` нет. Скрипт: `scripts/f2.sh`.

```
##### text: FRAG mid token ghp_A1b2…abcdef then mail ada@lab.test tail
openai: joined=[FRAG mid token ghp_A1b2…abcdef then mail ada@lab.test tail]   exact=yes leak_marker=0
        last_lines=|data: {"error":{"message":"upstream stream closed before any chunk carried finis…
claude: joined=[…то же…]  exact=yes leak_marker=0 events= 32 content_block_delta, 1 content_block_start, 1 error, 1 message_start
##### text: FRAG ends with secret ghp_A1b2…abcdef
openai: exact=yes leak_marker=0 ;  claude: exact=yes leak_marker=0
##### удержанный хвост
openai sent=[FRAG tail cut [dlp:secr] got=[FRAG tail cu]
claude sent=[FRAG tail cut [dlp:secr] got=[FRAG tail cu]
openai sent=[FRAG plain tail without markers] got=[FRAG plain tail without markers]
```

Что получил плагин: только целые события. В claude каждый чанк имеет вид `event: content_block_delta\ndata: {…}` (117–118 B), куски по 7 байт до плагина не дошли. Для транслируемого пути хост сам собирает фрагменты апстрима в события. Для openai-response после плагина стоит валидатор, который умеет склеивать фрагменты (`sdk/api/handlers/handlers_stream.go:569`, `sseJSONValidationState` в `handlers_stream.go:835`). Значит, фрагменты на входе плагина в принципе возможны, но на пути passthrough я их не воспроизвёл.

Заключение (высокая уверенность):
- Маркеры, разрезанные между чанками в любых позициях, восстанавливаются полностью. Обрыв без финального события не мешает, если поток кончается на целом маркере.
- **Удержанный хвост теряется.** Если поток оборвался, пока движок держит префикс, похожий на маркер, эти байты не доходят до клиента. Причина: `Finish()` вызвать негде, у хука нет события конца потока (`handlers_stream.go:530-575` вызывает плагин только на заголовках и на чанках), а `request.complete` асинхронный и писать в поток не может. Секрет не утекает, но текст ответа обрезается. Хост сам добавляет событие ошибки (`upstream stream closed before any chunk carried finish…`), так что клиент видит аварийный конец.
- Нужно от хоста: вызов `intercept_stream_chunk` с флагом `final` (или отдельный `stream_end`), где можно отдать удержанное. Обходной путь без хоста: не держать префикс дольше одного чанка. Но это ломает восстановление маркеров, разрезанных на 3 и больше чанков.

### F3. Публичность ресурсов плагина

Покрыто в E4 (команды и вывод там). Resource route `/v0/resource/plugins/llm-guard/console` без management key отвечает **200**. Management route `/v0/management/llm-guard/stats` без ключа отвечает **401** `{"error":"missing management key"}`, с ключом — 200. Отдельно GET-маршрут с `Menu` внутри `routes` не проверялся. По коду он регистрируется как resource (`management.go:157-168`, `routeDeclaresLegacyMenuResource`), то есть тоже будет публичным (уверенность средняя). Вывод: журнал и консоль с исходными значениями нельзя отдавать через resource-маршруты. Только management-маршруты или свой листенер со своей авторизацией.

## 4. Проверка утверждений a–e

| # | Утверждение | Статус | Доказательство |
|---|---|---|---|
| a1 | `intercept_before` получает тело в формате клиента до трансляции | **Подтверждено** | лог: `intercept_before src=claude to=""` с телом claude, затем `intercept_after src=claude to=openai` с уже транслированным телом; `handlers_interceptors.go:520-531` (`ToFormat` пуст) |
| a2 | правки заменяют и Payload, и OriginalRequest | **Подтверждено** | `handlers_interceptors.go:533-536`; в логе header-init потока `orig=170B` совпадает с размером замаскированного тела (`out=170B`), то есть OriginalRequest замаскирован |
| a3 | через этот хук идут count_tokens | **Подтверждено** | `handlers_execution.go:209`; запуск: `/v1/messages/count_tokens` → `intercept_before src=claude`, затем `intercept_after(resp) kind=count_tokens` |
| a4 | через этот хук идёт websocket-путь Responses | **Подтверждено по коду, запуском не проверено** | `internal/runtime/executor/codex_websockets_duplex.go:335-336`: `opts.RequestBeforeAuthInterceptor` на каждом follow-up ходе; обёртка вызывает тот же `request.intercept_before` с тем же RequestID (`handlers_interceptors.go:551-583`). Нужен codex-апстрим |
| b1 | `response.intercept_after` и `intercept_stream_chunk` видят вывод в формате клиента | **Подтверждено** | лог: `src=claude` и тело `{"id":…,"type":"message"…}`, чанки `event: content_block_delta`, хотя апстрим отдавал OpenAI |
| b2 | RequestID связывает их с запросом | **Подтверждено** | один id во всех хуках (лог E2); 8/8 случаев восстановлены по `map[RequestID]` |
| b3 | `request.complete` служит для очистки | **Подтверждено** | `complete … outcome=succeeded had_state=true live_flows=0` после каждого запроса; для обрыва в F2 `outcome=failed status=502`. Вызывается и для `model_list` (`had_state=false`) |
| b4 | CallerScope идентифицирует вызывающего | **Частично** | в `intercept_before` есть поле `CallerScope="e12b2149…"` (64 hex; судя по всему, хеш клиентского ключа). У `ResponseInterceptRequest` и `StreamChunkInterceptRequest` такого поля нет, но есть `Metadata["caller_scope"]` с тем же значением (лог: `metadata keys=[… caller_scope …]`). С несколькими ключами клиента не проверялось |
| c1 | у потокового перехватчика нет вызова конца потока | **Подтверждено** | `handlers_stream.go:502-575`; F2: удержанный хвост потерян |
| c2 | один входной чанк → не больше одного выходного, DropChunk удерживает | **Подтверждено** | `handlers_stream.go:558-564` (`Body` заменяет payload, `DropChunk` → `return nil,false`); лог: `5 frames released by one chunk` → склейка |
| c3 | openai и gemini — голый JSON | **Подтверждено** | лог: `src=openai idx=0 head="{\"choices\"…"`, `src=gemini head="{\"candidates\"…"` |
| c4 | claude — сырой SSE | **Подтверждено** | `head="event: message_start\ndata: {…"` |
| c5 | openai-response — сырой SSE, который может приходить фрагментами | **Сырой SSE подтверждён; фрагменты подтверждены только кодом** | `head="event: response.created\ndata: …"`; валидатор фрагментов стоит после плагина (`handlers_stream.go:569`, `:835`); в спайке все чанки были целыми событиями |
| d | `patch_body_before` получает сырые байты без RequestID и формата | **Подтверждено**, плюс опасная деталь | `rpc_client.go:124-126` (`callPluginRaw(…, body)`); лог: `patch_body_before raw=145B head="{\"model\"…"`. Без `omit_body_before` хост **пропускает** `intercept_before` этого плагина (`adapters_interceptors.go:165-168`), и в спайке секрет ушёл апстриму (`upstream-009..012: secret=YES`). С `omit_body_before` идут оба вызова: patch (байты) и `intercept_before` (RequestID, без тела). Связать их надёжно нельзя, потому что в patch нет id |
| e1 | конверт около 1 мс на 100 KB и около 20 мс на 1.6 MB | **Частично** (цифры для одного направления) | marshal+unmarshal одного направления: 1.05 мс / 16.6 мс. Полный круг туда-обратно: 4.0 мс / 69 мс. Сквозь хост: +7 мс / +102 мс |
| e2 | маскирование истории 1 MiB около 133 мс (BenchmarkMaskingHistory/1MiB) | **Подтверждено по порядку** | на этой машине 140–187 мс/op. Это тёплый кеш (нов 20 KiB) с `measured`-учётом; холодное маскирование 1.6 MB кода — около 460 мс (legacy) или 3.4 с (measured) |

## 5. Риски и блокеры

| Риск или блокер | Вероятность | Влияние | Что делать |
|---|---|---|---|
| Fail-open хоста на ошибке плагина (F1) | высокая (так работает код) | критическое: секрет уходит провайдеру | Плагин никогда не возвращает ошибку, только `Terminate`; `recover` и дедлайны внутри; просить у CLIProxyAPI режим `required`/fail-closed |
| Паника в плагине роняет CLIProxyAPI (F1) | средняя | критическое: отказ всего прокси | `recover` на каждой экспортируемой функции и в каждой горутине плагина; fuzz движка |
| Нет таймаута нативного вызова | средняя | высокое: зависание запросов | Свой дедлайн внутри плагина (контекст с таймаутом в `Mask`, по истечении — Terminate) |
| Потеря удержанного хвоста в конце потока (F2) | средняя (обрывы потоков реальны) | среднее: обрезанный текст, без утечки | Просить у хоста событие `final`/`stream_end`; до тех пор принять как известное ограничение |
| Склейка нескольких кадров для голого JSON (openai/gemini) зависит от того, как хост пишет `data: %s\n\n` | средняя | среднее: может сломаться при обновлении хоста | Просить у хоста «один вход → N выходов» (`Bodies [][]byte`); тест-контракт на версию хоста |
| `patch_body_before` молча выключает `intercept_before` | низкая (если знать) | критическое при ошибке в конфигурации | Не использовать patch-режим, или только вместе с `omit_body_before`; проверять capabilities в тесте |
| Цена границы на больших телах: 3–4 пересечения ABI, +100 мс и +120 MB RSS на 1.6 MB | высокая | среднее | `omit_body_after`; просить у хоста опцию без `OriginalRequest`/`RequestBody` в response-хуках; в перспективе бинарный конверт |
| Холодное маскирование без кеша (460 мс – 1 с на 1.6 MB) и замедление от `measured` в 3–8 раз | высокая | высокое для UX кодинг-агентов | Поднять кеш фрагментов в Policy фасада; разобраться с `measured`-учётом (вопрос аналитику движка) |
| Resource-маршруты публичны (F3) | высокая (так задумано) | высокое, если туда попадут данные журнала | Данные только через management-маршруты или свой листенер с авторизацией |
| Неявные CWD-пути и запись в каталог правил (`rulesmgr`, `console-actions.json`) | средняя | низкое | Явные пути в Options; read-only режим для плагина |
| Связь хода с историей (Responses `previous_response_id`, claude thread) в плагине не реализована | высокая | среднее: восстановление маркеров прошлых ходов | `state.History` по CallerScope и id ответа; в спайке не проверялось |

Блокеров, которые делают путь через плагин невозможным, нет. Fail-open и отсутствие `stream_end` — ограничения хоста. Первое плагин обходит сам (Terminate), второе требует доработки CLIProxyAPI или принятого ограничения.

## 6. Оценка трудозатрат (идеальные человеко-дни)

Допущения: один разработчик, знающий кодовую базу; правила и детекторы не меняются; хост CLIProxyAPI не дорабатываем (кроме пункта 6, если его примут).

| Работа | Оценка |
|---|---|
| 1. Вынести `Turn`/кеш в отдельный пакет, отвязать от `config`/`journal`, `guard.Addon` поверх него, тесты зелёные | 2–4 |
| 2. Публичный API движка (Policy, Exchange, Stream push/finish, лимиты, кеш в Policy, история), документация, контрактные тесты | 3–5 |
| 3. Отдельный модуль или публичный пакет: решение, CI, версионирование `rules/` | 1–2 |
| 4. Плагин CLIProxyAPI в «продовом» качестве: fail-closed, recover, дедлайны, все 4 формата, история ходов, лимиты, конфиг, метрики | 5–8 |
| 5. E2E-стенд с фейковым апстримом (матрица форматов × поток × сбои × фрагментация) в CI | 2–3 |
| 6. PR в CLIProxyAPI: `stream_end`/final, N выходных чанков, fail-closed для плагина | 3–6 плюс ожидание ревью (вне нашего контроля) |
| 7. Консоль в плагине (SPA с инлайн-ассетами, API через management-маршруты, опрос) — без общего ядра портала | 4–7 |
| **Итого без портала и PR в хост** | **13–22** |
| **Итого со всем** | **20–35** |

По итогам практики сложность ниже, чем можно было ждать от «вынести движок». Технических препятствий в Go почти нет, и путь через плагин заработал за один подход. Основные затраты уходят на семантику отказов, конец потока и производительность на больших телах.

## 7. Открытые вопросы

К владельцу:
1. Как вести себя при сбое движка в плагине: всегда Terminate (fail-closed, агент получит ошибку) или настраиваемо?
2. Принимаем ли потерю удержанного хвоста при обрыве потока, или готовы вкладываться в PR к CLIProxyAPI (`stream_end`)?
3. Портал в CLIProxyAPI: допустим ли отдельный порт (свой листенер) ради живых обновлений и одинаковой консоли, или только встроенно в Management Center (опрос, один HTML)?

Аналитику движка:
4. Почему `accounting: measured` в 3–8 раз медленнее legacy при тех же лимитах? Это ожидаемо (например, точный подсчёт токенов)? Какие лимиты по умолчанию нужны для историй 1–2 MB?
5. Кеш фрагментов сейчас принадлежит `Addon`. Его время жизни и ключ (`SessionKey`, ревизия) подходят для Policy в плагине?

Аналитику интеграции и архитектору:
6. Есть ли у response-перехватчика опция не передавать `OriginalRequest`/`RequestBody`? Я не нашёл, а это две лишние копии тела на каждом ответе.
7. Passthrough-пути (claude→claude, codex websocket): там чанки сырые от апстрима, и фрагментация может дойти до плагина. Нужен стенд с claude- или codex-совместимым фейковым апстримом.

## 8. Пути к коду спайка

- `/tmp/llmguard-research/scratch-dev/llm-guard/`: копия с фасадом (`engine/engine.go`), `internal/maskcore/`, `internal/protocol/push_stream.go`; изменения в `git log -p`.
- `/tmp/llmguard-research/scratch-dev/consumer/`: внешний модуль, импортирующий фасад; `consumer-internal/`: демонстрация запрета `internal`.
- `/tmp/llmguard-research/scratch-dev/plugin/`: c-shared плагин (`abi.go`, `plugin.go`), бенчмарки `bench/bench_test.go`.
- `/tmp/llmguard-research/scratch-dev/fakeup/`: фейковый OpenAI-совместимый апстрим (обычный ответ, SSE, режим `FRAG`).
- `/tmp/llmguard-research/scratch-dev/CLIProxyAPI/`: копия снимка, сборка `bin/cliproxy`.
- `/tmp/llmguard-research/scratch-dev/run/`: `config.yaml`, `plugins/linux/amd64/llm-guard.so`, `hooks.log`, `upstream-log/`, `cpa.log`, `cpa-panic.log`, `resp-*.txt`.
- `/tmp/llmguard-research/scratch-dev/scripts/`: `e2.sh`, `e3.sh`, `f1.sh`, `f2.sh`.
- `/tmp/llmguard-research/scratch-dev/bench-*.txt`, `bench-data/`: сырые замеры и входные данные.

Побочный эффект, который я устранил: первый запуск `cliproxy -h` создал `~/.cli-proxy-api/kv.db`. Каталог удалён, дальше `oauth.auth-dir` указывал в `run/auths`.

## E5. Путь через executor (route-to-self, как у cpa-reductant)

Добавлено по запросу координатора; прежние разделы не менялись. Таймбокс — около 90 минут. Путь заработал с первого запуска.

### E5.0. Итог

- **Путь работает** (высокая). OpenAI Chat и Anthropic Messages, поток и без: апстрим получает маркеры, клиент — исходные значения (4 из 4).
- **(а) Хвост доходит** (высокая). `Finish()` на `Done` отпускает удержанное. Сценарий F2 «tail cut» теперь доходит до клиента целиком: `got=[FRAG tail cut [dlp:secr]`. В интерсепторном пути было `[FRAG tail cu]`.
- **(б) Склейка кадров не нужна** (высокая). Один `host.stream.emit` может нести несколько SSE-кадров, хост сам режет их на отдельные чанки.
- **(в) Fail-closed естественный** (высокая). Ошибка движка даёт клиенту 500 в формате клиента; апстрим получил 0 запросов, ретраев нет.
- **(г) Паника.** С `recover` в экспортируемой функции паника превращается в 500, процесс жив. Без `recover` CLIProxyAPI по-прежнему падает.
- **(д) count_tokens** тоже маршрутизируется в executor (`executor.count_tokens`). Колбэка хоста для подсчёта токенов нет, поэтому такой запрос надо либо не маршрутизировать (`request_path` виден в `model.route`), либо считать самому.
- **(е) Интерсепторы.** Во вложенном вызове наши собственные интерсепторы пропускаются, а интерсепторы других плагинов вызываются и видят **замаскированное** тело. Но на внешнем запросе все интерсепторы, включая чужие, видят **исходное** тело.
- **Новая опасная находка** (высокая). Если клиентский формат не объявлен в `executor_input_formats` (проверено на Responses), хост транслирует тело в объявленный формат и передаёт `SourceFormat=openai`, а `OriginalRequest` остаётся в формате Responses. Спайк замаскировал `OriginalRequest` как openai, ничего не нашёл, и **секрет ушёл апстриму**. Правило: либо объявлять все форматы, либо маскировать `Payload` в формате `Format`, либо не маршрутизировать то, что не объявлено.
- **Надбавка** почти как у интерсепторного пути. Плагин-эхо: +10 мс на 100 KB и +119 мс на 1.6 MB (интерсепторы: +7 и +102 мс). С маскированием: +51 мс и +600 мс (интерсепторы: +50 и +578 мс).

### E5.1. Что сделано

Файлы (в `/tmp/llmguard-research/scratch-dev/plugin/`):
- `hostcall.go` (65 строк). Трамплин на C к `host_api.call`/`free_buffer`: указатель сохраняется в `cliproxy_plugin_init`, `hostCall(method, req, out)` разбирает конверт.
- `exec.go` (239 строк):
  - `model.route` → `Handled: true, TargetKind: self`;
  - `executor.execute`: маскирование, `host.model.execute`, `Exchange.Restore`;
  - `executor.execute_stream`: маскирование, `host.model.execute_stream`, сразу ответ `{"headers": text/event-stream}`; горутина `forward`: `host.model.stream_read`, голый JSON → кадр `data: …\n\n`, `Stream.Push`, `host.stream.emit` любого объёма; на `Done` (и на `Error`) — `Finish()`, emit и `host.stream.close`;
  - `executor.count_tokens` → 501;
  - `recover` в `cliproxyPluginCall` (`abi.go`) и в горутине `forward`.
- Capabilities при `SPIKE_EXEC=1`: `model_router`, `executor`, `executor_model_scope: static`, `executor_input_formats`/`executor_output_formats: [openai, claude]`. В этом режиме интерсепторы плагина только пишут в лог. `SPIKE_NOINTERCEPT=1` убирает request/response/stream-интерсепторы совсем.
- Второй плагин-«наблюдатель» для (е): тот же .so под именем `observer.so`, конфиг `observer: true`, priority 10; только логирует. Два c-shared рантайма Go плюс хост в одном процессе работают.
- Скрипты: `scripts/start.sh` (перезапуск стенда), `e5-fail.sh`, `e5-bench.sh`; прежние `e2.sh` и `f2.sh` переиспользованы. Конфиг для (е): `run/config-observer.yaml`.

Регистрация: `SPIKE_EXEC=1 SPIKE_LEGACY=1 scripts/start.sh` → `pluginhost: plugin registered plugin_id=llm-guard …`. Auth-запись для провайдера плагина **не нужна**: `static` плюс route-to-self работает без неё.

Базовая проверка (`scripts/e2.sh`):

```
openai-nostream    upstream(upstream-001.json): secret=no marker=yes | client: secret=yes mail=yes marker_leak=no
openai-stream      upstream(upstream-002.json): secret=no marker=yes | client: secret=yes mail=yes marker_leak=no
claude-nostream    upstream(upstream-003.json): secret=no marker=yes | client: secret=yes mail=yes marker_leak=no
claude-stream      upstream(upstream-004.json): secret=no marker=yes | client: secret=yes mail=yes marker_leak=no
```

Порядок вызовов (поток openai, `run/hooks.log`):

```
-> model.route src=openai model=echo stream=true body=159B providers=[openai-compatible-fake]
-> intercept_before id=67180dc3… src=openai body=159B           # внешний запрос, тело ИСХОДНОЕ
-> intercept_after  id=67180dc3… to=openai body=159B head="…deploy with token ghp_A1b2C…"
-> executor.execute_stream model=echo format=openai src=openai orig=159B stream_id=1 cb="10"
   exec masked in 456µs found=3
   upstream stream_id=2 status=200 ct="text/event-stream"
   stream_read #0 payload=151B head="{\"choices\":[{\"delta\":{\"content\":\"\",\"role\"…"   # голый JSON
   stream_read #22 payload=0B done=true
   Done: Finish released 0B
   stream closed after 23 reads
-> stream_chunk id=67180dc3… idx=4 body=175B head="…\"content\":\"en ghp_A1b2C3d4E5…\""   # внешний поток уже восстановлен
-> complete id=67180dc3… outcome=succeeded status=200
```

`stream_read` для клиентского формата openai отдаёт голый JSON без `data:`. Спайк оборачивает его в кадр, восстанавливает и эмитит SSE. Хост не оборачивает повторно: клиент получил корректный `data: {…}`.

### E5.2. Проверки

**(а) Удержанный хвост** (`scripts/f2.sh` и tail-cut, фейковый апстрим режет поток по 7 байт, финального события нет):

```
openai: joined=[FRAG mid token ghp_A1b2…abcdef then mail ada@lab.test tail]   exact=yes
claude: exact=yes;  "FRAG ends with secret …": openai exact=yes, claude exact=yes
openai sent=[FRAG tail cut [dlp:secr] got=[FRAG tail cut [dlp:secr]
claude sent=[FRAG tail cut [dlp:secr] got=[FRAG tail cut [dlp:secr]
log:  stream_read #8 payload=0B done=true err=""
      Done: Finish released 571B head="data: {\"choices\":[{\"delta\":{\"content\":\"t [\"},…"
log:  stream_read #10 payload=0B done=true err="upstream stream closed before [DONE]"   # claude-путь: Finish вызван и на Error
```

Вывод: **закрыто** (высокая). В интерсепторном пути в той же ситуации было `got=[FRAG tail cu]` (раздел F2). Хост по-прежнему добавляет событие ошибки (`upstream stream closed before any chunk carried finish…`), но текст доходит целиком.

**(б) Склейка кадров.** `Finish` выдал 571 B из нескольких кадров одним emit. Клиент получил их отдельными SSE-событиями: jq разобрал каждое. Счётчика «склеек» в этом пути нет и не нужно. Вывод: **не нужна** (высокая). Сделать вывод из одного emit одним чанком хост может, но не обязан: внешний `stream_chunk` получил кадры по одному.

**(в) Ошибка движка** (`MODES=error scripts/e5-fail.sh`):

```
mode=error openai stream=false client: {"error":{"message":"spike: forced engine error","type":"server_error","code":"internal_server_error"}} [http=500]
mode=error openai stream=true  client: {"error":{…}} [http=500]
mode=error claude stream=false client: {"type":"error","error":{"type":"api_error","message":"spike: forced engine error"}} [http=500]
mode=error claude stream=true  client: {"type":"error",…} [http=500]
   upstream requests=0; secret in upstream: 0
   cliproxy alive
executor calls for 4 requests: 4, model.route: 4
```

Вывод: **fail-closed** (высокая). Хост сам переводит `pluginabi.Error{HTTPStatus:500}` в ошибку формата клиента и не ретраит executor. Но fail-open остаётся в двух местах. Первое: если `model.route` вернул ошибку или `Handled:false`, запрос идёт обычным путём без маскирования (`internal/pluginhost/model_router.go:48`: `if !ok || !resp.Handled { continue }`). Второе: если запрос забрал другой роутер (см. E5.3). Поэтому `intercept_before` с `Terminate` для всего, что не прошло через executor, всё равно нужен как страховка.

**(г) Паника** (тот же скрипт, `MODES=panic`):

```
# с recover (по умолчанию)
mode=panic openai stream=false client: {"error":{"message":"llm-guard plugin failure: spike: forced panic in executor",…}} [http=500]
… (все 4 случая 500)    upstream requests=0    cliproxy alive
log: RECOVERED panic in executor.execute: spike: forced panic in executor
# SPIKE_NORECOVER=1
mode=panic openai stream=false client:  [http=000]
panic: spike: forced panic in executor
goroutine 51 [running, locked to thread]: main.checkFailmode()
CLIPROXY DEAD
```

Вывод: `recover` в экспортируемой функции закрывает панику на синхронном пути (высокая). Горутины плагина (`forward`) экспорт не защищает: каждой нужен свой `recover`. Он в спайке есть, но панику внутри потока я не провоцировал (не проверено).

**(д) count_tokens:**

```
$ curl …/v1/messages/count_tokens …  → {"type":"error","error":{"type":"api_error","message":"count_tokens not implemented in spike"}} [http=501]
-> model.route src=claude … path=/v1/messages/count_tokens
-> intercept_before … ; -> intercept_after …
-> executor.count_tokens model=echo src=claude body=104B
-> complete … outcome=failed status=501
upstream requests: 0
```

Вывод: count_tokens идёт через роутер в `executor.count_tokens` (`sdk/api/handlers/handlers_execution.go:158-163`). Вложенного `host.model.count_tokens` среди колбэков хоста нет (`internal/pluginhost/host_callbacks.go:150-196`). Варианта два. Либо в `model.route` не брать путь `*/count_tokens` (метаданные содержат `request_path`) и оставить его интерсепторному пути с маскированием, как в E2. Либо считать токены в плагине. Первый проще (уверенность средняя).

**(е) Интерсепторы при вложенном выполнении** (`run/config-observer.yaml`, второй плагин `observer`, поток openai):

```
-> model.route src=openai … path=/v1/chat/completions
-> intercept_before id=f879fbe0… body=118B                     # llm-guard, внешний, тело исходное
[observer] -> intercept_before id=f879fbe0… body=118B          # чужой, внешний, тело ИСХОДНОЕ
-> intercept_after id=f879fbe0… ; [observer] -> intercept_after id=f879fbe0…
-> executor.execute_stream … orig=118B ; exec masked in 1.47ms found=1
[observer] -> intercept_before id=ee675162… body=99B           # чужой, ВЛОЖЕННЫЙ, тело замаскировано
[observer] -> intercept_after  id=ee675162… to=openai model=echo-model body=99B
[observer] -> stream_chunk id=ee675162… idx=-1 / idx=0 …       # чужой видит замаскированный ответ апстрима
-> stream_chunk id=f879fbe0… idx=-1 ; [observer] -> stream_chunk id=f879fbe0… idx=-1   # внешний поток (восстановленный)
[observer] -> complete id=ee675162… outcome=succeeded
[observer] -> complete id=f879fbe0… ; -> complete id=f879fbe0…
stream_chunk: observer 18, llm-guard 9
```

Вывод (высокая). Вложенное выполнение — отдельный запрос со своим RequestID. Наши интерсепторы на нём пропускаются (`SkipInterceptorPluginID` = вызывающий, `internal/pluginhost/host_callbacks.go:441-452`), чужие вызываются и видят замаскированное. Но на внешнем запросе чужие интерсепторы видят исходное тело и восстановленный ответ. Если чужой плагин логирует тела (аудит, трейсинг), он увидит секреты, причём на внешнем уровне и раньше нас (порядок — по priority, у нас 100, у observer 10). Это то же, что в интерсепторном пути: тела до маскирования видит любой плагин уровнем выше.

### E5.3. Замеры (сравнение с E3)

Метод тот же, что в E3: `scripts/e5-bench.sh`, тело openai chat из `bench-data/code-*.openai.json`, медиана из 6 запросов. Сырые данные: `bench-e5-e2e.txt` (с лог-интерсепторами) и `bench-e5-nointercept.txt` (только router и executor).

| Конфигурация | 100 KB | 1.6 MB | RSS после |
|---|---|---|---|
| плагины выключены (E3) | 6.3 мс | 78 мс | 84 MB |
| интерсепторы, эхо (E3) | 13.0 мс (+7) | 180 мс (+102) | 203 MB |
| интерсепторы, маскирование (E3) | 56 мс (+50) | 656 мс (+578) | 205 MB |
| executor + лог-интерсепторы, эхо | 20.8 мс (+15) | 274 мс (+196) | 229 MB |
| executor + лог-интерсепторы, маскирование | 64.8 мс (+59) | 732 мс (+654) | 222 MB |
| **только executor, эхо** | **16.3 мс (+10)** | **198 мс (+119)** | 210 MB |
| **только executor, маскирование** | **57.4 мс (+51)** | **679 мс (+600)** | 242 MB |

Вывод. Чистый executor-путь стоит на 3 мс и 17 мс больше интерсепторного. Тело и здесь пересекает ABI 3–4 раза: `model.route.Body`, `executor.*` с `OriginalRequest` и `Payload` (две копии), `host.model.execute(_stream).Body`. Чистые интерсепторы платят столько же за `intercept_before` туда и обратно, `intercept_after` и `OriginalRequest`+`RequestBody` в ответе. Держать оба набора с телами дорого: +196 мс на 1.6 MB. Интерсепторы-страховки надо объявлять с `omit_body_*`, если это совместимо с их задачей. Маскирование при этом — 85–90 % надбавки на обоих путях.

### E5.4. Ограничения пути

| Тема | Что выяснено | Доказательство | Ув. |
|---|---|---|---|
| Что объявлять | `model_router`, `executor`, `executor_model_scope: static`, `executor_input_formats` и `executor_output_formats`. Для `executor.identifier` вернуть `{"identifier": …}`. Auth-запись не нужна | регистрация и запуск E5.1 | В |
| Необъявленный формат | Хост транслирует запрос в объявленный формат. `SourceFormat` и `Format` = объявленный (`openai`), `OriginalRequest` — в исходном формате клиента (Responses), `Payload` — транслированный. Маскирование `OriginalRequest` по `SourceFormat` промахивается: **секрет ушёл апстриму** (`upstream-034.json secret=1`). Поток Responses при этом упал 500 | лог: `executor.execute model=echo format=openai src=openai orig=88B payload=119B`, `exec masked … found=0` | В |
| Правило из этого | Объявлять все поддерживаемые движком форматы. В `model.route` возвращать `Handled` только для них. Маскировать то тело, формат которого точно известен. Reductant объявляет все протоколы (`internal/adapter/cpa.go:207-223`) | — | В |
| Второй ModelRouter-плагин | Роутеры опрашиваются по priority (по убыванию, при равенстве — по id), побеждает первый `Handled` (`internal/pluginhost/snapshot.go:173-179`, `model_router.go:39-68`). Если чужой роутер выше нас и забрал запрос, наш executor не вызывается: **без интерсептора-страховки — fail-open**. Если ниже, на внешнем запросе выигрываем мы, а во вложенном выполнении (там пропускается только наш роутер, `SkipRouterPluginID`) чужой роутер получит уже замаскированный запрос | код; порядок priority подтверждён логом интерсепторов (llm-guard 100 раньше observer 10) | С (запуском с двумя роутерами не проверено) |
| Usage | Внешний репортёр executor-плагина публикует usage, только если вложенного выполнения не было (`sdk/api/handlers/handlers_stream.go:140,152,161,226`, `handlers_execution.go:287,294`; метка — `markNestedExecution`, `model_execution.go:113,151`). Значит, usage считает вложенный вызов с реальным провайдером и credential, без двойного учёта | код | С (usage-плагином не проверено) |
| Ретраи и выбор credential | Внешний executor вызывается ровно один раз (4 запроса → 4 вызова, при ошибке повтора нет). Выбор провайдера и credential, cooldown и ретраи делает вложенное выполнение через `executor.ExecuteModel` (`host_callbacks.go:414-438`) как обычный запрос. Плагин видит только итог; `ForcedProvider`/`AuthID` в `HostModelExecutionRequest` позволяют закрепить выбор | запуск (`executor calls: 28, model.route: 28, upstream: 28`) и код | С |
| Отмена и время жизни | `execute_stream` отвязывает вложенный поток от отмены запроса (`context.WithoutCancel`, `host_model_stream_callbacks.go:52`); закрытие идёт через `host.model.stream_close` и cleanup по `host_callback_id`. Плагин обязан закрывать поток в `defer` (в спайке так и сделано) | код | С |
| count_tokens, Gemini без потока, interactions | count_tokens уходит в `executor.count_tokens` без вложенного аналога (см. (д)). Остальные — по объявленным форматам; Gemini и Responses в спайке не объявлены | запуск (д), Responses | В / С |
| Наблюдаемость | На внешнем уровне `intercept_*`, `stream_chunk`, `complete` идут как обычно с внешним RequestID. Вложенный запрос — отдельный RequestID и отдельный `complete`. Связь между ними — `host_callback_id` и трейс | лог (е) | В |

### E5.5. Влияние на архитектуру плагина

- Основной путь — route-to-self executor. Он закрывает F2 (хвост) и склейку кадров без доработки CLIProxyAPI, а ошибки движка у него естественно fail-closed.
- Обязательные страховки:
  1. `intercept_before` без тела (или с телом, но дешёвый), который отвечает `Terminate` на всё, что пришло не через наш executor: чужой роутер, наш `Handled:false`, сбой `model.route`. Отличить можно по метаданным, если хост помечает маршрут (не проверено), или по отсутствию сессии.
  2. `recover` во всех экспортируемых функциях и горутинах.
  3. Объявлять все форматы, которые движок понимает, и только их маршрутизировать.
- count_tokens не маршрутизировать (по `request_path`) и маскировать интерсептором, как в E2.
- Оценка (доработка к разделу 6, «плагин в продовом качестве»): +2–3 идеальных дня на executor-путь (host-трамплин, жизненный цикл потоков, 4–5 форматов, страховки). Минус 3–6 дней PR в CLIProxyAPI, который становится необязательным для F2 и склейки (остаётся желательным для fail-closed-режима интерсепторов).

### E5.6. Не проверено

- Два ModelRouter-плагина с разными priority (по коду описано выше).
- Usage через `usage_plugin` (по коду описано выше).
- Паника внутри горутины потока (recover поставлен, но не спровоцирован).
- Websocket-путь Responses и Gemini через executor.
- Длинные реальные потоки: back-pressure `host.stream.emit` и память на 1.6 MB в потоке.

Код E5: `/tmp/llmguard-research/scratch-dev/plugin/{exec.go,hostcall.go,abi.go,plugin.go}`. Скрипты: `/tmp/llmguard-research/scratch-dev/scripts/{start.sh,e5-fail.sh,e5-bench.sh}`. Логи: `/tmp/llmguard-research/scratch-dev/run/hooks.log`, `cpa.log`. Замеры: `/tmp/llmguard-research/scratch-dev/bench-e5-*.txt`.
