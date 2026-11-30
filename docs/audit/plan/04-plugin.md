# План исправлений аудита: плагин CLIProxyAPI (`plugins/cliproxy`)

> Источник: [docs/audit/04-cliproxy-plugin.md](../04-cliproxy-plugin.md), ревизия аудита `55c3157` (`v0.1.0`).
> Каждая находка проверена по коду ветки `andreeyka/app-audit` (`9c44083`). `SEC-PLG-01` дополнительно сверена со стендом CPA v8.1.8 `dbe641f` (`/home/user/llmguard-research/CLIProxyAPI`).
> Потоки: `PL-1` … `PL-5`. Исполнитель: Codex, по одному агенту на поток, у каждого свой worktree.

## §1 Сводка

### Вердикты

| ID | вердикт | приоритет | поток | суть |
|---|---|---|---|---|
| `SEC-PLG-01` | CONFIRMED, важность снижена | P1 (было P0) | PL-1 | На стоковом CPA `route_conflict` закрывает только запросы с `Authorization`: запросы с `X-Management-Key` и resource-маршруты продолжают обслуживаться. Самопроверка смотрит 1 management- и 1 resource-маршрут. Чужой плагин реально может занять management-маршрут (у CPA плоское пространство `/v0/management`). Resource-маршруты CPA изолирует по ID плагина |
| `REL-PLG-02` | CONFIRMED | P1 (было P0) | PL-2 | Вызов `defer guarded(func(){})` в `retire` ничего не перехватывает. У горутины retire в `register` и у `table.finalize` нет `recover` верхнего уровня. Паника в c-shared роняет CPA |
| `REL-PLG-03` | CONFIRMED | P2 | PL-3 | При ошибке `configurePortal` контекст `pctx` уже отменён к моменту `replacePortal(pctx)`, поэтому старый портал сразу получает `ForceClose()` вместо штатного дренажа |
| `REL-PLG-04` | CONFIRMED | P2 | PL-2 | `interceptAfter` берёт запись через `table.get` и не держит ссылку, поэтому `BindAttempt` и `serveCredential` могут выполняться параллельно с `Exchange.Finish` или после него |
| `SEC-PLG-05` | CONFIRMED, исправление изменено | P2 | PL-4 (ключи), PL-3 (TLS) | `data_dir/keys` не проверяется на `0700`. Между `Stat` и `ReadFile` есть окно (TOCTOU), симлинки не отсекаются. Ветка `ErrExist` читает ключ без проверок. `tls_key` читается дважды и без проверки прав |
| `BUG-PLG-06` | PARTIAL | P2 | PL-3 | Подтверждено: портал не проходит предвалидацию, и битый `portal.*` при reconfigure сносит рабочий портал; `journal.ttl < 0` не валидируется; `rules.layers[].path` допускает абсолютный путь вопреки документации. Отклонено: побег через симлинк для `history.path`, `journal.dir` и `journal.key_dir` |
| `LOW-PLG-07` | PARTIAL | P3 | PL-5 | Подтверждено: проверка `host` и `abi_version`; `request==nil && len>0` даёт обработчику пустой запрос; `rc!=0` теряется, если ответ — `{"ok":true}`; гонка `g_host` возможна только при повторном init. Отклонено: перенос `C.GoString`, потолок 64 MiB |
| `LOW-PLG-08` | CONFIRMED | P3 | PL-5 | `$HERE` без экранирования внутри `-ldflags`; относительный `OUT` разрешается после `cd`; у `e2e.sh` нет `trap`, а `stop()` при пустом `STAND` обратится к `/run` |

Итого: CONFIRMED — 6, PARTIAL — 2, NOT-A-BUG — 0, DUPLICATE — 0. Отклонённые под-дефекты перечислены в §3.

### Потоки

| поток | ID | модуль(и) | владение файлами | зависит от | размер | тяжёлые тесты | риск фильтра |
|---|---|---|---|---|---|---|---|
| PL-1 | SEC-PLG-01 | plugins/cliproxy | `internal/guard/portal_check.go`, `portal.go` (только `(*portalMount).handle` и новый хелпер), `portal_registered.go`, `portal_test.go`, `docs/plugins/cliproxy.md` (раздел «Портал L, M и S») | — | M | нет (по желанию — e2e `management`, см. бриф) | нет |
| PL-2 | REL-PLG-02, REL-PLG-04 | plugins/cliproxy | новый `internal/guard/spawn.go`; `table.go`, `bounded.go`, `events.go`, `engine.go`, `stream.go`, `request.go` (`interceptAfter`), `plugin.go` (`retire`, горутина retire в `register`, `startReaper`); `internal/history/history.go` (только горутина `Run`); новые тесты | — | M | нет | нет |
| PL-3 | BUG-PLG-06, REL-PLG-03, SEC-PLG-05 (TLS) | plugins/cliproxy | `internal/guard/config.go`, `plugin.go` (`register`, `build`), `portal.go` (`configurePortal`, `replacePortal`), новый `internal/guard/portal_plan.go`, тесты конфигурации и портала, `docs/plugins/cliproxy.md` (конфигурация, «Миграция») | PL-1, PL-2, PL-4 (мерж-порядок и `keyfile`) | L | нет | нет |
| PL-4 | SEC-PLG-05 (ключи) | plugins/cliproxy | новый `internal/keyfile/`; `internal/guard/keys.go`; `internal/history/history.go` (`fileKeys`, `createKey`, `syncDir`); тесты; `docs/plugins/cliproxy.md` (абзац о ключах и «Миграция») | — | S | нет | нет |
| PL-5 | LOW-PLG-07, LOW-PLG-08 | plugins/cliproxy | `main.go`, новый `abi_boundary.go` (корень плагина) и `main_test.go`, `internal/abi/host.go`, `internal/abi/abi_test.go`, `scripts/build.sh`, `scripts/e2e.sh` | — | M | да: одна c-shared сборка `build.sh` (cgo); по желанию `e2e.sh selftest` | нет |

### Порядок и параллельность

- **Волна 1 (P1):** PL-1 и PL-2 идут параллельно, их файлы не пересекаются. PL-4 (P2, S) и PL-5 (P3) от них не зависят и могут идти одновременно с ними.
- **Волна 2:** PL-3 стартует после мержа PL-1, PL-2 и PL-4. Он правит соседние с PL-2 строки `plugin.go:205-247` и `portal.go` рядом с PL-1, а для `tls_key` использует `keyfile` из PL-4.
- Одновременно в подсистеме идут не больше 4 потоков (PL-1, PL-2, PL-4, PL-5). Из-за ресурсов машины разумно 2–3. Сборку c-shared из PL-5 запускать только когда остальные потоки не гоняют `go`. Порядок мержа в интеграционную ветку: PL-2 → PL-1 → PL-4 → PL-5 → PL-3.

## §2 Межмодульные изменения

**Публичный API.** Все потоки меняют только `internal/*` и `package main` плагина. Экспортируемый API модуля `plugins/cliproxy` и C ABI не меняются: `cliproxy_plugin_init` остаётся единственным экспортом, `exports.map` не трогаем. Вызывающих в других модулях нет.

**Что плагину нужно от `console` (параллельный план `SEC-CON-01` и соседних).**

- Плагин вызывает журнал консоли только в `plugins/cliproxy/internal/journal/journal.go:54`: `console.Open(dir, spec.Config.TTL, time.Now, console.FileKeys{Dir: keyDir, Epoch: epoch})`. Затем идут `SetDurable`, `NewWriter`, `NewSink`, `Store()`, а портал использует `Store()` (`portal.go:181-187`: `DiskBytes`, `MaintenanceError`, analytics).
- Если `SEC-CON-01` меняет сигнатуру `journal.Open`, `FileKeys` или добавляет новый обязательный провайдер ключа (`FingerprintKeyProvider` и файл `journal-fingerprint.key` рядом с `journal-<epoch>.key`), правку вызова в `plugins/cliproxy/internal/journal/journal.go` делает **тот же консольный поток**. Это 1–5 строк, `go.work` собирает модули вместе. Мои потоки этот файл не трогают.
- Требования плагина к новой версии:
  1. `FileKeys{Dir, Epoch}` должен оставаться самодостаточным: новые ключи создаются в том же `Dir`. Плагин передаёт `data_dir/keys/journal` по умолчанию. PL-4 требует `0700` на `data_dir/keys`, консоль требует `0700` на `keys/journal`, и эти требования совместимы.
  2. Миграция существующего `journal.db` (перенос `value_salt`) должна выполняться внутри `Open` и укладываться в `limits.drain_timeout`. Иначе её надо вынести в `journal-maintain`. Плагин открывает журнал в `applyJournal` при `register`/`reconfigure` на RPC-потоке CPA.
  3. Ошибки `Open` должны оставаться обычными `error`: плагин превращает их в состояние `journal` в статусе.
- **Порядок.** Консольный поток с правкой `journal.Open` может идти в любой момент относительно PL-1…PL-5: файлы не пересекаются. Если консоль меняет `console/journal/keys.go` (`checkKeyDirectory`), PL-4 этот код не переиспользует, у него свой `internal/keyfile`. Это сделано сознательно, чтобы не зависеть от консольных правок.
- **Релиз.** Если консоль меняет API, при выпуске `plugins/cliproxy/go.mod` должен требовать новую версию `console` (`docs/release.md`, порядок тегов engine → console → plugin). Это забота релизного шага, а не потоков.

**Ломающие изменения для пользователя.** Каждое изменение записывается в `docs/plugins/cliproxy.md`, раздел «Миграция», в новый подраздел «Аудит v0.1.0». Корневой `MIGRATION.md` описывает прокси и общий переход, туда добавляется одна строка-ссылка.

| поток | изменение |
|---|---|
| PL-1 | На стоковом CPA `route_conflict` теперь закрывает и resource-маршруты M/S (`503`), и management-запросы с любым способом аутентификации. Самопроверка проверяет все маршруты: один конфликтный маршрут закрывает портал |
| PL-3 | Невалидный `portal.*` при reconfigure отклоняется (`reconfigure_rejected:portal_invalid`): работают прежний runtime и прежний портал. `journal.ttl < 0` и отрицательные `history.*` дают ошибку конфигурации. `rules.layers[].path` принимает только путь относительно `data_dir` без выхода наружу, в том числе через симлинк. `portal.tls_key` с правами группы на запись или с любыми правами для остальных (`perm & 0o027 != 0`) отвергается (см. §5 В1) |
| PL-4 | Каталог `data_dir/keys` должен быть настоящим каталогом с правами не шире `0700`. Ключ-симлинк и ключ не обычного типа отвергаются |
| PL-5 | `scripts/build.sh ./x.so` пишет относительно текущего каталога вызывающего (раньше — относительно `plugins/cliproxy`) |

## §3 Отклонённые и частичные находки

**SEC-PLG-01: что изменено относительно аудита.**
- *Важность.* Каждый management-запрос, дошедший до `m.handle`, CPA уже аутентифицировал: `Middleware` (`internal/api/handlers/management/handler.go:347-385`) принимает `Authorization` (Bearer или голый ключ) либо `X-Management-Key` и без ключа отвечает 401. Значит, «обход» обходит политику закрытия при конфликте, а не аутентификацию. Конфликт создаёт только другой плагин, установленный администратором. Это нарушение целостности маршрутов, а не внешняя атака. Поэтому High/P0 → Medium/P1.
- *Resource-маршруты.* `normalizeResourceRoute` (`internal/pluginhost/management.go:190-226`) строит полный путь как `/v0/resource/plugins/<id>/…` по ID регистрирующего плагина, а ID уникальны (`host.go:869-885`, отображение по ID). Чужой плагин не может занять `/v0/resource/plugins/llm-guard/*`. Конфликтовать могут только management-маршруты: `normalizeManagementRoute` (`management.go:121-155`) не включает ID в путь, и плагин с более высоким приоритетом выигрывает (`management.go:74-77`). Проверку всех resource-маршрутов оставляем ради единообразия («проверен каждый зарегистрированный маршрут»), но это не закрытие уязвимости.
- *«Запрос без `Authorization` и без `X-Management-Key` → 503».* Через CPA такой запрос до плагина не доходит. Ветку оставляем как защитную, но тест на неё — модульный, без CPA.
- *Параллельный пул проб* (8 горутин, `sync.WaitGroup`) отклонён. Пробы идут последовательно через один keep-alive `http.Transport`: на loopback это миллисекунды. Общий таймаут поднимаем до 15 с, чтобы ~45 проб к удалённому HTTPS `management_origin` укладывались в бюджет. Так PL-1 не создаёт горутин и не зависит от хелпера PL-2.
- *`routeStatus` при `checked && len(checks)==0`.* Реального пути в это состояние нет: при `adapter != nil` всегда есть зарегистрированные маршруты. Единая функция вердикта (бриф PL-1) всё равно трактует пустой набор после проверки как конфликт. Отдельной правки не требуется.

**REL-PLG-02.** Принято. Россыпь `defer recover()` по каждой горутине из аудита заменена одним хелпером `spawn` и AST-тестом, который запрещает голый `go` в `internal/guard` и `internal/history`. Так правка закрывает весь класс, а не перечисленные места. Пункт «удалять `rt` из `p.retired` при панике» — гигиена: `busy()` считает `active()`, и `quiesce` на мёртвом `rt` не зависнет. Делаем через `defer`, без отдельной ветки.

**REL-PLG-03.** Принято с упрощением. Для дренажа нужен отдельный контекст `context.WithTimeout(context.WithoutCancel(ctx), DrainTimeout)`. `replacePortal` всегда обнуляет `p.portal`.

**REL-PLG-04.** Принято: `table.retain` по образцу `claim`, но без смены владельца. `tryHold` вводим как утверждение инварианта: `entryOp` требует, чтобы вызывающий уже держал ссылку.

**SEC-PLG-05: исправление изменено.**
- `keyfile` — внутренний пакет плагина. Код `console/journal/keys.go` не переиспользуем: он неэкспортируемый, и его параллельно меняет консольный план.
- Для `tls_key` аудит требовал `0600` (`perm & 0o077`). Это ломает распространённую схему `0640 root:ssl-cert`. По умолчанию отвергаем права группы на запись и любые права для остальных (`perm & 0o027`), см. §5 В1. Симлинки для TLS-файлов разрешены (certbot, Kubernetes Secrets): проверяется конечный файл через `fstat` открытого дескриптора.
- Двойное чтение TLS устраняется в PL-3: материал читается один раз в `planPortal` и передаётся в `tls.X509KeyPair`.

**BUG-PLG-06: частично.**
- `journal.ttl < 0` подтверждён, но последствия мягче, чем в аудите: `console/journal/store.go:58` отвергает `ttl <= 0`, и журнал не открывается (fail-closed). Дефект в том, что ошибка всплывает поздно, после принятия runtime. Чиним в `validate`.
- Побег через симлинк для `history.path`, `journal.dir` и `journal.key_dir` — **NOT-A-BUG**. Для них документация явно разрешает абсолютный путь вне `data_dir` (`docs/plugins/cliproxy.md:250,259-260`). Владелец `data_dir` — оператор, и симлинк не даёт ничего сверх того, что даёт сама конфигурация. Правка `realPath` для `c.resolve` отклонена.
- Для `rules.layers[].path` правка принимается, чтобы код соответствовал документации (`docs/plugins/cliproxy.md:237`: «выход за его пределы запрещён»). Чтение идёт через `os.Root`, и это проще лексической проверки.
- Огромный `validatePortal` из аудита, который повторяет проверки `console/portal`, отклонён как дублирование. Вместо него `planPortal` — чистая функция подготовки портала. Её вызывают до принятия runtime, и она валидирует конфигурацию теми же конструкторами `portal.NewBroker` и `portal.New`, что и боевой путь (см. бриф PL-3).

**LOW-PLG-07: частично.**
- П.1, гонка `g_host`: CPA вызывает init один раз на загрузку, проба init идёт в дочернем процессе (`loader_unix.go:96-107,380-396`). Гонка возможна только при повторной загрузке того же образа. Решение проще мьютекса из аудита: убрать C-глобалы и передавать копию `cliproxy_host_api` по значению из Go-транспорта, который ставится атомарно (`Plugin.SetHost` уже хранит транспорт в `atomic.Pointer`).
- П.3, `C.GoString` до `recover`: **NOT-A-BUG**. `GoString` на валидном C-указателе не паникует, а на невалидном получается fatal fault, который `recover` не ловит. Перестановка безвредна, но ничего не даёт. Делаем её попутно, без теста.
- П.5, потолок 64 MiB: **NOT-A-BUG**. Размер буфера выбирает хост, и хост уже держит его в памяти. Тело ограничивает бюджет движка (`limits.budget.max_body_bytes`), который оператор может поднять. Фиксированная константа 64 MiB молча отказывала бы корректным запросам при `max_body_bytes > ~45 MiB`. Оставляем `math.MaxInt32`, ограничение типа `C.int`.
- П.4 подтверждён: `dispatch.go:70` пропускает `Unmarshal` при пустом `raw`, и обработчик получает нулевой запрос. Для `intercept_before` это fail-open при нарушении контракта хостом.

**LOW-PLG-08.** Принято. Относительный `exports.map` после `cd "$HERE"` надо проверить реальной сборкой; запасной вариант дан в брифе.

## §4 Брифы потоков

Общее для всех брифов:

- Рабочий каталог — свой worktree. Перед **каждой** командой `go` выполнять `source /home/user/llmguard-research/env-audit.sh <имя-worktree>`. Это задаёт `GOFLAGS=-p=1`, общий `GOCACHE` и `GOTMPDIR` на диске.
- Одновременно — не больше одной команды `go`. Не запускать `go test ./...` по модулю целиком с `-race`, `go clean -modcache` и удаление `GOCACHE` запрещены. Тяжёлые файлы не класть в `/tmp`.
- Без сети: никаких push, PR и внешних хостов. Модули берутся из общего кэша. Если чего-то нет, остановиться и сообщить, ничего не скачивать.
- Код, комментарии и сообщения коммитов — на английском. Коммит: `git -c user.name='Andreeyka' -c user.email='3373442+andreeyka@users.noreply.github.com' commit`.
- Модуль `plugins/cliproxy` собирается с `CGO_ENABLED=1` (SQLite журнала и истории). Пакеты `internal/guard`, `internal/history`, `internal/abi` и `internal/keyfile` тестируются обычным `go test`. Сборку `.so` выполнять только через `scripts/build.sh`, если её явно требует бриф.
- Инварианты из `docs/audit/04-cliproxy-plugin.md` («Общие инварианты»): плагин остаётся совместимым со стоковым и патченным CPA v8.1.8, `cliproxy_plugin_init` — единственный экспорт, сбои ведут к fail-closed, документация актуализируется.

---

## Поток PL-1: Самопроверка маршрутов портала на стоковом CPA

**Цель.** Устранить [SEC-PLG-01](../04-cliproxy-plugin.md#sec-plg-01). Один вердикт о маршрутах управляет всеми запросами к порталу. Самопроверка проверяет каждый зарегистрированный маршрут и запускается при любом способе аутентификации CPA.

**Сознательно НЕ делаем:**

- параллельный пул проб: пробы идут последовательно на одном keep-alive транспорте;
- изменения в CPA и в патчах `0008`/`0009`;
- новых горутин: поток PL-2 вводит AST-тест, который запрещает голый `go`.

Контекст проверки (§3): resource-маршруты CPA изолирует по ID плагина, а management-маршруты лежат в общем пространстве. Поэтому реальный конфликт возможен на любом management-маршруте, а не только на `capabilities`.

**Владение:**

- `plugins/cliproxy/internal/guard/portal_check.go`;
- `portal.go` — только `(*portalMount).handle` (сейчас строки 331-402);
- `portal_registered.go` — при необходимости, чтобы использовать общий вердикт;
- `portal_test.go`;
- `docs/plugins/cliproxy.md`, раздел «Портал L, M и S».

**Только чтение:** `management.go` (статус, `managementHandle`), `console/portal/*`, `/home/user/llmguard-research/CLIProxyAPI/internal/pluginhost/management.go` и `internal/api/handlers/management/handler.go` (как CPA аутентифицирует и маршрутизирует).

**Дизайн.**

1. **Один вердикт.** Ввести в `portal_check.go` функцию, которая вычисляет состояние маршрутов. Вызывать её под `m.checkMu`:
   ```go
   type routeVerdict uint8
   const (
       routesPending  routeVerdict = iota // stock CPA, self-check not finished
       routesAccepted                     // host confirmed or self-checked, all accepted
       routesRejected                     // any non-accepted outcome after confirmation/check
   )
   // verdictLocked must be called with m.checkMu held.
   func (m *portalMount) verdictLocked() routeVerdict {
       if !m.confirmed && !m.checked {
           return routesPending
       }
       if len(m.checks) == 0 {
           return routesRejected
       }
       for _, v := range m.checks {
           if v != "accepted" {
               return routesRejected
           }
       }
       return routesAccepted
   }
   ```
   Через неё выразить `routeStatus` (fault: `route_check_pending` / `route_conflict` / `""`) и ветвление в `handle`. Логика «отклонено» не должна дублироваться.

2. **`handle`.** Порядок проверок после `enter()`:
   - `isProbe := subtle.ConstantTimeCompare([]byte(r.Headers.Get("X-LLMGuard-Route-Probe")), []byte(m.probe)) == 1`.
   - Если `isProbe && !resource`, сразу вернуть 204 с эхом, как сейчас.
   - Если `isProbe && resource`, отрендерить ресурс, не трогая `checkMu`. **Инвариант:** probe-запросы никогда не берут `m.checkMu`, потому что `checkRoutes` держит его всё время проб, и пробы возвращаются в `handle` через CPA. Нарушение даёт взаимоблокировку.
   - Иначе вычислить вердикт под `checkMu`:
     - `routesRejected` → `503 {"error":"portal route registration rejected"}` для **любого** маршрута: management, resource и `portal-s`.
     - `routesPending && !resource` → взять учётные данные запроса через `probeCredential(r.Headers)` (ниже). Если их нет, вернуть `503 {"error":"portal route verification pending"}`. Иначе вызвать `m.checkRoutes(ctx, cred)` и при ошибке вернуть `503 "portal route verification failed"`.
     - `routesPending && resource` → обслужить. Страница M должна открываться до первого management-запроса, иначе администратор не сможет ввести ключ. Брокер S до успешной проверки выключен (`SetEnabled(true)` вызывается только после успеха).
     - `routesAccepted` → обслужить.

3. **Учётные данные пробы.** Повторяют порядок CPA `Middleware`: сначала `Authorization`, потом `X-Management-Key`. Заголовок передаётся как есть, в той же форме:
   ```go
   type probeCredential struct{ header, value string } // never stored, logged or sent off m.checkOrigin
   func probeCredentialFrom(h http.Header) (probeCredential, bool) {
       for _, name := range []string{"Authorization", "X-Management-Key"} {
           if v := h.Get(name); v != "" {
               return probeCredential{name, v}, true
           }
       }
       return probeCredential{}, false
   }
   ```
   Сигнатура меняется на `checkRoutes(parent context.Context, cred probeCredential) error`.

4. **`checkRoutes` проверяет всё.**
   - Убрать обрезку `management[:min(1,…)]`, `resources[:min(1,…)]` и поиск `capabilities`.
   - Список проб строится из **того же источника, что и регистрация**: `routes, resources := m.registration()`. Management-ключ — `r.Method + " /v0/management" + r.Path`, как в `managementRegistered`; resource-ключ — `"GET " + r.Path`, включая `portal-s` при `m.broker != nil`. Так набор проверяемых ключей совпадает с набором в `managementRegistered`.
   - Пробы идут последовательно на одном `http.Client`:
     - `Transport: &http.Transport{Proxy: nil, MaxIdleConnsPerHost: 2}`;
     - `CheckRedirect` запрещает редиректы, как сейчас.
   - Общий таймаут — константа `routeCheckTimeout = 15 * time.Second`.
   - Каждая management-проба ставит `req.Header.Set(cred.header, cred.value)` и `X-LLMGuard-Route-Probe`. Ответ принимается, если пришёл 204 и эхо заголовка совпало (`subtle.ConstantTimeCompare`).
   - Resource-проба сравнивает тело с `m.adapter.Resource` или `scopedPortalHelp`, как сейчас.
   - Результаты складываются в локальную карту и записываются в `m.checks` одним присваиванием в конце.
   - Семантику `transient`/`permanent`, `retryAt` с backoff и `broker.SetEnabled` не менять.
   - Обновить комментарий над функцией.

**Регрессионные тесты** (`internal/guard/portal_test.go`, двойник CPA — `httptest.Server`, который пересылает в `p.managementHandle`, как в `TestPortalStockSelfCheck`). Каждый тест до исправления падает:

- `TestPortalStockSelfCheckCoversEveryRoute` — таблица из трёх случаев: management-маршрут не первым (`PUT …/rule-actions` отвечает 409), последний resource-ассет (тело отличается на 1 байт), `portal-s`. В каждом случае `Status().PortalFault == "route_conflict"`, management- и resource-запросы получают 503, `broker` выключен. Дополнительно проверить, что число проб равно `len(routes)+len(resources)`.
- `TestPortalStockSelfCheckWithManagementKeyHeader` — первый management-запрос содержит только `X-Management-Key: admin`. Двойник CPA проверяет, что пробы пришли с тем же заголовком и без `Authorization`. При конфликте повторный запрос с `X-Management-Key` получает 503.
- `TestPortalRouteConflictClosesResources` — после `route_conflict`, полученного самопроверкой, `GET …/console/index.html` и `…/portal-s` отвечают 503. До проверки, в состоянии `pending`, `index.html` отвечает 200.
- `TestPortalPendingWithoutCredentialRefused` — модульный тест, вызывает `m.handle` напрямую: management-запрос без обоих заголовков в состоянии `pending` → 503, `checkRoutes` не вызывается.
- `TestPortalSelfCheckConcurrentRequests` — под `-race`: параллельные `handle` (management и resource) во время медленной самопроверки. Взаимоблокировок нет: тест завершается за таймаут, гонок нет.
- Обновить `TestPortalStockSelfCheck`: заменить ожидание `requests != 2` на число зарегистрированных маршрутов. Если `TestPortalRegistrationAndLifecycle` и `TestPortalRuleWritesPublishAndAudit` вызывают `handle` без подтверждения, подтвердить регистрацию через `managementRegistered`, как в `TestPortalRegistrationAcknowledgement`.

**Документация.** В `docs/plugins/cliproxy.md`, раздел «Портал L, M и S», описать:

- самопроверку запускает первый management-запрос, аутентифицированный CPA любым способом (`Authorization` или `X-Management-Key`), и ключ уходит пробе в том же заголовке;
- проверяются все зарегистрированные маршруты;
- `route_conflict` закрывает и management-, и resource-маршруты (M и S);
- общий таймаут — 15 с.

Добавить строку в «Миграция → Аудит v0.1.0».

**Проверка:**
```sh
source /home/user/llmguard-research/env-audit.sh <worktree>
cd plugins/cliproxy
go vet ./internal/guard/
go test -race -count=1 ./internal/guard/ -run 'TestPortal|TestSafeProbeOrigin'
go test -count=1 ./internal/guard/
```
Тяжёлый, необязательный и только с разрешения координатора: e2e-сценарии `management` и `mutating` на стоковом CPA (см. PL-5, «Как прогнать стенд без сети»): `SCENARIOS="management mutating" …/e2e.sh`.

**Критерии приёмки:**

- все тесты выше зелёные под `-race`;
- `grep -n 'min(1' internal/guard/portal_check.go` ничего не находит;
- `routeStatus`, `handle` и `Status` используют одну функцию вердикта;
- probe-запросы не берут `checkMu`.

**Риски:**

- Таймаут 15 с держит `checkMu`, и параллельные запросы к порталу ждут только во время первой проверки. Это приемлемо.
- e2e-сценарий `management` ожидает `self_checked`, а проверка всех маршрутов может вскрыть реальное расхождение тела ассета. Если так, это настоящий дефект, о котором надо сообщить.

---

## Поток PL-2: Паники в фоновых горутинах и ссылка на обмен в `interceptAfter`

**Цель.**

- [REL-PLG-02](../04-cliproxy-plugin.md#rel-plg-02): ни одна горутина плагина не может уронить CPA.
- [REL-PLG-04](../04-cliproxy-plugin.md#rel-plg-04): ни один вызов `Exchange.*` не выполняется параллельно с `Exchange.Finish` или после него.

Обе правки касаются `table.go` и `bounded.go`, поэтому они в одном потоке.

**Сознательно НЕ делаем:** отдельный `defer recover()` в каждой горутине, как предлагает аудит. Вместо этого один хелпер и тест, который запрещает обходить его.

**Владение:**

- новый `plugins/cliproxy/internal/guard/spawn.go`;
- `table.go`, `bounded.go`, `events.go`, `engine.go`, `stream.go`;
- `request.go` — только `interceptAfter`;
- `plugin.go` — только `retire`, горутина retire в `register` (сейчас строки 236-247) и `startReaper`; строки 205-235 **не трогать**, ими владеет PL-3;
- `plugins/cliproxy/internal/history/history.go` — только горутина `s.Run` (строки 94-100);
- новые тесты `internal/guard/spawn_test.go`, `internal/guard/table_test.go` (или дополнение существующих).

**Только чтение:** `counters.go`, `executor.go`, `fallback.go`, `credential.go`, `doubles_test.go`.

**Дизайн REL-PLG-02.**

1. Хелпер, который должен использовать каждый фоновый запуск:
   ```go
   // spawn runs fn on a new goroutine. A panic is recovered and counted as
   // panic:<name>: in a c-shared library any unrecovered panic kills CPA.
   // It is the only allowed "go" statement in this package (TestNoBareGoStatements).
   func spawn(onPanic func(string), name string, fn func()) {
       go func() {
           defer func() {
               if recover() != nil && onPanic != nil {
                   guarded(func() { onPanic(name) })
               }
           }()
           fn()
       }()
   }
   ```
   Для `internal/history` завести аналогичный неэкспортируемый хелпер (без счётчика) или перенести хелпер в маленький общий внутренний пакет `internal/safego`. Выбор за исполнителем: внутренний пакет предпочтительнее, если он не создаёт цикл импорта.

2. Заменить все `go func` и `go f.run()`, сейчас это:
   - `bounded.go:51`;
   - `engine.go:126,287,291,296`;
   - `stream.go:85`;
   - `table.go:235`;
   - `plugin.go:238,513`;
   - `events.go:164`;
   - `history/history.go:96`.

   Счётчик — `p.counters.inc`. Где `*Plugin` недоступен (`table`, `bounded`, `newMemoryStore`), передать `onPanic` через поле структуры (`table.onPanic`, заполняется в `New`) или `nil`.

   **Инвариант:** `recover` хелпера — самый внешний defer горутины. Поэтому порядок остальных `defer` внутри `fn` (`release`, `cancel`, `closeNested`, `timings.observe`) сохраняется: при панике они отрабатывают, и только потом паника перехватывается.

3. `retire`: удалить `defer guarded(func(){})`. Удаление `rt` из `p.retired` сделать через `defer`, чтобы оно выполнялось и при панике. Горутину в `register` запускать через `spawn(p.counters.inc, "retire", …)`. Если `previousPortal.idle == nil`, пропускать ожидание.

4. Над `guarded` добавить комментарий: `// Never "defer guarded(...)": recover only works directly in the deferred function.`

5. `table.finalize`: запуск через `spawn(t.onPanic, "finalize", …)`. Внутри `defer e.rt.release()` остаётся первым defer тела, поэтому слот освобождается и при панике в `t.cleanup()` или `e.ctx()`.

**Дизайн REL-PLG-04.**

1. `table.retain(k) *entry` — найти запись и под `e.mu` взять ссылку, только если `!e.done && e.delivery == nil`. Порядок блокировок как в `claim`: `t.mu` → отпустить → `e.mu`. Владельца не менять.
2. `interceptAfter`: `e := p.table.retain(key)`. При `nil` вернуть пустой ответ, как сейчас. Затем `defer p.table.release(e)`. `serveCredential` и `entryOp` выполняются под этой ссылкой.
3. `entry.hold()` → `tryHold() bool`: возвращает `false`, если `e.done`. `entryOp` при `false` не запускает работу и возвращает `(zero, boundedTimeout)`. Добавить комментарий: «caller must already own a reference; false means a caller broke that rule». Пока ссылка удерживается, `finalizable()` не может выставить `done`, поэтому на корректных путях `false` невозможен.
4. Комментарий у `table.get`: «only for table methods; RPC handlers use claim/retain». После правки ни один RPC-обработчик не вызывает `p.table.get`.

**Регрессионные тесты:**

- `TestNoBareGoStatements` (`spawn_test.go`) разбирает через `go/parser` все не-тестовые `.go` в `internal/guard` и `internal/history` и падает на любом `*ast.GoStmt` вне функции `spawn` (и вне хелпера `internal/safego`, если он создан). Сейчас тест падает на 11 местах.
- `TestRetireRecoversPanic`: `retire` с подменённым `rt`, у которого `close` паникует (через двойник движка из `doubles_test.go`, если есть паникующий `Close`, иначе через `runtime` с закрывающей функцией, которая паникует). Процесс жив, `counters` содержит `panic:retire`, `p.retired` пуст.
- `TestFinalizeRecoversAnnotatePanic`: `Options.Annotate` паникует при втором вызове, то есть в `finalize`. Тестовый процесс не падает, `rt.active()` возвращается к 0, `quiesce` успешно завершается, `panic:finalize == 1`.
- `TestInterceptAfterNeverOverlapsFinish`: 300 итераций. После `interceptBefore` параллельно идут `interceptAfter` (с `execution_attempt`) и `requestComplete`. Двойник `Exchange` с `atomic.Int32` (операций в полёте) и `atomic.Bool` (`finished`) помечает ошибку, если `BindAttempt` начался при `finished` или во время `Finish`. Запуск под `-race -count=3`.
- `TestInterceptAfterBindHoldsFinish`: `BindAttempt` блокируется дольше `mask_timeout`, и в это время приходит `requestComplete`. `Finish` не вызывается, пока `BindAttempt` не вернётся, и вызывается ровно один раз.

**Документация.** Строка в таблице отказов `docs/plugins/cliproxy.md` (строка про `panic`) уже обещает это поведение, править не нужно. Добавить одно предложение: «все фоновые горутины запускаются через единый хелпер; паника считается `panic:<name>`». `MIGRATION.md` не меняется: ломающих изменений нет.

**Проверка:**
```sh
source /home/user/llmguard-research/env-audit.sh <worktree>
cd plugins/cliproxy
go vet ./internal/guard/ ./internal/history/
go test -race -count=1 ./internal/guard/ -run 'TestNoBareGoStatements|TestRetire|TestFinalize|TestInterceptAfter|TestCredential|TestStream'
go test -race -count=3 ./internal/guard/ -run 'TestInterceptAfter'
go test -count=1 ./internal/guard/ ./internal/history/
```

**Критерии приёмки:**

- `grep -rn 'defer guarded' plugins/cliproxy` ничего не находит;
- `TestNoBareGoStatements` зелёный;
- все тесты пакета зелёные, изменённые — под `-race`;
- `p.table.get` вызывается только из методов `table`.

**Риски.** Тест на гонку вероятностный: допускается ложное «прошло» до исправления. Детектор на атомиках должен ловить пересечение детерминированно, если в двойнике есть пауза в `Finish`.

---

## Поток PL-3: Предварительная подготовка портала, валидация конфигурации, дренаж при ошибке

**Цель:**

- [BUG-PLG-06](../04-cliproxy-plugin.md#bug-plg-06): некорректная конфигурация (`portal.*`, `journal.ttl`, `history.*`, `rules.layers[].path`) отклоняется до замены runtime.
- [REL-PLG-03](../04-cliproxy-plugin.md#rel-plg-03): при ошибке после принятия старый портал закрывается штатным дренажом.
- [SEC-PLG-05](../04-cliproxy-plugin.md#sec-plg-05), часть 4: `tls_cert` и `tls_key` читаются один раз, права `tls_key` проверяются.

**Стартовать после мержа PL-1, PL-2 и PL-4** (соседние строки `plugin.go` и `portal.go`; хелпер `keyfile`).

**Сознательно НЕ делаем:**

- `realPath` для `history.path`, `journal.dir` и `journal.key_dir`: им по документации разрешены абсолютные пути (§3);
- отдельный `validatePortal`, повторяющий проверки `console/portal`.

**Владение:**

- `plugins/cliproxy/internal/guard/config.go`;
- `plugin.go` — `register` (строки 205-235 и вычисление `accepted`) и `build`;
- `portal.go` — `configurePortal` и `replacePortal`;
- новый `internal/guard/portal_plan.go`;
- тесты `config` и `portal` (новый `portal_plan_test.go`, дополнения в `guard_test.go`/`portal_test.go` только для новых тестов);
- `docs/plugins/cliproxy.md` (секция конфигурации и «Миграция»);
- строка в `MIGRATION.md`.

**Только чтение:** `console/portal/http.go` (`portal.New`), `console/portal/broker.go` (`NewBroker`), `console/identity.go` (`Principal.Validate`), `internal/keyfile` (из PL-4).

**Дизайн.**

1. **`Config.validate`** (только локальные числовые и путевые проверки):
   - `c.Journal.TTL < 0` → ошибка (дописать в существующую проверку `history.ttl`/`journal.queue`).
   - Отрицательные `History.Readers`, `MaxPairs`, `MaxSnapshotBytes`, `MaxEntriesPerChain` и `MaxEntriesPerScope` → одна ошибка «history store limits must be non-negative». Типы полей проверить в `config.go`.
   - Для каждого `rules.layers[i]` с `Path`: абсолютный путь, `filepath.Clean(p)` равный `.`, `..` или начинающийся с `../` → ошибка `rules.layers[%d].path must be relative to data_dir`.

2. **`loadLayers`.** Файл слоя читается через `root, _ := os.OpenRoot(c.DataDir)` и `root.ReadFile(clean)` (Go 1.26 в `go.work`). `os.Root` не даёт выйти за `data_dir` ни через `..`, ни через симлинк. Корень открывается один раз на вызов, `defer root.Close()`. Функцию `resolve` для слоёв больше не использовать. Для остальных путей `resolve` не меняется.

3. **`planPortal`.** Это чистая подготовка: без listener, без журнала, без `p.portal`. Вынести из `configurePortal` в `portal_plan.go`:
   ```go
   // portalPlan is everything configurePortal needs that depends only on the
   // configuration and the process environment. It is built before a
   // candidate runtime is accepted, so a broken portal section rejects the
   // reconfigure and keeps the running portal.
   type portalPlan struct {
       cfg      PortalConfig     // with defaults applied (ListenerURL, Scopes)
       key      []byte           // value of key_env; nil without listen
       certPEM  []byte           // read once; nil without TLS
       keyPEM   []byte
       tls      *tls.Config      // built from certPEM/keyPEM via tls.X509KeyPair
       material [32]byte         // sha256(key || certPEM || keyPEM)
   }
   func planPortal(cfg Config) (*portalPlan, error) // nil plan, nil error when !cfg.Portal.Enabled
   ```
   Внутри переносятся **без дублирования** все проверки, которые сейчас стоят в `configurePortal` и не зависят от журнала и движка:
   - `id == llm-guard`, `instance_id`, `management_origin` + `safeProbeOrigin`;
   - `listen` требует `listener_url`;
   - `scoped` требует `listen`;
   - `key_env` не короче 32 байт;
   - совпадение схемы `listener_url` и наличия TLS;
   - `journal.store != off` — статическая часть. Проверка, что журнал умеет `Store()`, остаётся в `configurePortal`.

   TLS-файлы читаются один раз через `keyfile.ReadFile(path, keyfile.Policy{MaxBytes: 1 << 20, AllowSymlink: true, ForbidPerm: 0o027})` для `tls_key` и `ForbidPerm: 0` для `tls_cert`. API берётся из PL-4: если сигнатура там другая, адаптировать вызов, политику не менять. `tls.X509KeyPair` вызывается сразу, и ошибка разбора тоже ошибка плана.

   В конце плана — **проверка теми же конструкторами**, что и боевой путь. Для этого вынести из `configurePortal` сборку `portal.Config` в функцию `portalConfig(plan, service console.UITransport, ops []console.Operation) portal.Config` и вызвать:
   - `portal.NewBroker` при `scoped`;
   - `portal.New(pc)` для модели M (`MCOrigins`, `ManagementOrigin`);
   - при `listen` — `portal.New(pc)` для модели L или S.

   Сервис — заглушка `noopTransport{}` (`Call` возвращает `console.ErrUnavailable`). `Operations: nil` означает все маршруты. Так `mc_origins`, `listener_url` и `scopes` (через `Principal.Validate` в `NewBroker`) валидирует код консоли, а не копия в плагине.

   `portal.New` чистый (`console/portal/http.go:40-98`: разбор, карта маршрутов, встроенные ассеты), его можно вызывать на каждом reconfigure.

4. **`register`:**
   ```go
   next := p.build(ctx, req.ConfigYAML, prev)
   plan, perr := planPortal(next.cfg)            // only when next.ready()
   accepted := (next.ready() && perr == nil) || !prev.ready()
   if !accepted && perr != nil { p.counters.inc("reconfigure_rejected:portal_invalid") }
   ```
   При первом старте (`!prev.ready()`) runtime принимается и с ошибкой плана: трафик LLM не зависит от портала. Портал тогда получает fault `portal_unavailable`, как сейчас (см. §5 В2). Если кандидат отклонён, `next = prev`, и план строится заново для `prev.cfg`, иначе портал не переконфигурируется.

   `configurePortal(ctx, cfg, plan)` берёт материал, ключ и `tls.Config` из плана и больше не читает `os.Getenv` и файлы. Сравнение «ничего не изменилось» идёт по `plan.material`.

5. **REL-PLG-03.** В `register` после ошибки `configurePortal`:
   ```go
   if err != nil && p.currentPortal() != nil {
       rctx, rcancel := context.WithTimeout(context.WithoutCancel(ctx), next.cfg.Limits.DrainTimeout)
       if rerr := p.replacePortal(rctx); rerr != nil { slog.Warn("console teardown after failed reconfigure", "error", rerr) }
       rcancel()
   }
   ```
   `replacePortal` обнуляет `p.portal` всегда, в том числе если `ForceClose` вернул ошибку, и возвращает эту ошибку.

**Регрессионные тесты** (до исправления каждый падает):

- `TestParseConfigRejectsNegativeDurationsAndLimits`: `journal.ttl: -1s`, `history.max_pairs: -1` и т. п. → ошибка `ParseConfig`.
- `TestPlanPortalRejectsInvalidPortal` — таблица:
  - нет `instance_id`;
  - `management_origin: http://example.com`;
  - `journal.store: off`;
  - `listen` без `listener_url`;
  - `https` без TLS;
  - `scoped` без `listen`;
  - `scoped` без TLS;
  - невалидный `mc_origins`;
  - неизвестный scope;
  - `key_env` короче 32 байт.

  Каждый случай → ошибка; валидный пример → план.
- `TestReconfigureWithBrokenPortalKeepsRunningPortal`: рабочий портал модели L на `127.0.0.1:0`, затем reconfigure с `portal.management_origin: http://example.com`. Ожидается:
  - тот же `currentPortal()`, listener отвечает;
  - `reconfigure_rejected:portal_invalid == 1`;
  - `Status().PortalFault == ""`;
  - runtime прежний.
- `TestPortalReconfigureFailureDrainsGracefully`: портал L с `drain_timeout: 2s`, медленный handler (через `consoleServices`-двойник: `Call` спит 150 мс). Параллельно идёт reconfigure, при котором `configurePortal` падает уже после принятия: `consoleServices` возвращает ошибку. Клиент получает 200, `ForceClose` не вызывается (проверять через успешный ответ, не через reset), после возврата `currentPortal() == nil`.
- `TestPortalReconfigureFailureForceClosesAfterDrainTimeout`: то же с `drain_timeout: 50ms` и handler на 1 с. `register` возвращается примерно за `drain_timeout`, `currentPortal() == nil`.
- `TestRulesLayerPathStaysInDataDir`:
  - абсолютный путь и `../x.yaml` → ошибка `ParseConfig`;
  - симлинк `data_dir/rules/l.yaml → <tmp вне data_dir>` и симлинк-каталог `data_dir/rules → <вне>` → ошибка сборки runtime;
  - обычный `rules/ok.yaml` → читается.
- `TestPortalTLSKeyReadOnceAndPermissions`: самоподписанная пара в `t.TempDir()`:
  - `tls_key` `0644` → ошибка плана;
  - `0640` и `0600` → план;
  - симлинк на `0600` → план.

  Однократное чтение проверяется так: после `planPortal` файлы удаляются, и `configurePortal` всё равно запускает listener.

**Документация:**

- `docs/plugins/cliproxy.md`:
  - в секции конфигурации — ограничения `rules.layers[].path`, `journal.ttl`, `tls_key`;
  - абзац о reconfigure: битый `portal` отклоняется и прежний портал остаётся, новый счётчик `reconfigure_rejected:portal_invalid`;
  - «Миграция → Аудит v0.1.0»: три пункта из таблицы §2.
- `MIGRATION.md`: одна строка со ссылкой на этот раздел.

**Проверка:**
```sh
source /home/user/llmguard-research/env-audit.sh <worktree>
cd plugins/cliproxy
go vet ./internal/guard/
go test -race -count=1 ./internal/guard/ -run 'TestParseConfig|TestPlanPortal|TestReconfigure|TestPortal|TestRulesLayer'
go test -count=1 ./internal/guard/
```

**Критерии приёмки:**

- `configurePortal` не вызывает `os.Getenv`, `os.ReadFile` и `tls.LoadX509KeyPair`;
- статические проверки портала существуют в одном месте (`planPortal` плюс конструкторы консоли);
- `pcancel()` больше не предшествует использованию того же контекста;
- все тесты зелёные.

**Риски и совместимость:**

- Отказ от абсолютных путей в `rules.layers` ломает конфигурации, которые на них полагались (документация это уже запрещала).
- Права `tls_key`: см. §5 В1.
- `portal.New` при каждом reconfigure монтирует встроенные ассеты. Это дёшево, но если окажется заметно, кэшировать не надо: reconfigure редок.

---

## Поток PL-4: Безопасная загрузка ключевых файлов

**Цель.** [SEC-PLG-05](../04-cliproxy-plugin.md#sec-plg-05), пункты 1–3: каталог `data_dir/keys` и ключи `marker.key`, `history-index.key` и `history-epoch-*.key` загружаются через одну функцию. Она:

- проверяет каталог (настоящий каталог, права не шире `0700`);
- проверяет файл на открытом дескрипторе (`O_NOFOLLOW`, `fstat`, обычный файл, права не шире `0600`, точная длина);
- одинаково проверяет ключ, созданный параллельным стартом (ветка `ErrExist`).

Пункт 4 (TLS) делает PL-3, но использует функцию чтения из этого пакета.

**Сознательно НЕ делаем:** переиспользование `console/journal/keys.go`. Этот код неэкспортируемый, и его параллельно меняет консольный план.

**Владение:**

- новый `plugins/cliproxy/internal/keyfile/keyfile.go` и `keyfile_test.go`;
- `internal/guard/keys.go`;
- `internal/history/history.go` — `fileKeys.file`, `createKey`, `syncDir`; горутину `Run` не трогать, ею владеет PL-2;
- `docs/plugins/cliproxy.md` — абзацы о ключах (около строк 288 и 309) и «Миграция».

**Только чтение:** `internal/guard/credential.go` (`data_dir/history-backends` — несекретный список, `keyfile` к нему не применять).

**Дизайн:**
```go
package keyfile

// Policy describes how a secret file is opened and checked.
type Policy struct {
    MaxBytes     int64       // read limit; Size>0 overrides
    Size         int         // exact length, 0 = any up to MaxBytes
    AllowSymlink bool        // false: O_NOFOLLOW on the final component
    ForbidPerm   fs.FileMode // bits that must be clear, e.g. 0o077
}
// CheckDir: Lstat, a real directory (not a symlink), perm&0o077 == 0.
func CheckDir(dir string) error
// ReadFile opens once, checks the opened file (fstat: regular, perm) and reads from the same descriptor.
func ReadFile(path string, p Policy) ([]byte, error)
// LoadOrCreate: CheckDir(dir) (after MkdirAll 0700 on ErrNotExist of dir), ReadFile(dir/name, owner-only exact size);
// on ErrNotExist and create: temp 0600 + Sync + Link; on ErrExist re-read through ReadFile; syncDir after a new link.
func LoadOrCreate(dir, name, tmpPattern string, size int, create bool) ([]byte, error)
```
Политика ключей `data_dir/keys/*`: `Size: 32`, `AllowSymlink: false`, `ForbidPerm: 0o077`.

- Ошибки содержат имя файла, но **не содержимое**.
- `guard.loadKeyFile` и `history.fileKeys.file` вызывают `LoadOrCreate`. Дублирующиеся `createKey` и `syncDir` из обоих пакетов удаляются.
- Кэш в `history.fileKeys` сохраняется.

Порядок создания каталога:

1. `ReadFile` вернул `ErrNotExist` и `create` разрешён → выполнить `os.MkdirAll(dir, 0o700)`.
2. **Обязательно** `CheckDir(dir)`. Это ловит уже существующий каталог `0755`.

**Регрессионные тесты** (`internal/keyfile/keyfile_test.go`; каждый, кроме последнего, до исправления падает на `guard.loadKeyFile` и `history` — проверить через их тесты):

- `TestCheckDirRejectsWideOrLinked`: каталог `0755`, `0750` и симлинк на каталог `0700` → ошибка; `0700` → ok.
- `TestReadFileChecksOpenedFile`: ключ-симлинк при `AllowSymlink: false`, права `0640` и `0644`, длина 31 и 33, FIFO (`syscall.Mkfifo`) → ошибка без зависания. Открывать с `O_NONBLOCK`, либо сначала проверять тип через `fstat` и только потом читать. Валидный файл `0600`/32 байта → ok.
- `TestLoadOrCreateRaceRereadsWithChecks`: заранее создать `marker.key` `0644` (32 байта) так, чтобы `Link` получил `ErrExist`. Для этого в тесте подменить внутренний шаг через неэкспортируемый хук `linkHook` либо вызвать `create`-ветку напрямую → ошибка прав. С файлом `0600` → ok.
- `TestLoadOrCreateCreatesOwnerOnly`: новый каталог создаётся `0700`, ключ `0600`, повторный вызов возвращает те же байты.
- В `internal/guard` и `internal/history`: `TestMarkerKeyRejectsWideKeyDir` и `TestHistoryKeyRejectsWideKeyDir` (`data_dir/keys` `0755` → ошибка).

**Документация.** `docs/plugins/cliproxy.md`: «`data_dir/keys` — каталог `0700`, ключи `0600`, симлинки отвергаются». В «Миграция → Аудит v0.1.0» добавить: `chmod 700 <data_dir>/keys`.

**Проверка:**
```sh
source /home/user/llmguard-research/env-audit.sh <worktree>
cd plugins/cliproxy
go vet ./internal/keyfile/ ./internal/guard/ ./internal/history/
go test -race -count=1 ./internal/keyfile/
go test -count=1 ./internal/guard/ ./internal/history/
```

**Критерии приёмки:**

- `grep -rn 'os.ReadFile' plugins/cliproxy/internal/guard/keys.go plugins/cliproxy/internal/history/history.go` ничего не находит;
- одна реализация создания ключа;
- тесты зелёные.

**Риски.** Тест FIFO нужен только на Linux: пропускать через `t.Skip`, если `Mkfifo` недоступен.

---

## Поток PL-5: Граница C ABI и скрипты сборки и стенда

**Цель:**

- [LOW-PLG-07](../04-cliproxy-plugin.md#low-plg-07), подтверждённые пункты 1, 2, 4, 6: проверка `host` при init; транспорт без C-глобалов; отказ на `request==nil && len>0`; `rc != 0` всегда даёт ошибку.
- [LOW-PLG-08](../04-cliproxy-plugin.md#low-plg-08): `build.sh` устойчив к любому пути; `e2e.sh` всегда останавливает свои процессы.

**Сознательно НЕ делаем** (§3):

- потолок `maxABIBytes = 64 MiB`;
- тест на порядок `C.GoString`. Перестановку `recover` перед `GoString` сделать попутно.

**Владение:**

- `plugins/cliproxy/main.go`;
- новый `plugins/cliproxy/abi_boundary.go` (чистый Go без `import "C"`);
- `plugins/cliproxy/main_test.go`;
- `internal/abi/host.go`, `internal/abi/abi_test.go`;
- `scripts/build.sh`, `scripts/e2e.sh`.

**Только чтение:** `exports.map` (не менять), `internal/abi/dispatch.go`, `/home/user/llmguard-research/CLIProxyAPI/internal/pluginhost/loader_unix.go`.

**Дизайн LOW-PLG-07.**

1. **Без C-глобалов.** Удалить `g_host`, `g_host_set` и `llmguard_set_host`. Транспорт хранит копию таблицы хоста:
   ```go
   type cTransport struct{ host C.cliproxy_host_api } // copied at init, immutable
   ```
   Трамплины становятся `static` и получают таблицу по значению:
   ```c
   static int llmguard_host_call(cliproxy_host_api h, char* m, uint8_t* d, size_t n, cliproxy_buffer* out) {
       if (!h.call) return -1;
       return ((cliproxy_host_call_fn)h.call)(h.host_ctx, m, d, n, out);
   }
   static void llmguard_host_free(cliproxy_host_api h, void* p, size_t n) {
       if (h.free_buffer && p) ((cliproxy_host_free_fn)h.free_buffer)(p, n);
   }
   ```
   Публикация идёт через существующий `plugin.SetHost`: это `atomic.Pointer`, и повторный init атомарно заменяет транспорт. Все C-функции остаются `static`.

2. **Проверки init вынести в чистый Go** (`abi_boundary.go`), чтобы тестировать без cgo в тесте (`import "C"` в `_test.go` запрещён):
   ```go
   func validHost(abiVersion uint32, call, free unsafe.Pointer) bool {
       return abiVersion == pluginabi.ABIVersion && call != nil && free != nil
   }
   ```
   `cliproxy_plugin_init` отвечает `1`, если `api == nil`, `host == nil` или `!validHost(...)`.

3. **`cliproxyPluginCall`.** `defer recover` ставится до `C.GoString`. Решение о входном буфере вынести в чистую функцию:
   ```go
   // requestShape: ok=false means the host broke the contract (nil pointer with a length or an oversize length).
   func requestShape(ptrNil bool, n uint64) (copyLen int, ok bool)
   ```
   При `!ok` → `write(response, plugin.LastResort(name))`.

4. **`abi.HostCall`.** Если `err != nil` и ответ декодировался в успех, вернуть `pluginabi.NewError("host_call", "host call "+method+" failed with non-zero status", 502)`. Структурированная ошибка хоста (`{"ok":false,…}`) сохраняет свой код и статус.

**Дизайн LOW-PLG-08.**

1. **`build.sh`:**
   - `OUT` разрешается в абсолютный путь **до** `cd "$HERE"` (`case "$1" in /*) …;; *) OUT=$PWD/$1;; esac`).
   - `-ldflags '-buildid= -extldflags=-Wl,--version-script=exports.map'` в одинарных кавычках, с относительным путём.
   - До сборки: `[ -f exports.map ] || exit 1`.
   - **Обязательно проверить**, что внешний линкер действительно получил version script: проверка `nm -D` в конце скрипта упадёт, если скрипт не применился. Если относительный путь не работает (линкер запускается в другом каталоге), запасной вариант — скопировать `exports.map` во временный каталог без спецсимволов (`mktemp -d` под `${GOTMPDIR:-$TMPDIR}`) и передать абсолютный путь оттуда. Проверку экспортов не менять.
2. **`e2e.sh`.** `stop()` устойчив:
   - `[ -n "${STAND:-}" ] || return 0`;
   - pid проверяется регуляркой `^[0-9]+$`;
   - `kill … || true`.

   После определения `stop()` добавить:
   ```bash
   cleanup() { local rc=$?; stop; exit "$rc"; }
   trap cleanup EXIT
   trap 'exit 130' INT
   trap 'exit 143' TERM
   ```
   Явные вызовы `stop` в конце оставить: они идемпотентны.

**Регрессионные тесты:**

- `internal/abi/abi_test.go`: `TestHostCallNonZeroStatusWithOKEnvelopeFails`. Транспорт-двойник возвращает `{"ok":true,"result":{}}` и `err` → ошибка `host_call`/502. С `{"ok":false,"error":{"code":"upstream","http_status":429}}` и `err` сохраняются 429/`upstream`.
- `main_test.go` (пакет `main`, тесты чистых функций; сборка пакета требует cgo, это тяжёлый тест):
  - `TestValidHost`: неверная версия, `call == nil`, `free == nil` → `false`; валидные значения → `true`.
  - `TestRequestShape`: `nil` с длиной 16 → `!ok`; длина больше `maxABIBytes` → `!ok`; `nil` и 0 → `ok`, 0.
- Скрипты (вручную, вывод в отчёт):
  1. `bash -n` на оба скрипта; `shellcheck`, если установлен.
  2. Сборка из копии в пути с пробелом и запятой: `git worktree add "<на диске>/lg build,test" HEAD`, затем `"<…>/plugins/cliproxy/scripts/build.sh" "<…>/a.so"` → код 0 и строка `exports [cliproxy_plugin_init]`. После этого `git worktree remove`.
  3. `cd <worktree> && plugins/cliproxy/scripts/build.sh ./out.so` → файл появился в корне worktree.
  4. `plugins/cliproxy/scripts/e2e.sh selftest` без `STAND` → код 0, к `/run` не обращается.
  5. Сравнить `sha256sum` двух сборок (п. 2 и обычной), если время позволяет. Это две c-shared сборки, их выполнять строго последовательно.

**Тяжёлые тесты:**

- `go test ./` в корне плагина (cgo, линковка SQLite);
- `build.sh` (c-shared, 1–2 сборки, строго по одной, с `-p 1` из `env-audit.sh`).

Полный `e2e.sh` в этом потоке не обязателен.

**Как прогнать стенд без сети** (если координатор попросит, для этого и других потоков):

1. Стенду нужны только локальные исходники CPA (`CPA_STOCK_REPO=/home/user/llmguard-research/CLIProxyAPI`, ref `dbe641f`; для патченного хоста — ветка `llmguard` в том же клоне, если она есть, иначе `git am` из `docs/research/engine-extraction/cpa-patches` во временный клон на диске) и прогретый модульный кэш.
2. Запускать с `GOPROXY=off GOFLAGS='-mod=mod -p=1'` после `source env-audit.sh`, `STAND` — каталог на диске, не в `/tmp`.
3. Апстрим — локальный `fakeup` (`127.0.0.1:$UP_PORT`). Внешних хостов стенд не трогает.
4. Отдельный сценарий: `SCENARIOS="management mutating"`.

Это несколько тяжёлых сборок (плагин, observer, два CPA): выполнять только когда другие потоки не собирают.

**Проверка:**
```sh
source /home/user/llmguard-research/env-audit.sh <worktree>
cd plugins/cliproxy
go vet ./internal/abi/
go test -race -count=1 ./internal/abi/
go test -count=1 -run 'TestValidHost|TestRequestShape' .     # heavy: cgo build of package main
bash -n scripts/build.sh scripts/e2e.sh
scripts/build.sh "$GOTMPDIR/llm-guard.so"                   # heavy: one c-shared build
```

**Критерии приёмки:**

- `grep -n 'g_host' main.go` ничего не находит;
- `build.sh` печатает `exports [cliproxy_plugin_init], sqlite3_* exported: 0`;
- сборка в пути с пробелом и запятой успешна;
- `e2e.sh selftest` без окружения даёт код 0;
- тесты зелёные.

**Риски.** Передача структуры по значению в `static` C-функцию через cgo допустима: `C.cliproxy_host_api` — обычный typedef. Если cgo не принимает поля `void*` в Go-структуре при проверках указателей (`cgocheck`), хранить четыре поля по отдельности (`uintptr` нельзя — хранить `unsafe.Pointer`). Хост-указатели — C-память, поэтому правила передачи указателей cgo не нарушаются.

## §5 Вопросы

- **В1 (владелец). Права `portal.tls_key`.** По умолчанию в плане отвергается `perm & 0o027`: разрешено `0640` (группа `ssl-cert`), запрещены запись группой и любой доступ остальных. Аудит предлагал строгое `0600`, как у прочих ключей проекта. Если нужно строгое единообразие, PL-3 меняет одну константу. Остальной план от ответа не зависит.
- **В2 (владелец). Ошибка `portal.*` при первом старте.** План сохраняет поведение: LLM-трафик идёт, портал в `portal_unavailable`. Аудит фактически предлагал сделать неверный `portal.*` ошибкой всей конфигурации, и тогда плагин отказывает во всём трафике до исправления. При reconfigure в обоих вариантах кандидат отклоняется и прежний портал сохраняется.
- **В3 (координатор). Приоритеты.** `SEC-PLG-01` и `REL-PLG-02` понижены с P0 до P1: аутентификацию CPA конфликт не обходит, resource-маршруты изолированы по ID плагина, а паники в `retire`/`finalize` требуют сбоя собственного кода. Оба потока всё равно идут первой волной, так что на порядок работ понижение не влияет. Влияет только на общую матрицу `docs/audit/README.md`.
- **В4 (координатор). Консоль.** Если консольный поток `SEC-CON-01` меняет `journal.Open` или `FileKeys`, он же правит вызов в `plugins/cliproxy/internal/journal/journal.go` (§2). Прошу передать это консольному планировщику.
