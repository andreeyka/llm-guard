# Спецификации аудита `llm-guard`

> **Ревизия аудита:** `55c3157` (`v0.1.0`)  
> **Дата:** 2026-12-01  
> **Объём:** 66 детальных инженерных спецификаций (1 Critical, 17 High, 21 Medium, 27 Low/суб-дефектов, объединённых в 13 Low-спецификаций; суммарно 66 ID) с разбором первопричины, сценариев воспроизведения, конкретных методов исправления с кодом, границ совместимости и тест-планов.

**Статус устранения:** итоговая сводка по всем 66 ID, новые находки, решения по умолчанию и остаточные риски — [STATUS.md](STATUS.md).

---

## Навигация по документам

| Документ | Подсистема | Кол-во ID | Критичность |
|---|---|---:|---|
| [01-proxy-transport-access.md](01-proxy-transport-access.md) | Прокси, `third_party/go-mitmproxy`, `internal/access`, `internal/guard`, `internal/acmeip`, `cmd/llm-guard`, `scripts/` | 23 | 1 Critical, 10 High, 8 Medium, 4 Low |
| [02-masking-engine.md](02-masking-engine.md) | Движок маскирования `engine/` и `engine/internal/*` | 19 | 4 High, 10 Medium, 5 Low |
| [03-console-storage-ui.md](03-console-storage-ui.md) | Консоль `console/`, SQLite, криптография, `journal-maintain`, веб-интерфейс `console/ui/web` | 16 | 4 High, 7 Medium, 5 Low |
| [04-cliproxy-plugin.md](04-cliproxy-plugin.md) | `c-shared` плагин CLIProxyAPI `plugins/cliproxy/` | 8 | 2 High, 4 Medium, 2 Low |

---

## Матрица приоритетов и волны внедрения

### Волна P0 — Критические обходы безопасности и падения хоста (10 спецификаций)

Исправляются в первую очередь до любых внешних развёртываний.

| ID | Критичность | Подсистема | Краткое описание | Спецификация |
|---|---|---|---|---|
| `SEC-PROXY-01` | **Critical** | Proxy / Endpoints | Обход `Catalog.Match` и `Unregistered` через `GET wss://...` WebSocket upgrade | [01-proxy-transport-access.md](01-proxy-transport-access.md#sec-proxy-01) |
| `SEC-PROXY-02` | **High** | `go-mitmproxy` | Обход MITM в сырой TCP-туннель через `0x16 0x03 0x04` в `helper.IsTls` | [01-proxy-transport-access.md](01-proxy-transport-access.md#sec-proxy-02) |
| `SEC-PROXY-03` | **High** | `go-mitmproxy` | SSRF-обход `DialControl` через несовпадение схемы (`DialContext: nil` / `DialTLSContext: nil`) | [01-proxy-transport-access.md](01-proxy-transport-access.md#sec-proxy-03) |
| `SEC-PROXY-04` | **High** | `go-mitmproxy` | Обход `Options.DialControl` через `HTTPS_PROXY`/`HTTP_PROXY` или `Opts.Upstream` | [01-proxy-transport-access.md](01-proxy-transport-access.md#sec-proxy-04) |
| `SEC-PROXY-05` | **High** | `internal/access` | Обход всех `nonPublic`-префиксов через IPv6 Zone ID (`%eth0`) | [01-proxy-transport-access.md](01-proxy-transport-access.md#sec-proxy-05) |
| `SEC-PROXY-07` | **High** | `go-mitmproxy` | Host/URL confusion при absolute-form WebSocket upgrade | [01-proxy-transport-access.md](01-proxy-transport-access.md#sec-proxy-07) |
| `REL-PROXY-09` | **High** | `go-mitmproxy` | Неперехватываемые паники в WebSocket `pump` роняют процесс прокси | [01-proxy-transport-access.md](01-proxy-transport-access.md#rel-proxy-09) |
| `REL-PROXY-10` | **High** | `go-mitmproxy` | `handleWSS`: утечка первого upstream-сокета, ложный HTTP 200 при ошибке, нет таймаута | [01-proxy-transport-access.md](01-proxy-transport-access.md#rel-proxy-10) |
| `SEC-PLG-01` | **High** | `plugins/cliproxy` | Обход самопроверки и `route_conflict` портала через `X-Management-Key`, проверка только 1+1 маршрутов | [04-cliproxy-plugin.md](04-cliproxy-plugin.md#sec-plg-01) |
| `REL-PLG-02` | **High** | `plugins/cliproxy` | Нерабочий `defer guarded(func() {})` в `retire` и отсутствие `recover()` в фоновых горутинах | [04-cliproxy-plugin.md](04-cliproxy-plugin.md#rel-plg-02) |

---

### Волна P1 — Утечки данных, целостность маскирования, криптография и OOM (11 спецификаций)

| ID | Критичность | Подсистема | Краткое описание | Спецификация |
|---|---|---|---|---|
| `SEC-PROXY-06` | **High** | `go-mitmproxy` | Перенаправление keep-alive plain HTTP-запросов на чужой `ServerConn` | [01-proxy-transport-access.md](01-proxy-transport-access.md#sec-proxy-06) |
| `SEC-PROXY-08` | **High** | `go-mitmproxy` | Понижение upstream TLS до 1.0/1.1 и несоответствие SNI / CONNECT authority | [01-proxy-transport-access.md](01-proxy-transport-access.md#sec-proxy-08) |
| `SEC-SCRIPT-11` | **High** | `scripts/run-public.sh` | YAML-инъекция из `api.ipify.org`/env и утечка `LLM_GUARD_ADMIN_KEY` в argv `curl` | [01-proxy-transport-access.md](01-proxy-transport-access.md#sec-script-11) |
| `BUG-ENG-01` | **High** | `engine/protocol` | Неотсортированные правки в `WireStream.restore` теряют/портят маркеры в потоковом JSON | [02-masking-engine.md](02-masking-engine.md) (`BUG-ENG-01`) |
| `BUG-ENG-02` | **High** | `engine/protocol` | `WireStream.close()` теряет завершённый CR-кадр SSE при `UpstreamFailure` | [02-masking-engine.md](02-masking-engine.md) (`BUG-ENG-02`) |
| `SEC-ENG-03` | **High** | `engine` | Утечка `provider_credential` в события при `format_mismatch` и разбор тела до `MaxBodyBytes` | [02-masking-engine.md](02-masking-engine.md) (`SEC-ENG-03`) |
| `SEC-ENG-04` | **High** | `engine/protocol` | 7 обходов маскирования при `Coverage.Complete == true` (Gemini `toolConfig.latLng`, `tools[]`, `messages[].name` и др.) | [02-masking-engine.md](02-masking-engine.md) (`SEC-ENG-04`) |
| `SEC-CON-01` | **High** | `console/journal` | Оффлайн-восстановление ПДн из одного `journal.db` (`value_salt` открыто в `meta`) | [03-console-storage-ui.md](03-console-storage-ui.md) (`SEC-CON-01`) |
| `PERF-CON-02` | **High** | `console/journal` | Голодание единственного SQLite-соединения, перечитывание ключа в `pathCounts`, ложный `ErrCorrupt`, `SQLITE_BUSY` | [03-console-storage-ui.md](03-console-storage-ui.md) (`PERF-CON-02`) |
| `DOS-CON-03` | **High** | `console/inspector` | OOM (>1.2 ГБ) в `ParseConversation` через `json.MarshalIndent` на глубоком JSON | [03-console-storage-ui.md](03-console-storage-ui.md) (`DOS-CON-03`) |
| `REL-CON-04` | **High** | `journal-maintain` | `--action=epochs` вызывает `journal.Open`: миграции, создание ключей и необратимый `Prune()` | [03-console-storage-ui.md](03-console-storage-ui.md) (`REL-CON-04`) |

---

### Волна P2 — DoS-устойчивость, сессии, крипто-бюджеты и жизненный цикл (29 спецификаций)

| ID | Подсистема | Краткое описание | Спецификация |
|---|---|---|---|
| `DOS-PROXY-12` | Proxy / CLI | Idle-connection и Slowloris DoS на публичных портах и внутри CONNECT | [01-proxy-transport-access.md](01-proxy-transport-access.md#dos-proxy-12) |
| `REL-PROXY-13` | `internal/guard` | Прерванный стрим (`Abort`) отдаёт чистый HTTP 200 OK EOF вместо `502` / разрыва | [01-proxy-transport-access.md](01-proxy-transport-access.md#rel-proxy-13) |
| `REL-PROXY-14` | `internal/guard` | Регистрозависимость `Content-Encoding`, множественные заголовки, raw-deflate в стримах | [01-proxy-transport-access.md](01-proxy-transport-access.md#rel-proxy-14) |
| `SEC-CLI-15` | `cmd/llm-guard` | Не проверяются права `0700` на каталог `history.sqlite` | [01-proxy-transport-access.md](01-proxy-transport-access.md#sec-cli-15) |
| `SEC-CLI-16` | `cmd/llm-guard` | Неполная проверка уникальности ключей между `public` и `history` | [01-proxy-transport-access.md](01-proxy-transport-access.md#sec-cli-16) |
| `REL-CLI-17` | `cmd/llm-guard` | Жёсткий `Close()` вместо `Shutdown()`, неожидаемые горутины, flaky-гонка журнала | [01-proxy-transport-access.md](01-proxy-transport-access.md#rel-cli-17) |
| `SEC-MITM-18` | `go-mitmproxy/cert` | `mitmproxy-ca.pem` `0666`, коллизии серийников (100 мкс), бессрочный кэш leaf-сертификатов | [01-proxy-transport-access.md](01-proxy-transport-access.md#sec-mitm-18) |
| `DOS-MITM-19` | `go-mitmproxy` | Zip-бомбы и утечка `flate`/`zstd` в `flowencoding`, CRLF в `sse.go`, гонка/OOM в `websocket.go` | [01-proxy-transport-access.md](01-proxy-transport-access.md#dos-mitm-19) |
| `SEC-ENG-05` | `engine/maskcore` | Неэкранированный `\x00` в ключе кэша (`turn.Revision` / `Cache.hasher`) | [02-masking-engine.md](02-masking-engine.md) (`SEC-ENG-05`) |
| `SEC-ENG-06` | `engine/placeholder` | Legacy tilde-регулярка матчит 25 невалидных кодов и «вырезает» части секретов | [02-masking-engine.md](02-masking-engine.md) (`SEC-ENG-06`) |
| `DOS-ENG-07` | `engine` | Обход `StreamIdleTimeout` пробелами в SSE и `Auto` framing | [02-masking-engine.md](02-masking-engine.md) (`DOS-ENG-07`) |
| `DOS-ENG-08` | `engine/maskcore` | Неучтённое усиление памяти (~160+ MiB) в `literalIndex` (`suffixarray.New`) | [02-masking-engine.md](02-masking-engine.md) (`DOS-ENG-08`) |
| `DOS-ENG-09` | `engine/state` | Неограниченный рост памяти в `MemoryHistory` и `chain.renewals` | [02-masking-engine.md](02-masking-engine.md) (`DOS-ENG-09`) |
| `BUG-ENG-10` | `engine/maskcore` | `maskcore.Reveals` игнорирует настроенную `BudgetPolicy` | [02-masking-engine.md](02-masking-engine.md) (`BUG-ENG-10`) |
| `DOS-ENG-11` | `engine` | Неограниченная работа в `Evaluate` (`compoundSnippet`, `RuleYAML`, `Cases`) и неотменяемый `Compile` | [02-masking-engine.md](02-masking-engine.md) (`DOS-ENG-11`) |
| `SEC-ENG-12` | `engine` | Удержание `x.key`, `x.capture`, `x.stream.ws.hits` после `Exchange.Finish()` | [02-masking-engine.md](02-masking-engine.md) (`SEC-ENG-12`) |
| `BUG-ENG-13` | `engine` | Преждевременный `turn.PublishCache()` до `ObserveRules`, `ctx.Err()` и `AuditRequired` | [02-masking-engine.md](02-masking-engine.md) (`BUG-ENG-13`) |
| `BUG-ENG-14` | `engine/detect` | Пропущены `[` и `]` в `reserved` для `OpaqueTokens` | [02-masking-engine.md](02-masking-engine.md) (`BUG-ENG-14`) |
| `SEC-CON-05` | `console/auth` | Отсутствие brute-force rate limiting и флуд логов на эндпоинтах аутентификации | [03-console-storage-ui.md](03-console-storage-ui.md) (`SEC-CON-05`) |
| `SEC-CON-06` | `console/localauth` | Неотзываемые 30-дневные cookie, коллизия в пределах секунды, `portal.New` игнорирует `SessionPolicy` | [03-console-storage-ui.md](03-console-storage-ui.md) (`SEC-CON-06`) |
| `SEC-CON-07` | `console/alerts` | SSRF в вебхуках алертов и нефильтрованные редиректы/IP в `rulebundle` | [03-console-storage-ui.md](03-console-storage-ui.md) (`SEC-CON-07`) |
| `SEC-CON-08` | `console/inspector` | Оракул `ScopeReveal` для скрытых исключений через `Validate`/`Draft`/`Examples` | [03-console-storage-ui.md](03-console-storage-ui.md) (`SEC-CON-08`) |
| `SEC-CON-09` | `console/rulehistory` | Незашифрованный `rulehistory` без `0700`/`0600`, `Lstat`, `_secure_delete=on`, `_synchronous=FULL` | [03-console-storage-ui.md](03-console-storage-ui.md) (`SEC-CON-09`) |
| `REL-CON-10` | `console/journal` | `Rewrap` сжигает 256 nonce/тик на неперешифровываемой ячейке (`journal-auto-*.key`) | [03-console-storage-ui.md](03-console-storage-ui.md) (`REL-CON-10`) |
| `SEC-CON-11` | `console/store` | Случайные 96-битные AES-GCM nonce без контроля бюджета и неротируемый `metadataKey` | [03-console-storage-ui.md](03-console-storage-ui.md) (`SEC-CON-11`) |
| `REL-PLG-03` | `plugins/cliproxy` | Вызов `pcancel()` до `replacePortal(pctx)` принудительно рвёт соединения (`ForceClose`) | [04-cliproxy-plugin.md](04-cliproxy-plugin.md#rel-plg-03) |
| `REL-PLG-04` | `plugins/cliproxy` | Гонка в `interceptAfter`: конкурентный `BindAttempt` и `Exchange.Finish` | [04-cliproxy-plugin.md](04-cliproxy-plugin.md#rel-plg-04) |
| `SEC-PLG-05` | `plugins/cliproxy` | Права каталога `data_dir/keys` и `TLSKey`, TOCTOU при чтении ключей | [04-cliproxy-plugin.md](04-cliproxy-plugin.md#sec-plg-05) |
| `BUG-PLG-06` | `plugins/cliproxy` | Валидация `journal.ttl < 0`, `portal.*` и symlink-escape в `rules.layers[].path` | [04-cliproxy-plugin.md](04-cliproxy-plugin.md#bug-plg-06) |

---

### Волна P3 — Гигиена, крайние случаи и наблюдаемость (16 спецификаций)

| ID | Подсистема | Краткое описание | Спецификация |
|---|---|---|---|
| `SEC-ACME-20` | `internal/acmeip` | Path traversal `directory: https://../`, неполная IP-валидация, паника на пустой цепочке, `fsync` | [01-proxy-transport-access.md](01-proxy-transport-access.md#sec-acme-20) |
| `LOW-PROXY-21` | Proxy / CLI | `/ca.pem` без HSTS/`nosniff`, утечка listener, `0666` на `SSLKEYLOGFILE`/логи, HTTP/2 `Shutdown` | [01-proxy-transport-access.md](01-proxy-transport-access.md#low-proxy-21) |
| `LOW-GUARD-22` | `internal/guard` | `DeliveryRejected` при `pass`, missing `:streamRawPredict`, missing `fl.original` в WS | [01-proxy-transport-access.md](01-proxy-transport-access.md#low-guard-22) |
| `LOW-SCRIPT-23` | `scripts/` | Git option injection в `check-engine-module.sh`/`bench-masking.sh`, `port_busy` IPv6, `/usr/sbin` | [01-proxy-transport-access.md](01-proxy-transport-access.md#low-script-23) |
| `LOW-ENG-15` | `engine/maskcore` | `protectAliasSpans` обрезает `GeoPoint`/`GeoBox` при частичном пересечении алиаса | [02-masking-engine.md](02-masking-engine.md) (`LOW-ENG-15`) |
| `LOW-ENG-16` | `engine/protocol` | Пропуски восстановления в ответах (`refusal`, `function_call`, `mcp_call`, `mcp_tool_use`, `server_tool_use`) | [02-masking-engine.md](02-masking-engine.md) (`LOW-ENG-16`) |
| `LOW-ENG-17` | `engine/protocol` | Устаревший `PendingBytes` и буфер `framer.pending` после `WireStream.fail()` | [02-masking-engine.md](02-masking-engine.md) (`LOW-ENG-17`) |
| `LOW-ENG-18` | `engine` | Противоречие контракта `Exchange.Restore` для `RawSSE` без `text/event-stream` | [02-masking-engine.md](02-masking-engine.md) (`LOW-ENG-18`) |
| `LOW-ENG-19` | `engine` | Гигиена (`Verify` SHA-256, `Evaluate` `CodeWorkBudget`, `DecodeException`, `policy.go`, `Clock`) | [02-masking-engine.md](02-masking-engine.md) (`LOW-ENG-19`) |
| `LOW-CON-12` | `console` | Зануление ключей и расшифрованных буферов в `journal`, `store.Close`, `rulebundle.Sign` | [03-console-storage-ui.md](03-console-storage-ui.md) (`LOW-CON-12`) |
| `LOW-CON-13` | `console` | Несогласованность HSTS, `Content-Type: application/json` и `ManagementOrigin` CSP | [03-console-storage-ui.md](03-console-storage-ui.md) (`LOW-CON-13`) |
| `LOW-CON-14` | `console/inspector` | `exceptionChange` порядок проверки размера, `Services.Delete` TOCTOU, `activeCatalog.RuleVersion` | [03-console-storage-ui.md](03-console-storage-ui.md) (`LOW-CON-14`) |
| `LOW-CON-15` | `console/rulesmgr` | Конкуренция на `Manager.mu`, двойная компиляция `Draft`/`Validate`, пересборка `operations()` | [03-console-storage-ui.md](03-console-storage-ui.md) (`LOW-CON-15`) |
| `LOW-CON-16` | `console` / UI | 10 крайних случаев (`d.More()`, `Find` panic, webhook, `ReadFile` TOCTOU, fsync, `SameOrigin`, Preact Hooks) | [03-console-storage-ui.md](03-console-storage-ui.md) (`LOW-CON-16`) |
| `LOW-PLG-07` | `plugins/cliproxy` | Гигиена CGO/C ABI (`g_host`, `abi_version`, `recover()` до `C.GoString`, `maxABIBytes`, `HostCall`) | [04-cliproxy-plugin.md](04-cliproxy-plugin.md#low-plg-07) |
| `LOW-PLG-08` | `plugins/cliproxy` | `build.sh` (`-ldflags` без `$HERE`) и `e2e.sh` (`trap cleanup EXIT`) | [04-cliproxy-plugin.md](04-cliproxy-plugin.md#low-plg-08) |

---

## Межмодульные зависимости и порядок выпуска

С учётом [docs/release.md](../release.md) и [third_party/go-mitmproxy/GUARD-PATCH.md](../../third_party/go-mitmproxy/GUARD-PATCH.md):

1. **Изоляция `engine`:** любые изменения в `engine/` должны сохранять `CGO_ENABLED=0`, отсутствие сети и новых сторонних зависимостей (проверяется `./scripts/check-engine-module.sh`).
2. **Порядок релизных тегов при изменении публичных API:** `engine` → `console` → `plugins/cliproxy` и корневой модуль `llm-guard` (например, если `SEC-CON-01` добавляет внешний `FingerprintKey` в `journal.Open`, обновить вызовы в `cmd/llm-guard` и `plugins/cliproxy/internal/journal`).
3. **Патчи форка `go-mitmproxy`:** все правки в `third_party/go-mitmproxy/` (`SEC-PROXY-01..08`, `REL-PROXY-09..10`, `DOS-PROXY-12`, `REL-PROXY-13`, `SEC-MITM-18`, `DOS-MITM-19`, `LOW-PROXY-21`) необходимо документировать в [GUARD-PATCH.md](../../third_party/go-mitmproxy/GUARD-PATCH.md).

---

## Общий набор команд верификации

После реализации каждой волны исправлений выполнить:

```bash
# 1. Статический анализ по всем 4 модулям
(cd engine && go vet ./...)
(cd console && go vet ./...)
(cd plugins/cliproxy && go vet ./...)
go vet ./...

# 2. Инвариант изоляции движка (CGO_ENABLED=0, закрытый internal)
./scripts/check-engine-module.sh

# 3. Тесты с детектором гонок во всех модулях
(cd engine && go test -race ./...)
(cd console && go test -race ./...)
(cd plugins/cliproxy && go test -race ./...)
go test -race ./...

# 4. Проверка JS-транспорта консоли
node --test console/ui/transport.test.mjs

# 5. Проверка сборки c-shared плагина и единственного экспортируемого символа
(cd plugins/cliproxy && scripts/build.sh /tmp/llm-guard-check.so && rm -f /tmp/llm-guard-check.so)
```
