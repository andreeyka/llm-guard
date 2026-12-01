# Техническая спецификация исправлений аудита: Прокси, Транспорт (`go-mitmproxy`), Контроль доступа, ACME, CLI и Скрипты

Документ содержит детальные инженерные спецификации по всем **23 находкам** аудита безопасности и надёжности подсистем прокси-транспорта (`third_party/go-mitmproxy`), адаптера `internal/guard`, контроля доступа (`internal/access`), автоматического выпуска сертификатов (`internal/acmeip`, `internal/config`), точки входа CLI (`cmd/llm-guard`) и операционных скриптов (`scripts/`, примеры конфигураций).

> Все ссылки на исходный код приведены относительно каталога `docs/audit/` и сверены с текущей ревизией репозитория. Любые изменения в `third_party/go-mitmproxy` должны сопровождаться обновлением [GUARD-PATCH.md](../../third_party/go-mitmproxy/GUARD-PATCH.md) и регрессионными тестами.

---

## Сводный реестр находок

| № | ID | Критичность | Приоритет | Подсистема | Краткое описание |
|---:|---|---|---|---|---|
| 1 | [`SEC-PROXY-01`](#sec-proxy-01) | Critical | P0 | Guard / Endpoints / Proxy | Обход `Catalog.Match` и `Unregistered` через несоответствие схемы WebSocket (`wss://`) |
| 2 | [`SEC-PROXY-02`](#sec-proxy-02) | High | P0 | Transport (`go-mitmproxy`) | Строгая проверка версии TLS-записи (`buf[2] <= 0x03`) позволяет обойти MITM через raw TCP passthrough |
| 3 | [`SEC-PROXY-03`](#sec-proxy-03) | High | P0 | Transport (`go-mitmproxy`) | SSRF-обход `access.DialControl` при несоответствии схемы (`DialContext: nil` / `DialTLSContext: nil`) |
| 4 | [`SEC-PROXY-04`](#sec-proxy-04) | High | P0 | Transport (`go-mitmproxy`) | Обход `Options.DialControl` при заданном `Opts.Upstream` или `HTTPS_PROXY`/`HTTP_PROXY` |
| 5 | [`SEC-PROXY-05`](#sec-proxy-05) | High | P0 | Access Control | IPv6 Zone ID (`%eth0`) обходит все префиксы `nonPublic` в `access.Public` / `access.DialControl` |
| 6 | [`SEC-PROXY-06`](#sec-proxy-06) | High | P1 | Transport (`go-mitmproxy`) | Кросс-ориджин перенаправление запросов на keep-alive plain HTTP соединениях прокси |
| 7 | [`SEC-PROXY-07`](#sec-proxy-07) | High | P0 | Transport (`go-mitmproxy`) | Путаница `Host` и `URL` при absolute-form WebSocket upgrade |
| 8 | [`SEC-PROXY-08`](#sec-proxy-08) | High | P1 | Transport (`go-mitmproxy`) | Даунгрейд upstream TLS до 1.0/1.1 из ClientHello и несоответствие SNI авторитету CONNECT |
| 9 | [`REL-PROXY-09`](#rel-proxy-09) | High | P0 | Transport (`go-mitmproxy`) | Неперехватываемые паники в горутинах WebSocket `pump` аварийно завершают процесс прокси |
| 10 | [`REL-PROXY-10`](#rel-proxy-10) | High | P0 | Transport (`go-mitmproxy`) | `handleWSS` допускает утечку upstream-сокета, отдаёт HTTP 200 при ошибке dial и не имеет таймаута рукопожатия |
| 11 | [`SEC-SCRIPT-11`](#sec-script-11) | High | P1 | Scripts | YAML-инъекция через невалидируемые переменные/`api.ipify.org` и утечка `LLM_GUARD_ADMIN_KEY` через `curl -H` в `scripts/run-public.sh` |
| 12 | [`DOS-PROXY-12`](#dos-proxy-12) | Medium | P2 | CLI / Proxy / Access | DoS через неаутентифицированные idle-соединения и Slowloris на публичных листенерах и внутри CONNECT-туннелей |
| 13 | [`REL-PROXY-13`](#rel-proxy-13) | Medium | P2 | Guard / Transport | Прерывание потока (`StartStream` fault / mid-stream `Abort`) отдаёт клиенту чистый HTTP 200 OK EOF |
| 14 | [`REL-PROXY-14`](#rel-proxy-14) | Medium | P2 | Guard | Регистрозависимость `Content-Encoding`, рассинхронизация множественных заголовков и отсутствие raw-deflate в SSE-потоке |
| 15 | [`SEC-CLI-15`](#sec-cli-15) | Medium | P2 | CLI / Config | Права каталога SQLite-истории (`0700`) не проверяются при старте |
| 16 | [`SEC-CLI-16`](#sec-cli-16) | Medium | P2 | CLI | Неполная перекрёстная проверка уникальности ключей между публичными ключами и ключами истории |
| 17 | [`REL-CLI-17`](#rel-cli-17) | Medium | P2 | CLI / Tests | Жёсткий `Close()` вместо `Shutdown()`, несинхронизированные фоновые горутины и флаки-гонка закрытия журнала в тестах |
| 18 | [`SEC-MITM-18`](#sec-mitm-18) | Medium | P2 | Transport CA (`cert`) | Доступный всем на чтение `mitmproxy-ca.pem` (`0666`), коллизии 100µs серийных номеров и просроченные кэшированные leaf-сертификаты |
| 19 | [`DOS-MITM-19`](#dos-mitm-19) | Medium | P2 | Transport (`go-mitmproxy`) | Неограниченное потребление памяти и утечки ресурсов (`flowencoding.go`, `sse.go`, `websocket.go`) |
| 20 | [`SEC-ACME-20`](#sec-acme-20) | Low | P3 | ACME / Config | Path traversal через `directory` (`u.Host == ".."`), неполная валидация IP, паника при пустой цепочке и несинхронизированная `writeFile` |
| 21 | [`LOW-PROXY-21`](#low-proxy-21) | Low | P3 | CLI / Transport | Отсутствие HSTS/`nosniff` на `/ca.pem`, утечка listener при ошибке `consoleKey`, права `0666` у `SSLKEYLOGFILE`/`InstanceLogger`, незакрываемые H2-соединения |
| 22 | [`LOW-GUARD-22`](#low-guard-22) | Low | P3 | Guard | Пробелы наблюдаемости (`DeliveryRejected` при `pass`, отсутствие `fl.original` при раннем отказе WS) и отсутствие `:streamRawPredict` для Vertex |
| 23 | [`LOW-SCRIPT-23`](#low-script-23) | Low | P3 | Scripts / Configs | Инъекция git-опций в скриптах, ложное срабатывание `port_busy` на IPv6, отсутствие `/usr/sbin` в `PATH` и дефолт `provider_credentials` в `config.public.example.yaml` |

### Рекомендуемый порядок внедрения (группировка по общим файлам)

1. **Волна P0 (критические обходы защиты и краши процесса)**:
   - Транспортный блок канонизации схемы/авторитета/туннеля (`SEC-PROXY-01`, `SEC-PROXY-03`, `SEC-PROXY-07`) — правятся совместно в `attacker.go`, `entry.go`, `tunnel.go`, `websocket.go`, `console/endpoints/match.go`, `internal/guard/scope.go`.
   - Классификация TLS и egress-контроль (`SEC-PROXY-02`, `SEC-PROXY-04`, `SEC-PROXY-05`).
   - Устойчивость WebSocket-транспорта (`REL-PROXY-09`, `REL-PROXY-10`).
2. **Волна P1 (высокие риски маршрутизации, TLS и операционных скриптов)**:
   - `SEC-PROXY-06`, `SEC-PROXY-08`, `SEC-SCRIPT-11`.
3. **Волна P2 (DoS, надёжность потоков, криптогигиена CA и жизненный цикл CLI)**:
   - `DOS-PROXY-12`, `REL-PROXY-13`, `REL-PROXY-14`, `SEC-CLI-15`, `SEC-CLI-16`, `REL-CLI-17`, `SEC-MITM-18`, `DOS-MITM-19`.
4. **Волна P3 (укрепление ACME, наблюдаемости, прав файлов и скриптов)**:
   - `SEC-ACME-20`, `LOW-PROXY-21`, `LOW-GUARD-22`, `LOW-SCRIPT-23`.

---

## SEC-PROXY-01

### Метаданные
- **Критичность:** Critical
- **Приоритет:** P0
- **Компонент:** `internal/guard`, `console/endpoints`, `third_party/go-mitmproxy/proxy`
- **Локализация:**
  - [internal/guard/addon.go](../../internal/guard/addon.go#L155-L169)
  - [console/endpoints/match.go](../../console/endpoints/match.go#L20-L28), [L106](../../console/endpoints/match.go#L106), [L126](../../console/endpoints/match.go#L126), [L136](../../console/endpoints/match.go#L136)
  - [third_party/go-mitmproxy/proxy/attacker.go](../../third_party/go-mitmproxy/proxy/attacker.go#L179-L201)
  - [third_party/go-mitmproxy/proxy/tunnel.go](../../third_party/go-mitmproxy/proxy/tunnel.go#L113-L136)
  - [third_party/go-mitmproxy/proxy/entry.go](../../third_party/go-mitmproxy/proxy/entry.go#L229-L232)
  - [third_party/go-mitmproxy/proxy/websocket.go](../../third_party/go-mitmproxy/proxy/websocket.go#L296-L304)
  - [internal/guard/scope.go](../../internal/guard/scope.go#L52)

### Описание проблемы и первопричина
Реестр конечных точек (`console/endpoints`) компилирует все правила исключительно со схемами `"http"` или `"https"` ([match.go](../../console/endpoints/match.go#L42)). При сопоставлении входящего запроса:
- `Catalog.Match(u)` ([match.go](../../console/endpoints/match.go#L106)) проверяет строгое равенство `u.Scheme == r.scheme` и `effectivePort(u) == r.port`, где `effectivePort` ([match.go](../../console/endpoints/match.go#L20-L28)) возвращает `"443"` только при `u.Scheme == "https"`, а для `"wss"` ошибочно возвращает `"80"`.
- `Catalog.Unregistered(u, method)` ([match.go](../../console/endpoints/match.go#L126), [L136](../../console/endpoints/match.go#L136)) также проверяет строгое равенство `u.Scheme == r.scheme`.

В транспортном слое `go-mitmproxy`:
1. В `attacker.ServeHTTP` ([attacker.go](../../third_party/go-mitmproxy/proxy/attacker.go#L179-L187)) схема заполняется только если `req.URL.Scheme == ""`. Если клиент внутри TLS `CONNECT`-туннеля отправляет запрос в absolute-form (`GET wss://api.openai.com:443/v1/realtime HTTP/1.1` или `GET HTTPS://api.openai.com/v1/responses HTTP/1.1`), `req.URL.Scheme` остаётся `"wss"` (или `"HTTPS"`).
2. В `tunnel.go` ([tunnel.go](../../third_party/go-mitmproxy/proxy/tunnel.go#L113-L136)) `misdirected(req)` вызывает `canonicalAuthority(authority, req.URL.Scheme)`, где порт по умолчанию `"443"` выбирается лишь для `scheme == "https"`. При явном указании порта `:443` (например, `wss://api.openai.com:443/...` и `Host: api.openai.com:443`) `misdirected(req)` возвращает `false`!
3. В `entry.ServeHTTP` ([entry.go](../../third_party/go-mitmproxy/proxy/entry.go#L229-L232)) absolute-form WebSocket-запрос `GET wss://api.openai.com/v1/realtime HTTP/1.1` передаётся напрямую в `proxy.webSocketHandler.serve(res, req)` с `req.URL.Scheme == "wss"`.
4. В `Addon.Requestheaders` ([addon.go](../../internal/guard/addon.go#L155-L169)):
   - `catalog.Match(r.URL)` возвращает `false` (так как `"wss" != "https"`).
   - `catalog.Unregistered(r.URL, r.Method)` возвращает `false` (по той же причине).
   - Если путь не попадает в `catalog.Compatible` (например, `/v1/realtime` или любой незарегистрированный путь провайдера), `known == false` и `Requestheaders` завершает обработку (`return` на строке 169) без создания `flow` и без установки `WebSocketRelay`.
5. Далее `webSocketHandler.handleWSS` ([websocket.go](../../third_party/go-mitmproxy/proxy/websocket.go#L296-L304)) интерпретирует любую схему кроме `"http"`/`"ws"` как `"wss://"` и устанавливает незамаскированное TLS WebSocket-соединение с провайдером.
6. Дополнительно в `internal/guard/scope.go` ([scope.go](../../internal/guard/scope.go#L52)) вычисление `backend()` включает `strings.ToLower(r.URL.Scheme + "://" + r.URL.Host)` — без канонизации `wss`→`https` и `ws`→`http` (и порта по умолчанию) HTTP- и WebSocket-обмены с одним провайдером получат разные `Backend` хэши и разорвут историю продолжений (`previous_response_id`).

### Влияние и сценарий воспроизведения
- **Влияние:** Полный обход маскирования, блокировки неподдерживаемых WebSocket-эндпоинтов, политики `Unregistered` (S17) и журналирования на любых провайдерах (включая `api.openai.com/v1/realtime` и незарегистрированные WebSocket-пути) даже при строгой политике `on_unsupported: block`.
- **Сценарий воспроизведения:**
  1. Открыть `CONNECT api.openai.com:443 HTTP/1.1` через прокси (или отправить absolute-form напрямую на plain HTTP порт прокси).
  2. Внутри TLS-туннеля отправить:
     ```http
     GET wss://api.openai.com:443/v1/realtime?model=gpt-4o-realtime HTTP/1.1
     Host: api.openai.com:443
     Upgrade: websocket
     Connection: Upgrade
     Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==
     Sec-WebSocket-Version: 13
     ```
  3. `misdirected` пропустит запрос (авторитеты совпадают с `:443`), `Catalog.Match` и `Catalog.Unregistered` вернут `false`, `WebSocketRelay` не подключится, а `handleWSS` установит прозрачный WebSocket-туннель к `wss://api.openai.com:443/v1/realtime` с передачей секретов в открытом виде.

### Метод исправления
Необходима многоуровневая защита (defense-in-depth) на всех трёх слоях:

1. **Канонизация и строгая валидация схемы в `third_party/go-mitmproxy/proxy`:**
   - В [tunnel.go](../../third_party/go-mitmproxy/proxy/tunnel.go#L113-L136) добавить функцию `canonicalScheme(scheme string) string` и валидацию соответствия схемы типу туннеля (`tls` vs plain):
     ```go
     func normalizeTunnelScheme(req *http.Request, isTLS bool) bool {
         want := "http"
         if isTLS {
             want = "https"
         }
         s := strings.ToLower(req.URL.Scheme)
         switch s {
         case "":
             req.URL.Scheme = want
             return true
         case "http", "https":
             if s != want {
                 return false
             }
             req.URL.Scheme = want
             return true
         case "ws", "wss":
             if !isWebSocketUpgrade(req) {
                 return false
             }
             if (s == "wss") != isTLS {
                 return false
             }
             req.URL.Scheme = want
             return true
         default:
             return false
         }
     }
     ```
   - В [attacker.go](../../third_party/go-mitmproxy/proxy/attacker.go#L179-L196) заменить блок заполнения `req.URL.Scheme` вызовом `normalizeTunnelScheme(req, connCtx.ClientConn.Tls)`. При возврате `false` отвечать `421 Misdirected Request` (или `400 Bad Request` с `{"reason":"invalid_scheme"}`) до вызова аддонов и `webSocketHandler.serve`.
   - В `canonicalAuthority` ([tunnel.go](../../third_party/go-mitmproxy/proxy/tunnel.go#L124-L136)) сравнивать `strings.ToLower(scheme)` для `"https"` и `"wss"` → `"443"`.
   - В [entry.go](../../third_party/go-mitmproxy/proxy/entry.go#L227-L232) для absolute-form WebSocket upgrade нормализовать `req.URL.Scheme = strings.ToLower(req.URL.Scheme)` и разрешать только `"http"` / `"ws"` (либо явно отклонять недопустимые схемы — подробнее совместно с `SEC-PROXY-07`), канонизируя схему в `"http"` (или `"https"` если явно разрешён TLS) до передачи в `webSocketHandler.serve`.
   - В [websocket.go](../../third_party/go-mitmproxy/proxy/websocket.go#L296-L304) определять целевую схему по нормализованному `strings.ToLower(req.URL.Scheme)`: только `"http"`/`"ws"` → `"ws"`, `"https"`/`"wss"` → `"wss"`, иначе возвращать ошибку (`400 Bad Request`).

2. **Устойчивость сопоставления в `console/endpoints/match.go`:**
   - В [match.go](../../console/endpoints/match.go#L20-L28), [L99-L142](../../console/endpoints/match.go#L99-L142) добавить хелпер `canonicalScheme(scheme string) string`:
     ```go
     func canonicalScheme(scheme string) string {
         switch strings.ToLower(scheme) {
         case "wss", "https":
             return "https"
         case "ws", "http":
             return "http"
         default:
             return strings.ToLower(scheme)
         }
     }
     ```
   - Использовать `canonicalScheme(u.Scheme)` в `effectivePort(u)`, `Catalog.Match(u)` (строка 106) и `Catalog.Unregistered(u, method)` (строки 126, 136).

3. **Канонизация origin в `internal/guard/scope.go`:**
   - В [scope.go](../../internal/guard/scope.go#L52) нормализовать схему (`ws`→`http`, `wss`→`https`) и канонизировать хост/порт:
     ```go
     scheme := strings.ToLower(r.URL.Scheme)
     switch scheme {
     case "ws":
         scheme = "http"
     case "wss":
         scheme = "https"
     }
     add(scheme + "://" + strings.ToLower(r.URL.Host))
     ```

### Граничные случаи и совместимость
- Легитимные WebSocket-клиенты (`gorilla/websocket`, Node `ws`, `undici`, браузеры) внутри `CONNECT`-туннеля отправляют origin-form (`GET /v1/responses HTTP/1.1`), для которых `req.URL.Scheme` пуста и устанавливается в `"https"`/`"http"` как прежде.
- Клиенты, отправляющие absolute-form `GET ws://host/path HTTP/1.1` на plain HTTP прокси (как проверяется в `TestWebSocketAbsoluteFormRelayed`), сохраняют работоспособность, но теперь гарантированно проходят `Catalog.Match`, `Unregistered` и `WebSocketRelay`.
- Необходимо обновить [third_party/go-mitmproxy/GUARD-PATCH.md](../../third_party/go-mitmproxy/GUARD-PATCH.md) с описанием нормализации схем в `attacker.ServeHTTP` и `entry.ServeHTTP`.

### Критерии приёмки и тест-план
- **Unit-тесты `console/endpoints`:** `TestCatalogMatchAndUnregisteredCanonicalSchemes` — проверка `wss://`, `ws://`, `HTTPS://`, `WSS://` (с явным портом `:443`/`:80` и без) в `Catalog.Match` и `Catalog.Unregistered`.
- **Unit-тесты `internal/guard`:** `TestScopeBackendConsistentAcrossHTTPAndWS` — проверка идентичности `backend()` для `https://` и `wss://`.
- **E2E-тесты `internal/guard`:**
  - `TestWebSocketSchemeMismatchCannotBypassCatalog` — отправка `GET wss://provider:443/v1/responses`, `GET wss://provider:443/unregistered`, `GET WSS://provider:443/v1/realtime` внутри TLS `CONNECT`-туннеля и напрямую в absolute-form: при `on_unsupported: block` провайдер получает **0** подключений, клиент получает `422`/`400`/`421`, а зарегистрированный WS-эндпоинт с протоколом проходит через `WebSocketRelay`.
  - Команда проверки: `go test -race ./console/endpoints ./internal/guard ./third_party/go-mitmproxy/proxy`.

---

## SEC-PROXY-02

### Метаданные
- **Критичность:** High
- **Приоритет:** P0
- **Компонент:** `third_party/go-mitmproxy/internal/helper`, `third_party/go-mitmproxy/proxy`
- **Локализация:**
  - [third_party/go-mitmproxy/internal/helper/helper.go](../../third_party/go-mitmproxy/internal/helper/helper.go#L66-L72)
  - [third_party/go-mitmproxy/proxy/entry.go](../../third_party/go-mitmproxy/proxy/entry.go#L354-L403)
  - [third_party/go-mitmproxy/proxy/tunnel.go](../../third_party/go-mitmproxy/proxy/tunnel.go#L77-L90)

### Описание проблемы и первопричина
После установки `CONNECT`-туннеля `entry.httpsDialFirstAttack` ([entry.go](../../third_party/go-mitmproxy/proxy/entry.go#L354-L368)) и `entry.httpsDialLazyAttack` ([entry.go](../../third_party/go-mitmproxy/proxy/entry.go#L384-L403)) подглядывают первые 3 байта (`Peek(3)`) и вызывают `helper.IsTls(peek)`.

Реализация `helper.IsTls` ([helper.go](../../third_party/go-mitmproxy/internal/helper/helper.go#L66-L72)):
```go
func IsTls(buf []byte) bool {
	if buf[0] == 0x16 && buf[1] == 0x03 && buf[2] <= 0x03 {
		return true
	} else {
		return false
	}
}
```
Проблема состоит из двух факторов:
1. Согласно RFC 8446 §5.1, в TLS 1.3 поле `legacy_record_version` в заголовке TLS-записи носит устаревший характер и должно игнорироваться серверами; на практике OpenSSL, BoringSSL, Go `crypto/tls`, Cloudflare, Google и OpenAI принимают `ClientHello` с заголовком записи `0x16 0x03 0x04` (TLS 1.3 record version) и иными значениями `buf[2] > 0x03` (до `0xFF`).
2. Если клиент отправляет TLS `ClientHello` с `buf[2] = 0x04` (например, `16 03 04 ...`), `helper.IsTls` возвращает `false`! Управление переходит в `e.serveTunnel` ([tunnel.go](../../third_party/go-mitmproxy/proxy/tunnel.go#L77-L90)), где `plainHTTP` видит первый байт `0x16` (не является RFC 9110 `tchar` или пробелом) и возвращает `isHTTP = false`. В результате строка 86 вызывает `transfer(logger, conn, cconn)` — **прямой raw TCP passthrough** к upstream-серверу без расшифровки TLS и в обход всех аддонов `llm-guard`!
3. Дополнительно `helper.IsTls` не проверяет `len(buf) >= 3`, что несёт риск паники при вызове с коротким срезом.

### Влияние и сценарий воспроизведения
- **Влияние:** Любой клиент (или вредоносный агент/плагин, контролирующий TLS-стек) может полностью обойти MITM-перехват, маскирование PII/секретов, политику `on_unsupported` и аудит-журнал для любого AI-провайдера, просто выставив байт `legacy_record_version` = `0x03 0x04` в первой TLS-записи ClientHello.
- **Сценарий воспроизведения:**
  1. Клиент устанавливает `CONNECT api.openai.com:443 HTTP/1.1` через прокси.
  2. Клиент формирует стандартный TLS 1.3 `ClientHello`, но заменяет байты 1–2 заголовка записи с `0x03 0x01` на `0x03 0x04` (`16 03 04 ...`).
  3. `helper.IsTls([]byte{0x16, 0x03, 0x04})` возвращает `false`.
  4. `plainHTTP` возвращает `false`.
  5. `serveTunnel` запускает `transfer(logger, conn, cconn)` — провайдер успешно завершает TLS 1.3 handshake напрямую с клиентом (без MITM CA), клиент отправляет незамаскированные секреты в `/v1/responses`, журнал `llm-guard` пуст.

### Метод исправления
1. **Расширить распознавание TLS в [third_party/go-mitmproxy/internal/helper/helper.go](../../third_party/go-mitmproxy/internal/helper/helper.go#L66-L72):**
   - Классифицировать как TLS любую запись Handshake (`0x16`) с мажорным байтом `0x03` (при любом `buf[2]`, включая `0x04`..`0xFF`), а также защититься от короткого буфера и legacy SSLv2 ClientHello (`buf[0]&0x80 != 0 && buf[2] == 0x01`):
     ```go
     func IsTls(buf []byte) bool {
         if len(buf) < 3 {
             return false
         }
         // TLS record layer: ContentType Handshake (0x16), major version 0x03
         // (RFC 8446 §5.1 requires ignoring legacy_record_version minor byte).
         if buf[0] == 0x16 && buf[1] == 0x03 {
             return true
         }
         // SSLv2-compatible ClientHello (high bit set on 2-byte length, msg_type=0x01).
         if buf[0]&0x80 != 0 && buf[2] == 0x01 {
             return true
         }
         return false
     }
     ```
   - При таком подходе любой TLS-подобный ClientHello (включая `0x16 0x03 0x04` или нестандартные версии) гарантированно попадёт в `tls.Server` (`httpsTlsDial` / `httpsLazyAttack`), который либо корректно выполнит MITM (Go `crypto/tls` принимает `0x0304` на первом ClientHello), либо завершит соединение с TLS alert (**fail-closed** вместо silent passthrough).
2. **Опция запрета raw TCP passthrough на перехватываемых туннелях (`Options.DenyRawTunnel`):**
   - В [proxy.go](../../third_party/go-mitmproxy/proxy/proxy.go#L18-L34) добавить `DenyRawTunnel bool` (или колбэк `AllowRawTunnel func(authority string) bool`).
   - В [tunnel.go](../../third_party/go-mitmproxy/proxy/tunnel.go#L85-L90): если `!isHTTP` и `e.proxy.Opts.DenyRawTunnel` (например, в публичном режиме `llm-guard` на порту 443, где разрешён только HTTPS/HTTP, или для всех хостов из реестра провайдеров), закрывать `cconn` и `conn` с логированием вместо `transfer(logger, conn, cconn)`.

### Граничные случаи и совместимость
- `TestTunnelKeepsOtherProtocols` (SSH-баннер `SSH-2.0-...` поверх CONNECT, задокументировано в [GUARD-PATCH.md](../../third_party/go-mitmproxy/GUARD-PATCH.md#L60-L66)) не затрагивается: первый байт `'S'` (`0x53`) не равен `0x16` и не имеет старшего бита `0x80`, поэтому в локальном режиме SSH-туннели продолжают работать.
- Если включить `DenyRawTunnel: true` в публичном режиме (`pub != nil` в `cmd/llm-guard/main.go`), не-HTTP/не-TLS протоколы (например, SSH поверх порта 443) потребуют явного добавления хоста в `intercept.bypass`, что является ожидаемым и безопасным поведением для публичного прокси.
- Обновить [third_party/go-mitmproxy/GUARD-PATCH.md](../../third_party/go-mitmproxy/GUARD-PATCH.md).

### Критерии приёмки и тест-план
- **Unit-тесты `third_party/go-mitmproxy/internal/helper`:** `TestIsTls` — проверить `0x16 0x03 0x00`..`0x04`, `0x16 0x03 0xFF`, SSLv2 ClientHello `0x80 0x2e 0x01`, пустой/короткий срез (без паники), а также `SSH-2.0-` (`false`) и `GET` (`false`).
- **E2E-тесты `internal/guard`:** `TestTLSRecordVersion0304CannotBypassMITM` — отправить реальный TLS 1.3 `ClientHello` с заголовком `0x16 0x03 0x04` к провайдеру через `CONNECT`: соединение либо успешно перехватывается и маскируется MITM-прокси, либо отклоняется с ошибкой рукопожатия, но **никогда** не проксируется напрямую в обход аддона (`provider` не видит немаскированных секретов).
- Команда: `go test -race ./third_party/go-mitmproxy/... ./internal/guard`.

---

## SEC-PROXY-03

### Метаданные
- **Критичность:** High
- **Приоритет:** P0
- **Компонент:** `third_party/go-mitmproxy/proxy`
- **Локализация:**
  - [third_party/go-mitmproxy/proxy/attacker.go](../../third_party/go-mitmproxy/proxy/attacker.go#L179-L196), [L224-L236](../../third_party/go-mitmproxy/proxy/attacker.go#L224-L236), [L299-L311](../../third_party/go-mitmproxy/proxy/attacker.go#L299-L311)
  - [third_party/go-mitmproxy/proxy/tunnel.go](../../third_party/go-mitmproxy/proxy/tunnel.go#L91-L102)

### Описание проблемы и первопричина
Для проксирования запросов внутри туннеля `go-mitmproxy` создаёт персональный `serverConn.client` (`*http.Client`), привязанный к уже открытому соединению:
1. В `serverTlsHandshake` ([attacker.go](../../third_party/go-mitmproxy/proxy/attacker.go#L299-L311)) на `http.Transport` задан **только** `DialTLSContext` (возвращает `serverTlsConn`), тогда как **`DialContext` остаётся `nil`**!
2. В `serveTunnel` ([tunnel.go](../../third_party/go-mitmproxy/proxy/tunnel.go#L91-L102)) и `initHttpDialFn` ([attacker.go](../../third_party/go-mitmproxy/proxy/attacker.go#L224-L236)) на `http.Transport` задан **только** `DialContext` (возвращает `conn`/`cw`), тогда как **`DialTLSContext` остаётся `nil`**!
3. В `attacker.ServeHTTP` ([attacker.go](../../third_party/go-mitmproxy/proxy/attacker.go#L179-L196)) при наличии явной схемы в absolute-form запросе (`req.URL.Scheme != ""`) не проверяется, соответствует ли схема типу туннеля (`connCtx.ClientConn.Tls`), а `misdirected(req)` сравнивает только авторитеты (host+port).

Если клиент внутри TLS `CONNECT`-туннеля (`CONNECT rebind.evil:443`) отправляет absolute-form запрос со схемой `http://`:
`GET http://rebind.evil:443/latest/meta-data/ HTTP/1.1`
`Host: rebind.evil:443`
- `req.URL.Scheme` остаётся `"http"` (строки 179–187 не перезаписывают его).
- `misdirected(req)` видит совпадение `rebind.evil:443 == rebind.evil:443` и пропускает запрос.
- `rawReqUrlScheme == f.Request.URL.Scheme`, поэтому `useSeparateClient == false`.
- `f.ConnContext.ServerConn.client.Do(proxyReq)` видит схему `"http"`, игнорирует `DialTLSContext` и вызывает стандартный `net/http` `DialContext` по умолчанию (`zeroDialer`) — **в обход `Options.DialControl` (`access.DialControl`)**!

Зеркальная проблема возникает в plain HTTP `CONNECT`-туннеле (`CONNECT rebind.evil:443` → `GET https://rebind.evil:443/`): `serveTunnel` имеет `DialTLSContext == nil`, поэтому `http.Transport` выполняет новый TLS-dial через стандартный `net.Dialer` без `access.DialControl`!

### Влияние и сценарий воспроизведения
- **Влияние:** Полный обход SSRF-защиты `access.DialControl` в публичном режиме через DNS rebinding (первый DNS-ответ на этапе `CONNECT` указывает на публичный IP для прохождения `DialControl`, второй DNS-ответ при повторном `DialContext`/`DialTLSContext` — на `127.0.0.1`, `169.254.169.254` или внутренние сервисы корпоративной сети). Также возможен обход `Proxy: nil` на `Transport`, если `HTTP_PROXY` выставлен в окружении.
- **Сценарий воспроизведения:**
  1. Настроить домен `rebind.attacker.test` с TTL=0, отдающий сначала публичный IP (отвечающий TLS на 443), затем `127.0.0.1` (или `169.254.169.254`).
  2. Аутентифицированный клиент открывает `CONNECT rebind.attacker.test:443` на публичный прокси `llm-guard`.
  3. Внутри TLS-туннеля клиент шлёт `GET http://rebind.attacker.test:443/secret HTTP/1.1` с `Host: rebind.attacker.test:443`.
  4. `serverConn.client.Transport` открывает новое TCP-соединение напрямую к `127.0.0.1:443` без вызова `access.DialControl`.

### Метод исправления
1. **Запрет несоответствия схемы в `attacker.ServeHTTP` ([attacker.go](../../third_party/go-mitmproxy/proxy/attacker.go#L179-L196)):**
   - Совместно с `SEC-PROXY-01` вызывать `normalizeTunnelScheme(req, connCtx.ClientConn.Tls)` и отклонять запрос с `421 Misdirected Request` при любом расхождении между схемой URL и типом туннеля (`Tls == true` допускает только `https` / `wss` для WS; `Tls == false` — только `http` / `ws` для WS).
2. **Явная блокировка противоположного диалера на каждом `http.Transport` (fail-closed):**
   - Объявить общий запрещающий диалер в `third_party/go-mitmproxy/proxy/attacker.go`:
     ```go
     var errTunnelSchemeMismatch = errors.New("request scheme does not match tunnel transport")

     func denyDialContext(context.Context, string, string) (net.Conn, error) {
         return nil, errTunnelSchemeMismatch
     }
     func denyDialTLSContext(context.Context, string, string) (net.Conn, error) {
         return nil, errTunnelSchemeMismatch
     }
     ```
   - В `serverTlsHandshake` ([attacker.go](../../third_party/go-mitmproxy/proxy/attacker.go#L299-L311)):
     ```go
     Transport: &http.Transport{
         Proxy:       nil,
         DialContext: denyDialContext,
         DialTLSContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
             return serverTlsConn, nil
         },
         ForceAttemptHTTP2:  true,
         DisableCompression: true,
     },
     ```
   - В `serveTunnel` ([tunnel.go](../../third_party/go-mitmproxy/proxy/tunnel.go#L91-L102)) и `initHttpDialFn` ([attacker.go](../../third_party/go-mitmproxy/proxy/attacker.go#L224-L236)):
     ```go
     Transport: &http.Transport{
         Proxy: nil,
         DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
             return conn, nil // или cw
         },
         DialTLSContext:     denyDialTLSContext,
         ForceAttemptHTTP2:  false,
         DisableCompression: true,
     },
     ```
   - Примечание: если `DialTLSContext`/`DialContext` вызывается повторно после закрытия одного pre-dialed соединения (например, из-за ретрая `http.Transport`), нужно убедиться, что не возвращается уже закрытый сокет без контроля. (Опционально выдавать pre-dialed `conn` однократно через `sync.Once` или проверять, что сокет ещё открыт.)

### Граничные случаи и совместимость
- Легитимный трафик внутри TLS-туннеля всегда имеет схему `https`, а внутри plain-туннеля — `http`, поэтому блокировка противоположного диалера не влияет ни на один корректный сценарий.
- Если аддон намеренно меняет `f.Request.URL.Scheme` в `Requestheaders`, в `attacker.go:622` сработает `useSeparateClient = true` и запрос пойдёт через `a.client`, у которого уже задан `DialContext: proxy.dialer().DialContext` (с `DialControl`).
- Задокументировать изменение в [third_party/go-mitmproxy/GUARD-PATCH.md](../../third_party/go-mitmproxy/GUARD-PATCH.md).

### Критерии приёмки и тест-план
- **Unit/Integration-тесты `third_party/go-mitmproxy/proxy`:**
  - `TestTunnelRejectsSchemeMismatchHTTPInTLS` — `CONNECT host:443` + TLS + `GET http://host:443/` возвращает `421` и не вызывает никаких дополнительных `DialContext`.
  - `TestTunnelRejectsSchemeMismatchHTTPSInPlain` — `CONNECT host:80` + plain HTTP + `GET https://host:80/` возвращает `421` и не вызывает `DialTLSContext`.
  - `TestServerConnTransportDeniesOppositeScheme` — прямая проверка, что `serverConn.client.Transport` после `serverTlsHandshake` возвращает ошибку при `http://`, а после `serveTunnel` — при `https://`.
- Команда: `go test -race ./third_party/go-mitmproxy/proxy ./cmd/llm-guard`.

---

## SEC-PROXY-04

### Метаданные
- **Критичность:** High
- **Приоритет:** P0
- **Компонент:** `third_party/go-mitmproxy/proxy`, `third_party/go-mitmproxy/internal/helper`, `cmd/llm-guard`
- **Локализация:**
  - [third_party/go-mitmproxy/proxy/proxy.go](../../third_party/go-mitmproxy/proxy/proxy.go#L146-L170)
  - [third_party/go-mitmproxy/internal/helper/proxy.go](../../third_party/go-mitmproxy/internal/helper/proxy.go#L20-L55)
  - [third_party/go-mitmproxy/proxy/attacker.go](../../third_party/go-mitmproxy/proxy/attacker.go#L78-L80)
  - [cmd/llm-guard/main.go](../../cmd/llm-guard/main.go#L85-L90)

### Описание проблемы и первопричина
В публичном режиме `llm-guard` настраивает политику egress-фильтрации через `opts.DialControl = access.DialControl(...)` ([main.go](../../cmd/llm-guard/main.go#L88)). Однако в `go-mitmproxy`:
1. `Proxy.getUpstreamProxyUrl` ([proxy.go](../../third_party/go-mitmproxy/proxy/proxy.go#L146-L155)) при незаданном `Opts.Upstream` автоматически вызывает `http.ProxyFromEnvironment(cReq)`, читая переменные окружения `HTTPS_PROXY` / `HTTP_PROXY` / `ALL_PROXY`.
2. Если `proxyUrl != nil`, `Proxy.getUpstreamConn` ([proxy.go](../../third_party/go-mitmproxy/proxy/proxy.go#L164-L166)) вызывает `helper.GetProxyConn(ctx, proxyUrl, address, proxy.Opts.SslInsecure)`.
3. Внутри `helper.GetProxyConn` ([helper/proxy.go](../../third_party/go-mitmproxy/internal/helper/proxy.go#L20-L55)):
   - для `socks5` используется `proxy.SOCKS5("tcp", proxyUrl.Host, proxyAuth, proxy.Direct)` (строка 31) — **без `DialControl` и без таймаута**;
   - для `http`/`https` используется `(&net.Dialer{}).DialContext(ctx, "tcp", proxyUrl.Host)` (строка 44) — **без `DialControl` и без таймаута**!
4. Фундаментальная проблема безопасности: даже если применить `DialControl` к TCP-соединению до самого upstream-прокси, **DNS-резолвинг и подключение к конечному `address` выполняет upstream-прокси**, а не `llm-guard`. Следовательно, политика `access.DialControl` (запрет приватных сетей `10.0.0.0/8`, `127.0.0.1`, `169.254.169.254`, IPv6 link-local и неразрешённых портов) **полностью обходится**!

### Влияние и сценарий воспроизведения
- **Влияние:** Если в среде запуска `llm-guard` (контейнер, корпоративный сервер, systemd-сессия, унаследованный shell) случайно или злонамеренно установлена переменная `HTTPS_PROXY`/`HTTP_PROXY`, публичный прокси `llm-guard` молча перенаправляет весь исходящий трафик через внешний/локальный прокси в обход `access.DialControl`, открывая SSRF во внутренние сети, доступные этому прокси. Кроме того, при `(&net.Dialer{})` без `Timeout` зависший upstream-прокси способен блокировать горутины на время TCP SYN-ретраев ОС.
- **Сценарий воспроизведения:**
  1. Запустить публичный `llm-guard` с `HTTPS_PROXY=http://127.0.0.1:3128` в окружении.
  2. Отправить `CONNECT 169.254.169.254:443` (или домен, резолвящийся в `10.0.0.1`) через публичный прокси.
  3. `getUpstreamProxyUrl` возвращает `http://127.0.0.1:3128`; `helper.GetProxyConn` соединяется с `127.0.0.1:3128` без `DialControl` и просит его открыть туннель к `169.254.169.254:443`.

### Метод исправления
1. **Запрет неявного upstream-прокси при активном `DialControl` (`third_party/go-mitmproxy/proxy/proxy.go`):**
   - В `NewProxy` ([proxy.go](../../third_party/go-mitmproxy/proxy/proxy.go#L56-L78)): если `opts.DialControl != nil && opts.Upstream != ""`, возвращать ошибку конфигурации (`errors.New("Options.Upstream cannot be combined with Options.DialControl: upstream proxy bypasses destination IP vetting")`).
   - В `getUpstreamProxyUrl` ([proxy.go](../../third_party/go-mitmproxy/proxy/proxy.go#L146-L155)): если `proxy.Opts.DialControl != nil` (и не задан явный программный `proxy.upstreamProxy`), **не вызывать `http.ProxyFromEnvironment`**, а возвращать `nil, nil`.
   - Дополнительно добавить явный флаг `Options.DisableEnvProxy bool` и выставлять `DisableEnvProxy: true` в `cmd/llm-guard/main.go` для публичного режима (а в `a.client.Transport` при `DialControl != nil` выставлять `Proxy: nil`, если `upstreamProxy == nil`).
2. **Проброс `*net.Dialer` в `helper.GetProxyConn` ([third_party/go-mitmproxy/internal/helper/proxy.go](../../third_party/go-mitmproxy/internal/helper/proxy.go#L20-L55)):**
   - Изменить сигнатуру на `GetProxyConn(ctx context.Context, dialer *net.Dialer, proxyUrl *url.URL, address string, sslInsecure bool) (net.Conn, error)` (при `dialer == nil` использовать `&net.Dialer{Timeout: 30 * time.Second, KeepAlive: 30 * time.Second}`).
   - Для `socks5` передавать `dialer` вместо `proxy.Direct`: `proxy.SOCKS5("tcp", proxyUrl.Host, proxyAuth, dialer)`.
   - Для `http`/`https` использовать `dialer.DialContext(ctx, "tcp", proxyUrl.Host)`.
   - В [proxy.go](../../third_party/go-mitmproxy/proxy/proxy.go#L165) передавать `proxy.dialer()` в `helper.GetProxyConn`.

### Граничные случаи и совместимость
- В локальном режиме `llm-guard` (`pub == nil`, `DialControl == nil`) поведение корпоративного `HTTPS_PROXY` из окружения сохраняется полностью (важно для разработчиков за корпоративным прокси).
- В публичном режиме (`pub != nil`) `HTTPS_PROXY`/`HTTP_PROXY` из окружения процесса игнорируются, чтобы не подорвать `access.DialControl` — это защищает от частой ошибки, когда оператор экспортирует `HTTPS_PROXY` в том же терминале, где запускает `llm-guard`.
- Обновить [third_party/go-mitmproxy/GUARD-PATCH.md](../../third_party/go-mitmproxy/GUARD-PATCH.md).

### Критерии приёмки и тест-план
- **Unit-тесты `third_party/go-mitmproxy/proxy`:**
  - `TestDialControlIgnoresEnvProxy` — установить `t.Setenv("HTTPS_PROXY", ...)` и `t.Setenv("HTTP_PROXY", ...)` при заданном `Options.DialControl`; убедиться, что `getUpstreamProxyUrl` возвращает `nil, nil`, а `DialControl` вызывается для реального адреса назначения.
  - `TestNewProxyRejectsUpstreamWithDialControl` — убедиться, что `NewProxy(&Options{DialControl: ..., Upstream: "http://127.0.0.1:8888"})` возвращает ошибку.
  - `TestGetProxyConnUsesProvidedDialer` — проверить, что `helper.GetProxyConn` использует переданный `*net.Dialer` (включая `Control` и `Timeout`) для HTTP, HTTPS и SOCKS5 прокси.
- Команда: `go test -race ./third_party/go-mitmproxy/... ./cmd/llm-guard`.

---

## SEC-PROXY-05

### Метаданные
- **Критичность:** High
- **Приоритет:** P0
- **Компонент:** `internal/access`
- **Локализация:**
  - [internal/access/proxy.go](../../internal/access/proxy.go#L64-L111)

### Описание проблемы и первопричина
В `internal/access/proxy.go`:
- `DialControl` ([proxy.go](../../internal/access/proxy.go#L64-L81)) разбирает `address` через `netip.ParseAddrPort(address)`, выполняет `ip := ap.Addr().Unmap()` (строка 70) и вызывает `Public(ip)` (строка 76).
- `Public(ip netip.Addr)` ([proxy.go](../../internal/access/proxy.go#L99-L111)) проверяет стандартные предикаты (`IsLoopback`, `IsPrivate`, `IsLinkLocalUnicast`, и т.д.), а затем в цикле проверяет принадлежность к списку `nonPublic` (`p.Contains(ip)` на строках 105–109).

В стандартной библиотеке Go `net/netip` метод **`Prefix.Contains(ip)` всегда возвращает `false` для любого IPv6-адреса с непустой зоной (`ip.Zone() != ""`)**! При этом `ip.Unmap()` сохраняет зону IPv6 без изменений.

В результате для всех IPv6-адресов из списка `nonPublic` ([proxy.go](../../internal/access/proxy.go#L89-L95)):
- `fec0::1%eth0` (site-local `fec0::/10`),
- `64:ff9b::127.0.0.1%eth0` / `64:ff9b::7f00:1%eth0` (NAT64 `64:ff9b::/96`),
- `64:ff9b:1::1%eth0` (local-use NAT64 `64:ff9b:1::/48`),
- `::7f00:1%eth0` (IPv4-compatible `::/96`),
- `100::1%eth0` (discard `100::/64`),
- `2001::1%eth0` (Teredo `2001::/32`),
- `2002::1%eth0` (6to4 `2002::/16`),

все методы `ip.IsLoopback()`, `ip.IsPrivate()`, `ip.IsLinkLocalUnicast()` и др. возвращают `false`, а затем **каждый** вызов `p.Contains(ip)` в цикле `nonPublic` также возвращает `false` из-за наличия Zone ID `%eth0`! В итоге `access.Public` возвращает **`true`**, и `access.DialControl` разрешает исходящее соединение!

### Влияние и сценарий воспроизведения
- **Влияние:** Обход egress-политики в публичном режиме на хостах с IPv6 (в частности, доступ к устаревшим site-local сетям `fec0::/10`, внутренним NAT64-шлюзам `64:ff9b::/96` и `64:ff9b:1::/48`, транслирующим трафик во внутренний IPv4 `127.0.0.1`/`10.0.0.0/8`/`169.254.169.254`, а также туннельным механизмам Teredo/6to4).
- **Сценарий воспроизведения:**
  1. Вызвать `access.Public(netip.MustParseAddr("64:ff9b::7f00:1%eth0"))` или `access.Public(netip.MustParseAddr("fec0::1%eth0"))`.
  2. Текущая реализация возвращает `true`.
  3. Через публичный прокси: `CONNECT [64:ff9b::169.254.169.254%eth0]:443 HTTP/1.1` (или `CONNECT [fec0::1%eth0]:443 HTTP/1.1`) проходит `DialControl` и инициирует TCP-подключение на интерфейсе `eth0`.

### Метод исправления
В [internal/access/proxy.go](../../internal/access/proxy.go#L64-L111):
1. **В `Public(ip netip.Addr) bool` (строки 99–111):** немедленно отклонять любой адрес с непустым Zone ID (`ip.Zone() != ""`), поскольку IPv6-адрес с привязкой к локальному сетевому интерфейсу по определению не может быть глобально маршрутизируемым публичным адресом:
   ```go
   func Public(ip netip.Addr) bool {
       ip = ip.Unmap()
       if !ip.IsValid() || ip.Zone() != "" || ip.IsLoopback() || ip.IsPrivate() || ip.IsUnspecified() || ip.IsLinkLocalUnicast() ||
           ip.IsMulticast() || ip.IsLinkLocalMulticast() || ip.IsInterfaceLocalMulticast() {
           return false
       }
       for _, p := range nonPublic {
           if p.Contains(ip) {
               return false
           }
       }
       return true
   }
   ```
2. **В `DialControl` (строки 64–81):** также отклонять адреса с непустой зоной до проверки `allow` (чтобы даже случайно заданный `allow_cidrs` не разрешал interface-scoped диалинг, и чтобы `allow` был семантически согласован с `netip.Prefix`, который никогда не содержит зоны):
   ```go
   if err != nil || ap.Addr().Zone() != "" || !slices.Contains(ports, int(ap.Port())) {
       return ErrDestination
   }
   ```

### Граничные случаи и совместимость
- Публичные IPv4- и IPv6-адреса (например, `2606:4700::6812:0`) никогда не содержат Zone ID и не затрагиваются.
- `allow_cidrs` парсится через `netip.ParsePrefix` ([config.go](../../internal/config/config.go#L236)), который сам не допускает Zone ID, поэтому отклонение `Zone() != ""` в `DialControl` полностью обратно совместимо с конфигурацией.

### Критерии приёмки и тест-план
- **Unit-тесты `internal/access`:** в [internal/access/access_test.go](../../internal/access/access_test.go) добавить `TestPublicRejectsIPv6ZoneID` и `TestDialControlRejectsIPv6ZoneID` с векторами:
  - `fec0::1%eth0`, `64:ff9b::7f00:1%eth0`, `64:ff9b:1::1%lo`, `::7f00:1%eth0`, `100::1%eth0`, `2001::1%eth0`, `2002::1%eth0`, `2606:4700:4700::1111%eth0` (даже публичный IPv6 с зоной должен отклоняться!).
- Команда: `go test -race -v ./internal/access`.

---

## SEC-PROXY-06

### Метаданные
- **Критичность:** High
- **Приоритет:** P1
- **Компонент:** `third_party/go-mitmproxy/proxy`
- **Локализация:**
  - [third_party/go-mitmproxy/proxy/entry.go](../../third_party/go-mitmproxy/proxy/entry.go#L235-L236)
  - [third_party/go-mitmproxy/proxy/attacker.go](../../third_party/go-mitmproxy/proxy/attacker.go#L206-L245), [L620-L646](../../third_party/go-mitmproxy/proxy/attacker.go#L620-L646)

### Описание проблемы и первопричина
На plain HTTP прокси-соединении (`entry.ServeHTTP` без `CONNECT`) клиент имеет право отправлять несколько последовательных HTTP/1.1 запросов к **разным** целевым хостам по одному и тому же keep-alive TCP-соединению к прокси:
1. Запрос 1: `GET http://host-a.example/1 HTTP/1.1`
   - `entry.go:235` вызывает `proxy.attacker.initHttpDialFn(req)`, записывая `connCtx.dialFn` для `host-a.example:80`.
   - В `attacker.attack` ([attacker.go](../../third_party/go-mitmproxy/proxy/attacker.go#L631-L645)) `f.ConnContext.ServerConn` ещё `nil` → вызывается `dialFn`, открывается TCP-сокет `cw` к `host-a.example:80` и сохраняется в `connCtx.ServerConn` (с `ServerConn.client.Transport.DialContext`, который **игнорирует аргумент `addr` и всегда возвращает `cw`**!).
2. Запрос 2 (по тому же keep-alive соединению): `POST http://host-b.example/v1/chat/completions HTTP/1.1`
   - `entry.go:235` перезаписывает `connCtx.dialFn`, но **`connCtx.ServerConn` уже не `nil`**!
   - В `attacker.go:620-625` `rawReqUrlHost == f.Request.URL.Host`, поэтому `useSeparateClient == false`.
   - В `attacker.go:631` условие `if f.ConnContext.ServerConn == nil && f.ConnContext.dialFn != nil` — **ложно**!
   - Строка 645 выполняет `f.ConnContext.ServerConn.client.Do(proxyReq)` — и Go `http.Transport` отправляет запрос, предназначенный для `host-b.example` (вместе с его заголовками `Authorization`, cookies и телом), в открытый сокет **`host-a.example`**!

### Влияние и сценарий воспроизведения
- **Влияние:** Кросс-ориджин утечка данных и учётных данных (API-ключей, заголовков `Authorization`, тел запросов) на неверный upstream-сервер; нарушение изоляции между bypassed-хостами и перехватываемыми AI-хостами при использовании plain HTTP прокси с keep-alive пулом соединений (стандартное поведение `http.Client`, `curl`, `httpx`, Node `undici` при `HTTP_PROXY`).
- **Сценарий воспроизведения:**
  1. Запустить два локальных HTTP-сервера `serverA` и `serverB`.
  2. Через одно TCP-соединение к прокси `llm-guard` (HTTP/1.1 `Connection: keep-alive`) отправить `GET http://<serverA>/ping`, затем по тому же соединению `POST http://<serverB>/v1/chat/completions` с заголовком `Authorization: Bearer sk-secret`.
  3. Наблюдать, что второй запрос фактически пришёл на `serverA`, а `serverB` не получил ни одного байта.

### Метод исправления
В [third_party/go-mitmproxy/proxy/attacker.go](../../third_party/go-mitmproxy/proxy/attacker.go#L620-L646):
1. Для запросов вне `CONNECT`-туннеля (`f.ConnContext.Authority == ""`), либо при любом несоответствии целевого адреса `ServerConn.Address` текущему запросу, не переиспользовать чужой `ServerConn`:
   ```go
   useSeparateClient := f.UseSeparateClient
   if !useSeparateClient {
       if rawReqUrlHost != f.Request.URL.Host || rawReqUrlScheme != f.Request.URL.Scheme {
           useSeparateClient = true
       } else if f.ConnContext.ServerConn != nil && !strings.EqualFold(f.ConnContext.ServerConn.Address, helper.CanonicalAddr(f.Request.URL)) {
           useSeparateClient = true
       }
   }
   ```
2. **Рекомендуемое усиление:** для plain HTTP forward-proxy (когда `f.ConnContext.Authority == ""` и `!f.ConnContext.ClientConn.Tls`), предпочтительно закрыть старый `ServerConn` и переоткрыть через `dialFn` **или** маршрутизировать смену хоста через `a.client` (который ведёт стандартный пул соединений по `host:port` с `DialControl`). Использование `useSeparateClient = true` при смене `CanonicalAddr` (при условии что `a.client.Transport` уважает `DialControl` и `SEC-PROXY-04`) безопасно, не требует закрытия активного `ServerConn` с риском гонки, и гарантирует доставку строго на целевой хост.
3. Также в [attacker.go](../../third_party/go-mitmproxy/proxy/attacker.go#L226-L228) внутри `initHttpDialFn` добавить защитную проверку в `DialContext`:
   ```go
   DialContext: func(ctx context.Context, network, dialAddr string) (net.Conn, error) {
       if !strings.EqualFold(dialAddr, addr) {
           return nil, fmt.Errorf("unexpected dial target %q on connection bound to %q", dialAddr, addr)
       }
       return cw, nil
   },
   ```
   (Аналогичную проверку `canonicalAuthority` добавить в `tunnel.go:93` и `attacker.go:301`.)

### Граничные случаи и совместимость
- Последовательные keep-alive запросы к *одному и тому же* хосту по plain HTTP продолжают переиспользовать `ServerConn` без оверхеда на переподключение.
- При смене хоста запрос идёт через `a.client` (учитывая `SEC-PROXY-04`, `Proxy` и `DialControl` применяются корректно). Примечание: если какие-то сторонние аддоны рассчитывают на `ServerConnected` для каждого нового хоста на том же keep-alive соединении, альтернативный вариант — закрыть `f.ConnContext.ServerConn` и обнулить `f.ConnContext.ServerConn = nil` перед строкой 631 (но с учётом `wrapServerConn.Close` на [entry.go](../../third_party/go-mitmproxy/proxy/entry.go#L125-L126), который вызывает `closeClientRead` и оборвёт клиентский keep-alive! Поэтому `useSeparateClient = true` — **строго предпочтительный** и безопасный вариант).
- Зафиксировать изменение в [third_party/go-mitmproxy/GUARD-PATCH.md](../../third_party/go-mitmproxy/GUARD-PATCH.md).

### Критерии приёмки и тест-план
- **Integration-тест `third_party/go-mitmproxy/proxy`:** `TestPlainHTTPKeepAliveDifferentOriginsNotMisrouted` — два `httptest.Server` (`A` и `B`); одно TCP keep-alive соединение к прокси отправляет запрос к `A`, затем запрос к `B`, затем снова к `A`; проверяется, что `A` получил ровно запросы к `A`, а `B` — ровно запрос к `B`.
- **E2E-тест `internal/guard`:** `TestPlainHTTPKeepAliveBypassThenProvider` — первый запрос к bypassed-хосту, второй по тому же keep-alive соединению к AI-провайдеру: второй запрос маскируется и доходит строго до AI-провайдера.
- Команда: `go test -race ./third_party/go-mitmproxy/proxy ./internal/guard`.

---

## SEC-PROXY-07

### Метаданные
- **Критичность:** High
- **Приоритет:** P0
- **Компонент:** `third_party/go-mitmproxy/proxy`
- **Локализация:**
  - [third_party/go-mitmproxy/proxy/entry.go](../../third_party/go-mitmproxy/proxy/entry.go#L229-L232)
  - [third_party/go-mitmproxy/proxy/websocket.go](../../third_party/go-mitmproxy/proxy/websocket.go#L254-L310)

### Описание проблемы и первопричина
При обработке WebSocket upgrade в absolute-form на входе прокси ([entry.go](../../third_party/go-mitmproxy/proxy/entry.go#L229-L232)) и далее в `webSocketHandler.serve` / `handleWSS` ([websocket.go](../../third_party/go-mitmproxy/proxy/websocket.go#L254-L310)) присутствует ряд рассогласований между `req.URL` и `req.Host`:

1. **Отсутствие валидации схемы, `shouldIntercept` и авторитета в `entry.go:229-232`:**
   - В `entry.ServeHTTP` запрос с любым `req.URL.IsAbs() && req.URL.Host != ""` и заголовками `Connection: Upgrade` + `Upgrade: websocket` передаётся напрямую в `proxy.webSocketHandler.serve(res, req)` без проверки `req.URL.Scheme` (допускаются `https://`, `wss://`, `HTTP://`, произвольные схемы вроде `foo://`), без проверки `req.URL.User != nil`, и без проверки `proxy.shouldIntercept`.
   - При получении `GET https://api.openai.com/v1/realtime` или `GET wss://api.openai.com/v1/realtime` по незашифрованному plain HTTP прокси-порту (без `CONNECT`) `handleWSS` сам устанавливает TLS-соединение `wss://` к upstream.
2. **Конфликт между `f.Request.URL` (проверяемым аддонами) и `req.Host` (используемым для подключения) в `handleWSS` ([websocket.go](../../third_party/go-mitmproxy/proxy/websocket.go#L296-L310)):**
   ```go
   scheme := "wss://"
   if req.URL.Scheme == "http" || req.URL.Scheme == "ws" {
       scheme = "ws://"
   }
   serverURL := scheme + req.Host + req.URL.RequestURI()
   log.Debugf("Connecting to WSS server: %s", serverURL)
   if parsedURL, err := url.Parse(serverURL); err == nil {
       req.URL = parsedURL
   }
   ...
   plainConn, err := h.proxy.getUpstreamConn(req.Context(), req)
   ```
   - `addon.Requestheaders(f)` в `serve()` (строка 262) и `guard.scope()` оценивают `f.Request.URL` (хост, путь, query, userinfo).
   - Однако `handleWSS` (строка 300) строит `serverURL` **строковой конкатенацией** с **`req.Host`** вместо `f.Request.URL.Host`, игнорируя любые расхождения между `req.Host` и `f.Request.URL.Host` (например, при реврайте `f.Request.URL` в аддоне, или при программном/H2-вызове с разными `req.Host` и `req.URL.Host`).
   - Более того, если `url.Parse(serverURL)` возвращает ошибку (например, при некорректных символах в `req.Host` или `RequestURI`), ошибка **молча игнорируется** (`if ...; err == nil`)! В результате `getUpstreamConn` (строка 309) подключается к старому `req.URL`, а `dialer.Dial(serverURL, ...)` (строка 341) пытается подключиться к `serverURL`.
   - При перезаписи `req.URL = parsedURL` (строка 303) указатель `req.URL` перестаёт совпадать с `f.Request.URL`, который сохранил `guard.socket.upgrade` ([internal/guard/websocket.go](../../internal/guard/websocket.go#L36)), в результате чего `f.Request.URL` и реальный URL, переданный в `getUpstreamConn`, расходятся (например, `User` из `http://user@host/path` присутствует в `f.Request.URL` для вычисления `scope.backend`, но вырезан из `serverURL`!).
   - Также `serverConn.Address` (строка 317) берётся из `req.Host`, а не из канонического `helper.CanonicalAddr(targetURL)`.

### Влияние и сценарий воспроизведения
- **Влияние:**
  - Обход политики `Catalog.Match` / `Unregistered` (совместно с `SEC-PROXY-01`) при отправке `GET wss://...` или `GET HTTP://...` в absolute-form на `entry.go`.
  - Возможность открыть TLS `wss://`-соединение к произвольному хосту через plain HTTP forward-proxy без `CONNECT` (и в обход `shouldIntercept`).
  - Расхождение между хостом/схемой, которые проверили аддоны (`f.Request.URL`), хостом, к которому открыто TCP-соединение (`getUpstreamConn`), и хостом в `Host`/SNI WebSocket-рукопожатия (`serverURL`).
- **Сценарий воспроизведения:**
  1. На plain HTTP прокси отправить:
     ```http
     GET wss://api.openai.com/v1/realtime HTTP/1.1
     Host: api.openai.com
     Upgrade: websocket
     Connection: Upgrade
     Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==
     Sec-WebSocket-Version: 13
     ```
  2. Либо вызвать `webSocketHandler.serve` с `req.URL = http://safe.test/ws` и `req.Host = api.openai.com` (или при модификации `f.Request.URL.Host` аддоном): `Requestheaders` проверяет `safe.test`, а `handleWSS` строит `serverURL = "ws://api.openai.com/ws"` и подключается к `api.openai.com`.

### Метод исправления
1. **Валидация в `entry.go:227-232` ([third_party/go-mitmproxy/proxy/entry.go](../../third_party/go-mitmproxy/proxy/entry.go#L227-L232)):**
   - Перед вызовом `proxy.webSocketHandler.serve(res, req)`:
     - Привести схему к нижнему регистру и разрешать для прямого (без `CONNECT`) plain HTTP absolute-form upgrade только `"http"` и `"ws"` (отклонять `"https"`, `"wss"` и любые иные схемы кодом `400 Bad Request` — TLS WebSocket обязан идти через `CONNECT`). Если бизнес-требование допускает `ws://` в absolute-form (как в `TestWebSocketAbsoluteFormRelayed`), нормализовать `"ws"` → `"http"` до вызова аддонов.
     - Запретить расхождение `req.Host` и `req.URL.Host` (если оба непусты и `canonicalAuthority(req.Host, scheme) != canonicalAuthority(req.URL.Host, scheme)` → `400 Bad Request`).
     - Убрать/отклонить `req.URL.Opaque != ""` (`400 Bad Request`).
2. **Структурное построение `targetURL` в `websocket.go:254-320` ([third_party/go-mitmproxy/proxy/websocket.go](../../third_party/go-mitmproxy/proxy/websocket.go#L254-L320)):**
   - В `serve()` убедиться, что `f.Request.URL.Host` и `req.Host` согласованы до вызова `Requestheaders`:
     ```go
     if req.URL.Host == "" {
         req.URL.Host = req.Host
     } else if req.Host != "" && !strings.EqualFold(req.Host, req.URL.Host) {
         http.Error(res, "mismatched Host and request URL", http.StatusBadRequest)
         return
     }
     ```
   - В `handleWSS()` строить `targetURL` через копирование `*url.URL` из `f.Request.URL` (а НЕ строковой конкатенацией `scheme + req.Host + ...`):
     ```go
     targetURL := *f.Request.URL
     switch strings.ToLower(targetURL.Scheme) {
     case "http", "ws":
         targetURL.Scheme = "ws"
     case "https", "wss":
         targetURL.Scheme = "wss"
     default:
         http.Error(res, "unsupported websocket scheme", http.StatusBadRequest)
         return fmt.Errorf("unsupported websocket scheme: %q", targetURL.Scheme)
     }
     if targetURL.Host == "" {
         http.Error(res, "missing websocket target host", http.StatusBadRequest)
         return errors.New("missing websocket target host")
     }
     targetURL.User = nil
     serverURL := targetURL.String()
     dialReq := req.Clone(req.Context())
     dialReq.URL = &targetURL
     dialReq.Host = targetURL.Host
     ```
   - Передавать `dialReq` в `h.proxy.getUpstreamConn(req.Context(), dialReq)` и выставлять `serverConn.Address = helper.CanonicalAddr(&targetURL)`. Не мутировать `req.URL` после `Requestheaders`.

### Граничные случаи и совместимость
- `TestWebSocketAbsoluteFormRelayed` (`GET http://.../v1/responses` и `GET ws://.../v1/responses` в absolute-form) продолжает работать без изменений.
- Запросы `GET wss://...` без `CONNECT` на plain HTTP порт отклоняются кодом `400 Bad Request`; стандартные WebSocket-клиенты (`gorilla/websocket`, браузеры, Node) для `wss://` всегда используют `CONNECT`.
- Обновить [third_party/go-mitmproxy/GUARD-PATCH.md](../../third_party/go-mitmproxy/GUARD-PATCH.md).

### Критерии приёмки и тест-план
- **Unit/Integration-тесты `third_party/go-mitmproxy/proxy`:**
  - `TestWebSocketAbsoluteFormRejectsWSSAndHTTPS` — `GET wss://host/ws` и `GET https://host/ws` напрямую на `entry` возвращают `400` и не открывают upstream-соединение.
  - `TestWebSocketServeRejectsHostURLMismatch` — `req.Host != req.URL.Host` возвращает `400`.
  - `TestWebSocketHandleWSSUsesAddonRewrittenURL` — если аддон переписал `f.Request.URL.Host`, `handleWSS` подключается к переписанному хосту (а не к старому `req.Host`).
- **E2E-тест `internal/guard`:** прогнать `TestWebSocketAbsoluteFormRelayed`, `TestWebSocketTransport`, `TestWebSocketHeaderVariants`.
- Команда: `go test -race ./third_party/go-mitmproxy/proxy ./internal/guard`.

---

## SEC-PROXY-08

### Метаданные
- **Критичность:** High
- **Приоритет:** P1
- **Компонент:** `third_party/go-mitmproxy/proxy`
- **Локализация:**
  - [third_party/go-mitmproxy/proxy/attacker.go](../../third_party/go-mitmproxy/proxy/attacker.go#L249-L289), [L385](../../third_party/go-mitmproxy/proxy/attacker.go#L385), [L450](../../third_party/go-mitmproxy/proxy/attacker.go#L450)

### Описание проблемы и первопричина
В [attacker.go](../../third_party/go-mitmproxy/proxy/attacker.go#L249-L289) обнаружены две уязвимости в TLS-рукопожатии MITM-прокси:

1. **Даунгрейд upstream TLS до TLS 1.0/1.1 и слабых шифронаборов из `ClientHello`:**
   - Строка 268 слепо копирует `CipherSuites: clientHello.CipherSuites` от клиента в `serverTlsConfig` (включая слабые шифры вроде CBC/3DES/RC4/RSA-key-exchange без PFS, если клиент их предложил).
   - Строки 270–287 вычисляют `minVersion` и `maxVersion` из `clientHello.SupportedVersions` и безусловно устанавливают `serverTlsConfig.MinVersion = minVersion`! В Go `crypto/tls` при незаданном `MinVersion` по умолчанию используется **TLS 1.2**, но явное присваивание `minVersion` (например `tls.VersionTLS10 = 0x0301` или `tls.VersionTLS11 = 0x0302`) **понижает защиту upstream-соединения** ниже стандартного минимума Go!
2. **Несоответствие TLS SNI и `CONNECT` authority (`connectTLSName`):**
   - `connectTLSName(authority, sni)` ([attacker.go](../../third_party/go-mitmproxy/proxy/attacker.go#L249-L254)):
     ```go
     func connectTLSName(authority, sni string) string {
         if sni != "" {
             return sni
         }
         return (&url.URL{Host: authority}).Hostname()
     }
     ```
   - Функция безоговорочно предпочитает клиентский `SNI` авторитету `CONNECT` без проверки их совпадения!
   - В `httpsTlsDial` (строка 385) и `httpsLazyAttack` (строка 450) прокси выпускает подписанный своим доверенным MITM CA сертификат для произвольного `chi.ServerName`, даже если `CONNECT` был открыт к совершенно другому домену или IP-адресу.
   - В `serverTlsHandshake` (строка 265) прокси отправляет подменённый `SNI` на upstream-сервер и проверяет сертификат upstream против клиентского `SNI`, а не против `CONNECT` authority!

### Влияние и сценарий воспроизведения
- **Влияние:**
  - **Domain fronting / SNI spoofing:** клиент открывает `CONNECT allowed-cdn.example:443` (или IP-адрес), но шлёт `SNI: api.openai.com` — upstream CDN маршрутизирует TLS-рукопожатие на `api.openai.com`, а MITM CA выписывает валидный сертификат на `api.openai.com` по запросу к чужому хосту (злоупотребление MITM CA как оракулом сертификатов для произвольных доменов, в т.ч. для bypassed-хостов).
  - **TLS Downgrade:** клиент с устаревшим или злонамеренно сформированным `ClientHello` вынуждает прокси согласовать TLS 1.0/1.1 и слабые шифры с upstream-провайдером (подвергая трафик атакам класса BEAST/POODLE/Lucky13 при наличии MITM на внешнем канале).
- **Сценарий воспроизведения:**
  1. Открыть `CONNECT example.com:443 HTTP/1.1`.
  2. Отправить `ClientHello` с `ServerName: "api.openai.com"` и `SupportedVersions: [0x0301, 0x0302]`.
  3. Прокси подключается к `example.com:443` с `SNI=api.openai.com` и `MinVersion=TLS1.0`, а в lazy-режиме (или при общем CDN) сразу выпускает клиенту сертификат от MITM CA с `DNSNames: ["api.openai.com"]`.

### Метод исправления
В [third_party/go-mitmproxy/proxy/attacker.go](../../third_party/go-mitmproxy/proxy/attacker.go#L249-L290), [L385](../../third_party/go-mitmproxy/proxy/attacker.go#L385), [L450](../../third_party/go-mitmproxy/proxy/attacker.go#L450):

1. **Строгая проверка SNI против `CONNECT` authority:**
   ```go
   func resolveConnectTLSName(authority, sni string) (string, error) {
       authHost := strings.TrimSuffix(strings.ToLower((&url.URL{Host: authority}).Hostname()), ".")
       if authHost == "" {
           return "", fmt.Errorf("empty CONNECT authority %q", authority)
       }
       if sni == "" {
           // Clients omit TLS SNI for IP literals (RFC 6066 §3).
           return authHost, nil
       }
       sniNorm := strings.TrimSuffix(strings.ToLower(sni), ".")
       // If CONNECT authority is an IP literal, rejecting mismatched DNS SNI prevents
       // minting arbitrary domain certs via IP CONNECT.
       if sniNorm != authHost {
           return "", fmt.Errorf("TLS SNI %q does not match CONNECT authority %q", sni, authHost)
       }
       return authHost, nil
   }
   ```
   - Вызывать `resolveConnectTLSName` в `serverTlsHandshake` (строка 265), `httpsTlsDial` (`GetConfigForClient`, строка 385) и `httpsLazyAttack` (`GetConfigForClient`, строка 450). При ошибке немедленно прерывать TLS handshake (возвращать ошибку из `GetConfigForClient` и `serverTlsHandshake`).
   - В `httpsTlsDial` проверять SNI до отправки `clientHello` в `serverTlsHandshake` (сразу в `GetConfigForClient` или сразу после `<-clientHelloChan`), чтобы upstream handshake даже не начинался при подменённом SNI.

2. **Нижняя граница TLS 1.2 и безопасные шифронаборы в `serverTlsHandshake` (строки 262–288):**
   - Убрать слепое копирование `CipherSuites: clientHello.CipherSuites` (оставить `nil`, чтобы Go `crypto/tls` использовал свой актуальный безопасный список шифров с PFS).
   - Ограничить `MinVersion` снизу константой `tls.VersionTLS12` (и не понижать `MaxVersion` ниже `tls.VersionTLS12`):
     ```go
     serverTlsConfig := &tls.Config{
         InsecureSkipVerify: proxy.Opts.SslInsecure,
         KeyLogWriter:       helper.GetTlsKeyLogWriter(),
         ServerName:         serverName,
         NextProtos:         clientHello.SupportedProtos,
         MinVersion:         tls.VersionTLS12,
     }
     if len(clientHello.SupportedVersions) > 0 {
         minVersion, maxVersion := uint16(0xffff), uint16(0)
         for _, v := range clientHello.SupportedVersions {
             if v&0x0F0F == 0x0A0A && v&0xff == v>>8 { // skip GREASE
                 continue
             }
             if v < tls.VersionTLS12 {
                 continue
             }
             if v < minVersion {
                 minVersion = v
             }
             if v > maxVersion {
                 maxVersion = v
             }
         }
         if minVersion != 0xffff {
             serverTlsConfig.MinVersion = minVersion
             serverTlsConfig.MaxVersion = maxVersion
         }
     }
     ```
   - Также выставить `MinVersion: tls.VersionTLS12` на `tls.Config` в `httpsTlsDial` (строка 389) и `httpsLazyAttack` (строка 454) для downstream-соединения с клиентом.

### Граничные случаи и совместимость
- IP-литералы в `CONNECT` (например `CONNECT 127.0.0.1:443` или `CONNECT [::1]:443`): стандартные TLS-клиенты (включая Go, OpenSSL, curl) не шлют SNI для IP (`sni == ""`), и `resolveConnectTLSName` возвращает `authHost`, сохраняя совместимость с [tls_name_test.go](../../third_party/go-mitmproxy/proxy/tls_name_test.go) и [GUARD-PATCH.md](../../third_party/go-mitmproxy/GUARD-PATCH.md#L29-L31).
- Завершающая точка FQDN (`api.openai.com.` vs `api.openai.com`) и разный регистр (`API.OpenAI.com`) нормализуются и считаются совпадающими.
- Устаревшие клиенты, поддерживающие только TLS 1.0/1.1, будут отклоняться, что соответствует современным требованиям безопасности (все AI-провайдеры требуют TLS >= 1.2).
- Обновить [third_party/go-mitmproxy/GUARD-PATCH.md](../../third_party/go-mitmproxy/GUARD-PATCH.md).

### Критерии приёмки и тест-план
- **Unit-тесты `third_party/go-mitmproxy/proxy`:**
  - Расширить [tls_name_test.go](../../third_party/go-mitmproxy/proxy/tls_name_test.go): проверить совпадение FQDN/регистра, пустой SNI для IP-литерала, и **ошибку** при `authority="a.example:443", sni="b.example"` и `authority="127.0.0.1:443", sni="api.openai.com"`.
  - `TestUpstreamTLSNeverDowngradesBelowTLS12` — поднять upstream TLS-сервер, принимающий TLS 1.0–1.3; клиент присылает `SupportedVersions: [TLS1.0, TLS1.1]` — прокси не устанавливает TLS 1.0/1.1 с upstream (`MinVersion >= tls.VersionTLS12`).
  - `TestMismatchedSNIRejectedBeforeUpstreamHandshake` — проверить, что при `CONNECT a:443` + `SNI: b` MITM CA не вызывается для `b`, а handshake завершается ошибкой.
- Команда: `go test -race ./third_party/go-mitmproxy/proxy`.

---

## REL-PROXY-09

### Метаданные
- **Критичность:** High
- **Приоритет:** P0
- **Компонент:** `third_party/go-mitmproxy/proxy`
- **Локализация:**
  - [third_party/go-mitmproxy/proxy/websocket.go](../../third_party/go-mitmproxy/proxy/websocket.go#L173-L174), [L205-L248](../../third_party/go-mitmproxy/proxy/websocket.go#L205-L248)

### Описание проблемы и первопричина
В `webSocketHandler.forwardMessages` ([websocket.go](../../third_party/go-mitmproxy/proxy/websocket.go#L172-L182)) для двунаправленной пересылки WebSocket-фреймов запускаются две фоновые горутины:
```go
errChan := make(chan error, 2)
go func() { errChan <- h.pump(clientWS, serverWS, clientWS, true, f, relay) }()
go func() { errChan <- h.pump(serverWS, clientWS, clientWS, false, f, relay) }()
```
Внутри `h.pump` ([websocket.go](../../third_party/go-mitmproxy/proxy/websocket.go#L205-L248)) выполняются вызовы пользовательских и библиотечных компонентов: `from.ReadMessage()`, `relay.Client(...)`, `relay.Server(...)`, `addon.WebSocketMessage(f)`, `to.WriteMessage(...)`.
В отличие от HTTP-пути `attacker.attack` ([attacker.go](../../third_party/go-mitmproxy/proxy/attacker.go#L526-L530)), где установлен `defer recover()`, в `pump` **полностью отсутствует `recover()`**!

В Go неперехваченная паника в любой порождённой горутине немедленно завершает **весь процесс** (`llm-guard`) с `exit status 2`, минуя встроенный `recover()` в `net/http.Server` (который защищает только горутину обработчика `ServeHTTP`). Кроме того, если бы `recover()` был размещён некорректно без возврата ошибки в `errChan`, `forwardMessages` (строки 178 и 181) навсегда заблокировался бы на чтении `<-errChan`.

### Влияние и сценарий воспроизведения
- **Влияние:** Полный отказ в обслуживании (DoS) всего экземпляра прокси и консоли для всех пользователей при любой неожиданной панике внутри `WebSocketRelay` (маскирующий движок, парсер протокола, журнал), любого аддона `WebSocketMessage` или библиотеки `gorilla/websocket`.
- **Сценарий воспроизведения:**
  1. Зарегистрировать тестовый `WebSocketRelay` (или `Addon.WebSocketMessage`), вызывающий `panic("boom")` при получении клиентского фрейма.
  2. Установить WebSocket-сессию через прокси и отправить текстовый фрейм.
  3. Весь процесс `llm-guard` (или `go test`) немедленно падает с `panic: boom` в горутине `pump`.

### Метод исправления
В [third_party/go-mitmproxy/proxy/websocket.go](../../third_party/go-mitmproxy/proxy/websocket.go#L205-L248):
1. Добавить `defer` с `recover()` внутри `pump` **после** существующего `defer`, закрывающего сокеты (с учётом порядка LIFO в Go: внутренний `defer` с `recover()` выполнится **первым**, залогирует стек через `runtime/debug.Stack()`, запишет ошибку в именованный возврат `err = &WebSocketClose{Code: websocket.CloseInternalServerErr, Reason: "internal_error"}`, а затем внешний `defer` корректно отправит клиенту close-фрейм `1011`, закроет оба соединения и вернёт `err` в `errChan`!):
   ```go
   func (h *webSocketHandler) pump(from, to, client *websocket.Conn, fromClient bool, f *Flow, relay WebSocketRelay) (err error) {
       defer func() {
           var refusal *WebSocketClose
           if errors.As(err, &refusal) {
               _ = client.WriteControl(websocket.CloseMessage, websocket.FormatCloseMessage(refusal.Code, refusal.Reason), time.Now().Add(time.Second))
           }
           if refusal == nil || to != client {
               _ = to.WriteControl(websocket.CloseMessage, websocket.FormatCloseMessage(websocket.CloseNormalClosure, ""), time.Now().Add(time.Second))
           }
           to.Close()
       }()
       defer func() {
           if r := recover(); r != nil {
               log.Errorf("WebSocket pump panic (from client %v): %v\n%s", fromClient, r, debug.Stack())
               err = &WebSocketClose{Code: websocket.CloseInternalServerErr, Reason: "internal_error", Client: fromClient}
           }
       }()
       ...
   ```
2. В `webSocketHandler.serve` ([websocket.go](../../third_party/go-mitmproxy/proxy/websocket.go#L284-L291)) вынести вызов `relay.End(err)` в `defer`, чтобы при панике внутри `handleWSS` (которую поймает `net/http`) ресурсы релея (`s.fl.cancel()`, незавершённый `turn`) гарантированно освобождались:
   ```go
   var sessionErr error
   if relay != nil {
       defer func() { relay.End(sessionErr) }()
   }
   sessionErr = h.handleWSS(res, req, f, relay)
   ```

### Граничные случаи и совместимость
- Так как `err` устанавливается в `*WebSocketClose{Code: 1011}`, `sessionError(first, second)` ([websocket.go](../../third_party/go-mitmproxy/proxy/websocket.go#L189-L200)) отдаст ему приоритет над вторичной ошибкой чтения из второго направления, клиент получит корректный close-фрейм `1011`, `relay.End` зафиксирует отказ, а остальные соединения прокси продолжат работу без сбоев.
- Обновить [third_party/go-mitmproxy/GUARD-PATCH.md](../../third_party/go-mitmproxy/GUARD-PATCH.md).

### Критерии приёмки и тест-план
- **Unit/Integration-тесты `third_party/go-mitmproxy/proxy`:**
  - `TestWebSocketPumpPanicRecoveredClientDir` и `TestWebSocketPumpPanicRecoveredServerDir` — релей паникует в `Client()` и в `Server()`; проверяется, что процесс не падает, `forwardMessages` завершается без дедлока с `*WebSocketClose{Code: 1011}`, клиент получает close-код `1011`, `relay.End` вызван с ошибкой, и последующее WebSocket-соединение через тот же прокси работает штатно.
- Команда: `go test -race -run TestWebSocket ./third_party/go-mitmproxy/proxy ./internal/guard`.

---

## REL-PROXY-10

### Метаданные
- **Критичность:** High
- **Приоритет:** P0
- **Компонент:** `third_party/go-mitmproxy/proxy`
- **Локализация:**
  - [third_party/go-mitmproxy/proxy/websocket.go](../../third_party/go-mitmproxy/proxy/websocket.go#L284-L365) (а также [L104-L122](../../third_party/go-mitmproxy/proxy/websocket.go#L104-L122))

### Описание проблемы и первопричина
В реализации `webSocketHandler.serve` и `webSocketHandler.handleWSS` ([websocket.go](../../third_party/go-mitmproxy/proxy/websocket.go#L284-L365)) совмещены три критических дефекта управления соединениями и HTTP-ответами:

1. **Утечка upstream TCP/TLS сокета и тела HTTP-ответа:**
   - На строке 309 открывается `plainConn` через `getUpstreamConn`, оборачивается в `serverConn.Conn` (строка 318) и передаётся в `dialer.NetDial` (строки 332–334).
   - `defer serverWS.Close()` регистрируется только на строке 346 — **после** успешного возврата из `dialer.Dial(serverURL, upstreamHeader)` (строка 341)!
   - Если `dialer.Dial` завершается ошибкой до вызова `NetDial` (например, некорректный `serverURL` или заголовки) или оставляет `serverConn.Conn` незакрытым, сокет `plainConn` **никогда не закрывается** (`wrapServerConn.Close()` не вызывается) — происходит утечка файловых дескрипторов и сокетов!
   - Кроме того, второй возвращаемый параметр `dialer.Dial` (`resp *http.Response`) отброшен через `_` (строка 341): если upstream отклонил WebSocket upgrade с HTTP-ответом (например, `401 Unauthorized` или `403 Forbidden` с JSON-телом), `resp.Body` никогда не закрывается.
2. **Возврат `HTTP/1.1 200 OK` клиенту при ошибке подключения к upstream:**
   - При ошибке `getUpstreamConn` (строки 310–313) или ошибке `dialer.Dial` (строки 342–345) ни `handleWSS`, ни `serve` не вызывают `res.WriteHeader(...)`!
   - Поскольку `serve` является частью `http.Handler` (`entry.ServeHTTP` / `attacker.ServeHTTP`), нормальный возврат из хендлера без записи заголовков заставляет Go `net/http` отправить клиенту пустой **`HTTP/1.1 200 OK`**! Клиенты WebSocket получают вводящий в заблуждение статус `200 OK` вместо `502 Bad Gateway` / `504 Gateway Timeout` (или реального статуса отказа upstream), при этом HTTP/1.1 keep-alive соединение остаётся открытым!
3. **Отсутствие `HandshakeTimeout` и проброса `req.Context()`:**
   - В `websocket.Dialer` (строки 331–338) не задан `HandshakeTimeout` (по умолчанию `0` — бесконечное ожидание!) и вызывается `dialer.Dial(...)` вместо `dialer.DialContext(req.Context(), ...)`.
   - Зависший или медленный upstream-сервер способен навсегда удерживать открытый сокет, горутину и клиентский туннель даже после разрыва соединения со стороны клиента. (Тот же дефект `HandshakeTimeout: 0` присутствует в `handle()` на строке 109.)

### Влияние и сценарий воспроизведения
- **Влияние:** Исчерпание файловых дескрипторов (`EMFILE`) и горутин (DoS) при обращении к недоступным/зависающим WebSocket-эндпоинтам; нарушение HTTP/WebSocket-семантики (возврат `200 OK` вместо `502`/`504` при отказе upstream).
- **Сценарий воспроизведения:**
  1. Открыть WebSocket к недоступному порту (или серверу, который принимает TCP, но не отвечает на HTTP Upgrade).
  2. В первом случае клиент получает `HTTP/1.1 200 OK` (вместо `502 Bad Gateway`), а при ошибке парсинга `serverURL` открытый `plainConn` утекает.
  3. Во втором случае горутина `handleWSS` висит бесконечно, даже если клиент давно закрыл соединение.

### Метод исправления
В [third_party/go-mitmproxy/proxy/websocket.go](../../third_party/go-mitmproxy/proxy/websocket.go#L284-L365):
1. **Гарантированное освобождение `serverConn.Conn` и `resp.Body`:**
   ```go
   serverConnOwned := false
   defer func() {
       if !serverConnOwned {
           _ = serverConn.Conn.Close()
       }
   }()
   ```
   После успешного `dialer.DialContext` выставлять `serverConnOwned = true` и сразу регистрировать `defer serverWS.Close()`. Если `upstreamResp != nil && upstreamResp.Body != nil`, закрывать `upstreamResp.Body.Close()`.
2. **Таймаут рукопожатия и контекст запроса:**
   - Использовать `NetDialContext` (вместо устаревшего `NetDial`), `HandshakeTimeout: 30 * time.Second` (или `h.proxy.Opts.HandshakeTimeout` с дефолтом `30s`), и `dialer.DialContext(req.Context(), serverURL, upstreamHeader)`:
     ```go
     dialer := &websocket.Dialer{
         NetDialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
             return serverConn.Conn, nil
         },
         HandshakeTimeout: 30 * time.Second,
         TLSClientConfig: &tls.Config{
             MinVersion:         tls.VersionTLS12,
             InsecureSkipVerify: h.proxy.Opts.SslInsecure,
         },
     }
     serverWS, upstreamResp, err := dialer.DialContext(req.Context(), serverURL, upstreamHeader)
     if upstreamResp != nil && upstreamResp.Body != nil {
         defer upstreamResp.Body.Close()
     }
     ```
3. **Корректный HTTP-статус при ошибках до `upgrader.Upgrade`:**
   - При ошибке `getUpstreamConn`:
     ```go
     status := http.StatusBadGateway
     if errors.Is(err, context.DeadlineExceeded) {
         status = http.StatusGatewayTimeout
     }
     res.WriteHeader(status)
     return err
     ```
   - При ошибке `dialer.DialContext`:
     - Если `upstreamResp != nil` (upstream вернул HTTP-ответ, не являющийся `101`, например `401`/`403`/`429`), транслировать его код состояния (`res.WriteHeader(upstreamResp.StatusCode)` либо `502 Bad Gateway` — если передаётся `upstreamResp.StatusCode`, скопировать безопасные заголовки или вернуть только статус + ограниченное тело, предварительно проверив, что статус `>= 400`); при сетевой/TLS-ошибке (`upstreamResp == nil`) возвращать `504 Gateway Timeout` для `context.DeadlineExceeded` / `net.Error.Timeout()` и `502 Bad Gateway` для всех прочих ошибок.
     - Обязательно устанавливать `res.Header().Set("Connection", "close")` перед `WriteHeader`, чтобы не оставлять повреждённое соединение в keep-alive пуле.

### Граничные случаи и совместимость
- При ошибке самого `upgrader.Upgrade(res, req, nil)` (строка 361) `gorilla/websocket` уже сам записывает `400 Bad Request` в `res`, поэтому повторно вызывать `res.WriteHeader` после `upgrader.Upgrade` **нельзя**.
- При `relay != nil` ошибка `handleWSS` продолжает передаваться в `relay.End(err)`, чтобы `llm-guard` корректно закрыл поток и освободил `fl.cancel()`.
- Обновить [third_party/go-mitmproxy/GUARD-PATCH.md](../../third_party/go-mitmproxy/GUARD-PATCH.md).

### Критерии приёмки и тест-план
- **Integration-тесты `third_party/go-mitmproxy/proxy`:**
  - `TestHandleWSSDialErrorReturns502AndClosesUpstream` — при недоступном upstream клиент получает HTTP `502` (не `200`!), а при отказе на этапе `dialer.DialContext` upstream-сокет гарантированно закрыт (проверка через обёрнутый `net.Conn` со счётчиком `Close`).
  - `TestHandleWSSRespectsContextCancelAndHandshakeTimeout` — upstream принимает TCP и молчит; отмена клиентского контекста (или короткий `HandshakeTimeout`) разблокирует `handleWSS`, возвращает `504`/`502` и закрывает upstream-сокет без утечки горутин.
  - `TestHandleWSSUpstreamReject401DoesNotReturn200` — upstream отвечает `401 Unauthorized`; клиент получает `401` (или `502`), но не `200`, а `upstreamResp.Body` закрыт.
- Команда: `go test -race ./third_party/go-mitmproxy/proxy ./internal/guard`.

---

## SEC-SCRIPT-11

### Метаданные
- **Критичность:** High
- **Приоритет:** P1
- **Компонент:** `scripts`
- **Локализация:**
  - [scripts/run-public.sh](../../scripts/run-public.sh#L77-L79), [L94-L95](../../scripts/run-public.sh#L94-L95), [L147-L164](../../scripts/run-public.sh#L147-L164), [L235](../../scripts/run-public.sh#L235), [L290](../../scripts/run-public.sh#L290)

### Описание проблемы и первопричина
В операционном скрипте [scripts/run-public.sh](../../scripts/run-public.sh) выявлены три группы проблем безопасности:

1. **YAML-инъекция в генерацию `$run_dir/config.yaml` ([run-public.sh](../../scripts/run-public.sh#L94-L95), [L147-L164](../../scripts/run-public.sh#L147-L164)):**
   - Строка 94: `ip=${PUBLIC_IP:-$(curl -fsS -4 --max-time 10 https://api.ipify.org || true)}` — ответ внешнего сервиса `api.ipify.org` (или переменная окружения `PUBLIC_IP`) **никак не валидируется** и на строке 152 подставляется **без кавычек** прямо в YAML (`ip: $ip`). Если `api.ipify.org` скомпрометирован/перехвачен или отдаст многострочный ответ, либо задан некорректный `PUBLIC_IP`, злоумышленник может инъецировать произвольные YAML-директивы верхнего уровня (например, `on_unsupported: pass`, `mode: observe`, `rules: {console: write}`)!
   - Строки 148–149 и 154: `proxy_listen`, `admin_listen` и `ACME_EMAIL` интерполируются внутрь одинарных кавычек (`'$proxy_listen'`, `'$admin_listen'`, `'${ACME_EMAIL:-}'`) без экранирования и без валидации — символ `'` или перевод строки `\n` в любой из этих переменных разрывает YAML-строку и открывает YAML-инъекцию. (Дополнительно: в `write_unit` на строке 255 невалидируемый `RUN_DIR` с переносом строки позволяет инъекцию директив в systemd unit.)
2. **Утечка `LLM_GUARD_ADMIN_KEY` через командную строку (`argv`) в `curl -H` ([run-public.sh](../../scripts/run-public.sh#L235), [L290](../../scripts/run-public.sh#L290)):**
   - Строка 290 (`cert_status`):
     ```bash
     json=$(curl -fsS --max-time 10 -H "Authorization: Bearer $LLM_GUARD_ADMIN_KEY" "https://$ip/api/v1/status" 2>/dev/null)
     ```
     Передача секрета в аргументе `-H` помещает `LLM_GUARD_ADMIN_KEY` в `argv` процесса `curl`, делая его видимым **любому локальному пользователю** через `ps aux` и `/proc/<pid>/cmdline` (если не включён `hidepid=2`).
   - Строка 235 (`banner`): выводит готовую команду `curl -H 'Authorization: Bearer $LLM_GUARD_ADMIN_KEY' ...`, провоцируя оператора сохранить административный ключ в `~/.bash_history` / `~/.zsh_history` и `/proc`.
3. **Ослабление прав доступа к `$run_dir/env` при `sed -i` ([run-public.sh](../../scripts/run-public.sh#L77-L79)):**
   - Строка 77 выставляет `umask 077` только внутри подоболочки `(umask 077; touch "$run_dir/env")`. На строке 79 выполняется `sed -i '/LLM_GUARD_ACCESS_/d' "$run_dir/env"` уже с обычной `umask` оболочки (обычно `022`), а на строках 86–88 файл дописывается; при миграции `sed -i` создаёт временный файл и заменяет `$run_dir/env`, что на ряде версий `sed` или при пересоздании может нарушить режим `0600` (хотя `$run_dir` имеет `0700`, сам файл секретов обязан гарантированно иметь `0600`).

### Влияние и сценарий воспроизведения
- **Влияние:**
  - Компрометация/подмена ответа `api.ipify.org` или передача специально сформированных `ACME_EMAIL`/`PUBLIC_IP` позволяет незаметно перевести прокси в `mode: observe` или `on_unsupported: pass` (отключение защиты!).
  - Локальный непривилегированный пользователь на сервере может перехватить `LLM_GUARD_ADMIN_KEY` из `/proc/<pid>/cmdline` в момент запуска `scripts/run-public.sh status`.
- **Сценарий воспроизведения:**
  1. Выполнить `ACME_EMAIL=$'a@b.c\'\nmode: observe\non_unsupported: pass\n#' PUBLIC_IP=203.0.113.10 RUN_DIR=/tmp/t scripts/run-public.sh run` — в `/tmp/t/config.yaml` появятся инъецированные ключи.
  2. Во время работы `scripts/run-public.sh status` выполнить `ps -ef | grep curl` — в строке запуска виден полный `LLM_GUARD_ADMIN_KEY`.

### Метод исправления
В [scripts/run-public.sh](../../scripts/run-public.sh):
1. **Валидация всех входных параметров перед генерацией `config.yaml` (строки 71–165):**
   - Добавить функции строгой валидации:
     ```bash
     valid_ipv4() {
         local ip=$1 a b c d
         [[ $ip =~ ^([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})$ ]] || return 1
         a=${BASH_REMATCH[1]} b=${BASH_REMATCH[2]} c=${BASH_REMATCH[3]} d=${BASH_REMATCH[4]}
         (( 10#$a <= 255 && 10#$b <= 255 && 10#$c <= 255 && 10#$d <= 255 ))
     }
     valid_ip() {
         valid_ipv4 "$1" && return 0
         # IPv6 без пробелов, кавычек и zone ID
         [[ $1 =~ ^[0-9a-fA-F:]+$ && $1 == *:* ]] &&
             python3 -c 'import ipaddress, sys; ipaddress.IPv6Address(sys.argv[1])' "$1" 2>/dev/null
     }
     valid_listen() {
         local addr=$1 host port
         if [[ $addr =~ ^\[([0-9a-fA-F:]+)\]:([0-9]{1,5})$ ]]; then
             host=${BASH_REMATCH[1]} port=${BASH_REMATCH[2]}
             valid_ip "$host" || return 1
         elif [[ $addr =~ ^([0-9A-Za-z._-]*):([0-9]{1,5})$ ]]; then
             host=${BASH_REMATCH[1]} port=${BASH_REMATCH[2]}
             [[ -z $host ]] || valid_ipv4 "$host" || [[ $host == localhost ]] || return 1
         else
             return 1
         fi
         (( 10#$port >= 1 && 10#$port <= 65535 ))
     }
     valid_email() {
         [[ -z $1 ]] && return 0
         [[ ${#1} -le 254 && $1 =~ ^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,63}$ ]]
     }
     ```
   - Проверять `ip`, `proxy_listen`, `admin_listen`, `${ACME_EMAIL:-}` и `$run_dir` (запретить `\n`/`\r` в `RUN_DIR`) с вызовом `fail` до записи `config.yaml` и systemd unit.
   - Заключать `ip: '$ip'` в одинарные кавычки (для IPv6 это также предотвращает некорректную интерпретацию двоеточий в YAML).
2. **Убрать секрет из `argv` `curl` (строки 235 и 290):**
   - В `cert_status()` (строка 290) передавать заголовок через `stdin` (`curl --config -`):
     ```bash
     json=$(printf 'header = "Authorization: Bearer %s"\n' "$LLM_GUARD_ADMIN_KEY" |
         curl -fsS --max-time 10 -K - "https://$ip/api/v1/status" 2>/dev/null) ||
         { note "Консоль https://$ip/ не ответила"; return; }
     ```
   - В `banner()` (строка 235) показывать безопасный вариант с переменной окружения / `-K -` (не подставляя открытый ключ в готовую команду для копирования в shell history, либо явно используя `source "$run_dir/env"` + `printf ... | curl -K -`).
3. **Усиление прав `$run_dir/env` (строки 77–91):**
   - Выполнять работу с `$run_dir/env` под `umask 077` и явно выставлять `chmod 600 "$run_dir/env"` после миграции `sed -i` и генерации ключей.

### Граничные случаи и совместимость
- Поддержка как IPv4, так и IPv6 в `PUBLIC_IP`, `PROXY_LISTEN`, `ADMIN_LISTEN` сохраняется (для IPv6 в URL `banner()` и `cert_status()` следует оборачивать `$ip` в квадратные скобки `[$ip]`, если `$ip == *:*`).
- `curl -K -` поддерживается всеми версиями `curl` (включая старые дистрибутивы Debian/Ubuntu/RHEL).

### Критерии приёмки и тест-план
- **Shell-тесты (можно оформить в `scripts/` или `cmd/llm-guard` test helper):**
  - Проверка отклонения инъекций в `PUBLIC_IP` (`1.2.3.4\nmode: observe`), `ACME_EMAIL` (`a@b.c'\nmode: observe`), `PROXY_LISTEN` (`0.0.0.0:8080'\nmode: observe`), `ADMIN_LISTEN`.
  - Проверка, что `cert_status` не передаёт `LLM_GUARD_ADMIN_KEY` в аргументах командной строки `curl` (подмена `curl` в `PATH` скриптом, проверяющим `$*`).
  - Проверка прав `stat -c %a "$run_dir/env"` == `600` после `prepare` (в т.ч. при миграции `LLM_GUARD_ACCESS_`).
  - Статический анализ: `shellcheck scripts/run-public.sh` без предупреждений.

---

## DOS-PROXY-12

### Метаданные
- **Критичность:** Medium
- **Приоритет:** P2
- **Компонент:** `cmd/llm-guard`, `third_party/go-mitmproxy/proxy`, `internal/access`
- **Локализация:**
  - [cmd/llm-guard/main.go](../../cmd/llm-guard/main.go#L85-L90), [L133](../../cmd/llm-guard/main.go#L133)
  - [third_party/go-mitmproxy/proxy/entry.go](../../third_party/go-mitmproxy/proxy/entry.go#L144-L151), [L354](../../third_party/go-mitmproxy/proxy/entry.go#L354), [L384](../../third_party/go-mitmproxy/proxy/entry.go#L384)
  - [third_party/go-mitmproxy/proxy/attacker.go](../../third_party/go-mitmproxy/proxy/attacker.go#L99-L104)
  - [internal/access/proxy.go](../../internal/access/proxy.go#L20), [L42-L56](../../internal/access/proxy.go#L42-L56)

### Описание проблемы и первопричина
На публичных интернет-листенерах прокси (`listen`) и консоли (`admin.listen`), а также внутри установленных `CONNECT`-туннелей отсутствуют критические ограничения по таймаутам и ресурсам:

1. **Отсутствие `IdleTimeout` на обоих публичных серверах и в `attacker.server`:**
   - `entry.server` ([entry.go](../../third_party/go-mitmproxy/proxy/entry.go#L144-L151)) задаёт только `ReadHeaderTimeout`, не задаёт `IdleTimeout` (по умолчанию бесконечное удержание keep-alive соединений!).
   - `viewer` ([main.go](../../cmd/llm-guard/main.go#L133)) задаёт только `ReadHeaderTimeout: 5 * time.Second`, без `IdleTimeout`!
   - `attacker.server` ([attacker.go](../../third_party/go-mitmproxy/proxy/attacker.go#L99-L104)) не задаёт **ни `ReadHeaderTimeout`, ни `IdleTimeout`**! Любой клиент внутри `CONNECT`-туннеля может медленно слать заголовки HTTP-запроса (Slowloris) или бесконечно удерживать idle-туннель.
2. **Бесконечное ожидание после `Hijack()` в `CONNECT`-туннеле ([entry.go](../../third_party/go-mitmproxy/proxy/entry.go#L354), [L384](../../third_party/go-mitmproxy/proxy/entry.go#L384)):**
   - После `Hijack()` `ReadHeaderTimeout` от `http.Server` больше не действует.
   - Вызовы `cconn.(*wrapClientConn).Peek(3)` (строки 354 и 384), последующий `plainHTTP` ([tunnel.go](../../third_party/go-mitmproxy/proxy/tunnel.go#L22-L53)) и `clientTlsConn.HandshakeContext(ctx)` ([attacker.go](../../third_party/go-mitmproxy/proxy/attacker.go#L398), [L461](../../third_party/go-mitmproxy/proxy/attacker.go#L461)) не имеют дедлайна чтения! Клиент, который открыл `CONNECT` и перестал слать данные (или шлёт 1 байт в час), навечно удерживает горутину, клиентский сокет и (в `httpsDialFirstAttack`) upstream TCP-сокет.
3. **Неаутентифицированные keep-alive соединения и разбор гигантского `Proxy-Authorization` ([internal/access/proxy.go](../../internal/access/proxy.go#L20-L25), [L42-L56](../../internal/access/proxy.go#L42-L56)):**
   - При отказе `407 Proxy Authentication Required` (строки 20–25) `ProxyFilter` не выставляет `Connection: close`. Неаутентифицированный атакующий открывает тысячи соединений, получает `407` и держит их в `keep-alive` бесконечно (так как `IdleTimeout == 0`).
   - `proxyPassword(header)` (строки 42–56) вызывает `base64.StdEncoding.DecodeString` на заголовке `Proxy-Authorization` произвольной длины (вплоть до `DefaultMaxHeaderBytes = 1 MiB`), позволяя неаутентифицированному атакующему тратить CPU и память на декодирование и SHA-256 мегабайтных заголовков.

### Влияние и сценарий воспроизведения
- **Влияние:** Неаутентифицированный злоумышленник в публичном режиме может исчерпать лимит файловых дескрипторов (`ulimit -n`) и память сервера сотнями/тысячами пустых keep-alive соединений на портах 8080 и 443; аутентифицированный клиент может повесить горутины через Slowloris внутри `CONNECT`-туннелей.
- **Сценарий воспроизведения:**
  1. Открыть 2000 TLS-соединений к публичному порту 8080, отправить по одному неаутентифицированному `CONNECT a:443 HTTP/1.1` (получить `407`) и не закрывать сокеты — все 2000 соединений и горутин остаются живы неограниченно долго.
  2. Открыть `CONNECT api.openai.com:443 HTTP/1.1` (авторизованно), отправить 1 байт `\x16` и замолчать — горутина застрянет на `Peek(3)` навсегда.

### Метод исправления
1. **Таймауты на уровне `proxy.Options` (`third_party/go-mitmproxy/proxy`):**
   - Добавить поля в `Options` ([proxy.go](../../third_party/go-mitmproxy/proxy/proxy.go#L18-L34)):
     ```go
     ReadHeaderTimeout time.Duration
     IdleTimeout       time.Duration
     HandshakeTimeout  time.Duration // таймаут post-Hijack Peek/plainHTTP/TLS handshake
     ```
   - Применить `ReadHeaderTimeout` и `IdleTimeout` в обоих серверах:
     - `entry.server` ([entry.go](../../third_party/go-mitmproxy/proxy/entry.go#L144-L151)): `ReadHeaderTimeout: proxy.Opts.ReadHeaderTimeout`, `IdleTimeout: proxy.Opts.IdleTimeout`, `MaxHeaderBytes: 64 << 10` (или дефолт, если задан).
     - `attacker.server` ([attacker.go](../../third_party/go-mitmproxy/proxy/attacker.go#L99-L104)): `ReadHeaderTimeout: proxy.Opts.ReadHeaderTimeout`, `IdleTimeout: proxy.Opts.IdleTimeout`.
   - В `entry.go:354, 384` (перед `Peek(3)`) и вокруг `plainHTTP` / TLS `HandshakeContext`:
     - Если `proxy.Opts.HandshakeTimeout > 0`, выставить `cconn.SetReadDeadline(time.Now().Add(proxy.Opts.HandshakeTimeout))` перед `Peek(3)`, передать `hCtx, cancel := context.WithTimeout(req.Context(), proxy.Opts.HandshakeTimeout)` в `httpsTlsDial`/`httpsLazyAttack`, и сбросить `cconn.SetReadDeadline(time.Time{})` после завершения рукопожатия (или классификации `plainHTTP`, перед `transfer` / `attacker.listener.accept`).
2. **Конфигурация таймаутов в `cmd/llm-guard/main.go` ([main.go](../../cmd/llm-guard/main.go#L85-L90), [L133](../../cmd/llm-guard/main.go#L133)):**
   - Для `opts`:
     ```go
     opts.ReadHeaderTimeout = 10 * time.Second
     opts.IdleTimeout = 60 * time.Second
     opts.HandshakeTimeout = 15 * time.Second
     ```
     (Задавать `ReadHeaderTimeout`/`IdleTimeout`/`HandshakeTimeout` в публичном режиме обязательно; в локальном режиме `IdleTimeout: 2 * time.Minute`, `ReadHeaderTimeout: 30 * time.Second` также безопасны и не мешают длинным LLM-ответам, так как `IdleTimeout` действует только *между* запросами, а не во время чтения ответа!)
   - Для консоли `viewer` (строка 133): добавить `IdleTimeout: 60 * time.Second`, `MaxHeaderBytes: 64 << 10`.
3. **Укрепление `internal/access/proxy.go` ([proxy.go](../../internal/access/proxy.go#L20-L56)):**
   - В `ProxyFilter` (строка 22) при `407` (и `405`/`403`) выставлять `w.Header().Set("Connection", "close")`, чтобы неаутентифицированные соединения немедленно закрывались.
   - В `proxyPassword` (строка 42) ограничить длину заголовка:
     ```go
     const maxProxyAuthHeaderBytes = 1024
     func proxyPassword(header string) string {
         if len(header) > maxProxyAuthHeaderBytes {
             return ""
         }
         ...
     ```

### Граничные случаи и совместимость
- `ReadHeaderTimeout` и `IdleTimeout` **не ограничивают** длительность длинных SSE-потоков, медленных генераций LLM (TTFT > 60s) или долгоживущих WebSocket-сессий, так как `ReadHeaderTimeout` действует только на чтение заголовков запроса, а `IdleTimeout` — только на простаивающие keep-alive соединения без активного запроса.
- `WriteTimeout` на `viewer` и `entry` сознательно **не** выставляется жёстким коротким значением, чтобы не обрывать долгие потоковые ответы.
- Обновить [third_party/go-mitmproxy/GUARD-PATCH.md](../../third_party/go-mitmproxy/GUARD-PATCH.md).

### Критерии приёмки и тест-план
- **Unit-тесты `internal/access`:**
  - `TestProxyFilterClosesConnectionOn407` — проверка заголовка `Connection: close` на `407`.
  - `TestProxyPasswordRejectsOversizedHeader` — заголовок > 1024 байт немедленно возвращает `""` без аллокации base64.
- **Integration-тесты `third_party/go-mitmproxy/proxy`:**
  - `TestConnectPostHijackPeekRespectsHandshakeTimeout` — клиент отправляет `CONNECT`, затем 1 байт и ждёт; соединение закрывается по `HandshakeTimeout` (например 100ms).
  - `TestAttackerServerRespectsReadHeaderAndIdleTimeout` — Slowloris и idle keep-alive внутри туннеля закрываются по таймауту.
- Команда: `go test -race ./internal/access ./third_party/go-mitmproxy/proxy ./cmd/llm-guard`.

---

## REL-PROXY-13

### Метаданные
- **Критичность:** Medium
- **Приоритет:** P2
- **Компонент:** `internal/guard`, `third_party/go-mitmproxy/proxy`
- **Локализация:**
  - [internal/guard/stream.go](../../internal/guard/stream.go#L74-L81), [L137-L147](../../internal/guard/stream.go#L137-L147)
  - [third_party/go-mitmproxy/proxy/attacker.go](../../third_party/go-mitmproxy/proxy/attacker.go#L482-L530), [L723-L727](../../third_party/go-mitmproxy/proxy/attacker.go#L723-L727)

### Описание проблемы и первопричина
При отказе движка маскирования обрабатывать потоковый SSE-ответ возникают два сбоя транспортной сигнализации клиенту:

1. **Отказ на старте потока (`StartStream` fault, [stream.go](../../internal/guard/stream.go#L74-L79)):**
   - `Addon.StreamResponseModifier` вызывается в `attacker.go:724` **до** записи заголовков ответа (`reply()` на строке 727).
   - Когда `fl.exchange.StartStream(...)` возвращает `start.Fault != nil`, `streamResponse` **не заменяет** `f.Response` на `502 Bad Gateway` (`a.abort(f, fl, start.Fault.Code)`), а оставляет `f.Response.StatusCode = 200` и возвращает `&engineStream{err: errStreamAborted, close: closeFn}`.
   - Далее `reply()` ([attacker.go](../../third_party/go-mitmproxy/proxy/attacker.go#L493-L500)) отправляет клиенту **`HTTP/1.1 200 OK`** со всеми заголовками SSE, вызывает `copyResponseStream`, получает `errStreamAborted`, логирует ошибку и **нормально выходит** из `ServeHTTP`!
2. **Прерывание в середине потока (mid-stream `Abort`, [stream.go](../../internal/guard/stream.go#L137-L147), [attacker.go](../../third_party/go-mitmproxy/proxy/attacker.go#L495-L500)):**
   - Когда движок возвращает `engine.Abort` (или некорректный `StreamResult`) уже после начала передачи чанков, `engineStream.Read` возвращает `errStreamAborted`.
   - `reply()` получает ошибку от `copyResponseStream` и просто делает `return` (строка 499).
   - Когда Go `http.Handler` возвращает управление нормально после `WriteHeader(200)`, `net/http` **корректно завершает chunked-ответ** отправкой финального нулевого чанка `0\r\n\r\n` (HTTP/1.1) или фрейма `END_STREAM` (HTTP/2)!
   - Важная деталь: в `attacker.attack` на строках 526–530 установлен `defer recover()`. Если паниковать `http.ErrAbortHandler` без исключения его в `recover()`, `attack()` проглотит `http.ErrAbortHandler`, и `net/http` всё равно отправит чистый `0\r\n\r\n`!

### Влияние и сценарий воспроизведения
- **Влияние:**
  - При ошибке `StartStream` клиент получает пустой **`200 OK`** с чистым EOF и считает, что LLM вернула пустой ответ (SDK не делает ретрай и не сообщает об ошибке).
  - При mid-stream `Abort` (например, движок остановил выдачу из-за нарушения инвариантов/бюджета восстановления маркеров) клиент получает **чистый EOF** вместо обрыва транспорта, молча принимая обрезанный ответ модели за завершённый!
- **Сценарий воспроизведения:**
  1. Смоделировать отказ `StartStream` (fault) или mid-stream `Abort` в `engine.Stream` на SSE-ответе.
  2. Выполнить запрос через `http.Client` к прокси и прочитать тело `io.ReadAll(resp.Body)`.
  3. Сейчас `resp.StatusCode == 200` и `io.ReadAll` возвращает `err == nil` (чистый EOF!).

### Метод исправления
1. **Предзаголовочный отказ (`StartStream` fault) в [internal/guard/stream.go](../../internal/guard/stream.go#L74-L82):**
   - Если `start.Fault != nil`, закрыть `closeFn` (если задан), вызвать `a.abort(f, fl, start.Fault.Code)` (который заменяет `f.Response` на `502 Bad Gateway` с JSON `{"reason": ...}`) и вернуть `nil`:
     ```go
     if start.Fault != nil {
         if closeFn != nil {
             closeFn()
         }
         a.abort(f, fl, start.Fault.Code)
         return nil
     }
     ```
   - В [attacker.go](../../third_party/go-mitmproxy/proxy/attacker.go#L723-L727): если после `StreamResponseModifier` `resBody == nil && f.Response.Body != nil`, прекратить цикл аддонов и вызвать `reply(f.Response, nil)`, чтобы клиент получил честный `502 Bad Gateway` с телом причины отказа.
2. **Транспортный обрыв при mid-stream ошибке в [third_party/go-mitmproxy/proxy/attacker.go](../../third_party/go-mitmproxy/proxy/attacker.go#L482-L530):**
   - В `reply()` при ошибке чтения/копирования `body` или `response.BodyReader` (после того как `res.WriteHeader` уже вызван!), если ошибка произошла на чтении (или записи), прерывать ответ через `panic(http.ErrAbortHandler)`:
     ```go
     if body != nil {
         err := copyResponseStream(delivery, body)
         if err != nil {
             logErr(log, err)
             panic(http.ErrAbortHandler)
         }
     }
     if response.BodyReader != nil {
         err := copyResponseStream(delivery, response.BodyReader)
         if err != nil {
             logErr(log, err)
             panic(http.ErrAbortHandler)
         }
     }
     ```
   - В `defer recover()` ([attacker.go](../../third_party/go-mitmproxy/proxy/attacker.go#L526-L530)) обязательно пробрасывать `http.ErrAbortHandler` наверх в `net/http.Server`:
     ```go
     defer func() {
         if err := recover(); err != nil {
             if err == http.ErrAbortHandler {
                 panic(err)
             }
             log.Warnf("Recovered: %v\n%s", err, debug.Stack())
         }
     }()
     ```
   - Порядок `defer` в `attack()` (строки 526 → 535 → 536) гарантирует, что при `panic(http.ErrAbortHandler)` сначала выполнятся `FlowFinished(f, delivery.confirmed, false)` и `f.finish()`, а затем `net/http` оборвёт TCP-соединение без `0\r\n\r\n` (HTTP/1.1) или отправит `RST_STREAM` (HTTP/2).

### Граничные случаи и совместимость
- `http.ErrAbortHandler` — документированный механизм стандартной библиотеки Go: `net/http.Server` не логирует стек-трейс для этой паники и корректно сигнализирует клиенту об обрыве (`io.ErrUnexpectedEOF` в HTTP/1.1, `http2.StreamError` в HTTP/2).
- Убедиться, что существующий тест `TestCopyStopsOnFlushError` ([delivery_test.go](../../third_party/go-mitmproxy/proxy/delivery_test.go)) и тесты `internal/guard/stream_test.go` ожидают обрыв соединения / `502`, а не чистый EOF.
- Обновить [third_party/go-mitmproxy/GUARD-PATCH.md](../../third_party/go-mitmproxy/GUARD-PATCH.md).

### Критерии приёмки и тест-план
- **Unit/E2E-тесты `internal/guard` ([stream_test.go](../../internal/guard/stream_test.go)):**
  - `TestStreamStartFaultReturns502` — при fault в `StartStream` клиент получает `HTTP 502 Bad Gateway` с JSON `{"reason": ...}`, а `FlowFinished` фиксирует `complete == false`.
  - `TestStreamMidAbortTriggersUnexpectedEOF` — при `Abort` после первого SSE-события `io.ReadAll(resp.Body)` возвращает непустую транспортную ошибку (`io.ErrUnexpectedEOF` / stream reset), а НЕ `nil`!
- **Тесты `third_party/go-mitmproxy/proxy`:** `TestReplyAbortsTransportOnStreamReadError` для HTTP/1.1 и HTTP/2.
- Команда: `go test -race ./third_party/go-mitmproxy/proxy ./internal/guard`.

---

## REL-PROXY-14

### Метаданные
- **Критичность:** Medium
- **Приоритет:** P2
- **Компонент:** `internal/guard`
- **Локализация:**
  - [internal/guard/addon.go](../../internal/guard/addon.go#L241), [L266-L285](../../internal/guard/addon.go#L266-L285), [L318-L325](../../internal/guard/addon.go#L318-L325), [L401-L425](../../internal/guard/addon.go#L401-L425)
  - [internal/guard/encoding.go](../../internal/guard/encoding.go#L17-L58)
  - [internal/guard/stream.go](../../internal/guard/stream.go#L55-L66)

### Описание проблемы и первопричина
Обработка заголовка `Content-Encoding` в `internal/guard` содержит три несоответствия RFC 9110 §8.4:

1. **Регистрозависимость и пробелы:**
   - В `addon.go:241, 267, 411, 425`, `stream.go:56` и `encoding.go:18-35, 41, 63-76` значения `Content-Encoding` сравниваются с точным регистром (`enc == "identity"`, `case "gzip":`, `case "deflate":`, `case "br":`, `case "zstd":`).
   - По RFC 9110 §8.4 имена кодировок регистронезависимы (`GZIP`, `Gzip`, `Identity`, `Br`, `Deflate`, `ZSTD`, `x-gzip`). Запрос с `Content-Encoding: GZIP` ошибочно получает `unsupported_encoding` (блокируется при `block` или **проходит немаскированным** при `on_unsupported: pass`!), а ответ с `Content-Encoding: GZIP` деградирует (`uninspected_response`, маркеры не восстанавливаются!).
2. **Рассинхронизация множественных заголовков и списков кодировок:**
   - Во всех точках используется `Header.Get("Content-Encoding")`, который возвращает **только первый** заголовок и не разбирает списки через запятую (`Content-Encoding: identity, gzip` или два отдельных заголовка `Content-Encoding: identity` + `Content-Encoding: gzip`).
   - При наличии двух заголовков `Content-Encoding: identity` и `Content-Encoding: gzip` код видит `"identity"`, не распаковывает тело и пытается парсить бинарный gzip как JSON (`invalid_json` → отказ или пропуск в открытом виде при `pass`).
   - При наличии `Content-Encoding: gzip` + `Content-Encoding: br` (или двух `gzip`) декодируется только первый заголовок, а при обратном кодировании `encode()` в `addon.go:318, 415` старые дублирующие заголовки `Content-Encoding` остаются нетронутыми.
3. **Отсутствие fallback на raw-deflate в потоковом декодере (`stream.go:55-66`):**
   - В буферизованном `decode()` ([encoding.go](../../internal/guard/encoding.go#L44-L48)) при ошибке `zlib.NewReader` для `"deflate"` выполняется fallback на `flate.NewReader` (RFC 1951 raw deflate).
   - В потоковом `streamResponse()` ([stream.go](../../internal/guard/stream.go#L59)) вызывается напрямую `decoder(enc, src)`, который пробует только `zlib.NewReader` ([encoding.go](../../internal/guard/encoding.go#L23-L24)). Потоковый SSE-ответ с raw-deflate деградирует в `unsupported_stream_encoding`, и маркеры не восстанавливаются!

### Влияние и сценарий воспроизведения
- **Влияние:** Ложные отказы (или пропуск немаскированных запросов при `on_unsupported: pass`) и невосстановленные маркеры в ответах/SSE-потоках при работе с клиентами/CDN/прокси, отправляющими `Content-Encoding` в верхнем регистре, `x-gzip`, несколько заголовков `Content-Encoding` или raw-deflate.
- **Сценарий воспроизведения:**
  1. Отправить валидный gzip-сжатый запрос к `/v1/responses` с заголовком `Content-Encoding: GZIP` (или двумя заголовками `Content-Encoding: identity` и `Content-Encoding: gzip`).
  2. Наблюдать ошибку `unsupported_encoding` / `invalid_json` (вместо корректного маскирования).
  3. Вернуть SSE-ответ, сжатый raw `flate`, с заголовком `Content-Encoding: deflate` — `streamResponse` вызывает `fl.degrade("unsupported_stream_encoding")`.

### Метод исправления
1. **Единый парсер кодировок в [internal/guard/encoding.go](../../internal/guard/encoding.go):**
   - Добавить `parseEncodings(h http.Header) ([]string, error)`:
     ```go
     const maxEncodingLayers = 3

     func parseEncodings(h http.Header) ([]string, error) {
         var out []string
         for _, v := range h.Values("Content-Encoding") {
             for part := range strings.SplitSeq(v, ",") {
                 tok := strings.ToLower(strings.TrimSpace(part))
                 switch tok {
                 case "", "identity":
                     continue
                 case "x-gzip":
                     tok = "gzip"
                 case "gzip", "deflate", "br", "zstd":
                 default:
                     return nil, errUnknownEncoding
                 }
                 out = append(out, tok)
                 if len(out) > maxEncodingLayers {
                     return nil, errUnknownEncoding
                 }
             }
         }
         return out, nil
     }
     ```
   - Обновить `decode(body []byte, encs []string, limit int64)` для декодирования слоёв в **обратном порядке** (от последнего применённого к первому, согласно RFC 9110 §8.4), с проверкой `limit` на каждом слое.
   - Обновить `encode(body []byte, encs []string)` для повторного кодирования в **прямом порядке** (и нормализации заголовка `Header.Set("Content-Encoding", strings.Join(encs, ", "))` при `len(encs) > 0`, либо `Header.Del("Content-Encoding")` при пустом `encs`).
2. **Поддержка raw-deflate и стека кодировок в `streamResponse` ([internal/guard/stream.go](../../internal/guard/stream.go#L55-L71)):**
   - Вызывать `encs, err := parseEncodings(h)`.
   - Для каждого слоя (в обратном порядке) открывать декодер; для `"deflate"` использовать буферизацию пробы через `prefixReader`: если `zlib.NewReader` вернул ошибку заголовка, откатываться на `flate.NewReader(io.MultiReader(bytes.NewReader(initial.Bytes()), cur))`!
   - Накапливать `closeFn` для всех открытых декодеров и закрывать их в обратном порядке.
   - При ошибке любого слоя возвращать все прочтённые байты через `io.MultiReader` и вызывать `fl.degrade("unsupported_stream_encoding")` (не удаляя `Content-Encoding`).
3. **Обновить все места вызова в [internal/guard/addon.go](../../internal/guard/addon.go#L241), [L266-L285](../../internal/guard/addon.go#L266-L285), [L318-L325](../../internal/guard/addon.go#L318-L325), [L401-L425](../../internal/guard/addon.go#L401-L425):**
   - Везде использовать `encs, err := parseEncodings(hdr)` и проверять `len(encs) == 0` вместо `enc == "" || enc == "identity"`.

### Граничные случаи и совместимость
- Ограничение `maxEncodingLayers = 3` защищает от злоупотребления вложенным сжатием (layered zip-bomb), при этом покрывает все легитимные сценарии (обычно 1 слой, редко 2).
- Если исходный заголовок содержал `Content-Encoding: identity, gzip`, после `parseEncodings` останется `["gzip"]`, что корректно декодируется и при изменении тела рекодируется с каноничным `Content-Encoding: gzip`.
- Важно: `parseEncodings` не должен принимать `Content-Encoding: gzip, ` с неизвестными токенами — пустые запятые допустимы по RFC 9110 (list production `#content-coding`), а любой неизвестный токен сразу даёт `errUnknownEncoding`.

### Критерии приёмки и тест-план
- **Unit-тесты `internal/guard`:**
  - `TestParseEncodingsCaseAndMultiHeader` — `GZIP`, `x-gzip`, `Identity`, `identity, GZIP`, два заголовка `Content-Encoding: identity` + `Content-Encoding: br`, >3 слоёв (ошибка), неизвестная кодировка (ошибка).
  - `TestDecodeEncodeStackedEncodings` — `gzip, br` и `deflate` (как zlib, так и raw flate).
  - `TestStreamResponseRawDeflateAndUppercaseGzip` — SSE-поток с `Content-Encoding: GZIP` и с raw-deflate `Content-Encoding: DEFLATE` успешно восстанавливает маркеры.
- Команда: `go test -race ./internal/guard`.

---

## SEC-CLI-15

### Метаданные
- **Критичность:** Medium
- **Приоритет:** P2
- **Компонент:** `cmd/llm-guard`, `internal/config`
- **Локализация:**
  - [cmd/llm-guard/history.go](../../cmd/llm-guard/history.go#L127-L130)
  - [internal/config/state.go](../../internal/config/state.go#L32-L34)

### Описание проблемы и первопричина
Контракт в [internal/config/state.go](../../internal/config/state.go#L32-L34) явно требует:
```go
// Path is the SQLite file of store: sqlite. Its directory must be
// owner-only; the file is created 0600.
Path string `yaml:"path"`
```
Однако в [cmd/llm-guard/history.go](../../cmd/llm-guard/history.go#L127-L130):
```go
if err := os.MkdirAll(filepath.Dir(c.Path), 0o700); err != nil {
    return nil, fmt.Errorf("history directory: %w", err)
}
s, err := store.Open(...)
```
`os.MkdirAll` задаёт права `0700` **только при создании нового каталога**. Если родительский каталог уже существует с широкими правами (например, `0755`, `0775` или `/tmp` с `1777`), `os.MkdirAll` молча возвращает `nil`, а проверка прав `info.Mode().Perm()&0o077 != 0` **не выполняется** — в отличие от аналогичных проверок для CA-каталога в [cmd/llm-guard/main.go](../../cmd/llm-guard/main.go#L78-L84) и ACME-кэша в [internal/acmeip/manager.go](../../internal/acmeip/manager.go#L94-L102)!

### Влияние и сценарий воспроизведения
- **Влияние:** На многопользовательском сервере, если администратор разместил `state.path` в существующем каталоге с правами `0755` или `/var/tmp`, другие локальные пользователи могут перечислять содержимое каталога, подменять/удалять файлы SQLite WAL/SHM (`history.sqlite-wal`, `history.sqlite-shm`) или устраивать symlink-атаки в каталоге с правом записи.
- **Сценарий воспроизведения:**
  1. Создать каталог `/tmp/hist-wide` с правами `chmod 0755 /tmp/hist-wide`.
  2. Настроить `state: {store: sqlite, path: /tmp/hist-wide/history.sqlite}` и запустить `llm-guard`.
  3. Сервис запускается без ошибки, нарушая заявленный в `state.go:32-34` и `config.production.example.yaml` инвариант.

### Метод исправления
В [cmd/llm-guard/history.go](../../cmd/llm-guard/history.go#L127-L135):
- После `os.MkdirAll(dir, 0o700)` проверить `os.Stat(dir)` на `IsDir()` и `info.Mode().Perm()&0o077 == 0`, а также (если сам файл `c.Path` уже существует) проверить его права через `os.Lstat(c.Path)` (отклонять симлинки и права шире `0600`):
  ```go
  dir := filepath.Dir(c.Path)
  if err := os.MkdirAll(dir, 0o700); err != nil {
      return nil, fmt.Errorf("history directory: %w", err)
  }
  info, err := os.Stat(dir)
  if err != nil {
      return nil, fmt.Errorf("history directory: %w", err)
  }
  if !info.IsDir() || info.Mode().Perm()&0o077 != 0 {
      return nil, errors.New("history directory requires owner-only permissions (0700)")
  }
  if fi, err := os.Lstat(c.Path); err == nil {
      if !fi.Mode().IsRegular() || fi.Mode().Perm()&0o077 != 0 {
          return nil, errors.New("history database file requires owner-only permissions (0600)")
      }
  } else if !errors.Is(err, os.ErrNotExist) {
      return nil, fmt.Errorf("history database file: %w", err)
  }
  ```

### Граничные случаи и совместимость
- `t.TempDir()` в Go на Linux/macOS создаёт каталоги с правами `0700`, поэтому все существующие тесты в `cmd/llm-guard/history_test.go` продолжат проходить.
- Существующие развёртывания с каталогом истории `0755` потребуют однократного `chmod 700 <dir>` (точно так же, как это уже требуется для `ca_dir` и `tls.acme_ip.cache_dir`).

### Критерии приёмки и тест-план
- **Unit-тесты `cmd/llm-guard` ([history_test.go](../../cmd/llm-guard/history_test.go)):**
  - `TestOpenSQLiteHistoryRejectsWideDirPermissions` — `chmod 0755` на существующий каталог приводит к отказу `openHistory` с ошибкой о правах.
  - `TestOpenSQLiteHistoryRejectsWideDBPermissions` — существующий файл `history.sqlite` с правами `0644` отклоняется.
  - `TestOpenSQLiteHistoryAccepts0700Dir` — каталог `0700` открывается успешно.
- Команда: `go test -race ./cmd/llm-guard`.

---

## SEC-CLI-16

### Метаданные
- **Критичность:** Medium
- **Приоритет:** P2
- **Компонент:** `cmd/llm-guard`
- **Локализация:**
  - [cmd/llm-guard/public.go](../../cmd/llm-guard/public.go#L35-L55)
  - [cmd/llm-guard/history.go](../../cmd/llm-guard/history.go#L88-L120)
  - [cmd/llm-guard/main.go](../../cmd/llm-guard/main.go#L40), [L99](../../cmd/llm-guard/main.go#L99), [L128](../../cmd/llm-guard/main.go#L128)
  - [cmd/llm-guard/console.go](../../cmd/llm-guard/console.go#L48-L54)

### Описание проблемы и первопричина
В [config.production.example.yaml](../../config.production.example.yaml#L6-L15) декларируется строгий инвариант разделения доменов секретов: *«The proxy refuses to start with this profile unless the environment holds every key, each different from the others»*.

Однако в коде проверки разделены на два изолированных острова и **не проверяют перекрёстные совпадения**:
1. `loadPublic(cfg, key)` ([public.go](../../cmd/llm-guard/public.go#L35-L55)) сравнивает только `{projectKey, proxyKey, adminKey}`.
2. `loadHistoryKeys(project, getenv)` ([history.go](../../cmd/llm-guard/history.go#L88-L120)) сравнивает только `{project, historyDataKey, historyIndexKey, historyPreviousKeys...}`.
3. Нигде **не сравниваются**:
   - `LLM_GUARD_PROXY_KEY` с `LLM_GUARD_HISTORY_KEY`, `LLM_GUARD_HISTORY_INDEX_KEY`, `LLM_GUARD_HISTORY_KEY_PREVIOUS`;
   - `LLM_GUARD_ADMIN_KEY` с `LLM_GUARD_HISTORY_KEY`, `LLM_GUARD_HISTORY_INDEX_KEY`, `LLM_GUARD_HISTORY_KEY_PREVIOUS`;
   - в локальном режиме (`pub == nil`), если задана переменная `LLM_GUARD_ADMIN_KEY` ([console.go](../../cmd/llm-guard/console.go#L52-L53)), она **вообще не сравнивается** ни с `LLM_GUARD_PROJECT_KEY`, ни с ключами истории!

Несмотря на разные форматы кодирования (hex для `PROXY`/`ADMIN` и Base64 для `PROJECT`/`HISTORY`), декодированные сырые байты 32-байтных ключей могут оказаться идентичными (например, один и тот же секрет, перекодированный оператором в hex и base64).

### Влияние и сценарий воспроизведения
- **Влияние:** Нарушение изоляции секретов. `LLM_GUARD_PROXY_KEY` раздаётся на машины клиентов в `HTTPS_PROXY`, поэтому его случайное совпадение с `LLM_GUARD_HISTORY_KEY` или `LLM_GUARD_HISTORY_INDEX_KEY` позволяет любому пользователю прокси расшифровывать дамп базы `history.sqlite` или атаковать её индекс.
- **Сценарий воспроизведения:**
  1. Сгенерировать 32 байта `RAW`, записать `LLM_GUARD_PROXY_KEY=$(hex RAW)` и `LLM_GUARD_HISTORY_KEY=$(base64 RAW)` (при разных `PROJECT`/`ADMIN`/`INDEX` ключах).
  2. Запустить `llm-guard` с профилем `config.production.example.yaml`.
  3. `loadPublic` и `openHistory` оба возвращают `nil` — прокси успешно стартует с совпадающими ключами!

### Метод исправления
1. **Вынести единую проверку уникальности всех активных ключей в `cmd/llm-guard` (например, `checkDistinctSecrets`):**
   - Сравнивать ключи через `access.Key` (использует constant-time сравнение SHA-256 дайджестов сырых байтов, [internal/access/key.go](../../internal/access/key.go#L37-L57), независимо от того, были ли они закодированы в hex или base64):
     ```go
     type namedSecret struct {
         name string
         key  access.Key
     }

     func checkDistinctSecrets(secrets []namedSecret) error {
         for i := range secrets {
             for j := i + 1; j < len(secrets); j++ {
                 if secrets[i].key.Equal(secrets[j].key) {
                     return fmt.Errorf("%s must differ from %s", secrets[i].name, secrets[j].name)
                 }
             }
         }
         return nil
     }
     ```
2. **В [cmd/llm-guard/history.go](../../cmd/llm-guard/history.go#L31-L34), [L88-L120](../../cmd/llm-guard/history.go#L88-L120) и [cmd/llm-guard/main.go](../../cmd/llm-guard/main.go#L40-L132):**
   - Передавать дополнительные ключи (`extra []namedSecret`: `LLM_GUARD_PROXY_KEY`, `LLM_GUARD_ADMIN_KEY` как из `pub`, так и из `os.Getenv("LLM_GUARD_ADMIN_KEY")` в локальном режиме) в `openHistory` / `loadHistoryKeys`, либо собрать полный список всех загруженных ключей в `run()` (и в `consoleKey()` для локального `LLM_GUARD_ADMIN_KEY`) и прогнать через `checkDistinctSecrets` **до** открытия прокси-слушателей и базы истории!
   - Также проверять `LLM_GUARD_ADMIN_KEY` в локальном режиме (`console.go:52-53`) на отличие от `LLM_GUARD_PROJECT_KEY` и ключей истории.
   - Убедиться, что сообщения об ошибках содержат только **имена переменных** (никогда не значения ключей).

### Граничные случаи и совместимость
- В режиме `mode: observe` / `mode: redact`, когда `LLM_GUARD_PROJECT_KEY` не задан (`key == nil`), `project` не включается в список `secrets` (в `public.go:39` сейчас `projectBytes(nil)` превращается в 32 нулевых байта — это безопасно, так как 32 нулевых байта не должны использоваться как ключ, но лучше явно пропускать `nil` `project`, чтобы избежать ложной диагностики "совпал с project key", если его не было).
- Не влияет ни на одну корректную конфигурацию с разными ключами.

### Критерии приёмки и тест-план
- **Unit-тесты `cmd/llm-guard` ([public_test.go](../../cmd/llm-guard/public_test.go), [history_test.go](../../cmd/llm-guard/history_test.go)):**
  - Матричный тест `TestAllSecretsMustBeMutuallyDistinct` — проверяет каждую пару из `{LLM_GUARD_PROJECT_KEY, LLM_GUARD_PROXY_KEY, LLM_GUARD_ADMIN_KEY, LLM_GUARD_HISTORY_KEY, LLM_GUARD_HISTORY_INDEX_KEY, LLM_GUARD_HISTORY_KEY_PREVIOUS}` (одинаковые 32 байта в hex и base64): любая совпадающая пара приводит к отказу запуска с понятной ошибкой без утечки значения ключа.
  - Тест локального режима: `LLM_GUARD_ADMIN_KEY` совпадающий с `LLM_GUARD_PROJECT_KEY` или `LLM_GUARD_HISTORY_KEY` отклоняется.
- Команда: `go test -race ./cmd/llm-guard`.

---

## REL-CLI-17

### Метаданные
- **Критичность:** Medium
- **Приоритет:** P2
- **Компонент:** `cmd/llm-guard`, `internal/guard` (e2e-тесты)
- **Локализация:**
  - [cmd/llm-guard/main.go](../../cmd/llm-guard/main.go#L153-L195)
  - [internal/guard/credentials_e2e_test.go](../../internal/guard/credentials_e2e_test.go#L84-L106)

### Описание проблемы и первопричина
1. **Жёсткое закрытие `Close()` вместо `Shutdown()` и гонка закрытия хранилищ ([cmd/llm-guard/main.go](../../cmd/llm-guard/main.go#L153-L195)):**
   - На строках 166–168 при получении `SIGINT`/`SIGTERM` горутина вызывает жёсткий `p.Close()` (не `p.Shutdown(shutdownCtx)`!), а на строках 188–191 после получения первой ошибки из `serveErrors` вызываются `viewer.Close()` и `p.Close()`, без ожидания завершения активных обработчиков и второго сервера (`viewer` / `p`).
   - В Go `http.Server.Close()` немедленно закрывает слушатель и активные сокеты, но **не ждёт** возврата уже выполняющихся горутин `ServeHTTP`! Поэтому при выходе из `run()` немедленно выполняются `defer addon.Close()` (строка 116), `defer writer.Close()` (строка 108), `defer history.close()` (строка 103), `defer ruleLog.Close()` (строка 67) и `defer store.Close()` (строка 62) — в то время как активные запросы ещё завершают `FlowFinished` / `addon.finish` / публикацию истории и запись в журнал!
2. **Несинхронизированные фоновые горутины ([cmd/llm-guard/main.go](../../cmd/llm-guard/main.go#L153-L179)):**
   - Три фоновые горутины запускаются без ожидания завершения:
     - `go rules.RunExpiry(ctx.Done())` (строка 153),
     - `go pub.acme.Run(ctx)` (строка 155),
     - `go rules.Watch(ctx.Done(), every)` (строка 158),
     а также горутина обработки `ctx.Done()`/`reload` (`SIGHUP`, строки 163–179).
   - После отмены `ctx` `run()` не дожидается их остановки. В момент `defer ruleLog.Close()` / `defer store.Close()` горутина `rules.RunExpiry` или `rules.Watch` или `SIGHUP -> rules.Reload()` может находиться внутри `recordRuleChange(ruleLog)` (строка 209), обращаясь к уже закрытой SQLite-БД `ruleLog`! Аналогично `pub.acme.Run(ctx)` может находиться в середине `m.store(c)` записи сертификата на диск.
3. **Флаки-гонка закрытия журнала в тесте ([internal/guard/credentials_e2e_test.go](../../internal/guard/credentials_e2e_test.go#L84-L106)):**
   - В `TestProviderCredentialsReachProviderNotJournal` сразу после возврата из `postThroughProxy` (строки 78–83) на строке 84 вызывается `w.Close()`, а на строке 104 проверяется `len(recs) == 2`.
   - `postThroughProxy` возвращается на клиентской стороне сразу после получения последнего байта ответа (включая `422` refusal), **до** того как серверная горутина прокси `attacker.attack` успеет выполнить свой `defer FlowFinished` → `a.finish` → `w.Emit(...)`! Под нагрузкой (или с `-race`) `w.Close()` успевает закрыть `journal.Writer` раньше, чем `FlowFinished` запишет второе (или первое) событие, приводя к периодическому падению теста (`journal has 1 records`). В соседнем `TestWebSocketProviderCredentials` (строки 134–137) эта гонка обойдена ожиданием, а здесь — нет.

### Влияние и сценарий воспроизведения
- **Влияние:**
  - При `SIGTERM` (перезапуск `systemd`, обновление бинарника через `run-public.sh restart`) активные стриминговые ответы LLM обрываются посередине, последние записи журнала и истории продолжений теряются, а фоновые горутины могут обращаться к закрытым SQLite-БД.
  - Флаки-падения CI в `internal/guard` при `-race` и `-count=20`.
- **Сценарий воспроизведения:**
  1. Запустить `go test -race -count=50 -run TestProviderCredentialsReachProviderNotJournal ./internal/guard` под CPU-нагрузкой — наблюдается периодическая потеря записи журнала при раннем `w.Close()`.
  2. Отправить `SIGTERM` в `llm-guard` во время активного стриминга ответа или в момент срабатывания `rules.Watch` — сервер обрывает соединение мгновенно, не дожидаясь `Shutdown` и фоновых горутин.

### Метод исправления
1. **Детерминированный порядок graceful shutdown в [cmd/llm-guard/main.go](../../cmd/llm-guard/main.go#L140-L196):**
   - Завести `var bg sync.WaitGroup` и оборачивать **все** фоновые горутины (`detector.Run`, `rules.RunSources`, `history.run`, `rules.RunExpiry`, `pub.acme.Run`, `rules.Watch`, цикл `SIGHUP`), гарантируя `stop(); bg.Wait()` **до** закрытия `addon`, `writer`, `history`, `ruleLog`, `store`:
     ```go
     var bg sync.WaitGroup
     spawn := func(fn func()) {
         bg.Add(1)
         go func() {
             defer bg.Done()
             fn()
         }()
     }
     ```
   - Отслеживать обе серверные горутины (`viewer` и `p`) отдельным `serverWG` (или ожидать оба результата).
   - При отмене `ctx` (сигнал `SIGINT`/`SIGTERM`) или при отказе одного из серверов выполнять graceful `Shutdown` с ограниченным таймаутом (например, `const shutdownTimeout = 15 * time.Second`, что укладывается в `TimeoutStopSec=20` из [scripts/run-public.sh](../../scripts/run-public.sh#L260)):
     ```go
     shutdown := func() {
         sctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
         defer cancel()
         var swg sync.WaitGroup
         if viewer != nil {
             swg.Add(1)
             go func() {
                 defer swg.Done()
                 if e := viewer.Shutdown(sctx); e != nil {
                     _ = viewer.Close()
                 }
             }()
         }
         swg.Add(1)
         go func() {
             defer swg.Done()
             if e := p.Shutdown(sctx); e != nil {
                 _ = p.Close()
             }
         }()
         swg.Wait()
     }
     ```
   - Порядок завершения в `run()`:
     1. Остановить приём новых соединений и дождаться `shutdown()` (завершение активных HTTP-обработчиков и `FlowFinished`).
     2. Дождаться возврата горутин `viewer.Serve*` и `p.Start()`.
     3. Вызвать `stop()` и дождаться `bg.Wait()` (все фоновые горутины остановлены).
     4. По `defer` закрыть `addon.Close()`, `writer.Close()`, `history.close()`, `ruleLog.Close()`, `store.Close()`.
2. **Устранение гонки в [internal/guard/credentials_e2e_test.go](../../internal/guard/credentials_e2e_test.go#L75-L106):**
   - Либо вызывать graceful shutdown тестового прокси (добавив в `startGuardProxy` возврат функции `shutdown()` или используя `p.Shutdown(ctx)`) **до** `w.Close()`, чтобы гарантировать завершение всех серверных `defer FlowFinished` перед закрытием `journal.Writer`;
   - Либо синхронизироваться через ожидание завершения 2 потоков перед `w.Close()`. (Использование `shutdown()` тестового прокси предпочтительнее, т.к. устраняет гонку структурно, без `time.Sleep`!)

### Граничные случаи и совместимость
- `Proxy.Shutdown(ctx)` в `go-mitmproxy` также должен корректно завершать HTTP/2-соединения (см. [`LOW-PROXY-21`](#low-proxy-21)) и не зависать вечно на долгоживущих WebSocket/CONNECT туннелях — для этого и предусмотрен fallback `_ = p.Close()` по истечении `15s` таймаута `sctx`.
- `rules.RunExpiry` и `rules.Watch` принимают `<-chan struct{}` (`ctx.Done()`), поэтому после `stop()` они гарантированно выходят, позволяя `bg.Wait()` завершиться без дедлока.

### Критерии приёмки и тест-план
- **Тесты `cmd/llm-guard`:** `TestGracefulShutdownDrainsInFlightRequestAndBackgroundWorkers` — стартует запрос с задержкой ответа на 200ms, отправляется `SIGTERM` (или отмена контекста): клиент получает полный ответ, запись попадает в журнал, все фоновые горутины завершаются без race detector ошибок и без обращения к закрытому `store`/`ruleLog`.
- **Тесты `internal/guard`:** `go test -race -count=50 -run TestProviderCredentialsReachProviderNotJournal ./internal/guard` — 50/50 прогонов зелёные.
- Команда: `go test -race ./cmd/llm-guard ./internal/guard`.

---

## SEC-MITM-18

### Метаданные
- **Критичность:** Medium
- **Приоритет:** P2
- **Компонент:** `third_party/go-mitmproxy/cert`
- **Локализация:**
  - [third_party/go-mitmproxy/cert/self_sign_ca.go](../../third_party/go-mitmproxy/cert/self_sign_ca.go#L50), [L149](../../third_party/go-mitmproxy/cert/self_sign_ca.go#L149), [L270](../../third_party/go-mitmproxy/cert/self_sign_ca.go#L270), [L305-L341](../../third_party/go-mitmproxy/cert/self_sign_ca.go#L305-L341)

### Описание проблемы и первопричина
В реализации MITM CA `SelfSignCA` ([self_sign_ca.go](../../third_party/go-mitmproxy/cert/self_sign_ca.go)) присутствуют три дефекта безопасности и надёжности PKI:

1. **Широкие права на приватный ключ MITM CA (`0666`) и каталог CA (`os.ModePerm = 0777`):**
   - Строка 149: `os.MkdirAll(path, os.ModePerm)` создаёт каталог с правами `0777 & ~umask` (обычно `0755`). Хотя `cmd/llm-guard/main.go:75` заранее создаёт `cfg.CADir` с `0700`, при прямом использовании пакета `cert` или `proxy.NewProxy` каталог становится доступным всем локальным пользователям.
   - Строка 270: `file, err := os.Create(ca.caFile())` создаёт **`mitmproxy-ca.pem`** (содержащий **приватный ключ корневого MITM CA**!) с правами **`0666 & ~umask`** (обычно `0644` — **доступен на чтение всем пользователям системы**!). При этом запись не атомарна (нет временного файла и `Rename`), и при последующей загрузке (`ca.load()`, строка 181) права файла не проверяются.
2. **Коллизии серийных номеров сертификатов с шагом 100 мкс ([self_sign_ca.go](../../third_party/go-mitmproxy/cert/self_sign_ca.go#L50), [L335](../../third_party/go-mitmproxy/cert/self_sign_ca.go#L335)):**
   - И для корневого CA (строка 50), и для каждого leaf-сертификата (строка 335) используется:
     `SerialNumber: big.NewInt(time.Now().UnixNano() / 100000)` (точность 100 микросекунд!).
   - При параллельных TLS-соединениях к двум разным доменам (например, `api.openai.com` и `api.anthropic.com`) в пределах одного 100µs окна `DummyCert` выпускает два разных сертификата с **одинаковым `(Issuer, SerialNumber)`**! Это нарушает RFC 5280 §4.1.2.2; Firefox/NSS, OpenSSL и строгие TLS-клиенты отвергают такой сертификат с ошибкой `SEC_ERROR_REUSED_ISSUER_AND_SERIAL`. Кроме того, серийный номер предсказуем и не содержит криптографической энтропии.
3. **Бессрочное кэширование просроченных leaf-сертификатов ([self_sign_ca.go](../../third_party/go-mitmproxy/cert/self_sign_ca.go#L305-L341)):**
   - `DummyCert` выпускает leaf-сертификат со сроком действия 365 дней (`NotAfter: time.Now().Add(time.Hour * 24 * 365)`, строка 341) и не заполняет `cert.Leaf`.
   - `GetCert` ([self_sign_ca.go](../../third_party/go-mitmproxy/cert/self_sign_ca.go#L305-L329)) кэширует `*tls.Certificate` в `lru.Cache` **навсегда без проверки срока действия**!
   - Если демон `llm-guard` работает непрерывно более года (или происходит перевод часов вперёд), кэш продолжает отдавать клиентам **просроченный leaf-сертификат**, ломая все TLS-соединения к кэшированным доменам (например `api.openai.com`) до перезапуска процесса.

### Влияние и сценарий воспроизведения
- **Влияние:**
  - Компрометация приватного ключа `mitmproxy-ca.pem` (при ослабленных правах каталога или копировании/бэкапе) позволяет локальному злоумышленнику подписывать доверенные сертификаты для любых доменов на всех клиентских машинах, установивших `llm-guard-ca.pem`.
  - Ошибки TLS-валидации у клиентов из-за коллизий `SerialNumber` при пиковых подключениях.
  - Отказ в обслуживании долгоживущих демонов через 365 дней из-за просроченных leaf-сертификатов в LRU-кэше.
- **Сценарий воспроизведения:**
  1. Вызвать `cert.NewSelfSignCA(dir)` при `umask 022` → `stat -c %a "$dir/mitmproxy-ca.pem"` вернёт `644`.
  2. Вызвать `ca.DummyCert("a.example")` и `ca.DummyCert("b.example")` в цикле в 8 горутинах — серийные номера совпадают.
  3. Поместить сертификат с `NotAfter` в прошлом в `ca.cache` и вызвать `ca.GetCert(cn)` — возвращается просроченный сертификат.

### Метод исправления
В [third_party/go-mitmproxy/cert/self_sign_ca.go](../../third_party/go-mitmproxy/cert/self_sign_ca.go):
1. **Криптографически случайный 128-битный `SerialNumber`:**
   ```go
   var maxSerial = new(big.Int).Lsh(big.NewInt(1), 128)

   func randomSerial() (*big.Int, error) {
       // RFC 5280 §4.1.2.2: positive integer, unique per issuer, >= 64 bits entropy.
       n, err := rand.Int(rand.Reader, new(big.Int).Sub(maxSerial, big.NewInt(1)))
       if err != nil {
           return nil, err
       }
       return n.Add(n, big.NewInt(1)), nil
   }
   ```
   Использовать `randomSerial()` в `createCert()` (строка 50) и `DummyCert()` (строка 335).
2. **Строгие права `0700` на каталог и `0600` (атомарно) на `mitmproxy-ca.pem`:**
   - В `getStorePath` (строка 149): заменить `os.ModePerm` на `0o700`.
   - В `save` (строка 270): записывать `mitmproxy-ca.pem` через `os.CreateTemp(ca.StorePath, ".mitmproxy-ca-*.tmp")` (создаётся с `0600`), затем `saveTo(tmp)`, `tmp.Sync()`, `tmp.Close()`, `os.Rename(tmpName, ca.caFile())` (и удалять `tmpName` при ошибке).
   - Для публичных файлов `mitmproxy-ca-cert.pem` / `.cer` в `saveCert` использовать `0o644` (через `os.OpenFile(..., 0o644)` или атомарный temp+chmod+rename).
3. **Проверка истечения срока действия кэшированных leaf-сертификатов (`GetCert` / `DummyCert`):**
   - В `DummyCert` парсить и сохранять `Leaf` (`leaf, _ := x509.ParseCertificate(certBytes); cert.Leaf = leaf`), а также не выставлять `NotAfter` позже `ca.RootCert.NotAfter`.
   - В `GetCert` (строки 305–329) при попадании в кэш проверять запас времени до истечения (например, 24 часа: `const leafRenewMargin = 24 * time.Hour`):
     ```go
     ca.cacheMu.Lock()
     if val, ok := ca.cache.Get(commonName); ok {
         c := val.(*tls.Certificate)
         if c.Leaf != nil && time.Now().Add(leafRenewMargin).Before(c.Leaf.NotAfter) {
             ca.cacheMu.Unlock()
             log.Debugf("ca GetCert: %v", commonName)
             return c, nil
         }
         ca.cache.Remove(commonName)
     }
     ca.cacheMu.Unlock()
     ```
   - Задокументировать изменения в [third_party/go-mitmproxy/GUARD-PATCH.md](../../third_party/go-mitmproxy/GUARD-PATCH.md).

### Граничные случаи и совместимость
- Существующие файлы `mitmproxy-ca.pem` с правами `0644` в уже работающих инсталляциях продолжат загружаться (если не ломать загрузку в `cert`, либо в `cmd/llm-guard` логировать предупреждение / принудительно выставлять `0600`). Новые инсталляции гарантированно получают `0600`.
- Популяция `tls.Certificate.Leaf` также ускоряет TLS-рукопожатия в Go `crypto/tls`, избавляя от повторного разбора ASN.1 на каждом соединении.

### Критерии приёмки и тест-план
- **Unit-тесты `third_party/go-mitmproxy/cert`:**
  - `TestSelfSignCAFilePermissions` — после `NewSelfSignCA` каталог имеет права `0700`, `mitmproxy-ca.pem` имеет права `0600`.
  - `TestDummyCertUniqueRandomSerials` — 200 параллельных вызовов `DummyCert` выдают 200 уникальных положительных серийных номеров `> 0` с битовой длиной > 64.
  - `TestGetCertRegeneratesExpiredCachedLeaf` — помещение в кэш сертификата с `NotAfter = time.Now().Add(time.Hour)` приводит к его перевыпуску при следующем `GetCert`.
- Команда: `go test -race ./third_party/go-mitmproxy/cert`.

---

## DOS-MITM-19

### Метаданные
- **Критичность:** Medium
- **Приоритет:** P2
- **Компонент:** `third_party/go-mitmproxy/proxy`, `cmd/llm-guard`
- **Локализация:**
  - [third_party/go-mitmproxy/proxy/flowencoding.go](../../third_party/go-mitmproxy/proxy/flowencoding.go#L88-L134)
  - [third_party/go-mitmproxy/proxy/sse.go](../../third_party/go-mitmproxy/proxy/sse.go#L48), [L89](../../third_party/go-mitmproxy/proxy/sse.go#L89), [L94-L101](../../third_party/go-mitmproxy/proxy/sse.go#L94-L101), [L110](../../third_party/go-mitmproxy/proxy/sse.go#L110)
  - [third_party/go-mitmproxy/proxy/websocket.go](../../third_party/go-mitmproxy/proxy/websocket.go#L166-L170), [L239-L242](../../third_party/go-mitmproxy/proxy/websocket.go#L239-L242)
  - [third_party/go-mitmproxy/proxy/flow.go](../../third_party/go-mitmproxy/proxy/flow.go#L179-L196)
  - [cmd/llm-guard/main.go](../../cmd/llm-guard/main.go#L85)

### Описание проблемы и первопричина
В `third_party/go-mitmproxy/proxy` присутствуют три источника неограниченного роста памяти, утечек ресурсов и гонки данных:

1. **Бомбы декомпрессии и утечки декодеров в `flowencoding.go` ([flowencoding.go](../../third_party/go-mitmproxy/proxy/flowencoding.go#L88-L134)):**
   - Для всех четырёх алгоритмов (`gzip`, `br`, `deflate`, `zstd`) выполняется безлимитный `io.Copy(buf, dreader)` — 1 МБ сжатых нулей распаковывается в несколько ГБ и вызывает OOM.
   - `gzip` (строки 90–99): `dreader.Close()` вызывается только на успешном пути; при ошибке `io.Copy` ресурс не закрывается.
   - `deflate` (строки 113–119): `flate.NewReader` возвращает `io.ReadCloser`, но `Close()` **вообще не вызывается**.
   - `zstd` (строки 121–130): `zstd.NewReader` без опций выделяет фоновые пулы декодеров и требует обязательного `defer dreader.Close()`, который **отсутствует** (прямая утечка горутин и памяти декодера на каждом вызове!).
2. **Неограниченный рост буфера SSE при CRLF (`\r\n\r\n`) и удержание памяти ([sse.go](../../third_party/go-mitmproxy/proxy/sse.go#L48), [L89](../../third_party/go-mitmproxy/proxy/sse.go#L89), [L94-L101](../../third_party/go-mitmproxy/proxy/sse.go#L94-L101), [L110](../../third_party/go-mitmproxy/proxy/sse.go#L110)):**
   - `findEventEnd()` (строки 94–101) ищет **только** `\n\n` (`sr.buffer[i] == '\n' && sr.buffer[i+1] == '\n'`). Спецификация WHATWG SSE допускает разделители `\r\n\r\n` и `\r\r`! Если сервер шлёт стандартный CRLF (`data: ok\r\n\r\n`), `findEventEnd()` **никогда** не находит конец события, и `sr.buffer = append(sr.buffer, p[:n]...)` (строка 48) растёт без ограничений до OOM.
   - Даже при `\n\n` сдвиг `sr.buffer = sr.buffer[eventEnd+2:]` (строка 89) без компактификации удерживает в памяти базовый массив, если буфер хоть раз не опустел полностью.
   - `sr.flow.SSE.addEvent(event)` (строка 110) копит все события в памяти без лимита (хотя `llm-guard` ставит `DisableSSERecording: true`, сама библиотека уязвима).
3. **Неограниченная память и гонка данных на нерелейных WebSocket-сессиях ([websocket.go](../../third_party/go-mitmproxy/proxy/websocket.go#L166-L170), [L239-L242](../../third_party/go-mitmproxy/proxy/websocket.go#L239-L242)):**
   - Строки 166–170 выставляют `clientWS.SetReadLimit` и `serverWS.SetReadLimit` **только если `relay != nil`**. Для всех остальных WebSocket-сессий (не-AI хосты, любые обычные сайты/приложения через прокси, а также `on_unsupported: pass`) лимит размера сообщения отсутствует (`0` = бесконечно)!
   - Строка 239: при `relay == nil` **каждый** фрейм в обоих направлениях добавляется в `f.WebSocket.Messages` ([flow.go](../../third_party/go-mitmproxy/proxy/flow.go#L191-L196)) **без ограничения по количеству и размеру**, удерживая в RAM весь трафик каждой активной WebSocket-сессии до её закрытия! В `llm-guard` сейчас нет флага `DisableWebSocketRecording` (в отличие от `DisableSSERecording: true`), поэтому проксирование любого активного WebSocket (например, чата, IDE, терминала) ведёт к гарантированной утечке памяти и OOM!
   - **Data race** на строках 239–242: две горутины `pump` (client→server и server→client) конкурентно вызывают `f.WebSocket.addMessage(...)` (под `wsData.mu`) и затем `addon.WebSocketMessage(f)` **без мьютекса**, пока вторая горутина изменяет заголовок среза `f.WebSocket.Messages` в `append` — прямое состояние гонки при чтении `f.WebSocket.Messages` в аддоне!

### Влияние и сценарий воспроизведения
- **Влияние:** OOM-краш процесса `llm-guard` через длинную или крупную нерелейную WebSocket-сессию (даже совершенно легитимную!), утечка памяти/горутин при вызове `DecodedBody()` на `zstd`/gzip-бомбах, OOM при SSE с CRLF (если `DisableSSERecording == false`), а также data race при наличии WebSocket-аддонов.
- **Сценарий воспроизведения:**
  1. Открыть через `llm-guard` WebSocket-соединение к любому не-AI серверу (или к AI при `on_unsupported: pass`) и передать 1000 сообщений по 1 МБ → процесс удержит ~1 ГБ в `f.WebSocket.Messages` до закрытия сокета.
  2. Отправить один WebSocket-фрейм размером 512 МБ на не-AI хост → `SetReadLimit` не задан, аллокация 512 МБ.
  3. Запустить с `go test -race` аддон, читающий `f.WebSocket.Messages` в `WebSocketMessage` при двунаправленном WebSocket-трафике → детектор гонок фиксирует `DATA RACE`.

### Метод исправления
1. **`third_party/go-mitmproxy/proxy/flowencoding.go` (строки 88–134):**
   - Добавить константу `maxDecodedBodyBytes = 64 << 20` (или принимать лимит параметром) и ограничивать чтение через `io.LimitReader(dreader, maxDecodedBodyBytes+1)`, возвращая ошибку `errDecodedBodyTooLarge` при превышении.
   - Добавить `defer dreader.Close()` для `gzip`, `deflate`, `zstd`.
   - Для `zstd.NewReader` передавать `zstd.WithDecoderConcurrency(1), zstd.WithDecoderMaxMemory(64 << 20)`.
   - Нормализовать `enc = strings.ToLower(strings.TrimSpace(enc))`.
2. **`third_party/go-mitmproxy/proxy/sse.go` (строки 48, 89, 94–117):**
   - Обновить `findEventEnd()` для распознавания всех трёх разделителей WHATWG SSE: `\r\n\r\n` (длина 4), `\n\n` (длина 2), `\r\r` (длина 2), возвращая `(idx, sepLen)`.
   - Компактифицировать `sr.buffer`: после обработки всех событий сдвигать хвост в начало базового массива (`copy(sr.buffer, sr.buffer[consumed:])`, `sr.buffer = sr.buffer[:rem]`), а при росте буфера выше лимита (например, `maxSSEBufferBytes = 4 << 20`) сбрасывать/переставать копить запись.
   - Ограничить размер `SSEData.Events` (например, `maxRecordedSSEEvents = 10000`).
3. **`third_party/go-mitmproxy/proxy/proxy.go`, `websocket.go`, `flow.go` и `cmd/llm-guard/main.go`:**
   - В `proxy.Options` ([proxy.go](../../third_party/go-mitmproxy/proxy/proxy.go#L18-L34)) добавить:
     ```go
     DisableWebSocketRecording bool
     MaxWebSocketMessageBytes  int64 // default: StreamLargeBodies (if > 0) or 32 MiB
     ```
   - В `cmd/llm-guard/main.go:85` выставить `DisableWebSocketRecording: true` и `MaxWebSocketMessageBytes: cfg.MaxBodyBytes` (аналогично `DisableSSERecording: true`!).
   - В `websocket.go:166-170` выставлять `SetReadLimit` **всегда** (для `relay != nil` брать `relay.MaxMessageBytes()`, для `relay == nil` брать `h.proxy.Opts.MaxWebSocketMessageBytes` с безопасным дефолтом, например `32 << 20`).
   - В `websocket.go:239-242` и `370`:
     - При `h.proxy.Opts.DisableWebSocketRecording == true` **не** создавать/не наполнять `f.WebSocket.Messages` (пересылать фреймы напрямую через `to.WriteMessage(kind, msg)` без удержания в памяти!).
     - Когда запись включена (`!DisableWebSocketRecording`), ограничить число/объём хранимых сообщений в `WebSocketData` и добавить потокобезопасный метод `f.WebSocket.Snapshot()` / синхронизировать вызов `addon.WebSocketMessage(f)` (например, держать `wsData.mu` или передавать снимок/сериализовывать колбэки через отдельный мьютекс `wsData.notifyMu` и безопасный геттер `MessagesCopy()`), полностью устраняя гонку данных.
   - Обновить [third_party/go-mitmproxy/GUARD-PATCH.md](../../third_party/go-mitmproxy/GUARD-PATCH.md).

### Граничные случаи и совместимость
- `llm-guard` не использует `f.WebSocket.Messages` (он работает через `WebSocketRelay`), поэтому `DisableWebSocketRecording: true` полностью обратно совместимо и радикально снижает потребление памяти при проксировании сторонних WebSocket.
- По умолчанию (для сторонних пользователей библиотеки `go-mitmproxy`) `DisableWebSocketRecording` остаётся `false`, но с разумными лимитами и без data race.

### Критерии приёмки и тест-план
- **Unit-тесты `third_party/go-mitmproxy/proxy`:**
  - `TestFlowEncodingLimitsDecompressionBomb` — gzip/zstd/deflate/br бомба > 64 MiB отклоняется с ошибкой без OOM, горутины `zstd` не утекают (`runtime.NumGoroutine()`).
  - `TestSSEReaderHandlesCRLFAndBoundsBuffer` — поток с `\r\n\r\n` корректно разбирается на события, `len(sr.buffer)` остаётся ограниченным.
  - `TestWebSocketNonRelayReadLimitAndNoMemoryGrowth` — при `DisableWebSocketRecording: true` 500 сообщений по 64 KiB не накапливаются в `f.WebSocket`, а фрейм > `MaxWebSocketMessageBytes` закрывает сессию кодом `1009`.
  - `TestWebSocketMessageAddonNoDataRace` — под `-race` двунаправленный поток с аддоном, читающим сообщения, проходит чисто.
- Команда: `go test -race ./third_party/go-mitmproxy/proxy ./cmd/llm-guard`.

---

## SEC-ACME-20

### Метаданные
- **Критичность:** Low
- **Приоритет:** P3
- **Компонент:** `internal/config`, `internal/acmeip`
- **Локализация:**
  - [internal/config/acme.go](../../internal/config/acme.go#L66-L72)
  - [internal/acmeip/manager.go](../../internal/acmeip/manager.go#L84-L102), [L314-L320](../../internal/acmeip/manager.go#L314-L320)
  - [internal/acmeip/issuer.go](../../internal/acmeip/issuer.go#L66)

### Описание проблемы и первопричина
В подсистеме автоматического выпуска IP-сертификатов (`tls.acme_ip`) выявлены четыре дефекта:

1. **Path traversal через `tls.acme_ip.directory` (`u.Host == ".."`):**
   - В [internal/config/acme.go](../../internal/config/acme.go#L70-L72) проверяется только `u.Scheme != "https" || u.Host == ""`. Значение `https://../directory` или `https://./directory` проходит валидацию (`u.Host == ".."` или `"."`).
   - В [internal/acmeip/manager.go](../../internal/acmeip/manager.go#L90) вычисляется `dir := filepath.Join(cfg.CacheDir, u.Host)`! При `u.Host == ".."` `dir` выходит на уровень выше `cfg.CacheDir` — в результате `account.key`, `cert.pem` и `key.pem` записываются в родительский каталог, а проверка прав на строке 94 проверяет уже родительский каталог!
2. **Неполная валидация публичного IP ([internal/config/acme.go](../../internal/config/acme.go#L66-L69)):**
   - Используется `net.ParseIP(a.IP)` и усечённый набор проверок (`IsLoopback`, `IsPrivate`, `IsUnspecified`, `IsLinkLocalUnicast`, `IsMulticast`).
   - Пропущены: CGNAT (`100.64.0.0/10`), `"this" network` (`0.0.0.0/8`), IETF protocol assignments (`192.0.0.0/24`), benchmarking (`198.18.0.0/15`), reserved/broadcast (`240.0.0.0/4`, включая `255.255.255.255`!), NAT64 (`64:ff9b::/96`), Teredo/6to4/site-local (`fec0::/10`), IPv6 link-local/interface-local multicast — всё то, что уже корректно покрывает `access.Public(addr)` ([internal/access/proxy.go](../../internal/access/proxy.go#L99-L111))!
3. **Паника при пустой цепочке сертификатов ([internal/acmeip/issuer.go](../../internal/acmeip/issuer.go#L66)):**
   - После `der, _, err := a.client.CreateOrderCert(...)` (строка 62) на строке 66 выполняется `leaf, err := x509.ParseCertificate(der[0])` без проверки `len(der) == 0` — некорректный/вредоносный ACME-сервер способен вызвать `index out of range [0] with length 0` и обрушить процесс `llm-guard`!
4. **Несинхронизированная и небезопасная `writeFile` ([internal/acmeip/manager.go](../../internal/acmeip/manager.go#L314-L320)):**
   - Использует фиксированное имя `tmp := name + ".tmp"` и `os.WriteFile(tmp, data, 0o600)` без `f.Sync()`, без синхронизации родительского каталога, без удаления `tmp` при ошибке `Rename` и без гарантии прав `0600`, если `.tmp` уже существовал с другими правами. При сбое питания `os.Rename` может оставить пустой `key.pem`/`account.key` на диске.

### Влияние и сценарий воспроизведения
- **Влияние:** Выход за пределы `cache_dir` при некорректном `directory` в конфиге; принятие непубличных адресов (например `100.64.0.1` или `255.255.255.255`) в `tls.acme_ip.ip`; паника процесса при ответе ACME CA пустой цепочкой; повреждение `account.key`/`cert.pem` при внезапном выключении питания.
- **Сценарий воспроизведения:**
  1. Указать в конфиге `tls.acme_ip.directory: https://../directory` — `config.Read` примет конфиг, а `acmeip.New` создаст `account.key` в родительском каталоге относительно `cache_dir`.
  2. Указать `tls.acme_ip.ip: 100.64.0.1` или `255.255.255.255` — `config.Read` примет конфиг.
  3. Мок-ACME сервер отдаёт пустое тело при скачивании сертификата → `der` пуст → паника на `issuer.go:66`.

### Метод исправления
1. **В [internal/config/acme.go](../../internal/config/acme.go#L66-L72):**
   - Импортировать `llm-guard/internal/access` (циклической зависимости нет: `internal/access` не импортирует `internal/config`) и проверять `a.IP` через `netip.ParseAddr` + `access.Public`:
     ```go
     addr, err := netip.ParseAddr(a.IP)
     if err != nil || !access.Public(addr) {
         return errors.New("tls.acme_ip.ip must be a public IP address")
     }
     ```
   - Ужесточить валидацию `a.Directory`: запретить `u.User != nil`, пустой `u.Hostname()`, значения `"."` / `".."`, слэши/разделители и недопустимые символы в `u.Host`:
     ```go
     u, err := url.Parse(a.Directory)
     host := u.Hostname()
     if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil ||
         host == "" || host == "." || host == ".." || strings.ContainsAny(u.Host, `/\`) {
         return errors.New("tls.acme_ip.directory must be a valid https URL")
     }
     ```
2. **В [internal/acmeip/manager.go](../../internal/acmeip/manager.go#L84-L102), [L314-L320](../../internal/acmeip/manager.go#L314-L320):**
   - В `New()`: повторно проверять безопасность `u.Host` (не `.`/`..`, `filepath.Base(u.Host) == u.Host`, и `rel, err := filepath.Rel(baseAbs, dirAbs); err == nil && !strings.HasPrefix(rel, "..") && rel != "."`), чтобы `acmeip.New` был защищён даже при вызове в обход `config.Read`.
   - Переписать `writeFile` по образцу [cmd/llm-guard/console.go](../../cmd/llm-guard/console.go#L80-L94):
     ```go
     func writeFile(name string, data []byte) error {
         dir := filepath.Dir(name)
         f, err := os.CreateTemp(dir, "."+filepath.Base(name)+".tmp-*")
         if err != nil {
             return err
         }
         tmp := f.Name()
         defer os.Remove(tmp)
         if err := f.Chmod(0o600); err != nil {
             _ = f.Close()
             return err
         }
         if _, err := f.Write(data); err == nil {
             err = f.Sync()
         }
         if closeErr := f.Close(); err == nil {
             err = closeErr
         }
         if err != nil {
             return err
         }
         if err := os.Rename(tmp, name); err != nil {
             return err
         }
         if d, err := os.Open(dir); err == nil {
             _ = d.Sync()
             _ = d.Close()
         }
         return nil
     }
     ```
3. **В [internal/acmeip/issuer.go](../../internal/acmeip/issuer.go#L65-L69):**
   - Перед `der[0]` проверить длину цепочки:
     ```go
     if len(der) == 0 {
         return nil, errors.New("ACME CA returned an empty certificate chain")
     }
     leaf, err := x509.ParseCertificate(der[0])
     ```

### Граничные случаи и совместимость
- Все валидные ACME URL (Let's Encrypt production/staging, Pebble `https://127.0.0.1:14000/dir` в тестах — убедиться, что хост с портом `127.0.0.1:14000` допустим: `u.Host = "127.0.0.1:14000"`, `filepath.Base(u.Host) == u.Host`, слэшей нет!) продолжают работать без изменений.
- На файловых системах, не поддерживающих `fsync` на каталоге, ошибка `d.Sync()` безопасно игнорируется.

### Критерии приёмки и тест-план
- **Unit-тесты `internal/config`:** `TestValidateACMEIPRejectsNonPublicAndTraversal` — проверка отклонения `100.64.0.1`, `255.255.255.255`, `fec0::1`, `https://../directory`, `https://./directory`, `https://user@acme.test/dir`.
- **Unit-тесты `internal/acmeip`:**
  - `TestNewRejectsDirectoryHostTraversal` — прямой вызов `acmeip.New` с `https://../dir` возвращает ошибку.
  - `TestIssuerHandlesEmptyCertChainWithoutPanic` — пустой `der` возвращает ошибку, без паники.
  - `TestWriteFileAtomicAnd0600` — проверка прав `0600` и отсутствия `.tmp-*` артефактов после записи и при сбое.
- Команда: `go test -race ./internal/config ./internal/acmeip`.

---

## LOW-PROXY-21

### Метаданные
- **Критичность:** Low
- **Приоритет:** P3
- **Компонент:** `cmd/llm-guard`, `third_party/go-mitmproxy/internal/helper`, `third_party/go-mitmproxy/proxy`
- **Локализация:**
  - [cmd/llm-guard/main.go](../../cmd/llm-guard/main.go#L125-L131), [L220-L230](../../cmd/llm-guard/main.go#L220-L230)
  - [third_party/go-mitmproxy/internal/helper/tls.go](../../third_party/go-mitmproxy/internal/helper/tls.go#L22)
  - [third_party/go-mitmproxy/proxy/instance_logger.go](../../third_party/go-mitmproxy/proxy/instance_logger.go#L48)
  - [third_party/go-mitmproxy/proxy/attacker.go](../../third_party/go-mitmproxy/proxy/attacker.go#L145-L158)
  - [third_party/go-mitmproxy/proxy/proxy.go](../../third_party/go-mitmproxy/proxy/proxy.go#L106-L121)

### Описание проблемы и первопричина
Сгруппированы четыре небольших дефекта гигиены безопасности и управления ресурсами в CLI и `go-mitmproxy`:

1. **`/ca.pem` не отдаёт HSTS и `X-Content-Type-Options: nosniff` ([cmd/llm-guard/main.go](../../cmd/llm-guard/main.go#L220-L230)):**
   - `withCADownload` монтируется **поверх** `inspector.RequireKey` ([console.go](../../cmd/llm-guard/console.go#L125-L129)) только в публичном HTTPS-режиме (`pub != nil`).
   - Из-за этого обработчик `GET /ca.pem` обходит middleware `RequireKey` ([console/inspector/auth.go](../../console/inspector/auth.go#L31), [L57](../../console/inspector/auth.go#L57)), который выставляет `Strict-Transport-Security: max-age=31536000` и `X-Content-Type-Options: nosniff`.
2. **Утечка TCP `listener` при ошибке `consoleKey` ([cmd/llm-guard/main.go](../../cmd/llm-guard/main.go#L125-L137)):**
   - На строке 125 открывается `listener, err = net.Listen("tcp", cfg.Admin.Listen)`, а `defer viewer.Close()` регистрируется только на строке 137. Если `consoleKey(...)` на строке 128 возвращает ошибку (например, невалидный `LLM_GUARD_ADMIN_KEY` или ошибка записи файла), `run()` выходит на строке 130, **не закрыв `listener`**! (Критично при многократных вызовах `run()` в тестах или встраивании.)
3. **Права `0666` при создании `SSLKEYLOGFILE` и файла `InstanceLogger`:**
   - [third_party/go-mitmproxy/internal/helper/tls.go](../../third_party/go-mitmproxy/internal/helper/tls.go#L22): `os.OpenFile(logfile, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0666)` — файл с секретными сессионными ключами TLS (позволяющими расшифровать весь перехваченный трафик!) создаётся с `0666` (`0644` при стандартной umask).
   - [third_party/go-mitmproxy/proxy/instance_logger.go](../../third_party/go-mitmproxy/proxy/instance_logger.go#L48): `os.OpenFile(logFilePath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0666)` — лог-файл прокси также создаётся с `0666` (и дескриптор `file` не имеет метода `Close()`).
4. **Активные HTTP/2 соединения не закрываются при `Proxy.Close()` / `Proxy.Shutdown()`:**
   - В `attacker.serveConn` ([attacker.go](../../third_party/go-mitmproxy/proxy/attacker.go#L145-L158)) HTTP/2-соединения запускаются напрямую через `go func() { a.h2Server.ServeConn(clientTlsConn, ...) }()`, минуя `a.server` (`http.Server`).
   - `Proxy.Close()` и `Proxy.Shutdown(ctx)` ([proxy.go](../../third_party/go-mitmproxy/proxy/proxy.go#L106-L121)) останавливают только `entry.server` и `attacker.server` — все открытые HTTP/2-соединения и их горутины `ServeConn` **продолжают работать** после `Proxy.Close()` / `Shutdown()`, вызывая утечку горутин, сокетов и памяти!

### Влияние и сценарий воспроизведения
- **Влияние:** Утечка TLS-ключей при отладке с `SSLKEYLOGFILE` другим локальным пользователям; отсутствие защиты от MIME-sniffing и downgrade на эндпоинте скачивания корневого CA; утечка сокета при сбое `consoleKey`; «зависшие» HTTP/2-горутины и незакрытые сокеты после `Proxy.Close()`/`Shutdown()`.
- **Сценарий воспроизведения:**
  1. `curl -sI https://<ip>/ca.pem` — в ответе отсутствуют `Strict-Transport-Security` и `X-Content-Type-Options`.
  2. Установить `SSLKEYLOGFILE=/tmp/keys.log` при `umask 022` — создаётся файл с правами `0644`.
  3. Открыть HTTP/2-туннель через `Proxy`, выполнить запрос, затем вызвать `p.Close()` — HTTP/2-соединение и горутина `h2Server.ServeConn` остаются активными.

### Метод исправления
1. **Заголовки на `/ca.pem` ([cmd/llm-guard/main.go](../../cmd/llm-guard/main.go#L220-L230)):**
   ```go
   mux.HandleFunc("GET /ca.pem", func(w http.ResponseWriter, r *http.Request) {
       w.Header().Set("Content-Type", "application/x-pem-file")
       w.Header().Set("Content-Disposition", `attachment; filename="llm-guard-ca.pem"`)
       w.Header().Set("Cache-Control", "no-store")
       w.Header().Set("X-Content-Type-Options", "nosniff")
       w.Header().Set("Strict-Transport-Security", "max-age=31536000")
       http.ServeFile(w, r, file)
   })
   ```
2. **Закрытие `listener` при ошибке ([cmd/llm-guard/main.go](../../cmd/llm-guard/main.go#L125-L137)):**
   - Вызывать `consoleKey(...)` **до** `net.Listen("tcp", cfg.Admin.Listen)`, либо сразу после `net.Listen` добавить `closeListener := true; defer func() { if closeListener { _ = listener.Close() } }()` (сбросив `closeListener = false` после передачи `listener` в `viewer.Serve*` / `defer viewer.Close()`).
3. **Права `0600` для `SSLKEYLOGFILE` и `InstanceLogger`:**
   - [third_party/go-mitmproxy/internal/helper/tls.go](../../third_party/go-mitmproxy/internal/helper/tls.go#L22): заменить `0666` на `0o600`.
   - [third_party/go-mitmproxy/proxy/instance_logger.go](../../third_party/go-mitmproxy/proxy/instance_logger.go#L48): заменить `0666` на `0o600`, сохранить `file *os.File` в структуре `InstanceLogger` и добавить `Close() error`.
4. **Отслеживание и закрытие HTTP/2 соединений в `attacker` ([attacker.go](../../third_party/go-mitmproxy/proxy/attacker.go#L59-L66), [L145-L158](../../third_party/go-mitmproxy/proxy/attacker.go#L145-L158) и [proxy.go](../../third_party/go-mitmproxy/proxy/proxy.go#L106-L121)):**
   - Добавить в `attacker`:
     ```go
     h2Mu     sync.Mutex
     h2Closed bool
     h2Conns  map[net.Conn]context.CancelFunc
     h2WG     sync.WaitGroup
     ```
   - При старте H2-соединения в `serveConn`: под `h2Mu` проверять `if a.h2Closed { clientTlsConn.Close(); return }`, регистрировать `a.h2Conns[clientTlsConn] = cancel` и `a.h2WG.Add(1)`; в `defer` горутины `ServeConn` удалять запись из `a.h2Conns`, вызывать `cancel()` и `a.h2WG.Done()`.
   - Добавить `a.closeH2()` (под `h2Mu` ставит `h2Closed = true`, закрывает все `conn` и вызывает `cancel()`) и `a.shutdownH2(ctx)` (инициирует закрытие/GOAWAY и ждёт `a.h2WG.Wait()` с ограничением по `ctx.Done()`, затем принудительно закрывает оставшиеся). Вызывать их в `Proxy.Close()` и `Proxy.Shutdown(ctx)`.
   - Обновить [third_party/go-mitmproxy/GUARD-PATCH.md](../../third_party/go-mitmproxy/GUARD-PATCH.md).

### Граничные случаи и совместимость
- `HSTS` и `nosniff` на `/ca.pem` полностью совместимы с `curl`, браузерами и системными загрузчиками.
- Перемещение `consoleKey` до `net.Listen` не меняет пользовательский интерфейс (если ключ невалиден, порт даже не будет временно занят).

### Критерии приёмки и тест-план
- **Тесты `cmd/llm-guard`:**
  - `TestCADownloadSetsSecurityHeaders` — проверка наличия `Strict-Transport-Security: max-age=31536000` и `X-Content-Type-Options: nosniff` на `GET /ca.pem`.
  - `TestRunDoesNotLeakAdminListenerOnConsoleKeyError` — проверка освобождения порта при ошибке `consoleKey`.
- **Тесты `third_party/go-mitmproxy`:**
  - `TestCloseAndShutdownStopH2Connections` — активное H2-соединение закрывается при `Proxy.Close()` и `Proxy.Shutdown(ctx)`, горутина `ServeConn` завершается.
  - Проверка прав `0600` для `SSLKEYLOGFILE` и `InstanceLogger`.
- Команда: `go test -race ./cmd/llm-guard ./third_party/go-mitmproxy/...`.

---

## LOW-GUARD-22

### Метаданные
- **Критичность:** Low
- **Приоритет:** P3
- **Компонент:** `internal/guard`
- **Локализация:**
  - [internal/guard/addon.go](../../internal/guard/addon.go#L203-L216), [L301](../../internal/guard/addon.go#L301)
  - [internal/guard/websocket.go](../../internal/guard/websocket.go#L87-L98), [L155-L169](../../internal/guard/websocket.go#L155-L169)

### Описание проблемы и первопричина
В `internal/guard` выявлены три пробела наблюдаемости, аудита и определения потокового режима:

1. **Ошибочный исход `DeliveryRejected` в журнале при `on_unsupported: pass` / `file_operations: allow` для WebSocket-апгрейдов ([internal/guard/addon.go](../../internal/guard/addon.go#L203-L216)):**
   - Строки 190–194 вызывают `a.unsupported(f, reasonUnregistered)` или `a.fileOperation(f, fl)`, а строка 215 — `a.unsupported(f, "websocket_unsupported")`.
   - При политике `on_unsupported: pass` (или `file_operations: allow`) эти методы выставляют `fl.status = statusPassed` и **оставляют `f.Response == nil`**, позволяя WebSocket-апгрейду пройти к провайдеру!
   - Тем не менее строки 204 и 216 **безусловно** завершают поток с `engine.Delivery{Outcome: engine.DeliveryRejected}`! В аудит-журнале переданный провайдеру незамаскированный WebSocket-апгрейд ложно отображается как «отклонённый» (`DeliveryRejected`), искажая отчётность и алерты.
2. **Отсутствие суффикса `:streamRawPredict` для потоковых запросов Vertex AI Claude ([internal/guard/addon.go](../../internal/guard/addon.go#L301)):**
   - Строка 301 определяет потоковый режим как:
     `streaming := meta.Stream || strings.HasSuffix(req.URL.Path, ":streamGenerateContent")`
   - Встроенный каталог [console/endpoints/builtin.yaml](../../console/endpoints/builtin.yaml#L114), [L122](../../console/endpoints/builtin.yaml#L122) содержит эндпоинты Vertex AI Anthropic Claude `vertex-claude-stream` и `vertex-global-claude-stream` с путём `...:streamRawPredict`. Если клиент не продублировал `"stream": true` в JSON-теле (или полагается на URL-эндпоинт Vertex), `BeginRequest.Streaming` ошибочно передаётся в движок как `false`.
3. **Потеря `fl.original` при ранних отказах в `socket.mask` ([internal/guard/websocket.go](../../internal/guard/websocket.go#L87-L98), [L155-L169](../../internal/guard/websocket.go#L155-L169)):**
   - В `socket.Client` строки 95–97 сохраняют `fl.original = data` (при `CaptureOriginals`) только для ветки неизвестных/невалидных сообщений, падающей вниз к `s.refused(...)`.
   - Для веток `endpoints.WebSocketMask` (строка 88) и `endpoints.WebSocketContinue` (строка 90) управление сразу уходит в `s.mask(...)`. При ранних отказах до создания `fl.exchange` — `websocket_overlapping_message` (строка 155), `missing_parent` (строка 162) или fault от `beginWith` (строка 168) — вызывается `s.refused(...)` с **`fl.original == nil`**! В результате при включённом `journal.store_originals: true` аудит-запись отказа не содержит исходного тела сообщения (в отличие от HTTP-отказов в `addon.go:287-289` и отказов `websocket_unknown_message` в `websocket.go:95-97`).

### Влияние и сценарий воспроизведения
- **Влияние:** Искажение телеметрии и аудит-журнала (`DeliveryRejected` вместо `DeliverySucceeded` на пропущенных WebSocket-сессиях; пустые оригиналы сообщений при ранних отказах WebSocket); неточный флаг `Streaming` для Vertex AI `:streamRawPredict`.
- **Сценарий воспроизведения:**
  1. Настроить `on_unsupported: pass` + `journal.enabled: true` и открыть WebSocket к неподдерживаемому или незарегистрированному пути провайдера → в журнале записано `status: passed`, но `Delivery.Outcome == DeliveryRejected`.
  2. Отправить запрос к Vertex AI `:streamRawPredict` без `"stream": true` → `BeginRequest.Streaming == false`.
  3. В WebSocket-сессии с `store_originals: true` спровоцировать `missing_parent` или `websocket_overlapping_message` → в записи журнала `OriginalRequest.Available == false`.

### Метод исправления
1. **Корректный `Delivery.Outcome` в [internal/guard/addon.go](../../internal/guard/addon.go#L203-L216):**
   ```go
   wsDelivery := func(f *proxy.Flow) engine.Delivery {
       if f.Response != nil {
           return engine.Delivery{Outcome: engine.DeliveryRejected, StatusCode: f.Response.StatusCode}
       }
       return engine.Delivery{Outcome: engine.DeliverySucceeded}
   }
   ```
   Использовать `a.finish(f, wsDelivery(f))` на строках 204 и 216 (если `f.Response != nil` — запрос реально заблокирован и получает `DeliveryRejected` со статус-кодом, например `422`; если `f.Response == nil` — запрос пропущен политикой `pass`/`allow` и получает `DeliverySucceeded`).
2. **Поддержка `:streamRawPredict` в [internal/guard/addon.go](../../internal/guard/addon.go#L301):**
   ```go
   streaming := meta.Stream ||
       strings.HasSuffix(req.URL.Path, ":streamGenerateContent") ||
       strings.HasSuffix(req.URL.Path, ":streamRawPredict")
   ```
3. **Захват `fl.original` перед ранними отказами в [internal/guard/websocket.go](../../internal/guard/websocket.go#L149-L170):**
   ```go
   func (s *socket) mask(fl *flow, data []byte, continues bool, send proxy.WebSocketSend) error {
       if s.a.capture.Mode == engine.CaptureOriginals {
           fl.original = data
       }
       ...
       if fault := s.a.beginWith(fl.ctx, fl, r); fault != nil {
           s.mu.Unlock()
           return s.refused(fl, websocket.TextMessage, data, fault.Code, send)
       }
       // Как и в HTTP-пути (addon.go:307), с этого момента тело захватывает exchange.
       fl.original = nil
       ...
   ```
   Примечание: при захвате в `a.refusal` → `a.captured(fl.format, fl.original, ...)` ([internal/guard/journal.go](../../internal/guard/journal.go#L83)) автоматически выполняется `engine.RedactProviderCredentials(format, body)`, поэтому MCP-токены в `fl.original` гарантированно редактируются перед записью в журнал!

### Граничные случаи и совместимость
- `fl.original` очищается сразу после `beginWith`, поэтому не дублируется с захватом самого `engine.Exchange` и не удерживает память в течение всего стриминга ответа.
- Проверить тесты `internal/guard/websocket_*_test.go`, не проверяет ли какой-то тест старое ошибочное значение `DeliveryRejected` для `on_unsupported: pass` на WebSocket.

### Критерии приёмки и тест-план
- **Unit/E2E-тесты `internal/guard`:**
  - `TestWebSocketPassRecordsDeliverySucceeded` — при `on_unsupported: pass` событие журнала для пропущенного WS-апгрейда имеет `Outcome == DeliverySucceeded`, а при `block` — `Outcome == DeliveryRejected` и `StatusCode == 422`.
  - `TestVertexStreamRawPredictSetsStreamingFlag` — запрос на `/v1/projects/p/locations/us/publishers/anthropic/models/claude:streamRawPredict` без `"stream": true` открывает exchange с `Streaming: true`.
  - `TestWebSocketMaskEarlyRefusalCapturesOriginal` — при `missing_parent` и `websocket_overlapping_message` с `store_originals: true` в журнале присутствует `OriginalRequest.Available == true` (и без MCP-секретов).
- Команда: `go test -race ./internal/guard`.

---

## LOW-SCRIPT-23

### Метаданные
- **Критичность:** Low
- **Приоритет:** P3
- **Компонент:** `scripts`, примеры конфигураций
- **Локализация:**
  - [scripts/check-engine-module.sh](../../scripts/check-engine-module.sh#L20), [L46-L47](../../scripts/check-engine-module.sh#L46-L47)
  - [scripts/bench-masking.sh](../../scripts/bench-masking.sh#L28), [L85](../../scripts/bench-masking.sh#L85)
  - [scripts/run-public.sh](../../scripts/run-public.sh#L62), [L105](../../scripts/run-public.sh#L105), [L159-L161](../../scripts/run-public.sh#L159-L161)
  - [config.public.example.yaml](../../config.public.example.yaml#L1-L35) (в сравнении с [config.production.example.yaml](../../config.production.example.yaml#L32))

### Описание проблемы и первопричина
Четыре практических дефекта в скриптах сопровождения и публичном примере конфигурации:

1. **Инъекция git-опций через аргумент ревизии (`check-engine-module.sh:20,46-47` и `bench-masking.sh:28,85`):**
   - В [scripts/check-engine-module.sh](../../scripts/check-engine-module.sh#L20), [L46-L47](../../scripts/check-engine-module.sh#L46-L47) аргумент `rev=${1:-HEAD}` без проверки и без `--end-of-options` передаётся в `git -C "$root" archive ... "$rev:engine"` и `git -C "$root" show "$rev:engine/go.mod"`. Значение, начинающееся с `-` (например, `--exec=...` или `--output=...`), трактуется `git` как флаг CLI!
   - В [scripts/bench-masking.sh](../../scripts/bench-masking.sh#L28), [L85](../../scripts/bench-masking.sh#L85) аргумент `base=${1:-origin/main}` без проверки передаётся в `git -C "$root" worktree add --detach "$work/base" "$base"`, что аналогично допускает инъекцию флагов `git worktree add`.
2. **Ложное срабатывание `port_busy` на IPv6-адресах ([scripts/run-public.sh](../../scripts/run-public.sh#L62)):**
   - Строка 62: `port_busy() { ss -ltn | grep -q ":${1}\b"; }`
   - Вывод `ss -ltn` для IPv6-сокетов содержит локальные адреса вида `[2001:db8::443]:22` или `[fe80::8080]:5353`. Поскольку `]` — несловесный символ, регулярное выражение `:443\b` **ложно срабатывает на хекс-группу IPv6-адреса**, блокируя запуск `run-public.sh` сообщением «Порт 443 уже занят другим процессом»!
3. **Отсутствие `/usr/sbin:/sbin` в `PATH` ([scripts/run-public.sh](../../scripts/run-public.sh#L105)):**
   - Строка 105 вызывает `sysctl`, `getcap` и `sudo setcap`, а строка 62 — `ss`. На Debian/Ubuntu для обычного (не-root) пользователя `/usr/sbin` и `/sbin` часто **не входят в `PATH`**! При `set -euo pipefail` выражение `(( $(sysctl -n net.ipv4.ip_unprivileged_port_start) > 443 ))` падает с непонятной синтаксической ошибкой арифметики (`(( > 443 ))`), если `sysctl` не найден в `PATH`.
   - Дополнительно строки 159–161 генерируют `config.yaml` без явного `provider_credentials: block`, оставляя значение по умолчанию `allow` ([config.go](../../internal/config/config.go#L103)).
4. **Небезопасный дефолт `provider_credentials` в [config.public.example.yaml](../../config.public.example.yaml#L1-L35):**
   - В отличие от [config.production.example.yaml](../../config.production.example.yaml#L32), где явно указано `provider_credentials: block`, публичный пример `config.public.example.yaml` вообще не задаёт `provider_credentials`, тем самым молча наследуя дефолт `allow` (разрешает отправку MCP/провайдерских токенов в теле запроса без предупреждения для публичного развёртывания).

### Влияние и сценарий воспроизведения
- **Влияние:** Инъекция аргументов `git` в CI/автоматизации при передаче веток/ревизий с ведущим `-`; ложный отказ запуска `run-public.sh` на IPv6-хостах и краш на Debian без `/usr/sbin` в `PATH`; неочевидное разрешение передачи MCP-токенов по умолчанию в публичном шаблоне конфигурации.
- **Сценарий воспроизведения:**
  1. Запустить `scripts/check-engine-module.sh --help` или `scripts/bench-masking.sh --track` — `git` интерпретирует аргумент как опцию.
  2. Запустить на Linux сокет на `[::443]:9999` и вызвать `port_busy 443` — возвращает `0` (ложно «занят»).
  3. Запустить `PATH=/usr/bin:/bin scripts/run-public.sh run` на Debian — сбой на строке 105 (`sysctl: command not found`).

### Метод исправления
1. **В [scripts/check-engine-module.sh](../../scripts/check-engine-module.sh#L20), [L46-L47](../../scripts/check-engine-module.sh#L46-L47):**
   ```bash
   rev=${1:-HEAD}
   [[ $rev != -* ]] || fail "invalid git revision: $rev"
   ...
   rev_sha=$(git -C "$root" rev-parse --verify --end-of-options "${rev}^{commit}") || fail "unknown revision: $rev"
   git -C "$root" archive --format=zip --prefix="$module@$version/" -o "$proxy/$version.zip" "${rev_sha}:engine"
   git -C "$root" show "${rev_sha}:engine/go.mod" >"$proxy/$version.mod"
   ```
2. **В [scripts/bench-masking.sh](../../scripts/bench-masking.sh#L28), [L85](../../scripts/bench-masking.sh#L85):**
   ```bash
   base=${1:-origin/main}
   [[ $base != -* ]] || fail "invalid base revision: $base"
   ...
   base_sha=$(git -C "$root" rev-parse --verify --end-of-options "${base}^{commit}") || fail "unknown base revision: $base"
   git -C "$root" worktree add --detach "$work/base" "$base_sha" >/dev/null || fail "cannot check out $base"
   ```
3. **В [scripts/run-public.sh](../../scripts/run-public.sh#L37), [L62](../../scripts/run-public.sh#L62), [L105](../../scripts/run-public.sh#L105), [L159-L161](../../scripts/run-public.sh#L159-L161):**
   - После `export LC_ALL=...` (строка 37) добавить системные каталоги утилит в `PATH`:
     ```bash
     export PATH="$PATH:/usr/sbin:/sbin"
     ```
   - Заменить `port_busy` (строка 62) на точный фильтр `ss` по локальному порту (`sport`):
     ```bash
     port_busy() {
         [[ $1 =~ ^[0-9]+$ ]] || return 1
         ss -H -ltn "sport = :$1" | grep -q .
     }
     ```
   - На строке 105 безопасно читать `ip_unprivileged_port_start` напрямую из `/proc/sys/net/ipv4/ip_unprivileged_port_start` (или с проверкой `command -v sysctl`/`getcap`):
     ```bash
     local unpriv_start=1024
     if [[ -r /proc/sys/net/ipv4/ip_unprivileged_port_start ]]; then
         unpriv_start=$(< /proc/sys/net/ipv4/ip_unprivileged_port_start)
     fi
     if (( unpriv_start > 443 )) && ! getcap "$bin" 2>/dev/null | grep -q cap_net_bind_service; then
     ```
   - В шаблоне `config.yaml` (строки 156–164) явно добавить `provider_credentials: block` (или опциональную переменную `PROVIDER_CREDENTIALS`, по умолчанию `block`, задокументировав её в шапке скрипта).
4. **В [config.public.example.yaml](../../config.public.example.yaml#L27-L28):**
   - Добавить явную строку сразу после `on_unsupported: block`:
     ```yaml
     provider_credentials: block  # default is allow; block stops MCP/provider tokens from leaving in request bodies
     ```

### Граничные случаи и совместимость
- `ss -H -ltn "sport = :$1"` поддерживается в `iproute2` на всех современных Linux (Debian 10+, Ubuntu 18.04+, RHEL 8+); при отсутствии `ss` на нестандартной системе можно предусмотреть fallback через `awk` по 4-му столбцу (`$4 ~ ":" port "$"`).
- `git rev-parse --verify --end-of-options "${rev}^{commit}"` поддерживается с Git 2.24+ (2019 г.); для совместимости с более старым Git предварительная проверка `[[ $rev != -* ]]` уже блокирует опции.
- Добавление `provider_credentials: block` в `config.public.example.yaml` согласует публичный пример с `config.production.example.yaml` и не меняет дефолт в `internal/config/config.go` (обратная совместимость существующих локальных конфигов сохранена).

### Критерии приёмки и тест-план
- **Проверки скриптов:**
  - `shellcheck scripts/run-public.sh scripts/check-engine-module.sh scripts/bench-masking.sh` — 0 ошибок.
  - `scripts/check-engine-module.sh --evil` и `scripts/bench-masking.sh --evil` немедленно завершаются с ошибкой валидации до вызова `git archive`/`git worktree`.
  - Проверка `port_busy`: порт занят на `0.0.0.0:443` или `[::]:443` → `true`; порт свободен при наличии слушателя `[fe80::443]:9999` → `false`.
  - Запуск `PATH=/usr/bin:/bin bash -n scripts/run-public.sh` и проверка чтения `/proc/sys/net/ipv4/ip_unprivileged_port_start`.
- **Проверка конфига:** `go test ./internal/config` (добавить тест, читающий `config.public.example.yaml` через `config.Read` и проверяющий `cfg.ProviderCredentials == "block"`).

---

## Итоговый чек-лист приёмки пакета исправлений

- [ ] Все **8 находок P0** (`SEC-PROXY-01`, `SEC-PROXY-02`, `SEC-PROXY-03`, `SEC-PROXY-04`, `SEC-PROXY-05`, `SEC-PROXY-07`, `REL-PROXY-09`, `REL-PROXY-10`) и **3 находки P1** (`SEC-PROXY-06`, `SEC-PROXY-08`, `SEC-SCRIPT-11`) закрыты и покрыты регрессионными тестами.
- [ ] Все **8 находок P2** (`DOS-PROXY-12`, `REL-PROXY-13`, `REL-PROXY-14`, `SEC-CLI-15`, `SEC-CLI-16`, `REL-CLI-17`, `SEC-MITM-18`, `DOS-MITM-19`) закрыты.
- [ ] Все **4 находки P3** (`SEC-ACME-20`, `LOW-PROXY-21`, `LOW-GUARD-22`, `LOW-SCRIPT-23`) закрыты.
- [ ] Файл [third_party/go-mitmproxy/GUARD-PATCH.md](../../third_party/go-mitmproxy/GUARD-PATCH.md) актуализирован по всем изменениям в `third_party/go-mitmproxy`.
- [ ] Полный прогон тестов с детектором гонок зелёный:
  ```bash
  go test -race ./...
  (cd third_party/go-mitmproxy && go test -race ./...)
  shellcheck scripts/run-public.sh scripts/check-engine-module.sh scripts/bench-masking.sh
  ```
