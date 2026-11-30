# План исправлений аудита: прокси, транспорт go-mitmproxy, доступ, ACME, CLI, скрипты

> Документ аудита: [`docs/audit/01-proxy-transport-access.md`](../01-proxy-transport-access.md) (23 ID).
> Ревизия кода: `9c44083` (= `main` `55c3157` + документы аудита).
> Вердикты получены чтением кода; места, где вывод опирается на поведение
> стандартной библиотеки или зависимостей, сверены с их исходниками
> (Go 1.26.10, `gorilla/websocket` v1.5.3, `golang.org/x/crypto` v0.59.0).

## §1 Сводка

### Вердикты

| ID | Вердикт | Приоритет | Поток | Суть |
|---|---|---|---|---|
| `SEC-PROXY-01` | CONFIRMED | P0 | PX-1 | `wss://…:443` в absolute-form внутри туннеля проходит `misdirected`, а `Catalog.Match`/`Unregistered` его не узнают: сессия уходит без релея |
| `SEC-PROXY-02` | CONFIRMED | P0 | PX-1 | `IsTls` требует `buf[2] <= 3`; запись `16 03 04` уходит в сырой `transfer` мимо аддонов |
| `SEC-PROXY-03` | PARTIAL | P0 | PX-1 | `http://` в TLS-туннеле открывает новое соединение без `DialControl`; зеркальный случай (`https://` в plain-туннеле) переиспользует уже открытый сокет — не дефект |
| `SEC-PROXY-04` | CONFIRMED | P0 | PX-2 | при `DialControl` прокси всё равно берёт `HTTPS_PROXY` из окружения и отдаёт выбор адреса чужому прокси |
| `SEC-PROXY-05` | CONFIRMED | P0 | PX-2 | `Prefix.Contains` ложен для адреса с зоной; `Public("64:ff9b::7f00:1%eth0") == true` |
| `SEC-PROXY-06` | CONFIRMED | P1 | PX-4 | keep-alive к прокси без CONNECT: второй запрос к другому хосту уходит в сокет первого (только локальный режим) |
| `SEC-PROXY-07` | PARTIAL | P0 | PX-1, PX-3 | схема — та же причина, что `01`; расхождение `Host`/`URL.Host` с провода недостижимо; строковая сборка `serverURL` в `handleWSS` — дефект надёжности |
| `SEC-PROXY-08` | PARTIAL | P2 | PX-4 | upstream получает `MinVersion`/`CipherSuites` клиента (ниже TLS 1.2); SNI ≠ CONNECT — несогласованность без «оракула»: ключ leaf не покидает прокси, `Host` и так обязан совпасть с CONNECT |
| `REL-PROXY-09` | CONFIRMED | P0 | PX-3 | паника в `pump` (релей, аддон) роняет процесс |
| `REL-PROXY-10` | PARTIAL | P0 | PX-3 | ошибка dial → клиент получает пустой `200`; нет таймаута рукопожатия; утечки сокета и `resp.Body` нет (gorilla закрывает их сам) |
| `SEC-SCRIPT-11` | PARTIAL | P2 | PX-11 | `ip: $ip` без кавычек и `'$var'` без экранирования в YAML; ключ консоли в argv `curl`; `sed -i` права не ломает |
| `DOS-PROXY-12` | PARTIAL | P2 | PX-5, PX-9 | бесконечный keep-alive после `407`, `Peek` после `Hijack` без дедлайна, у `attacker.server` нет таймаутов; «гигантский» `Proxy-Authorization` ограничен 1 MiB — не дефект |
| `REL-PROXY-13` | CONFIRMED | P2 | PX-5 | отказ `StartStream` и `Abort` посреди потока дают клиенту `200` и чистый EOF |
| `REL-PROXY-14` | PARTIAL | P3 | PX-7 | регистр/списки `Content-Encoding` дают ложные отказы (утечки нет: всё fail-closed); raw deflate в потоке не читается |
| `SEC-CLI-15` | PARTIAL | P2 | PX-9 | права каталога истории не проверяются; права файла уже проверяет `console/store.Open` |
| `SEC-CLI-16` | CONFIRMED | P2 | PX-9 | ключи прокси/консоли не сравниваются с ключами истории, локальный `LLM_GUARD_ADMIN_KEY` — ни с чем |
| `REL-CLI-17` | PARTIAL | P2 | PX-9 | `Close` вместо `Shutdown`; не ждутся `RunExpiry`, `acme.Run`, `Watch`, цикл SIGHUP (детектор, источники и история уже ждутся); гонка в e2e-тесте |
| `SEC-MITM-18` | PARTIAL | P2 | PX-8 | серийники с шагом 100 мкс, вечный кэш leaf; `0644` ключа CA в llm-guard закрыт каталогом `0700` (`main.go:75-84`), но в форке остаётся |
| `DOS-MITM-19` | PARTIAL | P2 | PX-3, PX-6 | реален только рост `f.WebSocket.Messages` у сессий без релея; `flowencoding`, SSE-рекордер — мёртвый для llm-guard код |
| `SEC-ACME-20` | PARTIAL | P3 | PX-10 | `directory: https://../x` выводит кэш из `cache_dir`; узкая проверка IP; неатомарная `writeFile`; пустая цепочка уже отклоняется `x/crypto/acme` |
| `LOW-PROXY-21` | CONFIRMED | P3 | PX-9, PX-6, PX-5 | `/ca.pem` без `nosniff`/HSTS; утечка listener; `0666` у `SSLKEYLOGFILE`; HTTP/2-соединения переживают `Close`/`Shutdown` |
| `LOW-GUARD-22` | CONFIRMED | P3 | PX-7 | `DeliveryRejected` у пропущенного апгрейда; потоковость Vertex Claude зашита суффиксом в Go; нет оригинала при ранних отказах WS |
| `LOW-SCRIPT-23` | CONFIRMED | P3 | PX-11 | аргумент ревизии как опция git; `port_busy` ловит IPv6-группы; нет `/usr/sbin` в `PATH`; публичный пример без `provider_credentials: block` |

Итого: CONFIRMED — 11, PARTIAL — 12, NOT-A-BUG — 0, DUPLICATE — 0 (на уровне ID;
отклонённые под-дефекты перечислены в §3).

### Потоки

| Поток | ID | Модуль(и) | Владение файлами | Зависит от | Размер | Тяжёлые тесты | Риск фильтра |
|---|---|---|---|---|---|---|---|
| PX-1 | 01, 02, 03, 07 (вход) | `.`, fork, `console` | fork `proxy/target.go` (новый), `attacker.go` (`ServeHTTP`, `initHttpDialFn`, транспорт в `serverTlsHandshake`), `entry.go` (`ServeHTTP`, вызовы `IsTls`), `tunnel.go`, `internal/helper/helper.go`, поле `Options.DenyRawTunnel`; `console/endpoints/match.go`; 1 строка `cmd/llm-guard/main.go` | — | L | да: e2e `internal/guard` (туннели) | да (тест с изменённым заголовком TLS-записи) |
| PX-2 | 04, 05 | `.`, fork, `console` | fork `proxy.go` (`NewProxy`, `getUpstreamProxyUrl`, `getUpstreamConn`), `internal/helper/proxy.go`; новый `console/egress/`; `internal/access/proxy.go` (`Public`, `DialControl`, `nonPublic`) | — | S | нет | нет |
| PX-3 | 07 (`handleWSS`), 09, 10, 19 (WS) | fork | `proxy/websocket.go`, `proxy/flow.go` (WebSocketData), fork `proxy/addon.go` (WebSocketMessage) | — | M | да: e2e WS `internal/guard` | нет |
| PX-4 | 06, 08 | fork | `attacker.go` (`attack`: выбор клиента; `connectTLSName`; tls.Config в `serverTlsHandshake`, `httpsTlsDial`, `httpsLazyAttack`), `tls_name_test.go` | PX-1 | M | нет | нет |
| PX-5 | 12, 13, 21 (п.4) | `.`, fork | fork `proxy.go` (Options, `Close`/`Shutdown`), `entry.go` (server, дедлайны), `attacker.go` (server, `reply`, `recover`, `serveConn`), `tunnel.go` (сброс дедлайна); `internal/access/proxy.go` (`ProxyFilter`); `internal/guard/stream.go` (отказ старта) | PX-1, PX-2, PX-4 | L | да: e2e потоков | нет |
| PX-6 | 19 (flowencoding, SSE), 21 (п.3) | `.`, fork | удаление `sse.go`, `flowencoding.go`, `instance_logger.go`, `instance_log_addon.go`; `flow.go` (SSE), fork `addon.go` (SSE), `attacker.go` (блок SSE), `proxy.go` (опции), `internal/helper/tls.go`; 1 строка `main.go` | PX-3, PX-5 | M | нет | нет |
| PX-7 | 14, 22, LOW-CON-16 п.1 | `.`, `console` | `internal/guard/{encoding,stream,addon,websocket}.go`; `console/endpoints/{catalog.go,catalog_test.go,builtin.yaml}` | PX-5 | M | нет | нет |
| PX-8 | 18 | fork | `cert/self_sign_ca.go` | — | S | нет | нет |
| PX-9 | 15, 16, 17, 21 (п.1,2), 12 (консоль) | `.` | `cmd/llm-guard/{main,history,public,console}.go`; `internal/guard/credentials_e2e_test.go`, `internal/guard/testproxy_test.go` | PX-10 | M | да: `-race -count=50` одного теста | нет |
| PX-10 | 20 | `.` | `internal/securefs/` (новый), `internal/config/acme.go`, `internal/acmeip/manager.go` | PX-2 | S | нет | нет |
| PX-11 | 11, 23 | `.` | `scripts/{run-public,check-engine-module,bench-masking}.sh`, `config.public.example.yaml`, `internal/config/examples_test.go` (новый) | — | S | нет | нет |

### Порядок

- **Волна 1 (сразу, параллельно):** PX-1, PX-2, PX-3 (P0) и независимые PX-8,
  PX-11; PX-10 — сразу после слияния PX-2 (берёт `console/egress`). Консольный
  поток CO-6 тоже идёт после PX-2 (§2). PX-1 и PX-2 оба правят `proxy.go`, но разные куски (PX-1
  добавляет только поле в `Options`) — git сольёт их сам.
- **Волна 2:** PX-4 (после PX-1), PX-9 (после PX-10).
- **Волна 3:** PX-5 (после PX-1, PX-2, PX-4).
- **Волна 4:** PX-6 (после PX-3 и PX-5), PX-7 (после PX-5).

Одновременно в подсистеме можно вести до 6 потоков (волна 1), но машина держит
одну команду `go` за раз: разумно 3 исполнителя одновременно, начиная с PX-1,
PX-2, PX-3. Файлы форка `attacker.go`/`entry.go`/`tunnel.go` проходят строгую
цепочку PX-1 → PX-4 → PX-5 → PX-6; `websocket.go` принадлежит только PX-3.
Тяжёлого горячего пути движка ни один поток не трогает: замер
`scripts/bench-masking.sh` не нужен.

## §2 Межмодульные изменения

**Публичный API форка `github.com/lqqyt2423/go-mitmproxy`.** Им пользуется только
корневой модуль (`internal/guard`, `cmd/llm-guard`); `engine`, `console`,
`plugins/cliproxy` форк не импортируют (проверено `grep lqqyt2423`).

| Поток | Изменение | Вызывающие |
|---|---|---|
| PX-1 | `+ Options.DenyRawTunnel bool` | `cmd/llm-guard/main.go` (тот же поток) |
| PX-2 | `NewProxy` возвращает ошибку при `DialControl != nil && Upstream != ""`; при `DialControl != nil` окружение (`HTTPS_PROXY` и т. п.) не читается; `helper.GetProxyConn` получает `*net.Dialer` (internal) | нет |
| PX-3 | `− Addon.WebSocketMessage`, `− WebSocketData.Messages`; сессии без релея копируются кадр за кадром | `internal/guard` не реализует `WebSocketMessage` и не читает `Messages` — правок не нужно |
| PX-5 | `+ Options.IdleTimeout`, `+ Options.HandshakeTimeout` с умолчаниями; `ReadHeaderTimeout` получает умолчание | `cmd/llm-guard/main.go` — без правок (умолчания в форке) |
| PX-6 | `− Options.DisableSSERecording`, `− Options.LogFilePath`, `− Addon.SSEStart/SSEMessage/SSEEnd`, `− Flow.SSE`, `− Request/Response.DecodedBody` и др., `− InstanceLogger` | `cmd/llm-guard/main.go` (тот же поток убирает `DisableSSERecording: true`) |

**`console/endpoints` (модуль `console`).**

- PX-1: `match.go` — `ws`/`wss` сравниваются как `http`/`https` в `effectivePort`,
  `Match`, `Unregistered`. API не меняется. Консольный планировщик
  `console/endpoints` не трогает; правка мелкая и идёт в одном потоке с форком
  (`go.work` собирает всё вместе).
- PX-7: `+ Entry.Stream`, `+ Compatible.Stream` (YAML `stream: true`) и разметка
  `builtin.yaml`. Вызывающие: только `internal/guard` (тот же поток). Плагин
  `plugins/cliproxy` `console/endpoints` не импортирует. Для пользовательских
  `endpoints.d/` поле необязательное — совместимо.
- PX-7, требование консольного плана (`03-console.md` §2 п.1, `LOW-CON-16`
  п.1): `WebSocket.Forwardable` (`catalog.go:162-163`) принимает кадры
  `{"type":"response.interrupt"}}` и `{"type":"response.interrupt"}]`, потому что
  `json.Decoder.More()` ложен перед `}` и `]`. После закрывающей `}` объекта
  следующий `d.Token()` обязан вернуть `io.EOF`, иначе кадр не `Forwardable`.
  Делает PX-7 (владеет `catalog.go`); консольные потоки `console/endpoints` не трогают.

**Единая классификация IP: `console/egress` (вариант А).**

- Пакет `console/egress` создаёт P0-поток PX-2, сразу с правильной
  классификацией: `Public(netip.Addr) bool` (`Unmap`, отказ для адреса с зоной,
  стандартные предикаты и список `nonPublic`, перенесённый из
  `internal/access/proxy.go` 1:1) и
  `Control(allow []netip.Prefix) func(network, address string, c syscall.RawConn) error`
  (только адрес; порт не проверяет). Сигнатуры — ровно те, что в брифе CO-6
  консольного плана, так что CO-6 пакет только переиспользует.
- `internal/access` делегирует: `access.Public` и список `nonPublic` удаляются,
  `access.DialControl(ports, allow)` проверяет порт и вызывает
  `egress.Control(allow)`. Вызывающие `access.Public`: только `DialControl` (PX-2)
  и `internal/config/acme.go` (PX-10 сразу использует `egress.Public`).
- Почему А, а не Б: работа та же по объёму (перенос ~40 строк вместе с
  правкой зоны), P0 не задерживается — PX-2 маленький и стоит в волне 1, а
  вариант Б заставил бы чинить зону дважды и держать две таблицы до переноса.
  `console` — уже зависимость корня и плагина, `engine` не затрагивается.
- **Зависимость:** CO-6 стартует после слияния PX-2 (или от ветки PX-2). Если
  CO-6 нужно начать раньше, он создаёт `console/egress` по тем же сигнатурам и
  тестам, а PX-2 берёт пакет из его ветки — но владелец пакета один: по
  умолчанию PX-2. PX-10 зависит от PX-2 (использует `egress.Public`).
- `SEC-PROXY-03`/`04` классификацию не затрагивают: они о том, чтобы каждое
  соединение проходило через диалер с `Control` (PX-1 запрещает второй dial,
  PX-2 отключает upstream-прокси из окружения при `DialControl`).

Тегов модулей эти правки не требуют до выпуска: `console` меняется аддитивно,
изменения форка внутренние для корневого модуля. При выпуске — обычный порядок
`docs/release.md` (`console` → корень).

**Ломающие изменения для пользователя** (каждое — в `MIGRATION.md`, раздел
потока, и в `docs/*`):

1. PX-1: запрос в absolute-form со схемой не `http`/`https` (кроме `ws`/`wss`
   при апгрейде) получает `400`; внутри туннеля схема, не совпадающая с
   транспортом туннеля, — `421`.
2. PX-1: в публичном режиме сырой туннель (поток не HTTP и не TLS, например SSH
   через CONNECT) закрывается (`DenyRawTunnel`). См. вопрос §5.1.
3. PX-2: публичный режим не использует `HTTPS_PROXY`/`HTTP_PROXY`/`ALL_PROXY`.
4. PX-4: upstream TLS не ниже 1.2; SNI, отличный от хоста CONNECT, рвёт рукопожатие.
5. PX-6: из форка удалены SSE-рекордер, `DecodedBody`, `InstanceLogger`,
   колбэки `SSE*` и `WebSocketMessage` (для пользователей форка вне llm-guard).
6. PX-9: каталог `state.path` обязан иметь права `0700`; ключи прокси, консоли и
   истории должны попарно различаться (по сырым байтам).
7. PX-7: в `endpoints.d/` появляется поле `stream`; потоковость Gemini и Vertex
   больше не выводится из суффикса пути в Go.

## §3 Отклонённые и частичные находки

- **`SEC-PROXY-01`, регистр схемы.** `HTTPS://`/`WSS://` не дефект:
  `net/url.parse` приводит схему к нижнему регистру (`url.go:455`). Правка
  `internal/guard/scope.go` не нужна: после PX-1 аддон видит только
  `http`/`https`, и HTTP и WebSocket одного провайдера дают одинаковый `backend`.
- **`SEC-PROXY-03`, plain-туннель + `https://`.** `http.Transport` с одним
  `DialContext` для `https` берёт сокет из `DialContext` (уже открытый `conn`) и
  поднимает TLS поверх — нового dial нет. Утверждение про `HTTP_PROXY` для этих
  клиентов неверно: у `http.Transport{}` поле `Proxy` равно nil. Запрет
  противоположного диалера всё равно принимаем как инвариант (дёшево).
- **`SEC-PROXY-04`, проброс `DialControl` в `GetProxyConn`.** Защиты не даёт:
  адрес назначения разрешает чужой прокси. Оставляем только таймауты диалера.
- **`SEC-PROXY-05`, проверка зоны в `DialControl`.** Лишняя: `allow`-префиксы
  с зоной не совпадают, адрес уходит в `Public`, которая после правки его отклонит.
- **`SEC-PROXY-07`.** Схема — тот же корень, что `01`, закрывается PX-1.
  Расхождение `req.Host`/`req.URL.Host` с провода недостижимо: для absolute-form
  `net/http` берёт `Host` из URL, в туннеле оба сравнивает `misdirected`.
  Отклонять `wss://` в absolute-form не нужно: после нормализации аддон видит
  `https` и применяет реестр. Остаётся структурная сборка цели в `handleWSS` (PX-3).
- **`SEC-PROXY-08`.** «Оракул сертификатов» и domain fronting не подтверждены:
  клиент уже доверяет CA, приватный ключ leaf остаётся в прокси, а запрос с
  `Host`, отличным от CONNECT, уже отклоняется `421`. Проверку SNI принимаем как
  согласование (одно имя на туннель). Приоритет снижен до P2.
- **`REL-PROXY-10`, утечки.** `gorilla/websocket` закрывает `netConn` при любой
  ошибке (`client.go:333`, обнуляет только при успехе, `:425`), а `resp.Body`
  неуспешного рукопожатия — буфер в памяти (`:403`). Ручное закрытие не нужно.
  Функция `handle()` (`websocket.go:92-155`) мёртвая — удалить.
- **`SEC-SCRIPT-11`.** Входы — окружение оператора и ответ `api.ipify.org` по
  HTTPS; YAML-инъекция реальна (`on_unsupported: pass` не конфликтует с шаблоном),
  но это Medium, P2. GNU `sed -i` сохраняет режим файла, а `$run_dir` — `0700`:
  пункт 3 не дефект (явный `chmod 600` всё же добавить — дёшево). Ключ в
  `banner` печатается намеренно (экран настройки), строка `curl -H` — косметика.
- **`DOS-PROXY-12`, `proxyPassword`.** Заголовок ограничен `MaxHeaderBytes`
  (1 MiB), base64 линейный — отказ в обслуживании не подтверждён; лимит не вводим.
- **`REL-PROXY-13`, правка `attacker.go:723-727`.** Не нужна: `reply` пишет
  `f.Response`, которую аддон может заменить; достаточно `a.abort` в `streamResponse`
  и `nil`-тела.
- **`REL-PROXY-14`.** Все сценарии fail-closed: при `block` запрос отклоняется,
  при `pass` уходит по политике оператора. Это надёжность, не утечка; P3.
- **`SEC-CLI-15`, права файла.** `console/store.Open` уже отклоняет
  не-обычный файл и права шире `0600` (`console/store/store.go:99-106`).
- **`REL-CLI-17`.** `detector.Run`, `rules.RunSources`, `history.run` уже ждутся
  (`main.go:142-152`).
- **`SEC-MITM-18`, `0644` ключа CA.** В llm-guard каталог CA проверяется на `0700`
  до запуска; права файла правим ради форка и копий каталога.
- **`DOS-MITM-19`, `flowencoding` и SSE.** Для llm-guard недостижимы:
  `DisableSSERecording: true`, `DecodedBody` никто не вызывает. Вместо
  ограничения удаляем код (PX-6). Гонка `Messages` реальна только для аддонов,
  читающих сообщения, — в llm-guard таких нет; уходит вместе с записью (PX-3).
- **`SEC-ACME-20`, пустая цепочка.** `x/crypto/acme` v0.59.0 сам возвращает
  `acme: certificate chain is empty` (`rfc8555.go:492`): паники нет.
- **`LOW-GUARD-22`, `:streamRawPredict`.** Предложенный ещё один суффикс в Go
  отклонён: потоковость — свойство эндпоинта и живёт в реестре (PX-7).
- **`LOW-SCRIPT-23`, git-опции.** Аргумент задаёт сам разработчик; это гигиена,
  а не граница доверия. Правка дешёвая — принимаем.

## §4 Брифы потоков

Общее для всех брифов.

- **Окружение.** Перед любой командой `go`:
  `source /home/user/llmguard-research/env-audit.sh <имя-worktree>` и затем
  `export GOTOOLCHAIN=go1.26.10` (скрипт ставит `GOTOOLCHAIN=local`, а локальный
  `go` — 1.26.8, `go.work` требует 1.26.10; тулчейн 1.26.10 уже лежит в кэше
  модулей, сети не нужно). Не больше одной команды `go` одновременно;
  `-race` — только для изменённых пакетов.
- **Форк** собирается через `replace` в корневом `go.mod`; его тесты запускаются
  из корня репозитория: `go test github.com/lqqyt2423/go-mitmproxy/proxy -run '…'`.
- **`third_party/go-mitmproxy/GUARD-PATCH.md`:** каждый поток дописывает в
  конец свой раздел `## <поток>: <название>` (что изменено, почему, какие тесты),
  не правя чужие абзацы. При слиянии конфликт «оба дописали в конец» решается
  склейкой.
- **`MIGRATION.md`:** ломающий поток дописывает в конец раздел
  `## Аудит v0.1.0, <поток>: <название>` в формате «Было / Стало / Что делать».
- **Язык.** Код, комментарии, сообщения коммитов — на английском. Тесты
  проверяют безопасное поведение на конкретных входах; никаких обращений к
  внешним хостам: только `httptest`, `127.0.0.1`, `t.TempDir()`.
- **Коммит** в своей ветке; аудит не правим.

## Поток PX-1: Цель запроса и туннель в форке

**Цель.** Аддоны видят и судят ровно тот адрес, по которому прокси доставляет
запрос: абсолютная цель запроса со схемой только `http` или `https`, согласованной
с транспортом туннеля. Поток, начинающийся с TLS-записи, всегда идёт в
TLS-перехват; в публичном режиме сырой туннель не открывается.

**ID.**
- [`SEC-PROXY-01`](../01-proxy-transport-access.md#sec-proxy-01) — полностью,
  кроме правки `scope.go` (не нужна, см. §3).
- [`SEC-PROXY-02`](../01-proxy-transport-access.md#sec-proxy-02).
- [`SEC-PROXY-03`](../01-proxy-transport-access.md#sec-proxy-03).
- [`SEC-PROXY-07`](../01-proxy-transport-access.md#sec-proxy-07) — только вход
  (`entry.ServeHTTP`); `handleWSS` делает PX-3.

**Не делаем:** проверку `Host` против `URL.Host` в `webSocketHandler.serve`
(недостижимо, §3); отклонение `wss://` в absolute-form (нормализация делает его
защищённым); `canonicalScheme` в `internal/guard/scope.go`.

**Владение.**
- `third_party/go-mitmproxy/proxy/target.go` (новый), `target_test.go` (новый);
- `proxy/attacker.go`: только `ServeHTTP`, `initHttpDialFn`, литерал
  `http.Transport` в конце `serverTlsHandshake`;
- `proxy/entry.go`: `ServeHTTP` и две строки с `helper.IsTls` (`httpsDialFirstAttack`,
  `httpsDialLazyAttack`);
- `proxy/tunnel.go` целиком; `proxy/tunnel_test.go`;
- `internal/helper/helper.go` (+ `helper_test.go`, новый);
- `proxy/proxy.go`: только новое поле `Options.DenyRawTunnel`;
- `console/endpoints/match.go`, тест в `console/endpoints/` (новый файл `scheme_test.go`);
- `cmd/llm-guard/main.go`: одна строка в блоке `if pub != nil`;
- `internal/guard/target_e2e_test.go` (новый);
- `docs/configuration.md` (раздел о публичном режиме/туннелях), `GUARD-PATCH.md`, `MIGRATION.md`.

Только чтение: `internal/guard/addon.go`, `websocket.go` форка, `internal/guard/tunnel_e2e_test.go`, `helpers_test.go`.

**Дизайн.**

1. Новый файл `proxy/target.go` с одной функцией, через которую проходит любой
   запрос до аддонов:

   ```go
   // requestTarget makes req.URL the absolute target the proxy delivers to,
   // with scheme http or https only. A WebSocket upgrade may name ws or wss,
   // which map to http and https. Inside a CONNECT tunnel the scheme must be
   // the tunnel's own (https over TLS, http otherwise), and the authority the
   // tunnel's (see misdirected). It answers the refusal itself and reports false.
   func requestTarget(res http.ResponseWriter, req *http.Request) bool
   ```

   Правила:
   - `connCtx` из контекста; `inTunnel := connCtx != nil && connCtx.Authority != ""`;
     `want := "https"` если `connCtx.ClientConn.Tls`, иначе `"http"`.
   - `s := req.URL.Scheme` (уже в нижнем регистре). `""` → `want` (только в туннеле;
     вне туннеля origin-form сюда не доходит). `ws`→`http`, `wss`→`https`, но только
     если `isWebSocketUpgrade(req)`; иначе отказ. Любая другая схема, кроме
     `http`/`https`, — `400 {"reason":"unsupported_scheme"}`.
   - В туннеле: схема после отображения ≠ `want` → `421 {"reason":"misdirected_request"}`
     (тот же ответ, что сейчас у `misdirected`).
   - `req.URL.Host == ""` → `req.Host`. Затем `misdirected(req)` → `421`.
   - Ответы пишутся до любого аддона и upstream-записи (как сейчас в `ServeHTTP`).
   - Нормализованная схема записывается в `req.URL.Scheme`: аддоны и `handleWSS`
     больше никогда не видят `ws`/`wss`.

   `attacker.ServeHTTP` заменяет свой блок заполнения схемы/хоста и вызов
   `misdirected` на `if !requestTarget(res, req) { return }` (проверка extended
   CONNECT остаётся первой). `entry.ServeHTTP`: в ветке absolute-form
   (`req.URL.IsAbs() && req.URL.Host != ""`) вызвать `requestTarget` до
   `isWebSocketUpgrade` и `attack`. Учтите: в `attacker.ServeHTTP` сейчас лишняя
   строка `req.URL.Scheme = "https"` перед `if` — уходит вместе с блоком.

2. `canonicalAuthority(authority, scheme)` остаётся, но получает только
   `http`/`https` (после `requestTarget`). В `TestCanonicalAuthority` добавить
   случаи, показывающие, что `misdirected` вызывается уже на нормализованной схеме.

3. Пред-открытые соединения никогда не делают второй dial (`SEC-PROXY-03`):
   ```go
   // errPinnedTransport: a per-connection client may only reuse its pinned
   // connection; a request needing another transport is a bug upstream.
   var errPinnedTransport = errors.New("proxy: request does not match the pinned upstream connection")
   func refuseDial(context.Context, string, string) (net.Conn, error) { return nil, errPinnedTransport }
   ```
   В `serverTlsHandshake` у `http.Transport` добавить `DialContext: refuseDial`;
   в `initHttpDialFn` и `serveTunnel` — `DialTLSContext: refuseDial`. HTTP/2-клиент
   в `serveConn` не трогать (`http2.Transport` и так отвергает `http`).

4. `helper.IsTls` (`SEC-PROXY-02`): TLS — это `len(buf) >= 3 && buf[0] == 0x16 &&
   buf[1] == 0x03` (любой младший байт версии записи, RFC 8446 §5.1), а также
   SSLv2-совместимый ClientHello `buf[0]&0x80 != 0 && buf[2] == 0x01`. Такой поток
   уходит в `tls.Server`, который либо перехватывает, либо закрывает соединение —
   никогда не сырой `transfer`. Удалить мёртвую `helper.GetTunnelType` и
   `TunnelType*` (не используются).

5. `Options.DenyRawTunnel bool` (комментарий: «a tunnel that carries neither TLS
   nor HTTP is closed instead of copied raw»). В `serveTunnel` ветка `!isHTTP`: при
   `DenyRawTunnel` — закрыть оба соединения и записать `log.Warn` с авторитетом
   туннеля, без `transfer`. `cmd/llm-guard/main.go`: в блоке `if pub != nil`
   добавить `opts.DenyRawTunnel = true` (решение §5.1; локальный режим не меняется:
   SSH через локальный прокси продолжает работать, `TestTunnelKeepsOtherProtocols`
   должен остаться зелёным).

6. `console/endpoints/match.go` (защита в глубину, межмодульная правка этого
   плана): хелпер
   ```go
   // requestScheme is the HTTP scheme of a request URL: a WebSocket URL
   // names the same origin as its HTTP scheme.
   func requestScheme(u *url.URL) string // ws→http, wss→https, иначе как есть
   ```
   использовать в `effectivePort` (порт по умолчанию 443 для `https`/`wss`) и в
   сравнениях схемы в `Match` и `Unregistered`. `compile` не меняется (в реестре
   по-прежнему только `http`/`https`).

**Инварианты.** Ни один ответ отказа не открывает upstream-соединение. Нормальные
клиенты (origin-form в туннеле, `GET ws://…`/`http://…` в absolute-form) работают
как прежде: `TestWebSocketAbsoluteFormRelayed`, `TestWebSocketTransport`,
`TestTunnelHostMustMatchAuthority`, `TestTunnelHeaderNeverBypassesGuard`,
`TestTunnelKeepsOtherProtocols` зелёные.

**Регрессионные тесты** (каждый падает на `9c44083`):
- `TestIsTlsRecordVersions` (`internal/helper`): `16 03 00..04`, `16 03 ff` → true;
  `80 2e 01` → true; `nil`, 1–2 байта → false без паники; `SSH-2.0-`, `GET` → false.
- `TestRequestTargetSchemes` (`proxy/target_test.go`, табличный, через
  `httptest.NewRecorder` и `ConnContext` в контексте): в TLS-туннеле `wss://h:443`
  с апгрейдом → `https`, допущен; `http://h:443` → 421; `ws://` без апгрейда → 400;
  `ftp://` → 400; вне туннеля `ws://` с апгрейдом → `http`; `wss://` → `https`.
- `TestPinnedTransportRefusesSecondDial` (`proxy`): клиент из
  `serverTlsHandshake`-подобного транспорта на запрос `http://` возвращает
  `errPinnedTransport` (проверить, что пользовательский dial-счётчик = 0).
- `TestCatalogSchemesWebSocket` (`console/endpoints/scheme_test.go`): для
  встроенного каталога `wss://api.openai.com/v1/responses` и
  `wss://api.openai.com:443/v1/responses` дают тот же `Entry`, что `https://…`;
  `Unregistered(wss://api.openai.com:443/v1/unlisted, GET)` → true.
- `TestAbsoluteWebSocketSchemeIsJudged` (`internal/guard/target_e2e_test.go`):
  внутри CONNECT-туннеля к тестовому провайдеру (TLS) запрос
  `GET wss://<authority>/v1/unlisted` с заголовками апгрейда при `on_unsupported:
  block` получает отказ 422 (`unregistered_operation`), а тестовый провайдер
  принимает 0 соединений; `GET http://<authority>/…` в том же TLS-туннеле → 421 и
  0 соединений. Использовать `startGuardProxy`/`dialTest` из `helpers_test.go`
  и `testproxy_test.go`.
- `TestTLSRecordVersionStillIntercepted` (`internal/guard/target_e2e_test.go`):
  клиент через CONNECT шлёт TLS ClientHello, у которого байт версии записи
  заменён на `0x04` (обёртка над `net.Conn`, меняющая третий байт первой записи);
  проверить, что тестовый upstream не получил ни одного байта, пока прокси не
  выполнил свой TLS-перехват: либо рукопожатие идёт с сертификатом MITM CA и
  запрос проходит аддон (журнал/подсчёт провайдера), либо соединение закрыто.
  Сырой копии быть не должно. *(Это место — «риск фильтра»: тест строит
  нестандартный заголовок записи.)*
- `TestPublicRawTunnelClosed` (`proxy` или `cmd/llm-guard`): при `DenyRawTunnel`
  поток `SSH-2.0-test\r\n` через CONNECT закрывается, upstream получает 0 байт;
  без опции — копируется (существующий `TestTunnelKeepsOtherProtocols`).

**Документация.** `GUARD-PATCH.md` — раздел PX-1 (requestTarget, IsTls,
pinned transport, DenyRawTunnel). `docs/configuration.md` — публичный режим
закрывает не-HTTP/не-TLS туннели; при необходимости такие хосты — в
`intercept.bypass`. `MIGRATION.md` — пункты 1–2 из §2.

**Проверка.**
```bash
go test github.com/lqqyt2423/go-mitmproxy/proxy github.com/lqqyt2423/go-mitmproxy/internal/helper -count=1
go test -race github.com/lqqyt2423/go-mitmproxy/proxy -run 'TestRequestTarget|TestPinned|TestCanonicalAuthority|TestPlainHTTP|TestPublicRawTunnel' -count=1
(cd console && go test ./endpoints -count=1)
go test -race ./internal/guard -run 'TestAbsoluteWebSocket|TestTLSRecordVersion|TestTunnel|TestWebSocket' -count=1
go test ./cmd/llm-guard -run TestPublicMode -count=1
go vet ./... && (cd console && go vet ./endpoints)
```

**Приёмка.** Все тесты выше зелёные; `grep -n '"wss"\|"ws"' third_party/go-mitmproxy/proxy/*.go`
находит схемы WebSocket только в `target.go` и `websocket.go`.

**Риски.** Клиент, шлющий в туннеле absolute-form с не своей схемой, теперь
получает 421 — нормальные клиенты так не делают. SSH через публичный прокси
перестаёт работать (§5.1).

## Поток PX-2: Egress-политика без обходных путей

**Цель.** Когда задан `DialControl`, каждое upstream-соединение открывает сам
прокси к адресу, прошедшему проверку; адрес с зоной IPv6 никогда не публичный.

**ID.** [`SEC-PROXY-04`](../01-proxy-transport-access.md#sec-proxy-04),
[`SEC-PROXY-05`](../01-proxy-transport-access.md#sec-proxy-05).

**Не делаем:** `Options.DisableEnvProxy` (лишний флаг: правило выводится из
`DialControl`); проброс `DialControl` в `GetProxyConn` (бесполезен, §3);
проверку зоны в `DialControl` (§3).

**Владение.** fork `proxy/proxy.go` — только `NewProxy`, `getUpstreamProxyUrl`,
`getUpstreamConn`; `internal/helper/proxy.go`; `proxy/upstream_test.go` (новый);
новый пакет `console/egress/` (`egress.go`, `egress_test.go`);
`internal/access/proxy.go` — только `Public`, `nonPublic`, `DialControl`;
`internal/access/access_test.go`;
`docs/configuration.md` (публичный режим), `GUARD-PATCH.md`, `MIGRATION.md`.
Не трогать `Options` (PX-1 и PX-5 добавляют поля) и `ProxyFilter` (PX-5).

**Дизайн.**
1. `NewProxy`: `if opts.DialControl != nil && opts.Upstream != ""` → ошибка
   `"proxy: Upstream cannot be combined with DialControl: the upstream proxy resolves and dials the destination"`.
2. `getUpstreamProxyUrl`: порядок — `proxy.upstreamProxy` (явный программный
   выбор) → `Opts.Upstream` → если `Opts.DialControl != nil`, вернуть `nil, nil`
   (окружение не читается) → иначе `http.ProxyFromEnvironment`. Тот же метод
   обслуживает `a.client` через `realUpstreamProxy`, отдельной правки в
   `attacker.go` не нужно.
3. `helper.GetProxyConn(ctx, dialer *net.Dialer, proxyUrl, address, sslInsecure)`:
   `dialer` используется и для соединения с HTTP(S)-прокси, и как
   `forward`-диалер SOCKS5 (`proxy.SOCKS5("tcp", host, auth, dialer)`), чтобы у
   него были таймауты; `getUpstreamConn` передаёт `proxy.dialer()`.
4. Новый пакет `console/egress` (модуль `console`; единая классификация IP
   для корня, плагина и консоли, см. §2; консольный поток CO-6 его только
   переиспользует):
   ```go
   // Public reports whether addr is a globally routable unicast address. An
   // address scoped to an interface (IPv6 zone) never is.
   func Public(addr netip.Addr) bool
   // Control is a net.Dialer.Control hook: it refuses a destination, after
   // name resolution, that is not public unless allow covers it. Ports are
   // the caller's policy.
   func Control(allow []netip.Prefix) func(network, address string, c syscall.RawConn) error
   var ErrDestination = errors.New("destination is not allowed by egress policy")
   ```
   `Public`: `Unmap`; `Zone() != ""` → false; затем нынешние предикаты и список
   `nonPublic` из `internal/access/proxy.go` 1:1. `Control`: `netip.ParseAddrPort`,
   ошибка разбора → `ErrDestination`; адрес в `allow` → nil; иначе `Public`.
5. `internal/access`: удалить `Public` и `nonPublic`; `access.ErrDestination =
   egress.ErrDestination`; `DialControl(ports, allow)` проверяет порт и
   делегирует `egress.Control(allow)`. Других вызывающих `access.Public`, кроме
   `internal/config/acme.go` (его переводит PX-10), нет — проверить `grep`.

**Тесты.**
- `TestPublicMatrix` (`console/egress`), таблица из брифа CO-6 консольного
  плана: `127.0.0.1`, `10.1.2.3`, `172.16.0.1`, `192.168.1.1`, `169.254.169.254`,
  `100.64.0.1`, `::1`, `fe80::1`, `::ffff:127.0.0.1`, `64:ff9b::a00:1`, `fc00::1` →
  false; `8.8.8.8`, `2001:4860::8888` → true.
- `TestPublicRejectsZonedAddress` (`console/egress`): `fec0::1%eth0`,
  `64:ff9b::7f00:1%eth0`, `64:ff9b:1::1%lo`, `::7f00:1%eth0`, `100::1%eth0`,
  `2001::1%eth0`, `2002::1%eth0`, `2606:4700:4700::1111%eth0` → false; тот же
  `2606:4700:4700::1111` без зоны → true.
- `TestDialControlRejectsZonedAddress`: `DialControl([]int{443}, nil)("tcp", "[2606:4700:4700::1111%eth0]:443", nil)` → `ErrDestination`.
- `TestDialControlIgnoresEnvironmentProxy` (`proxy/upstream_test.go`, пакет `proxy`):
  `t.Setenv("HTTPS_PROXY", "http://127.0.0.1:1")`, `HTTP_PROXY`, `ALL_PROXY`; прокси
  с `DialControl`, считающим вызовы → `getUpstreamProxyUrl` даёт `nil`; без
  `DialControl` — URL из окружения.
- `TestNewProxyRejectsUpstreamWithDialControl`.
- `TestGetProxyConnUsesDialer`: HTTP-прокси на `httptest`-листенере; диалер с
  `Control`, считающим вызовы → счётчик 1.

**Документация.** `docs/configuration.md`: публичный режим не использует
`HTTPS_PROXY`/`HTTP_PROXY`/`ALL_PROXY`; локальный — как прежде. `GUARD-PATCH.md`,
`MIGRATION.md` (пункт 3 §2).

**Проверка.**
```bash
go test -race ./internal/access -count=1
(cd console && go test -race ./egress -count=1 && go vet ./egress)
go test -race github.com/lqqyt2423/go-mitmproxy/proxy -run 'TestDialControl|TestNewProxy|TestGetProxyConn' -count=1
go test github.com/lqqyt2423/go-mitmproxy/... -count=1
go test ./cmd/llm-guard -run TestPublicMode -count=1
```

**Приёмка.** Тесты зелёные; `grep -n ProxyFromEnvironment third_party/go-mitmproxy`
— единственный вызов под проверкой `DialControl == nil`.

## Поток PX-3: WebSocket-сессия: цель, паники, ошибки, память

**Цель.** Сессия WebSocket подключается к цели, которую видели аддоны;
паника в сессии не роняет процесс; клиент при неудаче получает честный статус;
рукопожатие ограничено по времени; сессия без релея не накапливает сообщения
и не читает кадр целиком.

**ID.**
- [`SEC-PROXY-07`](../01-proxy-transport-access.md#sec-proxy-07) — `handleWSS`;
- [`REL-PROXY-09`](../01-proxy-transport-access.md#rel-proxy-09);
- [`REL-PROXY-10`](../01-proxy-transport-access.md#rel-proxy-10);
- [`DOS-MITM-19`](../01-proxy-transport-access.md#dos-mitm-19) — пункт 3 (WebSocket).

**Не делаем:** ручное закрытие сокета/`resp.Body` после `Dial` (gorilla делает
это сам, §3); `Options.DisableWebSocketRecording`/`MaxWebSocketMessageBytes`
(запись сообщений удаляется целиком, кадры без релея копируются потоком).

**Владение.** fork `proxy/websocket.go`, `proxy/websocket_relay.go`,
`proxy/flow.go` (только `WebSocketData`/`WebSocketMessage`), fork `proxy/addon.go`
(только `WebSocketMessage` в интерфейсе, `BaseAddon`, `LogAddon`),
`proxy/websocket_session_test.go` и новый `proxy/websocket_test.go`;
`GUARD-PATCH.md`, `MIGRATION.md`. Только чтение: `internal/guard/websocket.go`,
`attacker.go`, `entry.go`.

**Дизайн.**
1. Удалить мёртвую `webSocketHandler.handle` и `connResponseWriter`, если после
   этого не используется.
2. `handleWSS` строит цель из `f.Request.URL` структурно, не мутируя `req.URL`:
   ```go
   target := *f.Request.URL
   switch target.Scheme {
   case "http": target.Scheme = "ws"
   case "https": target.Scheme = "wss"
   default: // requestTarget (PX-1) never lets another scheme through
       writeUpgradeFailure(res, http.StatusBadRequest, "unsupported_scheme"); return errUnsupportedScheme
   }
   target.User = nil
   dialReq := req.Clone(req.Context()); dialReq.URL = &target; dialReq.Host = target.Host
   ```
   `getUpstreamConn(ctx, dialReq)`; `serverConn.Address = helper.CanonicalAddr(&target)`.
   До PX-1 возможна схема `ws`/`wss`: поддержать её тем же `switch` (`ws`→`ws`,
   `wss`→`wss`) — после PX-1 ветки станут недостижимыми, удалять их не обязательно.
3. Рукопожатие: `websocket.Dialer{NetDialContext: …(pinned conn), HandshakeTimeout:
   wsHandshakeTimeout, TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12,
   InsecureSkipVerify: …}}`, вызов `dialer.DialContext(req.Context(), …)`;
   `const wsHandshakeTimeout = 30 * time.Second`.
4. Ошибка до `upgrader.Upgrade` (dial или рукопожатие) отвечает клиенту, а не
   отдаёт пустой 200:
   ```go
   // writeUpgradeFailure answers an upgrade the proxy could not open upstream.
   func writeUpgradeFailure(res http.ResponseWriter, status int, reason string)
   ```
   `Connection: close`, `Content-Type: application/json`, тело `{"reason":…}`.
   Статус: upstream ответил не-101 (`resp != nil`) → `502` с `reason
   "upstream_refused_upgrade"` и **без** копирования тела/заголовков upstream
   (статус upstream записать в лог); таймаут (`errors.Is(err, context.DeadlineExceeded)`
   или `net.Error.Timeout()`) → `504 "upstream_timeout"`; прочее → `502
   "upstream_unavailable"`. После `upgrader.Upgrade` ничего не писать (gorilla сам
   отвечает 400). Решение «502 вместо статуса upstream» — чтобы не транслировать
   тело провайдера мимо аддонов; если владелец хочет пропускать 401/403/429
   как есть — §5.4.
5. `pump`: второй `defer` после закрывающего (LIFO — выполнится первым):
   ```go
   defer func() {
       if r := recover(); r != nil {
           log.Errorf("websocket pump panic (from client %v): %v\n%s", fromClient, r, debug.Stack())
           err = &WebSocketClose{Code: websocket.CloseInternalServerErr, Reason: "internal_error", Client: fromClient}
       }
   }()
   ```
   В `serve`: `relay.End` вызывается в `defer` (гарантия даже при панике в
   `handleWSS`, которую поймает `net/http`), с итоговой ошибкой.
6. Сессия без релея: вместо `ReadMessage` + `addMessage` + `WebSocketMessage` —
   потоковое копирование кадра:
   ```go
   kind, r, err := from.NextReader()
   w, err := to.NextWriter(kind)
   _, err = io.Copy(w, r); err = w.Close()
   ```
   Память на сессию ограничена буферами, лимит размера сообщения не нужен.
   Удалить `WebSocketData.Messages`, `addMessage`, `WebSocketMessage` (тип и
   колбэк в `Addon`, `BaseAddon`, `LogAddon`). `Flow.WebSocket` и колбэки
   `WebSocketStart`/`WebSocketEnd` оставить (если `WebSocketData` пустеет —
   оставить пустую структуру как маркер сессии или заменить на `bool`; на
   усмотрение, без изменения `internal/guard`). Ветка с релеем не меняется
   (`SetReadLimit(relay.MaxMessageBytes())`, `ReadMessage`).

**Тесты** (пакет `proxy`; тестовый прокси через `Proxy.Serve` на `127.0.0.1`,
upstream — `httptest` с `gorilla/websocket`):
- `TestWebSocketRelayPanicClosesSession` — релей паникует в `Client`; затем в
  `Server`: процесс жив, клиент получает close 1011, `End` получает
  `*WebSocketClose{Code: 1011}`, следующая сессия через тот же прокси работает.
- `TestWebSocketUpstreamUnavailable` — upstream-порт закрыт: клиент получает
  HTTP 502 с `Connection: close`, не 200.
- `TestWebSocketUpstreamRefusesUpgrade` — upstream отвечает 401: клиент получает
  502 `upstream_refused_upgrade`, тело upstream не передано.
- `TestWebSocketHandshakeTimeout` — upstream принимает TCP и молчит; с
  уменьшенным таймаутом (сделать `wsHandshakeTimeout` переменной пакета для
  теста) клиент получает 504, горутина `handleWSS` завершается.
- `TestWebSocketTargetFromFlowURL` — аддон в `Requestheaders` меняет
  `f.Request.URL.Host` на второй upstream; соединение открывается ко второму.
- `TestWebSocketPassThroughStreamsFrames` — без релея 200 сообщений по 256 KiB
  проходят в обе стороны без изменений; сообщение 64 MiB проходит без
  `ReadLimit`-ошибки (проверка содержимого по хешу).
- Существующие guard-тесты зелёные: `TestWebSocketTransport`,
  `TestWebSocketHeaderVariants`, `TestWebSocketAbsoluteFormRelayed`,
  `TestWebSocketOversizedMessageJournaled`.

**Документация.** `GUARD-PATCH.md` — раздел PX-3; `MIGRATION.md` (для
пользователей форка: удалены `WebSocketMessage` и `WebSocketData.Messages`).

**Проверка.**
```bash
go test -race github.com/lqqyt2423/go-mitmproxy/proxy -run 'TestWebSocket|TestSession|TestCloseStopsAttacker' -count=1
go test -race ./internal/guard -run 'TestWebSocket' -count=1
go vet ./...
```

**Приёмка.** Тесты зелёные; `grep -n 'ReadMessage' third_party/go-mitmproxy/proxy/websocket.go`
— только ветка релея.

## Поток PX-4: Перехваченный TLS и keep-alive к прокси

**Цель.** Запрос по plain HTTP-прокси уходит строго к своему хосту; upstream TLS
не ниже 1.2 и с набором шифров Go; одно имя TLS на туннель.

**ID.** [`SEC-PROXY-06`](../01-proxy-transport-access.md#sec-proxy-06),
[`SEC-PROXY-08`](../01-proxy-transport-access.md#sec-proxy-08).

**Зависит от** PX-1 (тот же `attacker.go`). Начинать от ветки с PX-1.

**Владение.** fork `attacker.go`: `attack` (только выбор клиента, строки
`useSeparateClient`…`ServerConn.client.Do`), `initHttpDialFn` (проверка адреса в
`DialContext`), `connectTLSName`, `tls.Config` в `serverTlsHandshake`,
`GetConfigForClient` в `httpsTlsDial` и `httpsLazyAttack`; `tls_name_test.go`;
новый `attacker_test.go`; `GUARD-PATCH.md`, `MIGRATION.md`.

**Дизайн.**
1. `attack`: после вычисления `useSeparateClient` добавить
   ```go
   // A plain proxy connection carries requests to any host: its pinned
   // upstream serves only the address it was dialed for.
   if !useSeparateClient && f.ConnContext.ServerConn != nil &&
       !strings.EqualFold(f.ConnContext.ServerConn.Address, helper.CanonicalAddr(f.Request.URL)) {
       useSeparateClient = true
   }
   ```
   `a.client` открывает соединение через `proxy.dialer()` (с `DialControl`).
   `ServerConn` не закрывать (закрытие оборвёт клиентский keep-alive через
   `wrapServerConn.Close`). Внутри туннеля адрес всегда совпадает (PX-1
   гарантирует авторитет), ветка не срабатывает. В `initHttpDialFn` дополнительно
   `DialContext` возвращает `errPinnedTransport` (из PX-1), если `addr` не равен
   адресу, для которого открыт `cw`.
2. Имя TLS:
   ```go
   // connectTLSName is the one TLS name of a tunnel: the CONNECT host. A
   // ClientHello may omit SNI (IP literals) but may not name another host.
   func connectTLSName(authority, sni string) (string, error)
   ```
   Сравнение без регистра и финальной точки; пустой SNI → хост CONNECT. Ошибка
   возвращается из `GetConfigForClient` (в `httpsTlsDial` — до запуска
   `serverTlsHandshake`: проверить сразу после `<-clientHelloChan`, закрыть
   соединения и выйти) и из `serverTlsHandshake`.
3. `serverTlsHandshake`: не копировать `CipherSuites`; `MinVersion:
   tls.VersionTLS12`; версии клиента ниже 1.2 игнорировать при вычислении
   min/max (если не осталось ни одной — оставить `MinVersion: TLS12`, `MaxVersion`
   не задавать). Downstream `tls.Config` в `GetConfigForClient` — тоже
   `MinVersion: tls.VersionTLS12`.

**Тесты.**
- `TestPlainProxyKeepAliveDeliversToEachHost` (`attacker_test.go`): два
  `httptest.Server` A и B; одно TCP-соединение к прокси шлёт `GET http://A/1`,
  `GET http://B/2`, `GET http://A/3`; A получил ровно `/1`, `/3`, B — `/2`.
- `TestConnectTLSName` (расширить): регистр, финальная точка, пустой SNI для
  `127.0.0.1:443`/`[::1]:443`, ошибка для `a.example:443` + SNI `b.example` и
  `127.0.0.1:443` + SNI `api.example`.
- `TestTunnelSNIMustMatchAuthority`: CONNECT `a.test:443`, ClientHello с
  `ServerName: "b.test"` → рукопожатие с клиентом завершается ошибкой, upstream
  `httptest.NewTLSServer` не видит ни одного рукопожатия.
- `TestUpstreamTLSAtLeast12`: upstream с `MaxVersion: tls.VersionTLS11` →
  соединение не устанавливается; upstream 1.2/1.3 и клиент, предлагающий
  1.0–1.3, → согласовано ≥ 1.2.

**Документация.** `GUARD-PATCH.md` — раздел PX-4 (заменяет по смыслу абзац о
SNI: старый абзац не переписывать, а в своём разделе указать, что SNI теперь
обязан совпасть с CONNECT). `MIGRATION.md` — пункт 4 §2.

**Проверка.**
```bash
go test -race github.com/lqqyt2423/go-mitmproxy/proxy -run 'TestPlainProxyKeepAlive|TestConnectTLSName|TestTunnelSNI|TestUpstreamTLS' -count=1
go test -race ./internal/guard -run 'TestTunnel|TestProvider' -count=1
```

**Риски.** Клиенты, делающие CONNECT на IP с SNI-именем, получат отказ. В
`internal/guard` такой сценарий и так отклоняется по `Host` (421).

## Поток PX-5: Таймауты соединений, обрыв потока, HTTP/2 при остановке

**Цель.** Ни одно соединение не держится бесконечно без запроса; поток, который
движок не может доставить, не заканчивается для клиента чистым EOF; `Close` и
`Shutdown` останавливают и HTTP/2-соединения.

**ID.**
- [`DOS-PROXY-12`](../01-proxy-transport-access.md#dos-proxy-12) — прокси и
  `ProxyFilter` (консоль — в PX-9; лимит `proxyPassword` не делаем, §3);
- [`REL-PROXY-13`](../01-proxy-transport-access.md#rel-proxy-13) (правка
  `attacker.go:723-727` не нужна, §3);
- [`LOW-PROXY-21`](../01-proxy-transport-access.md#low-proxy-21) — пункт 4.

**Зависит от** PX-1, PX-2, PX-4 (те же файлы).

**Владение.** fork `proxy.go` (`Options`, `NewProxy` — умолчания, `Close`,
`Shutdown`), `entry.go` (`newEntry`, `httpsDialFirstAttack`, `httpsDialLazyAttack`),
`attacker.go` (`newAttacker`, `serveConn`, `httpsTlsDial`/`httpsLazyAttack` —
только контекст рукопожатия, `attack` — `reply` и `recover`), `tunnel.go`
(`serveTunnel` — сброс дедлайна); `internal/access/proxy.go` (`ProxyFilter`);
`internal/guard/stream.go` (`streamResponse`, ветка `start.Fault`);
тесты: fork `proxy/timeouts_test.go` (новый), `internal/access/access_test.go`,
`internal/guard/stream_test.go`; `GUARD-PATCH.md`.

**Дизайн.**
1. `Options`: `IdleTimeout`, `HandshakeTimeout time.Duration`. В `NewProxy`
   умолчания при нуле: `ReadHeaderTimeout = 30s`, `IdleTimeout = 2m`,
   `HandshakeTimeout = 30s` (llm-guard не задаёт их сам, кроме уже существующего
   `ReadHeaderTimeout = 10s` в публичном режиме). `IdleTimeout` действует только
   между запросами: длинные SSE и WebSocket не обрываются.
2. `entry.server` и `attacker.server`: `ReadHeaderTimeout`, `IdleTimeout` из
   `Options`.
3. После `Hijack` в `httpsDialFirstAttack`/`httpsDialLazyAttack`:
   `cconn.SetReadDeadline(time.Now().Add(HandshakeTimeout))` до `Peek(3)`;
   `httpsTlsDial`/`httpsLazyAttack` получают `ctx, cancel :=
   context.WithTimeout(ctx, HandshakeTimeout)` для обоих `HandshakeContext`;
   дедлайн снимается (`SetReadDeadline(time.Time{})`) перед передачей
   соединения в `serveConn`/`attacker.listener.accept`/`transfer` (в
   `serveTunnel` — после `plainHTTP`).
4. `ProxyFilter`: на `407`, `405`, `403` — `w.Header().Set("Connection", "close")`.
5. `REL-PROXY-13`, старт: в `streamResponse` при `start.Fault != nil` —
   `closeFn()` (если есть), `a.abort(f, fl, start.Fault.Code)`, `return nil`
   (клиент получает 502 `{"reason":…}` от `reply(f.Response, nil)`).
6. `REL-PROXY-13`, середина потока: в `reply` ошибка копирования `body` или
   `BodyReader` после `WriteHeader` → `panic(http.ErrAbortHandler)`; `recover` в
   `attack` перебрасывает `http.ErrAbortHandler` (`if err == http.ErrAbortHandler
   { panic(err) }`). Порядок `defer` в `attack` сохраняет вызов `FlowFinished` с
   `complete == false` до обрыва. Ошибка записи в клиента (клиент ушёл) — тоже
   обрыв, это безопасно.
7. HTTP/2: в `attacker` — `h2Conns map[*tls.Conn]struct{}`, `h2Closed bool`,
   `h2Mu`, `h2WG sync.WaitGroup`. `serveConn` регистрирует соединение (отказ,
   если `h2Closed`), горутина `ServeConn` снимает регистрацию в `defer`.
   `closeH2()` закрывает все; `shutdownH2(ctx)` — ждёт `h2WG` до `ctx.Done()`,
   затем закрывает оставшиеся. `Proxy.Close` и `Proxy.Shutdown` вызывают их.
   (Через `http2.ConfigureServer` не выйдет: `attackerConn` не `*tls.Conn`, и
   `net/http` не применит `TLSNextProto`.)

**Тесты.**
- `TestConnectHandshakeTimeout` (fork): CONNECT, один байт `0x16`, тишина; при
  `HandshakeTimeout: 100ms` соединение закрыто ≤ 1 с.
- `TestAttackerIdleTimeout` (fork): внутри plain-туннеля после ответа соединение
  простаивает; при `IdleTimeout: 100ms` закрыто.
- `TestProxyFilterClosesRefused` (`internal/access`): ответы 407/405/403 несут
  `Connection: close`.
- `TestReplyAbortsOnStreamError` (fork, HTTP/1.1): тело-ридер возвращает ошибку
  после первого куска; клиент `io.ReadAll` получает ошибку (`io.ErrUnexpectedEOF`),
  не `nil`.
- `TestStreamStartFaultReturns502` (`internal/guard/stream_test.go`): отказ
  `StartStream` → статус 502 и JSON с причиной (как у буферного `a.abort`);
  журнал фиксирует причину отказа, клиент не получает ни байта потока.
- `TestStreamAbortBreaksTransport` (`internal/guard`, e2e через прокси):
  `Abort` после первого события → клиент получает транспортную ошибку.
- `TestCloseStopsHTTP2` (fork): активное h2-соединение в туннеле закрывается
  `Close`; `Shutdown(ctx)` возвращается, горутина `ServeConn` завершена.
- Существующие `TestCopyStopsOnFlushError`, `TestCloseStopsAttacker` зелёные.

**Проверка.**
```bash
go test -race github.com/lqqyt2423/go-mitmproxy/proxy -count=1
go test -race ./internal/access -count=1
go test -race ./internal/guard -run 'TestStream|TestProvider|TestTunnel|TestWebSocket' -count=1
go test ./cmd/llm-guard -count=1
```

**Риски.** Умолчание `IdleTimeout = 2m` закрывает простаивающие keep-alive
соединения клиентов — клиенты переподключаются сами. Обрыв вместо чистого EOF
меняет поведение для клиентов, которые раньше «молча» получали обрезанный ответ, —
это и есть цель.

## Поток PX-6: Удаление неиспользуемых записей форка

**Цель.** Убрать из форка код, который llm-guard не использует и который хранит
трафик в памяти или пишет файлы с широкими правами.

**ID.** [`DOS-MITM-19`](../01-proxy-transport-access.md#dos-mitm-19) — пункты 1–2;
[`LOW-PROXY-21`](../01-proxy-transport-access.md#low-proxy-21) — пункт 3.

**Зависит от** PX-3 (`flow.go`, fork `addon.go`) и PX-5 (`attacker.go`, `proxy.go`).

**Владение.** Удалить: fork `proxy/sse.go`, `proxy/flowencoding.go`,
`proxy/instance_logger.go`, `proxy/instance_log_addon.go`. Править: `flow.go`
(`SSEEvent`, `SSEData`, `Flow.SSE`), fork `addon.go` (`SSEStart`, `SSEMessage`,
`SSEEnd` в интерфейсе, `BaseAddon`, `LogAddon`), `attacker.go` (блок `isSSE` в
`attack`: оставить только `f.Stream = true` для `text/event-stream`),
`proxy.go` (`DisableSSERecording`, `LogFilePath`), `internal/helper/tls.go`
(`0o600`), `cmd/llm-guard/main.go` (убрать `DisableSSERecording: true`),
`GUARD-PATCH.md` (абзац «DisableSSERecording…» не переписывать — в своём
разделе указать, что опция удалена вместе с рекордером), `MIGRATION.md`.

**Дизайн.** Перед удалением `grep -rn` по корню и `third_party`, что символы не
используются вне удаляемых файлов (по состоянию на `9c44083` — не используются:
`DecodedBody`, `ReplaceToDecodedBody`, `IsTextContentType`, `newSSEReader`,
`InstanceLogger`). Если удаление делает зависимости форка (`brotli`, `zstd`)
лишними, выполнить `GOFLAGS=-mod=mod GOPROXY=off go mod tidy` в
`third_party/go-mitmproxy`; если без сети не выходит — оставить `go.mod` как есть
и отметить в отчёте. Корневой `go.mod` не трогать (guard сам использует
`brotli`/`zstd`).

**Тесты.** Новые не нужны (удаление); `SSLKEYLOGFILE`: `TestKeyLogFileOwnerOnly`
(`internal/helper`) — при `umask 022` файл создаётся `0600` (через
`t.Setenv("SSLKEYLOGFILE", …)`; учесть, что `GetTlsKeyLogWriter` кэширует
writer через `sync.Once` — тест должен вызывать внутреннюю функцию открытия или
пакет должен дать её вынести).

**Проверка.**
```bash
go build ./... && go vet ./...
go test github.com/lqqyt2423/go-mitmproxy/... -count=1
go test -race ./internal/guard -run 'TestStream|TestProvider|TestWebSocket' -count=1
go test ./cmd/llm-guard -count=1
```

**Приёмка.** `grep -rn 'SSE\|DecodedBody\|InstanceLog' third_party/go-mitmproxy/proxy`
находит только `text/event-stream` в `attack`.

## Поток PX-7: Content-Encoding и наблюдаемость guard

**Цель.** Один разбор `Content-Encoding` для всего guard (регистр, списки,
несколько заголовков, raw deflate в потоке); потоковость эндпоинта — в реестре;
журнал WebSocket-сессий правдив.

**ID.** [`REL-PROXY-14`](../01-proxy-transport-access.md#rel-proxy-14),
[`LOW-GUARD-22`](../01-proxy-transport-access.md#low-guard-22),
[`LOW-CON-16`](../03-console-storage-ui.md) п.1 — требование консольного плана
(`docs/audit/plan/03-console.md` §2 п.1), т.к. `console/endpoints` принадлежит этому плану.

**Зависит от** PX-5 (`internal/guard/stream.go`).

**Владение.** `internal/guard/encoding.go`, `stream.go` (декодирование в
`streamResponse`), `addon.go` (все места с `Content-Encoding`; признак потока;
исход `finish` для апгрейда), `internal/guard/websocket.go` (`refused`);
`console/endpoints/catalog.go` (`Entry`, `Compatible`, `Forwardable`), `console/endpoints/builtin.yaml`, `console/endpoints/catalog_test.go`;
тесты `internal/guard/encoding_test.go` (новый), `stream_test.go`,
`websocket_*_test.go`; `docs/configuration.md` (поле `stream` в реестре).

**Дизайн.**
1. `encoding.go`:
   ```go
   // codings is the content coding stack of a message, in the order applied,
   // from every Content-Encoding field: names without case, x-gzip as gzip,
   // identity and empty members dropped. Unknown names fail.
   func codings(h http.Header) ([]string, error)
   const maxCodings = 3 // more layers fail as unknown
   func decode(body []byte, cs []string, limit int64) ([]byte, error) // снимает слои с конца; limit на каждом слое
   func encode(body []byte, cs []string) ([]byte, error)              // накладывает слои по порядку
   func setCodings(h http.Header, cs []string)                        // Set "a, b" или Del
   func decoder(c string, r io.Reader) (io.ReadCloser, error)          // deflate: zlib, при ошибке заголовка — raw flate по prefixReader
   ```
   Fallback raw-deflate живёт в `decoder` (одно место для буферного и потокового
   пути): прочитанный префикс склеивается с остатком через `io.MultiReader`.
2. `addon.go` и `stream.go`: заменить `Header.Get("Content-Encoding")` и
   сравнения с `"identity"` на `codings(...)`/`len(cs) == 0`; при перекодировании —
   `setCodings`. `streamResponse` снимает весь стек (закрывая декодеры в
   обратном порядке), при ошибке — как сейчас `degrade("unsupported_stream_encoding")`
   с неизменённым заголовком.
3. Потоковость в реестре: `endpoints.Entry.Stream bool \`yaml:"stream,omitempty"\``
   и то же поле в `Compatible` (копируется в `Entry`, возвращаемый `Compatible()`).
   В `builtin.yaml` пометить `stream: true` все `*:streamGenerateContent` и
   `*:streamRawPredict` (включая `compatible-*-stream`). В `addon.go`
   `streaming := meta.Stream || fl.endpoint.Stream`; суффикс в Go удалить.
4. `Requestheaders`, апгрейд без сессии: исход по факту —
   `f.Response != nil` → `DeliveryRejected` со `StatusCode`; иначе (пропущен
   политикой `pass`/`allow`) → `DeliverySucceeded`. Одна функция-хелпер,
   используемая в обоих местах (`addon.go:204`, `:216`).
5. `socket.refused`: если у потока нет exchange (`fl.exchange == nil`) и включён
   `CaptureOriginals`, записать `fl.original = data` — в одном месте вместо
   разрозненных присваиваний (убрать присваивание в `Client`).
6. `WebSocket.Forwardable` (`console/endpoints/catalog.go:162-163`): сейчас
   `_, err := d.Token(); return err == nil && !d.More()` пропускает кадры с
   лишней `}` или `]`, потому что `More()` ложен перед закрывающей скобкой.
   Заменить на: прочитать закрывающую `}` (ошибка → false), затем
   `_, err = d.Token(); return err == io.EOF` — после объекта во входе не должно
   быть ничего, кроме пробелов.

**Тесты.**
- `TestCodings` — `GZIP`, `x-gzip`, `Identity`, `identity, GZIP`, два заголовка
  `identity` + `br`, 4 слоя → ошибка, `compress` → ошибка.
- `TestDecodeEncodeStack` — `gzip, br`; `deflate` в zlib и raw-виде.
- `TestStreamResponseCodings` — SSE с `Content-Encoding: GZIP` и raw deflate
  `DEFLATE` восстанавливает маркеры.
- `TestRequestUppercaseGzipMasked` — POST с `Content-Encoding: GZIP` маскируется,
  а не отклоняется.
- `TestVertexStreamRawPredictStreaming` — `…:streamRawPredict` без `"stream": true`
  открывает exchange со `Streaming: true` (поток SSE восстанавливается, а не
  `unsupported_stream`).
- `TestWebSocketForwardable` (`console/endpoints/catalog_test.go`): добавить
  строки `{"type":"response.interrupt"}}` и `{"type":"response.interrupt"}]` → false
  (сейчас true); существующие строки не меняются.
- `TestCatalogStreamFlag` (`console/endpoints`) — `stream: true` читается из YAML,
  у встроенных `gemini-stream`, `vertex-claude-stream` оно выставлено.
- `TestWebSocketPassedUpgradeDelivery` — при `on_unsupported: pass` журнал
  апгрейда на неподдерживаемый путь: `passed` + `DeliverySucceeded`; при `block` —
  `DeliveryRejected`, 422.
- `TestWebSocketEarlyRefusalKeepsOriginal` — `missing_parent` и
  `websocket_overlapping_message` при `store_originals: true` → в записи журнала
  `OriginalRequest.Available == true`, без токенов MCP.

**Документация.** `docs/configuration.md`: поле `stream` записи `endpoints.d/`,
регистр и списки `Content-Encoding`. `MIGRATION.md` — пункт 7 §2.

**Проверка.**
```bash
go test -race ./internal/guard -count=1
(cd console && go test ./endpoints -count=1)
go vet ./... && (cd console && go vet ./endpoints)
```

**Производительность.** Разбор заголовка — константная работа на запрос, движок
не затрагивается; замер не нужен.

## Поток PX-8: MITM CA форка

**Цель.** Серийные номера уникальны и случайны; ключ CA создаётся `0600`
атомарно; кэш не отдаёт истекающий leaf.

**ID.** [`SEC-MITM-18`](../01-proxy-transport-access.md#sec-mitm-18).

**Владение.** `third_party/go-mitmproxy/cert/self_sign_ca.go`,
`cert/self_sign_ca_test.go` (новый), `GUARD-PATCH.md`.

**Дизайн.** Принять исправление аудита с уточнениями:
`randomSerial()` (128 бит, `crypto/rand`, > 0) в `createCert` и `DummyCert`;
`getStorePath` — `os.MkdirAll(path, 0o700)`; `save` — `os.CreateTemp` в каталоге
CA (`0600`), запись, `Sync`, `Close`, `Rename`, удаление временного файла при
ошибке; `saveCert` — публичные файлы `0o644` тем же способом; в `DummyCert`
заполнять `cert.Leaf` и не ставить `NotAfter` позже `RootCert.NotAfter`; в
`GetCert` при попадании в кэш пересоздавать leaf, если до `Leaf.NotAfter`
меньше `leafRenewMargin = 24 * time.Hour`. Права существующего `mitmproxy-ca.pem`
при загрузке не проверять (llm-guard проверяет каталог).

**Тесты.** `TestSelfSignCAFileModes` (каталог `0700`, `mitmproxy-ca.pem` `0600`
при `syscall.Umask(0o022)` в тесте), `TestDummyCertSerials` (200 параллельных
вызовов — 200 разных положительных серийников, `BitLen() > 64`),
`TestGetCertRenewsExpiringLeaf` (в кэше leaf с `NotAfter = now+1h` → новый),
`TestLeafNotAfterWithinRoot`.

**Проверка.** `go test -race github.com/lqqyt2423/go-mitmproxy/cert -count=1`.

## Поток PX-9: CLI: ключи, каталоги, завершение работы

**Цель.** Все ключи процесса попарно различны; каталог истории — только
владельца; процесс при остановке дожидается запросов и фоновых задач до
закрытия хранилищ; мелочи `/ca.pem` и listener.

**ID.**
- [`SEC-CLI-15`](../01-proxy-transport-access.md#sec-cli-15) — только каталог;
- [`SEC-CLI-16`](../01-proxy-transport-access.md#sec-cli-16);
- [`REL-CLI-17`](../01-proxy-transport-access.md#rel-cli-17);
- [`LOW-PROXY-21`](../01-proxy-transport-access.md#low-proxy-21) — пункты 1–2;
- [`DOS-PROXY-12`](../01-proxy-transport-access.md#dos-proxy-12) — консоль
  (`viewer`: `IdleTimeout`, `MaxHeaderBytes`).

**Зависит от** PX-10 (`internal/securefs`). Конфликты в `cmd/llm-guard/main.go`
с PX-1 (строка `DenyRawTunnel`) и PX-6 (`DisableSSERecording`) — построчные,
решаются при слиянии.

**Владение.** `cmd/llm-guard/main.go`, `history.go`, `public.go`, `console.go`,
`cmd/llm-guard/*_test.go`; `internal/guard/credentials_e2e_test.go`,
`internal/guard/testproxy_test.go`; `docs/configuration.md` (state.path, ключи),
`docs/running.md` (остановка), `MIGRATION.md`.

**Дизайн.**
1. Единый реестр секретов процесса:
   ```go
   // secret is a key the process holds, by the variable that names it.
   type secret struct { name string; key access.Key }
   // distinctSecrets fails when two keys hold the same bytes, naming the
   // variables only.
   func distinctSecrets(s []secret) error
   ```
   `run()` собирает: `LLM_GUARD_PROJECT_KEY` (если задан), `LLM_GUARD_PROXY_KEY`,
   `LLM_GUARD_ADMIN_KEY` (публичный режим или локальный из окружения),
   `LLM_GUARD_HISTORY_KEY`, `LLM_GUARD_HISTORY_INDEX_KEY`, каждый
   `LLM_GUARD_HISTORY_KEY_PREVIOUS`. Проверка — до открытия журнала, истории и
   листенеров. Попарные проверки внутри `loadPublic`/`loadHistoryKeys` удалить
   (одно место вместо трёх); для этого `loadHistoryKeys` и `loadPublic` отдают
   ключи наружу, а `consoleKey` получает уже прочитанный ключ из окружения.
   `projectBytes` (32 нуля вместо отсутствующего ключа) удалить. Ключ консоли,
   выведенный из ключа проекта, в реестр не входит (он — производная).
2. Каталоги владельца — через `securefs.OwnerDir(path)` (PX-10): `cfg.CADir`
   (заменить ручную проверку `main.go:75-84`) и `filepath.Dir(state.path)`.
   `consoleKey` пишет файл через `securefs.WriteFile`.
3. Завершение работы:
   - фоновые задачи (`detector.Run`, `RunSources`, `history.run`, `RunExpiry`,
     `acme.Run`, `Watch`, цикл SIGHUP) запускаются одним `spawn` поверх
     `sync.WaitGroup`;
   - по сигналу или ошибке любого сервера: `shutdown()` — `viewer.Shutdown` и
     `p.Shutdown` параллельно с общим `context.WithTimeout(…, 15*time.Second)`, при
     ошибке — `Close`; дождаться возврата обоих `Serve`; затем `stop()` и
     `bg.Wait()`; затем `defer`-закрытия хранилищ в нынешнем порядке.
   - `15s` укладывается в `TimeoutStopSec=20` из `run-public.sh`.
4. `viewer`: `IdleTimeout: 2 * time.Minute`, `MaxHeaderBytes: 64 << 10`.
5. `/ca.pem`: `X-Content-Type-Options: nosniff` и
   `Strict-Transport-Security: max-age=31536000` (обработчик есть только в
   публичном HTTPS-режиме).
6. Листенер консоли: вызывать `consoleKey` до `net.Listen`.
7. Тестовая гонка: `serveTestProxy`/`startGuardProxy` возвращают (или регистрируют)
   функцию `shutdown`, вызывающую `p.Shutdown(ctx)`; в
   `TestProviderCredentialsReachProviderNotJournal` вызвать её до `w.Close()`.
   Без `time.Sleep`.

**Тесты.**
- `TestDistinctSecrets` — матрица всех пар из шести переменных (одни и те же 32
  байта в hex и base64) → ошибка с двумя именами и без значения ключа; разные
  ключи → nil; отсутствующий ключ проекта не участвует.
- `TestLocalAdminKeyMustDiffer` — локальный режим, `LLM_GUARD_ADMIN_KEY` равен
  ключу проекта или истории → отказ запуска.
- `TestHistoryDirOwnerOnly` — существующий каталог `0755` → ошибка; `0700` → ок.
- `TestCADownloadHeaders`.
- `TestConsoleKeyErrorReleasesListener` — некорректный `LLM_GUARD_ADMIN_KEY`:
  `run` возвращает ошибку, порт `admin.listen` сразу свободен (`net.Listen` на нём успешен).
- `TestRunDrainsInFlightRequest` — `run` в горутине с конфигом на `127.0.0.1:0`
  (или через выделенный хелпер вокруг части `run`, если запуск целиком в тесте
  тяжёл): медленный ответ провайдера 300 мс, `SIGTERM` самому процессу заменить
  отменой контекста (вынести `signal.NotifyContext` в параметр); клиент получает
  полный ответ, журнал содержит запись.
- `go test -race -count=50 -run TestProviderCredentialsReachProviderNotJournal ./internal/guard` — 50/50.

**Документация.** `docs/configuration.md`: каталог `state.path` — `0700`; все
ключи различны. `MIGRATION.md` — пункт 6 §2.

**Проверка.**
```bash
go test -race ./cmd/llm-guard -count=1
go test -race -count=50 -run TestProviderCredentialsReachProviderNotJournal ./internal/guard
go vet ./cmd/llm-guard ./internal/guard
```

**Риски.** Развёртывания, где ключ прокси совпадал с ключом истории, или с
каталогом истории `0755`, перестанут стартовать с понятной ошибкой — это
намеренно.

## Поток PX-10: ACME и общие файловые примитивы

**Цель.** Кэш ACME не выходит из `cache_dir`; IP проверяется тем же предикатом,
что egress; секретные файлы пишутся атомарно с `fsync`.

**ID.** [`SEC-ACME-20`](../01-proxy-transport-access.md#sec-acme-20), кроме
пустой цепочки (§3).

**Владение.** `internal/securefs/securefs.go` + тест (новый пакет),
`internal/config/acme.go` + тест, `internal/acmeip/manager.go` + `manager_test.go`.

**Дизайн.**
1. Пакет `internal/securefs` (для PX-9 и этого потока):
   ```go
   // OwnerDir creates dir with mode 0700 when missing and fails unless it is
   // a directory that only its owner can access.
   func OwnerDir(dir string) error
   // WriteFile replaces name with data atomically: a 0600 temporary file in the
   // same directory, fsync, rename, fsync of the directory.
   func WriteFile(name string, data []byte) error
   ```
2. `validateACMEIP`: `netip.ParseAddr(a.IP)` + `egress.Public(addr)` из
   `console/egress` (создаёт PX-2; поток PX-10 начинать от ветки с PX-2).
   `directory`: схема `https`, `u.User == nil`, `u.Hostname()` непустой, не `.`/`..`,
   без `/` и `\` в `u.Host`.
3. `acmeip.New`: та же проверка хоста (защита при вызове в обход `config.Read`),
   каталоги — через `securefs.OwnerDir`; `writeFile` заменить на
   `securefs.WriteFile`.

**Тесты.** `TestOwnerDir` (новый `0700`, существующий `0755` → ошибка, файл →
ошибка), `TestWriteFileAtomic` (режим `0600`, нет временных файлов после успеха
и после ошибки rename), `TestValidateACMEIPRejects` (`100.64.0.1`,
`255.255.255.255`, `fec0::1`, `https://../d`, `https://./d`,
`https://u@acme.test/d`; `https://127.0.0.1:14000/dir` допустим),
`TestNewRejectsDirectoryHost`.

**Проверка.**
```bash
go test -race ./internal/securefs ./internal/config ./internal/acmeip -count=1
```

## Поток PX-11: Скрипты и публичный пример конфигурации

**Цель.** Генерация `config.yaml` в `run-public.sh` принимает только проверенные
значения; ключ консоли не попадает в argv; скрипты не принимают ревизию как
опцию git; `port_busy` точен; системные утилиты находятся; публичный профиль
блокирует учётные данные провайдера в телах.

**ID.** [`SEC-SCRIPT-11`](../01-proxy-transport-access.md#sec-script-11) (без
пункта про `sed -i`, §3), [`LOW-SCRIPT-23`](../01-proxy-transport-access.md#low-script-23).

**Владение.** `scripts/run-public.sh`, `scripts/check-engine-module.sh`,
`scripts/bench-masking.sh`, `config.public.example.yaml`,
`internal/config/examples_test.go` (новый); `docs/running.md` (если меняется
вывод `banner`).

**Дизайн.**
1. `run-public.sh`, функции проверки (без Python):
   - `valid_ip`: IPv4 по октетам (`10#` для ведущих нулей) или IPv6 из
     `[0-9A-Fa-f:.]`, с `:`, без зоны; публичность проверит `config.Read` (PX-10).
   - `valid_listen`: `host:port` или `[ipv6]:port`, хост пуст, IPv4, IPv6 или
     `localhost`; порт 1–65535.
   - `valid_email`: пусто или `^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,63}$`,
     ≤ 254.
   - `RUN_DIR` без `\n`, `\r`, `'`.
   Проверять до записи `config.yaml` и unit. В шаблоне: `ip: '$ip'`; добавить
   `provider_credentials: block`.
2. Ключ без argv: `cert_status` —
   `printf 'header = "Authorization: Bearer %s"\n' "$LLM_GUARD_ADMIN_KEY" | curl -fsS --max-time 10 -K - "https://$ip/api/v1/status"`.
   В `banner` строка проверки печатает команду с именем переменной, а не со
   значением ключа:
   `printf 'header = "Authorization: Bearer %s"\n' "$LLM_GUARD_ADMIN_KEY" | curl -K - https://<ip>/api/v1/status`
   (в выводе — буквально `$LLM_GUARD_ADMIN_KEY`, после `source $run_dir/env`).
3. `(umask 077; …)` вокруг всех операций с `$run_dir/env` и `chmod 600` в конце.
4. `export PATH="$PATH:/usr/sbin:/sbin"` после `LC_ALL`;
   `port_busy() { [[ $1 =~ ^[0-9]+$ ]] || return 1; ss -H -ltn "sport = :$1" | grep -q .; }`;
   порог непривилегированных портов читать из
   `/proc/sys/net/ipv4/ip_unprivileged_port_start` (по умолчанию 1024).
5. `check-engine-module.sh` и `bench-masking.sh`: отказ для аргумента,
   начинающегося с `-`; `git rev-parse --verify --end-of-options "$rev^{commit}"`;
   дальше использовать SHA.
6. `config.public.example.yaml`: `provider_credentials: block` после
   `on_unsupported`.

**Тесты.**
- `TestPublicExampleBlocksProviderCredentials` (`internal/config/examples_test.go`):
  `config.Read` на `config.public.example.yaml` → `ProviderCredentials == "block"`
  (переменные окружения, если пример их требует, — через `t.Setenv`).
- Скрипты: `bash -n` для трёх файлов; `shellcheck` — если установлен (на машине
  планировщика его нет: тогда отметить в отчёте). Функции проверки и `port_busy`
  проверяются без сети командой `run-public.sh selftest`: она гоняет таблицу
  входов через `valid_ip`/`valid_listen`/`valid_email` и `port_busy` (с
  подставным `ss` в `PATH`, печатающим строки `[2001:db8::443]:22` и
  `0.0.0.0:443`) и не трогает сеть и systemd. Таблица: корректные IPv4/IPv6, IP с
  переводом строки, `ACME_EMAIL` с `'` и `\n`, `PROXY_LISTEN` с `'`.
- `scripts/check-engine-module.sh --bogus` и `scripts/bench-masking.sh --bogus`
  завершаются ошибкой проверки до любого `git archive`/`git worktree`.
- Проверка `cert_status` без сети: подставной `curl` в `PATH` (скрипт, пишущий
  `$@` в файл) и `ip` на `127.0.0.1`; в записанных аргументах нет ключа.

**Проверка.**
```bash
bash -n scripts/run-public.sh scripts/check-engine-module.sh scripts/bench-masking.sh
command -v shellcheck && shellcheck scripts/run-public.sh scripts/check-engine-module.sh scripts/bench-masking.sh
scripts/run-public.sh selftest
go test ./internal/config -run TestPublicExample -count=1
```

## §5 Вопросы

1. **Сырые туннели в публичном режиме (PX-1, блокирует только пункт 5 дизайна
   PX-1).** Рекомендация — закрывать поток, который не TLS и не HTTP
   (`DenyRawTunnel` при `pub != nil`): так поведение клиента не может вывести
   трафик из-под аддонов. Цена: SSH и прочие протоколы через публичный прокси
   перестают работать (локальный режим не меняется; хост можно вывести в
   `intercept.bypass`). Если владелец против — PX-1 делает только исправление
   `IsTls`, а опцию не вводит.
2. **`provider_credentials` по умолчанию.** Сейчас дефолт `allow`
   (`internal/config/config.go:103`); PX-11 только выставляет `block` в публичном
   примере и `run-public.sh`. Сменить ли глобальный дефолт на `block` (ломающее
   изменение для локальных конфигов без явного значения)? План этого не делает.
3. **Окружение исполнителей.** `env-audit.sh` ставит `GOTOOLCHAIN=local`, а
   системный `go` — 1.26.8 при `go.work` с `go 1.26.10`: любая команда `go` падает.
   В брифах — `export GOTOOLCHAIN=go1.26.10` (тулчейн лежит в кэше модулей,
   сети не нужно). Лучше поправить сам скрипт окружения.
4. **Статус при отказе upstream в апгрейде WebSocket (PX-3).** План отвечает
   `502 upstream_refused_upgrade` без тела провайдера. Если нужно отдавать
   клиенту исходный 401/403/429 (SDK по нему решает, повторять ли), это меняет
   только `writeUpgradeFailure`: передавать статус ≥ 400 без тела. Не блокирует.
