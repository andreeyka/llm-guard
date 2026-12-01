# Итоговая сводка устранения аудита `llm-guard` v0.1.0

> **Ревизия аудита:** `55c3157` (`v0.1.0`)  
> **Интеграционная ветка:** `andreeyka/app-audit`  
> **`HEAD` на момент сводки:** `84e0cf4` (Merge PL-6). Все 37 потоков влиты. Затем влит поток FIN (`e6051bb`): он закрывает хвосты сверки и финальной проверки (§3 Н12–Н15, §7, §8). Дерево ветки `andreeyka/audit-status` отпочковано на `ceb4cbc`; код PL-6 сверен по `git show 84e0cf4`  
> **Дата:** 2026-12-01

Документ сводит результаты по всем 66 ID аудита ([README.md](README.md)), планам
([plan/](plan/)) и потокам исправлений. Каждый ID сверен с деревом на `HEAD`: для него
найдено конкретное место правки и регрессионный тест (`git grep`, `git show`,
`git diff <слияние>^1 <слияние>`). Отчётам исполнителей на слово не верили. Тесты при
сверке не запускались; результаты прогонов взяты из логов (§8).

---

## §1 Сводка

### Итог по 66 ID

| Итог | Кол-во |
|---|---:|
| Исправлено | 53 |
| Исправлено, остаток описан | 11 |
| Не дефект (NOT-A-BUG планировщика, сделана только гигиена) | 2 |
| Отложено | 0 |
| Требует проверки | 0 |
| **Всего** | **66** |

Вердикты планировщиков: CONFIRMED — 35, PARTIAL — 29, NOT-A-BUG — 2.
У PARTIAL-ID исправлено подтверждённое ядро. Отклонённые под-дефекты перечислены в §3
соответствующего плана и в колонке «Остаток».

### Разбивка по критичности

Критичность взята из заголовков спецификаций (`**Критичность:**` в документах 01–04).

| Критичность | Всего | Исправлено | Исправлено, остаток описан | Не дефект | Отложено |
|---|---:|---:|---:|---:|---:|
| Critical | 1 | 1 | 0 | 0 | 0 |
| High | 20 | 18 | 2 | 0 | 0 |
| Medium | 29 | 19 | 8 | 2 | 0 |
| Low | 16 | 15 | 1 | 0 | 0 |
| **Итого** | **66** | **53** | **11** | **2** | **0** |

> Шапка [README.md](README.md) называет другое распределение: «1 Critical, 17 High,
> 21 Medium, 27 Low». Оно не совпадает ни с заголовками спецификаций, ни с таблицей
> навигации того же README (1/20/29/16). См. «Расхождения», п. 5.

### Потоки и коммиты слияния

| Поток | ID | Слияние |
|---|---|---|
| PX-1 | SEC-PROXY-01/02/03/07 (+ новая находка: ведущие нули в порту) | `4d0563c` |
| PX-2 | SEC-PROXY-04/05 | `bd87c97` |
| PX-3 | SEC-PROXY-07 (`handleWSS`), REL-PROXY-09/10, DOS-MITM-19 (WS) | `5b7ddb1` |
| PX-4 | SEC-PROXY-06/08 (+ новая находка: TLS-вход и `Connection: close`) | `22f1cb5` |
| PX-5 | DOS-PROXY-12, REL-PROXY-13, LOW-PROXY-21 п.4 | `998479d`, дополнение `8ffe549` |
| PX-6 | DOS-MITM-19 (flowencoding, SSE), LOW-PROXY-21 п.3 | `af6ad93`, правка комментариев `667bf3a` |
| PX-7 | REL-PROXY-14, LOW-GUARD-22, LOW-CON-16 п.1 | `ce6ea6a` |
| PX-8 + PX-11 | SEC-MITM-18; SEC-SCRIPT-11, LOW-SCRIPT-23 | `1177c91` |
| PX-9 | SEC-CLI-15/16, REL-CLI-17, LOW-PROXY-21 пп.1–2, DOS-PROXY-12 (консоль) | `44ec50c` |
| PX-10 | SEC-ACME-20 | `192ff84` |
| EN-1 | BUG-ENG-01/02, LOW-ENG-17 | `f5d58c1` |
| EN-2 | SEC-ENG-04 §4.1, 4.3–4.7 | `db7423b` |
| EN-3 | SEC-ENG-04 §4.2 | `1f1ea69` |
| EN-4 | LOW-ENG-16 | `3a0cd3f` |
| EN-5 | SEC-ENG-03/05, DOS-ENG-07, LOW-ENG-18, LOW-ENG-19.1, SEC-ENG-12 и BUG-ENG-13 (гигиена) | `66dbeda` |
| EN-6 | BUG-ENG-10, DOS-ENG-11, LOW-ENG-19.2–19.4 | `487c5f6` |
| EN-7 + EN-8 | SEC-ENG-06, BUG-ENG-14, LOW-ENG-15; DOS-ENG-08 | `52df744` |
| EN-9 | DOS-ENG-09 | `1d1a348` |
| EN-10 | движковая часть SEC-CON-08 (+ новая находка: значение в диагностике исключения) | `4136b36` |
| CO-1 | SEC-CON-01, REL-CON-04 | `f227352` |
| CO-2 | PERF-CON-02, REL-CON-10, LOW-CON-12 | `a695686` |
| CO-3 | DOS-CON-03 | `3956b83` |
| CO-4 | SEC-CON-08, LOW-CON-13 п.1, LOW-CON-14, LOW-CON-15 (+ новая находка: несолёные ревизии) | `046a8b0` |
| CO-5 | SEC-CON-05/06, LOW-CON-13 пп.2–4 | `3f94f84` |
| CO-6 | SEC-CON-07, LOW-CON-16 пп.3–4 | `030ea27` |
| CO-7 | SEC-CON-09, LOW-CON-16 пп.2, 9 | `cdccf70` |
| CO-8 | SEC-CON-11 | `e47b0c6` |
| CO-9 | LOW-CON-16 пп.5, 10 | `c6a9d9f` |
| CO-10 | новая находка: квадратичный рост истории в `console/store` | `86b3f42` |
| PL-1 | SEC-PLG-01 | `3d180fe` |
| PL-2 | REL-PLG-02/04 | `34d4cc4` |
| PL-3 | BUG-PLG-06, REL-PLG-03, SEC-PLG-05 (TLS) | `b8a156a` |
| PL-4 | SEC-PLG-05 (ключи) | `b207c15` |
| PL-5 | LOW-PLG-07/08 | `ceb4cbc` |
| PL-6 | новая находка: неатомарный reconfigure плагина | `84e0cf4` (тест координатора `f772e60`) |
| FIN | хвосты сверки и финальной проверки: Н12–Н15; `run-public.sh selftest` в `go test` (`SEC-SCRIPT-11`, `LOW-SCRIPT-23`); метаданные в регрессии `BUG-ENG-01` (nit 2 ревью EN-1) | `e6051bb` |

Слияния планов: `798762e`, `1f4fe06` (01), `81f147c` (02), `584178e` (03), `585d1f4`
(04, fast-forward), `941c544` (05), `2994996` (06).

---

## §2 Таблицы по ID

Обозначения колонок: **Крит.** — критичность аудита; **План** — вердикт планировщика;
**Слияние** — коммит слияния потока в `andreeyka/app-audit`. Тесты указаны с файлом
на `HEAD`. Если имя теста в отчёте отличается от фактического, это отмечено в
«Расхождениях», п. 2.

### 01 — Прокси, транспорт, доступ ([01-proxy-transport-access.md](01-proxy-transport-access.md))

| ID | Крит. | План | Итог | Поток | Слияние | Суть исправления | Ключевые тесты | Остаток / примечание |
|---|---|---|---|---|---|---|---|---|
| `SEC-PROXY-01` | Critical | CONFIRMED | Исправлено | PX-1 | `4d0563c` | Единый `requestTarget` (`third_party/go-mitmproxy/proxy/target.go`) до аддонов: только `http`/`https`, `ws`/`wss` приводятся к HTTP(S) лишь при upgrade; `console/endpoints/match.go` сопоставляет WS-схемы в `Match`/`Unregistered` | `TestCatalogSchemesWebSocket` (`console/endpoints/scheme_test.go`), `TestAbsoluteWebSocketSchemeIsJudged`, `TestTargetAuthorityCatalogAgreement` (`internal/guard/target_e2e_test.go`) | Найден и закрыт смежный обход через ведущие нули в порту и неканонические IP (§3, Н1) |
| `SEC-PROXY-02` | High | CONFIRMED | Исправлено | PX-1 | `4d0563c` | `helper.IsTls` принимает любую minor-версию `16 03 xx` и SSLv2 ClientHello; `Options.DenyRawTunnel` закрывает не-TLS/не-HTTP поток в публичном режиме (`cmd/llm-guard/main.go:160`) | `TestIsTlsRecordVersions` (`third_party/go-mitmproxy/internal/helper/helper_test.go`), `TestTLSRecordVersionStillIntercepted` (`internal/guard/target_e2e_test.go`), `TestPublicRawTunnelClosed` (`third_party/go-mitmproxy/proxy/tunnel_test.go`) | Сырые протоколы (SSH) через публичный прокси — только через `intercept.bypass` (решение P1) |
| `SEC-PROXY-03` | High | PARTIAL | Исправлено | PX-1 | `4d0563c` | Схема внутри CONNECT обязана совпадать с транспортом (421); закреплённые транспорты запрещают второй dial (`errPinnedTransport`/`refuseDial`) | `TestPinnedTransportRefusesSecondDial`, `TestRequestTargetSchemes` (`third_party/go-mitmproxy/proxy/target_test.go`), `TestAbsoluteHTTPSDialControl` (`internal/guard/target_e2e_test.go`) | Зеркальный случай (`https://` в plain-туннеле) — не дефект (план §3) |
| `SEC-PROXY-04` | High | CONFIRMED | Исправлено | PX-2 | `bd87c97` | При `DialControl` окружение (`HTTPS_PROXY` и др.) не читается; `Upstream` + `DialControl` отклоняется в `NewProxy` (`proxy.go:62`) | `TestNewProxyRejectsUpstreamWithDialControl`, `TestDialControlIgnoresEnvironmentProxy` (`third_party/go-mitmproxy/proxy/upstream_test.go`) | Программный `SetUpstreamProxy` остаётся доверенным обходом (задокументировано) |
| `SEC-PROXY-05` | High | CONFIRMED | Исправлено | PX-2 | `bd87c97` | Общий классификатор `console/egress` отвергает адреса с зоной до `Unmap`; `access.Public` удалён | `TestPublicRejectsZonedAddress`, `TestPublicMatrix` (`console/egress/egress_test.go`), `TestDialControlRejectsZonedAddress` (`internal/access/access_test.go`) | Ревью добавило недостающие спец-диапазоны (§3, Н7) |
| `SEC-PROXY-06` | High | CONFIRMED | Исправлено | PX-4 | `22f1cb5` | Запрос к другому хосту на том же plain-соединении идёт через отдельный транспорт с контролем dial; закреплённый dial отвергает чужой адрес | `TestPlainProxyKeepAliveDeliversToEachHost`, `TestPlainProxyPinnedDialRejectsDifferentAddress` (`third_party/go-mitmproxy/proxy/attacker_test.go`) | — |
| `SEC-PROXY-07` | High | PARTIAL | Исправлено | PX-1, PX-3 | `4d0563c`, `5b7ddb1` | Вход нормализует absolute-form до маршрутизации WS; `handleWSS` берёт цель из `f.Request.URL` структурно, без строковой сборки | `TestWebSocketTargetFromFlowURL`, `TestWebSocketAbsoluteFormUpgrade` (`third_party/go-mitmproxy/proxy/websocket_test.go`) | Расхождение `Host`/`URL.Host` с провода недостижимо (план §3) |
| `SEC-PROXY-08` | High | PARTIAL | Исправлено | PX-4 | `22f1cb5` | `connectTLSName`: SNI обязан совпадать с хостом CONNECT; upstream TLS ≥ 1.2 с собственным набором шифров Go | `TestTunnelSNIMustMatchAuthority`, `TestUpstreamTLSAtLeast12`, `TestUpstreamTLSUsesIndependentCipherSuites` (`third_party/go-mitmproxy/proxy/attacker_test.go`) | nit ревью PX-4 №8: в eager-режиме клиент только с TLS ≤ 1.1 всё равно вызывает рукопожатие с upstream |
| `REL-PROXY-09` | High | CONFIRMED | Исправлено | PX-3 | `5b7ddb1` | `recover` в `pump` и финализаторе сессии: 1011 `internal_error`, закрытие обеих сторон | `TestWebSocketRelayPanicClosesSession`, `TestWebSocketHandlerPanicReportsFailure` (`third_party/go-mitmproxy/proxy/websocket_test.go`) | — |
| `REL-PROXY-10` | High | PARTIAL | Исправлено | PX-3 | `5b7ddb1` | Таймаут рукопожатия 30 с (и через upstream-прокси), явные 502/504 с `Connection: close`, удалён мёртвый `handle()` | `TestWebSocketUpstreamRefusesUpgrade`, `TestWebSocketHandshakeTimeout`, `TestWebSocketUpstreamProxyHandshakeTimeout` (`third_party/go-mitmproxy/proxy/websocket_test.go`) | Утечки сокета не было (план §3) |
| `SEC-SCRIPT-11` | High | PARTIAL | Исправлено | PX-11 | `1177c91` | `run-public.sh`: валидаторы IP/listen/email/`RUN_DIR`, значения в YAML в кавычках, `env` 0600, ключ консоли через stdin `curl -K -` | `scripts/run-public.sh selftest`; `TestPublicExampleBlocksProviderCredentials` (`internal/config/examples_test.go`) | Go-теста на сам скрипт нет. nit: `valid_run_dir` пропускает `%` (systemd), `valid_ip` пропускает IPv4 с ведущими нулями (§7) |
| `DOS-PROXY-12` | Medium | PARTIAL | Исправлено, остаток описан | PX-5, PX-9 | `998479d` (+`8ffe549`), `44ec50c` | Умолчания форка `ReadHeaderTimeout` 30 с, `HandshakeTimeout` 30 с, `IdleTimeout` 2 мин, дедлайн на чтение тела; 407/405/403 закрывают соединение; консоль: `IdleTimeout` 2 мин, `MaxHeaderBytes` 64 KiB (`cmd/llm-guard/main.go:208`) | `TestConnectHandshakeTimeout`, `TestRequestBodyIdleTimeout`, `TestEarlyRefusalClosesStalledBody` (`third_party/go-mitmproxy/proxy/timeouts_test.go`), `TestProxyFilterClosesRefused` (`internal/access/access_test.go`) | У bypass- и сырых туннелей и WS-сессий нет idle-лимита, `Close`/`Shutdown` их не закрывают (`docs/running.md:279`). Таймауты консоли — без отдельного теста |
| `REL-PROXY-13` | Medium | CONFIRMED | Исправлено | PX-5 | `998479d` | Отказ `StartStream` → 502 с JSON-причиной; ошибка посреди потока → `http.ErrAbortHandler` (обрыв транспорта, `attacker.go:579-608`) | `TestStreamStartFaultReturns502`, `TestStreamAbortBreaksTransport` (`internal/guard/stream_test.go`), `TestReplyAbortsOnStreamError`, `TestHTTP2ReplyAbortsOnlyStream` (`third_party/go-mitmproxy/proxy/timeouts_test.go`) | — |
| `REL-PROXY-14` | Medium | PARTIAL | Исправлено | PX-7 | `ce6ea6a` | Один парсер `Content-Encoding` (`internal/guard/encoding.go`): регистр, списки, все поля, `x-gzip`, raw deflate, не более трёх слоёв | `TestCodings`, `TestRequestUppercaseGzipMasked` (`internal/guard/encoding_test.go`), `TestStreamResponseCodings` (`internal/guard/stream_test.go`) | — |
| `SEC-CLI-15` | Medium | PARTIAL | Исправлено | PX-9 | `44ec50c` | `securefs.OwnerDir` для каталога `state.path` и CA (`cmd/llm-guard/history.go:114`, `main.go:155`), в т.ч. для относительного пути | `TestHistoryDirOwnerOnly`, `TestHistoryRelativePathChecksWorkingDirectory` (`cmd/llm-guard/px9_test.go`) | nit ревью PX-10: `OwnerDir` проверяет через `os.Stat`, то есть следует симлинку каталога |
| `SEC-CLI-16` | Medium | CONFIRMED | Исправлено | PX-9 | `44ec50c` | Единый реестр декодированных ключей (`distinctSecrets`, `cmd/llm-guard/main.go:34`) до открытия хранилищ и слушателей | `TestDistinctSecrets`, `TestLocalAdminKeyMustDiffer` (`cmd/llm-guard/px9_test.go`) | Ключи теперь проверяются и в локальном режиме (ломающее) |
| `REL-CLI-17` | Medium | PARTIAL | Исправлено | PX-9 | `44ec50c` | `Shutdown` с общим бюджетом 15 с, затем `Close`; все фоновые задачи под одним `WaitGroup`; гонка e2e-харнесса устранена | `TestRunDrainsInFlightRequest` (`cmd/llm-guard/px9_test.go`), `TestRunContextDrainsBeforeClosingJournal` (`cmd/llm-guard/shutdown_test.go`) | nits повторного ревью PX-9: нет теста на второй SIGINT и мутационного теста порядка дренажа |
| `SEC-MITM-18` | Medium | PARTIAL | Исправлено, остаток описан | PX-8 | `1177c91` | Каталог CA 0700, ключ 0600, атомарная запись; случайные серийники; leaf обновляется за 24 ч до истечения и не живёт дольше корня | `TestSelfSignCAFileModes`, `TestDummyCertSerials`, `TestGetCertRenewsExpiringLeaf` (`third_party/go-mitmproxy/cert/self_sign_ca_test.go`) | Права уже существующего `mitmproxy-ca.pem` не меняются (MIGRATION: `chmod 600` вручную) |
| `DOS-MITM-19` | Medium | PARTIAL | Исправлено | PX-3, PX-6 | `5b7ddb1`, `af6ad93` | Нерелейные WS-сообщения идут потоком без записи (`WebSocketData.Messages` удалено); `sse.go`, `flowencoding.go`, `instance_logger*.go` удалены | `TestWebSocketPassThroughStreamsFrames` (`third_party/go-mitmproxy/proxy/websocket_test.go`); удаление файлов проверено по дереву | follow-up: `go mod tidy` форка (неиспользуемые `brotli`, `klauspost/compress`), нужна сеть |
| `SEC-ACME-20` | Low | PARTIAL | Исправлено | PX-10 | `192ff84` | `directory` — HTTPS без userinfo и хостов `.`/`..`; IP через `egress.Public`; `securefs.WriteFile` атомарно с fsync | `TestNewRejectsDirectoryHost` (`internal/acmeip/manager_test.go`), `TestValidateACMEIPRejects` (`internal/config/acme_test.go`), `TestWriteFileAtomic` (`internal/securefs/securefs_test.go`) | Пустая цепочка уже отклонялась `x/crypto/acme` (не дефект) |
| `LOW-PROXY-21` | Low | CONFIRMED | Исправлено | PX-9, PX-6, PX-5 | `44ec50c`, `af6ad93`, `998479d` | `/ca.pem` с `nosniff`/HSTS; ключ консоли до `net.Listen`; `SSLKEYLOGFILE` создаётся 0600; `Shutdown` дренирует HTTP/2 через GOAWAY | `TestCADownloadHeaders`, `TestConsoleKeyErrorReleasesListener` (`cmd/llm-guard/px9_test.go`), `TestKeyLogFileOwnerOnly` (`third_party/go-mitmproxy/internal/helper/tls_linux_test.go`), `TestCloseStopsHTTP2` (`third_party/go-mitmproxy/proxy/timeouts_test.go`) | Права существующего файла ключей TLS не меняются (MIGRATION) |
| `LOW-GUARD-22` | Low | CONFIRMED | Исправлено | PX-7 | `ce6ea6a` | Поле `stream: true` в реестре вместо суффикса пути в Go; исход доставки WS по политике; оригинал при ранних отказах WS | `TestVertexStreamRawPredictStreaming` (`internal/guard/stream_test.go`), `TestWebSocketPassedUpgradeDelivery`, `TestWebSocketEarlyRefusalKeepsOriginal` (`internal/guard/websocket_audit_test.go`), `TestCatalogStreamFlag` (`console/endpoints/catalog_test.go`) | Собственным потоковым записям `endpoints.d/` нужно `stream: true` (ломающее) |
| `LOW-SCRIPT-23` | Low | CONFIRMED | Исправлено | PX-11 | `1177c91` | `rev-parse --verify --end-of-options "$rev^{commit}"` в `check-engine-module.sh`/`bench-masking.sh`; `port_busy` через `ss sport`; `/usr/sbin` в `PATH`; публичный пример с `provider_credentials: block` | `scripts/run-public.sh selftest`; `TestPublicExampleBlocksProviderCredentials` (`internal/config/examples_test.go`) | Go-теста на `check-engine-module.sh` нет |

### 02 — Движок маскирования ([02-masking-engine.md](02-masking-engine.md))

| ID | Крит. | План | Итог | Поток | Слияние | Суть исправления | Ключевые тесты | Остаток / примечание |
|---|---|---|---|---|---|---|---|---|
| `BUG-ENG-01` | High | CONFIRMED | Исправлено | EN-1, FIN | `f5d58c1`, `e6051bb` | Правки и находки JSON-дорожки в `WireStream.restore` сортируются совместно (`sort.SliceStable(order)`, `engine/internal/protocol/wire_stream.go:554`, коммит `eb04ed2`) | `TestStreamedArgumentsRestoreOutOfOrderEdits` (`engine/internal/protocol/wire_stream_test.go`): красный на базе (`reviews/EN-1.md:43`); после FIN проверяет `Path`, `Original`, `SourceParts` и `Result` для Chat и Claude `input_json_delta` | Без `sort.SliceStable(order)` тест красный (мутация FIN). Сортировка `sort.Slice(f.edits)` в `flush` (строка 414) была и до аудита |
| `BUG-ENG-02` | High | CONFIRMED | Исправлено | EN-1 | `f5d58c1` | `close()` при `UpstreamFailure` сохраняет точные удержанные байты, включая CR-кадр | `TestCRFrameSurvivesUpstreamFailure` (`engine/internal/protocol/wire_stream_test.go`) | — |
| `SEC-ENG-03` | High | PARTIAL | Исправлено | EN-5 | `66dbeda` | `body_limit` до захвата тела; при `format_mismatch` учётные данные редактируются по реестрам всех форматов | `TestFormatMismatchCaptureRedactsCredential`, `TestBodyLimitIsCheckedBeforeCapture` (`engine/lifecycle_test.go`) | «Дедупликация/детерминизм» — не дефект (план §3) |
| `SEC-ENG-04` | High | CONFIRMED | Исправлено, остаток описан | EN-2, EN-3 | `db7423b`, `1f1ea69` | Закрытые формы на всех уровнях: необъявленные члены читаются целиком; типизированные опции с отказом; вложенные Gemini-запросы под `ProviderCredentials`; инструменты и JSON Schema читаются рекурсивно; неизменяемые значения проверяются правилами по `scope.immutable` | 4.1 `TestShapesReadStructures`; 4.3, 4.7 `TestShapesReadUnlistedMembers`; 4.4 `TestShapesNestedCredentials`; 4.5 `TestShapesSystemInstruction`; 4.6 `TestShapesTypedOptions` (все — `engine/internal/protocol/shapes_test.go`); 4.4 `TestShapesNestedProviderCredentialsBlock` (`engine/request_shapes_test.go`); 4.2 `TestResponsesToolsAreRead`, `TestSchemaTextIsRead`, `TestUnknownToolTypeIsReadWhole` (`engine/internal/protocol/tools_shapes_test.go`) | ПДн в неизменяемых строках остаются остаточным риском: `speaker`/`voiceName` Gemini TTS, email в query URL (`docs/engine/contract.md`) |
| `SEC-ENG-05` | Medium | PARTIAL | Исправлено | EN-5 | `66dbeda` | Ключи кэша с префиксом длины (`binary.BigEndian`, `engine/exchange.go:395`, `maskcore/field_cache.go:58`) | `TestCacheScopeIsInjective` (`engine/lifecycle_test.go`) | Укрепление, а не утечка (план) |
| `SEC-ENG-06` | Medium | CONFIRMED | Исправлено | EN-7 | `52df744` | Формат `~g…~` удалён целиком; разделители маркеров вычисляются из `ownFormats` | `TestTildeIsNotAMarker` (`engine/internal/placeholder/codec_test.go`), `TestTildeHistoryIsOrdinaryText` (`engine/internal/maskcore/structure_alias_test.go`) | Истории из сборок до `849126b` с `~g…~` теряют маркеры (решение E3) |
| `DOS-ENG-07` | Medium | PARTIAL | Исправлено | EN-5 | `66dbeda` | Пробельные строки SSE и BOM не продлевают `StreamIdleTimeout`; `Auto` решает по первым значащим байтам | `TestWhitespaceIsNotStreamProgress` (`engine/lifecycle_test.go`), `TestLifecycleAutoBOMDoesNotExtendIdle` (`engine/lifecycle_review_test.go`) | Idle-таймер не защищает от медленной отдачи (контракт, план §3) |
| `DOS-ENG-08` | Medium | PARTIAL | Исправлено | EN-8 | `52df744` | `literalIndex`: первые восемь проверок — линейный поиск, затем однократный суффиксный массив с проверкой `ctx` | `TestLiteralIndexHonorsContext`, `TestLiteralIndexManyAliasesScalesLinearly` (`engine/internal/maskcore/literal_index_test.go`) | Исправление аудита (`ChargeNewText`) заменено. После порога индекс по-прежнему ~4N байт, но строится один раз |
| `DOS-ENG-09` | Medium | CONFIRMED | Исправлено, остаток описан | EN-9 | `1d1a348` | Обязательный `MemoryStoreOptions.MaxBytes` (по умолчанию 256 MiB), вытеснение старейших цепочек, продления в бюджете, дельты от проверенной базы | `TestMemoryStoreEvictsOldestChainOverBudget`, `TestRenewalsCountAgainstBudget` (`engine/internal/state/memory_test.go`), `TestMemoryHistoryThousandTurnsLinearBudget` (`engine/internal/state/memory_delta_test.go`), `TestConfigHistoryMaxBytes` (`plugins/cliproxy/internal/guard/config_history_test.go`) | Бюджет общий, без квоты на scope: один клиент может вытеснить чужие цепочки. У прокси лимит — константа без ключа конфигурации |
| `BUG-ENG-10` | Medium | CONFIRMED | Исправлено | EN-6 | `487c5f6` | Проверка приватной копии работает в бюджете политики (`maskcore/private_copy.go`), с отдельным бюджетом наблюдателя | `TestPrivateCopyHonorsPolicyBudget`, `TestPrivateCopyKeepsIndependentObserverBudget` (`engine/budget_test.go`) | — |
| `DOS-ENG-11` | Medium | PARTIAL | Исправлено | EN-6 | `487c5f6` | `compoundSnippet` ищет в окне с сохранением контекста границ; `RuleYAML` ≤ `MaxBodyBytes`; `Compile` отменяется по `ctx` при проверке примеров | `TestEvaluateSnippetIsWindowed`, `TestEvaluateRuleYAMLHonorsBodyLimit`, `TestCompileHonorsContextDuringExamples` (`engine/budget_test.go`) | nit ревью EN-6: порог по wall-clock в `TestEvaluateSnippetIsWindowed` может флапать |
| `SEC-ENG-12` | Medium | NOT-A-BUG | Не дефект | (EN-5, гигиена) | `66dbeda` | Дешёвый сброс ссылок на захват и восстановитель после `Finish`; `Digest` возвращает нули | `TestLifecycleFinishReleasesReferences` (`engine/lifecycle_internal_test.go`), `TestFinishDropsCapturedBodies` (`engine/lifecycle_test.go`) | Обнуление памяти в Go ничего не гарантирует; хосты не держат `Exchange` после `Finish` |
| `BUG-ENG-13` | Medium | NOT-A-BUG | Не дефект | (EN-5, комментарий) | `66dbeda` | Комментарий в `engine/exchange.go:489-491`: кэш — детерминированная мемоизация, а не принятие обмена | — (поведение не менялось) | Правка аудита держала бы пины кэша на время `Emit` |
| `BUG-ENG-14` | Medium | CONFIRMED | Исправлено | EN-7 | `52df744` | `reserved` для `opaque_tokens` строится из `placeholder.Delimiters` (включая `[`/`]`) и литеральных разделителей (`engine/internal/detect/layout.go:147`) | `TestOpaqueCaptureCannotSwallowReadableToken` (`engine/internal/detect/opaque_layout_test.go`) | Раскладки с разделителями маркеров теперь не компилируются (ломающее) |
| `LOW-ENG-15` | Low | CONFIRMED | Исправлено | EN-7 | `52df744` | Структура, частично совпавшая с выданным алиасом, маскируется целиком | `TestBoxSharingAnIssuedPointIsMaskedWhole` (`engine/internal/maskcore/structure_alias_test.go`) | — |
| `LOW-ENG-16` | Low | CONFIRMED | Исправлено | EN-4 | `3a0cd3f` | Восстановление ответа на тех же формах, что и запрос: буфер и семейства потоковых дельт, цитаты, аннотации, `audio.transcript` | `TestResponseParityWithRequestRegistry`, `TestBufferedResponseRestoresAllShapes`, `TestStreamDeltaFamiliesRestore` (`engine/internal/protocol/response_shapes_test.go`) | nits ревью EN-4 №3–5 (паритетный тест не обходит члены Chat; спец-случай JSON в `redaction.part`; дубль проверки подписей Gemini) |
| `LOW-ENG-17` | Low | CONFIRMED | Исправлено | EN-1 | `f5d58c1` | После `fail` обнуляются `size` и `framer.pending` | `TestPendingIsZeroAfterRollback` (`engine/internal/protocol/wire_stream_test.go`) | — |
| `LOW-ENG-18` | Low | CONFIRMED | Исправлено | EN-5 | `66dbeda` | Один `decide()` для `Restore` и `StartStream`; doc-комментарий исправлен | `TestRestoreAndStreamClassifyAlike` (`engine/lifecycle_test.go`), `TestLifecycleWhitespaceJSONResponseMatrix` (`engine/lifecycle_review_test.go`) | Буферный `Restore` для тел, не соответствующих media type, изменился (ломающее, MIGRATION EN-5) |
| `LOW-ENG-19` | Low | PARTIAL | Исправлено | EN-5 (19.1), EN-6 (19.2–19.4) | `66dbeda`, `487c5f6` | 19.1 `Verify` проверяет состояние до SHA-256 (`engine/exchange.go:636-648`); 19.2 `Examples` сохраняет код ошибки; 19.3 `DecodeException` отвергает хвостовой документ; 19.4 консольный слой только последним | `TestVerifyChecksStateBeforeHashing` (`engine/lifecycle_test.go`, с AST-проверкой в `lifecycle_review_test.go`), `TestEvaluateExamplesReportsReason`, `TestConsoleLayerMustBeLast` (`engine/budget_test.go`), `TestDecodeExceptionRejectsTrailingDocument` (`engine/internal/catalog/exception_trailing_test.go`) | 19.5 (`time.Now()`) — не дефект |

### 03 — Консоль, хранилища, UI ([03-console-storage-ui.md](03-console-storage-ui.md))

| ID | Крит. | План | Итог | Поток | Слияние | Суть исправления | Ключевые тесты | Остаток / примечание |
|---|---|---|---|---|---|---|---|---|
| `SEC-CON-01` | High | CONFIRMED | Исправлено, остаток описан | CO-1 | `f227352` | `value_salt` перенесён из `meta` в `key_dir/fingerprint.key` (schema 5); ключ проверяется расшифровкой строки до миграции (`console/journal/analytics.go:77-93`) | `TestFingerprintKeyNotInDatabaseFiles`, `TestFingerprintMigrationFromSchema4`, `TestFingerprintMigrationRejectsWrongKeyDirectory` (`console/journal/fingerprint_test.go`) | Старые бэкапы `journal.db` schema 3/4 содержат соль (решение Q1: перенос, а не ротация) |
| `PERF-CON-02` | High | CONFIRMED | Исправлено | CO-2 | `a695686` | Отдельные пулы чтения и записи (`readDB`), согласованный снимок аналитики, один `Lookup` ключа на эпоху | `TestAnalyticsDoesNotBlockDurableWrites`, `TestRuleAnalyticsLooksUpKeyOncePerEpoch`, `TestRuleAnalyticsSnapshotDuringPrune` (`console/journal/concurrency_test.go`) | `TestRewrapWaitsForConcurrentWriter` — охранный, проходит и на базе (согласовано) |
| `DOS-CON-03` | High | CONFIRMED | Исправлено | CO-3 | `3956b83` | Компактный JSON вместо `MarshalIndent`, накопитель вместо квадратичного `append`, бюджет вывода 512 KiB | `TestParseConversationDeepObjectIsLinear`, `TestParseConversationBudgetMarksIncomplete` (`console/inspector/messages_test.go`) | — |
| `REL-CON-04` | High | CONFIRMED | Исправлено | CO-1 | `f227352` | `Open` больше не вызывает `Prune`; `journal-maintain --action=epochs` использует read-only `journal.Inspect` | `TestInspectIsReadOnly` (`console/journal/inspect_test.go`), `TestOpenDoesNotPrune` (`console/journal/fingerprint_test.go`), `TestMaintainEpochsNeedsNoKeyDir` (`console/cmd/journal-maintain/main_test.go`) | nit ревью CO-1: `Inspect` при работающем хосте (документация требует остановки) |
| `SEC-CON-05` | Medium | PARTIAL | Исправлено, остаток описан | CO-5 | `3f94f84` | 10 неудачных проверок в минуту на IPv4 или IPv6 /64, 429 с `Retry-After`, свёрнутый лог; то же в портале плагина | `TestFailedLoginsFromOneIPGet429`, `TestAuthFailureLogCoalesced`, `TestAuthIPv6SubnetSharesFailureBudget` (`console/localauth/audit_test.go`), `TestPortalAuthRateLimit` (`console/portal/http_test.go`) | За reverse proxy все клиенты делят один IP; follow-up: исключить loopback из общего окна переполнения |
| `SEC-CON-06` | Medium | PARTIAL | Исправлено | CO-5 | `3f94f84` | Случайное поколение сессий в MAC: выход отзывает все cookie процесса, срок 7 дней (`console/localauth/session.go:20`); `SessionPolicy` удалён | `TestLogoutRevokesCopiedCookie`, `TestNewSessionsRejectsPreviousProcessCookie` (`console/localauth/audit_test.go`), `TestPortalLocalLogoutRevokes` (`console/portal/http_test.go`) | Пользовательские доки не обновлены (см. «Расхождения», п. 4). Отзыв одной сессии сознательно не делается |
| `SEC-CON-07` | Medium | PARTIAL | Исправлено | CO-6 | `030ea27` | Вебхук: `http` только на loopback-IP; сборки правил — через `egress.Control`, `private_network` и `environment_proxy` явно | `TestWebhookConfigSchemes` (`console/alerts/webhook_test.go`), `TestFetchDefaultClientRefusesLoopbackRedirect`, `TestEnvironmentProxyOptIn` (`console/rulebundle/bundle_test.go`) | Фильтр IP вебхука — не дефект (URL задаёт оператор) |
| `SEC-CON-08` | Medium | CONFIRMED | Исправлено, остаток описан | CO-4, EN-10 | `046a8b0`, `4136b36` | Примеры — данные класса reveal; без reveal политики оценки компилируются с `PolicySpec.IgnoreExceptions`; диагностика без значений; солёные ревизии | `TestDraftWithoutRevealIgnoresExceptions`, `TestRuleSourcesWithExamplesNeedReveal`, `TestValidateDraftExceptionDiagnosticsContainNoValues` (`console/inspector/co4_test.go`), `TestIgnoreExceptionsDetectsExceptedValue` (`engine/ignore_exceptions_test.go`), `TestPolicyRevisionStatusAndJournalResistReplay` (`console/inspector/policy_revision_test.go`) | При отсутствии или read-only `ruleDir` соль процессная (ревизии меняются при рестарте); уже раскрытые несолёные хеши не отозвать, старые записи скрыты до TTL |
| `SEC-CON-09` | Medium | PARTIAL | Исправлено, остаток описан | CO-7 | `cdccf70` | Общий `console/internal/sqlitefile.Prepare`: отказ симлинков, права файла ≤ 0600, каталога без записи группе; PRAGMA `secure_delete`, `synchronous=FULL`, `temp_store=MEMORY` на каждом соединении | `TestPrepareRejectsSymlinkWideFileAndWritableDir`, `TestDriverPragmas` (`console/internal/sqlitefile/sqlitefile_test.go`), `TestRuleHistoryOpenRejectsSymlink` (`console/rulehistory/sqlitefile_test.go`), `TestJournalOpenDoesNotChmodSymlinkTarget` (`console/journal/sqlitefile_test.go`) | Предки каталога должны быть доверенными (SQLite переоткрывает путь); права существующих `-wal`/`-shm` не проверяются; `rulehistory` открыт по решению плана |
| `REL-CON-10` | Medium | CONFIRMED | Исправлено | CO-2 | `a695686` | `Rewrap` резервирует ровно `len(ready)` после чтения; нечитаемые ячейки бюджет не тратят; пустой вызов не ротирует; ошибка держится до чистого прохода | `TestRewrapUnreadableCellSpendsNoBudget`, `TestRewrapReservesExactCount`, `TestRewrapNearBudgetWithoutOldCellsIsNoop` (`console/journal/concurrency_test.go`) | — |
| `SEC-CON-11` | Medium | PARTIAL | Исправлено, остаток описан | CO-8 | `e47b0c6` | Счётчик `state_epoch_usage` (schema 3) в той же транзакции, что `seal`; 2³⁰ на эпоху, `ErrRotationRequired`; хосты сообщают о ротации | `TestSealBudgetRequiresRotation`, `TestEpochUsageSurvivesRestart`, `TestSchemaV2Migrates` (`console/store/budget_test.go`), `TestHistoryRotationReportsPublishAndRenew` (`cmd/llm-guard/history_rotation_test.go`) | Автоматической ротации нет; расход до обновления неизвестен, такие ключи стоит ротировать; `metadataKey` — не дефект |
| `LOW-CON-12` | Low | PARTIAL | Исправлено, остаток описан | CO-2 | `a695686` | `Rewrap` работает с `[]byte` и очищает буферы (`console/journal/crypto.go:158,233,304`) | — (обнуление памяти тестом не проверяется); место правки сверено | Зануление в Go без гарантий; остальное — не дефект (план §3) |
| `LOW-CON-13` | Low | PARTIAL | Исправлено | CO-4, CO-5 | `046a8b0`, `3f94f84` | `Content-Type: application/json` для запросов с телом; HSTS только на собственном TLS; общий `ValidBrowserOrigin` (`console/identity.go:248`) | `TestContractHandlerRequiresJSON` (`console/inspector/co4_test.go`), `TestRequireKeyHSTSOnlyOverTLS` (`console/inspector/auth_test.go`), `TestValidBrowserOrigin` (`console/origin_test.go`), `TestListenerHSTSOnlyWithTLS` (`console/portal/listener_test.go`) | nit ревью CO-5: хост в верхнем регистре (`https://A.com`) принимается |
| `LOW-CON-14` | Low | PARTIAL | Исправлено | CO-4 | `046a8b0` | Строгий YAML исключений после проверки размера; `DeleteRuleAtVersion` под блокировкой; `RuleVersion` fail-closed | `TestExceptionChangeStrictAndSizeFirst`, `TestActiveCatalogRuleVersionFailsClosed` (`console/inspector/co4_test.go`), `TestDeleteRuleAtVersionChecksUnderLock` (`console/rulesmgr/co4_test.go`) | TOCTOU в `Delete` — не дефект (план §3) |
| `LOW-CON-15` | Low | CONFIRMED | Исправлено | CO-4 | `046a8b0` | `Draft` от одного снимка без `Manager.mu`, одна компиляция; `operations()` строится один раз (`console/inspector/service.go:59`) | `TestServicesDraftCompilesOnce`, `TestBacktestUsesDraftSnapshotRevision` (`console/inspector/co4_test.go`), `TestManagerDraftConcurrentWithSave` (`console/rulesmgr/co4_test.go`) | nit ревью CO-4: `TestServicesDraftCompilesOnce` нестабилен под `-race` на загруженной машине |
| `LOW-CON-16` | Low | PARTIAL | Исправлено | PX-7, CO-6, CO-7, CO-9 | `ce6ea6a`, `030ea27`, `cdccf70`, `c6a9d9f` | п.1 `Forwardable` требует EOF; п.2 `Find(limit<1)` → `ErrInvalidLimit`; п.3 `LastErrorAt`/`LastSuccessAt`, дочитывание до 4 KiB; п.4 `O_NONBLOCK` + проверка открытого дескриптора; п.5 fsync каталога правил; п.9 PRAGMA общего драйвера; п.10 страницы истории — отдельные компоненты | `TestWebSocketForwardable` (`console/endpoints/catalog_test.go`), `TestFindRejectsNonPositiveLimit` (`console/rulehistory/sqlitefile_test.go`), `TestWebhookRecordsRecovery` (`console/alerts/webhook_test.go`), `TestReadFileRejectsFIFO` (`console/rulebundle/open_unix_test.go`), `TestInstallSyncsDirectory` (`console/rulesmgr/console_test.go`), `TestStoreSecureDelete` (`console/store/sqlitefile_test.go`) | пп. 6–8 — не дефект. Для п.10 регрессионного теста нет: сценарий в `console/ui/browser.mjs` проходит и на старом коде (ревью CO-9) |

### 04 — Плагин CLIProxyAPI ([04-cliproxy-plugin.md](04-cliproxy-plugin.md))

| ID | Крит. | План | Итог | Поток | Слияние | Суть исправления | Ключевые тесты | Остаток / примечание |
|---|---|---|---|---|---|---|---|---|
| `SEC-PLG-01` | High | CONFIRMED | Исправлено | PL-1 | `3d180fe` | Самопроверка охватывает все зарегистрированные маршруты; конфликт закрывает management- и resource-маршруты с 503, в т.ч. с `X-Management-Key` | `TestPortalStockSelfCheckCoversEveryRoute`, `TestPortalStockSelfCheckWithManagementKeyHeader`, `TestPortalRouteConflictClosesResources` (`plugins/cliproxy/internal/guard/portal_test.go`) | Ограничение дизайна: перехвативший маршрут плагин может вернуть пробу эхом (ревью PL-1, nit 4) |
| `REL-PLG-02` | High | CONFIRMED | Исправлено | PL-2 | `34d4cc4` | Единый `spawn` с `recover` для всех горутин; AST-тест запрещает голый `go` в `internal/guard` и `internal/history`; `retire` защищён | `TestRetireRecoversPanic`, `TestSpawnRecoversDeferredPanic`, `TestNoBareGoStatements` (`plugins/cliproxy/internal/guard/spawn_test.go`), `TestFinalizeRecoversAnnotatePanic` (`plugins/cliproxy/internal/guard/table_lifecycle_test.go`) | nit: `spawn(nil, …)` не считает паники в `bounded.go`/`events.go` |
| `REL-PLG-03` | Medium | CONFIRMED | Исправлено | PL-3 | `b8a156a` | Дренаж прежнего портала с отдельным контекстом `WithTimeout(WithoutCancel(ctx), DrainTimeout)` (`plugin.go:256-261`) | `TestPortalReconfigureFailureDrainsGracefully`, `TestPortalReconfigureFailureDrainsWithCanceledParent` (`plugins/cliproxy/internal/guard/portal_plan_test.go`) | nit ревью PL-3 №3: при успешной замене старый портал дренируется с `pctx` вызова |
| `REL-PLG-04` | Medium | CONFIRMED | Исправлено | PL-2 | `34d4cc4` | `interceptAfter` удерживает ссылку (`table.retain`); `entryOp` требует удержанной ссылки | `TestInterceptAfterNeverOverlapsFinish`, `TestInterceptAfterBindHoldsFinish`, `TestEntryOpRejectsFinishedEntry` (`plugins/cliproxy/internal/guard/table_lifecycle_test.go`) | — |
| `SEC-PLG-05` | Medium | CONFIRMED | Исправлено | PL-4, PL-3 | `b207c15`, `b8a156a` | Пакет `internal/keyfile`: проверки на открытом дескрипторе, каталог 0700, отказ симлинков, ветка `ErrExist` с проверками и fsync; `tls_key` читается один раз с `ForbidPerm: 0o027` | `TestReadFileChecksOpenedFile`, `TestLoadOrCreateRaceRereadsWithChecks` (`plugins/cliproxy/internal/keyfile/keyfile_test.go`), `TestMarkerKeyRejectsWideKeyDir` (`plugins/cliproxy/internal/guard/keys_security_test.go`), `TestPortalTLSKeyReadOnceAndPermissions` (`plugins/cliproxy/internal/guard/portal_plan_test.go`) | nits ревью PL-4: нет проверки владельца (uid); окно между `CheckDir` и `open` |
| `BUG-PLG-06` | Medium | PARTIAL | Исправлено, остаток описан | PL-3 | `b8a156a` | `planPortal` до принятия runtime; отрицательные `journal.ttl` и лимиты `history.*` — ошибка конфигурации; `rules.layers[].path` только под `data_dir` через `os.Root` | `TestPlanPortalRejectsInvalidPortal`, `TestParseConfigRejectsNegativeDurationsAndLimits`, `TestRulesLayerPathStaysInDataDir`, `TestReconfigureWithBrokenPortalKeepsRunningPortal` (`plugins/cliproxy/internal/guard/portal_plan_test.go`) | Неатомарные пути reconfigure (`rules.Reload` до компиляции, journal sink до factory) закрыты в PL-6 (`84e0cf4`, §3 Н4) |
| `LOW-PLG-07` | Low | PARTIAL | Исправлено | PL-5 | `ceb4cbc` | Проверка `host` и `abi_version`; C-глобал `g_host` удалён (копия по значению); `request==nil && len>0` отвергается; `rc!=0` при `{"ok":true}` — ошибка | `TestValidHost`, `TestRequestShape` (`plugins/cliproxy/main_test.go`), `TestHostCallNonZeroStatusWithOKEnvelopeFails` (`plugins/cliproxy/internal/abi/abi_test.go`) | пп. 3 и 5 — не дефект. Тесты покрывают хелперы; вызов их из `cliproxy_plugin_init` проверен только ручным C-стендом ревьюера |
| `LOW-PLG-08` | Low | CONFIRMED | Исправлено | PL-5 | `ceb4cbc` | `build.sh`: путь со спецсимволами через `LINKDIR`, относительный `OUT` от каталога вызывающего, отказ небезопасных временных путей (`f871215`); `e2e.sh`: `trap cleanup EXIT` | — (автотеста нет; сверено по `plugins/cliproxy/scripts/build.sh:10-34`, `e2e.sh:149`) | Ломающее: `build.sh ./out.so` пишет относительно текущего каталога |

---

## §3 Новые находки вне аудита

Находки, которых нет среди 66 ID, но которые выявлены планировщиками, ревьюерами,
координатором или этой сверкой. «Было в v0.1.0» — дефект присутствует на `55c3157`.

| № | Находка | Критичность (оценка) | Было в v0.1.0 | Поток | Слияние | Регрессионные тесты |
|---|---|---|---|---|---|---|
| Н1 | Порт с ведущими нулями (`h:0443`, `:080`) и неканонические IP-литералы (`127.1`, `0x7f.0.0.1`, `[::ffff:…]`) не совпадали с реестром: запрос обходил `Match`/`Unregistered` и уходил провайдеру без маскирования. Источник: ревью PX-1 (blocker) | High: обход маскирования, класс SEC-PROXY-01 | Да (вероятно, по оценке ревьюера; на `55c3157` порт в `effectivePort` нормализовался `Atoi`, а форк передавал authority как есть) | PX-1 | `4d0563c` | `TestTargetNoncanonicalPort`, `TestTargetAuthorityCatalogAgreement` (`internal/guard/target_e2e_test.go`), `TestRequestTargetAuthorities` (`third_party/go-mitmproxy/proxy/target_test.go`), `TestCatalogRejectsNumericHostAliases` (`console/endpoints/scheme_test.go`) |
| Н2 | TLS-вход и `Connection: close`: `wrapServerConn.Close` закрывал TLS-клиента до доставки ответа, клиент получал unexpected EOF. Источник: отчёт PX-1-fixes, бриф PX-4 | Medium: надёжность, обрыв ответа | Да | PX-4 | `22f1cb5` | `TestTLSEntryConnectionCloseDeliversFullResponse`, `TestProxyKeepAliveAfterPinnedUpstreamCloses` (`third_party/go-mitmproxy/proxy/attacker_test.go`) |
| Н3 | Квадратичный рост постоянной истории `console/store`: полный снимок на каждый `Publish` (1000 ходов × 5 пар ≈ 250 MB на цепочку). Источник: координатор | Medium: диск и DoS | Да | CO-10 | `86b3f42` | `TestDeltaLinearGrowth`, `TestThousandTurnsLinear`, `TestDeltaTampering`, `TestDeltaHintUntrusted`, `TestSchemaV3Migrates` (`console/store/delta_test.go`), `TestStateBaseExternalExchange` (`engine/state_base_test.go`) |
| Н4 | Неатомарный reconfigure плагина: `rules.Reload` публикует дисковые правила до компиляции кандидата; journal sink подключается до factory; factory пишет «startup» в историю до проверки. Источник: исполнитель PL-3, план 06 | Medium: нарушение атомарности отказа (не обход маскирования) | Да | PL-6 | `84e0cf4` | `TestReconfigureCommitsAtomically`, `TestReconfigureRejectedLeavesNoRulesTrace`, `TestReconfigureRejectedLeavesNoJournal`, `TestReconfigureRejectedLeavesNoStartupHistory`, `TestReconfigureStagePanicKeepsPluginUsable` (`plugins/cliproxy/internal/guard/reconfigure_tx_test.go`), `TestPublisherPrepareRejectsBeforeDiskEffects`, `TestReloadTxCloseWithoutCommitLeavesNoTrace` (`console/rulesmgr/reload_tx_test.go`) |
| Н5 | Диагностика исключения выводила неизвестный ключ записи (то есть, возможно, само значение) в `Diagnostic.Field` (`catalog/decode.go` `shapeMismatch`). Без reveal это раскрывало скрытое исключение. Источник: ревью EN-10 (minor, предсуществующее). **Исправлено**: для неизвестного ключа только `exceptions[i]` (`engine/internal/catalog/exception.go:39,99`) | Medium: утечка скрытого исключения в Validate/Draft | Да | EN-10 | `4136b36` | `TestIgnoreExceptionsDiagnosticsDoNotRevealEntries` (`engine/exception_diagnostics_test.go`), `TestValidateDraftExceptionDiagnosticsContainNoValues` (`console/inspector/co4_test.go`) |
| Н6 | Несолёные ревизии как оракул: `Revision` исходников и `Policy.Revision` движка (в `status.policy_revision` и записях журнала) — SHA-256 по скрытым исключениям и примерам; перебором кандидатов можно было подтвердить значение. Источник: ревью CO-4 (2-й и 3-й раунды) | Medium: обход границы reveal | Да | CO-4 (+ поле `PolicySpec.RevisionSalt` в engine) | `046a8b0` | `TestReviewRevisionReplayOracle` (`console/inspector/review_oracle_test.go`), `TestPolicyRevisionStatusAndJournalResistReplay`, `TestLegacyPolicyRevisionsRequireReveal` (`console/inspector/policy_revision_test.go`), `TestRevisionSaltEmptyMatchesLegacyRevision` (`engine/revision_salt_test.go`), `TestRevisionSaltRejectsUnsafeFiles` (`console/rulesmgr/revision_salt_test.go`) |
| Н7 | Неполный список непубличных диапазонов egress: IPv6 вне `2000::/3`, TEST-NET, IPv4 6to4 relay считались публичными. Источник: ревью PX-2 (M1, предсуществующее) | Medium: SSRF-класс в публичном режиме | Да | PX-2 | `bd87c97` | `TestPublicMatrix` (`console/egress/egress_test.go`) |
| Н8 | Остановившееся тело запроса держало соединение и горутину `attacker.server` бессрочно; ранние отказы (407, 421, Requestheaders) зависали на дочитывании тела. Источник: ревью PX-5 (вне брифа) | Medium: DoS, класс DOS-PROXY-12 | Да | PX-5 | `998479d` | `TestRequestBodyIdleTimeout`, `TestEarlyRefusalClosesStalledBody`, `TestHTTP2RequestBodyIdleTimeout` (`third_party/go-mitmproxy/proxy/timeouts_test.go`) |
| Н9 | Паника в `annotate` внутри `entryOp` теряла ссылку и слот допуска; в `finalize` пропускался `Exchange.Finish`. Источник: ревью PL-2 (minor, предсуществующее) | Low | Да | PL-2 | `34d4cc4` | `TestEntryOpAnnotatePanicReleasesAdmission`, `TestFinalizeRecoversAnnotatePanic` (`plugins/cliproxy/internal/guard/table_lifecycle_test.go`) |
| Н10 | `journal.Open` делал `Chmod` по симлинку (та же ошибка, что в SEC-CON-09). Источник: план 03 | Low | Да | CO-7 | `cdccf70` | `TestJournalOpenDoesNotChmodSymlinkTarget` (`console/journal/sqlitefile_test.go`) |
| Н11 | Гонка харнесса e2e: `writer.Close` до `FlowFinished` давал флапающий `TestProviderCredentialsReachProviderNotJournal`. Источник: PX-4, координатор | Тестовый дефект | Да | PX-9 | `44ec50c` | `TestRecordingProviderRejectsForeignTraffic` (`cmd/llm-guard/public_test.go`), `startGuardProxyShutdown` в `internal/guard/testproxy_test.go` |
| Н12 | **Найдено этой сверкой.** Пользовательская документация о сессиях консоли не обновлена после CO-5: `README.md:106`, `docs/configuration.md:385-392`, `MIGRATION.md:300` (§3.1) и строка таблицы `MIGRATION.md:590` (§6) говорят о cookie на 30 дней без серверного отзыва. Код (`console/localauth/session.go:20`) и `docs/console/contract.md:297-302` — 7 дней, выход отзывает все сессии процесса | Low: документация вводит в заблуждение относительно безопасности | Нет (несогласованность внесена CO-5) | FIN: **исправлено** (`README.md`, `docs/configuration.md`, пометки в `MIGRATION.md` §3.1 и §6, пометка в историческом дизайне `docs/superpowers/specs/2026-11-22-…`) | `e6051bb` | — (документация; сверено ревью FIN с `console/localauth`) |
| Н13 | **Найдено этой сверкой.** `scripts/run-public.sh` `valid_ip` принимает IPv4 с ведущими нулями (`001.002.003.004` есть среди допустимых значений `selftest`), а `config.Read` (`netip.ParseAddr`) их отвергает: сгенерированный конфиг не загрузится. Fail-closed, безопасность не затронута | Low: удобство | Нет (валидатор добавлен PX-11) | FIN: **исправлено**, `valid_ipv4` принимает только канонический dotted-quad (совпадает с `netip.ParseAddr`) | `e6051bb` | `TestRunPublicSelftest` (`internal/guard/run_public_selftest_test.go`) запускает `scripts/run-public.sh selftest` |
| Н14 | **Найдено финальной проверкой.** Стенд CPA `plugins/cliproxy/scripts/e2e.sh` создавал `data_dir` плагина через `mkdir -p` с umask вызывающего (`0775` при umask 002). После CO-7 родительский каталог `rules-history.db` не может быть доступен на запись группе (`console/internal/sqlitefile`), и плагин отказывал (fail-closed): все запросы стенда — 503 `engine_unavailable`, утечек нет. С umask 077 стенд зелёный (17 сценариев). Пользовательское требование описано в `MIGRATION.md` CO-7 | Low: тестовая инфраструктура | Нет (внесено CO-7) | FIN: **исправлено**, каталоги данных стенда создаются и сужаются до `0700` | `e6051bb` | `e2e.sh selftest` (umask 002 и существующий каталог `0775`); полный стенд CPA (§8) |
| Н15 | **Найдено финальной проверкой.** Причина отказа сборки движка плагина нигде не видна: в статусе только код `engine_unavailable`, в лог хоста не пишется ничего, хотя сама ошибка понятна (`database directory … has permissions 0775 …; run chmod 700 …`). Проверки CO-7 и PL-4 делают такой отказ после обновления вероятнее | Low: эксплуатация | Да | FIN: **исправлено**, одна строка `slog.Error("engine unavailable")` с кодом и безопасной причиной: ошибки путей и открытия истории правил целиком, для ошибок правил — только код и путь файла слоя (`rules.LayerError.File`), без текста диагностики | `e6051bb` | `TestEngineFailureLogsReason`, `TestEngineFailureLogOmitsRuleValues`, `TestEngineFailureLogNamesBrokenLayer` (`plugins/cliproxy/internal/guard/engine_failure_log_test.go`) |
| Н16 | **Найдено финальной проверкой.** Корневой `go.mod` требует `engine v0.0.0`, а `console/go.mod` — `engine v0.1.0`, поэтому сборка без `go.work` (`GOWORK=off go build ./...`) требует `go mod tidy`. С `go.work` (по умолчанию) всё собирается | Low: упаковка | Да | — (шаг выпуска: подъём версий модулей до v0.1.1, §9) | — | — |

Проверено и признано не дефектом: «BOM-разрыв в `sse.go`» из ревью EN-5 оказался ошибкой
пробы ревьюера (`for range` по строке пропускал байты BOM); закрыт байтовым тестом
`TestLifecycleRawSSESplitBOMPreservesBytes` (`engine/lifecycle_review_test.go`) без правки кода.

Регрессии, внесённые и исправленные внутри потоков до слияния (в v0.1.0 их не было):
PX-1 — `refuseDial` ломал absolute-form `https://` без CONNECT (502); EN-2 — `opaque` на любой
глубине как непроверяемый канал и ложные отказы на URL медиа и hex-ID; CO-1 — миграция до
проверки ключа (блокировка журнала) и отказ `Open` при schema 4 + новая эпоха; CO-5 — выход
без CSRF-токена не работал; EN-4 — пустой `output_text` ломал восстановление; EN-5 — observe
и `count_tokens` с `text/plain` получали `Partial`; PX-7 — `format: auto` терял `Stream` (502);
EN-7/EN-8 — квадратичный CPU в `literalIndex` выше 256 KiB; PX-5 — зависание дочитывания тела
и −17 % пропускной способности h2; PX-4 — SNI в `TestProxyEndToEnd` и отказ userinfo
(откат: userinfo — документированный источник `credentials.userinfo`); PX-10 — примеры
конфигурации с TEST-NET перестали загружаться; EN-3 — `TestRuleScopeWithMaskCache` после EN-2;
CO-6 — `HTTPS_PROXY` перестал действовать для сборок (стал явным `environment_proxy`).

---

## §4 Решения, принятые по умолчанию

Владелец не ответил на вопросы планировщиков; применены умолчания. Для каждого вопроса
указано, что реализовано (сверено с кодом), и что изменится при другом ответе.
Ломающие решения отмечены **[ломающее]**.

### План 01 — прокси

| Вопрос | Реализовано (сверено) | При другом ответе | MIGRATION |
|---|---|---|---|
| **P1.** Закрывать сырые (не TLS и не HTTP) туннели в публичном режиме? | Да: `opts.DenyRawTunnel = true` при публичном режиме (`cmd/llm-guard/main.go:160`, `third_party/go-mitmproxy/proxy/tunnel.go:89`). Локальный режим без изменений. **[ломающее]** SSH и прочие протоколы через публичный прокси — только через `intercept.bypass` | «Нет»: убрать одну строку `main.go:160`; исправление `IsTls` остаётся. Тогда не-TLS поток в публичном режиме снова идёт мимо аддонов | [PX-1](../../MIGRATION.md#аудит-v010-px-1-цель-запроса-и-туннели) |
| **P2.** Сменить глобальный умолчательный `provider_credentials` на `block`? | Нет: умолчание `allow` (`internal/config/config.go:103`); `block` только в публичном примере и `run-public.sh` | «Да»: поменять умолчание в `config.go:103` и плагине — **ломающее** для локальных конфигов без явного значения (MCP-учётные данные в теле перестанут доходить до провайдера) | [PX-11](../../MIGRATION.md#аудит-v010-px-11-публичный-профиль-и-скрипты) |
| **P3** (вопрос 4 плана). Статус при отказе upstream в WS-апгрейде | `502 upstream_refused_upgrade` без тела и заголовков провайдера (`websocket.go:326`). **[ломающее]** вместо прежнего пустого 200 | «Передавать исходный 401/403/429»: меняется только `writeUpgradeFailure` (статус ≥ 400 без тела); SDK смогут различать повтор и отказ | [PX-3](../../MIGRATION.md#аудит-v010-px-3-websocket-api-форка-и-ошибки-соединения) |
| Вопрос 3 плана (окружение исполнителей) | Решено координатором: `env-audit.sh` исправлен (тулчейн `go1.26.10`, офлайн) | Не влияет на продукт | — |

### План 02 — движок

| Вопрос | Реализовано (сверено) | При другом ответе | MIGRATION |
|---|---|---|---|
| **E1.** Строгие типизированные опции с отказом? | Да: число/флаг — скаляр; перечисления, модели, структуры — токены `[A-Za-z0-9._:/-]` 1–256 байт, `@` не допускается; находка правила в опции → отказ (`TestShapesTypedOptions`). **[ломающее]** произвольный текст в `temperature`, `tool_choice`, `safetySettings` и т.п. → `unsupported_input` | «Читать опции правилами»: полнота без отказов, но риск ложного маскирования имени модели и 400 от провайдера. «Разрешить `@` в `model`»: расширить набор символов токена | [EN-2](../../MIGRATION.md#аудит-v010-en-2-закрытые-формы-запросов) |
| **E2.** Неизвестный тип инструмента читать целиком, а не отказывать? | Да: `TestUnknownToolTypeIsReadWhole` (`engine/internal/protocol/tools_shapes_test.go`); для частей и элементов разговора неизвестный тип по-прежнему отказывается | «Отказывать»: новые hosted-инструменты провайдеров будут блокироваться до обновления реестра | [EN-3](../../MIGRATION.md#аудит-v010-en-3-инструменты-и-json-schema-на-формах) |
| **E3.** Удалить формат `~g…~`? | Да: формат удалён (`TestTildeIsNotAMarker`). **[ломающее]** только для историй из сборок до `849126b` | «Оставить»: вернуть распознавание со строгой регуляркой из 7 известных кодов | [EN-7](../../MIGRATION.md#аудит-v010-en-7-удаление-тильда-маркеров) |
| E4, E5 (координатору: порядок EN-9 и плагина, размер EN-2) | EN-9 слит до PL-3; EN-2 выполнен в одном потоке с тремя раундами исправлений | Не влияет на продукт | — |
| **E6.** SEC-CON-08: флаг движка или фильтрация в консоли? | Флаг движка `PolicySpec.IgnoreExceptions` (EN-10), консоль использует его (`console/inspector/editor.go:264-269`). Аддитивное API `engine`, нужен тег `engine` раньше `console` | «Фильтрация в консоли» (`SpecWithoutExceptions` в `rulesmgr`): без изменения API движка, но `Evaluate` и паки пришлось бы фильтровать отдельно | [EN-10](../../MIGRATION.md#аудит-v010-en-10-компиляция-политики-без-исключений) |

### План 03 — консоль

| Вопрос | Реализовано (сверено) | При другом ответе | MIGRATION |
|---|---|---|---|
| **Q1.** Миграция соли журнала: перенос или ротация? | Перенос: `value_salt` → `fingerprint.key`, вердикты и счётчики сохранены (`console/journal/analytics.go:77-93`). **[ломающее]** schema 5, откат бинарника невозможен | «Ротация»: новый ключ и удаление `verdicts` и отпечатков в `hits` — потеря разметки, зато полный разрыв со старыми бэкапами | [CO-1](../../MIGRATION.md#аудит-v010-co-1-журнал-schema-5-и-безопасное-обслуживание) |
| **Q2.** Сессии: выход для всех, вход после рестарта, 7 дней? | Да: `sessionTTL = 7 * 24h` (`console/localauth/session.go:20`), выход меняет поколение и отзывает все cookie процесса, после рестарта нужен вход. **[ломающее]** удалены `SessionPolicy` и настраиваемый TTL в `localauth.New`/`inspector.RequireKey` | «30 дней»: одна константа. Отзыв по одной сессии потребует серверного реестра | [CO-5](../../MIGRATION.md#аудит-v010-co-5-сессии-и-вход-консоли) |
| **Q3.** SEC-CON-08, правило B: вырезать исключения в `rulesmgr` или флаг движка? | Флаг движка (см. E6) | см. E6 | [CO-4](../../MIGRATION.md#аудит-v010-co-4-правила-и-reveal) |
| **Q4.** Конвенция `MIGRATION.md` | Каждый поток дописывает «## Аудит v0.1.0, <поток>: <название>» в конец файла (решение координатора, вместо общего раздела с `###`) | Перегруппировать разделы при выпуске | — |
| **Q5.** SEC-CON-07 понижен до P3 | Поток CO-6 выполнен полностью. **[ломающее]** сборки правил по умолчанию — только публичные IP и без прокси из окружения (`private_network`, `environment_proxy` явно); вебхук `http` — только loopback-IP | «Источники могут быть недоверенными»: объём работ тот же, менялся бы только приоритет | [CO-6](../../MIGRATION.md#аудит-v010-co-6-исходящие-соединения-сборок-правил-и-вебхука) |

### План 04 — плагин

| Вопрос | Реализовано (сверено) | При другом ответе | MIGRATION |
|---|---|---|---|
| **B1** (В1). Права `portal.tls_key` | Отвергается `perm & 0o027` (0600 и 0640 допустимы), симлинки разрешены (`portal_plan.go:69`). **[ломающее]** Kubernetes Secret с `defaultMode` 0644 отвергается | «Строго 0600»: одна константа `0o027` → `0o077`; сломает схему `0640 root:ssl-cert` | [PL-3](../../MIGRATION.md#аудит-v010-pl-3-предвалидация-портала-и-конфигурации) → `docs/plugins/cliproxy.md#аудит-v010` |
| **B2** (В2). Ошибка `portal.*` при первом старте | LLM-трафик идёт, портал `portal_unavailable` (`TestPortalInvalidOnFirstStartKeepsLLMTraffic`); при reconfigure кандидат отклоняется, прежний портал сохраняется | «Ошибка всей конфигурации»: плагин отказывает во всём трафике до исправления `portal.*` | то же |
| В3, В4 (координатору) | Приоритеты SEC-PLG-01/REL-PLG-02 понижены до P1 без влияния на порядок; требования к `journal.Open` переданы консольному плану | Не влияет на продукт | — |

### План 05 — CO-10

| Вопрос | Реализовано (сверено) | При другом ответе | MIGRATION |
|---|---|---|---|
| **1.** Аддитивное API `StateSnapshot.WithBase/Base` | Добавлено (`TestStateBaseExternalExchange`, `engine/state_base_test.go`); `api.txt` `TestPublicSurface` не изменился. Нужна новая минорная версия `engine` | «Без изменения API»: дельта только от головы цепочки, ветвления пишут полные снимки | [CO-10](../../MIGRATION.md#аудит-v010-co-10-линейное-хранение-истории) |
| **2.** `MaxDeltaDepth` по умолчанию | **Отличается от плана:** план предлагал 1024, реализовано `min(32, MaxEntriesPerChain)` (`console/store/store.go:90-91`). Координатор согласовал 32 после замера (при 1024 `LoadLatest` был ~20× медленнее). Цена: периодические полные узлы, объём ≈ m·[k + k²/66]; 10 000 ходов × 5 пар ≈ 0,8–0,9 ГБ на цепочку | «1024»: почти линейный объём на длинных диалогах ценой медленного `Load`; альтернатива — геометрические контрольные точки (follow-up) | то же |
| **3.** Раздутые старые БД: документация или команда | Только документация (офлайн `VACUUM`) | «Команда»: `llm-guard history-compact` | то же |
| **4.** Обновлять все процессы на одной БД одновременно | Да. **[ломающее]** schema 4, старый процесс получает `ErrCorrupt` на цепочках с дельтами | Иначе нужен режим совместимости записи (полные снимки) на переходный период | то же |

### План 06 — PL-6

PL-6 влит как `84e0cf4`; умолчания сверены по коду слияния.

| Вопрос | Реализовано (сверено по `84e0cf4`) | При другом ответе | MIGRATION |
|---|---|---|---|
| **Q1.** Дисковые правила валидны, но не компилируются вместе с новым cfg | Кандидат отклоняется целиком (`TestReconfigureRejectedLeavesNoRulesTrace`). Решение координатора по ревью: ошибка записи на диск в `Stage` — это `DiskErr`, cfg применяется с работающим снимком (`plugins/cliproxy/internal/guard/engine.go:432`, `TestReconfigureStageFailureKeepsConfigAvailable`). **[ломающее]** API `rulesmgr` и `guard.Engine` | «Применить cfg с прежним снимком, дисковые правила оставить непринятыми»: ближе к прежнему поведению, но вторая компиляция и сложнее правило отказа | [PL-6](../../MIGRATION.md#аудит-v010-pl-6-атомарный-reconfigure-плагина) |
| **Q2.** Закрывать остаточный риск «старые настройки runtime + новая политика»? | Только документировать (`docs/plugins/cliproxy.md`, «Известные ограничения») | Нужен API `engine` `Begin` с закреплённой ревизией и отдельный поток | то же |
| **Q3.** Отдельный триггер истории `reconfigure`? | Нет, остаётся `signal` (MIGRATION PL-6) | Меняется только подпись в истории и UI | то же |

### Прочие решения координатора, влияющие на поведение

- **Неизменяемые значения (EN-2).** Правила для неизменяемых позиций выбираются по
  `scope.immutable`; по умолчанию только категория SECRETS, `uri_components` исключено,
  добавлено узкое `url_query_signature`. Другой ответ («все правила»): больше ложных отказов
  на URL медиа и hex-ID (blocker ревью EN-2). **[ломающее]** опции и ключи с находкой → отказ.
- **Userinfo в цели запроса** не отвергается: это документированный источник
  `credentials.userinfo` (откат дополнения к PX-4).
- **Канонический authority (PX-1, PX-4).** Неканонические IP, ведущие нули в порту и
  не-ASCII authority → 400 `invalid_authority`; не-ASCII хосты реестра — ошибка загрузки.
  **[ломающее]**
- **Ключи в локальном режиме (PX-9).** Заданные `LLM_GUARD_PROXY_KEY`/`LLM_GUARD_ADMIN_KEY`
  проверяются и в локальном режиме. **[ломающее]**
- **Бюджет шифрований (CO-8)** считает сохранённые шифротексты (откат транзакции не
  тратит бюджет); автоматической ротации нет.
- **Соль ревизий (CO-4).** Ревизии получают префикс `s1-` и меняются один раз при
  обновлении; несолёные исторические ревизии скрыты без reveal. **[ломающее]** для
  клиентов, кэширующих CAS-ревизию.

---

## §5 Ломающие изменения

Все разделы — в [MIGRATION.md](../../MIGRATION.md), в конце файла, с заголовками
«## Аудит v0.1.0, <поток>: <название>». Изменения плагина подробно — в
[docs/plugins/cliproxy.md, «Аудит v0.1.0»](../plugins/cliproxy.md#аудит-v010).

| Поток | Что ломается | Раздел |
|---|---|---|
| PX-1 | Схемы кроме `http`/`https` (и `ws`/`wss` при upgrade) → 400; несовпадение схемы и туннеля → 421; сырые туннели в публичном режиме закрыты; неканонические порт и IP → 400; числовые IPv4-имена в YAML — ошибка загрузки | [PX-1](../../MIGRATION.md#аудит-v010-px-1-цель-запроса-и-туннели) |
| PX-2 | При `DialControl` прокси из окружения не используется; `Upstream` + `DialControl` отклоняется; `access.Public` удалён; спец-диапазоны непубличны | [PX-2](../../MIGRATION.md#аудит-v010-px-2-egress-без-обхода-через-окружение) |
| PX-3 | API форка: удалены `WebSocketMessage`, `WebSocketData.Messages`, колбэк `Addon.WebSocketMessage`; отказ апгрейда → 502/504 | [PX-3](../../MIGRATION.md#аудит-v010-px-3-websocket-api-форка-и-ошибки-соединения) |
| PX-4 | TLS ≥ 1.2 с обеих сторон; SNI обязан совпадать с CONNECT; не-ASCII authority → 400 | [PX-4](../../MIGRATION.md#аудит-v010-px-4-tls-перехват-и-keep-alive-прокси) |
| PX-5 | Таймауты по умолчанию в форке; 407/405/403 закрывают соединение; ошибка посреди потока — обрыв транспорта | [PX-5](../../MIGRATION.md#аудит-v010-px-5-таймауты-прокси-и-ошибки-потоковой-доставки) |
| PX-6 | API форка: удалены SSE-рекордер, `DecodedBody`, `InstanceLogger` и связанные опции | [PX-6](../../MIGRATION.md#аудит-v010-px-6-удаление-записей-трафика-из-форка) |
| PX-7 | Потоковость задаётся полем `stream: true` в реестре, а не суффиксом пути | [PX-7](../../MIGRATION.md#аудит-v010-px-7-content-encoding-и-наблюдаемость-guard) |
| PX-8 | Новые файлы CA 0700/0600 (существующие не меняются) | [PX-8](../../MIGRATION.md#аудит-v010-px-8-хранение-mitm-ca-и-обновление-leaf) |
| PX-9 | Каталог истории 0700; все ключи попарно различны; ключи проверяются и в локальном режиме | [PX-9](../../MIGRATION.md#аудит-v010-px-9-ключи-и-каталог-истории) |
| PX-10 | `tls.acme_ip.ip` — только публичный IP (TEST-NET из примеров отвергается); строгий `directory` | [PX-10](../../MIGRATION.md#аудит-v010-px-10-проверка-acme-и-атомарный-кэш) |
| PX-11 | Публичные профили с `provider_credentials: block`; новая команда проверки консоли | [PX-11](../../MIGRATION.md#аудит-v010-px-11-публичный-профиль-и-скрипты) |
| EN-2 | Типизированные опции с отказом; токены имён функций; необъявленные члены читаются; `rules.Scope.Immutable`; путь ключа `…/~key` | [EN-2](../../MIGRATION.md#аудит-v010-en-2-закрытые-формы-запросов) |
| EN-3 | Инструменты и JSON Schema читаются рекурсивно; синтаксис схем неизменяем; `enum`/`const` могут стать маркерами | [EN-3](../../MIGRATION.md#аудит-v010-en-3-инструменты-и-json-schema-на-формах) |
| EN-4 | Неизвестный тип в ответе читается целиком | [EN-4](../../MIGRATION.md#аудит-v010-en-4-восстановление-ответа-на-общих-формах) |
| EN-5 | Общая классификация `Restore`/`StartStream`; `Auto` по первым байтам | [EN-5](../../MIGRATION.md#аудит-v010-en-5-жизненный-цикл-exchange-и-stream) |
| EN-6 | Возможен `work_budget_exceeded` при строгих лимитах; консольный слой только последним; `DecodeException` — ровно один документ | [EN-6](../../MIGRATION.md#аудит-v010-en-6-бюджеты-проверок-и-отмена-компиляции) |
| EN-7 | Удалён формат `~g…~`; раскладки `opaque_tokens` обязаны исключать `<>[]` | [EN-7](../../MIGRATION.md#аудит-v010-en-7-удаление-тильда-маркеров) |
| EN-9 | `engine.MemoryStoreOptions.MaxBytes` обязателен; новый ключ плагина `history.max_bytes` | [EN-9](../../MIGRATION.md#аудит-v010-en-9-предел-памяти-memorystore) |
| EN-10 | `Policy.Revision()` меняется при `IgnoreExceptions=true` | [EN-10](../../MIGRATION.md#аудит-v010-en-10-компиляция-политики-без-исключений) |
| CO-1 | Журнал schema 5, `fingerprint.key`, `KeyProvider.FingerprintKey`; `journal-maintain` без `--ttl`; `Open` не чистит по TTL | [CO-1](../../MIGRATION.md#аудит-v010-co-1-журнал-schema-5-и-безопасное-обслуживание) |
| CO-3 | Компактный JSON и бюджет 512 KiB в разборе диалога | [CO-3](../../MIGRATION.md#аудит-v010-co-3-ограничение-разбора-диалога) |
| CO-4 | Reveal для примеров правил; `Content-Type: application/json`; `RuleControl.DeleteRuleAtVersion`; соль ревизий `.revision-salt` и `PolicySpec.RevisionSalt` | [CO-4](../../MIGRATION.md#аудит-v010-co-4-правила-и-reveal) |
| CO-5 | Cookie 7 дней, выход отзывает все сессии, вход после рестарта; удалён `SessionPolicy`; лимит входов; строгий management origin | [CO-5](../../MIGRATION.md#аудит-v010-co-5-сессии-и-вход-консоли) |
| CO-6 | Вебхук `http` только на loopback-IP; сборки правил — публичные IP и без прокси окружения по умолчанию | [CO-6](../../MIGRATION.md#аудит-v010-co-6-исходящие-соединения-сборок-правил-и-вебхука) |
| CO-7 | Отказ симлинков и широких прав у SQLite-файлов и каталогов; `journal` больше не делает `chmod`; `store.Open` оборачивает `ErrStorage` | [CO-7](../../MIGRATION.md#аудит-v010-co-7-безопасное-открытие-sqlite-файлов) |
| CO-8 | `console/store` schema 3, бюджет 2³⁰, `ErrRotationRequired` | [CO-8](../../MIGRATION.md#аудит-v010-co-8-бюджет-шифрований-истории) |
| CO-10 | `console/store` schema 4, дельты; одновременное обновление процессов; откат только из бэкапа | [CO-10](../../MIGRATION.md#аудит-v010-co-10-линейное-хранение-истории) |
| PL-1 | Конфликт маршрутов закрывает M/S с 503, включая `X-Management-Key` | [PL-1](../../MIGRATION.md#аудит-v010-pl-1-самопроверка-маршрутов-портала) |
| PL-3 | Неверный `portal.*` при reconfigure отклоняет кандидата; отрицательные лимиты — ошибка; `rules.layers[].path` только под `data_dir`; права `tls_key` | [PL-3](../../MIGRATION.md#аудит-v010-pl-3-предвалидация-портала-и-конфигурации) |
| PL-4 | `data_dir/keys` 0700, ключи — обычные файлы ≤ 0600 без симлинков | [PL-4](../../MIGRATION.md#аудит-v010-pl-4-безопасная-загрузка-ключевых-файлов) |
| PL-5 | `build.sh` с относительным `OUT` пишет от каталога вызывающего | [PL-5](../../MIGRATION.md#аудит-v010-pl-5-граница-c-abi-и-скрипты-сборки) |
| PL-6 | Отклонённый reconfigure ничего не меняет; дисковые правила и cfg принимаются вместе. API: `rulesmgr.Publisher` возвращает `commit`, `BeginReload`/`ReloadTx` (`Stage` → `Commit` → `Close`), `guard.Engine.Prepare` вместо `Reconfigure`, `Resources.Fingerprinter` — функция | [PL-6](../../MIGRATION.md#аудит-v010-pl-6-атомарный-reconfigure-плагина) |

Без ломающих изменений: EN-1, CO-2, CO-9 (разделы есть, «действий не требуется»),
PL-2 (раздела нет), EN-8 (описан в разделе EN-7).

---

## §6 Остаточные риски и follow-up

Источник: `reports/` и `reviews/` — каталоги `/home/user/llmguard-research/audit-fix/`,
`coordinator.md` — журнал координатора там же. Оценка: **Средний** — стоит решить до
выпуска или явно принять; **Низкий** — можно оставить; **Косм.** — косметика.
Статус nits сверен с кодом там, где это отмечено «(сверено)»; остальные взяты из
итогового раунда ревью и в коде не перепроверялись.

### Follow-up координатора

| Пункт | Источник | Оценка |
|---|---|---|
| Исключить loopback из общего окна переполнения лимитера входа (CO-5): при полностью заблокированной карте локальный администратор получает 429 | `coordinator.md` (CO-5), `reviews/CO-5.md` | Низкий |
| Геометрические контрольные точки для линейного хранения истории вместо фиксированного `D=32` (квадратичный остаток k²/(2·33) на очень длинных цепочках) | `coordinator.md` (CO-10), `reports/CO-10.md`, `reviews/CO-10.md` | Средний для сессий > 1000 ходов |
| `go mod tidy` в `third_party/go-mitmproxy` при выпуске (нужна сеть: `x/net v0.61.0` нет в кэше); убрать неиспользуемые `brotli`, `klauspost/compress`, `samber/lo`, `tidwall/match` | `coordinator.md` (PX-6), `reviews/PX-6.md` nit 3 | Низкий, шаг выпуска |
| nits PX-9: нет постоянного теста на второй SIGINT; порядок «фоновые задачи после дренажа» не покрыт мутационным тестом; первый сигнал во время долгого запуска не прерывает загрузку | `reviews/PX-9.md` (повторное ревью) | Низкий |
| Полный прогон после `ce6ea6a` — **выполнен**: финальная проверка на `84e0cf4` и перепроверка после FIN (§8) | `coordinator.md` | Закрыто |
| `go mod tidy` корневого модуля при подъёме версий до v0.1.1 (Н16) | финальная проверка | Низкий, шаг выпуска |

### Остатки из отчётов (задокументированы)

| Пункт | Источник | Оценка |
|---|---|---|
| EN-2: ПДн в неизменяемых строках не маскируются: `speaker`/`voiceName` Gemini TTS, email в query URL медиа (`https://x.test/a.png?u=ada@lab.test`); описано в `docs/engine/contract.md` | `reports/EN-2-fixes-3.md`, `reviews/EN-2.md` T3 | Средний: решение владельца об уровне гарантии |
| CO-4: при отсутствующем или read-only `ruleDir` соль ревизий процессная (меняется при рестарте); уже раскрытые несолёные хеши не отозвать; сторонний хост без соли сам отвечает за ревизию | `reviews/CO-4.md` «Остаточные ограничения», `reports/CO-4-policy-revision.md` | Низкий |
| PL-6: обмен, допущенный на старом runtime перед коммитом, может выполнить `Begin` после `engine.Reload` и получить новую политику при старых `strict`/`tenant`/`limits`/`history` (было и до потока) | `docs/audit/plan/06-pl-6.md` §2, `reports/PL-3.md` | Низкий; закрытие требует API `engine` (Q2) |
| DOS-PROXY-12: bypass- и сырые туннели, WS-сессии без idle-лимита и не закрываются `Close`/`Shutdown` (`docs/running.md:279`) | `reviews/PX-5.md` nit 3 (сверено) | Низкий (нужна аутентификация прокси) |
| EN-9: общий бюджет `MemoryStore` без квоты на scope; у прокси лимит — константа | `reviews/EN-9.md` nits 2, 4 | Низкий |
| SEC-CON-05: за reverse proxy все клиенты делят один IP и лимит | `MIGRATION.md` CO-5 | Низкий |
| CO-7: предки каталога БД должны быть доверенными; права существующих `-wal`/`-shm` не проверяются | `reviews/CO-7.md` minor 2, 3; `MIGRATION.md` CO-7 | Низкий |
| CO-8: нет автоматической ротации; расход до обновления неизвестен | `MIGRATION.md` CO-8 | Низкий |
| SEC-CON-01: старые бэкапы `journal.db` содержат соль | `MIGRATION.md` CO-1 | Низкий; при утечке — пересоздать журнал |
| PX-2: `SetUpstreamProxy` — доверенный обход egress-политики | `reviews/PX-2.md` N3 | Низкий (программный API) |
| PL-1: перехвативший маршрут плагин может вернуть пробу эхом | `reviews/PL-1.md` nit 4 | Низкий (ограничение дизайна) |

### Неисправленные nits ревью

| Пункт | Источник | Оценка |
|---|---|---|
| `run-public.sh`: `valid_run_dir` пропускает `%` (systemd раскроет `%h`) (сверено) | `reviews/PX-8-11.md` nit 3 | Низкий |
| `self_sign_ca_test.go` использует `syscall.Umask` без build tag — не соберётся на Windows (сверено) | `reviews/PX-8-11.md` nit 6 | Косм. (CI под Windows нет) |
| `securefs.OwnerDir` проверяет через `os.Stat`, то есть следует симлинку каталога (сверено) | `reviews/PX-10.md` nit 2 | Низкий |
| `ValidBrowserOrigin` принимает хост в верхнем регистре (сверено); `Blocked` при полной карте | `reviews/CO-5.md` (повторное ревью) | Косм. |
| PL-3: при успешной замене старый портал дренируется с `pctx` вызова (сверено, `portal.go:224`); TLS-пара проверяется и без `listen` | `reviews/PL-3.md` nits 3, 4 | Низкий |
| PL-4: нет проверки владельца (uid) каталога и файла; окно между `CheckDir` и `open` | `reviews/PL-4.md` nits 2, 3 | Низкий |
| PL-5: автотесты покрывают только хелперы ABI; неуспешный повторный init оставляет прежний транспорт | `reviews/PL-5.md` nits 4, 5 | Низкий |
| PL-2: `spawn(nil, …)` не считает паники; AST-исключение по имени `Spawn` без проверки получателя | `reviews/PL-2.md` nits 4, 5 | Косм. |
| PX-4: гонка между проверкой `closed` и `client.Do`; downstream живёт после idle-закрытия upstream; eager-режим и клиент с TLS ≤ 1.1 | `reviews/PX-4.md` nits 5, 7, 8 | Низкий |
| PX-1: `canonicalHost` в `console/endpoints/match.go`; `numericHost` продублирован в форке и консоли (согласие держит только корневой тест) | `reviews/PX-1.md` (повторное ревью) | Низкий |
| PX-3: штатный close внутри фрагментированного сообщения логируется как ошибка | `reviews/PX-3.md` | Косм. |
| PX-7: `upgradeDelivery`; повтор raw deflate в `decoder` | `reviews/PX-7.md` nits 2, 3 | Косм. |
| EN-3: ключ неизвестного ключевого слова схемы неизменяем; URL hosted-инструментов маскируемы (кроме исправленного `externalApi.endpoint`) | `reviews/EN-3.md` nits 3, 4 | Низкий |
| EN-4: паритетный тест не обходит члены Chat и `chatToolCalls`; спец-случай JSON в `redaction.part`; дубль проверки подписей Gemini | `reviews/EN-4.md` nits 3–5 | Косм. |
| EN-5: BOM вырезается из прогресса только в Auto+restore; расхождение восстановителей на теле из пробелов | `reviews/EN-5.md` nits 2, 3 | Косм. |
| EN-6: wall-clock порог в `TestEvaluateSnippetIsWindowed`; искусственный кейс `unsupported` в `TestEvaluateExamplesReportsReason` | `reviews/EN-6.md` nits 2, 3 | Косм. |
| CO-1: `Inspect` с `immutable=1` при работающем хосте | `reviews/CO-1.md` R2 | Низкий |
| CO-3: пороги времени и памяти в тесте | `reviews/CO-3.md` nit 4 | Косм. |
| CO-4: `TestServicesDraftCompilesOnce` нестабилен под `-race` на загруженной машине | `reviews/CO-4.md` nit 4 | Косм. |
| CO-6: тройной `checkRedirect` при `client == nil`; семантика «восстановлено» после переполнения очереди; снятие `Authorization` проверено без `http.Client` | `reviews/CO-6.md` nits 4–6 | Косм. |
| CO-9: удаление legacy `ActionsFile` без fsync каталога; подтест `pack` не доказывает sync после rename; глобальные подмены в тесте; сценарий истории в `browser.mjs` не регрессионный | `reviews/CO-9.md` nits 1–4 | Низкий |
| CO-10: конкурентная запись двух процессов в одну цепочку покрыта только двумя `Store` в одном процессе | `reviews/CO-10.md` nit 4 | Низкий |

---

## §7 Расхождения

Главный результат сверки. **ID без правки или без регрессионного теста, а также
правок, закрывающих только симптом, не найдено**: ни один ID не помечен «Требует
проверки». Для каждого ID в §2 указаны место правки и тест, найденные на `HEAD`.
Ниже — всё, что не сходится с отчётами, планами или документацией.

1. **Нет Go-регрессии для трёх ID со скриптами.** `SEC-SCRIPT-11` и `LOW-SCRIPT-23`
   проверяются только `scripts/run-public.sh selftest` (`scripts/run-public.sh:369-509`);
   `LOW-PLG-08` (`plugins/cliproxy/scripts/build.sh`, `e2e.sh`) не покрыт ничем, кроме
   ручного прогона ревьюера PL-5. Правки в скриптах сверены. Где смотрел: `git diff
   1177c91^1 1177c91`, `git diff ceb4cbc^1 ceb4cbc` — новых `_test.go` для скриптов нет.
   **После FIN:** `TestRunPublicSelftest` (`internal/guard/run_public_selftest_test.go`)
   запускает `scripts/run-public.sh selftest` в `go test ./...`, так что `SEC-SCRIPT-11` и
   `LOW-SCRIPT-23` проверяются автоматически. `LOW-PLG-08` по-прежнему без Go-теста, но
   `build.sh` и `e2e.sh` целиком отработали в финальной проверке (§8): сборка c-shared с
   проверкой экспорта и полный стенд CPA.

2. **Имена тестов в отчётах не совпадают с деревом:**
   - `reports/EN-2.md`: `TestShapesOpaqueTokensAtEveryDepth` — нет. После blocker ревью
     EN-2 (opaque на любой глубине) заменён на `TestShapesUnlistedOpaqueNamesAreRead`
     (`engine/internal/protocol/shapes_test.go`).
   - `reports/EN-7-8.md`: `TestLiteralIndexLargeTextStaysLinear` — нет. Заменён на
     `TestLiteralIndexManyAliasesScalesLinearly`
     (`engine/internal/maskcore/literal_index_test.go`), см. `reports/EN-7-8-fixes.md`.
   - Аудит и `reviews/PX-5.md`: `TestReplyAbortsTransportOnStreamReadError` — нет;
     фактически `TestReplyAbortsOnStreamError` (h1) и `TestHTTP2ReplyAbortsOnlyStream`
     (h2) в `third_party/go-mitmproxy/proxy/timeouts_test.go`.
   - Временные пробы ревьюеров `TestReview*` из `reviews/{PX-1,PX-3,PX-7,PX-9,CO-10,
     EN-10,PL-4,PL-6}.md` в дерево не попали — ожидаемо, они удалены. При этом пробы
     EN-2, EN-3 и CO-4 закоммичены как постоянные тесты (`engine/request_shapes_review*_test.go`,
     `TestEN3Review*` в `engine/tools_shapes_test.go`, `console/inspector/review_oracle_test.go`).
   - Тесты из `reports/PL-6*.md` есть в `84e0cf4` (сверено `git grep <тест> 84e0cf4`).

   Как проверял: все `Test*`/`Fuzz*` из `reports/*.md` и `reviews/*.md` сверены со списком
   `func Test…` дерева (`git grep '^func (Test|Fuzz)'`); префиксы из шаблонов `-run` отброшены.

3. **Тесты, которые проходят и на старом коде** (правка на месте, но тест её не доказывает):
   - **Уточнение координатора:** `TestStreamedArgumentsRestoreOutOfOrderEdits` (BUG-ENG-01)
     в этот список не входит. На базе он красный (`reviews/EN-1.md:43`). Слабость была
     другой: проверялось только `len(Restored())`, без `Path`/`Original`/`SourceParts`
     (`reviews/EN-1.md` nit 2). Исправление дефекта — совместная сортировка
     `sort.SliceStable(order)` в `WireStream.restore` (`wire_stream.go:554`, `eb04ed2`);
     сортировка в `flush` (строка 414) была и до аудита. Поток FIN усилил тест: для Chat
     и Claude `input_json_delta` проверяются `Path`, `Original`, склейка `SourceParts` и
     `Result`; без `sort.SliceStable(order)` тест красный (`fin-stream-mutation-red.log`).
   - `TestRewrapWaitsForConcurrentWriter` (PERF-CON-02) — охранный, согласован координатором.
   - Сценарий истории в `console/ui/browser.mjs` (LOW-CON-16 п.10) проходит и на старом коде
     (`reviews/CO-9.md`). Правка сверена: страницы — отдельный компонент `HistoryPage`
     (`console/ui/web/history.js:108`).
   - `TestVerifyChecksStateBeforeHashing` (LOW-ENG-19.1) поведенчески проходил на базе;
     после ревью добавлена AST-проверка порядка (`engine/lifecycle_review_test.go:74`).
     Сверено с `55c3157`: там `sha256.Sum256` шёл до `switch`, на `HEAD` — после.

4. **Документация о сессиях консоли противоречит коду (Н12).** `README.md:106`,
   `docs/configuration.md:385-392`, `MIGRATION.md:300` (§3.1) и `MIGRATION.md:590` (§6
   «Решения владельца») описывают cookie на 30 дней и отсутствие серверного отзыва.
   Код (`console/localauth/session.go:20`), `docs/console/contract.md:297-302` и раздел CO-5
   в `MIGRATION.md` — 7 дней и отзыв всех сессий при выходе. Поток CO-5 обновил только контракт.
   **Исправлено потоком FIN** (Н12).

5. **Шапка `docs/audit/README.md` расходится со спецификациями.** «1 Critical, 17 High,
   21 Medium, 27 Low/суб-дефектов, объединённых в 13 Low-спецификаций». По заголовкам
   документов 01–04 и таблице навигации того же README: 1 Critical, 20 High, 29 Medium,
   16 Low; Low-спецификаций 16. Сумма 66 совпадает. Где смотрел: строки
   `**Критичность:**` в `docs/audit/0[1-4]-*.md`. Шапку README по условию задачи не правил.

6. **Умолчание CO-10 отличается от плана.** `docs/audit/plan/05-co-10.md` §5 и запись
   координатора «MaxDeltaDepth 1024» против реализации `min(32, MaxEntriesPerChain)`
   (`console/store/store.go:90-91`). Отклонение согласовано координатором после замера
   (`reports/CO-10.md`) и описано в MIGRATION, но в плане и в журнале координатора как
   принятое умолчание по-прежнему стоит 1024. Вынесено владельцу (§4, план 05, вопрос 2).

7. **Интеграционные прогоны в логах не покрывают семь последних слияний.** Последний
   полный прогон с логом — на `ce6ea6a`. После него влиты CO-6, PX-8+11, PX-6, EN-7+8, CO-10,
   PL-5, PL-6; координатор гонял тесты затронутых пакетов. **Закрыто:** финальная проверка
   на `84e0cf4` и перепроверка после FIN (§8).

---

## §8 Проверка

### Интеграционные прогоны

Скрипт `integration-test.sh <rev> <log>`: `go vet` и `go test -count=1 ./...` в модулях
`engine`, `console`, `plugins/cliproxy` и корне, затем `node --test
console/ui/transport.test.mjs`. Без `-race` по всему модулю (после OOM в 05:44 —
только целевой `-race`). Скрипт не запускал тесты форка (отдельный модуль) и тесты с
тегом `acceptance`; финальная проверка их добавила.

| Ревизия | Время | Что влито к этому моменту | Итог | Лог |
|---|---|---|---|---|
| `4d0563c` | 03:39–03:44 | PL-1, PL-2, PX-1, PX-2, PX-3, EN-1, CO-1, CO-3 | vet и test во всех 4 модулях — exit 0; node — `fail 0` | `integration-4d0563c.log` |
| `22f1cb5` | 04:16–04:21 | + EN-2, EN-5, CO-2, PX-10, PL-4, PX-4 | engine, console, plugin — exit 0; корень: `FAIL llm-guard/internal/guard` — (а) `TestProviderCredentialsReachProviderNotJournal` (гонка харнесса, исправлена в PX-9), (б) `TestRuleScopeWithMaskCache` (10 вызовов детектора вместо 4 после EN-2, исправлено в EN-3); node — `fail 0` | `integration-22f1cb5.log` (имена тестов — по `coordinator.md`, хвост лога обрезан) |
| `44ec50c` | 05:46–05:50 | 22 потока, включая PX-9, CO-7, EN-9 | все 4 модуля — exit 0; node — `fail 0` | `integration-44ec50c.log` |
| `ce6ea6a` | 07:17–07:23 | + PX-7, PL-3, CO-4, CO-5, EN-4, PX-5 | все 4 модуля — exit 0; node — `fail 0` | `integration-ce6ea6a.log` |

Логи лежат в `/home/user/llmguard-research/audit-fix/`. После каждого слияния координатор
дополнительно гонял полные тесты изменённых пакетов (правило с 06:18, после того как
полный пакет форка поймал `TestExtendedConnectRefused` после PX-5 → `8ffe549`).
Полного прогона после CO-6, PX-8+11, PX-6, EN-7+8, CO-10, PL-5 и PL-6 в логах нет; финальную
проверку на `84e0cf4` координатор запустил в 08:37 (`final-verify.sh`), её итог — ниже.

### Финальная проверка

`final-verify.sh 84e0cf4` (журнал `final/logs/summary.tsv` в каталоге координатора). Шаги
строго последовательно, `-p 1`, под общей блокировкой машины, на отдельном worktree.
Отдельно прогнаны браузерные сценарии, форк через корневой модуль и повтор стенда CPA.

| Проверка | Итог | Время |
|---|---|---|
| `gofmt -l` (`cmd`, `internal`, `test`, `engine`, `console`, `plugins`, `scripts`; форк) | чисто | — |
| `go vet ./...` в `engine`, `console`, `plugins/cliproxy`, корне; `-tags 'acceptance loadtest'` | exit 0 | — |
| `go test -p 1 -count=1 ./...`: `engine` / `console` / `plugins/cliproxy` / корень | PASS | 59 / 141 / 40 / 70 с |
| Форк `go-mitmproxy` через корневой модуль: vet, test и `-race` (`cert`, `internal/helper`, `proxy`) | PASS | `proxy`: 18 с, под `-race` 28 с |
| `-tags acceptance`; нагрузочные `TestMaskingLoadTLS` (10 MiB unique, 1 MiB dense) | PASS | 7 с; 4 и 3 с |
| `node --test console/ui/transport.test.mjs` | PASS | 1 с |
| Браузерные сценарии консоли (`console/ui/browser.mjs`: Playwright, Chromium, стенд `console/portal/testdata/browser.go`) | 7/7 PASS | 14 с |
| `scripts/check-engine-module.sh` (`CGO_ENABLED=0`, запрещённые зависимости, внешний потребитель без `replace`) | PASS: 223 пакета; сторонние — только `x/net`, `x/text`, `yaml.v3` | 6 с |
| `plugins/cliproxy/scripts/build.sh` (c-shared) | PASS: экспорт ровно `cliproxy_plugin_init`, `sqlite3_*` — 0 | 7 с |
| `scripts/bench-masking.sh 55c3157 3` (v0.1.0 против `84e0cf4`, `MAX_SLOWDOWN=10`) | PASS: от −3,1 % до +2,5 % CPU | 51 с |
| `go test -race -p 1 -count=1 ./...`: `engine` / `plugins/cliproxy` / `console` / корень / acceptance | PASS | 471 / 414 / 699 / 455 / 19 с |
| Стенд CPA `e2e.sh` (stock `dbe641f` и patched `8db10f9`, `EXPECT=mask`) | umask 002: FAIL (Н14: все запросы — 503 `engine_unavailable`, утечек 0); umask 077: PASS, 17 сценариев | 43 с |
| `GOWORK=off go build ./...` в корне | FAIL: `go.mod` корня требует tidy (Н16, было и в v0.1.0) | — |
| `GOWORK=off` vet и test форка как отдельного модуля | не запускается офлайн: в кэше нет `x/net v0.61.0` (шаг выпуска) | — |

Скорость маскирования (`BenchmarkMaskingCorpus/core`, минимум CPU-времени из трёх раундов):

| Случай | v0.1.0, мс | `84e0cf4`, мс | Изменение |
|---|---:|---:|---:|
| `code/100KiB` | 16,7 | 16,5 | −1,4 % |
| `code/1600KiB` | 245,2 | 251,1 | +2,4 % |
| `logs/100KiB` | 44,2 | 42,9 | −3,1 % |
| `logs/1600KiB` | 733,3 | 740,7 | +1,0 % |
| `ru/100KiB` | 30,6 | 31,3 | +2,5 % |
| `ru/1600KiB` | 491,1 | 497,1 | +1,2 % |

### Перепроверка после FIN

FIN (`e6051bb`) поменял только документацию, скрипты, тесты и логирование отказа сборки
движка в `plugins/cliproxy/internal/guard`. Продуктовый код `engine` и горячий путь он не
трогал, поэтому результаты таблицы выше остаются в силе. Затронутое перепроверено
`postfin-verify.sh e6051bb` (журнал `final/logs-postfin/summary.tsv`), umask вызывающего — `0002`.

| Проверка | Итог | Время |
|---|---|---|
| `gofmt -l`; `go vet` для `internal/guard` корня, `engine/internal/protocol`, `plugins/cliproxy/internal/guard` | чисто | — |
| `go test -count=1`: `internal/guard` корня (включая `TestRunPublicSelftest`) / `engine/internal/protocol` / модуль `plugins/cliproxy` | PASS | 59 / 1 / 42 с |
| `go test -race ./internal/guard` в `plugins/cliproxy` | PASS | 224 с |
| `scripts/run-public.sh selftest`, `plugins/cliproxy/scripts/e2e.sh selftest` | PASS | — |
| `scripts/check-engine-module.sh` | PASS | 6 с |
| Стенд CPA `e2e.sh` с umask 002; сборка `.so`: экспорт ровно `cliproxy_plugin_init`, `sqlite3_*` — 0 | PASS, 17 сценариев (Н14 закрыта) | 84 с |

---

## §9 Выпуск

- Опубликованные теги `v0.1.0` (`engine`, `console`, `plugins/cliproxy`, корневой модуль)
  не двигаются. Исправления предлагается выпустить как **v0.1.1**.
- Порядок тегов при изменении публичных API ([README.md](README.md), «Межмодульные
  зависимости»): `engine` → `console` → `plugins/cliproxy` и корневой модуль. В этом
  выпуске API `engine` меняется аддитивно (`PolicySpec.IgnoreExceptions`,
  `PolicySpec.RevisionSalt`, `StateSnapshot.WithBase/Base`, `DefaultMemoryStoreMaxBytes`)
  и ломающе (`MemoryStoreOptions.MaxBytes` обязателен, `rules.Scope.Immutable`); API
  `console` — ломающе (`localauth.New`, `inspector.RequireKey`, `RuleControl`,
  `KeyProvider.FingerprintKey`, а с PL-6 — `rulesmgr`).
- `console/go.mod` требует `engine v0.1.0`, а `plugins/cliproxy/go.mod` — `console` и `engine v0.1.0`,
  без `replace`; консоль уже использует новые API движка. Поэтому сначала тег `engine`, затем
  подъём версии в `console` и её тег, затем плагин (`coordinator.md`, RELEASE NOTE).
- Перед тегами: `go mod tidy` форка (нужна сеть) и финальная проверка (§8). При подъёме
  версий до v0.1.1 выполнить и `go mod tidy` корневого модуля: сейчас он требует
  `engine v0.0.0`, и сборка без `go.work` падает (Н16, было и в v0.1.0).
- Сейчас ничего не опубликовано: нет push, PR и тегов. Решение о push, PR и тегах — за
  владельцем.

---

## Вопросы владельцу (самые важные)

1. **Уровень гарантии для ПДн в неизменяемых строках (EN-2).** Email в query URL медиа и
   `speaker`/`voiceName` проходят немаскированными. Принять как документированный риск
   или проверять неизменяемые значения всеми правилами (ценой ложных отказов)?
2. **Сырые туннели в публичном режиме (P1)** и **умолчание `provider_credentials` (P2).**
   Оба меняют то, что проходит мимо маскирования.
3. **`MaxDeltaDepth` CO-10:** принять 32 (быстрый `Load`, квадратичный остаток на очень
   длинных цепочках) или вернуться к 1024 / геометрическим контрольным точкам.
4. **Сессии консоли (Q2):** принять ли реализованное — cookie на 7 дней и отзыв всех сессий
   при выходе. Документация уже приведена к коду (FIN, Н12); при другом ответе меняются код
   и документы вместе.
5. **PL-6 Q1:** отклонять ли весь кандидат при несовместимых дисковых правилах и cfg.
