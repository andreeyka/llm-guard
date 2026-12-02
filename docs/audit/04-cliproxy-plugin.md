# Инженерная спецификация исправлений аудита: плагин CLIProxyAPI (`plugins/cliproxy/`)

Настоящий документ содержит детальную инженерную спецификацию по устранению 8 дефектов безопасности, надёжности, валидации конфигурации, границы CGO/C ABI и инфраструктуры сборки/тестирования в `c-shared`-модуле плагина `github.com/andreeyka/llm-guard/plugins/cliproxy` для **CLIProxyAPI (CPA) v8.1.8** (`dbe641f`, `linux/amd64`, стоковый и патченный набор `0001–0009`).

## Сводная таблица находок

| ID | Критичность | Приоритет | Компонент | Краткое описание |
|---|---|---|---|---|
| [SEC-PLG-01](#sec-plg-01) | High | P0 | `internal/guard` (портал) | Обход верификации маршрутов и `route_conflict` через `X-Management-Key`; открытые resource-маршруты при конфликте; `checkRoutes` проверяет только 1 management + 1 resource маршрут |
| [REL-PLG-02](#rel-plg-02) | High | P0 | `internal/guard` (жизненный цикл) | Нерабочий `defer guarded(func() {})` в `retire` и отсутствие `recover()` в фоновых горутинах способны уронить процесс хоста CPA |
| [REL-PLG-03](#rel-plg-03) | Medium | P2 | `internal/guard` (портал / reconfigure) | Передача уже отменённого контекста `pctx` в `replacePortal` при ошибке `configurePortal` вызывает принудительный `ForceClose()` |
| [REL-PLG-04](#rel-plg-04) | Medium | P2 | `internal/guard` (таблица обменов) | Гонка жизненного цикла в `interceptAfter` допускает конкурентный вызов `Exchange.BindAttempt` одновременно с `Exchange.Finish` |
| [SEC-PLG-05](#sec-plg-05) | Medium | P2 | `internal/guard`, `internal/history` | Пробелы проверки прав каталога/файла и TOCTOU для `data_dir/keys/*` и `portal.tls_key` |
| [BUG-PLG-06](#bug-plg-06) | Medium | P2 | `internal/guard` (конфигурация) | Отсутствует проверка `journal.ttl < 0`, предвалидация `portal.*` до reconfigure и защита `rules.layers[].path` от абсолютных путей и выхода через симлинки |
| [LOW-PLG-07](#low-plg-07) | Low | P3 | `main.go`, `internal/abi` | Гигиена границы CGO/C ABI: несинхронизированный `g_host`, проверки `host`/`abi_version`, `C.GoString` до `recover()`, `request == nil && requestLen > 0`, лимит `maxABIBytes` 2 GiB, игнорирование `rc != 0` при `{"ok":true}` |
| [LOW-PLG-08](#low-plg-08) | Low | P3 | `scripts/build.sh`, `scripts/e2e.sh` | Неэкранированный `$HERE` в `-ldflags` при сборке `.so` и отсутствие `trap stop EXIT` в сквозном стенде |

### Общие инварианты для всех исправлений

1. **Совместимость с CPA v8.1.8 (стоковый и патченный `0001–0009`)**: плагин обязан оставаться собираемым против стокового `github.com/router-for-me/CLIProxyAPI/v8 v8.1.8` без изменения публичного C ABI (`cliproxy_host_api`, `cliproxy_plugin_api`, `pluginabi.ABIVersion`) и сохранять полную работоспособность на стоковом `dbe641f`, минимальном патченном (`0001–0007`) и полном патченном (`0001–0009`) хостах.
2. **Единственный экспортируемый символ**: линкерный version-script [exports.map](../../plugins/cliproxy/exports.map) и проверка в [build.sh](../../plugins/cliproxy/scripts/build.sh) обязаны гарантировать, что в `llm-guard.so` экспортируется **ровно один** глобальный символ — `cliproxy_plugin_init`, и **ноль** символов `sqlite3_*` или вспомогательных C-функций (все добавленные в `main.go` C-функции и переменные обязаны иметь квалификатор `static`).
3. **Fail-closed при сбоях**: ни один panic, ошибка декодирования, сбой хоста или невалидная конфигурация не должны приводить к падению процесса CPA или молчаливому пропуску необработанных данных.
4. **Актуализация документации**: изменения поведения и контрактов отражаются в [docs/plugins/cliproxy.md](../plugins/cliproxy.md).

### Рекомендуемый порядок внедрения и зависимости

- **Волна 1 (P0, блокирующие релиз)**: `SEC-PLG-01` и `REL-PLG-02` независимы и должны внедряться первыми.
- **Волна 2 (P2, надёжность и защита)**: `REL-PLG-04`, `SEC-PLG-05`, а также связка `BUG-PLG-06` + `REL-PLG-03` (предвалидация `portal.*` в `BUG-PLG-06` снижает частоту попадания в ветку ошибки `configurePortal`, а `REL-PLG-03` исправляет корректный drain в самой ветке ошибки).
- **Волна 3 (P3, гигиена ABI и скриптов)**: `LOW-PLG-07` и `LOW-PLG-08`.

---

## SEC-PLG-01

### Метаданные

- **Критичность**: High
- **Приоритет**: P0
- **Компонент**: Портал консоли (`internal/guard` — маршрутизация management/resource-запросов и самопроверка маршрутов на стоковом CPA)
- **Локализация**:
  - [portal.go](../../plugins/cliproxy/internal/guard/portal.go#L365-L384) (метод `(*portalMount).handle`, контекст: строки 331–402)
  - [portal_check.go](../../plugins/cliproxy/internal/guard/portal_check.go#L43-L50) и [portal_check.go](../../plugins/cliproxy/internal/guard/portal_check.go#L81-L82) (метод `(*portalMount).checkRoutes`, контекст: строки 18–139)
  - Смежные файлы: [portal_registered.go](../../plugins/cliproxy/internal/guard/portal_registered.go#L27-L89), [management.go](../../plugins/cliproxy/internal/guard/management.go#L166-L181)

### Описание проблемы и первопричина

Механизм верификации регистрации маршрутов портала на стоковом CPA (без патча `0008` / S4d `management.registered`) и принудительного закрытия портала при `route_conflict` содержит три взаимосвязанных дефекта безопасности:

1. **Обход самопроверки и блокировки `route_conflict` через заголовок `X-Management-Key` (или отсутствие `Authorization`)** ([portal.go:365-384](../../plugins/cliproxy/internal/guard/portal.go#L365-L384)):
   - CPA v8.1.8 аутентифицирует management-запросы как по `Authorization: Bearer <key>`, так и по заголовку `X-Management-Key: <key>` (это используется даже в [e2e.sh:216,384](../../plugins/cliproxy/scripts/e2e.sh#L384)).
   - В `(*portalMount).handle` флаг `rejected` вычисляется **только** внутри `if confirmed` ([portal.go:370-374](../../plugins/cliproxy/internal/guard/portal.go#L370-L374)), то есть исключительно для хоста с патчем S4d. На стоковом CPA `m.confirmed == false`, поэтому даже после фиксации конфликта (`m.checked == true`, `m.checks[k] == "route_conflict"`) переменная `rejected` остаётся `false`.
   - Единственная точка, где проверяется конфликт на стоковом CPA — строка 380: `if !resource && !confirmed && r.Headers.Get("Authorization") != ""`. Если клиент отправляет management-запрос с заголовком `X-Management-Key: <key>` и без `Authorization`, условие оказывается ложным: `checkRoutes` вообще не вызывается, уже обнаруженный `route_conflict` игнорируется, и запрос попадает напрямую в `m.adapter.Management(w, req, m.managementPrincipal())` ([portal.go:399](../../plugins/cliproxy/internal/guard/portal.go#L399)).

2. **Resource-маршруты остаются открытыми при `route_conflict` на стоковом CPA** ([portal.go:370-384](../../plugins/cliproxy/internal/guard/portal.go#L370-L384)):
   - Поскольку `rejected` проверяется только при `confirmed == true`, а строка 380 содержит условие `!resource`, после обнаружения конфликта через `checkRoutes` все resource-маршруты (`/v0/resource/plugins/llm-guard/console/index.html`, JS-ассеты и `/v0/resource/plugins/llm-guard/portal-s`) продолжают отвечать `200 OK` вместо `503`.
   - Это напрямую противоречит контракту в [docs/plugins/cliproxy.md](../plugins/cliproxy.md#L483-L493), согласно которому `route_conflict` должен закрывать модели M и S до следующего `reconfigure`.

3. **Неполный охват самопроверки `checkRoutes`** ([portal_check.go:43-50](../../plugins/cliproxy/internal/guard/portal_check.go#L43-L50), [portal_check.go:81-82](../../plugins/cliproxy/internal/guard/portal_check.go#L81-L82)):
   - В `portal_check.go:43-50` список `m.management` обрезается до одного элемента `GET /v0/management/llm-guard/capabilities` (`management[:min(1, len(management))]`).
   - В `portal_check.go:81-82` список `resources` также обрезается до `resources[:min(1, len(resources))]` — проверяется лишь **первый** ассет из более чем 20 зарегистрированных resource-маршрутов и маркера `portal-s`.
   - При этом комментарий в [portal_check.go:17](../../plugins/cliproxy/internal/guard/portal_check.go#L17) прямо указывает: `Probes bypass operations, so POST/DELETE checks have no side effects`, так как `m.handle` на [portal.go:362-364](../../plugins/cliproxy/internal/guard/portal.go#L362-L364) перехватывает любой management-запрос с валидным `X-LLMGuard-Route-Probe` до выполнения операции и возвращает `204 No Content`. Тем не менее проверяется лишь 1 management-маршрут и 1 resource-маршрут.

### Влияние и сценарий воспроизведения

- **Влияние**:
  - На стоковом CPA или патченном CPA `0001–0007` (без S4d `0008`) другой плагин может перехватить критические маршруты портала: например, `PUT /v0/management/llm-guard/rule-actions`, `POST /v0/management/llm-guard/tickets`, один из JS-бандлов в `/v0/resource/plugins/llm-guard/console/*` (где в модели M браузер администратора хранит введённый ключ управления CPA) или `/v0/resource/plugins/llm-guard/portal-s`. `checkRoutes` пометит портал как `self_checked` без ошибок.
  - Даже если конфликт был обнаружен на `capabilities` и зафиксирован как `route_conflict`, любой management-клиент, использующий `X-Management-Key` без `Authorization`, продолжит выполнять мутирующие операции портала, а браузеры продолжат загружать страницы M и маркер S с resource-маршрутов.

- **Сценарий воспроизведения**:
  1. Запустить плагин на стоковом CPA v8.1.8 с включённым порталом (`portal.enabled: true`, `journal.store: console`).
  2. **Сценарий A (обход через `X-Management-Key`)**: имитировать конфликт на `GET /v0/management/llm-guard/capabilities` (например, другой плагин возвращает `409`). Отправить первый запрос с `Authorization: Bearer <mgmt-key>` → получить `503` и `portal_fault: "route_conflict"`. Затем отправить `GET /v0/management/llm-guard/status?schema=1&instance_id=...` или `PUT /v0/management/llm-guard/rule-actions` только с заголовком `X-Management-Key: <mgmt-key>` (без `Authorization`) → запрос возвращает `200 OK` вместо `503`.
  3. **Сценарий B (открытые resource-маршруты)**: в том же состоянии `route_conflict` запросить `GET /v0/resource/plugins/llm-guard/console/index.html` или `/v0/resource/plugins/llm-guard/portal-s` → возвращается `200 OK` вместо `503`.
  4. **Сценарий C (незамеченный конфликт второго маршрута)**: перехватить на хосте `PUT /v0/management/llm-guard/rule-actions` или второй resource-файл (`app.js`), оставив `capabilities` и первый resource-файл за `llm-guard`. Выполнить самопроверку → `checkRoutes` вернёт `nil`, `portal_registration` станет `self_checked`.

### Метод исправления

1. **Ввести структуру/хелпер извлечения транзиентного management-заголовка** в [portal_check.go](../../plugins/cliproxy/internal/guard/portal_check.go):
   - Поддерживать оба способа аутентификации CPA: `Authorization` и `X-Management-Key` (приоритет: если передан `Authorization`, использовать его; иначе `X-Management-Key`).
   - Передавать в `checkRoutes` структуру `probeAuth{header, value string}` (не сохранять на `portalMount`, не логировать, не отправлять вне `m.checkOrigin`).

2. **Исправить проверку состояния и fail-closed логику в `(*portalMount).handle`** ([portal.go:362-384](../../plugins/cliproxy/internal/guard/portal.go#L362-L384)):
   - Запросы с валидным `r.Headers.Get("X-LLMGuard-Route-Probe") == m.probe`:
     - Для management-маршрутов — немедленно возвращают `204` с эхом `X-LLMGuard-Route-Probe: m.probe` и `Cache-Control: no-store` (как сейчас).
     - Для resource-маршрутов — пропускаются к рендеру ассета (`m.adapter.Resource` / `scopedPortalHelp`), чтобы `checkRoutes` мог верифицировать байты ответа даже до завершения проверки.
   - Для всех обычных (не-probe) запросов:
     - Под `m.checkMu.Lock()` проверять конфликт при `m.confirmed || m.checked`: если хотя бы одна запись в `m.checks` имеет значение `!= "accepted"` (или `len(m.checks) == 0`), выставлять `rejected = true`.
     - Если `rejected == true` — немедленно возвращать `503` (`"portal route registration rejected"`) **как для management-, так и для resource-маршрутов** (включая `portal-s`).
     - Если `!resource && !confirmed && !checked`:
       - Извлечь `auth, ok := probeAuthFromHeaders(r.Headers)`.
       - Если `!ok` (нет ни `Authorization`, ни `X-Management-Key`) — отказывать fail-closed с `503` (`"portal route verification requires management authentication"`), не допуская обход проверки.
       - Иначе вызвать `m.checkRoutes(ctx, auth)` и при ошибке вернуть `503`.
     - Если `resource && !confirmed && !checked`: решить политику до завершения первой проверки на стоковом CPA — так как resource-запрос приходит из браузера без management-ключа и сам не может запустить `checkRoutes`, на стоковом CPA необходимо оставить resource-маршруты доступными до первого `checkRoutes` (чтобы администратор мог открыть страницу M и ввести ключ CPA, который инициирует первый management-запрос `capabilities` и самопроверку), **но немедленно закрывать все resource-маршруты с `503` как только `m.checked && rejected` или `m.confirmed && rejected`** (а в `portal-s` дополнительно уже закрыт `broker`, пока `SetEnabled(true)` не вызван после успешной проверки).

   Конкретный фрагмент изменений для [portal.go:362-385](../../plugins/cliproxy/internal/guard/portal.go#L362-L385):

   ```go
   isProbe := subtle.ConstantTimeCompare([]byte(r.Headers.Get("X-LLMGuard-Route-Probe")), []byte(m.probe)) == 1
   if !resource && isProbe {
   	return pluginapi.ManagementResponse{
   		StatusCode: 204,
   		Headers:    http.Header{"X-LLMGuard-Route-Probe": {m.probe}, "Cache-Control": {"no-store"}},
   	}, true
   }
   confirmed := false
   checked := false
   rejected := false
   if !isProbe {
   	m.checkMu.Lock()
   	confirmed = m.confirmed
   	checked = m.checked
   	if confirmed || checked {
   		rejected = len(m.checks) == 0
   		for _, v := range m.checks {
   			if v != "accepted" {
   				rejected = true
   				break
   			}
   		}
   	}
   	m.checkMu.Unlock()
   }
   if rejected {
   	return jsonResponse(503, map[string]string{"error": "portal route registration rejected"}), true
   }
   if !isProbe && !resource && !confirmed && !checked {
   	auth, ok := probeAuthFromHeaders(r.Headers)
   	if !ok {
   		return jsonResponse(503, map[string]string{"error": "portal route verification pending"}), true
   	}
   	if err := m.checkRoutes(ctx, auth); err != nil {
   		return jsonResponse(503, map[string]string{"error": "portal route verification failed"}), true
   	}
   }
   ```

3. **Проверять ВСЕ зарегистрированные management- и resource-маршруты в `checkRoutes`** ([portal_check.go:18-139](../../plugins/cliproxy/internal/guard/portal_check.go#L18-L139)):
   - Убрать обрезку срезов `management[:min(1, len(management))]` (строки 43–50) и `resources[:min(1, len(resources))]` (строки 81–82).
   - Проверять **каждый** маршрут из `m.management` и **каждый** маршрут из `_, resources := m.registration()` (включая `/v0/resource/plugins/llm-guard/portal-s` при `m.broker != nil`).
   - Передавать транзиентный заголовок `req.Header.Set(auth.header, auth.value)` на каждый management-запрос.
   - Чтобы уложиться в общий 5-секундный таймаут даже при 40–50 маршрутах через удалённый HTTPS `management_origin`, выполнять пробы с ограниченным параллелизмом (например, пул из `max(1, min(8, total))` горутин с `sync.WaitGroup` и локальной картой результатов, защищённой мьютексом, на одном `http.Transport{Proxy: nil, MaxIdleConnsPerHost: 8}` для переиспользования TLS/keep-alive соединений). В каждой воркер-горутине обязательно установить `defer func() { _ = recover() }()` (см. `REL-PLG-02`).
   - По завершении `checkRoutes` фиксировать в `m.checks` статус каждого маршрута; считать `m.checked = true` только если все маршруты проверены без transient-ошибок (либо зафиксирован хотя бы один permanent `route_conflict`, при котором дальнейшие повторы бессмысленны).

   Конкретный фрагмент изменений для [portal_check.go](../../plugins/cliproxy/internal/guard/portal_check.go):

   ```go
   type probeAuth struct {
   	header string
   	value  string
   }

   func probeAuthFromHeaders(h http.Header) (probeAuth, bool) {
   	if v := h.Get("Authorization"); v != "" {
   		return probeAuth{header: "Authorization", value: v}, true
   	}
   	if v := h.Get("X-Management-Key"); v != "" {
   		return probeAuth{header: "X-Management-Key", value: v}, true
   	}
   	return probeAuth{}, false
   }

   func (m *portalMount) checkRoutes(parent context.Context, auth probeAuth) error {
   	m.checkMu.Lock()
   	defer m.checkMu.Unlock()
   	if m.checked {
   		for _, v := range m.checks {
   			if v != "accepted" {
   				return fmt.Errorf("route_conflict")
   			}
   		}
   		if len(m.checks) == 0 {
   			return fmt.Errorf("route_conflict")
   		}
   		return nil
   	}
   	if auth.header == "" || auth.value == "" {
   		return fmt.Errorf("route_check_pending")
   	}
   	if err := safeProbeOrigin(m.checkOrigin); err != nil {
   		return err
   	}
   	if time.Now().Before(m.retryAt) {
   		return fmt.Errorf("route_check_pending")
   	}
   	ctx, cancel := context.WithTimeout(parent, 5*time.Second)
   	defer cancel()
   	tr := &http.Transport{
   		Proxy:               nil,
   		MaxIdleConnsPerHost: 8,
   	}
   	defer tr.CloseIdleConnections()
   	client := &http.Client{
   		Transport:     tr,
   		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
   	}

   	type probeTask struct {
   		isResource bool
   		method     string
   		path       string
   	}
   	_, resources := m.registration()
   	tasks := make([]probeTask, 0, len(m.management)+len(resources))
   	for _, r := range m.management {
   		tasks = append(tasks, probeTask{method: r.Method, path: r.Path})
   	}
   	for _, r := range resources {
   		tasks = append(tasks, probeTask{isResource: true, method: http.MethodGet, path: r.Path})
   	}

   	var (
   		mu        sync.Mutex
   		failed    bool
   		transient bool
   		permanent bool
   		wg        sync.WaitGroup
   		sem       = make(chan struct{}, 8)
   	)
   	for _, task := range tasks {
   		sem <- struct{}{}
   		wg.Add(1)
   		go func(t probeTask) {
   			defer wg.Done()
   			defer func() { <-sem }()
   			defer func() {
   				if recover() != nil {
   					mu.Lock()
   					m.checks[t.method+" "+t.path] = "probe_panic"
   					transient = true
   					failed = true
   					mu.Unlock()
   				}
   			}()
   			key := t.method + " " + t.path
   			status, isTrans, isPerm, isFail := m.probeOne(ctx, client, auth, t.isResource, t.method, t.path)
   			mu.Lock()
   			m.checks[key] = status
   			transient = transient || isTrans
   			permanent = permanent || isPerm
   			failed = failed || isFail
   			mu.Unlock()
   		}(task)
   	}
   	wg.Wait()
   	// далее — существующая логика backoff/retryAt, m.checked, broker.SetEnabled
   ```

   Вспомогательный метод `probeOne` выполняет логику строк 51–80 (для management: `req.Header.Set(auth.header, auth.value)` + `X-LLMGuard-Route-Probe: m.probe`, проверка `204` и обратного заголовка `X-LLMGuard-Route-Probe` через `subtle.ConstantTimeCompare`) и строк 83–117 (для resource: `GET`, сравнение байт тела с `m.adapter.Resource` / `scopedPortalHelp`).

4. **Обновить `(*portalMount).routeStatus`** ([portal_check.go:141-156](../../plugins/cliproxy/internal/guard/portal_check.go#L141-L156)):
   - Убедиться, что при `m.checked && len(m.checks) == 0` возвращается `fault = "route_conflict"` (а не пустая строка).

### Граничные случаи и совместимость

- **Совместимость со стоковым CPA v8.1.8 (`dbe641f`) и патченным `0001–0007`**:
  - CPA поддерживает и `Authorization: Bearer <secret>`, и `X-Management-Key: <secret>`. Использование того же заголовка в самопробе гарантирует работоспособность при любой схеме аутентификации клиента (включая Management Center и `curl`-скрипты).
  - При `portal.enabled: true` модель M открывается через resource-маршрут `index.html` до ввода ключа администратора; поэтому resource-маршруты блокируются при `rejected` (`route_conflict`), но не блокируются в начальном состоянии `unconfirmed && !checked` (иначе пользователь не смог бы открыть UI модели M, чтобы ввести ключ CPA и инициировать самопроверку). В отличие от них, любой management-запрос к порталу на стоковом CPA обязан пройти самопроверку, а при `route_conflict` закрываются и management, и resource, и брокер модели S (`m.broker.SetEnabled(false)`).
  - `/v0/management/llm-guard/plugin-status` и `/v0/management/llm-guard/health` обслуживаются до `m.handle` ([management.go:73-75](../../plugins/cliproxy/internal/guard/management.go#L73-L75)), поэтому диагностика `route_conflict` и `health: 503` остаются доступными администратору.
- **Совместимость с патченным CPA v8.1.8 (`0001–0009`, патч `0008` / S4d)**:
  - Хост вызывает `management.registered` при регистрации; `m.confirmed` становится `true`, `checkRoutes` не запускается, а при любом отклонённом маршруте `rejected == true` закрывает и management-, и resource-маршруты (как и раньше).
- **Влияние на существующие unit-тесты**:
  - В [portal_test.go:66](../../plugins/cliproxy/internal/guard/portal_test.go#L66) (`TestPortalRegistrationAndLifecycle`) и [portal_test.go:241](../../plugins/cliproxy/internal/guard/portal_test.go#L241) (`TestPortalRuleWritesPublishAndAudit`) прямые вызовы `managementHandle` / `m.handle` выполняются без предварительного `managementRegistered` и без заголовка `Authorization`. После включения fail-closed проверки эти тесты необходимо обновить, подтверждая регистрацию маршрутов через `managementRegistered` (как в `TestPortalRegistrationAcknowledgement`).
  - В [portal_test.go:208](../../plugins/cliproxy/internal/guard/portal_test.go#L208) (`TestPortalStockSelfCheck`) проверка `if requests != 2` проверяла старую заглушку «1+1»; её нужно заменить проверкой `requests == len(m.management)+len(resources)`.
- **Влияние на `exports.map` и документацию**:
  - Новых C-экспортов нет (`exports.map` неизменен).
  - В [docs/plugins/cliproxy.md](../plugins/cliproxy.md#L487-L495) уточнить, что самопроверка запускается при первом management-запросе с `Authorization` **или** `X-Management-Key`, проверяет **все** зарегистрированные management- и resource-маршруты, а при `route_conflict` закрывает как management-, так и resource-маршруты (M и S).

### Критерии приёмки и тест-план

- **Критерии приёмки**:
  1. На стоковом CPA management-запрос к порталу с `X-Management-Key` (без `Authorization`) запускает `checkRoutes` и при `route_conflict` получает `503`.
  2. Management-запрос без `Authorization` и без `X-Management-Key` при `!confirmed && !checked` получает `503`.
  3. После `route_conflict` от `checkRoutes` все resource-маршруты (`/v0/resource/plugins/llm-guard/console/*` и `/v0/resource/plugins/llm-guard/portal-s`) отвечают `503`.
  4. `checkRoutes` проверяет **все** маршруты из `m.management` и `m.registration()` (resources); конфликт на любом не-первом management-маршруте (например `PUT /v0/management/llm-guard/rule-actions`) или на любом не-первом ассете (например `app.js` или `portal-s`) переводит портал в `route_conflict`, закрывает M/S и отзывает сессии S.
- **Тест-план** (`go test -race ./internal/guard/...`):
  - `TestPortalStockSelfCheckAllRoutes`: подмена ответа на 2-м management-маршруте (`PUT .../rule-actions` возвращает `409`), на последнем resource-ассете (изменён 1 байт тела) и на `/v0/resource/plugins/llm-guard/portal-s` → во всех случаях `checkRoutes` возвращает `route_conflict`, `Status().PortalFault == "route_conflict"`, последующие вызовы `m.handle` для management и resource возвращают `503`, `m.broker.Authenticate` отказывает.
  - `TestPortalStockSelfCheckXManagementKey`: запрос с `X-Management-Key: admin` без `Authorization` запускает `checkRoutes` с тем же заголовком `X-Management-Key`; при конфликте повторный запрос с `X-Management-Key` возвращает `503`.
  - `TestPortalUnconfirmedNoAuthRefused`: запрос на management-маршрут без `Authorization` и `X-Management-Key` при `!confirmed && !checked` возвращает `503`.
  - `TestPortalSelfCheckConcurrentRace`: параллельные вызовы `m.handle` (management + resource) во время выполнения `checkRoutes` под `-race` без гонок данных.

---

## REL-PLG-02

### Метаданные

- **Критичность**: High
- **Приоритет**: P0
- **Компонент**: Жизненный цикл плагина и финализация обменов (`internal/guard`)
- **Локализация**:
  - [plugin.go](../../plugins/cliproxy/internal/guard/plugin.go#L488-L489) (`(*Plugin).retire` — нерабочий `defer guarded(func() {})`)
  - [plugin.go](../../plugins/cliproxy/internal/guard/plugin.go#L238-L246) (фоновая горутина ожидания `previousPortal.idle` и вызова `p.retire(prev)`)
  - [table.go](../../plugins/cliproxy/internal/guard/table.go#L235-L248) (фоновая горутина `(*table).finalize`)
  - Дополнительные фоновые горутины (defense-in-depth): [bounded.go](../../plugins/cliproxy/internal/guard/bounded.go#L51-L69), [events.go](../../plugins/cliproxy/internal/guard/events.go#L164-L169), [engine.go](../../plugins/cliproxy/internal/guard/engine.go#L287-L302), [stream.go](../../plugins/cliproxy/internal/guard/stream.go#L111-L125)

### Описание проблемы и первопричина

В Go-библиотеке, загруженной в процесс хоста через `c-shared`, любая неперехваченная паника в любой горутине немедленно завершает весь процесс CPA (`fatal panic` / `SIGABRT`), останавливая проксирование всего трафика. В документации [docs/plugins/cliproxy.md](../plugins/cliproxy.md#L204) заявлен инвариант: *«`recover` в каждой экспортируемой функции, в диспетчере, в каждой горутине и в cleanup-колбэках»*. В коде этот инвариант нарушен в трёх местах:

1. **Нерабочий `defer guarded(func() {})` в `(*Plugin).retire`** ([plugin.go:488-489](../../plugins/cliproxy/internal/guard/plugin.go#L488-L489)):
   ```go
   func (p *Plugin) retire(rt *runtime) {
   	defer guarded(func() {})
   ```
   По спецификации Go (`Handling panics`), `recover()` возвращает ненулевое значение **только когда вызывается непосредственно внутри отложенной (deferred) функции**. Здесь `defer guarded(func() {})` откладывает вызов `guarded` ([table.go:283-286](../../plugins/cliproxy/internal/guard/table.go#L283-L286)), внутри которой вызывается собственный `defer func() { _ = recover() }()`. При панике внутри `retire`:
   - Запускается отложенный `guarded(func() {})`;
   - Внутри `guarded` исполняется пустая `func() {}` (без паники);
   - Внутренний `recover()` относится к стековому фрейму `guarded`, возвращает `nil`, а исходная паника из `retire` продолжает раскручивать стек горутины и **убивает процесс CPA**.

2. **Отсутствие `recover()` в горутине выведения runtime из эксплуатации** ([plugin.go:238-246](../../plugins/cliproxy/internal/guard/plugin.go#L238-L246)):
   ```go
   go func() {
   	if replaced {
   		previousPortal.mu.Lock()
   		idle := previousPortal.idle
   		previousPortal.mu.Unlock()
   		<-idle
   	}
   	p.retire(prev)
   }()
   ```
   Верхнеуровневого `defer func() { _ = recover() }()` в самой горутине нет; любая паника (в том числе из `p.retire(prev)`) фатальна для хоста.

3. **Отсутствие верхнеуровневого `recover()` в горутине `(*table).finalize`** ([table.go:235-248](../../plugins/cliproxy/internal/guard/table.go#L235-L248)):
   ```go
   go func() {
   	defer e.rt.release()
   	ctx, cancel := t.cleanup()
   	defer cancel()
   	ctx = e.ctx(ctx)
   	if s := e.fb.stream; s != nil && e.fb.started {
   		e.fb.started = false
   		guarded(func() { s.Finish(ctx, engine.StreamEnd{Kind: engine.ClientCanceled}) })
   	}
   	guarded(func() { e.ex.Finish(ctx, d) })
   }()
   ```
   Внутренние вызовы `s.Finish` и `e.ex.Finish` обёрнуты в `guarded(...)`, но сам код горутины вокруг них — `t.cleanup()`, `e.ctx(ctx)` (который вызывает внешний колбэк `Options.Annotate`), обращение к полям и `cancel()` — **не защищён** верхнеуровневым `defer recover()`. Паника в `Options.Annotate` (например, при регрессии/ошибке в пользовательском аннотаторе или тесте) или в `t.cleanup()` роняет весь процесс CPA.

4. **Сопутствующие горутины (defense-in-depth)**:
   - В [stream.go:113-125](../../plugins/cliproxy/internal/guard/stream.go#L113-L125) (`(*forwarder).run`): `defer recover()` зарегистрирован последним (строка 117), поэтому выполняется первым; если паника произойдёт в одном из четырёх ранее зарегистрированных `defer` (`closeNested`, `cancel`, `release`, `timings.observe`), она не будет перехвачена.
   - В [events.go:164-169](../../plugins/cliproxy/internal/guard/events.go#L164-L169), [engine.go:287-302](../../plugins/cliproxy/internal/guard/engine.go#L287-L302), [bounded.go:51-69](../../plugins/cliproxy/internal/guard/bounded.go#L51-L69): тело защищено частично (`safeEmit` / внутренние горутины), но верхнеуровневого `defer func() { _ = recover() }()` на самой горутине нет.

### Влияние и сценарий воспроизведения

- **Влияние**: паника в фоновой горутине `c-shared` плагина немедленно убивает процесс `cli-proxy-api` со всеми активными клиентскими соединениями (включая трафик, не относящийся к конкретному запросу).
- **Сценарий воспроизведения**:
  1. **Для `retire`**: передать в `Plugin` подставной `runtime` с `rt == nil` или паникующим `rt.active()` / `rt.cfg` при вызове `p.retire(rt)` в горутине (как в `plugin.go:238-246`) → `defer guarded(func() {})` не перехватывает панику, тестовый бинарник падает с неперехваченным `panic`.
  2. **Для `table.finalize`**: создать `Plugin` с `Options.Annotate`, который паникует при втором вызове (в `finalize`), либо `newTable` с паникующим `cleanup` → завершить обмен (`request.complete`), дождаться запуска горутины `finalize` → процесс падает, не освободив или не пережив панику.

### Метод исправления

1. **Исправить `(*Plugin).retire` и горутину в `register`** ([plugin.go:238-246](../../plugins/cliproxy/internal/guard/plugin.go#L238-L246), [plugin.go:488-505](../../plugins/cliproxy/internal/guard/plugin.go#L488-L505)):
   - Удалить нерабочий `defer guarded(func() {})` из `retire`.
   - Добавить прямой `defer func()` с `recover()` и инкрементом счётчика `p.counters.inc("panic:retire")` как в самой `retire`, так и в анонимной горутине в `register` (чтобы гарантировать защиту и при ожидании `previousPortal.idle`, и при прямом вызове `p.retire`).
   - Гарантировать удаление `rt` из `p.retired` при панике после цикла ожидания (или в `defer` при завершении), чтобы `quiesce` не завис навсегда на мёртвом `rt`.

   ```go
   // plugins/cliproxy/internal/guard/plugin.go:236-250
   if accepted && prev != next {
   	replaced := previousPortal != nil && previousPortal != p.currentPortal()
   	go func() {
   		defer func() {
   			if recover() != nil {
   				p.counters.inc("panic:retire")
   			}
   		}()
   		if replaced {
   			previousPortal.mu.Lock()
   			idle := previousPortal.idle
   			previousPortal.mu.Unlock()
   			if idle != nil {
   				<-idle
   			}
   		}
   		p.retire(prev)
   	}()
   }
   ```

   ```go
   // plugins/cliproxy/internal/guard/plugin.go:488-509
   func (p *Plugin) retire(rt *runtime) {
   	defer func() {
   		if recover() != nil {
   			p.counters.inc("panic:retire")
   			p.gate.Lock()
   			delete(p.retired, rt)
   			p.gate.Unlock()
   		}
   	}()
   	if rt == nil {
   		return
   	}
   	t := time.NewTicker(50 * time.Millisecond)
   	defer t.Stop()
   	for rt.active() > 0 {
   		<-t.C
   	}
   	p.gate.Lock()
   	delete(p.retired, rt)
   	inUse := rt.ready() && p.runtime().eng == rt.eng
   	for other := range p.retired {
   		inUse = inUse || (other.eng == rt.eng && rt.ready())
   	}
   	p.gate.Unlock()
   	if !inUse {
   		rt.close(rt.cfg.Limits.CleanupTimeout)
   	}
   }
   ```

2. **Добавить верхнеуровневый `recover()` в `(*table).finalize` с корректным LIFO-порядком `defer`** ([table.go:235-249](../../plugins/cliproxy/internal/guard/table.go#L235-L249)):
   - Первым зарегистрировать внешний `defer func() { if recover() != nil { ... } }()` (выполняется **последним** — ловит даже паники в других `defer`).
   - Вторым зарегистрировать `defer e.rt.release()` (выполняется **перед** внешним `recover`, гарантируя освобождение слота admission даже при панике в `t.cleanup()` или `e.ctx(ctx)`!).
   - Опционально передать в `table` колбэк `onPanic func(string)` (или передавать `p.counters.inc`), чтобы паника в `finalize` инкрементировала счётчик `"panic:finalize"` в `Status().Counters`.

   ```go
   // plugins/cliproxy/internal/guard/table.go:235-254
   go func() {
   	defer func() {
   		if recover() != nil && t.onPanic != nil {
   			guarded(func() { t.onPanic("finalize") })
   		}
   	}()
   	defer e.rt.release()
   	ctx, cancel := t.cleanup()
   	defer cancel()
   	ctx = e.ctx(ctx)
   	// No other user exists any more: fbMu is uncontended.
   	if s := e.fb.stream; s != nil && e.fb.started {
   		e.fb.started = false
   		// CPA without patch (в) gives interceptors no stream end (03 F2):
   		// the held tail cannot be delivered any more.
   		guarded(func() { s.Finish(ctx, engine.StreamEnd{Kind: engine.ClientCanceled}) })
   	}
   	guarded(func() { e.ex.Finish(ctx, d) })
   }()
   ```

3. **Добавить верхнеуровневый `recover()` в остальные фоновые горутины (defense-in-depth)**:
   - [bounded.go:51-53](../../plugins/cliproxy/internal/guard/bounded.go#L51-L53): первой строкой горутины `defer func() { _ = recover() }()`, затем `defer cancel()`.
   - [events.go:164-166](../../plugins/cliproxy/internal/guard/events.go#L164-L166): первой строкой `defer func() { _ = recover() }()`, затем `defer close(s.done)`.
   - [engine.go:287-289](../../plugins/cliproxy/internal/guard/engine.go#L287-L289): первой строкой `defer func() { _ = recover() }()`, затем `defer close(r.done)`.
   - [stream.go:111-113](../../plugins/cliproxy/internal/guard/stream.go#L111-L113): добавить самый внешний `defer func() { _ = recover() }()` первой строкой `(*forwarder).run()` (до `timings.observe` и `table.release`), оставив существующий внутренний `defer` для `finishStream` и `closeOut`.

4. **Не удалять `guarded(fn func())`**, так как она корректно работает при прямом вызове `guarded(func() { ... })`, но добавить комментарий-предупреждение: `// Never use as "defer guarded(...)": recover() must be called directly in the deferred function.`

### Граничные случаи и совместимость

- **Совместимость с CPA v8.1.8 (стоковый и патченный)**: изменения полностью внутренние в `internal/guard`; протокол RPC, C ABI и [exports.map](../../plugins/cliproxy/exports.map) не затрагиваются.
- **Освобождение слота admission при панике в `finalize`**: благодаря регистрации `defer recover` до `defer e.rt.release()` (LIFO), `e.rt.release()` гарантированно выполнится при панике в `t.cleanup()` или `e.ctx(ctx)`, поэтому `quiesce`/`Shutdown` не зависнут на утёкшем слоте.
- **Порядок `defer` при `previousPortal.idle == nil`**: проверка `if idle != nil` предотвращает вечную блокировку на nil-канале в случае нестандартно сконструированного `portalMount`.
- **Документация**: фактическое поведение теперь строго соответствует заявлению в [docs/plugins/cliproxy.md](../plugins/cliproxy.md#L204).

### Критерии приёмки и тест-план

- **Критерии приёмки**:
  1. Ни одна фоновая горутина в `plugins/cliproxy/` не запускается без прямого верхнеуровневого `defer func() { ... recover() ... }()`.
  2. В кодовой базе отсутствует антипаттерн `defer guarded(...)`.
  3. Паника в `Options.Annotate`, `t.cleanup()` или `retire` не роняет процесс, инкрементирует соответствующий счётчик `panic:*` и освобождает слот admission / удаляет запись из `p.retired`.
- **Тест-план** (`go test -race ./internal/guard/...`):
  - `TestFinalizeRecoverAndReleasesSlot`: `newTable` с паникующим `cleanup` (и отдельно — `Options.Annotate`, паникующий при `finalize`); убедиться, что тест не падает, `rt.active()` возвращается к `0`, `p.counters.get("panic:finalize") == 1`, `quiesce` успешно завершается.
  - `TestRetirePanicRecovered`: запустить `p.retire` с объектом, вызывающим панику (например, `nil` slots / паникующий сценарий через `retired` map), убедиться, что паника перехвачена, `p.counters.get("panic:retire") == 1`, `p.retired` очищен.
  - Статическая проверка (`grep -rn 'defer guarded' plugins/cliproxy/` возвращает пустой вывод).

---

## REL-PLG-03

### Метаданные

- **Критичность**: Medium
- **Приоритет**: P2
- **Компонент**: Переконфигурация портала консоли (`internal/guard`)
- **Локализация**:
  - [plugin.go](../../plugins/cliproxy/internal/guard/plugin.go#L230-L235) (`(*Plugin).register`)
  - [portal.go](../../plugins/cliproxy/internal/guard/portal.go#L459-L474) (`(*Plugin).replacePortal`, в частности строка 461; см. также `(*portalMount).drain` на [portal.go:109-128](../../plugins/cliproxy/internal/guard/portal.go#L109-L128))

### Описание проблемы и первопричина

В `(*Plugin).register` ([plugin.go:230-235](../../plugins/cliproxy/internal/guard/plugin.go#L230-L235)) контекст `pctx` отменяется **до** вызова `p.replacePortal(pctx)` в ветке обработки ошибки `configurePortal`:

```go
230: 	pctx, pcancel := context.WithTimeout(ctx, next.cfg.Limits.DrainTimeout)
231: 	err := p.configurePortal(pctx, next.cfg)
232: 	pcancel()
233: 	if err != nil {
234: 		_ = p.replacePortal(pctx)
235: 	}
```

Когда `configurePortal` возвращает ошибку (например, на этапах до [portal.go:256](../../plugins/cliproxy/internal/guard/portal.go#L256), пока старый `p.portal` ещё активен — скажем, `journal.store` переключён на `off`, файл `tls_cert`/`tls_key` временно недоступен, или `svc.Call(OpCapabilitiesGet)` вернул ошибку):

1. Строка 232 вызывает `pcancel()`, немедленно переводя `pctx` в состояние `context.Canceled`.
2. Строка 234 вызывает `p.replacePortal(pctx)` с уже отменённым контекстом.
3. Внутри `replacePortal` ([portal.go:461](../../plugins/cliproxy/internal/guard/portal.go#L461)) вызов `old.drain(ctx)` передаёт отменённый контекст в `old.listener.Quiesce(ctx)` (`http.Server.Shutdown(ctx)`) и в `select { case <-idle: ... case <-ctx.Done(): return ctx.Err() }`.
4. `old.drain` мгновенно завершается с ошибкой `context.Canceled` вместо ожидания до `DrainTimeout`, логирует `"console drain timed out; forcing listener close"` и вызывает `old.listener.ForceClose()` ([portal.go:464](../../plugins/cliproxy/internal/guard/portal.go#L464)), жёстко обрывая все активные HTTP/TLS-соединения портала L/S.

Дополнительно: даже если перенести `pcancel()` в `defer pcancel()`, при таймауте самого `configurePortal` (например, зависший `svc.Call(OpCapabilitiesGet)` исчерпал `pctx`) к моменту строки 234 `pctx` всё равно окажется уже истёкшим (`DeadlineExceeded`), и `replacePortal` вновь мгновенно уйдёт в `ForceClose()`.

### Влияние и сценарий воспроизведения

- **Влияние**:
  - Активные запросы администратора в локальном/scoped портале (L/S) — включая операции редактирования правил, `promote`, чтение журнала и оценку (`evaluation`) — принудительно обрываются по TCP RST/закрытию сокета (`ForceClose()`), не получая положенного `limits.drain_timeout` для корректного завершения.
  - В логах появляется вводящее в заблуждение сообщение `"console drain timed out; forcing listener close" error="context canceled"`, хотя реального таймаута дренажа не было.

- **Сценарий воспроизведения**:
  1. Запустить `Plugin` с активным порталом (`listen: 127.0.0.1:0`, модель L) и удерживать один активный запрос (например, через `old.enter()` или медленный HTTP-запрос, который завершается через 50 мс).
  2. Выполнить `reconfigure` с ошибкой в `configurePortal` до строки `portal.go:256` (например, `Options.Console` возвращает ошибку или указан несуществующий `tls_cert`) при `limits.drain_timeout: 5s`.
  3. Наблюдаемый результат: вместо ожидания завершения активного запроса (50 мс) `replacePortal` мгновенно получает `context.Canceled` и вызывает `ForceClose()`, обрывая соединение.

### Метод исправления

1. **Использовать отдельный живой контекст дренажа для `replacePortal` при ошибке `configurePortal`** ([plugin.go:230-235](../../plugins/cliproxy/internal/guard/plugin.go#L230-L235)):
   - Для `configurePortal` использовать `pctx, pcancel := context.WithTimeout(ctx, next.cfg.Limits.DrainTimeout)` и освобождать его сразу после `configurePortal`.
   - В ветке `if err != nil` (если `p.currentPortal() != nil`, то есть старый портал ещё не был заменён) создавать **свежий** контекст дренажа `rctx, rcancel := context.WithTimeout(ctx, next.cfg.Limits.DrainTimeout)` с `defer rcancel()` (или явным `rcancel()` после `replacePortal`), так чтобы старый портал всегда получал полный бюджет `DrainTimeout` для graceful-завершения, а не наследовал отменённый/истёкший `pctx`.
   - Если `p.replacePortal(rctx)` сам вернул ошибку (например, `ForceClose()` не удался), логировать это, но все равно обнулить `p.portal` (или сохранить консистентное состояние — см. шаг 2).

   ```go
   // plugins/cliproxy/internal/guard/plugin.go:230-241
   pctx, pcancel := context.WithTimeout(ctx, next.cfg.Limits.DrainTimeout)
   err := p.configurePortal(pctx, next.cfg)
   pcancel()
   if err != nil && p.currentPortal() != nil {
   	rctx, rcancel := context.WithTimeout(ctx, next.cfg.Limits.DrainTimeout)
   	if rerr := p.replacePortal(rctx); rerr != nil {
   		slog.Warn("console teardown after failed reconfigure returned error", "error", rerr)
   	}
   	rcancel()
   }
   ```

2. **Проверить `replacePortal` в [portal.go:459-474](../../plugins/cliproxy/internal/guard/portal.go#L459-L474)**:
   - Если `old.drain(ctx)` вернул ошибку, вызывается `old.listener.ForceClose()`. Если `ForceClose()` вернул ошибку, текущая реализация делает ранний `return err`, оставляя `p.portal = old` (в состоянии `draining = true`). Рекомендуется отсоединять `p.portal = nil` в `defer` либо гарантировать, что вызывающий код учитывает это состояние (в `configurePortal` на строке 252 `!old.isDraining()` уже предотвращает повторное использование, поэтому достаточно не оставлять сломанную ссылку при финальном teardown):
   ```go
   func (p *Plugin) replacePortal(ctx context.Context) error {
   	var closeErr error
   	if old := p.currentPortal(); old != nil {
   		if err := old.drain(ctx); err != nil {
   			slog.Warn("console drain timed out; forcing listener close", "instance", old.instance, "error", err)
   			if old.listener != nil {
   				closeErr = old.listener.ForceClose()
   			}
   		}
   	}
   	p.portalMu.Lock()
   	p.portal = nil
   	p.portalMu.Unlock()
   	return closeErr
   }
   ```

3. **Взаимодействие с `BUG-PLG-06`**:
   - После внедрения предвалидации `portal.*` (`BUG-PLG-06`) большинство ошибок конфигурации портала будет отклоняться на этапе `ParseConfig`/`build` **до** переключения runtime, сохраняя предыдущий портал полностью рабочим. Исправление `REL-PLG-03` гарантирует, что в тех случаях, когда `configurePortal` всё же терпит runtime-сбой после принятия нового runtime (например, `OpCapabilitiesGet` недоступен или удалён файл сертификата), закрытие предыдущего портала происходит плавно (`Quiesce` + ожидание `idle`), а не через немедленный `ForceClose()`.

### Граничные случаи и совместимость

- **Отмена родительского `ctx`**: если сам входящий `ctx` от CPA уже отменён (хотя в [plugin.go:144](../../plugins/cliproxy/internal/guard/plugin.go#L144) `Plugin.Call` передаёт `context.Background()`), `context.WithTimeout(ctx, ...)` корректно отработает отмену. В случае если в будущем `Call` начнёт прокидывать отменяемый `ctx`, при необходимости гарантированного окна дренажа можно использовать `context.WithoutCancel(ctx)` с `DrainTimeout` — но при текущем `context.Background()` `context.WithTimeout(ctx, next.cfg.Limits.DrainTimeout)` полностью достаточен.
- **Таймаут суммарной операции**: если `configurePortal` уже потратил `DrainTimeout` на `old.drain` внутри [portal.go:256](../../plugins/cliproxy/internal/guard/portal.go#L256), то `p.portal` к моменту возврата ошибки уже равен `nil`, поэтому условие `p.currentPortal() != nil` будет `false` и двойного ожидания `2 * DrainTimeout` не произойдёт.
- **Совместимость с CPA v8.1.8, `exports.map`, документация**: без изменений C ABI, [exports.map](../../plugins/cliproxy/exports.map) не затронут; соответствует обещанию в [docs/plugins/cliproxy.md](../plugins/cliproxy.md#L473-L475) («портал прекращает приём, отзывает сессии, дожидается HTTP и management-операций, освобождает listener»).

### Критерии приёмки и тест-план

- **Критерии приёмки**:
  1. При ошибке `configurePortal`, когда `p.portal` всё ещё активен и обслуживает запрос, завершающийся быстрее `limits.drain_timeout`, `replacePortal` дожидается завершения запроса через `Quiesce` + `<-idle`, **не** вызывает `ForceClose()` и возвращает клиенту `200 OK`.
  2. `ForceClose()` вызывается только при реальном истечении `limits.drain_timeout`.
  3. Когда `configurePortal` упал уже после внутреннего `replacePortal` (например, ошибка бинда нового порта), повторный `replacePortal` не выполняется.
- **Тест-план** (`go test -race ./internal/guard/...`):
  - `TestPortalReconfigureErrorDrainsGracefully`: поднять портал L с `drain_timeout: 2s`, открыть медленный HTTP-запрос (держит handler 150 мс, затем отвечает `200`), параллельно вызвать `register` с ошибкой в `Options.Console` (или отсутствующим `tls_cert`). Убедиться, что HTTP-клиент получает `200 OK` (не connection reset), а по завершении `register` `p.currentPortal() == nil` и `p.Status().PortalFault == "portal_unavailable"`.
  - `TestPortalReconfigureErrorDrainTimeoutForceCloses`: аналогично, но handler заблокирован дольше `drain_timeout: 50ms` → убедиться, что `register` не зависает и завершается после ~50 мс через `ForceClose()`, а `p.currentPortal() == nil`.

---

## REL-PLG-04

### Метаданные

- **Критичность**: Medium
- **Приоритет**: P2
- **Компонент**: Таблица обменов и перехватчик `request.intercept_after` (`internal/guard`)
- **Локализация**:
  - [request.go](../../plugins/cliproxy/internal/guard/request.go#L263-L280) (`(*Plugin).interceptAfter`)
  - [table.go](../../plugins/cliproxy/internal/guard/table.go#L77-L81) (`(*entry).hold`) и [table.go](../../plugins/cliproxy/internal/guard/table.go#L137-L141) (`(*table).get`)
  - Смежные: [bounded.go](../../plugins/cliproxy/internal/guard/bounded.go#L97-L107) (`entryOp`), [table.go](../../plugins/cliproxy/internal/guard/table.go#L177-L249) (`release`, `terminate`, `finalizable`, `finalize`)

### Описание проблемы и первопричина

Инвариант жизненного цикла обмена в плагине ([docs/plugins/cliproxy.md](../plugins/cliproxy.md#L174)) и контракт движка `engine` запрещают вызывать любые методы `engine.Exchange` одновременно с `Exchange.Finish` или после него.

Все остальные потребители записи `*entry` (`interceptBefore`, `executor`, `stream`, `fallback`) удерживают счётчик ссылок `e.refs > 0` до того, как вызывают `entryOp`, и освобождают его через `defer p.table.release(e)`. Однако `(*Plugin).interceptAfter` ([request.go:263-280](../../plugins/cliproxy/internal/guard/request.go#L263-L280)) нарушает это правило:

```go
263: 	e := p.table.get(key)
264: 	if e == nil {
265: 		return pluginapi.RequestInterceptResponse{}, nil
266: 	}
...
278: 	res, outcome := entryOp(ctx, p.table, e, "bind_attempt", e.rt.cfg.Limits.MaskTimeout, func(ctx context.Context) engine.BindingResult {
279: 		return e.ex.BindAttempt(ctx, attempt)
280: 	})
```

В чём гонка:
1. `p.table.get(key)` ([table.go:137-141](../../plugins/cliproxy/internal/guard/table.go#L137-L141)) возвращает указатель `*entry`, **не увеличивая `e.refs` и не проверяя `e.done` / `e.delivery`**.
2. В окне между строкой 263 (`p.table.get(key)`) и строкой 278 (`entryOp` → `e.hold()`) другая горутина может завершить обмен:
   - `request.complete` (`p.table.complete`),
   - сборщик просроченных обменов (`p.table.sweep`),
   - повторный `intercept_before` с тем же ключом (`p.table.insert` вызывает `t.terminate(old, ...)`),
   - `Shutdown` (`p.table.terminateAll`).
3. Так как в этот момент `e.refs == 0`, `t.terminate` фиксирует `e.delivery`, `e.finalizable()` переводит `e.done = true`, и `t.finalize` запускает горутину с `e.ex.Finish(ctx, d)` и последующим `e.rt.release()` (освобождая слот admission, что позволяет `quiesce`/`retire` закрыть даже сам `Engine`).
4. Тем временем `interceptAfter` доходит до `entryOp` ([bounded.go:98](../../plugins/cliproxy/internal/guard/bounded.go#L98)), который вызывает `e.hold()` ([table.go:77-81](../../plugins/cliproxy/internal/guard/table.go#L77-L81)). `e.hold()` безусловно делает `e.refs++`, не проверяя `e.done`!
5. Воркер `bounded` вызывает `e.ex.BindAttempt(ctx, attempt)` **одновременно с выполняющимся `e.ex.Finish(ctx, d)`** (или после его завершения).

### Влияние и сценарий воспроизведения

- **Влияние**:
  - Нарушение контракта `engine.Exchange`: гонка данных (data race) на внутреннем состоянии `*engine.Exchange`, потенциальная паника или повреждение состояния/метрик/событий (в том числе `EventSink` получает события после `finish`).
  - В сочетании с `quiesce`/`reconfigure` вызов `BindAttempt` может произойти после освобождения слота admission (`e.rt.release()`) и закрытия `Engine`.
  - То же окно касается и `p.serveCredential(e, cred)` на строке 268: `e.serve` обновляет `e.history.served` уже после того, как `finalize` мог начать финализацию обмена.

- **Сценарий воспроизведения**:
  1. Запустить тест под `go test -race` с патченным `execution_attempt` в metadata.
  2. Вызвать `interceptBefore` (обмен попадает в таблицу с `refs == 0`).
  3. Запустить конкурентно в двух горутинах `interceptAfter` (с `execution_attempt: "1"`) и `requestComplete` (или `table.sweep` / `Shutdown`), используя `Exchange`-двойник с детектором конкурентного вызова `BindAttempt` и `Finish` (атомарный флаг или искусственная пауза).
  4. Наблюдаемый результат: `BindAttempt` стартует одновременно с `Finish` (или после завершения `Finish`), вызывая срабатывание детектора и/или `-race`.

### Метод исправления

1. **Добавить атомарный метод `(*table).retain(k exchangeKey) *entry`** в [table.go](../../plugins/cliproxy/internal/guard/table.go):
   - Использует тот же порядок блокировок (`t.mu` → освободить `t.mu` → `e.mu`), что и `(*table).claim` ([table.go:155-174](../../plugins/cliproxy/internal/guard/table.go#L155-L174)), исключая deadlock.
   - Проверяет `e.done || e.delivery != nil` под `e.mu` и атомарно увеличивает `e.refs++`. Поскольку `finalizable()` проверяет `e.refs > 0` и выставляет `e.done = true` под тем же `e.mu`, операции `retain` и `finalizable` строго взаимоисключаемы.

   ```go
   // plugins/cliproxy/internal/guard/table.go
   // retain looks up a non-terminal entry and takes a reference under e.mu.
   // The caller must call t.release(e) when finished.
   func (t *table) retain(k exchangeKey) *entry {
   	e := t.get(k)
   	if e == nil {
   		return nil
   	}
   	e.mu.Lock()
   	defer e.mu.Unlock()
   	if e.done || e.delivery != nil {
   		return nil
   	}
   	e.refs++
   	return e
   }
   ```

2. **Использовать `p.table.retain(key)` + `defer p.table.release(e)` в `interceptAfter`** ([request.go:258-288](../../plugins/cliproxy/internal/guard/request.go#L258-L288)):
   ```go
   func (p *Plugin) interceptAfter(ctx context.Context, r interceptRequest) (pluginapi.RequestInterceptResponse, *pluginabi.Error) {
   	key := keyOf(r.Metadata, r.CallerScope)
   	if r.RequestID != "" {
   		key.requestID = r.RequestID
   	}
   	e := p.table.retain(key)
   	if e == nil {
   		return pluginapi.RequestInterceptResponse{}, nil
   	}
   	defer p.table.release(e)
   	if cred := credentialFromMetadata(r.Metadata); cred != nil {
   		if !p.serveCredential(e, cred) {
   			out := p.refuse(e.format.refusalBody, http.StatusConflict, codeCredentialMismatch, "the conversation continues on another upstream credential")
   			out.TerminateScope = "credential"
   			return out, nil
   		}
   	}
   	attempt := attemptOf(r.Metadata)
   	if attempt == "" {
   		return pluginapi.RequestInterceptResponse{}, nil
   	}
   	res, outcome := entryOp(ctx, p.table, e, "bind_attempt", e.rt.cfg.Limits.MaskTimeout, func(ctx context.Context) engine.BindingResult {
   		return e.ex.BindAttempt(ctx, attempt)
   	})
   	switch {
   	case outcome == boundedDone && res.Bound && res.Fault == nil:
   		p.counters.inc("attempt_bound")
   	default:
   		p.counters.inc("attempt_unbound:" + engineCode(res.Fault, "deadline"))
   	}
   	return pluginapi.RequestInterceptResponse{}, nil
   }
   ```

3. **Усилить инвариант в `(*entry).tryHold()` и `entryOp`** ([table.go:77-81](../../plugins/cliproxy/internal/guard/table.go#L77-L81), [bounded.go:97-107](../../plugins/cliproxy/internal/guard/bounded.go#L97-L107)):
   - Заменить безусловный `hold()` на `tryHold() bool`, который отказывается брать ссылку на уже финализированную запись (`if e.done { return false }`).
   - В `entryOp`: если `!e.tryHold()`, не запускать горутину движка и немедленно возвращать `(zero, boundedTimeout)` (или выделенный код отказа), гарантируя структурную невозможность вызова `e.ex.*` после начала `Finish` даже при будущих изменениях кода.

   ```go
   // plugins/cliproxy/internal/guard/table.go
   // tryHold adds a reference to an active (non-finalized) entry.
   // Callers must already own a reference; returning false indicates a finalized entry.
   func (e *entry) tryHold() bool {
   	e.mu.Lock()
   	defer e.mu.Unlock()
   	if e.done {
   		return false
   	}
   	e.refs++
   	return true
   }
   ```

   ```go
   // plugins/cliproxy/internal/guard/bounded.go
   func entryOp[T any](ctx context.Context, t *table, e *entry, name string, d time.Duration, fn func(context.Context) T) (T, boundedOutcome) {
   	if !e.tryHold() {
   		var zero T
   		return zero, boundedTimeout
   	}
   	return bounded(e.ctx(ctx), d, func(ctx context.Context) T {
   		start := time.Now()
   		defer func() {
   			t.timings.observe(name, time.Since(start))
   			t.release(e)
   		}()
   		return fn(ctx)
   	}, nil)
   }
   ```

### Граничные случаи и совместимость

- **Перебор нескольких credential в CPA (несколько вызовов `interceptAfter` подряд)**: `retain` не меняет `e.owner` (в отличие от `claim`), поэтому множественные вызовы `interceptAfter` при failover между upstream-ключами на одном запросе продолжают работать точно так же, как раньше; после каждого вызова `defer p.table.release(e)` возвращает `e.refs` к прежнему значению.
- **Таймаут `BindAttempt` в `entryOp`**: если `BindAttempt` превысил `MaskTimeout`, `interceptAfter` возвращает ответ хосту и освобождает свою ссылку (`refs: 2 -> 1`), но воркер `entryOp` продолжает удерживать свою ссылку (`refs == 1`), поэтому `Exchange.Finish` и освобождение слота `e.rt.release()` честно дожидаются возврата `BindAttempt`.
- **Запрос завершился до `interceptAfter`**: `p.table.retain(key)` возвращает `nil`, `interceptAfter` возвращает пустой `RequestInterceptResponse{}` (как и раньше при `e == nil`), не пытаясь прикасаться к финализированному обмену.
- **Совместимость со стоковым и патченным CPA v8.1.8, `exports.map`, документация**: без изменений протокола, C ABI и [exports.map](../../plugins/cliproxy/exports.map); поведение приводится в строгое соответствие с [docs/plugins/cliproxy.md](../plugins/cliproxy.md#L174).

### Критерии приёмки и тест-план

- **Критерии приёмки**:
  1. `p.table.get` не используется напрямую ни в одном RPC-обработчике вне методов `*table` (`claim`, `retain`, `complete`).
  2. `Exchange.BindAttempt` и `Exchange.Finish` никогда не выполняются конкурентно, и `BindAttempt` никогда не запускается после `Finish`.
  3. Все существующие тесты (`credential_test.go`, `realengine_test.go`, `guard_test.go`) проходят под `-race`.
- **Тест-план** (`go test -race -count=10 ./internal/guard/...`):
  - `TestInterceptAfterVsCompleteNoConcurrentFinish`: цикл из 500 итераций, в каждой из которых после `interceptBefore` параллельно запускаются `interceptAfter` (с `credential_id` и `execution_attempt`) и `requestComplete`; двойник `Exchange` проверяет с помощью `atomic.Int32` (in-flight counter) и `atomic.Bool` (`finished`), что `BindAttempt` никогда не пересекается с `Finish` и не вызывается после `Finish`.
  - `TestInterceptAfterTimeoutHoldsFinish`: `BindAttempt` блокируется дольше `mask_timeout`, приходит `requestComplete` → убедиться, что `Finish` НЕ вызывается до разблокировки `BindAttempt`, и вызывается ровно один раз после его возврата.

---

## SEC-PLG-05

### Метаданные

- **Критичность**: Medium
- **Приоритет**: P2
- **Компонент**: Хранение и загрузка ключевого материала (`internal/guard`, `internal/history`)
- **Локализация**:
  - [keys.go](../../plugins/cliproxy/internal/guard/keys.go#L33-L51) (`loadKeyFile`) и [keys.go](../../plugins/cliproxy/internal/guard/keys.go#L82-L85) (`createKey`)
  - [history.go](../../plugins/cliproxy/internal/history/history.go#L143-L168) (`(*fileKeys).file`) и [history.go](../../plugins/cliproxy/internal/history/history.go#L198-L201) (`createKey`)
  - [portal.go](../../plugins/cliproxy/internal/guard/portal.go#L242-L250) (строка 244) и [portal.go](../../plugins/cliproxy/internal/guard/portal.go#L306-L312) (строка 307)

### Описание проблемы и первопричина

При чтении и создании секретных ключевых файлов (`data_dir/keys/marker.key`, `data_dir/keys/history-index.key`, `data_dir/keys/history-epoch-*.key`, а также приватного ключа TLS портала `portal.tls_key`) допущены четыре пробела:

1. **Не проверяются права доступа каталога `data_dir/keys`**:
   - Ни [guard/keys.go:33-51](../../plugins/cliproxy/internal/guard/keys.go#L33-L51), ни [history/history.go:143-168](../../plugins/cliproxy/internal/history/history.go#L143-L168) не проверяют, что каталог `data_dir/keys` является обычным каталогом (не симлинком) с правами не шире `0700` (`Perm()&0o077 == 0`). Для сравнения, журнал консоли в [console/journal/keys.go:108-117](../../console/journal/keys.go#L108-L117) такую проверку (`checkKeyDirectory`) выполняет.
   - `os.MkdirAll(dir, 0o700)` не изменяет права уже существующего каталога (например, `0755` или `0777`).

2. **TOCTOU и следование по симлинкам при чтении ключей в `data_dir/keys`**:
   - В [guard/keys.go:36-39](../../plugins/cliproxy/internal/guard/keys.go#L36-L39) и [history/history.go:150-153](../../plugins/cliproxy/internal/history/history.go#L150-L153) сначала вызывается `os.Stat(path)` (следует по симлинкам и не проверяет `st.Mode().IsRegular()`), а затем отдельным системным вызовом `os.ReadFile(path)`. Между `Stat` и `Open` возможно переименование/подмена файла, а также чтение не-регулярного файла (FIFO, device, symlink на посторонний файл).

3. **Обход проверки прав при конкурентном создании ключа (`fs.ErrExist`)**:
   - В [guard/keys.go:82-85](../../plugins/cliproxy/internal/guard/keys.go#L82-L85) и [history/history.go:198-201](../../plugins/cliproxy/internal/history/history.go#L198-L201):
     ```go
     if err := os.Link(tmp.Name(), path); err != nil {
     	if errors.Is(err, fs.ErrExist) {
     		return os.ReadFile(path)
     	}
     	return nil, err
     }
     ```
     При `fs.ErrExist` ветка возвращает `os.ReadFile(path)` **в обход проверки прав `0600`, типа файла и симлинков**.

4. **Отсутствие проверки прав и двойное чтение (TOCTOU) для `portal.tls_key` и `portal.tls_cert`**:
   - В [portal.go:244](../../plugins/cliproxy/internal/guard/portal.go#L244) `os.ReadFile` читает `c.TLSCert` и `c.TLSKey` без проверки прав приватного ключа (`0600`) и без ограничения размера файла, чтобы посчитать хеш `material`.
   - Затем в [portal.go:307](../../plugins/cliproxy/internal/guard/portal.go#L307) `tls.LoadX509KeyPair(c.TLSCert, c.TLSKey)` **читает оба файла с диска повторно**. При ротации сертификата между строками 244 и 307 в `old.material` сохраняется хеш старых файлов, а в `tls.Config` загружаются новые (либо пара cert+key рассинхронизируется).

### Влияние и сценарий воспроизведения

- **Влияние**:
  - На многопользовательских хостах и в общих контейнерах случайно открытый каталог `data_dir/keys` (`0755`/`0777`) или `portal.tls_key` с правами `0644` не отвергается плагином, приводя к риску компрометации HMAC-ключа маркеров, ключей шифрования истории SQLite и приватного TLS-ключа портала.
  - Гонка при одновременном старте двух экземпляров или подмене файла позволяет загрузить ключ с правами шире `0600` через ветку `fs.ErrExist`.
  - Двойное чтение `TLSCert`/`TLSKey` при ротации способно привести к рассинхронизации `old.material` и фактически загруженного сертификата (последующий `reconfigure` может ошибочно посчитать, что сертификат не менялся).

- **Сценарий воспроизведения**:
  1. Создать каталог `data_dir/keys` с правами `0755` и внутри `marker.key` с правами `0600` → `loadKeyFile` успешно загружает ключ без ошибки.
  2. Создать `portal.tls_key` с правами `0644` → `configurePortal` успешно запускает HTTPS-listener.
  3. В тесте подменить файл `marker.key` на файл с правами `0644` между `os.ReadFile` (`ErrNotExist`) и `os.Link` → ветка `fs.ErrExist` читает файл `0644` и возвращает успех.

### Метод исправления

1. **Вынести общую безопасную утилиту работы с 32-байтными ключами** — новый внутренний пакет `plugins/cliproxy/internal/keyfile` (или неэкспортируемая утилита в `internal/keyfile/keyfile.go`), чтобы устранить дублирование между `internal/guard/keys.go` и `internal/history/history.go`:
   - `CheckDir(dir string) error`: проверяет `os.Lstat(dir)` — должен быть именно каталог (`st.Mode().IsDir()`, не симлинк: `st.Mode()&fs.ModeSymlink == 0`) с правами `st.Mode().Perm()&0o077 == 0`.
   - `ReadExact(dir, name string, size int) ([]byte, error)`:
     1. Вызывает `CheckDir(dir)`.
     2. Открывает каталог через `os.OpenRoot(dir)` (Go 1.24+, гарантирует удержание внутри `dir` без symlink-побегов; или `syscall.O_NOFOLLOW` на самом файле `os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)`).
     3. На открытом `*os.File` вызывает **`f.Stat()`** (`fstat(2)` — нет TOCTOU!), проверяет `st.Mode().IsRegular()` и `st.Mode().Perm()&0o077 == 0`.
     4. Читает из **этого же `f`** через `io.ReadAll(io.LimitReader(f, int64(size)+1))` и проверяет `len(b) == size`.
   - `LoadOrCreate(dir, name, tmpPattern string, size int, create bool) ([]byte, error)`:
     1. Пытается `ReadExact(dir, name, size)`.
     2. Если `errors.Is(err, fs.ErrNotExist) && create`:
        - `os.MkdirAll(dir, 0o700)` + обязательный `CheckDir(dir)` (ловит существующий каталог с широкими правами!).
        - Создаёт временный файл `os.CreateTemp(dir, tmpPattern)` (режим `0600`), `Chmod(0o600)`, `Write`, `Sync`, `Close`, `os.Link(tmp.Name(), path)`.
        - В ветке `if errors.Is(err, fs.ErrExist)` **НЕ вызывает `os.ReadFile(path)`**, а повторно вызывает **`ReadExact(dir, name, size)`**!
        - Синхронизирует каталог `syncDir(dir)`.

   ```go
   // plugins/cliproxy/internal/keyfile/keyfile.go
   package keyfile

   import (
   	"crypto/rand"
   	"errors"
   	"fmt"
   	"io"
   	"io/fs"
   	"os"
   	"path/filepath"
   	"syscall"
   )

   func CheckDir(dir string) error {
   	st, err := os.Lstat(dir)
   	if err != nil {
   		return err
   	}
   	if st.Mode()&fs.ModeSymlink != 0 || !st.IsDir() {
   		return fmt.Errorf("key directory %s must be a real directory", dir)
   	}
   	if st.Mode().Perm()&0o077 != 0 {
   		return fmt.Errorf("key directory %s: permissions %v are wider than 0700", dir, st.Mode().Perm())
   	}
   	return nil
   }

   func ReadExact(dir, name string, size int) ([]byte, error) {
   	if err := CheckDir(dir); err != nil {
   		return nil, err
   	}
   	path := filepath.Join(dir, name)
   	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
   	if err != nil {
   		return nil, err
   	}
   	defer f.Close()
   	st, err := f.Stat()
   	if err != nil {
   		return nil, err
   	}
   	if !st.Mode().IsRegular() {
   		return nil, fmt.Errorf("key %s: must be a regular file", name)
   	}
   	if st.Mode().Perm()&0o077 != 0 {
   		return nil, fmt.Errorf("key %s: permissions %v are wider than 0600", name, st.Mode().Perm())
   	}
   	b, err := io.ReadAll(io.LimitReader(f, int64(size)+1))
   	if err != nil {
   		return nil, err
   	}
   	if len(b) != size {
   		return nil, fmt.Errorf("key %s: want %d bytes, have %d", name, size, len(b))
   	}
   	return b, nil
   }

   func LoadOrCreate(dir, name, tmpPattern string, size int, create bool) ([]byte, error) {
   	b, err := ReadExact(dir, name, size)
   	if err == nil || !errors.Is(err, fs.ErrNotExist) || !create {
   		return b, err
   	}
   	if err := os.MkdirAll(dir, 0o700); err != nil {
   		return nil, err
   	}
   	if err := CheckDir(dir); err != nil {
   		return nil, err
   	}
   	key := make([]byte, size)
   	if _, err := rand.Read(key); err != nil {
   		return nil, err
   	}
   	tmp, err := os.CreateTemp(dir, tmpPattern)
   	if err != nil {
   		return nil, err
   	}
   	defer os.Remove(tmp.Name())
   	if err := tmp.Chmod(0o600); err != nil {
   		tmp.Close()
   		return nil, err
   	}
   	if _, err := tmp.Write(key); err != nil {
   		tmp.Close()
   		return nil, err
   	}
   	if err := tmp.Sync(); err != nil {
   		tmp.Close()
   		return nil, err
   	}
   	if err := tmp.Close(); err != nil {
   		return nil, err
   	}
   	path := filepath.Join(dir, name)
   	if err := os.Link(tmp.Name(), path); err != nil {
   		if errors.Is(err, fs.ErrExist) {
   			return ReadExact(dir, name, size)
   		}
   		return nil, err
   	}
   	return key, syncDir(dir)
   }
   ```

2. **Перевести [guard/keys.go](../../plugins/cliproxy/internal/guard/keys.go) и [history/history.go](../../plugins/cliproxy/internal/history/history.go) на `keyfile.LoadOrCreate`**:
   - В `guard/keys.go`: `loadKeyFile` вызывает `keyfile.LoadOrCreate(filepath.Join(dataDir, keyDir), keyFile, ".marker-*.key", keySize, true)`.
   - В `history/history.go`: `(*fileKeys).file` вызывает `keyfile.LoadOrCreate(k.dir, name, ".history-*.key", keySize, create)`.

3. **Устранить TOCTOU и добавить проверку прав для `portal.tls_cert` / `portal.tls_key`** ([portal.go:240-255,305-312](../../plugins/cliproxy/internal/guard/portal.go#L240-L312)):
   - Добавить хелпер `readBoundedFile(path string, ownerOnly bool, maxBytes int64) ([]byte, error)`:
     - Открывает `f, err := os.Open(path)`, вызывает `st, err := f.Stat()`.
     - Проверяет `st.Mode().IsRegular()`.
     - При `ownerOnly == true` (для `c.TLSKey`) проверяет `st.Mode().Perm()&0o077 == 0` (отвергает group/world права на приватный ключ).
     - Читает `io.ReadAll(io.LimitReader(f, maxBytes+1))` (например, `maxBytes = 1 << 20`, 1 MiB) и отклоняет переполнение.
   - Прочитать `certPEM` и `keyPEM` **один раз** при вычислении `material` ([portal.go:240-251](../../plugins/cliproxy/internal/guard/portal.go#L240-L251)), а на строке 307 использовать **`tls.X509KeyPair(certPEM, keyPEM)`** вместо повторного `tls.LoadX509KeyPair(c.TLSCert, c.TLSKey)`.

   ```go
   // plugins/cliproxy/internal/guard/portal.go
   const maxTLSFileBytes = 1 << 20

   func readTLSFile(path string, private bool) ([]byte, error) {
   	f, err := os.Open(path)
   	if err != nil {
   		return nil, err
   	}
   	defer f.Close()
   	st, err := f.Stat()
   	if err != nil {
   		return nil, err
   	}
   	if !st.Mode().IsRegular() {
   		return nil, fmt.Errorf("portal TLS file %s must be a regular file", path)
   	}
   	if private && st.Mode().Perm()&0o077 != 0 {
   		return nil, fmt.Errorf("portal tls_key %s: permissions %v are wider than 0600", path, st.Mode().Perm())
   	}
   	b, err := io.ReadAll(io.LimitReader(f, maxTLSFileBytes+1))
   	if err != nil {
   		return nil, err
   	}
   	if int64(len(b)) > maxTLSFileBytes {
   		return nil, fmt.Errorf("portal TLS file %s exceeds %d bytes", path, maxTLSFileBytes)
   	}
   	return b, nil
   }
   ```

   И в `configurePortal`:
   ```go
   var certPEM, keyPEM []byte
   material := sha256.New()
   material.Write([]byte(os.Getenv(c.KeyEnv)))
   if c.TLSCert != "" || c.TLSKey != "" {
   	var err error
   	if certPEM, err = readTLSFile(c.TLSCert, false); err != nil {
   		return err
   	}
   	if keyPEM, err = readTLSFile(c.TLSKey, true); err != nil {
   		return err
   	}
   	material.Write(certPEM)
   	material.Write(keyPEM)
   }
   // ... позже при создании listener:
   if len(certPEM) > 0 || len(keyPEM) > 0 {
   	cert, err := tls.X509KeyPair(certPEM, keyPEM)
   	if err != nil {
   		return err
   	}
   	tc = &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{cert}}
   }
   ```

### Граничные случаи и совместимость

- **Симлинки на `portal.tls_cert` / `portal.tls_key` (Certbot / Kubernetes Secrets)**: в отличие от `data_dir/keys/*` (где плагин сам владеет каталогом и симлинки запрещены через `O_NOFOLLOW`), сертификаты Let's Encrypt (`/etc/letsencrypt/live/.../privkey.pem`) и смонтированные Kubernetes Secrets штатно используют символические ссылки на целевой файл с правами `0600`. Использование `os.Open` + `f.Stat()` для `TLSKey` сохраняет совместимость с Certbot/K8s, одновременно устраняя TOCTOU и гарантируя, что **конечный** файл — регулярный и имеет права не шире `0600`.
- **Существующие развёртывания с `data_dir/keys` прав `0755`**: операторы, которые ранее не выставили `chmod 0700` на `data_dir/keys`, получат явную ошибку запуска (аналогично проверке `0600` для ключей в рецензии S12 и проверке `0700` для `journal.key_dir`). Это необходимо зафиксировать в разделе «Миграция» в [docs/plugins/cliproxy.md](../plugins/cliproxy.md#L409-L433).
- **Обратите внимание на `data_dir` в `loadKeyFile` при первом старте**: если `data_dir/keys` ещё не существует, `ReadExact` вернёт `fs.ErrNotExist`, после чего `LoadOrCreate` создаст `data_dir/keys` с правами `0700` и пройдёт `CheckDir`. Учтите `umask`: `os.MkdirAll(dir, 0o700)` применяет `umask` (который может только сужать права, но не расширять их), поэтому созданный каталог всегда будет иметь права не шире `0700`.
- **Совместимость с CPA v8.1.8 и `exports.map`**: полностью внутреннее изменение; плагин ориентирован на `linux/amd64` (`syscall.O_NOFOLLOW` стандартно доступен на Linux).

### Критерии приёмки и тест-план

- **Критерии приёмки**:
  1. Каталог `data_dir/keys` с правами шире `0700` (например `0755` или `0750`) или являющийся симлинком отвергается и для `marker.key`, и для `history-*.key`.
  2. Симлинк вместо `marker.key` или `history-*.key` отвергается (`O_NOFOLLOW`).
  3. При гонке создания (`fs.ErrExist`) файл с правами `0644` отвергается, а с `0600` и длиной 32 байта — принимается.
  4. `portal.tls_key` с правами шире `0600` отвергается; `TLSCert` и `TLSKey` читаются с диска ровно один раз за `configurePortal` (через `tls.X509KeyPair`).
- **Тест-план** (`go test -race ./internal/keyfile/... ./internal/guard/... ./internal/history/...`):
  - `TestKeyfileRejectsWideDirAndSymlink`: проверка `dir` с `0755`, `dir` как symlink, ключ как symlink, ключ с `0640`/`0644`, ключ неверной длины (31 и 33 байта).
  - `TestKeyfileCreateRaceWidePermissionsRejected`: предварительное создание файла `0644` / конкурентный запуск `LoadOrCreate` → проверка, что `0644` отвергается, а валидный `0600` принимается.
  - `TestPortalRejectsWideTLSKeyAndSingleRead`: генерация самоподписанной пары в `t.TempDir()`, выставление `0644` на `tls_key` → ошибка `configurePortal`; выставление `0600` → успех; проверка, что симлинк на `0600` `tls_key` принимается, а симлинк на `0644` отвергается.

---

## BUG-PLG-06

### Метаданные

- **Критичность**: Medium
- **Приоритет**: P2
- **Компонент**: Парсинг и валидация конфигурации (`internal/guard`)
- **Локализация**:
  - [config.go](../../plugins/cliproxy/internal/guard/config.go#L273-L327) (`Config.validate`)
  - [config.go](../../plugins/cliproxy/internal/guard/config.go#L360-L372) (`Config.resolve`, вызывается в `loadLayers` на [config.go:347](../../plugins/cliproxy/internal/guard/config.go#L347))
  - Смежные: [plugin.go](../../plugins/cliproxy/internal/guard/plugin.go#L212-L235), [portal.go](../../plugins/cliproxy/internal/guard/portal.go#L163-L177)

### Описание проблемы и первопричина

Валидация YAML-конфигурации в `ParseConfig` / `Config.validate` ([config.go:273-327](../../plugins/cliproxy/internal/guard/config.go#L273-L327)) и разрешение путей в `Config.resolve` ([config.go:360-372](../../plugins/cliproxy/internal/guard/config.go#L360-L372)) содержат три дефекта:

1. **Не валидируется `journal.ttl < 0`** ([config.go:293-304](../../plugins/cliproxy/internal/guard/config.go#L293-L304)):
   - `applyDefaults()` задаёт `defaultJournalTT` (30 дней) только при `c.Journal.TTL == 0`.
   - `validate()` проверяет `c.History.TTL < 0`, `c.Journal.Queue < 0`, `c.Journal.AuditTimeout < 0`, `c.Journal.AuditConcurrency < 0` и все `Limits.* < 0`, но **пропускает `c.Journal.TTL < 0`** (а также отрицательные значения `History.Readers`, `MaxPairs`, `MaxSnapshotBytes`, `MaxEntriesPerChain`, `MaxEntriesPerScope`).
   - В результате `journal.ttl: -10m` проходит `ParseConfig` и передаётся в `console.Open(dir, spec.Config.TTL, ...)`.

2. **Секция `portal.*` не валидируется до принятия `reconfigure`** ([config.go:273-327](../../plugins/cliproxy/internal/guard/config.go#L273-L327), [plugin.go:212-235](../../plugins/cliproxy/internal/guard/plugin.go#L212-L235)):
   - `Config.validate()` вообще не проверяет поля `c.Portal`.
   - В `(*Plugin).register`: `p.build` вызывает `ParseConfig`. Если конфигурация портала некорректна (например, пропущены `instance_id`/`management_origin`, указан небезопасный `management_origin: http://external`, задан `listen` без `listener_url` или `key_env`, указан `scoped: true` без `listen`/TLS, не совпадает схема `listener_url` и `tls_cert`/`tls_key`, задано `journal.store: off`, указаны невалидные `scopes`), `p.build` **принимает** новую конфигурацию (`accepted = true`), заменяет рабочий runtime `p.rt.Store(next)`, после чего `configurePortal` падает и `p.replacePortal` **уничтожает ранее работавший портал**, переводя `/health` в `503` (`portal_unavailable`).
   - В соответствии с политикой `reconfigure` ([plugin.go:203-204](../../plugins/cliproxy/internal/guard/plugin.go#L203-L204)), ошибка конфигурации должна отклонять кандидата до замены runtime, сохраняя предыдущий рабочий runtime и предыдущий рабочий портал.

3. **`rules.layers[].path` допускает произвольные абсолютные пути и выход за пределы `data_dir` через символические ссылки** ([config.go:308-312,347,360-372](../../plugins/cliproxy/internal/guard/config.go#L360-L372)):
   - В документации [docs/plugins/cliproxy.md](../plugins/cliproxy.md#L237) и комментарии [config.go:142-143](../../plugins/cliproxy/internal/guard/config.go#L142-L143) указано, что `rules.layers[].path` разрешается относительно `data_dir` и выход за его пределы запрещён.
   - Однако `loadLayers()` вызывает общий `c.resolve(l.Path)` ([config.go:362-372](../../plugins/cliproxy/internal/guard/config.go#L362-L372)), который:
     a) пропускает **любой** абсолютный путь (`if filepath.IsAbs(p) { return filepath.Clean(p), nil }`) — позволяя прочитать любой файл на файловой системе вне `data_dir`;
     b) для относительных путей выполняет только **лексическую** проверку `filepath.Rel`, которая обходится любым симлинком внутри `data_dir` (например, `data_dir/rules/link.yaml -> /etc/passwd`).
   - Кроме того, `validate()` не проверяет `l.Path` вообще (опечатка вроде `../../etc/passwd` ловится только позже в `loadLayers`).

### Влияние и сценарий воспроизведения

- **Влияние**:
  - Опечатка в секции `portal:` при горячей переконфигурации CPA ломает работающий портал и переводит `/health` в `503` вместо безопасного отклонения `reconfigure_rejected:config_invalid`.
  - Отрицательный `journal.ttl` способен нарушить ретеншн/очистку журнала или сломать его открытие.
  - Абсолютный путь или симлинк в `rules.layers[].path` позволяет выйти за песочницу `data_dir` при чтении YAML-слоёв (особенно критично, когда конфиг секции плагина редактируется через CPA Management API / Management Center).

- **Сценарий воспроизведения**:
  1. **`journal.ttl < 0`**: вызвать `ParseConfig([]byte("data_dir: /tmp/d\njournal:\n  store: console\n  ttl: -1h\n"))` → возвращает `err == nil`.
  2. **Битый `portal.*` при reconfigure**: поднять рабочий плагин с валидным порталом, затем выполнить `reconfigure` с `portal.management_origin: http://example.com` → `reconfigure` не отклоняется (`reconfigure_rejected:config_invalid == 0`), рабочий портал уничтожен (`currentPortal() == nil`, `/health` возвращает `503`).
  3. **Выход из `data_dir`**: задать `rules.layers[0].path: /etc/hosts` либо создать симлинк `data_dir/rules/escape.yaml -> /tmp/outside.yaml` и задать `path: rules/escape.yaml` → `loadLayers()` успешно читает файл вне `data_dir`.

### Метод исправления

1. **Добавить проверку `journal.ttl < 0` и числовых лимитов `History` в `Config.validate()`** ([config.go:302-304](../../plugins/cliproxy/internal/guard/config.go#L302-L304)):
   ```go
   if c.History.TTL < 0 || c.Journal.TTL < 0 || c.Journal.Queue < 0 {
   	errs = append(errs, errors.New("config: history.ttl, journal.ttl and journal.queue must be positive"))
   }
   if c.History.Readers < 0 || c.History.MaxPairs < 0 || c.History.MaxSnapshotBytes < 0 ||
   	c.History.MaxEntriesPerChain < 0 || c.History.MaxEntriesPerScope < 0 {
   	errs = append(errs, errors.New("config: history store limits must be non-negative"))
   }
   ```

2. **Добавить статическую валидацию `c.Portal` в `Config.validate()`** ([config.go:273-327](../../plugins/cliproxy/internal/guard/config.go#L273-L327)):
   - Создать метод `(c Config) validatePortal() []error` и вызывать его из `Config.validate()` при `c.Portal.Enabled`:
     - `c.ID == "llm-guard"`, `c.Portal.InstanceID != ""`, `c.Portal.ManagementOrigin != ""`, `safeProbeOrigin(c.Portal.ManagementOrigin) == nil`.
     - `c.Journal.Store != journalOff` (не хардкодить `"console"`, чтобы сохранить совместимость с пользовательскими `RegisterJournal(...)` и тестами в `portal_test.go`).
     - Если `c.Portal.Scoped`: требуется `c.Portal.Listen != ""`.
     - Если `c.Portal.Listen != ""`:
       - `net.SplitHostPort(c.Portal.Listen)` корректен;
       - `c.Portal.ListenerURL != ""`, `url.Parse` успешен, схема `http` или `https`, непустой `Host`, нет `User`/`Fragment`;
       - `c.Portal.KeyEnv != ""`;
       - `(c.Portal.TLSCert != "") == (c.Portal.TLSKey != "")`;
       - `(u.Scheme == "https") == (c.Portal.TLSCert != "")`;
       - при отсутствии TLS (`c.Portal.TLSCert == ""`): `host` в `Listen` обязан быть literal loopback (`ip := net.ParseIP(host); ip != nil && ip.IsLoopback()`) и `c.Portal.Scoped` должен быть `false` (модель S требует HTTPS).
     - Если `c.Portal.Listen == ""` и задан `c.Portal.ListenerURL != ""`: проверить корректность URL.
     - Каждый элемент `c.Portal.MCOrigins` непустой и имеет валидный origin (`https` или literal loopback `http`, без path/query/fragment/userinfo).
     - Каждый элемент `c.Portal.Scopes` принадлежит `{console.ScopeRead, console.ScopeReveal, console.ScopeEdit, console.ScopePromote}`.

   ```go
   func (c Config) validatePortal() []error {
   	p := c.Portal
   	if !p.Enabled {
   		return nil
   	}
   	var errs []error
   	if c.ID != "llm-guard" || p.InstanceID == "" || p.ManagementOrigin == "" {
   		errs = append(errs, errors.New("config: portal requires id=llm-guard, instance_id and management_origin"))
   	}
   	if p.ManagementOrigin != "" {
   		if err := safeProbeOrigin(p.ManagementOrigin); err != nil {
   			errs = append(errs, fmt.Errorf("config: portal.%w", err))
   		}
   	}
   	if c.Journal.Store == journalOff {
   		errs = append(errs, errors.New("config: portal requires journal.store (e.g. console)"))
   	}
   	if p.Scoped && p.Listen == "" {
   		errs = append(errs, errors.New("config: portal.scoped requires portal.listen"))
   	}
   	if (p.TLSCert != "") != (p.TLSKey != "") {
   		errs = append(errs, errors.New("config: portal.tls_cert and portal.tls_key must be set together"))
   	}
   	if p.Listen != "" {
   		host, _, err := net.SplitHostPort(p.Listen)
   		if err != nil {
   			errs = append(errs, fmt.Errorf("config: portal.listen %q is invalid: %w", p.Listen, err))
   		}
   		if p.KeyEnv == "" {
   			errs = append(errs, errors.New("config: portal.key_env is required with portal.listen"))
   		}
   		if p.ListenerURL == "" {
   			errs = append(errs, errors.New("config: portal.listener_url is required with portal.listen"))
   		} else if u, err := url.Parse(p.ListenerURL); err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.User != nil || u.Fragment != "" {
   			errs = append(errs, fmt.Errorf("config: portal.listener_url %q is invalid", p.ListenerURL))
   		} else {
   			hasTLS := p.TLSCert != "" && p.TLSKey != ""
   			if (u.Scheme == "https") != hasTLS {
   				errs = append(errs, errors.New("config: portal.listener_url scheme must match TLS configuration"))
   			}
   			if p.Scoped && !hasTLS {
   				errs = append(errs, errors.New("config: portal.scoped requires HTTPS (tls_cert and tls_key)"))
   			}
   			if !hasTLS {
   				ip := net.ParseIP(host)
   				if ip == nil || !ip.IsLoopback() {
   					errs = append(errs, errors.New("config: portal.listen without TLS requires a literal loopback IP"))
   				}
   			}
   		}
   	}
   	for _, origin := range p.MCOrigins {
   		if err := safeProbeOrigin(origin); err != nil {
   			errs = append(errs, fmt.Errorf("config: portal.mc_origins %q: %w", origin, err))
   		}
   	}
   	for _, sc := range p.Scopes {
   		switch sc {
   		case console.ScopeRead, console.ScopeReveal, console.ScopeEdit, console.ScopePromote:
   		default:
   			errs = append(errs, fmt.Errorf("config: portal.scopes contains unknown scope %q", sc))
   		}
   	}
   	return errs
   }
   ```

3. **Ограничить `rules.layers[].path` пределами `data_dir` с защитой от абсолютных путей и симлинков** ([config.go:308-312,335-372](../../plugins/cliproxy/internal/guard/config.go#L335-L372)):
   - Разделить:
     - `c.resolve(p)` — для `history.path`, `journal.dir`, `journal.key_dir` (где документация явно разрешает абсолютный путь или путь относительно `data_dir`), но для относительных путей усилить проверкой реального пути через `realPath` (как в [console/journal/keys.go:121-142](../../console/journal/keys.go#L121-L142)), чтобы относительный путь не мог сбежать из `data_dir` через симлинк.
     - `c.resolveLayerPath(p)` + чтение через `os.OpenRoot(c.DataDir)` — специально для `rules.layers[].path`:
       1. В `Config.validate()`: для каждого `rules.layers[i]` с непустым `l.Path` запрещать абсолютные пути (`if filepath.IsAbs(l.Path)` → ошибка) и лексический выход за `data_dir` (`rel == ".." || strings.HasPrefix(rel, ".."+sep)`).
       2. В `loadLayers()`: открывать каталог `root, err := os.OpenRoot(c.DataDir)` (Go 1.24+/1.26, `openat2(RESOLVE_BENEATH)` на Linux) и читать слой через `root.ReadFile(relPath)` (с ограничением размера или проверкой регулярного файла через `root.Open` + `f.Stat()`). `os.Root` гарантирует на уровне ядра, что **ни один симлинк в любом сегменте пути** не сможет прочитать файл за пределами `data_dir`, без TOCTOU!

   ```go
   // plugins/cliproxy/internal/guard/config.go
   func (c Config) validateLayerPath(p string) (string, error) {
   	if filepath.IsAbs(p) {
   		return "", fmt.Errorf("path %q must be relative to data_dir", p)
   	}
   	clean := filepath.Clean(p)
   	if clean == "." || clean == ".." || strings.HasPrefix(clean, ".."+string(filepath.Separator)) {
   		return "", fmt.Errorf("path %q escapes data_dir", p)
   	}
   	return clean, nil
   }

   func (c Config) loadLayers() ([]engine.Layer, error) {
   	out := make([]engine.Layer, 0, len(c.Rules.Layers))
   	var root *os.Root
   	defer func() {
   		if root != nil {
   			_ = root.Close()
   		}
   	}()
   	for i, l := range c.Rules.Layers {
   		name := l.Name
   		if name == "" {
   			name = fmt.Sprintf("layer-%d", i)
   		}
   		if l.YAML != "" {
   			out = append(out, engine.Layer{Name: name, YAML: []byte(l.YAML)})
   			continue
   		}
   		rel, err := c.validateLayerPath(l.Path)
   		if err != nil {
   			return nil, fmt.Errorf("rules.layers[%d]: %w", i, err)
   		}
   		if root == nil {
   			root, err = os.OpenRoot(c.DataDir)
   			if err != nil {
   				return nil, fmt.Errorf("rules.layers[%d]: open data_dir: %w", i, err)
   			}
   		}
   		body, err := root.ReadFile(rel)
   		if err != nil {
   			return nil, fmt.Errorf("rules.layers[%d]: read %s: %w", i, rel, err)
   		}
   		out = append(out, engine.Layer{Name: name, YAML: body})
   	}
   	return out, nil
   }
   ```

   И для `c.resolve(p)` (используется `history.path`, `journal.dir`, `journal.key_dir`): если `!filepath.IsAbs(p)`, после лексической проверки дополнительно проверять, что `realPath(full)` остаётся внутри `realPath(c.DataDir)` (разрешая существующие предки через `filepath.EvalSymlinks`).

### Граничные случаи и совместимость

- **Обратная совместимость для `rules.layers[].path`**: документация [docs/plugins/cliproxy.md](../plugins/cliproxy.md#L237) и метаданные `ConfigFields` ([plugin.go:328](../../plugins/cliproxy/internal/guard/plugin.go#L328)) уже изначально описывали слои правил как *«относительно `data_dir`, выход за его пределы запрещён»*. Если оператор всё же использовал абсолютный путь или симлинк вне `data_dir`, после обновления такой конфиг будет отклонён с понятной ошибкой `config_invalid` — это необходимо указать в разделе «Миграция» [docs/plugins/cliproxy.md](../plugins/cliproxy.md#L409-L433).
- **`history.path`, `journal.dir`, `journal.key_dir`**: продолжают поддерживать явные абсолютные пути (как задокументировано в [docs/plugins/cliproxy.md](../plugins/cliproxy.md#L250-L260)), но относительные пути больше не могут сбежать из `data_dir` через симлинк.
- **Проверка `os.Getenv(c.Portal.KeyEnv)`**: `ParseConfig` не должен зависеть от состояния окружения при чистом парсинге (чтобы `ParseConfig` оставался детерминированным в unit-тестах), однако проверка `len(os.Getenv(c.Portal.KeyEnv)) >= 32` может выполняться в `(*Plugin).build` (до `p.rt.Store(next)`), чтобы отсутствие переменной окружения при `reconfigure` также отклоняло кандидата и сохраняло прежний рабочий портал!
- **Тест `TestPortalRegistrationAndLifecycle` и `portal.enabled: true` с кастомным `journal.store`**: проверка `c.Journal.Store == journalOff` вместо `!= "console"` полностью сохраняет совместимость с тестовыми и пользовательскими `RegisterJournal(...)`.
- **Совместимость с CPA v8.1.8 и `exports.map`**: без изменений ABI и [exports.map](../../plugins/cliproxy/exports.map).

### Критерии приёмки и тест-план

- **Критерии приёмки**:
  1. `ParseConfig` отвергает `journal.ttl < 0` и отрицательные лимиты `history.*`.
  2. `ParseConfig` отвергает некорректные конфигурации `portal.*`; при `reconfigure` с битым `portal.*` предыдущий рабочий runtime и предыдущий рабочий портал остаются активными, счётчик `reconfigure_rejected:config_invalid` увеличивается.
  3. `rules.layers[].path` с абсолютным путём, с `..` или с симлинком, указывающим за пределы `data_dir`, отвергается.
  4. Относительный `history.path` / `journal.dir` через симлинк за пределы `data_dir` также отвергается, а явный абсолютный путь для них продолжает работать.
- **Тест-план** (`go test -race ./internal/guard/...`):
  - `TestParseConfigRejectsNegativeJournalTTL`: `journal.ttl: -1s` → ошибка `ParseConfig`.
  - `TestParseConfigValidatesPortal`: табличный тест на каждый невалидный вариант `portal.*` (отсутствие `instance_id`, небезопасный `management_origin`, `journal.store: off`, `listen` без `listener_url`/`key_env`, несовпадение `https` и `tls_cert`/`tls_key`, `scoped: true` без TLS, не-loopback `listen` без TLS, неизвестный `scope`, невалидный `mc_origins`) + тест `reconfigure` на живом портале, подтверждающий сохранение старого портала.
  - `TestRulesLayerPathContainment`: абсолютный путь `/etc/hosts`, относительный `../outside.yaml`, симлинк `data_dir/rules/evil.yaml -> <outside>`, симлинк-каталог `data_dir/rules -> <outside>` → все отвергаются; обычный файл `data_dir/rules/ok.yaml` и внутренний симлинк внутри `data_dir` (если разрешено `os.Root` — внутри корня `data_dir`) ведут себя предсказуемо.

---

## LOW-PLG-07

### Метаданные

- **Критичность**: Low
- **Приоритет**: P3
- **Компонент**: Граница CGO / C ABI и клиентский слой хост-колбэков (`main.go`, `internal/abi`)
- **Локализация**:
  - [main.go](../../plugins/cliproxy/main.go#L24-L36) (C-трамплин: `g_host`, `g_host_set`, `llmguard_set_host`, `llmguard_host_call`, `llmguard_host_free`)
  - [main.go](../../plugins/cliproxy/main.go#L69-L85) (`cliproxy_plugin_init`)
  - [main.go](../../plugins/cliproxy/main.go#L93-L119) (`cliproxyPluginCall`, `maxABIBytes`)
  - [main.go](../../plugins/cliproxy/main.go#L147-L175) (`cTransport.Call`)
  - [host.go](../../plugins/cliproxy/internal/abi/host.go#L26-L34) (`abi.HostCall`)

### Описание проблемы и первопричина

На границе C ABI между процессом CPA и `llm-guard.so` выявлены шесть проблем защитного программирования:

1. **Несинхронизированные C-глобалы `g_host` и `g_host_set`** ([main.go:24-36](../../plugins/cliproxy/main.go#L24-L36)):
   - Структура `cliproxy_host_api g_host` (4 поля) и флаг `g_host_set` читаются в `llmguard_host_call`/`llmguard_host_free` и записываются в `llmguard_set_host` без мьютекса/атомиков. Повторный или конкурентный вызов `cliproxy_plugin_init` с активным потоком `forwarder.run` создаёт C11 data race / torn read. Кроме того, передача `host == NULL` не сбрасывает старый `g_host`.

2. **Отсутствие проверок `host == nil`, `host.abi_version` и обязательных указателей функций в `cliproxy_plugin_init`** ([main.go:69-85](../../plugins/cliproxy/main.go#L69-L85)):
   - Проверяется только `if api == nil { return 1 }`.
   - Если хост передал `host == nil`, несовместимую версию `host.abi_version != pluginabi.ABIVersion` или нулевые `host.call` / `host.free_buffer`, инициализация всё равно возвращает `0`, что при первом же обратном вызове хоста приводит к UB или сбою.

3. **`C.GoString(method)` выполняется до установки `defer recover()`** ([main.go:93-105](../../plugins/cliproxy/main.go#L93-L105)):
   - `name := C.GoString(method)` (строка 98) стоит до `defer func() { if recover() != nil ... }()` (строка 99). Внешний барьер восстановления должен устанавливаться первым оператором после валидации указателей (или вообще первым оператором).

4. **Невалидная пара `request == nil && requestLen > 0` молча превращается в пустой запрос** ([main.go:106-113](../../plugins/cliproxy/main.go#L106-L113)):
   - При `request == nil` и `requestLen > 0` ветка `if request != nil && requestLen > 0` пропускается, и в `plugin.Call(name, nil)` передаётся `nil`, вместо того чтобы немедленно ответить fail-closed отказом `plugin.LastResort(name)`.

5. **Чрезмерно высокий потолок `maxABIBytes = math.MaxInt32` (~2 GiB)** ([main.go:118-119,108,148,166](../../plugins/cliproxy/main.go#L118-L119)):
   - Значение `math.MaxInt32` выбрано лишь из-за типа `C.int` в `C.GoBytes`. При аномальном или вредоносном RPC копирование буфера до 2 GiB через `C.GoBytes` / `C.CBytes` вызывает пик памяти в 2–4 GiB и OOM процесса CPA, при том что дефолтный `limits.budget.max_body_bytes` составляет 32 MiB ([docs/plugins/cliproxy.md](../plugins/cliproxy.md#L280)).

6. **Ненулевой код возврата хоста `rc != 0` проглатывается, если буфер ответа декодируется как `{"ok": true}`** ([host.go:26-34](../../plugins/cliproxy/internal/abi/host.go#L26-L34)):
   - `cTransport.Call` возвращает `(out, errHostCall)` при `rc != 0` ([main.go:171-173](../../plugins/cliproxy/main.go#L171-L173)).
   - `abi.HostCall` проверяет только `if err != nil && len(out) == 0`, затем вызывает `decodeReply(out, &resp)`. Если в `out` оказался `{"ok": true, ...}`, `decodeReply` возвращает `nil`, и `HostCall` возвращает успешный результат `(resp, nil)`, полностью игнорируя `rc != 0`!

### Влияние и сценарий воспроизведения

- **Влияние**:
  - Нарушение контракта C ABI (неверная `abi_version`, `request == nil && requestLen > 0`, несинхронизированная переинициализация) может привести к падению хоста или искажённой семантике отказа.
  - Передача неконсистентного ответа хоста (`rc != 0` + `{"ok": true}`) ошибочно трактуется плагином как успех.
  - Отсутствие разумного потолка на размер ABI-буфера увеличивает риск OOM при ошибочном `requestLen`/`buf.len`.

- **Сценарий воспроизведения**:
  1. Вызвать `abi.HostCall[struct{}](mockTransport, "host.model.execute", req)`, где `mockTransport.Call` возвращает `([]byte(`{"ok":true,"result":{}}`), errors.New("host call failed"))` → `HostCall` возвращает `perr == nil` вместо ошибки `502 host_call`.
  2. Вызвать `cliproxy_plugin_init(nil, &api)` или с `host.abi_version = 999` → возвращает `0` вместо `1`.
  3. Вызвать `cliproxyPluginCall(C.CString("request.intercept_before"), nil, 100, &resp)` → передаёт пустой `req` вместо немедленного `LastResort`.

### Метод исправления

1. **Синхронизировать доступ к `g_host` в C-преамбуле [main.go:10-41](../../plugins/cliproxy/main.go#L10-L41)** с помощью `pthread_mutex_t` (копируя `cliproxy_host_api` в локальную переменную под мьютексом и **освобождая мьютекс до вызова** `h.call` / `h.free_buffer`, чтобы не допустить deadlock при реентерабельном вызове хоста!):
   ```c
   #include <pthread.h>
   #include <stdint.h>
   #include <stdlib.h>

   typedef struct { void* ptr; size_t len; } cliproxy_buffer;
   typedef struct { uint32_t abi_version; void* host_ctx; void* call; void* free_buffer; } cliproxy_host_api;
   typedef int (*cliproxy_plugin_call_fn)(char*, uint8_t*, size_t, cliproxy_buffer*);
   typedef void (*cliproxy_plugin_free_fn)(void*, size_t);
   typedef void (*cliproxy_plugin_shutdown_fn)(void);
   typedef struct { uint32_t abi_version; cliproxy_plugin_call_fn call; cliproxy_plugin_free_fn free_buffer; cliproxy_plugin_shutdown_fn shutdown; } cliproxy_plugin_api;

   typedef int (*cliproxy_host_call_fn)(void*, char*, uint8_t*, size_t, cliproxy_buffer*);
   typedef void (*cliproxy_host_free_fn)(void*, size_t);

   static pthread_mutex_t g_host_mu = PTHREAD_MUTEX_INITIALIZER;
   static cliproxy_host_api g_host;
   static int g_host_set;

   static void llmguard_set_host(const cliproxy_host_api* h) {
   	pthread_mutex_lock(&g_host_mu);
   	if (h) {
   		g_host = *h;
   		g_host_set = 1;
   	} else {
   		cliproxy_host_api zero = {0};
   		g_host = zero;
   		g_host_set = 0;
   	}
   	pthread_mutex_unlock(&g_host_mu);
   }

   static int llmguard_host_call(char* m, uint8_t* d, size_t n, cliproxy_buffer* out) {
   	cliproxy_host_api h;
   	int set;
   	pthread_mutex_lock(&g_host_mu);
   	set = g_host_set;
   	h = g_host;
   	pthread_mutex_unlock(&g_host_mu);
   	if (!set || !h.call) return -1;
   	return ((cliproxy_host_call_fn)h.call)(h.host_ctx, m, d, n, out);
   }

   static void llmguard_host_free(void* p, size_t n) {
   	if (!p) return;
   	cliproxy_host_api h;
   	int set;
   	pthread_mutex_lock(&g_host_mu);
   	set = g_host_set;
   	h = g_host;
   	pthread_mutex_unlock(&g_host_mu);
   	if (set && h.free_buffer) ((cliproxy_host_free_fn)h.free_buffer)(p, n);
   }
   ```
   *(Все C-переменные и функции объявлены `static` — экспортная таблица `exports.map` не меняется.)*

2. **Усилить проверки в `cliproxy_plugin_init`** ([main.go:69-85](../../plugins/cliproxy/main.go#L69-L85)):
   ```go
   //export cliproxy_plugin_init
   func cliproxy_plugin_init(host *C.cliproxy_host_api, api *C.cliproxy_plugin_api) (rc C.int) {
   	defer func() {
   		if recover() != nil {
   			rc = 1
   		}
   	}()
   	if api == nil || host == nil {
   		return 1
   	}
   	if host.abi_version != C.uint32_t(pluginabi.ABIVersion) {
   		return 1
   	}
   	if host.call == nil || host.free_buffer == nil {
   		return 1
   	}
   	C.llmguard_set_host(host)
   	plugin.SetHost(cTransport{})
   	api.abi_version = C.uint32_t(pluginabi.ABIVersion)
   	api.call = C.cliproxy_plugin_call_fn(C.cliproxyPluginCall)
   	api.free_buffer = C.cliproxy_plugin_free_fn(C.cliproxyPluginFree)
   	api.shutdown = C.cliproxy_plugin_shutdown_fn(C.cliproxyPluginShutdown)
   	return 0
   }
   ```

3. **Усилить `cliproxyPluginCall` и снизить `maxABIBytes`** ([main.go:93-127](../../plugins/cliproxy/main.go#L93-L127)):
   - Установить `defer func() { ... recover() ... }()` **до** `C.GoString(method)`.
   - Отвергать `request == nil && requestLen > 0` через `plugin.LastResort(name)`.
   - Снизить `maxABIBytes` с `math.MaxInt32` (2 GiB) до `64 << 20` (64 MiB — достаточно для 32 MiB тела по умолчанию с запасом на JSON-обёртку и base64/экранирование, и безопасно для памяти процесса). Также проверять `uint64(len(raw)) > maxABIBytes` в `write()` с откатом на `plugin.LastResort(name)` (или `marshalFailure`).

   ```go
   // maxABIBytes bounds a single RPC payload copied across the C ABI (64 MiB).
   const maxABIBytes = 64 << 20

   //export cliproxyPluginCall
   func cliproxyPluginCall(method *C.char, request *C.uint8_t, requestLen C.size_t, response *C.cliproxy_buffer) (rc C.int) {
   	if response == nil || method == nil {
   		return 1
   	}
   	response.ptr, response.len = nil, 0
   	var name string
   	defer func() {
   		if recover() != nil {
   			response.ptr, response.len = nil, 0
   			write(response, plugin.LastResort(name))
   			rc = 0
   		}
   	}()
   	name = C.GoString(method)
   	if requestLen > 0 && request == nil {
   		write(response, plugin.LastResort(name))
   		return 0
   	}
   	var req []byte
   	if requestLen > 0 {
   		if uint64(requestLen) > maxABIBytes {
   			write(response, plugin.LastResort(name))
   			return 0
   		}
   		req = C.GoBytes(unsafe.Pointer(request), C.int(requestLen))
   	}
   	out := plugin.Call(name, req)
   	if uint64(len(out)) > maxABIBytes {
   		out = plugin.LastResort(name)
   	}
   	write(response, out)
   	return 0
   }
   ```

4. **Не отбрасывать `rc != 0` в `abi.HostCall`** ([host.go:26-34](../../plugins/cliproxy/internal/abi/host.go#L26-L34)):
   ```go
   out, err := t.Call(method, raw)
   if err != nil && len(out) == 0 {
   	return zero, pluginabi.NewError("host_call", "host call "+method+" failed", 502)
   }
   var resp Resp
   if perr := decodeReply(out, &resp); perr != nil {
   	return zero, perr
   }
   if err != nil {
   	return zero, pluginabi.NewError("host_call", "host call "+method+" failed with non-zero status", 502)
   }
   return resp, nil
   ```

### Граничные случаи и совместимость

- **Совместимость с CPA v8.1.8 (стоковый и патченный)**:
  - В CPA v8.1.8 `pluginhost` всегда заполняет `cliproxy_host_api{abi_version: pluginabi.ABIVersion, host_ctx: ..., call: ..., free_buffer: ...}` перед вызовом `cliproxy_plugin_init`. Проверка `abi_version` и non-nil указателей полностью совместима и защищает от несовместимой версии CPA.
  - Когда CPA возвращает `rc != 0` вместе с `{"ok":false,"error":{...}}`, `decodeReply` по-прежнему возвращает структурированную `*pluginabi.Error` хоста (с исходным кодом и `http_status`); новая ветка `if err != nil` срабатывает только в аномальном случае `rc != 0` + `{"ok":true}`.
- **Потолок `maxABIBytes = 64 << 20`**:
  - Дефолтный `limits.budget.max_body_bytes` — 32 MiB (`33554432`), в JSON-конверте `[]byte` кодируется в base64 (+33% ≈ 42.7 MiB), что с запасом укладывается в 64 MiB. Если оператор повышает `limits.budget.max_body_bytes` свыше ~45 MiB, это ограничение должно быть явно задокументировано в [docs/plugins/cliproxy.md](../plugins/cliproxy.md#L280-L285) (при желании в будущем можно поднять до `128 << 20`, но никогда не `math.MaxInt32`).
- **Сборка и `exports.map`**:
  - `pthread_mutex_t` входит в `libc`/`libpthread` на Linux (cgo уже линкуется с `-lpthread`).
  - Все новые C-символы `static`, проверка `nm -D` в [build.sh](../../plugins/cliproxy/scripts/build.sh#L17-L23) продолжит показывать ровно один экспортируемый символ `cliproxy_plugin_init`.

### Критерии приёмки и тест-план

- **Критерии приёмки**:
  1. `abi.HostCall` возвращает ошибку `host_call` (502), если `t.Call` вернул `err != nil` и `{"ok":true,"result":{}}`.
  2. `cliproxy_plugin_init` возвращает `1` при `host == nil`, `api == nil`, несовпадающем `host.abi_version`, `host.call == nil` или `host.free_buffer == nil`.
  3. `cliproxyPluginCall` устанавливает `defer recover()` до `C.GoString`, возвращает `LastResort` при `request == nil && requestLen > 0` и при `requestLen > maxABIBytes` (`64 << 20`).
  4. `scripts/build.sh` проходит проверку `nm -D`: экспортируется строго `cliproxy_plugin_init`.
- **Тест-план**:
  - Unit-тест в `plugins/cliproxy/internal/abi/abi_test.go`: `TestHostCallNonZeroStatusWithOKEnvelopeFails` (проверить, что `rc != 0` + `{"ok":true}` → `502 host_call`, а `rc != 0` + `{"ok":false,"error":{"code":"upstream","http_status":429}}` → сохраняет `429 upstream`).
  - CGO unit-тест в `plugins/cliproxy/main_test.go` (с `go test -race .`):
    - `TestInitValidation`: `host == nil`, `api == nil`, `abi_version != pluginabi.ABIVersion`, `call == nil`, `free_buffer == nil` → `rc == 1`; валидные параметры → `rc == 0`.
    - `TestCallNullRequestWithPositiveLen`: `request == nil, requestLen == 16` на `request.intercept_before` → `rc == 0` и в `response` возвращается `Terminate` (`LastResort`), не пустой запрос.
    - `TestCallOversizeRequest`: `requestLen == maxABIBytes + 1` → `LastResort` без аллокации.
    - `TestHostCallConcurrentSetHost`: параллельные вызовы `llmguard_set_host` и `llmguard_host_call` без data race.

---

## LOW-PLG-08

### Метаданные

- **Критичность**: Low
- **Приоритет**: P3
- **Компонент**: Скрипты сборки `.so` и сквозного E2E-стенда (`plugins/cliproxy/scripts/`)
- **Локализация**:
  - [build.sh](../../plugins/cliproxy/scripts/build.sh#L12-L15) (неэкранированный `$HERE` внутри `-ldflags`)
  - [e2e.sh](../../plugins/cliproxy/scripts/e2e.sh#L33), [e2e.sh](../../plugins/cliproxy/scripts/e2e.sh#L133-L143), [e2e.sh](../../plugins/cliproxy/scripts/e2e.sh#L696) (отсутствие `trap stop EXIT`)

### Описание проблемы и первопричина

1. **Неэкранированный `$HERE` в `-ldflags` в [build.sh:12-15](../../plugins/cliproxy/scripts/build.sh#L12-L15)**:
   ```bash
   10: HERE=$(cd "$(dirname "$0")/.." && pwd)
   11: OUT=${1:-$HERE/llm-guard.so}
   12: cd "$HERE"
   13: go build -buildmode=c-shared -trimpath \
   14: 	-ldflags "-buildid= -extldflags=-Wl,--version-script=$HERE/exports.map" \
   15: 	-o "$OUT" .
   ```
   - `go build` разбирает аргумент `-ldflags` по пробелам (и внутри него `-extldflags` тоже разбирается по пробелам), а `gcc` разбирает `-Wl,...` по запятым `,`.
   - Если путь checkout `$HERE` содержит пробел, кавычку или запятую (например, `/builds/my project/llm-guard/plugins/cliproxy`), сборка ломается или передаёт часть пути как произвольный флаг `go tool link` / `ld` (flag injection через имя каталога).
   - При этом строка 12 уже сменила рабочий каталог на `$HERE`, поэтому встраивать `$HERE` в `-ldflags` вообще не требуется!
   - Дополнительно: если пользователь вызывает `plugins/cliproxy/scripts/build.sh ./llm-guard.so` из корня репозитория (передавая относительный путь `OUT`), `cd "$HERE"` меняет текущий каталог до `go build -o "$OUT"`, из-за чего выходной файл записывается не по указанному относительному пути, а внутрь `plugins/cliproxy/`.

2. **Отсутствие `trap stop EXIT` в [e2e.sh](../../plugins/cliproxy/scripts/e2e.sh#L33)**:
   - В [e2e.sh:33](../../plugins/cliproxy/scripts/e2e.sh#L33) установлено `set -uo pipefail`, функция `stop()` определена на строках 133–143 (останавливает процессы из `$RUN/cpa.pid` и `$RUN/fakeup.pid`), а вызывается она только в самом конце на строке 696 (и строке 681 для `bench`).
   - При досрочном завершении скрипта (`exit 1` в `build_plugin`/`build_cpa`, ошибка unbound variable от `set -u`, `SIGINT` по Ctrl-C или `SIGTERM` по таймауту CI) `stop()` не вызывается. Фоновые процессы `cpa-stock`/`cpa-patched` и `fakeup` остаются работать, удерживая TCP-порты (`18717`, `18700`) и блокировку bolt-базы в `$RUN/auths`.
   - Важный граничный случай: при запуске `e2e.sh selftest` переменная `STAND` может быть пустой ([e2e.sh:45-49](../../plugins/cliproxy/scripts/e2e.sh#L45-L49)), и тогда `RUN=$STAND/run` принимает значение `/run` ([e2e.sh:52](../../plugins/cliproxy/scripts/e2e.sh#L52)). Наивная установка `trap stop EXIT` в начале файла заставит `stop()` обращаться к системному `/run/cpa.pid`!

### Влияние и сценарий воспроизведения

- **Влияние**:
  - `build.sh` не работает в каталогах с пробелами или запятыми в пути (типично для локальных checkout-ов и некоторых CI-агентов) и допускает инъекцию флагов линкера через путь.
  - Прерванный прогон `e2e.sh` оставляет осиротевшие процессы `cpa-*` и `fakeup`, блокирующие повторный запуск стенда и занимающие порты на CI-раннере.

- **Сценарий воспроизведения**:
  1. Скопировать дерево в `/tmp/llm guard,test/` и запустить `scripts/build.sh` → `go build` падает на разборе `-ldflags` / `-Wl,--version-script=`.
  2. Запустить `e2e.sh` и нажать `Ctrl-C` (или послать `SIGTERM`) во время выполнения сценария `stock` → проверить `ps aux | grep -E 'cpa-|fakeup'` → процессы продолжают работать, порт `18717` занят.

### Метод исправления

1. **Усилить [plugins/cliproxy/scripts/build.sh](../../plugins/cliproxy/scripts/build.sh)**:
   - Резолвить `OUT` в абсолютный путь **до** `cd "$HERE"`, чтобы относительный аргумент `./out.so` всегда писался относительно исходного CWD вызывающего.
   - Убрать `$HERE` из `-ldflags`, передавая относительный `exports.map` (после `cd "$HERE"`), либо — если требуется гарантия независимо от `cmd.Dir` внешнего линкера — использовать `exports.map` в CWD (в Go `cmd/link` наследует CWD процесса `go build`, которым является `$HERE`), предварительно проверив, что `exports.map` существует как обычный файл:

   ```bash
   #!/usr/bin/env bash
   set -euo pipefail
   HERE=$(cd "$(dirname "$0")/.." && pwd)
   if [ $# -ge 1 ]; then
   	case "$1" in
   		/*) OUT=$1 ;;
   		*)  OUT=$PWD/$1 ;;
   	esac
   else
   	OUT=$HERE/llm-guard.so
   fi
   cd "$HERE"
   [ -f exports.map ] || { echo "build.sh: missing exports.map in $HERE" >&2; exit 1; }
   go build -buildmode=c-shared -trimpath \
   	-ldflags '-buildid= -extldflags=-Wl,--version-script=exports.map' \
   	-o "$OUT" .
   rm -f "${OUT%.so}.h"
   exports=$(nm -D --defined-only "$OUT" | awk '$2 ~ /^[TDBVWRi]$/ {print $3}')
   sqlite=$(grep -c '^sqlite3_' <<<"$exports" || true)
   if [ "$sqlite" != 0 ] || [ "$exports" != cliproxy_plugin_init ]; then
   	echo "build.sh: bad exports in $OUT (sqlite3_*: $sqlite)" >&2
   	sed 's/^/  /' <<<"$exports" >&2
   	exit 1
   fi
   echo "built $OUT: exports [$(paste -sd' ' <<<"$exports")], sqlite3_* exported: 0"
   ```

   *(Примечание: использование одинарных кавычек в `-ldflags '-buildid= -extldflags=-Wl,--version-script=exports.map'` полностью исключает интерполяцию любых спецсимволов пути `$HERE`.)*

2. **Добавить безопасный `trap` очистки в [plugins/cliproxy/scripts/e2e.sh](../../plugins/cliproxy/scripts/e2e.sh)**:
   - В `stop()` ([e2e.sh:133-143](../../plugins/cliproxy/scripts/e2e.sh#L133-L143)) добавить защиту от пустого `$STAND` (`[ -n "${STAND:-}" ] || return 0`), проверку валидности числового `pid` и `|| true` на `kill`, чтобы `stop` никогда не завершался с ненулевым статусом.
   - Определить `cleanup()` с сохранением исходного кода возврата `rc=$?` и зарегистрировать `trap cleanup EXIT`, `trap 'exit 130' INT`, `trap 'exit 143' TERM` после объявления `stop()` (только если режим не `selftest`, либо безопасно всегда благодаря проверке `[ -n "${STAND:-}" ]`).

   ```bash
   # plugins/cliproxy/scripts/e2e.sh:133-155
   stop() {
   	[ -n "${STAND:-}" ] || return 0
   	local f pid
   	for f in "$RUN/cpa.pid" "$RUN/fakeup.pid"; do
   		[ -f "$f" ] || continue
   		pid=$(cat "$f" 2>/dev/null || true)
   		if [ -n "$pid" ] && [[ "$pid" =~ ^[0-9]+$ ]]; then
   			kill "$pid" 2>/dev/null || true
   			for _ in $(seq 1 40); do kill -0 "$pid" 2>/dev/null || break; sleep 0.25; done
   			kill -9 "$pid" 2>/dev/null || true
   		fi
   		rm -f "$f"
   	done
   }

   cleanup() {
   	local rc=$?
   	stop
   	exit "$rc"
   }
   trap cleanup EXIT
   trap 'exit 130' INT
   trap 'exit 143' TERM
   ```

   При этом `stop` на строках 681 и 696 можно оставить (он идемпотентен) или доверить `trap cleanup EXIT`, гарантируя остановку до вывода финальной строки (если оставить явный `stop` перед финальным `log`, то `cleanup` просто увидит отсутствие pid-файлов и мгновенно вернёт исходный `rc`).

### Граничные случаи и совместимость

- **Воспроизводимость сборки (`-trimpath`, `-buildid=`)**: передача относительного `exports.map` дополнительно улучшает воспроизводимость сборки (абсолютный путь checkout больше нигде не передаётся даже в командной строке линкера).
- **Проверка `exports.map`**: поведение линкера `ld --version-script=exports.map` и пост-проверка `nm -D` полностью сохраняются; по-прежнему экспортируется строго один символ `cliproxy_plugin_init`, а `sqlite3_*` == 0.
- **Режим `e2e.sh selftest`**: благодаря `[ -n "${STAND:-}" ] || return 0` в `stop()`, режим `selftest` (без заданного `STAND`) не обращается к `/run` и завершается чисто.
- **Совместимость с CPA v8.1.8 и документация**: рецепт сборки и запуска стенда в [docs/plugins/cliproxy.md](../plugins/cliproxy.md#L56-L65) и [docs/plugins/cliproxy.md](../plugins/cliproxy.md#L106-L118) не требует изменений для пользователей; все существующие вызовы `scripts/build.sh [OUTPUT]` и `scripts/e2e.sh [selftest|bench]` полностью обратно совместимы.

### Критерии приёмки и тест-план

- **Критерии приёмки**:
  1. `scripts/build.sh` успешно собирает `llm-guard.so` из копии репозитория в пути, содержащем пробелы и запятые, и проходит проверку `exports [cliproxy_plugin_init], sqlite3_* exported: 0`.
  2. Вызов `plugins/cliproxy/scripts/build.sh ./out.so` из корня репозитория создаёт `./out.so` в корне репозитория, а не в `plugins/cliproxy/`.
  3. Два независимых вызова `scripts/build.sh` в разных путях (включая путь с пробелом) дают одинаковый `sha256sum` собранного `.so`.
  4. Прерывание `e2e.sh` сигналами `SIGINT`/`SIGTERM` или ранним `exit 1` останавливает `cpa-*` и `fakeup`, удаляет pid-файлы и освобождает порты; `e2e.sh selftest` без `STAND` завершается с кодом `0` и не трогает `/run`.
- **Тест-план**:
  - `shellcheck plugins/cliproxy/scripts/build.sh plugins/cliproxy/scripts/e2e.sh` (при наличии `shellcheck`).
  - Сборка в директории с пробелом и запятой:
    ```sh
    tmp=$(mktemp -d "/tmp/lg build,test.XXXXXX")
    # копия/worktree репозитория в "$tmp"
    "$tmp/plugins/cliproxy/scripts/build.sh" "$tmp/a.so"
    ```
    Проверить код возврата `0`, `nm -D --defined-only "$tmp/a.so"`, и совпадение `sha256sum` со сборкой из обычного пути.
  - `plugins/cliproxy/scripts/e2e.sh selftest` без `STAND` и `CPA_STOCK_REPO` → код возврата `0`.
  - Прерывание стенда сигналом `SIGTERM` во время сценария `stock` → проверить отсутствие живых процессов по `cpa.pid`/`fakeup.pid` и отсутствие файлов `*.pid` в `$STAND/run/`.

---

## Итоговый контрольный список верификации после внедрения всех 8 исправлений

```sh
# 1. Unit- и race-тесты всех пакетов плагина (включая cgo main_test.go)
cd plugins/cliproxy
go test -race -count=1 ./...

# 2. Воспроизводимая production-сборка и проверка таблицы экспорта (только cliproxy_plugin_init)
scripts/build.sh /tmp/llm-guard.so

# 3. Самопроверка валидаторов e2e без CPA
scripts/e2e.sh selftest

# 4. Полный сквозной стенд против стокового и патченного CPA v8.1.8 (все 14 сценариев)
CPA_STOCK_REPO="$WORK/cpa" STAND="$WORK/stand" scripts/e2e.sh
```
