# Модель S: listener L + одноразовый билет MC

Актуальный профиль после рецензии S5: **первый ticket и renewal передаются
только postMessage после проверки origin/source**. URL iframe не содержит ticket,
включая fragment; первоначальная fragment-доставка отменена координатором.
Контракт L/M: [contract.md](contract.md). Патч и проверки:
[отчёт S5](../research/engine-extraction/impl/S5-mc-bridge.md).

## Размещение и metadata

L и S — один собственный HTTPS listener плагина на origin, отличном от MC и CPA.
M остаётся на management routes с полным ключом. Limited bearer CPA не принимает.
Management issuer и listener используют общее внутреннее хранилище tickets/sessions.
Новый gateway либо патч CPA для S не требуется.

В текущем CPA menu имеет только path/menu/description.
ID плагина должен быть llm-guard; признак —
**точный description = `llmguard.portal_s.v1`** у resource-menu плагина.
Menu — человекочитаемое название, path — зарегистрированный обычный GET resource
с публичной инструкцией обновить MC для старых клиентов. Патч MC перехватывает
этот menu до resource iframe; arbitrary metadata поля CPA не добавляются.
Профиль относится к llm-guard и использует фиксированные endpoints:

| HTTP | Endpoint на origin настроенного CPA | Доступ |
|---|---|---|
| GET | /v0/management/llm-guard/portal-s | management key MC |
| POST | /v0/management/llm-guard/ticket | management key MC |
| POST | /v0/management/llm-guard/ticket/revoke | management key MC |

Префикс пути настроенного apiBase (например /cpa) сохраняется перед /v0.
Путь не берётся из iframe или descriptor. MC использует in-memory captured API
client, pinned к connection revision. После явного нажатия Open (с пояснением об удалении сохранённого ключа)
rememberPassword переводится
в false через existing auth-store: persisted объект перезаписывается без ключа.
Ключ, ранее сохранённый пользователем до S, не объявляется «никогда не хранившимся»;
сам bridge не читает storage и не пишет туда credential/ticket. На logout и смене
connection старые ответы игнорируются. Для issuer нужен plugin ABI schema >= 6.

GET portal-s возвращает:
```json
{"schema":1,"instance_id":"stable-instance","listener_url":"https://host:9443/console/","scopes":["read","reveal"]}
```
Это server/admin-configured allowlist destination, не URL от iframe. Допускается
только абсолютный HTTPS URL без credentials/query/fragment, с отдельным origin.
MC показывает destination перед кнопкой Open portal S. Scopes — уникальное
подмножество read/reveal/edit/promote, обязательно read; server всё равно сверяет
grants и зависимости прав. Descriptor не содержит токенов или ключей.

## Первый вход через ready/ticket postMessage

1. MC получает descriptor, показывает plugin ID llm-guard, destination и scopes.
   Нажатие Open загружает чистый listener_url в iframe: без ticket в query/fragment
   или DOM src. Никакой ticket не выпускается, пока listener не готов.
2. Portal генерирует nonce из 32 random bytes (base64url без padding) и посылает
   настроенному parent MC с точным targetOrigin:
   `{type:"llmguard.console.ready",schema:1,instance_id,nonce}`. MC сверяет
   event.source===iframe.contentWindow, event.origin===listenerOrigin, schema,
   instance и формат nonce. Ready от соседнего frame или origin MC отвергается.
   На одно открытие принимается ровно один ready; повтор не выпускает билет.
3. MC делает POST ticket с binding {audience:"llm-guard-console", instance_id,
   origin:listenerOrigin, nonce}. Subject определяется проверенным management
   principal; grants и origin проверяет issuer. TicketWire содержит opaque
   256-bit ticket, ID, binding и expires_at. TTL 60 s отсчитывает только server.
   MC проверяет форму expires_at и показывает server timestamp, но не сравнивает
   его с Date.now и не принимает решение о действительности по часам браузера.
4. MC пересылает `{type:"llmguard.console.ticket", ...TicketWire}` только в
   проверенное окно с точным listener targetOrigin. Ticket живёт в памяти,
   не в view.src, URL, HTML attributes, storage, telemetry или browser history.
   Ключ отсутствует в payload. Portal сверяет source===parent, allowlisted MC
   origin и ожидаемый nonce/binding, затем вызывает свой /ticket/exchange.
5. Listener проверяет фактический Origin/hash/audience/instance/nonce/expiry/
   revocation; consume и создание session атомарны. Серверное expired —
   окончательный отказ, независимо от часов MC. SessionWire содержит отдельный
   256-bit bearer, TTL 15 min по серверу; UI хранит его только в памяти.
   Scoped API идёт на listener с bearer, никогда на CPA management routes.

Iframe: referrerPolicy=no-referrer, sandbox allow-scripts/allow-same-origin/
allow-forms; listener не перенаправляет на другой origin. MC не меняет src
после ack и не хранит в нём токен даже временно.

## Подтверждение, ошибки и продление

После обмена portal отправляет parent только:
```json
{"type":"llmguard.console.status","schema":1,"instance_id":"stable-instance","nonce":"initial-nonce","status":"ready"}
```
Другие допустимые status: expired, origin_mismatch, exchange_failed. Без raw error,
ticket, bearer или originals. Portal выбирает точный MC targetOrigin из серверного
allowlist/config; не из URL клиента. MC принимает событие только при совпадении
event.source===iframe.contentWindow, event.origin===listenerOrigin, schema,
instance и текущего nonce. Соседний iframe и wildcard не допускаются.

При первом входе MC ожидает ready 15 s, выдачу до 15 s и затем ack 15 s.
При отказе удаляет frame и показывает ошибку listener/TLS/
frame-ancestors. Различить сетевой отказ и CSP denial из cross-origin iframe
надёжно нельзя; сообщение об этом честно общее. Expired и origin_mismatch дают
отдельные понятные тексты. На 401 выдачи опрос/автоповторы прекращаются, MC
использует существующий unauthorized logout. Серверные error bodies не выводятся.

Через 14 минут после accepted ready MC запрашивает новый ticket с новым nonce
и посылает в тот же iframe:
`{type:"llmguard.console.ticket", ...TicketWire}`, с точным listener targetOrigin.
S13 принимает renewal только от parent с настроенным MC origin, проверяет
binding и одноразовый nonce, обменивает ticket и отвечает status с новым nonce.
До успешной замены bearer не продлевается; после ack MC отзывает предыдущий
ticket с каскадом на старую session.
Повторные ready не сдвигают таймер MC. Renewal требует нового ack за 15 s;
при ошибке фрейм сохраняется с предупреждением, pending ticket отзывается.
Действующая сессия не продлевается и не отзывается этим UI; дальнейшую
авторизацию решает listener. Автоповтора credential после ошибки нет. Hidden-tab timer может сработать поздно: listener
обязан отклонять expired session, новый ticket лишь создаёт новую.

## Отзыв и жизненный цикл

RevokeRequest: ровно одно ticket_id, session_id, all_for_subject=true.
TicketID отзывает также сессию, выданную из этого билета. Server хранит связь
ticket → session до конца жизни сессии, даже после consume и expiry билета;
удалить запись только по 60 s TTL нельзя. Revocation/consume/session creation
сериализованы: отозванный ticket уже не сможет создать новую session.

MC на cleanup/navigation/logout/смене connection/error отзывает **только IDs
этого портала**, никогда не all_for_subject. После успешного renewal отзывается
предыдущий ticket с его session. На failed renewal отзывается только pending
ticket; фрейм с правками остаётся. AllForSubject — отдельное явное admin-действие
(глобальная кнопка в этом патче не добавляется), subject/instance выводит server.

Issuance не abort-ится при закрытии: короткий timeout 15 s позволяет получить
late response ID и сразу отозвать его pinned client, не отправляя ticket во frame.
ID записывается только после успешной проверки ответа. Если ответ потерян или
невалиден, без ID нельзя делать blanket revoke; server TTL остаётся fallback.
Отзыв best-effort с timeout 5 s: сеть не позволяет обещать durable подтверждение.
Disable/restart/grant changes отзывают sessions на server. Bounded store очищает
expired записи лишь после истечения всех связанных session obligations.

## Обязанности S13 и ограничения

- Реализовать menu marker и три management endpoints выше, negotiated schema >= 6,
  descriptor из trusted config, issuer с grants и shared ticket store.
- Реализовать bootstrap ready → ticket postMessage → exchange на listener, SessionWire,
  status/renewal postMessage и все scoped API без management key.
- Listener задаёт CSP frame-ancestors с allowlist origin MC, no-store/no-referrer,
  TLS и собственную Origin/CORS policy. MC deployment должен разрешить listener
  в CSP frame-src. S bearer не требует cookie CSRF, L cookie-путь требует.
- В текущем патче выбран iframe; альтернативная вкладка не реализована.
- MC snapshot 3866a16 использует /v8/management для остальных экранов/login.
  CPA dbe641f регистрирует и v8 (server_management_v8.go:13–71, включая config
  и plugins), и v0; registerManagementV8Routes вызывается из server_management.go:24.
  Несовместимости baseline по этому признаку нет. Plugin-owned routes доступны
  только под v0 (pluginhost/management.go), поэтому bridge фиксирует v0 для
  своих маршрутов. Полный e2e всё ещё требует listener S13 и browser tests.

## Реализация S13

`console/portal.Broker` выпускает билет на 60 секунд и bearer-сессию на 15 минут.
Хранятся SHA-256 токенов; таблица ограничена 1024 выдачами (настраивается Capacity).
Обмен атомарен, повторный обмен — 401. Привязка включает instance, audience,
HTTPS origin listener и случайный 256-битный nonce. Сервер проверяет сроки при
обмене и каждом запросе. Отзыв по ticket_id удаляет созданную сессию даже после
истечения билета. Quiesce, замена плагина и отключение broker отзывают все выдачи.

Issuer и descriptor доступны только через проверенный management-dispatch CPA.
На listener issuer отсутствует; exchange требует точный Origin, JSON и отсутствие
query. Cookies не дают доступ к S. UI проверяет source, origin, schema, instance,
binding и nonce postMessage; билет и bearer остаются в памяти, не попадают в URL,
Web Storage и сообщения статуса. mc_origins задаёт allowlist postMessage и CSP
frame-ancestors. Конфликт маршрутов CPA закрывает M/S; L остаётся независимым.


### Проверка origin и защита входа

Origin брокера и MC проверяются общим `console.ValidBrowserOrigin`: HTTPS,
без пути, query, fragment, userinfo и разделителей CSP. HTTP management origin
допускается только для литерального loopback-IP, не `localhost`.
Собственный TLS listener добавляет HSTS; встраиваемый портал CPA не добавляет
этот заголовок. Неудачные Bearer и обмены билетов используют общий с входом L
лимит: 10 неудач за минуту на IPv4-адрес или IPv6-префикс /64 соединения, затем 429 с Retry-After до конца
окна. Успешные проверки лимит не расходуют; forwarded-заголовки игнорируются.
