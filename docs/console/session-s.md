# Модель S: listener L + одноразовый билет MC

Актуальный профиль S5: **первый ticket передаётся во фрагменте URL** по прямому
заданию координатора, которое заменяет первоначальный запрет fragment и первый
ready/ticket handshake S3. Продление идёт postMessage. Контракт L/M:
[contract.md](contract.md). Патч MC и проверки: [отчёт S5](../research/engine-extraction/impl/S5-mc-bridge.md).

## Размещение и metadata

L и S — один собственный HTTPS listener плагина на origin, отличном от MC и CPA.
M остаётся на management routes с полным ключом. Limited bearer CPA не принимает.
Management issuer и listener используют общее внутреннее хранилище tickets/sessions.
Новый gateway либо патч CPA для S не требуется.

В текущем CPA menu имеет только path/menu/description. Признак S задаётся
**точным description = `llmguard.portal_s.v1`** у resource-menu плагина.
Menu — человекочитаемое название, path — зарегистрированный обычный GET resource
с публичной инструкцией обновить MC для старых клиентов. Патч MC перехватывает
этот menu до resource iframe; arbitrary metadata поля CPA не добавляются.
Профиль относится к llm-guard и использует фиксированные endpoints:

| HTTP | Endpoint на origin настроенного CPA | Доступ |
|---|---|---|
| GET | /v0/management/llm-guard/portal-s | management key MC |
| POST | /v0/management/llm-guard/ticket | management key MC |
| POST | /v0/management/llm-guard/ticket/revoke | management key MC |

Путь не берётся из iframe или descriptor. MC использует in-memory captured API
client, pinned к connection revision. Перед выбором S rememberPassword переводится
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

## Первый вход через fragment

1. После выбора menu MC получает descriptor, показывает listener URL.
   Нажатие Open генерирует 32 random bytes nonce, base64url без padding.
2. POST ticket: TicketIssueRequest schema/instance_id/binding/scopes, где
   binding = {audience:"llm-guard-console", instance_id, origin:listenerOrigin, nonce}.
   Subject берётся только из authenticated management principal. Server проверяет
   настроенные instance/origin/grants, запрос повышения scopes отклоняется.
3. TicketWire: {schema,instance_id,id,ticket,binding,expires_at}. Ticket — opaque
   32 random bytes base64url (43 символа), TTL 60 секунд по часам сервера.
   Server хранит hash, subject/grants/binding/expiry/status. MC проверяет schema,
   instance, audience, origin, nonce, формат token и expiry (локальная проверка
   upper bound 65 s допускает небольшой skew, server grace не добавляет).
4. MC открывает прямой iframe listener_url с
   `#llmguard_portal_s=<URLSearchParams-encoded JSON TicketWire>`.
   Ключ отсутствует в URL, fragment не отправляется HTTP-серверу и в Referer.
   iframe имеет referrerPolicy=no-referrer и sandbox
   allow-scripts/allow-same-origin/allow-forms. Никаких промежуточных CPA frames.
5. **S13 bootstrap** немедленно читает fragment, удаляет его через
   history.replaceState и держит ticket только в памяти. Не хранить fragment
   в telemetry, router state, localStorage или sessionStorage; не копировать
   iframe.src в логи. Listener не должен редиректить на другой origin.
6. Portal сверяет binding со своим origin и instance, затем POST на свой
   base_path+ticket/exchange: {schema,instance_id,ticket,binding}.
   Listener проверяет фактический Origin, hash/audience/instance/nonce/expiry/
   revocation. Неверный binding не поглощает билет. Consume и создание session
   атомарны, concurrency double exchange даёт ровно одну session.
7. SessionWire {schema,instance_id,principal,session,expires_at}: независимый
   opaque 256-bit bearer, TTL 15 минут. В UI только память, на сервере hash/claims.
   Все scoped API-запросы идут same-origin на listener, с Authorization: Bearer,
   проверкой instance/origin/scopes/expiry/revocation. Не на management API CPA.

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

MC ожидает ack 15 s, затем удаляет frame и показывает ошибку listener/TLS/
frame-ancestors. Различить сетевой отказ и CSP denial из cross-origin iframe
надёжно нельзя; сообщение об этом честно общее. Expired и origin_mismatch дают
отдельные понятные тексты. На 401 выдачи опрос/автоповторы прекращаются, MC
использует существующий unauthorized logout. Серверные error bodies не выводятся.

Через 14 минут после accepted ready MC запрашивает новый ticket с новым nonce
и посылает в тот же iframe:
`{type:"llmguard.console.ticket", ...TicketWire}`, с точным listener targetOrigin.
S13 принимает renewal только от parent с настроенным MC origin, проверяет
binding и одноразовый nonce, обменивает ticket и отвечает status с новым nonce.
До успешной замены bearer не продлевается; старую session отзывает портал.
Повторные ready не сдвигают таймер MC. Renewal требует нового ack за 15 s;
ошибка снимает iframe. Hidden-tab timer может сработать поздно: listener
обязан отклонять expired session, новый ticket лишь создаёт новую.

## Отзыв и жизненный цикл

RevokeRequest: ровно одно ticket_id, session_id, all_for_subject=true.
AllForSubject — bool, subject и instance выводит server из principal. Нельзя
выбрать чужой subject/instance. Полный отзыв только через management authority;
logout scoped session — на listener. MC на cleanup (также уход с menu), logout,
смену credentials/server и ошибку bridge делает best-effort management revoke
all_for_subject с captured credential, timeout 5 s. Это отзывает также другие
вкладки того же subject в instance — сознательное ограничение v1.
При сети/потерянном ответе expiry остаётся гарантированным пределом; нельзя
обещать подтверждённый revoke. In-flight responses старого connection не открывают
frame. Server обязан закрыть race revoke/issue и отменять jobs перед commit.

Disable/restart/смена grants отзывают sessions; bounded store очищает expired
entries. Tickets, поглощённые до потерянного ответа, не переиспользуются.
Replay/expiry/nonce обязательно проверяет listener, MC — дополнительная проверка.

## Обязанности S13 и ограничения

- Реализовать menu marker и три management endpoints выше, negotiated schema >= 6,
  descriptor из trusted config, issuer с grants и shared ticket store.
- Реализовать bootstrap fragment → erase → exchange на listener, SessionWire,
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
