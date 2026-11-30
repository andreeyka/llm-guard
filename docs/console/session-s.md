# Модель S: listener L + одноразовый билет MC

Нормативная спецификация S3 после рецензии Claude и решения координатора.
Базовый контракт: [contract.md](contract.md). S5 реализует локальный патч MC;
S8/S13 — listener и общий портал. Патч CPA для входа S **не требуется**.

## Размещение и доверие

L и S обслуживаются одним собственным listener плагина, на отдельном origin
от MC/CPA. L входит отдельным credential, S — билетом. M остаётся на
management-маршрутах CPA и использует полный management key.

| Операция | Где вызывается | Proof |
|---|---|---|
| ticket.issue | CPA `/v0/management/llm-guard/ticket` | management key, только MC |
| ticket.exchange | listener `base_path + ticket/exchange` | одноразовый ticket |
| остальные операции S | listener `base_path + relative route` | scoped session bearer |
| ticket.revoke для текущего subject целиком | CPA `.../ticket/revoke` | management key MC |
| session.logout / revoke собственной session | listener | scoped bearer |

В одном процессе плагина management issuer и listener используют общее
внутреннее хранилище tickets/sessions. Это не второй сетевой gateway CPA.
CPA не принимает limited bearer и не проксирует session-запросы. Public resource
GET-only не используется для POST обмена или данных S. Для issuer обязателен
negotiated plugin schema >= 6, независимо от console DTO schema=1.

MC конфигурирует доверенный HTTPS URL listener (не из сообщения iframe).
Listener обслуживает assets и API same-origin, задаёт frame-ancestors с точным
allowlist MC. MC разрешает этот origin в своей CSP frame-src и непосредственно встраивает его: промежуточный resource
iframe запрещён. Альтернатива — новая вкладка с сохраняемой ссылкой opener;
без opener/MessagePort тихий bridge невозможен, нужен явный повторный вход.
Нельзя обходить popup policy браузера: вкладка открывается действием пользователя.

## Handshake v1

1. Portal генерирует nonce из 32 random bytes (base64url без padding) в памяти.
   Сообщение родителю: `{type:"llmguard.console.ready",schema:1,instance_id,nonce}`.
   MC проверяет event.origin === configured listener origin и
   event.source === iframe.contentWindow (либо handle новой вкладки).
   Portal проверяет allowlisted MC origin и source === parent/opener.
   targetOrigin всегда точный; wildcard, вложенный iframe и чужое окно запрещены.
2. MC своим authenticated API client, даже при rememberPassword=false, делает
   POST management `ticket` с TicketIssueRequest: schema, instance_id,
   binding `{audience:"llm-guard-console",instance_id,origin,nonce}`, scopes.
   Origin — доверенный listener origin. Issuer получает subject из management
   principal, сверяет instance/origin по конфигурации и проверяет grants.
   Запрошенные scopes должны быть подмножеством grants и включать read;
   превышение отвергается, subject из payload не принимается.
3. Issuer генерирует 256-bit opaque ticket и несекретный ID; возвращает TicketWire:
   `{schema,instance_id,id,ticket,binding,expires_at}`. На сервере — hash token,
   subject, grants, binding, issued_at, expiry, status. TTL ровно 60 секунд от
   серверного issued_at, без grace. MC пересылает ответ порталу сообщением
   `llmguard.console.ticket` с точным targetOrigin. Полный ключ остаётся в MC.
4. Portal проверяет binding и POST на **свой listener** `ticket/exchange`
   с TicketExchangeWire `{schema,instance_id,ticket,binding}`. Listener проверяет
   фактический Origin, hash, audience, instance, nonce, expiry и revocation.
   Неверный binding не поглощает билет. После всех проверок consume и создание
   сессии атомарны: concurrent double exchange даёт ровно одну сессию.
   Если успешный ответ потерян, нужен новый билет, повтор токена не работает.
5. SessionWire `{schema,instance_id,principal,session,expires_at}` содержит новый
   независимый 256-bit bearer. В UI только память, на сервере hash и claims.
   TTL 15 минут от exchange без sliding extension. Все дальнейшие операции S
   — same-origin listener requests с Authorization: Bearer. Проверяются
   instance/origin/audience/scopes/expiry/revocation при каждом вызове.

Ticket/session никогда не попадают в URL/query/fragment, browser storage,
referrer, логи или generic diagnostics. Wire DTO сознательно содержат secrets,
поэтому разрешены только на auth endpoints; обычные DTO исключают их из JSON.
Нет обещания безопасного fmt/log вывода wire-структур. Хранилище bounded,
с rate limits и очисткой expiry; restart отзывает всё, не возрождает tickets.

## Обновление и отзыв

За 60 секунд до expiry портал повторяет ready с **новым** nonce. При активном
login MC выдаёт новый билет без действия пользователя, по прежним или меньшим
grants. Успешный exchange заменяет bearer; старую сессию портал отзывает.
Неудачный renewal не продлевает старую сессию: на expiry операции останавливаются,
показывается вход. На 401 нет фонового retry с тем же credential. Возобновление
скрытой вкладки также сначала проверяет expiry и при необходимости делает bridge.

DELETE session отзывает текущую сессию. RevokeRequest разрешает ровно одно:
ticket_id, session_id или all_for_subject=true. ID должен принадлежать текущей
identity; all_for_subject требует management authority **на CPA**, а subject
и instance сервер выводит из проверенного principal и текущей конфигурации.
Передать другой subject или запросить другие instances нельзя. MC logout через
management revoke отзывает все tickets/sessions этого subject в instance,
включая другие вкладки. Отзыв идемпотентен и проверяется перед каждым запросом
и непосредственно перед mutation commit; in-flight jobs отменяются.
Disable/restart, смена credential/grants также отзывают затронутые сессии.

CORS и security headers на listener принадлежат плагину: same-origin API по
умолчанию, точный allowlist лишь при явной необходимости; не wildcard.
CSRF token требуется только cookie-пути L. S использует bearer без cookies;
Origin/source checks защищают handshake, а не заменяют proof.
Не пытаться переопределить глобальный CPA CORS для issuer.

## Что делает патч MC (S5)

- Конфигурация/allowlist listener URL, instance и MC origin; прямой iframe на
  listener или управляемая вкладка, без штатного CPA resource URL resolver.
- Проверка event.origin и точного window handle, schema, instance, nonce;
  lifecycle nonce на каждую навигацию, закрытие окна и renewal.
- Вызов точного management ticket endpoint существующим authenticated client;
  ключ не передаётся порталу и не извлекается из localStorage.
- Обмен ready/ticket и тихий перевыпуск до expiry, остановка на 401/logout,
  management revoke текущего server-derived subject при выходе/смене instance.
- UI ошибки недоступного listener, запрета embedding, отсутствия bridge,
  старой ABI schema; никаких fallback на передачу management key.

S13 проверяет expiry, concurrent replay, чужие binding/source/origin, повышение
прав, чужой revoke, logout/restart/rotation, rememberPassword=false, renewal,
отдельный origin и 401 без повторов. Проверяется также фактический ACAO CPA:
плагин не добавляет второй ACAO. На listener anonymous reveal/edit запрещены.
