# S13: рецензия на общий портал L/M/S (Claude)

Объект: ветка `andreeyka/s13-portal`, коммит `c69c959` (в интеграции `c129cb3`), рабочая копия `/home/user/orca/workspaces/llm-guard/s13-portal`. Отчёт `impl/S13-portal-delivery.md`, контракты `docs/console/contract.md` и `session-s.md`. Код не менял.

Проверки: `GOCACHE=/home/user/llmguard-research/gocache-shared`, `GOMAXPROCS=2`, по одному процессу.

```
console:          go test -p 1 -count=1 ./portal/ ./inspector/   → ok portal 0.046s, ok inspector 20.6s
plugins/cliproxy: go test -p 1 -count=1 ./internal/guard/        → ok 8.1s
```

Стенды CPA, MC и браузер не запускал (ограничение по памяти). Выводы о браузере опираются на отчёт и на чтение `session.js`/`transport.js`.

## Итог

Ядро безопасности сделано хорошо.

Broker:
- билет на 60 с, сессия на 15 мин, токены по 256 бит;
- хранятся только SHA-256;
- атомарный consume под мьютексом;
- неверный binding билет не поглощает;
- каскадный отзыв по `ticket_id`;
- проверяется ownership и `all_for_subject` только для M.

Транспорт:
- точные маршруты;
- Origin и `Sec-Fetch-Site`;
- `no-store`, CSP с `frame-ancestors` по allowlist;
- `DisallowUnknownFields`, лимит тела 2 MiB.

Сервисы:
- scopes операции из manifest плюс reveal проверяются на сервере на каждом вызове;
- без reveal оригиналы, пути, примеры, исключения и patch promote отфильтрованы.

UI держит учётные данные только в памяти, legacy-путей `/api/v1/...` нет. Билет S теперь передаётся через `postMessage`, а не во фрагменте (находка S5 закрыта). Флаги аудита и журнала следуют принятому runtime (находка S12 закрыта). `realEngine.Reconfigure` сохраняет историю (тоже закрыта).

**Блокеров нет.** Важные находки:
1. Любой ApplyConfig CPA сносит портал: отзывает все S-сессии и перезапускает listener.
2. Самопроверка на стоковом CPA рассылает ключ администратора на настроенный `management_origin` без привязки к самому CPA.
3. L в плагине допускает HTTP на любом адресе.
4. Правка правил подтверждается до того, как движок её реально принял.
5. В L прокси UI не использует 30-дневную сессию, поэтому ключ приходится вводить после каждой перезагрузки страницы.
6. Ключ консоли печатается в stderr при каждом старте.

## Находки

| Важность | file:line | Суть | Предложение |
|---|---|---|---|
| Важно | `plugins/cliproxy/internal/guard/plugin.go:208-212,236`; `portal.go:144-150`; `console/portal/broker.go:248-254`; `listener.go:84-101` | `register` на **каждый** `plugin.reconfigure` сначала дренирует портал: `broker.SetEnabled(false)` очищает все билеты и S-сессии, listener останавливается. Затем `configurePortal` собирает новый mount и заново занимает порт. CPA шлёт reconfigure при любом `ApplyConfig` (`CLIProxyAPI internal/pluginhost/host.go:432-438`): при любой правке `config.yaml`, при записи через MC, при смене auth. Последствия: (1) пользователей S выкидывает при каждой административной правке CPA, вплоть до сохранения в самом MC; (2) L и M получают 503 или отказ соединения на время drain и rebind; (3) если drain не уложился в срок, `register` возвращает 503, а портал остаётся в состоянии `draining` (503 для L/M/S) до следующего удачного ApplyConfig. Движок при этом reconfigure уже не роняет. Портал — роняет | Пересобирать портал только при изменении его параметров (ключ из `portal.*`, `journal.dir`, `data_dir`, schema). Иначе оставлять mount, broker и listener нетронутыми, а если нужно — обновлять сервисы атомарной заменой указателя. Отзыв S-сессий оставить для disable, quiesce, shutdown и смены grants. Если drain не удался, снимать флаг `draining` у старого mount |
| Важно | `plugins/cliproxy/internal/guard/portal_check.go:18-58`; `portal.go:155,222,341-345` | На стоковом CPA первый management-запрос с `Authorization` запускает `checkRoutes`. Он отправляет **ключ администратора CPA** примерно в 69 HTTP-запросах на `m.checkOrigin + path`, а `checkOrigin` — это строка `portal.management_origin` из конфигурации. Её равенство адресу самого CPA не проверяется, и `http://` допускается (`console/portal/http.go:69-73`). Опечатка, внешний reverse proxy с логированием заголовков или `http://` на сетевом адресе уводят ключ из процесса. Комментарий «never forwarded off-origin» обещает больше, чем проверяется. Кроме того, «unreachable» при старте (CPA ещё не слушает, ошибка TLS) отключает M и S до следующего reconfigure: `checked=true` выставляется навсегда | Пробовать только адрес самого CPA: loopback или порт из конфигурации хоста, например `http://127.0.0.1:<port>` с `Host` и SNI management_origin. Если адрес не loopback, требовать `https://`. Транзиентные ошибки (`unreachable`) не считать окончательными: повторять с backoff и не выставлять `checked`. Ещё лучше — переходить на S4d и не трогать ключ вовсе |
| Важно | `console/portal/listener.go:39-41`; `plugins/cliproxy/internal/guard/portal.go:250-283` | Listener L в плагине можно поднять по обычному HTTP на любом адресе: TLS обязателен только при наличии Broker. Контракт требует TLS вне loopback (`docs/console/contract.md`, раздел «Вход L и M»). Ключ консоли (bearer) тогда идёт по сети открытым текстом | В `configurePortal` или `NewListener`: без TLS разрешать только loopback-адрес (`127.0.0.0/8`, `::1`, `localhost`). Для остальных адресов — ошибка конфигурации |
| Важно | `plugins/cliproxy/internal/guard/engine.go:302-325`; `console/inspector/service_rules.go:112-142` | Правка правила из портала сохраняется в `rulesmgr`, а `onRules` публикует её в движок асинхронно и **отбрасывает ошибку** `publish`: в статусе остаётся только счётчик `policy_not_applied`. Пользователь получает `ChangeResult` с новой ревизией каталога, `Catalog` показывает правило активным, а продакшен продолжает работать на старой политике. «Закрепление ревизии» относится к ревизии каталога, а не к ревизии политики движка | Публиковать синхронно внутри мутации: `rulesmgr` применяет изменение, вызывает хук публикации, а при ошибке Reload откатывает и возвращает `conflict`/`unavailable` с причиной. Минимум — показывать в `ChangeResult` и в капабилити ревизию движка и признак «не применено» |
| Важно | `console/ui/web/login.js:16`; `console/ui/web/transport.js:40-49`; `console/inspector/auth.go:24-30,140-155` | В L прокси выпускается 30-дневная cookie-сессия с CSRF, но общий UI её не использует: `login()` держит ключ только как bearer в памяти, поэтому **каждая перезагрузка вкладки требует ввести ключ консоли заново**. Для локальной консоли одного владельца это регресс относительно прежнего поведения (cookie 30 дней), и пункт задания «сессия 30 дней» фактически не выполняется | В L UI входить через `POST session` (HttpOnly cookie), CSRF-токен держать в памяти и получать заново через `GET session` при перезагрузке (только same-origin). Bearer в памяти оставить для M и S |
| Важно | `cmd/llm-guard/console.go:45-64` | Ключ консоли выводится из ключа проекта (стабилен между перезапусками) и **печатается в stderr при каждом старте**. stderr сервиса обычно уходит в journald или агрегатор логов, и долгоживущий админский секрет копится в журналах | Печатать только при первом выводе (флаг-файл в `data_dir`) или писать в файл 0600 и печатать путь. Либо печатать короткий отпечаток, а ключ показывать по явной команде `llm-guard console-key` |
| Мелочь | `console/inspector/auth.go:118-138,140-146` | Cookie без серверного состояния (HMAC от срока жизни): `DELETE session` стирает cookie только в браузере. Украденный cookie живёт до 30 дней, отозвать его можно только сменой ключа. Контракт требует, чтобы logout отзывал сессию | Хранить список отозванных cookie (по их HMAC) до истечения срока или добавить в cookie поколение, которое увеличивается при logout |
| Мелочь | `console/ui/web/session.js:13-27`; `docs/console/session-s.md` | При продлении S портал меняет bearer на новый, но старую сессию не отзывает, хотя `session-s.md` это требует. Старый bearer остаётся действительным до 15 минут | После успешного обмена вызывать `ticket/revoke {session_id: old}` |
| Мелочь | `console/portal/broker.go:212-229`; `plugins/cliproxy/internal/guard/portal.go:128-130` | У всех S-сессий один subject `cpa-management`. Поэтому logout MC через `all_for_subject` гасит порталы во всех вкладках и у всех администраторов, а аудит S-правок неотличим от M (`S:cpa-management`). Это признано, но в UI не видно | В аудите хранить ещё `ticket_id`/`session_id`. При отзыве по logout MC — только сессии, выданные этой вкладке (их `ticket_id`), а `all_for_subject` использовать по явному действию |
| Мелочь | `plugins/cliproxy/internal/guard/portal.go:158-160` | `listener_url` по умолчанию равен `management_origin + "/console/"`, то есть origin CPA, а не listener. Для S это сразу ошибка конфигурации, для L — путаница с проверкой TLS (`listener_url TLS mismatch`) | Без явного `listener_url` выводить его из `listen` и наличия TLS или требовать явного указания |
| Мелочь | `console/portal/http.go:148-158` | `originOK` пропускает запросы без `Origin` и без `Sec-Fetch-Site`. Для bearer-модели это нормально, но S-сессия по контракту привязана к origin портала, а здесь привязка не проверяется для не-браузерных клиентов | Допустимо: bearer и есть секрет. Явно записать в контракт, что origin-привязка S — защита от браузерного злоупотребления, а не от утёкшего bearer |

## Ответы по пунктам задания

1. **L.**
   - Авторизация обязательна и на loopback: так и в прокси (`RequireKey`), и в плагине (ключ из env, минимум 32 байта, сравнение SHA-256 за постоянное время).
   - Ключ прокси выводится из ключа проекта и печатается при каждом старте — см. находку.
   - Cookie-сессия на 30 дней есть: `__Host-`, Secure, HttpOnly, Strict, CSRF-токен на HMAC и `sameOrigin`. Но UI её не использует.
   - `no-store` выставляется везде.
   - Listener: `Quiesce` дренирует, `Close` окончательный, повторный bind после drain работает. Его применение на каждом reconfigure — главная находка.
2. **M.**
   - Ресурсы: только оболочка и файлы ассетов по точным путям. В bootstrap публичные метаданные без секретов, оборачивание идёт через `html/template`.
   - Данные — только management-маршрутами, с principal хоста. Browser-Origin ограничен MC и management_origin.
   - Требование `schema ≥ 6` действует (`CPA()`/`MinCPAPluginSchema`, видимый fault).
   - Опрос каждые 5 с, ответы буферизованные.
3. **S.**
   - Билет одноразовый, TTL 60 с по часам сервера, атомарный consume.
   - `postMessage` проверяет `event.source === parent`, origin из allowlist и фиксирует origin после первого принятого сообщения. Первичный nonce генерирует портал, повтор nonce отсекается.
   - Обмен идёт на origin listener, сессия 15 минут.
   - Отзыв по `ticket_id` каскадный, ownership проверяется.
   - CSP `frame-ancestors` берётся из allowlist MC.
   - Соседний same-origin iframe на origin MC не может подделать статус (другой origin) и не получает билет: `targetOrigin` точный, а в `src` билета больше нет. Его остаточная сила — ключ MC в памяти MC, но это свойство MC.
4. **Scopes и reveal.** `Services.authorize` берёт scopes операции из manifest и добавляет reveal для запросов с раскрытием. Без reveal фильтруются:
   - тела (`reveal_required`, sent_request только после privateCopy-проверки);
   - hits (без original и пути);
   - analytics (без путей и примеров);
   - исключения;
   - patch promote;
   - сохранение правила с примерами.

   L получает все scopes одного ключа, M — read и reveal плюс установленные edit и promote, S по умолчанию — только read.
5. **Правки правил.** Идут через `Plugin.Rules()` → `rulesmgr` → `onRules` → `engine.Reload`. CAS по ревизии каталога. Аудит записывает `principalName(model:subject)` из контекста, а label идёт отдельным полем. Проблема — асинхронная публикация с отброшенной ошибкой (см. таблицу).
6. **Регистрация маршрутов.**
   - S4d: учитывается наибольшее generation, каждый маршрут сверяется, отсутствующие отмечаются как `missing_result`, несовпадение пути — как `path_mismatch`. Отказ громкий: `slog.Error`, fault в статусе, M и S закрываются (503), брокер выключается. L остаётся работать.
   - Стоковый CPA: `self_checked` через probe с проблемами, описанными в таблице (ключ уходит на конфигурируемый адрес, транзиентная ошибка становится окончательной).
7. **UI на S3.** Все вызовы идут через `wire()` с `base_path` и проверкой origin, legacy-путей и SSE нет. В localStorage лежит только несекретная подпись actor. Обходов scopes в UI я не нашёл, да и сервер проверяет всё сам.

## Не проверено

- Стенды CPA, MC и браузер (живой S5-поток, stock self-check) — опирался на отчёт.
- Горячая замена `.so` с активным listener внутри настоящего CPA.
- Поведение при reconfigure во время открытой S-сессии в браузере. Вывод сделан по коду и подтверждается `SetEnabled(false)` в `drain`.

## Ответ исполнителя после решений координатора (30 ноября 2026)

Рецензия выше сохранена без изменений. Исправления сделаны поверх merge
интеграционной ветки `c129cb3`. Уточнение к находке 4: callback `onRules` был
синхронным, но отбрасывал ошибку; проблема подтверждена именно в подтверждении
неприменённой политики.

| Находка | Решение | Тест |
|---|---|---|
| Любой reconfigure сносит портал и S | Стабильный mount при неизменных настройках транспорта, TLS-материале, ключе и grants; сервис переключается на принятый runtime; повторный SetEnabled(true) не отзывает сессию | `TestPortalRegistrationAndLifecycle`, `TestRepeatedEnablePreservesSession`; настоящий CPA: S bearer работает после двух изменений debug |
| Таймаут drain оставляет 503 | При реальной замене — warning, ForceClose старого listener, запуск нового; старые операции удерживают runtime, включая обработку до вызова сервиса | `TestListenerForceCloseReleasesPort`, `TestPortalReplacementAfterDrainTimeout`; обычный quiesce сохраняет строгий контракт |
| Management key уходит на HTTP произвольного origin | Конфигурация принимает только HTTPS либо literal loopback HTTP; redirect запрещён, credential не хранится | `TestSafeProbeOrigin`, `TestPortalStockSelfCheck` |
| 69 probes и постоянный отказ при сетевой ошибке | Один management и один resource probe; сетевые ошибки/5xx/429 повторяются по следующему запросу с backoff 100 ms–30 s; установленный конфликт остаётся окончательным до новой регистрации | `TestPortalStockSelfCheck` проверяет ровно 2 запроса; `TestPortalProbeTransientRetry`; настоящий stock CPA |
| L без TLS вне loopback | NewListener отклоняет такой bind; listener_url обязателен при listen | `TestListenerRejectsPlaintextPublicBind`, прежний TLS HTTP-тест |
| Ошибка engine.Reload теряется | `rulesmgr.SetPublisher` вызывается до публикации snapshot и успеха HTTP; ошибка возвращается, собственные записи console/promote/pack откатываются; история failed не меняет baseline | `TestPortalRuleWritesPublishAndAudit` с закрытым engine и HTTP-отказом; `TestProxyRuleEditWaitsForEnginePublication`, `TestPublicationFailureRollsBackConsole`, `TestRejectedExpiryCanRetry`, `TestFailedPublicationDoesNotAdvanceBaseline` |
| UI L требует ключ после reload | Общий `console/localauth`, POST/GET session, 30 дней; CSRF в памяти, HTTPS cookie Secure/HttpOnly/Strict; HTTP loopback сохраняет bearer в памяти | `TestCookieRestoreExpiryAndCSRF`, прежние inspector auth/CSRF тесты; Chromium L на proxy-fixture и настоящем CPA |
| Ключ печатается каждый старт | `ca_dir/console.key` 0600; stderr только при создании/смене; явное чтение файла вместо повторного стартового вывода | `TestLocalConsoleRequiresKey`, `TestRandomConsoleKeyPersistsWithoutRepeatedDisclosure` |
| L-cookie перехватывает S logout | DELETE session с S bearer остаётся маршрутом отзыва S | `TestScopedLogoutNotInterceptedByLocalCookie` |
| listener_url по умолчанию указывает на CPA | Для listen требуется явный listener_url; M без listener сохраняет прежний default | Проверки конфигурации, реальные стенды с явным URL |
| Старый S bearer после renewal, глобальный revoke на logout | В патче S5 уже реализован отзыв прежнего ticket_id после ACK и только tickets текущей вкладки при уходе; повторный глобальный revoke не добавлен | Чтение `mc-patches/src/features/plugins/PortalSPage.tsx`; браузерная навигация S→M и HTTP 401 старого bearer; полный 15-минутный renewal в браузере не запускался |
| Origin отсутствует у небраузерного клиента | Документировано: браузерная защита не заменяет секретность bearer | Прежние HTTP-тесты Origin и серверного expiry |
| Отзыв украденной L-cookie; персональный аудит S | Оставлены явными ограничениями: DELETE очищает cookie браузера, подписанная копия живёт до TTL/смены ключа; subject CPA общий, отдельные ticket/session ID в аудите изменений не добавлены | Не заявляется исправленным; `docs/console/contract.md` описывает границу |

Команды и окончательные результаты находятся в дополнении к
`S13-portal-delivery.md`.
