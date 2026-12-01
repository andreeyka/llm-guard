# Контракт консоли

Модуль `github.com/andreeyka/llm-guard/console`, Go 1.26.0. Документ описывает
**текущий** контракт консоли — DTO, сервисы, транспорт, вход L/M/S и
приватность — и то, как его собирают хосты. История (контракт S3, реализация S8,
доставка S13) — [архив](../research/engine-extraction/impl/console-contract-history.md)
и отчёты в `docs/research/engine-extraction/impl/`.

Смежные документы: [session-s.md](session-s.md) (протокол билета S),
[journal.md](journal.md) (журнал и шифрование), [state.md](state.md)
(постоянная история), [browser-tests.md](browser-tests.md),
[контракт движка](../engine/contract.md).

## Версии

- **Версия модуля** — тег `console/vX.Y.Z`, первый выпуск `console/v0.1.0`.
- **Версия wire** — `SchemaV1 = 1` в `Meta.schema` каждого запроса и ответа.
  Нулевая и неизвестная версия — `unsupported_schema`. Тег модуля v0.x не
  означает schema 0.
- **Версия ABI плагина CPA** для M/S — negotiated plugin ABI schema ≥ 6 (см.
  «Транспорт»). Это третья, независимая версия.
- **Схема SQLite журнала** — 3 ([journal.md](journal.md)); старая схема не
  сбрасывается, запуск останавливается.

## Пакеты

| Пакет | Что |
|---|---|
| `console` (корень) | DTO, сервисные интерфейсы, manifest операций `Routes`, вход (`IdentityProvider`, `Principal`, `LocalIdentity`, `TicketBroker`), ошибки. Только стандартная библиотека |
| `console/inspector` | `Services` — реализация всех сервисов и `UITransport.Call`; `ContractHandler` (HTTP по manifest), `NewHandler` (L прокси), `RequireKey`/`BearerL` (вход L) |
| `console/portal` | адаптеры доставки: `Portal` (HTTP listener L/S и M), `CPA` (маршруты management и resource), `Listener` (TLS, drain, rebind), `Broker` (билеты и сессии S) |
| `console/localauth` | сессия L: cookie, CSRF, same-origin |
| `console/journal` | журнал SQLite, `engine.EventSink`, `engine.Fingerprinter`, шифрование оригиналов |
| `console/rulesmgr`, `rulehistory`, `rulebundle`, `endpoints` | control правил: слои, публикация, история, пакеты, таблица эндпоинтов |
| `console/evaluation` | анализ через `engine.Evaluate` |
| `console/alerts` | алерты |
| `console/store` | постоянная история продолжений (`engine.StateStore`) |
| `console/ui` | общий UI (Preact) для L, M и S |
| `console/cmd/journal-maintain` | обслуживание журнала: `clear-legacy`, `rewrap`, `epochs` |

Корень `console` не импортирует ни `engine`, ни CPA ABI; подпакеты зависят от
публичного `engine` и `engine/rules`. cgo — только SQLite.

## Общие правила wire

- Каждый верхнеуровневый запрос и ответ содержит `Meta{schema, instance_id}`.
  Instance берётся из конфигурации сервера и сверяется с запросом и principal:
  подменой JSON на другой экземпляр не переключиться. Повторяющиеся или
  противоречивые schema/instance/идентификаторы в query, body и заголовке
  отвергаются.
- Время — RFC3339Nano UTC; длительности с суффиксами seconds/ms/ns. Счётчики —
  int64, Coverage/Work и Shadowed.Count — uint64 движка. Неизвестное значение —
  nil, а не 0.
- Диапазоны координат — полуоткрытые UTF-8 byte offsets.
- Страницы: `limit` по умолчанию 50, не больше 500 (журнал отдаёт до 200 за раз и
  курсор продолжения). Курсор непрозрачен и привязан к instance, фильтрам и
  порядку; чужой — `invalid`. Усечённый или partial результат полным не считается.
- Ошибки: `ErrorResponse{schema, instance_id, error:{code, message, field, rule, retryable}}`.
  HTTP: `invalid`/`unsupported_schema` 400, `unauthenticated` 401, `forbidden`
  403, `not_found` 404, `conflict` 409, `budget_exceeded` 422,
  `not_implemented` 501, `unavailable` 503, дедлайн 504. Внутренние ошибки,
  пути с секретами, ключи и stack trace клиенту не выдаются.
  `ErrNotImplemented` — всегда 501, никогда пустой 200.
- В диалоге `Part.Text` для структурированных значений содержит компактный JSON без отступов; исходные строки сохраняются.
- Общий предел входного JSON — 2 MiB.

## Сервисы

Все интерфейсы реализует `inspector.Services`; `UnimplementedServices` и
`UnimplementedTicketBroker` — fail-closed заглушки для тестов и встраивания.

| Сервис | Что |
|---|---|
| `JournalReader` | статистика, flows и facets, детали, тела и разговор, находки, версия исходника правила, фрагмент находки |
| `RulesService` | каталог со сводками срабатываний, схема редактора (реестры checks/boundaries/macros/structures/templates/layouts из `EvaluateEditor`), исходник, validate/draft/examples/backtest, действия и TTL, save/delete/reload, исключения, пакеты preview/apply/rollback, promote preview/commit, история и аудит |
| `Analytics`, `Verdicts` | агрегаты, пути и примеры с фильтром приватности, keyed fingerprints, стоимость правил, разметка |
| `Health`, `Capabilities`, `Alerts` | состояние хоста (в т. ч. `revision` и `policy_revision`), capture policy, потери очереди, размер БД, TLS; доступные операции; алерты |
| `Sessions`, `TicketBroker` | вход L; билеты и сессии S |

Сервис получает context с проверенным principal (`WithPrincipal` /
`PrincipalFromContext`). Principal из JSON запрещён. Права проверяются на
сервере при каждом вызове; capability-кнопки UI не авторизация.

Хост владеет listener, отменой и drain, `data_dir`, единственным писателем
SQLite и атомарной публикацией правил. Остановка: прекратить новые операции,
отменить задачи, дождаться писателя с дедлайном, закрыть listener и БД,
отозвать сессии S.

## Журнал и данные движка

- Записи поступают только через `journal.Sink` (`engine.EventSink`); транспортные
  поля хост передаёт через `journal.WithExchange` в контексте Emit. Обычная
  запись асинхронна (ограниченная очередь, потери видны в `dropped`),
  `AuditRequired` — синхронная долговечная.
- Из события движка журнал хранит: находки с decoded/source/output spans,
  `Shadowed`, Coverage, `Timing` (фазы и cache hit), `TotalBytes` по стадиям
  захвата до усечения, `HostRequestID` и `AttemptID`, keyed fingerprints
  (`journal.Fingerprinter`, без оригиналов), ревизию политики обмена и YAML
  правил закреплённой ревизии.
- Неизвестная метрика — nil и `complete=false`, а не ноль.
- Оригиналы, пути находок, HTTP-путь, четыре тела и YAML-версии правил
  зашифрованы (AES-256-GCM, schema 3, [journal.md](journal.md)).

## Правила, оценка и аудит

**Мутации.** `expected_revision` (ревизия исходников, `rules.Set.Revision`)
обязателен для каждой правки: действия, исключения, reload, verdict. Сравнение
— под замком rulesmgr, без частичной записи. Save и Delete дополнительно сверяют
`expected_version` исходника; create требует его пустым. `SetActions` принимает
непустой уникальный список ID. TTL: 0 — постоянно, 60…2592000 с — временно,
иначе `invalid`; по истечении восстанавливается configured action с записью в
аудит. Ошибка применения политики (`rulesmgr.SetPublisher`) возвращается до
успеха HTTP; console edit, promote и pack откатывают только свои записи.

**Оценка.** Validate, Draft, Examples, Backtest, HitSnippet и прогон пакетов идут
через `engine.Evaluate` (`console/evaluation`); политики собираются
`engine.Compile` из `rulesmgr.Snapshot.Spec()`. Хост без движка отвечает 501.
Validate и Draft ничего не публикуют; Draft даёт Alone/Current/Candidate,
shadowed/lost и diagnostics (`engine.Diagnostic` → `console.Problem`). Лимиты
сервера: draft/examples 5 s и образец 64 KiB; backtest 20 s и не больше 500
flows; примеры и фрагменты до 4096 байт, не больше 50 примеров. Нулевые лимиты
запроса — серверные, отрицательные — `invalid`.

**Backtest** требует read+edit+reveal, работает у данных с отдельной квотой
параллельности и без публикации истории. Запись, которую нельзя проиграть,
пропускается с причиной (`original_unavailable`, `truncated`,
`unsupported_input`) в `SkipReasons`/`skip_reasons`, а не считается чистой.
Фрагмент находки строится только по декодированным координатам; без них —
404 `snippet_unavailable`.

**Пакеты и promote.** Preview — read-only. Apply/rollback требуют digest
preview, `expected_revision` и повторной проверки bundles. Promote commit требует
read+edit+promote, тот же target, selection и digest и актуальную ревизию;
target — разрешённое имя проектного файла. С `rules.remote` promote недоступен.

**История и аудит.** История хранит before/after исходники, версии, сроки и
Audit. `Audit.Actor` — `<model>:<subject>` из аутентификации (`L:console-key`,
`M:cpa-management`, S — субъект билета); `ChangeNote.Label` сохраняется как
подпись `[label]` и проверенной личностью не считается. Неудачная публикация
записывается с `outcome=failed`. Фильтр аудита по операции поддерживается.

## Приватность и reveal

Scope `read` даёт метаданные и маскированные представления; `reveal` — оригиналы,
пути находок, сырые тела, фрагменты, примеры. С reveal нельзя получить то, чего
нет в хранилище или что запрещает capture policy. Без reveal скрыты:
оригиналы, пути и `source_parts` находок, путь обмена, **все четыре тела**
(включая `sent_request`; без reveal они не расшифровываются), примеры в
исходниках и истории правил, `journal.rule_version`, значения и шаблоны
исключений, примеры аналитики. Изменения исключений и promote preview требуют
reveal: в них значения. Примеры правил относятся к данным reveal и при записи:
`Validate`, `Draft`, создание и перезапись (`Save`) источника с `examples`
без reveal возвращают `forbidden` с полем `examples`. Перезапись и удаление
существующего правила с примерами тоже требуют reveal. Операция
`rules.examples` целиком требует read+edit+reveal.

Без reveal оценка черновика выполняется с `PolicySpec.IgnoreExceptions`:
исключения всех слоёв, включая паки, не действуют во всех трёх политиках
Current, Candidate и Alone. При reveal исключения действуют как обычно.
Ответ `Exceptions` без reveal не содержит `Version` исключения (пустая строка).
Один запрос проверки/черновика использует один снимок каталога, включая
диагностику редактора и указанную в ответе ревизию.

Изменение исключения проверяет размер до разбора YAML и отвергает неизвестные
поля и дополнительные документы. HTTP-операции с телом требуют
`Content-Type: application/json` (параметры вроде `charset=utf-8` допустимы).

Capture по умолчанию — оригиналы и тела, 128 KiB на тело, до 512 подробных
находок. `Capture.kind` — `original_request`, `sent_request`,
`received_response`, `client_response`; `stage` — `engine_input`,
`engine_output`, `provider_wire`, `upstream_received`, `client_generated`,
`client_delivered`. `provider_wire` сообщает только хост после всех
преобразований. `OriginalsOmitted`, `BodiesOmitted` и `omission_reason`
объясняют отсутствие данных. Текст отдаётся экранированным, не HTML. UI не
получает пары замен, снимки истории, ключи и bearer.

## Транспорт и маршруты

`Operation` — стабильный ID вызова, `Routes` — manifest для адаптеров
(копировать перед фильтрацией). Пути относительны `base_path`, прежние
path-параметры перенесены в query; query перечисляет все GET-поля DTO,
включая `schema` и `instance_id`. Bool — `true`/`false` (`findings=1`
принимается как true); `rules` — повторяющийся ключ с сохранением порядка. GET
без тела. Для мутаций обязательны revision/version CAS. Динамические URL
`/api/v1/flows/{id}`, `/rules/{id}` и прежние DTO больше не обслуживаются.

| Прежний маршрут `/api/v1` | Операция / сервис | Новый путь относительно base_path | Из path в query | Минимальные scopes |
|---|---|---|---|---|
| `GET /api/v1/status` | `health.status` / `Health.Status` | `GET status` | — | read |
| `GET /api/v1/alerts` | `alerts.list` / `Alerts.Alerts` | `GET alerts` | — | read |
| `GET /api/v1/stats` | `journal.stats` / `JournalReader.RequestSizeStats` | `GET stats` | — | read |
| `GET /api/v1/facets` | `journal.facets` / `JournalReader.Facets` | `GET facets` | — | read |
| `GET /api/v1/flows` | `journal.flows` / `JournalReader.Flows` | `GET flows` | — | read |
| `GET /api/v1/flows/{flow}` | `journal.flow` / `JournalReader.Flow` | `GET flow` | `flow` | read |
| `GET /api/v1/flows/{flow}/bodies/{kind}` | `journal.body` / `JournalReader.Body` | `GET flow-body` | `flow`, `kind` | read |
| `GET /api/v1/flows/{flow}/conversation/{kind}` | `journal.conversation` / `JournalReader.Conversation` | `GET flow-conversation` | `flow`, `kind` | read |
| `GET /api/v1/rules` | `rules.catalog` / `RulesService.Catalog` | `GET rules` | — | read |
| `GET /api/v1/rules/{rule}/hits` | `journal.hits` / `JournalReader.Hits` | `GET rule-hits` | `rule` | read |
| `GET /api/v1/rules/{rule}/versions/{revision}` | `journal.rule_version` / `JournalReader.RuleVersion` | `GET rule-version` | `rule`, `revision` | read |
| `GET /api/v1/exceptions` | `rules.exceptions` / `RulesService.Exceptions` | `GET exceptions` | — | read |
| `GET /api/v1/rule-status` | `health.rule_status` / `Health.RuleStatus` | `GET rule-status` | — | read |
| `POST /api/v1/rule-packs/preview` | `rules.pack_preview` / `RulesService.PackPreview` | `POST rule-packs/preview` | — | read |
| `GET /api/v1/rule-history` | `rules.history` / `RulesService.History` | `GET rule-history` | — | read |
| `GET /api/v1/rules/{rule}/analytics` | `analytics.rule` / `Analytics.RuleAnalytics` | `GET rule-analytics` | `rule` | read |
| `GET /api/v1/rule-report` | `analytics.report` / `Analytics.Report` | `GET rule-report` | — | read |
| `PUT /api/v1/rules/{rule}/verdicts` | `verdicts.set` / `Verdicts.SetVerdict` | `PUT rule-verdicts` | `rule` | read,edit |
| `GET /api/v1/rules/{rule}/verdicts` | `verdicts.list` / `Verdicts.MarkedValues` | `GET rule-verdicts` | `rule` | read |
| `GET /api/v1/flows/{flow}/hits/{hit}/snippet` | `journal.snippet` / `JournalReader.HitSnippet` | `GET hit-snippet` | `flow`, `hit` | read,reveal |
| `GET /api/v1/rule-costs` | `analytics.costs` / `Analytics.Costs` | `GET rule-costs` | — | read |
| `POST /api/v1/rule-packs/apply` | `rules.pack_apply` / `RulesService.PackApply` | `POST rule-packs/apply` | — | read,edit |
| `POST /api/v1/rule-packs/rollback` | `rules.pack_rollback` / `RulesService.PackRollback` | `POST rule-packs/rollback` | — | read,edit |
| `POST /api/v1/exceptions` | `rules.exception_add` / `RulesService.AddException` | `POST exceptions` | — | read,edit |
| `DELETE /api/v1/exceptions` | `rules.exception_remove` / `RulesService.RemoveException` | `DELETE exceptions` | — | read,edit |
| `PUT /api/v1/rules/{rule}/action` | `rules.action` / `RulesService.SetActions` | `PUT rule-action` | `rule` | read,edit |
| `PUT /api/v1/rule-actions` | `rules.actions` / `RulesService.SetActions` | `PUT rule-actions` | — | read,edit |
| `POST /api/v1/rule-reload` | `rules.reload` / `RulesService.Reload` | `POST rule-reload` | — | read,edit |
| `GET /api/v1/rule-promote` | `rules.promote_preview` / `RulesService.PromotePreview` | `GET rule-promote` | — | read |
| `POST /api/v1/rule-promote` | `rules.promote_commit` / `RulesService.PromoteCommit` | `POST rule-promote` | — | read,edit,promote |
| `GET /api/v1/rule-schema` | `rules.schema` / `RulesService.Schema` | `GET rule-schema` | — | read |
| `GET /api/v1/rules/{rule}/source` | `rules.source` / `RulesService.Source` | `GET rule-source` | `rule` | read |
| `POST /api/v1/rule-drafts` | `rules.draft` / `RulesService.Draft` | `POST rule-drafts` | — | read,edit |
| `POST /api/v1/rule-drafts/backtest` | `rules.backtest` / `RulesService.Backtest` | `POST rule-drafts/backtest` | — | read,edit,reveal |
| `PUT /api/v1/rules/{rule}` | `rules.save` / `RulesService.Save` | `PUT rule` | `rule` | read,edit |
| `DELETE /api/v1/rules/{rule}` | `rules.delete` / `RulesService.Delete` | `DELETE rule` | `rule` | read,edit |
| `POST /api/v1/session` | `session.login` / `Sessions.Login` | `POST session` | — | см. протокол входа |
| `DELETE /api/v1/session` | `session.logout` / `Sessions.Logout` | `DELETE session` | — | read |
| новый | `capabilities.get` / `Capabilities.Capabilities` | `GET capabilities` | — | read |
| новый | `rules.validate` / `RulesService.Validate` | `POST rule-validate` | — | read,edit |
| новый | `rules.examples` / `RulesService.Examples` | `POST rule-examples` | — | read,edit,reveal |
| новый | `rules.audit` / `RulesService.Audit` | `GET audit` | — | read |
| новый | `ticket.issue` / `TicketBroker.Issue` | `POST ticket` | — | см. протокол входа |
| новый | `ticket.exchange` / `TicketBroker.Exchange` | `POST ticket/exchange` | — | см. протокол входа |
| новый | `ticket.revoke` / `TicketBroker.Revoke` | `POST ticket/revoke` | — | read |

Scopes в manifest — необходимый минимум, а не обход проверок reveal, владения и
read-only. `Route.Authentication`: `session` — текущая identity модели (в M —
ключ управления CPA на каждый запрос), `credential` — вход, `management` —
выпуск билета, `ticket` — одноразовый proof, `session_or_management` — отзыв;
нулевое значение регистрацию запрещает. `Route.Surfaces`: `ticket.issue` только
на management CPA, `ticket.exchange` только на listener. В read-only
развёртывании маршруты записи не регистрируются (404); отсутствие scope на
существующем маршруте — 403. Logout доступен всегда.

`UITransportConfig{base_path, asset_base_path, model, updates, poll_interval_ms}`:
оба пути — same-origin абсолютные, с завершающим `/`, без query, `..` и схемы.
UI строит URL из bootstrap `base_path` и относительного пути manifest. Обновления
— только polling (по умолчанию 5 s, экспоненциальная задержка на временные
ошибки, пауза скрытой вкладки); SSE нет, CPA буферизует ответ. На 401 опрос
останавливается, credential стирается из памяти, показывается вход;
автоматический повтор того же ключа запрещён (IP-ban CPA).

Listener задаёт `no-store`, `no-referrer`, CSP `script-src 'self'`,
`frame-ancestors` (allowlist MC для S, иначе none), `nosniff`; входы, reveal и
изменения правил проверяют размер тела. Неудачные входы L (POST session и
Bearer) и обмены билетов S ограничены десятью проверками за фиксированную минуту
на IPv4-адрес или IPv6-префикс /64 из RemoteAddr (без зоны). После десяти неудач новые попытки, включая верный ключ,
получают 429 с Retry-After до конца окна; успешные проверки лимит не расходуют.
Карта содержит не больше 1024 ключей. При заполнении сначала удаляются истёкшие
окна, затем незаблокированные; действующие блокировки сохраняются. Если все
ключи заблокированы, новые ключи получают 429 через общее окно переполнения.
Неразбираемый RemoteAddr использует общий ключ unknown. Первая неудача
пишется в лог сразу, последующие объединяются не чаще раза в 10 секунд с
счётчиком suppressed; повторные заблокированные запросы не пишут отдельные
строки. X-Forwarded-For не учитывается: за reverse proxy клиенты делят IP
прокси, поддержка такого развёртывания не предусмотрена. Generic JSON никогда не
сериализует Credential/Bearer/Ticket.Token (`json:"-"`); их содержат только
отдельные wire-типы защищённых auth-маршрутов.

HSTS выставляют только собственный TLS listener портала и `RequireKey` для
запросов с TLS. Встраиваемый `Portal` не задаёт HSTS на маршрутах CPA.
Общий `console.ValidBrowserOrigin` допускает HTTPS origin без пути, query,
fragment и userinfo, в каноническом URL-представлении; разделители CSP запрещены.
Хост — IP-литерал (IPv6 в скобках, без зоны) либо имя из букв ASCII, цифр,
дефисов и точек без пустых меток. Порт — непустой десятичный; wildcard запрещён.
Для management origin разрешён HTTP только с литеральным loopback-IP;
`localhost` не разрешён. Origin MC и брокера требуют HTTPS.

**ABI CPA.** Для M и для выпуска/отзыва билетов S обязательна negotiated plugin
ABI schema ≥ 6: старый хост HTML-экранирует строки JSON и перекодирует числа.
При меньшей M-маршруты не регистрируются, статус — `incompatible_plugin_schema`,
L работает, вход S по билету — нет. Префикс M и issuer S —
`/v0/management/llm-guard/`.

## Вход: L, M и S

Scopes: `read`; `reveal`, `edit` — дополнения к read; `promote` — к read+edit.
Пустая identity, неизвестный scope, чужой instance, истёкшая или отозванная
сессия — отказ. `CapabilitySet` — пересечение прав, установленных сервисов и
политики развёртывания.

**L — `console.LocalIdentity`.** Отдельный ключ консоли, не ключ прокси, проекта
или CPA; обязателен и на loopback; явные grants, без анонимной роли.
- Скрипты: `Authorization: Bearer <ключ>`.
- Браузер по **HTTP на loopback**: ключ только в памяти вкладки, bearer, без
  cookie; после перезагрузки страницы вход заново. HTTP вне loopback запрещён.
- Браузер по **HTTPS**: `POST session` выдаёт cookie `__Host-llmguard` (Secure,
  HttpOnly, SameSite=Strict, Path=/) на 7 дней и `X-CSRF-Token`; `GET session`
  восстанавливает вход после перезагрузки. Мутации по cookie требуют `X-CSRF-Token` (HMAC к cookie) и
  same-origin; запросы с собственным bearer cookie/CSRF не используют.
- Cookie подписана производным ключом консоли и случайным поколением менеджера
  сессий процесса. Аутентифицированный `DELETE session` (cookie с CSRF либо
  верный Bearer) меняет поколение и отзывает **все cookie-сессии** этого
  менеджера, включая скопированные cookie. Неаутентифицированный выход только
  удаляет cookie браузера; cookie без CSRF получает 403 и не отзывает сессии.
  После перезапуска, пересоздания портала или смены ключа требуется новый вход.
- Ключ прокси хранится в `ca_dir/console.key` (0600) и печатается только при
  создании или смене ([configuration](../configuration.md#журнал-и-консоль)).

**M — ключ управления CPA.** Вводится в UI и хранится только в памяти страницы
(без storage, URL, cookie, файлов). CPA проверяет его на каждом management-запросе;
плагин получает principal от хоста (`portal.CPA.Management`, субъект
`cpa-management`). Logout стирает ключ из памяти. Scopes портала сужают UI, но
не полномочия полного ключа CPA вне портала. CORS этих маршрутов принадлежит
CPA. Читать хранилище MC (`cli-proxy-auth`) запрещено.

**S — `portal.Broker` (`TicketBroker` и `IdentityProvider`).** MC выпускает
одноразовый билет через management CPA (`ticket.issue`, TTL 60 s), страница
портала на отдельном HTTPS-origin listener обменивает его на ограниченную
сессию (`ticket.exchange`, `ScopedSessionTTL` 15 мин, только memory bearer,
Origin привязан). Делегируемые scopes — `portal.scopes` (по умолчанию `read`).
Протокол, продление и отзыв — [session-s.md](session-s.md).

## Точки сборки

| Модель | Хост | Сборка | Маршруты |
|---|---|---|---|
| L | прокси (`cmd/llm-guard/console.go`, `consolePortal`) | `inspector.NewHandler(reader, status, opts…)` → `inspector.RequireKey(handler, key, now)`; `status` даёт `PolicyRevision` | `admin.listen` (по умолчанию `127.0.0.1:9081`): UI `/`, API `/api/v1/`, в публичном режиме `/ca.pem` |
| L | плагин CPA (`plugins/cliproxy/internal/guard/portal.go`) | `portal.New(portal.Config{Local: console.LocalIdentity{…}, Model: L})` → `portal.NewListener` | `portal.listen`: UI `/console/`, API `/api/v1/`; ключ из `portal.key_env` (≥ 32 байт) |
| M | плагин CPA | `portal.New(Model: M)` → `Portal.CPA(abiSchema)`; хост регистрирует `CPA.ManagementRoutes()` и `CPA.ResourceRoutes()` | `/v0/management/llm-guard/…`, ассеты `/v0/resource/plugins/llm-guard/console/…` |
| S | плагин CPA + патч MC | `portal.NewBroker` + `portal.New(Model: S, Broker)` на listener; issuer — на management | listener HTTPS `portal.listener_url`; MC — меню «LLM Guard · Scoped» |

Сервисы для всех трёх моделей собирает `inspector.NewServices(instance, host,
reader, status, opts…)`; плагин может заменить их `guard.Options.Console`.
Правки правил в плагине идут в `Plugin.Rules()` рабочего движка и публикуются
через `engine.Reload`; отдельного менеджера правил для UI нет. Регистрацию M/S
подтверждает хост (патч CPA 0008, `host_confirmed`) или самопроверка
(`self_checked`) — [docs/plugins/cliproxy.md](../plugins/cliproxy.md).

## Ограничения

- **Bearer S** — секрет до отзыва или истечения (15 мин), в том числе для
  HTTP-клиента без Origin; Origin binding ограничивает только браузер.
- **M** — полномочия общего ключа CPA: аудит удостоверяет ключ, а не человека.
- **Нет SSE**: обновления только polling.
- **Старые записи.** Журнал schema 2 не открывается (явная очистка
  `journal-maintain --action clear-legacy`); фрагмент без декодированных
  координат — 404 `snippet_unavailable`; backtest пропускает непроигрываемые
  записи с причиной.
- **Две ревизии.** `revision` в статусе и CAS — ревизия исходников; ревизия в
  записях журнала — ревизия политики (`policy_revision` в статусе). Строки не
  взаимозаменяемы.
- **Самопроверка регистрации** на стоковом CPA проверяет группы маршрутов, а не
  каждую регистрацию; полное подтверждение даёт только патч 0008.
- **Выгрузка `.so`** при активной работе запрещена: замена — через quiesce и
  drain.

## Проверки

В `console/`: `gofmt -l . && go vet ./... && go test ./...`. Контрактные тесты
(`contract_test.go`, `review_contract_test.go`) проверяют точную и уникальную
маршрутизацию, перенос query-параметров, наличие методов сервисов, fail-closed
заглушек, отсутствие credentials в generic JSON и CAS мутаций. Браузерные
проверки — [browser-tests.md](browser-tests.md).

Журнал: Store возвращает метаданные по умолчанию; сервис добавляет WithOriginals
только после проверки reveal. Replay журнала в PackPreview также требует reveal;
с одним read доступен diff каталога. Ошибка обслуживания журнала отражается в
HealthStatus: healthy=false и problems[].code=journal_maintenance_error.

### Версии скрытых источников

Без reveal поля `Version` в Catalog и Source пусты для правил с примерами;
в History скрыты `before_version` и `after_version` соответствующей стороны
изменения с примерами, а для исключений — обе версии. Для исторического
источника, недоступного для проверки, версия также скрыта. Версии открытых
правил и версии с reveal сохраняют прежний формат и проверки Save/Delete.

`Revision` исходников привязана к экземпляру: Manager включает в Bound 32
случайных байта из `ruleDir/.revision-salt`. Файл создаётся без перезаписи,
атомарно публикуется после записи и sync, имеет права 0600; при чтении
проверяются тип файла, права и длина, симлинки запрещены. Соль не отправляется
клиенту; Snapshot.Spec передаёт её копию в PolicySpec.RevisionSalt только для
хеширования ревизии политики движка. Поэтому пересборка известного
каталога с угаданным исключением в другом экземпляре не воспроизводит Revision.
Файл нужно сохранять вместе с каталогом правил для стабильных CAS-ревизий.

Если каталога нет или запись недоступна, используется случайная соль процесса;
один раз выводится предупреждение, что ревизии изменятся после перезапуска.
Проверка Check без записи читает существующую соль, а при её отсутствии использует
соль процесса, не создавая файлов. Существующий небезопасный или повреждённый
файл соли вызывает ошибку запуска. Удаление либо замена соли меняет ревизии,
но не версии правил; старые записи журнала и истории сохраняют свои ревизии.

Ревизии status.policy_revision и новых записей/находок журнала происходят от
политики с той же солью экземпляра. Это касается standalone-хоста и плагина.
Солёные ревизии политики имеют префикс s1-. Старые сохранённые записи не
переписываются: без ScopeReveal их несолёные revision и source_revision скрыты
в деталях, списках обменов/находок и каталоге удалённых правил. То же правило
действует для status.policy_revision. С reveal старые ревизии доступны; солёная
история доступна без reveal и после изменения правил. Ограничение для старых
записей исчезает по мере их удаления по TTL.
