# Контракт консоли v1 (S3)

Статус после S8: контракт **реализован** в модуле
`github.com/andreeyka/llm-guard/console`, Go 1.26.0. Корневой пакет `console`
(DTO, manifest, вход) по-прежнему использует только стандартную библиотеку.
Реализация лежит в подпакетах: `inspector` (сервисы, `Call`, HTTP L),
`journal` (SQLite, `engine.EventSink`), `rulesmgr`, `rulehistory`, `alerts`,
`rulebundle`, `endpoints`, `evaluation`. Как устроена реализация и что ещё
осталось заглушкой, описано в разделе «Реализация S8» в конце документа.
`UnimplementedServices`, `ManagementIdentity`, `ScopedIdentity` и `UnimplementedTicketBroker`
остаются безопасными заглушками для M/S (S5, S13).

Основания: [план 10](../research/engine-extraction/10-execution-plan.md),
[05 §1, §3, приложение A и сверка v2](../research/engine-extraction/05-analyst-portal.md),
[06 §3.4 и §5](../research/engine-extraction/06-architect-design-v2.md),
[08 §1, строка Evaluate](../research/engine-extraction/08-review-engine.md),
[00, Портал](../research/engine-extraction/00-summary.md).
Задание уже выбирает общий сервисный слой и L/M/S; отдельные frontend-переписывание,
fleet и корпоративный IdP не добавляются.

## Границы и версия

Один пакет `console` экспортирует независимые DTO, сервисные интерфейсы, manifest
операций и вход. Это контракт для S5, S8 и S13, не копия внутренних типов:
импортов `llm-guard/internal/*`, зависимости на engine, CPA ABI или cgo нет.
Внутренний адаптер S8 принимает engine.Event напрямую; публичного ingest DTO нет.

Каждый верхнеуровневый запрос/ответ содержит `Meta{schema, instance_id}`.
Текущая версия — `SchemaV1=1`; нулевая и неизвестная версия отвергаются
с `unsupported_schema`. Вложенные value-типы наследуют версию содержащего DTO;
вложенные полноценные DTO обязаны иметь ту же schema/instance.
Instance берётся из конфигурации сервера, проверяется с запросом и principal;
пользователь не может переключиться на другой экземпляр подменой JSON.
Версия DTO не равна версии SQLite. Миграция БД S8 обязана сохранять историю
либо явно останавливать запуск; автоматическое удаление журнала запрещено.

Время — RFC3339Nano UTC, длительности имеют суффиксы seconds/ms/ns.
Счётчики до обрезки: int64; Coverage/Work и Shadowed.Count сохраняют uint64
движка. Nullable метрики неизвестного значения — nil, а не 0; переход uint64
в int64 проверяется на переполнение.
Диапазоны координат — полуоткрытые UTF-8 byte offsets; UI переводит их в свои
индексы. Cursor непрозрачен, связан с instance, фильтрами и порядком выборки.
PageQuery: default limit 50, максимальный 500; неверный/чужой cursor — invalid.
Нельзя считать truncated/partial результат полным. Версии и digest непрозрачны.

Ошибки на транспорте: `ErrorResponse{schema,instance_id,error:{code,message,field,rule,retryable}}`.
HTTP: invalid/unsupported_schema=400, unauthenticated=401, forbidden=403,
not_found=404, conflict=409, budget_exceeded=422, not_implemented=501,
unavailable=503. Отмена контекста прекращает работу; adapter отображает deadline
в 504. Внутренние ошибки, пути с секретами, ключи и stack trace клиенту не выдаются.
`ErrNotImplemented` всегда становится 501, никогда пустым успешным 200.

## Сервисы и владение

- `JournalReader`: статистика, flows/facets, детали, body/conversation, hits,
  неизменяемая версия исходника, snippet. Список flows не загружает тела.
  Flow возвращает capture metadata без Text; сами тела получает Body по kind
  и stage. При нескольких stages отсутствие stage выбирает legacy engine view,
  никогда не повышая его до provider_wire. Conversation принимает только
  original_request/sent_request; nil before — конец, 0 — начало; cursor и before
  одновременно запрещены. Parts сохраняют text/reasoning/tool/media структуру.
- Приём журнала — внутренний адаптер S8 engine.Event → store, не публичный
  JournalSink и не FlowDetail ingest. Очередь bounded, overflow виден в dropped;
  nil error обычного sink не обещает durable commit. AuditRequired требует
  отдельного synchronous durable acceptance с deadline.
- `RulesService`: эффективный каталог с историческими hit-сводками, именованные
  checks/boundaries/macros/structures и прочая схема редактора; source/version/
  base_yaml/patch, draft/validate/examples/backtest, actions/TTL, save/delete/reload,
  исключения, packs preview/apply/rollback, promote preview/commit, history/audit.
- `Analytics`, `Verdicts`: агрегаты, пути и примеры с privacy filtering,
  masked/observed/restored/lost/covered, keyed fingerprints, costs и разметка.
- `Health`, `Capabilities`, `Alerts`: состояние хоста, ревизии/версии,
  capture policy, dropped/queue lag/размер БД/TLS, ошибки reload, доступные
  операции и активные/разрешённые алерты. Webhook credentials остаются на сервере.

`UnimplementedServices` реализует все эти интерфейсы и `Sessions`.
Сервисы получают context с проверенным principal: middleware вызывает
`IdentityProvider.Authenticate`, `Authorize`, затем `WithPrincipal`;
`PrincipalFromContext` доступен сервисам. Обе функции реализованы в S8.
Principal из JSON запрещён. Внутренний ingest доверяет wiring,
а не browser identity. Обязательны серверная проверка прав и повторное
privacy filtering на выходе; capability-кнопки не являются авторизацией.

Хост владеет lifecycle listener, cancellation/drain, data_dir, единственным
SQLite writer и atomic publish правил. Остановка: прекратить новые операции,
отменить jobs, drain writer с deadline, закрыть listener/БД, отозвать сессии.
Для CPA обновление .so через restart до доказанной возможности hot replacement.

## Правила, вычисления и аудит

`Mutation.expected_revision` обязателен для каждой правки, включая actions,
exceptions, reload и verdict. Save/delete дополнительно проверяют
expected_version исходника; create=true требует отсутствия rule и пустой
expected_version. Устаревшая версия — conflict без частичной записи.
SetActions принимает непустой уникальный список IDs; одиночный legacy action
преобразуется в список длины 1. TTLSeconds=0 — постоянное изменение overlay,
TTL от 60 до 2592000 секунд включительно — временное, остальные — invalid; при expiry
восстанавливается configured action с записью в аудит.

Validate и Draft ничего не публикуют. Draft возвращает три независимых
результата Alone/Current/Candidate, shadowed/lost и diagnostics.
Примеры проверяются явно через Examples (новая операция), прежний draft
с sample сохраняет семантику проверки редактора. Неизвестные checks/registry
entries дают диагностику; чувствительность определяется YAML/реестрами,
не перечнем частных случаев в Go. RawMessage используется только для модели
правила и транспортного envelope, не для скрытых внутренних
указателей или произвольного исполняемого кода.

EvaluationLimits сервер уменьшает до собственных лимитов:
draft/examples — 5 s, sample 64 KiB; backtest — 20 s и не более 500 flows.
Нулевые лимиты означают серверные defaults, отрицательные — invalid.
Общий предел входного JSON 2 MiB; примеры и snippets до 4096 bytes каждый,
не более 50 примеров. Backtest запускается возле данных с отдельной квотой
параллельности и context deadline, без production history publish и без
полной компиляции каталога на каждый flow. Результат bounded, с counts,
skip reasons и partial. Доступны только полные сохранённые оригиналы:
отсутствующее, truncated или неподходящее тело пропускается с причиной.
Backtest требует read+edit+reveal. Долгая SSE-задача не является требованием:
v1 возвращает bounded синхронный ответ; host timeout должен покрывать лимит
либо сервер выбирает меньший лимит. Будущие async jobs требуют новой операции.

Pack preview доступен read-only. Apply/rollback требуют digest того preview,
expected_revision и повторной проверки входных bundles. Digest связан с
source, направлением apply/rollback, старой и новой ревизией и содержимым.
Promote preview выдаёт patch и digest; commit требует read+edit+promote,
тот же target/selection/digest и актуальную ревизию. Target — разрешённое имя
проектного файла, не путь/URL пользователя. Digest связывает также обе
изменяемые версии файлов (project и overlay). Проверка и публикация атомарны;
remote source и запрет filesystem writes отключают commit.

История содержит before/after source, версии, expiry и Audit. Audit.Subject
и Provider получены из аутентификации; ChangeNote.Label/Reason — произвольный
пользовательский текст. Общий CPA key удостоверяет credential администратора,
а не конкретного человека: нельзя записывать пользовательский label как
проверенную личность. Reveal и отказанные mutations тоже аудируются с outcome;
секретные тела и credentials в аудит не попадают. Исторический source, YAML
примеров и patch могут содержать чувствительные примеры: read-view должен
редактировать их либо отказывать без reveal; полный редактор такого исходника
доступен только с reveal. Нельзя сохранять отредактированную read-view как
полный исходник: сервер отвергает такую попытку без reveal.

## Privacy и захваты

По принятому решению capture defaults: originals=true, bodies=true,
128 KiB на тело. `CapturePolicy` описывает фактическую конфигурацию,
не даёт клиенту её расширять. Off означает не собирать и не копировать данные.
Limit применяется до allocation/очереди; full bytes/findings считаются отдельно.
По умолчанию не более 512 подробных hits, detail budget ограничен хостом.
UI не получает Pairs, StateSnapshot, ключи, bearer или mapping store.

`Capture.kind` различает original_request/sent_request/received_response/
client_response; `stage` различает engine_input, engine_output, provider_wire,
upstream_received, client_generated, client_delivered.
Фактический provider_wire может сообщить только host после всех translation/
mutations. Нельзя переименовать engine_output в «ушло провайдеру».
ConfirmedThrough неизвестен до подтверждения хоста; при обрыве хранится
подтверждённый prefix либо nil. Для wire-захвата можно хранить дополнительный
Capture того же kind с другим stage; UI выбирает явно, не по позиции массива.

read возвращает метаданные и разрешённые masked views; reveal отдельно
разрешает Original, чувствительные paths, raw captures, snippets и примеры.
Даже с reveal нельзя вернуть то, чего нет в storage или запрещает capture policy.
Flow/Body/Conversation/Hits/Analytics с reveal=true требуют дополнительный scope,
а при reveal=false фильтруются. SentRequest не считается гарантированно
несекретным только по названию; недостаточно отсканированный/частичный output
скрывается. Captures, responses, observed originals, source snippets и analytics
проходят один privacy policy. `OriginalsOmitted`, `BodiesOmitted`, completeness
и причины объясняют отсутствие данных. Текст показывается escaped, не HTML.

## Транспорт и все существующие маршруты

Целевая проверенная версия CPA — v8.1.8. Для M и management issuer/revoke S
обязательна negotiated **plugin ABI schema >= 6**: plugin объявляет поддерживаемую
версию и использует min(host, plugin). Это не console DTO SchemaV1=1.
При результате ниже 6 management routes консоли не регистрируются, Health
сообщает incompatible_plugin_schema; L остаётся доступным, S ticket login — нет.
Причина: старый host HTML-экранирует каждую строку JSON, повреждая YAML/regex/patch
и snippets, и перекодирует числа. Проверка S13 включает round-trip `&`, `<`, `>`
и int64, а не только успешный статус ответа.

Рекомендуемый prefix M и issuer S — `/v0/management/llm-guard/`, без конфликта
со штатными `/plugins/<id>` и quota. При старте проверяется регистрация всех
ожидаемых routes выбранной конфигурации; пропуск — Health problem route_conflict
и mount недоступен. Route.Surfaces ограничивает место регистрации: ticket.issue
только management, ticket.exchange только listener. Остальные routes фильтруются
по модели/возможностям: в S нет credential login, в L без S нет ticket endpoints.
Нельзя автоматически выставить весь manifest на обе поверхности.

`Operation` — стабильный идентификатор вызова, `Routes` — Go manifest для
адаптеров (копировать перед фильтрацией), таблица ниже — соответствие текущему
`internal/inspector/server.go` и приложению A отчёта 05.
Итого 36 inspector registrations плюс POST/DELETE session. Дополнительно
выделены capabilities/validate/examples/audit и три ticket операции.
Все пять динамических параметров flow/rule/kind/revision/hit перенесены
в query. Query в Go manifest перечисляет все GET-поля request DTO, включая schema и
instance_id; таблица ниже показывает только перенос прежних path-параметров.
Bool кодируется true/false (legacy findings=1 принимается как true); поле
FlowQuery.WithFindings имеет wire-name findings. Rules — повторяющийся query key,
порядок сохраняется. GET не имеет тела.

| Старый маршрут | Операция / сервис | Новый путь относительно base_path | Из path в query | Минимальные scopes |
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
| новый | `rules.examples` / `RulesService.Examples` | `POST rule-examples` | — | read,edit |
| новый | `rules.audit` / `RulesService.Audit` | `GET audit` | — | read |
| новый | `ticket.issue` / `TicketBroker.Issue` | `POST ticket` | — | см. протокол входа |
| новый | `ticket.exchange` / `TicketBroker.Exchange` | `POST ticket/exchange` | — | см. протокол входа |
| новый | `ticket.revoke` / `TicketBroker.Revoke` | `POST ticket/revoke` | — | read |

Scopes в manifest — необходимый минимум, не обход дополнительных проверок
reveal, ownership, read-only и gateway authority. Login и ticket.exchange
не требуют существующей сессии, но проверяют credential/одноразовый proof.
Ticket.issue требует CPA management authentication и разрешённое делегирование,
пустой RequiredScopes **не означает публичный доступ**. Ticket.revoke разрешён
собственной сессии или management authority в пределах правил протокола.
Поле Route.Authentication машинно фиксирует эту границу: session означает
проверенную текущую identity по модели L/M/S (в M — management key на каждый
запрос), credential — вход, management — issuer, ticket — одноразовый proof,
session_or_management — revoke; нулевое значение запрещает регистрацию.

`GET /api/` (fallback 404), `GET /` и static files не являются /api/v1
операциями; CA download остаётся host-specific. Каждый asset CPA регистрируется
отдельным exact GET path. Resource отдаёт только публичную login shell/assets,
данные и writes там запрещены. В read-only deployment write routes вообще
не регистрируются; отсутствие capability — 404, а отсутствие scope на
существующем route — 403. Session logout остаётся доступен.

`UITransportConfig` задаёт base_path, asset_base_path, model, updates и
poll_interval_ms. L обычно монтирует base_path=/api/v1/; M использует management prefix CPA, S — base_path listener. JavaScript S13 строит URL из bootstrap base_path +
manifest relative path и URLSearchParams. Абсолютных /api/v1 в JS, произвольного
credential forwarding на другие origins и hardcoded favicon пути не должно быть.
Оба base path — same-origin абсолютные mount paths с завершающим "/",
без query/fragment, ".." или scheme. Отдельный origin портала S обслуживает
API на своём listener, без gateway CPA. Bootstrap не содержит secrets.

L, M и S: updates=poll, pagination и конечные JSON-ответы. Default polling 5 s,
экспоненциальная задержка на transient ошибки, пауза скрытой вкладки и отмена на logout.
На 401 опрос останавливается, credential удаляется из памяти, показывается вход;
автоматически повторять тот же ключ нельзя из-за CPA IP-ban за неудачи.
CPA буферизует response; SSE через него запрещён. В v1 нет SSE capability. `UITransport.Call`
реализует `inspector.Services` (S8); браузерный adapter и UI на новом wire делает S13.
При wire encoding OperationRequest.Body является typed request DTO, а Query
содержит query-поля. Повторяющиеся/противоречивые идентификаторы и schema/instance
в query/body/header отвергаются, а не выбираются произвольно.
Результат не вкладывается второй раз в Meta: adapter декодирует/кодирует
конкретный response DTO; OperationResponse — in-process transport envelope.

## Вход L и M

`IdentityProvider` и `Principal` общие. Scopes независимы:
read — просмотр; reveal — дополнение к read; edit — дополнение к read;
promote — дополнение к read+edit. Неизвестные scopes, пустая identity,
неверная instance, expiry и revoked session означают отказ.
CapabilitySet — пересечение прав, установленного backend и deployment policy.

**L / LocalIdentity:** отдельный credential консоли, не proxy/project/CPA key.
Авторизация обязательна на loopback. POST session обменивает credential на
локальную сессию, DELETE отзывает. Хост задаёт grants для credential;
никакой подразумеваемой read/anonymous роли. TLS требуется вне loopback;
для cookie-сессии только HTTPS, Secure/HttpOnly/SameSite=Strict,
host-only и ограниченный path (или __Host cookie с Path=/).
На HTTP loopback допустим только bearer в памяти UI. Срок локальной сессии
настраивает host через SessionPolicy.LocalTTL: default 30 дней, zero означает
default, отрицательное значение — invalid. ScopedSessionTTL S остаётся 15 минут.
Смена credential отзывает локальные cookie. Перезапуск и обычный reconfigure
с прежним ключом сохраняют их срок. DELETE удаляет cookie браузера; серверный
список отозванных L-cookie пока не реализован (см. ограничение ниже).

**M / ManagementIdentity:** повторный ввод management key CPA; в UI и адаптере
только память, без localStorage/sessionStorage/IndexedDB, URL, cookies и файлов.
Обычный защищённый management route проверяет его при каждом вызове.
Login проверяет ключ через CPA; не создаёт независимый бессрочный console bypass.
Logout очищает memory key и отменяет запросы; вкладка reload требует новый вход.
Пользователь модели M — администратор CPA. Scopes портала могут уменьшить
видимый UI, но не уменьшают полномочия полного ключа вне портала.
Чтение MC cli-proxy-auth запрещено: это неподдерживаемый, несовместимый и
избыточно привилегированный путь из 05 V2.2.

M работает same-origin с CPA и bearer без cookies: CSRF cookie-модель там
не применяется. CORS принадлежит CPA (включая его ACAO=* и OPTIONS); плагин
не добавляет второй ACAO и не обещает собственный allowlist на этих маршрутах.
L/S сами задают CORS на listener: same-origin по умолчанию, точный allowlist
при необходимости. Только для cookie-пути L нужны Origin и CSRF token на mutations.
S bearer не использует cookies; Origin/source сверяется в ticket handshake.
Listener задаёт no-store/no-referrer, CSP script-src self, frame-ancestors
allowlist MC для S (L обычно none), X-Content-Type-Options nosniff.
Вход, reveal и изменение правил имеют rate/body limits. Generic JSON DTO
никогда не сериализует Credential/Bearer/Ticket.Token (`json:"-"`).
Отдельные LoginWire/TicketWire/TicketExchangeWire/SessionWire содержат эти поля
только для соответствующих защищённых auth endpoints, decoder читает bounded POST body;
логирование через fmt/структурный logger тоже запрещено для этих структур.

## S: listener L и билет MC

Модель S использует тот же listener, что L, на отдельном origin от MC/CPA.
CPA management endpoint только выпускает билет для MC; обмен, scoped API
и сессии обслуживаются listener. Отдельный gateway или патч CPA не нужны.
Прямой iframe требует frame-ancestors allowlist MC; возможна новая вкладка.
Полный протокол, wire DTO, renewal и обязанности S5: [session-s.md](session-s.md).

## Требования консоли к engine

Сверка выполнена с S2 e27c341: Document/EndpointID, Examples.Hit, полный
EditorResult, Replay.IncludeObserve, aggregated Shadowed и полные finding
counters уже есть. DTO приведены к этим формам, источники правил хранит control.
Подробная таблица соответствия и точный список недостающего:
[engine-boundary.md](engine-boundary.md).

Остаются field sample для свободного текста, keyed fingerprints без оригиналов,
phase timings, total bytes до truncation, attempt correlation, effective catalog
introspection и typed diagnostics. До расширения engine нельзя подменять sample
синтетическим документом, включать originals ради fingerprint или выдумывать
метрики. Отсутствующие данные явно недоступны; text evaluation — unavailable.

Поля layout нейтральны к host: RuleSource.Console означает runtime overlay,
Pack — логический bundle, Set — логическая группа, RulesFile — имя overlay
в control storage, MaskStyle — стиль маркеров engine. Они одинаковы для proxy
и CPA и не дают доступа к произвольным файлам. Replay capability сохраняется:
она показывает наличие полных retained bodies и разрешённого backtest, не SSE.

## Миграционная заметка и критерии передачи

Существующие пакеты не менялись. Это новая публичная major schema, без обещания
wire compatibility с inspector: динамические paths заменены query; Meta,
унифицированные errors, cursors, captures и вложенные offset spans новые.
Полные source/history теперь проходят reveal policy; действия требуют CAS;
authenticated subject отделён от label; auth обязателен на loopback.
В M/S заменяется SSE на polling. Читать MC storage нельзя.

S8 переносит реализацию и SQLite без сброса истории, строит adapters к engine
и host, обеспечивает CAS/audit/privacy/лимиты и паритет DTO. S13 переносит UI,
строит base-path transport и вход L/M/S. S5 реализует мост MC к listener и management issuer.
До этого все операции намеренно недоступны. Перед реализацией S8 стоит
использовать auth_wire.go только на auth endpoints и сопоставить engine event
с этой матрицей; добавление полного enterprise IAM не требуется.

Проверки S3: gofmt -l ., go vet ./..., go test ./... внутри console.
Contract tests проверяют exact/unique routing, перенос query-параметров,
существование service methods, число legacy маршрутов, fail-closed всех
заглушек, omission credentials в generic JSON и сохранность mutation CAS.
Они не подтверждают безопасность будущей реализации auth либо MC браузера.

## Реализация S8

**Где что.** `inspector.Services` реализует `JournalReader`, `RulesService`,
`Analytics`, `Verdicts`, `Health`, `Capabilities`, `Alerts` и `UITransport.Call`.
Сервисы и прежний HTTP L (`/api/v1`) собираются одними `inspector.Option`
и делят представления журнала, privacy-фильтры, управление правилами и оценку.
`Services.ContractHandler(base, Authenticator)` монтирует маршруты manifest
с `AuthSession` для поверхности listener под любым base path и отвечает
`ErrorResponse`. `inspector.BearerL(console.LocalIdentity)` — аутентификация L
по `Authorization: Bearer`. Прокси пока монтирует только прежний `/api/v1`:
новый wire подключает S13 вместе с UI.

**Авторизация.** Каждый вызов проверяет `schema`/`instance_id` (`console.CheckMeta`),
principal из контекста и scopes операции из `Routes`. Запрос с `reveal=true`
дополнительно требует scope `reveal`. Без reveal скрыты оригиналы, пути и
`source_parts` находок, путь обмена, тела с оригиналами (`omission_reason:
reveal_required`), примеры в исходниках правил и истории, значения и шаблоны
исключений, примеры аналитики. Начиная со schema 3 журнала все тела, включая
`sent_request`, требуют reveal: без него они не расшифровываются. Исторический
`journal.rule_version` тоже требует reveal (YAML может содержать примеры).
Сохранение поверх правила с примерами без reveal отвергается (`forbidden`).
Изменения исключений и предпросмотр promote требуют reveal: они содержат значения.

**Мутации.** `expected_revision` обязателен. Сравнение с ревизией выполняется
под замком rulesmgr (`rulesmgr.Audit.ExpectedRevision`, `ErrRevisionChanged`),
а не отдельной проверкой. Save и Delete дополнительно сверяют `expected_version`.
Для create версия должна быть пустой. TTL: 0 или 60…2592000 с.
`Audit.Actor` = `<model>:<subject>` из аутентификации, `ChangeNote.Label`
сохраняется как `[label]` в причине и не выдаётся за проверенную личность.

**Курсоры** непрозрачны и привязаны к instance и запросу (хэш фильтров).
Курсор другого списка или фильтра даёт `invalid`. Лимит: по умолчанию 50,
не больше 500; журнал отдаёт до 200 за раз и курсор продолжения.

**Оценка.** Draft, Validate, Examples, Backtest, HitSnippet и прогон пакетов
идут через публичный `engine.Evaluate` (`console/evaluation`), а политики
собираются через `engine.Compile` из `rulesmgr.Snapshot.Spec()`. Пока S9 не влит,
результат — `not_implemented` (501). Validate без движка проверяет правило
компиляцией каталога.

**Журнал.** Записи поступают только через `journal.Sink` (`engine.EventSink`).
Транспортные поля хост передаёт через `journal.WithExchange` в контексте Emit.
Ключ отпечатков — `journal.Fingerprinter` (`engine.Fingerprinter`). Журнал
с чужой схемой таблиц не удаляется: запуск останавливается с ошибкой.

**Не реализовано в S8:**
- `Sessions` и выпуск сессий L на новом wire: L по-прежнему входит cookie через
  прежний `/api/v1/session`;
- M, S и билеты — S5 и S13;
- `Templates` и `Layouts` схемы редактора пусты;
- операции не пишутся в аудит (фильтр `operation` в Audit отвергается), аудит
  отказанных мутаций и reveal не ведётся, `AuditID` в ответе не сохраняется в истории;
- метрики, которых нет в журнале (`RequestID`, `AttemptID`, фазы Timing,
  счётчики Coverage кроме Complete и ObserveSkipped), отдаются как nil или ноль
  с `complete=false`.

## Реализация S13 и миграция HTTP

Рабочие адаптеры L/M/S находятся в `console/portal`, общий Preact UI — в
`console/ui`. `portal.CPA` возвращает списки точных management/resource-маршрутов
и принимает principal, проверенный хостом. `portal.Listener` поддерживает TLS,
drain и rebind. При замене после таймаута drain хост вызывает ForceClose,
журналирует принудительное закрытие и поднимает новый listener. Старые
операции удерживают runtime до завершения; выгрузка .so при активной работе
по-прежнему запрещена. M использует polling через буферизующий ABI.
`portal.Broker` реализует `TicketBroker` и `IdentityProvider` для S.

Production `inspector.NewHandler` вызывает S3 Services через ContractHandler.
Прокси :9081 и CPA отдают одни и те же файлы UI. Динамические legacy URL
`/flows/{id}`, `/rules/{id}` и прежние JSON DTO больше не обслуживаются production
HTTP. Используйте точные маршруты манифеста и query-параметры, `schema=1`,
`instance_id`; для изменений обязательны revision/version CAS. Старые HTTP
обработчики оставлены только в `_test.go` для регрессионных проверок операций.
Acceptance-тесты прокси переведены на новый контракт.

M/S хранят credential только в памяти. UI L на HTTPS обменивает ключ на
30-дневную cookie; перезагрузка восстанавливает вход через GET session
(204 и X-CSRF-Token, только same-origin). На HTTP loopback остаётся bearer
в памяти. Общий пакет хостов — console/localauth. Ответ POST `/api/v1/session`
теперь содержит `X-CSRF-Token`. Мутации с cookie требуют этот заголовок,
привязанный HMAC к сессии, и same-origin проверку; запросы с собственным Bearer
не используют cookie/CSRF proof. CSRF-токен UI держит только в памяти.
Оригиналы раскрываются отдельным переключателем при наличии scope reveal.
Public shell и каждый ассет доступны без ключа; данные требуют аутентификации,
ответы имеют `no-store`. Root-типы `ManagementIdentity`/`ScopedIdentity` из S3
остаются fail-closed заглушками; подключать нужно `portal.CPA` и `portal.Broker`.

### Уточнения после рецензии S13

- CPA management_origin для self-check допускает HTTPS либо HTTP с literal
  loopback IP; DNS localhost не заменяет проверку адреса. Redirect запрещён,
  ключ не сохраняется. По одному probe на management и resource; это проверка
  групп, а не доказательство регистрации каждого маршрута. Полный отчёт каждого
  пути даёт только registration_result CPA. Сетевые ошибки/5xx/429 повторяются
  на следующем management-запросе с backoff 100 ms–30 s.
- Listener без TLS допускает только literal loopback bind. При listen требуется
  явный listener_url. На обычном reconfigure неизменные транспорт, TLS-материал,
  ключ и политика доступа сохраняют listener, broker и S-сессии. Сервисы
  переключаются на принятый runtime, текущие операции удерживают прежний.
- Rules manager поддерживает SetPublisher: ошибка применения политики
  возвращается до успеха HTTP, effective snapshot не меняется. Console edit,
  promote и pack installation откатывают собственные записи, не затирая
  конкурентного редактора. История неудачной публикации имеет outcome=failed
  и не сдвигает baseline. Ошибки отката также возвращаются вызывающему.
- Автоматический ключ прокси хранится в ca_dir/console.key (0600); stderr
  содержит ключ только при создании/смене производного ключа. Явное чтение
  этого файла — способ повторно показать ключ оператору. LLM_GUARD_ADMIN_KEY
  сохраняет приоритет и не выводится.
- S Origin binding ограничивает браузерные обращения; украденный bearer
  остаётся секретом доступа до отзыва/expiry, в том числе для HTTP-клиента без
  Origin. MC S5 отзывает предыдущий ticket_id после успешного renewal ACK и
  ticket_id текущей вкладки при уходе; all_for_subject не используется для
  обычного logout/navigation.
- Остаточное ограничение L: DELETE удаляет cookie клиента, но копия украденной
  подписанной cookie остаётся действительной до TTL/смены ключа. Для полного
  отзыва нужен сохраняемый серверный реестр; текущая правка не вводит его.


Журнал: Store возвращает метаданные по умолчанию; сервис добавляет WithOriginals
только после проверки reveal. Replay журнала в PackPreview также требует reveal;
с одним read доступен diff каталога. Ошибка обслуживания журнала отражается в
HealthStatus: healthy=false и problems[].code=journal_maintenance_error.
