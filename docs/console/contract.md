# Контракт консоли v1 (S3)

Статус: компилируемый контракт, **не работающая консоль**. Модуль
`github.com/andreeyka/llm-guard/console`, Go 1.26.0, только стандартная библиотека.
Все поставляемые тела функций возвращают `ErrNotImplemented = errors.New("not implemented")`,
нулевой результат и не имеют побочных эффектов. Авторизация ничего не разрешает.
Ни HTTP-сервер, ни SQLite, ни браузерный клиент здесь не реализованы.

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
Адаптер событий engine будет преобразовывать публичные события в `JournalEvent`.

Каждый верхнеуровневый запрос/ответ содержит `Meta{schema, instance_id}`.
Текущая версия — `SchemaV1=1`; нулевая и неизвестная версия отвергаются
с `unsupported_schema`. Вложенные value-типы наследуют версию содержащего DTO;
вложенные полноценные DTO обязаны иметь ту же schema/instance.
Instance берётся из конфигурации сервера, проверяется с запросом и principal;
пользователь не может переключиться на другой экземпляр подменой JSON.
Версия DTO не равна версии SQLite. Миграция БД S8 обязана сохранять историю
либо явно останавливать запуск; автоматическое удаление журнала запрещено.

Время — RFC3339Nano UTC, длительности имеют суффиксы seconds/ms/ns.
Счётчики до обрезки: int64; неизвестная величина — nil, а не 0.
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
- `JournalSink.Accept`: внутренний terminal-event ingest, не HTTP API.
  Очередь bounded; overflow возвращает ошибку и увеличивает dropped. Accepted
  означает принятие в очередь, Durable=true разрешён только после durable commit.
  Обычный журнал не задерживает mask loop; обязательный аудит требует отдельного
  согласованного durable режима, его нельзя вывести из nil error обычного sink.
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
`PrincipalFromContext` доступен сервисам. Эти функции сейчас тоже заглушки.
Principal из JSON запрещён. Ingest доверяет отдельному внутреннему wiring,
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
положительный TTL — временное, отрицательный — invalid; при expiry
восстанавливается configured action с записью в аудит.

Validate и Draft ничего не публикуют. Draft возвращает три независимых
результата Alone/Current/Candidate, shadowed/lost и diagnostics.
Примеры проверяются явно через Examples (новая операция), прежний draft
с sample сохраняет семантику проверки редактора. Неизвестные checks/registry
entries дают диагностику; чувствительность определяется YAML/реестрами,
не перечнем частных случаев в Go. RawMessage используется только для модели
правила/registry definition и транспортного envelope, не для скрытых внутренних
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

`Operation` — стабильный идентификатор вызова, `Routes` — Go manifest для
адаптеров (копировать перед фильтрацией), таблица ниже — соответствие текущему
`internal/inspector/server.go` и приложению A отчёта 05.
Итого 36 inspector registrations плюс POST/DELETE session. Дополнительно
выделены capabilities/validate/examples/audit и три ticket операции.
Все пять динамических параметров flow/rule/kind/revision/hit перенесены
в query. Query из таблицы дополняется прежними фильтрами, pagination,
reveal и параметрами preview; их типы определяет request DTO.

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
poll_interval_ms. L обычно монтирует base_path=/api/v1/; CPA выбирает свой
management/gateway prefix. JavaScript S13 строит URL из bootstrap base_path +
manifest relative path и URLSearchParams. Абсолютных /api/v1 в JS, произвольного
credential forwarding на другие origins и hardcoded favicon пути не должно быть.
Оба base path — same-origin абсолютные mount paths с завершающим "/",
без query/fragment, ".." или scheme. Отдельный origin портала S обслуживает
свой gateway на том же origin. Bootstrap не содержит secrets.

M и S: updates=poll, pagination и конечные JSON-ответы. Default polling 5 s,
экспоненциальная задержка на ошибки, пауза скрытой вкладки и отмена на logout.
CPA буферизует response; SSE через него запрещён. L может объявить SSE
отдельной capability позднее, parity v1 от него не зависит. `UITransport.Call`
сейчас только контракт/заглушка, браузерный adapter и UI делает S13.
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
не более 15 минут в этой версии; повторная аутентификация продлевает доступ.
Logout/restart/смена credential отзывает сессии.

**M / ManagementIdentity:** повторный ввод management key CPA; в UI и адаптере
только память, без localStorage/sessionStorage/IndexedDB, URL, cookies и файлов.
Обычный защищённый management route проверяет его при каждом вызове.
Login проверяет ключ через CPA; не создаёт независимый бессрочный console bypass.
Logout очищает memory key и отменяет запросы; вкладка reload требует новый вход.
Пользователь модели M — администратор CPA. Scopes портала могут уменьшить
видимый UI, но не уменьшают полномочия полного ключа вне портала.
Чтение MC cli-proxy-auth запрещено: это неподдерживаемый, несовместимый и
избыточно привилегированный путь из 05 V2.2.

Для L/S browser cookies проверяются Origin и CSRF token на mutations.
Bearer не снимает проверку допустимого Origin браузерных запросов. CORS без "*"
и с точным allowlist; no-store, no-referrer, CSP script-src 'self',
frame-ancestors allowlist (L обычно 'none'), X-Content-Type-Options nosniff.
Вход, reveal и изменение правил имеют rate/body limits. Generic JSON DTO
никогда не сериализует Credential/Bearer/Ticket.Token (`json:"-"`).
Специализированный wire encoder выдаёт эти поля только в предназначенном
для них защищённом ответе, decoder читает только bounded POST body;
логирование через fmt/структурный logger тоже запрещено для этих структур.

## S: протокол билета v1 — входной контракт S5

Это нормативная спецификация для реализации S5/S13, а не утверждение о
работающем SSO. Требуется **новый доверенный gateway CPA**, принимающий
limited session. Обычный management middleware требует полный key и
не может обслужить эти вызовы как есть. Публичный GET-only resource не шлюз.

1. Portal генерирует случайный nonce (32 random bytes, base64url без padding)
   в памяти и посылает MC сообщение
   `{type:"llmguard.console.ready", schema:1, instance_id, nonce}`.
   MC проверяет точный event.origin по allowlist и event.source===iframe.contentWindow.
   Portal проверяет event.source===parent и allowlisted MC origin.
   Никаких targetOrigin="*"; неизвестные сообщения/версии игнорируются.
2. MC со своим существующим management auth вызывает POST base_path+ticket:
   `{schema:1,instance_id,binding:{audience:"llm-guard-console",instance_id,
   origin,nonce},scopes:["read",...]}`.
   Origin — **origin портала**, не родителя и не произвольный ввод пользователя.
   Gateway выводит subject из проверенного CPA credential, проверяет настроенную
   пару MC/portal origins и instance, пересекает запрошенные scopes с grants
   субъекта и политикой экземпляра; расширение прав отвергается. Нужный read
   включается явно, пустой набор не выдаётся.
3. Gateway генерирует opaque 256-bit ticket и отдельный несекретный ID;
   ответ `{schema,instance_id,id,ticket,binding,expires_at}`.
   В серверном хранилище только hash токена и subject/grants/binding/expiry/status.
   TicketTTL=60 s с issued_at серверных часов, без grace; клиент не задаёт TTL.
   Это одноразовый билет, не JWT, проверяемый без state.
   MC передаёт ровно этот ответ через postMessage с
   `type:"llmguard.console.ticket"` и точным targetOrigin.
   Полный CPA key никогда не передаётся во frame.
4. Portal сверяет instance/audience/origin/nonce с ожидаемыми, затем POST
   base_path+ticket/exchange:
   `{schema,instance_id,ticket,binding:{audience,instance_id,origin,nonce}}`.
   Gateway сверяет фактический Origin заголовок с binding.origin, сохранённую
   audience/instance/nonce, hash, expiry, grants и отсутствие revocation.
   Неверная binding не поглощает билет. После полной проверки compare-and-consume
   атомарен: из двух одновременных запросов успешен ровно один.
   Создание сессии и поглощение билета — одна транзакция; сбой не даёт
   многократно выдать сессию. Потерянный успешный ответ требует нового билета.
5. Ответ exchange:
   `{schema,instance_id,principal,session:opaqueBearer,expires_at}`.
   Session — новый независимый 256-bit случайный bearer, хранится у portal
   только в памяти. На сервере hash и subject/scopes/instance/origin/expiry/
   revocation; SessionTTL=15 min от exchange, без скользящего продления.
   Каждый вызов идёт на session gateway с Authorization: Bearer, проверяет
   origin/instance/expiry/права. Management routes bearer этой сессии не принимают.
   Audience остаётся llm-guard-console; endpoints CPA settings недоступны.
6. DELETE session отзывает текущую сессию; POST ticket/revoke принимает
   ticket_id или session_id (ровно одно) для собственной identity.
   AllForSubject несовместим с этими полями и требует management authority.
   Scope по запросу нельзя расширить. Revocation применяется до следующей
   авторизации без кеша положительных решений; повторный revoke идемпотентен.
   MC logout через management-authorized AllForSubject отзывает все выданные
   этому management subject билеты/сессии (включая другие вкладки); disable plugin,
   restart gateway, смена grants/credential отзывают затронутые записи.
   In-flight операции получают cancellation; публикация mutation повторно
   проверяет revocation непосредственно перед commit.
   Expired/consumed/revoked записи не восстанавливаются после restart.

Nonce — привязка к конкретному handshake, не замена аутентификации issuer.
Tickets/sessions не попадают в query, fragment, URL, storage браузера, логи
или referrer. Ошибки обмена не раскрывают существование чужих ticket IDs.
Серверные хранилища bounded, expired entries удаляются, issue/exchange ограничены
по частоте. Состояние хранилища может быть memory-only: restart тогда отзывает
всё, а не делает старые билеты действительными.

**Что требуется от MC (S5):** компонент bridge ready/ticket с проверкой
origin/source, API ticket.issue через существующий authenticated client даже
при rememberPassword=false, nonce lifecycle на каждую навигацию, clear/revoke
при logout/смене instance, ограниченный allowlist portal origins.
Не извлекать ключ из localStorage и не добавлять его в iframe URL.

**Что требуется от CPA/gateway (S5):** отдельные exact POST issue/exchange/revoke
и session gateway для всех операций таблицы; management-auth authority только
на issue/admin revoke, limited-session verifier на остальных; атомарный
ticket store, session registry/revoke, instance identity, trusted grants,
Origin/CSRF/CORS/CSP настройки и lifecycle cleanup. Имена relative paths
выше общие, конкретный CPA mount prefix сообщает bootstrap.
S8 реализует сервисы, S13 — UITransport/вход и отрицательные browser-тесты.

Если MC и portal остаются на одном origin, где доступен полный CPA key,
сильной изоляции от компрометации iframe нет. Для обещания изоляции S нужны
отдельный portal origin и session gateway на нём плюс явный postMessage bridge.
Один shared origin допустим только как общая admin trust zone без такого обещания.

Обязательная интеграционная матрица S5/S13: expiry ровно на deadline,
double exchange (включая concurrency), неправильные audience/instance/origin/
nonce, соседний iframe, unknown schema, повышение scopes, чужой revoke,
logout/restart/credential rotation, rememberPassword=false, отдельный origin,
анонимный reveal/edit и использование session bearer на management API.

## Требования консоли к engine (для S2/S9)

Консоль не должна возвращаться к internal imports. Операции ниже можно выразить
вариантами Evaluate либо отдельными публичными методами; семантика обязательна.

| Операция/режим | Вход и результат, нужные S8 |
|---|---|
| Validate/Inspect | YAML candidate + именованные registries + pinned revision; typed diagnostics, canonical source/model, capture names даже при невалидном полном правиле; публичная schema/macros introspection |
| Sample | кандидат отдельно (Alone), текущий effective catalog (Current), кандидат вместо выбранного правила (Candidate); findings/observe/shadowed/lost с координатами и покрывающим правилом |
| Examples | положительные/отрицательные примеры, field selector, sample findings/ожидания; историческая revision и layout для составного snippet, projection raw/decoded offsets |
| Replay/Backtest | сравнение двух закреплённых policies по тем же protocol fields, endpoint/path/key/structure, что production; masked/observed, counts, deadline/partial; без публикации history |
| PrivateCopy | отдельный обход **всех** JSON members, включая не входящие в allowlist маскирования; bounded privacy copy, никогда не выдавать это за production coverage |

Policy неизменяема; revision/source сохраняются вместе. Изолированная компиляция
кандидата переиспользуется на весь backtest; полная компиляция на каждый запрос
или пример недопустима (08: около 294 ms). Отдельные budgets/deadlines, без
модификации production cache/history/Pairs; правила и registries — данные YAML.
Production coverage v0 — complete + counts + reason, не выдуманная per-field
полнота. PrivateCopy не повышает Coverage исходного запроса.

Нужны terminal события успешного, отказанного, ошибочного, отменённого и partial
обмена. Данные: schema, instance/request/attempt/event IDs; revision; timestamps,
direction/format/endpoint/status/reason/stage; full bytes/findings до truncation;
mask/observe/cache timings; Coverage/reason/observe_skipped; bounded captures
четырёх видов с completeness; offsets input/output/decoded, SSE frames/source
parts, provenance source flow, rule revision, replacement/fingerprint и
covered_by/observed/shadowed. Финальный wire и confirmed delivered bytes
добавляет host. Engine output без подтверждения не является доставкой.
Capture ограничивается до allocation, originals policy до очереди. В export
нет Pairs и StateSnapshot; durable restoration history W9 отдельно от журнала.

### Сверка 06 §3.4 / §5 и 08 §1

1. В 06 указан один общий Evaluate без EvaluationRequest детализации; 08
   справедливо требует 4–5 сценариев. Выше зафиксированы пять режимов.
   Одного DetectSample и production walker недостаточно для privateCopy и
   historical snippets. Это обязательство S2/S9, сервисные DTO S3 готовы.
2. Event 06 содержит findings/capture/coverage, но не перечисляет full
   counters, timings, immutable source, terminal outcome и подробные offsets.
   S3 требует их явно для паритета 05 §1 и 08 (ConfirmedThrough, четыре тела,
   partial/reason). Это уточнение, не требование журналировать каждый stream chunk.
3. Поля Delivery/Sequence в эскизе 06 не означают обязательные уровни доставки:
   итоговый 00 исключает delivery levels из engine v0. В S3 нет engine Delivery
   enum; stage и nullable ConfirmedThrough — диагностические сведения хоста.
   Неизвестное состояние отображается как неизвестное.
4. EncodedPairs/ConfigProvider.Watch из раннего эскиза 06 к консоли не переходят;
   итоговый план/08 выбирают typed state в engine, кодек W9 и control-only I/O.
5. S3 не реализует Evaluate, compile, store или privacy: это S8/S9 поверх S2.
   Отдельная ветка S2 в этой рабочей копии отсутствует; совместимость с её
   фактическими типами надо проверить при интеграции по этой таблице.

## Миграционная заметка и критерии передачи

Существующие пакеты не менялись. Это новая публичная major schema, без обещания
wire compatibility с inspector: динамические paths заменены query; Meta,
унифицированные errors, cursors, captures и вложенные offset spans новые.
Полные source/history теперь проходят reveal policy; действия требуют CAS;
authenticated subject отделён от label; auth обязателен на loopback.
В M/S заменяется SSE на polling. Читать MC storage нельзя.

S8 переносит реализацию и SQLite без сброса истории, строит adapters к engine
и host, обеспечивает CAS/audit/privacy/лимиты и паритет DTO. S13 переносит UI,
строит base-path transport и вход L/M/S. S5 реализует описанный bridge/gateway.
До этого все операции намеренно недоступны. Перед реализацией S8 стоит
утвердить serializer для чувствительных wire-полей и сопоставить engine event
с этой матрицей; добавление полного enterprise IAM не требуется.

Проверки S3: gofmt -l ., go vet ./..., go test ./... внутри console.
Contract tests проверяют exact/unique routing, перенос query-параметров,
существование service methods, число legacy маршрутов, fail-closed всех
заглушек, omission credentials в generic JSON и сохранность mutation CAS.
Они не подтверждают безопасность будущей реализации auth либо MC браузера.
