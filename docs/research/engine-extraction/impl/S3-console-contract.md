# S3 — контракт консоли

Дата: 2026-11-30. Ветка: `andreeyka/s3-console-contract`.

Первоначальная сдача ниже описывает e74a044. Её решения о публичном sink,
gateway S и сроке L **заменены** разделом «Исправления по рецензии» в конце.

## Сделано

- Создан отдельный модуль `github.com/andreeyka/llm-guard/console`, Go 1.26.0
  как в корне; внешних зависимостей нет.
- Добавлены JournalReader/JournalSink, RulesService, Analytics/Verdicts,
  Health/Capabilities/Alerts и независимые DTO schema v1. Доступны полные
  исходники/patch/base source, registry schema, draft/validate/examples/backtest,
  actions/TTL, exceptions, packs, promote и history/audit.
- Добавлены manifest 45 операций, UITransport и bootstrap-конфигурация.
  Все 36 нынешних маршрутов inspector и POST/DELETE session сопоставлены
  точным маршрутам; flow/rule/kind/revision/hit перенесены в query.
- Зафиксированы CAS/revision/digest, серверный actor отдельно от пользовательской
  подписи, privacy/reveal, полнота захватов, counters/timings/provenance,
  state/health, bounded sink и distinction accepted/durable.
- Добавлены IdentityProvider, безопасные адаптеры L/M/S, Sessions, TicketBroker.
  Все реализации, включая context helpers и transport, возвращают
  `ErrNotImplemented` с текстом `not implemented`, без panic и побочных эффектов.
- В [contract.md](../../../console/contract.md) записаны протокол S
  (60 s билет, 15 min session, одноразовость, audience/instance/origin/nonce,
  отзыв), обязанности MC/CPA для S5, transport/polling для S13, требования
  Evaluate/events и расхождения с 06 §3.4 и 08 §1.
- Добавлены четыре contract-теста: exact routes/service bindings/права выдачи
  билета, fail-closed всех заглушек, отсутствие credentials в generic JSON,
  сохранность wire schema/CAS и обязательных чувствительных scopes.

Изменены только `console/`, `docs/console/` и этот явно запрошенный отчёт.
`internal/inspector`, root go.mod и остальные нынешние пакеты не менялись.

## Что не сделано — по границе потока

Не реализованы HTTP, SQLite, actual auth/crypto/ticket storage, браузерный UI,
MC/CPA gateway и engine Evaluate. Это контракт-заглушка для реализации S5,
S8, S9 и S13. Отдельная ветка S2 недоступна в данной рабочей копии: выполнена
сверка требований с документами 06/08, не проверка фактических типов S2.
Других исполнителей не запускал; независимую рецензию организует координатор.

## Проверки

Выполнены из корня рабочей копии с переходом в модуль:

```sh
cd console
gofmt -l .
go vet ./...
go test ./...
```

Результаты финального запуска:

```text
gofmt -l .: пустой вывод, exit 0
go vet ./...: пустой вывод, exit 0
go test ./...:
ok  github.com/andreeyka/llm-guard/console  0.004s
```

Дополнительно программно сравнены множества регистраций исходного
`internal/inspector/server.go` плюс session и LegacyPath в manifest:
`Legacy API parity: 38/38; no missing or extra routes`.
Проверено совпадение Go-версии с корнем: `Go version parity: 1.26.0`;
импорты внутренних пакетов отсутствуют: `Internal imports: none`.
Root-модуль не менялся, его тесты не запускались. GOCACHE переопределять
не потребовалось. Тесты подтверждают контракт и безопасные заглушки,
не безопасность будущей реализации или browser-интеграции.

## Ломающие изменения

Текущая работа не переключает действующий прокси на новый API. При переносе S8/S13:

- Новая wire schema: Meta/schema/instance, errors, cursors, captures, offset spans;
  динамические paths заменены query. Совместимость с прежним JS не обещается.
- Loopback больше не является основанием обходить авторизацию L.
- Отдельный reveal контролирует originals/snippets/чувствительные поля source,
  history и analytics; backtest требует read+edit+reveal.
- Все mutations требуют expected_revision; save/delete также expected_version,
  pack/promote commit — preview digest. Отсутствие precondition не означает force.
- Подпись пользователя больше не удостоверяет actor.
- M использует memory-only management key; чтение storage MC запрещено.
  M/S работают через polling; session S принимается отдельным gateway.
- Миграции SQLite не должны молча удалять журнал.

Подробная миграционная заметка находится в конце `docs/console/contract.md`.

## Открытые интеграционные вопросы

1. S2/S9 должны сопоставить пять требуемых режимов Evaluate с фактическим API:
   validate/inspect, Alone/Current/Candidate, examples/snippets, replay/backtest,
   privateCopy всех JSON members. Одного production walker недостаточно.
2. Host должен сообщать final provider wire и подтверждённую доставку; пока
   это неизвестно, UI показывает engine stage и nullable confirmation.
3. S5 выбирает конкретный CPA mount prefix и реализует gateway; сильная изоляция
   S требует отдельного portal origin. Shared origin с доступным admin key
   остаётся общей admin trust zone. MC logout в v1 отзывает все sessions этого
   management subject, включая другие вкладки; это сознательное ограничение
   без введения несуществующей персональной CPA identity.
4. Secret-поля Go DTO исключены из generic JSON. S5/S8 реализуют специальное
   wire кодирование ticket/session/login строго по протоколу и без логирования
   структур с credentials. Это не готовая криптографическая защита памяти.

Блокеров для сдачи S3 нет; незавершённые реализации относятся к следующим потокам.

## Исправления по рецензии (актуальное решение)

Рецензия [S3-review-claude.md](S3-review-claude.md) включена без изменения текста.
Решения координатора выполнены: **S = listener L + билет MC**, без дополнительного
gateway/патча CPA; M живёт на management routes. Сверка выполнена с настоящим
HEAD `e27c341` в `/home/user/orca/workspaces/llm-guard/s2-engine-contract`,
интегрированным координатором через `f383502`. Чужие рабочие копии не менялись.

| Находка | Решение | Место |
|---|---|---|
| Блокер: scoped gateway невозможен на штатных CPA routes | Issue — management, exchange/API S — общий listener L/S; прямой iframe или новая вкладка | console/transport.go: Route.Surfaces; docs/console/session-s.md |
| Блокер: свободный sample не выражается Document | Добавлены endpoint/path/key и альтернативный Document; запрет synthetic JSON, text input временно unavailable до расширения engine | console/rules.go: DraftRequest/Example; docs/console/engine-boundary.md |
| Keyed fingerprints без originals | Зафиксирован пробел S2; оригиналы ради fingerprint не включать | journal.go: Hit.Fingerprint; engine-boundary.md |
| События не совпадают с engine | Coverage/WorkCounters, nullable spans, SourceRevision, aggregated Shadowed/count/truncated согласованы; sources из control; timings/bytes/attempt переданы архитектору | console/journal.go; engine-boundary.md |
| Реестры, catalog, diagnostics | Name/Description/Pattern/Examples и все registry lists S2; typed diagnostics и introspection остаются явными пробелами | console/rules.go: RegistryEntry/RegistrySchema/Validation |
| ABI schema < 6 портит JSON | MinCPAPluginSchema=6 отдельно от DTO SchemaV1; negotiated minimum, отказ регистрации и health problem; целевая CPA v8.1.8 | console/transport.go; contract.md, транспорт |
| CORS CPA нельзя переопределить | M same-origin, host CORS и bearer без cookies; listener L/S владеет своей политикой | contract.md, вход L/M; session-s.md |
| L 15 min — регресс; S renewal отсутствовал | L configurable, default 30 дней; S 15 min с новым nonce/ticket за 60 s до expiry | console/identity.go: SessionPolicy; session-s.md |
| Публичный JournalSink дублирует engine.EventSink | Удалены JournalSink/JournalEvent/Acceptance и Accept stub; S8 принимает engine.Event внутренним адаптером | console/journal.go, unimplemented.go |
| Revoke выбирает subject из запроса | AllForSubject bool, subject/instance только из authenticated principal; произвольный AllInstances не добавлен | console/identity.go; session-s.md |
| Problem теряет File/Detail | Поля возвращены | console/contract.go |
| Нет верхнего предела TTL actions | 0 либо 60..2592000 s включительно | console/rules.go: Min/MaxActionTTLSeconds; contract.md |
| Query manifest неполон | Все GET DTO fields, metadata и фильтры; findings wire-name, repeated rules; regression test через reflection | console/transport.go, review_contract_test.go |
| Secrets json:- легко забыть при обмене | Отдельные LoginWire/TicketWire/TicketExchangeWire/SessionWire, round-trip test | console/auth_wire.go, review_contract_test.go |
| Polling с неверным ключом вызывает IP ban | 401 прекращает polling, ключ не повторяется, показывается login | contract.md, transport; session-s.md |
| Конфликт base path с CPA plugin routes | Prefix /v0/management/llm-guard/, проверка полного mount при старте | console/transport.go; contract.md |
| Избыточные SSE/capabilities и layout-specific поля | SSE/Streaming удалены, S вынесен; Replay сохранён как availability backtest, смысл layout-полей нейтрален к host | observability.go, transport.go; contract.md; session-s.md |

Предложение убрать Replay полностью отклонено: UI должен различать отсутствие
полных retained bodies и работоспособный backtest, это не streaming capability.
AllInstances не добавлен: контракт обслуживает один настроенный instance и
не вводит fleet/admin cross-instance полномочий. Ручной context-aware Secret
serializer не добавлен: выбран прямо предложенный вариант отдельных wire DTO.

### Что теперь требуется от патча MC (S5)

1. Настраиваемый allowlisted URL listener и instance; прямой iframe с этим
   origin либо управляемая вкладка, без CPA resource URL resolver/вложенного iframe.
2. Ready/ticket bridge с точными event.origin, event.source и targetOrigin,
   nonce на навигацию/renewal, lifecycle window handle.
3. Выпуск ticket через existing authenticated CPA client, включая
   rememberPassword=false; полный key никогда не передаётся portal.
4. Тихий перевыпуск до expiry, остановка при 401/logout, management revoke
   server-derived subject при logout/смене instance; видимая ошибка bridge.
5. Проверки отдельного origin, frame-ancestors, replay/expiry/ownership/renewal.
   CPA-патч для S не нужен; listener/issuer используют общее состояние плагина.

### Передать архитектору: требование → зачем консоли → где в console/

| Требование | Зачем консоли | Где в console/ |
|---|---|---|
| FieldSample с EndpointID/Path/Key и selector-only legacy режимом | Свободный sample и текстовые examples без подмены scope | rules.go: DraftRequest.Sample/Endpoint/Path/Key, Example.Text/Endpoint/Path/Key |
| Keyed fingerprint до удаления Original, например host-owned Fingerprinter hook | distinct values и verdicts при store_originals=false | journal.go: Hit.Fingerprint; observability.go: ValueCount/Verdict |
| Processing/mask/observe/cache timings и cache-hit | Latency/cost, разделение фаз | journal.go: Timing/RequestSizeStats |
| Total bytes каждой capture stage до truncation | Размеры и полнота захвата | journal.go: Capture.TotalBytes, FlowSummary.RequestBodyBytes |
| Attempt correlation в event | Разделять retries одного HostRequestID | journal.go: FlowSummary.AttemptID |
| Effective Policy catalog introspection либо явно закреплённая responsibility control | Каталог UI совпадает с compiled action/scope/tags/source/revision | rules.go: RulesService.Catalog/Source, Catalog/Rule/RuleSource |
| Typed diagnostics Code/Field/Rule/File/Detail/Message | Подсветка редактора и точные ошибки без разбора строки | contract.go: Problem; rules.go: Validation.Problems |

В e27c341 всё это отсутствует в требуемой форме: Document-only inputs,
нет Fingerprint/timings/TotalBytes/AttemptID, Policy экспортирует только Revision,
EditorResult.Diagnostics — []string. Не являются пробелами: Examples.Hit/snippet,
полный editor registry, Replay.IncludeObserve, Shadowed и полные finding counters.
Immutable sources хранит control; EventID присваивает writer — расширение engine
для них не требуется. Подробное поле-в-поле соответствие: docs/console/engine-boundary.md.

### Проверки исправлений

По служебной инструкции координатора кеш и временные файлы Go вынесены на диск:

```sh
mkdir -p /home/user/llmguard-research/gocache-s3 /home/user/llmguard-research/gotmp-s3
cd console
export GOCACHE=/home/user/llmguard-research/gocache-s3
export GOTMPDIR=/home/user/llmguard-research/gotmp-s3
gofmt -l .
go vet ./...
go test ./...
```

Результаты: gofmt -l . — пустой вывод, exit 0; go vet ./... — пустой вывод,
exit 0; go test ./... — ok github.com/andreeyka/llm-guard/console 0.014s, exit 0.
Добавлены GET-query/DTO и ticket surfaces/wire regression tests; прежние проверки
38 маршрутов, безопасных заглушек и CAS также прошли. git diff --check — чисто.
ABI schema 6 и глобальный ACAO=* дополнительно подтверждены исходниками CPA
в общем снимке; browser/runtime сценарии остаются S5/S13, не запускались.

Ломающие поправки к первоначальному S3: удалён публичный ingest; изменены
Coverage, Shadowed, RegistryEntry/RegistrySchema, nullable Hit spans/CacheHit,
RevokeRequest.AllForSubject и OperationRequest.Query (multivalue); wire-name
with_findings заменён на findings. Это ещё не подключённый контракт, действующий
прокси не затронут. Все production-функции по-прежнему возвращают not implemented.
