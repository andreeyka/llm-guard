# S18 — шифрование оригиналов журнала

Ветка: `andreeyka/s18-journal-encryption`, база интеграционной ветки `d4fa48e`.
Интеграционная ветка влита в рабочую копию S10 fast-forward; создана новая ветка.
Работа выполнена без субагентов.

## Что сделано

- `console/journal`, schema 4 (кодек версии 3): AES-256-GCM с уникальным nonce на поле; AAD
  связывает домен, schema, ID обмена/версии, вид поля/ID находки и эпоху.
- В SQLite не попадают plaintext Original, Path находки, HTTP-path, четыре тела.
  YAML-версии также зашифрованы: в примерах могут быть реальные значения.
  Snippets строятся из зашифрованных источников, отдельного plaintext-кэша нет.
- Метаданные отделены от `secrets`, аналитика продолжает считать HMAC fingerprints
  без расшифровки оригиналов. Значения и пути аналитики расшифровываются только
  в reveal-ветке. ID, размеры, время, spans, статусы, маркеры остаются открытыми.
- Интерфейс `KeyProvider` с Current/Lookup и независимый файловый источник.
  Оба хоста выбирают эпоху через `journal.key_epoch`, default `1`; случайные
  ключи `journal.key_dir/journal-<epoch>.key` (вне journal.dir после рецензии) не связаны с историей, её индексами,
  marker HMAC и fingerprint salt. Создание атомарное, с fsync файла/каталога.
- Put пишет текущей эпохой в одной транзакции. Writer выполняет фоновый Rewrap
  ограниченными пачками и TTL-prune. При испорченном ciphertext здоровые ячейки
  продолжают ротироваться; cursor продвигается, ошибка не перезаписывает данные.
- `EpochReferences` включает поля и YAML-версии; ключ можно удалить после
  переключения всех писателей и нулевого числа ссылок. Привязка ID ключа к его
  материалу неизменна — обязанность провайдера. Сам FileKeys не заменяет файлы.
- Store по умолчанию не раскрывает оригиналы; после рецензии консоль явно
  передаёт WithOriginals только после проверки reveal. Без метки ни один ключ
  не запрашивается для Flow/Hits. Ошибки отсутствующего ключа и аутентификации
  отображаются как понятные unavailable. При подмене ID в JSON находки проверяется
  совпадение с настоящим ключом строки, а не выбор чужой ячейки по подложному ID.
- Прокси и CPA используют это хранилище без plaintext-режима; асинхронная запись
  и синхронный audit_required сохранены. При недоступном ключе аудит не коммитит.
- Добавлен `console/cmd/journal-maintain`: explicit clear-legacy, rewrap, epochs.
  Старая schema 2 отвергается, автоматического сброса/смешения форматов нет.

## Миграция и изменения поведения

В базе `d4fa48e` journal.Open уже отказывал на несовместимой схеме, а не сбрасывал
её молча. Это сохранено. Для schema 2 реализован разрешённый заданием вариант
**явной очистки**, не импорт: остановить оба хоста и запустить
`journal-maintain --action clear-legacy --confirm-delete-plaintext --dir ...`.
Команда очищает и verdicts/fingerprint salt; SQLite exclusive lock, secure_delete,
выход из WAL, VACUUM. Никаких автоматических plaintext backup рядом с новой БД.
Существующие сторонние backups/снапшоты команда не трогает; аппаратное стирание
SSD/CoW не обещается.

Все сохранённые тела теперь требуют reveal, включая SentRequest. Раньше проверка
privateCopy для показа SentRequest сама сначала читала потенциальный оригинал;
теперь без reveal чтение не расшифровывает никакое тело. Полные исторические
YAML-версии также требуют reveal; маршрут и контракт обновлены. Списки и метрики
с read сохранены. Право пользователя проверяет сервис консоли; прямой Store требует явный
WithOriginals для расшифровки, отсутствие метки означает только метаданные.

Правки за пределами console/journal необходимы для подключения ключей в обоих
хостах, авторизации до расшифровки, маршрута RuleVersion и интеграционных тестов.
Документация: `docs/console/journal.md`, `docs/configuration.md`, `MIGRATION.md`,
`docs/console/contract.md`.

Не реализован перенос прежних plaintext-оригиналов: выбран explicit clear.
Нет внешнего KMS-коннектора; интерфейс допускает его подключение хостом.
Отдельные административные БД (например rules-history.db), пользовательские
файлы правил и backups не относятся к журналу обменов и этой миграцией не меняются.

## Находка → решение → тест

| Находка | Решение | Проверка |
|---|---|---|
| Original и четыре тела открыты в SQLite | Секретные ячейки AES-GCM | TestEncryptedJournalOnDiskAndReveal: canary в DB/WAL/SHM отсутствует |
| URL/JSON-path и примеры YAML тоже могут содержать оригиналы | Path и версии шифруются | Тот же тест, reveal roundtrip |
| Сервис сначала читает оригиналы, потом скрывает | Metadata-only context после проверки прав | TestJournalDecryptOnlyAfterRevealAuthorization: ноль обращений к ключам без reveal |
| Без ключа нельзя подставлять пустое тело | ErrKeyUnavailable, mapped unavailable | Тест сервиса и TestMissingFileKeyNeverRegenerated |
| Ротация должна завершаться | Bounded Rewrap + ссылки по эпохам | TestRotationRestartAndRetirement; TestConcurrentJournalRotation (-race) |
| Чужая/обрезанная ciphertext | AAD привязан к ID, виду и эпохе | TestAuthenticationAndMaintenanceIsolation; TestAADBinding |
| Повреждение соседа блокирует обслуживание | Пропуск повреждённой ячейки с ошибкой, продолжение курсора | TestAuthenticationAndMaintenanceIsolation |
| Старый plaintext нельзя молча оставить | Refuse schema 2 + explicit clear | TestExplicitLegacyClear, byte canary после очистки |
| Audit при потере ключа | Ошибка до commit | TestAuditRejectsUnavailableKeyAndExpiryNeedsNoKey |
| Нужна проверка хостов, не только Store | Настоящие пути прокси и CPA | TestJournalSafeCapture; TestConsoleJournalRecordsExchanges (async/audit, originals, DB/WAL canary) |
| Нужны snippets после шифрования | Чтение только через reveal-сервис | Существующие snippet/compound-source tests inspector |

## Проверки и измерения

Окружение для всех Go-команд:

```sh
export GOCACHE=/home/user/llmguard-research/gocache-shared
export GOTMPDIR=/home/user/llmguard-research/gotmp-s10
export TMPDIR=/home/user/llmguard-research/gotmp-s10
```

Команды из корня с обычным go.work, каждая с `-p 1`:

```sh
go -C console vet -p 1 ./...
go -C console test -p 1 ./...
go -C console test -race -p 1 ./journal ./inspector
go build -p 1 ./...
go vet -p 1 ./...
go test -p 1 ./...
go -C plugins/cliproxy build -p 1 ./...
go -C plugins/cliproxy vet -p 1 ./...
go -C plugins/cliproxy test -p 1 ./...
go -C plugins/cliproxy test -race -p 1 ./internal/journal
```

Микробенчмарки:

```sh
go test -p 1 ./console/journal -run '^$' -bench 'Benchmark(Encrypt|Put)128KiB' -benchmem -count=3
go test -p 1 ./console/journal -run 'TestAuditRejects|TestAADBinding' -bench BenchmarkDurablePut128KiB -benchmem -count=3
```

Linux/amd64, Xeon Gold 6448H, Go 1.26.10:

| Операция на 128 KiB | Время | Память | Allocations |
|---|---:|---:|---:|
| AES-GCM + nonce + AAD | 82–88 мкс | 140810–140811 B/op | 10 |
| Put + SQLite transaction | 1.31–1.32 мс | ~287 KB/op | 179–180 |
| RecordDurable + synchronous FULL + prepare | 4.59–5.18 мс | ~418 KB/op | 181 |

KeyProvider в бенчмарках — in-memory; цена внешнего KMS и гарантии конкретного
носителя здесь не измерены. Долгая общая race-проверка inspector включает весь
существующий набор движка/песочницы, а не только шифрование.

Итоговый последовательный прогон всех десяти команд выше завершился с exit 0.
Console: inspector 25.405s, journal 0.631s, rulesmgr 31.466s; race journal 1.773s,
race inspector 164.318s. Корень: guard 47.598s, остальные пакеты PASS или cached;
плагин: guard 9.787s, history 2.045s, journal 1.231s; race journal 8.294s.
Build и vet — без ошибок. Первые локальные проверки выявили зависимость старых
тестов от показа SentRequest без reveal и отсутствие ненулевых capture-лимитов
в CPA fixture; обе проверки обновлены под заявленную политику, оригиналы в CPA
fixture действительно получаются обратно при reveal.

Дополнительно проверена production-сборка c-shared:

```sh
GOFLAGS='-p=1' plugins/cliproxy/scripts/build.sh /home/user/llmguard-research/s18-journal-encryption/llm-guard.so
```

Exit 0: `exports [cliproxy_plugin_init], sqlite3_* exported: 0`.
Артефакт лежит вне репозитория; отдельный запуск бинарника CPA с этой .so в S18
не проводился. Интеграционные тесты вызывают настоящие plugin ABI handlers
регистрации/маскирования/выполнения/завершения и читают зашифрованный журнал.

```sh
rg --files console cmd internal plugins/cliproxy -g '*.go' -0 | xargs -0 gofmt -l
git diff --check
```

Обе команды: exit 0, пустой вывод. Открытых блокеров нет; при интеграции нужно
учесть явную очистку schema 2 и изменение reveal-доступа к телам и версиям правил.


## Доработка по рецензии S18 (I1, I2, M1, M2, temp_store)

Интеграционная ветка перед доработкой влита fast-forward до фактического
`317a8de` (включает указанный координатором `e0c052e` и S17).
Рецензия уже пришла с интеграцией:
`docs/research/engine-extraction/impl/S18-review-claude.md`.

I1: оба хоста поддерживают journal.key_dir. У прокси default —
`<родитель ca_dir>/.llm-guard-keys/journal`, у CPA — `data_dir/keys/journal`;
generic Open использует соседний `<journal.dir>-keys`. Проверяется реальный
путь с symlinks и ещё не существующими компонентами, права каталога 0700 и
файлов 0600. Вложенный key_dir запрещён, как и непустой старый journal.dir/keys:
оператор должен перенести весь каталог, включая возможные скрытые временные
key-файлы. Ciphertext при переносе не меняется. В документации указано раздельное
хранение backups БД и ключей; копия всего родителя/data_dir всё ещё может
объединить их, поэтому нужны отдельные backup jobs и права доступа.

I2: default Store — только метаданные, RuleVersion без метки возвращает
ErrRevealRequired. WithOriginals добавляется сервисом после проверки reveal.
Обновлены Flow, Hits, аналитика, snippets, backtest, исторические версии,
каталог и тестовые доверенные читатели обоих хостов. Найден дополнительный
путь: PackPreview раньше делал replay при одном read; теперь без reveal он
показывает diff каталога и метаданные, но не запускает replay оригиналов.

M1: потолок случайных nonce — 2³² на ключ; код ограничивает каждую эпоху
**2²⁴ попытками**. Таблицы epoch_usage/epoch_heads хранят неуменьшаемый расход
и текущего преемника настроенной базы. Бюджет резервируется и fsync-коммитится
до любого seal, не возвращается при rollback/TTL и учитывает Rewrap. Резервации
сериализованы между goroutines и разными Open/процессами; FileKeys автоматически
создаёт независимые auto-эпохи. Провайдер без NewEpoch должен сменить Current,
иначе запись fail-closed с ErrRotationRequired. Старую schema 3 без достоверного
счётчика и прежний key-файл при создании новой БД нельзя «обнулить»: следующая
запись/rewrap сначала ротирует. API ActiveEpoch и CLI active_epoch показывают
фактический ключ; CLI также возвращает references. Старые ключи удаляют только
после остановки всех писателей, завершения их резерваций, нулевых ссылок и
проверки, что ключ не active. Независимые форки БД и rollback её счётчиков при
живых писателях запрещены; после восстановления backup нужна новая базовая эпоха.

M2: Rewrap сразу пишет безопасный код ошибки через slog, Store.MaintenanceError
отдаёт его до Close. Код проброшен в legacy status, console health
(healthy=false, problems[].code=journal_maintenance_error) и native CPA status
(journal.maintenance_error). Повтор того же кода не спамит лог; успешный полный
проход снимает ошибку. Сырые ошибки источника ключей в лог/status не попадают.

Временные файлы: отдельный SQLite driver ConnectHook выставляет temp_store=MEMORY
и synchronous=FULL на **каждом** соединении, включая замену после ошибки/отмены
и clear-legacy. Шифрование не обещает защиты от swap или дампов памяти процесса.

| Находка | Решение | Тест |
|---|---|---|
| I1: ключи внутри backup каталога журнала | key_dir вне journal.dir; symlink-aware проверка; default рядом с ключами хоста | TestKeysMustBeOutsideJournal; TestJournalKeyDirectory (proxy); TestJournalKeyDirectoryConfiguration (CPA) |
| I1: миграция уже созданных ключей | Отказ на legacy keys, перенос каталога без регенерации | TestMoveExistingKeysWithoutRegeneration |
| I2: расшифровка по умолчанию | Явный WithOriginals; default Flow/Hits/Flows/RuleVersion/analytics без оригиналов | TestDefaultReadsAreFailClosed; TestJournalDecryptOnlyAfterRevealAuthorization |
| I2: replay PackPreview с одним read | Без reveal только catalog diff, replay отключён | TestServicesPackPreviewParity: read и read+reveal |
| M1: неограниченное число random nonces | Durable резерв до seal; автоматическая смена до 2²⁴ | TestAutomaticNonceBudgetAndRestart; TestConcurrentBudgetReservationsAcrossStores |
| M1: rollback/restart возвращает бюджет | Счётчик не откатывается с записью; новая БД не обнуляет старый ключ | TestAutomaticNonceBudgetAndRestart; TestExistingKeyNotRebudgetedForNewDatabase |
| M1: старые эпохи без счётчика и внешний провайдер | Unknown lifetime требует свежую эпоху; без rotator отказ до исчерпания | TestLegacySchema3ForcesFreshEpoch; TestExternalProviderExhaustionFailsClosed |
| M2: ошибка видна только при Close | Немедленный slog + Store/console/CPA status | TestMaintenanceErrorLoggedImmediately; TestJournalMaintenanceInHealthStatus; TestJournalMaintenanceStatus |
| temp_store вне каталога | ConnectHook с MEMORY для новых/заменённых соединений | TestTemporaryStorageOnReplacementConnections; TestAutomaticNonceBudgetAndRestart |

Документация обновлена в journal.md, configuration.md и MIGRATION.md.
Меняется Go read API и JSON CLI epochs (active_epoch + references); wire reveal
для уже разрешённых клиентов сохранён, кроме запрета replay PackPreview без
reveal. Старая schema 3 автоматически обновляется до schema 4 с таблицами бюджета,
без plaintext-миграции или сброса оригиналов; кодек и AAD остаются версии 3.
Старые бинарники отвергают schema 4 и не обходят счётчики nonce. Schema 2 по-прежнему требует explicit clear.

### Цена долговечного nonce-бюджета

Повторный benchmark с теми же командами (один прогон, общий стенд):
AES-GCM на 128 KiB — 119 мкс, Put — 7.00 мс (292 KB/op, 291 alloc),
RecordDurable — 7.30 мс (423 KB/op, 287 alloc). Счётчик добавил отдельный
FULL commit перед записью; прежние числа выше относятся к первой реализации
без этого счётчика. Асинхронная очередь остаётся вне пути запроса, но её
пропускная способность зависит от стоимости fsync. Не заявляется одинаковая
задержка на другом носителе или при иной нагрузке.

### Проверки после рецензии

Команды из корня рабочей копии, после всех изменений schema 4:

```sh
export GOCACHE=/home/user/llmguard-research/gocache-shared
export GOTMPDIR=/home/user/llmguard-research/gotmp-s10
export TMPDIR=/home/user/llmguard-research/gotmp-s10
(cd console && go vet -p 1 ./... && go test -p 1 ./... && go test -p 1 -race ./journal ./inspector)
go build -p 1 ./...
go vet -p 1 ./...
go test -p 1 ./...
(cd plugins/cliproxy && go build -p 1 ./... && go vet -p 1 ./... && go test -p 1 ./... && go test -p 1 -race ./internal/journal)
gofmt -l console cmd internal plugins/cliproxy
git diff --check
```

Результат: все команды завершились с кодом 0; gofmt и diff --check без вывода.
Console inspector — 23.301 s, journal race — 3.618 s, inspector race —
158.449 s; root cmd — 4.428 s, guard — 37.916 s; CPA guard — 9.043 s,
journal — 1.316 s, journal race — 7.999 s (остальные пакеты ok/cached либо
без тестов). Блокирующих открытых вопросов нет; интеграция и операционный
перенос существующих ключей остаются за координатором и владельцем хоста.

## Согласование с S19 перед слиянием

Влита интеграционная ветка на `5b3de82`. Шесть конфликтов разрешены по смыслу:
в status обоих хостов сохранены PolicyRevision и JournalMaintenanceError;
legacy HTTP-определения остаются только в тестах с явным WithOriginals;
актуальный контракт S19 дополнен ограничением reveal для PackPreview и
fail-closed Store; MIGRATION сохраняет раздел 6 и обновлён до schema 4.
Production-профиль явно задаёт `/var/lib/llm-guard/keys/journal` вне каталога
журнала и требует раздельных резервных копий ключей и данных.

Проверки (те же GOCACHE/GOTMPDIR/TMPDIR, что выше):

```sh
for module in engine console plugins/cliproxy .; do
  (cd "$module" && go build -p 1 ./... && go vet -p 1 ./... && go test -p 1 ./...)
done
go vet -p 1 -tags "acceptance loadtest" ./test/acceptance/
go test -p 1 -tags acceptance ./test/acceptance/
gofmt -l cmd console engine internal plugins/cliproxy
git diff --check
# После merge-коммита, внешний потребитель из HEAD:
GOFLAGS=-p=1 scripts/check-engine-module.sh
```

Build/vet/test всех четырёх модулей — код 0; acceptance — ok (5.430 s),
vet с acceptance/loadtest — чисто; gofmt и diff --check без вывода.
check-engine-module.sh запущен после merge-коммита: код 0, 223 пакета без
запрещённых зависимостей, внешний потребитель masked with 310 rules и declared
3 typed rules in Go; импорт engine/internal ожидаемо запрещён.
