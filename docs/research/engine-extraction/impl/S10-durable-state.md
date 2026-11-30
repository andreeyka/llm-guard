# S10: постоянная история

**Актуальное состояние — схема v2, исправления по рецензии описаны в последнем
разделе «Исправления после Claude review».** Предыдущие разделы фиксируют
первоначальную реализацию коммита 169a9a0 и её проверки, а не текущую схему.

## План реализации

Основание: задание W9, `10-execution-plan.md`, контракт `engine/state.go`.
Координатор одобрил SQLite/mattn, AES-256-GCM и локальный интерфейс
`StorageKeyProvider.Current/Lookup` (сообщение `msg_6582b3bdbffc`).

1. Общий табличный набор контрактных тестов: изоляция, detached copies,
   put-if-absent-or-identical, chain TTL, Renew и истёкший предок.
2. `console/store`: SQLite-транзакции, явный бинарный кодек версии 1,
   AES-256-GCM с AAD scope/chain/response/schema/epoch; ключи предоставляет хост.
3. Проверки перезапуска отдельного процесса, конкуренции нескольких соединений,
   ротации и отзыва ключей, повреждений, размеров, отмены контекста.
4. Бенчмарки 1000/10000 пар, c-shared smoke build, gofmt/vet/test/race.
5. `docs/console/state.md`: схема, интеграция, настройки, ограничения и ротация.

Согласованное закрепление: Load возвращает независимую копию для Exchange.
Prune вправе удалить истёкшую строку; копия у активного обмена сохраняется.
Renew после expiry восстанавливает только исходный снимок предка. Lease API
не добавляется, engine не меняется.

Особое внимание: повторы не продлевают TTL; AEAD проверяет адрес строки;
лимиты проверяются до больших аллокаций; SQL ошибки не раскрывают секреты;
старый ключ нужен до expiry всех ссылающихся цепочек, включая sliding renewal.

## Результат

Реализовано в `console/store/`:

- `Store` реализует публичный `engine.StateStore`; Open, Close, Run, Prune.
- SQLite/mattn v1.14.32, WAL + synchronous FULL + foreign keys, immediate
  transactions. Операции безопасны между goroutines и несколькими Store/процессами.
- Явный binary codec v1 сохраняет Original, aliases/groups и полный provenance.
  Generic JSON и обход приватных полей не используются; контракт достаточен.
- AES-256-GCM с отдельным `StorageKeyProvider.Current/Lookup`; AAD связывает
  schema, Scope, ChainID, response ID и epoch. Также аутентифицированы TTL и
  completed IDs. Plaintext pairs не передаются SQLite и отсутствуют в DB/WAL.
- Publish put-if-absent-or-identical, Renew исходного предка, неизменность TTL
  при повторе, chain expiration, восстановление из detached snapshot после Prune.
- Лимиты пары/encoded bytes, количества snapshots + renewals в цепочке и БД,
  длины идентификаторов. Ограниченные SQL выборки ciphertext и metadata,
  проверка codec до больших allocations, безопасные ошибки без значений.
- Общий набор `store/storetest.Run` (9 табличных сценариев) исполнен на SQLite
  и на эталонном `internal/state.MemoryHistory`. Для эталона используется
  test-only adapter в `store/testdata/legacy`, а не копия реализации памяти.
- Отдельные тесты: aliases/provenance, конкурентные одинаковые/конфликтные
  публикации, два соединения, process restart с незакрытым WAL, сохранность
  renewal idempotency после рестарта, key rotation/revocation, tampering,
  файл с повреждённой БД, malformed codec/fuzz, лимиты и rollback, background cleanup.
- Документация и предлагаемая конфигурация: `docs/console/state.md`.

## Решения и проверки угроз

Scope кодируется без JSON-нормализации: тест с `\xff` и `\xfe` сначала выявил
коллизию строк после JSON replacement, затем прошёл на length-prefix + base64.
Тесты изменения срока истечения и completed ID сначала показали невыявляемую
подмену; добавлены AEAD proofs в отдельных domain namespaces, тесты проходят.
Проверяются изменения ciphertext, schema, epoch (даже с тем же материалом ключа),
response ID, chain ID, Scope, TTL и renewal ID. Ошибки не превращаются в miss.

Гарантия активного снимка — отсоединённая копия у Exchange, а не lease на строку
SQLite. Это явно подтверждено координатором; S9 должен сохранить эту же семантику
в реализации памяти и тексте контракта. Engine не менялся.

При sliding TTL старые snapshots могут жить дольше одного TTL после ротации.
Старые keys необходимо хранить до удаления всех ссылающихся строк (включая
proofs), сначала Prune, затем отзыв. Автоматического удаления keys нет.
Удаление строки/полный rollback БД неотличимы от отсутствия/старого валидного
состояния без внешнего доверенного журнала; это ограничение описано в документации.

## Проверки

Все команды выполнялись с переменными:

```sh
export GOCACHE=/home/user/llmguard-research/gocache-s10
export GOTMPDIR=/home/user/llmguard-research/gotmp-s10
export TMPDIR=/home/user/llmguard-research/gotmp-s10
```

В `console/`:

```sh
gofmt -l .
go vet ./...
go test -count=1 ./...
go test -race -count=1 ./...
go test ./store -run '^$' -fuzz FuzzDecode -fuzztime=10s -parallel=2
go test ./store -run '^$' -bench BenchmarkSnapshot -benchmem -benchtime=10x
go build -buildmode=c-shared -o /home/user/llmguard-research/s10-state-store.so ./store/testdata/cshared
```

`gofmt` и `vet`: пустой вывод. `go test` и `-race`: PASS для console и store,
storetest — вспомогательный пакет. Fuzz: PASS, panic не обнаружен.
`c-shared`: exit 0. Первичная компиляция sqlite C выводит два upstream warning
`discards const qualifier` в sqlite3-binding.c; ошибок сборки нет.

Собранная `.so` дополнительно загружена через ctypes/dlopen; экспортированная
обвязка действительно открывает SQLite и выполняет зашифрованный Publish/Load:

```sh
python3 -c 'import ctypes; lib=ctypes.CDLL("/home/user/llmguard-research/s10-state-store.so"); assert lib.StateStoreABIProbe()==1; print("dlopen + SQLite Publish/Load: PASS")'
```

Вывод: `dlopen + SQLite Publish/Load: PASS`. Это проверка совместимости
c-shared/SQLite, не запуск внутри настоящего CPA (интеграция S12).

В `console/store/testdata/legacy/`:

```sh
gofmt -l .
go vet ./...
go test ./...
go test -race -count=1 ./...
```

Вывод: gofmt/vet пусто, `ok llm-guard/state-contract-test`, включая `-race`.
`git diff --check`: пусто.

### Бенчмарк

linux/amd64, Intel Xeon Gold 6448H, Go 1.26.8, 10 операций, реальный файл на диске,
WAL/FULL; машина параллельно выполняла другие потоки, это не стабильный perf gate.
Publish всегда создаёт новый response ID (не измеряет no-op replay).

| Пары | Операция | ns/op | B/op | allocs/op |
|---:|---|---:|---:|---:|
| 1000 | Publish | 7351268 | 290368 | 270 |
| 1000 | Load | 1792865 | 505033 | 2138 |
| 10000 | Publish | 40486299 | 2430365 | 326 |
| 10000 | Load | 18008269 | 4676784 | 20165 |

Изначально codec делал binary.Read/Write для каждой длины и повторно кодировал
данные ради валидации. После профиля allocations заменено на прямые uint32
операции и отдельную проверку размера: Publish 10k — примерно 191k → 326 allocs,
Load 10k — 200k → 20k allocs. Семантика и fuzz проверены повторно.

## Что не сделано / интеграция

- Подключение в прокси/CPA и источник ключей — S11/S12, как в задании.
- S9 NewMemoryStore в этой исходной ветке ещё заглушка; проверен эталон памяти,
  а общий suite готов для запуска на новой реализации. Если после S6 удаляется
  `internal/state`, тестовый legacy module нужно перевести на новую memory factory;
  production store от legacy/root module не зависит.
- Нет автоматического импорта старой in-memory истории, сетевого хранилища,
  автоматического уничтожения keys или механизма anti-rollback.
- Самопроверка кода выполнена; независимую Claude-рецензию перед слиянием
  организует координатор. Дополнительные исполнители не запускались по заданию.

## Ломающие изменения и открытые вопросы

Публичный контракт engine не менялся, чужие зоны не затронуты. Добавлены зависимости
console на engine и SQLite с локальным replace на `../engine`; при сведении с S8
нужно объединить go.mod/go.sum. Новая disk schema v1 не имеет предыдущей версии
для миграции. Старые plaintext файлы не импортируются.

Открытых блокирующих вопросов нет. Эксплуатационные решения хостов: TTL, дисковый
бюджет, доверенные Scope, provider/keyring, политика хранения старых epochs и backups.

## Исправления после Claude review

Основание: `S10-review-claude.md` и решения координатора по повторному заданию.
Рецензия добавлена в тот же коммит, её исходный текст сохранён. Engine, хосты,
интеграционная ветка и чужие стенды не изменялись; новые артефакты стенда находятся
только в `/home/user/llmguard-research/s10-cpa-probe`.

### Находка → решение → тест

| Находка | Решение | Проверка |
|---|---|---|
| Блокер: expired chain с отозванным ключом/подменённым expires ломает все Scope | Prune удаляет без key lookup/proof, глобальный sweep исключён из Publish/Renew; адресное освобождение собственного expired ID — отдельная ограниченная транзакция | `TestExpiredOtherScopeDoesNotBlockWrites` сначала RED на обоих сценариях, затем PASS |
| Run прекращает работу после ошибки | Run повторяет обслуживание по интервалу, сообщает через OnMaintenanceError, Rewrap продолжает другие цепочки/Scope | `TestMaintenanceContinuesAfterCorruptLiveChain` |
| Ротация живых цепочек не завершается | Publish/Renew (включая replay) перешифровывают snapshots всей цепочки и переподписывают proofs; Rewrap/Run обслуживает нетронутые цепочки | `TestRotationConverges/{publish,renew,background}`, `TestRotation` |
| Нельзя определить, когда удалить ключ | Транзакционные SQLite triggers поддерживают state_epochs; EpochReferences считает ссылки chains+snapshots+renewals без full scan | `TestRotationConverges`, `TestRewrapFailureRollsBackEpochCounters`, crash counter checks |
| Открытые Tenant/Client/Backend/ChainID/response IDs | HMAC blind indexes отдельным stable index key; Scope encrypted отдельным derived AEAD key, raw ChainID внутри encrypted snapshot | `TestMetadataBlindIndexes` читает DB/WAL/SHM; `TestBinaryStringsAndScope`, `TestTampering` |
| Глобальная quota и count(*) под write-lock | MaxEntriesPerScope, точечные counters в state_scopes/state_chains, triggers на insert/delete/cascade; глобальной квоты нет | `TestQuotaIsPerScopeAndCountersReclaim`, `TestEntryLimitsRollback`, crash checks |
| Alias/provenance только на диске | Два сценария добавлены в общую storetest.Run; legacy adapter переносит AliasType/Group/PairSource | `TestContract/{alias_provenance,classic_provenance}` и та же suite в MemoryHistory |
| Legacy module пропускается go test ./... | TestLegacyContract запускает его с -race в штатном входе тестов; production graph от root не зависит | `go test ./...`, включая nested subprocess |
| Load получает write-lock | Отдельный mode=ro/query_only/deferred пул, 4 readers по умолчанию; writer остаётся immediate | `TestLoadDoesNotWaitForWriter` RED→GREEN, `TestReadersAreReadOnly`, `BenchmarkLoadWithWriter` |
| AEAD nonce расходуется на metadata proofs | Proofs заменены на HMAC-SHA256 с domain-separated ключом, выведенным из storage epoch | Tampering/rotation tests |
| clear() создаёт ложное обещание zeroization | Документирована память AES/GC и отсутствие гарантии уничтожения ключей | Проверка текста state.md |
| Нет двух процессов/kill/Prune-vs-Renew | Одновременные процессы-писатели, kill активного child, integrity_check и сверка counters; отдельный concurrent Renew/Prune | `TestMultiprocessCrash`, `TestConcurrentRenewAndPrune` |
| Ошибка версии неотличима от повреждения | ErrVersion; v1/unknown отвергается до изменения таблиц, явная breaking migration note | `TestUnknownSchemaAndOversizedCiphertext` |
| SQLite symbols в global namespace | Version script скрывает всё кроме init и test probe; две независимые .so загружены в настоящий CPA | `cpa_probe.py`, `nm -D`: 0 sqlite3_* exports, 16 concurrent HTTP probes PASS |
| Собственная находка: разные Clock readings на границе expiry могли пропустить proof | Один момент времени для проверки expiry и authorization чтения | `TestExpiryBoundaryCannotSkipAuthentication` RED→GREEN |
| Повтор полного набора выявил busy timeout при Open второго процесса под непрерывным writer | Существующая схема проверяется чтением без BEGIN IMMEDIATE; writer transaction нужна только для первого создания, с повторной проверкой после lock | `TestOpenExistingDoesNotWaitForWriter` RED→GREEN, повтор `TestMultiprocessCrash` |
| MaxDatabaseBytes | Не добавлен: page_count не ограничивает WAL, общий лимит повторно создаёт cross-scope отказ; требуется filesystem budget/admission хоста | Ограничение явно описано в state.md |
| Полный rollback backup / другие ОС | Ограничение сохранено; внешняя freshness attestation и другие платформы вне этого потока | Документация, smoke только linux/amd64 |

### Схема и эксплуатационные изменения

Новая schema/codec **2** намеренно не читают предварительную v1 как новую.
Автоматический импорт v1 не реализован; текущая история v1 требует отдельного
offline import либо нового файла с потерей только старой continuity. Старый файл
не преобразуется и не удаляется. `ErrVersion` позволяет отличить эту ситуацию.

В Options добавлены обязательный `IndexKeys`, Readers и OnMaintenanceError;
`MaxEntries` заменён на `MaxEntriesPerScope`. Index master стабилен и отделён от
data epochs и marker HMAC. Ротация index master потребует отдельного offline
reindex; требование завершаемой ротации реализовано для **data epochs**.
Для snapshot/Scope AEAD используются разные ключи/домены; metadata proofs — HMAC.
Время, размеры, epoch IDs, счётчики и равенство blind indexes остаются открытыми.

Ротация не меняет TTL при replay. Для удаления старого data key: переключить
Current **на всех writers**, дождаться Rewrap и Prune, проверить EpochReferences=0,
отдельно решить судьбу backups. Ранний отзыв активного ключа остаётся ошибкой;
expired rows не требуют ключей даже после раннего отзыва. Quota counters и epoch
counters обновляются атомарно с данными, включая rollback и cascade.

Фоновая обработка ограничивает enumeration страницами и не держит всю БД/все
plaintext снимки в памяти. Ошибки отдельных цепочек не блокируют другие; на выходе
возвращается ограниченный набор безопасных ошибок, Run уведомляет хост и повторяет.
Хост обязан наблюдать OnMaintenanceError. Строгий физический диск/WAL бюджет —
filesystem quota и admission/раздельные файлы хоста, не ложный page_count ceiling.

Legacy adapter всё ещё нужен, поскольку NewMemoryStore здесь заглушка. Его тесты
теперь включены в основной запуск; публичный старый API не даёт Group accessor,
поэтому suite использует один alias paradigm на entity type. Проверка конфликтного
разделения группы выполняется реальным MemoryHistory.sameMappings, а не адаптером.
После S9 следует заменить factory на настоящий engine.NewMemoryStore.

### Проверки исправленной версии

Переменные GOCACHE/GOTMPDIR/TMPDIR те же, все на диске. В `console/`:

```sh
gofmt -l .
go vet ./...
go test ./... -count=1
go test -race ./... -count=1
go test ./store -run '^$' -fuzz FuzzDecode -fuzztime=10s -parallel=2
go test ./store -run '^$' -bench 'BenchmarkSnapshot|BenchmarkLoadWithWriter' -benchmem -benchtime=10x
python3 store/testdata/cpa_probe.py /home/user/llmguard-research/s7-stand/bin/cpa-stock /home/user/llmguard-research/s10-cpa-probe
```

`go test ./...` включает 11 общих контрактных сценариев на диске и памяти через
TestLegacyContract; последняя дополнительно запускает legacy suite под `-race`.
gofmt/vet: пусто; test/race: PASS; fuzz: PASS. `git diff --check`: пусто.
В nested legacy module также выполнены gofmt/vet/test отдельно.

Бенчмарк linux/amd64, Intel Xeon Gold 6448H, Go 1.26.8, 10 операций:

| Случай | ns/op | B/op | allocs/op |
|---|---:|---:|---:|
| Load при непрерывном конкурентном writer | 221966 | 21122 | 293 |
| Publish 1000 пар | 3971754 | 326200 | 776 |
| Load 1000 пар | 538868 | 511776 | 2241 |
| Publish 10000 пар | 11452220 | 2465359 | 829 |
| Load 10000 пар | 5675251 | 4684048 | 20266 |

Это наблюдения на общей машине, не стабильный performance gate. Benchmark Publish
публикует новые response IDs, а не измеряет replay. Ротация большой активной цепочки
временно держит writer lock; readers WAL продолжают работать. Лимит размера цепочки
ограничивает объём одной транзакции, но latency массовой ротации зависит от данных.

Один поздний повтор полного набора обнаружил `TestMultiprocessCrash` failure:
второй Open исчерпал 5-секундный busy timeout, поскольку initialize повторно брал
write lock для существующей схемы. Это исправлено в production initialize, а не
замаскировано sleep/retry в тесте; детерминированный тест удерживает writer lock
и открывает второй Store. SQLite по-прежнему допускает busy timeout при настоящей
конкуренции двух writers; отсутствие starvation для произвольной нагрузки не обещается.

### Стенд CPA и передача S12

Использован готовый **read-only** бинарник S7 `cpa-stock` и его `.rev`:
`dbe641f286a489ecb39e3c041c554371e6add864`, CPA v8.1.8. Исходники/файлы S7 не менялись.
Скрипт создаёт собственный config, два плагина s10-state-a/b и выбирает свободный
loopback port. После проверки процесс CPA остановлен, логи оставлены в
`/home/user/llmguard-research/s10-cpa-probe/cpa.log`.

Фактический вывод:

```text
s10-state-a: exported SQLite symbols = 0
s10-state-b: exported SQLite symbols = 0
CPA: two plugins loaded, 16 concurrent SQLite probes PASS
```

Каждый probe внутри CPA открывает настоящую SQLite БД, делает encrypted Publish
и Load и проверяет восстановленную пару; HTTP endpoints обоих плагинов отвечают
200. У каждого плагина собственные Go runtime/SQLite, скрытые linker map. Прежняя
только ctypes-проверка расширена до реального CPA с двумя библиотеками.

Первоначально тестовая ABI-обвязка не собрала C header из-за двух `_` параметров;
они получили уникальные имена. Первый запуск CPA не зарегистрировал маршруты из-за
отсутствия обязательных Metadata.Author/GitHubRepository; добавлены поля из
проверенного host.validPlugin, затем весь smoke повторён успешно. Это ошибки
тестовой обвязки, не скрытые отказы итоговой проверки.

**Обязательное действие S12:** перенести version script в production build, оставить
только необходимые ABI exports (без StateStoreABIProbe), повторить smoke на финальном
плагине и окончательном CPA build. Без linker flags обычная сборка снова экспортирует
SQLite; пакет Go сам по себе не может задавать список публичных символов целого хоста.
Скрипт/обвязка воспроизводимы и лежат в `console/store/testdata/`.

Блокирующих вопросов нет; повторную независимую рецензию организует координатор.
Дополнительные исполнители не запускались. Незакрытые мелкие ограничения — физическая
quota хоста, автоматический import v1, index-key reindex и платформы кроме linux/amd64.

## Интеграция с S9 и go.work

По заданию координатора интеграционная ветка на `6f79b17` слита в S10 коммитом
`925dc0d`. Слияние без конфликтов; текст повторной Claude-проверки сохранён
и включён в коммит исправлений. Рецензент подтвердил закрытие блокера и важных
замечаний, в том числе отсутствие потерь после пяти SIGKILL во время Rewrap.

Причина интеграционного сбоя: вложенный `go test` в TestLegacyContract запускался
в модуле testdata/legacy, отсутствующем в общем go.work. Обход через GOWORK=off
не добавлялся: S9 уже предоставляет настоящий `engine.NewMemoryStore`.

Теперь `TestContract/sqlite` и `TestContract/memory` напрямую запускают одну
`storetest.Run` (11 сценариев) на диске и реализации памяти S9. Удалены
`legacy_test.go`, `testdata/legacy/go.mod` и legacy adapter; subprocess `go test`
больше нет. Проверка alias/group/provenance использует реальный публичный API,
без прежнего ограничения адаптера на один paradigm на entity type.

В `docs/console/state.md` добавлено: index master уникален на инсталляцию,
совместный ключ допустим только для процессов с общей БД; host-owned index,
storage и marker keys должны происходить из независимых источников либо HKDF
с разными доменами. Open не может удостоверить это разделение; тесты wiring
ключей принадлежат S11/S12.

Проверки выполняются с обычным go.work и дисковыми GOCACHE/GOTMPDIR/TMPDIR S10:

```sh
# console/
go vet ./...
go test ./... -count=1
go test -race ./... -count=1
# корень
go build ./...
go vet ./...
go test ./... -count=1
# engine/
go vet ./...
go test ./... -count=1
```

Первый целевой прогон обнаружил зависимость suite от порядка пар: map-backed
MemoryStore иногда возвращал alias/provenance в другом порядке, хотя контракт
явно объявляет порядок незначимым. Общий helper теперь сортирует возвращённые
пары по Marker перед проверками; production stores не менялись. Для проверки
нестабильности добавлен запуск `go test ./store -run TestContract -count=50`.
Предварительный race-прогон, начатый до правки helper, пересёкся с изменением
импортов и получил ошибку importcfg; итоговый прогон запускается после правки.

Итоговые результаты (Go 1.26.10, go.work включён): все перечисленные команды
завершились с кодом 0. Console: обычный store test 6.666s, 50 повторов общего
контракта 32.685s, race store test 8.541s; engine: основной пакет 47.301s,
остальные пакеты также PASS; корень: build/vet без ошибок, все тесты PASS
(guard 80.478s, rulesmgr 122.163s). `gofmt -l console/store` и
`git diff --check` — пустой вывод. При компиляции go-sqlite3 есть два
предупреждения GCC о discarded const в стороннем sqlite3-binding.c;
сборка и проверки завершены успешно. Новых ломающих изменений и открытых
вопросов в этой доработке нет.

| Находка | Решение | Проверка |
|---|---|---|
| Legacy subprocess не работает с интеграционным go.work | Прямые factories SQLite и engine.NewMemoryStore, legacy module удалён | console test и race в обычном workspace |
| Suite зависела от порядка map iteration | Сортировка пар в тестовом helper по Marker | TestContract -count=50 |
| Уточнения по ключам | Уникальность index master и разделение трёх назначений явно описаны | Проверка документации |
