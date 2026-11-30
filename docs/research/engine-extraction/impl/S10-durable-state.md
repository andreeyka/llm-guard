# S10: постоянная история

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
