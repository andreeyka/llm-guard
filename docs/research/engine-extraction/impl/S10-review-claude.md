# S10: рецензия постоянной истории (Claude, аналитик движка)

Дата: 2026-11-30. Объект: ветка `andreeyka/s10-durable-state`, коммит `169a9a0`; код в `console/store`, документация в `docs/console/state.md`. Семантика сверялась с эталоном `internal/state/memory.go` и `history.go`.

Эксперименты шли в копии `/home/user/llmguard-research/scratch-review-s10` (`git archive`), временный тест — `console/store/zz_review_test.go` в этой копии. Рабочая копия не менялась, кроме этого файла.

**Итог: 1 блокер, 6 важных замечаний, 7 мелочей.**

**Решение координатора подтверждаю.** Prune удаляет истёкшие строки, Exchange держит отсоединённую копию от `Load`, а Renew после истечения срока восстанавливает предка в цепочке с тем же ChainID. Это поведение `MemoryHistory.Renew` (`internal/state/memory.go:103-141`), и общий набор тестов проверяет его (`storetest/contract.go:137-147`).

## Проверки, которые я запустил

```
export GOCACHE=/home/user/llmguard-research/gocache-review-s10 GOTMPDIR=/home/user/llmguard-research/gotmp-review-s10
cd console && go test ./store/... -count=1                 → ok (1.96s)
go test -race ./store/ -count=1                            → ok
cd store/testdata/legacy && go test ./... -count=1         → ok  llm-guard/state-contract-test
go test ./store/ -run '^$' -fuzz FuzzDecode -fuzztime 30s  → 1 715 137 execs, PASS
go build -buildmode=c-shared -o …/state-store.so ./store/testdata/cshared → OK
gcc dlopen-probe → StateStoreABIProbe() = 1
```

Проверка блокера (`go test ./store/ -run Review -v`):

```
publish in unrelated scope after retiring expired epoch: err=state store: encryption key unavailable
renew in unrelated scope: err=state store: encryption key unavailable
Prune: err=state store: encryption key unavailable
publish in unrelated scope with one tampered expired row: err=state store: corrupt or unauthenticated snapshot
after 4h10m0s of continuous use, rows still sealed under epoch one: 1
```

## Находки

| Важность | file:line | Суть | Предложение |
|---|---|---|---|
| **блокер** | `console/store/store.go:296`, `:335`; `console/store/retention.go:100-119`; `console/store/store.go:394` | **Одна истёкшая цепочка блокирует запись для всех scope.** Publish и Renew в своей транзакции вызывают глобальный `prune`, а он перед удалением проверяет AEAD-подпись **каждой** истёкшей цепочки. Если ключ её эпохи уже выведен (а цепочка истекла, так что по документу «пока на него ссылаются живые цепочки» ключ можно было выводить) или строка повреждена (одна правка `expires`), то Publish и Renew в **любом** scope возвращают `ErrKeyUnavailable`/`ErrCorrupt`. `Run` при первой ошибке выходит. История перестаёт сохраняться для всех клиентов до ручной правки БД; см. тест выше. `docs/console/state.md:87` требует держать ключи и для истёкших строк, но это не спасает от одной испорченной строки и не изолирует tenant-ов друг от друга | Удалять истёкшие строки **без** проверки подписи: удаление безопасно, ведь пропажа истории даёт отказ продолжения, а не утечку. Проверять подпись только при чтении (`load`/`checkChain`). Ошибки очистки не должны ломать Publish/Renew: убрать `prune` из пишущих транзакций или сделать его best-effort по одной цепочке, своего scope. `Run` — логировать ошибку и продолжать с backoff. Добавить тесты: «выведенный ключ истёкшей цепочки» и «одна испорченная истёкшая строка» не мешают другому scope |
| важно | `console/store/codec.go:145-163`; `console/store/store.go:236-249`; `docs/console/state.md:80-97` | **Ротация не завершается для активных цепочек.** Снимок запечатан ключом эпохи на момент вставки и никогда не перешифровывается. Скользящий TTL держит цепочку живой неограниченно долго: тест показал, что строка под эпохой `one` остаётся после 4 ч непрерывной работы. Вывести скомпрометированный ключ нельзя, не потеряв активные диалоги | Перешифровывать (rewrap) снимки цепочки под `Current` при `extend`: строк в цепочке немного, а цена — один AEAD на снимок. Либо фоновый `Rewrap(ctx, epoch)`. Тест: после ротации и одного Publish в цепочку ссылок на старую эпоху нет |
| важно | `console/store/store.go:152-158`; `console/store/store.go:57-75` (DDL) | **Метаданные аутентифицированы, но не зашифрованы.** Proof — это GCM-тег над пустым plaintext. В открытом виде лежат Tenant, Client, Backend (base64 от длин и строк), response ID провайдера, ChainID (связывает ответы одного диалога), `expires`, эпоха, размер тела (приблизительно число пар) и число строк. Это честно описано в `docs/console/state.md:59`, но вопрос задания «метаданные зашифрованы» получает ответ «нет». Backend по контракту несёт идентичность учётной записи | Ключи строк сделать keyed blind index: `HMAC(indexKey, scope ‖ id)` с отдельным стабильным index key, не меняющимся при ротации. Scope и ID положить внутрь шифротекста. Размер выравнивать до бакетов. Если это сочтут избыточным для v0 — явно записать модель угроз (локальный диск владельца) в `state.md` и в 00 |
| важно | `console/store/store.go:252-263`, `:94-96` | **Глобальная квота `MaxEntries` общая для всех tenant-ов.** Один клиент заполняет 100 000 строк, и все остальные получают `ErrLimit`: отказ в обслуживании между tenant-ами в CPA. Кроме того, `count(*)` по двум таблицам целиком выполняется на каждый Publish и Renew, то есть O(N) под write-lock | Квота на scope (или на Tenant) плюс глобальный потолок. Счётчики держать в отдельной таблице с инкрементом и декрементом, а не `count(*)` |
| важно | `console/store/testdata/legacy/contract_test.go:15-66`; `console/store/storetest/contract.go:44-175` | **«Общий набор» для памяти и диска неполон.** Адаптер legacy переносит только `Marker`/`Original` (через `Pairs.Remember`) и не умеет aliases, groups и provenance. Случаи с alias-группами и `PairSource` есть только в SQLite-тесте (`edge_test.go:15`), а не в `storetest.Run`. Legacy-модуль лежит в `testdata` и не запускается командой `go test ./...` | Перенести alias/provenance-случаи в `storetest.Run`. Когда S9 даст `engine.NewMemoryStore`, гонять общий набор на нём (а не на адаптере `internal/state`). Добавить запуск legacy-модуля в скрипт проверок |
| важно | `console/store/store.go:122-134` | **Чтения сериализуются с записями.** `_txlock=immediate` действует на все `BeginTx`, включая `Load`, а `SetMaxOpenConns(1)` сериализует все операции в процессе. `Load` стоит на горячем пути каждого продолжения и держит RESERVED-lock. При двух процессах (прокси и CPA на одной БД) чтение ждёт до 5 с, а потом получает `ErrStorage` | `Load` — отдельный read-only пул (`_txlock=deferred`, несколько соединений; в WAL читатели не блокируются). `immediate` оставить только для Publish/Renew/Prune. Бенчмарк Load при параллельной записи |
| мелочь | `console/store/retention.go:41`; `console/store/renewal.go:37` | Proof цепочки и renewal — это GCM с пустым plaintext и случайным nonce. Каждый Publish и Renew перезапечатывает proof цепочки и расходует бюджет nonce (2³² на эпоху, `docs/console/state.md:104`) | Для proofs использовать HMAC-SHA256 ключом, выведенным из storage key (HKDF): nonce не нужен, бюджет тратят только снимки |
| мелочь | `console/store/codec.go:132-142` | `clear(copied)` чистит копию ключа, но расширенный ключ остаётся в `cipher.Block` и в кэше GCM. Это косметика, которая даёт ложное ощущение гигиены | Убрать комментарий-намёк или явно описать, что ключ живёт в памяти процесса |
| мелочь | `console/store/edge_test.go:145`; `console/store/security_test.go:197-245` | Конкурентность проверена двумя `*sql.DB` в одном процессе, а не двумя процессами. Нет Renew параллельно с Prune и нет `SIGKILL` посреди commit (тест перезапуска выходит через `os.Exit(0)` после commit) | Подпроцесс-писатель плюс основной процесс одновременно; kill -9 подпроцесса в цикле Publish, затем проверка целостности (`PRAGMA integrity_check`) и отсутствия частичных строк |
| мелочь | `console/store/store.go:140-144`; `console/store/codec.go:15`, `:89-91` | Версия схемы 1 стоит в `state_meta`, в столбце, в теле и в AAD. Другая версия → `ErrCorrupt` при `Open`: это fail-closed, правильно. Но механизма миграции нет, и любой будущий v2 обрывает историю | Записать в `state.md` правило миграции: v2 читает v1 и перешифровывает лениво. Отличать `ErrVersion` от `ErrCorrupt`, чтобы хост различал «обнови бинарник» и «повреждение» |
| мелочь | `docs/console/state.md:59-63` | Откат или воскрешение строк из резервной копии в пределах TTL не обнаруживается (это задокументировано). Для пар это не утечка | Достаточно документа; монотонный счётчик эпохи — только при требовании аудита |
| мелочь | `console/store/store.go:88-96` | `MaxSnapshotBytes` 32 MiB × `MaxEntries` 100 000 — теоретически 3.2 TB без дискового бюджета (это задокументировано, `state.md:145`) | Добавить `MaxDatabaseBytes` (проверка `page_count × page_size`) с `ErrLimit` |
| мелочь | `console/store/testdata/cshared/main.go:1-48` | c-shared реально собран и загружен через `dlopen`, Publish/Load работают (я повторил). **Не проверено:** загрузка внутри процесса CPA; две копии Go runtime и SQLite в одном процессе (`.so` экспортирует 264 символа `sqlite3_*`, конфликт возможен, если хост или другой плагин тоже линкует SQLite с глобальной видимостью; в CPA `go.mod` SQLite нет); сборки для других ОС | Скрыть символы SQLite: `-Wl,--exclude-libs,ALL` или version script, экспортировать только ABI плагина. Проверить в S12 на стенде CPA с двумя плагинами |

## Ответы по пунктам задания

| # | Пункт | Вердикт |
|---|---|---|
| 1 | Семантика | Совпадает с `internal/state`, кроме блокера. Publish — put-if-absent-or-identical, конфликт даёт ошибку. Повтор не продлевает TTL. Renew идемпотентен по дочернему ответу (строка `state_renewals` или опубликованный ребёнок той же цепочки) и не хранит пары нехранимого ребёнка. TTL — на цепочку. Отсоединённая копия и восстановление предка работают. Изоляция по Scope — PK `(scope, response)` и AAD с полным Scope |
| 2 | Криптография | AES-256-GCM, случайный 96-битный nonce на каждое запечатывание. AAD: домен, версия схемы, Scope, chain, response, эпоха — перенос шифротекста между scope, ответами и цепочками ловится (`TestTampering`). Ключ данных отделён интерфейсом `StorageKeyProvider`; равенство с ключом маркеров не проверяется, это обязанность хоста. Метаданные открыты (важно). Ротация не завершается для живых цепочек (важно) |
| 3 | SQLite | WAL, `synchronous=FULL`, `busy_timeout` 5 с, `immediate`. Конфликт двух Publish сериализуется, проигравший получает no-op или `ErrConflict`. Повреждение даёт `ErrCorrupt`/`ErrStorage`, а не промах кэша. Но порча истёкшей строки блокирует запись глобально (блокер) |
| 4 | Кодек | Длины-префиксы, версия, точная обратимость (fuzz-проверка `encode(decode(b)) == b`), лимиты пар и байт до аллокации (`n×36 ≤ len`). Миграций нет |
| 5 | c-shared | Сборка и `dlopen` проверены реально, внутри CPA — нет |
| 6 | Тесты | Общий набор есть, но без alias и provenance для памяти. Перезапуск идёт отдельным процессом, но после commit, а не во время записи |

## Повторная проверка

Дата: 2026-11-30. Проверен коммит `3f74279` и таблица решений в `S10-durable-state.md`, раздел «Исправления после Claude review». Рабочая копия не менялась, кроме этого раздела. Эксперименты шли в копии `/home/user/llmguard-research/scratch-review-s10b` (`git archive HEAD`), тест `console/store/zz_recheck_test.go`, лог `recheck.log`.

```sh
export GOCACHE=/home/user/llmguard-research/gocache-review-s10 GOTMPDIR=/home/user/llmguard-research/gotmp-review-s10
cd console && go test ./... -count=1                         # ok console, ok console/store (9.8 s; включает TestLegacyContract)
go test ./store/ -run TestRecheck -v -count=1                # в scratch-копии
```

**Вердикт: блокер закрыт, все 6 важных замечаний закрыты. Можно сливать.** Остались два мелких документационных пункта.

### Мой исходный сценарий блокера на новом коде

```
RECHECK retired-key publish other scope: <nil>
RECHECK retired-key renew other scope: <nil>
RECHECK retired-key prune: <nil>
RECHECK tampered-expired publish other scope: <nil>
```

`Prune` удаляет истёкшие цепочки без поиска ключа и без проверки подписи (`console/store/maintenance.go:14-22`). Глобальной очистки в Publish и Renew больше нет: адресное `expireTargets` удаляет только собственный истёкший ID в своём scope (`console/store/store.go:287-290`). `Run` при ошибке не выходит, а сообщает через `OnMaintenanceError`. Удаление без проверки позволяет тому, кто может писать в БД, стереть историю. Но это лишь отказ продолжения, а не утечка, и он не сильнее уже задокументированного отката.

### Перешифрование: завершаемость и сбой посреди процесса

`TestRecheckRewrapKill`:
1. Подпроцесс засевает 40 цепочек по 20 ответов под эпохой `one`.
2. Затем 5 раз подряд подпроцесс с `Current=two` крутит `Rewrap`, и его убивают `SIGKILL` через 3–31 мс после старта.

```
RECHECK after 5 kills: integrity=ok refs=map[one:525 two:315]
RECHECK lost=0 of 800; after final Rewrap refs=map[two:840] actual rows on epoch one=0
RECHECK after retiring epoch one: unreadable=0
```

- Каждая цепочка перешифровывается одной транзакцией, а счётчики эпох (триггеры) обновляются в той же транзакции. После убийств `integrity_check=ok`, и сумма счётчиков 525 + 315 = 840 точно равна 800 снимкам + 40 цепочкам. Потерь нет.
- Финальный `Rewrap` доводит ротацию до конца: `refs` остаются только у `two`, строк под `one` нет. После удаления ключа `one` все ответы читаются.
- Publish и Renew в цепочку перешифровывают всю цепочку в своей транзакции, это тоже атомарно.

### HMAC-индексы

Ключи строк — `HMAC(derive(indexMaster, "index-v2"), domain ‖ …)`. Response и chain индексируются через индекс scope (`console/store/index.go:46-60`). Scope хранится AEAD-конвертом под отдельным производным ключом. Без index master индексы двух инсталляций не сопоставить, если master случайный на инсталляцию. Внутри одной БД видно равенство индексов (какие ответы относятся к одному scope или цепочке), время, размеры и эпохи — это задокументировано. `Open` с чужим master отказывает (`TestWrongIndexKeyRefused`), тихого промаха нет.

### Миграция v1→v2

`ErrVersion` возвращается до изменения таблиц (`TestUnknownSchemaAndOversizedCiphertext`), а `docs/console/state.md:188-195` объясняет, что делать: новый файл или отдельный offline import, номер схемы руками не менять. v1 не выпускалась, поэтому потеря continuity приемлема.

### Остальные исправления

| Замечание | Статус |
|---|---|
| Метаданные открыты | закрыто: blind index, Scope и ChainID зашифрованы (`TestMetadataBlindIndexes` читает DB/WAL/SHM) |
| Глобальная квота и `count(*)` | закрыто: `MaxEntriesPerScope`, счётчики на триггерах |
| Общий набор без alias и provenance; legacy вне `go test` | закрыто: 11 общих сценариев, `TestLegacyContract` в штатном запуске |
| `Load` под write-lock | закрыто: отдельный read-only пул, `TestLoadDoesNotWaitForWriter` |
| Nonce на proofs, `clear()`, мультипроцесс и kill, `ErrVersion` | закрыто |
| SQLite-символы в `.so` | закрыто для теста (0 экспортов `sqlite3_*`, две `.so` в CPA `dbe641f`). Обязательное действие перенесено в S12: version script в production-сборку |

### Мелочи

| file:line | Суть | Предложение |
|---|---|---|
| `docs/console/state.md:55-63` | «Стабильный случайный» index master не сказано явно, что он **уникален на инсталляцию**. Оператор, скопировавший один master в несколько развёртываний (кроме общего файла прокси и CPA), сделает их индексы сопоставимыми | Одна фраза: уникальный на инсталляцию; общий — только у процессов, делящих одну БД |
| `console/store/store.go:62-100` | `Open` не может проверить, что index master отличается от storage и marker ключей; это обязанность хоста (задокументировано) | В S11/S12 выводить все три ключа из разных источников или через HKDF с разными доменами; добавить тест хоста |
