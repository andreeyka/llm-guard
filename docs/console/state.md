# Постоянная история: схема v4, кодек узла v3

`console/store.Store` реализует `engine.StateStore` для прокси и CPA. Хост
передаёт доверенный Scope, источники ключей, запускает обслуживание и наблюдает
его ошибки. Интерфейс ключей Engine не меняется.

## Хранение и изоляция

Общий `sqlitefile` отклоняет симлинки и широкие права БД (нужны `0600`), запись группы/остальных в родительский каталог; на каждом соединении включает `secure_delete=ON`, `synchronous=FULL`, `temp_store=MEMORY`.

SQLite/mattn v1.14.32 выбран как уже используемый проектом драйвер журнала.
WAL, `synchronous=FULL`, foreign keys, busy timeout 5 секунд. Один writer connection
с `BEGIN IMMEDIATE`; отдельный read-only пул (по умолчанию 4 connections),
`mode=ro`, `query_only=on`, deferred read transactions. Load не получает write lock
и читает согласованный snapshot/chain во время чужой записи. Поддерживается
несколько процессов на одном **локальном** файле, не сетевой filesystem.
Open актуальной схемы тоже обходится чтением; write lock нужен только при
создании файла или автоматической миграции схемы 2 → 3 → 4. Два writer по-прежнему сериализуются;
при исчерпании busy timeout операция возвращает безопасную ошибку.

| Таблица | Содержимое |
|---|---|
| state_meta | schema version 4, проверка индексного ключа |
| state_scopes | HMAC Scope, зашифрованный Scope для фонового обслуживания, счётчик записей |
| state_chains | HMAC Scope/ChainID, expires, epoch, HMAC proof, счётчик записей цепочки |
| state_snapshots | HMAC Scope/response/chain, version, epoch, encrypted node, base (HMAC response базы или NULL), depth |
| state_renewals | HMAC Scope/chain/completed ID, epoch, HMAC proof |
| state_epochs | epoch → число ссылок в chains + snapshots + renewals |
| state_epoch_usage | epoch → накопленное число сохранённых шифрований snapshots |

Все идентификаторы строк — HMAC-SHA256 с отдельными доменами scope, chain,
response. Входы имеют длины-префиксы, поэтому NUL, разделители и невалидный UTF-8
не создают неоднозначности. Chain/response indexes включают namespace Scope.
В БД нет открытых Tenant, Client, Backend, ChainID, provider response/completed IDs.
ChainID хранится внутри encrypted snapshot; raw response/completed ID вообще
не нужен после вычисления индекса. Raw Scope хранится в encrypted envelope,
чтобы фоновая ротация могла обратиться к scope-dependent key provider.

Открыты schema, key epoch ID, expiry, счётчики, длины ciphertext и структура
равенства HMAC-индексов. Это позволяет индексированный TTL, квоты, подсчёт ссылок
и поиск. Padding размеров не добавлен. Равенство записей/объём/время видимы;
содержимое чувствительных идентификаторов скрыто от чтения диска без ключей.

## Дельты

`Load` возвращает снимок с недоверенной подсказкой `StateSnapshot.WithBase`.
`Publish` проверяет базу в той же write-транзакции: scope и цепочка должны
совпадать, база должна быть живой, все девять полей каждой её пары должны
присутствовать в новом снимке без изменений. Тогда сохраняются только новые
пары и ссылка на базу; пустая дельта допустима. При неверной подсказке,
недоступной или повреждённой базе сохраняется самостоятельный узел. Ошибки
БД и отмена контекста остаются ошибками. Проверка подсказки не отменяет ошибок
обязательной ротации или проверки metadata цепочки.

`MaxDeltaDepth` ограничивает глубину записи: после достижения предела следующий
узел самостоятельный. При k ≤ D объём цепочки с m новыми парами на ход равен
Θ(m·k); дальше периодические полные узлы добавляют O(m·k²/D), поэтому строгая
линейность за пределами D не обещается. По замеру выбран D=32: при 1000 ходах по 5 пар тела занимают около 8,60 MB
вместо 261 MB; небольшая глубина ограничивает стоимость материализации базы.
Глубину можно поднять до 1024 ради меньшего объёма ценой более дорогого чтения.
Снижение D не мешает читать уже сохранённые глубокие узлы: предел чтения 65536.

Самостоятельный узел читается простым точечным запросом. Для дельты выполняются
не больше двух запросов узлов: проверка самостоятельного узла и один ограниченный
CTE по предкам; отдельных запросов на каждого предка нет. Оба запроса и проверка
metadata цепочки работают в одной согласованной транзакции. AAD связывает base и depth с адресом и эпохой узла. Повреждённый
предок, цикл, повтор marker или превышение суммарных лимитов дают `ErrCorrupt`,
а не cache miss. Узлы удаляются только целыми цепочками, поэтому нет рекурсивного
FK-каскада по base. Ротация шифрует каждый узел отдельно, сохраняя base и depth;
бюджет по-прежнему расходует одно шифрование на узел.

## Ключи

```go
type StorageKeyProvider interface {
    Current(context.Context, engine.Scope) (store.StorageKey, error)
    Lookup(context.Context, engine.Scope, string) (store.StorageKey, error)
}
type IndexKeyProvider interface {
    IndexKey(context.Context) ([]byte, error)
}
```

Оба источника подключает хост. StorageKey — immutable epoch ID и 32 случайных
байта AES key. Provider конкурентно-безопасен; returned slices неизменяемы во
время копирования/вызова. IndexKeyProvider отдаёт **другой**, стабильный случайный
32-байтовый master key. Marker HMAC, journal fingerprint, storage encryption и
index master не должны использовать одинаковый материал.

Index master **уникален для каждой инсталляции**; общий ключ допустим только
у процессов прокси/CPA, использующих одну БД. Хост хранит индексный ключ, ключ
хранилища и ключ маркеров раздельно: независимые источники либо HKDF с разными
доменами. Open не может проверить это разделение; S11/S12 должны проверять его
тестами настройки источников ключей.

Из index master через domain-separated HMAC-SHA256 KDF выводятся отдельно ключ
индексов и AES-ключ scope envelopes. Сам index master не сохраняется. Проверка
ключа при Open предотвращает тихий miss при открытии той же БД с другим master.
Index master не меняется при ротации storage epochs. Его замена требует offline
перестроения индексов отдельной миграцией; автоматическая замена не реализована.

Snapshot AES-256-GCM использует случайный 96-bit nonce. Associated data содержит
domain, версия кодека, HMAC Scope, HMAC chain, HMAC response, epoch, base и depth для узла v3. Изменение адреса,
эпохи или ciphertext не проходит проверку. Все поля пары (включая originals,
aliases/groups и provenance), а также raw ChainID шифруются **до** вызова SQLite.
Scope envelope — другой AEAD domain под отдельным derived key.

Proof цепочки и renewal — HMAC-SHA256 ключом, выведенным из storage epoch через
отдельный KDF domain. Proof включает соответствующие HMAC indexes, epoch и
expires для цепочки. Здесь нет nonce и расхода GCM nonce budget. Для snapshots
хранилище ограничивает каждую эпоху **2³⁰ сохранённых шифрований**. `Publish`,
`Renew` и `Rewrap` расходуют общий счётчик `state_epoch_usage` непосредственно
перед шифрованием, в той же транзакции, что и данные. Превышение возвращает
`store.ErrRotationRequired` и откатывает транзакцию целиком. Повтор уже сохранённой
записи в текущей эпохе не расходует бюджет; удаление, Prune и перезапуск его
не восстанавливают. Один ID эпохи должен всегда означать один и тот же ключ;
нельзя использовать один ключ под разными ID или в независимых БД с отдельными
счётчиками.

Это бюджет сохранённых шифротекстов, а не всех вызовов `AEAD.Seal`: при откате
откатывается и расход. Случайный nonce при этом действительно был использован,
но откатанный шифротекст не выдаётся через API и не становится доступной записью.
В этой модели откат не добавляет наблюдаемую пару шифротекстов с одинаковым nonce.
Учёт не защищает от восстановления старой копии БД, вмешательства в counters или
наблюдения внутренних буферов процесса. Исторический расход до миграции неизвестен.
Для scope envelopes под стабильным derived key прежний предел 2³² остаётся
обязанностью хоста; их формат и ключ этим изменением не ротируются.

Ключи и plaintext существуют в памяти процесса. Очистка временных byte buffers
не гарантирует уничтожение AES key schedule, строк или копий Go GC; защита от
доступа к памяти процесса не заявляется. Errors не раскрывают provider/SQL raw
ошибки или содержимое пар. DB создаётся 0600; небезопасные существующие файлы
отвергаются. Родительский каталог — доверенный, обычно 0700, его создаёт хост.

## Завершаемая ротация

При `ErrRotationRequired` хост должен сменить ключ истории; автоматической
ротации в Store нет. Чтение существующих данных продолжает работать.

1. Все процессы переключают `Current` на новый epoch; старый материал остаётся
   доступен `Lookup`. Epoch IDs неизменяемы; для сходимости sweep Current стабилен.
2. Любой Publish/Renew перешифровывает старые snapshots **всей затронутой живой
   цепочки**, включая parent и siblings, а также переподписывает metadata/renewals.
   Даже no-op replay выполняет rewrap, но **не продлевает TTL**.
3. `Rewrap(ctx)` обрабатывает остальные живые цепочки, по одной транзакции на
   цепочку; `Run(ctx)` вызывает его после Prune. Ошибка одной цепочки не мешает
   обработке остальных. Enumeration разбита на страницы, plaintext обрабатывается
   по одному узлу без материализации предков, объём цепочки ограничен настройками.
4. `EpochReferences(ctx)` читает транзакционные счётчики. Старый ключ можно убрать
   только когда все writers уже переключены и для эпохи нет ссылок. Учитываются
   также expired rows до Prune. Backup требует отдельного решения о ключах.

Counters поддерживаются SQLite triggers на insert/delete/update epoch и FK
cascade; rollback откатывает counters вместе с данными. Записи не пересчитываются
через `count(*)` на каждую публикацию. `Rewrap` не меняет время истечения. Он расходует бюджет новой эпохи и работает
после исчерпания старой; в новой эпохе должно хватать места на целую цепочку.
При отсутствии старого ключа живая история даёт `ErrKeyUnavailable`; восстановить
уже потерянный материал ротация не может. Ключи Store самостоятельно не удаляет.

## TTL, очистка, семантика

- Publish — atomic put-if-absent-or-identical. Сравниваются Marker/Original/
  AliasType/Group без порядка и provenance; исходная provenance сохраняется.
  Конфликт — `ErrConflict`. Пустые пары — известный родитель без подмен (S11), новый пустой ChainID генерируется.
- Новая публикация продлевает всю цепочку; идентичный повтор не продлевает TTL.
  Load возвращает независимую копию и не продлевает TTL. На точной границе expiry
  результат отсутствует: `(zero, false, nil)`.
- Renew хранит только исходного предка и completed ID, не пары unstored child.
  Повтор completed ID или уже опубликованный ребёнок — no-op по TTL. Конфликт
  живого предка запрещён; после expiry исходный parent может быть восстановлен.
- Активный Exchange держит detached snapshot. Prune удаляет строки, но не эту
  копию; долгий запрос может вызвать Renew после expiry. Pin/Release API не нужен.

Глобальная очистка выполняется только через Prune/Run, **вне** транзакций
Publish/Renew. Для повторного использования истёкшего адреса Publish/Renew делают
отдельный ограниченный DELETE только цепочек этого Scope, затронутых parent/ID
или явно заданным ChainID; это не глобальный sweep. Далее publication выполняется
собственной атомарной транзакцией. Повреждённые unrelated rows не участвуют.

**Expired rows удаляются без Lookup и без проверки proof.** Подмена expires
в прошлое может лишить истории, но не раскрыть пары; она трактуется как expiry.
Подмена expires в будущее не обходит authentication: Load живой записи проверяет
proof до выдачи данных. Исчезновение записи и полный rollback backup без внешнего
доверенного журнала не обнаруживаются. Counters — эксплуатационные данные, а не
защита от владельца, способного переписать всю БД/индексы/triggers.

Run продолжает работу после ошибки и повторяет попытку на следующем интервале.
Хост должен подключить `OnMaintenanceError` для видимой диагностики; callback
быстрый, не panics, без логирования чувствительных значений. Context cancellation
завершает Run; Close тоже останавливает цикл. При остановке хост отменяет context,
дожидается Run и закрывает Store. Источники ключей остаются собственностью хоста.

## Кодек, лимиты и конфигурация

Binary codec v3 (чтение старого v2 сохранено): big-endian uint32 version, pair count, length-prefixed ChainID,
затем девять length-prefixed строк каждой пары: Marker, Original, AliasType, Group,
Origin.ExchangeID/OccurrenceID/RuleVersion, RuleID, EntityType. Проверяются размеры,
дубликаты marker, пустые marker/original и остаток bytes. Никакой UTF-8 нормализации.

| Options | Default при нуле |
|---|---|
| Path, TTL, Keys, IndexKeys | обязательны; TTL > 0 |
| MaxPairs | 100000 |
| MaxSnapshotBytes | 32 MiB encoded plaintext, разрешено до 1 GiB |
| MaxDeltaDepth | min(32, MaxEntriesPerChain); от 1 до min(MaxEntriesPerChain, 65536) |
| MaxEntriesPerChain | 10000 snapshots + renewals |
| MaxEntriesPerScope | 100000 snapshots + renewals **на Scope** |
| Readers | 4 read-only connections |
| CleanupInterval | min(TTL, 1 минута) |
| Clock | time.Now, concurrent-safe, диапазон Unix nanoseconds |

Scope components и raw IDs ограничены 1024 байтами. Превышение квоты — ErrLimit,
без вытеснения живой истории. Квота одного клиента не расходует квоту другого;
проверка читает два точечных counters по индексам. Просроченные unrelated записи
освобождают квоту после Prune, поэтому обслуживание должно быть запущено.

Общий физический диск/WAL/backup бюджет остаётся обязанностью хоста (filesystem
quota/отдельные файлы для доверенных границ). `MaxDatabaseBytes` не добавлен: общий
жёсткий потолок снова создаёт cross-scope отказ; SQLite page_count не ограничивает
WAL и не является строгой гарантией. Число Scope должен ограничивать admission хоста.

Хранилище настраивают хосты; своего YAML у `console/store` нет. Фактические
ключи:

| Хост | Где | Ключи | Секреты |
|---|---|---|---|
| прокси | `config.yaml` | `state.store: sqlite`, `state.path`, `state.session_ttl`, `state.tenant`, `trusted_client` | переменные окружения, см. [«Подключение в прокси»](#подключение-в-прокси-s11) |
| плагин CPA | `plugins.configs.llm-guard` | `history.store: sqlite`, `history.path`, `history.ttl`, `history.epoch`, `history.readers`, `history.max_pairs`, `history.max_snapshot_bytes`, `history.max_entries_per_chain`, `history.max_entries_per_scope` | файлы `data_dir/keys`, см. [справочник плагина](../plugins/cliproxy.md#история-продолжения-диалога) |

Секретный материал — в keyring/secret manager, не YAML. Совместный файл требует
общих index master, scope model и providers, способных обслуживать все Scope файла.
Backend обязательно включает credential namespace, Scope не выводится из ключей.

## Миграция и проверки хостов

Схемы 2 и 3 автоматически мигрируют в 4 при `Open` в одной immediate-транзакции.
Для схемы 2 сначала создаётся `state_epoch_usage`, существующие эпохи получают
расход 0. Переход 3 → 4 добавляет `base` и `depth` за O(1), без переписывания
тел: старые узлы v2 остаются самостоятельными (`base IS NULL`, `depth=0`).
`state_meta.version` и `PRAGMA user_version` становятся 4. Новые узлы имеют
кодек v3; они могут ссылаться на старые v2. Старые бинарники отвергают схему 4;
все процессы на одном файле нужно обновлять одновременно. Откат требует backup.

Засев нулём сохраняет возможность записи после обновления: для истории принят
эксплуатационный масштаб оборота строк с TTL и квотами, в отличие от журнала с
принудительным исчерпанием старых эпох. Это не восстановление прежнего расхода
и не доказательство его верхней границы: старые ключи с неизвестным сроком службы
следует сменить при обновлении.

v1 была предварительной схемой S10 до рецензии. v2 меняет индексы, counters,
codec и proofs, поэтому Open возвращает отдельный `ErrVersion` на v1/неизвестную
версию **до изменения таблиц**. Автоматическая миграция v1 не реализована:
использовать новый файл либо согласовать отдельный offline import с сохранением
старых ключей. Нельзя подменять номер схемы вручную. `MaxEntries` заменён на
`MaxEntriesPerScope`, `IndexKeys` теперь обязателен. Ошибка не включает fail-open.

Обычный `go test ./...` запускает одну suite `storetest.Run` непосредственно
на SQLite и настоящем `engine.NewMemoryStore`: `TestContract/sqlite` и
`TestContract/memory`. Включены alias/group и provenance. Legacy-адаптер,
вложенный Go-модуль и вложенный запуск `go test` удалены; тесты работают
в общем `go.work` проекта. Engine здесь не меняется.

`store/testdata/cpa_probe.py CPA_BINARY OUTPUT_DIR` собирает **две** native ABI
.so с этим Store, запускает отдельный CPA и вызывает resource probes параллельно.
Проверено на CPA v8.1.8/dbe641f linux/amd64: обе .so загружены, 16 concurrent
SQLite Publish/Load проверок проходят. Это smoke хранилища внутри CPA, а не
сквозная проверка маскирования рабочего плагина S12.

Для c-shared обязателен linker version script. `store/testdata/cshared/exports.map`
экспортирует только ABI init и test probe; `nm -D --defined-only` подтверждает
**0 sqlite3_* exports**. S12 должен включить аналогичный map в production сборку,
оставив `cliproxy_plugin_init` и нужные публичные ABI entrypoints, убрав test probe:

```sh
go build -buildmode=c-shared \
  -ldflags '-extldflags=-Wl,--version-script=/absolute/path/exports.map' \
  -o plugin.so ./path/to/plugin
```

Обычный build без этого флага не скрывает SQLite. Проверка двух независимых копий
в CPA подтверждает отсутствие конфликтов на проверенной платформе; S12 повторяет
smoke на окончательном production бинарнике/сборке. Другие ОС не проверялись.

## Подключение в прокси (S11)

Прокси выбирает хранилище конфигурацией `state.store` (по умолчанию `memory` —
`engine.MemoryStore`, `Prune` раз в min(TTL, 1 минута)); `sqlite` открывает
`console/store` по `state.path` с TTL `state.session_ttl` и запускает `Run`,
ошибки обслуживания пишутся в журнал процесса (`history maintenance failed`).
Если `Publish` или `Renew` исчерпал бюджет, прокси пишет `history key rotation
required` с ID эпохи один раз за время работы процесса, а плагин увеличивает
диагностический счётчик
`history_key_rotation_required` (нужна ротация ключа истории). Эти сообщения
формируются до преобразования ошибки движком в `CodeHistory`, без значений
снимков и ключевого материала; процесс продолжает работу.

В прокси смените `LLM_GUARD_HISTORY_KEY`, добавьте прежний ключ в
`LLM_GUARD_HISTORY_KEY_PREVIOUS` и перезапустите все процессы. В плагине задайте
новый `history.epoch` и перезапустите хост, сохранив старые файлы ключей до
завершения Rewrap и проверки `EpochReferences`.

Ключи — переменные окружения, по 32 байта в Base64:

| Переменная | Роль |
|---|---|
| `LLM_GUARD_HISTORY_KEY` | текущий StorageKey; ID эпохи — `h-` и 8 байт SHA-256 от ключа с доменом, поэтому эпоха неизменна и не раскрывает ключ |
| `LLM_GUARD_HISTORY_KEY_PREVIOUS` | прежние StorageKey через запятую, отдаются только `Lookup` |
| `LLM_GUARD_HISTORY_INDEX_KEY` | index master; не меняется |

Все эти ключи и ключ маркеров (`LLM_GUARD_PROJECT_KEY`) обязаны различаться,
иначе запуск отклоняется (`cmd/llm-guard TestHistoryKeysMustDiffer`).

Scope прокси: Tenant — `state.tenant` (по умолчанию `default`, не выводится
из ключа маркеров), Client — `trusted_client` (без него хранилище движку не
передаётся и продолжения отклоняются), Backend — `sha256:` от формата, схемы и
хоста провайдера и всех заголовков учётных данных с префиксами длины. Сам
Backend хранилище видит только внутри зашифрованного конверта Scope и
HMAC-индексов.
