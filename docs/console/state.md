# Постоянная история диалогов

`console/store.Store` реализует `engine.StateStore` для прокси и CPA.
Хосты S11/S12 создают хранилище и передают его в `engine.Dependencies.State`.
Источник ключей, доверенный Scope и жизненный цикл принадлежат хосту.

## Движок хранения и схема

SQLite через `github.com/mattn/go-sqlite3 v1.14.32` выбран потому, что этот же
драйвер уже используется журналом проекта. Транзакции дают атомарную проверку
конфликта, публикацию, renewal и изменение TTL даже между процессами.
Проверяется сборка маленькой обвязки с `-buildmode=c-shared`; engine остаётся
без cgo. Целевая платформа — linux/amd64, `CGO_ENABLED=1`, C-компилятор.

Настройки SQLite: WAL, `synchronous=FULL`, foreign keys, busy timeout 5 секунд,
`BEGIN IMMEDIATE`; один connection на Store. Все операции сериализуются через
транзакции SQLite, включая чтение согласованного snapshot/chain. Это сознательный
выбор корректности и предсказуемого использования памяти; отдельные процессы
могут открыть одну БД. Не использовать сетевую файловую систему.

Версия схемы — **1**, неизвестная версия запрещает открытие. Таблицы:

| Таблица | Данные |
|---|---|
| `state_meta` | единственная версия схемы |
| `state_chains` | `(scope, chain)` PK, `expires` Unix nanoseconds, `epoch`, AEAD `proof` |
| `state_snapshots` | `(scope, response)` PK, chain FK, schema version, epoch, encrypted body |
| `state_renewals` | `(scope, chain, completed)` PK, epoch, AEAD proof идемпотентности |

Удаление цепочки каскадно удаляет снимки и renewal IDs. Есть индексы срока
истечения и снимков по цепочке. Scope кодируется как base64 трёх строк с
32-битными длинами: Tenant, Client, Backend. Поэтому разделители, NUL и
невалидный UTF-8 не смешивают пространства имён. Идентификаторы стабильны,
не выводятся из сменяемого HMAC-ключа; Backend включает provider и credential
namespace. Scope назначается доверенным хостом, а не телом запроса.

Снимок имеет явный бинарный codec: uint32 version, uint32 pair count, затем для
каждой пары девять length-prefixed строк: Marker, Original, AliasType, Group,
Origin.ExchangeID, Origin.OccurrenceID, Origin.RuleVersion, RuleID, EntityType.
Числа big-endian. Кодек сохраняет байты без UTF-8-нормализации, проверяет длины,
число пар, пустые marker/original, дубликаты marker и отсутствие хвоста.
`json.Marshal(StateSnapshot)` здесь неприменим: Original имеет `json:"-"`.

## Шифрование и ротация

Все поля пары, включая original и provenance, зашифрованы **до передачи SQLite**.
На диске body — случайный 12-байтовый nonce и AES-256-GCM ciphertext/tag.
Associated data включает отдельный domain separator, schema version, полный
Scope, ChainID, response ID и key epoch. Перенос ciphertext на другой адрес
не проходит аутентификацию. Срок истечения цепочки и записи идемпотентности
также защищены AEAD с отдельными domain separators. SQL и provider errors
возвращаются как безопасные sentinel errors, без исходных значений.

Новый файл создаётся с правами 0600, WAL/SHM наследуют режим SQLite; существующий
необычный или доступный группе/остальным файл отвергается. Каталог должен быть
доверенным, принадлежать пользователю процесса и обычно иметь режим 0700.
Store не защищает от подмены файлов в недоверенном родительском каталоге.

Scope, response/chain/completed IDs, timestamps, epochs, размеры и количество
строк остаются видимыми. AEAD не доказывает свежесть полной копии БД и не может
обнаружить удаление всех следов строки: rollback backup и намеренная потеря данных
требуют внешнего доверенного журнала. Подмена существующих зашифрованных записей
или их аутентифицируемых полей вызывает ошибку, а не успешное чтение.

Хост реализует **отдельный** интерфейс:

```go
type StorageKeyProvider interface {
    Current(context.Context, engine.Scope) (store.StorageKey, error)
    Lookup(context.Context, engine.Scope, string) (store.StorageKey, error)
}
```

`StorageKey{ID, Bytes}` содержит 32 случайных байта и непустой epoch ID до 1024
байт. Провайдер конкурентно-безопасен, отдаваемые bytes неизменяемы во время
вызова. Store копирует ключ перед созданием AES. Хост не должен использовать
тот же ключ для marker HMAC, journal fingerprints или другого назначения.
`engine.KeyProvider` не меняется; ключи не сохраняются в SQLite.

Ротация:

1. Добавить новый epoch в provider и атомарно переключить Current.
2. Сохранить Lookup для старых epochs. Новые записи используют Current;
   существующие снимки читаются исходными ключами, без фонового переписывания.
3. Сохранять старые ключи, пока существуют ссылающиеся строки **во всех трёх
   таблицах**, включая backups, которые требуется уметь восстановить.
4. Выполнить Prune с ещё доступными ключами, затем удалить неиспользуемые epochs.

TTL скользящий: новый потомок/renewal продлевает всю цепочку. Поэтому «удалить
старый ключ через один TTL после ротации» неверно — активная цепочка может жить
дольше. Можно перечислить используемые epochs следующим запросом из доверенного
административного инструмента, после координации с Current/пишущими процессами:

```sql
SELECT epoch FROM state_chains
UNION SELECT epoch FROM state_snapshots
UNION SELECT epoch FROM state_renewals;
```

Store намеренно не удаляет ключи сам. Преждевременный отзыв ключа даёт
`ErrKeyUnavailable`, не cache miss. Даже для проверки TTL и очистки нужен ключ
аутентификации метаданных цепочки. Сбой проверки очистки возвращается хосту;
нельзя молча считать такую очистку успешной.
Для случайных 96-битных GCM nonces хост должен менять epoch до 2³² операций
AEAD этим ключом; учитывать также proofs метаданных, а не только snapshots.

## Семантика

- Publish — atomic put-if-absent-or-identical. Сравниваются Marker, Original,
  AliasType, Group без порядка и provenance; существующая provenance сохраняется.
  Разные mapping или непустой другой ChainID дают `ErrConflict`.
- Пустые пары Publish — no-op. Пустой ChainID нового снимка получает случайный ID.
  Идентичный повтор не продлевает TTL; новый response продлевает всю цепочку.
- Load не продлевает TTL, возвращает независимую копию. На точной границе expiry
  цепочка уже недоступна. Missing/expired — `(zero, false, nil)`; ошибки не misses.
- Renew хранит только исходного предка и completed ID, не пары ребёнка.
  Повтор completed ID и уже опубликованный ребёнок той же цепочки не продлевают TTL.
  Конфликт живого предка запрещён. После expiry Renew может вернуть исходного предка.
- **Закрепление активного обмена:** Exchange владеет отсоединённой копией Load.
  Prune удаляет истёкшие строки БД, но не эту копию. Долгий обмен сохраняет пары и
  может вызвать Renew после expiry. Это согласованная с координатором семантика
  `internal/state.MemoryHistory`; Pin/Release/lease API отсутствует и не требуется.
- Отмена context проверяется до изменений и commit; SQLite rollback не оставляет
  частичной публикации. Callback ключей обязан соблюдать переданный context.

## Настройки и подключение

`Open(store.Options)` требует Path, положительный TTL и Keys. Родительский каталог
создаёт хост. Clock — optional конкурентно-безопасный clock для тестов; production
использует `time.Now`. Диапазон времени ограничен Unix nanoseconds (до 2262 года).

| Поле | Нулевое значение / default |
|---|---|
| TTL | ошибка; хост выбирает явно |
| MaxPairs | 100000 пар на снимок |
| MaxSnapshotBytes | 32 MiB plaintext codec на снимок, максимум настройки 1 GiB |
| MaxEntriesPerChain | 10000 snapshot + renewal записей на цепочку |
| MaxEntries | 100000 snapshot + renewal записей во всей БД |
| CleanupInterval | min(TTL, 1 минута) |

Scope components, response IDs, chain IDs и key IDs ограничены 1024 байтами.
Отрицательные лимиты отвергаются. Превышение размера — `ErrLimit`; это отказ,
не вытеснение живой цепочки. За счёт count × snapshot-size ограничена логическая
ёмкость, но WAL/страницы/backup требуют дополнительного места. Хосту нужен
дисковый бюджет; TTL удаляет строки, но не обещает уменьшения размера файла БД.

Хост запускает `Run(ctx)` отдельной goroutine и наблюдает возвращённую ошибку.
При остановке отменяет context, ждёт Run, затем вызывает идемпотентный Close.
Close останавливает Run, но не закрывает host-owned Keys. Publish/Renew также
убирают просроченные цепочки в своей транзакции. Load может оставить истёкшую
строку до следующей очистки, но никогда не возвращает её как живую.

Предложенная конфигурация для S11/S12 (парсер в S10 не добавляется):

```yaml
history:
  driver: sqlite
  path: /var/lib/llm-guard/history.sqlite
  ttl: 24h
  cleanup_interval: 1m
  max_pairs: 100000
  max_snapshot_bytes: 33554432
  max_entries_per_chain: 10000
  max_entries: 100000
  encryption:
    provider: host-keyring
    current_epoch: history-2026-11
```

Материал ключей хранится в host keyring/secret manager, не в этой конфигурации.
Прокси и плагин могут использовать один формат и реализацию, но обязаны согласовать
Scope, ключи, TTL и лимиты при совместном доступе. Для отдельных доверенных границ
предпочтительны отдельные файлы и keyrings.

## Проверки и миграция

Общий `store/storetest.Run` принимает factory StateStore с TTL 1 час и test clock.
Он запускается на SQLite и на `internal/state.MemoryHistory` через **тестовый**
адаптер в `store/testdata/legacy`. Этот nested module нужен только пока S9 реализует
NewMemoryStore; он не участвует в production graph. После S9 ту же suite можно
вызвать с factory `engine.NewMemoryStore`, не менять сами сценарии.

Дополнительные тесты: aliases/provenance, concurrent connections/conflict,
restart subprocess без Close, key rotation/revocation, no plaintext DB/WAL,
tampering и malformed codec, limits/rollback, background cleanup и fuzz.

Существующий API engine не меняется. Дисковая схема новая; автоматического импорта
старой in-memory истории нет. При миграции нужно выбрать стабильный Scope,
создать отдельные encryption keys, решить доступный дисковый бюджет и включить
хранилище в хосте. Ошибка открытия/чтения не должна включать обход защиты.
