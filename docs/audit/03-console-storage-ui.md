# Аудит подсистемы консоли, хранилищ, криптографии, алертов, эндпоинтов, `journal-maintain` и Web UI (`console/`)

Инженерная спецификация исправлений по итогам комплексного аудита модуля `github.com/andreeyka/llm-guard/console` (включая `console/journal`, `console/store`, `console/rulehistory`, `console/rulesmgr`, `console/rulebundle`, `console/inspector`, `console/portal`, `console/localauth`, `console/alerts`, `console/endpoints`, `console/cmd/journal-maintain` и `console/ui/web`).

Смежные контракты: [контракт консоли](../console/contract.md), [шифрование журнала](../console/journal.md), [постоянная история v2](../console/state.md), [сессии S](../console/session-s.md).

## Сводный реестр находок

| ID | Критичность | Приоритет | Компонент | Краткое описание |
|---|---|---|---|---|
| `SEC-CON-01` | High | P1 | `console/journal` | Офлайн-восстановление открытого текста PII/секретов из одного `journal.db` (`value_salt` хранится в открытом виде в `meta`) |
| `PERF-CON-02` | High | P1 | `console/journal` | Голодание на единственном SQLite-соединении (`MaxOpenConns(1)`), некэшируемое чтение ключей с диска в `pathCounts`, рваные чтения с ложным `ErrCorrupt` в `RuleAnalytics`, межпроцессный `SQLITE_BUSY` в `Rewrap` |
| `DOS-CON-03` | High | P1 | `console/inspector` | DoS-амплификация памяти (OOM > 1,2 ГБ) в `ParseConversation` через `json.MarshalIndent` на глубоко вложенном JSON |
| `REL-CON-04` | High | P1 | `console/cmd/journal-maintain`, `console/journal` | `journal-maintain --action=epochs` мутирует БД, создаёт ключи и необратимо удаляет потоки через `journal.Open` |
| `SEC-CON-05` | Medium | P2 | `console/localauth`, `console/portal` | Отсутствие rate limiting на аутентификации и флуд логов неаутентифицированными запросами |
| `SEC-CON-06` | Medium | P2 | `console/localauth`, `console/portal`, `console` | Неотзываемые stateless-cookie на 30 дней (`DELETE /session` оставляет украденную cookie валидной; коллизия cookie в пределах секунды; `portal.New` игнорирует `SessionPolicy`) |
| `SEC-CON-07` | Medium | P2 | `console/alerts`, `console/rulebundle` | SSRF в вебхуках алертов (разрешён `http://`, нет фильтрации IP) и нефильтрованные редиректы/IP в загрузчике `rulebundle` |
| `SEC-CON-08` | Medium | P2 | `console/inspector`, `console/rulesmgr` | Оракул нарушения границы `ScopeReveal` для скрытых исключений через `Validate`/`Draft`/`Examples` (и `shortHash` в `Exceptions`) |
| `SEC-CON-09` | Medium | P2 | `console/rulehistory` | Незашифрованная БД `rulehistory` с чувствительными примерами/исключениями без проверки прав (`0700`/`0600`), защиты от симлинков (`Lstat`), `_secure_delete=on`, `_synchronous=FULL` и `temp_store=MEMORY` |
| `REL-CON-10` | Medium | P2 | `console/journal` | `Store.Rewrap` сжигает по 256 nonce каждый тик на любой неперешифровываемой ячейке, порождая неограниченное число файлов `journal-auto-*.key` |
| `SEC-CON-11` | Medium | P2 | `console/store` | Случайные 96-битные nonce AES-GCM без контроля бюджета шифрований и неротируемый `metadataKey` |
| `LOW-CON-12` | Low | P3 | `console/journal`, `console/store`, `console/rulebundle` | Неполное зануление ключевого материала и открытых текстов в памяти |
| `LOW-CON-13` | Low | P3 | `console/inspector`, `console/portal` | Несогласованность security-заголовков и проверки `Content-Type` (`application/json`, HSTS, CSP `ManagementOrigin`) |
| `LOW-CON-14` | Low | P3 | `console/inspector` | `exceptionChange`: YAML-разбор до проверки `maxAuditBody` и нестрогий decode; TOCTOU `ExpectedVersion` и отсутствие `readViewGuard` в `Services.Delete`; отсутствие `disclose(ctx)` в `activeCatalog.RuleVersion` |
| `LOW-CON-15` | Low | P3 | `console/rulesmgr`, `console/inspector` | Конкуренция на эксклюзивном `Manager.mu` и двойная компиляция каталога в `Draft`/`Validate`; пересоздание карты `operations()` на каждый запрос |
| `LOW-CON-16` | Low | P3 | `console/*`, `console/ui/web` | 10 дефектов надёжности, безопасности и Web UI (`endpoints`, `rulehistory`, `alerts`, `rulebundle`, `rulesmgr`, `localauth`, `portal`, `store`, `ui/web/history.js`) |

---

## SEC-CON-01: Офлайн-восстановление открытого текста PII/секретов из одного `journal.db` (`value_salt` в открытом виде в `meta`)

### Метаданные

- **Критичность:** High
- **Приоритет:** P1
- **Компонент:** `console/journal` (аналитика, фингерпринтинг, хранение ключей)
- **Локализация:**
  - [analytics.go](../../console/journal/analytics.go#L18-L45) (`analysisSchema`, `analysisTables`, `Store.Fingerprint`)
  - [store.go](../../console/journal/store.go#L26) (`Store.salt`), [store.go](../../console/journal/store.go#L329-L334) (`Store.Put` — запись `hits.data`)
  - [sink.go](../../console/journal/sink.go#L178-L180) (`hit`), [sink.go](../../console/journal/sink.go#L209-L214) (`Fingerprinter.Fingerprint`)

### Описание проблемы и первопричина

В [analytics.go](../../console/journal/analytics.go#L18-L36) соль фингерпринтинга `value_salt` (32 случайных байта) генерируется при открытии журнала и сохраняется **в открытом виде** непосредственно внутри файла `journal.db` в таблице `meta`:

```sql
CREATE TABLE IF NOT EXISTS meta(key TEXT PRIMARY KEY, value BLOB NOT NULL);
```

Затем `Store.Fingerprint(value)` ([analytics.go](../../console/journal/analytics.go#L41-L45)) вычисляет 64-битный усечённый HMAC-SHA256 по этой соли (`hex.EncodeToString(m.Sum(nil)[:8])`), а `Sink` ([sink.go](../../console/journal/sink.go#L178-L180)) и `Store.Put` ([store.go](../../console/journal/store.go#L329-L334)) сохраняют получившийся отпечаток `$.value` в открытом JSON-блобе колонки `hits.data` вместе с `rule_id` и `$.type` (например, телефон, ИНН, СНИЛС, номер банковской карты, email, корпоративный логин, IP-адрес). Кроме того, таблица `verdicts(rule_id, value, ...)` хранит те же отпечатки бессрочно — вне окна TTL.

Первопричина: ключевой материал для keyed-хэширования помещён в ту же область доверия (файл `journal.db`), что и сами отпечатки. Документация [journal.md](../console/journal.md#L72-L76) заявляет, что резервная копия `journal.db` без каталога ключей `key_dir` не позволяет восстановить чувствительные значения, однако хранение `value_salt` внутри `journal.db` делает это утверждение ложным для всех структурированных PII и секретов с малой или средней энтропией.

### Влияние и сценарий воспроизведения

1. Злоумышленник получает доступ **только** к файлу `journal.db` (например, утечка бэкапа БД, снапшот диска без `key_dir`, доступ к резервной копии на внешнем хранилище), не имея доступа к `journal-*.key`.
2. Выполняет запросы к `journal.db`:
   ```sql
   SELECT hex(value) FROM meta WHERE key = 'value_salt';
   SELECT rule_id, json_extract(data, '$.type'), json_extract(data, '$.value')
   FROM hits WHERE json_extract(data, '$.value') <> '';
   ```
3. Имея 32-байтовый ключ HMAC-SHA256 (`value_salt`) и точный тип сущности (`$.type` / `rule_id`), злоумышленник запускает офлайн-перебор на GPU (десятки миллиардов операций HMAC-SHA256/с):
   - номера телефонов РФ/США (`10^10` вариантов): минуты на одном GPU;
   - СНИЛС (`10^9` вариантов с контрольной суммой) и 10-значные ИНН (`10^9` с контрольной суммой): секунды;
   - номера банковских карт с известным BIN (6–8 цифр + контрольная цифра Луна = `10^7`–`10^9` вариантов): секунды;
   - корпоративные email, номера паспортов, внутренние ID, пароли по словарям: секунды.
4. Нарушается ключевая гарантия конфиденциальности `journal.db` при разделении БД и ключей; причём отпечатки в `verdicts` остаются уязвимыми даже после истечения TTL журнала.

### Метод исправления

Вынести ключ фингерпринтинга за пределы `journal.db` в изолированное хранилище ключей (вне каталога журнала — по аналогии с `journal-*.key` и `console/store.IndexKeyProvider`), сохранив в `meta` только несекретную контрольную метку ключа.

1. **Новый интерфейс провайдера и файловая реализация** — [keys.go](../../console/journal/keys.go):
   - Ввести опциональный интерфейс `FingerprintKeyProvider` (и реализовать его на `FileKeys`):
     ```go
     // FingerprintKeyProvider supplies a stable 32-byte key for value fingerprints,
     // stored outside journal.db and cryptographically independent from AEAD epochs.
     type FingerprintKeyProvider interface {
     	FingerprintKey(ctx context.Context) ([]byte, error)
     }
     ```
   - Реализовать `FileKeys.FingerprintKey(ctx)` для файла `filepath.Join(k.Dir, "journal-fingerprint.key")`:
     - проверка `checkKeyDirectory(k.Dir)`;
     - атомарное создание (`os.CreateTemp` + `0600` + `f.Sync()` + `os.Link` + `dir.Sync()`) только при явном инициализирующем методе `ensureFingerprintKey(initial []byte)` (не воссоздавать потерянный ключ, если в `meta` уже записан `fingerprint_key_check`);
     - при чтении — `os.Lstat`, проверка `IsRegular()` и `Perm()&0077 == 0`, длина ровно 32 байта.
   - Запретить повторное использование байтов AEAD-ключа эпохи в качестве ключа фингерпринтинга (разделение доменов ключей).
2. **Обновление `Store.analysisTables()` и `Open()`** — [analytics.go](../../console/journal/analytics.go), [store.go](../../console/journal/store.go):
   - Использовать отдельную контрольную запись в `meta`: `key = 'fingerprint_key_check'`, `value = HMAC-SHA256(fpKey, "llm-guard/journal/fingerprint-key-check/v1")`.
   - При открытии `Store`:
     - Получить `fpKey` от `FingerprintKeyProvider` (если внешний `KeyProvider` не реализует `FingerprintKeyProvider`, требовать явной передачи или возвращать `ErrKeyUnavailable` — не откатываться молча к хранению соли в SQLite).
     - Если в `meta` есть старый `value_salt` (миграция со схемы v4 -> v5):
       - Если `FileKeys`: атомарно перенести существующий `value_salt` в `journal-fingerprint.key` (если файла ещё нет), записать `fingerprint_key_check`, выполнить `DELETE FROM meta WHERE key='value_salt'` (под `_secure_delete=on`) и пометить необходимость/выполнить `VACUUM` для затирания страниц WAL/БД, после чего поднять `PRAGMA user_version = 5`.
       - Если `journal-fingerprint.key` уже существует, сверить его `fingerprint_key_check`; при несовпадении вернуть ошибку `ErrKeyUnavailable` (fail-closed, без молчаливой порчи вердиктов).
     - Если `meta` пуст (новая БД): создать `journal-fingerprint.key` (если ещё не существует), записать `fingerprint_key_check` в `meta`.
     - Если `fingerprint_key_check` уже присутствует в `meta`: проверить `hmac.Equal(storedCheck, deriveCheck(fpKey))`; при несовпадении вернуть `ErrKeyUnavailable`.
   - Пример логики проверки ключа в [analytics.go](../../console/journal/analytics.go):
     ```go
     func fingerprintKeyCheck(key []byte) []byte {
     	m := hmac.New(sha256.New, key)
     	m.Write([]byte("llm-guard/journal/fingerprint-key-check/v1"))
     	return m.Sum(nil)
     }

     func (s *Store) initFingerprintKey(ctx context.Context) error {
     	var storedCheck []byte
     	checkErr := s.db.QueryRowContext(ctx, "SELECT value FROM meta WHERE key='fingerprint_key_check'").Scan(&storedCheck)
     	if checkErr != nil && !errors.Is(checkErr, sql.ErrNoRows) {
     		return checkErr
     	}
     	var legacySalt []byte
     	legacyErr := s.db.QueryRowContext(ctx, "SELECT value FROM meta WHERE key='value_salt'").Scan(&legacySalt)
     	if legacyErr != nil && !errors.Is(legacyErr, sql.ErrNoRows) {
     		return legacyErr
     	}
     	defer clear(legacySalt)

     	provider, ok := s.keys.(FingerprintKeyProvider)
     	if !ok {
     		return ErrKeyUnavailable
     	}
     	key, err := s.resolveFingerprintKey(ctx, provider, legacySalt, errors.Is(checkErr, sql.ErrNoRows))
     	if err != nil {
     		return err
     	}
     	wantCheck := fingerprintKeyCheck(key)
     	if errors.Is(checkErr, sql.ErrNoRows) {
     		tx, err := s.db.BeginTx(ctx, nil)
     		if err != nil {
     			clear(key)
     			return err
     		}
     		defer tx.Rollback()
     		if _, err = tx.ExecContext(ctx, "INSERT INTO meta(key, value) VALUES('fingerprint_key_check', ?)", wantCheck); err != nil {
     			clear(key)
     			return err
     		}
     		if len(legacySalt) > 0 {
     			if _, err = tx.ExecContext(ctx, "DELETE FROM meta WHERE key='value_salt'"); err != nil {
     				clear(key)
     				return err
     			}
     		}
     		if err = tx.Commit(); err != nil {
     			clear(key)
     			return err
     		}
     	} else if !hmac.Equal(storedCheck, wantCheck) {
     		clear(key)
     		return ErrKeyUnavailable
     	}
     	s.salt = key
     	return nil
     }
     ```
3. **Разделение домена HMAC по правилу (опционально для новых версий `journal/v2`)** — [sink.go](../../console/journal/sink.go#L207-L214), [analytics.go](../../console/journal/analytics.go#L41-L45):
   - При сохранении `FingerprintKeyID = "journal/v1"` существующие вердикты и агрегаты остаются на 100% совместимы после переноса `value_salt` во внешний файл.
   - В качестве усиления для `journal/v2` (или при создании новой БД) дополнительно увеличить длину отпечатка с 64 бит (`[:8]`) до 128 бит (`[:16]`) и рассмотреть domain-separation (учитывая ограничение [service_obs.go](../../console/inspector/service_obs.go#L202): сейчас проверяется `len(v.Fingerprint) != 16`, при расширении до 128 бит потребуется обновить валидацию на `16 || 32` hex-символов).
4. **Обновление документации** — [journal.md](../console/journal.md#L22-L24): убрать утверждение «fingerprint salt в БД не скрывается», задокументировать файл `journal-fingerprint.key` и требования к его раздельному резервному копированию.

### Граничные случаи и совместимость

- **Обратная совместимость существующих журналов (schema 4 -> schema 5):** автоматический перенос `value_salt` из `meta` в `key_dir/journal-fingerprint.key` сохраняет идентичность всех ранее вычисленных `hits.data.$.value` и `verdicts.value`. После `DELETE FROM meta WHERE key='value_salt'` необходимо выполнить `PRAGMA wal_checkpoint(TRUNCATE)` и `VACUUM` (либо предоставить команду в `journal-maintain`), чтобы старая соль не осталась в старых кадрах WAL-файла или свободных страницах SQLite.
- **Утерянный `journal-fingerprint.key`:** если в `meta` уже есть `fingerprint_key_check`, `Open` **не должен** молча генерировать новый ключ — обязан завершаться с `ErrKeyUnavailable`, иначе новые отпечатки перестанут совпадать с `verdicts` и старыми хитами.
- **Внешние `KeyProvider` (кастомные хосты/тесты):** следует обновить тестовые/хостовые провайдеры для реализации `FingerprintKeyProvider` либо предоставить helper `WithFingerprintKey(kp KeyProvider, key []byte)` для обратной совместимости в тестах.
- **Контракт консоли:** формат wire DTO (`console.Hit.Fingerprint`, `console.Verdict.Fingerprint`) и `FingerprintKeyID` (`"journal/v1"`) остаются неизменными, если длина отпечатка сохраняется 16 hex-символов; при переходе на `journal/v2` (32 hex-символа) `service_obs.go:202` должен принимать оба формата.

### Критерии приёмки и тест-план

- **Критерии приёмки:**
  1. В новом и мигрированном `journal.db` отсутствует строка `value_salt` в таблице `meta`, а сырой дамп файлов `journal.db`, `journal.db-wal`, `journal.db-shm` не содержит байтов `s.salt`.
  2. `journal-fingerprint.key` создаётся в `key_dir` с правами `0600` (каталог `0700` вне `journal.dir`), отклоняются симлинки и права `g/o`.
  3. Открытие БД с другим `journal-fingerprint.key` или отсутствующим файлом (при наличии `fingerprint_key_check`) возвращает `ErrKeyUnavailable`.
- **Тест-план (`console/journal/analytics_test.go`, `crypto_test.go`):**
  - `TestFingerprintKeyStoredOutsideDB`: создать журнал, записать hit с фингерпринтом, закрыть, проверить `bytes.Contains(dbBytes, salt) == false` и наличие `key_dir/journal-fingerprint.key` с mode `0600`.
  - `TestFingerprintKeyMigrationFromMeta`: создать БД схемы 4 с `meta.value_salt`, записать hit и verdict, переоткрыть новой версией -> проверить, что `Fingerprint(v)` остался тем же, `meta.value_salt` удалён, `fingerprint_key_check` создан, `journal-fingerprint.key` содержит перенесённый ключ.
  - `TestFingerprintKeyMismatchFailsClosed`: подменить `journal-fingerprint.key` -> `Open` возвращает `ErrKeyUnavailable`.
  - `TestFingerprintKeySymlinkAndPermRejected`: подложить симлинк или файл `0644` -> `Open` возвращает `ErrKeyUnavailable`.

---

## PERF-CON-02: Голодание на единственном SQLite-соединении, некэшируемое чтение ключей в `pathCounts`, рваные чтения с ложным `ErrCorrupt` и `SQLITE_BUSY` в `Rewrap`

### Метаданные

- **Критичность:** High
- **Приоритет:** P1
- **Компонент:** `console/journal` (пул соединений SQLite, аналитика, криптография, запись)
- **Локализация:**
  - [store.go](../../console/journal/store.go#L85-L90), [store.go](../../console/journal/store.go#L118) (`Open`: `MaxOpenConns(1)`, отсутствие `readDB` и `_txlock=immediate`)
  - [analytics.go](../../console/journal/analytics.go#L217-L313) (`RuleAnalytics`), [analytics.go](../../console/journal/analytics.go#L336-L373) (`Report`), [analytics.go](../../console/journal/analytics.go#L379-L418) (`pathCounts`)
  - [keys.go](../../console/journal/keys.go#L20-L40) (`FileKeys.Lookup` — чтение с диска на каждый вызов)
  - [writer.go](../../console/journal/writer.go#L32), [writer.go](../../console/journal/writer.go#L46), [writer.go](../../console/journal/writer.go#L51), [writer.go](../../console/journal/writer.go#L115-L122) (`Writer` queue=32, `Put`, `Prune`/`Rewrap`, `RecordDurable`)
  - [crypto.go](../../console/journal/crypto.go#L107) (`sql.ErrNoRows` -> `ErrCorrupt`), [crypto.go](../../console/journal/crypto.go#L173-L239) (`Rewrap` — deferred transaction)

### Описание проблемы и первопричина

В `console/journal` объединены четыре взаимосвязанных архитектурных дефекта работы с SQLite и ключами:

1. **Единственное соединение на все чтения и записи (`MaxOpenConns(1)`):** в [store.go](../../console/journal/store.go#L85-L90) открыт ровно один `*sql.DB` с `SetMaxOpenConns(1)` и `SetMaxIdleConns(1)` (в отличие от `console/store`, который использует отдельный read-only пул `readDB`). Несмотря на WAL-режим, все аналитические запросы (`Report`, `RuleAnalytics`, `Flows`, `Hits`), фоновый `Writer.run` (`Put`, `Prune`, `Rewrap`) и синхронный аудит `RecordDurable` ([writer.go](../../console/journal/writer.go#L115-L122)) выстраиваются в единую последовательную очередь.
2. **Некэшируемое чтение ключей с диска и неоптимальный JOIN в `pathCounts`:** [analytics.go](../../console/journal/analytics.go#L379-L403) соединяет `hits` и `secrets` через `CASE WHEN json_valid(z.kind) THEN json_extract(z.kind,'$[0]')='hit' AND ...`, что не позволяет SQLite использовать первичный ключ `secrets(owner, kind)` для точечного поиска. Далее для **каждой** строки в цикле `rows.Next()` вызывается `s.keys.Lookup(ctx, epoch)` ([analytics.go](../../console/journal/analytics.go#L392)), а `FileKeys.Lookup` ([keys.go](../../console/journal/keys.go#L20-L40)) на каждый вызов выполняет `os.Stat(dir)` + `os.Lstat(path)` + `os.ReadFile(path)` + `aes.NewCipher` + `cipher.NewGCM`. При 50 000 хитов это 150 000 системных вызовов и 50 000 инициализаций AES-GCM при удержании единственного соединения БД.
3. **Рваные чтения (torn reads) и ложный `ErrCorrupt` в `RuleAnalytics` и `Report`:**
   - `RuleAnalytics` ([analytics.go](../../console/journal/analytics.go#L217-L313)) выполняет 8+ раздельных запросов вне транзакции, а в строках 299–306 для каждого элемента `a.Top` вызывает `s.secret(ctx, s.db, v.ExampleFlow, hitKind(v.ExampleHit, "original"))`.
   - Если между основным запросом `vals` (строка 271) и циклом `s.secret` (строка 302) сработает `Prune` (или запись истечёт и будет удалена по `ON DELETE CASCADE`), `secrets` уже не содержит строки. Функция `secret()` ([crypto.go](../../console/journal/crypto.go#L106-L108)) превращает `sql.ErrNoRows` в `ErrCorrupt` («missing encrypted cell»), и клиент получает ложную ошибку повреждения криптоданных (`503 journal encrypted data authentication failed`), а также несогласованные счётчики между разделами отчёта (в том числе в `Report` между `SELECT COUNT(*) FROM flows` в строке 339 и основным CTE в строке 342).
4. **Межпроцессный `SQLITE_BUSY` без ожидания `busy_timeout` в `Rewrap`:** DSN в [store.go](../../console/journal/store.go#L85) не задаёт `_txlock=immediate`. В [crypto.go](../../console/journal/crypto.go#L173) `Rewrap` открывает `s.db.BeginTx(ctx, nil)` (DEFERRED транзакцию), сначала выполняет `SELECT` (получая SHARED lock), а затем на строках 228/233 пытается выполнить `INSERT`/`UPDATE` (апгрейд до RESERVED/EXCLUSIVE). По спецификации SQLite апгрейд из read-транзакции при конкурирующем писателе (например, другой процесс хоста или `journal-maintain`) **немедленно** возвращает `SQLITE_BUSY`, полностью игнорируя `_busy_timeout=2500`, что вызывает ошибку обслуживания `journal_maintenance_error`.

### Влияние и сценарий воспроизведения

- **Отказ/деградация прокси-трафика:** один запрос `GET rule-analytics?reveal=true` или `GET rule-report` по правилу с десятками тысяч хитов удерживает единственный коннект SQLite секунды. Очередь `Writer.queue` (размер 32, [writer.go](../../console/journal/writer.go#L32)) мгновенно переполняется — события теряются (`dropped` растёт). В режиме `audit_required` вызовы `RecordDurable` блокируются, и прокси начинает отказывать клиентским LLM-запросам по таймауту.
- **Ложные алерты целостности:** при параллельном запуске `Prune` и `RuleAnalytics(WithOriginals)` на пограничных по TTL записях `RuleAnalytics` возвращает `ErrCorrupt`, вызывая ложную тревогу о повреждении/подмене БД.
- **Сбои фоновой ротации:** при запуске двух процессов (прокси + CPA или прокси + `journal-maintain`) на одном `journal.db` транзакция `Rewrap` получает немедленный `SQLITE_BUSY` и выставляет `healthy=false` (`journal_maintenance_error`).

### Метод исправления

Повторить проверенную архитектуру `console/store` ([store.go](../../console/store/store.go#L112-L145)):

1. **Разделить соединения на `writeDB` (`s.db`) и `readDB` (`s.readDB`)** — [store.go](../../console/journal/store.go#L19-L32,L85-L120,L225):
   - Для `s.db` (писатель): добавить `_txlock=immediate` и увеличить `_busy_timeout=5000`; оставить `SetMaxOpenConns(1)` и `SetMaxIdleConns(1)`.
   - Для `s.readDB` (читатели): открыть отдельный `*sql.DB` с `mode=ro&_query_only=on&_txlock=deferred&_busy_timeout=5000`, `SetMaxOpenConns(4)`, `SetMaxIdleConns(4)`.
   - В `Close()` закрывать оба пула через `errors.Join(s.readDB.Close(), s.db.Close())`.
   - Перевести все read-only методы (`Flow`, `Flows`, `Facets`, `RequestSizeStats`, `Hits`, `RuleVersion`, `Rules`, `Verdicts`, `MarkedValues`, `RuleAnalytics`, `Report`, `EpochReferences`, `ActiveEpoch`, `RuleAlerts`) на `s.readDB`.
   ```go
   writeURI := url.URL{
       Scheme:   "file",
       Path:     path,
       RawQuery: "_journal_mode=WAL&_foreign_keys=on&_busy_timeout=5000&_secure_delete=on&_synchronous=FULL&_txlock=immediate",
   }
   db, err := sql.Open(journalDriver, writeURI.String())
   // ...
   db.SetMaxOpenConns(1)
   db.SetMaxIdleConns(1)

   readURI := url.URL{
       Scheme:   "file",
       Path:     path,
       RawQuery: "mode=ro&_query_only=on&_foreign_keys=on&_busy_timeout=5000&_txlock=deferred",
   }
   readDB, err := sql.Open(journalDriver, readURI.String())
   // ...
   readDB.SetMaxOpenConns(4)
   readDB.SetMaxIdleConns(4)
   ```
2. **Обернуть `RuleAnalytics`, `Report` и `Facets` в единую read-only транзакцию** — [analytics.go](../../console/journal/analytics.go#L199-L373):
   - В `RuleAnalytics`: открыть `tx, err := s.readDB.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})` + `defer tx.Rollback()`.
   - Все запросы внутри `RuleAnalytics` (агрегаты, `Days`, `Endpoints`, `Types`, `CoveredBy`, `pathCounts(ctx, tx, rule, cut)`, `LostTo`, `vals`, цикл `s.secret(ctx, tx, ...)`, `verdicts`) выполнять на одном `tx` с одним значением `cut := s.cutoff()`. В WAL-режиме SQLite гарантирует изоляцию уровня snapshot на время read-транзакции — `Prune` не сможет удалить строки, видимые этому `tx`, полностью устраняя рваные чтения и ложный `ErrCorrupt`.
   - Аналогично обернуть `Report` ([analytics.go](../../console/journal/analytics.go#L336-L373)) и `Facets` ([store.go](../../console/journal/store.go#L501-L525)) в `s.readDB.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})`.
3. **Оптимизировать SQL и кэшировать AEAD по эпохам в `pathCounts` (и на уровне вызова)** — [analytics.go](../../console/journal/analytics.go#L379-L418):
   - Заменить неиндексируемое условие JOIN на точное равенство по первичному ключу `secrets(owner, kind)`:
     ```sql
     SELECT h.flow_id, h.id, z.epoch, z.data
     FROM hits h
     JOIN flows f ON f.id = h.flow_id
     JOIN secrets z ON z.owner = h.flow_id AND z.kind = json_array('hit', h.id, 'path')
     WHERE h.rule_id = ? AND f.finished > ? AND json_extract(h.data, '$.direction') = 'request'
     ```
     *(Примечание: `hitKind(hit, "path")` сериализует `["hit", id, "path"]` через `json.Marshal` — идентично `json_array('hit', h.id, 'path')` без пробелов в SQLite; для гарантии экранирования управляющих символов можно также проверить эквивалентность или использовать `json_array` в SQLite 3.38+ — у `mattn/go-sqlite3` v1.14.32 встроен SQLite 3.45+.)*
   - Внутри `pathCounts` (и в `Flow`/`Hits`/`Rewrap`) создать локальный кэш `aeads := make(map[string]cipher.AEAD)` на время одного вызова:
     ```go
     aeads := make(map[string]cipher.AEAD, 4)
     lookupAEAD := func(epoch string) (cipher.AEAD, error) {
         if a, ok := aeads[epoch]; ok {
             return a, nil
         }
         k, e := s.keys.Lookup(ctx, epoch)
         if e != nil || k.ID != epoch {
             clear(k.Bytes)
             return nil, ErrKeyUnavailable
         }
         a, e := aead(k)
         clear(k.Bytes)
         if e != nil {
             return nil, e
         }
         aeads[epoch] = a
         return a, nil
     }
     ```
   - Заменить `unseal(k, ...)` на `unsealWith(a, epoch, id, kind, data)` и занулять `p` после использования (`defer clear(p)` / `clear(p)` в конце итерации). Это сокращает число обращений к диску с O(N строк) до O(K эпох) (обычно K = 1..2), не удерживая ключи в долгоживущем кэше, если администратор удалил файл эпохи или изменил права на него.
4. **Исключить `SQLITE_BUSY` при апгрейде транзакции в `Rewrap`** — [crypto.go](../../console/journal/crypto.go#L173):
   - Поскольку `s.db` теперь открыт с `_txlock=immediate`, `s.db.BeginTx(ctx, nil)` сразу выполняет `BEGIN IMMEDIATE` и корректно ждёт освобождения писателя в пределах `_busy_timeout=5000`.
   - При чтении кандидатов на rewrap (см. также `REL-CON-10`) считывать батч через `s.readDB`, расшифровывать вне write-транзакции, резервировать точное количество nonce и применять `UPDATE` короткой `BEGIN IMMEDIATE`-транзакцией на `s.db` (с проверкой `WHERE rowid=? AND epoch=?`, чтобы не перезаписать конкурентно обновлённую ячейку).

### Граничные случаи и совместимость

- **Создание БД до открытия `readDB`:** `readDB` (`mode=ro`) должен открываться в `Open()` **после** завершения `migrate()`, `initRotation()`, `initFingerprintKey()` и `Prune()`, чтобы схема и WAL уже существовали на диске (аналогично [store.go](../../console/store/store.go#L125-L144)).
- **In-memory / нестандартные пути:** `journal.Open` всегда работает с реальным файлом `filepath.Join(dir, "journal.db")`, поэтому `mode=ro` на локальной ФС полностью поддерживается.
- **`json_array` vs `json.Marshal`:** для строк с `<`, `>`, `&` Go `json.Marshal` экранирует их как `\u003c`, `\u003e`, `\u0026`, тогда как SQLite `json_array` — нет. Однако `h.ID` генерируется как безопасный ASCII-идентификатор (без HTML-символов). Чтобы гарантировать 100% совместимость при любых произвольных `h.ID`, следует либо валидировать/нормализовать `h.ID`, либо добавить покрывающий индекс/проверить формат `hitKind` (использовать `z.kind = json_array('hit', h.id, 'path')` + убедиться, что `hitKind` не использует HTML-экранирование: `enc.SetEscapeHTML(false)` — для новых и старых ASCII `h.ID` строки побайтово совпадают).
- **Обратная совместимость схемы БД:** изменения не требуют смены схемы таблиц.

### Критерии приёмки и тест-план

- **Критерии приёмки:**
  1. Долгий аналитический запрос на `readDB` не блокирует `Put` / `RecordDurable` и не приводит к росту `Writer.Dropped()`.
  2. `RuleAnalytics(WithOriginals)` на 10 000 хитов выполняет не более O(числа эпох) вызовов `KeyProvider.Lookup`.
  3. Параллельные `Prune` и `RuleAnalytics(WithOriginals)` никогда не возвращают `ErrCorrupt`.
  4. Два процесса / два инстанса `*Store` на одном `journal.db`, одновременно выполняющие `Put` и `Rewrap`, не получают `SQLITE_BUSY` при нормальной нагрузке.
- **Тест-план:**
  - `TestConcurrentAnalyticsAndRecordDurable`: запустить тяжёлую выборку `RuleAnalytics`/`Report` на БД с 10k строк и параллельно выполнить 100 записей `RecordDurable` — убедиться в отсутствии таймаутов и `dropped == 0`.
  - `TestPathCountsCachesKeyLookup`: обернуть `KeyProvider` счётчиком вызовов `Lookup`; записать 500 хитов одной эпохи; вызвать `RuleAnalytics(WithOriginals)` -> `lookupCount <= 2` (вместо 500+).
  - `TestRuleAnalyticsNoFalseCorruptDuringPrune`: в цикле параллельно вызывать `Prune` (сдвигая часы `now`) и `RuleAnalytics(WithOriginals)` — ни одной ошибки `ErrCorrupt`.
  - `TestRewrapConcurrentWriterNoBusy`: два `*Store` на одном `dir`, один непрерывно пишет `Put`, второй выполняет `Rewrap` -> ошибок `SQLITE_BUSY` нет.

---

## DOS-CON-03: DoS-амплификация памяти (OOM > 1,2 ГБ) в `ParseConversation` через `json.MarshalIndent` на глубоко вложенном JSON

### Метаданные

- **Критичность:** High
- **Приоритет:** P1
- **Компонент:** `console/inspector` (парсер диалогов)
- **Локализация:**
  - [messages.go](../../console/inspector/messages.go#L153-L161) (`items`), [messages.go](../../console/inspector/messages.go#L185) (`item`), [messages.go](../../console/inspector/messages.go#L235) (`parts`), [messages.go](../../console/inspector/messages.go#L262) (`block`), [messages.go](../../console/inspector/messages.go#L289-L301) (`text`)
  - [service_journal.go](../../console/inspector/service_journal.go#L228-L278) (`Services.Conversation`)

### Описание проблемы и первопричина

Функция `text(v any) string` в [messages.go](../../console/inspector/messages.go#L289-L301) преобразует любые нестроковые JSON-структуры (неизвестные типы сообщений, `arguments`, `input`, `output`, произвольные элементы массива `messages`/`contents`/`input`, fallback в `block()`) в форматированный текст с помощью `json.MarshalIndent(v, "", "  ")`:

```go
func text(v any) string {
	if s, ok := v.(string); ok {
		return s
	}
	if v == nil {
		return ""
	}
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return ""
	}
	return string(b)
}
```

`json.MarshalIndent` добавляет `2 * depth` пробелов на **каждую** строку каждого вложенного элемента. Стандартный декодер `encoding/json` в Go допускает вложенность до `maxNestingDepth = 10000`. При максимально допустимом размере сохранённого тела в журнале `journal.BodyLimit = 128 KiB` ([writer.go](../../console/journal/writer.go#L14)):
- открывающая цепочка `[[...[` глубины `d = 9998` занимает 9 998 байт;
- оставшиеся ~110 KiB внутри самого глубокого массива вмещают ~55 000 элементов вида `0,0,0,...`;
- при вызове `json.MarshalIndent(v, "", "  ")` каждый из 55 000 элементов выводится на отдельной строке с отступом `2 * 9998 ≈ 20 000` пробелов:
  `55 000 * 20 000 байт ≈ 1,1 ГБ` (плюс открывающие/закрывающие скобки `10 000 * 10 000 ≈ 100 МБ` и промежуточные буферы реаллокации `bytes.Buffer` + копирование в `string(b)` -> **пиковое потребление > 2,4 ГБ RAM** на один 128 KiB запрос!).

Кроме того:
- В `Services.Conversation` ([service_journal.go](../../console/inspector/service_journal.go#L252)) `ParseConversation(c.Text)` вызывается без какого-либо бюджета на результирующий размер, даже если запрошена всего 1 страница (`limit=1`).
- Рекурсивная функция `parts(v any)` ([messages.go](../../console/inspector/messages.go#L214-L236)) обходит произвольно вложенные массивы `[]any` и объекты `{"parts": {"parts": ...}}` без ограничения глубины рекурсии и без лимита суммарного объёма памяти.

### Влияние и сценарий воспроизведения

1. Клиент (или любой пользователь за прокси/CPA) отправляет LLM-запрос размером <= 128 KiB на любой перехватываемый эндпоинт:
   ```json
   {"messages":[{"type":"custom","x":[[[... 9990 уровней ... 0,0,0,...,0 ...]]]}]}
   ```
2. Журнал сохраняет тело (128 KiB — в пределах `BodyLimit`).
3. Администратор открывает этот flow в Web UI консоли (вкладка «Диалог» автоматически вызывает `GET flow-conversation?flow=...&kind=original_request&reveal=true`), либо атакующий с `read+reveal` сам вызывает `GET flow-conversation`.
4. `ParseConversation` вызывает `json.MarshalIndent` -> мгновенная аллокация > 1,2–2,4 ГБ на запрос -> **OOM-kill процесса прокси или CPA** (отказ в обслуживании всего защитного шлюза).

### Метод исправления

Устранить квадратичную амплификацию памяти в `messages.go` и ввести строгие бюджеты на глубину, количество частей и суммарный размер вывода:

1. **Ограничить форматирование в `text()` и ввести общий бюджет парсера** — [messages.go](../../console/inspector/messages.go):
   - Константы лимитов:
     ```go
     const (
     	maxPartTextBytes      = 64 << 10  // 64 KiB на одну текстовую часть
     	maxConversationBytes  = 512 << 10 // 512 KiB суммарного текста всех частей (<= 4x BodyLimit)
     	maxPrettyIndentDepth  = 16        // глубже 16 уровней отступы не увеличиваются (или компактный JSON)
     	maxParseRecursion     = 64        // ограничение глубины рекурсии в parts()/fields()
     	maxConversationParts  = 4096      // ограничение числа Part
     )
     ```
   - Заменить `json.MarshalIndent(v, "", "  ")` в `text(v)` на безопасную функцию `formatJSONBounded(v any, maxBytes int) string`:
     - Сначала сериализовать компактно (`json.Marshal(v)` — размер компактного JSON строго линеен относительно входа, без амплификации пробелами!).
     - Если компактная сериализация уже превышает `maxBytes` — усечь по границе UTF-8 руны с суффиксом `"\n… (усечено)"`.
     - Если компактный JSON меньше `maxBytes`, выполнить потоковое форматирование с помощью ограниченного индентера (подсчитывая глубину вложенности: при `depth > maxPrettyIndentDepth` или при превышении лимита байт `maxBytes` переключиться на компактный вывод / остановить запись и вернуть компактный или усечённый результат, гарантируя верхнюю границу `<= maxBytes` аллоцированной памяти).
     ```go
     func formatJSONBounded(v any, maxBytes int) string {
     	compact, err := json.Marshal(v)
     	if err != nil {
     		return ""
     	}
     	if len(compact) > maxBytes {
     		return truncateUTF8(string(compact), maxBytes) + "\n… (truncated)"
     	}
     	var out bytes.Buffer
     	out.Grow(min(len(compact)*2, maxBytes))
     	depth := 0
     	inString := false
     	escaped := false
     	for i := 0; i < len(compact); i++ {
     		c := compact[i]
     		if inString {
     			out.WriteByte(c)
     			if escaped {
     				escaped = false
     			} else if c == '\\' {
     				escaped = true
     			} else if c == '"' {
     				inString = false
     			}
     		} else {
     			switch c {
     			case '"':
     				inString = true
     				out.WriteByte(c)
     			case '{', '[':
     				out.WriteByte(c)
     				depth++
     				if depth <= maxPrettyIndentDepth && i+1 < len(compact) && compact[i+1] != '}' && compact[i+1] != ']' {
     					out.WriteByte('\n')
     					writeSpaces(&out, depth*2)
     				}
     			case '}', ']':
     				if depth > 0 {
     					depth--
     				}
     				if depth < maxPrettyIndentDepth && i > 0 && compact[i-1] != '{' && compact[i-1] != '[' {
     					out.WriteByte('\n')
     					writeSpaces(&out, depth*2)
     				}
     				out.WriteByte(c)
     			case ',':
     				out.WriteByte(c)
     				if depth <= maxPrettyIndentDepth {
     					out.WriteByte('\n')
     					writeSpaces(&out, depth*2)
     				}
     			case ':':
     				out.WriteString(": ")
     			default:
     				out.WriteByte(c)
     			}
     		}
     		if out.Len() > maxBytes {
     			// Pretty-print exceeded budget: fall back to compact representation.
     			return string(compact)
     		}
     	}
     	return out.String()
     }
     ```
2. **Ограничить глубину рекурсии и бюджет памяти в `conversationParser`** — [messages.go](../../console/inspector/messages.go#L48-L62,L214-L271):
   - Добавить поля `usedBytes int`, `partCount int`, `truncated bool` в `conversationParser`.
   - В `parts(v any, depth int)` добавить проверку `if depth >= maxParseRecursion`: вместо дальнейшей рекурсии возвращать `[]Part{{Kind: "other", Text: formatJSONBounded(v, maxPartTextBytes)}}`.
   - В `add(role, parts)`: ограничивать `len(p.Text)` оставшимся бюджетом `maxConversationBytes - p.usedBytes` и `maxConversationParts`; при исчерпании бюджета выставлять `p.truncated = true` и в `ParseConversation` возвращать `Complete: complete && !p.truncated`.
   - В `items()` проверять `p.truncated` перед декодированием следующих элементов массива, чтобы не тратить CPU после исчерпания бюджета.
3. **Учёт `conv.Complete` в `Services.Conversation`** — [service_journal.go](../../console/inspector/service_journal.go#L252-L253):
   - Уже корректно пробрасывает `out.Complete = conv.Complete`; при срабатывании бюджета `out.Complete` станет `false`, что полностью соответствует контракту [contract.md](../console/contract.md#L57) («усечённый или partial результат полным не считается»).

### Граничные случаи и совместимость

- **Нормальные LLM-запросы** (OpenAI Chat/Responses, Claude, Gemini с `tool_call`/`tool_result` до глубины 16 и размером до 64 KiB): вывод полностью идентичен прежнему по смыслу и читаемости.
- **Обрезанные журналом тела** (`Truncated: true`): потоковое чтение элементов массива `messages` сохраняется; при превышении лимита памяти `Complete` становится `false`.
- **Пустые объекты/массивы** `{}` / `[]`: форматируются компактно как `{}` и `[]`, без лишних переносов строк.
- **Корректность UTF-8 при усечении:** `truncateUTF8` обязан откатывать границу до `utf8.RuneStart` (как в [writer.go](../../console/journal/writer.go#L71-L73)).

### Критерии приёмки и тест-план

- **Критерии приёмки:**
  1. На 128 KiB JSON с глубиной вложенности 9 990 и 50 000 листьями `ParseConversation` потребляет < 5 МБ heap-памяти (вместо > 1,2 ГБ) и завершается < 100 мс.
  2. На 128 KiB глубоко вложенных `{"parts": {"parts": ...}}` нет переполнения стека и память ограничена `maxConversationBytes`.
  3. Все существующие тесты `console/inspector/messages_test.go` проходят без регрессий.
- **Тест-план (`console/inspector/messages_test.go`):**
  - `TestParseConversationDeepNestingNoOOM`: сгенерировать 128 KiB payload с вложенностью 9 900 массивов и 50 000 чисел, замерить `runtime.MemStats` / `testing.AllocsPerRun` и время, убедиться что `len(result)` ограничен и `TotalAlloc` < 16 МБ.
  - `TestParseConversationDeepPartsRecursion`: вложенные объекты `{"parts": ...}` глубиной 500 -> корректный возврат без panic.
  - `TestFormatJSONBoundedUTF8`: проверить усечение многобайтовых UTF-8 строк без разрыва рун.

---

## REL-CON-04: `journal-maintain --action=epochs` мутирует БД, создаёт ключи и необратимо удаляет потоки через `journal.Open`

### Метаданные

- **Критичность:** High
- **Приоритет:** P1
- **Компонент:** `console/cmd/journal-maintain`, `console/journal`
- **Локализация:**
  - [main.go](../../console/cmd/journal-maintain/main.go#L19-L20), [main.go](../../console/cmd/journal-maintain/main.go#L45-L74) (`--epoch`, `--ttl`, вызов `journal.Open`)
  - [store.go](../../console/journal/store.go#L123-L169) (`Open`: `migrate`, `initRotation`, `k.create()`, `analysisTables`, `Prune`)

### Описание проблемы и первопричина

Утилита `journal-maintain` имеет режим инспекции `--action=epochs` (значение по умолчанию!), предназначенный для просмотра активной эпохи и счётчиков ссылок по эпохам перед удалением старых ключей ([journal.md](../console/journal.md#L133-L148)). Однако в [main.go](../../console/cmd/journal-maintain/main.go#L45) **обе** команды (`epochs` и `rewrap`) открывают хранилище через стандартный `journal.Open(dir, ttl, time.Now, journal.FileKeys{Dir: keyDir, Epoch: epoch})`.

При вызове `journal.Open` ([store.go](../../console/journal/store.go#L123-L169)) выполняются необратимые мутации БД и файловой системы:
1. Строка 123: `s.migrate()` — автоматически мигрирует схему 3 -> 4 (записывает в `epoch_usage` и меняет `user_version`).
2. Строка 125: `s.initRotation()` — создаёт таблицы и вставляет строки в `epoch_usage`.
3. Строки 128–150: если для переданного `--epoch` (по умолчанию `"1"`!) в БД нет ссылок и нет записи в `epoch_usage`, вызывает `k.create()` — **создаёт новый файл ключа `journal-1.key` на диске** и добавляет строку в `epoch_usage`!
4. Строка 165: `s.analysisTables()` — создаёт таблицы `meta`/`verdicts` и генерирует `value_salt`.
5. **Строка 168: `s.Prune(context.Background())` — НАВСЕГДА УДАЛЯЕТ все `flows`, `hits`, `secrets` (по `ON DELETE CASCADE`) и неиспользуемые `versions` старше `--ttl` (по умолчанию `30d`)!**

### Влияние и сценарий воспроизведения

1. Хост работает с retention `ttl: 365d` (или `90d`) и базовой эпохой `key_epoch: "2"` (эпоха `"1"` уже была выведена из эксплуатации и удалена).
2. Оператор запускает «безопасную» диагностическую команду без дополнительных флагов:
   ```sh
   journal-maintain --dir /var/lib/llm-guard/journal --key-dir /etc/llm-guard/keys --action epochs
   ```
3. Значения флагов по умолчанию: `--epoch=1`, `--ttl=720h` (30 дней).
4. `journal.Open` мгновенно и молча:
   - **навсегда стирает 11 месяцев аудиторских записей журнала** (все записи старше 30 дней);
   - создаёт мусорный файл ключа `journal-1.key` в `/etc/llm-guard/keys`;
   - модифицирует файл БД (нарушая целостность offline-бэкапа или конфликтуя с работающим хостом).
5. Аналогично при `--action=rewrap`: если оператор забыл указать `--ttl`, совпадающий с конфигурацией хоста, перешифрование уничтожит исторические данные.

### Метод исправления

Разделить открытие журнала на три явных режима в `console/journal` и полностью убрать неявный `Prune`/создание ключей из `journal-maintain`:

1. **Добавить read-only инспекцию в `console/journal`** — новый файл `console/journal/inspect.go` (или в [store.go](../../console/journal/store.go)):
   ```go
   // EpochReport is a read-only summary of journal key epochs and references.
   type EpochReport struct {
   	SchemaVersion int              `json:"schema_version"`
   	Active        string           `json:"active_epoch,omitempty"`
   	Heads         map[string]string `json:"epoch_heads,omitempty"`
   	References    map[string]int64 `json:"references"`
   	Usage         map[string]int64 `json:"usage,omitempty"`
   }

   // InspectEpochs opens journal.db strictly read-only without migrating,
   // creating files/keys, or pruning records.
   func InspectEpochs(ctx context.Context, dir, baseEpoch string) (EpochReport, error) {
   	if dir == "" {
   		return EpochReport{}, errors.New("invalid journal directory")
   	}
   	path, err := filepath.Abs(filepath.Join(dir, "journal.db"))
   	if err != nil {
   		return EpochReport{}, err
   	}
   	st, err := os.Lstat(path)
   	if err != nil {
   		return EpochReport{}, err
   	}
   	if !st.Mode().IsRegular() {
   		return EpochReport{}, errors.New("journal must be a regular file")
   	}
   	uri := url.URL{Scheme: "file", Path: path, RawQuery: "mode=ro&_query_only=on&_busy_timeout=2500"}
   	db, err := sql.Open(journalDriver, uri.String())
   	if err != nil {
   		return EpochReport{}, err
   	}
   	defer db.Close()
   	db.SetMaxOpenConns(1)

   	tx, err := db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
   	if err != nil {
   		return EpochReport{}, err
   	}
   	defer tx.Rollback()

   	var report EpochReport
   	if err = tx.QueryRowContext(ctx, "PRAGMA user_version").Scan(&report.SchemaVersion); err != nil {
   		return EpochReport{}, err
   	}
   	if report.SchemaVersion < 3 || report.SchemaVersion > schemaVersion {
   		return report, fmt.Errorf("unsupported journal schema %d", report.SchemaVersion)
   	}
   	// Чтение References (secrets UNION ALL versions), Heads (epoch_heads), Usage (epoch_usage)
   	// строго через SELECT без DDL/DML.
   	// Если baseEpoch != "": Active = Heads[baseEpoch] (или baseEpoch).
   	return report, nil
   }
   ```
2. **Добавить опцию открытия без `Prune` и без автосоздания ключей для maintenance** — [store.go](../../console/journal/store.go):
   - Ввести внутреннюю или экспортируемую структуру `OpenOptions`:
     ```go
     type OpenOptions struct {
     	SkipPrune     bool // не удалять записи по TTL при открытии
     	NoCreateKeys  bool // не создавать новые базовые key-файлы при открытии
     }
     func OpenWithOptions(dir string, ttl time.Duration, now func() time.Time, opts OpenOptions, providers ...KeyProvider) (*Store, error)
     ```
   - `Open(...)` делегирует в `OpenWithOptions(..., OpenOptions{}, providers...)` (100% обратная совместимость для хостов).
   - В `OpenWithOptions`:
     - если `opts.NoCreateKeys`, пропустить блок создания ключа (`k.create()` на строках 137–149) и требовать, чтобы целевая эпоха уже существовала (если не передан явный флаг создания новой эпохи);
     - если `opts.SkipPrune`, пропустить `s.Prune(context.Background())` на строке 168 (и позволить `ttl == 0` при `opts.SkipPrune == true`, так как `Rewrap` вообще не использует `ttl`).
3. **Обновить `console/cmd/journal-maintain/main.go`** — [main.go](../../console/cmd/journal-maintain/main.go#L15-L75):
   - Для `--action=epochs`:
     - Вызывать `journal.InspectEpochs(ctx, dir, epoch)` — **не** требовать `--key-dir` и `--ttl` (при передаче `--ttl` предупреждать или игнорировать, но никогда не удалять данные!).
     - Сохранить обратную совместимость полей JSON-вывода (`active_epoch`, `references`) с добавлением опциональных `schema_version`, `epoch_heads`, `usage`.
   - Для `--action=rewrap`:
     - Убрать дефолтный `--ttl=30d` (сделать `--ttl` по умолчанию `0` — «не удалять»).
     - Открывать журнал через `journal.OpenWithOptions(dir, ttl, time.Now, journal.OpenOptions{SkipPrune: true, NoCreateKeys: !createKey}, journal.FileKeys{Dir: keyDir, Epoch: epoch})`.
     - Если оператор хочет отдельно выполнить prune — вынести это в явное действие `--action=prune` с обязательным флагом `--ttl` (без умолчания!).
     - Добавить флаг `--create-key` (по умолчанию `false`), чтобы `--action=rewrap --epoch=2` не создавал случайно файл ключа при опечатке в имени эпохи (или явно создавал ключ только при `--create-key`).

### Граничные случаи и совместимость

- **Совместимость CLI-скриптов:** вызов `journal-maintain --dir ... --key-dir ... --epoch 2 --action epochs` продолжает работать (принятый `--key-dir` можно опционально проверить на наличие файлов эпох без их создания/изменения), JSON содержит `active_epoch` и `references`.
- **Журнал на read-only ФС / бэкапе:** `InspectEpochs` сможет инспектировать read-only снимок (при наличии `-shm` или с `immutable=1` при недоступности записи, если это бэкап без `-wal`).
- **Схема 3 без таблиц `epoch_heads`/`epoch_usage`:** `InspectEpochs` проверяет `SchemaVersion == 3` и читает только `secrets`/`versions`, не падая с `no such table: epoch_heads`.
- **Обновление документации:** обновить примеры и предупреждения в [journal.md](../console/journal.md#L133-L148), указав, что `epochs` теперь строго read-only, а `rewrap` не выполняет неявный prune.

### Критерии приёмки и тест-план

- **Критерии приёмки:**
  1. Запуск `journal-maintain --action=epochs` не изменяет `mtime`/SHA-256 файла `journal.db`, не создаёт файлов в `--key-dir` и не удаляет просроченные записи (даже старше 30 дней).
  2. Запуск `journal-maintain --action=rewrap` без `--ttl` перешифровывает все записи (включая старые) и не удаляет ни одного `flow`.
  3. Запуск `journal-maintain --action=epochs` на директории с правами `0500` (read-only) завершается успешно.
- **Тест-план (`console/cmd/journal-maintain/main_test.go`, `console/journal/inspect_test.go`):**
  - `TestInspectEpochsIsStrictlyReadOnly`: создать журнал с записью 100-дневной давности и эпохой `"2"`, зафиксировать SHA-256 `journal.db` и список файлов `key_dir`, выполнить `run(dir, keyDir, "epochs", "1", 30*24*time.Hour, false)` -> проверить, что `journal-1.key` НЕ создан, запись 100-дневной давности осталась в БД, файл БД не модифицирован.
  - `TestRewrapDoesNotPruneOldFlows`: создать журнал с записью 100-дневной давности в эпохе `"1"`, создать ключ `"2"`, выполнить `run(..., "rewrap", "2", ...)` -> запись перешифрована в эпоху `"2"` и сохранена.
  - `TestInspectEpochsSchema3`: проверить корректный отчёт для БД схемы 3 без автомиграции в схему 4.

---

## SEC-CON-05: Отсутствие rate limiting на эндпоинтах аутентификации и флуд логов

### Метаданные

- **Критичность:** Medium
- **Приоритет:** P2
- **Компонент:** `console/localauth`, `console/portal`
- **Локализация:**
  - [session.go](../../console/localauth/session.go#L36-L44) (`Sessions.Authorized`), [session.go](../../console/localauth/session.go#L108-L119) (`Sessions.ServeHTTP` — `POST /session`)
  - [http.go](../../console/portal/http.go#L138-L157) (`Portal.authenticate`), [http.go](../../console/portal/http.go#L210-L231) (`OpTicketExchange`)
  - [broker.go](../../console/portal/broker.go#L125-L157) (`Broker.Exchange` — O(N) скан и `prune` под `b.mu.Lock()`)

### Описание проблемы и первопричина

Контракт консоли [contract.md](../console/contract.md#L238-L239) прямо требует: *«входы, reveal и изменения правил ограничены по частоте и размеру тела»*. В текущей реализации ограничение частоты (rate limiting) отсутствует на всех точках входа:

1. **Брутфорс ключа консоли L (`POST session` и `Authorization: Bearer`):**
   - [session.go](../../console/localauth/session.go#L108-L119) и [session.go](../../console/localauth/session.go#L36-L44), а также [http.go](../../console/portal/http.go#L138-L157) принимают неограниченный поток попыток подбора ключа. В плагине CPA ключ задаётся оператором через `portal.key_env` (может иметь более низкую энтропию, чем автогенерируемый ключ прокси).
2. **Неограниченный флуд логов:**
   - Каждая неудачная попытка `Bearer` ([session.go](../../console/localauth/session.go#L42)) и каждый неудачный `POST /session` ([session.go](../../console/localauth/session.go#L116)) немедленно пишет `slog.Warn(...)`. Неаутентифицированный атакующий может за секунды сгенерировать гигабайты логов (disk-fill DoS) и вытеснить реальные события безопасности из ротации логов.
3. **Узкое место мьютекса в `Broker.Exchange`:**
   - [http.go](../../console/portal/http.go#L210-L231) не ограничивает частоту `POST ticket/exchange`.
   - [broker.go](../../console/portal/broker.go#L132-L155) на **каждый** невалидный токен захватывает `b.mu.Lock()`, запускает `b.prune(now)` по всей карте `b.grants` (до 1024 элементов) и затем в цикле `for _, g := range b.grants` линейно ищет совпадение хэша. Флуд на `ticket/exchange` создаёт lock contention, мешая легитимным вызовам `Broker.Authenticate`, `Authorize` и `Issue`.

### Влияние и сценарий воспроизведения

- **Подбор/флуд:** при экспозиции L- или S-листенера в корпоративной сети атакующий запускает 5 000 req/s на `POST /api/v1/session` или `GET /api/v1/status` с невалидным `Authorization: Bearer`:
  - `slog.Warn` пишет ~5 000 строк/с (~50 МБ/мин), заполняя раздел `/var/log`;
  - в режиме S флуд на `POST /api/v1/ticket/exchange` с валидными 32-байтовыми base64url-строками и правильным `binding` держит `b.mu` под постоянной нагрузкой O(Capacity), вызывая задержки у легитимных сессий.

### Метод исправления

1. **Реализовать ограниченный по памяти per-IP + глобальный token-bucket ограничитель** — новый внутренний пакет `console/internal/ratelimit/limiter.go`:
   - Нормализация клиента по `remoteIP(r.RemoteAddr)` через `net.SplitHostPort` (без доверия `X-Forwarded-For` от недоверенных клиентов).
   - Ограничение размера карты бакетов (`maxBuckets = 4096`) с эвикцией просроченных/самых старых записей, чтобы сам лимитер не стал вектором memory DoS при атаке с разных IP.
   - Отдельный счётчик подавленных записей лога (log coalescing): логировать предупреждение не чаще 1 раза в 10 секунд на IP (или агрегировано `suppressed=N`).
   ```go
   package ratelimit

   import (
   	"net"
   	"sync"
   	"time"
   )

   type Limiter struct {
   	mu         sync.Mutex
   	rate       float64       // tokens per second
   	burst      float64       // max burst
   	maxKeys    int
   	now        func() time.Time
   	buckets    map[string]*bucket
   	lastSweep  time.Time
   }

   type bucket struct {
   	tokens     float64
   	last       time.Time
   	lastLog    time.Time
   	suppressed uint64
   }

   func (l *Limiter) Allow(key string) (allowed bool, retryAfter time.Duration) { ... }
   func (l *Limiter) AllowLog(key string, interval time.Duration) (logNow bool, suppressed uint64) { ... }

   func ClientIP(remoteAddr string) string {
   	host, _, err := net.SplitHostPort(remoteAddr)
   	if err != nil {
   		return remoteAddr
   	}
   	return host
   }
   ```
2. **Встроить лимитер в `localauth.Sessions`** — [session.go](../../console/localauth/session.go):
   - Добавить `authLimiter` (например, `burst=10`, `rate=1/6s` — 10 неудачных попыток/мин на IP, плюс глобальный предохранитель `burst=100`, `rate=10/s`).
   - В `ServeHTTP` (`POST /session`) проверять лимит **до** `a.key.Match` (либо списывать токен на каждый `POST /session` и на каждый failed `Bearer` в `Authorized`); при превышении возвращать `429 Too Many Requests` с заголовком `Retry-After` и `Cache-Control: no-store`.
   - Использовать `AllowLog` перед `slog.Warn("console sign-in failed", ...)` и `slog.Warn("console authentication failed", ...)`, передавая `suppressed` при сбросе окна.
3. **Встроить лимитер в `portal.Portal` и перевести `Broker.Exchange` на O(1)** — [http.go](../../console/portal/http.go#L138-L157,L210-L231), [broker.go](../../console/portal/broker.go#L39-L45,L125-L157):
   - В `Portal`: добавить `authLimiter` и `exchangeLimiter`; при отказе возвращать `429` с заголовком `Retry-After` и стандартным `console.ErrorResponse` (`code: "rate_limited"`, `retryable: true`). Для этого добавить `ErrRateLimited` / `CodeRateLimited` в `console/errors.go` и `problemStatus` ([http.go](../../console/portal/http.go#L348-L367) -> HTTP `429`).
   - В `Broker` ([broker.go](../../console/portal/broker.go#L39-L45)): добавить индекс `byHash map[[32]byte]*grant` и поле `lastPrune time.Time`:
     ```go
     type Broker struct {
     	mu        sync.Mutex
     	cfg       BrokerConfig
     	grants    map[string]*grant
     	byHash    map[[32]byte]*grant
     	sessions  map[[32]byte]*grant
     	lastPrune time.Time
     	enabled   bool
     }
     ```
     - В `Issue`: записывать `b.byHash[g.hash] = g`.
     - В `Exchange`: выполнять O(1) поиск `g := b.byHash[hash]`, вызывать `b.prune(now)` только при `now.Sub(b.lastPrune) >= time.Second`, и при потреблении удалять `delete(b.byHash, hash)`.
     - В `Revoke`, `prune`, `SetEnabled`: синхронно очищать `b.byHash`.

### Граничные случаи и совместимость

- **Успешные запросы с валидным Bearer/cookie:** лимитер на `Authorized` должен списывать бюджет **только при неудачной проверке** (или иметь отдельный высокий лимит для валидных запросов), чтобы частый UI polling (каждые 5 с) и автоматизированные скрипты с валидным ключом никогда не получали ложных `429`.
- **Корпоративный NAT (много пользователей за одним IP):** успешные логины не должны блокироваться из-за пары опечаток, поэтому burst >= 10 на IP оптимален; параметры лимитера можно переопределять в тестах/конфиге (и сбрасывать/передавать фейковые часы `now`).
- **Контракт ошибок:** добавление `429 Too Many Requests` с `ErrorResponse{error: {code: "rate_limited", retryable: true}}` и заголовком `Retry-After` совместимо с UI (`transport.js` обрабатывает non-2xx JSON-ошибки).

### Критерии приёмки и тест-план

- **Критерии приёмки:**
  1. Более 10 неудачных `POST /session` подряд с одного IP возвращают `429 Too Many Requests` с `Retry-After` >= 1.
  2. Более 10 неудачных `POST /ticket/exchange` или неудачных `Authorization: Bearer` возвращают `429`.
  3. 1 000 неудачных попыток аутентификации за 1 секунду порождают <= 2 записей в `slog` (с указанием числа подавленных событий).
  4. `Broker.Exchange` выполняется за O(1) по числу активных тикетов.
- **Тест-план:**
  - `TestLocalAuthRateLimitLoginAndBearer` (`console/localauth/session_test.go`): прогнать `burst+5` неверных логинов -> первые `burst` дают 401, далее 429; продвинуть виртуальные часы `now` -> снова разрешено; валидный запрос не блокируется чужим IP.
  - `TestLocalAuthLogFloodSuppressed`: перехватить `slog.Handler`, отправить 500 невалидных Bearer -> записей в лог <= 2.
  - `TestPortalTicketExchangeRateLimitAndO1` (`console/portal/broker_test.go`, `http_test.go`): проверить 429 на `ticket/exchange`, корректность очистки `byHash` при `Exchange`/`Revoke`/`prune`/`SetEnabled`, и benchmark `Exchange` при 1024 активных тикетах.

---

## SEC-CON-06: Неотзываемые stateless-cookie на 30 дней, коллизия cookie в пределах секунды и игнорирование `SessionPolicy` в `portal.New`

### Метаданные

- **Критичность:** Medium
- **Приоритет:** P2
- **Компонент:** `console/localauth`, `console/portal`, `console`
- **Локализация:**
  - [session.go](../../console/localauth/session.go#L49-L73) (`sign`, `csrf`, `validCookie`), [session.go](../../console/localauth/session.go#L97-L103) (`DELETE /session`), [session.go](../../console/localauth/session.go#L120-L125) (`POST /session`)
  - [identity.go](../../console/identity.go#L115-L118) (`SessionPolicy`, `DefaultLocalSessionTTL = 30 * 24 * time.Hour`)
  - [http.go](../../console/portal/http.go#L19-L30), [http.go](../../console/portal/http.go#L81-L83) (`portal.New` передаёт пустой `console.SessionPolicy{}`)

### Описание проблемы и первопричина

Реализация браузерных сессий модели L в `console/localauth` имеет три взаимосвязанных недостатка безопасности:

1. **Серверная неотзываемость cookie на протяжении 30 дней:**
   - Cookie `__Host-llmguard` имеет формат `<expires_unix_sec>.<base64url(HMAC-SHA256(mac, expires))>` ([session.go](../../console/localauth/session.go#L49-L53,L120-L121)).
   - `DELETE /session` ([session.go](../../console/localauth/session.go#L98-L103)) лишь отправляет браузеру заголовок `Set-Cookie: __Host-llmguard=; Max-Age=-1`, никак не фиксируя отзыв на сервере. Если cookie была скопирована (например, с общего рабочего места, из резервной копии профиля браузера или вредоносного расширения), она остаётся полностью рабочей до истечения `DefaultLocalSessionTTL = 30 суток` ([identity.go](../../console/identity.go#L118)) либо до полной ротации ключа консоли.
2. **Одинаковые cookie и CSRF-токены для всех входов в одну секунду:**
   - Поскольку в подпись входит **только** Unix-метка `expires` (с точностью до секунды) без случайного идентификатора сессии `sid`, два независимых логина в течение одной секунды генерируют побайтово идентичные `cookie.Value` и `X-CSRF-Token` ([session.go](../../console/localauth/session.go#L57-L61,L120-L124)). Это делает невозможным адресный отзыв одной сессии без отзыва другой и нарушает базовую криптографическую гигиену сессионных токенов.
3. **`portal.New` игнорирует `SessionPolicy`:**
   - В [http.go](../../console/portal/http.go#L19-L30) структура `portal.Config` не имеет поля `SessionPolicy`, а в [http.go](../../console/portal/http.go#L81-L83) жёстко зашито:
     ```go
     p.sessions = localauth.New(key, nil, console.SessionPolicy{})
     ```
     В результате любой хост, использующий `portal.New` (включая CPA-плагин в режиме L), не может ограничить TTL локальной сессии и принудительно получает 30-дневный срок жизни cookie.
4. *(Дополнительно)* `DELETE /session` ([session.go](../../console/localauth/session.go#L98-L103)) не проверяет `CheckCSRF` — ограничивается только `SameOrigin(r)`.

### Влияние и сценарий воспроизведения

1. Пользователь входит в консоль L по HTTPS и получает cookie `__Host-llmguard` со сроком действия 30 дней.
2. Злоумышленник копирует значение cookie (или перехватывает его на скомпрометированном клиенте).
3. Пользователь нажимает «Выйти» (`DELETE /api/v1/session`) — браузер удаляет cookie, пользователь уверен, что сессия завершена.
4. Злоумышленник продолжает выполнять запросы к `GET /api/v1/session` (получая свежий `X-CSRF-Token` по украденной cookie!) и к любым административным операциям (`reveal`, `edit`, `promote`) ещё 30 дней, даже если оператор настроил более короткий `SessionPolicy` в хосте `portal`.

### Метод исправления

1. **Перейти на формат cookie v2 со случайным `sid` и серверным реестром отзыва** — [session.go](../../console/localauth/session.go):
   - Новый формат значения cookie: `v2.<sid>.<expires>.<sig>`, где:
     - `sid` — 16 криптографически случайных байт (`crypto/rand`), кодированных `base64.RawURLEncoding` (22 символа, 128 бит энтропии);
     - `sig` — `base64.RawURLEncoding(HMAC-SHA256(a.mac, "v2\x00" + sid + "\x00" + strconv.FormatInt(expires, 10)))`.
   - Добавить в `Sessions` потокобезопасный ограниченный реестр отозванных `sid` (`revoked map[string]int64`, где значение — `expires`, плюс `revokedBefore int64` — глобальная отметка «отозвать все сессии, выпущенные до T», если таблица `revoked` достигает лимита `maxRevoked = 8192`):
     ```go
     type Sessions struct {
     	key           Key
     	mac           []byte
     	now           func() time.Time
     	ttl           time.Duration
     	mu            sync.RWMutex
     	revoked       map[string]int64 // sid -> expires unix sec
     	revokedBefore int64            // unix sec; выданные ранее отклоняются
     }

     func (a *Sessions) issueCookie() (string, error) {
     	raw := make([]byte, 16)
     	if _, err := rand.Read(raw); err != nil {
     		return "", err
     	}
     	sid := base64.RawURLEncoding.EncodeToString(raw)
     	now := a.now().Unix()
     	expires := now + int64(a.ttl/time.Second)
     	return "v2." + sid + "." + strconv.FormatInt(expires, 10) + "." + a.signV2(sid, expires), nil
     }

     func (a *Sessions) RevokeCookie(value string) {
     	sid, expires, ok := a.parseValidCookie(value)
     	if !ok {
     		return
     	}
     	now := a.now().Unix()
     	a.mu.Lock()
     	defer a.mu.Unlock()
     	for k, exp := range a.revoked {
     		if exp <= now {
     			delete(a.revoked, k)
     		}
     	}
     	if len(a.revoked) >= 8192 {
     		// Fail-closed: сдвигаем водяной знак вместо тихой потери отзыва.
     		a.revokedBefore = now
     		clear(a.revoked)
     		return
     	}
     	a.revoked[sid] = expires
     }
     ```
   - При `DELETE /session`:
     - если присутствует валидная cookie — проверять `a.CheckCSRF(r)` (чтобы исключить logout-CSRF при обходе `SameOrigin`), вызывать `a.RevokeCookie(c.Value)`, и только затем очищать cookie в браузере (`MaxAge = -1`).
     - добавить метод `Sessions.RevokeAll()` (выставляет `revokedBefore = a.now().Unix()` и очищает `revoked`), вызываемый при остановке/quiesce или явном сбросе сессий.
   - В `validCookie(value)`:
     - проверять формат `v2.<sid>.<expires>.<sig>`, проверку `expires > now`, HMAC-подпись, отсутствие `sid` в `a.revoked`, и что расчётное время выдачи `expires - int64(a.ttl/time.Second) >= a.revokedBefore` (либо включить `issuedAt` в токен: `v2.<sid>.<iat>.<exp>.<sig>`, что точнее и не зависит от смены `a.ttl` между перезапусками!). **Рекомендуется именно `v2.<sid>.<iat>.<exp>.<sig>`**.
   - *(Опционально для персистентности между рестартами)*: хранить `revokedBefore` / отозванные `sid` на диске или снизить `DefaultLocalSessionTTL` в [identity.go](../../console/identity.go#L118) с `30 * 24 * time.Hour` до `24 * time.Hour` (с явной возможностью настройки через `SessionPolicy.LocalTTL`).
2. **Прокинуть `SessionPolicy` (и `Now`) в `portal.Config`** — [http.go](../../console/portal/http.go#L19-L30,L81-L83):
   ```go
   type Config struct {
   	// ...
   	SessionPolicy console.SessionPolicy
   	Now           func() time.Time
   }
   ```
   И в `portal.New`:
   ```go
   if key, ok := c.Local.Credential.(localauth.Key); ok {
   	p.sessions = localauth.New(key, c.Now, c.SessionPolicy)
   }
   ```
   В `portal.Portal` для `DELETE session` (строка 189) убедиться, что маршрутизация передаёт cookie в `p.sessions.ServeHTTP`, где выполняется отзыв.
3. **Обновить контракт** — [contract.md](../console/contract.md#L261-L268,L304-L307): зафиксировать, что `DELETE session` немедленно отзывает сессию в памяти текущего процесса, формат cookie содержит уникальный `sid`, и описать поведение при перезапуске процесса.

### Граничные случаи и совместимость

- **Обратная совместимость при обновлении бинарника:** старые cookie формата `<exp>.<sig>` не имеют `sid` и не могут быть индивидуально отозваны — их следует отклонять (требовать повторный вход 1 раз после обновления), что безопасно и прозрачно для UI (UI автоматически показывает форму входа на `401`).
- **Перезапуск процесса:** при рестарте in-memory `revoked` очищается. Чтобы отозванная cookie не «воскресла» после перезапуска, привязать `a.mac` к `key.Derive(...)` + снизить `DefaultLocalSessionTTL` (например, 24 часа) либо предусмотреть опциональный `RevocationStore` (или локальный файл `session-epoch` в `data_dir`, обновляемый при `RevokeAll`).
- **Передача `*Sessions` по указателю:** в [session.go](../../console/localauth/session.go#L36,L49,L57,L63,L76) сейчас методы имеют value-receiver `(a Sessions)`! После добавления `sync.RWMutex` **обязательно** перевести все методы на pointer-receiver `(a *Sessions)`, иначе копирование `sync.RWMutex` вызовет `go vet` ошибку и потерю состояния `revoked`.

### Критерии приёмки и тест-план

- **Критерии приёмки:**
  1. После `DELETE /session` повторное использование скопированной cookie в `GET /session` или любом API-запросе возвращает `401 Unauthorized`.
  2. Два последовательных `POST /session` в одну и ту же секунду возвращают разные cookie и разные `X-CSRF-Token`.
  3. Отзыв первой сессии не затрагивает вторую параллельную сессию.
  4. `portal.New(Config{SessionPolicy: SessionPolicy{LocalTTL: 5 * time.Minute}, ...})` выставляет `Max-Age=300` и отклоняет cookie через 5 минут.
- **Тест-план (`console/localauth/session_test.go`, `console/portal/http_test.go`):**
  - `TestLogoutRevokesCookieServerSide`: войти -> сохранить cookie -> вызвать `DELETE /session` с валидным `X-CSRF-Token` -> повторно вызвать `GET /session` и `Authorized(r)` со старой cookie -> `401` / `false`.
  - `TestSameSecondLoginsProduceDistinctCookies`: фиксированные часы `now`, два `POST /session` -> `cookie1 != cookie2`, `csrf1 != csrf2`, отзыв `cookie1` оставляет `cookie2` валидной.
  - `TestRevokeOverflowFailsClosed`: заполнить > 8192 отзывов -> убедиться, что старые сессии отклоняются, а новые (выданные позже) принимаются.
  - `TestPortalAppliesSessionPolicy`: проверить `portal.New` с кастомным `SessionPolicy.LocalTTL` и `Now`.

---

## SEC-CON-07: SSRF в вебхуках алертов (`http://`, отсутствие фильтрации IP) и нефильтрованные редиректы/IP в загрузчике `rulebundle`

### Метаданные

- **Критичность:** Medium
- **Приоритет:** P2
- **Компонент:** `console/alerts`, `console/rulebundle`
- **Локализация:**
  - [config.go](../../console/alerts/config.go#L49-L54) (`Config.Validate` — допускает `http://`, не проверяет userinfo/fragment/IP)
  - [webhook.go](../../console/alerts/webhook.go#L12-L67) (`sendLoop`, `post` — стандартный транспорт без фильтрации разрешённых IP)
  - [fetch.go](../../console/rulebundle/fetch.go#L36-L38) (`Source.location`), [fetch.go](../../console/rulebundle/fetch.go#L101-L135) (`Fetch` — нефильтрованный dialer и открытые cross-host редиректы до 10 переходов)

### Описание проблемы и первопричина

Два исходящих HTTP-клиента подсистемы консоли не защищены от Server-Side Request Forgery (SSRF) и DNS rebinding:

1. **Вебхуки алертов (`console/alerts`):**
   - [config.go](../../console/alerts/config.go#L49-L54) разрешает незашифрованный `http://`, не запрещает `u.User != nil` (credentials в URL) и `u.Fragment != ""`.
   - [webhook.go](../../console/alerts/webhook.go#L13) создаёт `&http.Client{Timeout: ..., CheckRedirect: ...}` без собственного `Transport` (`http.DefaultTransport`). Любой URL вроде `http://169.254.169.254/latest/meta-data/`, `http://127.0.0.1:9081/...`, `http://[::ffff:127.0.0.1]/...` или внешнего домена, разрешающегося в приватный IP (в том числе через DNS rebinding), получает исходящий HTTP POST-запрос из сети хоста.
2. **Загрузчик наборов правил (`console/rulebundle`):**
   - [fetch.go](../../console/rulebundle/fetch.go#L36-L38) проверяет только `u.Scheme == "https"`, но не фильтрует целевой IP после DNS-разрешения.
   - [fetch.go](../../console/rulebundle/fetch.go#L101-L116) при `client == nil` копирует `http.DefaultClient` (без фильтрации IP в `DialContext`) и в `CheckRedirect` допускает до **10 произвольных редиректов на любые `https://` хосты**, включая внутренние сервисы с самоподписанными/корпоративными сертификатами или облачные метаданные.
   - При этом если URL бандла сделал редирект на другой хост/путь, строка 121 (`u.Path += ".sig"`) всё равно качает `.sig` с исходного URL, а не согласованно; кроме того, чувствительные query-параметры исходного URL (например, подписанный токен доступа — см. комментарий на строке 147) могут быть неконтролируемо перенаправлены или стать вектором сканирования внутренней сети.

### Влияние и сценарий воспроизведения

- **Через `alerts.webhook.url`:** компрометация конфигурации или ошибка администратора позволяет слать HTTP POST на локальные сервисы (`127.0.0.1`, внутренние management API, облачные IMDS `169.254.169.254`, Kubernetes API, внутренние сервисы без аутентификации), а также передавать тексты алертов и секрет вебхука по открытому `http://`.
- **Через `rulebundle.Fetch`:** скомпрометированный внешний сервер наборов правил отвечает `302 Found` с `Location: https://169.254.169.254/...` или `Location: https://internal-admin.corp/...`, либо использует DNS rebinding на приватный IP -> прокси/CPA выполняет GET-запросы во внутреннюю сеть (прощупывание портов/сервисов через коды ошибок HTTP, см. строку 159 `получен ответ HTTP %d`).

### Метод исправления

1. **Создать общий безопасный сетевой транспорт** — новый пакет `console/internal/safenet/dialer.go`:
   - Запрещённые диапазоны IP (применяются после `addr.Unmap()`, чтобы пресечь IPv4-mapped IPv6 вроде `::ffff:127.0.0.1` и `::ffff:169.254.169.254`):
     - `IsLoopback()` (`127.0.0.0/8`, `::1/128`)
     - `IsPrivate()` (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `fc00::/7`)
     - `IsLinkLocalUnicast()` / `IsLinkLocalMulticast()` (`169.254.0.0/16`, `fe80::/10`, включая AWS/GCP/Azure IMDS `169.254.169.254`)
     - `IsMulticast()`, `IsUnspecified()` (`0.0.0.0`, `::`)
     - CGNAT `100.64.0.0/10`, документационные/тестовые `192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`, AWS IPv6 IMDS `fd00:ec2::254/128`, NAT64 `64:ff9b::/96`.
   - Защита от DNS rebinding: разрешать хост через `resolver.LookupIPAddr(ctx, host)`, проверять **все** возвращённые адреса и выполнять `dialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))` **напрямую на проверенный IP** (не давая `net.Dialer` делать повторный DNS-запрос!):
     ```go
     package safenet

     import (
     	"context"
     	"crypto/tls"
     	"errors"
     	"net"
     	"net/http"
     	"net/netip"
     	"time"
     )

     var ErrBlockedAddress = errors.New("outbound request to non-public IP address is blocked")

     var extraBlockedPrefixes = []netip.Prefix{
     	netip.MustParsePrefix("100.64.0.0/10"),
     	netip.MustParsePrefix("64:ff9b::/96"),
     	netip.MustParsePrefix("64:ff9b:1::/48"),
     }

     func IsPublicAddr(addr netip.Addr) bool {
     	addr = addr.Unmap()
     	if !addr.IsValid() || addr.IsLoopback() || addr.IsPrivate() ||
     		addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() ||
     		addr.IsInterfaceLocalMulticast() || addr.IsMulticast() || addr.IsUnspecified() {
     		return false
     	}
     	for _, p := range extraBlockedPrefixes {
     		if p.Contains(addr) {
     			return false
     		}
     	}
     	return true
     }

     func NewTransport(allowPrivate bool) *http.Transport {
     	base := &net.Dialer{Timeout: 5 * time.Second, KeepAlive: 30 * time.Second}
     	return &http.Transport{
     		Proxy: nil, // не обходить фильтрацию через неконтролируемые env-прокси без явного согласия
     		TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12},
     		ForceAttemptHTTP2: true,
     		MaxIdleConns: 10,
     		IdleConnTimeout: 30 * time.Second,
     		TLSHandshakeTimeout: 5 * time.Second,
     		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
     			host, port, err := net.SplitHostPort(address)
     			if err != nil {
     				return nil, err
     			}
     			ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
     			if err != nil || len(ips) == 0 {
     				return nil, errors.New("DNS lookup failed")
     			}
     			var lastErr error
     			for _, ip := range ips {
     				if !allowPrivate && !IsPublicAddr(ip) {
     					return nil, ErrBlockedAddress
     				}
     			}
     			for _, ip := range ips {
     				conn, err := base.DialContext(ctx, network, net.JoinHostPort(ip.Unmap().String(), port))
     				if err == nil {
     					return conn, nil
     				}
     				lastErr = err
     			}
     			return nil, lastErr
     		},
     	}
     }
     ```
     *(Важно: если хотя бы один A/AAAA-запись указывает на непубличный IP — отклонять весь набор сразу, чтобы злоумышленник не подмешивал приватный IP вторым в списке при fallback.)*
2. **Усилить `console/alerts/config.go` и `console/alerts/webhook.go`:**
   - В `Config.Webhook` добавить явные opt-in флаги с безопасными умолчаниями (`false`):
     ```go
     Webhook struct {
     	URL             string        `yaml:"url"`
     	Format          string        `yaml:"format"`
     	Timeout         time.Duration `yaml:"timeout"`
     	AllowPrivateIPs bool          `yaml:"allow_private_ips,omitempty"`
     	AllowInsecure   bool          `yaml:"allow_insecure_http,omitempty"`
     } `yaml:"webhook"`
     ```
   - В `Config.Validate()` ([config.go](../../console/alerts/config.go#L49-L54)):
     - требовать `u.Scheme == "https"` (допускать `"http"` только при `c.Webhook.AllowInsecure == true`);
     - запрещать `u.User != nil` и `u.Fragment != ""`;
     - если `u.Hostname()` — литерал IP и `!c.Webhook.AllowPrivateIPs`, проверять `safenet.IsPublicAddr(ip)` уже на этапе `Validate()`.
   - В `sendLoop` ([webhook.go](../../console/alerts/webhook.go#L13)): подключать `Transport: safenet.NewTransport(d.cfg.Webhook.AllowPrivateIPs)`.
3. **Усилить `console/rulebundle/fetch.go`:**
   - В `Fetch` ([fetch.go](../../console/rulebundle/fetch.go#L101-L116)):
     - когда `client == nil`, создавать клиент с `Transport: safenet.NewTransport(false)` (вместо `http.DefaultClient`) и `Timeout: 15 * time.Second`;
     - в `CheckRedirect`:
       - ограничить число редиректов до `<= 3` (вместо 10);
       - запретить редиректы с `u.Scheme != "https"`, `u.User != nil`, `u.Fragment != ""`;
       - запретить cross-host редиректы по умолчанию (требовать `strings.EqualFold(req.URL.Host, via[0].URL.Host)`), либо как минимум очищать `Authorization`/`Cookie`/`If-None-Match` при смене хоста и повторно проверять IP через `safenet.NewTransport` (который автоматически перехватывает каждое новое соединение на уровне `DialContext`).

### Граничные случаи и совместимость

- **Внутренние корпоративные вебхуки (Mattermost/RocketChat/Alertmanager в RFC1918) и unit-тесты с `httptest.NewServer`:**
  - Явный opt-in флаг `alerts.webhook.allow_private_ips: true` (и `allow_insecure_http: true` при необходимости) позволяет легитимным on-prem инсталляциям продолжить работу, при этом дефолт остаётся fail-closed (`https` + только публичные IP).
  - В `rulebundle.Fetch(ctx, client, src, etag)`: если вызывающая сторона явно передаёт свой `client` (как в unit-тестах с `httptest.NewTLSServer`), использовать `client.Transport`, а для `client == nil` (боевой путь в `rulesmgr/pack_store.go:181`) — строго `safenet.NewTransport(false)`.
- **Корпоративный HTTP-прокси (`HTTPS_PROXY`):** отключение `Proxy: nil` в `safenet.NewTransport` исключает обход проверки IP через переменные окружения; если в будущем потребуется поддержка доверенного egress-прокси, это должно быть явной настройкой хоста с отдельной валидацией.
- **Контракт ошибок:** `webhook.post` ([webhook.go](../../console/alerts/webhook.go#L59-L61)) уже возвращает санитизированное `"Ошибка соединения с вебхуком"` без утечки URL и секретов; в `rulebundle.download` ([fetch.go](../../console/rulebundle/fetch.go#L146-L153)) ошибка `safenet.ErrBlockedAddress` не раскрывает query-параметры URL.

### Критерии приёмки и тест-план

- **Критерии приёмки:**
  1. `alerts.Config.Validate()` отвергает `http://` и приватные/loopback/metadata IP-литералы по умолчанию.
  2. `alerts` и `rulebundle.Fetch` с `client == nil` блокируют соединения к `127.0.0.1`, `::1`, `169.254.169.254`, `10.0.0.1`, `100.64.0.1`, `[::ffff:127.0.0.1]` на уровне `DialContext` (включая редиректы).
  3. `rulebundle.Fetch` отклоняет cross-host редирект и цепочку > 3 редиректов.
- **Тест-план (`console/internal/safenet/dialer_test.go`, `console/alerts/webhook_test.go`, `console/rulebundle/bundle_test.go`):**
  - `TestIsPublicAddrMatrix`: табличный тест для всех IPv4/IPv6 приватных, loopback, link-local, CGNAT, IMDS, IPv4-mapped IPv6 и публичных адресов.
  - `TestAlertsConfigRejectsHTTPAndPrivateByDefault`: проверка `Validate()` с и без `AllowInsecure`/`AllowPrivateIPs`.
  - `TestWebhookBlocksLoopbackByDefault`: попытка отправки вебхука на `httptest.NewTLSServer` (loopback) без `AllowPrivateIPs` завершается ошибкой до установки TCP-соединения.
  - `TestRuleBundleBlocksCrossHostRedirectAndLoopback`: проверка отклонения 302 на другой хост и на loopback.

---

## SEC-CON-08: Оракул нарушения границы `ScopeReveal` для скрытых исключений через `Validate`/`Draft`/`Examples`

### Метаданные

- **Критичность:** Medium
- **Приоритет:** P2
- **Компонент:** `console/inspector`, `console/rulesmgr`
- **Локализация:**
  - [service_rules.go](../../console/inspector/service_rules.go#L234-L275) (`Validate`, `validate` — передаёт `s.policy(ctx)` с реальными исключениями в `EvaluateEditor`)
  - [service_rules.go](../../console/inspector/service_rules.go#L370-L449) (`Draft` — оценивает пользовательский `Sample`/`Document` против `candidate` и `alone`, содержащих реальные исключения)
  - [service_rules.go](../../console/inspector/service_rules.go#L452-L497) (`Examples` — оценивает до 50 пользовательских примеров против `d.Alone` с реальными исключениями)
  - [service_rules.go](../../console/inspector/service_rules.go#L716-L754) (`Exceptions` — скрывает `Value`/`Pattern`, но на строках 747–748 вычисляет несолёный `shortHash(full)` по нескрытому исключению!)
  - [console.go](../../console/rulesmgr/console.go#L485), [console.go](../../console/rulesmgr/console.go#L495-L516) (`aloneSpec(rule, next.Catalog.Exceptions)`)

### Описание проблемы и первопричина

По контракту [contract.md](../console/contract.md#L145-L151), значения (`Value`) и регулярные выражения (`Pattern`) исключений могут сами являться секретами или PII, поэтому без `ScopeReveal` они скрываются в `GET exceptions` ([service_rules.go](../../console/inspector/service_rules.go#L703-L706,L748)).

Однако операции `POST rule-validate` (`Validate`), `POST rule-drafts` (`Draft`) и `POST rule-examples` (`Examples`) требуют в манифесте только `read,edit` (без `reveal`) и компилируют черновик вместе с **реальными нескрытыми исключениями каталога**:
1. **`Validate`** ([service_rules.go](../../console/inspector/service_rules.go#L258-L262)): вызывает `s.policy(ctx)` -> `snap.Spec()`, содержащий все исключения, и прогоняет `examples.match` / `examples.skip` из переданного `req.Source` через `engine.EvaluateEditor`. Если значение из `examples.match` совпало со скрытым исключением, движок возвращает диагностику `examples.match[i]` (не сработало).
2. **`Draft`** ([service_rules.go](../../console/inspector/service_rules.go#L388-L428)): `s.h.control.Draft(...)` строит `d.Candidate` (полный каталог с исключениями) и `d.Alone` через `aloneSpec(rule, next.Catalog.Exceptions)` ([console.go](../../console/rulesmgr/console.go#L485,L495-L516)). Затем `Draft` прогоняет произвольный `req.Sample` (до 64 KiB) через `candidate` и `alone` и возвращает точные спаны находок `out.Alone.Findings` / `out.Candidate.Findings`.
3. **`Examples`** ([service_rules.go](../../console/inspector/service_rules.go#L468-L496)): компилирует `d.Alone` (с реальными исключениями!) и проверяет до 50 произвольных примеров за один запрос, возвращая булево `Passed` для каждого.
4. **`Exceptions`** ([service_rules.go](../../console/inspector/service_rules.go#L747-L748)): даже для принципала с одним `ScopeRead` (без `edit` и `reveal`) вычисляет `Version: shortHash(full)` — 48-битный префикс несолёного `SHA-256(json(e))` по **полному нескрытому** исключению. Поскольку остальные метаданные (`types`, `rules`, `note`, `source`) открыты, атакующий может офлайн перебирать `Value` по `Version`!

### Влияние и сценарий воспроизведения

Принципал со scopes `read,edit` (без `reveal`, например, младший инженер правил в модели S):
1. Вызывает `GET exceptions` — видит, что существует исключение для типа `email` / правила `corp-secret` (значения скрыты, но `types`/`rules`/`note` и `version` видны).
2. Конструирует черновик правила `pattern: "[^\s]+"` (или точный шаблон нужного типа) и отправляет в `POST rule-examples` 50 кандидатов за запрос (или в `POST rule-drafts` 64 KiB текста со списком из тысяч кандидатов, разделённых пробелами!).
3. Для всех кандидатов, кроме тех, что совпадают со скрытым `Value` или `Pattern` исключения, правило срабатывает; для совпавших с исключением находка **исчезает** из `Alone.Findings` / `Passed == false`.
4. За считанные секунды атакующий извлекает все секретные значения из исключений (а для `Pattern` — восстанавливает структуру regex посимвольно) либо подбирает их офлайн по `Version` (`shortHash(full)`), полностью обходя границу `ScopeReveal`.

### Метод исправления

1. **Добавить сборку спецификаций без исключений в `console/rulesmgr`** — [manager.go](../../console/rulesmgr/manager.go#L551-L567), [console.go](../../console/rulesmgr/console.go#L370-L389,L439-L516):
   - Добавить на `Snapshot` метод `SpecWithoutExceptions() (engine.PolicySpec, error)` (или на `Draft` — `AloneNoExceptions engine.PolicySpec` и `CandidateNoExceptions` / флаг `includeExceptions bool`):
     - самый чистый и не ломающий кэширование вариант:
       - в `rulesmgr.Draft`: хранить `Alone` (с исключениями) и `AloneNoExceptions` (с `aloneSpec(rule, nil)`), либо передавать опцию `includeExceptions bool` в `DraftFor(source []byte, replaces rules.RuleID, includeExceptions bool) (*Draft, error)`;
       - для `Snapshot`: добавить `SpecWithoutExceptions() (engine.PolicySpec, error)`, который для каждого слоя YAML удаляет верхнеуровневый ключ `exceptions` (через `yaml.Node` — аналогично `withoutExamples`, сохраняя все правила, порядок слоёв и `Builtins`, с кэшированием результата по `snap.Revision` в `evaluation.Service`).
2. **Учитывать `ScopeReveal` в `Validate`, `Draft`, `Examples` и `Exceptions`** — [service_rules.go](../../console/inspector/service_rules.go):
   - В `Validate` ([service_rules.go](../../console/inspector/service_rules.go#L234-L275)):
     ```go
     p, err := s.authorize(ctx, req.Meta, console.OpRulesValidate)
     // ...
     policy, err := s.policyFor(ctx, has(p, console.ScopeReveal))
     ```
     Где `s.policyFor(ctx, reveal bool)` при `reveal == true` возвращает обычный `s.policy(ctx)`, а при `reveal == false` компилирует/кэширует `snap.SpecWithoutExceptions()` (ключ кэша `snap.Revision + ":no-exceptions"`).
   - В `Draft` ([service_rules.go](../../console/inspector/service_rules.go#L370-L449)):
     - получать `p` из `s.authorize(...)`, передавать `revealed := has(p, console.ScopeReveal)` в `s.validate(ctx, req, revealed)` и в `draftPolicies(ctx, d, revealed)`:
     - при `revealed == false` использовать `currentNoExc`, `candidateNoExc`, `soloNoExc` (все три политики без каталожных исключений).
   - В `Examples` ([service_rules.go](../../console/inspector/service_rules.go#L452-L497)):
     - при `!has(p, console.ScopeReveal)` компилировать `d.AloneNoExceptions` (без каталожных исключений) вместо `d.Alone`.
   - В `Exceptions` ([service_rules.go](../../console/inspector/service_rules.go#L742-L749)):
     - если `!has(p, console.ScopeReveal)`, не вычислять несолёный `shortHash(full)` по секретным полям! Либо оставлять `Version: ""` (т. к. без `reveal` редактировать/удалять исключения всё равно нельзя — `AddException`/`RemoveException` требуют `ScopeReveal`), либо вычислять HMAC-префикс со случайным per-process ключом `s.cursorSecret` (32 байта `crypto/rand` при старте `NewServices`), делая офлайн-перебор невозможным. **Рекомендуется:** для `!revealed` выставлять `Version: ""` (чисто и не создаёт даже косвенной утечки совпадения).
3. **Информирование клиента/UI:** при необходимости добавить в DTO `Validation`/`DraftResult`/`ExamplesResult` (или в задокументированное поведение контракта) явный признак `ExceptionsApplied bool` (если это не ломает строгий wire-контракт V1 — с `omitempty` добавление опционального поля обратно совместимо). Обновить [contract.md](../console/contract.md#L145-L151).

### Граничные случаи и совместимость

- **Принципал с `read,edit,reveal` (в т. ч. локальный L-администратор):** поведение полностью идентично текущему — все исключения применяются в `Validate`/`Draft`/`Examples`, `Version` в `Exceptions` возвращается.
- **Принципал с `read,edit` (без `reveal`, например, scoped S-сессия):** редактор правил остаётся полностью работоспособным для разработки и проверки правил на собственных примерах, но полностью изолирован от скрытых исключений; сохранение правила всё равно валидируется при `Save` (и `readViewGuard` защищает правила с примерами).
- **Пустой список исключений:** если `len(snap.Catalog.Exceptions) == 0`, `SpecWithoutExceptions()` возвращает `snap.Spec()` без лишних преобразований.
- **Симметрия `Draft.Alone` vs `Draft.Candidate` vs `Draft.Current`:** при `revealed == false` исключения должны быть сняты со **всех трёх** политик одновременно (`Current`, `Candidate`, `Alone`), иначе дифф `Shadowed`/`Lost` между `Current` (с исключениями) и `Alone` (без) снова станет оракулом!

### Критерии приёмки и тест-план

- **Критерии приёмки:**
  1. Принципал с `read,edit` (без `reveal`) получает идентичные результаты от `Validate`, `Draft` и `Examples` независимо от того, добавлено ли проверяемое значение в скрытые исключения каталога или нет.
  2. Принципал с `read,edit,reveal` по-прежнему видит влияние исключений в `Validate`, `Draft` и `Examples`.
  3. `GET exceptions` без `reveal` не возвращает несолёный хэш скрытого значения в поле `Version`.
- **Тест-план (`console/inspector/service_test.go`, `exceptions_test.go`):**
  - `TestHiddenExceptionsNotLeakedViaValidateDraftExamples`: добавить исключение `value: "secret-token-42"`; выполнить `Validate`, `Draft` (с `Sample: "secret-token-42"`) и `Examples` (с `Text: "secret-token-42"`) от принципала `{read, edit}` -> правило срабатывает на `"secret-token-42"` так же, как на `"other-token-99"` (нулевой дифф по оракулу); от принципала `{read, edit, reveal}` -> исключение применяется.
  - `TestExceptionsVersionRedactedWithoutReveal`: сравнить ответ `Exceptions` без `reveal` для двух разных секретных значений с одинаковыми метаданными -> `Version == ""` (и не равен `shortHash(full)`).

---

## SEC-CON-09: Незашифрованная БД `rulehistory` без усиления прав доступа, защиты от симлинков и SQLite-прагм

### Метаданные

- **Критичность:** Medium
- **Приоритет:** P2
- **Компонент:** `console/rulehistory`
- **Локализация:**
  - [store.go](../../console/rulehistory/store.go#L97-L121) (`Open`: `MkdirAll`, `OpenFile`, SQLite DSN)
  - [store.go](../../console/rulehistory/store.go#L171-L176), [store.go](../../console/rulehistory/store.go#L241-L248) (`Record`: запись открытого YAML правил с примерами и `ExceptionsYAML` в `state` и `events`)

### Описание проблемы и первопричина

`console/rulehistory` хранит полную историю изменений каталога правил (до `MaxEvents = 20000` событий):
- Колонки `state.yaml`, `events.before`, `events.after` ([store.go](../../console/rulehistory/store.go#L171-L176,L241-L248)) содержат полные YAML-определения правил (включая `examples.match` / `examples.skip`, в которых часто находятся реальные образцы секретов/PII) и **полный список исключений** (`source.ExceptionsYAML` под `rule_id = ""`), сохранённый в открытом виде.
- При этом `rulehistory.Open(path)` ([store.go](../../console/rulehistory/store.go#L97-L121)) существенно отстаёт по уровню защиты от `console/journal` и `console/store`:
  1. **Нет проверки прав родительского каталога:** `os.MkdirAll(filepath.Dir(path), 0700)` не изменяет и не проверяет права уже существующего каталога (`info.Mode().Perm()&0077 != 0` не проверяется — каталог может быть `0755`).
  2. **Нет защиты от симлинков и слабых прав существующего файла БД:** `os.OpenFile(abs, os.O_CREATE|os.O_RDWR, 0600)` следует по симлинкам (нет `os.Lstat` + `IsRegular()`) и не отвергает существующий файл с правами `0644`/`0660` (в отличие от [store.go](../../console/store/store.go#L99-L108)).
  3. **Отсутствуют защитные PRAGMA SQLite:** DSN на строке 110 — `_journal_mode=WAL&_busy_timeout=2500&_txlock=immediate`. Отсутствуют:
     - `_secure_delete=on` — при ротации свыше `MaxEvents` (строка 249 `DELETE FROM events ...`) или удалении исключений открытые секреты остаются на свободных страницах файла БД;
     - `_synchronous=FULL` — риск потери/повреждения аудиторского следа при внезапной потере питания;
     - `PRAGMA temp_store=MEMORY` (через `ConnectHook` драйвера, как в [sqlite.go](../../console/journal/sqlite.go#L10-L16)) — временные B-tree при `ORDER BY seq DESC` / `DELETE` могут сбрасываться в `/tmp` в открытом виде.
  4. **Отсутствует шифрование на диске (at-rest):** при разделении `data_dir` и `key_dir` журнал и state-store защищены AES-256-GCM, тогда как `rule-history.db` лежит в том же `data_dir` в открытом виде, раскрывая все исторические исключения и примеры правил.

### Влияние и сценарий воспроизведения

1. Утечка резервной копии каталога данных (без `key_dir`) или локальный пользователь при слабых правах каталога (`0755`) / файла (`0644`): `sqlite3 rule-history.db "SELECT before, after FROM events WHERE rule_id='';"` мгновенно извлекает всю историю секретных исключений (включая уже удалённые!) и примеров правил.
2. Локальная атака через симлинк в общем каталоге данных: подмена `rule-history.db` симлинком позволяет заставить процесс перезаписать произвольный целевой файл, доступный пользователю процесса.
3. После удаления секретного исключения или вытеснения старых записей сверх `MaxEvents = 20000` строки `strings rule-history.db` по-прежнему находят удалённые секреты в свободных страницах SQLite.

### Метод исправления

Разделить реализацию на обязательное немедленное усиление ФС/SQLite и шифрование чувствительных полей (схема v4):

1. **Усиление открытия файла, каталога и SQLite PRAGMA** — [store.go](../../console/rulehistory/store.go#L97-L121):
   - Зарегистрировать выделенный драйвер `llm_guard_rulehistory_sqlite3` с `ConnectHook`:
     ```go
     const historyDriver = "llm_guard_rulehistory_sqlite3"

     func init() {
     	sql.Register(historyDriver, &sqlite3.SQLiteDriver{ConnectHook: func(c *sqlite3.SQLiteConn) error {
     		_, err := c.Exec("PRAGMA temp_store=MEMORY; PRAGMA synchronous=FULL; PRAGMA secure_delete=ON", nil)
     		return err
     	}})
     }
     ```
   - В `Open(path string)` (и новом `OpenWithOptions`):
     ```go
     abs, err := filepath.Abs(path)
     if err != nil {
     	return nil, err
     }
     dir := filepath.Dir(abs)
     if err := os.MkdirAll(dir, 0700); err != nil {
     	return nil, err
     }
     dirInfo, err := os.Lstat(dir)
     if err != nil {
     	return nil, err
     }
     if !dirInfo.IsDir() || dirInfo.Mode().Perm()&0077 != 0 {
     	return nil, errors.New("rule history directory requires owner-only permissions")
     }
     f, err := os.OpenFile(abs, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0600)
     if err == nil {
     	err = f.Close()
     } else if errors.Is(err, os.ErrExist) {
     	var info os.FileInfo
     	info, err = os.Lstat(abs)
     	if err == nil && (!info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0) {
     		return nil, errors.New("rule history database must be an owner-only regular file")
     	}
     }
     if err != nil {
     	return nil, err
     }
     uri := url.URL{
     	Scheme:   "file",
     	Path:     abs,
     	RawQuery: "_journal_mode=WAL&_busy_timeout=5000&_txlock=immediate&_secure_delete=on&_synchronous=FULL",
     }
     ```
2. **Шифрование `before`/`after`/`state.yaml` на диске (схема v4)** — [store.go](../../console/rulehistory/store.go):
   - Ввести опциональный (а для хостов прокси/CPA — обязательный) `KeyProvider` (аналогичный `journal.KeyProvider`, но с **собственным** каталогом/файлом ключа `rulehistory-<epoch>.key` и отдельным AAD-доменом `"llm-guard/rulehistory"`, v4):
     - Таблицы `state` и `events` получают колонку `epoch TEXT NOT NULL DEFAULT ''`, а `yaml`/`before`/`after` хранятся как `BLOB` (AES-256-GCM с AAD `["llm-guard/rulehistory", 4, table, key_or_seq, field, epoch]`).
     - При миграции v3 -> v4 (если передан `KeyProvider`): в одной транзакции перешифровать все строки `state` и `events`, затем выполнить `PRAGMA wal_checkpoint(TRUNCATE); VACUUM;` под `secure_delete=ON`, чтобы затереть исторический открытый текст со всех страниц диска.
     - Хранить `before_version` и `after_version` (SHA-256 короткий хэш версии правила) в отдельных колонках, чтобы листинг метаданных аудита (`Audit`) не требовал расшифровки YAML-тел вообще!
   - Убедиться, что при `Open` без `KeyProvider` (только для unit-тестов или явно заданного legacy-режима) все ФС- и SQLite-усиления из п. 1 действуют безусловно.

### Граничные случаи и совместимость

- **Существующие тесты и `t.TempDir()`:** в Linux `t.TempDir()` создаётся с правами `0700`, поэтому проверка `dirInfo.Mode().Perm()&0077 != 0` пройдёт без сбоев; если хост хранит `rule-history.db` в общей `data_dir` с правами `0750`, следует задокументировать требование `0700` (аналогично `journal.dir`) или выделять подкаталог `data_dir/rule-history` (`0700`).
- **Существующие БД схемы v3:** миграция v3 -> v4 выполняется атомарно; `VACUUM` выполняется после коммита миграции (вне транзакции, т. к. SQLite запрещает `VACUUM` внутри транзакции).
- **Обратная совместимость API `rulehistory.Store`:** сигнатура `Open(path string)` может сохраняться (делегируя в `OpenWithKeys(path, nil)` с усилением ФС/PRAGMA) до переключения обоих хостов (прокси и CPA) на `OpenEncrypted(path, keys)`.

### Критерии приёмки и тест-план

- **Критерии приёмки:**
  1. `Open` отвергает родительский каталог с правами `0755`, существующий файл с правами `0644` и симлинк на месте БД.
  2. Соединение SQLite имеет активные `secure_delete=1`, `synchronous=2` (FULL), `temp_store=2` (MEMORY).
  3. При включённом шифровании (v4) сырые байты `rule-history.db` не содержат строк из `ExceptionsYAML` и `examples`.
  4. `Audit` работает без расшифровки `before`/`after`.
- **Тест-план (`console/rulehistory/store_test.go`):**
  - `TestOpenRejectsInsecureDirAndSymlink`: проверить отказ для каталога `0755`, файла `0644`, симлинка.
  - `TestOpenEnforcesSQLitePragmas`: запросить `PRAGMA secure_delete`, `PRAGMA synchronous`, `PRAGMA temp_store` через соединение -> `1`, `2`, `2`.
  - `TestEncryptedHistoryAtRest`: записать правило с секретным примером и `ExceptionsYAML`, закрыть, прочитать сырой файл БД -> секреты отсутствуют в открытом виде; после повторного открытия с ключом `Find` возвращает корректные `Before`/`After`.

---

## REL-CON-10: `journal.Store.Rewrap` бесконечно сжигает 256 nonce/тик на неперешифровываемой ячейке и порождает неограниченные `journal-auto-*.key`

### Метаданные

- **Критичность:** Medium
- **Приоритет:** P2
- **Компонент:** `console/journal` (ротация ключей, фоновое обслуживание)
- **Локализация:**
  - [crypto.go](../../console/journal/crypto.go#L145-L246) (`Store.Rewrap`: безусловный `reserveKey(ctx, 256)` на строке 169, условие `needed` на строке 160, сброс курсора на строке 209)
  - [writer.go](../../console/journal/writer.go#L38-L55) (периодический вызов `w.store.Rewrap` по тикеру `min(time.Minute, w.store.ttl)`)
  - [rotation.go](../../console/journal/rotation.go#L117-L136) (`reserveKey` -> `rotator.NewEpoch` создаёт новый файл `journal-auto-<hex>.key`)

### Описание проблемы и первопричина

В [crypto.go](../../console/journal/crypto.go#L155-L172) `Store.Rewrap` сначала проверяет флаг `needed`:

```go
e = s.db.QueryRowContext(ctx, `SELECT COALESCE((SELECT seals FROM epoch_usage WHERE epoch=?),0)>?
  OR EXISTS(SELECT 1 FROM secrets WHERE epoch<>?)
  OR EXISTS(SELECT 1 FROM versions WHERE epoch<>?)`,
  active, SealBudget-256, active, active).Scan(&needed)
// ...
k, err := s.reserveKey(ctx, 256)
```

Здесь заложена критическая каскадная ошибка логики:
1. **Резервирование бюджета ДО проверки возможности перешифровать хотя бы одну ячейку:** `s.reserveKey(ctx, 256)` вызывается **до** выборки и расшифровки строк и **всегда** списывает ровно `256` из `epoch_usage.seals` — даже если в БД осталась всего **1** повреждённая (`ErrCorrupt`) или потерявшая старый ключ (`ErrKeyUnavailable`) ячейка, и реально выполняется `0` шифрований!
2. **Бесконечный цикл на застрявшей ячейке:** при ошибке `Lookup`/`unseal` ([crypto.go](../../console/journal/crypto.go#L213-L226)) ячейка пропускается, курсор `s.rewrapAfter` доходит до конца таблицы, на следующем тике `len(cells) == 0` сбрасывает курсор в `0` (строка 209), и цикл начинается заново!
3. **Каскадное размножение файлов `journal-auto-*.key`:**
   - Каждые 1–2 тика (раз в минуту, а при малом `ttl` — ещё чаще!) впустую сгорают 256 (или 512) резерваций.
   - При достижении `seals > SealBudget - 256` (строка 160!) `needed` становится `true` даже **при нуле старых ячеек**; `reserveKey(ctx, 256)` вызывает `FileKeys.NewEpoch()` ([rotation.go](../../console/journal/rotation.go#L25-L35,L122)), создавая новый файл `journal-auto-<32hex>.key` на диске и меняя `epoch_heads.active`!
   - Как только `active` сменился, **все** ранее здоровые записи в БД мгновенно становятся `epoch <> active`, запуская перешифрование всей БД, которое снова упирается в ту же застрявшую ячейку и снова начинает сжигать бюджет новой эпохи до бесконечности.
   - Для внешнего `KeyProvider` без `RotatingKeyProvider` это ещё хуже: одна повреждённая ячейка в старой эпохе дожигает `SealBudget` активной эпохи и полностью останавливает запись нового трафика (`ErrRotationRequired`)!

### Влияние и сценарий воспроизведения

1. Один файл старой эпохи `journal-old.key` случайно удалён раньше времени (или 1 ячейка `secrets.data` битово повреждена), и в `secrets` остаётся 1 строка с `epoch='old'` (с TTL 30 дней).
2. Фоновый `Writer.run` ([writer.go](../../console/journal/writer.go#L38-L55)) вызывает `Rewrap` каждую минуту (или каждую секунду при `ttl = 1s` в тестах/короткоживущих инсталляциях).
3. Каждый цикл `Rewrap` тратит `256` из `epoch_usage` вхолостую (`0` перешифровано), `s.rewrapAfter` сбрасывается в `0`, и процесс повторяется бесконечно.
4. При `ttl = 1s` бюджет `1<<24` (16 777 216) сгорает за `65 536` тиков (~18 часов), после чего каждые 18 часов на диске бесконтрольно плодятся новые `journal-auto-*.key`, а все здоровые ячейки перешифровываются по кругу. Для провайдера без авторотации журнал встаёт с `ErrRotationRequired`.

### Метод исправления

1. **Убрать ложный триггер `seals > SealBudget-256` из `needed`** — [crypto.go](../../console/journal/crypto.go#L159-L167):
   - `Rewrap` нужен **только** когда существуют строки с `epoch <> active` (`EXISTS(SELECT 1 FROM secrets WHERE epoch<>?) OR EXISTS(SELECT 1 FROM versions WHERE epoch<>?)`). Ротация на границе `SealBudget` для новых записей уже выполняется атомарно внутри `Store.Put` -> `reserveKey`.
2. **Сначала читать и расшифровывать батч, и только затем резервировать ТОЧНОЕ число `len(ready)`** — [crypto.go](../../console/journal/crypto.go#L168-L246):
   ```go
   // Шаг 1: Прочитать до 128 кандидатов из secrets и до 128 из versions (на readDB, без write lock).
   // Шаг 2: Расшифровать кандидатов в памяти (кэшируя old AEAD по эпохе).
   type prepared struct {
       table           int
       row             int64
       id, kind, epoch string
       plaintext       []byte
   }
   var ready []prepared
   defer func() {
       for i := range ready {
           clear(ready[i].plaintext)
       }
   }()
   // Нерасшифровываемые ячейки (ErrKeyUnavailable / ErrCorrupt) попадают в failures,
   // но НЕ увеличивают len(ready)!

   // Шаг 3: Если len(ready) == 0 — НЕ вызывать reserveKey вообще!
   if len(ready) == 0 {
       s.rewrapAfter = cursors
       return failures
   }

   // Шаг 4: Резервировать ровно len(ready) nonce (1..256), не больше!
   k, err := s.reserveKey(ctx, int64(len(ready)))
   if err != nil {
       return errors.Join(err, failures)
   }
   defer clear(k.Bytes)

   // Шаг 5: Короткая BEGIN IMMEDIATE транзакция на s.db:
   // перешифровать только элементы ready, проверяя WHERE rowid=? AND epoch=?
   // (если строка изменилась/удалилась конкурентно — пропустить без порчи данных).
   ```
3. **Добавить backoff / карантин для неперешифровываемых ячеек** — [store.go](../../console/journal/store.go#L28-L32), [crypto.go](../../console/journal/crypto.go#L145-L246):
   - Добавить поля состояния в `Store` (под `rewrapMu`): `rewrapBackoff time.Duration`, `rewrapNextAt time.Time`, `rewrapZeroProgress int`.
   - Если полный проход по таблицам (`cursors` вернулись в `[0, 0]`) завершился с `failures != nil` и `rewrapped == 0` (нулевой прогресс), включать экспоненциальный backoff (например, `1m -> 2m -> 4m -> ... -> max 30m`) для автоматических тиков `Writer.run` (при этом явный CLI-вызов `Rewrap` или появление нового ключа/смена `active` сбрасывают backoff), сохраняя `MaintenanceError()` активным (`healthy=false`) до устранения проблемы или истечения TTL.
   - Обращать внимание на `s.clearMaintenance()`: сбрасывать ошибку обслуживания только если полный проход завершился с `failures == nil` И не было пропущено неисправных ячеек в течение текущего прохода (`s.rewrapPassFailed == false`)! *(Сейчас в строках 151–152 если на последнем пустом тике `len(cells)==0` и `err==nil`, `s.clearMaintenance()` **ошибочно очищает** ошибку обслуживания, хотя битая ячейка всё ещё в БД! Это необходимо исправить флагом `s.rewrapPassFailed`.)*

### Граничные случаи и совместимость

- **Инвариант безопасности nonce-бюджета ([journal.md](../console/journal.md#L100-L108)):** `reserveKey(ctx, int64(len(ready)))` по-прежнему коммитится с `synchronous=FULL` **строго до** первого вызова `seal(k, ...)` для батча `ready`. Если последующий `tx.Commit()` упадёт или одна из строк исчезла — потраченные `<= len(ready)` nonce не возвращаются, гарантия безопасности сохранена полностью.
- **Смена `active` во время `reserveKey`:** если `reserveKey` выполнил авторотацию и выдал `k.ID != active`, зашифрованные элементы `ready` получат новейшую эпоху `k.ID`, а на следующем тике оставшиеся строки прежней `active` плавно перешифруются в `k.ID`.
- **Повреждение данных и `MaintenanceError`:** добавление флага `rewrapPassFailed` гарантирует, что статус `healthy=false` (`journal_maintenance_error`) не «мигает» ложным сбросом на пустом хвостовом тике прохода.

### Критерии приёмки и тест-план

- **Критерии приёмки:**
  1. На БД с 1 нерасшифровываемой ячейкой 100 последовательных вызовов `Rewrap` расходуют ровно **0** единиц `epoch_usage.seals` и создают **0** файлов `journal-auto-*.key`.
  2. На БД с `N` здоровыми ячейками и `M` битыми ячейками `Rewrap` перешифровывает все `N` здоровых ячеек, расходуя ровно `N` из `epoch_usage.seals`, и сохраняет `MaintenanceError() != ""` на всём протяжении до удаления битых ячеек.
  3. При `seals == SealBudget - 10` и отсутствии старых эпох `Rewrap` ничего не резервирует и не создаёт новый ключ.
- **Тест-план (`console/journal/crypto_test.go`):**
  - `TestRewrapUnrewrappableCellBurnsZeroNonceBudget`: записать 1 поток в эпохе `"1"`, переключить на эпоху `"2"`, удалить `journal-1.key` (или испортить `secrets.data`), вызвать `Rewrap` 20 раз -> проверить `epoch_usage` для эпохи `"2"` == 0, новых `journal-auto-*.key` нет, `MaintenanceError()` стабильно непуст (не сбрасывается на втором тике!).
  - `TestRewrapExactReservationCount`: записать 3 здоровых ячейки и 2 битых -> `Rewrap` перешифровывает 3 и увеличивает `epoch_usage` ровно на 3.
  - `TestRewrapNearBudgetNoOldRowsDoesNotRotate`: выставить `seals = SealBudget - 10` при всех строках в `active` -> `Rewrap` возвращает `nil` без вызова `NewEpoch`.

---

## SEC-CON-11: Случайные 96-битные nonce AES-GCM без контроля бюджета шифрований и неротируемый `metadataKey` в `console/store`

### Метаданные

- **Критичность:** Medium
- **Приоритет:** P2
- **Компонент:** `console/store` (постоянная история продолжений `engine.StateStore`)
- **Локализация:**
  - [codec.go](../../console/store/codec.go#L157-L176) (`Store.seal`: 96-битный `rand.Read(nonce)` без учёта бюджета шифрований)
  - [index.go](../../console/store/index.go#L73-L84) (`Store.ensureScope`: 96-битный `rand.Read(nonce)` под статическим `s.metadataKey` без бюджета)
  - [store.go](../../console/store/store.go#L94) (`metadataKey: derive(root, "scope-envelope-v2")` — привязан к неротируемому `IndexKey`)

### Описание проблемы и первопричина

В отличие от `console/journal` (где реализован принудительный `SealBudget = 1<<24` с `epoch_usage` и `ErrRotationRequired`), в `console/store` криптографический лимит случайных 96-битных nonce AES-256-GCM ([NIST SP 800-38D §8.3](https://csrc.nist.gov/publications/detail/sp/800-38d/final): не более `2^32` шифрований на ключ) **никак не контролируется программно** — вся ответственность переложена на документацию ([state.md](../console/state.md#L79-L81)):

1. **Снимки (`state_snapshots`):** [codec.go](../../console/store/codec.go#L157-L176) генерирует случайный 12-байтный nonce на каждый `Publish`, `Renew` и `rewrapChain`, не ведя счётчик шифрований эпохи. Если оператор забудет вовремя ротировать `StorageKey`, или хост с высоким RPS + частым `rewrapChain` (который перешифровывает **всю** цепочку при каждом `Publish`/`Renew`!) превысит порог, повторение nonce в AES-GCM приведёт к компрометации аутентификационного ключа `H` и раскрытию XOR открытых текстов снимков (в которых хранятся пары `Marker <-> Original`!).
2. **Неротируемый `metadataKey` (`state_scopes`):** [store.go](../../console/store/store.go#L94) выводит `s.metadataKey = derive(root, "scope-envelope-v2")` из `IndexKey`, который по дизайну ([state.md](../console/state.md#L68-L69)) **нельзя ротировать** без офлайн-переиндексации всей БД. В [index.go](../../console/store/index.go#L73-L84) каждая новая запись в `state_scopes` (а после `Prune` просроченных цепочек scope удаляется и может создаваться снова) шифруется AES-256-GCM со случайным 96-битным nonce под одним и тем же `s.metadataKey` на всём сроке жизни БД — механизма ротации `metadataKey` не существует вовсе.

### Влияние и сценарий воспроизведения

1. На высоконагруженном шлюзе (например, 2 000 RPS * длинные цепочки с `rewrapChain`) с неизменённым `StorageKey` за несколько месяцев достигается порог, при котором вероятность коллизии 96-битного случайного nonce становится неприемлемой (для `2^32` вызовов — ~`2^-32`; при `2^36` — ~`2^-24`). Никакого предупреждения, ошибки `ErrRotationRequired` или автоматического fail-closed не происходит.
2. В мультитенантной среде с динамическими `Scope` (например, `Client` = ephemeral session/user ID) `state_scopes` постоянно создаёт и удаляет конверты под одним неизменным `s.metadataKey`, не имея даже теоретического пути ротации без простоя и переиндексации.

### Метод исправления

Использовать двухуровневое решение: криптографическое устранение 96-битного потолка (per-message derived subkey / extended nonce) + явный durable seal-budget для data-эпох (схема v3, обратно совместимая по чтению со схемой v2):

1. **Устранить ограничение 96-битного nonce для `metadataKey` (`state_scopes`) с сохранением стабильного `IndexKey`** — [index.go](../../console/store/index.go#L64-L103):
   - Ввести формат конверта v3: `0x03 || salt (16 байт crypto/rand) || nonce (12 байт crypto/rand) || ciphertext+tag`, где AES-256-GCM ключ выводится индивидуально на каждый конверт:
     `envelopeKey = HMAC-SHA256(s.metadataKey, "scope-envelope-v3:" || ns || salt)`.
   - Поскольку ключ уникален для каждого 128-битного `salt` (а `nonce` добавляет ещё 96 бит), вероятность коллизии пары `(key, nonce)` опускается до `2^-224` — ротация `metadataKey` больше не нужна по лимиту nonce!
   - Пример реализации в [index.go](../../console/store/index.go):
     ```go
     const scopeEnvelopeV3Tag = byte(3)

     func deriveScopeEnvelopeKey(metadataKey []byte, ns string, salt []byte) []byte {
     	h := hmac.New(sha256.New, metadataKey)
     	h.Write([]byte("llm-guard/state/scope-envelope-v3:"))
     	h.Write([]byte(ns))
     	h.Write(salt)
     	return h.Sum(nil)
     }

     func (s *Store) sealScopeEnvelope(ns string, scope engine.Scope) ([]byte, error) {
     	var salt [16]byte
     	if _, err := rand.Read(salt[:]); err != nil {
     		return nil, ErrStorage
     	}
     	subkey := deriveScopeEnvelopeKey(s.metadataKey, ns, salt[:])
     	defer clear(subkey)
     	a, err := aead(StorageKey{ID: "scope-v3", Bytes: subkey})
     	if err != nil {
     		return nil, err
     	}
     	nonce := make([]byte, a.NonceSize())
     	if _, err = rand.Read(nonce); err != nil {
     		return nil, ErrStorage
     	}
     	plain := []byte(namespace(scope))
     	defer clear(plain)
     	out := make([]byte, 0, 1+len(salt)+len(nonce)+len(plain)+a.Overhead())
     	out = append(out, scopeEnvelopeV3Tag)
     	out = append(out, salt[:]...)
     	out = append(out, nonce...)
     	return a.Seal(out, nonce, plain, []byte("scope-envelope-v3:"+ns)), nil
     }
     ```
   - При чтении в `scopeFromEnvelope`: поддерживать как новый формат v3 (проверяя первый байт `0x03` и длину `>= 1+16+12+16`), так и старый v2 (через отдельную колонку `envelope_version` в `state_scopes`, чтобы не гадать по первому байту случайного nonce!).
2. **Добавить durable `SealBudget` (и/или per-seal subkey) для `state_snapshots`** — [schema.go](../../console/store/schema.go), [codec.go](../../console/store/codec.go#L157-L176), [store.go](../../console/store/store.go):
   - Добавить таблицу учёта расхода эпох в схему v3:
     ```sql
     CREATE TABLE IF NOT EXISTS state_epoch_usage(
       epoch TEXT PRIMARY KEY,
       seals INTEGER NOT NULL DEFAULT 0 CHECK(seals >= 0)
     );
     ```
   - Константа `const SealBudget int64 = 1 << 24` и ошибка `var ErrRotationRequired = errors.New("state store: encryption epoch exhausted; key rotation required")`.
   - Резервировать бюджет отдельной `synchronous=FULL` транзакцией **до** вызова `a.Seal` (по аналогии с `journal.Store.reserveKey`) — либо, если внедрить per-snapshot 16-байтный `salt` + KDF-подключ (`version = 3` в `state_snapshots.version`: `salt(16B) || nonce(12B) || ciphertext`, `subkey = HMAC-SHA256(key.Bytes, "snapshot-v3:"||epoch||salt)`), полностью устранить риск коллизии 96-битного nonce **И** всё равно вести счётчик `state_epoch_usage` с мягким/жёстким лимитом, чтобы гарантировать регулярную ротацию ключей по криптографической политике (wear-out limit).
   - **Рекомендуемый вариант (оборона в глубину):** в схеме v3 одновременно:
     1. Применить per-message KDF (`salt 16B` + `HMAC-SHA256` subkey) для `state_scopes` и `state_snapshots` (версия формата записи `3`), что радикально снимает хрупкость 96-битного AES-GCM даже при сбоях счётчика или восстановлении бэкапа.
     2. Добавить таблицу `state_epoch_usage` с `SealBudget = 1 << 24` и fail-closed `ErrRotationRequired` (резервация до `seal`, подсчёт в `Publish`, `Renew`, `rewrapChain`), плюс опциональный метод `EpochUsage(ctx) (map[string]int64, error)` для мониторинга и алертов.

### Граничные случаи и совместимость

- **Миграция v2 -> v3:**
  - В `state_scopes` добавить `envelope_version INTEGER NOT NULL DEFAULT 2`. Старые строки читаются кодеком v2, новые пишутся кодеком v3 (и при желании перешифровываются в `Rewrap`).
  - В `state_snapshots` колонка `version` уже существует ([schema.go](../../console/store/schema.go#L13))! В `unseal` разрешить `version == 2` (старый кодек) и `version == 3` (новый кодек с `salt`), проверяя `len(body) <= s.opts.MaxSnapshotBytes + 16 + 28` для v3.
  - При обновлении `state_meta.version` с 2 на 3 засеять `state_epoch_usage` для уже существующих эпох из `state_epochs` значением `SealBudget` (как в [journal/store.go](../../console/journal/store.go#L196)), чтобы старые эпохи с неизвестным прошлым расходом немедленно требовали ротации при следующей записи, оставаясь читаемыми.
- **Производительность:** один дополнительный вызов `HMAC-SHA256` (32 байта) на снимок занимает ~200 нс (< 0,1% от стоимости транзакции SQLite `synchronous=FULL`).
- **Обновление документации:** обновить [state.md](../console/state.md#L71-L82) с описанием формата v3, `state_epoch_usage` и `ErrRotationRequired`.

### Критерии приёмки и тест-план

- **Критерии приёмки:**
  1. Превышение `SealBudget` на активной эпохе `StorageKey` возвращает `ErrRotationRequired` и не выполняет `a.Seal`.
  2. `state_scopes` использует уникальный per-envelope KDF-подключ с 16-байтной солью, и старые v2-конверты продолжают корректно расшифровываться.
  3. Снимки v2 (созданные прежней версией) читаются без ошибок и при `Rewrap` переводятся в формат v3.
- **Тест-план (`console/store/security_test.go`, `edge_test.go`):**
  - `TestStoreSealBudgetEnforced`: снизить тестовый `sealBudget` до 5, выполнить 5 записей -> успех; 6-я возвращает `ErrRotationRequired`; переключить `Current` на новую эпоху -> запись успешна.
  - `TestScopeEnvelopeV3UniqueSubkeysAndV2Compat`: проверить чтение старого v2-конверта, запись нового v3-конверта с `envelope_version=3`, и что два конверта одного и того же `Scope` (после `Prune` и повторной вставки) имеют разные `salt` и разные шифротексты.
  - `TestSnapshotV2ToV3MigrationAndRewrap`: открыть БД v2, прочитать снимок, выполнить `Rewrap` с новой эпохой -> `version` становится `3`, данные аутентичны.

---

## LOW-CON-12: Неполное зануление ключевого материала и открытых текстов в `console/journal`, `console/store.Close` и `console/rulebundle.Sign`

### Метаданные

- **Критичность:** Low
- **Приоритет:** P3
- **Компонент:** `console/journal`, `console/store`, `console/rulebundle`
- **Локализация:**
  - [crypto.go](../../console/journal/crypto.go#L61-L85) (`seal`, `unseal`), [crypto.go](../../console/journal/crypto.go#L111-L116) (`secret`), [crypto.go](../../console/journal/crypto.go#L213-L239) (`Rewrap`)
  - [keys.go](../../console/journal/keys.go#L35-L39) (`FileKeys.Lookup`), [keys.go](../../console/journal/keys.go#L67-L99) (`FileKeys.create`)
  - [store.go](../../console/journal/store.go#L26) (`Store.salt`), [store.go](../../console/journal/store.go#L159-L162) (`Open`), [store.go](../../console/journal/store.go#L225) (`Store.Close`), [store.go](../../console/journal/store.go#L623-L628) (`RuleVersion`)
  - [store.go](../../console/store/store.go#L54), [store.go](../../console/store/store.go#L90-L94), [store.go](../../console/store/store.go#L198-L207) (`Store.indexKey`, `Store.metadataKey`, `Open`, `Close`)
  - [bundle.go](../../console/rulebundle/bundle.go#L109-L128) (`GenerateKeys`, `Sign`)

### Описание проблемы и первопричина

Хотя `console/store/codec.go` уже применяет встроенную функцию Go `clear(...)` для очистки временных буферов ключей и открытых текстов (`aead`, `seal`, `unseal`, `tag`), в остальных криптографических путях консоли зануление отсутствует или выполнено неполностью:

1. **`console/journal`:**
   - [crypto.go](../../console/journal/crypto.go#L111-L116): `secret()` получает `k` от `s.keys.Lookup` (где `FileKeys.Lookup` аллоцирует новый 32-байтовый срез) и расшифрованный `p []byte` от `unseal()`, затем возвращает `string(p)`, оставляя `p` (открытый текст секрета/тела!) и `k.Bytes` незанулёнными в куче.
   - [crypto.go](../../console/journal/crypto.go#L213-L239): `Rewrap()` не вызывает `clear(k.Bytes)`, `clear(old.Bytes)` и `clear(p)` (а на строке 228 дополнительно преобразует `[]byte` -> `string(p)` -> `[]byte(value)`).
   - [crypto.go](../../console/journal/crypto.go#L61-L85): `aead(k)` не копирует/зануляет локальную копию при передаче в `aes.NewCipher` (в отличие от `console/store/codec.go:148-150`); `putSecret` аллоцирует `[]byte(value)` и не очищает его после `seal`.
   - [keys.go](../../console/journal/keys.go#L35-L39): при неверной длине файла `len(b) != 32` срез `b` не очищается; в `create()` ([keys.go](../../console/journal/keys.go#L67-L99)) сгенерированный ключ `b` (строка 67) и возвращённый `k.Current` на строке 98 не очищаются.
   - [store.go](../../console/journal/store.go#L159-L162,L225,L270,L623-L628): `Open` и `RuleVersion` не зануляют `k.Bytes` и `p`; `Put` не зануляет `k.Bytes` и `[]byte(src)`; `Store.Close()` ([store.go](../../console/journal/store.go#L225)) не вызывает `clear(s.salt)`.
2. **`console/store`:**
   - [store.go](../../console/store/store.go#L54,L198-L207): `Store.Close()` закрывает `readDB` и `db`, но **не зануляет** `s.indexKey` и `s.metadataKey` (оставляя мастер-подключи индексов и конвертов в памяти после закрытия/перезагрузки плагина CPA!).
   - [store.go](../../console/store/store.go#L90-L94): после `derive(root, ...)` полученный `root` не очищается (если провайдер возвращает собственный срез — необходимо документировать контракт владения; безопаснее не мутировать чужой срез, если `IndexKeyProvider` разделяет его, либо делать `bytes.Clone` + `clear` по контракту; для `s.indexKey` и `s.metadataKey`, принадлежащих `Store`, `clear` в `Close()` полностью безопасен).
3. **`console/rulebundle`:**
   - [bundle.go](../../console/rulebundle/bundle.go#L119-L126): `Sign(private string, data []byte)` декодирует 32-байтовый `seed` и вызывает `priv := ed25519.NewKeyFromSeed(seed)` (64 байта закрытого ключа Ed25519), не очищая ни `seed`, ни `priv` по завершении функции. Аналогично в `GenerateKeys()` ([bundle.go](../../console/rulebundle/bundle.go#L110-L114)) `priv` не зануляется.

### Влияние и сценарий воспроизведения

При снятии core dump / heap dump процесса (например, при аварийном падении, отладке или выгрузке `.so`-плагина CPA с последующим переиспользованием памяти) незанулённые байтовые срезы ключей (`s.salt`, `s.indexKey`, `s.metadataKey`, `ed25519` seed/private key, `journal` AEAD-ключи и расшифрованные `[]byte` буферы) дольше остаются в куче, увеличивая окно компрометации.

*(Ограничение среды Go, зафиксированное в [state.md](../console/state.md#L83-L85): `clear()` в Go является best-effort defense-in-depth — он не очищает неизменяемые `string`, внутренний key schedule `crypto/aes` и возможные копии GC, но систематически сокращает остаточный ключевой материал в `[]byte`.)*

### Метод исправления

1. **Прояснить контракт владения `Key.Bytes` и добавить `clear` в `console/journal`:**
   - В [keys.go](../../console/journal/keys.go):
     - В `Lookup`: `if err != nil || len(b) != 32 { clear(b); return Key{}, ErrKeyUnavailable }`.
     - В `create()`: `defer clear(b)`, а для проверки в конце `k2, err := k.Current(context.Background()); clear(k2.Bytes)`.
   - В [crypto.go](../../console/journal/crypto.go):
     - В `secret()` (строки 111–116): `defer clear(p)` после `unseal`.
     - В `putSecret` (строки 86–93): `plain := []byte(value); defer clear(plain); b, err := seal(k, id, kind, plain)`.
     - В `Rewrap` (строки 213–239): передавать `p` напрямую в `seal(k, ...)` (минуя лишнюю копию `string(p)` в строке 228!) и вызывать `clear(p)` в конце каждой итерации.
     - Занулять `k.Bytes` в `Open`, `Put`, `Rewrap`, `secret`, `RuleVersion`, `pathCounts` **только** если `KeyProvider` гарантирует возврат копии (документировать в `KeyProvider`, что `Lookup`/`Current` возвращают либо независимый срез, либо очищать через `copied := bytes.Clone(k.Bytes); defer clear(copied)` и отдельно реализовать `clearIfOwned` — в частности для `FileKeys` `Lookup` всегда аллоцирует свежий срез, а для произвольных кастомных `KeyProvider` в тестах, которые могут хранить общий срез в структуре, мутация `k.Bytes` сломала бы повторные вызовы!).
     - **Важно (безопасность контракта):** НИКОГДА не вызывать `clear(k.Bytes)` на срезе, возвращённом внешним `KeyProvider`, если интерфейс этого не требует! Вместо этого:
       - либо задокументировать в `KeyProvider` (или через маркерный метод / `FileKeys`), что `FileKeys` возвращает свежий срез, а `journal` чистит собственные локальные копии (`plain`, `s.salt`, `b` в `create()`, `p` в `unseal`);
       - в `Store.Close()` ([store.go](../../console/journal/store.go#L225)): после `s.db.Close()` (и `s.readDB.Close()`) выполнить `clear(s.salt)`.
2. **Добавить зануление в `console/store.Close`** — [store.go](../../console/store/store.go#L198-L207):
   ```go
   func (s *Store) Close() error {
   	s.closeOnce.Do(func() {
   		close(s.done)
   		if s.readDB != nil {
   			s.closeErr = s.readDB.Close()
   		}
   		s.closeErr = errors.Join(s.closeErr, s.db.Close())
   		clear(s.indexKey)
   		clear(s.metadataKey)
   	})
   	return s.closeErr
   }
   ```
   *(Обязательно защитить `clear(s.indexKey)` / `clear(s.metadataKey)` так, чтобы оно выполнялось ПОСЛЕ закрытия `readDB` и `db` — когда ни одна операция не может завершиться успешно; при необходимости синхронизировать через `sync.RWMutex` или `atomic`, если возможен гоночный вызов `Load`/`Publish` параллельно с `Close()`.)*
3. **Добавить зануление в `console/rulebundle/bundle.go`** — [bundle.go](../../console/rulebundle/bundle.go#L109-L128):
   ```go
   func GenerateKeys() (private, public string, err error) {
   	pub, priv, err := ed25519.GenerateKey(rand.Reader)
   	if err != nil {
   		return "", "", err
   	}
   	defer clear(priv)
   	return "ed25519-seed:" + base64.StdEncoding.EncodeToString(priv.Seed()),
   		"ed25519:" + base64.StdEncoding.EncodeToString(pub), nil
   }

   func Sign(private string, data []byte) ([]byte, error) {
   	encoded, ok := strings.CutPrefix(strings.TrimSpace(private), "ed25519-seed:")
   	seed, err := base64.StdEncoding.Strict().DecodeString(encoded)
   	defer clear(seed)
   	if !ok || err != nil || len(seed) != ed25519.SeedSize {
   		return nil, errors.New("Некорректный закрытый ключ Ed25519.")
   	}
   	if _, err = Decode(data); err != nil {
   		return nil, err
   	}
   	priv := ed25519.NewKeyFromSeed(seed)
   	defer clear(priv)
   	sig := ed25519.Sign(priv, data)
   	return []byte(base64.StdEncoding.EncodeToString(sig) + "\n"), nil
   }
   ```

### Граничные случаи и совместимость

- **Конкурентный вызов `Close()` и активного запроса в `console/store` / `console/journal`:** при тестировании с `-race` прямое `clear(s.indexKey)` или `clear(s.salt)` во время активного `Load`/`Fingerprint` вызовет data race! Необходимо либо проверять `go test -race ./...` и гарантировать (через `sync.RWMutex` на чтение ключа vs `Close()`), что `clear` не гонится с читателями `s.indexKey`/`s.metadataKey`/`s.salt`.
- **Кастомные `KeyProvider` (in-memory стабы в тестах):** не очищать чужой срез `Key.Bytes`, принадлежащий внешнему провайдеру; очищать только собственные буферы (`p`, `plain`, `b`, `seed`, `priv`, `s.salt`, `s.indexKey`, `s.metadataKey`).

### Критерии приёмки и тест-план

- **Критерии приёмки:**
  1. После `journal.Store.Close()` все байты `s.salt` равны `0`.
  2. После `store.Store.Close()` все байты `s.indexKey` и `s.metadataKey` равны `0`.
  3. В `rulebundle.Sign` и `GenerateKeys` буферы `seed` и `priv` зануляются при выходе (включая ветки ошибок).
  4. `go test -race ./...` в `console/journal`, `console/store`, `console/rulebundle` проходит чисто.
- **Тест-план:**
  - `TestStoreCloseZeroesKeys` (`console/store/security_test.go`, `console/journal/crypto_test.go`): сохранить ссылку на внутренние срезы `s.indexKey`/`s.metadataKey`/`s.salt`, вызвать `Close()`, проверить `bytes.Equal(slice, make([]byte, len(slice)))`.
  - `TestConcurrentCloseAndReadNoRace`: параллельные `Load`/`Fingerprint` + `Close()` под `-race`.

---

## LOW-CON-13: Несогласованность security-заголовков и проверки `Content-Type`

### Метаданные

- **Критичность:** Low
- **Приоритет:** P3
- **Компонент:** `console/inspector`, `console/portal`
- **Локализация:**
  - [service_transport.go](../../console/inspector/service_transport.go#L306-L316) (`serveOperation`: отсутствует проверка `Content-Type: application/json` на мутирующих методах)
  - [http.go](../../console/portal/http.go#L71-L78) (`portal.New`: ослабленная валидация `ManagementOrigin`), [http.go](../../console/portal/http.go#L102-L116) (`Portal.headers`: отсутствует HSTS для HTTPS)
  - [auth.go](../../console/inspector/auth.go#L31) (`RequireKey`: безусловный `Strict-Transport-Security` поверх открытого HTTP)

### Описание проблемы и первопричина

Три транспортных адаптера консоли (`inspector.ContractHandler`, `inspector.RequireKey`, `portal.Portal`) выставляют и проверяют HTTP-заголовки непоследовательно:

1. **Отсутствует проверка `Content-Type: application/json` в `inspector.ContractHandler`** ([service_transport.go](../../console/inspector/service_transport.go#L306-L316)):
   - `portal.Portal` ([http.go](../../console/portal/http.go#L315-L321)) и `localauth.Sessions` ([session.go](../../console/localauth/session.go#L104-L107)) строго требуют `mime.ParseMediaType(Content-Type) == "application/json"` для всех не-GET запросов.
   - `ContractHandler` -> `serveOperation` проверяет `sameOrigin(r)` и читает `r.Body`, но **не проверяет `Content-Type`**, принимая `text/plain` или пустой `Content-Type` (что относится к CORS «простым» запросам без preflight и ослабляет defense-in-depth против CSRF).
2. **Отсутствие HSTS в `portal.Portal` и нестрогая валидация `ManagementOrigin` для CSP** ([http.go](../../console/portal/http.go#L71-L78,L102-L116)):
   - `Portal.headers(w)` не принимает `r *http.Request` и никогда не выставляет `Strict-Transport-Security` — даже на HTTPS-листенере модели S/L (`portal.Listener` с TLS).
   - В [http.go](../../console/portal/http.go#L71-L78) `c.ManagementOrigin` проверяется мягче, чем `validOrigin()` ([broker.go](../../console/portal/broker.go#L65-L68)):
     - не проверяется каноничность `u.String() == c.ManagementOrigin` (в отличие от `validOrigin`);
     - разрешается `http://` даже для не-loopback хостов, хотя затем это значение напрямую конкатенируется в `Content-Security-Policy: ... frame-ancestors ` на строке 112–115;
     - не отбрасываются символы-разделители CSP (`;`, `,`, пробелы, управляющие символы), которые могли бы оказаться в некорректно заданном конфиге и нарушить директивы CSP.
3. **Безусловный HSTS поверх открытого HTTP в `inspector.RequireKey`** ([auth.go](../../console/inspector/auth.go#L31)):
   - Строка 31: `w.Header().Set("Strict-Transport-Security", "max-age=31536000")` отправляется всегда, в том числе на loopback HTTP (`http://127.0.0.1:9081`, где `r.TLS == nil`). Это нарушает [RFC 6797 §7.2](https://datatracker.ietf.org/doc/html/rfc6797#section-7.2) («An HSTS Host MUST NOT include the STS header field in HTTP responses conveyed over non-secure transport»).

### Влияние и сценарий воспроизведения

- Запрос `POST /api/v1/rule-reload` через `ContractHandler` с `Content-Type: text/plain` проходит парсинг и выполняется без preflight-барьера.
- На HTTPS-листенере `portal` браузер не получает HSTS и подвержен SSL-stripping на первом переходе.
- Неканоничный `ManagementOrigin` (например, `http://corp-cpa:8317` по незашифрованному HTTP или строка с нестандартным представлением) попадает в `frame-ancestors` CSP.
- При работе `inspector.RequireKey` на `http://127.0.0.1:9081` клиент получает невалидный по RFC 6797 HSTS-заголовок поверх plain HTTP.

### Метод исправления

1. **Добавить проверку `Content-Type: application/json` в `ContractHandler`** — [service_transport.go](../../console/inspector/service_transport.go#L306-L316):
   ```go
   if r.Method != http.MethodGet {
   	if !sameOrigin(r) {
   		fail(console.Fail(console.ErrForbidden, "cross-site request"))
   		return
   	}
   	if typ, _, err := mime.ParseMediaType(r.Header.Get("Content-Type")); err != nil || typ != "application/json" {
   		fail(console.Fail(console.ErrInvalid, "expected application/json"))
   		return
   	}
   	body, err = io.ReadAll(http.MaxBytesReader(w, r.Body, maxContractBody))
   	// ...
   }
   ```
   *(Унифицировано с `portal/http.go:315-321`: статус 400 с контрактным `ErrorResponse{error:{code:"invalid"}}`; проверить, что все существующие тесты в `console/inspector/*_test.go` передают `Content-Type: application/json`.)*
2. **Условный HSTS и строгая валидация `ManagementOrigin` в `console/portal/http.go`:**
   - Изменить сигнатуру на `func (p *Portal) headers(w http.ResponseWriter, r *http.Request)`:
     ```go
     if r != nil && r.TLS != nil {
     	w.Header().Set("Strict-Transport-Security", "max-age=31536000")
     }
     ```
   - Заменить проверку `c.ManagementOrigin` ([http.go](../../console/portal/http.go#L71-L78)) на строгую функцию `validManagementOrigin(origin string) bool`:
     ```go
     func validManagementOrigin(origin string) bool {
     	if strings.ContainsAny(origin, " \t\r\n;,") {
     		return false
     	}
     	u, err := url.Parse(origin)
     	if err != nil || u.Host == "" || u.User != nil || u.Path != "" || u.RawQuery != "" || u.Fragment != "" || u.String() != origin {
     		return false
     	}
     	if u.Scheme == "https" {
     		return true
     	}
     	if u.Scheme == "http" {
     		host := u.Hostname()
     		if host == "localhost" {
     			return true
     		}
     		if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
     			return true
     		}
     	}
     	return false
     }
     ```
3. **Ограничить HSTS в `inspector.RequireKey` только TLS-соединениями** — [auth.go](../../console/inspector/auth.go#L31):
   ```go
   if r.TLS != nil {
   	w.Header().Set("Strict-Transport-Security", "max-age=31536000")
   }
   ```

### Граничные случаи и совместимость

- **Локальная разработка CPA (`http://127.0.0.1:8317` / `http://localhost:8317`):** `validManagementOrigin` продолжает допускать `http://` для loopback-хостов (в соответствии с правилом контракта [contract.md](../console/contract.md#L259-L260): «HTTP вне loopback запрещён»).
- **Режим M за TLS-терминирующим прокси:** в `CPA.Management` (`r.TLS` может быть `nil`, если CPA сам не терминирует TLS, либо non-nil при TLS) — HSTS выставляется только при реальном `r.TLS != nil`, не нарушая RFC 6797.
- **Клиенты `ContractHandler`:** браузерный UI (`transport.js`) уже всегда отправляет `Content-Type: application/json`; скрипты, использующие `curl -X POST`, должны передавать `-H 'Content-Type: application/json'` (как это уже требуется на `portal` и `POST /session`).

### Критерии приёмки и тест-план

- **Критерии приёмки:**
  1. `ContractHandler` отклоняет `POST`/`PUT`/`DELETE` без `Content-Type: application/json` (включая `text/plain`).
  2. `Portal` выставляет `Strict-Transport-Security` при `r.TLS != nil` и не выставляет при `r.TLS == nil`.
  3. `portal.New` отклоняет `ManagementOrigin` с не-loopback `http://`, пробелами, `;` или неканоничным URL.
  4. `inspector.RequireKey` не выставляет `Strict-Transport-Security` при `r.TLS == nil` и выставляет при `r.TLS != nil`.
- **Тест-план:**
  - `TestContractHandlerRequiresJSONContentType` (`console/inspector/transport_test.go`).
  - `TestRequireKeyHSTSOnlyOverTLS` (`console/inspector/auth_test.go`).
  - `TestPortalHSTSAndManagementOriginValidation` (`console/portal/http_test.go`).

---

## LOW-CON-14: Дефекты валидации и авторизации в `exceptionChange`, `Services.Delete` и `activeCatalog.RuleVersion`

### Метаданные

- **Критичность:** Low
- **Приоритет:** P3
- **Компонент:** `console/inspector`, `console/rulesmgr`
- **Локализация:**
  - [service_rules.go](../../console/inspector/service_rules.go#L761-L764) (`exceptionChange`: YAML unmarshal до проверки `maxAuditBody` и нестрогое декодирование)
  - [service_rules.go](../../console/inspector/service_rules.go#L629-L638), [service_rules.go](../../console/inspector/service_rules.go#L674-L690) (`Services.Delete`: TOCTOU на `ExpectedVersion` и отсутствие `readViewGuard`)
  - [catalog.go](../../console/inspector/catalog.go#L103-L111) (`activeCatalog.RuleVersion`: отсутствие проверки `disclose(ctx)`)

### Описание проблемы и первопричина

Объединены три точечных дефекта корректности и разграничения прав в `console/inspector`:

1. **`exceptionChange` ([service_rules.go](../../console/inspector/service_rules.go#L761-L764)):**
   ```go
   var e rules.Exception
   if err := yaml.Unmarshal([]byte(req.Exception.YAML), &e); err != nil || len(req.Exception.YAML) > maxAuditBody {
   ```
   - Из-за порядка операндов `||` сначала выполняется `yaml.Unmarshal` на произвольно большом входе (до 2 MiB — лимит контракта), и только после полного парсинга проверяется `len(req.Exception.YAML) > maxAuditBody` (8 KiB). YAML-алиас-бомба (billion laughs) до 2 MiB будет разобрана до отсечения по длине.
   - Используется нестрогий `yaml.Unmarshal`, который молча игнорирует неизвестные поля (опечатки вроде `val:` вместо `value:`) и вторые YAML-документы (`---`), тогда как весь проект использует `rules.DecodeStrictDocument`.
2. **`Services.Delete` ([service_rules.go](../../console/inspector/service_rules.go#L674-L690)):**
   - **Отсутствие `readViewGuard(ctx, req.Rule)`:** в `Save` ([service_rules.go](../../console/inspector/service_rules.go#L664)) вызывается `s.readViewGuard(ctx, req.Rule)`, запрещающий редактору без `ScopeReveal` перезаписать правило, содержащее скрытые примеры (контракт [contract.md](../console/contract.md#L150-L151)). В `Delete` эта проверка забыта — редактор без `ScopeReveal` может **удалить** правило консоли (или сбросить консольный патч), уничтожив скрытые от него примеры!
   - **TOCTOU-проверка `ExpectedVersion`:** `Delete` читает версию через `s.h.control.Source(req.Rule)` на строке 679 **вне** замка `Manager.mu`, сравнивает `req.ExpectedVersion != src.Version` на строке 683 и затем вызывает `s.h.control.DeleteRule(...)` на строке 686. Если между строками 679 и 686 правило изменилось (и `ExpectedRevision` не проверен напрямую в `DeleteRule` или вызывается прямой путь), проверка версии неатомарна (в отличие от `SaveRuleAtVersion`, который проверяет `version` внутри `Manager.mu`).
3. **`activeCatalog.RuleVersion` ([catalog.go](../../console/inspector/catalog.go#L103-L111)):**
   ```go
   func (c *activeCatalog) RuleVersion(ctx context.Context, id, version string) (string, error) {
   	curr := c.rules.Snapshot()
   	if curr.Revision == version {
   		if yaml, ok := curr.RuleYAML[rules.RuleID(id)]; ok {
   			return yaml, nil
   		}
   	}
   	return c.Reader.RuleVersion(ctx, id, version)
   }
   ```
   - В [journal/store.go](../../console/journal/store.go#L613-L616) `Store.RuleVersion` строго fail-closed: `if !disclose(ctx) { return "", ErrRevealRequired }`.
   - Обёртка `activeCatalog.RuleVersion` перехватывает запросы к текущей ревизии и **напрямую возвращает полный `curr.RuleYAML[id]` (включая `examples`!) без проверки флага раскрытия в `ctx`**. Любой внутренний или внешний код, вызывающий `reader.RuleVersion(journal.WithoutOriginals(ctx), ...)` (например, [catalog.go](../../console/inspector/catalog.go#L49) или `PrivateView`/`MetadataView`), получает открытый исходник с примерами в обход `ErrRevealRequired`.

### Влияние и сценарий воспроизведения

- **YAML DoS / тихая потеря полей:** `POST exceptions` с 1,9 MiB YAML-бомбой вызывает пиковую нагрузку CPU/RAM до проверки 8 KiB; опечатка в имени поля исключения (`Values: ...`) молча игнорируется вместо `400 invalid`.
- **Уничтожение скрытых примеров:** принципал с `{read, edit}` (без `reveal`) не может выполнить `PUT rule` поверх правила с примерами (`403`), но успешно выполняет `DELETE rule` и стирает правило вместе со всеми его примерами.
- **Утечка YAML текущей ревизии при `WithoutOriginals`:** вызов `WithCatalog(store, mgr).RuleVersion(journal.WithoutOriginals(ctx), id, mgr.Snapshot().Revision)` возвращает полный YAML с `examples` вместо `journal.ErrRevealRequired`.

### Метод исправления

1. **Исправить `exceptionChange`** — [service_rules.go](../../console/inspector/service_rules.go#L761-L764):
   ```go
   if len(req.Exception.YAML) == 0 || len(req.Exception.YAML) > maxAuditBody {
   	return console.ChangeResult{}, &console.ServiceError{Kind: console.ErrInvalid, Field: "exception.yaml", Message: "invalid exception"}
   }
   var e rules.Exception
   if err := rules.DecodeStrictDocument([]byte(req.Exception.YAML), &e); err != nil {
   	return console.ChangeResult{}, &console.ServiceError{Kind: console.ErrInvalid, Field: "exception.yaml", Message: "invalid exception"}
   }
   ```
2. **Исправить `Services.Delete` и добавить `DeleteRuleAtVersion` в `rulesmgr`** — [console.go](../../console/rulesmgr/console.go#L418-L437), [server.go](../../console/inspector/server.go#L70), [service_rules.go](../../console/inspector/service_rules.go#L674-L690):
   - В `rulesmgr`: добавить метод `DeleteRuleAtVersion(id rules.RuleID, version string, audit Audit) error`, проверяющий `version != "" && version != snap.Versions[id]` -> `ErrRuleChanged` **внутри `m.mu.Lock()`** перед `doc.remove(id)` и `m.commit(...)`.
   - В `Services.Delete`:
     ```go
     func (s *Services) Delete(ctx context.Context, req console.DeleteRuleRequest) (console.ChangeResult, error) {
     	audit, id, err := s.mutation(ctx, req.Mutation, console.OpRulesDelete)
     	if err != nil {
     		return console.ChangeResult{}, err
     	}
     	if req.ExpectedVersion == "" {
     		return console.ChangeResult{}, &console.ServiceError{Kind: console.ErrInvalid, Field: "expected_version", Message: "expected_version is required"}
     	}
     	if err := s.readViewGuard(ctx, req.Rule); err != nil {
     		return console.ChangeResult{}, err
     	}
     	if err := s.h.control.DeleteRuleAtVersion(rules.RuleID(req.Rule), req.ExpectedVersion, audit); err != nil {
     		return console.ChangeResult{}, mapped(err)
     	}
     	return s.changed(id), nil
     }
     ```
   - *(Дополнительно для полного устранения гонки `readViewGuard`)*: в `readViewGuard` или через `ExpectedRevision` под `Manager.mu` — при изменении правила с добавлением примеров между `readViewGuard` и `DeleteRuleAtVersion` сменится `snap.Versions[id]` и `snap.Revision`, поэтому CAS гарантированно отклонит удаление с `ErrRuleChanged`/`ErrRevisionChanged`!
3. **Экспортировать `journal.Disclosed(ctx)` и проверять его в `activeCatalog.RuleVersion`** — [crypto.go](../../console/journal/crypto.go#L45), [catalog.go](../../console/inspector/catalog.go#L103-L111):
   - В [crypto.go](../../console/journal/crypto.go#L45): экспортировать `func Disclosed(ctx context.Context) bool { return disclose(ctx) }`.
   - В [catalog.go](../../console/inspector/catalog.go#L103-L111):
     ```go
     func (c *activeCatalog) RuleVersion(ctx context.Context, id, version string) (string, error) {
     	if !journal.Disclosed(ctx) {
     		return "", journal.ErrRevealRequired
     	}
     	curr := c.rules.Snapshot()
     	if curr.Revision == version {
     		if yaml, ok := curr.RuleYAML[rules.RuleID(id)]; ok {
     			return yaml, nil
     		}
     	}
     	return c.Reader.RuleVersion(ctx, id, version)
     }
     ```

### Граничные случаи и совместимость

- **Контракт `Delete` при пустом `ExpectedVersion`:** возврат `ErrInvalid` (400) согласуется с `Save` ([service_rules.go](../../console/inspector/service_rules.go#L661-L662)); при несовпадающей версии возвращается `ErrRuleChanged` (409 Conflict). Если существующий тест проверяет `ErrConflict` на пустой `ExpectedVersion` — проверить и при необходимости синхронизировать с [contract.md](../console/contract.md#L107-L108).
- **JSON-подмножество в `exceptionChange`:** `exceptionYAML` ([service_rules.go](../../console/inspector/service_rules.go#L709)) сериализует `rules.Exception` в JSON; `rules.DecodeStrictDocument` использует `yaml.v3` с `KnownFields(true)`, который полностью совместим с JSON-подмножеством YAML.
- **`activeCatalog.Rules()` ([catalog.go](../../console/inspector/catalog.go#L49)):** для удалённых правил вызывает `c.Reader.RuleVersion(ctx, r.ID, r.Revision)` — контекст уже корректно помечен `WithOriginals` / `WithoutOriginals` на строках 29–35.

### Критерии приёмки и тест-план

- **Критерии приёмки:**
  1. `exceptionChange` отклоняет YAML > 8 KiB мгновенно (без запуска парсера) и отклоняет неизвестные поля/множественные документы.
  2. `Services.Delete` без `ScopeReveal` возвращает `403 Forbidden` для правила с `examples`, а проверка `ExpectedVersion` выполняется атомарно под `Manager.mu`.
  3. `activeCatalog.RuleVersion` без `journal.WithOriginals(ctx)` возвращает `journal.ErrRevealRequired` даже для текущей ревизии.
- **Тест-план:**
  - `TestExceptionChangeRejectsOversizedAndUnknownFields` (`console/inspector/service_test.go`).
  - `TestDeleteRequiresRevealWhenRuleHasExamples` и `TestDeleteRuleAtVersionAtomicCAS` (`console/inspector/service_test.go`, `console/rulesmgr/console_test.go`).
  - `TestActiveCatalogRuleVersionRequiresDisclose` (`console/inspector/catalog_test.go`).

---

## LOW-CON-15: Конкуренция на эксклюзивном `Manager.mu`, двойная компиляция каталога в `Draft`/`Validate` и пересоздание `operations()` на каждый запрос

### Метаданные

- **Критичность:** Low
- **Приоритет:** P3
- **Компонент:** `console/rulesmgr`, `console/inspector`
- **Локализация:**
  - [console.go](../../console/rulesmgr/console.go#L385-L389) (`Manager.Draft`: держит эксклюзивный `m.mu.Lock()`), [console.go](../../console/rulesmgr/console.go#L439-L490) (`Manager.draft`: компилирует весь каталог через `m.rebuild`)
  - [service_rules.go](../../console/inspector/service_rules.go#L255) (`validate`: вызывает `s.h.control.Draft` и выбрасывает результат), [service_rules.go](../../console/inspector/service_rules.go#L383-L388) (`Draft`: вызывает `s.validate` и сразу повторно вызывает `s.h.control.Draft`!)
  - [service_transport.go](../../console/inspector/service_transport.go#L38-L63), [service_transport.go](../../console/inspector/service_transport.go#L68-L69) (`Services.Call` пересоздаёт карту `s.operations()` и ~40 замыканий на каждый RPC-вызов)

### Описание проблемы и первопричина

1. **Эксклюзивная блокировка `Manager.mu` на чисто read-only операции `Manager.Draft`:**
   - В [console.go](../../console/rulesmgr/console.go#L385-L389) `Manager.Draft` берёт эксклюзивный `m.mu.Lock()` на всё время вызова `m.draft(source, replaces, "")`.
   - Внутри `m.draft` ([console.go](../../console/rulesmgr/console.go#L439-L490)) нет **ни одной мутации** состояния `Manager`: она читает неизменяемый `snap := m.Snapshot()` (из `atomic.Pointer[Snapshot]`), клонирует `in.files`, компилирует весь каталог `rules.Compile(...)` (тяжёлая операция: YAML-разбор всех слоёв + компиляция всех регулярок каталога) и возвращает `*Draft`.
   - Удержание `m.mu.Lock()` во время интерактивного редактирования/набора текста в редакторе правил (или при параллельных запросах `Validate`/`Draft`/`Examples`/`Backtest`) блокирует `Reload`, `SetActions`, `Save`, `Delete`, `Guard` (verdicts), а также все остальные `Draft`-запросы.
2. **Двойная компиляция всего каталога в `Services.Draft`:**
   - [service_rules.go](../../console/inspector/service_rules.go#L383) вызывает `v, err := s.validate(ctx, req)`, который на строке 255 вызывает `_, err = s.h.control.Draft(...)` (компилируя весь каталог и **отбрасывая** `*rulesmgr.Draft`!).
   - Сразу после этого строка 388 вызывает `d, err := s.h.control.Draft([]byte(req.Source), rules.RuleID(req.Replaces))` — компилируя тот же самый каталог **второй раз подряд**!
   - Кроме удвоения CPU и времени ответа, между двумя вызовами `Snapshot()` может измениться, и `Validation` окажется от одной ревизии, а `Draft` — от другой.
3. **Пересоздание таблицы маршрутов `s.operations()` на каждый вызов `Services.Call`:**
   - [service_transport.go](../../console/inspector/service_transport.go#L68-L69): `op, ok := s.operations()[req.Operation]`. На каждый HTTP-запрос через `Portal` (который всегда идёт через `UITransport.Call`, включая polling каждые 5 с) функция `s.operations()` аллоцирует две `map[console.Operation]...` и ~40 closure-обёрток `bind(...)`.

### Влияние и сценарий воспроизведения

- При редактировании правил в Web UI (автовалидация/превью `Draft`) каждый запрос дважды компилирует весь каталог под глобальным `m.mu.Lock()`.
- При нескольких параллельных запросах `POST rule-drafts` (или одном медленном черновике с тяжёлыми регулярками) операции `SetVerdict` (`Guard`), `Reload` и `SetActions` простаивают в очереди за `m.mu`.
- Каждый RPC-вызов `Services.Call` создаёт лишнее давление на GC (~45 аллокаций на запрос).

### Метод исправления

1. **Убрать `m.mu.Lock()` из read-only `Manager.Draft`** — [console.go](../../console/rulesmgr/console.go#L385-L389):
   - Поскольку `m.Snapshot()` возвращает неизменяемый `*Snapshot` через `atomic.Pointer` (`snap.in` не мутируется — `rebuild` клонирует `in.files` и работает с копией `inputs` по значению, а `m.build(in)` вообще не обращается к полям `m`!), `Manager.Draft` безопасно работает **без захвата `m.mu`**:
     ```go
     func (m *Manager) Draft(source []byte, replaces rules.RuleID) (*Draft, error) {
     	return m.draft(m.Snapshot(), source, replaces, "")
     }
     ```
   - `SaveRuleAtVersion` по-прежнему берёт `m.mu.Lock()` и передаёт `m.Snapshot()` в `m.draft(snap, source, replaces, version)`, сохраняя строгую сериализацию мутаций и CAS.
   - *(Убедиться, что `m.build(in)` действительно не читает мутабельные поля `m`: проверено в [manager.go](../../console/rulesmgr/manager.go#L571-L581) — `m.build` вообще не использует `m`, это чистая функция от `in`!)*
2. **Устранить двойной вызов `control.Draft` в `Services.Draft`** — [service_rules.go](../../console/inspector/service_rules.go#L244-L275,L370-L396):
   - Изменить внутренний helper `s.validate(ctx, req, revealed)` так, чтобы он возвращал `(*rulesmgr.Draft, console.Validation, error)`:
     ```go
     func (s *Services) validate(ctx context.Context, req console.DraftRequest, revealed bool) (*rulesmgr.Draft, console.Validation, error) {
     	// ...
     	d, draftErr := s.h.control.Draft([]byte(req.Source), rules.RuleID(req.Replaces))
     	out.Problems = problemsOf(draftErr)
     	// ...
     	return d, out, nil
     }
     ```
   - В `Services.Validate`: игнорировать `d` и вернуть `v, err`.
   - В `Services.Draft`: переиспользовать `d` и `d.Current.Revision`, возвращённые из `s.validate(...)`, без повторного вызова `s.h.control.Draft`!
3. **Кэшировать карту операций `s.ops` один раз в `NewServices`** — [service.go](../../console/inspector/service.go#L26-L59), [service_transport.go](../../console/inspector/service_transport.go#L38-L70):
   - Добавить поле `ops map[console.Operation]operation` в `Services`, инициализировать его один раз в `NewServices`: `s.ops = s.operations()`.
   - В `Services.Call` и `Services.ContractHandler` использовать `s.ops` напрямую (только чтение — полностью потокобезопасно без мьютекса).

### Граничные случаи и совместимость

- **Конкурентная безопасность `Snapshot.in`:** проверить, что `m.rebuild` не мутирует `snap.in.bundles` / `snap.in.layers` (они только читаются `slices.Concat` в `m.build`, а `in.files` клонируется `maps.Clone(in.files)`).
- **Публичные интерфейсы не меняются:** сигнатуры `Manager.Draft`, `Services.Validate`, `Services.Draft`, `Services.Call` остаются прежними.

### Критерии приёмки и тест-план

- **Критерии приёмки:**
  1. `Services.Draft` вызывает `RuleControl.Draft` ровно 1 раз (а не 2).
  2. Параллельные `Manager.Draft` выполняются конкурентно без блокировки `Reload`/`Guard`/`SetActions` и проходят `go test -race`.
  3. `Services.Call` не аллоцирует карту операций (0 аллокаций на диспетчеризацию).
- **Тест-план:**
  - `TestServicesDraftCompilesOnce` (`console/inspector/service_test.go`): обернуть `RuleControl` счётчиком вызовов `Draft` -> `Services.Draft` увеличивает счётчик ровно на 1.
  - `TestManagerDraftDoesNotBlockMutations` (`console/rulesmgr/console_test.go`): параллельный запуск `Draft` и `SetAction`/`Guard` под `-race`.
  - `BenchmarkServicesCallLookup`: проверить отсутствие переаллокации `operations()` в `Call`.

---

## LOW-CON-16: Десять дефектов надёжности, безопасности и Web UI в подсистеме `console/`

### Метаданные

- **Критичность:** Low
- **Приоритет:** P3
- **Компонент:** `console/endpoints`, `console/rulehistory`, `console/alerts`, `console/rulebundle`, `console/rulesmgr`, `console/localauth`, `console/portal`, `console/store`, `console/ui/web`
- **Локализация (10 конкретных поддефектов):**
  1. [catalog.go](../../console/endpoints/catalog.go#L162-L163) (`WebSocket.Forwardable`: некорректная проверка хвостовых данных через `!d.More()`)
  2. [store.go](../../console/rulehistory/store.go#L342-L345) (`rulehistory.Store.Find`: паника `index out of range` при `limit <= 0`)
  3. [webhook.go](../../console/alerts/webhook.go#L27-L30), [webhook.go](../../console/alerts/webhook.go#L62) (устаревший `LastError` не очищается при успехе; тело ответа `res.Body` не вычитывается перед `Close`)
  4. [fetch.go](../../console/rulebundle/fetch.go#L67-L81) (`rulebundle.ReadFile`: TOCTOU между `os.Stat` и `os.Open`)
  5. [console.go](../../console/rulesmgr/console.go#L238-L242), [console.go](../../console/rulesmgr/console.go#L526-L533), [promote.go](../../console/rulesmgr/promote.go#L171-L189) (`rulesmgr`: отсутствие `fsync` родительского каталога после `Rename`/`Remove`/`Link`)
  6. [console.go](../../console/rulesmgr/console.go#L462-L464), [console.go](../../console/rulesmgr/console.go#L474) (`rulesmgr`: непроверенный индекс `doc.find(rule.ID) == -1` -> паника `index out of range [-1]`)
  7. [session.go](../../console/localauth/session.go#L136-L143) (`localauth.SameOrigin`: жёсткая привязка схемы к `r.TLS != nil`, ломающая работу за TLS-терминирующим прокси)
  8. [broker.go](../../console/portal/broker.go#L224-L226) (`Broker.Revoke`: оракул существования чужих `ticket_id`/`session_id`)
  9. [store.go](../../console/store/store.go#L114-L120) (`console/store`: отсутствие `_secure_delete=on` и `PRAGMA temp_store=MEMORY` в SQLite)
  10. [history.js](../../console/ui/web/history.js#L94) (`RuleHistory`: нарушение Preact Rules of Hooks — вызов `useFetch` внутри `pages.map(...)`)

### Описание проблемы и первопричина

1. **`endpoints/catalog.go:162-163` (`!d.More()` после закрывающей `}`):**
   - В `encoding/json` метод `d.More()` возвращает `false`, если следующий непробельный байт — `EOF`, `}` или `]`. Поэтому входные данные вида `{"type":"ping"}}` или `{"type":"ping"}]` проходят `d.Token()` (читая `}`), затем `!d.More()` возвращает **`true`**, и невалидный JSON с хвостовыми скобками ошибочно признаётся `Forwardable == true`. Кроме того, не проверяется, что токен на строке 162 — именно `json.Delim('}')`.
2. **`rulehistory/store.go:342-345` (`limit <= 0` panic):**
   - `Store.Find` не валидирует `limit <= 0`. При `limit == 0` SQL `LIMIT 1` возвращает 1 строку, `len(page.Items) > 0` истинно, строка 343 усекает `page.Items[:0]`, а строка 344 обращается к `page.Items[-1].Seq` -> **runtime panic: index out of range [-1]**. При `limit < 0` строка 343 `page.Items[:limit]` немедленно вызывает панику (а при `limit == -2` SQLite `LIMIT -1` выгружает все 20 000 записей).
3. **`alerts/webhook.go:27-30,62` (stale `LastError` и недочитанный `res.Body`):**
   - В `sendLoop` (строки 27–30) при `err == ""` поле `d.webhook.LastError` никогда не очищается, поэтому разовая сетевая ошибка навсегда остаётся в `GET alerts` (`status.webhook.last_error`).
   - В `post` (строка 62) `defer res.Body.Close()` закрывает ответ без вычитывания тела — `net/http` не может вернуть TCP/TLS-соединение в пул keep-alive.
4. **`rulebundle/fetch.go:67-81` (`ReadFile` TOCTOU):**
   - Сначала выполняется `os.Stat(name)` (строка 68), а затем отдельно `os.Open(name)` (строка 75). Между этими двумя вызовами файл может быть подменён на FIFO/named pipe или спецфайл/симлинк.
5. **`rulesmgr` — отсутствие `fsync` директории после атомарной замены:**
   - `stageFile` ([console.go](../../console/rulesmgr/console.go#L545)) вызывает `tmp.Sync()`, но `installConsole` ([console.go](../../console/rulesmgr/console.go#L231-L242)), `replaceAtomic` ([console.go](../../console/rulesmgr/console.go#L526-L533)) и `installProjectFile` ([promote.go](../../console/rulesmgr/promote.go#L171-L189)) не вызывают `dir.Sync()` после `os.Rename`/`os.Remove`/`os.Link` (в отличие от `pack_store.go:116` и `journal/keys.go:95`).
6. **`rulesmgr/console.go:462-464,474` (непроверенный `doc.find(rule.ID)`):**
   - Строка 463: `timed = doc.entries[doc.find(rule.ID)]` (и строка 474: `entry := doc.entries[doc.find(rule.ID)]`) индексируют срез без проверки `>= 0`.
7. **`localauth/session.go:136-143` (`SameOrigin` за TLS-терминирующим прокси):**
   - `SameOrigin` вычисляет ожидаемую схему исключительно из `r.TLS != nil`, не поддерживая явно сконфигурированный доверенный HTTPS-origin за reverse proxy.
8. **`portal/broker.go:224-226` (`Revoke` existence oracle):**
   - В `Broker.Revoke` при переборе `b.grants` чужой существующий `ticket_id`/`session_id` возвращает `403 ErrForbidden`, а несуществующий — `200 OK {Revoked: true}`.
9. **`store/store.go:114-120` (отсутствие `_secure_delete=on` и `temp_store=MEMORY`):**
   - В `console/store.Open` DSN не задаёт `_secure_delete=on` и отсутствует `ConnectHook` с `PRAGMA temp_store=MEMORY` (в отличие от `console/journal/sqlite.go`).
10. **`console/ui/web/history.js:94` (нарушение Preact Rules of Hooks):**
    - Строка 94: `const list = pages.map(before => ({ before, page: useFetch(...) }))` вызывает хук `useFetch` (`useState` + `useEffect`) внутри динамического `.map()` с переменным числом элементов (и не сбрасывает `pages` при смене `rule`).

### Влияние и сценарий воспроизведения

- **Отказы и паники процесса (п. 2, 4, 6):** прямой вызов `rulehistory.Store.Find(ctx, f, 0, 0)` или `Manager.draft` при рассинхроне `Expires`/`console-rules.yaml` вызывает необработанную панику; подмена файла на FIFO в `rulebundle.ReadFile` вешает воркер чтения.
- **Обход проверок и утечка метаданных (п. 1, 8, 9):** невалидные WebSocket-кадры с хвостовыми `}`/`]` пропускаются прокси как `Forwardable`; атакующий с сессией S/M проверяет существование чужих активных `ticket_id`/`session_id` через дифф `403` vs `200`; удалённые данные `console/store` остаются на свободных страницах SQLite и во временных файлах.
- **Эксплуатационные и UI-сбои (п. 3, 5, 7, 10):** ложный вечный `last_error` вебхука и деградация TLS keep-alive; риск потери правок `console-rules.yaml` при сбое питания; `403 Forbidden` на всех мутациях консоли за TLS-прокси; поломка рендеринга и бесконечные запросы в браузере при нажатии «Показать ещё» и смене фильтра на странице `#/rule-history`.

### Метод исправления (по всем 10 поддефектам)

1. **`console/endpoints/catalog.go:162-164`:**
   ```go
   closeTok, err := d.Token()
   if err != nil || closeTok != json.Delim('}') {
   	return false
   }
   _, err = d.Token()
   return errors.Is(err, io.EOF)
   ```
2. **`console/rulehistory/store.go:309-347`:**
   - В начале `Store.Find` нормализовать/валидировать `limit`:
     ```go
     if limit <= 0 {
     	limit = 50
     }
     if limit > 500 {
     	limit = 500
     }
     ```
     (Либо возвращать ошибку при `limit < 0` и дефолт `50` при `limit == 0`, аналогично `journal.pageSize`; дополнительно защитить строку 344: `if len(page.Items) > limit { page.Items = page.Items[:limit]; if limit > 0 { page.Next = page.Items[limit-1].Seq } }`.)
3. **`console/alerts/webhook.go:27-31,62`:**
   - В `sendLoop`:
     ```go
     if err != "" {
     	d.webhook.Failures++
     	d.webhook.LastError = err
     } else {
     	d.webhook.LastError = ""
     }
     ```
   - В `post`:
     ```go
     defer func() {
     	_, _ = io.Copy(io.Discard, io.LimitReader(res.Body, 4096))
     	_ = res.Body.Close()
     }()
     ```
4. **`console/rulebundle/fetch.go:67-81`:**
   - Открывать файл до `Stat` и проверять метаданные открытого дескриптора `f.Stat()` (и при желании на Unix использовать проверку `O_NONBLOCK` / `Lstat` + `os.SameFile` для защиты от подмены симлинком на FIFO):
     ```go
     func ReadFile(name string, limit int64) ([]byte, error) {
     	f, err := os.Open(name)
     	if err != nil {
     		return nil, err
     	}
     	defer f.Close()
     	info, err := f.Stat()
     	if err != nil {
     		return nil, err
     	}
     	if !info.Mode().IsRegular() {
     		return nil, fmt.Errorf("Для %s требуется обычный файл.", name)
     	}
     	return readLimited(f, limit)
     }
     ```
5. **`console/rulesmgr/console.go` и `promote.go`:**
   - Добавить helper `syncDir(dir string) error`:
     ```go
     func syncDir(dir string) error {
     	d, err := os.Open(dir)
     	if err != nil {
     		return err
     	}
     	defer d.Close()
     	return d.Sync()
     }
     ```
   - Вызывать `syncDir(m.ruleDir)` (или `syncDir(dir)`) сразу после `os.Rename`/`os.Remove` в `installConsole` ([console.go](../../console/rulesmgr/console.go#L231-L242)), `replaceAtomic` ([console.go](../../console/rulesmgr/console.go#L526-L533)) и после `os.Link`/`os.Rename` в `installProjectFile` ([promote.go](../../console/rulesmgr/promote.go#L171-L189)).
6. **`console/rulesmgr/console.go:461-480`:**
   ```go
   var timed *yaml.Node
   if version != "" && previous.Action == rule.Action && !snap.Expires[rule.ID].IsZero() {
   	if idx := doc.find(rule.ID); idx >= 0 {
   		timed = doc.entries[idx]
   	}
   }
   if err = doc.put(snap, rule); err != nil {
   	return nil, err
   }
   if timed != nil {
   	idx := doc.find(rule.ID)
   	if idx < 0 {
   		if err := doc.keepAction(rule.ID, rule.Action); err != nil {
   			return nil, err
   		}
   		idx = doc.find(rule.ID)
   	}
   	if idx >= 0 {
   		entry := doc.entries[idx]
   		for _, k := range []string{"action", "expires", "restore_action"} {
   			if i := field(timed, k); i >= 0 {
   				setString(entry, k, timed.Content[i].Value)
   			}
   		}
   	}
   }
   ```
7. **`console/localauth/session.go:130-145`:**
   - **Не** доверять слепо заголовку `X-Forwarded-Proto` от произвольного клиента (иначе атакующий подделает схему). Вместо этого добавить в `SessionPolicy` (или `Sessions`) опциональный доверенный `ExpectedOrigin string` (или `TrustHTTPSProxy bool` для случая, когда сам хост сконфигурирован как работающий за TLS-прокси) и метод `(a *Sessions) sameOrigin(r *http.Request) bool`, проверяющий `origin == a.expectedOrigin` (если задан), иначе fallback на `SameOrigin(r)` с проверкой `r.TLS != nil`. Сохранить экспортируемую функцию `SameOrigin(r)` для обратной совместимости и добавить `SameOriginFor(r *http.Request, expectedOrigin string) bool`.
8. **`console/portal/broker.go:217-230`:**
   - Убрать оракул: для `ModelS` разрешить отзыв **только** собственной `p.SessionID` (если `q.TicketID != ""` или `q.SessionID != p.SessionID` — сразу вернуть `console.ErrForbidden` **ДО** поиска в `b.grants`!).
   - Для `ModelM` при поиске конкретного `TicketID`/`SessionID`: если запись принадлежит другому `Subject`, трактовать её **неотличимо от несуществующей** (не прерывать цикл ошибкой `ErrForbidden` по факту существования чужой записи; либо возвращать единообразный ответ `{Revoked: true}` / `ErrNotFound` без раскрытия чужого субъекта):
     ```go
     if p.Model == console.ModelS {
     	if q.TicketID != "" || q.SessionID != p.SessionID {
     		return console.SessionClosed{}, console.ErrForbidden
     	}
     }
     // Внутри b.mu.Lock(): фильтровать исключительно по g.principal.Subject == p.Subject
     // (и для ModelS — g.sessionID == p.SessionID), не возвращая ErrForbidden при совпадении
     // чужого ID!
     for id, g := range b.grants {
     	if g.principal.Subject != p.Subject {
     		continue
     	}
     	if p.Model == console.ModelS && g.sessionID != p.SessionID {
     		continue
     	}
     	if q.AllForSubject || q.TicketID == id || (q.SessionID != "" && q.SessionID == g.sessionID) {
     		delete(b.byHash, g.hash)
     		delete(b.sessions, g.sessionHash)
     		delete(b.grants, id)
     	}
     }
     return console.SessionClosed{Meta: b.meta(), Revoked: true}, nil
     ```
     *(Проверяем контракт [session-s.md](../console/session-s.md) и [broker_test.go](../../console/portal/broker_test.go): для `ModelS`, пытающегося отозвать чужой `SessionID` или любой `TicketID`, сразу вернётся `ErrForbidden` независимо от существования ID; для `ModelM` с тем же субъектом поведение не меняется; для `ModelM` другого субъекта чужой ID не раскрывается.)*
9. **`console/store/store.go:112-145`:**
   - Зарегистрировать выделенный SQLite-драйвер `llm_guard_state_sqlite3` с `ConnectHook` (`PRAGMA temp_store=MEMORY; PRAGMA secure_delete=ON;`), аналогично [console/journal/sqlite.go](../../console/journal/sqlite.go#L8-L16).
   - Добавить `q.Set("_secure_delete", "on")` в DSN для `s.db` на строке 118 (и использовать `stateDriver` для обоих `sql.Open`).
10. **`console/ui/web/history.js:88-115`:**
    - Переписать загрузку страниц в `RuleHistory` без вызова хуков в `.map()`, используя единый стабильный `useState` + `useEffect` (с `AbortController` и сбросом списка при смене `rule`):
      ```js
      export function RuleHistory({ query, control }) {
        const rule = query.get('rule') || ''
        const [filter, setFilter] = useState(rule)
        const [items, setItems] = useState([])
        const [next, setNext] = useState(0)
        const [since, setSince] = useState(null)
        const [loading, setLoading] = useState(true)
        const [error, setError] = useState(null)
        const [cursor, setCursor] = useState(0)
        const active = useFetch(api('rules'))
        const ids = new Set((active.data || []).filter(r => r.active).map(r => r.id))

        useEffect(() => {
          setFilter(rule)
          setItems([])
          setNext(0)
          setSince(null)
          setError(null)
          setCursor(0)
        }, [rule])

        useEffect(() => {
          const ctl = new AbortController()
          setLoading(true)
          const url = api(`rule-history?limit=50${rule ? '&rule=' + encodeURIComponent(rule) : ''}${cursor ? '&before=' + cursor : ''}`)
          getJSON(url, ctl.signal).then(
            data => {
              if (ctl.signal.aborted) return
              setItems(prev => (cursor ? [...prev, ...(data.items || [])] : (data.items || [])))
              setNext(data.next || 0)
              if (!cursor && data.since) setSince(data.since)
              setError(null)
              setLoading(false)
            },
            err => {
              if (ctl.signal.aborted) return
              setError(err.message)
              setLoading(false)
            },
          )
          return () => ctl.abort()
        }, [rule, cursor])
        // ... рендер кнопки «Показать ещё»: onClick=${() => setCursor(next)}
      }
      ```
      *(Импортировать `useEffect` из `./vendor/preact-htm.js` и `getJSON` из `./lib.js`.)*

### Граничные случаи и совместимость

- **Поддефект 1 (`Forwardable`):** все валидные одиночные JSON-объекты с конечными пробелами (`{"type":"ping"} \n`) возвращают `io.EOF` на втором `d.Token()` — 100% обратная совместимость.
- **Поддефект 4 (`ReadFile` на Linux с FIFO):** `os.Open` на FIFO без `O_NONBLOCK` заблокируется до появления писателя; для полной защиты на Unix можно дополнительно проверить `os.Lstat` (или открыть с `syscall.O_NONBLOCK`), затем `f.Stat()` на открытом дескрипторе — комбинация `Lstat` + `Open(O_NONBLOCK)` + `f.Stat().IsRegular()` полностью исключает и блокировку на FIFO, и TOCTOU.
- **Поддефект 5 (`syncDir` на read-only / виртуальных ФС):** на некоторых ФС `dir.Sync()` возвращает `EINVAL` — логировать предупреждение только для `EINVAL`/`EROFS` не скрывая реальных I/O ошибок (или следовать единому подходу с [pack_store.go](../../console/rulesmgr/pack_store.go#L116-L118)).
- **Поддефект 8 (`Broker.Revoke`):** проверить существующий тест [broker_test.go](../../console/portal/broker_test.go) — если тест проверяет `ErrForbidden` при попытке `ModelS` отозвать чужую сессию, он по-прежнему будет получать `ErrForbidden` (но теперь без утечки факта существования ID); если тест проверяет `ModelM` другого субъекта на чужом `TicketID`, согласовать ожидание в тесте и [session-s.md](../console/session-s.md).
- **Поддефект 10 (`history.js`):** проверить в браузерных тестах ([browser-tests.md](../console/browser-tests.md)), что переход на `#/rule-history?rule=foo`, нажатие «Показать ещё» несколько раз и возврат на `#/rule-history` не вызывают ошибок в консоли браузера и корректно сбрасывают пагинацию.

### Критерии приёмки и тест-план

- **Критерии приёмки:**
  1. `WebSocket.Forwardable` возвращает `false` для `{"type":"ping"}}`, `{"type":"ping"}]`, `{"type":"ping"}{}`.
  2. `rulehistory.Store.Find` при `limit == 0` и `limit == -5` не паникует.
  3. `alerts.Detector`: после восстановления вебхука `Snapshot().Webhook.LastError == ""`, TCP-соединение переиспользуется (keep-alive).
  4. `rulebundle.ReadFile` проверяет `f.Stat().Mode().IsRegular()` на открытом дескрипторе.
  5. `rulesmgr`: `installConsole`, `replaceAtomic`, `installProjectFile` выполняют `dir.Sync()`; `Manager.draft` не паникует, если `doc.find(rule.ID) == -1`.
  6. `localauth.SameOriginFor` принимает `https://` при явно сконфигурированном доверенном origin и по-прежнему отклоняет чужие origins.
  7. `portal.Broker.Revoke` возвращает одинаковый результат для существующего чужого ID и несуществующего ID (нет existence oracle).
  8. `console/store`: `PRAGMA secure_delete` == 1 и `PRAGMA temp_store` == 2 на соединении `s.db`.
  9. `console/ui/web/history.js`: количество вызовов хуков в `RuleHistory` константно на каждом рендере (при загрузке 1, 2, 3+ страниц и смене фильтра `rule`).
- **Тест-план:**
  - `TestWebSocketForwardableRejectsTrailingBraces` (`console/endpoints/catalog_test.go`).
  - `TestRuleHistoryFindNonPositiveLimitNoPanic` (`console/rulehistory/store_test.go`).
  - `TestWebhookClearsLastErrorAndReusesConnection` (`console/alerts/webhook_test.go`).
  - `TestReadFileRejectsNonRegularOnFD` (`console/rulebundle/bundle_test.go`).
  - `TestDraftMissingTimedConsoleEntryNoPanic` (`console/rulesmgr/console_test.go`).
  - `TestSameOriginForConfiguredOrigin` (`console/localauth/session_test.go`).
  - `TestBrokerRevokeNoExistenceOracle` (`console/portal/broker_test.go`).
  - `TestStorePragmasSecureDeleteAndTempStoreMemory` (`console/store/security_test.go`).
  - Браузерный тест пагинации и смены фильтра на странице `#/rule-history` (`console/ui/web` / `playwright`).
