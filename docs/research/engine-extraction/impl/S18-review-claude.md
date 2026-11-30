# S18: рецензия шифрования оригиналов в журнале (Claude)

Дата: 2026-11-30. Объект: `a129b90` (ветка `andreeyka/s18-journal-encryption`), влитый в интеграционную ветку `e0c052e`. Код не менялся. Проба лежит во внешнем overlay `/home/user/llmguard-research/s18-review-claude/` (`disk_test.go`, `overlay.json`), лог `disk.log`.

```sh
GOCACHE=/home/user/llmguard-research/gocache-shared
cd console && go test -p 1 ./journal ./inspector -count=1                      # ok, ok (24.7 s)
go test -p 1 -overlay …/s18-review-claude/overlay.json ./journal -run TestS18ReviewDisk -v   # PASS
go test -p 1 ./journal -run '^$' -bench 'Benchmark(Encrypt|Put|DurablePut)128KiB' -benchmem -count=1
go test -p 1 ./internal/guard -run TestJournalSafeCapture                       # ok (из корня)
cd plugins/cliproxy && go test -p 1 ./internal/journal                           # ok
```

Проба `TestS18ReviewDisk`:
1. Записывает запись с канарейкой во всех местах: URL-путь, четыре тела, `Original` и `Path` находки, YAML правила с примером.
2. Ищет канарейку (и её base64) по байтам всех файлов каталога журнала — до закрытия, при живом WAL, и после.
3. Подменяет шифротекст между видами и удаляет ключ.

```
DISK open (WAL live)              files_with_canary=[]
READ reveal: original_hit="canary.person@corp-example.com" body_has=true err=<nil>
READ metadata-only: original_hit="" path="" body="" err=<nil>
READ rule_version metadata-only: "" err=journal reveal permission required
DISK closed                       files_with_canary=[]
TAMPER swap kinds: update_err=<nil> read_err=journal encrypted data authentication failed
KEY missing at open: err=journal encryption key unavailable
LAYOUT journal dir: [journal.db keys]
```

## Вердикт

**Блокеров нет.** Шифрование сделано правильно:
- всё, что несёт оригиналы, лежит в `secrets`/`versions` под AES-256-GCM;
- на диске канарейки нет ни в БД, ни в WAL;
- подмена ловится;
- без reveal данных не получить;
- schema 2 не открывается без явной очистки.

Одно важное замечание по умолчаниям: ключ лежит **внутри** каталога журнала (I1). Ещё одно — API расшифровывает по умолчанию (I2).

## Находки

| ID | Важность | file:line | Суть | Предложение |
|---|---|---|---|---|
| I1 | важно | `cmd/llm-guard/main.go:62`; `plugins/cliproxy/internal/journal/journal.go:47`; `console/journal/store.go:95`; `docs/console/journal.md:51-60` | Оба хоста хранят ключи в `journal.dir/keys/` (см. `LAYOUT`), а настройки для другого каталога нет. Документ требует «отделять доступ к каталогу ключей от доступа к копиям БД», но по умолчанию резервная копия или снапшот каталога журнала, `rsync` или копирование `.llm-guard-journal` уносят БД вместе с ключом. Шифрование тогда защищает только от копии отдельного файла `journal.db` | Добавить `journal.key_dir` (проверка 0700, обязательно вне `journal.dir`, по умолчанию, например, рядом с `ca_dir`); либо по умолчанию выводить ключ эпохи из ключа в окружении через HKDF с отдельной меткой, чтобы ключа не было на диске. Тест: Open отказывает, если `key_dir` внутри `dir` |
| I2 | важно (дизайн API) | `console/journal/crypto.go:32-40` (`disclose` по умолчанию `true`); `inspector/examples.go:49`, `replay.go:125`, `service_journal.go:325`, `catalog.go:45,106` | Store расшифровывает, **если вызывающий не запретил** (`WithoutOriginals`). Все нынешние вызовы проверены: маршруты `rule_version`, `hit_snippet`, `backtest` требуют `ScopeReveal` в таблице маршрутов (`console/transport.go:111,120,134`), а `Flow`, `Hits`, аналитика и `Rules` без reveal передают `WithoutOriginals`. Но любой новый путь (экспорт, новая аналитика), который забудет этот вызов, вернёт открытые данные без ошибки | Инвертировать: расшифровка только с явной меткой `WithOriginals(ctx, principal)`, которую ставит единственная функция после проверки `ScopeReveal`; без метки — метаданные. Тест-сторож: каждый метод Reader без метки не возвращает `Original`/`Text` |
| M1 | мелочь | `console/journal/crypto.go:56-66` | Случайный 96-битный nonce на каждую ячейку: на запись это 6 ячеек + 2 на каждую находку (до 512), то есть до ~1000 запечатываний. Рекомендованный предел — 2³² на ключ, в документе он не назван. При долгой жизни одной эпохи и большом трафике запас сокращается (порядка 4 млн записей с полными находками) | Подключ на запись `HKDF(key, record_id)`: nonce-бюджет уходит в каждую запись, а AAD остаётся прежним. Либо записать предел и рекомендацию ротации эпохи |
| M2 | мелочь | `console/journal/crypto.go:140-223` (`Rewrap`) | Ячейка, которая не расшифровывается, пропускается, а курсор идёт дальше. Ошибка видна только в `Writer.Close` (так в документе). До закрытия процесса оператор её не видит, хотя `EpochReferences` старой эпохи не станет нулём | Сообщать ошибки обслуживания сразу (журнал или статус консоли), как `OnMaintenanceError` в S10 |
| M3 | мелочь | `docs/console/journal.md:90-100` | Очистка schema 2 честно описана (secure_delete, выход из WAL, VACUUM; снапшоты и физические остатки не обещаются). Сообщение `Open` называет команду (`store.go:144`). Смешанного чтения нет | — |

## Ответы по пунктам задания

| # | Пункт | Ответ |
|---|---|---|
| 1 | Что зашифровано, поиск по диску | URL-путь, четыре тела, `Original` и `Path` каждой находки, YAML версий правил — в `secrets`/`versions` (`store.go:211-272`). Snippets не хранятся, а строятся из расшифрованного. Значения в `verdicts` и аналитике — HMAC-отпечатки с солью. В открытом виде остаются метаданные: ID, статус, правила, замены-маркеры, спаны, размеры, время. Канарейки нет ни в одном файле каталога, ни при живом WAL, ни после закрытия (`disk.log`). Временные файлы SQLite вне каталога (temp_store) не сканировал |
| 2 | AEAD | AES-256-GCM, случайный nonce (M1). AAD = `["llm-guard/journal", schema, owner, kind, epoch]` (`crypto.go:52-55`); подмена ячейки между видами даёт `ErrCorrupt` (проба). Ключ журнала — отдельный случайный файл на эпоху, не связанный с ключами истории, индексов и маркеров; провайдер отвергает файл с правами шире 0600. Эпохи: `Current` и `Lookup`, `Rewrap` пачками по 128 в транзакции, `EpochReferences` учитывает и YAML. Без ключа существующей эпохи `Open` отказывает (проба) |
| 3 | Права до расшифровки | `authorize` проверяет scope маршрута до чтения (`inspector/service.go:63-75`). Без reveal в Store уходит `WithoutOriginals`, и расшифровка не вызывается вовсе. Маршруты, которым нужны оригиналы (rule_version, snippet, backtest/replay), требуют `ScopeReveal`. Аналитика без reveal не даёт примеров и путей. Риск на будущее — I2 |
| 4 | Переход 2→3 | `Open` на schema 2 отказывает с командой в тексте ошибки; `clear-legacy --confirm-delete-plaintext` работает только на schema 2, под эксклюзивной блокировкой, с secure_delete и VACUUM. Тихого смешения нет (M3) |
| 5 | audit_required и скорость | Синхронный `RecordDurable` шифрует до commit; при недоступном ключе нет commit (тест автора `TestAuditRejectsUnavailableKeyAndExpiryNeedsNoKey`). Мой замер, 1 прогон, 4 vCPU: `Encrypt128KiB` 99.6 µs (1.3 GB/s); `Put128KiB` 0.84 мс; `DurablePut128KiB` 0.90 мс/op, 418 KB/op, 180 allocs. Шифрование — около 12 % записи, основное время уходит на SQLite. Цифры автора 4.6–5.2 мс для durable получены, вероятно, с fsync под нагрузкой; у меня на tmpfs-подобном каталоге быстрее |
| 6 | Прокси и плагин | Оба открывают журнал с `FileKeys` и `key_epoch` (`main.go:62`, `plugins/cliproxy/internal/journal/journal.go:47`). Хостовые тесты (`TestJournalSafeCapture`, тесты журнала плагина) проходят; по словам автора, они проверяют канарейку в DB/WAL через настоящие пути. Я их не перепроверял, но мой прямой тест Store даёт тот же результат |
