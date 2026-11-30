# S18 — шифрование оригиналов журнала

Ветка: `andreeyka/s18-journal-encryption`, база интеграционной ветки `d4fa48e`.
Интеграционная ветка влита в рабочую копию S10 fast-forward; создана новая ветка.
Работа выполнена без субагентов.

## Что сделано

- `console/journal`, schema 3: AES-256-GCM с уникальным nonce на поле; AAD
  связывает домен, schema, ID обмена/версии, вид поля/ID находки и эпоху.
- В SQLite не попадают plaintext Original, Path находки, HTTP-path, четыре тела.
  YAML-версии также зашифрованы: в примерах могут быть реальные значения.
  Snippets строятся из зашифрованных источников, отдельного plaintext-кэша нет.
- Метаданные отделены от `secrets`, аналитика продолжает считать HMAC fingerprints
  без расшифровки оригиналов. Значения и пути аналитики расшифровываются только
  в reveal-ветке. ID, размеры, время, spans, статусы, маркеры остаются открытыми.
- Интерфейс `KeyProvider` с Current/Lookup и независимый файловый источник.
  Оба хоста выбирают эпоху через `journal.key_epoch`, default `1`; случайные
  ключи `journal.dir/keys/journal-<epoch>.key` не связаны с историей, её индексами,
  marker HMAC и fingerprint salt. Создание атомарное, с fsync файла/каталога.
- Put пишет текущей эпохой в одной транзакции. Writer выполняет фоновый Rewrap
  ограниченными пачками и TTL-prune. При испорченном ciphertext здоровые ячейки
  продолжают ротироваться; cursor продвигается, ошибка не перезаписывает данные.
- `EpochReferences` включает поля и YAML-версии; ключ можно удалить после
  переключения всех писателей и нулевого числа ссылок. Привязка ID ключа к его
  материалу неизменна — обязанность провайдера. Сам FileKeys не заменяет файлы.
- Консоль передаёт WithoutOriginals до чтения без reveal: ни один ключ не
  запрашивается для Flow/Hits. Ошибки отсутствующего ключа и аутентификации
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
с read сохранены. Прямой Store — доверенный внутренний API; право пользователя
проверяет сервис консоли, поэтому raw Store нельзя отдавать стороннему коду.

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
