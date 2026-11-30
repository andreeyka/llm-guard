# План исправлений аудита: консоль, хранилища, криптография, UI

План охватывает `console/` и проверяет находки из [03-console-storage-ui.md](../03-console-storage-ui.md). Аудит проведён на ревизии `55c3157` (v0.1.0), план основан на `9c44083`. Каждую находку и каждый её под-дефект сверили с кодом. В плане записаны принятые решения; это не пересказ аудита.

Обозначения: `S` — до 1,5 ч, `M` — 1,5–3 ч, `L` — 3–4 ч работы исполнителя.

## §1 Сводка

### Вердикты

| ID | вердикт | приоритет | поток | суть |
|---|---|---|---|---|
| `SEC-CON-01` | CONFIRMED | P1 | CO-1 | `value_salt` лежит в `meta` журнала, поэтому отпечатки PII с малой энтропией перебираются по одному `journal.db`. Ключ выносим в `key_dir`, схема 5 с автомиграцией |
| `PERF-CON-02` | CONFIRMED | P1 | CO-2 | Одно соединение на чтение и запись, `Lookup` с диска на каждую строку, рваные чтения дают ложный `ErrCorrupt`, отложенная транзакция в `Rewrap` |
| `DOS-CON-03` | CONFIRMED | P1 | CO-3 | `MarshalIndent` и квадратичный `append` в `parts()` на глубоком JSON. Делаем компактный вывод, накопитель и бюджет вывода |
| `REL-CON-04` | CONFIRMED | P1 | CO-1 | `journal-maintain --action=epochs` вызывает `Open`, а тот мигрирует, создаёт ключ и удаляет записи старше `--ttl=30d` |
| `SEC-CON-05` | PARTIAL | P2 | CO-5 | Подтверждены флуд лога и невыполненное обещание контракта. Подбор ключа на 256 бит не угроза. Ограничиваем частоту неудачных входов по IP |
| `SEC-CON-06` | PARTIAL | P2 | CO-5 | Выход из сессии не отзывает cookie, `SessionPolicy` — мёртвая настройка. Коллизия в пределах секунды не баг. Вводим поколение сессий процесса |
| `SEC-CON-07` | PARTIAL | P3 | CO-6 | Фильтр IP для вебхука не нужен: URL задаёт оператор. Для вебхука `http` разрешаем только на loopback. Сборки правил ходят по редиректам в частные сети: даём им egress-контроль с явным `private_network` |
| `SEC-CON-08` | CONFIRMED | P2 | CO-4 | `Validate`/`Draft`/`Examples`/`Save` раскрывают исключения без scope reveal, `shortHash` раскрывает значение. Аудит упустил `Save` и компиляцию примеров |
| `SEC-CON-09` | PARTIAL | P2 | CO-7 | Подтверждены симлинк, права и PRAGMA, а также та же ошибка `Chmod` по симлинку в `journal.Open`. Шифрование `rulehistory` не нужно |
| `REL-CON-10` | CONFIRMED | P2 | CO-2 | `Rewrap` резервирует 256 nonce до выборки, бесконечно крутится на нечитаемой ячейке и сбрасывает ошибку обслуживания на пустом тике |
| `SEC-CON-11` | PARTIAL | P3 | CO-8 | Бюджета шифрований у `console/store` нет, это подтверждено. Утверждение «rewrap на каждый Publish» неверно. `metadataKey` — не баг |
| `LOW-CON-12` | PARTIAL | P3 | CO-2 | Берём только переход `Rewrap` на `[]byte` и оговорку в документации. Остальное зануление в Go бессмысленно |
| `LOW-CON-13` | PARTIAL | P3 | CO-4, CO-5 | `Content-Type` — эшелонированная защита, CSRF уже закрыт. HSTS выставлять только на TLS. Ввести общий валидатор origin |
| `LOW-CON-14` | PARTIAL | P3 | CO-4 | Подтверждены нестрогий YAML и порядок проверки размера, причём нестрогость опаснее, чем пишет аудит. TOCTOU в `Delete` — не баг. `RuleVersion` — усиление |
| `LOW-CON-15` | CONFIRMED | P3 | CO-4 | Лишний `Manager.mu` в `Draft`, двойная компиляция и расхождение ревизий, пересборка `operations()` |
| `LOW-CON-16` | PARTIAL | P3 | CO-6, CO-7, CO-9, §2 | Из 10 под-дефектов: 2 CONFIRMED, 5 PARTIAL, 3 NOT-A-BUG. Пункт 1 (`endpoints`) — требование в §2 |

Итог по ID: CONFIRMED — 7, PARTIAL — 9, NOT-A-BUG — 0, DUPLICATE — 0. На уровне под-дефектов NOT-A-BUG — 13; они перечислены в §3.

### Потоки

| поток | ID | модуль(и) | владение файлами | зависит от | размер | тяжёлые тесты | риск фильтра |
|---|---|---|---|---|---|---|---|
| CO-1 | SEC-CON-01, REL-CON-04 | console (+ тесты в console/inspector) | `console/journal/{analytics,keys,store,crypto}.go` (Open, migrate, ключи), новый `console/journal/inspect.go`, `console/cmd/journal-maintain/`, `docs/console/journal.md`, раздел MIGRATION | — | L | нет (`-race` journal) | нет |
| CO-2 | PERF-CON-02, REL-CON-10, LOW-CON-12 | console | `console/journal/{store,analytics,crypto,keys,writer}.go`, `docs/console/journal.md` | CO-1 | L | нет (`-race` journal) | нет |
| CO-3 | DOS-CON-03 | console | `console/inspector/messages.go`, `messages_test.go` | — | S | нет | нет |
| CO-4 | SEC-CON-08, LOW-CON-14, LOW-CON-15, LOW-CON-13 п.1 | console | `console/inspector/{service_rules,editor,catalog,service_transport,service}.go`, `console/rulesmgr/{console,manager,exceptions}.go`, новый `console/journal/disclose.go`, `docs/console/contract.md` (правила) | — | L | нет (`-race` rulesmgr) | нет |
| CO-5 | SEC-CON-05, SEC-CON-06, LOW-CON-13 п.2–4 | console + корень + plugins | `console/localauth/`, `console/portal/{http,broker,listener}.go`, `console/identity.go`, `console/errors.go`, `console/inspector/auth.go`, `cmd/llm-guard/console.go`, `test/browser/fixture/main.go`, `console/portal/testdata/browser.go`, `plugins/cliproxy/internal/guard/portal.go` (только `safeProbeOrigin`), `docs/console/contract.md` (сессии) | — | L | нет | нет |
| CO-6 | SEC-CON-07, LOW-CON-16 п.3, п.4 | console | новый `console/egress/`, `console/rulebundle/fetch.go`, `console/alerts/{config,webhook,alerts}.go`, `console/observability.go` (поля вебхука), `console/ui/web/alerts.js`, `docs/configuration.md` (вебхук, источники) | — | M | нет | низкий |
| CO-7 | SEC-CON-09, LOW-CON-16 п.2, п.9 | console | новый `console/internal/sqlitefile/`, `console/rulehistory/store.go`, `console/store/store.go` (DSN), `console/journal/{store,sqlite,reset}.go` (открытие файла) | CO-2, CO-8 | M | нет | нет |
| CO-8 | SEC-CON-11 | console | `console/store/{schema,codec,store,maintenance}.go`, `docs/console/state.md` | — | M | нет (`-race` store) | нет |
| CO-9 | LOW-CON-16 п.5, п.10 | console | `console/rulesmgr/{console,promote,pack_store}.go` (только атомарная запись), `console/ui/web/history.js`, `console/ui/browser.mjs` | CO-4 | S | нет | нет |

### Порядок

- **Волна 1 (P1), параллельно:** CO-1, CO-3. Можно сразу запускать и независимые от журнала P2: CO-4, CO-5, CO-6, CO-8. Ни один из них не трогает `console/journal`. Исключение — CO-4, который добавляет новый файл `journal/disclose.go`.
- **Волна 2:** CO-2 после слияния CO-1.
- **Волна 3:** CO-7 после CO-2 и CO-8; CO-9 после CO-4.
- **Параллельность:** до 6 потоков одновременно (CO-1, CO-3, CO-4, CO-5, CO-6, CO-8). Машина слабая, поэтому реально 2–3; приоритет у CO-1 и CO-3.
- **Общие файлы с другими планами:**
  - `MIGRATION.md` правят все планы. Каждый поток добавляет свой подраздел в конец раздела `## Исправления аудита v0.1.0` с заголовком `### <ID потока>: …`. Конфликты при слиянии тривиальны: только порядок подразделов.
  - `docs/console/contract.md` правят CO-4 (раздел правил и scope) и CO-5 (раздел сессий и входа): разные разделы.

## §2 Межмодульные изменения

### Публичный API и вызывающие

- **CO-1, `journal.KeyProvider`.** В интерфейс добавляется метод `FingerprintKey(ctx) ([]byte, error)`. Это ломающее изменение для собственных провайдеров.
  - Вне пакета интерфейс реализуют только тесты: `console/journal/crypto_test.go` (`testKeys`) и `console/inspector/journal_encryption_test.go` (`revealKeys`). Обе правит CO-1.
  - **Сигнатура `journal.Open` не меняется.** Аудит предлагал добавить параметр, но это не нужно: ключ отпечатков поставляет тот же провайдер.
  - Поэтому вызывающих в `cmd/llm-guard/journal.go` и `plugins/cliproxy/internal/journal/journal.go` менять не нужно, они передают `journal.FileKeys`.
  - Тесты в `internal/guard/*`, `test/acceptance`, `test/browser/fixture` и `console/portal/testdata` вызывают `Open` без провайдера и не меняются.
- **CO-1, новая функция `journal.Inspect`.** Это аддитивное изменение, используется только `journal-maintain`.
  - Ломающее изменение: `Open` больше не вызывает `Prune`. Хранение по TTL выполняет только `Writer` (первый тик не позже `min(1m, ttl)`). Это касается только встраивающих хостов; оба штатных хоста используют `Writer`.
- **CO-1, CLI `journal-maintain`.** Флаг `--ttl` удалён. `epochs` больше не требует `--key-dir`. `rewrap` отказывает, если ключа целевой эпохи нет.
- **CO-5.** Меняются `localauth.New(key, now)` и `inspector.RequireKey(h, key, now)`. Тип `console.SessionPolicy` и `DefaultLocalSessionTTL` удаляются. Вызывающие и кто их правит:
  - `cmd/llm-guard/console.go:125` и `test/browser/fixture/main.go:161` в корневом модуле — правит CO-5;
  - `console/portal/{http.go,testdata/browser.go}` — правит CO-5.
- **CO-5, валидатор origin.** Новая функция `console.ValidBrowserOrigin`. Плагин (`plugins/cliproxy/internal/guard/portal.go`, функция `safeProbeOrigin`) переводится на неё в CO-5. Это одна функция, правка мелкая.
- **CO-5, ограничение частоты.** Новые `console.ErrRateLimited` и `CodeRateLimited` → HTTP 429. Изменение аддитивное.
- **CO-6, новый пакет `console/egress`.** Функции `Public(netip.Addr) bool` и `Control(...)` для `net.Dialer.Control`. В `rulebundle.Source` добавляется поле `PrivateNetwork` (YAML `private_network`).
  - Вызывающих `rulebundle.Source` (`rulesmgr`, `cmd/llm-guard/bundle.go`, `internal/config/rule_sources.go`, `plugins/cliproxy/internal/guard/config.go`) менять не нужно, если они декодируют YAML в тип `Source`. Исполнитель CO-6 проверяет это.
  - В `internal/config` и плагине `private_network` нужно принять в схеме конфигурации, если там строгий decode. Это одна строка, её делает CO-6.
- **CO-7.** Сигнатуры не меняются. Меняется поведение `rulehistory.Open`, `store.Open` и `journal.Open`:
  - каталог, доступный на запись группе или всем, отклоняется;
  - симлинк отклоняется;
  - файл с правами шире 0600 отклоняется.

  Это затрагивает `cmd/llm-guard/main.go:63`, `plugins/cliproxy/internal/guard/engine.go:157`, `plugins/cliproxy/internal/history/history.go` и журналы обоих хостов. Код вызывающих не меняется, меняется документация (`docs/configuration.md`, `docs/plugins/cliproxy.md`).
- **CO-8.** `console/store` получает схему 3 (`state_epoch_usage`) с автомиграцией из 2. Вызывающие не меняются. Появляется новая ошибка `store.ErrRotationRequired`, которую хосты (`cmd/llm-guard/history.go`, `plugins/cliproxy/internal/history`) видят как ошибку `Publish`.

### Требования плагина к журналу (план 04, `docs/audit/plan/04-plugin.md`) и как CO-1 их выполняет

1. **`FileKeys{Dir, Epoch}` остаётся самодостаточным.** `fingerprint.key` создаётся в том же `Dir` (у плагина по умолчанию `data_dir/keys/journal`), отдельного параметра нет. Вызов в `plugins/cliproxy/internal/journal/journal.go:54` не меняется. Если CO-1 всё же придётся его тронуть, правит сам CO-1. Требование PL-4 о `0700` на `data_dir/keys` совместимо с `checkKeyDirectory`.
2. **Миграция 4→5 выполняется внутри `Open`.** Её стоимость:
   - запись одного 32-байтового файла с `fsync` файла и каталога;
   - одна короткая транзакция в `meta`;
   - `wal_checkpoint(TRUNCATE)`.

   Время не зависит от объёма журнала (`VACUUM` по умолчанию не делается, см. §3), поэтому укладывается в `limits.drain_timeout` на RPC-потоке CPA. Если тест `TestFingerprintKeyNotInDatabaseFiles` потребует `VACUUM`, его нельзя выполнять в `Open`. Тогда CO-1 выносит `VACUUM` в `journal-maintain --action=compact`, а MIGRATION советует запустить его один раз.
3. **Ошибки `Open` остаются обычными `error`.** Это обёртки над `ErrKeyUnavailable` и `fmt.Errorf`, без паник и `os.Exit`.

### Требования к другим подсистемам

1. **Владелец `console/endpoints`, LOW-CON-16 п.1, `catalog.go:162-163`.**
   - Сейчас `Forwardable` принимает кадр `{"type":"response.interrupt"}}` и `…}]`, потому что `json.Decoder.More()` возвращает false перед `}` и `]`.
   - Требование: после закрывающей `}` объекта следующий `d.Token()` должен вернуть `io.EOF`, иначе кадр не `Forwardable`.
   - Регрессия: добавить строки `{"type":"response.interrupt"}}` и `{"type":"response.interrupt"}]` со значением `false` в таблицу `TestWebSocketForwardable` (`console/endpoints/catalog_test.go`).
   - Это не дубликат `SEC-PROXY-01`, который касается `match.go`.
2. **Владелец `console/endpoints`, необязательно.** Нужен поиск формата по ID эндпоинта, чтобы `inspector.ParseConversation` выбирал разбор по формату из реестра, а не угадывал по ключам тела. Для CO-3 не требуется.
3. **Прокси-план (`internal/access`), после слияния CO-6.** `internal/access.Public` и `DialControl` (`internal/access/proxy.go:58-113`) перевести на `console/egress`, чтобы классификация IP была одна. CO-6 не трогает `internal/access`, чтобы не конфликтовать с потоками `SEC-PROXY-*`.
4. **План движка, необязательно.** Флаг `engine.PolicySpec.IgnoreExceptions` дал бы самый чистый вариант для SEC-CON-08 (правило B). CO-4 обходится без него и делает фильтрацию в `rulesmgr`; см. §5, вопрос 3.

### Ломающие изменения (сводно, все — в MIGRATION.md)

- **CO-1.**
  - Журнал schema 4 при первом открытии мигрирует в schema 5. Соль переносится в `key_dir/fingerprint.key`, и этот файл нужно включить в резервные копии ключей.
  - Бинарник v0.1.0 откажется открыть schema 5; так уже устроена проверка версии.
  - `Open` не выполняет `Prune`.
  - Изменился CLI `journal-maintain` (см. выше).
- **CO-5.**
  - Выход из сессии завершает все cookie-сессии процесса.
  - После перезапуска нужно входить заново.
  - Удалены `SessionPolicy` и `DefaultLocalSessionTTL`.
  - Срок жизни cookie — 7 дней.
- **CO-6.**
  - `alerts.webhook.url` с `http://` разрешён только для литерального loopback-IP.
  - Источники сборок правил по умолчанию не соединяются с непубличными адресами; для них нужен `private_network: true`.
- **CO-7.** Хранилища отказываются открываться при широких правах или симлинке.
- **CO-8.** `console/store` schema 3 и `ErrRotationRequired` после исчерпания бюджета эпохи.

## §3 Отклонённые и частичные находки

| ID / пункт | вердикт | обоснование |
|---|---|---|
| SEC-CON-01, увеличение отпечатка до 128 бит | не делаем | Длина отпечатка не влияет на перебор при известном ключе, а для подсчёта различных значений в окне TTL 64 бит хватает. Изменение потребовало бы `journal/v2` и правки `service_obs.go:202`. |
| SEC-CON-01, `VACUUM` после миграции | только если тест покажет | `_secure_delete=on` уже включён (`journal/store.go:85`), удалённая строка затирается в странице. Нужен `wal_checkpoint(TRUNCATE)`. Тест `TestFingerprintKeyNotInDatabaseFiles` проверяет отсутствие байтов соли в файлах; `VACUUM` добавить, только если тест падает без него. |
| SEC-CON-01, имя `journal-fingerprint.key` | заменено | Имя совпало бы с файлом эпохи `fingerprint`: `epochPattern` в `keys.go:14` допускает это слово. Берём `fingerprint.key`. |
| REL-CON-04, `OpenOptions{SkipPrune, NoCreateKeys}` | заменено | Проще убрать `Prune` из `Open` совсем, потому что `Writer` всё равно чистит по тику. Существование ключа для `rewrap` проверяем в CLI через `FileKeys.Lookup` до `Open`. Новый публичный тип опций не нужен. |
| REL-CON-04, критерий «каталог 0500» | не принят | `mode=ro` для WAL-базы без права на `-shm` не гарантирован. CLI работает на остановленном журнале владельца. Критерий: не меняется содержимое `journal.db` и не создаются файлы ключей. |
| REL-CON-10, экспоненциальный backoff | не делаем | Когда нечитаемая ячейка перестаёт расходовать бюджет, повтор раз в минуту стоит одной выборки и `Lookup`. Ошибка обслуживания должна оставаться видимой, а не реже проверяться. |
| PERF-CON-02, JOIN через `json_array` | заменено | `hitKind` использует `json.Marshal` с HTML-экранированием, а SQLite `json_array` — без него, поэтому для ID с `<>&` строки не совпадут. Ключ ячейки уже входит в AAD, его нельзя менять. Делаем точечный поиск по первичному ключу `secrets(owner,kind)` с `hitKind` из Go внутри той же read-транзакции. |
| SEC-CON-05 п.1, подбор ключа | NOT-A-BUG | Ключ прокси — не меньше 32 случайных байт (`internal/access/key.go:14,28-33`), ключ плагина — не короче 32 байт (`guard/portal.go:289`). Ограничитель нужен против флуда лога и для соответствия `contract.md:238-239`. |
| SEC-CON-05 п.3, `Broker.Exchange` O(N) | PARTIAL, необязательно | Не больше 1024 сравнений хэшей за вызов, плохо сформированные тикеты отсекаются до блокировки (`broker.go:129`). Индекс `byHash` допустим как упрощение в CO-5, но не обязателен. |
| SEC-CON-06 п.2, коллизия в пределах секунды | NOT-A-BUG | Учётная запись одна и общая, поэтому одинаковые cookie несут одинаковые права. При поколении сессий отзыв по одной сессии не нужен. |
| SEC-CON-06, v2-cookie со случайным ID, список отзыва на 8192 и диск | заменено | Для одного общего ключа достаточно случайного поколения процесса в MAC; выход из сессии его ротирует. |
| SEC-CON-07 п.1b, фильтр IP для вебхука | NOT-A-BUG | URL задаётся только в конфигурации хоста. Редиректы уже запрещены (`webhook.go:13`), наружу виден только статус. Внутренние Mattermost и Alertmanager — законный сценарий. |
| SEC-CON-07 п.2a, запрет редиректов на другой хост | не делаем | Загрузки релизов GitHub редиректят на другой хост. Ограничиваем адреса назначения (egress), а не хосты. |
| SEC-CON-07 п.2b, `.sig` с исходного URL | NOT-A-BUG | Канонический URL подписи безопаснее. |
| SEC-CON-07, новый пакет `safenet` | заменено | В репозитории уже есть проверенный `access.Public`/`DialControl`. Переносим классификацию в `console/egress`, корень делегирует (§2, п.3). |
| SEC-CON-08, фильтрация исключений только в оценке | изменено | Шлюз примеров при компиляции (`RunExamples` с исключениями) и `Save create` остаются оракулом. Правило A: примеры — данные класса reveal. |
| SEC-CON-09 п.4, шифрование `rulehistory` | NOT-A-BUG | Те же YAML с примерами и исключениями лежат открыто в `data_dir/rules/*.yaml` (`rulesmgr/console.go:70,167,208`). Права владельца и `secure_delete` закрывают остаток. |
| SEC-CON-09 п.1, права каталога в прокси | частично | В прокси каталог — `journal.dir`, его права уже проверены. В плагине (`data_dir`) это не так, проблема реальна. |
| SEC-CON-11, `metadataKey` | NOT-A-BUG | Одно шифрование на новую строку scope (`index.go:64-83`), на порядки ниже 2³². Ограничение описано в `state.md:81`. |
| SEC-CON-11, «rewrap всей цепочки на каждый Publish» | неверно | `maintenance.go:62` выбирает только `epoch != current`. |
| SEC-CON-11, v3-конверты, подключи HMAC, `envelope_version` | заменено | Достаточно счётчика `seals` в той же write-транзакции, что и `seal`. |
| LOW-CON-12, зануление `Close`, `Key.Bytes`, `rulebundle.Sign`, строк | NOT-A-BUG | `aes.NewCipher` копирует ключ в расписание раундов. Открытые тексты возвращаются как `string`. Зануление в `Close` гоняется с читателями. `Sign` — однократный CLI. `state.md:83-85` уже оговаривает память процесса. |
| LOW-CON-13 п.1, `Content-Type` в `serveOperation` | PARTIAL | CSRF уже закрыт `CheckCSRF` и `SameOrigin` (`auth.go:37`), Bearer требует preflight. Проверку добавляем как эшелон в CO-4. |
| LOW-CON-13 п.2, HSTS в `Portal.headers` | изменено | В модели M портал смонтирован в чужой хост, и HSTS — политика хоста. Выставляем HSTS только в автономном TLS-слушателе S. |
| LOW-CON-13 п.4, HSTS без TLS | CONFIRMED, косметика | Браузер игнорирует STS по HTTP. |
| LOW-CON-14 п.1, «billion laughs» | преувеличено | `yaml.v3` ограничивает алиасы. Реальная проблема — нестрогий decode: опечатка `rule:` молча расширяет исключение на все правила. |
| LOW-CON-14 п.2, TOCTOU `Delete` | NOT-A-BUG | `ExpectedRevision` обязателен и проверяется в `commit` под `m.mu` (`rulesmgr/console.go:259-263`). Перенос проверки версии под блокировку (`DeleteRuleAtVersion`) — уборка, делается в CO-4. |
| LOW-CON-14 п.3, `readViewGuard` в `Delete` | PARTIAL | Решение политики. После правила A примеры — данные класса reveal, поэтому для согласованности `Delete` правила с примерами тоже требует reveal. |
| LOW-CON-14 п.4, `activeCatalog.RuleVersion` без `disclose` | NOT-A-BUG сегодня | Все вызывающие передают `WithOriginals`. Делаем fail-closed как усиление. |
| LOW-CON-16 п.2, `Find(limit<=0)` | PARTIAL | Паника реальна, но через `pageLimit` недостижима. Возвращаем ошибку. |
| LOW-CON-16 п.3, `LastError` не сбрасывается | заменено | Счётчик `Failures` накопительный, UI показывает его вместе с последней ошибкой. Добавляем `LastErrorAt` и `LastSuccessAt` и не стираем ошибку. Непрочитанное тело ответа — тривиально, дочитываем до 4 KiB. |
| LOW-CON-16 п.4, `Stat`→`Open` | PARTIAL | Предложение аудита неполно: `os.Open` на FIFO блокируется раньше `f.Stat()`. Нужен `O_NONBLOCK`. |
| LOW-CON-16 п.6, `doc.find` без проверки | NOT-A-BUG | `Expires` заполняется только из консольного слоя, `doc` разбирается из того же источника (`console.go:198`). Строка 474 пересоздаёт запись через `keepAction`. |
| LOW-CON-16 п.7, `SameOrigin` за TLS-прокси | NOT-A-BUG | Развёртывание за reverse proxy не поддерживается (`contract.md:258-262`). Это запрос новой функции. |
| LOW-CON-16 п.8, `Revoke` 403/200 | NOT-A-BUG | ID — 256-битные случайные значения, другим субъектам не перечисляются. 403 — контракт (`TestRevokeIsolationCapacityAndDisable`). |
| LOW-CON-16 п.9, `temp_store` в `console/store` | частично | На диске только AEAD и HMAC (`TestNoPlaintextOnDisk`), `temp_store` ничего не даёт. `secure_delete` полезен для истёкших снимков. Оба PRAGMA приходят из общего драйвера CO-7. |
| LOW-CON-16 п.10, «не сбрасывает pages при смене rule» | неверно | `app.js:118` задаёт `key=${rule}`, компонент перемонтируется. Нарушение Rules of Hooks реально, но сейчас безвредно: массив только растёт. |

## §4 Брифы потоков

Общее для всех брифов:

- **Окружение.** Перед любой командой `go` выполнить `source /home/user/llmguard-research/env-audit.sh <имя-worktree>`. Одновременно идёт не больше одной команды `go`. Полный `go test -race ./...` не запускать. Никогда не выполнять `go clean -modcache` и не трогать `GOCACHE`.
- **Код и коммиты.** Код, комментарии и сообщения коммитов — на английском. Коммит: `git -c user.name='Andreeyka' -c user.email='3373442+andreeyka@users.noreply.github.com' commit`.
- **`MIGRATION.md`.** Подраздел потока добавляется в конец раздела `## Исправления аудита v0.1.0`; если раздела нет, его нужно создать в конце файла. Заголовок подраздела — `### CO-N: …`.
- **Регрессионные тесты.** Каждый новый тест должен падать на базовой ревизии и проходить после исправления. Проверить это: временно откатить исправление или прогнать тест до правки.
- **Общая проверка в конце.** `go vet` для изменённых пакетов и `gofmt -l` по изменённым файлам.

---

## Поток CO-1: ключ отпечатков вне `journal.db` и безопасный `journal-maintain`

**Цель.**
- [SEC-CON-01](../03-console-storage-ui.md#sec-con-01-офлайн-восстановление-открытого-текста-pиисекретов-из-одного-journaldb-value_salt-в-открытом-виде-в-meta). Ключ HMAC для отпечатков значений (`value_salt`) не хранится в `journal.db`.
- [REL-CON-04](../03-console-storage-ui.md). Действие `journal-maintain --action=epochs` ничего не меняет, а `rewrap` не удаляет записи и не создаёт ключи по опечатке.
- Раздел аудита читать по заголовкам `## SEC-CON-01` и `## REL-CON-04`.

**Сознательно НЕ делаем.**
- Не меняем сигнатуру `journal.Open`: ключ даёт `KeyProvider`.
- Не вводим `OpenOptions`: `Prune` просто уходит из `Open`.
- Не удлиняем отпечаток до 128 бит.
- Не добавляем backoff. Не трогаем пул соединений и `Rewrap`: это CO-2.

**Владение.**
- `console/journal/analytics.go` (`analysisTables`, `Fingerprint`), `keys.go`, `store.go` (функции `Open` и `migrate`, константа `schemaVersion`), `crypto.go` (только интерфейс `KeyProvider`).
- Новые файлы `console/journal/inspect.go`, `inspect_test.go`, `fingerprint_test.go`.
- `console/cmd/journal-maintain/main.go` и новый `main_test.go`.
- Тестовые провайдеры: `console/journal/crypto_test.go` (`testKeys`), `console/inspector/journal_encryption_test.go` (`revealKeys`).
- `docs/console/journal.md`, `docs/configuration.md` (описание `journal.key_dir`), `docs/plugins/cliproxy.md` (`key_dir`, если файлы ключей перечислены), `MIGRATION.md`.

**Только чтение:** `cmd/llm-guard/journal.go`, `plugins/cliproxy/internal/journal/journal.go` (проверить, что правки не нужны), `console/journal/rotation.go`, `writer.go`.

**Дизайн.**

1. **Ключ отпечатков у провайдера.** В `crypto.go`:
   ```go
   type KeyProvider interface {
       Current(context.Context) (Key, error)
       Lookup(context.Context, string) (Key, error)
       // FingerprintKey returns the stable 32-byte HMAC key for value
       // fingerprints. It is independent of encryption epochs and never
       // stored in journal.db.
       FingerprintKey(context.Context) ([]byte, error)
   }
   ```
   - В `keys.go` `FileKeys.FingerprintKey` читает `filepath.Join(k.Dir, "fingerprint.key")`. Проверки те же, что в `Lookup`: `checkKeyDirectory`, `Lstat`, `IsRegular`, `Perm()&0077 == 0`, ровно 32 байта, иначе `ErrKeyUnavailable`.
   - Имя не начинается с `journal-`, чтобы не совпасть с эпохой (`epochPattern` допускает `fingerprint`).
   - Создание: вынести атомарную запись из `create()` в `writeKeyFile(dir, name string, b []byte) (created bool, err error)`. Она делает `CreateTemp`, `Sync`, `Link`, `dir.Sync` и никогда не перезаписывает файл. `create()` и новый `createFingerprintKey(b []byte)` используют её.
   - Если файл уже существует, `createFingerprintKey` читает его и возвращает ошибку, когда содержимое ≠ `b`.
2. **Схема 5.** В `store.go` `schemaVersion = 5`. В `meta` вместо `value_salt` хранится `fingerprint_key_check`:
   ```go
   func fingerprintCheck(key []byte) []byte {
       m := hmac.New(sha256.New, key)
       m.Write([]byte("llm-guard/journal/fingerprint-key-check/v1"))
       return m.Sum(nil)
   }
   ```
   `analysisTables()` переименовать в `initFingerprintKey(ctx)`. Логика:
   - **В `meta` есть `fingerprint_key_check`.**
     - Вызвать `keys.FingerprintKey`. Если ключа нет или `!hmac.Equal(check, fingerprintCheck(key))`, вернуть `ErrKeyUnavailable`.
     - Никогда не генерировать ключ заново: это то же правило, что «известный ключ не воссоздаётся» в `journal.md`.
   - **Новая БД, проверки нет и `value_salt` нет.**
     - Если `FingerprintKey` возвращает ключ (файл остался от удалённого журнала), использовать его.
     - Иначе для `FileKeys` создать случайный ключ через `createFingerprintKey`.
     - Провайдер без ключа даёт `ErrKeyUnavailable`.
     - Затем записать `fingerprint_key_check`.
   - **Миграция 4→5.** Выполняется в `migrate()` до `initFingerprintKey`.
     - Прочитать `value_salt`.
     - Для `FileKeys` вызвать `createFingerprintKey(salt)`. Если файл уже есть с другим содержимым, ошибка: `journal fingerprint key in <dir> does not match journal <path>`.
     - Для не-`FileKeys` провайдер должен вернуть ключ, равный соли, иначе ошибка с инструкцией.
     - Одной транзакцией: `DELETE FROM meta WHERE key='value_salt'`, `INSERT fingerprint_key_check`, `PRAGMA user_version = 5`.
     - После коммита — `PRAGMA wal_checkpoint(TRUNCATE)`.
     - Миграция 3→4 остаётся и выполняется цепочкой 3→4→5.
   - Значение `Store.Fingerprint` не меняется: те же HMAC-SHA256 и `[:8]`, поэтому `verdicts` и `hits.data.$.value` остаются валидными.
   - В комментарии к `Fingerprint` исправить «key never leaves the journal database».
3. **`Open` без `Prune`.** Удалить вызов `s.Prune(context.Background())` в конце `Open`.
4. **`Inspect` только для чтения.** Новый файл `inspect.go`:
   ```go
   type EpochReport struct {
       SchemaVersion int              `json:"schema_version"`
       Active        string           `json:"active_epoch"`
       References    map[string]int64 `json:"references"`
       Usage         map[string]int64 `json:"usage,omitempty"`
   }
   func Inspect(ctx context.Context, dir, baseEpoch string) (EpochReport, error)
   ```
   - `Lstat(dir/journal.db)`: файл должен быть обычным, иначе ошибка.
   - DSN: `mode=ro&_query_only=on&_busy_timeout=2500` на `journalDriver`.
   - Одна транзакция `BeginTx(ctx, &sql.TxOptions{ReadOnly: true})`.
   - `user_version` должен быть 3, 4 или 5.
   - `References` — тот же запрос, что в `EpochReferences`.
   - `Active` — `epoch_heads.active` для `baseEpoch`, либо `baseEpoch`, если таблицы или строки нет (схема 3).
   - `Usage` — из `epoch_usage`, если таблица есть.
   - Никаких DDL и DML. Ключи не читаются.
5. **`journal-maintain`.**
   - Удалить флаг `--ttl`.
   - `--action=epochs`: вызывает `journal.Inspect(ctx, dir, epoch)`, `--key-dir` не нужен. Вывод JSON сохраняет поля `active_epoch` и `references` и добавляет `schema_version` и `usage`.
   - `--action=rewrap`: требует `--key-dir`. До `Open` проверяет `journal.FileKeys{Dir, Epoch}.Lookup(ctx, epoch)`. Если ключа нет, ошибка: `key for epoch %q not found in %s; switch a host to this key_epoch first`.
   - Затем `rewrap` вызывает `journal.Open(dir, maintenanceTTL, …)`, где `const maintenanceTTL = 100 * 365 * 24 * time.Hour`. TTL не используется, потому что `Open` больше не чистит записи. Комментарий в коде объясняет это.
   - Цикл `Rewrap` прежний. В конце печатается тот же JSON (через `Inspect` после `Close`).
   - Логику вынести в `run(ctx, args) error`, чтобы тестировать без `os.Exit`.

**Инварианты.**
- Ни один путь `Open` не пишет ключ отпечатков в SQLite.
- Потерянный `fingerprint.key` при наличии проверки — это отказ, а не новый ключ.
- `Inspect` не меняет ни одного байта `journal.db` и не создаёт файлов в `key_dir`.
- Отпечатки до и после миграции равны.

**Регрессионные тесты** (`console/journal/fingerprint_test.go`, `inspect_test.go`, `console/cmd/journal-maintain/main_test.go`):
- `TestFingerprintKeyNotInDatabaseFiles`: открыть журнал, `Put` с хитом, `Close`. В байтах `journal.db`, `-wal` и `-shm` нет ключа из `key_dir/fingerprint.key`. Файл ключа имеет права 0600, в `meta` нет строки `value_salt`.
- `TestFingerprintMigrationFromSchema4`:
  - Создать БД схемы 4 так же, как она устроена в v0.1.0: `Open`, затем вручную `INSERT meta value_salt=S`, `DELETE fingerprint_key_check`, `PRAGMA user_version=4`. Ещё лучше собрать её SQL-фикстурой по схеме v0.1.0.
  - Записать `verdict` с отпечатком `HMAC(S, "ada")`.
  - Переоткрыть. `Fingerprint("ada")` не изменился, `value_salt` удалён, `fingerprint.key == S`, `user_version == 5`, соли нет в байтах файлов.
- `TestFingerprintKeyMismatchFailsClosed`: подменить `fingerprint.key` на другой корректный ключ, затем `Open` возвращает `ErrKeyUnavailable`.
- `TestFingerprintKeyMissingNeverRegenerated`: удалить `fingerprint.key`, `Open` возвращает ошибку, файл не создан.
- `TestFingerprintKeyRejectsSymlinkAndWidePerms`: симлинк и права 0644 дают `ErrKeyUnavailable`.
- `TestOpenDoesNotPrune`: запись с `Finished = now-100d` и TTL 30d. После `Open` запись на месте. После `Writer`-тика или явного `Prune` её нет.
- `TestInspectIsReadOnly`:
  - Журнал с записью эпохи `"2"` и записью возрастом 100 дней. Зафиксировать SHA-256 `journal.db` после `Close` и `PRAGMA wal_checkpoint(TRUNCATE)`, а также список файлов `key_dir`.
  - `Inspect(dir, "1")`: хэш и список файлов не изменились, `References["2"] > 0`.
- `TestInspectSchema3`: фикстура схемы 3 без `epoch_heads`. Отчёт корректен, `user_version` остался 3.
- `TestMaintainEpochsNeedsNoKeyDir` и `TestMaintainRewrapRefusesUnknownEpoch`: в `main_test.go`, через `run`.
- Обновить существующие тесты, которые ждут удаления записей в `Open`, если такие есть (например `TestQueueAndTTL`, `TestAuditRejectsUnavailableKeyAndExpiryNeedsNoKey`): они должны явно вызывать `Prune`.

**Документация.**
- `docs/console/journal.md`:
  - убрать фразу «Метаданные и fingerprint salt в БД не скрываются»;
  - описать `key_dir/fingerprint.key` (0600, создаётся один раз, не воссоздаётся, входит в backup ключей, а не БД) и миграцию 4→5;
  - переписать примеры `journal-maintain`: без `--ttl`, `epochs` только читает, `rewrap` не удаляет записи;
  - заменить «Open и CLI применяют TTL» на «TTL применяет только Writer хоста».
- `MIGRATION.md`, подраздел `### CO-1: журнал schema 5 и journal-maintain`:
  - автоматическая миграция, новый файл в `key_dir`, откат на v0.1.0 невозможен;
  - старые бэкапы `journal.db` v0.1.0 содержат соль; если такой бэкап мог утечь, полная ротация — удалить `journal.db` и `fingerprint.key` (вердикты теряются);
  - CLI без `--ttl`.
- `docs/configuration.md`: в описании `journal.key_dir` упомянуть `fingerprint.key`.

**Команды проверки.**
```sh
source /home/user/llmguard-research/env-audit.sh <worktree>
go test ./console/journal/... ./console/cmd/journal-maintain/... 
go test -race ./console/journal/ -run 'Fingerprint|Inspect|OpenDoesNotPrune|Rotation|Budget'
go test ./console/inspector/ -run 'Journal|Encryption'
go test ./internal/guard/ -run 'Journal|Observe'
go test ./plugins/cliproxy/internal/journal/...
go vet ./console/journal/ ./console/cmd/journal-maintain/
```

**Приёмка.**
- Все тесты выше зелёные.
- В новом и в мигрированном журнале соли нет ни в `meta`, ни в байтах файлов.
- `epochs` не меняет журнал и ключи.
- Код `cmd/llm-guard` и плагина не менялся, и они собираются: `go build ./cmd/llm-guard ./plugins/cliproxy/...`.

**Риски.**
- **Миграция пишет файл в `key_dir` при старте хоста.** Если `key_dir` смонтирован только для чтения, старт упадёт с понятной ошибкой. Это ожидаемо, описать в MIGRATION.
- **Плагин открывает журнал на RPC-потоке CPA** (§2, требования плагина).
  - Миграция в `Open` не должна зависеть от объёма данных. `VACUUM` в `Open` запрещён; при необходимости он выносится в `journal-maintain --action=compact`.
  - Ошибки возвращаются как `error`.
- **Два процесса на одном журнале** (прокси и CPA) не поддерживаются для миграции: вторая миграция увидит схему 5 и проверку. Гонку закрывает транзакция с `user_version`. Файл создаётся через `Link` без перезаписи.

---

## Поток CO-2: пулы чтения и записи, согласованная аналитика, честный `Rewrap`

**Цель.** Закрыть следующие находки (разделы `## PERF-CON-02`, `## REL-CON-10`, `## LOW-CON-12`):
- [PERF-CON-02](../03-console-storage-ui.md): аналитика не блокирует запись; не больше одного `Lookup` на эпоху за вызов; нет ложного `ErrCorrupt` из-за рваных чтений; нет `SQLITE_BUSY` при апгрейде транзакции.
- [REL-CON-10](../03-console-storage-ui.md): `Rewrap` не расходует бюджет nonce, если перешифровывать нечего, и не сбрасывает ошибку обслуживания при оставшихся битых ячейках.
- [LOW-CON-12](../03-console-storage-ui.md), только журнальная часть: `Rewrap` без копий открытого текста через `string`.

**Зависит от CO-1:** начинать после его слияния, так как оба правят `Open`.

**Сознательно НЕ делаем.**
- Экспоненциальный backoff.
- Долгоживущий кэш ключей между вызовами: кэш живёт только внутри одного вызова.
- Зануление в `Close`, `Key.Bytes` и строк.
- JOIN по `json_array` (см. §3).

**Владение.** `console/journal/store.go` (`Store`, `Open`, `Close`, методы чтения), `analytics.go`, `crypto.go` (`secret`, `putSecret`, `Rewrap`, `EpochReferences`), `rotation.go` (только `ActiveEpoch` для читателя), `alerts.go`/`health.go` (перевод чтения на пул), тесты в `console/journal`, `docs/console/journal.md`.

**Только чтение:** `console/store/store.go` (образец двух пулов, строки 105–145).

**Дизайн.**

1. **Два пула.**
   - Писатель `s.db`: DSN дополняется `_txlock=immediate`, `_busy_timeout=5000`, `MaxOpenConns(1)`.
   - Читатель `s.readDB`: `mode=ro&_query_only=on&_txlock=deferred&_busy_timeout=5000`, без `_journal_mode`, `SetMaxOpenConns(4)`.
   - Читатель открывается в конце `Open`, после миграций, проверки ключей и `initFingerprintKey`. `Close` вызывает `errors.Join(readDB.Close(), db.Close())`.
   - `ConnectHook` с `temp_store=MEMORY` уже стоит на `journalDriver` и действует на оба пула.
   - На читатель перевести: `Flow`, `Flows`, `Facets`, `RequestSizeStats`, `Hits`, `RuleVersion`, `Rules`, `Verdicts`, `MarkedValues`, `RuleAnalytics`, `Report`, `EpochReferences`, `RuleAlerts` и прочие чистые `SELECT` (найти grep по `s.db.Query`).
   - `ActiveEpoch` внутри `reserveKey` остаётся на транзакции писателя.
2. **Снимок.**
   - `RuleAnalytics`, `Report` и `Facets` выполняют все запросы в одной `readDB.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})` с одним `cut`.
   - `counts`, `pathCounts` и `secret` принимают `queryer`. Интерфейс `queryer` уже есть в `crypto.go`.
   - В WAL-режиме читатель видит снимок, и `Prune` не удаляет у него строки.
3. **`pathCounts`.**
   - Запрос: `SELECT h.flow_id, h.id FROM hits h JOIN flows f ON f.id=h.flow_id WHERE h.rule_id=? AND f.finished>? AND json_extract(h.data,'$.direction')='request'`.
   - Затем для каждой строки — подготовленный в той же транзакции `SELECT epoch,data FROM secrets WHERE owner=? AND kind=?` с `hitKind(id,"path")`. Это поиск по первичному ключу.
   - Отсутствие ячейки — это `ErrCorrupt`, как в `secret`, но внутри снимка оно больше не возникает от `Prune`.
4. **Кэш AEAD на вызов.** Добавить:
   ```go
   type aeadCache struct{ keys KeyProvider; m map[string]cipher.AEAD }
   func (c *aeadCache) get(ctx context.Context, epoch string) (cipher.AEAD, error) // Lookup+aead once per epoch; k.ID != epoch → ErrKeyUnavailable
   func unsealWith(a cipher.AEAD, id, kind, epoch string, b []byte) ([]byte, error)
   ```
   - `associated` получает `epoch` явно.
   - Используют кэш `pathCounts`, цикл примеров в `RuleAnalytics`, `Hits`/`Flow` с раскрытием и `Rewrap`.
   - `seal` и `unseal` остаются обёртками.
5. **`Rewrap`.** Переписать по схеме «читать → расшифровать → зарезервировать ровно n → записать»:
   - `needed` равно `EXISTS(secrets epoch<>active) OR EXISTS(versions epoch<>active)`. Условие `seals > SealBudget-256` убрать: ротацию по бюджету делает `reserveKey` в `Put`.
   - Кандидатов (до 128 из каждой таблицы, курсоры `rewrapAfter`) читать в read-транзакции `readDB`. Расшифровать через `aeadCache`. Нечитаемые ячейки идут в `failures` и устанавливают `s.rewrapPassFailed = true`; в `ready` они не попадают.
   - Если `len(ready) == 0`: обновить курсоры и вернуть `failures`, **`reserveKey` не вызывать**.
   - Иначе `k := reserveKey(ctx, len(ready))`, затем короткая транзакция писателя (`BEGIN IMMEDIATE`). Для каждой ячейки `UPDATE secrets SET epoch=?,data=? WHERE rowid=? AND epoch=? AND data=?` (для `versions` аналогично). Ноль затронутых строк — пропуск без ошибки.
   - Шифрование выполняется после коммита резерва, как сейчас: инвариант бюджета из `journal.md` сохраняется.
   - Добавить `putSecretBytes(..., value []byte)`. `putSecret` становится обёрткой. После записи — `clear(plaintext)`.
   - **Ошибка обслуживания.** `clearMaintenance()` вызывается, только когда курсоры вернулись к `[0,0]`, проход завершён и `!s.rewrapPassFailed`. В начале нового прохода `rewrapPassFailed` сбрасывается.
6. Комментарий о «no-op insert acquires writer lock» в `reserveKey` обновить: блокировку теперь даёт `_txlock=immediate`.

**Инварианты.**
- Резерв бюджета всегда коммитится до первого `seal`.
- Битая ячейка никогда не перезаписывается.
- Чтение никогда не идёт через пул писателя, кроме транзакций записи.

**Регрессионные тесты** (`console/journal/*_test.go`):
- `TestAnalyticsDoesNotBlockDurableWrites`:
  - 5k хитов одного правила. В горутине держать открытую read-транзакцию через тестовый хук: экспортировать не нужно, тест внутри пакета может взять `s.readDB.BeginTx` и сделать `SELECT` из `hits`.
  - Параллельно 20 `Put` через `RecordDurable` с `ctx` таймаутом 2 с. Все успевают.
  - До исправления `Put` ждёт единственное соединение.
- `TestRuleAnalyticsLooksUpKeyOncePerEpoch`: провайдер-счётчик, 300 хитов в эпохе `"1"`. `RuleAnalytics(WithOriginals(ctx))` вызывает `Lookup` не больше 2 раз.
- `TestRuleAnalyticsSnapshotDuringPrune`:
  - Детерминированный вариант через тестовый хук `testHookAfterTop func()` в `RuleAnalytics`. Он вызывается между выборкой `Top` и циклом примеров и в тесте вызывает `Prune` со сдвинутыми часами.
  - Результат без ошибки, примеры совпадают со снимком.
  - Хук — неэкспортируемая переменная пакета.
- `TestRewrapWaitsForConcurrentWriter`: два `*Store` на одном каталоге. Второй держит write-транзакцию 300 мс, первый выполняет `Rewrap`. Ошибки `database is locked` нет.
- `TestRewrapUnreadableCellSpendsNoBudget`:
  - Запись в эпохе `"1"`, переключение на `"2"`, удаление `journal-1.key`.
  - 20 вызовов `Rewrap`: `epoch_usage` для `"2"` не вырос, новых `journal-auto-*.key` нет, `MaintenanceError() != ""` после каждого вызова.
- `TestRewrapReservesExactCount`: 3 здоровые ячейки в старой эпохе и 2 битые (испорченные `secrets.data`). `seals` активной эпохи вырос ровно на число перешифрованных ячеек (считать по `EpochReferences` до и после).
- `TestRewrapNearBudgetWithoutOldCellsIsNoop`: `UPDATE epoch_usage SET seals=SealBudget-10`. `Rewrap` возвращает nil, `epoch_heads` не изменился, файлов ключей не прибавилось.
- Существующие `TestRotationRestartAndRetirement`, `TestConcurrentJournalRotation`, `TestAuthenticationAndMaintenanceIsolation` и `TestMaintenanceErrorLoggedImmediately` должны остаться зелёными.

**Документация.** `docs/console/journal.md`:
- описать раздельные пулы;
- «Rewrap резервирует ровно число перешифровываемых ячеек; нечитаемые ячейки бюджет не расходуют»;
- «статус ошибки обслуживания очищается только после полного прохода без ошибок»;
- добавить фразу про память процесса, как в `state.md:83-85`.

MIGRATION не требуется: поведение для пользователя не ломается.

**Команды проверки.**
```sh
source /home/user/llmguard-research/env-audit.sh <worktree>
go test ./console/journal/...
go test -race ./console/journal/ -run 'Analytics|Rewrap|Rotation|Concurrent|Budget|Durable|Prune'
go test ./console/inspector/ -run 'Analytics|Examples|Journal'
go test ./internal/guard/ -run 'Journal|Review'
go test ./plugins/cliproxy/internal/journal/...
```

**Приёмка.**
- Тесты зелёные, в том числе под `-race`.
- `grep -n 's.db.Query' console/journal/*.go` показывает только транзакции записи.
- Микробенчмарк `Put` (если есть `Benchmark*` в `durable_test.go`) не стал медленнее больше чем на 10%; цифры до и после указать в отчёте.

**Риски.**
- `mode=ro` требует существующего `-shm`. Открывать читатель после первой записи в WAL и проверять `Ping`.
- Внешние `KeyProvider` теперь вызываются реже, это допустимо.

---

## Поток CO-3: линейный разбор диалога в инспекторе

**Цель.** [DOS-CON-03](../03-console-storage-ui.md), раздел `## DOS-CON-03`: `ParseConversation` работает за линейное время и память от размера тела (не больше 128 KiB) при любой вложенности, допустимой `encoding/json` (до 10000).

**Сознательно НЕ делаем.**
- Не пишем собственный потоковый индентер, как предлагает аудит.
- Не добавляем ограничение глубины при decode сверх стандартной библиотеки.
- Не меняем `console/endpoints`.

**Владение:** `console/inspector/messages.go`, `messages_test.go`. По желанию `console/ui/web/conversation.js` — только если нужен pretty-print на клиенте для частей меньше 4 KiB.

**Только чтение:** `console/inspector/service_journal.go` (вызов в строке 252, `Complete` в строке 253).

**Дизайн.**
1. `text(v any) string` выдаёт компактный JSON через `json.NewEncoder(&b)` с `SetEscapeHTML(false)` и обрезкой завершающего `\n`, без `MarshalIndent`. Строки (`string`) возвращаются как есть, как сейчас.
2. `parts` принимает накопитель и глубину:
   ```go
   const maxPartsDepth = 8
   func (p *conversationParser) parts(v any, depth int, out []Part) []Part
   ```
   - Убрать `append(out, parts(x)...)`.
   - При `depth > maxPartsDepth` добавить одну `Part{Kind: "other", Text: text(v)}`.
   - `joinTexts` и прочие рекурсивные помощники получают тот же накопитель.
3. Бюджет вывода: `const maxConversationBytes = 4 * journal.BodyLimit`.
   - `conversationParser` считает `bytes += len(part.Text)` в одном месте добавления.
   - При превышении ставит `truncated = true` и больше не добавляет части.
   - `ParseConversation` возвращает `Complete = complete && !p.truncated`.

**Инвариант.** Суммарная длина `Part.Text` не больше `maxConversationBytes`. Работа — O(len(body)).

**Регрессионные тесты** (`messages_test.go`):
- `TestParseConversationDeepObjectIsLinear`:
  - Тело около 120 KiB вида `{"messages":[{"type":"custom","x":` + 9990 × `[` + 50k × `0,` + `0` + 9990 × `]` + `}]}`.
  - Измерить `runtime.MemStats.TotalAlloc` до и после вызова: меньше 64 MB.
  - Суммарный текст частей не больше бюджета.
- `TestParseConversationDeepPartsIsLinear`: `{"messages":[` + глубокий массив чисел + `]}` идёт по пути `parts`. Те же ограничения и время меньше 2 с.
- `TestParseConversationBudgetMarksIncomplete`: 600 сообщений с аргументами инструментов по 1 KiB, итог больше бюджета. `Complete == false`, первые сообщения на месте.
- Существующие `TestParseConversationFormats`, `TestParseTruncatedConversation` и `TestConversationPagesFromTheEnd` (`handlers_test.go`) зелёные.

**Документация:** не требуется. Если поменялся вид аргументов в UI, одна строка в `docs/console/contract.md` про компактный JSON в `Part.Text`.

**Команды проверки.**
```sh
source /home/user/llmguard-research/env-audit.sh <worktree>
go test ./console/inspector/ -run 'Conversation|Parse'
node --test console/ui/transport.test.mjs
```

**Приёмка.**
- Новые тесты падают на базе: по памяти или по таймауту. Таймаут ставить через `-timeout 60s`, а не ждать OOM. Если тест на базе потребляет больше ~1 ГБ, проверить падение на уменьшенной глубине (2000), где база уже превышает лимит.
- После исправления все тесты зелёные.

---

## Поток CO-4: граница reveal для правил, строгие исключения, один снимок на запрос

**Цель.** Закрыть следующие находки (разделы `## SEC-CON-08`, `## LOW-CON-14`, `## LOW-CON-15`, `## LOW-CON-13` п.1):
- [SEC-CON-08](../03-console-storage-ui.md): без scope reveal консоль не раскрывает значения исключений и примеров.
- [LOW-CON-14](../03-console-storage-ui.md): строгий разбор исключения после проверки размера; `Delete` под той же границей; fail-closed `RuleVersion`.
- [LOW-CON-15](../03-console-storage-ui.md): `Draft` без эксклюзивной блокировки, один снимок и одна компиляция на запрос, `operations()` один раз.
- [LOW-CON-13](../03-console-storage-ui.md) п.1: проверка `Content-Type` в `serveOperation`.

**Сознательно НЕ делаем.**
- Флаг `PolicySpec.IgnoreExceptions` в движке — это вопрос 3 в §5. Делаем фильтрацию на стороне консоли.
- HMAC для `Version`: поле убираем без reveal.
- Тексты фильтров и UI правил не трогаем.

**Владение.**
- `console/inspector/service_rules.go`, `editor.go`, `catalog.go`, `service_transport.go`, `service.go`, `server.go` (интерфейс `RuleControl`, если меняется).
- `console/rulesmgr/console.go` (`Draft`, `aloneSpec`, `DeleteRule`), `manager.go` (снимок без исключений), `exceptions.go`.
- Новый `console/journal/disclose.go`. Только функция `Disclosed`; других файлов журнала не трогать.
- `console/transport.go` (манифест scope операции `rules.examples`).
- Тесты этих пакетов; `docs/console/contract.md` (раздел правил, исключений и scope).

**Только чтение:** `engine/rules/rules.go` (`DecodeException`), `engine/internal/catalog/*`.

**Дизайн.**

1. **Правило A: примеры — данные класса reveal.**
   - `func (s *Services) examplesGuard(p console.Principal, source string) error` возвращает `ErrForbidden` с полем `examples`, если у принципала нет `ScopeReveal`, а `hasExamples(source)` истинно (`service_rules.go:55`).
   - Вызывается в `Validate`, `Draft`, `Save` (и создание, и перезапись; заменяет `readViewGuard`, `service_rules.go:629`) и `Delete`. `Delete` проверяет текущий источник удаляемого правила.
   - Операция `Examples` целиком требует `ScopeReveal`: и в манифесте `console/transport.go:141`, и проверкой в сервисе.
2. **Правило B: оценка без reveal не видит исключений.**
   - `rulesmgr`: `func (s *Snapshot) SpecWithoutExceptions() engine.PolicySpec` удаляет верхний ключ `exceptions:` из YAML каждого слоя через `yaml.Node`, по образцу `withoutExamples`.
   - `Draft.AloneSpec(exceptions bool)`; при `false` используется `aloneSpec(rule, nil)`.
   - `inspector/editor.go`: `draftPolicies(ctx, d, exceptions bool)` строит все три политики (Current, Candidate, Alone) по одному правилу. Ключ кэша оценки — `Revision + "/noexc"`.
   - `exceptions := principal.Has(ScopeReveal)`.
3. **`Exceptions`:** без reveal поле `Version` пустое (`service_rules.go:747-748`).
4. **`exceptionChange` (`service_rules.go:761`):**
   - сначала `len(body) > maxAuditBody`, затем отказ;
   - затем `rules.DecodeException` из движка (`engine/rules/rules.go:188`) вместо `DecodeStrictDocument`;
   - неизвестные поля, например `rule:` вместо `rules:`, дают ошибку валидации.
5. **`DeleteRuleAtVersion`:**
   - `rulesmgr.Manager.DeleteRuleAtVersion(id, version string, audit Audit)` проверяет версию под `m.mu`, по аналогии с `SaveRuleAtVersion`;
   - `Services.Delete` больше не читает `Source()` вне блокировки, кроме проверки правила A.
6. **`activeCatalog.RuleVersion` (`catalog.go:103`):**
   - первой строкой `if !journal.Disclosed(ctx) { return …, journal.ErrRevealRequired }`;
   - `console/journal/disclose.go`: `func Disclosed(ctx context.Context) bool { return disclose(ctx) }`.
7. **Один снимок:**
   - `validate(ctx, req) (*rulesmgr.Draft, console.Validation, error)` возвращает `d`;
   - `EvaluateEditor` строит политику из `d.Current` (`h.eval.Policy(ctx, d.Current.Revision, d.Current.Spec())`);
   - `Services.Draft` и `Examples` повторно используют `d` и не вызывают `control.Draft` второй раз.
   - Инвариант: одна ревизия на запрос.
8. **`Manager.Draft`** не берёт `m.mu`: `draft` чистый над атомарным снимком (`console.go:385-389`). `SaveRuleAtVersion` блокировку оставляет.
9. **`operations()`** строится один раз: `sync.OnceValue` или поле в `NewServices`. Функция-построитель остаётся для теста `service_test.go:502`.
10. **`serveOperation` (`service_transport.go:306`):**
    - для методов с телом проверяет `mime.ParseMediaType(Content-Type) == "application/json"`, иначе 415 через существующий маппинг ошибок;
    - если подходящего класса нет, использовать `ErrInvalid` с полем `content_type`.

**Регрессионные тесты.**
- `TestDraftWithoutRevealIgnoresExceptions` (`inspector/service_test.go`):
  - Исключение на значение `secret-token-42`.
  - Без reveal, с read+edit: результаты `Draft` с образцом, содержащим `secret-token-42`, и с `other-token-99` совпадают по структуре (`Alone`/`Candidate`/`Current`/`Shadowed`/`Lost`).
  - С reveal исключение применяется.
- `TestRuleSourcesWithExamplesNeedReveal`: `Validate`, `Save` с `create:true`, `Examples` и `Delete` правила с `examples` без reveal дают forbidden.
- `TestExceptionsVersionHiddenWithoutReveal`.
- `TestExceptionChangeStrictAndSizeFirst`: `rule: [x]` даёт invalid; тело 9 KiB отклоняется, и YAML не разбирается. Проверить счётчиком или тем, что синтаксически битый YAML размером 9 KiB даёт ошибку размера, а не ошибку разбора.
- `TestDeleteRuleAtVersionChecksUnderLock` (`rulesmgr`).
- `TestActiveCatalogRuleVersionFailsClosed`: текущая ревизия с `WithoutOriginals` даёт `ErrRevealRequired`.
- `TestServicesDraftCompilesOnce`: фейк `RuleControl` со счётчиком, `Draft` вызывает его 1 раз.
- `TestManagerDraftConcurrentWithSave`: под `-race`.
- `TestContractHandlerRequiresJSON`: `POST` с `text/plain` даёт 415 (или 400).
- Существующие тесты должны остаться зелёными: `TestIsolatedDraftAndExamplesApplyExceptions` (путь с reveal), `TestServicesReadViewOfSourcesHidesExamples`, `TestServicesMutationsAreCompareAndSet`, `TestServicesValidateNeverHidesEngineRefusal`, `TestExamplesGateTheCatalog`.

**Документация.**
- `docs/console/contract.md`:
  - примеры правил — данные reveal для чтения и записи;
  - оценка без reveal выполняется без исключений;
  - `Version` исключения без reveal пуст;
  - `rules.examples` требует reveal.
- `MIGRATION.md`, подраздел `### CO-4: правила и reveal`: редакторам без reveal больше недоступны правила с примерами и операция примеров.

**Команды проверки.**
```sh
source /home/user/llmguard-research/env-audit.sh <worktree>
go test ./console/inspector/... ./console/rulesmgr/... ./console/journal/ -run 'Disclosed|RuleVersion'
go test -race ./console/rulesmgr/ -run 'Draft|Save|Concurrent'
go test ./console/ -run 'Manifest|Transport'
go test ./plugins/cliproxy/internal/guard/ -run 'Portal|Console'
node --test console/ui/transport.test.mjs
```

**Приёмка.**
- Все тесты зелёные.
- UI не вызывает `rules.examples` без reveal: проверить `console/ui/web/*.js` и при необходимости скрыть кнопку по `scopes`. Если кнопка уже скрывается по `reveal`, правка UI не нужна.

**Риски.**
- `SpecWithoutExceptions` должен убирать исключения всех слоёв, включая паки. Тест обязан покрыть исключение, пришедшее из пакета правил.
- Если `yaml.Node` теряет комментарии, это не важно: спецификация используется только для компиляции.

---

## Поток CO-5: вход, сессии и заголовки консоли

**Цель.** Закрыть следующие находки (разделы `## SEC-CON-05`, `## SEC-CON-06`, `## LOW-CON-13` п.2–4):
- [SEC-CON-05](../03-console-storage-ui.md): ограничить частоту неудачных входов и не засорять лог.
- [SEC-CON-06](../03-console-storage-ui.md): выход из сессии отзывает cookie; убрать мёртвую `SessionPolicy`.
- [LOW-CON-13](../03-console-storage-ui.md) п.2–4: HSTS только по TLS и только в собственном слушателе; единый валидатор origin.

**Сознательно НЕ делаем.**
- Token bucket, глобальный лимитер, отдельный пакет `ratelimit`.
- Cookie v2 со случайным ID и список отзыва на диске.
- Защиту от коллизии в пределах секунды.
- Изменение ответа `Revoke` 403/200.
- Поддержку reverse proxy.

**Владение.**
- `console/localauth/` (весь пакет), `console/portal/http.go`, `broker.go`, `listener.go`.
- `console/identity.go`, `console/errors.go`, `console/inspector/auth.go`.
- Тесты этих пакетов, `console/portal/testdata/browser.go`.
- `cmd/llm-guard/console.go`, `test/browser/fixture/main.go`.
- `plugins/cliproxy/internal/guard/portal.go`: только `safeProbeOrigin`.
- `docs/console/contract.md` (разделы входа, сессий и заголовков), `docs/console/session-s.md` (если там описан HSTS или origin).

**Только чтение:** `internal/access/key.go`, `console/inspector/service_transport.go` (его правит CO-4).

**Дизайн.**

1. **Ограничитель неудач в `localauth`:**
   ```go
   type failures struct {
       mu sync.Mutex
       now func() time.Time
       byIP map[netip.Addr]*window // capped at 1024; clear() when full
       lastLog time.Time
       suppressed uint64
   }
   func (a *Sessions) Blocked(r *http.Request) (retryAfter time.Duration, blocked bool)
   func (a *Sessions) Fail(r *http.Request, what string)
   ```
   - Окно фиксированное: 10 неудач в минуту на IP из `r.RemoteAddr`. Заголовки прокси (`X-Forwarded-For`) не используются.
   - Считаются только неудачи, поэтому успешный вход никогда не ограничивается.
   - Лог объединяется: первая неудача пишется сразу, дальше не чаще 1 записи в 10 с с полем `suppressed=N`.
   - `Blocked` проверяется до `key.Match` в Bearer и в `POST /session`. Ответ: 429 с `Retry-After`.
   - В `portal.authenticate` неудачный Bearer идёт через `Fail`. При `p.sessions == nil` (модели M/S без Local) — через пакетный `failures` портала, чтобы `ticket/exchange` тоже был покрыт.
   - Новые `console.ErrRateLimited` и `CodeRateLimited` → 429, retryable, в `ProblemFor` (`console/errors.go:41-64`).
2. **Поколение сессий:**
   - `Sessions` получает `mu sync.Mutex` и `gen [16]byte`, случайный в `New`.
   - MAC cookie: `HMAC(key.Derive("llm-guard/console-cookie/v2"), gen || exp)`. CSRF — как сейчас, от MAC.
   - Аутентифицированный `DELETE /session` (валидная cookie и `CheckCSRF`, либо валидный Bearer) ротирует `gen`. Неаутентифицированный только стирает cookie в браузере.
   - Все получатели методов `Sessions` — указатели.
   - `const sessionTTL = 7 * 24 * time.Hour` в `localauth`. Удалить `console.SessionPolicy`, `DefaultLocalSessionTTL` и параметр `policy`.
   - Сигнатуры: `localauth.New(key Key, now func() time.Time) *Sessions` и `inspector.RequireKey(h http.Handler, key …, now func() time.Time)`.
3. **HSTS:**
   - `inspector/auth.go:31` выставляет его только при `r.TLS != nil`;
   - `Portal.headers` его не выставляет;
   - `portal/listener.go` при `cfg.TLS != nil` оборачивает обработчик, добавляющий HSTS.
4. **Origin:**
   - `console.ValidBrowserOrigin(origin string, allowLoopbackHTTP bool) bool`. Условия: `u.String() == origin`, схема `https`, либо `http` с литеральным loopback-IP при разрешении; без пути, query, userinfo и fragment.
   - Используется в `portal.New` (`ManagementOrigin`), `broker.validOrigin` и плагинном `safeProbeOrigin`.
   - `localhost` не допускается: правило плагина строже, его и оставляем.
5. **Необязательно:** индекс `byHash map[[32]byte]*grant` в `Broker`, синхронный в `Issue`, `Exchange`, `prune`, `Revoke` и `SetEnabled`.

**Регрессионные тесты.**
- `TestFailedLoginsFromOneIPGet429`:
  - часы внедрены;
  - 11 неверных `POST /session` с `RemoteAddr=192.0.2.1:1` дают 401 десять раз, затем 429 с `Retry-After`;
  - верный ключ с `192.0.2.2` даёт 204;
  - через 61 с первый IP снова допускается.
- `TestValidBearerNeverLimited`: 1000 верных Bearer подряд.
- `TestAuthFailureLogCoalesced`: перехватывающий `slog.Handler`, 500 неверных Bearer дают не больше 2 записей, у последней есть `suppressed`.
- `TestFailureMapBounded`: 5000 разных IP, размер карты не больше 1024.
- `TestLogoutRevokesCopiedCookie`: копия cookie после аутентифицированного `DELETE` даёт 401.
- `TestUnauthenticatedDeleteDoesNotRevoke`.
- `TestNewSessionsRejectsPreviousProcessCookie`.
- `TestPortalLocalLogoutRevokes`: через `portal.New`, модель L.
- `TestRequireKeyHSTSOnlyOverTLS`: поправить существующую проверку в `auth_test.go:69`, где запрос без TLS.
- `TestListenerHSTSOnlyWithTLS`.
- `TestValidBrowserOrigin`, таблица: `https://a.com;x` → false, пробел → false, `https://A.com/` (неканонический) → false, `http://10.0.0.1` → false, `http://127.0.0.1:8317` → true при разрешении.
- Существующие зелёные: `TestCookieRestoreExpiryAndCSRF`, `TestConsoleSession`, `TestConsoleSessionRejectsCrossSiteAndMalformedRequests`, `TestScopedLogoutNotInterceptedByLocalCookie`, `TestConcurrentExchangeOneWinner`, `TestManagementBoundary`.

**Документация.**
- `docs/console/contract.md`:
  - `238-239`: описать фактический механизм;
  - `261-267`: выход завершает все сессии процесса, после перезапуска нужен вход;
  - убрать ограничение в `304-307`;
  - таблица в `290`: новая сигнатура `RequireKey`.
- `MIGRATION.md`, подраздел `### CO-5: сессии консоли` (ломающее для встраивающих: сигнатуры `localauth.New`, `RequireKey`, удалён `SessionPolicy`), с пунктами:
  - выход для всех;
  - вход после перезапуска;
  - cookie на 7 дней;
  - 429 после 10 неудач в минуту.

**Команды проверки.**
```sh
source /home/user/llmguard-research/env-audit.sh <worktree>
go test ./console/localauth/... ./console/portal/... ./console/inspector/ -run 'Auth|Session|Console|Key|HSTS|Origin|Logout|Login'
go test ./console/ -run 'Problem|Error|Origin'
go test ./cmd/llm-guard/ -run 'Console'
go test ./plugins/cliproxy/internal/guard/ -run 'Portal|Origin|Probe'
go build ./test/browser/fixture/
go test -race ./console/localauth/ ./console/portal/
```

**Приёмка.**
- Тесты зелёные.
- `grep -rn SessionPolicy` по репозиторию пуст, кроме истории в `docs/audit`.

**Риски.**
- **Перестройка портала в плагине (`replacePortal`) теперь разлогинивает.** Это приемлемо, но надо упомянуть в MIGRATION.
- **Браузерный стенд (`console/ui/browser.mjs`)** может опираться на сохранение cookie после перезапуска. Проверить текст сценария; запускать Playwright не нужно.

---

## Поток CO-6: исходящие соединения сборок правил и вебхука

**Цель.** Закрыть следующие находки (раздел `## SEC-CON-07`, `## LOW-CON-16` п.3–4):
- [SEC-CON-07](../03-console-storage-ui.md): загрузчик сборок правил по умолчанию соединяется только с публичными адресами, включая адреса после редиректов, а вебхук не отправляет алерты открытым текстом вне loopback.
- [LOW-CON-16](../03-console-storage-ui.md) п.3: состояние вебхука и дочитывание тела ответа.
- [LOW-CON-16](../03-console-storage-ui.md) п.4: чтение локальной сборки без гонки и без зависания на FIFO.

**Сознательно НЕ делаем.**
- Фильтр IP для вебхука.
- Запрет редиректов на другой хост: он нужен для GitHub releases.
- Пакет `safenet` с копией списков.
- Правку `internal/access`: это требование к прокси-плану (§2, п.3).

**Владение.**
- Новый `console/egress/egress.go`, `egress_test.go`.
- `console/rulebundle/fetch.go`, `bundle_test.go`.
- `console/alerts/config.go`, `webhook.go`, `alerts.go`, `webhook_test.go`.
- `console/observability.go`: только тип статуса вебхука.
- `console/ui/web/alerts.js`.
- `docs/configuration.md`: разделы `alerts.webhook` и источников сборок.
- Схема конфигурации источника в `internal/config/rule_sources.go` и `plugins/cliproxy/internal/guard/config.go`, только если они строго декодируют поля и `private_network` надо явно разрешить.

**Только чтение:** `internal/access/proxy.go:58-113` (образец классификации), `plugins/cliproxy/internal/guard/portal.go:422-430` (правило http для loopback).

**Дизайн.**

1. **`console/egress`:**
   ```go
   // Public reports whether addr is a globally routable unicast address.
   func Public(addr netip.Addr) bool
   // Control is a net.Dialer.Control hook that refuses non-public
   // destinations after DNS resolution unless they fall in allow.
   func Control(allow []netip.Prefix) func(network, address string, c syscall.RawConn) error
   ```
   - Список непубличных диапазонов перенести из `internal/access/proxy.go` 1:1. Отображённые IPv4 (`::ffff:`) разворачивать через `Unmap`.
   - Проверку порта, которая есть в корне, не переносить.
2. **`rulebundle.Fetch`:**
   - При `client == nil` строит клиент с `Transport.DialContext` через `net.Dialer{Control: egress.Control(nil)}`. Если `src.PrivateNetwork`, `Control` не ставится.
   - `CheckRedirect`: не больше 5 переходов, при смене хоста снимать `Authorization`.
   - `Source.PrivateNetwork bool` с тегом `yaml:"private_network,omitempty"`.
   - Для тестов вынести неэкспортируемый `newClient(src Source, control func(...)) *http.Client`.
3. **`rulebundle.ReadFile`:**
   - `openRegular(path) (*os.File, os.FileInfo, error)`: `os.OpenFile(path, O_RDONLY|syscall.O_NONBLOCK, 0)` под build tag unix (на других платформах обычный `Open`), затем `f.Stat()`, `IsRegular` и чтение с лимитом.
   - `Stat` по пути до открытия убрать.
4. **`alerts.Config.Validate`:**
   - `https` — всегда; `http` — только если хост это литеральный loopback-IP;
   - `u.User != nil` или `u.Fragment != ""` дают ошибку.
5. **Вебхук:**
   - в `post` перед `Close` выполнить `io.Copy(io.Discard, io.LimitReader(res.Body, 4<<10))`;
   - статус вебхука получает `LastErrorAt` и `LastSuccessAt time.Time`; `LastError` не стирается;
   - `alerts.js` показывает «восстановлено», когда `last_success_at > last_error_at`.

**Регрессионные тесты.**
- `TestPublicMatrix` (`egress`), таблица адресов: `127.0.0.1`, `10.1.2.3`, `172.16.0.1`, `192.168.1.1`, `169.254.169.254`, `100.64.0.1`, `::1`, `fe80::1`, `::ffff:127.0.0.1`, `64:ff9b::a00:1`, `fc00::1` → false; `8.8.8.8`, `2001:4860::8888` → true.
- `TestControlRejectsNonPublicAddress`: прямой вызов `Control(nil)("tcp", "127.0.0.1:443", nil)` возвращает ошибку; с `allow` для `127.0.0.0/8` — nil. Сети не требуется.
- `TestFetchDefaultClientRefusesLoopbackRedirect`:
  - два `httptest.NewTLSServer`, первый отвечает 302 на второй;
  - клиент из `newClient` с `egress.Control(nil)` и доверием к тестовому сертификату отказывает;
  - с `PrivateNetwork: true` загрузка проходит.
- `TestFetchStripsAuthorizationOnHostChange`.
- `TestReadFileRejectsFIFO` (unix): `syscall.Mkfifo`, ошибка не позже 2 с.
- `TestWebhookConfigSchemes`: `http://example.com/x` → ошибка; `http://127.0.0.1:1/x` → ok; `https://u:p@h/x` → ошибка; `https://h/x#f` → ошибка.
- `TestWebhookRecordsRecovery`: сервер отвечает 500, затем 200; `LastSuccessAt > LastErrorAt`, `Failures == 1`.
- Существующие `TestFetchTLS` и `TestWebhook` зелёные.

**Документация.**
- `docs/configuration.md`: правило схем вебхука, `private_network` для источников, ограничение редиректов.
- `MIGRATION.md`, подраздел `### CO-6: исходящие соединения`: `http://` вне loopback отклоняется при загрузке конфигурации; частные серверы сборок требуют `private_network: true`.

**Команды проверки.**
```sh
source /home/user/llmguard-research/env-audit.sh <worktree>
go test ./console/egress/... ./console/rulebundle/... ./console/alerts/...
go test ./internal/config/ -run 'Rule|Source|Alert'
go test ./plugins/cliproxy/internal/guard/ -run 'Config|Source'
go test ./cmd/llm-guard/ -run 'Bundle'
node --test console/ui/transport.test.mjs
```

**Приёмка.**
- Тесты зелёные, без обращений к внешним хостам: только `httptest` и прямой вызов `Control`.

**Риск фильтра: низкий.** Формулировать как «ограничение исходящих соединений» и «проверку адреса назначения».

---

## Поток CO-7: единое безопасное открытие SQLite-файлов

**Цель.** Закрыть следующие находки (разделы `## SEC-CON-09`, `## LOW-CON-16` п.2, п.9):
- [SEC-CON-09](../03-console-storage-ui.md): все три БД консоли (`journal`, `store`, `rulehistory`) открываются одним помощником. Он отклоняет симлинки и широкие права, не вызывает `Chmod` по пути и ставит `secure_delete`, `synchronous=FULL` и `temp_store=MEMORY`.
- [LOW-CON-16](../03-console-storage-ui.md) п.2: `rulehistory.Find` отклоняет `limit < 1`.
- [LOW-CON-16](../03-console-storage-ui.md) п.9: `secure_delete` для `console/store`.

**Зависит от CO-2 и CO-8:** оба правят открытие `journal` и `store`.

**Сознательно НЕ делаем:** шифрование `rulehistory`.

**Владение.**
- Новый `console/internal/sqlitefile/sqlitefile.go`, `sqlitefile_test.go`.
- `console/rulehistory/store.go` (`Open`, `Find`), `console/store/store.go` (только `Open` и DSN).
- `console/journal/store.go` (только подготовка файла и DSN в `Open`), `sqlite.go` (удалить или свести к алиасу), `reset.go` (драйвер).
- `docs/configuration.md`, `docs/plugins/cliproxy.md` (требования к правам), `docs/console/state.md`, `journal.md` (одна строка о проверках).

**Дизайн.**
```go
package sqlitefile
const Driver = "llm_guard_sqlite3" // registered once; ConnectHook: temp_store=MEMORY, secure_delete=ON, synchronous=FULL
// Prepare creates or validates path: parent dir via MkdirAll(0700) then Lstat
// must be a directory without group/other write; with ownerOnlyDir also &0077==0.
// A new file is created O_CREATE|O_EXCL|O_NOFOLLOW, 0600; an existing one must
// Lstat as a regular file with Perm()&0077==0. Never chmods.
func Prepare(path string, ownerOnlyDir bool) (abs string, err error)
func URI(abs string, q url.Values) string
```
- `journal.Open` использует `Prepare(join(dir,"journal.db"), true)` и `Driver`. Это убирает `OpenFile`+`Chmod` по пути (`store.go:75-84`).
  - `journalDriver` становится `sqlitefile.Driver`. Если `ConnectHook` журнала делает что-то ещё, перенести это в общий hook или оставить свой драйвер, обёрнутый тем же hook.
- `store.Open`: `Prepare(path, false)` и `Driver`. Существующие проверки `O_EXCL`/`Lstat` заменить вызовом помощника.
- `rulehistory.Open`: `Prepare(path, false)` и `Driver`.
- `rulehistory.Find`: `if limit < 1 { return Page{}, ErrInvalidLimit }`; новая экспортируемая ошибка в пакете.
- **Внимание к журналу:** читательский пул из CO-2 использует тот же `Driver` с `mode=ro`. Hook с `secure_delete` и `synchronous` безвреден для `ro`.

**Регрессионные тесты.**
- `TestPrepareRejectsSymlinkWideFileAndWritableDir`: симлинк, файл 0644, каталог 0777 дают ошибку; новый путь создаёт файл 0600.
- `TestDriverPragmas`: на соединении `PRAGMA secure_delete`, `synchronous` и `temp_store` возвращают 1, 2 и 2.
- `TestRuleHistoryOpenRejectsSymlink`.
- `TestJournalOpenDoesNotChmodSymlinkTarget`: целевой файл 0644 за симлинком `journal.db`. `Open` падает, права цели не изменились.
- `TestStoreSecureDelete`.
- `TestFindRejectsNonPositiveLimit`: 0 и -1 дают `ErrInvalidLimit` без паники.
- Существующие зелёные: `TestKeysMustBeOutsideJournal`, `TestTemporaryStorageOnReplacementConnections`, `TestOpenExistingDoesNotWaitForWriter`, `TestNoPlaintextOnDisk`, `TestHistoryRecordsChangesAfterBaseline`.

**Документация.**
- `docs/configuration.md` и `docs/plugins/cliproxy.md`: каталог данных без записи для группы и всех; файлы БД — 0600, не симлинки.
- `MIGRATION.md`, подраздел `### CO-7: права файлов БД`: если хост раньше работал с `data_dir` 0775, теперь нужен `chmod`.

**Команды проверки.**
```sh
source /home/user/llmguard-research/env-audit.sh <worktree>
go test ./console/internal/sqlitefile/... ./console/rulehistory/... ./console/store/... ./console/journal/...
go test -race ./console/internal/sqlitefile/
go test ./internal/guard/ -run 'Journal|History'
go test ./plugins/cliproxy/internal/history/... ./plugins/cliproxy/internal/journal/...
go test ./plugins/cliproxy/internal/guard/ -run 'Engine|History|Rules'
```

**Приёмка.**
- Три `Open` используют `sqlitefile.Prepare`.
- `grep -n 'os.Chmod' console/` не находит вызовов `Chmod` в открытии БД.

**Риск.** Тесты плагина и прокси могут создавать `data_dir` через `t.TempDir()` с правами 0755. Это допустимо: проверяется только запись для группы и всех (`&0022`).

---

## Поток CO-8: бюджет шифрований `console/store`

**Цель.** [SEC-CON-11](../03-console-storage-ui.md), раздел `## SEC-CON-11`: число шифрований под одной эпохой ключа `console/store` учитывается в БД. После исчерпания запись отказывает с `ErrRotationRequired`, пока хост не сменит текущую эпоху.

**Сознательно НЕ делаем.**
- Ротацию `metadataKey`.
- v3-конверты и подключи.
- Автоматическую ротацию: ключи истории задаёт хост через окружение или файлы, `NewEpoch` здесь нет.

**Владение:** `console/store/schema.go`, `codec.go`, `store.go` (кроме DSN), `maintenance.go`, тесты пакета, `docs/console/state.md`.

**Дизайн.**
- Схема 3: `CREATE TABLE state_epoch_usage(epoch TEXT PRIMARY KEY, seals INTEGER NOT NULL)`.
  - Миграция 2→3 при открытии: создать таблицу, существующие эпохи засеять 0, поднять версию.
  - Обосновать в комментарии, почему засев нулём, а не исчерпанием, как в журнале: прошлый расход ограничен оборотом строк и известен порядок величины.
- `const sealBudget int64 = 1 << 30` как переменная пакета, чтобы тест мог её уменьшить.
- `seal` получает `tx *sql.Tx` и до `a.Seal` выполняет `INSERT INTO state_epoch_usage VALUES(?,1) ON CONFLICT(epoch) DO UPDATE SET seals=seals+1 RETURNING seals`.
  - Если результат больше `sealBudget`, вернуть `ErrRotationRequired`; транзакция откатывается, строка не пишется.
  - Счётчик в той же транзакции, что и данные: откат данных откатывает и счётчик, и тогда nonce не использован. Это корректно, потому что `seal` выполняется только внутри этой транзакции.
- `Rewrap` в новую эпоху расходует её бюджет и работает после исчерпания старой.
- Необязательно: `EpochUsage(ctx) (map[string]int64, error)` для наблюдения.

**Регрессионные тесты.**
- `TestSealBudgetRequiresRotation`:
  - бюджет 3;
  - четвёртый `Publish` даёт `ErrRotationRequired`, строк не прибавилось;
  - после смены `Current` `Publish` проходит, `Rewrap` переносит старые строки.
- `TestEpochUsageSurvivesRestart`.
- `TestSchemaV2Migrates`: фикстура схемы 2 открывается, данные читаются, `user_version = 3`.
- Существующие зелёные: `TestRotation`, `TestProcessRestart`, `TestUnknownSchemaAndOversizedCiphertext`.

**Документация.**
- `docs/console/state.md:79-81`: бюджет теперь контролируется, ошибка `ErrRotationRequired`, порядок ротации.
- `MIGRATION.md`, подраздел `### CO-8: state schema 3`: схема автоматически мигрирует, после исчерпания нужна ротация ключа истории.

**Команды проверки.**
```sh
source /home/user/llmguard-research/env-audit.sh <worktree>
go test ./console/store/...
go test -race ./console/store/ -run 'Budget|Rotation|Restart|Publish'
go test ./cmd/llm-guard/ -run 'History'
go test ./plugins/cliproxy/internal/history/...
```

**Приёмка.**
- Тесты зелёные.
- Горячий путь `Publish` получает один дополнительный `UPSERT` в уже открытой транзакции. Если в пакете есть бенчмарк `Publish`, указать цифры до и после.

---

## Поток CO-9: устойчивая запись правил и страница истории

**Цель.** [LOW-CON-16](../03-console-storage-ui.md), раздел `## LOW-CON-16`:
- п.5: `fsync` каталога после атомарной замены в `rulesmgr`;
- п.10: `useFetch` не вызывается в цикле в `ui/web/history.js`.

**Зависит от CO-4:** оба правят `console/rulesmgr/console.go`.

**Сознательно НЕ делаем:** проверку `doc.find` (п.6, не баг), полную переделку `history.js`.

**Владение:** `console/rulesmgr/console.go` (`installConsole`, `replaceAtomic`), `promote.go` (`installProjectFile`), `pack_store.go` (заменить ручной sync), `console/ui/web/history.js`, `console/ui/browser.mjs`.

**Дизайн.**
- **`rulesmgr`:**
  - `var syncDir = func(dir string) error { d, err := os.Open(dir); …; return d.Sync() }`.
  - Вызывать после каждого `Rename`, `Link` и `Remove` в трёх функциях и внутри `replaceAtomic`.
  - Ошибка `syncDir` после успешного `Rename` пишется в лог (`slog.Warn`) и не возвращается, как в `pack_store.go:115-118`.
  - Ручной sync в `pack_store.go` заменить на общий.
- **`history.js`:**
  - Выделить компонент `HistoryPage({ rule, before, onNext, last })`, который вызывает `useFetch` один раз.
  - `RuleHistory` рендерит ``pages.map(b => html`<${HistoryPage} key=${b} …/>`)``.

**Регрессионные тесты.**
- `TestInstallSyncsDirectory` (`rulesmgr/console_test.go`): подменить `syncDir` счётчиком; `Save`, промоут и установка пака синхронизируют каталог хотя бы раз на операцию.
- UI: шаг «Показать ещё» на `#/rule-history` в `console/ui/browser.mjs`. Это ручной Playwright-сценарий, исполнитель его не запускает (нужен браузер). Обязательна проверка `node --test console/ui/transport.test.mjs`.

**Команды проверки.**
```sh
source /home/user/llmguard-research/env-audit.sh <worktree>
go test ./console/rulesmgr/...
node --test console/ui/transport.test.mjs
node --check console/ui/web/history.js
```

**Приёмка.** Тесты зелёные, `history.js` синтаксически валиден, хуков в `.map` нет.

## §5 Вопросы

1. **Миграция соли журнала (CO-1).**
   - План переносит существующую соль из `meta` в `fingerprint.key`, поэтому вердикты и счётчики сохраняются. Отпечатки в старых бэкапах `journal.db` v0.1.0 остаются перебираемыми с этой солью.
   - Альтернатива: при миграции генерировать новый ключ и удалять `verdicts` и отпечатки в `hits`. Это потеря данных разметки, зато полный разрыв со старыми бэкапами.
   - **Решение владельца:** оставляем перенос (рекомендация) или делаем ротацию?
2. **Сессии (CO-5).**
   - Выход становится «для всех сессий процесса», после перезапуска хоста нужен вход, срок cookie — 7 дней.
   - Устраивает ли это владельца, или нужен срок 30 дней?
   - Отзыв по одной сессии план сознательно не делает.
3. **SEC-CON-08, правило B (CO-4).**
   - План вырезает исключения из YAML слоёв в `rulesmgr` (`SpecWithoutExceptions`).
   - Системнее был бы флаг `engine.PolicySpec.IgnoreExceptions` в движке, но это правка модуля `engine` и его релиза, которую ведёт план 02.
   - Если владелец предпочитает флаг движка, CO-4 ждёт поток плана 02, и это требование переносится туда.
4. **`MIGRATION.md`.**
   - Его правят потоки всех четырёх планов.
   - Предлагаю общий раздел `## Исправления аудита v0.1.0` с подразделами по потокам; заголовок раздела создаёт первый слитый поток.
   - Координатору стоит решить, ведёт ли раздел один интеграционный шаг.
5. **SEC-CON-07 (CO-6).** Приоритет понижен до P3: URL задаёт только оператор. Если владелец считает, что источники сборок могут прийти от недоверенной стороны, поток стоит поднять до P2. Объём работы не меняется.
