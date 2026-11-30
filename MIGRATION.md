# Миграция на движок engine, консоль console и плагин CPA

Это сводка ломающих изменений между `main` 2069500 и выпуском с модулями
`engine`, `console` и `plugins/cliproxy`. Каждый пункт содержит, что было, что
стало и как перенести конфигурацию. Подробности — в разделах документации,
на которые ведут ссылки, и в отчётах потоков `docs/research/engine-extraction/impl/`.

Общее правило выпуска: **если запрос нельзя защитить, он не уходит**. Почти
каждое изменение ниже закрывает путь, по которому раньше данные уходили
провайдеру без маскирования.

Содержание:

1. [Прокси: обработка запросов](#1-прокси-обработка-запросов)
2. [Прокси: история продолжений](#2-прокси-история-продолжений)
3. [Прокси: журнал, консоль и правила](#3-прокси-журнал-консоль-и-правила)
   ([3.3. Журнал](#33-журнал): шифрование schema 2 → 4, ключи журнала, доступ к телам)
4. [Плагин CPA](#4-плагин-cpa)
5. [Для разработчиков: модули, пакеты и API](#5-для-разработчиков-модули-пакеты-и-api)
6. [Решения владельца](#6-решения-владельца)

## 1. Прокси: обработка запросов

### 1.1. `on_unsupported: block` по умолчанию, лимиты от размера тела

**Было.** По умолчанию `pass`: запрос сверх бюджета детектора (около 70 KB логов
или 850 KB кода) уходил провайдеру немаскированным с ответом 200. Лимиты были
абсолютными, а `max_scan_bytes` считался как «длина × число правил».

**Стало.** По умолчанию `block`: HTTP 422 (413 для размера) с причиной,
провайдер не получает ни байта. `max_scan_bytes` и `max_candidates` растут с
размером тела: `min(hard_cap, base + per_kib × KiB)`. Значения по умолчанию
рассчитаны на истории около 2 MiB кода и логов.

```yaml
# было
on_unsupported: pass          # или не задано
work:
  accounting: measured
  max_scan_bytes: 33554432
  max_candidates: 8192

# стало: обычно достаточно удалить work целиком
on_unsupported: block         # по умолчанию; pass — только осознанно, с предупреждением на каждый запрос
work:
  max_scan_bytes: {base: 4194304, per_kib: 65536, hard_cap: 268435456}   # значения по умолчанию
  max_candidates: {base: 8192, per_kib: 256, hard_cap: 524288}
```

Число вместо `{base, per_kib, hard_cap}` не загружается (`work.max_candidates is
now a size-scaled limit`). Прежнее `N` соответствует `{base: N, per_kib: 0,
hard_cap: N}`. Счётчики `max_item_hash_bytes`, `max_field_hash_bytes`,
`max_new_text_bytes`, `max_occurrences`, `max_output_bytes` действуют всегда.
См. [Бюджет работы](docs/configuration.md#бюджет-работы).

### 1.2. Только measured

**Было.** `work.accounting: legacy | measured`, по умолчанию legacy.

**Стало.** Ключ удалён: учёт всегда физический (прочитанные байты, кандидаты) с
быстрым поиском по якорям. Конфигурация с ключом не загружается
(`work.accounting was removed`).

```yaml
# было
work: {accounting: legacy}
# стало
work: {}            # ключ удалить
```

### 1.3. Совместимые пути, нормализация путей, методы

**Было.** POST на `/v1/chat/completions`, `/v1/responses`, `/v1/messages` и пути
Gemini у хоста вне каталога защищался, только если тело оказывалось JSON нужной
формы; иначе уходил как есть. Путь сравнивался точно, проверялся только точный
`POST`.

**Стало.** Список совместимых путей — раздел `compatible:` каталога эндпоинтов,
решение принимается до чтения тела. Всё, что на них нельзя замаскировать,
получает отказ (`format_conflict`, `unsupported_media_type`, `body_limit`,
`invalid_json`) с записью в журнал. Путь сравнивается после шагов
`path_normalize` (общая политика для `endpoints` и `compatible`), метод — без
учёта регистра. Запрос с телом к защищаемой операции проверяется любым методом;
без тела пропускаются только `uninspected_methods`.

```yaml
# было: политик не было
# стало (встроенные значения; endpoints.d/*.yaml может задать их заново целым списком)
path_normalize: [decode_percent, resolve_dots, collapse_slashes, trim_trailing_slash, fold_case]
uninspected_methods: [GET, HEAD, OPTIONS]
```

Промежуточные сборки инициативы называли первую политику `compatible_normalize`;
этот ключ не загружается, переименуйте его в `path_normalize`.

Сервисы, не являющиеся AI API, на совместимых путях исключаются через
`intercept.bypass`. См. [Совместимые пути](docs/configuration.md#совместимые-пути)
и [Политика сопоставления](docs/configuration.md#политика-сопоставления-пути-и-методы).

### 1.4. CONNECT: 421 и HTTP внутри туннеля

**Было.** Внутри `CONNECT` маршрутизация шла по цели туннеля, а решение о защите —
по `Host`. Короткий или разбитый на части HTTP мог уйти сырым туннелем.

**Стало.** Обычный HTTP внутри `CONNECT` всегда проходит проверки прокси. Запрос,
чей `Host` или абсолютный URL называет другой адрес, чем цель `CONNECT`,
получает HTTP 421 `{"reason":"misdirected_request"}` и провайдеру не уходит.
Настройки нет: клиенту нужно слать `Host`, совпадающий с целью туннеля.

### 1.5. WebSocket

**Было.** Любой не-POST, в том числе upgrade, проходил молча.

**Стало.**
- WebSocket к эндпоинтам Responses (OpenAI, Azure, xAI, ChatGPT Codex и
  совместимые `/v1/responses`, `/openai/v1/responses`) **маскируется** так же,
  как HTTP. Вернуть отказ настройкой нельзя.
- Upgrade к остальным операциям из каталога отклоняется
  (`websocket_unsupported`; при `pass` — проходит с записью в журнал).
- Внутри сессии неизвестное сообщение при `block` закрывает её кодом 1008.
- Действие сообщения — объект, а не строка.

```yaml
# было: протоколов WebSocket не было
# стало (endpoints.d/team.yaml)
endpoints:
  - {id: team, url: 'https://llm.corp.example/v1/responses', format: openai-responses, websocket: openai-responses}
websocket:                     # свой протокол — только если клиент шлёт типы сверх встроенных
  - id: team-ws
    format: openai-responses
    type_field: type
    client:
      response.create: {action: mask}      # строковая форма `response.create: mask` не загружается
      response.custom: {action: mask}
    end: [response.completed, response.failed, response.incomplete, error]
```

См. [WebSocket](docs/configuration.md#websocket) и
[Миграция: WebSocket Responses](docs/configuration.md#миграция-websocket-responses).

### 1.6. Реестр членов запроса: metadata и прочие поля

**Было.** Читались только сообщения и инструменты. `metadata`, `user`,
`stop_sequences`, `labels`, описания схем ответа и неизвестные члены верхнего
уровня уходили как есть.

**Стало.** Члены верхнего уровня всех четырёх форматов описывает реестр движка:
текст маскируется, идентификаторы (`previous_response_id`, `conversation`,
`prompt.id`, `container`, `thread`, `cachedContent`) проверяются по форме,
опции не читаются, а член вне реестра читается целиком. Неизвестный тип части
содержимого и член неожиданной формы отклоняются (`unsupported_input`).
Настройки нет. Клиент, который кладёт в `metadata` не строки, получает 422.

### 1.7. Учётные данные для провайдера: `provider_credentials`

**Было.** Токен MCP-сервера (`mcp_servers[].authorization_token`, `authorization`
и `headers` MCP-инструмента Responses, `apiKeyString` Vertex) маскировался как
обычный секрет: MCP-сервер получал маркер и отказывал.

**Стало.** Такие значения уходят провайдеру как есть и никогда не попадают в журнал
(там `"[provider_credential]"`). Отклонить их можно политикой.

```yaml
# стало
provider_credentials: allow   # по умолчанию; block — отказ запроса с таким значением (provider_credential)
```

### 1.8. Сбой observe-правил

**Было.** Прокси пропускал сбой observe-прохода молча (отладочный лог и флаг в
записи журнала).

**Стало.** Поведение то же — best-effort, ключа в прокси нет, — но причина видна:
Coverage обмена получает `observe_skipped: <код>`, маскирование остаётся в силе.
Строгий режим есть только в плагине CPA: `failure.observe_strict: true` (см. 4.1).

### 1.9. Операции вне каталога: отказ по умолчанию

**Было.** Защищались только операции из каталога. Любой другой запрос с телом
на хост провайдера уходил как есть: `/v1/messages/count_tokens` (Claude Code),
`/v1/responses/compact` (Codex), `conversations`, `completions`, `embeddings`,
Gemini `:countTokens`, WebSocket `/v1/realtime`.

**Стало.** Хост любой записи `endpoints` — хост провайдера. Запрос к нему с
телом или WebSocket-upgrade к операции вне каталога отклоняется
(`unregistered_operation`, HTTP 422 при `on_unsupported: block`). Операции, которыми
пользуются агенты, внесены в каталог и маскируются: `count_tokens`,
`responses/compact` и `input_tokens`, Codex `compact`, conversations,
completions и FIM, embeddings, Gemini `countTokens`/`embedContent`, Claude на
Vertex AI. Восстанавливаются ответы генерации и completions/FIM, остальные доставляются как есть. Файлы и пакеты
(загрузки, batches) отклоняются (`file_operation`).

```yaml
# стало
file_operations: block        # по умолчанию; allow — пропускать загрузки и пакеты без маскирования
```

```yaml
# endpoints.d/local.yaml: операция без пользовательских данных на хосте провайдера
uninspected_operations:
  - {id: team-health, url: 'https://llm.corp.example:8443/health', methods: [POST]}
```

Хост, на котором рядом с AI API работают другие сервисы, после добавления
записи в `endpoints.d/` защищается целиком. Подробнее —
[Операции провайдера](docs/configuration.md#операции-провайдера-и-отказ-по-умолчанию).

Вызовы Codex CLI на `chatgpt.com` помимо `codex/responses` (облачные задачи
`wham/tasks`, usage, настройки, memories, аналитика) и телеметрия, флаги,
метрики и отзывы Claude Code (`api/event_logging`, `api/eval`,
`api/claude_code/metrics`, `api/claude_cli_feedback`) маскируются как
JSON-документы (формат `json`: каждое строковое значение проверяется
правилами). Ответы устаревших completions и FIM восстанавливаются.

Так же объявлены остальные вызовы Codex: `record` (транскрипт realtime),
`runtime`, `plugins`, `api.chatgpt.com` turn-costs, OTLP на `ab.chatgpt.com`,
Codex для ChatGPT Gov на `gov.chatgpt.com`. Также объявлены вызовы аккаунта
Claude Code (`oauth/*`, onboarding, `privacy-consents`). OTLP в protobuf
прочитать нельзя, и он отклоняется (`unsupported_media_type`). Телеметрию Codex
можно выключить в `~/.codex/config.toml`: `[analytics] enabled = false`.

Остальной веб ChatGPT на `chatgpt.com` получает отказ. `intercept.bypass:
['chatgpt.com']` снимает защиту со всего хоста, включая Codex. Чтобы
пользоваться вебом ChatGPT без прокси, исключите `chatgpt.com` в настройках
прокси браузера, а не в `intercept.bypass`.

## 2. Прокси: история продолжений

### 2.1. Scope истории: `state.tenant`, `trusted_client`, бэкенд

**Было.** Проект истории — HMAC от `LLM_GUARD_PROJECT_KEY`: смена ключа теряла
историю. Бэкенд не учитывался.

**Стало.** История изолирована тройкой «tenant, клиент, бэкенд»: `state.tenant`,
`trusted_client` и несекретный SHA-256 формата, адреса провайдера и учётных
данных из политики `credentials` реестра эндпоинтов. Без `trusted_client`
продолжения выключены (HTTP 422, WebSocket — закрытие 1008 `missing_parent`),
поэтому все готовые профили, включая публичный режим `scripts/run-public.sh`,
задают его явно: один владелец на прокси. Существующая история в памяти не
переносится.

```yaml
# было
state: {session_ttl: 24h}
# стало
trusted_client: local-single-user   # без него продолжения отклоняются
state:
  session_ttl: 24h
  tenant: default                   # постоянное пространство имён
  store: memory                     # memory | sqlite
  # path: /var/lib/llm-guard/history.sqlite
```

Для `store: sqlite` нужны `LLM_GUARD_HISTORY_KEY`, `LLM_GUARD_HISTORY_INDEX_KEY`
(и `LLM_GUARD_HISTORY_KEY_PREVIOUS` при ротации). Все ключи и ключ маркеров
обязаны различаться. См. [История продолжений](docs/configuration.md#история-продолжений)
и [docs/console/state.md](docs/console/state.md).

### 2.2. `backend_required`

**Было.** Запрос без учётных данных делил общую анонимную историю.

**Стало.** Запрос без учётных данных или с неоднозначными (повторённый заголовок,
userinfo вместе с `Authorization`) не имеет бэкенда: продолжение отклоняется
(`backend_required`), история для него не публикуется. Учётные данные, из
которых строится бэкенд, задаёт политика `credentials` реестра:

```yaml
# endpoints.d/team.yaml, стало
credentials:                     # встроенные значения; список должен быть полным для шлюза
  headers: [Authorization, X-Api-Key, Api-Key, X-Goog-Api-Key, OpenAI-Organization, OpenAI-Project]
  query: [key]
  userinfo: Authorization
```

### 2.3. `missing_parent`

**Было.** Продолжение, чей родитель неизвестен (перезапуск с памятью, истёкший
`session_ttl`), уходило провайдеру маскированным как новый разговор; маркеры
родителя в ответе не восстанавливались.

**Стало.** Отказ `missing_parent` (или `history_unavailable`), HTTP 422 при `block`.
Клиент начинает разговор заново. Чтобы история переживала перезапуск,
используйте `state.store: sqlite`.

## 3. Прокси: журнал, консоль и правила

### 3.1. Ключ локальной консоли

**Было.** Локальная консоль на `127.0.0.1:9081` открывалась без ключа.

**Стало.** Консоль закрыта ключом в любом режиме, loopback не исключение.
`LLM_GUARD_ADMIN_KEY`, а в локальном режиме без него — ключ из файла
`ca_dir/console.key` (0600): выведенный из `LLM_GUARD_PROJECT_KEY`, а без ключа
проекта — случайный, но сохранённый между перезапусками. Ключ печатается в
stderr только при создании или смене файла, не на каждом старте; повторно его
показывает явное чтение файла (`cat <ca_dir>/console.key`). Скрипты передают
`Authorization: Bearer <ключ>`. Браузер по HTTP на loopback держит ключ только
в памяти вкладки (после перезагрузки вход заново), по HTTPS получает cookie на
30 дней. Мутации по cookie требуют `X-CSRF-Token`. Выход удаляет cookie из
браузера, серверного отзыва в v0 нет: копия cookie действует до срока или смены
ключа консоли. `X-LLM-Guard-Actor` — подпись, а не удостоверенная личность:
аудит пишет субъект `L:console-key`. Подробно — [configuration, «Журнал и консоль»](docs/configuration.md#журнал-и-консоль).

```sh
# было
curl http://127.0.0.1:9081/api/v1/rules
# стало
curl -H "Authorization: Bearer $(cat <ca_dir>/console.key)" 'http://127.0.0.1:9081/api/v1/…'
```

### 3.2. API консоли `/api/v1` по контракту S3

**Было.** Динамические пути (`/api/v1/rules/<id>/analytics`), свои DTO.

**Стало.** Точные пути с query, Meta (`schema`, `instance_id`), новые ошибки,
курсоры и CAS: каждая мутация требует `expected_revision`, сохранение и удаление
правила — ещё `expected_version`, применение пакета и promote — digest превью.
Отдельная область `reveal` открывает оригиналы. Совместимость с прежним JS не
обещается. См. [docs/console/contract.md](docs/console/contract.md).

### 3.3. Журнал

- [3.3.1. Шифрование журнала: schema 2 → 4](#331-шифрование-журнала-schema-2--4)
- [3.3.2. Ключи журнала вне каталога журнала](#332-ключи-журнала-вне-каталога-журнала)
- [3.3.3. Доступ к телам и Go API журнала](#333-доступ-к-телам-и-go-api-журнала)
- [3.3.4. Содержимое записей](#334-содержимое-записей)
- [3.3.5. Что не работает на сохранённых записях](#335-что-не-работает-на-сохранённых-записях)

Полная процедура переноса ключей, ротации и восстановления backups —
[docs/console/journal.md](docs/console/journal.md).

#### 3.3.1. Шифрование журнала: schema 2 → 4

**Было.** Журнал (schema 2) хранил оригиналы открытым текстом: четыре тела
обмена, Original и Path находок, HTTP-путь и YAML-версии правил. Журнал с
другой схемой таблиц сбрасывался молча.

**Стало.** Оригиналы по умолчанию по-прежнему сохраняются, но всё перечисленное
зашифровано AES-256-GCM (schema 4). Журнал другой схемы не сбрасывается:
запуск останавливается.
- Schema 2 не открывается и автоматически не переносится: старые записи
  удаляются явно, вместе с verdicts и fingerprint salt.
- Schema 3 (промежуточный журнал S18) обновляется до schema 4 автоматически:
  добавляются счётчики `epoch_usage` и `epoch_heads`, ciphertext не меняется
  (кодек и AAD версии 3). Старые бинарники schema 4 отвергают и бюджет nonce
  обойти не могут.
- FileKeys ротирует ключ эпохи автоматически до 2²⁴ seals. Старая эпоха
  без достоверного счётчика остаётся только для чтения: перед новой записью
  создаётся свежий ключ. Внешнему провайдеру ключей нужен `NewEpoch` или смена
  `Current` при `ErrRotationRequired`.
- Все подключения SQLite — `synchronous=FULL`, `temp_store=MEMORY`.

**Перенос.** Остановите все хосты и удалите открытые оригиналы командой из
корня репозитория (`--key-dir` для `clear-legacy` не нужен):

```sh
# было: schema 2, оригиналы открытым текстом
# стало: пустой журнал; следующий запуск создаёт schema 4
go run ./console/cmd/journal-maintain --dir <journal.dir> --action clear-legacy --confirm-delete-plaintext
```

Очистка необратима. Не оставляйте рядом plaintext-копию старой БД; старым
резервным копиям и снапшотам нужна отдельная политика удаления.

#### 3.3.2. Ключи журнала вне каталога журнала

**Было.** Отдельных ключей журнала не было; промежуточный журнал S18 держал их
в `journal.dir/keys`.

**Стало.** Прокси и CPA используют независимые случайные файлы
`journal.key_dir/journal-<epoch>.key`, каталог 0700, ключи 0600. Каталог ключей
обязан лежать вне `journal.dir`, в том числе через symlink; Open отказывает,
пока прежний `journal.dir/keys` непуст. Ключи истории, индексов и маркеров не
переиспользуются.

| Ключ | Прокси | Плагин CPA |
|---|---|---|
| `journal.key_dir` | `<родитель ca_dir>/.llm-guard-keys/journal` | `data_dir/keys/journal` (явное значение — относительно `data_dir`) |
| `journal.key_epoch` | `"1"` | `"1"` |

**Перенос.** Остановите хосты, переместите прежний `journal.dir/keys` целиком
и укажите путь, сохранив прежний `key_epoch`:

```yaml
# было (промежуточный журнал S18): ключи в .llm-guard-journal/keys
journal: {enabled: true, dir: .llm-guard-journal}
# стало
journal: {enabled: true, dir: .llm-guard-journal, key_dir: /secure/llm-guard/journal-keys, key_epoch: "1"}
```

Резервируйте ключи и БД раздельно: БД без ключей бесполезна, вместе с ними —
опасна.

#### 3.3.3. Доступ к телам и Go API журнала

**Было.** Тела, в том числе SentRequest как «безопасный masked view», и
`journal.rule_version` читались с областью read; прямой `journal.Store` отдавал
оригиналы.

**Стало.**
- Без области reveal тела не расшифровываются, включая SentRequest;
  `journal.rule_version` тоже требует reveal. Списки и счётчики доступны с read.
- Отсутствующий ключ даёт ошибку unavailable, повреждённый ciphertext — ошибку
  аутентификации, а не пустое тело.
- Прямой `journal.Store` по умолчанию возвращает метаданные; оригиналы —
  только с явным `WithOriginals` после проверки reveal. Сервисы консоли
  адаптированы.
- `journal-maintain` требует `--key-dir` (кроме `clear-legacy`); `epochs`
  выдаёт `active_epoch` и `references`. Сбой Rewrap сразу виден в логах и в
  health status.

**Перенос.** Скрипты, читавшие тела с ключом read, получают reveal-доступ;
Go-код, которому нужны оригиналы, передаёт `WithOriginals`.

#### 3.3.4. Содержимое записей

**Было → стало** (по сравнению с `main`):
- Версия правил записи — ревизия политики движка (SHA-256 правил и настроек).
- Без `store_originals` и при `store_bodies: false` находки записываются без
  маркера замены.
- У отклонённого запроса нет тела локального ответа `{"reason":…}`; у
  пропущенного (`pass`) нет тел ответа; ответ провайдера не 2xx помечается
  `partial`.
- Стоимость правил считается по политике, через которую идут обмены, с момента
  её загрузки.

#### 3.3.5. Что не работает на сохранённых записях

Журнал прежнего формата не переносится (п. 3.3.1), но и в новом журнале не
каждая запись пригодна для всех операций:
- **фрагмент находки** (`hit-snippet`) строится только по декодированным
  координатам находки. Запись без них (`decoded_start/end` = 0) остаётся в
  списке и деталях, но фрагмент отвечает 404 `snippet_unavailable`: по
  wire-смещениям он больше не угадывается;
- **прогон по журналу** (backtest, предпросмотр пакета) пропускает запись, а
  не считает её чистой: тело без оригинала или без reveal-доступа
  (`original_unavailable`), усечённое по лимиту 128 KiB (`truncated`), с частью
  содержимого, которую обходчик не знает (`unsupported_input`). Сколько и почему
  пропущено — `skip_reasons` в ответе `rule-drafts/backtest` и
  `rule-packs/preview` (`SkipReasons` в контракте консоли), рядом `skipped`.
  Пересоздавать журнал из-за этого не нужно.

### 3.4. Ревизия правил закрепляется при чтении тела

**Было.** На заголовках запроса.

**Стало.** При `Begin`, то есть при чтении тела: правила, сохранённые между
заголовками и телом, уже действуют. Таблица эндпоинтов — по-прежнему на
заголовках. Настройки нет.

### 3.5. Координаты без учёта регистра

`coordinates_dms` и `coordinates_grid` больше не ищут строчные полушария, квадраты
и Plus Codes и единицу `d`. Прежнее поведение ценой скорости:

```yaml
rules:
  - {id: coordinates_grid, override: true, flags: [IGNORECASE], examples: {}}
  - {id: coordinates_dms, override: true, flags: [IGNORECASE], examples: {}}
```

### 3.6. Встроенные правила переехали

**Было.** `rules/*.yaml` в корне репозитория.

**Стало.** `engine/internal/builtin/*.yaml`, вшиты в модуль движка. Свои правила
по-прежнему лежат в `rules.d/` проекта, их формат не менялся.

## 4. Плагин CPA

Модуль новый; ниже — изменения относительно промежуточных версий плагина и то,
что отличает его от прокси.

### 4.1. `failure.observe_strict`

```yaml
# было
failure: {observe_best_effort: true}
# стало: ключ с обратным смыслом и обратным значением по умолчанию
failure: {observe_strict: false}     # по умолчанию; true — отказ при сбое observe-правил
```

Старый ключ отклоняется как ошибка конфигурации (плагин не готов и отказывает).

### 4.2. Аудит и журнал

`failure.audit_required: true` означает долговечную синхронную запись и требует
`journal.store: console` (новые `journal.dir`, `journal.ttl`,
`journal.audit_timeout`, `journal.audit_concurrency`). Раньше он лишь ставил
событие в очередь.

### 4.3. Учётные данные, `backend_required`, `history.backend`

- Backend истории — идентичность credential, которую аттестует хост (патч S4c).
  `history.backend` — только откат для стокового CPA.
- Клиенты без API-ключа (пустой `caller_scope`) не делят общую историю:
  ответы не публикуются, продолжения отклоняются (`backend_required`).
- Продолжение на другом credential — 409 `continuation_credential_mismatch`.
  Переход со стокового CPA на патченный — это ротация истории.

```yaml
# стоковый CPA: ручная аттестация
history: {store: sqlite, backend: team-openai}
# патченный CPA (dbe641f + git am 0001–0009): backend не нужен
history: {store: sqlite}
```

### 4.4. Ключи и сборка

- Ключи `data_dir` с правами шире 0600 отвергаются.
- Продовая `.so` собирается только `plugins/cliproxy/scripts/build.sh`: он
  оставляет экспортированным один `cliproxy_plugin_init` и проверяет это `nm -D`.
- Портал L требует ключ из окружения (`portal.key_env`) длиной не менее 32 байт
  даже на loopback; S — HTTPS и отдельный origin MC; M — ABI schema ≥ 6.
- Стоимость правил на странице портала теперь считается по опубликованной
  политике движка; раньше она мерила неиспользуемый детектор менеджера правил и
  показывала нули.

## 5. Для разработчиков: модули, пакеты и API

### 5.1. Модули

| Было | Стало |
|---|---|
| один модуль `llm-guard` | `llm-guard` (прокси), `github.com/andreeyka/llm-guard/engine`, `…/console`, `…/plugins/cliproxy`; `go.work` только для разработки |
| `llm-guard/internal/{catalog,detect,domain,maskcore,protocol,…}` | `engine/internal/…` — закрыто, импорт вне модуля engine не компилируется |
| `llm-guard/rules` | `engine/internal/builtin`; публично — `rules.FS` |
| `llm-guard/internal/{inspector,journal,alerts,rulehistory,rulesmgr,rulebundle,endpoints}` | `github.com/andreeyka/llm-guard/console/<pkg>` |

### 5.2. Публичный API вместо ядра

Всё, что раньше брали из ядра, теперь — `engine` или `engine/rules`
([контракт, «engine/rules: модель правил»](docs/engine/contract.md#enginerules-модель-правил)):

| Было | Стало |
|---|---|
| `guard.Turn.Mask/Restore`, `protocol.WireStream` | `engine.Exchange` (Begin, Mask, Restore, StartStream/Push, Finish) |
| `state.History` | `engine.StateStore`, `engine.NewMemoryStore` → `(*MemoryStore, error)` с `Prune`; durable — `console/store` |
| `domain.WorkLimits`, `domain.DefaultWorkPolicy` | `engine.BudgetPolicy`, `engine.DefaultBudget()`; бюджет обязателен, нули — ошибка |
| `detect.Engine.Detect` (превью, редактор, replay) | `engine.Engine.Evaluate` (replay, examples, draft, private copy, editor) |
| `catalog.Rule`, `catalog.Exception`, `catalog.LayerFile`, `catalog.DecodeRule`, … | `rules.Rule`, `rules.Exception`, `rules.LayerFile`, `rules.DecodeRule`, … |
| `domain.RuleID`, `RuleAction`, `Enforce/Observe/Disabled`, `Category`, `EntityType` | `rules.RuleID`, `rules.RuleAction`, `rules.Enforce/Observe/Disabled`, `rules.Category`, `rules.EntityType` |
| `domain.WireFormat*` | `engine.Format` (`OpenAIChat`, `OpenAIResponses`, `Claude`, `Gemini`) |
| `domain.Shadowed` в журнале | `journal.Shadowed` (тот же JSON) |
| `ruleset.Compile`, `ruleset.Set` | `rules.Compile`, `rules.Set` (без детектора) |
| `detect.New(catalog)` для проверки правила | `rules.Validate(catalog)` |
| `rulesmgr.Manager.Engine()`, `Manager.Costs()` | удалены; стоимость — `rulesmgr.CostsOf(policy.Costs(), compiled)` |
| `FailurePolicy.ObserveBestEffort` | `FailurePolicy.ObserveStrict` |
| `catalog.RegexFlag`, `Boundary`, `Specificity`, `Check`, `Examples`, `domain.Structure` и другие вложенные типы модели | `rules.RegexFlag`, `rules.Boundary`, `rules.Specificity`, `rules.Check`, `rules.Examples`, `rules.Structure`, … — у каждого типа модели есть публичное имя |
| `console.ManagementIdentity`, `console.ScopedIdentity` (всегда `ErrNotImplemented`) | удалены; M — `portal.CPA` с principal, проверенным хостом, S — `portal.Broker` |

Поверхность `engine/rules` в v0 — псевдонимы типов ядра вместе с их методами
(`Catalog.Apply/Clone/Index/EffectiveYAML`, `Rule.Validate/EntityTypes`,
`Exception.Compile`, YAML-методы). Она перечислена в контракте и закреплена
тестом `TestPublicSurface`: любое её изменение — осознанное и попадает сюда.
В v0.2 планируется переход на собственные DTO без методов ядра.

### 5.3. Прочее

- `guard.New(cfg, rules, key []byte, guard.Services{State, Journal, Fingerprinter, Capture})`
  вместо `New(cfg, rules, state.History, domain.SessionKey)` и `WithEvents`.
- `config.Work` → `config.WorkConfig` (uint64), `Config.Budget()`;
  `config.State` → `config.StateConfig`; `config.ProjectKey` возвращает `[]byte`.
- `config.AlertsConfig` → `alerts.Config`; `config.{RemoteConfig,PackConfig,SourceInterval}`
  → `rulebundle.{Remote,Pack,Interval}`.
- `rulesmgr.Draft{Candidate, Current *Snapshot; Alone engine.PolicySpec}`;
  `rulesmgr.Snapshot` встраивает `rules.Set`.
- EndpointID обязателен и проверяется по синтаксису (без `*`); хосты без своей
  таблицы берут `engine.DefaultEndpoint`.
- Тесты движка запускаются из `engine/` (`go test ./...` в корне их не включает).
- `console.HealthStatus.PolicyRevision` (`policy_revision`) — ревизия политики
  движка рядом с `revision` (ревизией исходников правил).

## 6. Решения владельца

Рекомендации финальной архитектурной рецензии
([final-architecture-review.md](docs/research/engine-extraction/impl/final-architecture-review.md), §6)
и то, как выпуск их реализует. Пункт без пометки «реализовано» ждёт явного
решения владельца; поведение по умолчанию описано как есть.

| Вопрос | Поведение выпуска | Рекомендация |
|---|---|---|
| `missing_parent` после TTL, перезапуска, смены scope | реализовано: fail-closed, HTTP 422, клиент начинает разговор заново (п. 2.3) | оставить. Неявного «нового разговора» нет: провайдер продолжил бы старую историю, а движок потерял её mappings, и повтор запроса не поможет. UI и ошибка предлагают новый диалог. Полная история Messages без parent ID не затронута |
| `trusted_client` по умолчанию | реализовано: в коде не задан, без него продолжения выключены (п. 2.1). Все готовые профили задают его явно: `config.example.yaml` — `local-single-user`; `config.public.example.yaml`, `config.production.example.yaml` и `config.yaml`, который пишет `scripts/run-public.sh` (`TRUSTED_CLIENT`, по умолчанию `owner`), — один владелец на прокси. Продолжения по HTTP и внутри WebSocket-сессии в публичном профиле проверяет `TestPublicProfileContinues`; разные учётные данные провайдера там же остаются изолированными | не вводить общий анонимный клиент. Локальный однопользовательский профиль — явное стабильное имя, публичный и продакшн — прокси на владельца. Заголовку клиента автоматически не доверять |
| `state.store`: memory или sqlite | реализовано: по умолчанию `memory`; готовый профиль продакшна `config.production.example.yaml` с `sqlite` не стартует без всех ключей истории, разных между собой и с ключом проекта (`TestProductionProfileRequiresKeys`) | sqlite для продакшна и клиентов с продолжениями Responses. Молча не включать: нужны ключи, их резервная копия отдельно от файла и срок хранения. TTL и смена credential продолжают действовать |
| Две ревизии: политики и исходников | реализовано: статус консоли отдаёт `revision` (исходники, `rules.Set.Revision`) и `policy_revision` (политика движка); записи журнала хранят ревизию политики, по которой маскировался обмен; изменения правил сверяются по ревизии исходников | не смешивать под одним полем в фильтрах и аналитике. CAS — ревизия исходников, аудит обменов — ревизия политики. Соответствие пары фиксирует публикация: хост компилирует политику из того же снимка (`generation` прокси, `realEngine` плагина). Фильтр «обмены текущей версии» — по `policy_revision` |
| Псевдонимы `engine/rules` перед v0 | реализовано: все типы модели названы публично, method set перечислен в контракте, `TestPublicSurface` и внешний потребитель в `check-engine-module.sh` | принять для v0.1; собственные DTO — v0.2 |
| `provider_credentials` | реализовано: `allow` по умолчанию в прокси и плагине; профиль продакшна — `block`; в журнал значение не попадает никогда (п. 1.7) | `allow` — только когда функция провайдера должна получать служебный credential (MCP и т. п.); режим «никаких секретов в теле провайдеру» — `block`. Исключение видно рядом с общей гарантией маскирования |
| Выход из консоли L, украденная cookie | реализовано: выход удаляет cookie из браузера; копия действует до 30 дней или смены ключа консоли (п. 3.1) | принять для локального single-owner v0. Для удалённого многопользовательского режима — серверный реестр отзыва до такого позиционирования. Не обещать «все сеансы отозваны» |
| Журнал по умолчанию | реализовано: оригиналы, 128 KiB на тело, зашифрованы (schema 4), reveal-доступ к телам | подтвердить владельцу: хранение оригиналов, области reveal и срок хранения. Шифрование журнала не связано с ключами истории |
| Продакшн-профиль CPA | реализовано: [docs/plugins/cliproxy.md, «Развёртывание с чистого checkout»](docs/plugins/cliproxy.md#развёртывание-с-чистого-checkout) | патченный хост (0001–0009) с `required: true` и `strict: required` (или `auto` с аттестацией), доверенные последующие хуки. Стоковый CPA — совместимость с ограниченными гарантиями, не защита при отсутствии плагина. Публикация патчей в upstream — только с отдельного согласия |
| Производительность | замеры S15 — базовая линия, не многочасовая аттестация | до высокой конкурентности в продакшне — soak/cancel-тест на целевой машине, особенно 32 MiB и c-shared |

## Аудит v0.1.0, PL-1: самопроверка маршрутов портала

На stock CPA самопроверка охватывает все зарегистрированные маршруты; при конфликте management- и resource-маршруты M/S отвечают `503`, включая запросы с `X-Management-Key`.
Подробности: [миграция плагина CPA](docs/plugins/cliproxy.md#аудит-v010).

## Аудит v0.1.0, PX-3: WebSocket API форка и ошибки соединения

**Было:** форк сохранял все сообщения обычной WebSocket-сессии в
`WebSocketData.Messages` и вызывал `Addon.WebSocketMessage`; при ошибке
upstream клиент мог получить пустой HTTP 200, а рукопожатие не имело таймаута.

**Стало:** удалены тип `WebSocketMessage`, поле `WebSocketData.Messages` и
колбэк `WebSocketMessage` из `Addon`, `BaseAddon` и `LogAddon`. Нерелейные
сообщения передаются потоком без записи; `Flow.WebSocket` остаётся маркером
сессии, `WebSocketStart` и `WebSocketEnd` сохранены. При отказе upstream в
апгрейде клиент получает HTTP 502 `upstream_refused_upgrade`, при таймауте —
504 `upstream_timeout`, при иной ошибке подключения — 502
`upstream_unavailable`; тело и заголовки upstream не передаются. Таймаут
рукопожатия — 30 секунд, минимальная версия upstream TLS — 1.2.

**Что делать:** пользователям форка убрать чтение `Messages` и старый колбэк;
для обработки сообщений использовать `WebSocketRelayer` / `WebSocketRelay`
с явным `MaxMessageBytes`. Сам llm-guard уже использует этот API, менять его
конфигурацию не требуется. Клиентам учитывать HTTP 502/504 при неудачном
WebSocket-апгрейде вместо прежнего пустого 200.

## Аудит v0.1.0, PX-2: egress без обхода через окружение

**Было:** публичный прокси мог использовать upstream из окружения и передавать
ему разрешение имени и выбор адреса в обход egress-политики; адреса IPv6
с зоной интерфейса могли считаться публичными.

**Стало:** при `DialControl` переменные `HTTPS_PROXY`, `HTTP_PROXY`,
`ALL_PROXY` не используются, а сочетание `Options.Upstream` с `DialControl`
отклоняется при создании прокси. Локальный режим сохраняет прежнее поведение.
Адреса IPv6 с зоной отклоняются общей классификацией `console/egress`;
внутренний `access.Public` удалён, вместо него используется `egress.Public`.

**Что делать:** обеспечьте прямой исходящий доступ публичного прокси к
разрешённым назначениям; не рассчитывайте на upstream из окружения.
Пользователям форка следует убрать сочетание `Upstream` и `DialControl`.
Программный `SetUpstreamProxy` остаётся явным доверенным выбором: конечный
адрес тогда выбирает upstream, и локальная проверка его сокета не заменяет
проверку конечного назначения.

### PX-2: уточнение специальных диапазонов после ревью

**Было:** документационные и некоторые специальные адреса считались публичными.
**Стало:** IPv6 ограничен `2000::/3` с исключением специальных и переходных
диапазонов; TEST-NET и устаревший IPv4 6to4 relay также исключены.
**Что делать:** для намеренного доступа к таким адресам используйте явные
`allow_cidrs`; адреса с зоной запрещены независимо от исключений.

## Аудит v0.1.0, EN-1: целостность потокового восстановления

Исправлено восстановление маркеров и координат в JSON-аргументах инструментов,
разбитых между кадрами потока: порядок полей больше не приводит к потере или
обрезанию восстановленного значения. При обрыве upstream сохраняются точные
удержанные байты, включая SSE-кадр с завершением одиночными CR; после отката
счётчики удержанных байтов и кадров обнуляются. Публичный API и настройки
не изменены, действий при обновлении не требуется.

## Аудит v0.1.0, CO-1: журнал schema 5 и безопасное обслуживание

- Open автоматически мигрирует schema 3 → 4 → 5: value_salt переносится
  из meta в key_dir/fingerprint.key (32 байта, 0600), отпечатки и вердикты
  сохраняются. FileKeys{Dir, Epoch} остаётся самодостаточным; сигнатура Open
  не меняется. Для миграции нужен доступ на запись в key_dir; при отказе
  возвращается обычная ошибка. Миграция не делает VACUUM.
- Включите fingerprint.key в отдельную резервную копию ключей. Потерянный
  или неверный ключ не воссоздаётся; восстановите его из backup.
  Откат бинарника на v0.1.0 невозможен: он не читает schema 5.
- Старые backup journal.db schema 3/4 содержат соль и позволяют перебор
  отпечатков. При возможной утечке остановите хосты, удалите journal.db,
  его WAL/SHM и fingerprint.key и создайте новый журнал. История и вердикты
  будут потеряны; одних новых эпох шифрования недостаточно.
- Собственные KeyProvider должны реализовать FingerprintKey(context.Context)
  ([]byte, error): стабильный независимый 32-байтовый ключ. При миграции
  провайдер должен вернуть прежнюю value_salt.
- Open больше не вызывает Prune. Автоматический TTL применяет только Writer
  хоста (первый тик не позже min(TTL, 1 мин)); без Writer вызывайте Prune явно.
- journal-maintain больше не принимает --ttl. epochs использует новый
  journal.Inspect, не мигрирует и не очищает БД, не требует --key-dir.
  JSON сохраняет active_epoch и references, добавляет schema_version и usage.
  rewrap сохраняет старые записи и требует существующий ключ целевой эпохи:
  сначала переключите хост на соответствующий key_epoch.
- Если миграция сообщает о занятом fingerprint checkpoint, schema 5 уже
  закоммичена, но очистка старых страниц ещё не подтверждена. Остановите других
  читателей и повторите запуск: Open повторяет checkpoint до успешного
  завершения, не создавая новый ключ.

## Аудит v0.1.0, PX-10: проверка ACME и атомарный кэш

**Было:** `tls.acme_ip.ip` принимал некоторые специальные и непубличные
адреса; `directory` допускал учётные данные и хосты `.`/`..`, способные
изменить расположение кэша. Запись секретных файлов не синхронизировалась
с диском.

**Стало:** IP проверяется общей политикой `console/egress`: адреса с зоной
запрещены, IPv6 допускается только из `2000::/3` с исключением специальных
диапазонов. Адреса из документационных и специальных диапазонов в
`tls.acme_ip.ip` теперь отклоняются, включая `192.0.2.0/24`, `198.51.100.0/24`
и `203.0.113.0/24`: заглушку `203.0.113.10` в примерах конфигурации необходимо
заменить публичным IP сервера. Directory должен быть HTTPS URL без учётных
данных, с непустым хостом, отличным от `.`/`..` и без разделителей пути. URL локального тестового
CA, например `https://127.0.0.1:14000/dir`, остаётся допустимым. Файлы кэша
заменяются атомарно с правами `0600` и синхронизацией файла и каталога;
ошибки синхронизации возвращаются вызывающему коду.

**Что делать:** укажите публичный IP и корректный URL CA, если прежние
значения теперь отклоняются. Существующие каталоги кэша должны оставаться
доступными только владельцу. Используйте файловую систему, поддерживающую
синхронизацию каталога. Формат кэша не меняется.
