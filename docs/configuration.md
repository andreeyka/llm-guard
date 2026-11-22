# Конфигурация

Конфиг — один YAML-файл, передаётся флагом `-config`. Неизвестные ключи
считаются ошибкой. Готовые примеры:

- [`config.example.yaml`](../config.example.yaml) — локальный режим;
- [`config.public.example.yaml`](../config.public.example.yaml) — публичный
  режим. Его же генерирует `scripts/run-public.sh`.

Секреты в конфиг не пишутся, они берутся из окружения:

| Переменная | Когда нужна | Что это |
|---|---|---|
| `LLM_GUARD_PROJECT_KEY` | режим `mask` | 32 байта в Base64; ключ маркеров, должен быть постоянным |
| `LLM_GUARD_PROXY_KEY` | секция `tls` | ключ клиентов прокси, `openssl rand -hex 32` |
| `LLM_GUARD_ADMIN_KEY` | секция `tls` и включённый журнал | ключ консоли, `openssl rand -hex 32` |

Ключи должны быть не короче 32 байт и отличаться друг от друга и от ключа
проекта, иначе запуск отклоняется.

## Основное

```yaml
listen: 127.0.0.1:8080       # адрес прокси
mode: mask                   # mask | redact | observe
max_body_bytes: 33554432     # предел тела запроса, 32 МиБ
on_unsupported: pass         # pass | block
ca_dir: .llm-guard-ca        # MITM CA, каталог только для владельца
state: {session_ttl: 24h}    # сколько живут пары «маркер → значение» в памяти
```

### Режимы

| `mode` | Провайдер получает | Агент получает в ответе |
|---|---|---|
| `mask` | маркеры вида `[dlp:login:7P-l_po_]` | исходные значения: маркеры заменяются обратно |
| `redact` | маркеры | маркеры, без восстановления |
| `observe` | запрос без изменений | ответ без изменений; находки только пишутся в журнал |

`mask` — основной режим. Одно и то же значение в рамках проекта всегда
получает один и тот же маркер. Поэтому модель видит, что значения
совпадают, но не видит их самих.

### Если запрос не удалось обработать

Формат не распознан, бюджет детектора исчерпан, тело подписано:

- `on_unsupported: pass` — запрос уходит как есть, без маскирования;
- `on_unsupported: block` — клиент получает HTTP 422, провайдер ничего
  не получает. Превышение `max_body_bytes` даёт HTTP 413.

Если немаскированные данные не должны уходить никогда, ставьте `block`.

## Перехват

```yaml
intercept:
  bypass: ['github.com', '*.github.com']  # без расшифровки и маскирования
  sniff_body: true
```

Хосты из `bypass` идут сквозным туннелем. Клиентам этих хостов не нужен
MITM CA. В скрипте это переменная `BYPASS`.

## Журнал и консоль

```yaml
admin: {listen: '127.0.0.1:9081'}
journal:
  enabled: true          # false: журнал не пишется, порт консоли не открывается
  dir: .llm-guard-journal
  ttl: 30d               # срок хранения; также 12h, 90m
  store_originals: true  # false: только маскированная копия отправленного
  store_bodies: true     # false: только метаданные, счётчики и маркеры
```

Консоль показывает список обменов с фильтрами, диалог по сообщениям,
находки с подсветкой маркеров, срабатывания по правилам и статистику.
Её API доступен только для чтения под `/api/v1`.

В публичном режиме консоль закрыта ключом `LLM_GUARD_ADMIN_KEY`. Браузер
вводит его на экране входа и получает cookie на 30 дней, скрипты передают
`Authorization: Bearer <ключ>`. Без ключа доступны только статика экрана
входа и `/ca.pem`.

`store_originals: true` означает, что исходные секреты лежат в журнале
на диске сервера. Если это нежелательно, выключите параметр.

## Правила

Встроенные правила лежат в [`rules/`](../rules):

| Файл | Что | Включено |
|---|---|---|
| `secrets.yaml` | ключи OpenAI, Anthropic, AWS, Stripe, GitHub, GitLab, Slack, JWT, приватные ключи, строки подключения к БД, пароли в присваиваниях | 48 из 48 |
| `pii.yaml` | email, телефоны, ФИО, даты рождения, адреса, СНИЛС, ИНН, ОГРН, паспорт, карты, IBAN, IP-адреса, SSN, DNI | 49 из 52 |
| `secrets_gitleaks.yaml` | набор правил gitleaks | 0 из 178, включаются вручную |

Свои правила и переопределения кладутся в каталог `rules.d/` рядом
с запуском (или в каталог из `rules.extra_dir`):

```yaml
# rules.d/local.yaml
version: 2
rules:
  - {id: email, override: true, action: disabled}   # выключить встроенное
  - id: inventory                                    # добавить своё
    origin: custom
    category: PII
    action: enforce
    pattern: 'INV-[0-9]+'
    layout: {value: $match, parts: [{hide: {capture: $value, type: asset_id}}]}
```

Правила перечитываются без перезапуска по сигналу `SIGHUP`:

```bash
kill -HUP $(pgrep -f 'llm-guard -config')
```

## Эндпоинты

Встроенный каталог распознаёт:

| Провайдер | Операции |
|---|---|
| OpenAI | Chat Completions, Responses |
| ChatGPT (вход в Codex через аккаунт) | Codex Responses |
| Anthropic | Messages |
| Google | Gemini generateContent и streamGenerateContent, Vertex AI |
| Azure OpenAI | Chat (deployments), Responses |
| DeepSeek, Mistral | Chat Completions |
| xAI | Responses |
| Amazon Bedrock, Cohere | распознаются, но не маскируются: к ним применяется `on_unsupported` |

Поддерживаются JSON и потоковые ответы (SSE), вызовы инструментов
и их результаты.

Свой эндпоинт с известным форматом добавляется в `endpoints.d/`
(или в каталог из `endpoints.extra_dir`):

```yaml
# endpoints.d/team.yaml
endpoints:
  - {id: team-assistant, url: 'https://llm.corp.example:8443/team/ask', format: openai-responses}
```

Форматы: `openai-chat`, `openai-responses`, `claude`, `gemini`. Каталог
тоже перечитывается по `SIGHUP`.

## Публичный режим (tls)

Секция `tls` включает публичный режим. Без неё всё работает только на
loopback и без ключей. С ней оба слушателя работают по HTTPS с одним
сертификатом, требуют ключи и могут слушать внешние адреса. Сертификат
берётся одним из двух способов.

**Let's Encrypt на IP** — без домена и готового сертификата:

```yaml
listen: 0.0.0.0:8080
admin: {listen: '0.0.0.0:443'}
tls:
  acme_ip:
    ip: 203.0.113.10         # публичный IP для сертификата, обязателен
    directory: https://acme-v02.api.letsencrypt.org/directory
    profile: shortlived
    email: ''
    cache_dir: .llm-guard-tls
    renew_before: 72h        # когда начинать обновление
    retry_min: 5m            # пауза после неудачи…
    retry_max: 1h            # …удваивается до этого предела
```

Сервис сам выпускает и обновляет сертификат, подробности —
в [Сертификатах](certificates.md). Условия: `ip` публичный, один из
слушателей на порту 443 (если это консоль, журнал должен быть включён).

**Свой сертификат** — при наличии домена:

```yaml
listen: 0.0.0.0:8443
admin: {listen: '0.0.0.0:9443'}
tls: {cert_file: /etc/letsencrypt/live/guard.example.com/fullchain.pem, key_file: /etc/letsencrypt/live/guard.example.com/privkey.pem}
```

Сертификат перечитывается по `SIGHUP` вместе с правилами. Он должен быть
выпущен CA: самоподписанный Codex (rustls) отвергает.

`cert_file`/`key_file` и `acme_ip` взаимоисключающие. Прокси и консоль
должны слушать разные порты.

### Ограничение исходящих подключений

```yaml
egress:
  ports: [443]          # куда разрешён CONNECT; по умолчанию только 443
  allow_cidrs: []       # исключения для внутренних сетей, например ['10.20.0.0/16']
```

Публичный прокси принимает только аутентифицированный `CONNECT` на порты
из `ports` и только к публичным адресам, проверяя их после разрешения DNS.
Loopback, частные сети, link-local (включая `169.254.169.254`) и другие
служебные диапазоны закрыты, если не перечислены в `allow_cidrs`.
Секция действует только вместе с `tls`.

## Производительность длинных историй

Пределы детектора задаются в секции `work`. Без неё действуют 32 МиБ работы
поиска, 4 096 входных маркеров и 8 192 кандидата. Для повторяющихся длинных
историй есть измеряемый профиль и кеш в памяти. Они закомментированы
в [`config.example.yaml`](../config.example.yaml):

```yaml
work:
  accounting: measured
  max_scan_bytes: 134217728
  max_new_text_bytes: 8388608
  # остальные пределы — в примере
cache: {max_bytes: 33554432, max_entries: 16384, ttl: 30m}
```

При исчерпании бюджета срабатывает `on_unsupported`, а журнал пишет
причину `work_budget_exceeded`. После перезапуска кеш пуст.
