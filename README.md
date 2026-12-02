# llm-guard

Прокси между AI-агентом и провайдером модели. Он находит в запросах
секреты и персональные данные и заменяет их маркерами до того, как запрос
уйдёт к OpenAI, Anthropic или другому провайдеру. В ответе маркеры
заменяются обратно, так что агент работает с исходными значениями.

```
 Codex / Claude Code ──HTTPS_PROXY──► llm-guard ──маскированный запрос──► провайдер
          ▲                              │
          └────── ответ с исходными ◄────┘
                  значениями
```

- **Что ищет:** ключи API и токены, пароли, строки подключения, приватные
  ключи, email, телефоны, ФИО, адреса, СНИЛС, ИНН, паспорта, карты,
  инфраструктуру и геоданные. Правила приходят из подписанных внешних
  rule-sets, см. ниже.
- **Кого понимает:** OpenAI Chat и Responses, ChatGPT Codex, Anthropic Messages,
  Gemini, Azure OpenAI, Vertex AI, DeepSeek, Mistral, xAI и собственные
  эндпоинты.
- **Если замаскировать нельзя:** по умолчанию запрос отклоняется с HTTP 422
  и причиной, провайдер не получает ни байта. Это касается известных
  AI-эндпоинтов и совместимых путей вроде `/v1/chat/completions` на любом
  хосте: исчерпанный бюджет детектора, незнакомый или чужой формат, слишком
  большое или нераспаковываемое тело, WebSocket. Пропуск без маскирования
  включается только явно (`on_unsupported: pass` в настройках безопасности),
  см. [Конфигурация](docs/configuration.md#если-запрос-не-удалось-обработать).
- **Что видно:** веб-консоль показывает каждый обмен, найденные значения и то,
  что ушло провайдеру, и управляет политикой без перезапуска.

## Правила: подписанные rule-sets

Встроенного каталога в рабочем процессе нет. Каждое правило приходит из
**rule-set** — подписанного Ed25519 артефакта `.lgr` (в духе rule-sets
sing-box) — или создаётся в консоли. Официальные наборы публикует приватный
репозиторий `andreeyka/llm-guard-rules`: `core-secrets`, `pii-ru`,
`pii-global`, `pii-infra-geo` и выключенный по умолчанию `saas-gitleaks`.

- Подписки перечислены в `rulesets` конфига; для приватного репозитория
  токен GitHub с правом чтения передаётся переменной `LLM_GUARD_RULES_TOKEN`
  (`token_env`).
- Каждый артефакт проверяется по подписи и кешируется по содержимому в
  `data_dir/rulesets/` (с ETag), поэтому перезапуск работает без сети.
- **Fail-closed без fallback:** если включённых rule-sets нет или хотя бы
  один из них не загрузился и не прошёл проверку, прокси не стартует, а
  плагин отказывает во всём трафике.
- Обновления проверяются по `update_interval`, просматриваются (diff и аудит
  конфликтов) и применяются в консоли с откатом на шаг назад; `auto_apply: true`
  применяет их сразу.

Правила используют схему v3: группы (`group`), уровни приоритета (`tier`,
`priority`), политика слияния (`merge`) и общие словари (`$wordlists`).
Перекрытия решаются детерминированно, без зависимости от порядка YAML —
[контракт движка](docs/engine/contract.md#схема-правил-v3).

## Единый control plane

Прокси (mitmproxy-хост) и плагин CLIProxyAPI запускают один и тот же control
plane `console/policyctl`. Политика времени работы живёт в SQLite
`data_dir/policy.db` как цепочка неизменяемых ревизий (CAS, откат, экспорт и
импорт): глобальный режим с TTL, четыре встроенных профиля (`dev-code`,
`corporate-pii`, `strict`, `audit-only`), маршрутные политики, действия групп
и правил с TTL, правила из конструктора, исключения и подписки на rule-sets.
YAML-конфиг только засевает пустой `policy.db` (секция `bootstrap`); дальше
политикой владеет консоль, и перезапуск ничего не перезаписывает.

## Веб-консоль

Один интерфейс для прокси и плагина (Portal API v2):

- **Mode Bar** в шапке — режим (`mask`/`redact`/`observe`) с таймером TTL,
  активный профиль, ревизия политики, индикатор обновлений rule-sets и
  быстрое переключение с откатом.
- **Политика и режимы** (`#/policy`) — профили, маршрутные режимы (по хосту
  у прокси; по провайдеру, модели и вызывающему у плагина), безопасность хоста,
  ревизии с diff, откатом и бэкапом.
- **Источники** (`#/rulesets`) — подписки rule-sets, проверка, предпросмотр,
  применение и откат обновлений, импорт из `manifest.json`.
- **Правила** (`#/rules`) — каталог по группам с переключателем
  Enforce · Observe · Off и сроком, вкладка «Здоровье и конфликты» (аудит
  каталога: мёртвые и перекрытые правила, конфликты, падающие примеры).
- **Конструктор** (`#/rules/builder`) — шесть рецептов правил без regex
  (префикс токена, ключ-значение, фраза-значение, поле JSON, словарь, свой
  regex), песочница с конфликтами против каталога и прогон по журналу.
- **Исключения** (`#/exceptions`), **Обмены**, **Статистика**, **Оповещения**.

## Командная строка

```bash
llm-guard rulesets list -config config.yaml           # подписки и состояние кеша
llm-guard rulesets update -config config.yaml [id]    # проверить и применить обновления
llm-guard rulesets keygen -o signing.seed             # ключ издателя rule-set
llm-guard rulesets sign -key signing.seed rules.lgr   # rules.lgr.sig
llm-guard rulesets verify -public-key ed25519:KEY rules.lgr
llm-guard rules audit -file rules.lgr -no-builtins    # конфликты, мёртвые правила, стоимость
llm-guard rules import-gitleaks -o gitleaks.yaml gitleaks.toml
```

Подробнее — [Конфигурация, «Правила и rule-sets»](docs/configuration.md#правила-и-rule-sets).

## Устройство

Репозиторий — четыре Go-модуля:

| Модуль | Что это |
|---|---|
| `engine/` (`github.com/andreeyka/llm-guard/engine`) | движок маскирования: чистый Go без cgo и без сети. Публичны пакет `engine` (обмен, поток, история, события, Evaluate, `AuditCatalog`, `PolicyRouter`) и модель правил `engine/rules`; ядро закрыто в `engine/internal/` |
| `console/` (`…/console`) | control plane и консоль: `policyctl` (единый control plane), `policystore` (`policy.db`), `ruleset` (подписанные rule-sets), журнал (SQLite), портал, постоянная история, сервисный слой Portal API v2, UI |
| `plugins/cliproxy/` (`…/plugins/cliproxy`) | c-shared плагин для [CLIProxyAPI](docs/plugins/cliproxy.md): тот же движок и тот же control plane внутри CPA |
| корень (`llm-guard`) | HTTP(S)-прокси: транспорт, допуск по каталогу эндпоинтов, TLS; всё маскирование — через публичный API движка |

```
 прокси llm-guard ─┐   console/policyctl        ┌─ engine (Exchange, Stream, Evaluate,
                   ├── policystore (policy.db) ─┤          AuditCatalog, PolicyRouter)
 плагин CPA ───────┘   ruleset (.lgr), журнал,  └─ engine/rules (модель правил)
                       портал (Portal API v2)
```

`go.work` в корне связывает модули для разработки; выпуск модулей —
[docs/release.md](docs/release.md). Тесты запускаются в каждом
модуле отдельно (`go test ./...` в `engine/`, `console/`, `plugins/cliproxy/` и
в корне). Контракты: [движок](docs/engine/contract.md),
[консоль](docs/console/contract.md). Ломающие изменения относительно прежней
версии — в [MIGRATION.md](MIGRATION.md).

## Плагин для CLIProxyAPI

Плагин маскирует запросы внутри CLIProxyAPI v8.1.8 (linux/amd64) тем же
движком и тем же control plane, что и прокси. Сборка — только скриптом: он
оставляет экспортированным единственный символ `cliproxy_plugin_init` и
проверяет это через `nm -D`.

```bash
cd plugins/cliproxy
scripts/build.sh llm-guard.so
install -m 0644 llm-guard.so /srv/cpa/plugins/linux/amd64/llm-guard.so
install -d -m 0700 /srv/llm-guard
```

Затем в конфиг CPA добавляется секция `plugins.configs.llm-guard`
(минимум — `data_dir: /srv/llm-guard` и хотя бы одна подписка в `rulesets`).
Обязательную защиту (отказ 503, если плагин не загружен) даёт патченный CPA:
`dbe641f` + `git am` патчей 0001–0009
([рецепт](docs/plugins/cliproxy.md#развёртывание-с-чистого-checkout)); на
стоковом CPA выгруженный плагин пропускает трафик без маскирования.
Конфигурация, портал и стенд — в [docs/plugins/cliproxy.md](docs/plugins/cliproxy.md).

## Быстрый старт

### Сервер в интернете

На сервере с открытыми портами 443 и 8080. Домен и сертификат не нужны:
сервис сам получает сертификат Let's Encrypt на свой IP.

```bash
git clone <repo> llm-guard && cd llm-guard
export LLM_GUARD_RULES_TOKEN=<токен GitHub с чтением llm-guard-rules>
scripts/run-public.sh start
```

Скрипт соберёт сервис, запустит его демоном и напечатает ключи и готовые
команды для подключения. Повторно их показывает `scripts/run-public.sh info`.

### На своей машине

```bash
export LLM_GUARD_RULES_TOKEN=<токен GitHub с чтением llm-guard-rules>
export LLM_GUARD_PROJECT_KEY=$(openssl rand -base64 32)   # необязательно; иначе ключ создаётся в data_dir
go run ./cmd/llm-guard -config config.example.yaml
```

Прокси будет на `http://127.0.0.1:8080`, консоль на `http://127.0.0.1:9081`.
Первый запуск скачивает и проверяет rule-sets; без токена или без сети на
холодном старте прокси не запустится (fail-closed). Консоль всегда закрыта
ключом, в том числе на loopback. Если `LLM_GUARD_ADMIN_KEY` не задан, ключ
выводится из ключа проекта (или создаётся случайным) и хранится в
`ca_dir/console.key` (права 0600). Строка
`console key (LLM_GUARD_ADMIN_KEY overrides): …` печатается только при
создании или смене этого файла; после перезапуска ключ берут из файла:
`cat <ca_dir>/console.key`. Подробнее —
[configuration, «Журнал и консоль»](docs/configuration.md#журнал-и-консоль).

## Подключение агента

На машине, где работает агент, для публичного сервера:

```bash
curl -fsS https://<IP>/ca.pem -o ~/llm-guard-ca.pem
export HTTPS_PROXY='https://guard:<ключ прокси>@<IP>:8080'
```

Затем для Codex:

```bash
CODEX_CA_CERTIFICATE=~/llm-guard-ca.pem codex
```

Или для Claude Code:

```bash
NODE_EXTRA_CA_CERTS=~/llm-guard-ca.pem claude
```

Обе схемы проверены на codex-cli 0.171.0 и Claude Code 2.1.330.

## Документация

| Документ | О чём |
|---|---|
| [Запуск](docs/running.md) | сервер в интернете (демон или консоль), локальный режим, обновление, неполадки |
| [Подключение клиентов](docs/clients.md) | Codex, Claude Code, постоянная настройка, проверка, частые ошибки |
| [Сертификаты](docs/certificates.md) | MITM CA и сертификат сервера: что это, где берутся, как обновляются |
| [Конфигурация](docs/configuration.md) | все параметры, `bootstrap`, rule-sets, политика `policy.db`, журнал |
| [Миграция](MIGRATION.md) | ломающие изменения, конфигурация «было → стало», решения владельца |
| [Движок](docs/engine/contract.md) | публичный API `engine` и `engine/rules`, схема правил v3, гарантии и коды отказа |
| [Консоль](docs/console/contract.md) | Portal API v2, `policyctl`/`policystore`/`ruleset`, входы L/M/S, [постоянная история](docs/console/state.md) |
| [Плагин CPA](docs/plugins/cliproxy.md) | развёртывание с чистого checkout, конфигурация, портал, стенд |
| [Выпуск](docs/release.md) | теги `engine/v0.1.0` → `console/v0.1.0` → `plugins/cliproxy/v0.1.0` → `v0.1.0` (прокси), `require` на опубликованные версии |
