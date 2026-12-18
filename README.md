# llm-guard

[![Go](https://img.shields.io/badge/go-1.26.10-00ADD8?logo=go)](go.work)
[![License: MIT](https://img.shields.io/badge/license-MIT-green)](LICENSE)

Прокси между AI-агентом и провайдером модели. Он находит в запросах секреты
и персональные данные и заменяет их маркерами до того, как запрос уйдёт к
OpenAI, Anthropic или другому провайдеру. В ответе маркеры заменяются
обратно, так что агент работает с исходными значениями.

```text
 Codex / Claude Code ──HTTPS_PROXY──► llm-guard ──маскированный запрос──► провайдер
          ▲                              │
          └────── ответ с исходными ◄────┘
                  значениями
```

## Содержание

- [Возможности](#возможности)
- [Быстрый старт](#быстрый-старт)
- [Подключение агента](#подключение-агента)
- [Правила: внешние YAML rule-sets](#правила-внешние-yaml-rule-sets)
- [Веб-консоль](#веб-консоль)
- [Командная строка](#командная-строка)
- [Плагин для CLIProxyAPI](#плагин-для-cliproxyapi)
- [Устройство](#устройство)
- [Документация](#документация)
- [Участие в разработке](#участие-в-разработке)
- [Лицензия](#лицензия)

## Возможности

- **Что ищет:** ключи API и токены, пароли, строки подключения, приватные
  ключи, email, телефоны, ФИО, адреса, СНИЛС, ИНН, паспорта, карты,
  инфраструктуру и геоданные. Правила приходят из внешних YAML rule-sets, см.
  [ниже](#правила-внешние-yaml-rule-sets).
- **Кого понимает:** OpenAI Chat и Responses, ChatGPT Codex, Anthropic
  Messages, Gemini, Google Antigravity, Azure OpenAI, Vertex AI, DeepSeek,
  Mistral, xAI и собственные эндпоинты. Телеметрию агентов (JSON, OTLP
  Protobuf и gRPC) маскирует, отбрасывает или блокирует по политике.
- **Если замаскировать нельзя:** по умолчанию запрос отклоняется с HTTP 422 и
  причиной, провайдер не получает ни байта. Это касается известных
  AI-эндпоинтов и совместимых путей вроде `/v1/chat/completions` на любом
  хосте: исчерпанный бюджет детектора, незнакомый или чужой формат, слишком
  большое или нераспаковываемое тело, WebSocket. Пропуск без маскирования
  включается только явно (`on_unsupported: pass` в настройках безопасности),
  см. [Конфигурация](docs/configuration.md#если-запрос-не-удалось-обработать).
- **Что видно:** веб-консоль показывает каждый обмен, найденные значения и
  то, что ушло провайдеру, и управляет политикой без перезапуска.
- **Где работает:** отдельный HTTP(S)-прокси (локально или на сервере в
  интернете с сертификатом Let's Encrypt на IP) или плагин внутри
  [CLIProxyAPI](#плагин-для-cliproxyapi).

## Быстрый старт

Нужен токен GitHub с правом чтения приватного репозитория правил
`andreeyka/llm-guard-rules`: без rule-sets прокси не запускается
(fail-closed).

### Сервер в интернете

На Linux-сервере с открытыми портами 443 и 8080. Домен и сертификат не нужны:
сервис сам получает сертификат Let's Encrypt на свой IP.

```bash
git clone https://github.com/andreeyka/llm-guard.git && cd llm-guard
export LLM_GUARD_RULES_TOKEN=<токен GitHub с чтением llm-guard-rules>
scripts/run-public.sh start
```

Скрипт соберёт сервис, запустит его демоном и напечатает ключи и готовые
команды для подключения. Повторно их показывает `scripts/run-public.sh info`.
Подробнее — [Запуск](docs/running.md).

### На своей машине

Нужен Go 1.26.10 и `gcc` (журнал использует SQLite через cgo). Готовые
бинарники для `linux/amd64`, `darwin/arm64` и `darwin/amd64` лежат в
[GitHub Releases](https://github.com/andreeyka/llm-guard/releases).

```bash
export LLM_GUARD_RULES_TOKEN=<токен GitHub с чтением llm-guard-rules>
export LLM_GUARD_PROJECT_KEY=$(openssl rand -base64 32)   # необязательно; иначе ключ создаётся в data_dir
go run ./cmd/llm-guard -config config.example.yaml
```

Прокси будет на `http://127.0.0.1:8080`, консоль — на
`http://127.0.0.1:9081`. Первый запуск скачивает и проверяет rule-sets; без
токена или без сети на холодном старте прокси не запустится.

Консоль всегда закрыта ключом, в том числе на loopback. Если
`LLM_GUARD_ADMIN_KEY` не задан, ключ выводится из ключа проекта (или
создаётся случайным) и хранится в `ca_dir/console.key` (права 0600). Строка
`console key (LLM_GUARD_ADMIN_KEY overrides): …` печатается только при
создании или смене этого файла; после перезапуска ключ берут из файла:
`cat <ca_dir>/console.key`. Подробнее —
[Конфигурация, «Журнал и консоль»](docs/configuration.md#журнал-и-консоль).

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

Обе схемы проверены на codex-cli 0.171.0 и Claude Code 2.1.330. Постоянная
настройка, Antigravity, инструменты агента и частые ошибки —
[Подключение клиентов](docs/clients.md).

## Правила: внешние YAML rule-sets

Встроенного каталога в рабочем процессе нет. Каждое правило приходит из
**YAML rule-set** (удалённый файл по HTTPS с авторизацией через креды Git или
локальный YAML-файл / директория) или создаётся в консоли. Официальные наборы
публикует приватный репозиторий `andreeyka/llm-guard-rules`: `core-secrets`,
`pii-ru`, `pii-global`, `pii-infra-geo` и выключенный по умолчанию
`saas-gitleaks`. При загрузке `llm-guard` валидирует YAML и компилирует
правила в память движком — во внешнем репозитории лежат только YAML-файлы.

- Подписки перечислены в `rulesets` конфига; для приватного репозитория
  токен GitHub с правом чтения передаётся переменной `LLM_GUARD_RULES_TOKEN`
  (`token_env`).
- Загруженные наборы кешируются по содержимому в `data_dir/rulesets/`
  (с ETag), поэтому перезапуск работает без сети.
- **Fail-closed без fallback:** если включённых rule-sets нет или хотя бы
  один из них не загрузился и не скомпилировался, прокси не стартует, а
  плагин отказывает во всём трафике.
- Обновления проверяются по `update_interval`, просматриваются (diff и аудит
  конфликтов) и применяются в консоли с откатом на шаг назад;
  `auto_apply: true` применяет их сразу.

Правила используют схему v4: группы (`group`), уровни приоритета (`tier`,
`priority`), политика слияния (`merge`) и общие словари (`$wordlists`).
Перекрытия решаются детерминированно, без зависимости от порядка YAML —
[контракт движка](docs/engine/contract.md#схема-правил-v4).

## Веб-консоль

Прокси (mitmproxy-хост) и плагин CLIProxyAPI запускают один и тот же control
plane `console/policyctl`. Политика времени работы хранится в SQLite
`data_dir/policy.db`: безопасность хоста, действия и режимы маскирования групп
и правил, свои правила, исключения и подписки на rule-sets. YAML-конфиг
только засевает пустой `policy.db` (секция `bootstrap`); дальше политикой
владеет консоль, и перезапуск ничего не перезаписывает.

Интерфейс в палитре Zinc со светлой и тёмной темами, четыре раздела:

| Раздел | Что в нём |
| --- | --- |
| **Обмены** (`#/flows`) | список обменов с фильтрами, opt-in «Раскрыть значения», диалог по сообщениям и находки с быстрым добавлением в исключения |
| **Правила** (`#/rules`) | группы и правила с действием (`Маскировать`, `Наблюдать`, `Выкл`) и способом замены (`Маркер`, `Псевдоним`, `Затереть`); исключения, наборы правил, диагностика и конструктор своих правил без regex с бэктестом по журналу |
| **Проверка** (`#/playground`) | проверка текста через каталог: маскированный и восстановленный вывод, разбор конфликтов правил |
| **Настройки** (`#/settings`) | состояние журнала и оповещений, безопасность хоста, резервная копия политики (экспорт и импорт YAML) |

Подробнее — [Конфигурация, «Политика во время работы»](docs/configuration.md#политика-во-время-работы)
и [контракт консоли](docs/console/contract.md).

## Командная строка

```bash
llm-guard -config config.yaml                          # запустить прокси и консоль
llm-guard rulesets list -config config.yaml            # подписки и состояние кеша
llm-guard rulesets update -config config.yaml [id]     # проверить и применить обновления
llm-guard rulesets verify rules/core-secrets.yaml      # валидация и компиляция YAML-набора (файла или папки)
llm-guard rules audit -file rules/core-secrets.yaml -no-builtins -strict  # конфликты, мёртвые правила, стоимость
llm-guard rules import-gitleaks -o gitleaks.yaml gitleaks.toml
```

Подробнее — [Конфигурация, «Правила и rule-sets»](docs/configuration.md#правила-и-rule-sets).

## Плагин для CLIProxyAPI

Плагин маскирует запросы внутри CLIProxyAPI v8.1.8 тем же движком и тем же
control plane, что и прокси. Готовые `.so` и `.dylib` лежат в GitHub
Releases с тегом `plugins/cliproxy/vX.Y.Z`. Сборка из исходников — только
скриптом: он оставляет экспортированным единственный символ
`cliproxy_plugin_init` и проверяет это через `nm -D`.

```bash
cd plugins/cliproxy
scripts/build.sh llm-guard.so
install -m 0644 llm-guard.so /srv/cpa/plugins/linux/amd64/llm-guard.so
install -d -m 0700 /srv/llm-guard
```

Затем в конфиг CPA добавляется секция `plugins.configs.llm-guard` (минимум —
`data_dir: /srv/llm-guard` и хотя бы одна подписка в `rulesets`).
Обязательную защиту (отказ 503, если плагин не загружен) даёт патченный CPA:
`dbe641f` + `git am` патчей 0001–0009
([рецепт](docs/plugins/cliproxy.md#развёртывание-с-чистого-checkout)); на
стоковом CPA выгруженный плагин пропускает трафик без маскирования.
Конфигурация, портал и стенд — в [docs/plugins/cliproxy.md](docs/plugins/cliproxy.md).

## Устройство

Репозиторий — четыре Go-модуля, связанных `go.work`:

| Модуль | Что это |
| --- | --- |
| `engine/` (`github.com/andreeyka/llm-guard/engine`) | движок маскирования: чистый Go без cgo и без сети. Публичны пакет `engine` (обмен, поток, история, события, Evaluate, `AuditCatalog`) и модель правил `engine/rules`; ядро закрыто в `engine/internal/` |
| `console/` (`…/console`) | control plane и консоль: `policyctl`, `policystore` (`policy.db`), `ruleset` (внешние YAML rule-sets), журнал (SQLite), портал, постоянная история, Portal API v2, Web UI |
| `plugins/cliproxy/` (`…/plugins/cliproxy`) | c-shared плагин для CLIProxyAPI: тот же движок и тот же control plane внутри CPA |
| корень (`llm-guard`) | HTTP(S)-прокси: транспорт, допуск по каталогу эндпоинтов, TLS; всё маскирование — через публичный API движка |

```text
 прокси llm-guard ─┐   console/policyctl        ┌─ engine (Exchange, Stream, Evaluate,
                   ├── policystore (policy.db) ─┤          AuditCatalog)
 плагин CPA ───────┘   ruleset (YAML), журнал,  └─ engine/rules (модель правил)
                       портал (Portal API v2)
```

Публичный API пакетов описан doc-комментариями (`go doc ./engine`) и
контрактами: [движок](docs/engine/contract.md), [консоль](docs/console/contract.md).

## Документация

Полный указатель — [docs/README.md](docs/README.md).

| Документ | О чём |
| --- | --- |
| [Запуск](docs/running.md) | сервер в интернете (демон или консоль), локальный режим, обновление, неполадки |
| [Подключение клиентов](docs/clients.md) | Codex, Claude Code, Antigravity, постоянная настройка, проверка, частые ошибки |
| [Сертификаты](docs/certificates.md) | MITM CA и сертификат сервера: что это, где берутся, как обновляются |
| [Конфигурация](docs/configuration.md) | все параметры, `bootstrap`, rule-sets, политика `policy.db`, журнал, эндпоинты |
| [Плагин CPA](docs/plugins/cliproxy.md) | развёртывание с чистого checkout, конфигурация, портал, стенд |
| [Контракт движка](docs/engine/contract.md) | публичный API `engine` и `engine/rules`, схема правил v4, гарантии и коды отказа |
| [Контракт консоли](docs/console/contract.md) | Portal API v2, `policyctl`, `policystore`, `ruleset`, входы L/M/S |
| [Выпуск](docs/release.md) | теги модулей, порядок публикации, артефакты |
| [Журнал изменений](CHANGELOG.md) | что изменилось в каждой версии |

## Участие в разработке

Окружение, проверки, стиль коммитов и порядок PR описаны в
[CONTRIBUTING.md](CONTRIBUTING.md). Об уязвимостях сообщайте закрыто, по
[SECURITY.md](SECURITY.md). Участники следуют
[кодексу поведения](CODE_OF_CONDUCT.md).

## Лицензия

[MIT](LICENSE). Лицензии заимствованного кода (go-mitmproxy, Gitleaks,
htm и Preact и других) перечислены в [NOTICE](NOTICE).
