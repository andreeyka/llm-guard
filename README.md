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
  ключи, email, телефоны, ФИО, адреса, СНИЛС, ИНН, паспорта, карты. По умолчанию
  включено 127 правил, ещё 2 работают в режиме наблюдения. Ещё 178 правил gitleaks включаются вручную, свои
  правила добавляются YAML-файлами.
- **Кого понимает:** OpenAI Chat и Responses, ChatGPT Codex, Anthropic Messages,
  Gemini, Azure OpenAI, Vertex AI, DeepSeek, Mistral, xAI и собственные
  эндпоинты.
- **Если замаскировать нельзя:** по умолчанию запрос отклоняется с HTTP 422
  и причиной, провайдер не получает ни байта. Это касается известных
  AI-эндпоинтов и совместимых путей вроде `/v1/chat/completions` на любом
  хосте: исчерпанный бюджет детектора, незнакомый или чужой формат, слишком
  большое или нераспаковываемое тело, WebSocket. Пропуск
  без маскирования включается только явно (`on_unsupported: pass`), см.
  [Конфигурация](docs/configuration.md#если-запрос-не-удалось-обработать).
- **Что видно:** веб-консоль журнала показывает каждый обмен, найденные
  значения и то, что ушло провайдеру.

## Устройство

Репозиторий — четыре Go-модуля:

| Модуль | Что это |
|---|---|
| `engine/` (`github.com/andreeyka/llm-guard/engine`) | движок маскирования: чистый Go без cgo и без сети. Публичны только пакет `engine` (обмен, поток, история, события, Evaluate) и модель правил `engine/rules`; ядро закрыто в `engine/internal/`. Встроенные правила вшиты в модуль |
| `console/` (`…/console`) | консоль и control: менеджер правил, журнал (SQLite), портал, постоянная история, сервисный слой API |
| `plugins/cliproxy/` (`…/plugins/cliproxy`) | c-shared плагин для [CLIProxyAPI](docs/plugins/cliproxy.md): тот же движок и та же консоль внутри CPA |
| корень (`llm-guard`) | HTTP(S)-прокси: транспорт, допуск по каталогу эндпоинтов, TLS; всё маскирование — через публичный API движка |

```
 прокси llm-guard ─┐                        ┌─ engine (Exchange, Stream, Evaluate)
                   ├── console (rulesmgr, ──┤
 плагин CPA ───────┘   журнал, портал)      └─ engine/rules (модель правил)
```

`go.work` в корне связывает модули для разработки; выпуск модулей —
[docs/release.md](docs/release.md). Тесты запускаются в каждом
модуле отдельно (`go test ./...` в `engine/`, `console/`, `plugins/cliproxy/` и
в корне). Контракты: [движок](docs/engine/contract.md),
[консоль](docs/console/contract.md). Ломающие изменения относительно прежней
версии — в [MIGRATION.md](MIGRATION.md).

## Плагин для CLIProxyAPI

Плагин маскирует запросы внутри CLIProxyAPI v8.1.8 (linux/amd64) тем же
движком, что и прокси. Сборка — только скриптом: он оставляет экспортированным
единственный символ `cliproxy_plugin_init` и проверяет это через `nm -D`.

```bash
cd plugins/cliproxy
scripts/build.sh llm-guard.so
install -m 0644 llm-guard.so /srv/cpa/plugins/linux/amd64/llm-guard.so
install -d -m 0700 /srv/llm-guard
```

Затем в конфиг CPA добавляется секция `plugins.configs.llm-guard`
(минимум — `data_dir: /srv/llm-guard`). Обязательную защиту (отказ 503, если
плагин не загружен) даёт патченный CPA: `dbe641f` + `git am` патчей 0001–0009
([рецепт](docs/plugins/cliproxy.md#развёртывание-с-чистого-checkout)); на стоковом CPA выгруженный плагин
пропускает трафик без маскирования. Конфигурация, портал и стенд —
в [docs/plugins/cliproxy.md](docs/plugins/cliproxy.md).

## Быстрый старт

### Сервер в интернете

На сервере с открытыми портами 443 и 8080. Домен и сертификат не нужны:
сервис сам получает сертификат Let's Encrypt на свой IP.

```bash
git clone <repo> llm-guard && cd llm-guard
scripts/run-public.sh start
```

Скрипт соберёт сервис, запустит его демоном и напечатает ключи и готовые
команды для подключения. Повторно их показывает `scripts/run-public.sh info`.

### На своей машине

```bash
export LLM_GUARD_PROJECT_KEY=$(openssl rand -base64 32)   # сохраните: ключ нужен при каждом запуске
go run ./cmd/llm-guard -config config.example.yaml
```

Прокси будет на `http://127.0.0.1:8080`, консоль на `http://127.0.0.1:9081`.
Консоль всегда закрыта ключом, в том числе на loopback. Если
`LLM_GUARD_ADMIN_KEY` не задан, ключ выводится из ключа проекта и хранится в
`ca_dir/console.key` (права 0600). Строка
`console key (LLM_GUARD_ADMIN_KEY overrides): …` печатается только при
создании или смене этого файла; после перезапуска ключ берут из файла:
`cat <ca_dir>/console.key`. Ключ вводят на экране входа. По HTTP на loopback
вход держится только в памяти вкладки (bearer) и после перезагрузки страницы
запрашивается снова; по HTTPS браузер получает cookie на 30 дней. Подробнее —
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
| [Конфигурация](docs/configuration.md) | все параметры, режимы маскирования, ключи, правила, журнал |
| [Миграция](MIGRATION.md) | ломающие изменения, конфигурация «было → стало», решения владельца |
| [Движок](docs/engine/contract.md) | публичный API `engine` и `engine/rules`, гарантии и коды отказа |
| [Консоль](docs/console/contract.md) | API консоли, входы L/M/S, [постоянная история](docs/console/state.md) |
| [Плагин CPA](docs/plugins/cliproxy.md) | развёртывание с чистого checkout, конфигурация, портал, стенд |
| [Выпуск](docs/release.md) | теги `engine/v0.1.0` → `console/v0.1.0` → `plugins/cliproxy/v0.1.0` → `v0.1.0` (прокси), `require` на опубликованные версии |
