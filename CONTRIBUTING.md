# Участие в разработке

Спасибо, что помогаете `llm-guard`. Здесь собрано, как подготовить окружение,
проверить изменения и оформить PR. Об уязвимостях сообщайте не через issue, а
по [SECURITY.md](SECURITY.md).

## Содержание

- [Окружение](#окружение)
- [Устройство репозитория](#устройство-репозитория)
- [Проверки](#проверки)
- [Принципы изменений](#принципы-изменений)
- [Коммиты и PR](#коммиты-и-pr)
- [Документация](#документация)

## Окружение

- Go **1.26.10** — та же версия, что в `go.work` и workflow выпуска.
  Удобно закрепить её через `export GOTOOLCHAIN=go1.26.10`.
- `gcc` для cgo: плагин CLIProxyAPI и журнал используют SQLite.
- Для доступа к приватным модулям и rule-sets:

  ```sh
  export GOPRIVATE=github.com/andreeyka/*
  gh auth setup-git
  export LLM_GUARD_RULES_TOKEN=<токен GitHub с чтением llm-guard-rules>
  ```

- Node.js и Playwright — только для [проверок портала в браузере](docs/console/browser-tests.md).

Локальный запуск прокси описан в [README](README.md#быстрый-старт) и
[docs/running.md](docs/running.md#локально).

## Устройство репозитория

В репозитории четыре Go-модуля, связанных `go.work`:

| Каталог | Модуль | Контракт |
| --- | --- | --- |
| `engine/` | движок маскирования, чистый Go без cgo и сети | [docs/engine/contract.md](docs/engine/contract.md) |
| `console/` | control plane, журнал, портал и Web UI | [docs/console/contract.md](docs/console/contract.md) |
| `plugins/cliproxy/` | c-shared плагин для CLIProxyAPI | [docs/plugins/cliproxy.md](docs/plugins/cliproxy.md) |
| корень | HTTP(S)-прокси `cmd/llm-guard` | [docs/configuration.md](docs/configuration.md) |

`third_party/go-mitmproxy` — изменённая копия go-mitmproxy; все отличия от
upstream описаны в [GUARD-PATCH.md](third_party/go-mitmproxy/GUARD-PATCH.md).

Публичный API модулей описан в контрактах. Изменение поведения, которое
видно потребителю, обновляет контракт в том же PR.

## Проверки

Тесты запускаются в каждом модуле отдельно. Флаг `-p 1` ограничивает
параллельные сборки: тесты движка и cgo тяжёлые.

```sh
gofmt -l $(git ls-files '*.go')        # пусто

for m in engine console plugins/cliproxy . third_party/go-mitmproxy; do
  (cd "$m" && go vet ./... && go test -p 1 ./...)
done

go test -p 1 -tags acceptance ./test/acceptance/   # приёмочные тесты прокси
scripts/check-engine-module.sh                     # engine собирается внешним модулем
```

Перед выпуском дополнительно прогоняются `go test -race ./...` в каждом
модуле и стенд CPA (`plugins/cliproxy/scripts/e2e.sh`); полная матрица — в
[docs/release.md](docs/release.md#0-подготовка).

Новое поведение сопровождается тестом. Исправление ошибки — тестом, который
падает без исправления.

## Принципы изменений

- **Fail-closed.** Если запрос нельзя надёжно замаскировать, он не уходит
  провайдеру. Любой новый путь пропуска трафика без маскирования должен быть
  явным и выключенным по умолчанию.
- **Решения о данных — в правилах.** Что считать секретом или персональными
  данными, решают YAML-правила и именованные реестры (проверки, границы,
  макросы, структуры), а не особые случаи в Go-парсерах.
- **Секреты не попадают в логи и ошибки.** Сообщения об ошибках не цитируют
  настроенные значения, токены, URL с учётными данными и тела запросов.
- **Простая модель важнее совместимости.** Пока мажорная версия `0`,
  ломающие изменения допустимы, если делают модель проще. Они отмечаются в
  [CHANGELOG.md](CHANGELOG.md) как **Breaking** с инструкцией по переходу.

## Коммиты и PR

Сообщения коммитов следуют [Conventional Commits](https://www.conventionalcommits.org/ru/v1.0.0/):

```text
<тип>(<область>): <что сделано, в повелительном наклонении>
```

- Типы: `feat`, `fix`, `refactor`, `perf`, `test`, `docs`, `ci`, `style`,
  `chore`, `release`.
- Области: `engine`, `console`, `cliproxy`, `proxy`, `guard`, `ui`, `mitm`,
  `rules` и другие по имени пакета.
- Ломающее изменение помечается `!` после области (`feat(engine)!: …`) и
  описывается в теле коммита.

Порядок работы:

1. Ветка от `main`; прямой push в `main` не делается.
2. PR заполняет [шаблон](.github/pull_request_template.md): что и зачем
   изменено, как проверено, что меняется для пользователя.
3. Заметные изменения добавляются в раздел `[Unreleased]` файла
   [CHANGELOG.md](CHANGELOG.md).
4. PR вливаются merge-коммитом. Для веток выпуска `release/vX.Y.Z` это
   обязательно: коммиты под тегами должны остаться в истории `main`.

## Документация

- Пользовательская документация — в [docs/](docs/README.md), на русском.
- Комментарии в коде и doc-комментарии Go — на английском, по правилам
  [Go Doc Comments](https://go.dev/doc/comment): у каждого пакета есть
  комментарий `// Package …`, у каждого экспортируемого имени —
  комментарий, начинающийся с этого имени.
- Markdown проверяется в CI ([docs.yml](.github/workflows/docs.yml)):
  `markdownlint-cli2` с настройками из [.markdownlint-cli2.yaml](.markdownlint-cli2.yaml)
  и проверка относительных ссылок. Локально:

  ```sh
  npx markdownlint-cli2
  ```

- Новый документ добавляется в указатель [docs/README.md](docs/README.md).
