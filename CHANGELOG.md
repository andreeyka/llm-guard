# Журнал изменений

Все заметные изменения проекта записываются в этот файл. Формат основан на
[Keep a Changelog](https://keepachangelog.com/ru/1.1.0/), версии следуют
[Semantic Versioning](https://semver.org/lang/ru/): пока мажорная версия `0`,
минорная версия может ломать совместимость, такие изменения отмечены как
**Breaking**.

Репозиторий выпускает четыре Go-модуля с отдельными тегами (`engine/vX.Y.Z`,
`console/vX.Y.Z`, `plugins/cliproxy/vX.Y.Z` и `vX.Y.Z` для прокси). Модуль без
изменений остаётся на прежней версии; у каждого выпуска ниже указано, какие
теги он поставил. Процесс выпуска — [docs/release.md](docs/release.md),
бинарники и контрольные суммы — в
[GitHub Releases](https://github.com/andreeyka/llm-guard/releases).

## [Unreleased]

### Добавлено

- Файлы `LICENSE` (MIT), `CONTRIBUTING.md`, `SECURITY.md`,
  `CODE_OF_CONDUCT.md`, этот журнал изменений, шаблоны issue и PR,
  `CODEOWNERS`, `.editorconfig` и проверка Markdown в CI.
- Doc-комментарии для всех пакетов и экспортируемых имён `engine` и `console`.

### Изменено

- `docs/release.md` описывает процесс выпуска любой версии; история
  выпусков перенесена в этот файл.
- README перестроен, добавлены указатель [docs/README.md](docs/README.md) и
  оглавления длинных документов.
- Документация больше не называет rule-sets подписанными: подписи
  удалены в 0.3.0.

### Исправлено

- Две таблицы в контрактах движка и консоли теряли столбец из-за
  неэкранированного `|`.
- `NOTICE` указывал на несуществующий путь к `preact-htm.js`.

### Удалено

- Рабочие спецификации и планы (`docs/specs/`, `docs/superpowers/`): они
  остаются в истории git.

## [0.6.1] - 2026-12-07

Теги: `console/v0.6.1`, `plugins/cliproxy/v0.6.1`, `v0.6.1`; `engine` остаётся
на `v0.6.0`.

### Безопасность

- Загрузка каталога rule-set-ов (`POST rulesets/manifest`) требует права
  `edit`. В v0.6.0 и раньше хватало `read`, а это право по умолчанию получает
  консоль, делегированная в CPA Management Center (`portal.scopes: [read]`).
  Читатель мог указать в `token_env` имя любой переменной окружения процесса
  CPA и свой URL, и плагин отправлял её значение туда как
  `Authorization: Bearer`. Если такая консоль была доступна недоверенным
  пользователям, смените секреты из окружения CPA.
- В ошибках конфигурации плагина, проверки подписок и загрузки rule-set-ов
  больше нет настроенных значений: ни токена, по ошибке вставленного в
  `token_env` или `id`, ни query-строки, фрагмента и имени пользователя в URL,
  ни значения YAML под явным тегом и в ссылке на якорь. Если токен когда-либо
  вставлялся в `token_env` вместо имени переменной, отзовите его: он мог
  остаться в stderr прокси, в `last_error` кеша rule-set-ов и в списке наборов
  портала.

### Исправлено

- Плагин пишет причину `config_invalid` в лог хоста CPA и в поле статуса
  `config_errors`.

## [0.6.0] - 2026-12-04

Теги: `engine/v0.6.0`, `console/v0.6.0`, `plugins/cliproxy/v0.6.0`, `v0.6.0`.

### Breaking

- Формат `policy.db` обновлён до `SchemaVersion = 2` без обратной
  совместимости с v1. Перед обновлением удалите старый `policy.db`, чтобы он
  пересоздался из конфигурации.
- Удалён `bootstrap.mode`, глобального режима больше нет ни в прокси, ни в
  плагине. Замена: `observe` → `bootstrap.group_actions: {'*': observe}`,
  `redact` → `bootstrap.group_masks: {'*': redact}`; `mask` — поведение по
  умолчанию, ключ просто удалите. Прокси с этим ключом не запускается, плагин
  отказывает во всём трафике с `config_invalid`.
- Удалены `PolicyRouter`, `Profiles`, `engine.Mode`, `ForwardObserved`, TTL,
  ревизии, diff и rollback политики, `EvaluateDraft` и `EvaluatePrivateCopy`.

### Добавлено

- `Event.RedactedFindings`, `bootstrap.group_actions` и трёхуровневый
  резолвер действий правил.
- Новый Web UI консоли в палитре Zinc со светлой и тёмной темами: разделы
  «Обмены», «Правила» (Master-Detail), «Проверка», «Настройки» и безопасная
  зона во встроенном CLIProxy MC.
- Workflow `release-proxy.yml`: воспроизводимая сборка прокси для
  `darwin/arm64`, `darwin/amd64` и `linux/amd64`.

### Известные проблемы

- Плагин с `config_invalid` не сообщает причину ни в логе, ни в статусе;
  исправлено в 0.6.1.

## [0.5.0] - 2026-12-03

Теги: `engine/v0.5.0`, `console/v0.5.0`, `plugins/cliproxy/v0.5.0`, `v0.5.0`.

### Добавлено

- Защита телеметрии агентов: OTLP v1 Protobuf и gRPC без внешних
  зависимостей, флаг эндпоинта `telemetry: true`, политика
  `telemetry: mask | drop | block`, тихий sinkhole и статус обмена `dropped`.
- Поддержка Google Antigravity (`v1internal`).
- JSON-массивы верхнего уровня в `WireFormatJSON`.
- Проброс HTTP/2 Trailers в `third_party/go-mitmproxy`.
- Переключение способа замены в «Проверке».

### Изменено

- Упрощено подключение rule-set-ов.

### Исправлено

- Исключения с областью действия (scoped) применяются правильно.

## [engine 0.4.1] - 2026-12-03

Тег: `engine/v0.4.1`.

### Добавлено

- В режиме `alias` генератор `phone` заменяет номер целиком и выбирает другой
  код страны. Параметр правила `mask.params.countries` задаёт коды и шаблоны
  номеров, `domestic_code` — код страны для местной записи. Без своего списка
  используются французский и британский шаблоны.

## [0.4.0] - 2026-12-03

Теги: `engine/v0.4.0`, `console/v0.4.0`, `plugins/cliproxy/v0.4.0`, `v0.4.0`.

### Breaking

- Каждое правило маскирует по своему `mask` (`token`, `alias`, `redact`);
  глобальные `mask_style` и `alias_domain` удалены. Замена —
  `bootstrap.group_masks`, например `{'*': alias}`.
- Схема каталога — только v4.

### Добавлено

- YAML `datasets` и правила `lexicon`.
- Консоль наслаивает `group_masks` и `rule_masks` как действия.
- Операции Portal API `rules.group_mask`, `rules.mask`, `rules.detail`,
  `rules.playground`.
- Плагин собирается workflow `release-plugin.yml` для `linux/amd64`,
  `darwin/arm64` и `darwin/amd64`.

## [0.3.0] - 2026-12-02

Теги: `console/v0.3.0`, `plugins/cliproxy/v0.3.0`, `v0.3.0`; `engine` остаётся
на `v0.2.0`.

### Breaking

- Rule-sets — только YAML: внешний компилятор, формат `.lgr` и подписи Ed25519
  удалены. Репозиторий `andreeyka/llm-guard-rules` хранит YAML-файлы
  (`rules/*.yaml`, `manifest.yaml`), а `llm-guard` сам валидирует и
  компилирует их в память.

## [0.2.0] - 2026-12-02

Теги: `engine/v0.2.0`, `console/v0.2.0`, `plugins/cliproxy/v0.2.0`, `v0.2.0`.

### Breaking

- Встроенного каталога правил больше нет: правила приходят из внешних
  rule-set-ов, без fallback (fail-closed). 294 проверенных правила вынесены в
  `andreeyka/llm-guard-rules`.

### Добавлено

- Движок v3.
- Единый control plane для прокси и плагина: `console/policystore`,
  `console/policyctl`, Portal API v2.
- Web UI v2.
- Первый бинарник прокси в GitHub Releases (`linux/amd64`).

## [0.1.2] - 2026-12-02

Теги: `console/v0.1.2`, `plugins/cliproxy/v0.1.2`; `engine` остаётся на
`v0.1.1`.

### Добавлено

- Журнал метаданных обменов и их статусы.
- Необязательное сохранение входа в портале.

## [0.1.1] - 2026-12-01

Теги: `engine/v0.1.1`, `console/v0.1.1`, `plugins/cliproxy/v0.1.1`.

### Исправлено

- Исправления по итогам аудита v0.1.0 и независимого ревью.

## [0.1.0] - 2026-11-30

Теги: `engine/v0.1.0`, `console/v0.1.0`, `plugins/cliproxy/v0.1.0`, `v0.1.0`.

### Добавлено

- Первый выпуск модулей: движок маскирования `engine`, control plane и
  консоль `console`, плагин для CLIProxyAPI v8.1.8 (`linux/amd64`) и
  HTTP(S)-прокси `llm-guard`.

[Unreleased]: https://github.com/andreeyka/llm-guard/compare/v0.6.1...HEAD
[0.6.1]: https://github.com/andreeyka/llm-guard/releases/tag/v0.6.1
[0.6.0]: https://github.com/andreeyka/llm-guard/releases/tag/v0.6.0
[0.5.0]: https://github.com/andreeyka/llm-guard/releases/tag/v0.5.0
[engine 0.4.1]: https://github.com/andreeyka/llm-guard/releases/tag/engine%2Fv0.4.1
[0.4.0]: https://github.com/andreeyka/llm-guard/releases/tag/v0.4.0
[0.3.0]: https://github.com/andreeyka/llm-guard/releases/tag/v0.3.0
[0.2.0]: https://github.com/andreeyka/llm-guard/releases/tag/v0.2.0
[0.1.2]: https://github.com/andreeyka/llm-guard/releases/tag/plugins%2Fcliproxy%2Fv0.1.2
[0.1.1]: https://github.com/andreeyka/llm-guard/releases/tag/plugins%2Fcliproxy%2Fv0.1.1
[0.1.0]: https://github.com/andreeyka/llm-guard/releases/tag/plugins%2Fcliproxy%2Fv0.1.0
