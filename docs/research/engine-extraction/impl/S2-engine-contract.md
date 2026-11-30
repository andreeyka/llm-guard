# S2 — контракт публичного API движка

Дата: 2026-11-30. Ветка: `andreeyka/s2-engine-contract`.

## Сделано

- Создан вложенный модуль `github.com/andreeyka/llm-guard/engine`, Go 1.26.0
  (та же версия, что в корневом go.mod), без внешних зависимостей и подпакетов.
- Корневой пакет содержит Policy/Compile/New/Reload/Status/Close, Exchange,
  RequestResult/ResponseResult, Stream, Budget/Coverage, StateStore/KeyProvider,
  EventSink/Event/Finding/Capture и пять вариантов Evaluate.
- Все операции — безопасные заглушки: `not_implemented`, nil объект либо нулевое
  действие и пустые bytes. RequestAction.Reject=0; ResponseAction.Abort=0;
  Hold — отдельное ненулевое действие. Нет panic и data-path `(result,error)`.
- PolicySpec содержит Style; только Candidates/ScanBytes масштабируются через
  Base/PerKiB/HardCap, остальные лимиты абсолютны; единственный measured-учёт.
- StateSnapshot типизирован, сохраняет aliases/groups и полный Origin
  (ExchangeID/OccurrenceID/RuleVersion). Publish/Renew сохраняют нынешнюю
  семантику History, включая no-op повторов без продления TTL. TTL остаётся
  настройкой реализации store, а не аргументом каждого вызова.
- Body/Digest поддерживают handoff before → executor; описан запрет второго Mask.
  Push/Finish возвращают 0..N frames, Framing=Auto допустим, удержание явно.
- Evaluate точно покрывает replay двух compiled policies по полям, examples,
  draft/alone backtest, privateCopy/Contains, editor pattern/templates/macros.
  PrivateCopy следует текущему коду: проверяет все JSON names/values и опускает
  чувствительное тело, а не просто заменяет известные пары.
- `engine/doc.go` описывает lifecycle, ownership, конкурентность и обязанности
  хоста; `docs/engine/contract.md` содержит ссылки на 06/07/08/00/10, таблицы
  миграции старых типов и соответствия budget-счётчиков.
- `conformance_test.go`: 37 сценариев, каждый с `t.Skip("not implemented")`.
  `stub_test.go`: активная проверка отказа заглушек на nil/zero receivers и
  отсутствия выдаваемых тел/frames; S9 удаляет/заменяет этот stub-specific тест.

## Что не сделано

Реализация алгоритмов, store, cache и Evaluate намеренно отсутствует (S6/S9/S10).
Пропущенные conformance-сценарии не доказывают работоспособность движка.
Подпакеты, root go.mod/go.work, хост-прокси, консоль и плагин не изменялись.
Зона соблюдена; единственный файл вне `engine/*.go`, `engine/go.mod`,
`docs/engine/` — этот отчёт, прямо предусмотренный заданием.

## Проверки

Из каталога `engine/` выполнено:

```text
gofmt -l .
# пустой вывод, exit 0
go vet ./...
# пустой вывод, exit 0
go test ./...
ok  github.com/andreeyka/llm-guard/engine  0.003s
go test -race ./...
ok  github.com/andreeyka/llm-guard/engine  1.025s
go test -run TestConformance -v ./...
# 37 SKIP (not implemented), PASS, exit 0
ok  github.com/andreeyka/llm-guard/engine  0.004s
```

`git diff --check` — пустой вывод. Корневой модуль не затронут; его тесты не
запускались. GOCACHE override не потребовался. Race-проверка относится только к
заглушкам; реальные конкурентные сценарии остаются в таблице S9.

## Ломающие решения и миграция

Это новый API без compatibility wrappers. В сравнении с предварительным 06:

- Общие Action/BodyResult разделены по направлениям; ответный ноль — Abort.
- Нет ForwardUnprotected/Open/PassOriginal внутри engine.
- Snapshot содержит typed pairs, не EncodedPairs; Save переименован Publish.
- StateStore TTL задаётся реализацией; NewMemoryStore возвращает `(StateStore,error)`.
- Tokens называется InputMarkers (это не model tokens); Accounting и отдельный
  VerificationBytes отсутствуют.
- CaptureMetadata — безопасный ноль; прежние originals/128 KiB выбираются хостом
  явно. Секретные строки снимка нельзя сериализовать обычным JSON для persistence.
- Нет Correlation.Generation/ParentID, delivery levels, KeyProvider.Lookup,
  ConfigProvider.Watch, DeleteChain, универсального RedactWholeField.

Хостам нужно проверять действия/coverage/fault, не повторять Mask и не выдавать
оригинал при отказе. Полная миграционная заметка — `docs/engine/contract.md`.

## Открытые вопросы и передача

Блокеров S2 нет. Отчёт S1 отсутствовал в рабочей копии: имена согласованы таблицей
с текущим domain.WorkLimits; ключевое соответствие Tokens → InputMarkers,
ChargeVerification → ScanBytes. Калиброванные значения по умолчанию переносит S9
из S1, контракт не придумывает собственные значения.

S9 должен реализовать переходы состояния/контексты и включить 37 conformance
сценариев; S10 — явный codec и encryption typed snapshots; S7/S11 — host-level
проверки actions, handoff digest и credential-scoped Backend. Отдельная проверка
другой моделью перед интеграцией остаётся у координатора по правилу плана 10.
