# 08. Рецензия архитектуры v2 от аналитика движка

Дата: 2026-11-30. Объект рецензии: `06-architect-design-v2.md`, разделы §3.1–3.4, §6 (W1–W4) и §7. Ссылки на код даны от корня llm-guard (`2069500`). Эксперименты выполнены в scratch-копии `/tmp/llmguard-research/scratch-analyst-engine/repo`. Метки: [П] — проверено, [О] — оценка.

## 0. Главное

1. **Расследование девяти находок можно снять с плана.** Это артефакт моего эксперимента в 01 П2, а не потеря находок быстрым matcher [П, В]. Мой корпус `mine` собирается из исходников `internal/` scratch-копии (`zz_scratch_bench_test.go`, `scratchCorpus`). Прогон «measured с быстрым matcher» шёл с пропатченным `internal/detect/scan.go`, то есть по другому корпусу. Повтор на одном корпусе (`TestScratchFindingsDiff`, сравнение множеств `rule|path|span|value`):

   ```
   DIFF legacy(10985) vs measuredFull(10985): only-legacy=0 only-measuredFull=0
   DIFF legacy(10985) vs measuredFast(10985): only-legacy=0 only-measuredFast=0
   ```

   Вывод сохранён в `/tmp/llmguard-research/scratch-analyst-engine/findings-diff.txt`. После теста `scan.go` восстановлен и совпадает с репозиторием. Строку §9 «Fast matcher теряет находки — потенциально критическое» нужно убрать. Измеренный fix остаётся без условия «сначала reproducer». Разница 10 994 и 10 985 в моих таблицах 01 объясняется тем же артефактом.
2. **«block по умолчанию» нельзя выпускать в одиночку.** С `block` и текущими лимитами прокси отвечает 422 уже на ~70 KB логов (01 П1). Для кодинг-агента это значит, что продукт перестанет работать. Исправлять нужно парой: `block` и откалиброванные лимиты. Подробности в §3 ниже.
3. **API реализуем поверх текущего кода без переписывания ядра.** Но W2 недооценён: Coverage, Evaluate, Action/Fault и дедлайны — это новая работа, а не перенос. Моя оценка W1–W3+W8 — **21–35** дней против 18–30 у архитектора.

## 1. API v2 (§3.1–3.4) против текущего кода

| Элемент v2 | Что есть сейчас | Реализуемость и скрытая работа | Для v0 |
|---|---|---|---|
| `Compile(PolicySpec)` → immutable Policy, `Engine.Reload` | `rulesmgr.Manager.build` (`internal/rulesmgr/manager.go:491-556`), `atomic.Pointer` (`:116`); `catalog.LoadLayers(builtin, extra fs.FS)` (`internal/catalog/load.go:105`) | Да. Работа — разрезать rulesmgr. Компиляция полного каталога занимает около 294 мс (03 E1), поэтому Evaluate и preview не должны компилировать полную Policy на каждый запрос | нужно |
| **В PolicySpec нет Style** (`mask_style`, `mask_domain`) | `guard.Style` (`internal/guard/fields.go:16-27`), от него зависит eligibility кэша (`internal/guard/turn.go:151`) | Пропуск в контракте: добавить `Style{Aliases, AliasDomain}` | нужно |
| `Action`, нулевое значение — `Reject` | `Turn.Mask` возвращает `error`; `Addon` отображает ошибку в pass/block (`internal/guard/decision.go:13-44`); код причины берётся из `domain.Error.Code` и `budget.Failure()` | Для `Mask` хорошо: дешёвая обёртка (около 0.5 дня). **Противоречие в `StreamResult`**: нулевое значение (`Action=Reject`, пустой `Output`) совпадает с «пустой Output = удержание». Нужен явный `Hold`/`Continue`, иначе адаптер не отличит удержание от отказа. Для `Restore` нужно определить, что значит `Reject`, когда ответ уже частично отдан: сейчас при сбое делается rollback в pass-through (`internal/protocol/wire_stream.go:227`). Действия стоит развести по направлениям: Request {Reject, Forward…}, Response {Deliver, Hold, PassOriginal, Abort} | нужно, с исправлением |
| `Coverage` по полям | Обход полей — **allowlist** видимых модели полей (`internal/protocol/request.go:90-117,147-195`). Незнакомые члены и типы item молча пропускаются, учёта пропущенного нет. Полный перечень полей умеет только `VisitJSON` (`internal/protocol/fields.go:107`, используется в `privateCopy`) | Новая работа: инструментировать walker или сравнивать с `VisitJSON`. На 1.6 MB это порядка 200+ полей, и полный `Fields[]` в каждом результате и событии стоит памяти. Пока отказ идёт на весь запрос, v0-Coverage вырождается в `Complete=true` или `Reject` | v0: `Complete` + счётчики + причина; per-field — только для непокрытых полей, вместе с `RedactWholeField` |
| `ScalingLimit{Base, PerKiB, HardCap}` | `domain.WorkLimits` абсолютны, задаются в `NewWorkBudget` (`internal/domain/budget.go:67`) на каждый запрос (`internal/guard/addon.go:177-186`) | **Ложится просто**: вычислить `WorkLimits` из размера тела до `NewWorkBudget`, это меньше 0.5 дня. Расхождения в счётчиках: (1) `VerificationBytes` в коде — это тот же счётчик `ScanBytes`, который в measured-режиме ведёт `ChargeVerification` вместо `ChargeScans` (`internal/domain/budget.go:100-117`); раздельных счётчиков нет. (2) В v2 нет measured-счётчиков `ItemHashBytes`, `FieldHashBytes`, `NewTextBytes` (`internal/domain/budget.go:159-176`). (3) `MaxFieldBytes` нового типа в коде нет. (4) Не указано, какой учёт (legacy или measured) остаётся. Предлагаю один: measured с быстрым matcher (01 П2), legacy удалить | нужно; калибровка на корпусах 01 П1: логи ≈118 кандидатов/KB, код ≈40 B scan на байт входа |
| `Engine.Evaluate` для портала | Портал сегодня вызывает движок напрямую в 5 сценариях: replay двух движков по полям (`internal/inspector/replay.go:33-55`); одиночные движки Alone/Current (`internal/rulesmgr/console.go:367-495`); `detect.CompilePattern` в редакторе (`internal/inspector/editor.go:267`); `detect.Macros` (`:99`); examples (`internal/inspector/examples.go:113,217,246`). Ещё `privateCopy` обходит **все** члены JSON, а не поля маскирования (`internal/guard/private_copy.go:32`) | Один метод `Evaluate` не покрывает эти сценарии: нужно 4–5 операций или вариантов запроса. Около 2–3 дней. В WBS эта работа не видна явно: в W2 перечислены «события/capture/coverage», в W6 — DTO портала | нужно (портал — главный приоритет); выделить отдельной строкой |
| Кэш в Engine | `maskCache` уже живёт на уровне процесса и передаётся в Turn (`internal/guard/addon.go:58-60,187`). Ключ = pepper + project key + revision + format + selector (`internal/guard/mask_cache.go:52-62`). Eligibility: только `Mask`, classic и без scope (`internal/guard/turn.go:151`) | Перенос дешёвый, 0.5–1 день. Key epoch уже неявно в ключе. Добавлять Scope в ключ нужно, только если ключи станут разными по scope (`KeyProvider.Current(Scope)`). Кэш для observe — новая работа; квадратичный `CoveredBy` чинится сортировкой и sweep без кэша | перенос — да; observe-кэш — после замеров |
| `StateStore` Publish/Renew против `state.History` | `Load`/`Save`/`Renew` с той же семантикой: put-if-absent-or-identical, идемпотентный Renew (`internal/state/history.go:10-15`, `internal/state/memory.go:64-141`) | Соответствие 1:1. Новое: TTL на вызов (сейчас TTL задаётся в store, `internal/state/memory.go:43`), `DeleteChain` (текущий поток его не использует), **`EncodedPairs []byte`**. Последнее заставляет и memory-store сериализовать `Pairs` (приватные maps, `internal/state/pairs.go:10-15`) на каждый ход. Лучше типизированный Snapshot в контракте и codec только в durable-адаптере (W9) | v0: Load/Publish/Renew на типах; codec, DeleteChain, KeyEpoch — W9 |
| `Scope{Tenant, Client, Backend}` | `{Project, Upstream, Client}`; `Upstream` = HMAC формата, host и **учётных заголовков** (`internal/guard/scope.go:14-38`), то есть изоляция по API-ключу пользователя | Явно записать, что хост обязан включать идентичность учётных данных в `Backend`. Иначе два пользователя с одинаковым `previous_response_id` в одном Backend смешаются | нужно |
| Дедлайны (5 таймаутов) | `ctx` уже проверяется по полям, правилам и кандидатам (`internal/detect/engine.go:198,224`; `internal/guard/fields.go:55`) | Реализуемо, но 5 таймаутов × 2 хоста — это матрица тестов | v0: `MaskTimeout` + `StreamIdleTimeout`; остальные позже |
| `Document.Format` и `BeginRequest.Format` | — | Дублирование; оставить одно (или проверять равенство) | мелочь |
| `KeyProvider.Lookup(epoch)`, `Correlation.Generation/TraceID`, `MaxActiveExchanges`, `Event.Sequence` | Ключ сейчас один (`internal/config/config.go:223`); Turn уже получает ключ на ход (`internal/guard/turn.go:33`) | Per-scope ключ дешёв, потому что ключ уже передаётся в Turn. `Lookup` нужен только с durable-хранением | лишнее для v0, кроме `Current` |
| `StreamResult.Output [][]byte`, bare JSON → RawSSE | push-слой — 49 строк (03 E1); framer уже инкрементальный (`internal/protocol/sse.go:72,178`) | Реализуемо. Работа уходит в нормализацию «голого» JSON CPA и fuzz по разрезам | нужно |

## 2. WBS W1–W4

| Строка | v2 | Моя оценка | Почему |
|---|---:|---:|---|
| W1 engine module, Policy, разрез rulesmgr, registry metadata | 7–11 | **7–11** | Согласен. E1 подтвердил, что после выноса Turn граф чистый и `CGO_ENABLED=0` работает. Основная работа — разрез rulesmgr (2.9 тыс. строк) и пути от CWD (`internal/rulesmgr/manager.go:141`). «Registry metadata» стоит определить списком, иначе строка резиновая |
| W2 Exchange/Push/Finish, пары, scope/key epoch, кэш, события, capture, coverage | 5–8 | **8–13** | Не учтено: (а) Action/Fault по всем путям отказа и отдельные действия для ответа, 1 день; (б) Coverage — новый учёт walker, 1.5–3 дня; (в) **Evaluate** для портала, 2–3 дня (если не в W6); (г) дедлайны и cleanup, 1 день; (д) перенос capture-политики из `audit.go` в события движка, 1–2 дня; (е) push-поток с fuzz, нормализация bare JSON, `Output[]`, 2–3 дня. E1 снизил риск только для (е) и для шва модуля |
| W3 миграция прокси | 3–6 | **3–6** | Согласен, если инспектор переходит на Evaluate в W6, а не здесь. Риск — паритет журнала (`ConfirmedThrough`, 4 тела, partial/reason; `internal/guard/audit.go:275-344`) |
| W8 cross-module | 3–5 | 3–5 | Согласен |
| **W1–W3+W8** | **18–30** | **21–35** | Снижение с моих 21–39 обосновано только для потока (49 строк push) и модульного шва. Новые элементы v2 (Coverage, Evaluate, Fault, дедлайны, KeyProvider) добавили работу, которой не было в моей оценке 01 |
| W4 бюджет, масштаб лимитов, observe, perf; measured 0.5–1 внутри | 2.5–6 | **3–6**, разделить на W4a и W4b | W4a, срочно и до всего (около 1 дня): block по умолчанию **вместе** с откалиброванными лимитами, отказ WS upgrade к защищаемым endpoint, security-регрессия «апстрим получил 0 байт». W4b (2–5 дней): ScalingLimit, measured-fix с учётом `s.examined` (0.5–1), sweep для `CoveredBy` (0.5), observe-кэш (1–2, по замерам), perf-бюджеты в CI. Расследование 9 находок — **0 дней** (см. §0) |

**Не учтено нигде [О]:** около 70 % CPU уходит в NFA-путь Go `regexp` (01 §6.2). Даже после всех W4 холодные 1.6 MB логов стоят около 1.1 с, а кода — около 0.45 с (01 П3). Если владельцу нужна «скорость важнее редких функций», нужна строка «стоимость правил» на 2–4 дня: топ дорогих правил по `Engine.Costs` (`internal/detect/engine.go:250`), якоря и упрощение regexp, кэш по умолчанию. Без неё v2 не обещает целевой latency.

## 3. Дефекты (§7)

| Дефект | Приоритет и место в v2 | Мой вердикт |
|---|---|---|
| budget + `pass` → оригинал апстриму | до выделения, W4 | **Согласен, но раньше и парой.** Это hotfix текущего продукта, не связанный с выделением; делать первым. Одиночный `block` даёт 422 на ~70 KB логов и ~850 KB кода (01 П1), то есть отказ в работе. Минимальная пара: `on_unsupported: block` и лимиты по умолчанию, покрывающие около 2 MB типичной истории. Калибровка 01 П1: `Candidates` ≈ 150 на KiB и `ScanBytes` ≈ 64 KiB на KiB (legacy) с HardCap. Можно сделать сразу через `ScalingLimit`, это меньше 0.5 дня. Плюс migration note и тест «апстрим получил 0 байт» (основа — `TestScratchPassLeaksE2E` из 01) |
| WS не маскируется | до выпуска, W4/W3 | Согласен: запрет upgrade к защищаемым endpoint — около 0.5 дня, в W4a. Сейчас `Requestheaders` выходит на `Method != POST` (`internal/guard/addon.go:85`) |
| measured обходит быстрый matcher | W4, «не менять вслепую», reproducer 9 различий | **Условие снять** (§0): на одном корпусе множества находок совпадают. Fix: `matcher.find` + списание `s.examined`; поправить фикстуру `TestAnchorFallbackChargesWork` (`internal/detect/anchors_test.go:232`). Заодно решить, оставлять ли два режима учёта: предлагаю один |
| observe `CoveredBy` квадратичен | W4 до заявления о скорости | Согласен. `Occurrences` уже отсортированы по `Source.Start` (`internal/guard/turn.go:220`), так что sweep — около 0.5 дня без кэша |
| журнал режет тела до 128 KiB | ограничение, W6 | Согласен |
| scope = HMAC ключа, ротация рвёт историю | W2 с новым API | Согласен. Сохранить изоляцию по учётным данным (см. §1, Scope) |

**Предлагаемый порядок:** W4a (hotfix: block + лимиты + WS-запрет + регрессия), затем W0, W1, W2 (вместе с Evaluate), W3, затем W4b и строка «стоимость правил» до объявления perf baseline.

## 4. Открытые вопросы

1. **Архитектору.** Где в WBS Evaluate (W2 или W6)? Какой учёт остаётся в `BudgetPolicy` — legacy или measured?
2. **Владельцу.** Допустим ли hotfix «block + поднятые лимиты» в текущем продукте до начала выделения? Это ломающее изменение поведения по умолчанию.

Не проверено: стоимость Coverage на реальном walker (оценка по чтению кода), время компиляции Policy для одиночного правила.
