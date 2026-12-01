# Техническая спецификация исправлений аудита: модуль `engine/` (Masking Engine)

## Обзор и инварианты модуля

Настоящий документ содержит исчерпывающую инженерную спецификацию по устранению **19 находок аудита** в модуле движка маскирования `github.com/andreeyka/llm-guard/engine` (`engine/`).

Все предлагаемые исправления обязаны соблюдать следующие архитектурные и контрактные инварианты ([contract.md](../engine/contract.md)):

1. **Изоляция и чистота зависимостей:** `CGO_ENABLED=0`, отсутствие новых сторонних зависимостей (допустимы только стандартная библиотека Go 1.26.0, `gopkg.in/yaml.v3`, `golang.org/x/net`, `golang.org/x/text`). Проверка выполняется скриптом [`scripts/check-engine-module.sh`](../../scripts/check-engine-module.sh).
2. **Публичный API-контракт `engine` и `engine/rules`:** сохранение обратной совместимости публичных сигнатур `engine` v0.x и снимка поверхности [`engine/rules/testdata/api.txt`](../../engine/rules/testdata/api.txt) (`TestPublicSurface`). Любые новые поля опций должны иметь безопасные нулевые значения по умолчанию.
3. **Fail-closed и точность `Coverage`:** `ForwardProtected` разрешён исключительно при `Coverage.Complete == true` и `Fault == nil`. Неизвестные или непокрытые текстовые структуры не пропускаются молча.
4. **Детерминизм и отсутствие утечек секретов:** никаких сырых оригиналов в ошибках/диагностиках/логах, отказ от неконтролируемого роста памяти, строгое соблюдение `BudgetPolicy`, `CapturePolicy` и детерминированного `Dependencies.Clock`.

---

## Сводный реестр находок

| ID | Критичность | Приоритет | Компонент | Краткое описание |
|---|---|---|---|---|
| [`BUG-ENG-01`](#bug-eng-01) | High | P1 | `internal/protocol` | Неотсортированные правки в `WireStream.restore` приводят к молчаливой потере/искажению маркеров и алиасов в потоковом JSON |
| [`BUG-ENG-02`](#bug-eng-02) | High | P1 | `internal/protocol` | `WireStream.close()` молча теряет завершённый CR-кадр SSE при `UpstreamFailure` |
| [`SEC-ENG-03`](#sec-eng-03) | High | P1 | `engine`, `internal/protocol` | Утечка `provider_credential` в захваченные события при несовпадении формата и неограниченный `addRequest` до проверки `MaxBodyBytes` |
| [`SEC-ENG-04`](#sec-eng-04) | High | P1 | `internal/protocol` | 7 конкретных обходов маскирования в протокольных обходчиках при `Coverage.Complete == true` |
| [`SEC-ENG-05`](#sec-eng-05) | Medium | P2 | `engine`, `internal/maskcore` | Неэкранированный разделитель `\x00` при построении ключей кеша (риск межтенантной коллизии) |
| [`SEC-ENG-06`](#sec-eng-06) | Medium | P2 | `internal/placeholder`, `internal/detect` | Слишком широкое регулярное выражение legacy-маркера `~g([A-Za-z])...~` принимает 25 невалидных кодов и пропускает подстроки секретов |
| [`DOS-ENG-07`](#dos-eng-07) | Medium | P2 | `engine` | Обход `StreamIdleTimeout` пробелсодержащими строками SSE и ведущими пробелами в режиме `Auto` framing |
| [`DOS-ENG-08`](#dos-eng-08) | Medium | P2 | `internal/maskcore` | Неучтённая амплификация памяти (~160+ MiB на 32 MiB запрос) в `literalIndex` (`suffixarray.New`) |
| [`DOS-ENG-09`](#dos-eng-09) | Medium | P2 | `engine`, `internal/state` | Неограниченный рост памяти в `MemoryHistory` и `chain.renewals` |
| [`BUG-ENG-10`](#bug-eng-10) | Medium | P2 | `engine`, `internal/maskcore` | `maskcore.Reveals` игнорирует настроенную `BudgetPolicy`, используя захардкоженный `DefaultWorkLimits()` |
| [`DOS-ENG-11`](#dos-eng-11) | Medium | P2 | `engine`, `internal/ruleset` | Неограниченная/небюджетированная работа в `Evaluate` (`compoundSnippet`, `RuleYAML`, `Cases`) и неотменяемая проверка примеров в `Compile` |
| [`SEC-ENG-12`](#sec-eng-12) | Medium | P2 | `engine` | Удержание чувствительных данных (`x.key`, `x.capture`, `x.stream.ws.hits`, `s.final.Output`) на структурах `Exchange`/`Stream` после `Finish()` |
| [`BUG-ENG-13`](#bug-eng-13) | Medium | P2 | `engine`, `internal/maskcore` | Преждевременный вызов `turn.PublishCache()` в `Mask()` до `ObserveRules`, `ctx.Err()` и `AuditRequired` |
| [`BUG-ENG-14`](#bug-eng-14) | Medium | P2 | `internal/detect` | В `detect/layout.go` пропущены руны `'['` и `']'` в списке `reserved` для `OpaqueTokens` |
| [`LOW-ENG-15`](#low-eng-15) | Low | P3 | `internal/maskcore` | `protectAliasSpans` обрезает структурированные поля (`GeoPoint`/`GeoBox`) при частичном пересечении с алиасом, вызывая ложный отказ |
| [`LOW-ENG-16`](#low-eng-16) | Low | P3 | `internal/protocol` | Пропуски восстановления полей ответа по сравнению с маскированием запроса (Chat, Responses, Claude, Gemini) |
| [`LOW-ENG-17`](#low-eng-17) | Low | P3 | `internal/protocol` | Устаревший `PendingBytes` и удерживаемый буфер `framer.pending` после отката `WireStream.fail()` |
| [`LOW-ENG-18`](#low-eng-18) | Low | P3 | `engine` | Противоречие между реализацией `Exchange.Restore` и его doc-комментарием для `Framing: RawSSE` с media type отличным от `text/event-stream` |
| [`LOW-ENG-19`](#low-eng-19) | Low | P3 | `engine`, `internal/catalog`, `internal/maskcore` | Мелкая гигиена движка (`Verify` SHA-256 до проверок, захардкоженный `CodeWorkBudget`, trailing YAML в `DecodeException`, doc/порядок `ConsoleFile`, прямой `time.Now()`) |

---

<a id="bug-eng-01"></a>
## 1. BUG-ENG-01: Неотсортированные правки в потоковом восстановлении JSON (`WireStream.restore`) молча теряют или искажают маркеры и алиасы

### Метаданные
- **Критичность:** High
- **Приоритет:** P1
- **Компонент:** `engine/internal/protocol` (потоковое восстановление JSON-аргументов инструментов и структурированного вывода)
- **Локализация:**
  - [wire_stream.go](../../engine/internal/protocol/wire_stream.go#L533-L591) (`WireStream.restore`)
  - [fields.go](../../engine/internal/protocol/fields.go#L37-L74) (`fieldWalker.object`)
  - [structures.go](../../engine/internal/protocol/structures.go#L75-L77), [structures.go](../../engine/internal/protocol/structures.go#L102-L103) (`positionOf`, `boxOf`)

### Описание проблемы и первопричина

В потоковом режиме (`WireStream`) JSON-каналы (`l.json == true` — аргументы функций в OpenAI Chat/Responses, `input_json_delta` в Claude, структурированный JSON-вывод OpenAI Responses `s.jsonOutput`) собираются из последовательности кусочков `l.pieces` (по одному `jsonString` на SSE-кадр) в объединённую строку `text` (`wire_stream.go:525-529`). После закрытия канала вызывается `r.argumentValues(object)` (`wire_stream.go:542`), который наполняет `r.edits` и `r.hits` через `fieldWalker.object()` (`fields.go:37-74`).

**Первопричина** состоит в том, что `r.edits` **не гарантированно отсортированы по возрастанию `Start`**, причём сразу по трём независимым причинам:
1. В `fieldWalker.object()` ([fields.go](../../engine/internal/protocol/fields.go#L38-L43)) вызов `w.structure(point)` для пары ключей `lat`/`lon` выполняется **до** цикла по `o.keys` (`fields.go:46-72`). Если в JSON перед `lat`/`lon` стоит любой другой ключ со строкой, содержащей маркер или алиас (например, `{"label":"[dlp:secret:ABCDEF12]","lat":10.7286,"lon":-56.9870}`), то правки для `lat` и `lon` (с большими смещениями) добавляются в `r.edits` **раньше**, чем правка для `"label"` (с меньшим смещением).
2. В `pointOf` ([structures.go](../../engine/internal/protocol/structures.go#L34-L56)) компоненты всегда добавляются в порядке `[широта, долгота]` (`axes[0]`, `axes[1]`). Если в JSON порядок ключей `{"lon":-56.9870,"lat":10.7286}`, правка `lat` (больший `Start`) предшествует правке `lon` (меньший `Start`).
3. В GeoJSON-структурах `positionOf` ([structures.go](../../engine/internal/protocol/structures.go#L75-L77)) и `boxOf` ([structures.go](../../engine/internal/protocol/structures.go#L102-L103)) порядок компонент жёстко задан как «сначала широта, затем долгота» (`[1, 0]` для позиции `[lon, lat]`, `[1, 0, dim+1, dim]` для `bbox`), поэтому `p.node.start` для широты **всегда** строго больше `p.node.start` для долготы.

Далее в `WireStream.restore` ([wire_stream.go](../../engine/internal/protocol/wire_stream.go#L560-L591)) реализован однопроходный цикл распределения правок по кадрам `l.pieces`, который **критически предполагает строгую сортировку `edits` по возрастанию `Start`**:

```go
offset, i := 0, 0
for _, p := range l.pieces {
    next := offset + len(p.node.value)
    ...
    for i < len(edits) && edits[i].Start < next {
        e := edits[i]
        if e.End <= offset {
            i++
            continue
        }
        ...
        i++
    }
    ...
    offset = next
}
```

Если `edits[0].Start >= next` (например, правка `lat` лежит в кадре 2, а `edits[1]` — маркер в `"label"` или `lon` — лежит в кадре 0), внутренний цикл `edits[i].Start < next` прерывается мгновенно на кадре 0 (`i` остаётся 0). Когда цикл доходит до кадра 2, применяется `edits[0]`, `i` переходит к `1`, и для `edits[1]` срабатывает ветка `if e.End <= offset { i++; continue }` — правка `edits[1]` **молча отбрасывается без ошибки**. Кроме того, при `edits[0]` и `edits[1]` в пределах одного кадра `p.node.project(local)` переупорядочивает внутри `project`, но `local` передаётся в порядке `edits`, а не в порядке байтов, и при разбиении правки на границы кадра (`e.End > next`) `break` блокирует все последующие меньшие правки.

### Влияние и сценарий воспроизведения

- **Влияние:**
  - Молчаливая потеря восстановления маркеров (`[dlp:...]`) и алиасов (включая геокоординаты `lon`) в потоковых ответах OpenAI Chat, OpenAI Responses (tool calls + structured JSON output) и Claude (`input_json_delta`).
  - Клиент/инструмент получает невосстановленные маркеры или «перемешанные» координаты (широта восстановлена, долгота осталась фиктивной — искажение данных!).
  - При частичном перекрытии или инверсии внутри одного кадра возможно нарушение инвариантов `ApplyBodyEdits` (`fail` -> откат в `PassUpstream`) или несоответствие `hits[i]` и `edits[i]`.
- **Сценарий воспроизведения:**
  1. Запрос в `MaskMode` с `Style.Aliases = true` (или с любым `GeoPoint` в аргументах инструмента) маскирует email (`user@corp.ru` -> `[dlp:email:AAAAAAAA]`) и точку (`55.7558, 37.6173` -> `10.1234, -20.5678`).
  2. Модель в потоковом tool call возвращает JSON по кусочкам:
     - Кадр 1: `{"email":"[dlp:email:AAAAAAAA]",`
     - Кадр 2: `"lon":-20.5678,"lat":10.1234}`
  3. `r.argumentValues` выдаёт `r.edits` в порядке: `[lat (кадр 2), lon (кадр 2), email (кадр 1)]`.
  4. На кадре 1 `edits[0].Start` (позиция `lat`) больше `next` (конец кадра 1) — цикл не выполняется. На кадре 2 восстанавливаются `lat`, затем `lon`, а `email` отбрасывается условием `e.End <= offset`. В итоге клиент получает `{"email":"[dlp:email:AAAAAAAA]","lon":37.6173,"lat":55.7558}` без ошибки.
  5. Аналогично для GeoJSON: кадр 1 `{"type":"Point","coordinates":[-20.5678,`, кадр 2 `10.1234]}` — `lat` (кадр 2) идёт раньше `lon` (кадр 1), поэтому `lon` молча остаётся `-20.5678`!

### Метод исправления

1. **Синхронная сортировка `edits` и `hits` по `Start` в `WireStream.restore`** ([wire_stream.go](../../engine/internal/protocol/wire_stream.go#L530-L561)):
   - Ввести внутреннюю структуру `editWithHit` (или индексную перестановку) и отсортировать `edits` и `hits` совместно по возрастанию `Start` (стабильно, с проверкой `End`) сразу после формирования `edits`/`hits` (перед циклом распределения по `l.pieces`).
   - Добавить явную валидацию монотонности и непересечения (`edits[k].Start < edits[k-1].End || edits[k].End < edits[k].Start`), возвращая ошибку вместо молчаливого искажения, если обнаружено перекрытие.
2. **Порядок `r.edits`/`r.hits` в `responseRestorer.structure`** ([response.go](../../engine/internal/protocol/response.go#L357-L367)) — дополнительная страховка (defense-in-depth):
   - Хотя `jsonObjectText` использует `node.project` (который сам сортирует индексы, возвращая результат в исходном порядке `edits`), в `WireStream.inspect` ([wire_events.go](../../engine/internal/protocol/wire_events.go#L218-L220)) `f.record` записывает `f.sources[e.Start] = h`, а `flush()` сортирует `f.edits` по `Start`. Гарантировать, что в `WireStream.restore` инвариант «`edits` и `hits` строго отсортированы и не пересекаются» проверяется и обеспечивается централизованно.

**Фрагмент исправления ([wire_stream.go](../../engine/internal/protocol/wire_stream.go#L530-L570)):**

```go
type restoreEntry struct {
	edit domain.BodyEdit
	hit  streamHit
}

func sortRestoreEntries(edits []domain.BodyEdit, hits []streamHit) ([]domain.BodyEdit, []streamHit, error) {
	if len(edits) != len(hits) {
		return nil, nil, errors.New("mismatched restore edits and hits")
	}
	if len(edits) <= 1 {
		if len(edits) == 1 && (edits[0].Start < 0 || edits[0].End < edits[0].Start) {
			return nil, nil, errors.New("invalid restore edit span")
		}
		return edits, hits, nil
	}
	entries := make([]restoreEntry, len(edits))
	for i := range edits {
		entries[i] = restoreEntry{edit: edits[i], hit: hits[i]}
	}
	sort.SliceStable(entries, func(i, j int) bool {
		if entries[i].edit.Start != entries[j].edit.Start {
			return entries[i].edit.Start < entries[j].edit.Start
		}
		return entries[i].edit.End < entries[j].edit.End
	})
	prevEnd := 0
	for i, e := range entries {
		if e.edit.Start < prevEnd || e.edit.End < e.edit.Start {
			return nil, nil, errors.New("overlapping restore edits")
		}
		prevEnd = e.edit.End
		edits[i] = e.edit
		hits[i] = e.hit
	}
	return edits, hits, nil
}
```

Вызов в `WireStream.restore` непосредственно перед `offset, i := 0, 0` (после строки 559):

```go
	edits, hits, err = sortRestoreEntries(edits, hits)
	if err != nil {
		return err
	}
```

### Граничные случаи и совместимость

- **Публичный API:** изменения полностью внутри `engine/internal/protocol`, публичный контракт `docs/engine/contract.md` не меняется, `CGO_ENABLED=0`, новых зависимостей нет.
- **Синонимы координат (`{"lat": 10.1, "latitude": 10.1, "lon": 20.2}`):** оба числовых узла `lat` и `latitude` имеют непересекающиеся `node.start..node.end`, после `sortRestoreEntries` оба корректно распределяются по своим кадрам с точным сохранением `hits[i].hit.Path`.
- **Правая/левая граница кадра:** если правка разрезана между двумя или более кадрами (`e.Start < next && e.End > next`), `e.Start >= offset` истинно ровно для первого кадра (туда пишется `Replacement` и префикс `Path`), а в следующих кадрах `replacement = ""` стирает хвост маркера/алиаса — после сортировки это работает детерминированно для любого порядка ключей JSON.
- **Текстовые каналы (`!l.json`):** `RestoreEditsWithAliases` возвращает отсортированные правки, но прогон через `sortRestoreEntries` служит дешёвой проверкой инварианта и для них.

### Критерии приёмки и тест-план

1. **Unit-тест (регрессия порядка ключей):** `TestWireStreamRestoreJSONUnsortedEdits` в `engine/internal/protocol/wire_stream_test.go` — потоковый JSON с кусочками `{"email":"[dlp:email:...]","lon":<aliasLon>,"lat":<aliasLat>}` (в OpenAI Chat, OpenAI Responses `function_call_arguments`, Claude `input_json_delta`, Responses `jsonOutput`), проверка побайтового восстановления всех 3 значений и корректности `Restored()` (`Path`, `Original`, `Frames`).
2. **Unit-тест GeoJSON `Point` и `bbox` в потоке:** разбиение `{"type":"Point","coordinates":[<aliasLon>,<aliasLat>]}` и `{"type":"Feature","bbox":[<w>,<s>,<e>,<n>]}` на произвольные фрагменты (вплоть до 1 байта на кадр).
3. **Unit-тест перекрывающихся правок:** проверка, что `sortRestoreEntries` возвращает ошибку при перекрытии (`Start < prevEnd`), переводя поток в безопасный откат `PassUpstream`.
4. **Fuzz-расширение:** добавить кейс с GeoJSON/координатами + маркерами в [`FuzzStreamCuts`](../../engine/stream_fuzz_test.go).

---

<a id="bug-eng-02"></a>
## 2. BUG-ENG-02: `WireStream.close()` молча теряет завершённый CR-кадр SSE при `UpstreamFailure`

### Метаданные
- **Критичность:** High
- **Приоритет:** P1
- **Компонент:** `engine/internal/protocol` (SSE-фреймер и завершение потока при сбое апстрима)
- **Локализация:**
  - [wire_stream.go](../../engine/internal/protocol/wire_stream.go#L266-L279) (`WireStream.close`)
  - [sse.go](../../engine/internal/protocol/sse.go#L191-L205) (`sseFramer.Finish`)

### Описание проблемы и первопричина

В спецификации SSE (и в [`sseFramer`](../../engine/internal/protocol/sse.go#L61-L63)) последовательность `\r\r` завершает блок, но фреймер удерживает завершённый блок в `f.pending` с флагом `f.scan.completeCR = true` до следующего байта (чтобы отличить `\r` от `\r\n`) или до вызова `Finish()`.

При вызове `WireStream.End(ctx, errUpstreamFailure)` (соответствует `Stream.Finish(ctx, StreamEnd{Kind: UpstreamFailure})` из [stream.go](../../engine/stream.go#L306-L309)) выполняется `WireStream.close(err)` ([wire_stream.go](../../engine/internal/protocol/wire_stream.go#L266-L279)):

```go
func (s *WireStream) close(err error) {
	s.end = err
	if s.failed {
		return
	}
	if !s.bare {
		frames, e := s.framer.Finish(s.ctx, nil)
		if e != nil || err != io.EOF {
			s.fail(cmp.Or(e, err))
			s.emit(s.framer.pending)
			return
		}
		s.frames(frames)
	} else if err != io.EOF {
		s.fail(err)
	}
```

**Первопричина:** при `err != io.EOF` (обрыв апстрима) код **сначала** вызывает `s.framer.Finish(s.ctx, nil)`. Если в `s.framer.pending` лежит валидный UTF-8 кадр, оканчивающийся на `\r\r` (`f.scan.completeCR == true`), то `sseFramer.Finish` ([sse.go](../../engine/internal/protocol/sse.go#L191-L205)):
1. Успешно клонирует `f.pending` в возвращаемый слайс `frames` (`e == nil`).
2. Зануляет и очищает буфер: `clear(f.pending); f.pending = nil` (`sse.go:201-202`).
3. Возвращает `(frames, nil)` в `WireStream.close`.
4. Затем срабатывает условие `if e != nil || err != io.EOF` (так как `err == errUpstreamFailure != io.EOF`).
5. Вызывается `s.fail(err)`, а затем `s.emit(s.framer.pending)` — но `s.framer.pending` **уже `nil`**, а локальная переменная `frames` **игнорируется и теряется**!

Дополнительно в ветке `s.emit(s.framer.pending)` передаётся не клонированный срез, а ссылка на внутренний буфер `s.framer.pending` без его очистки (см. также [`LOW-ENG-17`](#low-eng-17)).

### Влияние и сценарий воспроизведения

- **Влияние:**
  - Нарушение контракта `PassUpstream` ([contract.md](../engine/contract.md#L275-L283)): при откате поток обязан вернуть точные невыданные исходные байты апстрима начиная с первого невыданного байта без потерь и без синтеза успешного EOF.
  - Тихая потеря последнего кадра SSE (до `MaxPendingStreamBytes` байт), содержащего, например, данные или диагностическое сообщение апстрима перед обрывом соединения.
- **Сценарий воспроизведения:**
  1. Хост открывает `StartStream` с `Framing: RawSSE`.
  2. Апстрим присылает `data: {"choices":[{"index":0,"delta":{"content":"hi"}}]}\r\r` (CR-переводы строк без завершающего `\n`).
  3. `Push` удерживает этот блок в `s.framer.pending` (`completeCR == true`), возвращает `Hold`.
  4. Соединение с апстримом обрывается; хост вызывает `Stream.Finish(ctx, StreamEnd{Kind: UpstreamFailure})`.
  5. `WireStream.close(errUpstreamFailure)` вызывает `s.framer.Finish`, который забирает кадр в `frames` и обнуляет `s.framer.pending`. Затем `s.emit(s.framer.pending)` ничего не добавляет. `Stream.Finish` возвращает `Action: PassUpstream, Output: nil` — весь кадр потерян.

### Метод исправления

1. В `WireStream.close(err error)` ([wire_stream.go](../../engine/internal/protocol/wire_stream.go#L266-L290)) **разделить** ветки `err != io.EOF` и `err == io.EOF`:
   - Если `err != io.EOF`: **не вызывать `s.framer.Finish`** вообще (сбой апстрима не является чистым EOF; не нужно ни проверять UTF-8/незавершённый кадр, ни синтезировать завершённый CR-кадр). Сразу выполнить `s.fail(err)` и (при `!s.bare`) сбросить сырой буфер `s.framer` через `s.emit(s.framer.takePending())`.
   - Если `err == io.EOF` и `!s.bare`: вызвать `frames, e := s.framer.Finish(s.ctx, nil)`; при `e != nil` выполнить `s.fail(e)` и `s.emit(s.framer.takePending())`; иначе `s.frames(frames)` и, если `s.failed` после `s.frames`, гарантировать отсутствие остатков в `s.framer`.
2. Добавить вспомогательный метод `takePending() []byte` на `sseFramer` ([sse.go](../../engine/internal/protocol/sse.go#L206)), который возвращает независимую копию `f.pending` (если непустой), очищает и обнуляет `f.pending` и сбрасывает `f.scan` (одновременно решая часть [`LOW-ENG-17`](#low-eng-17)).

**Фрагмент исправления ([sse.go](../../engine/internal/protocol/sse.go#L200-L220)):**

```go
// takePending detaches and clears any retained incomplete SSE bytes on rollback.
func (f *sseFramer) takePending() []byte {
	if len(f.pending) == 0 {
		return nil
	}
	out := bytes.Clone(f.pending)
	clear(f.pending)
	f.pending = nil
	f.scan = sseScanState{}
	return out
}
```

**Фрагмент исправления ([wire_stream.go](../../engine/internal/protocol/wire_stream.go#L266-L292)):**

```go
func (s *WireStream) close(err error) {
	s.end = err
	if s.failed {
		return
	}
	if err != io.EOF {
		s.fail(err)
		if !s.bare {
			s.emit(s.framer.takePending())
		}
		return
	}
	if !s.bare {
		frames, e := s.framer.Finish(s.ctx, nil)
		if e != nil {
			s.fail(e)
			s.emit(s.framer.takePending())
			return
		}
		s.frames(frames)
	}
	if s.failed {
		return
	}
	if s.pendingMarker() {
		s.fail(errIncompleteMarker)
		return
	}
	s.flushOrFail()
}
```

### Граничные случаи и совместимость

- **Порядок байтов при откате:** `s.fail(err)` сначала перекладывает все удержанные полные кадры из `s.queue` в `s.out`, а затем `s.emit(s.framer.takePending())` добавляет в конец незавершённый/CR-удержанный хвост `s.framer.pending`. Строгий байтовый порядок апстрима сохранён.
- **Отменённый контекст при `UpstreamFailure`:** ранее вызов `s.framer.Finish(s.ctx, nil)` при `UpstreamFailure` мог перехватить `s.ctx.Err()` и подменить `cause` через `cmp.Or(e, err)`. В исправленной версии при `err != io.EOF` `cause` всегда остаётся исходной `err`.
- **Чистый EOF (`err == io.EOF`) с CR-кадром:** `s.framer.Finish` по-прежнему завершает CR-кадр и передаёт его в `s.frames(frames)` для нормального восстановления.
- **Контракт и зависимости:** без изменений публичного API, `CGO_ENABLED=0`.

### Критерии приёмки и тест-план

1. **Unit-тест `TestWireStreamCRFrameOnUpstreamFailure`** в `engine/internal/protocol/wire_stream_test.go`:
   - Подать `data: {"choices":[{"index":0,"delta":{"content":"hello"}}]}\r\r` в `Feed`, затем вызвать `End(ctx, errUpstreamFailure)`.
   - Проверить: `PassThrough() == true`, `Cause() == errUpstreamFailure`, `bytes.Join(Take(), nil)` побайтово равен поданному кадру, `Pending()` возвращает `(0, 0)`.
2. **Unit-тест с очередью + CR-хвостом:** кадр 1 удержан в `s.queue` (незавершённый маркер `[dlp:email:`), кадр 2 в `s.framer.pending` (`...\r\r`), затем `UpstreamFailure` — проверить, что конкатенация вывода равна `кадр1 + кадр2` в точном исходном виде.
3. **Интеграционный тест в `engine/stream_test.go` / `conformance_test.go`:** `StartStream(RawSSE)` -> `Push(crFrame)` -> `Stream.Finish(ctx, StreamEnd{Kind: UpstreamFailure})` -> `Action == PassUpstream`, `Partial == true`, `Output` содержит все байты `crFrame`.

---

<a id="sec-eng-03"></a>
## 3. SEC-ENG-03: Утечка `provider_credential` в захваченные события при несовпадении формата и неограниченный `addRequest` до проверки `MaxBodyBytes`

### Метаданные
- **Критичность:** High
- **Приоритет:** P1
- **Компонент:** `engine`, `engine/internal/protocol` (захват тела запроса, редактирование учётных данных провайдера, проверка лимита размера тела)
- **Локализация:**
  - [exchange.go](../../engine/exchange.go#L389-L405) (`Exchange.mask`)
  - [events.go](../../engine/events.go#L257-L272) (`capturedStage.addRequest`)
  - [credentials.go](../../engine/internal/protocol/credentials.go#L28-L35), [credentials.go](../../engine/internal/protocol/credentials.go#L121-L166), [credentials.go](../../engine/internal/protocol/credentials.go#L199-L213) (`providerCredentials`, `ProviderCredentials`, `RedactProviderCredentials`)

### Описание проблемы и первопричина

В методе `Exchange.mask` ([exchange.go](../../engine/exchange.go#L389-L405)) захват исходного тела запроса выполняется **самой первой строкой**, до всех проверок состояния, формата, операции, контекста и `MaxBodyBytes`:

```go
func (x *Exchange) mask(ctx context.Context, d Document) *Fault {
	p := x.p
	body := d.Body
	credentials := x.capture[stageOriginalRequest].addRequest(x.format, body)
	switch {
	case x.terminal != nil:
		return x.terminal
	case d.Format != x.format:
		return fault(CodeFormatMismatch, StageMask)
	case d.Operation != x.op:
		return fault(CodeOperationMismatch, StageMask)
	case uint64(len(d.Body)) > p.budget.MaxBodyBytes:
		return fault(CodeBodyLimit, StageMask)
	}
	if err := ctx.Err(); err != nil {
		return contextFault(StageMask, err)
	}
```

Это порождает две критические уязвимости:

1. **Утечка `provider_credential` в события/журнал при несовпадении формата (`d.Format != x.format`):**
   - `addRequest` вызывается с `x.format` (форматом из `Begin`), а не с фактическим форматом тела `d.Format` и не с универсальным пустым форматом `""`.
   - Если `Begin` был открыт для `OpenAIChat` (или `JSON`), то `providerCredentials[WireFormatOpenAIChat]` пуст ([credentials.go](../../engine/internal/protocol/credentials.go#L28-L35)), поэтому `credentialPaths(format)` ([credentials.go](../../engine/internal/protocol/credentials.go#L52-L55)) возвращает `nil`, и `ProviderCredentials` немедленно возвращает `(nil, true)` без сканирования ([credentials.go](../../engine/internal/protocol/credentials.go#L123-L125)).
   - Аналогично при `x.format == Claude` и `d.Format == OpenAIResponses` ищутся только пути `mcp_servers[].authorization_token`, но не `tools[type=mcp].authorization` / `.headers.*`.
   - При возврате `CodeFormatMismatch` внешний `Exchange.Mask()` ([exchange.go](../../engine/exchange.go#L370)) вызывает `x.emit(ctx, EventRequest, StageMask, start)`, который публикует `Event.Capture.OriginalRequest.Body` (в режиме `CaptureOriginals`) **с открытыми учётными данными провайдера** (например, `mcp_servers[].authorization_token`, `tools[type=mcp].authorization`, `apiKeyString`). В режиме `CaptureRedacted`, если `authorization_token` не совпадает с общими правилами детектора секретов (например, короткий opaque bearer-токен), он также проходит `Reveals` и попадает в журнал!
2. **Неограниченная нагрузка CPU и памяти (DoS) до проверки `MaxBodyBytes`:**
   - Контракт ([contract.md](../engine/contract.md#L122)) прямо требует: *«`MaxBodyBytes` проверяется до аллокаций»*.
   - Однако `addRequest(x.format, body)` вызывает `protocol.RedactProviderCredentials` -> `validJSONWire(body)` + `spanParser` + `parseJSONSpansAtDepth` + `ApplyBodyEdits` на **всем** теле `body` произвольного размера (например, 500 MiB) **до** проверки `uint64(len(d.Body)) > p.budget.MaxBodyBytes` (а также до проверки `x.terminal != nil` и `ctx.Err() != nil`). В `ApplyBodyEdits` при наличии хотя бы одного `provider_credential` происходит полная аллокация нового буфера размером с `body` (500 MiB!), даже если запрос тут же будет отклонён с `CodeBodyLimit` или `CodeCanceled`!

### Влияние и сценарий воспроизведения

- **Влияние:**
  - Прямое нарушение инварианта безопасности контракта ([contract.md](../engine/contract.md#L214)): *«во всех захваченных телах на его месте `"[provider_credential]"`»*. Утечка OAuth/API-ключей сторонних MCP-серверов и Vertex externalApi в журнал аудита/SIEM.
  - Исчерпание памяти (OOM) и блокировка CPU при передаче в `Mask` буфера больше `MaxBodyBytes` (или на уже отменённом контексте).
- **Сценарий воспроизведения:**
  1. Политика с `Capture: CapturePolicy{Mode: CaptureOriginals, MaxBodyBytes: 64 << 10}`.
  2. `Begin` с `Format: OpenAIChat`.
  3. `Mask` с `Document{Format: Claude, Operation: Generate, Body: []byte(`{"model":"claude","mcp_servers":[{"url":"https://mcp.internal","authorization_token":"mcp-live-secret-token"}],"messages":[]}`)}`.
  4. `Mask` возвращает `Reject` (`CodeFormatMismatch`), но в `EventSink` приходит `EventRequest`, где `Capture.OriginalRequest.Body` содержит `"mcp-live-secret-token"` в открытом виде.
  5. Второй сценарий (DoS): `MaxBodyBytes = 1 MiB`, в `Mask` передаётся валидный JSON-документ 200 MiB с `mcp_servers[].authorization_token` — до возврата `CodeBodyLimit` движок парсит 200 MiB и аллоцирует ~200 MiB в `ApplyBodyEdits`.

### Метод исправления

1. **Переупорядочить проверки в `Exchange.mask`** ([exchange.go](../../engine/exchange.go#L389-L415)):
   - Сначала проверять `x.terminal != nil` и `ctx.Err() != nil` (без разбора тела).
   - Проверять `uint64(len(body)) > p.budget.MaxBodyBytes` **до** любого сканирования/копирования тела: если тело превышает `MaxBodyBytes`, записать только метаданные размера (`x.capture[stageOriginalRequest].recordWithheld(uint64(len(body)))`) без вызова `RedactProviderCredentials` и вернуть `CodeBodyLimit`.
   - Если `d.Format != x.format`: редактировать учётные данные **по всем форматам сразу**, передав пустой формат `Format("")` в `x.capture[stageOriginalRequest].addRequest("", body)` (см. [`credentials.go:50-61`](../../engine/internal/protocol/credentials.go#L50-L61), где пустой формат уже предусмотрен именно для запросов с неизвестным/неподтверждённым форматом!), и вернуть `CodeFormatMismatch`.
   - При совпадении формата (`d.Format == x.format`) вызывать `addRequest(x.format, body)` (уже после проверки `MaxBodyBytes` и `ctx.Err()`, но до `CodeOperationMismatch` или после него — если до, то с `x.format`, так как формат совпал).
2. **Добавить метод `recordWithheld(size uint64)` в `capturedStage`** ([events.go](../../engine/events.go#L253-L273)) для учёта `TotalBytes`/`TotalBytesKnown` без копирования и сканирования тела при отказе по `MaxBodyBytes`.
3. **Детерминированность и безопасность `credentialPaths("")` в `credentials.go`** ([credentials.go](../../engine/internal/protocol/credentials.go#L50-L61), [credentials.go](../../engine/internal/protocol/credentials.go#L199-L213)):
   - В `credentialPaths("")` обходить форматы в фиксированном детерминированном порядке (вместо случайного порядка итерации по map `providerCredentials`).
   - В `ProviderCredentials` / `RedactProviderCredentials` дедуплицировать/сортировать `spans` по `(Start, End)`, чтобы при совпадении путей из разных форматов `ApplyBodyEdits` никогда не падал с ошибкой перекрытия.

**Фрагмент исправления ([events.go](../../engine/events.go#L253-L275)):**

```go
// recordWithheld measures an oversized or uninspectable body without scanning
// or retaining any bytes.
func (c *capturedStage) recordWithheld(size uint64) {
	c.visited = true
	c.withheld = true
	c.total += size
}
```

**Фрагмент исправления ([exchange.go](../../engine/exchange.go#L389-L416)):**

```go
func (x *Exchange) mask(ctx context.Context, d Document) *Fault {
	p := x.p
	body := d.Body
	if x.terminal != nil {
		return x.terminal
	}
	if err := ctx.Err(); err != nil {
		return contextFault(StageMask, err)
	}
	if uint64(len(body)) > p.budget.MaxBodyBytes {
		x.capture[stageOriginalRequest].recordWithheld(uint64(len(body)))
		return fault(CodeBodyLimit, StageMask)
	}
	if d.Format != x.format {
		// Format is untrusted/mismatched: scrub credentials across ALL formats.
		x.capture[stageOriginalRequest].addRequest("", body)
		return fault(CodeFormatMismatch, StageMask)
	}
	credentials := x.capture[stageOriginalRequest].addRequest(x.format, body)
	if d.Operation != x.op {
		return fault(CodeOperationMismatch, StageMask)
	}
```

**Фрагмент исправления ([credentials.go](../../engine/internal/protocol/credentials.go#L50-L61)):**

```go
var allCredentialFormats = [...]domain.WireFormat{
	domain.WireFormatClaude,
	domain.WireFormatOpenAIResponses,
	domain.WireFormatGemini,
}

func credentialPaths(format domain.WireFormat) []credentialPath {
	if paths, ok := providerCredentials[format]; ok || format != "" {
		return paths
	}
	var all []credentialPath
	for _, wf := range allCredentialFormats {
		all = append(all, providerCredentials[wf]...)
	}
	return all
}
```

### Граничные случаи и совместимость

- **Событие при `CodeBodyLimit`:** `Capture.OriginalRequest.TotalBytes` и `TotalBytesKnown == true` по-прежнему заполняются точно (размер отклонённого тела), `Available == false`, `BodiesOmitted == true` — полностью соответствует [contract.md](../engine/contract.md#L383-L384).
- **Событие при `CodeFormatMismatch` с битым JSON:** `ProviderCredentials("", body)` проверит `mentionsCredential` по всем форматам; если встретится `\u` или любое имя поля credential, вернёт `ok == false` и тело будет удержано (`withheld = true`, `Available = false`) — fail-closed.
- **Событие при `x.terminal != nil` или `ctx.Err() != nil`:** тело не читается и не аллоцируется; `TotalBytesKnown == false`.
- **Инварианты:** без изменений публичного API, `CGO_ENABLED=0`, нулевые новые зависимости.

### Критерии приёмки и тест-план

1. **Регрессионный тест утечки при `format_mismatch`:** `TestMaskFormatMismatchRedactsProviderCredentials` в `engine/exchange_test.go` (или `review_test.go`) — матрица всех пар `(Begin.Format, Doc.Format)` (особенно `(OpenAIChat, Claude)`, `(OpenAIChat, OpenAIResponses)`, `(OpenAIChat, Gemini)`, `(Claude, OpenAIResponses)`): убедиться, что `Mask` возвращает `CodeFormatMismatch`, а в `EventRequest.Capture.OriginalRequest.Body` все секреты заменены на `"[provider_credential]"` и исходный токен отсутствует.
2. **Тест `MaxBodyBytes` без аллокаций:** `TestMaskBodyLimitSkipsCredentialScan` — политика с `MaxBodyBytes: 1024`, тело 16 MiB с валидным JSON и `authorization_token`: проверка `CodeBodyLimit`, `Capture.OriginalRequest.Available == false`, `TotalBytes == 16<<20`, `TotalBytesKnown == true`, и `testing.AllocsPerRun` не зависит от размера тела (O(1) аллокаций).
3. **Тест отменённого контекста:** `Mask` с заранее отменённым `ctx` и телом 16 MiB не запускает `RedactProviderCredentials`.

---

<a id="sec-eng-04"></a>
## 4. SEC-ENG-04: Конкретные обходы маскирования в протокольных обходчиках при `Coverage.Complete == true`

### Метаданные
- **Критичность:** High
- **Приоритет:** P1
- **Компонент:** `engine/internal/protocol` (реестр форматов, обходчики запросов, реестр учётных данных провайдера)
- **Локализация:**
  - [registry.go](../../engine/internal/protocol/registry.go#L80-L108) (`technical`, `stringsOf`)
  - [registry.go](../../engine/internal/protocol/registry.go#L291), [registry.go](../../engine/internal/protocol/registry.go#L306-L309), [registry.go](../../engine/internal/protocol/registry.go#L331-L336), [registry.go](../../engine/internal/protocol/registry.go#L339), [registry.go](../../engine/internal/protocol/registry.go#L350-L352), [registry.go](../../engine/internal/protocol/registry.go#L364), [registry.go](../../engine/internal/protocol/registry.go#L381-L383), [registry.go](../../engine/internal/protocol/registry.go#L391), [registry.go](../../engine/internal/protocol/registry.go#L534) (`requestMemberRegistry`, `geminiRequestMembers`, `option`)
  - [registry.go](../../engine/internal/protocol/registry.go#L807-L834) (`chatMessage`)
  - [request.go](../../engine/internal/protocol/request.go#L103), [request.go](../../engine/internal/protocol/request.go#L108-L111), [request.go](../../engine/internal/protocol/request.go#L120-L124), [request.go](../../engine/internal/protocol/request.go#L161-L177) (`modelPayload`, `item`)
  - [fields.go](../../engine/internal/protocol/fields.go#L150-L168) (`redaction.descriptions`)
  - [credentials.go](../../engine/internal/protocol/credentials.go#L28-L35), [credentials.go](../../engine/internal/protocol/credentials.go#L121-L166) (`providerCredentials`, `ProviderCredentials`)

### Описание проблемы и первопричина

Контракт движка ([contract.md](../engine/contract.md#L232-L236)) гарантирует, что `Coverage.Complete == true` выставляется только тогда, когда обойдено **всё** текстовое и структурированное содержимое, видимое модели или передаваемое провайдеру, а некорректные формы отклоняются (`unsupported_input`). Аудит выявил **7 конкретных под-векторов обхода**, в каждом из которых секреты или ПДн проходят к провайдеру в открытом виде (или не распознаются как `provider_credential`) при `Action == ForwardProtected` и `Coverage.Complete == true`:

1. **Под-вектор 4.1 — Gemini `toolConfig.retrievalConfig.latLng` (и `tool_config.retrieval_config.lat_lng`):**
   В `geminiRequestMembers()` ([registry.go](../../engine/internal/protocol/registry.go#L364), [registry.go](../../engine/internal/protocol/registry.go#L391)) ключи `toolConfig`/`tool_config` попадают в ветку `default: m[name] = option` и полностью игнорируются. В реальном API Gemini/Vertex AI объект `toolConfig.retrievalConfig.latLng` содержит геолокацию пользователя (`{"latitude": 55.7558, "longitude": 37.6173}` — структура `GeoPoint`), а также могут передаваться произвольные строки в `functionCallingConfig` или вложенных полях.
2. **Под-вектор 4.2 — Неполный обход `tools[]` в OpenAI Responses / Claude (и текстовых полей JSON Schema):**
   В `modelPayload` ([request.go](../../engine/internal/protocol/request.go#L103)) поле `tools` обрабатывается **исключительно** вызовом `r.descriptions(m["tools"], ...)`, который ([fields.go](../../engine/internal/protocol/fields.go#L150-L168)) читает только ключи с именем `"description"`. В результате пропускаются:
   - OpenAI Responses `tools[]`:
     - `web_search` / `web_search_preview`: `user_location` (`city`, `country`, `region`, `timezone`), `filters.allowed_domains`;
     - `mcp`: `server_url`, `server_description`, `server_label`, `allowed_tools` (при этом `authorization` и `headers.*` должны оставаться `provider_credential` и защищаться через `exceptCredentials`);
     - `file_search`: `filters` (строковые значения фильтров сравнения, содержащие ПДн/секреты), `vector_store_ids`;
     - `code_interpreter`: `container` (если передан объект, а не ID).
   - Claude `tools[]`:
     - `web_search_*` / `web_fetch_*`: `user_location` (`city`, `region`, `country`, `timezone`), `allowed_domains`, `blocked_domains`.
   - JSON Schema в `tools[]`, `text.format` ([request.go](../../engine/internal/protocol/request.go#L108-L111)), `response_format`, `functions`, `output_format`, `output_config`, `generationConfig.responseSchema`: `r.descriptions` пропускает другие текстовые ключевые слова JSON Schema (`title`, `default`, `const`, `enum`, `examples`, `$comment`), через которые текст попадает в контекст модели. Кроме того, `text` в Responses при `text.format.type != "json_schema"` (или при наличии прочих полей в `text`) не валидируется.
3. **Под-вектор 4.3 — OpenAI Chat `messages[].name`:**
   В `item()` ([request.go](../../engine/internal/protocol/request.go#L161-L177)) и `chatMessage()` ([registry.go](../../engine/internal/protocol/registry.go#L807-L834)) обходятся `content`, `refusal`, `function_call`, `tool_calls`, но поле `messages[].name` (имя участника разговора в OpenAI Chat API, видимое модели: например, `"name": "ivan_petrov"` или email/идентификатор) **вообще не читается**.
4. **Под-вектор 4.4 — Gemini `generateContentRequest` (и `generate_content_request`) обходит `ProviderCredentials`:**
   В [registry.go](../../engine/internal/protocol/registry.go#L381-L383) `generateContentRequest`/`generate_content_request` (используется в `countTokens`) рекурсивно обходится как вложенный Gemini-запрос (`nestedRequest`). Однако `providerCredentials[WireFormatGemini]` ([credentials.go](../../engine/internal/protocol/credentials.go#L34)) и сканер `ProviderCredentials()` ([credentials.go](../../engine/internal/protocol/credentials.go#L121-L166)) проверяют **только** верхнеуровневый ключ `"tools"`. Если учётные данные лежат в `generateContentRequest.tools[].retrieval.externalApi.apiAuth.apiKeyConfig.apiKeyString`, то:
   - политика `ProviderCredentialsBlock` их не блокирует;
   - `RedactProviderCredentials` не заменяет их на `"[provider_credential]"` в захваченных телах событий;
   - `exceptCredentials` (при обходе `tools` в `generateContentRequest`) должен корректно определять их и во вложенном запросе.
5. **Под-вектор 4.5 — Gemini `systemInstruction` / `system_instruction` не-объект молча игнорируется:**
   В `modelPayload` ([request.go](../../engine/internal/protocol/request.go#L120-L124)):
   ```go
   for _, key := range []string{"systemInstruction", "system_instruction"} {
       if o, ok := m[key].(*jsonObject); ok {
           changed = r.item(o.fields, joinPath(path, key)) || changed
       }
   }
   ```
   Если значение `systemInstruction` — строка (`"systemInstruction": "Secret: sk-..."`), массив, число или булево (что допустимо в ряде клиентских обёрток/SDK или при намеренной подмене формы), оно **молча игнорируется** без вызова `r.invalid()`, а запрос уходит с `Coverage.Complete == true`.
6. **Под-вектор 4.6 — Отсутствие валидации у `option`-полей:**
   Функция `option` ([registry.go](../../engine/internal/protocol/registry.go#L534)) — это пустая заглушка `func option(*redaction, map[string]any, string) bool { return false }`, назначенная десяткам верхнеуровневых членов всех 4 форматов ([registry.go](../../engine/internal/protocol/registry.go#L306-L309), [L331-L336](../../engine/internal/protocol/registry.go#L331-L336), [L350-L352](../../engine/internal/protocol/registry.go#L350-L352), [L364](../../engine/internal/protocol/registry.go#L364), [L391](../../engine/internal/protocol/registry.go#L391)). Она не проверяет тип, размер или вложенность значения. Любые произвольные строки, объекты или массивы с ПДн/секретами, помещённые в `temperature`, `reasoning`, `tool_choice`, `stream_options`, `context_management`, `cache_control`, `audio`, `safetySettings` и т. д., проходят абсолютно беспрепятственно при `Coverage.Complete == true`.
7. **Под-вектор 4.7 — `stringsOf` пропускает `"name"` (и прочие ключи `technical`) на любой глубине вложенности:**
   В [registry.go](../../engine/internal/protocol/registry.go#L80-L108) глобальная таблица `technical` включает `"name": true`, `"id": true`, `"status": true`, `"file_id": true`, `"server_label": true` и др., а внутри `stringsOf` проверка `if technical[n.location.key] { return nil }` применяется **на любой глубине** внутри `web_search_tool_result`, `web_search_call`, `file_search_call`, `computer_call`, `shell_call`, `local_shell_call_output`, `apply_patch_call`, `code_interpreter_call`, `mcp_call` и любых `*_call` с `action`. Любое вложенное пользовательское поле `"name"` (например, `results[].name`, `files[].name`, `action.target.name` с ФИО, именем файла или секретом) или `"status"`/`"id"` молча пропускается без маскирования.

### Влияние и сценарий воспроизведения

- **Влияние:**
  - Утечка геолокации (`GeoPoint`), ПДн, секретов и API-ключей во внешние LLM API при ложном утверждении аудита `Coverage.Complete == true`, `FieldsSkipped == 0`.
  - Обход политики `ProviderCredentialsBlock` и утечка `apiKeyString` в журнал через `countTokens` (`generateContentRequest`).
- **Сценарии воспроизведения (по каждому под-вектору):**
  - *4.1:* Gemini-запрос `{"contents":[...],"toolConfig":{"retrievalConfig":{"latLng":{"latitude":55.7558,"longitude":37.6173}}}}` -> координаты не маскируются, `Changed == false`, `Coverage.Complete == true`.
  - *4.2:* OpenAI Responses-запрос с `tools: [{"type":"web_search","user_location":{"type":"approximate","city":"Москва","timezone":"Europe/Moscow"}}]` или `tools: [{"type":"mcp","server_url":"https://user:pass@corp.ru/mcp","server_description":"Internal HR DB"}]` или `tools: [{"type":"function","parameters":{"properties":{"x":{"default":"sk-live-secret"}}}}]` -> все значения проходят в открытом виде.
  - *4.3:* OpenAI Chat-запрос `{"messages":[{"role":"user","name":"ivan@corp.ru","content":"hello"}]}` -> `name` не маскируется.
  - *4.4:* Gemini `count_tokens` с `{"generateContentRequest":{"contents":[...],"tools":[{"retrieval":{"externalApi":{"apiAuth":{"apiKeyConfig":{"apiKeyString":"AIza-secret"}}}}}]}}` при `ProviderCredentialsBlock` -> `ForwardProtected` вместо `CodeProviderCredential`, а в событии `apiKeyString` в открытом виде.
  - *4.5:* Gemini-запрос `{"systemInstruction":"System secret sk-ant-api03-...","contents":[...]}` -> `ForwardProtected`, `Changed == false`.
  - *4.6:* OpenAI Responses-запрос `{"model":"gpt-5","reasoning":{"summary":"auto","extra":"sk-live-secret-12345"},"input":"hi"}` или `{"temperature":"ivan@corp.ru","input":"hi"}` -> `ForwardProtected`, секрет утекает.
  - *4.7:* OpenAI Responses-запрос с `input: [{"type":"file_search_call","id":"fs_1","queries":["q"],"results":[{"name":"Иван Петров <ivan@corp.ru>","text":"ok"}]}]` -> `results[0].name` пропущен, `ivan@corp.ru` утекает в открытом виде.

### Метод исправления

Исправление затрагивает все 7 под-векторов системно, без ослабления fail-closed гарантий:

1. **Под-вектор 4.1 (`toolConfig` / `tool_config` в Gemini, [registry.go](../../engine/internal/protocol/registry.go#L364-L396)):**
   - Заменить `option` для `toolConfig`/`tool_config` на специализированный обработчик `geminiToolConfigOf(name)`:
     - При `jsonNull` -> `false`; не-объект -> `r.invalid()`.
     - Обходить структуру через `fieldWalker` (как `argumentValues` / `r.fields`), чтобы `retrievalConfig.latLng` (`{latitude, longitude}`) автоматически собирался в структуру `domain.GeoPoint` (`pointOf`) и маскировался/редактировался правилами координат!
     - Для известных enum/идентификаторов (`functionCallingConfig.mode`, `allowedFunctionNames`, `includeServerSideToolInvocations`, `retrievalConfig.languageCode`) валидировать как короткий идентификатор/enum или читать как текст; неизвестные вложенные поля в `toolConfig` читать через `fieldWalker` (включая строки и структуры).

2. **Под-вектор 4.2 (`tools[]` и текстовые поля JSON Schema, [fields.go](../../engine/internal/protocol/fields.go#L150-L168), [request.go](../../engine/internal/protocol/request.go#L103-L115), [registry.go](../../engine/internal/protocol/registry.go#L291-L361)):**
   - Расширить `r.schemaText` (замена/дополнение `r.descriptions`): кроме `"description"`, обходить строковые/массивные текстовые поля схем: `"title"`, `"default"`, `"const"`, `"examples"`, `"$comment"` (для `"enum"` — обходить строковые элементы, либо маскировать строковые значения, если они срабатывают по правилам, с проверкой совместимости тестов; для `"examples"` и `"default"` — обходить строки и вложенные структуры через `fieldWalker`).
   - Вместо единого `r.descriptions(m["tools"], ...)` в `modelPayload` ввести формат-специфичный обходчик `r.toolsField(m, path)` (обёрнутый в `exceptCredentials` на уровне `tools`, чтобы `tools[type=mcp].authorization`/`.headers.*` в Responses и `tools[].retrieval.externalApi.apiAuth.apiKeyConfig.apiKeyString` в Gemini не читались правилами и не ломались!):
     - **OpenAI Responses `tools[]`:** по полю `type` инструмента:
       - `function`, `custom`: обходить `description`, `parameters` (через `schemaText`), `format.definition` (для `custom` grammar); `name`/`strict`/`type` — валидировать как идентификатор/опцию.
       - `web_search`, `web_search_preview`, `web_search_preview_2025_03_11`: обходить `user_location` (`city`, `country`, `region`, `timezone` — все строки + `GeoPoint` через `fieldWalker`), `filters` (`allowed_domains` и любые строки).
       - `mcp`: обходить `server_url`, `server_description`, `allowed_tools` (если есть фильтры/строки), `require_approval` (строки/списки) с исключением `authorization` и `headers.*` через `exceptCredentials`; `server_label` проверять как `identifier` (или читать как текст, если не короткий токен).
       - `file_search`: обходить `filters` (все строковые значения и ключи через `fieldWalker`), `vector_store_ids` (проверять как `identifier`).
       - `code_interpreter`, `computer_use_preview`, `image_generation`, `local_shell`, `shell`, `apply_patch`: валидировать известные скалярные опции, обходить любые строковые поля (включая `container` если объект).
       - Неизвестный `type` инструмента: обходить через `exceptCredentials` + `everyString` / `fieldWalker` (или отказывать `r.invalid()`, если это нарушает реестр — предпочтительно `r.invalid()` по аналогии с `responsesItems`, либо полный обход `everyString` для совместимости с новыми hosted tools).
     - **Claude `tools[]`:** для `web_search_*`, `web_fetch_*`, `bash_*`, `text_editor_*`, `computer_*`, `custom`/без `type`: обходить `description`, `input_schema` (`schemaText`), `user_location` (`city`, `region`, `country`, `timezone`), `allowed_domains`, `blocked_domains`.
     - **OpenAI Chat `tools[]`:** `function` (`description`, `parameters` через `schemaText`), `custom` (`description`, `format` через `schemaText`); неизвестные типы — обход или `r.invalid()`.
     - **Gemini `tools[]`:** `functionDeclarations`/`function_declarations` (`description`, `parameters`, `parametersJsonSchema`, `response` через `schemaText`), `retrieval` (обходить строковые поля типа `endpoint` / `vertexRagStore` / `externalApi` с исключением `apiKeyString` через `exceptCredentials`), `googleSearch`/`codeExecution` (валидировать как опции).
   - Для OpenAI Responses `text` ([request.go](../../engine/internal/protocol/request.go#L108-L111)): валидировать, что `text` — это объект (или `null`), `verbosity` — допустимая строка-опция, а в `text.format` для `json_schema` вызывать `schemaText`, для `text`/`json_object` проверять отсутствие посторонних ключей, при неизвестных полях — читать как текст или вызывать `r.invalid()`.

3. **Под-вектор 4.3 (`messages[].name` в OpenAI Chat, [registry.go](../../engine/internal/protocol/registry.go#L807-L834)):**
   - В `chatMessage(m, path)` добавить обработку `m["name"]` (если не `nil` и не `jsonNull`): `changed = r.stringField(m, "name", joinPath(path, "name")) || changed`. (Также проверить `tool_call_id` как `identifier` при наличии, если не `nil`/`jsonNull`).

4. **Под-вектор 4.4 (`generateContentRequest` и `ProviderCredentials`, [credentials.go](../../engine/internal/protocol/credentials.go#L28-L35), [credentials.go](../../engine/internal/protocol/credentials.go#L66-L166)):**
   - Добавить в `providerCredentials[domain.WireFormatGemini]` путь для вложенного запроса `generateContentRequest|generate_content_request`!
   - Поскольку `credentialPath` сейчас предполагает, что `member` — это массив объектов, расширить `credentialPath` поддержкой промежуточных объектов и массивов (например, сегмент `[]` в `path` означает обход элементов массива, а `member` может поддерживать `|`, например `member: "generateContentRequest|generate_content_request", path: []string{"tools", "[]", "retrieval", "externalApi|external_api", "apiAuth|api_auth", "apiKeyConfig|api_key_config", "apiKeyString|api_key_string"}`), а также использовать `segmentNames(p.member, key)` в `credentialMember` и `credentialNodes`.
   - Убедиться, что `exceptCredentials` при рекурсивном `nestedRequest` также работает на `tools` внутри `generateContentRequest` (так как `nestedRequest` вызывает `r.payload(o.fields, ...)`, где `tools` является членом `o.fields` — `credentialNodes(providerCredentials[r.format], "tools", m["tools"])` найдёт его автоматически!).

5. **Под-вектор 4.5 (`systemInstruction` не-объект в Gemini, [request.go](../../engine/internal/protocol/request.go#L120-L124)):**
   - В `modelPayload` для `WireFormatGemini`:
     ```go
     for _, key := range []string{"systemInstruction", "system_instruction"} {
         switch v := m[key].(type) {
         case nil, jsonNull:
         case *jsonObject:
             changed = r.item(v.fields, joinPath(path, key)) || changed
         default:
             r.invalid()
         }
     }
     ```
     (Если нужно поддерживать строковую форму в некоторых SDK, альтернативно обрабатывать `*jsonString` через `r.text`, а всё остальное — `r.invalid()`; но в официальном Gemini REST API `systemInstruction` — это строго `Content` object, поэтому `default: r.invalid()` является максимально строгим fail-closed решением, соответствующим `contentItemOf`.)

6. **Под-вектор 4.6 (Валидация `option`-полей, [registry.go](../../engine/internal/protocol/registry.go#L306-L396), [registry.go](../../engine/internal/protocol/registry.go#L534)):**
   - Заменить невалидирующую `option` на семейство типизированных валидаторов опций:
     - `scalarOption(key)`: разрешает только `nil`, `jsonNull`, `bool`, `*jsonNumber` (для `temperature`, `top_p`, `top_k`, `seed`, `max_tokens`, `max_output_tokens`, `max_completion_tokens`, `max_tool_calls`, `frequency_penalty`, `presence_penalty`, `n`, `stream`, `store`, `background`, `echo`, `best_of`, `dimensions`, `logprobs`, `top_logprobs`, `parallel_tool_calls`, `outputDimensionality`). Любая строка, объект или массив -> `r.invalid()`!
     - `enumOrIDOption(key)`: разрешает `nil`, `jsonNull` или короткий `identifier` (до 256 байт из `[A-Za-z0-9._:-/]`) для `model`, `service_tier`, `truncation`, `reasoning_effort`, `verbosity`, `encoding_format`, `inference_geo`, `anthropic_version`, `taskType`, `prompt_cache_retention` (или число/идентификатор).
     - `structuredOption(key, allowedKeys...)` / `identifiersOrScalarsOption(key)`: для объектных/массивных опций (`reasoning`, `stream_options`, `tool_choice`, `function_call`, `audio`, `modalities`, `include`, `logit_bias`, `thinking`, `context_management`, `cache_control`, `safetySettings`): рекурсивно проверяет, что **все** строковые листья являются короткими `identifier` (без пробелов/произвольного текста) и ключи объектов соответствуют разрешённым (или валидные `identifier`), а числа/булевы разрешены; любая произвольная строка (например, с пробелами, `@`, `=`, длиной > 256 или посторонним ключом) либо отклоняется через `r.invalid()`, либо (для расширяемых полей вроде `tool_choice` с пользовательским именем функции) безопасно сканируется!
     - Для `logit_bias`: ключи — числовые ID токенов, значения — `*jsonNumber`; иное -> `r.invalid()`.

7. **Под-вектор 4.7 (`stringsOf` пропускает `"name"` и `technical` на всех глубинах, [registry.go](../../engine/internal/protocol/registry.go#L80-L108)):**
   - Разделить `technical` на:
     - **верхнеуровневые технические поля элемента** (`itemTechnical`: `"id"`, `"type"`, `"call_id"`, `"status"`, `"item_id"`, `"tool_use_id"`, `"container_id"`, `"approval_request_id"`, `"server_label"`, `"name"`, `"file_id"`, `"encrypted_content"`, `"signature"`), которые пропускаются **только** на глубине `depth == 0` самого элемента (причём для не-подписанных ID вроде `id`/`call_id`/`file_id`/`name`/`server_label` проверять `identifier(value)`, иначе `r.invalid()`, чтобы через верхнеуровневый `id`/`name` нельзя было протащить произвольный текст!),
     - и **вложенные узлы** (`depth > 0`), где `"name"`, `"status"`, `"id"` и др. **НЕ пропускаются** (кроме строгого `"type"` при значении-идентификаторе, либо вообще сканируются все строки, а также `GeoPoint`/`GeoBox` через `fieldWalker`, оставляя `encrypted_content`/`signature` под защитой проверки подписи).

**Фрагмент исправления ([credentials.go](../../engine/internal/protocol/credentials.go#L28-L105)):**

```go
var providerCredentials = map[domain.WireFormat][]credentialPath{
	domain.WireFormatClaude: {{member: "mcp_servers", path: []string{"[]", "authorization_token"}}},
	domain.WireFormatOpenAIResponses: {
		{member: "tools", when: [2]string{"type", "mcp"}, path: []string{"[]", "authorization"}},
		{member: "tools", when: [2]string{"type", "mcp"}, path: []string{"[]", "headers", "*"}},
	},
	domain.WireFormatGemini: {
		{member: "tools", path: []string{"[]", "retrieval", "externalApi|external_api", "apiAuth|api_auth", "apiKeyConfig|api_key_config", "apiKeyString|api_key_string"}},
		{member: "generateContentRequest|generate_content_request", path: []string{"tools", "[]", "retrieval", "externalApi|external_api", "apiAuth|api_auth", "apiKeyConfig|api_key_config", "apiKeyString|api_key_string"}},
	},
}

func follow(v any, path []string, when [2]string) []any {
	if len(path) == 0 {
		return []any{v}
	}
	if path[0] == "[]" {
		items, _ := jsonArrayItems(v)
		var out []any
		for _, item := range items {
			el, ok := item.(*jsonObject)
			if !ok || when[0] != "" && str(el.field(when[0])) != when[1] {
				continue
			}
			out = append(out, follow(el, path[1:], [2]string{})...)
		}
		return out
	}
	o, ok := v.(*jsonObject)
	if !ok {
		return nil
	}
	var out []any
	for _, key := range o.keys {
		if path[0] == "*" || segmentNames(path[0], key) {
			out = append(out, follow(o.fields[key], path[1:], when)...)
		}
	}
	return out
}
```

**Фрагмент исправления ([registry.go](../../engine/internal/protocol/registry.go#L80-L108) — `stringsOf`):**

```go
// itemTechnical lists top-level metadata members of a tool/hosted item that are
// short protocol identifiers rather than free text. Nested members with the
// same names (such as results[].name) are model-visible payload and MUST be read.
var itemTechnical = map[string]bool{
	"id": true, "type": true, "call_id": true, "status": true, "item_id": true,
	"tool_use_id": true, "container_id": true, "approval_request_id": true,
	"server_label": true, "name": true, "file_id": true,
}

var itemOpaque = map[string]bool{
	"encrypted_content": true, "signature": true,
}

func stringsOf(skip ...string) partHandler {
	return func(r *redaction, m map[string]any, path string) bool {
		changed := false
		for _, key := range slices.Sorted(maps.Keys(m)) {
			value := m[key]
			if itemOpaque[key] || slices.Contains(skip, key) {
				continue
			}
			if itemTechnical[key] {
				if _, null := value.(jsonNull); value != nil && !null && !identifier(value) {
					r.invalid()
				}
				continue
			}
			// Walk nested values with fieldWalker so strings AND GeoPoint/GeoBox
			// structures (including nested "name" fields) are all inspected.
			before := len(r.edits)
			if err := (fieldWalker{text: r.field, structure: r.structure}).walk(value, joinPath(path, key), key); err != nil && r.err == nil {
				r.err = err
			}
			changed = len(r.edits) > before || changed
		}
		return changed
	}
}
```

**Фрагмент исправления ([registry.go](../../engine/internal/protocol/registry.go#L533-L565) — типизированные опции):**

```go
// numberOrBoolOption accepts only null, boolean or JSON number.
func numberOrBoolOption(key string) partHandler {
	return func(r *redaction, m map[string]any, _ string) bool {
		switch m[key].(type) {
		case nil, jsonNull, bool, *jsonNumber:
			return false
		default:
			r.invalid()
			return false
		}
	}
}

// optionValue accepts scalars (null, bool, number) and short protocol identifiers
// (recursively in objects/arrays); arbitrary strings are refused fail-closed.
func optionValue(key string) partHandler {
	return func(r *redaction, m map[string]any, _ string) bool {
		if !validOptionValue(m[key]) {
			r.invalid()
		}
		return false
	}
}

func validOptionValue(v any) bool {
	switch v := v.(type) {
	case nil, jsonNull, bool, *jsonNumber:
		return true
	case *jsonString:
		return identifier(v)
	case *jsonArray:
		for _, item := range v.items {
			if !validOptionValue(item) {
				return false
			}
		}
		return true
	case *jsonObject:
		for _, k := range v.keys {
			if !identifier(&jsonString{value: k}) || !validOptionValue(v.fields[k]) {
				return false
			}
		}
		return true
	default:
		return false
	}
}
```

### Граничные случаи и совместимость

- **Совместимость с существующими фикстурами (`TestRegistryCoversEveryFormat`):**
  - В `model` допускаются имена вида `models/gemini-2.5-pro`, `anthropic.claude-3-5-sonnet-20241022-v2:0`, `ft:gpt-4o:org:custom:id` — все эти символы (`A-Za-z0-9._:-/`) входят в `identifier()`. Проверить, допускают ли реальные `option`-поля дополнительные символы (например, `safetySettings`, `anthropic_version`, `reasoning_effort`, `tool_choice`, `prompt_cache_retention`, `include` — все они состоят из `[A-Za-z0-9._:-/]`). Для `model` у прокси/провайдеров с `@` (например Vertex `publishers/google/models/claude-3-5-sonnet@20240620`) при необходимости разрешить `@` в `modelOption` или убедиться, что `model` не содержит email-подобный текст.
- **`schemaText` и `enum`:** для JSON Schema с короткими enum-значениями вроде `["celsius", "fahrenheit"]` детектор правил не сработает (нет ложных срабатываний), но если в `enum`/`default`/`const`/`title` окажется email, ключ API или ПДн — он будет замаскирован.
- **`exceptCredentials` в `tools[]`:** обязательно применять `exceptCredentials` перед обходом `tools[]` для Responses и Gemini (включая вложенный `generateContentRequest`), чтобы не замаскировать легитимные `authorization`/`headers.*`/`apiKeyString` при `ProviderCredentialsAllow` и при этом полностью маскировать `server_url` / `server_description` / `user_location`.
- **Обратная совместимость с `MaskedStreamSupport`:** проверить [`stream_request.go`](../../engine/internal/protocol/stream_request.go) и [`request_responses.go`](../../engine/internal/protocol/request_responses.go), чтобы новые поддерживаемые поля `tools[]` не конфликтовали с потоковой валидацией.
- **Инвариант `CGO_ENABLED=0`:** соблюдён полностью.

### Критерии приёмки и тест-план

1. **7 отдельных регрессионных тестов** в `engine/internal/protocol/registry_test.go` и `credentials_test.go`:
   - `TestGeminiToolConfigLatLngMasked` (обе орфографии `toolConfig.retrievalConfig.latLng` и `tool_config.retrieval_config.lat_lng`, проверка маскирования как `GeoPoint` и восстановления).
   - `TestToolsFieldsMaskedResponsesAndClaude` (`user_location`, `server_url`, `server_description`, `allowed_domains`, `filters`, `title`/`default`/`const`/`examples` в схеме; при этом `tools[type=mcp].authorization` и `.headers.*` не маскируются при `allow`, но редактируются `RedactProviderCredentials`).
   - `TestOpenAIChatMessageNameMasked` (`messages[].name` маскируется; нестроковое `name` -> `unsupported_input`).
   - `TestGeminiGenerateContentRequestProviderCredentials` (`ProviderCredentials` и `RedactProviderCredentials` находят и редактируют `apiKeyString` внутри `generateContentRequest` и `generate_content_request`; политика `ProviderCredentialsBlock` отклоняет запрос с `CodeProviderCredential`).
   - `TestGeminiSystemInstructionNonObjectRejected` (строка, массив, число в `systemInstruction`/`system_instruction` -> `unsupported_input`; `null` -> допустим).
   - `TestOptionMembersRejectArbitraryText` (строка с пробелами/секретом в `temperature`, `reasoning`, `tool_choice`, `stream_options`, `context_management`, `safetySettings` -> `unsupported_input`).
   - `TestStringsOfScansNestedName` (`results[].name` и `files[].name` внутри `file_search_call`, `web_search_tool_result`, `shell_call_output` маскируются; верхнеуровневый `id` с произвольным текстом отклоняется).
2. Прогон `TestRegistryCoversEveryFormat` и всех conformance-тестов (`go test ./...`).

---

<a id="sec-eng-05"></a>
## 5. SEC-ENG-05: Неэкранированный разделитель `\x00` при построении ключей кеша

### Метаданные
- **Критичность:** Medium
- **Приоритет:** P2
- **Компонент:** `engine`, `engine/internal/maskcore` (изоляция кеша фрагментов и полей)
- **Локализация:**
  - [exchange.go](../../engine/exchange.go#L160-L171) (`Engine.Begin` — валидация `Scope`)
  - [exchange.go](../../engine/exchange.go#L282-L293) (`Exchange.BindBackend` — валидация `backend`)
  - [exchange.go](../../engine/exchange.go#L444-L448) (`Exchange.mask` — формирование `turn.Revision`)
  - [mask_cache.go](../../engine/internal/maskcore/mask_cache.go#L79-L89) (`Cache.hasher`)

### Описание проблемы и первопричина

Ключ изоляции кеша в `Exchange.mask` ([exchange.go](../../engine/exchange.go#L444-L448)) формируется конкатенацией пяти строк через нулевой байт `\x00`:

```go
turn.Revision = strings.Join([]string{
	string(p.revision), x.scope.Tenant, x.scope.Client, x.scope.Backend, x.keyID,
}, "\x00")
```

Далее `Cache.hasher` ([mask_cache.go](../../engine/internal/maskcore/mask_cache.go#L79-L89)) повторно склеивает `revision`, `format` и `selector` через тот же неэкранированный разделитель `[]byte{0}`:

```go
func (c *Cache) hasher(key domain.SessionKey, revision string, format domain.WireFormat, selector string) hash.Hash {
	h := hmac.New(sha256.New, c.pepper[:])
	project := key.Reveal()
	h.Write(project[:])
	h.Write([]byte(revision))
	h.Write([]byte{0})
	h.Write([]byte(format))
	h.Write([]byte{0})
	h.Write([]byte(selector))
	return hmac.New(sha256.New, h.Sum(nil))
}
```

**Первопричина:**
1. Ни `Engine.Begin` ([exchange.go](../../engine/exchange.go#L160-L171)), ни `Exchange.BindBackend` ([exchange.go](../../engine/exchange.go#L282-L293)), ни проверка `KeyMaterial.ID` ([exchange.go](../../engine/exchange.go#L179-L183)) не запрещают наличие нулевого байта `\x00` в `Scope.Tenant`, `Scope.Client`, `Scope.Backend` или `KeyMaterial.ID`.
2. В отличие от `field_cache.go` ([field_cache.go](../../engine/internal/maskcore/field_cache.go#L52-L57)), где для ключей полей используется однозначное префиксное кодирование длины (`binary.BigEndian.PutUint64`), `exchange.go:447` и `mask_cache.go:83-87` используют разделитель `\x00` без экранирования и без префикса длины.

### Влияние и сценарий воспроизведения

- **Влияние:**
  - Две разные комбинации `(Tenant, Client, Backend, KeyID)` могут дать идентичную строку `turn.Revision` (и идентичный ключ HMAC в `Cache.hasher`), например:
    - Обмен A: `Tenant = "t1\x00c1"`, `Client = "c2"`, `Backend = "b1"`, `KeyID = "k1"`
    - Обмен B: `Tenant = "t1"`, `Client = "c1\x00c2"`, `Backend = "b1"`, `KeyID = "k1"`
  - Если `KeyProvider` использует общий ключ процесса/кластера (что прямо допускается контрактом: [contract.md](../engine/contract.md#L328-L329)), возникает **межтенантная/межклиентская коллизия кеша** (`fragmentRecord` / `fieldRecord`), в том числе коллизия между `Revision` и `(format, selector)` (если `KeyID` или `Backend` содержит `\x00`).
  - В худшем случае это нарушает изоляцию кеша между тенантами, клиентами, бэкендами, эпохами ключей и форматами (что противоречит контракту `CacheOptions` в [policy.go](../../engine/policy.go#L310-L311)).
- **Сценарий воспроизведения:**
  1. Создать `Engine` с включённым `CacheOptions` и общим `KeyProvider` (один 32-байтный ключ, `ID: "k1"`).
  2. Выполнить `Begin` + `Mask` для `Scope{Tenant: "org\x00a", Client: "b", Backend: "openai"}`.
  3. Выполнить `Begin` + `Mask` с тем же телом для `Scope{Tenant: "org", Client: "a\x00b", Backend: "openai"}`.
  4. Наблюдать `Timing.CacheHit == true` (попадание в запись чужого тенанта!).

### Метод исправления

1. **Перейти на префиксное кодирование длины (`uint64` big-endian) в `maskcore.Cache.hasher`** ([mask_cache.go](../../engine/internal/maskcore/mask_cache.go#L79-L95)):
   - Заменить строковое `Turn.Revision string` на структурированный список доменов/частей `Turn.CacheKey []string` (или оставить `Turn.Revision string` для обратной совместимости внутри `maskcore` и добавить `Turn.CacheScope []string`, кодируя каждый элемент через `writeLenPrefixed(h, part)`).
   - В `Cache.hasher` кодировать **каждый** компонент (`parts...`, `string(format)`, `selector`) с 8-байтным префиксом длины (аналогично [field_cache.go](../../engine/internal/maskcore/field_cache.go#L52-L57) и [alias/generate.go](../../engine/internal/alias/generate.go)). Это делает коллизию математически невозможной для любых произвольных байтовых строк (включая `\x00`).
2. **Обновить `Exchange.mask`** ([exchange.go](../../engine/exchange.go#L444-L448)) — передавать отдельные компоненты `[string(p.revision), x.scope.Tenant, x.scope.Client, x.scope.Backend, x.keyID]` в `turn.CacheDomain` (или `turn.RevisionParts`) вместо `strings.Join(..., "\x00")`.
3. **Запретить `\x00` в идентификаторах контекста (опциональная строгая гигиена):** в качестве defense-in-depth можно дополнительно проверять отсутствие `\x00` в `Scope` (либо оставить допустимым любой UTF-8 согласно контракту — при префиксном кодировании длины изоляция уже 100% инъективна и не ломает ни одного валидного вызова `Begin`/`BindBackend`). В настоящей спецификации основным механизмом является инъективное length-prefixed кодирование в `Cache.hasher`.

**Фрагмент исправления ([mask_cache.go](../../engine/internal/maskcore/mask_cache.go#L79-L99)):**

```go
func writeLenPrefixed(h hash.Hash, s string) {
	var length [8]byte
	binary.BigEndian.PutUint64(length[:], uint64(len(s)))
	h.Write(length[:])
	h.Write([]byte(s))
}

func (c *Cache) hasher(key domain.SessionKey, parts []string, format domain.WireFormat, selector string) hash.Hash {
	h := hmac.New(sha256.New, c.pepper[:])
	project := key.Reveal()
	h.Write(project[:])
	var count [8]byte
	binary.BigEndian.PutUint64(count[:], uint64(len(parts)))
	h.Write(count[:])
	for _, part := range parts {
		writeLenPrefixed(h, part)
	}
	writeLenPrefixed(h, string(format))
	writeLenPrefixed(h, selector)
	return hmac.New(sha256.New, h.Sum(nil))
}
```

**Фрагмент исправления ([exchange.go](../../engine/exchange.go#L444-L449)):**

```go
	cached := x.e.cache != nil && p.mode == MaskMode && x.scope.Backend != ""
	if cached {
		turn.Cache = x.e.cache
		turn.CacheParts = []string{string(p.revision), x.scope.Tenant, x.scope.Client, x.scope.Backend, x.keyID}
	}
```

*(Если внутренние тесты в `maskcore` напрямую задают `Turn.Revision`, в `Turn.cacheParts()` возвращать `t.CacheParts` если непусто, иначе `[]string{t.Revision}`.)*

### Граничные случаи и совместимость

- **Публичный API:** без изменений, полная совместимость с `docs/engine/contract.md`; не отвергаются никакие существующие значения `Scope` и `KeyMaterial.ID`.
- **Разное число элементов в `parts`:** запись `len(parts)` перед циклом исключает коллизии между `parts = ["a", "b"]` и `parts = ["a"]` + `format = "b"`.
- **Зависимости:** используется только `encoding/binary` из стандартной библиотеки, `CGO_ENABLED=0`.

### Критерии приёмки и тест-план

1. **Регрессионный тест изоляции с `\x00`:** `TestCacheIsolationWithNullBytes` в `engine/exchange_test.go` — пары `("a\x00b", "c", "bk", "k")` vs `("a", "b\x00c", "bk", "k")` и `("a", "b", "c\x00k", "")` vs `("a", "b", "c", "k")` при одинаковом 32-байтном ключе: для второго обмена `Timing.CacheHit` обязан быть `false`.
2. **Unit-тест `Cache.hasher`** в `engine/internal/maskcore/fragment_cache_test.go`: проверка отсутствия коллизий при переносе байта `\x00` между любыми соседними аргументами (`parts`, `format`, `selector`).

---

<a id="sec-eng-06"></a>
## 6. SEC-ENG-06: Слишком широкое регулярное выражение legacy-маркера `~g([A-Za-z])...~` принимает 25 невалидных кодов и пропускает подстроки секретов

### Метаданные
- **Критичность:** Medium
- **Приоритет:** P2
- **Компонент:** `engine/internal/placeholder`, `engine/internal/detect` (грамматика маркеров и вычитание защищённых интервалов)
- **Локализация:**
  - [codec.go](../../engine/internal/placeholder/codec.go#L87), [codec.go](../../engine/internal/placeholder/codec.go#L309-L312) (`compileEnvelope`, `tokenAt`)
  - [codes.go](../../engine/internal/placeholder/codes.go#L11-L39) (`entityNames`, `codeTypes`)
  - [protection.go](../../engine/internal/detect/protection.go#L16-L45) (`appendUnprotected`)

### Описание проблемы и первопричина

В функции `compileEnvelope()` ([codec.go](../../engine/internal/placeholder/codec.go#L87)) ветка для устаревшего компактного tilde-формата маркеров скомпилирована с произвольной ASCII-буквой `[A-Za-z]`:

```go
expression += `|~g([A-Za-z])(` + compactIDPattern + `)~`
```

Однако таблица `entityNames` в [codes.go](../../engine/internal/placeholder/codes.go#L11-L39) содержит ровно **27** допустимых однобуквенных кодов (`E, L, y, z, g, D, U, I, i, S, P, F, T, N, A, B, n, t, r, p, C, a, b, c, v, J, e`) из 52 букв `[A-Za-z]`. Оставшиеся **25 букв** (`G, H, K, M, O, Q, R, V, W, X, Y, Z, d, f, h, j, k, l, m, o, q, s, u, w, x`) **не существуют** в `codeTypes`.

При разборе совпадения в `tokenAt()` ([codec.go](../../engine/internal/placeholder/codec.go#L309-L312)):

```go
case match[2*tildeCode] >= 0:
	token.Type = codeTypes[group(tildeCode)]
	token.Category = token.Type.Category()
	token.ID = group(tildeID)
```

Для любой из 25 невалидных букв `codeTypes[...]` возвращает пустую строку `""`, `token.Category` также становится `""`, но `Parse`, `Scan`, `ScanBounded`, `ScanMetered` и `IncompleteOwnSuffix` **все равно возвращают этот токен как валидный**!

Далее в детекторе `appendUnprotected` ([protection.go](../../engine/internal/detect/protection.go#L16-L45)) **любой** токен, возвращённый `placeholder.ScanMetered`, считается «уже защищённым непрозрачным маркером» и **вырезается** из найденного кандидатом спана (`emit(start, min(end, token.Start)); start = max(start, token.End)`).

### Влияние и сценарий воспроизведения

- **Влияние:**
  - **Утечка подстрок секретов:** любой секрет (пароль, токен, приватный ключ, произвольная строка высокой энтропии), содержащий 12-байтную подстроку вида `~g<invalidLetter><8 символов [A-Za-z0-9_-]>~` (или намеренно обёрнутый злоумышленником/инъекцией), частично или полностью вырезается из срабатывания детектора и **уходит в открытом виде** к LLM-провайдеру.
  - Поскольку `token.Type == ""` и `token.Category == ""`, токен нарушает внутренние инварианты типа `Token` (для всех остальных Go-токенов либо `Type != ""`, либо `Category != ""`).
  - В потоковом режиме `IncompleteOwnSuffix` ([codec.go](../../engine/internal/placeholder/codec.go#L260-L265)) вызывает `Parse(completed)` и удерживает кадры при появлении невалидных префиксов вроде `~gX...` (ложная задержка фреймов и ложные откаты на EOF по `errIncompleteMarker`).
- **Сценарий воспроизведения:**
  1. Входящий текст: `password = "abc~gX12345678~def"` (или секретный ключ с подстрокой `~gZabcdefgh~`).
  2. `placeholder.ScanMetered` находит `Token{Namespace: "GO", Type: "", Category: "", ID: "12345678", Span: [15, 27)}`.
  3. `appendUnprotected` вычитает `[15, 27)` из срабатывания правила секрета -> `~gX12345678~` остаётся незамаскированным в отправленном запросе!

### Метод исправления

1. **Формировать класс символов legacy-кодов динамически из `entityNames` в `compileEnvelope()`** ([codec.go](../../engine/internal/placeholder/codec.go#L56-L90)):
   - В цикле по `entities := domain.EntityTypes()` собирать `legacyCode := entityNames[entity].legacyCode`, проверять, что `len(legacyCode) == 1` и это ASCII-буква (иначе `panic` при инициализации, аналогично проверке `readable` на строках 69-71).
   - Отсортировать собранные коды (`slices.Sort`) и подставить их в символьный класс регулярного выражения вместо `[A-Za-z]`:
     ``expression += `|~g([` + strings.Join(tildeCodes, "") + `])(` + compactIDPattern + `)~` ``
     (для 27 кодов получится точный класс `[ABCDEFGIJLNOPSTUyza-egiprtvyz]` — или явное перечисление без диапазонов `[ABCDEFGIJLNOPSTUa b c e g i n p r t v y z]`, чтобы исключить случайные метасимволы `-`/`]`/`^`/`\`).
2. **Усилить проверку в `codes.go`** ([codes.go](../../engine/internal/placeholder/codes.go#L40-L51)):
   - При построении `codeTypes` в `init` проверять, что каждый `legacyCode` состоит ровно из одной ASCII-буквы (`len == 1 && (c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z')`), что гарантирует безопасность подстановки в `[...]` без экранирования.
3. **Защитная проверка в `tokenAt()`** ([codec.go](../../engine/internal/placeholder/codec.go#L309-L312)):
   - Инвариант гарантирует `codeTypes[code] != ""` на этапе компиляции регулярного выражения.

**Фрагмент исправления ([codec.go](../../engine/internal/placeholder/codec.go#L65-L90)):**

```go
	typedLabels := make([]string, 0, len(entities))
	readableLabels := make([]string, 0, len(entities))
	tildeCodes := make([]string, 0, len(entities))
	for _, entity := range entities {
		names := entityNames[entity]
		readable := names.label
		if readable == "" || len(readableStart)+len(readable)+len(":]")+readableIDWidth > MaxOwnTokenBytes {
			panic("missing or oversized placeholder type name")
		}
		if len(names.legacyCode) != 1 || !isASCIILetter(names.legacyCode[0]) {
			panic("invalid legacy placeholder code")
		}
		tildeCodes = append(tildeCodes, names.legacyCode)
		readableLabels = append(readableLabels, regexp.QuoteMeta(readable))
		formats = append(formats, ownFormat{readableStart + readable + ":", readableIDWidth, "A"})

		label := wireLabel(entity)
		if len(label) > maxTypeLabel {
			panic("placeholder entity type exceeds wire bound")
		}
		typedLabels = append(typedLabels, regexp.QuoteMeta(label))
		prefix := ownEnvelopeStart + label + "_"
		formats = append(formats, ownFormat{prefix, compactIDWidth, "A"}, ownFormat{prefix, wideIDWidth, "A"})
	}
	slices.Sort(tildeCodes)
	compactIDPattern := `[A-Za-z0-9_-]{` + strconv.Itoa(compactIDWidth) + `}`
	expression := ownEnvelopeStart + "(?:(" + strings.Join(legacyLabels, "|") + ")_(" + legacyIDPattern +
		")|(" + strings.Join(typedLabels, "|") + ")_(" + compactIDPattern + "|" + wideIDPattern +
		"))>|<GDLP_(PII|SECRETS|PROMPT_INJECTION|OUTPUT_POLICY)_([0-9A-F]{12}(?:_[1-9][0-9]{0,18})?)>"
	expression += `|~g([` + strings.Join(tildeCodes, "") + `])(` + compactIDPattern + `)~`
	expression += "|" + regexp.QuoteMeta(readableStart) + "(" + strings.Join(readableLabels, "|") + "):([A-Za-z0-9_-]{" + strconv.Itoa(readableIDWidth) + `})\]`
	return regexp.MustCompile(expression), formats
```

```go
func isASCIILetter(b byte) bool {
	return b >= 'A' && b <= 'Z' || b >= 'a' && b <= 'z'
}
```

### Граничные случаи и совместимость

- **Обратная совместимость со всеми 27 legacy tilde-маркерами:** каждый существующий в хранилище/истории маркер `~g<validCode><8 chars>~` продолжает распознаваться `Parse`, `Scan`, `ScanMetered`, `IncompleteOwnSuffix` и `EnvelopeSyntax` без каких-либо изменений.
- **Проверка `IncompleteOwnSuffix`:** поскольку `IncompleteOwnSuffix` ([codec.go](../../engine/internal/placeholder/codec.go#L260-L265)) проверяет префикс через `Parse(completed)`, ограничение грамматики в `compileEnvelope()` автоматически исправляет и `IncompleteOwnSuffix` (невалидные префиксы вроде `~gX123` больше не удерживаются).
- **Публичный API и `CGO_ENABLED=0`:** без изменений, нулевые новые зависимости.

### Критерии приёмки и тест-план

1. **Unit-тест полного перебора 52 букв:** `TestLegacyTildeOnlyValidCodes` в `engine/internal/placeholder/codec_test.go` — для всех 52 символов `A-Z`, `a-z` проверить, что `Parse("~g" + c + "AbCdEf12~")` и `Scan(...)` возвращают `ok == true` и непустые `Type`/`Category` **тогда и только тогда**, когда `c` входит в `codeTypes` (ровно 27 true и 25 false).
2. **Unit-тест `IncompleteOwnSuffix`:** для каждой из 25 невалидных букв `IncompleteOwnSuffix("~g" + c + "AbC")` возвращает `len(text)`.
3. **Регрессионный тест детектора (`engine/internal/detect`):** секрет, содержащий подстроку `~gX12345678~`, маскируется целиком без вырезания подстроки.

---

<a id="dos-eng-07"></a>
## 7. DOS-ENG-07: Обход `StreamIdleTimeout` пробелсодержащими строками SSE и ведущими пробелами в режиме `Auto` framing

### Метаданные
- **Критичность:** Medium
- **Приоритет:** P2
- **Компонент:** `engine` (управление потоком ответа, отслеживание idle-прогресса и автоопределение framing)
- **Локализация:**
  - [stream.go](../../engine/stream.go#L113-L118) (`Stream.Push` — проверка `StreamIdleTimeout` и обновление `s.progress`)
  - [stream.go](../../engine/stream.go#L143-L162) (`Stream.decide` — `Auto` framing)
  - [stream.go](../../engine/stream.go#L168-L187) (`lines.useful`)

### Описание проблемы и первопричина

Контракт ([contract.md](../engine/contract.md#L285-L288)) задаёт строгую защиту от медленного удержания соединения (slowloris / keep-alive stall):
> *«Прогресс — байт строки, которая не комментарий (`:`) и не пустая; состояние строки SSE переносится между Push. Для JSONDocument прогресс — любой непробельный байт. Keep-alive без прогресса idle не продлевает.»*

В текущей реализации [`Stream.Push`](../../engine/stream.go#L112-L126) и [`lines.useful`](../../engine/stream.go#L168-L187) существуют два обхода `StreamIdleTimeout`:

1. **Пробелсодержащие строки в SSE (`RawSSE` и `Auto`):**
   ```go
   func (l *lines) useful(chunk []byte, bare bool) bool {
   	if bare {
   		return len(bytes.TrimSpace(chunk)) > 0
   	}
   	useful := false
   	for _, b := range chunk {
   		switch {
   		case b == '\n' || b == '\r':
   			l.mid, l.comment = false, false
   		case !l.mid:
   			l.mid, l.comment = true, b == ':'
   			useful = useful || !l.comment
   		case !l.comment:
   			useful = true
   		}
   	}
   	return useful
   }
   ```
   Когда на начале строки (`!l.mid`) приходит пробел `' '` или табуляция `'\t'` (например, чанк `" "` или `" \n"`), `b != ':'`, поэтому `l.comment = false` и **`useful` становится `true`**! В результате `s.progress = now` сбрасывается на каждом чанке, состоящем исключительно из пробелов/табуляций! Более того, даже внутри уже начатой строки (`data:`) отправка по 1 пробелу `' '` раз в `StreamIdleTimeout - 1ms` обновляет `s.progress` до достижения `MaxPendingStreamBytes` (4 MiB — при 1 байте раз в 29 с это ~3,8 года!).
2. **Ведущие пробелы/BOM в режиме `Auto` framing:**
   Пока `s.framing == Auto && s.ws == nil`, поле `s.bare` равно `false`. В [`Stream.Push`](../../engine/stream.go#L116-L126) вызов `s.lines.useful(chunk, false)` выполняется **до** `s.decide(ctx, chunk)`! При этом `s.decide` ([stream.go](../../engine/stream.go#L145-L152)) отбрасывает ведущий BOM и пробельные символы `" \t\r\n"` и возвращает `Hold` без создания `s.ws` — но `lines.useful` уже засчитал пробел `' '` (или байты UTF-8 BOM `\xef\xbb\xbf`) за «полезный байт SSE» и продлил `s.progress = now`!

### Влияние и сценарий воспроизведения

- **Влияние:**
  - Зависший или вредоносный апстрим может удерживать открытое соединение, горутины хоста, активный `Exchange` (`e.active`) и буферы памяти (до `MaxPendingStreamBytes`) практически бесконечно, полностью обходя настроенный `BudgetPolicy.StreamIdleTimeout`.
- **Сценарий воспроизведения:**
  1. `StreamIdleTimeout = 30 * time.Second`, `Framing = Auto` (или `RawSSE`).
  2. На `t = 0`: `StartStream`.
  3. На `t = 25s`, `50s`, `75s`, ..., `3600s`: `Push(ctx, []byte(" "))` (или `[]byte(" \n")` в `RawSSE`).
  4. Ожидание: на `t = 50s` (> 30s без полезного прогресса) поток должен вернуть `Abort` с `CodeIdleTimeout`.
  5. Фактическое поведение: каждый `Push` обновляет `s.progress = now` и возвращает `Hold` без срабатывания `CodeIdleTimeout`.

### Метод исправления

1. **Исправить `lines.useful` для SSE** ([stream.go](../../engine/stream.go#L168-L188)):
   - Комментарий `:` по спецификации SSE распознаётся строго на позиции 0 строки (`!l.mid`), **но** пробельные байты (`' '`, `'\t'`) **никогда** не считаются прогрессом — ни в начале строки, ни в середине строки!
   - Также игнорировать единичный ведущий UTF-8 BOM (`\xef\xbb\xbf`) в самом начале потока, чтобы он сам по себе не засчитывался за прогресс и не мешал определению комментария `:`.
   - Итог: в режиме SSE байт даёт `useful = true` тогда и только тогда, когда это **непробельный** байт (`b != ' ' && b != '\t' && b != '\r' && b != '\n'`) в строке, не являющейся комментарием (`!l.comment`).
2. **Разделить отслеживание прогресса до и после `s.decide` в `Stream.Push`** ([stream.go](../../engine/stream.go#L112-L137)):
   - Проверку истечения `now.Sub(s.progress) > idle` оставить в самом начале `Push`.
   - Если поток находится в неопределённом состоянии `Auto` (`s.framing == Auto && s.mode == streamRestore && s.ws == nil`):
     - Не вызывать `s.lines.useful` до `s.decide(ctx, chunk)`.
     - Если `s.decide` вернул `decided == false` (пришли только BOM/пробелы/переводы строк) — `s.progress` **не обновляется**!
     - Как только `s.decide` определил framing (`decided == true`), обновить `s.progress` по `s.lines.useful(s.undecided, s.bare)` (если определился `streamPass`, непробельный первый байт также является прогрессом).
   - Для уже определённого режима (или `RawSSE`/`JSONDocument`/`streamPass`/`streamTransparent`) вызывать `s.lines.useful(chunk, s.framing == JSONDocument || s.bare)` как прежде.

**Фрагмент исправления ([stream.go](../../engine/stream.go#L112-L195)):**

```go
	now := x.e.deps.Clock()
	if idle := x.p.budget.StreamIdleTimeout; idle > 0 && now.Sub(s.progress) > idle {
		return s.abort(fault(CodeIdleTimeout, StageStream))
	}
	x.capture[stageReceivedResponse].add(chunk)
	if s.framing == Auto && s.mode == streamRestore && s.ws == nil {
		if r, decided := s.decide(ctx, chunk); !decided {
			return r
		}
		chunk = s.undecided
		s.undecided = nil
	}
	if s.lines.useful(chunk, s.framing == JSONDocument || s.bare) {
		s.progress = now
	}
```

```go
// lines follows SSE line state across pushes. Progress is any non-whitespace
// byte of a line that is not a comment (":"), wherever chunks split it; a
// leading UTF-8 BOM, blank lines, whitespace-only lines and comments are not
// progress. Bare JSON documents have no comments: any non-space byte is progress.
type lines struct {
	mid     bool
	comment bool
	bomPos  uint8
	bomDone bool
}

func (l *lines) useful(chunk []byte, bare bool) bool {
	if bare {
		return len(bytes.TrimSpace(chunk)) > 0
	}
	const bom = "\xef\xbb\xbf"
	useful := false
	for _, b := range chunk {
		if !l.bomDone {
			if b == bom[l.bomPos] {
				l.bomPos++
				if int(l.bomPos) == len(bom) {
					l.bomDone = true
				}
				continue
			}
			l.bomDone = true
			if l.bomPos > 0 {
				// Partial non-BOM bytes at stream start are real non-comment content.
				l.mid = true
				useful = true
			}
		}
		switch {
		case b == '\n' || b == '\r':
			l.mid, l.comment = false, false
		case !l.mid:
			l.mid = true
			if b == ':' {
				l.comment = true
			} else if b != ' ' && b != '\t' {
				useful = true
			}
		case !l.comment:
			if b != ' ' && b != '\t' {
				useful = true
			}
		}
	}
	return useful
}
```

### Граничные случаи и совместимость

- **Строка SSE с комментарием сразу после BOM (`"\xef\xbb\xbf: keepalive\n"`):** благодаря обработке `bomPos`, `:` воспринимается как колонка 0 и НЕ засчитывается за прогресс (ранее `\xef` переводил `l.mid = true, l.comment = false`, сбрасывая idle!).
- **Реальные SSE-кадры с пробельным токеном от модели:** кадр `data: {"choices":[{"index":0,"delta":{"content":" "}}]}\n\n` содержит множество непробельных байт (`data:`, `{`, `"`, ...), поэтому легитимные потоки, генерирующие пробелы, полностью продлевают idle-таймаут.
- **Фрагментация `": keepalive\n"` на `":"` и `" keepalive\n"`:** на первом чанке `l.mid = true, l.comment = true`, на втором `l.comment == true` -> `useful == false` (поведение сохранено).
- **Публичный API и `CGO_ENABLED=0`:** без изменений, нулевые новые зависимости.

### Критерии приёмки и тест-план

1. **Unit-тест `TestStreamIdleTimeoutWhitespaceBypass`** в `engine/stream_test.go` / `conformance_test.go`:
   - `RawSSE`: периодические чанки `" "`, `"\t"`, `"   \n"`, `"\xef\xbb\xbf"`, `"\xef\xbb\xbf: keepalive\n"`, а также `"data:"` с последующими чанками только `" "` при продвижении `Clock` за пределы `StreamIdleTimeout` -> обязан вернуть `Abort` с `CodeIdleTimeout`.
   - `Auto`: ведущие `" "`, `"\t"`, `"\r\n"`, `"\xef\xbb\xbf"` с шагом меньше `StreamIdleTimeout`, суммарно превышающим `StreamIdleTimeout` -> обязан вернуть `Abort` с `CodeIdleTimeout`.
   - `Auto` с последующим `": keepalive\n"` после ведущих пробелов -> не продлевает idle.
2. **Позитивный тест:** валидные чанки `data: {"choices":...}\n\n` с интервалом `< StreamIdleTimeout` успешно завершаются без `CodeIdleTimeout`.

---

<a id="dos-eng-08"></a>
## 8. DOS-ENG-08: Неучтённая амплификация памяти (~160+ MiB на 32 MiB запрос) в `literalIndex` (`suffixarray.New`)

### Метаданные
- **Критичность:** Medium
- **Приоритет:** P2
- **Компонент:** `engine/internal/maskcore` (проверка коллизий сгенерированных алиасов с текстом запроса)
- **Локализация:**
  - [turn.go](../../engine/internal/maskcore/turn.go#L322-L367) (`literalIndex`, `literalIndex.read`, `literalIndex.add`, `literalIndex.contains`)

### Описание проблемы и первопричина

При маскировании с включёнными алиасами (`Style.Aliases == true`) или при наличии **хотя бы одного** структурированного поля (`GeoPoint`/`GeoBox`, которые всегда получают алиас независимо от `Style.Aliases` — [turn.go](../../engine/internal/maskcore/turn.go#L84)), первый вызов `t.alias(...)` инициирует ленивое построение `literalIndex` ([turn.go](../../engine/internal/maskcore/turn.go#L322-L367)):

```go
func (r *literalIndex) contains(forms map[string]string) (bool, error) {
	...
	if len(r.text) > 2048 && r.suffixes == nil {
		r.suffixes = suffixarray.New(r.text)
	}
	for form := range forms {
		word := []byte(strings.ToLower(form))
		if r.suffixes != nil && len(r.suffixes.Lookup(word, 1)) > 0 || r.suffixes == nil && bytes.Contains(r.text, word) {
			return true, nil
		}
	}
	return false, nil
}
```

**Первопричина:**
1. `r.read` собирает нижнерегистровые копии всех текстовых полей запроса в единый срез `r.text` (до 32+ MiB для 32 MiB запроса, с учётом удвоения ёмкости `append` и возможного UTF-8 расширения `strings.ToLower`, например `İ` 2 байта -> `i\u0307` 3 байта), причём аллокация `r.text` **не списывается** с `NewTextBytes`.
2. Если `len(r.text) > 2048`, вызывается `suffixarray.New(r.text)`. Реализация SA-IS в стандартной библиотеке `index/suffixarray` для буфера размером `N = 32 MiB` выделяет:
   - сам суффиксный массив `sa := make([]int32, N)` = **128 MiB**;
   - вспомогательные буферы SA-IS (bucket/type/LMS-массивы) ≈ **16–32+ MiB**;
   - плюс `r.text` ≈ **32–64 MiB** (включая геометрический рост).
   Итого **~160–220+ MiB кучи на один 32 MiB запрос** (амплификация > 5x–6x).
3. Построение `suffixarray.New(r.text)` **никак не учитывается** в `WorkBudget` (`ScanBytes` / `NewTextBytes`) и **не проверяет `ctx.Err()`** на всём протяжении индексации 32 MiB.

### Влияние и сценарий воспроизведения

- **Влияние:**
  - Десять параллельных 32 MiB запросов (в пределах `DefaultBudget().MaxBodyBytes = 32 MiB`), каждый из которых содержит всего один email при `Style.Aliases == true` или одну пару координат `{"lat": 55.7, "lon": 37.6}` даже при `Style.Aliases == false`, вызывают скачок кучи > **1.6–2.0 GiB** и OOM-аварию процесса прокси/плагина.
  - Нарушается принцип измеримой ограниченной работы (`BudgetPolicy`) и кооперативной отмены `MaskTimeout`.
- **Сценарий воспроизведения:**
  1. Сформировать OpenAI Chat запрос размером 30 MiB (текстовое сообщение + одна координата `{"lat":55.75,"lon":37.61}` в tool call).
  2. Вызвать `Exchange.Mask` (даже при `Style.Aliases == false`!).
  3. Замерить `runtime.MemStats.TotalAlloc` / `HeapInuse` вокруг вызова: аллокация превышает 160 MiB за счёт `suffixarray.New`.

### Метод исправления

Устранить неконтролируемую амплификацию памяти и сделать все операции `literalIndex` строго бюджетированными и отменяемыми по `ctx`:

1. **Списывать размер `r.text` в `budget.ChargeNewText`** в `literalIndex.read` ([turn.go](../../engine/internal/maskcore/turn.go#L328-L345)):
   - Перед добавлением каждой нижнерегистровой строки вычислять `lower := strings.ToLower(f.Text)` и списывать `budget.ChargeNewText(len(lower) + 1)` (это гарантирует соблюдение потолка `BudgetPolicy.NewTextBytes`).
   - Предварительно не перевыделять лишнего сверх `NewTextBytes`.
2. **Ограничить применение `suffixarray.New` жёстким порогом `maxSuffixIndexBytes`** (например, `1 << 20` = **1 MiB**, где суффиксный массив занимает строго `<= 4 MiB`):
   - Индексировать через `suffixarray.New(r.text)` **только** при `2048 < len(r.text) <= maxSuffixIndexBytes`.
   - Перед вызовом `suffixarray.New(r.text)` проверять `ctx.Err()` и списывать стоимость построения индекса `budget.ChargeScanBytes(len(r.text))`.
3. **Для крупных текстов (`len(r.text) > maxSuffixIndexBytes`) использовать бюджетированный чанковый поиск с мемоизацией проверенных форм (`r.seen map[string]bool`):**
   - Для каждой формы `word` сначала проверять кеш `r.seen[word]` (O(1) без повторного сканирования при повторении алиаса).
   - При промахе сканировать `r.text` окнами по `literalScanChunk = 64 << 10` (64 KiB) с перекрытием `len(word)-1` байт между соседними окнами, проверяя `ctx.Err()` и списывая `budget.ChargeScanBytes(step)` на каждом окне.
   - Ограничить размер `r.seen` (например, `maxSeenAliases = 4096`), чтобы кеш сам не рос бесконтрольно.
4. **Прокинуть `ctx` и `budget` в `t.alias` / `t.literals.contains(ctx, budget, c.Forms)`** ([turn.go](../../engine/internal/maskcore/turn.go#L102-L129), [turn.go](../../engine/internal/maskcore/turn.go#L347-L367)), чтобы прерывание контекста и исчерпание бюджета немедленно останавливали поиск.

**Фрагмент исправления ([turn.go](../../engine/internal/maskcore/turn.go#L322-L390)):**

```go
const (
	minSuffixIndexBytes = 2048
	maxSuffixIndexBytes = 1 << 20 // 1 MiB -> <= 4 MiB suffix array
	literalScanChunk    = 64 << 10
	maxSeenLiteralForms = 4096
)

type literalIndex struct {
	fill     func(*literalIndex) error
	text     []byte
	suffixes *suffixarray.Index
	seen     map[string]bool
}

func (r *literalIndex) read(ctx context.Context, doc protocol.RequestDocument, format domain.WireFormat, budget *domain.WorkBudget) error {
	_, err := doc.RedactFields(format, func(f protocol.Field) ([]domain.BodyEdit, error) {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if err := budget.ChargeVerification(len(f.Text), 1); err != nil {
			return nil, err
		}
		if err := r.add(f.Text, budget); err != nil {
			return nil, err
		}
		if f.Structure != "" {
			if err := r.add(geocoord.Canonical(f.Text), budget); err != nil {
				return nil, err
			}
		}
		return nil, ctx.Err()
	})
	return err
}

func (r *literalIndex) add(text string, budget *domain.WorkBudget) error {
	lower := strings.ToLower(text)
	if err := budget.ChargeNewText(len(lower) + 1); err != nil {
		return err
	}
	r.text = append(r.text, 0)
	r.text = append(r.text, lower...)
	return nil
}

func (r *literalIndex) contains(ctx context.Context, budget *domain.WorkBudget, forms map[string]string) (bool, error) {
	if r == nil {
		return false, nil
	}
	if fill := r.fill; fill != nil {
		r.fill = nil
		if err := fill(r); err != nil {
			return false, err
		}
	}
	if len(r.text) > minSuffixIndexBytes && len(r.text) <= maxSuffixIndexBytes && r.suffixes == nil {
		if err := ctx.Err(); err != nil {
			return false, err
		}
		if err := budget.ChargeScanBytes(len(r.text)); err != nil {
			return false, err
		}
		r.suffixes = suffixarray.New(r.text)
	}
	for form := range forms {
		if err := ctx.Err(); err != nil {
			return false, err
		}
		key := strings.ToLower(form)
		if key == "" {
			continue
		}
		if hit, ok := r.seen[key]; ok {
			if hit {
				return true, nil
			}
			continue
		}
		var found bool
		if r.suffixes != nil {
			found = len(r.suffixes.Lookup([]byte(key), 1)) > 0
		} else {
			var err error
			found, err = scanChunked(ctx, budget, r.text, []byte(key))
			if err != nil {
				return false, err
			}
		}
		if len(r.seen) < maxSeenLiteralForms {
			if r.seen == nil {
				r.seen = make(map[string]bool)
			}
			r.seen[key] = found
		}
		if found {
			return true, nil
		}
	}
	return false, nil
}

func scanChunked(ctx context.Context, budget *domain.WorkBudget, haystack, needle []byte) (bool, error) {
	if len(needle) == 0 || len(needle) > len(haystack) {
		return false, nil
	}
	overlap := len(needle) - 1
	for off := 0; off < len(haystack); {
		if err := ctx.Err(); err != nil {
			return false, err
		}
		end := min(len(haystack), off+literalScanChunk+overlap)
		step := end - off
		if err := budget.ChargeScanBytes(step); err != nil {
			return false, err
		}
		if bytes.Contains(haystack[off:end], needle) {
			return true, nil
		}
		if end == len(haystack) {
			break
		}
		off += literalScanChunk
	}
	return false, nil
}
```

### Граничные случаи и совместимость

- **Граница чанка (`overlap = len(needle) - 1`):** совпадение, разрезанное границей 64 KiB чанка, гарантированно попадает целиком в окно `[off : off + literalScanChunk + overlap]`, поэтому ложных пропусков нет.
- **Компромисс по `ScanBytes` на очень крупных (>1 MiB) запросах с большим числом уникальных алиасов:** на 32 MiB запросе чанковый поиск с `ChargeScanBytes` гарантирует предсказуемый fail-closed (`CodeWorkBudget`, `max_scan_bytes`) вместо OOM или многосекундного неконтролируемого CPU. Если в будущем потребуется поддерживать сотни уникальных алиасов в одном 32 MiB запросе в пределах `ScanBytes = 256 MiB`, допускается фаза 2 — фиксированный по памяти (<= 4 MiB) разреженный индекс или отложенная пакетная проверка Aho-Corasick по всем формам за один проход (чистый Go, `CGO_ENABLED=0`).
- **Повторяющиеся сущности (например, один и тот же город 500 раз в 32 MiB логе):** первый поиск находит/не находит форму, повторные обращения мгновенно обслуживаются через `t.Snapshot.Pairs.Lookup(token)` (уже существующий fast-path в `turn.go:112`) и `r.seen[key]`.
- **Публичный API и `CGO_ENABLED=0`:** без изменений, нулевые новые зависимости.

### Критерии приёмки и тест-план

1. **Тест ограничения памяти:** `TestLiteralIndexNoSuffixArrayAmplification` в `engine/internal/maskcore/turn_test.go` — для запроса размером 4 MiB с одной координатой `GeoPoint` проверить, что `r.suffixes == nil` и суммарные аллокации `literalIndex` не превышают `~2.5 * len(text)` (нет 4x+ аллокации `suffixarray`).
2. **Тест граничного совпадения в `scanChunked`:** совпадение `needle`, начинающееся за 1 байт до границы `literalScanChunk`, корректно обнаруживается.
3. **Тест бюджета и отмены:** при малом `ScanBytes` или `NewTextBytes` `contains` возвращает `ErrorCodeWorkBudgetExceeded`; при отменённом `ctx` возвращает `context.Canceled`.
4. **Бенчмарк:** прогнать `go test -bench=BenchmarkMaskingCorpus -benchmem ./...` и убедиться в отсутствии регрессии на стандартном корпусе (<= 1 MiB запросы по-прежнему используют `suffixarray`).

---

<a id="dos-eng-09"></a>
## 9. DOS-ENG-09: Неограниченный рост памяти в `MemoryHistory` и `chain.renewals`

### Метаданные
- **Критичность:** Medium
- **Приоритет:** P2
- **Компонент:** `engine`, `engine/internal/state` (процессно-локальное хранилище истории продолжений)
- **Локализация:**
  - [memory.go](../../engine/internal/state/memory.go#L15-L26), [memory.go](../../engine/internal/state/memory.go#L49-L123) (`chain`, `MemoryHistory`, `Save`, `Renew`)
  - [state.go](../../engine/state.go#L80-L130) (`MemoryStoreOptions`, `NewMemoryStore`, `MemoryStore`)

### Описание проблемы и первопричина

В [`MemoryHistory`](../../engine/internal/state/memory.go#L15-L26) отсутствуют любые ограничения на количество хранимых цепочек, снимков, байтов и записей продления:

```go
type chain struct {
	expires   time.Time
	responses map[string]struct{}
	renewals  map[string]struct{}
}
type MemoryHistory struct {
	mu        sync.Mutex
	ttl       time.Duration
	now       func() time.Time
	responses map[responseKey]Snapshot
	chains    map[responseKey]*chain
}
```

**Первопричина:**
1. **Отсутствие глобального лимита `MaxBytes` / `MaxChains` / `MaxEntries`:** `MemoryStoreOptions` ([state.go](../../engine/state.go#L80-L83)) принимает только `TTL` и `Clock`. Даже если хост регулярно вызывает `Prune()`, внутри одного окна `TTL` (например, 15–60 минут) поток запросов с уникальными `responseID` и большими `Snapshot.Pairs` может бесконечно наращивать `h.responses` и `h.chains` до исчерпания ОЗУ.
2. **Неограниченный рост `chain.renewals` и `chain.responses` в долгоживущей цепочке:** при каждом `Renew(ctx, scope, parentID, completedID, parent)` ([memory.go](../../engine/internal/state/memory.go#L117-L121)) новый `completedID` добавляется в `c.renewals` **и одновременно продлевается `c.expires = now.Add(h.ttl)`**! Аналогично `Save` добавляет `id` в `c.responses` и продлевает `c.expires`. В результате одна долгоживущая цепочка с активными продолжениями **никогда не истекает**, а `c.renewals` и `c.responses` растут монотонно и бесконечно.

### Влияние и сценарий воспроизведения

- **Влияние:**
  - Исчерпание оперативной памяти (OOM) в хосте, использующем `engine.MemoryStore`, как при всплеске новых сессий, так и в одной долгоживущей WebSocket/Responses-сессии с `store: false` (`Renew`).
  - Неудерживаемые оригиналы секретов (`ReplacementPair.Original`) накапливаются в куче процесса без потолка.
- **Сценарий воспроизведения:**
  1. Создать `NewMemoryStore(MemoryStoreOptions{TTL: time.Hour})`.
  2. В цикле выполнить 1 000 000 вызовов `Renew(ctx, scope, "resp_parent", fmt.Sprintf("resp_%d", i), parentSnap)` с шагом времени 1 секунда.
  3. `Prune()` не удаляет цепочку (TTL постоянно продлевается), `c.renewals` вырастает до 1 000 000 записей и никогда не сжимается.
  4. Аналогично 100 000 вызовов `Publish` с уникальными `responseID` и 100 парами в каждом снимке в течение 1 минуты бесконтрольно потребляют гигабайты памяти.

### Метод исправления

1. **Расширить `MemoryStoreOptions` опциональными лимитами с безопасными значениями по умолчанию** ([state.go](../../engine/state.go#L80-L99)):
   - Добавить поля (нулевое значение означает безопасный дефолт, чтобы не сломать существующих потребителей `MemoryStoreOptions{TTL: ...}`!):
     - `MaxBytes uint64` (по умолчанию, например, `64 << 20` — 64 MiB);
     - `MaxEntries uint64` (по умолчанию, например, `65536` снимков ответов);
     - `MaxRenewalsPerChain uint64` (по умолчанию, например, `4096` записей `completedID` на цепочку).
   - Отклонять отрицательные/переполняющие (`>= math.MaxInt`) значения в `NewMemoryStore`.
2. **Внедрить учёт памяти, FIFO/expiry-очередь цепочек и ограничение `chain.renewals` в `MemoryHistory`** ([memory.go](../../engine/internal/state/memory.go#L15-L164)):
   - Вести `container/list` (`order`) живых цепочек по времени последнего продления (`expires` возрастает монотонно, поскольку все записи в одном `MemoryHistory` имеют единый `h.ttl`! Перемещение цепочки в хвост `order` при каждом `Save`/`Renew` поддерживает **точный порядок возрастания `expires` за O(1)** — это также ускоряет `Prune()` с O(N) до O(expired)!).
   - Вести точный учёт `h.bytes` (оценка размера `Snapshot.Pairs` + map overhead + ключи `responses`/`renewals`) и `h.entries` (`len(h.responses)`).
   - Перед вставкой в `Save`/`Renew`:
     1. Сначала вытеснять все просроченные цепочки с головы `order` (`!now.Before(front.expires)`).
     2. Если после этого превышен `MaxBytes` или `MaxEntries`, вытеснять старейшие цепочки с головы `order` (LRU по времени последнего обновления), **за исключением** самой обновляемой цепочки `c`. Если единственная запись сама превышает `MaxBytes`, возвращать ошибку (`errHistoryFull` -> в движке `CodeHistory`), не нарушая потолок.
   - Для ограничения `chain.renewals`:
     - Заменить неограниченный `map[string]struct{}` на ограниченный кольцевой буфер + map (`renewalOrder []string` / ring с головой `renewalHead` и `renewals map[string]struct{}`), ограниченный `maxRenewalsPerChain`. При достижении лимита старейший `completedID` вытесняется из `c.renewals` (O(1) по времени и памяти), сохраняя идемпотентность последних `maxRenewalsPerChain` продлений без бесконечного роста!
     - Также ограничить число снимков внутри одной цепочки (либо контролировать глобальным `MaxEntries`/`MaxBytes` — при достижении лимита самой цепочкой возвращать ошибку `errHistoryFull`, если других цепочек для вытеснения нет).

**Фрагмент исправления ([state.go](../../engine/state.go#L78-L105)):**

```go
const (
	defaultMemoryStoreMaxBytes           = 64 << 20
	defaultMemoryStoreMaxEntries         = 65536
	defaultMemoryStoreMaxRenewalsPerChain = 4096
)

// MemoryStoreOptions configures chain expiration and memory bounds; TTL must be
// positive. Zero MaxBytes, MaxEntries or MaxRenewalsPerChain selects safe
// defaults. Nil Clock uses time.Now.
type MemoryStoreOptions struct {
	TTL                 time.Duration
	Clock               func() time.Time
	MaxBytes            uint64
	MaxEntries          uint64
	MaxRenewalsPerChain uint64
}

func NewMemoryStore(o MemoryStoreOptions) (*MemoryStore, error) {
	if o.TTL <= 0 {
		return nil, &Fault{Code: CodeInvalidOptions, Stage: StageNew, Reason: "memory store TTL must be positive"}
	}
	if o.Clock == nil {
		o.Clock = time.Now
	}
	maxBytes := o.MaxBytes
	if maxBytes == 0 {
		maxBytes = defaultMemoryStoreMaxBytes
	}
	maxEntries := o.MaxEntries
	if maxEntries == 0 {
		maxEntries = defaultMemoryStoreMaxEntries
	}
	maxRenewals := o.MaxRenewalsPerChain
	if maxRenewals == 0 {
		maxRenewals = defaultMemoryStoreMaxRenewalsPerChain
	}
	if maxBytes >= math.MaxInt || maxEntries >= math.MaxInt || maxRenewals >= math.MaxInt {
		return nil, &Fault{Code: CodeInvalidOptions, Stage: StageNew, Reason: "memory store limit exceeds platform maximum"}
	}
	limits := state.MemoryLimits{
		MaxBytes:            int(maxBytes),
		MaxEntries:          int(maxEntries),
		MaxRenewalsPerChain: int(maxRenewals),
	}
	return &MemoryStore{h: state.NewBoundedMemoryHistory(o.TTL, o.Clock, limits)}, nil
}
```

**Фрагмент исправления ([memory.go](../../engine/internal/state/memory.go#L15-L60) — структура и учёт):**

```go
type MemoryLimits struct {
	MaxBytes            int
	MaxEntries          int
	MaxRenewalsPerChain int
}

type chain struct {
	key          responseKey
	expires      time.Time
	element      *list.Element
	responses    map[string]int // responseID -> estimated retained bytes
	renewals     map[string]struct{}
	renewalRing  []string
	renewalHead  int
	bytes        int
}

func (c *chain) recordRenewal(id string, limit int) (deltaBytes int) {
	if c.renewals == nil {
		c.renewals = make(map[string]struct{})
	}
	if limit > 0 && len(c.renewals) >= limit {
		evicted := c.renewalRing[c.renewalHead]
		delete(c.renewals, evicted)
		deltaBytes -= len(evicted) + 48
		c.renewalRing[c.renewalHead] = id
		c.renewalHead = (c.renewalHead + 1) % limit
	} else {
		c.renewalRing = append(c.renewalRing, id)
	}
	c.renewals[id] = struct{}{}
	deltaBytes += len(id) + 48
	c.bytes += deltaBytes
	return deltaBytes
}
```

### Граничные случаи и совместимость

- **Контракт `StateStore` ([contract.md](../engine/contract.md#L333-L350)):**
  - Атомарность удаления цепочки целиком сохранена: вытесняется вся цепочка (`h.remove(victim.key)`), поэтому `Load` никогда не увидит «осиротевшего» потомка без предка в той же цепочке.
  - Идемпотентность `Renew`: повтор того же `completedID` в пределах окна `MaxRenewalsPerChain` (4096 последних продлений в цепочке) остаётся no-op без продления TTL. После вытеснения из кольца повтор очень старого `completedID` теоретически мог бы продлить TTL — это документируется как осознанный компромисс для ограничения памяти O(1).
  - Существующие вызовы `NewMemoryStore(MemoryStoreOptions{TTL: ...})` продолжают компилироваться и работать без изменений, автоматически получая безопасные лимиты (64 MiB / 65536 записей / 4096 renewals/chain).
- **Внутренняя обратная совместимость:** `NewMemoryHistory(ttl, now)` может вызывать `NewBoundedMemoryHistory(ttl, now, DefaultMemoryLimits())`, сохраняя совместимость существующих unit-тестов в `engine/internal/state`.
- **Инварианты:** только `container/list` из stdlib, `CGO_ENABLED=0`.

### Критерии приёмки и тест-план

1. **Unit-тест `TestMemoryHistoryBoundsBytesAndEntries`** в `engine/internal/state/memory_test.go`: задать `MaxBytes: 2048` / `MaxEntries: 4`, вставить 20 цепочек -> убедиться, что `h.bytes <= 2048`, `len(h.responses) <= 4`, самые старые цепочки вытеснены целиком, свежие доступны через `Load`.
2. **Unit-тест `TestMemoryHistoryBoundsRenewals`**: задать `MaxRenewalsPerChain: 16`, выполнить 1000 вызовов `Renew` на одной цепочке -> `len(c.renewals) == 16`, `h.bytes` стабилизируется (не растёт линейно), повтор последнего `completedID` остаётся no-op без продления TTL.
3. **Unit-тест oversized-снимка:** попытка `Save` снимка, размер которого превышает `MaxBytes`, возвращает ошибку и не портит существующие записи.
4. **Тест `Prune()` с монотонной очередью:** проверка, что `Prune()` удаляет все просроченные цепочки и корректно обнуляет `h.bytes == 0`.

---

<a id="bug-eng-10"></a>
## 10. BUG-ENG-10: `maskcore.Reveals` игнорирует настроенную `BudgetPolicy`

### Метаданные
- **Критичность:** Medium
- **Приоритет:** P2
- **Компонент:** `engine`, `engine/internal/maskcore` (проверка private-copy для `CaptureRedacted` и `EvaluatePrivateCopy`)
- **Локализация:**
  - [private_copy.go](../../engine/internal/maskcore/private_copy.go#L33-L48) (`maskcore.Reveals`)
  - [exchange.go](../../engine/exchange.go#L1011-L1014) (`Exchange.event` — вызов `maskcore.Reveals` для `CaptureRedacted`)
  - [evaluate.go](../../engine/evaluate.go#L579) (`evaluation.privateCopy` — вызов `maskcore.Reveals` для `EvaluatePrivateCopy`)
  - [budget.go](../../engine/internal/domain/budget.go#L62-L65) (`WorkBudget.ready` — подстановка `DefaultWorkLimits()` для неинициализированного бюджета)

### Описание проблемы и первопричина

В [`maskcore.Reveals`](../../engine/internal/maskcore/private_copy.go#L33-L57) бюджет объявляется нулевым значением `var budget domain.WorkBudget`:

```go
func Reveals(ctx context.Context, engine *detect.Engine, body []byte, turn *Turn, limit int) (bool, error) {
	var reader Turn
	if turn != nil {
		reader = Turn{Endpoint: turn.Endpoint, issued: payload.NewAliasMatcher(turn.AliasForms())}
	}
	var budget domain.WorkBudget
	remaining := limit
	err := protocol.VisitJSON(body, func(f protocol.Field) error {
		...
		for _, e := range []*detect.Engine{engine, engine.Observer()} {
			...
			scan, err := reader.read(ctx, e, f, &budget)
```

При первом списании `budget.ready()` ([budget.go](../../engine/internal/domain/budget.go#L62-L65)) видит `!b.initialized` и **подставляет глобальный потолок `DefaultWorkLimits()`** (`ScanBytes = 256 MiB`, `Candidates = 512 Ki`, `Tokens = 4096`, `Occurrences = 256 Ki`), полностью игнорируя `BudgetPolicy` текущей скомпилированной политики `p`!

Оба вызывающих места — `Exchange.event()` ([exchange.go](../../engine/exchange.go#L1011-L1014)) и `evaluation.privateCopy()` ([evaluate.go](../../engine/evaluate.go#L579)) — не передают `p.work.Limits(len(body))` в `maskcore.Reveals`.

### Влияние и сценарий воспроизведения

- **Влияние:**
  - **Обход жёстких лимитов:** если оператор настроил строгий `BudgetPolicy` (например, `ScanBytes.HardCap = 1 MiB`, `Candidates.HardCap = 1024`) для защиты от DoS на `EvaluatePrivateCopy` или `CaptureRedacted`, `Reveals` игнорирует этот лимит и позволяет выполнить до 256 MiB сканирования и 512 Ki кандидатов (в ~256–500 раз больше политики!).
  - **Ложные отказы при повышенном бюджете:** если оператор намеренно увеличил `BudgetPolicy` выше `DefaultWorkLimits()` для крупного/насыщенного трафика, `Mask` проходит успешно, но `CaptureRedacted` и `EvaluatePrivateCopy` неожиданно отклоняют тело по `DefaultWorkLimits()`.
  - Кроме того, в `Reveals` основной детектор `engine` и наблюдатель `engine.Observer()` делят один и тот же `budget`, хотя в `Mask` и `Evaluate` наблюдатель получает собственный бюджет `limits` (или при едином бюджете политика должна быть явно документирована).
- **Сценарий воспроизведения:**
  1. Скомпилировать политику со строгим бюджетом: `Candidates = {Base: 10, PerKiB: 0, HardCap: 10}`, `ScanBytes = {Base: 1024, PerKiB: 0, HardCap: 1024}`.
  2. Вызвать `Engine.Evaluate(ctx, policy, EvaluationRequest{Kind: EvaluatePrivateCopy, PrivateCopy: ...})` на теле с 5000 байт текста и 100 кандидатами (которые не срабатывают на финальном verifier).
  3. Ожидание: отказ `CodeWorkBudget` (`work_budget_exceeded`).
  4. Фактическое поведение: `Accepted == true, Contains == false`, потому что `Reveals` использовал `256 MiB / 512 Ki` вместо политики.

### Метод исправления

1. **Изменить сигнатуру `maskcore.Reveals` (внутренний пакет)** ([private_copy.go](../../engine/internal/maskcore/private_copy.go#L25-L62)):
   - Добавить параметр `limits domain.WorkLimits` в `Reveals` (и `RevealsNothing`, если используется в тестах, либо создать `RevealsWithLimits` / обновить все внутренние вызовы — `maskcore` находится в `engine/internal/`, поэтому обновление сигнатуры безопасно).
   - Инициализировать бюджеты через `domain.NewWorkBudget(limits)`. Для согласованности с `Mask` и `Evaluate` (где `engine` и `engine.Observer()` имеют независимые бюджеты по `limits`, чтобы observe-правила не съедали бюджет основных правил; либо передавать отдельные бюджеты `[2]*domain.WorkBudget` с потолком `limits` на каждый движок) — создать по одному `domain.NewWorkBudget(limits)` для `engine` и для `engine.Observer()` (если observer != nil).
2. **Передать `p.work.Limits(len(body))` из обоих вызывающих мест:**
   - В [`Exchange.event`](../../engine/exchange.go#L1011-L1014):
     ```go
     check := func(body []byte) bool {
         found, err := maskcore.Reveals(ctx, p.set.Engine, body, &x.turn, int(min(cp.MaxBodyBytes, uint64(maxInt/2)))*2, p.work.Limits(len(body)))
         return err == nil && !found
     }
     ```
   - В [`evaluation.privateCopy`](../../engine/evaluate.go#L579):
     ```go
     found, err := maskcore.Reveals(ev.ctx, ev.primary.set.Engine, body, &turn, len(body)+1, ev.primary.work.Limits(len(body)))
     ```

**Фрагмент исправления ([private_copy.go](../../engine/internal/maskcore/private_copy.go#L33-L68)):**

```go
func Reveals(ctx context.Context, engine *detect.Engine, body []byte, turn *Turn, limit int, limits domain.WorkLimits) (bool, error) {
	var reader Turn
	if turn != nil {
		reader = Turn{Endpoint: turn.Endpoint, issued: payload.NewAliasMatcher(turn.AliasForms())}
	}
	engines := []*detect.Engine{engine}
	if obs := engine.Observer(); obs != nil {
		engines = append(engines, obs)
	}
	budgets := make([]*domain.WorkBudget, len(engines))
	for i := range engines {
		b, err := domain.NewWorkBudget(limits)
		if err != nil {
			return false, err
		}
		budgets[i] = b
	}
	remaining := limit
	err := protocol.VisitJSON(body, func(f protocol.Field) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if remaining -= len(f.Text); remaining < 0 {
			return ErrRevealLimit
		}
		for i, e := range engines {
			scan, err := reader.read(ctx, e, f, budgets[i])
			if err != nil {
				return err
			}
			if len(scan.Findings) > 0 {
				return errSensitive
			}
		}
		return nil
	})
	if errors.Is(err, errSensitive) {
		return true, nil
	}
	return false, err
}
```

### Граничные случаи и совместимость

- **Невалидный `limits` (например, нулевые поля в тестах `maskcore`):** `domain.NewWorkBudget(limits)` вернёт `ErrorCodeInvalidInput`, fail-closed (никогда не вернёт `(false, nil)` — «ничего не найдено»).
- **Соблюдение `ctx.Err()`:** добавленная проверка `ctx.Err()` на каждом поле в `VisitJSON` гарантирует своевременную остановку даже на документах с тысячами пустых полей.
- **Публичный API и `CGO_ENABLED=0`:** без изменений публичного API `engine` / `engine/rules`, нулевые новые зависимости.

### Критерии приёмки и тест-план

1. **Регрессионный тест строгого бюджета:** `TestEvaluatePrivateCopyHonorsBudgetPolicy` в `engine/evaluate_test.go` — политика с малым `ScanBytes`/`Candidates` возвращает `Accepted == false, Fault.Code == CodeWorkBudget` на документе, превышающем бюджет политики (но укладывающемся в `DefaultWorkLimits()`).
2. **Регрессионный тест `CaptureRedacted`:** `TestCaptureRedactedHonorsBudgetPolicy` в `engine/exchange_test.go` — при исчерпании `BudgetPolicy` в `Reveals` захваченное тело в `Event.Capture` безопасно опускается (`Available == false, BodiesOmitted == true`).
3. **Тест повышенного бюджета:** политика с лимитами выше `DefaultWorkLimits()` успешно проходит `EvaluatePrivateCopy` на плотном чистом документе.

---

<a id="dos-eng-11"></a>
## 11. DOS-ENG-11: Неограниченная/небюджетированная работа в `Evaluate` (`compoundSnippet`, `RuleYAML`, `Cases`) и неотменяемая проверка примеров в `Compile`

### Метаданные
- **Критичность:** Medium
- **Приоритет:** P2
- **Компонент:** `engine`, `engine/internal/ruleset` (портальные операции `Evaluate` и компиляция политик `Compile`)
- **Локализация:**
  - [evaluate.go](../../engine/evaluate.go#L518-L566) (`evaluation.examples`, `evaluation.draft` — циклы по `Cases`)
  - [evaluate.go](../../engine/evaluate.go#L665) (`evaluation.hitRule` — неограниченный `RuleYAML`)
  - [evaluate.go](../../engine/evaluate.go#L686-L705) (`compoundSnippet` — `re.FindAllStringIndex(text, -1)` и сброс бюджета на каждой итерации)
  - [evaluate.go](../../engine/evaluate.go#L783-L817) (`evaluation.editor` — неограниченный `RuleYAML` и `RunExamplesWithin` с `Ceiling()`)
  - [policy.go](../../engine/policy.go#L225) (`Compile` — вызов `ruleset.Compile` без `ctx`)
  - [ruleset.go](../../engine/internal/ruleset/ruleset.go#L81) (`ruleset.Compile` — вызов `checkExamples(full)`)
  - [examples.go](../../engine/internal/ruleset/examples.go#L33) (`RunExamples` — захардкоженные `context.Background()` и `domain.DefaultWorkLimits()`)

### Описание проблемы и первопричина

Аудит выявил **4 взаимосвязанные бреши** в ограничении ресурсов и кооперативной отмене (`ctx`) на пути `Evaluate` и `Compile`:

1. **Неограниченный `re.FindAllStringIndex(text, -1)` и мультипликация бюджета в `compoundSnippet`** ([evaluate.go](../../engine/evaluate.go#L686-L747)):
   - На строке 701 выполняется `re.FindAllStringIndex(text, -1)` по **всему** полю `text` (до `MaxBodyBytes` = 32 MiB!), с параметром `n = -1` (без ограничения числа совпадений), **без** списания `WorkBudget` (`ScanBytes`/`Candidates`) и **без** проверки `ctx.Err()`. Если паттерн даёт миллион совпадений в 32 MiB тексте, Go выделит миллион слайсов `[2]int` и заблокирует CPU, хотя строка 703 всё равно отбрасывает все совпадения длиннее `limit` (`me - ms > limit`) и не покрывающие `[start, end)`.
   - Внутри цикла по радиусам (`[]int{0, 16, 64, 256, 1024, limit}`, строки 718–731) на **каждой** итерации создаётся свежий `domain.NewWorkBudget(limits)` (до 6 полных бюджетов сверх бюджета в `hitExample`).
2. **Неограниченный размер `RuleYAML` в `Evaluate` (`hitRule` и `editor`)** ([evaluate.go](../../engine/evaluate.go#L665), [evaluate.go](../../engine/evaluate.go#L783-L817)):
   - Ни `hitRule` (`HitExampleRequest.RuleYAML`), ни `editor` (`EditorRequest.RuleYAML`) не проверяют `len(r.RuleYAML)` перед передачей в `catalog.DecodeRule(r.RuleYAML)` (`gopkg.in/yaml.v3`). Передача многомегабайтного YAML-документа вызывает неограниченный парсинг YAML и аллокацию дерева `yaml.Node`.
   - В `editor` ([evaluate.go](../../engine/evaluate.go#L804)) `ruleset.RunExamplesWithin(ev.ctx, rule, ev.primary.work.Ceiling(), ...)` выделяет **полный `Ceiling()` (256 MiB / 512 Ki) на каждый отдельный пример** в `rule.Examples.Match` / `rule.Examples.Skip` без лимита на количество примеров или суммарную работу.
3. **Неограниченные батчи `Cases` в `examples()` и `draft()`** ([evaluate.go](../../engine/evaluate.go#L518-L566)):
   - `make([]ExampleResult, 0, len(r.Cases))` и `make([]BacktestResult, 0, len(r.Cases))` без верхнего лимита на `len(r.Cases)` и без проверки `ev.ctx.Err()` в начале каждой итерации (перед `caseInput` и парсингом JSON `PrepareRequestDocument`).
   - Каждый кейс получает собственный полный бюджет политики (в `draft()` — дважды: на `Current` и на `Draft`), без ограничения суммарного размера/числа кейсов в одном вызове `Evaluate`.
4. **Неотменяемая проверка примеров в `Compile(ctx, spec)`** ([policy.go](../../engine/policy.go#L225), [ruleset.go](../../engine/internal/ruleset/ruleset.go#L81), [examples.go](../../engine/internal/ruleset/examples.go#L33)):
   - `engine.Compile(ctx, spec)` проверяет `ctx.Err()` только до (строка 187) и после (строка 229) `ruleset.Compile(...)`, но **не передаёт `ctx` внутрь `ruleset.Compile`**.
   - `ruleset.Compile` вызывает `checkExamples(full)` -> `RunExamples(r, ...)`, где в [examples.go](../../engine/internal/ruleset/examples.go#L33) жёстко заданы `context.Background()` и `domain.DefaultWorkLimits()` (игнорируя и `ctx`, и `spec.Budget`). При компиляции слоя с тяжёлыми/многочисленными примерами отмена `ctx` или дедлайн не прерывают `Compile`.

### Влияние и сценарий воспроизведения

- **Влияние:**
  - Зависание воркеров портала/консоли и исчерпание памяти (OOM/CPU DoS) через `Evaluate(EvaluateExamples/Hit)`, `Evaluate(EvaluateEditor)`, `Evaluate(EvaluateDraft)` или `Compile` с таймаутом контекста.
  - Игнорирование `ctx` в `Compile` нарушает ожидание кооперативной отмены при hot-reload/валидации черновиков правил из консоли.
- **Сценарий воспроизведения:**
  1. `EvaluateExamples` с `HitExampleRequest` на 16 MiB строке и правилом с частым паттерном -> `re.FindAllStringIndex(text, -1)` аллоцирует десятки МБ и сканирует все 16 MiB вне бюджета.
  2. `EvaluateEditor` с `RuleYAML` размером 50 MiB или правилом с 10 000 примеров по 100 KiB -> не проверяется размер YAML, каждый пример получает 256 MiB бюджет.
  3. `Compile(canceledOrShortTimeoutCtx, spec)` с пользовательским слоем правил, содержащим множество примеров -> `Compile` не останавливается при истечении дедлайна, пока не прогонит все примеры до конца.

### Метод исправления

1. **Ограничить окно поиска и бюджетировать `compoundSnippet`** ([evaluate.go](../../engine/evaluate.go#L686-L747)):
   - Математический факт: любое совпадение `[ms, me)` такое, что `ms <= start && end <= me && me - ms <= limit`, **обязательно** лежит целиком в окне `winStart = max(0, end - limit)` .. `winEnd = min(len(text), start + limit)` (длиной не более `2*limit <= 128 KiB`, независимо от того, что `len(text)` может быть 32 MiB!).
   - Вместо `re.FindAllStringIndex(text, -1)` искать итеративно в `window := text[winStart:winEnd]` через `re.FindStringIndex(window[pos:])`, проверяя `ctx.Err()` и списывая `budget.ChargeScanBytes` / `budget.ChargeCandidates(1)` на каждом совпадении.
   - Использовать **один общий** `budget` (`domain.NewWorkBudget(limits)`) для поиска совпадения и всех попыток расширения радиуса.
2. **Ввести верхние пределы для `RuleYAML` и `Cases` в `Evaluate`** ([evaluate.go](../../engine/evaluate.go#L510-L566), [evaluate.go](../../engine/evaluate.go#L664-L680), [evaluate.go](../../engine/evaluate.go#L783-L817)):
   - Определить константы безопасности: `maxRuleYAMLBytes = 1 << 20` (1 MiB, не превышая `ev.primary.budget.MaxBodyBytes`), `maxEvaluateCases = 4096` (или проверять `len(r.Cases) > maxEvaluateCases` -> `invalid("too many cases")`), а также `maxRuleExamples = 1024` (либо ограничивать суммарный бюджет примеров в `editor`).
   - Проверять `len(r.RuleYAML) > int(min(ev.primary.budget.MaxBodyBytes, maxRuleYAMLBytes))` в `hitRule` и `editor` (возвращая `CodeBodyLimit` или `CodeInvalidInput`).
   - В циклах `examples()` и `draft()` проверять `if err := ev.ctx.Err(); err != nil { return ..., contextFault(StageEvaluate, err) }` в начале **каждой** итерации до `caseInput`.
   - В `editor()` передавать в `RunExamplesWithin` бюджет, масштабированный по размеру примера (`ev.primary.work.Limits(len(text))`), а не `Ceiling()`, и проверять суммарное число примеров / общую отмену `ev.ctx`.
3. **Прокинуть `ctx` и лимиты политики в `ruleset.Compile` и `checkExamples`** ([policy.go](../../engine/policy.go#L225), [ruleset.go](../../engine/internal/ruleset/ruleset.go#L22-L85), [examples.go](../../engine/internal/ruleset/examples.go#L13-L74)):
   - Добавить опциональные поля `Context context.Context` и `ExamplePolicy *domain.WorkPolicy` (или `ExampleLimits func(int) domain.WorkLimits`) в `ruleset.Input` (внутренний пакет — `rules.Compile` не меняется!).
   - В `engine.Compile` ([policy.go](../../engine/policy.go#L225)) передавать `Context: ctx` и `ExamplePolicy: &work` в `ruleset.Input`.
   - В `ruleset.Compile` и `checkExamples(ctx, full, limitsFor)` проверять `ctx.Err()` перед каждым правилом и передавать `ctx` в `RunExamplesWithin(ctx, r, limitsFor, c.Exceptions...)`, а в `RunExamplesWithin` проверять `ctx.Err()` перед каждым примером. При ошибке контекста в `engine.Compile` возвращать `contextFault(StageCompile, ctx.Err())` (а не `CodeInvalidPolicy`!).

**Фрагмент исправления ([evaluate.go](../../engine/evaluate.go#L686-L752) — `compoundSnippet`):**

```go
func compoundSnippet(ctx context.Context, text string, start, end int, others []domain.Finding, rule catalog.Rule, limit int, limits domain.WorkLimits) (string, int, bool) {
	layout := rule.Layout
	if layout.Format == "" && len(layout.Parts) == 1 && layout.Parts[0].Hide != nil && layout.Parts[0].Hide.Capture == catalog.CaptureValue {
		return text[start:end], start, true
	}
	re, err := detect.CompilePattern(rule)
	if err != nil {
		return wordSnippet(text, start, end, others, rule.ID, limit)
	}
	rule.Action = domain.Enforce
	rule.Examples = nil
	engine, err := detect.New(catalog.Catalog{Rules: []catalog.Rule{rule}})
	if err != nil {
		return "", 0, false
	}
	budget, err := domain.NewWorkBudget(limits)
	if err != nil {
		return "", 0, false
	}
	// Any match [ms, me) containing [start, end) with me-ms <= limit MUST lie
	// entirely inside [winStart, winEnd).
	winStart := max(0, end-limit)
	for winStart > 0 && !utf8.RuneStart(text[winStart]) {
		winStart--
	}
	winEnd := min(len(text), start+limit)
	for winEnd < len(text) && !utf8.RuneStart(text[winEnd]) {
		winEnd++
	}
	window := text[winStart:winEnd]
	for pos := 0; pos <= len(window); {
		if ctx.Err() != nil {
			return "", 0, false
		}
		loc := re.FindStringIndex(window[pos:])
		if loc == nil {
			_ = budget.ChargeScanBytes(len(window) - pos)
			break
		}
		if err := budget.ChargeScanBytes(loc[1]); err != nil {
			return "", 0, false
		}
		if err := budget.ChargeCandidates(1); err != nil {
			return "", 0, false
		}
		ms, me := winStart+pos+loc[0], winStart+pos+loc[1]
		advance := max(loc[1], 1)
		if loc[1] == 0 {
			_, w := utf8.DecodeRuneInString(window[pos:])
			advance = max(w, 1)
		}
		pos += advance
		if ms > start || end > me || me-ms > limit {
			continue
		}
		// ... existing lo/hi and radius loop, reusing the SAME `budget` ...
		break
	}
	return "", 0, false
}
```

**Фрагмент исправления ([examples.go](../../engine/internal/ruleset/examples.go#L13-L60)):**

```go
func checkExamples(ctx context.Context, c catalog.Catalog, policy *domain.WorkPolicy) error {
	if ctx == nil {
		ctx = context.Background()
	}
	for _, r := range c.Rules {
		if err := ctx.Err(); err != nil {
			return err
		}
		if r.Examples == nil {
			continue
		}
		file := c.Sources[r.ID].File
		if file == "" {
			file = c.Sources[r.ID].Set + ".yaml"
		}
		if err := RunExamplesPolicy(ctx, r, policy, c.Exceptions...); err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			return &catalog.LayerError{File: file, Err: err}
		}
	}
	return nil
}
```

И в `engine.Compile` ([policy.go](../../engine/policy.go#L225-L231)):

```go
	set, err := ruleset.Compile(ruleset.Input{
		Context:       ctx,
		Builtins:      builtins,
		Layers:        files,
		ExamplePolicy: &work,
		Bound:         []any{settings{mode, spec.Style, spec.Failure, spec.Budget, spec.Capture, creds}},
	})
	if err != nil {
		if ctx.Err() != nil {
			return nil, contextFault(StageCompile, ctx.Err())
		}
		return nil, &Fault{Code: CodeInvalidPolicy, Stage: StageCompile, Diagnostics: diagnostics(err)}
	}
```

### Граничные случаи и совместимость

- **Публичный API (`engine`, `engine/rules`):** сигнатуры `engine.Compile`, `engine.Evaluate`, `rules.Compile` не меняются (`TestPublicSurface` зелёный). В `rules.Compile` (`engine/rules/rules.go`) `ruleset.Input.Context` остаётся `nil`, что безопасно подставляет `context.Background()` и `domain.DefaultWorkLimits()`.
- **Пустое совпадение `loc[1] == 0` в `compoundSnippet`:** гарантированный сдвиг минимум на ширину руны (`advance = max(w, 1)`) предотвращает бесконечный цикл.
- **Проверка `ctx.Err()` в `hitExample`:** если `compoundSnippet` остановился из-за отмены контекста (`ev.ctx.Err() != nil`), `Evaluate` на строке 292 (или прямо в `hitExample`) должен вернуть `contextFault(StageEvaluate, ev.ctx.Err())`, а не `CodeInvalidInput`.
- **Обратная совместимость с `EvaluateDraft`:** проверить, чтобы лимит `maxEvaluateCases` был достаточно большим для реальных бэктест-корпусов консоли (например, 4096 кейсов на один вызов; при необходимости хост разбивает корпус на батчи).

### Критерии приёмки и тест-план

1. **Unit-тест `TestCompileRespectsContextCancelDuringExamples`** в `engine/policy_test.go`: слой с правилами и примерами компилируется с отменённым/короткоживущим `ctx` -> `Compile` немедленно возвращает `CodeCanceled`/`CodeDeadline` (а не `CodeInvalidPolicy`).
2. **Unit-тест `TestCompoundSnippetBoundedWindow`**: 4 MiB текст с 100 000 повторениями паттерна далеко от `[start, end)` -> `hitExample` выполняется за единицы миллисекунд и не превышает `ScanBytes`.
3. **Unit-тест `TestEvaluateRejectsOversizedRuleYAML`**: `EditorRequest.RuleYAML` и `HitExampleRequest.RuleYAML` размером 2 MiB отклоняются до вызова `yaml.Unmarshal`.
4. **Unit-тест `TestEvaluateCasesChecksContextAndLimit`**: `ExamplesRequest.Cases` / `DraftRequest.Cases` с отменённым `ctx` останавливается до парсинга документов; превышение `maxEvaluateCases` отклоняется с `CodeInvalidInput`.

---

<a id="sec-eng-12"></a>
## 12. SEC-ENG-12: Удержание чувствительных данных (`x.key`, `x.capture`, `x.stream.ws.hits`, `s.final.Output`) на структурах `Exchange` и `Stream` после `Finish()`

### Метаданные
- **Критичность:** Medium
- **Приоритет:** P2
- **Компонент:** `engine`, `engine/internal/protocol` (очистка памяти чувствительных объектов при завершении обмена и потока)
- **Локализация:**
  - [exchange.go](../../engine/exchange.go#L895-L897) (`Exchange.Finish`)
  - [stream.go](../../engine/stream.go#L233-L249), [stream.go](../../engine/stream.go#L323-L334) (`Stream.abort`, `Stream.keepDelivered`, `Stream.Finish`)

### Описание проблемы и первопричина

Контракт `Exchange.Finish` ([exchange.go](../../engine/exchange.go#L866-L867), [contract.md](../engine/contract.md#L64-L66)) обещает выполнение очистки после завершения обмена. Однако фактический код очистки в [`Exchange.Finish`](../../engine/exchange.go#L895-L897) очищает лишь часть полей:

```go
	x.turn, x.body, x.ancestor, x.fingerprints = maskcore.Turn{}, nil, nil, nil
	x.resp.hits, x.resp.confirmed = nil, nil
	return c
```

**Первопричина — что остаётся в памяти на структурах `Exchange` и `Stream` после `Finish()`:**
1. **`x.key` (`domain.SessionKey`) и `x.keyID`:** 32-байтный секретный ключ HMAC генерации маркеров ([exchange.go](../../engine/exchange.go#L208-L209)) **вообще не зануляется** на `Exchange`!
2. **`x.capture` (`[4]capturedStage`):** все 4 буфера захваченных тел (`OriginalRequest`, `ProtectedRequest`, `ReceivedResponse`, `ClientResponse` — до `4 * CapturePolicy.MaxBodyBytes` открытых пользовательских данных) **не очищаются и не обнуляются**!
3. **`x.body`:** срез просто отвязывается (`x.body = nil`) без `clear(x.body)` перед передачей GC.
4. **`x.stream` (`*Stream`) и `s.ws` (`*protocol.WireStream`):**
   - `Exchange.Finish` **не трогает `x.stream`**!
   - `Stream.Finish` ([stream.go](../../engine/stream.go#L323-L334)) и `Stream.abort` ([stream.go](../../engine/stream.go#L233-L239)) **никогда не очищают `s.ws`**!
   - Внутри `s.ws` (`*protocol.WireStream`) остаются живыми:
     - `s.ws.hits` (`[]*streamHit` с полем `Original domain.SecretText` — **все восстановленные секреты ответа**!);
     - `s.ws.aliases` (`*payload.AliasMatcher` с картой всех алиасов!);
     - `s.ws.resolver` (ссылка на `&x.turn`), `s.ws.tails`, `s.ws.framer.pending`, `s.ws.out`, `s.ws.raw`, `s.ws.buf`.
   - В `Stream.Finish` строка 333: `s.final = r` **навсегда сохраняет `r.Output` (`[][]byte` — полный хвост восстановленного ответа в открытом виде!)** внутри `Stream.final`, хотя при повторном вызове `Stream.Finish` строка 283 всё равно возвращает `r.Output = nil`!
   - В `Stream.abort` ([stream.go](../../engine/stream.go#L233-L239)) буфер `s.undecided` также остаётся на `Stream`.

### Влияние и сценарий воспроизведения

- **Влияние:**
  - Если хост удерживает указатель на `*Exchange` или `*Stream` после `Finish()` (например, в `context.Context` HTTP-запроса, в middleware, в пуле объектов или в отложенной горутине логирования), в куче процесса бессрочно удерживаются 32-байтные ключи маркеров, до `4 * MaxBodyBytes` захваченных тел, восстановленные ответы и оригиналы секретов из `ws.hits`.
  - Утечка чувствительного состояния в дампы памяти/core dumps и лишнее давление на GC.
- **Сценарий воспроизведения:**
  1. Выполнить `Begin` -> `Mask` -> `StartStream` -> `Push` -> `Stream.Finish` -> `Exchange.Finish`.
  2. Проинспектировать поля `x` и `s` (в тесте пакета `engine`):
     - `x.key.Reveal()` всё ещё содержит 32 байта ключа (не все нули);
     - `x.capture[0].body` всё ещё содержит сырые байты запроса;
     - `s.final.Output` всё ещё ссылается на восстановленные чанки ответа;
     - `s.ws != nil` и `s.ws.Restored()` всё ещё возвращает все оригиналы секретов!

### Метод исправления

1. **В `Stream.Finish` и `Stream.abort`** ([stream.go](../../engine/stream.go#L233-L249), [stream.go](../../engine/stream.go#L323-L335)):
   - При сохранении `s.final` в `Stream.Finish` **не сохранять `r.Output` и `r.PendingBytes`**:
     ```go
     s.final = StreamResult{Action: r.Action, Partial: r.Partial, Fault: r.Fault}
     ```
   - Очищать `clear(s.undecided); s.undecided = nil` при `abort` и `Finish`.
   - Добавить внутренний метод `s.release()` на `Stream` (вызываемый из `Exchange.Finish` **после** `emitFinish`, который мог использовать `x.resp.confirmed`): зануляет и очищает `s.ws.Release()` + `s.ws = nil`, `clear(s.undecided); s.undecided = nil`, `s.final.Output = nil`.
   - При этом `s.finished` и `s.final` (без `Output`) остаются валидными для идемпотентных повторных вызовов `Stream.Finish()`.
2. **Добавить `WireStream.Release()`** ([wire_stream.go](../../engine/internal/protocol/wire_stream.go)):
   - Очищает и обнуляет `s.hits`, `s.aliases`, `s.resolver`, `s.tails`, `s.lanes`, `s.groups`, `s.queue`, `s.out`, `s.raw`, `s.head`, `s.buf`, и вызывает `s.framer.takePending()` (с занулением `framer.pending`).
3. **Усилить очистку в `Exchange.Finish`** ([exchange.go](../../engine/exchange.go#L894-L898)):
   - Занулить ключ: `x.key = domain.SessionKey{}`, `x.keyID = ""`.
   - Занулить и освободить `x.body`: `clear(x.body); x.body = nil; x.digest = [32]byte{}`.
   - Занулить и освободить все 4 стадии `x.capture`:
     ```go
     for i := range x.capture {
         clear(x.capture[i].body)
     }
     x.capture = [4]capturedStage{}
     ```
   - Освободить поток:
     ```go
     if x.stream != nil {
         x.stream.release()
         x.stream = nil
     }
     ```
   - Также очистить `x.turn`, `x.ancestor`, `x.fingerprints`, `x.resp.hits`, `x.resp.confirmed` (как и прежде), и на `Mask()`-ошибке (строка 368) освобождать временные буферы после `emit`? Нет: `Exchange.Finish` ещё должен эмитить `EventFinish` со стадиями `x.capture` и `x.turn.Occurrences`, поэтому `x.capture` и `x.turn.Occurrences` должны дожить ровно до `x.emitFinish` внутри `Exchange.Finish`, а сразу после `x.emitFinish` очищаться полностью!

**Фрагмент исправления ([exchange.go](../../engine/exchange.go#L890-L906)):**

```go
	if err := x.emitFinish(ctx, d); err != nil && c.Fault == nil {
		c = Completion{Fault: fault(CodeAuditFailed, StageFinish)}
	}
	c.Completed = x.resp.completedID
	x.completion = c
	x.key, x.keyID = domain.SessionKey{}, ""
	clear(x.body)
	x.body = nil
	x.digest = [32]byte{}
	for i := range x.capture {
		clear(x.capture[i].body)
	}
	x.capture = [4]capturedStage{}
	if x.stream != nil {
		x.stream.release()
		x.stream = nil
	}
	x.turn, x.ancestor, x.fingerprints = maskcore.Turn{}, nil, nil
	x.resp.hits, x.resp.confirmed = nil, nil
	return c
```

**Фрагмент исправления ([stream.go](../../engine/stream.go#L233-L255), [L328-L336](../../engine/stream.go#L328-L336)):**

```go
func (s *Stream) abort(f *Fault) StreamResult {
	s.finished = true
	s.final = StreamResult{Fault: f}
	clear(s.undecided)
	s.undecided = nil
	s.x.resp = response{done: true, partial: true}
	s.keepDelivered()
	return s.final
}

func (s *Stream) release() {
	if s.ws != nil {
		s.ws.Release()
		s.ws = nil
	}
	clear(s.undecided)
	s.undecided = nil
	s.final.Output = nil
}
```

И в `Stream.Finish` (строка 333):

```go
	s.final = StreamResult{Action: r.Action, Partial: r.Partial, Fault: r.Fault}
	return r
```

### Граничные случаи и совместимость

- **Идемпотентность `Exchange.Finish` и `Stream.Finish`:**
  - Повторный вызов `Exchange.Finish` возвращает сохранённый `x.completion` (строка 874–876) без обращения к очищенным полям.
  - Повторный вызов `Stream.Finish` после `Exchange.Finish` возвращает `s.final` (`Action`, `Partial`, `Fault`, без `Output` и с `PendingBytes == 0`), что полностью соответствует контракту [stream.go](../../engine/stream.go#L281-L285).
- **Вызов `Exchange.Finish` с незакрытым `Stream`:** сначала выполняется `s.abort(...)` (строка 880), затем `emitFinish`, затем `x.stream.release()` и `x.stream = nil` — утечек нет.
- **Вызов `Body()` / `Digest()` после `Finish()`:** `x.masked` остаётся `true`? **Важный нюанс!** Проверьте [exchange.go](../../engine/exchange.go#L571-L596): `Body()` проверяет `if !x.masked { return nil }` — а после `Finish()`, `x.body` стал `nil`, поэтому `bytes.Clone(nil)` возвращает `nil`, а `Digest()` вернёт `[32]byte{}` благодаря занулению `x.digest = [32]byte{}`! Ещё надёжнее дополнительно выставлять `x.masked = false` в `Exchange.Finish`.
- **Публичный API и `CGO_ENABLED=0`:** без изменений, нулевые новые зависимости.

### Критерии приёмки и тест-план

1. **White-box unit-тест `TestExchangeFinishZeroesSensitiveState`** в `engine/exchange_internal_test.go` (пакет `engine`):
   - После полного цикла `Begin` -> `Mask` -> `Restore` -> `Finish`: проверить `x.key == (domain.SessionKey{})`, `x.keyID == ""`, `x.body == nil`, `x.digest == [32]byte{}`, для всех `i` `x.capture[i].body == nil`, `x.fingerprints == nil`, `x.ancestor == nil`, `x.resp.hits == nil`, `x.resp.confirmed == nil`.
   - После полного цикла с потоком `Begin` -> `Mask` -> `StartStream` -> `Push` -> `Stream.Finish` -> `Exchange.Finish`: дополнительно проверить `s.final.Output == nil`, `s.ws == nil`, `s.undecided == nil`, `x.stream == nil`, и что повторные `s.Finish(...)` и `x.Finish(...)` остаются идемпотентными.
2. **White-box тест `TestWireStreamRelease`** в `engine/internal/protocol/wire_stream_test.go`: проверить очистку всех внутренних срезов/мап после `Release()`.

---

<a id="bug-eng-13"></a>
## 13. BUG-ENG-13: Преждевременный вызов `turn.PublishCache()` в `Mask()` до `ObserveRules`, `ctx.Err()` и `AuditRequired`

### Метаданные
- **Критичность:** Medium
- **Приоритет:** P2
- **Компонент:** `engine`, `engine/internal/maskcore` (транзакционность публикации записей кеша при маскировании запроса)
- **Локализация:**
  - [exchange.go](../../engine/exchange.go#L373-L384) (`Exchange.Mask` — `AuditRequired` и `ctx.Err()` после `x.mask`)
  - [exchange.go](../../engine/exchange.go#L468-L493) (`Exchange.mask` — `turn.PublishCache()` до `ObserveRules` и `ctx.Err()`)
  - [turn.go](../../engine/internal/maskcore/turn.go#L268-L270) (`Turn.ObserveRules` — собственный `stage.PublishCache()`)

### Описание проблемы и первопричина

В [`Exchange.mask`](../../engine/exchange.go#L461-L493) комментарий декларирует транзакционный инвариант: *«mask runs the whole request transaction; nothing is kept unless it succeeds»*. Однако публикация накопленных записей в общий кеш процесса происходит **слишком рано**, на строке 468:

```go
	out, err = turn.Mask(ctx, engine, domain.Mode(p.mode), wf, body)
	x.timing.Mask = durationPtr(time.Since(began))
	cacheTiming(&x.timing, turn.CacheUse(), cached)
	if err != nil {
		turn.DiscardCache()
		return x.budgetFault(coreFault(StageMask, err), budget)
	}
	turn.PublishCache() // <-- ПРЕЖДЕВРЕМЕННО!
```

После строки 468 транзакция `Mask` всё ещё может **завершиться отказом (`Reject`)** в четырёх точках:
1. `turn.ObserveRules` ([exchange.go](../../engine/exchange.go#L476-L485)) — отмена контекста `ctx.Err() != nil` или ошибка в строгом режиме `p.failure.ObserveStrict == true` (`CodeObserveFailed`).
2. `if err := ctx.Err(); err != nil` ([exchange.go](../../engine/exchange.go#L491-L493)).
3. Ошибка обязательного аудита `x.emit(ctx, EventRequest, StageMask, start) != nil` при `AuditRequired == true` ([exchange.go](../../engine/exchange.go#L373-L377), `CodeAuditFailed`).
4. Отмена или истечение `MaskTimeout` во время host-коллбэков (`Fingerprinter`, `EventSink.Emit`) ([exchange.go](../../engine/exchange.go#L380-L384)).

Аналогичная проблема присутствует и внутри `turn.ObserveRules` ([turn.go](../../engine/internal/maskcore/turn.go#L268-L270)): он вызывает `stage.PublishCache()` сразу внутри себя, до финальных проверок `ctx.Err()` и `AuditRequired` в `Exchange.Mask()`.

### Влияние и сценарий воспроизведения

- **Влияние:**
  - **Нарушение транзакционности и политики аудита:** отклонённый запрос (из-за `CodeAuditFailed`, `CodeObserveFailed`, `CodeDeadline` или `CodeCanceled`) всё равно «протекает» в разделяемый процессный кеш `x.e.cache`, сохраняя фрагменты/секреты отклонённого запроса в памяти кеша на весь срок `CacheOptions.TTL` и влияя на последующие запросы (в том числе в тестах и при расследовании инцидентов).
  - При `AuditRequired == true` запрос, который аудит отказался принять, тем не менее оставляет побочный эффект в состоянии движка.
- **Сценарий воспроизведения:**
  1. Создать `Engine` с включённым кешем и `FailurePolicy{AuditRequired: true}` (или `ObserveStrict: true`).
  2. Настроить `EventSink`, возвращающий ошибку на первом запросе.
  3. Вызвать `Mask` с запросом Q1 -> `Mask` возвращает `Reject` (`CodeAuditFailed`).
  4. Восстановить `EventSink` и выполнить второй обмен с идентичным запросом Q1.
  5. Фактическое поведение: во втором обмене `Timing.CacheHit == true` (кеш был заполнен отклонённым первым запросом!).

### Метод исправления

1. **Перенести `PublishCache()` в самую финальную точку успешного завершения `Exchange.Mask()`** ([exchange.go](../../engine/exchange.go#L367-L386), [exchange.go](../../engine/exchange.go#L461-L509)):
   - Убрать `turn.PublishCache()` из [exchange.go](../../engine/exchange.go#L468).
   - В `x.mask(...)`: если после `turn.Mask` происходит любой отказ (`ObserveRules`, `ctx.Err()`), вызвать `turn.DiscardCache()` (а также сбросить `obsCommit`, см. п. 2). При успехе `x.mask` копирует `turn` в `x.turn` (`x.turn = turn` — `turn.pending` переносится в `x.turn.pending`).
   - В `Exchange.Mask()`:
     - При ошибке `x.mask` -> `x.turn.DiscardCache()` уже выполнен (либо вызывать `x.turn.DiscardCache()`).
     - При ошибке `x.emit` (`CodeAuditFailed`) или `ctx.Err()` ([exchange.go](../../engine/exchange.go#L373-L384)) -> вызвать `x.turn.DiscardCache()` (и отменить staged-кеш observer-а) перед возвратом `Reject`!
     - Только непосредственно перед строкой 385 (перед возвратом `ForwardProtected`/`ForwardObserved`) вызвать `x.turn.PublishCache()` (и опубликовать staged-кеш observer-а).
2. **Сделать отложенной публикацию кеша в `Turn.ObserveRules`** ([turn.go](../../engine/internal/maskcore/turn.go#L253-L281)):
   - Возвращать (или сохранять на `t` как `t.observePending *cacheBatch`, освобождаемый в `PublishCache()` / `DiscardCache()`!) отложенную пачку observer-а вместо немедленного `stage.PublishCache()` на строке 269.
   - Если `PublishCache()` / `DiscardCache()` в `maskcore` завершает обе пачки (`t.pending` и `t.observePending`), то в `exchange.go` требуется всего один единый `x.turn.PublishCache()` при успехе и `x.turn.DiscardCache()` при любом отказе!

**Фрагмент исправления ([turn.go](../../engine/internal/maskcore/turn.go#L54-L60), [L253-L281](../../engine/internal/maskcore/turn.go#L253-L281)):**

```go
type Turn struct {
	...
	pending        *cacheBatch
	observePending *cacheBatch
}
```

В `ObserveRules`:

```go
	if _, err = stage.Mask(ctx, observer, domain.Redact, format, body); err != nil {
		return nil, err
	}
	if stage.pending != nil {
		t.observePending = stage.pending
		stage.pending = nil
	}
```

В `mask_cache.go` (`finishCache`):

```go
func (t *Turn) finishCache(publish bool) {
	t.finishBatch(&t.pending, publish)
	t.finishBatch(&t.observePending, publish)
}

func (t *Turn) finishBatch(slot **cacheBatch, publish bool) {
	b := *slot
	if b == nil {
		return
	}
	*slot = nil
	c := t.Cache
	...
}
```

**Фрагмент исправления ([exchange.go](../../engine/exchange.go#L367-L386), [L461-L494](../../engine/exchange.go#L461-L494)):**

```go
	if f := x.mask(ctx, d); f != nil {
		x.action, x.reason, x.body = Reject, f.Code, nil
		x.turn = maskcore.Turn{Occurrences: x.turn.Occurrences, Observed: x.turn.Observed, Shadowed: x.turn.Shadowed}
		x.emit(ctx, EventRequest, StageMask, start)
		return RequestResult{Coverage: x.coverage, Fault: f}
	}
	if err := x.emit(ctx, EventRequest, StageMask, start); err != nil {
		x.turn.DiscardCache()
		x.action, x.reason, x.body, x.masked = Reject, CodeAuditFailed, nil, false
		x.coverage.Complete = false
		return RequestResult{Fault: fault(CodeAuditFailed, StageMask)}
	}
	if err := ctx.Err(); err != nil {
		x.turn.DiscardCache()
		x.action, x.reason, x.body, x.masked = Reject, contextFault(StageMask, err).Code, nil, false
		x.coverage.Complete = false
		return RequestResult{Fault: contextFault(StageMask, err)}
	}
	x.turn.PublishCache()
	return RequestResult{Action: x.action, Body: bytes.Clone(x.body), Changed: !bytes.Equal(x.body, d.Body), Coverage: x.coverage}
```

А в `x.mask(...)` при отказе в `ObserveRules` или `ctx.Err()` (строки 481–493) обязательно вызвать `turn.DiscardCache()` (например, через `committed := false; defer func() { if !committed { turn.DiscardCache() } }()`, и `committed = true` только в конце `x.mask` после присвоения `x.turn = turn`).

### Граничные случаи и совместимость

- **Удержание pin-ов кеша на время `x.emit`:** пока выполняются `Fingerprinter` и `EventSink.Emit`, staged/pinned записи остаются зарезервированы в `x.e.cache` (с учётом `MaxBytes`/`MaxEntries`), но **не видны** другим запросам до `x.turn.PublishCache()`. Как только `Mask()` возвращает результат (успех или отказ), все пины и staged-записи гарантированно освобождаются или публикуются, не вызывая утечек счётчиков `c.bytes`/`c.count` или `r.readers`.
- **`Timing.Cache` и `Timing.CacheHit`:** `cacheTiming(&x.timing, turn.CacheUse(), cached)` уже вызывается на строке 463 (до `PublishCache`/`DiscardCache`), поэтому телеметрия кеша в `EventRequest` сохраняется без изменений.
- **Прямые вызовы `ObserveRules` в unit-тестах `maskcore`:** обновить `observe_sweep_test.go`, чтобы тесты либо вызывали `turn.PublishCache()`/`turn.DiscardCache()`, либо проверяли, что без `PublishCache()` кеш не публикуется.
- **Публичный API и `CGO_ENABLED=0`:** без изменений, нулевые новые зависимости.

### Критерии приёмки и тест-план

1. **Регрессионный тест `TestMaskAuditFailureDiscardsCache`** в `engine/exchange_test.go`: при `AuditRequired: true` и ошибке `EventSink` первый запрос отклоняется; второй идентичный запрос даёт `Timing.CacheHit == false`, а счётчики `Cache` после отказа возвращаются в 0 (нет утечки `readers`/`bytes`).
2. **Регрессионный тест `TestMaskObserveStrictFailureDiscardsCache`**: при `ObserveStrict: true` и ошибке observe-прохода кеш первого запроса (и observer-а) сбрасывается.
3. **Регрессионный тест `TestMaskContextCancelInCallbackDiscardsCache`**: `Fingerprinter` или `EventSink` отменяет `ctx` -> `Mask` возвращает `CodeCanceled` и сбрасывает staged-кеш.

---

<a id="bug-eng-14"></a>
## 14. BUG-ENG-14: В `detect/layout.go` пропущены руны `'['` и `']'` в списке `reserved` для `OpaqueTokens`

### Метаданные
- **Критичность:** Medium
- **Приоритет:** P2
- **Компонент:** `engine/internal/detect` (компиляция составных правил с `layout.opaque_tokens: true`)
- **Локализация:**
  - [layout.go](../../engine/internal/detect/layout.go#L147), [layout.go](../../engine/internal/detect/layout.go#L177-L202), [layout.go](../../engine/internal/detect/layout.go#L229-L236) (`compileOpaquePattern`, `addOpaqueAlternatives`, `consumesReservedRune`, `compiledLayout.cover`)
  - [codec.go](../../engine/internal/placeholder/codec.go#L19), [codec.go](../../engine/internal/placeholder/codec.go#L50), [codec.go](../../engine/internal/placeholder/codec.go#L88) (`readableStart = "[dlp:"`, `envelopeStarts = "<~["`)

### Описание проблемы и первопричина

При компиляции составного правила с `layout.opaque_tokens: true` метод `compileOpaquePattern` ([layout.go](../../engine/internal/detect/layout.go#L137-L169)) встраивает грамматику маркеров `placeholder.EnvelopeSyntax()` в качестве альтернативы для каждой скрываемой capture-группы (`(?:<orig>|<envelope>)`). Чтобы оригинальная ветвь `<orig>` (которая в Go RE2 имеет более высокий приоритет, будучи левой в альтернации) **не могла** поглотить часть или избыток непрозрачного маркера, `addOpaqueAlternatives` проверяет через `consumesReservedRune`, что `<orig>` не матчит символы-разделители маркеров (`reserved`):

```go
// engine/internal/detect/layout.go:147
reserved := []rune{'<', '>', '~'}
```

**Первопричина:** список `reserved` включает только разделители старых форматов маркеров (`<LLM_GUARD_...>`, `<GDLP_...>`, `~g...~`), но **полностью забывает `'['` и `']'`** — разделители текущего основного формата `[dlp:<label>:<id>]` (`readableStart = "[dlp:"` в [codec.go](../../engine/internal/placeholder/codec.go#L19))!

Если пользовательское правило (из проектного YAML-слоя или редактора консоли) задаёт `opaque_tokens: true` и имеет скрываемую группу, способную потребить `'['` или `']'` (например, `[^@\s]+` или `[A-Za-z0-9_.\[\]-]+`), `consumesReservedRune` возвращает `false` и правило компилируется без ошибки. В рантайме, когда на вход приходит текст, уже содержащий современный маркер `[dlp:login:AbCdEf12]@corp.ru` или `foo[dlp:login:AbCdEf12]@corp.ru`, левая ветвь `<orig>` поглощает `[dlp:login:AbCdEf12]` частично или вместе с окружающими символами (`foo[dlp:login:AbCdEf12]`). Затем `compiledLayout.cover` ([layout.go](../../engine/internal/detect/layout.go#L229-L236)) обнаруживает, что `tokens[tokenIndex].Span != span`, и возвращает фатальную ошибку `ErrorCodeInvalidOpaqueComponent`!

### Влияние и сценарий воспроизведения

- **Влияние:**
  - Пользовательские правила с `opaque_tokens: true` и широкими символьными классами (включающими `[` или `]`) проходят `Compile` и `EvaluateEditor` как якобы валидные, но в продакшене **отклоняют легитимные запросы** (ошибка `invalid_opaque_component` -> `Reject`) на втором ходе диалога, когда в контексте появляются маркеры `[dlp:...]`.
  - Встроенные правила из [`engine/internal/builtin/pii.yaml`](../../engine/internal/builtin/pii.yaml#L1-L96) (`email`, `shell_user_dns`, `shell_user_dns_prompt`, `shell_user_ipv4`, `shell_user_ipv6`) **не** потребляют `[` и `]` внутри скрываемых capture-групп (в `shell_user_ipv6` скобки `@[` и `]` вынесены в отдельные `literal`-части), поэтому исправление полностью совместимо со встроенным каталогом.
- **Сценарий воспроизведения:**
  1. Скомпилировать правило с `opaque_tokens: true`, паттерном `(?P<value>(?P<a>[^@\s]+)@(?P<b>[a-z.]+))`, скрывающим `a` и `b` с `literal: '@'`.
  2. На первом шаге `Compile` ошибочно принимает правило.
  3. Прогнать текст `prefix[dlp:user:AbCdEf12]@example.com` (или `[dlp:user:AbCdEf12]suffix@example.com`).
  4. Группа `a` захватывает `prefix[dlp:user:AbCdEf12]` (шире токена!), `cover()` видит `tokens[0].Span != span` и возвращает `ErrorCodeInvalidOpaqueComponent`.

### Метод исправления

1. **Добавить `'['` и `']'` в `reserved`** в [`compileOpaquePattern`](../../engine/internal/detect/layout.go#L147):
   ```go
   reserved := []rune{'<', '>', '~', '[', ']'}
   ```
2. **Улучшить диагностику (опционально):** при отказе `addOpaqueAlternatives` на строке 162 возвращать `layoutError(id, "layout.opaque_tokens", "hidden capture must not match placeholder delimiters (<, >, ~, [, ]) or separators")` через `layoutError` (сохраняя `ConfigErrorInvalidLayout`), чтобы в редакторе правил (`EvaluateEditor`) пользователь видел точную причину отклонения.
3. **Защита от синхронного расхождения с `placeholder`:** добавить в `engine/internal/placeholder` константу или функцию (например, `EnvelopeDelimiters = "<>~[]"`) и использовать её в `detect/layout.go`, чтобы при добавлении любого нового формата маркеров в будущем список `reserved` обновлялся в одном месте.

**Фрагмент исправления ([layout.go](../../engine/internal/detect/layout.go#L146-L164)):**

```go
	targets := make(map[captureIndex]struct{}, l.targetCount)
	reserved := []rune{'<', '>', '~', '[', ']'}
	separated := true
	for _, part := range l.parts {
		if part.literal != "" {
			reserved = append(reserved, []rune(part.literal)...)
			separated = true
			continue
		}
		if !separated {
			return nil, configError(catalog.ConfigErrorInvalidLayout, id)
		}
		targets[part.capture] = struct{}{}
		separated = false
	}
	if !addOpaqueAlternatives(expr, targets, envelope, reserved) {
		return nil, layoutError(id, "layout.opaque_tokens", "hidden capture cannot match empty text, delimiters or separators")
	}
```

### Граничные случаи и совместимость

- **Встроенный каталог (`pii.yaml`):** все 5 встроенных правил с `opaque_tokens: true` проверены и продолжают компилироваться без изменений.
- **Пользовательские правила с `[^@\s]+` и `opaque_tokens: true`:** ранее такие правила компилировались, но ломались в рантайме на `[dlp:...]`; теперь они отклоняются на этапе `Compile` / `EvaluateEditor` с чёткой диагностикой `invalid_layout` (что является желаемым fail-fast поведением контракта).
- **Публичный API и `CGO_ENABLED=0`:** без изменений, нулевые новые зависимости.

### Критерии приёмки и тест-план

1. **Unit-тест `TestOpaqueLayoutRejectsBracketConsumingCapture`** в `engine/internal/detect/layout_test.go`:
   - Правило с `opaque_tokens: true` и capture `[^@\s]+`, `[A-Za-z\[\]]+`, `[A-Za-z\[]+`, `[A-Za-z\]]+` -> отклоняется на этапе `detect.New` с `ConfigErrorInvalidLayout`.
   - Правило с `opaque_tokens: true` и capture `[^@\[\]<>\s~]+` -> успешно компилируется и корректно обрабатывает `[dlp:user:AbCdEf12]@example.com` без `ErrorCodeInvalidOpaqueComponent`.
2. **Проверка всего встроенного каталога:** `go test ./internal/detect/... ./internal/ruleset/... ./...` проходит без ошибок.

---

<a id="low-eng-15"></a>
## 15. LOW-ENG-15: `protectAliasSpans` обрезает структурированные поля (`GeoPoint`/`GeoBox`) при частичном пересечении с алиасом, вызывая ложный отказ

### Метаданные
- **Критичность:** Low
- **Приоритет:** P3
- **Компонент:** `engine/internal/maskcore` (защита выданных алиасов при повторном сканировании)
- **Локализация:**
  - [fields.go](../../engine/internal/maskcore/fields.go#L70-L73) (`Turn.maskField` — требование `start == 0 && end == len(f.Text)` для структур)
  - [fields.go](../../engine/internal/maskcore/fields.go#L102-L154) (`Turn.read`, `protectAliasSpans`)

### Описание проблемы и первопричина

Для структурированных полей (`f.Structure != ""`, т. е. `domain.GeoPoint` и `domain.GeoBox`) текстовое представление `f.Text` формируется искусственно из числовых узлов JSON:
- `GeoPoint`: `"<lat>, <lon>"` (например, `"10.7286, -56.9870"`),
- `GeoBox`: `"<south>, <west>; <north>, <east>"` (например, `"10.7286, -56.9870; 11.0000, -56.0000"`).

В `Turn.maskField` ([fields.go](../../engine/internal/maskcore/fields.go#L70-L73)) действует жёсткий инвариант — структура заменяется **только целиком**:

```go
numbers, ok := f.Distribute(replacement)
if !ok || start != 0 || end != len(f.Text) {
	return nil, &domain.Error{Code: domain.ErrorCodeInvalidInput}
}
```

Однако при повторном сканировании на следующем ходе диалога `Turn.read` ([fields.go](../../engine/internal/maskcore/fields.go#L102-L108)) вызывает `protectAliasSpans(f.Text, t.issued, result, b)` **одинаково** и для обычного текста, и для структур! Внутри `protectAliasSpans` ([fields.go](../../engine/internal/maskcore/fields.go#L136-L151)) любой выданный ранее алиас, совпавший с **подстрокой** `f.Text`, вырезает этот интервал из спана срабатывания `f.Span`, **обрезая** его до `[left, right)` где `left > 0` или `right < len(f.Text)`.

В частности, если на ходе 1 был выдан алиас `GeoPoint` `"10.7286, -56.9870"`, а на ходе 2 запрос передаёт новый `GeoBox` с тем же юго-западным (или северо-восточным) углом: `"10.7286, -56.9870; 11.0000, -56.0000"`, то:
1. Детектор находит `GeoBox` на полном спане `[0, 35)`.
2. `t.issued.Spans(f.Text, ...)` находит выданный `GeoPoint` на префиксе `[0, 17)`.
3. `protectAliasSpans` обрезает срабатывание до `[17, 35)` (`"; 11.0000, -56.0000"`).
4. `maskField` видит `start == 17 != 0` и возвращает `ErrorCodeInvalidInput`, **отклоняя валидный запрос**!

### Влияние и сценарий воспроизведения

- **Влияние:**
  - Ложные отказы (`Reject` / `CodeInvalidInput`) в многошаговых диалогах с геоинструментами (карта/поиск/маршрутизация), когда модель или клиент строит `GeoBox` (bounding box) вокруг ранее выданного алиаса `GeoPoint`, либо когда любой выданный алиас случайно совпадает с подстрокой `f.Text` структуры.
- **Сценарий воспроизведения:**
  1. Ход 1: запрос с `{"lat": 55.7558, "lon": 37.6173}` -> получает алиас `GeoPoint` `"<aLat>, <aLon>"`, сохраняется в `StateStore`.
  2. Ход 2 (продолжение с `previous_response_id`): запрос с GeoJSON `{"type": "Feature", "bbox": [<aLon>, <aLat>, <aLon+1>, <aLat+1>]}`.
  3. `Turn.read` обрезает срабатывание `GeoBox` до хвоста `"; <aLat+1>, <aLon+1>"`, `maskField` отклоняет запрос с `ErrorCodeInvalidInput`.

### Метод исправления

1. **В `Turn.read` ([fields.go](../../engine/internal/maskcore/fields.go#L102-L108)) обрабатывать структурированные поля (`f.Structure != ""`) атомарно (целиком или никак):**
   - Если `f.Structure != ""`:
     - Не применять частичное вырезание спанов из `protectAliasSpans`!
     - Проверять, является ли **вся** структура целиком уже выданным алиасом — через каноническую форму `geocoord.Canonical(f.Text)` (так же, как это делает восстановление в [`responseRestorer.structure`](../../engine/internal/protocol/response.go#L342)!), используя `t.Snapshot.Pairs.Lookup(domain.Placeholder(geocoord.Canonical(f.Text)))` (или проверяя наличие полного совпадения `[0, len(f.Text))` среди `opaque` спанов, учтя `ChargeVerification`).
     - Если вся структура целиком является выданным алиасом — убрать все срабатывания (`result.Findings = nil`).
     - Если совпадение лишь частичное (или отсутствует) — **не обрезать** спаны: оставить полный `[0, len(f.Text))`, чтобы новая структура (например, `GeoBox`) была корректно замаскирована целиком.
2. **В `maskcore.Reveals` ([private_copy.go](../../engine/internal/maskcore/private_copy.go#L35-L37)):**
   - Обратить внимание, что `Reveals` конструирует `reader = Turn{Endpoint: turn.Endpoint, issued: payload.NewAliasMatcher(turn.AliasForms())}` **без** `reader.Snapshot`. Поэтому для единообразной работы и в `Mask`, и в `Reveals` лучше проверять полное покрытие структуры прямо в `protectAliasSpans` (передав `wholeOnly bool`, т. е. `f.Structure != ""`) И дополнительно проверять каноническую форму через `geocoord.Canonical(f.Text)`!

**Фрагмент исправления ([fields.go](../../engine/internal/maskcore/fields.go#L102-L154)):**

```go
func (t *Turn) read(ctx context.Context, engine *detect.Engine, f protocol.Field, b *domain.WorkBudget) (domain.ScanResult, error) {
	result, err := t.detect(ctx, engine, f, b)
	if err != nil || t.issued == nil || len(result.Findings) == 0 {
		return result, err
	}
	if f.Structure != "" {
		return protectStructuredAlias(f.Text, t.issued, result, b)
	}
	return protectAliasSpans(f.Text, t.issued, result, b)
}

// protectStructuredAlias suppresses a structured finding only when the entire
// structure (or its canonical coordinate form) is an already-issued alias.
// Partial overlaps (such as a GeoPoint alias sharing one corner with a new
// GeoBox) never trim the finding span.
func protectStructuredAlias(text string, matcher *payload.AliasMatcher, found domain.ScanResult, b *domain.WorkBudget) (domain.ScanResult, error) {
	candidates := []string{text}
	if canonical := geocoord.Canonical(text); canonical != "" && canonical != text {
		candidates = append(candidates, canonical)
	}
	for _, s := range candidates {
		if err := b.ChargeVerification(len(s), 1); err != nil {
			return domain.ScanResult{}, err
		}
		remaining, err := b.RemainingTokens()
		if err != nil {
			return domain.ScanResult{}, err
		}
		opaque, err := matcher.Spans(s, "", remaining)
		if err != nil {
			return domain.ScanResult{}, b.Reject()
		}
		if len(opaque) == 0 {
			continue
		}
		if err := b.ChargeTokens(len(opaque)); err != nil {
			return domain.ScanResult{}, err
		}
		for _, span := range opaque {
			if span.Start == 0 && span.End == domain.ByteOffset(len(s)) {
				found.Findings = nil
				return found, nil
			}
		}
	}
	return found, nil
}
```

### Граничные случаи и совместимость

- **Повторная отправка того же `GeoPoint` в другом форматировании чисел (например, `10.72860, -56.987` vs выданного `10.7286, -56.9870`):** проверка `geocoord.Canonical(text)` гарантирует, что ранее выданный алиас распознаётся как собственный выход прокси независимо от завершающих нулей.
- **Частичное совпадение `GeoPoint` внутри нового `GeoBox`:** `span.End < len(s)`, поэтому `GeoBox` не обрезается и корректно маскируется как новая структура `GeoBox`.
- **Публичный API и `CGO_ENABLED=0`:** без изменений, нулевые новые зависимости.

### Критерии приёмки и тест-план

1. **Unit-тест `TestProtectStructuredAliasPartialOverlapDoesNotReject`** в `engine/internal/maskcore/structures_test.go`:
   - Выдать алиас `GeoPoint` `(aLat, aLon)` в ходе 1.
   - На ходе 2 подать `GeoBox` с одним совпадающим углом `[aLon, aLat, aLon+1, aLat+1]` -> маскирование завершается успешно (`err == nil`), `GeoBox` заменяется новым алиасом `GeoBox`.
2. **Unit-тест `TestProtectStructuredAliasFullMatchSuppressed`**:
   - Повторная подача того же `GeoPoint` (включая вариант с лишними завершающими нулями `10.72860`) в ходе 2 -> `Occurrences` пуст, координаты остаются без повторного маскирования.
3. **Unit-тест `Reveals` со структурированным полем:** `CaptureRedacted` / `EvaluatePrivateCopy` на документе с выданным `GeoPoint` в другом форматировании нулей не даёт ложного срабатывания и не падает с ошибкой.

---

<a id="low-eng-16"></a>
## 16. LOW-ENG-16: Пропуски восстановления полей ответа по сравнению с маскированием запроса

### Метаданные
- **Критичность:** Low
- **Приоритет:** P3
- **Компонент:** `engine/internal/protocol` (буферное и потоковое восстановление ответов провайдеров)
- **Локализация:**
  - [response.go](../../engine/internal/protocol/response.go#L82-L200) (`responseRestorer.chat`, `responses`, `claude`, `geminiPart`)
  - [wire_events.go](../../engine/internal/protocol/wire_events.go#L22-L59) (`WireStream.inspect` — OpenAI Chat)
  - [wire_events.go](../../engine/internal/protocol/wire_events.go#L125-L141) (`WireStream.inspect` — Claude)
  - [wire_events.go](../../engine/internal/protocol/wire_events.go#L143-L217) (`WireStream.inspect` — OpenAI Responses)

### Описание проблемы и первопричина

Обходчик запросов ([registry.go](../../engine/internal/protocol/registry.go)) маскирует широкий набор полей ассистента и инструментов, которые модель может вернуть в ответе, однако буферный восстановитель ([response.go](../../engine/internal/protocol/response.go#L82-L234)) и потоковый восстановитель ([wire_events.go](../../engine/internal/protocol/wire_events.go#L22-L217)) восстанавливают только подмножество этих полей. Конкретные асимметрии между маскированием запроса и восстановлением ответа:

1. **OpenAI Chat (`response.go:82-124`, `wire_events.go:22-59`):**
   - **Буферный ответ:** восстанавливает `choices[].text`, `message.content` (строка и `parts[type=text].text`), `message.tool_calls[type=function].function.arguments`, `message.tool_calls[type=custom].custom.input`. **Пропущены:**
     - `message.refusal` (маскируется в `chatMessage`, [registry.go](../../engine/internal/protocol/registry.go#L808));
     - `message.content[type=refusal].refusal` (маскируется в `partRegistry`, [registry.go](../../engine/internal/protocol/registry.go#L121));
     - устаревший `message.function_call.arguments` (маскируется в `chatMessage`, [registry.go](../../engine/internal/protocol/registry.go#L809-L810)).
   - **Потоковый ответ:** **пропущены** `delta.refusal` и `delta.function_call.arguments`.
2. **OpenAI Responses (`response.go:126-162`, `wire_events.go:143-217`):**
   - **Буферный ответ:**
     - в `responsesMessageItem` (`response.go:134-142`) восстанавливается только `part.type == "output_text"`, **пропущен** `part.type == "refusal"` (`part.field("refusal")`, маскируется в [registry.go](../../engine/internal/protocol/registry.go#L131));
     - в `output[]` **пропущены** элементы `mcp_call` (`arguments`, `output`, `error`) и `mcp_approval_request` (`arguments`) (у них нет поля `action`, поэтому `itemKind` в [request_responses.go](../../engine/internal/protocol/request_responses.go#L19-L25) не относит их к `responsesActionItem`), а также `code_interpreter_call` (`code`, `outputs[].logs`) и `file_search_call` (`queries`, `results[].text`) при отсутствии `action`.
   - **Потоковый ответ (`wire_events.go:166-215`):**
     - `response.content_part.added` / `.done` (`wire_events.go:166-173`) пропускает часть `type == "refusal"` (`part.field("refusal")`);
     - ветка `default` (`wire_events.go:175-215`) не обрабатывает семейства событий `response.refusal.delta`/`.done`, `response.mcp_call_arguments.delta`/`.done`, `response.code_interpreter_call_code.delta`/`.done`.
3. **Claude (`response.go:180-200`, `wire_events.go:125-141`):**
   - **Буферный ответ:** `switch typ` ([response.go](../../engine/internal/protocol/response.go#L184-L197)) обрабатывает только `"text"` и `"tool_use"`. **Пропущены:**
     - `"server_tool_use"` (`input`) и `"mcp_tool_use"` (`input`) — оба маскируются в [registry.go](../../engine/internal/protocol/registry.go#L143-L144);
     - `"web_search_tool_result"` / `"mcp_tool_result"` (текстовый вывод встроенных/MCP-инструментов, если провайдер включает их в `content[]`).
     - *(Примечание: `"thinking"` с непустой `signature` намеренно НЕ восстанавливается, т. к. изменение подписанного блока нарушит криптографическую подпись при повторной отправке; без `signature` — допустимо восстанавливать либо явно документировать пропуск.)*
   - **Потоковый ответ (`wire_events.go:125-141`):** `content_block_start` обрабатывает только `"text"` и `"tool_use"`, **пропуская** `"server_tool_use"` и `"mcp_tool_use"` (хотя `input_json_delta` в `content_block_delta` работает по `index` независимо от типа блока, начальный `input` в `content_block_start` для `server_tool_use`/`mcp_tool_use` остаётся невосстановленным).
4. **Gemini (`response.go:218-234`, `wire_events.go:70-92`):**
   - В `geminiPart` (как в буферном, так и в потоковом пути) **пропущены** `executableCode.code` / `executable_code.code` и `codeExecutionResult.output` / `code_execution_result.output`, хотя оба маскируются на запросе ([registry.go](../../engine/internal/protocol/registry.go#L196-L199)).

### Влияние и сценарий воспроизведения

- **Влияние:**
  - Пользователь или агентский клиент получает сырые маркеры `[dlp:...]` или фиктивные алиасы вместо исходных значений в отказах модели (`refusal`), вызовах MCP/серверных инструментов (`server_tool_use`, `mcp_tool_use`, `mcp_call`), результатах исполнения кода (`executableCode`, `code_interpreter_call`) и legacy `function_call`.
  - Автоматические клиенты (MCP/tool runners) не могут выполнить вызов с невосстановленными параметрами.
- **Сценарий воспроизведения:**
  1. Запрос в Claude с `tools` (MCP) и email `user@corp.ru` -> маскируется в `[dlp:email:AAAAAAAA]`.
  2. Claude отвечает блоком `{"type": "mcp_tool_use", "id": "mcptu_1", "name": "lookup", "server_name": "crm", "input": {"email": "[dlp:email:AAAAAAAA]"}}`.
  3. `Exchange.Restore` возвращает `Deliver, Changed: false` — маркер в `mcp_tool_use.input.email` остался невосстановленным!
  4. Аналогично в OpenAI Chat: ответ `{"choices":[{"index":0,"message":{"role":"assistant","refusal":"Cannot process [dlp:email:AAAAAAAA]"}}]}` остаётся невосстановленным.

### Метод исправления

Довести покрытие `responseRestorer` ([response.go](../../engine/internal/protocol/response.go)) и `WireStream.inspect` ([wire_events.go](../../engine/internal/protocol/wire_events.go)) до паритета с реестром запросов:

1. **OpenAI Chat:**
   - В `responseRestorer.chat` ([response.go](../../engine/internal/protocol/response.go#L90-L122)):
     - добавить `r.text(message.field("refusal"))`;
     - в цикле по `parts` добавить `case "refusal": r.text(part.field("refusal"))`;
     - если присутствует `message.field("function_call")`, восстановить `r.jsonObjectText(fnCall.field("arguments"))`.
   - В `WireStream.inspect` ([wire_events.go](../../engine/internal/protocol/wire_events.go#L35-L55)):
     - добавить канал `s.add(k+"refusal", f, delta.field("refusal"), false)`;
     - добавить канал `s.add(k+"fn", f, object(delta.field("function_call")).field("arguments"), true)`.
2. **OpenAI Responses:**
   - В `responseRestorer.responses` ([response.go](../../engine/internal/protocol/response.go#L126-L162)):
     - в `responsesMessageItem`: добавить ветку `case "refusal": r.text(part.field("refusal"))`;
     - добавить обработку `mcp_call` (`jsonObjectText(item.field("arguments"))` при непустой строке, `r.text(item.field("output"))`, `r.text(item.field("error"))`), `mcp_approval_request` (`jsonObjectText(item.field("arguments"))`), `code_interpreter_call` (`r.text(item.field("code"))`, `outputs[].logs`), `file_search_call` (`queries[]`, `results[].text`).
   - В `WireStream.inspect` ([wire_events.go](../../engine/internal/protocol/wire_events.go#L166-L216)):
     - в `content_part.added`/`.done`: при `type == "refusal"` вызывать `r.text(b.field("refusal"))`;
     - в ветке `default`: добавить поддержку семейств:
       - `refusal` (`delta`: текст `o.field("delta")`, `done`: `r.text(o.field("refusal"))`);
       - `mcp_call_arguments` (`delta`: JSON `o.field("delta")`, `done`: `r.jsonObjectText(o.field("arguments"))`);
       - `code_interpreter_call_code` (`delta`: текст `o.field("delta")`, `done`: `r.text(o.field("code"))`).
3. **Claude:**
   - В `responseRestorer.claude` ([response.go](../../engine/internal/protocol/response.go#L180-L200)):
     - расширить `case "tool_use":` до `case "tool_use", "server_tool_use", "mcp_tool_use":`;
     - для `web_search_tool_result` / `mcp_tool_result`: восстанавливать строковые значения в `content` (кроме технических полей `type`/`tool_use_id`/`url` по аналогии с `stringsOf`).
   - В `WireStream.inspect` ([wire_events.go](../../engine/internal/protocol/wire_events.go#L125-L141)):
     - в `content_block_start`: расширить `case "tool_use":` до `case "tool_use", "server_tool_use", "mcp_tool_use":`.
4. **Gemini:**
   - В `responseRestorer.geminiPart` ([response.go](../../engine/internal/protocol/response.go#L218-L234)) и `WireStream.inspect` ([wire_events.go](../../engine/internal/protocol/wire_events.go#L70-L92)):
     - добавить восстановление `executableCode`/`executable_code` (`code`) и `codeExecutionResult`/`code_execution_result` (`output`).

**Фрагмент исправления ([response.go](../../engine/internal/protocol/response.go#L90-L124) — OpenAI Chat и [L184-L199](../../engine/internal/protocol/response.go#L184-L199) — Claude):**

```go
		message, _ := choice.field("message").(*jsonObject)
		if err := r.text(message.field("refusal")); err != nil {
			return err
		}
		content := message.field("content")
		if err := r.text(content); err != nil {
			return err
		}
		parts, _ := jsonArrayItems(content)
		for _, item := range parts {
			part, _ := item.(*jsonObject)
			switch typ, _ := stringValue(part.field("type")); typ {
			case "text":
				if err := r.text(part.field("text")); err != nil {
					return err
				}
			case "refusal":
				if err := r.text(part.field("refusal")); err != nil {
					return err
				}
			}
		}
		if fnCall, ok := message.field("function_call").(*jsonObject); ok {
			if err := r.jsonObjectText(fnCall.field("arguments")); err != nil {
				return err
			}
		}
```

```go
		switch typ, _ := stringValue(part.field("type")); typ {
		case "text":
			if err := r.text(part.field("text")); err != nil {
				return err
			}
		case "tool_use", "server_tool_use", "mcp_tool_use":
			input, ok := part.field("input").(*jsonObject)
			if !ok {
				return &domain.Error{Code: domain.ErrorCodeInvalidInput}
			}
			if err := r.argumentValues(input); err != nil {
				return err
			}
		}
```

**Фрагмент исправления ([wire_events.go](../../engine/internal/protocol/wire_events.go#L174-L216) — OpenAI Responses stream):**

```go
		default:
			family, op, _ := strings.Cut(strings.TrimPrefix(ev.kind, "response."), ".")
			tool := family == "function_call_arguments" || family == "mcp_call_arguments"
			custom := family == "custom_tool_call_input"
			outputText := family == "output_text"
			refusal := family == "refusal"
			codeInterp := family == "code_interpreter_call_code"
			if !tool && !custom && !outputText && !refusal && !codeInterp && family != "reasoning_text" && family != "reasoning_summary_text" {
				return nil
			}
			...
			switch op {
			case "delta":
				err = s.add(k, f, o.field("delta"), tool || outputText && s.jsonOutput)
			case "done":
				if l := s.lanes[k]; l != nil {
					l.closed = true
				}
				switch {
				case tool:
					err = r.jsonObjectText(o.field("arguments"))
				case custom:
					err = r.text(o.field("input"))
				case outputText:
					err = r.outputText(o.field("text"))
				case refusal:
					err = r.text(o.field("refusal"))
				case codeInterp:
					err = r.text(o.field("code"))
				default:
					err = r.text(o.field("text"))
				}
			}
```

### Граничные случаи и совместимость

- **Подписанные блоки (`thoughtSignature`, `thought_signature`, `thought: true`, Claude `thinking` с `signature`):** НЕ восстанавливаются ни в буферном, ни в потоковом ответе, чтобы не ломать валидацию подписи на следующем ходе.
- **Незаполненный `arguments` в `response.output_item.added`:** для `mcp_call` и `mcp_approval_request` так же, как для `function_call` ([wire_events.go](../../engine/internal/protocol/wire_events.go#L160)), пропускать `jsonObjectText` на событии `added`, если `arguments == ""` (до прихода дельт).
- **Публичный API и `CGO_ENABLED=0`:** без изменений, нулевые новые зависимости.

### Критерии приёмки и тест-план

1. **Матрица буферного восстановления** в `engine/internal/protocol/response_test.go`: round-trip тесты для Chat (`refusal`, `content[type=refusal]`, `function_call.arguments`), Responses (`output[].content[type=refusal]`, `mcp_call`, `mcp_approval_request`, `code_interpreter_call`), Claude (`server_tool_use`, `mcp_tool_use`), Gemini (`executableCode.code`, `codeExecutionResult.output`).
2. **Матрица потокового восстановления** в `engine/internal/protocol/wire_stream_test.go`: потоковые дельты с разбиением маркера пополам для `delta.refusal`, `delta.function_call.arguments`, `response.refusal.delta`/`.done`, `response.mcp_call_arguments.delta`/`.done`, `response.code_interpreter_call_code.delta`/`.done`, Claude `server_tool_use`/`mcp_tool_use`.
3. **Негативный тест подписанных блоков:** проверка, что `thought: true` / `thoughtSignature` (Gemini) и `thinking` с `signature` (Claude) не модифицируются.

---

<a id="low-eng-17"></a>
## 17. LOW-ENG-17: Устаревший `PendingBytes` и удерживаемый буфер `framer.pending` после отката `WireStream.fail()`

### Метаданные
- **Критичность:** Low
- **Приоритет:** P3
- **Компонент:** `engine/internal/protocol` (учёт удержанных байтов и очистка фреймера при откате потока в pass-through)
- **Локализация:**
  - [wire_stream.go](../../engine/internal/protocol/wire_stream.go#L194-L196) (`WireStream.Pending`)
  - [wire_stream.go](../../engine/internal/protocol/wire_stream.go#L325-L328) (`WireStream.consume` — откат в `frames`)
  - [wire_stream.go](../../engine/internal/protocol/wire_stream.go#L375-L396) (`WireStream.fail`)

### Описание проблемы и первопричина

Метод `WireStream.Pending()` ([wire_stream.go](../../engine/internal/protocol/wire_stream.go#L194-L196)) сообщает хосту (`StreamResult.PendingBytes`), сколько байт и кадров сейчас удерживается в памяти для восстановления:

```go
func (s *WireStream) Pending() (bytes, frames int) {
	return s.size + len(s.framer.pending), len(s.queue)
}
```

При переходе потока в pass-through (`WireStream.fail`, [wire_stream.go](../../engine/internal/protocol/wire_stream.go#L375-L396)):
1. `s.queue` очищается и все удержанные кадры немедленно выдаются в `s.out`, но **`s.size` не сбрасывается в `0`**!
2. В `consume()` ([wire_stream.go](../../engine/internal/protocol/wire_stream.go#L320-L328)) и `close()` ([wire_stream.go](../../engine/internal/protocol/wire_stream.go#L274-L275)) выполняется `s.emit(bytes.Clone(s.framer.pending))` (или `s.emit(s.framer.pending)`), но **сам `s.framer.pending` не очищается и не обнуляется**!

### Влияние и сценарий воспроизведения

- **Влияние:**
  - После отката в `PassUpstream` каждый последующий вызов `Stream.Push` и `Stream.Finish` сообщает в `StreamResult.PendingBytes` ложное ненулевое значение (вплоть до `2 * MaxPendingStreamBytes` = 8 MiB!), хотя на самом деле ничего не удерживается (`len(s.queue) == 0`, все байты уже отданы). Это искажает метрики мониторинга и диагностику хоста.
  - Буфер `s.framer.pending` (до `MaxPendingStreamBytes` = 4 MiB) удерживается в куче до самого конца жизни потока, хотя после `s.failed == true` фреймер больше никогда не вызывается.
- **Сценарий воспроизведения:**
  1. Подать в `WireStream` кадр 1 (удержан в `s.queue`, `s.size = 100`) и незавершённый кадр 2 (`s.framer.pending`, 50 байт), причём кадр 1 вызывает ошибку разбора (или `ErrSSEFrameTooLarge`).
  2. `WireStream.fail()` сбрасывает `s.queue` в `s.out`, `consume()` выдаёт `s.framer.pending` в `s.out`, `Take()` забирает весь вывод.
  3. Вызвать `s.Pending()` -> возвращает `(150, 0)` вместо `(0, 0)`, а `s.framer.pending` всё ещё хранит 50 байт.

### Метод исправления

1. **В `WireStream.fail(cause error)`** ([wire_stream.go](../../engine/internal/protocol/wire_stream.go#L389-L396)):
   - Сбросить `s.size = 0`.
2. **В `WireStream.consume` и `WireStream.close`** ([wire_stream.go](../../engine/internal/protocol/wire_stream.go#L274-L276), [wire_stream.go](../../engine/internal/protocol/wire_stream.go#L319-L329)):
   - Использовать единый метод `s.framer.takePending()` (введённый также для [`BUG-ENG-02`](#bug-eng-02)), который возвращает клонированные байты, зануляет и освобождает `s.framer.pending = nil` и обнуляет `s.framer.scan`.
3. **В `WireStream.Pending()`** ([wire_stream.go](../../engine/internal/protocol/wire_stream.go#L194-L196)):
   - Добавить явный быстрый выход `if s.failed { return 0, 0 }` (а при наличии `s.framer == nil` не разыменовывать nil).

**Фрагмент исправления ([wire_stream.go](../../engine/internal/protocol/wire_stream.go#L194-L198), [L317-L330](../../engine/internal/protocol/wire_stream.go#L317-L330), [L390-L398](../../engine/internal/protocol/wire_stream.go#L390-L398)):**

```go
func (s *WireStream) Pending() (bytes, frames int) {
	if s.failed {
		return 0, 0
	}
	pending := s.size
	if s.framer != nil {
		pending += len(s.framer.pending)
	}
	return pending, len(s.queue)
}
```

```go
func (s *WireStream) consume(raw []byte) {
	frames, e := s.framer.Feed(s.ctx, raw, nil)
	if e != nil {
		s.fail(e)
		s.emit(s.framer.takePending())
		s.emit(bytes.Clone(raw))
		return
	}
	s.frames(frames)
	if s.failed {
		s.emit(s.framer.takePending())
	}
}
```

В `WireStream.fail`:

```go
	s.queue = nil
	s.lanes = nil
	s.groups = nil
	s.size = 0
	s.failed = true
```

### Граничные случаи и совместимость

- **Синергия с [`BUG-ENG-02`](#bug-eng-02) и [`SEC-ENG-12`](#sec-eng-12):** единый метод `sseFramer.takePending()` решает потерю CR-кадра, очистку `framer.pending` при откате и освобождение памяти в `Release()`.
- **Публичный API и `CGO_ENABLED=0`:** без изменений, нулевые новые зависимости.

### Критерии приёмки и тест-план

1. **Unit-тест `TestWireStreamPendingZeroAfterFail`** в `engine/internal/protocol/wire_stream_test.go`:
   - Сценарий 1: откат по ошибке `framer.Feed` (невалидный UTF-8 / `ErrSSEFrameTooLarge`) -> `Pending()` возвращает `(0, 0)`, `s.framer.pending == nil`, `s.size == 0`.
   - Сценарий 2: откат внутри `s.frames` (ошибка JSON / `provider stream error`) при наличии незавершённого хвоста в `s.framer.pending` -> хвост однократно выдан в `Take()`, `Pending()` возвращает `(0, 0)`, `s.framer.pending == nil`.
   - Сценарий 3: последующий `Feed` после отката также сохраняет `Pending() == (0, 0)`.

---

<a id="low-eng-18"></a>
## 18. LOW-ENG-18: Противоречие между реализацией `Exchange.Restore` и его doc-комментарием для `Framing: RawSSE` с media type отличным от `text/event-stream`

### Метаданные
- **Критичность:** Low
- **Приоритет:** P3
- **Компонент:** `engine` (логика выбора режима восстановления в буферном `Exchange.Restore`)
- **Локализация:**
  - [exchange.go](../../engine/exchange.go#L715-L716) (doc-комментарий `Exchange.Restore`)
  - [exchange.go](../../engine/exchange.go#L756-L759) (`Exchange.restore` — ветвление по `kind` и `info.Framing`)
  - Для сравнения: [stream.go](../../engine/stream.go#L63-L73) (`Exchange.StartStream`) и [contract.md](../engine/contract.md#L263-L264)

### Описание проблемы и первопричина

Doc-комментарий на `Exchange.Restore` ([exchange.go](../../engine/exchange.go#L715-L716)) утверждает:
> `// A buffered RawSSE body (or an SSE media type under Auto) is restored as a complete stream.`

Однако реализация в `Exchange.restore` ([exchange.go](../../engine/exchange.go#L756-L759)) делает обратное:

```go
	kind := mediaOf(info.MediaType)
	switch {
	case info.StatusCode < 200 || info.StatusCode > 299:
		return pass(nil)
	case !x.restores():
		x.resp = response{done: true, delivered: true}
		return ResponseResult{Action: Deliver, Body: bytes.Clone(body)}
	case uint64(len(body)) > x.p.budget.MaxBodyBytes:
		return pass(fault(CodeBodyLimit, StageRestore))
	case kind == mediaSSE && info.Framing != JSONDocument:
		return x.restoreStream(ctx, body)
	case kind != mediaJSON || info.Framing == RawSSE:
		return pass(nil)
	}
```

Если хост явно передаёт `ResponseInfo{StatusCode: 200, Framing: RawSSE, MediaType: "application/json"}` (или `MediaType: "text/plain"` / `""`):
- `kind` не равен `mediaSSE`, поэтому `case kind == mediaSSE && info.Framing != JSONDocument` пропускается;
- срабатывает `case kind != mediaJSON || info.Framing == RawSSE` -> возвращается `PassUpstream` без восстановления!

В то же время в [`Exchange.StartStream`](../../engine/stream.go#L63-L73) при `StatusCode: 200, MediaType: "application/json", Framing: RawSSE` выбирается `s.ws = x.wireStream(ctx, false)` (восстановление SSE!), а для `kind == mediaOther` — `streamPass` (что соответствует контракту [contract.md](../engine/contract.md#L263-L264): *«Non-2xx и media type вне JSON/SSE — `PassUpstream` без Fault; пустой MediaType считается non-JSON»*).

Таким образом, существует трёхстороннее расхождение между doc-комментарием `Restore`, кодом `Restore` и кодом `StartStream`.

### Влияние и сценарий воспроизведения

- **Влияние:**
  - Разработчик хоста, опирающийся на doc-комментарий `Exchange.Restore` (например, буферизованный ответ прокси/плагина, где апстрим ошибочно прислал `Content-Type: application/json` на SSE-теле, и хост явно указал `Framing: RawSSE`), неожиданно получает `PassUpstream` с невосстановленными маркерами вместо `Deliver`, тогда как `StartStream` с теми же метаданными восстанавливает поток.
- **Сценарий воспроизведения:**
  1. Успешный `Mask` для `OpenAIChat`.
  2. Вызов `x.Restore(ctx, ResponseInfo{Format: OpenAIChat, StatusCode: 200, Framing: RawSSE, MediaType: "application/json"}, sseBody)`.
  3. Вопреки комментарию на строке 715, `Restore` возвращает `Action: PassUpstream, Partial: true, Changed: false`.

### Метод исправления

Согласовать поведение `Exchange.Restore`, его doc-комментарий и `Exchange.StartStream` с контрактом [`docs/engine/contract.md`](../engine/contract.md#L263-L264):

- **Инвариант контракта (неизменен):** `MediaType` вне JSON/SSE (`kind == mediaOther`, включая пустой `MediaType`) **всегда** даёт `PassUpstream` без `Fault` — и в `Restore`, и в `StartStream`.
- **Рекомендуемое решение (приведение `Restore` к полному паритету с `StartStream` и уточнение doc-комментария):**
  - В `Exchange.restore` ([exchange.go](../../engine/exchange.go#L747-L760)):
    1. Если `kind == mediaOther` -> `return pass(nil)`.
    2. Если `info.Framing == RawSSE || (kind == mediaSSE && info.Framing == Auto)` -> `return x.restoreStream(ctx, body)`.
    3. Если `kind == mediaSSE && info.Framing == JSONDocument` -> `return pass(nil)` (или явный `DemaskObserved`, только если `kind == mediaJSON`; для `mediaSSE + JSONDocument` безопаснее `pass(nil)`, как и сейчас).
    4. Иначе (`kind == mediaJSON` и `Framing` — `JSONDocument` или `Auto`) -> `protocol.DemaskObserved`.
  - Уточнить doc-комментарий `Exchange.Restore` ([exchange.go](../../engine/exchange.go#L710-L716)): явно указать, что non-JSON/non-SSE media types (включая пустой `MediaType`) всегда идут в `PassUpstream`, а при JSON/SSE media type явный `RawSSE` (или `text/event-stream` под `Auto`) восстанавливается как полный поток.

*(Альтернативный вариант — если решено, что в `Restore` `RawSSE` требует строго `mediaSSE`, тогда оставить код строк 756–759 без изменений и переписать doc-комментарий на `// A buffered text/event-stream body under RawSSE or Auto framing is restored as a complete stream`, а также проверить `StartStream`. Рекомендуемый вариант выше обеспечивает единообразие `Restore` и `StartStream`.)*

**Фрагмент исправления ([exchange.go](../../engine/exchange.go#L710-L717), [L747-L761](../../engine/exchange.go#L747-L761)):**

```go
// Restore processes one buffered response after a successful Mask, exclusively
// of StartStream. Non-2xx responses and media types outside JSON/SSE (including
// empty MediaType) pass upstream unchanged without restoration. Recoverable
// parse/restore failure also returns PassUpstream with a diagnostic Fault.
// Invalid lifecycle/identity, cancellation and required-audit failures Abort
// without bytes. Invalid/missing status or framing refuses; the host must
// supply actual response metadata, never infer another body. For a JSON/SSE
// media type, explicit RawSSE framing (or text/event-stream under Auto) is
// restored as a complete stream. Responses of count_tokens, embed and store,
// redact and observe exchanges carry nothing to restore and are delivered
// unchanged.
```

```go
	kind := mediaOf(info.MediaType)
	switch {
	case info.StatusCode < 200 || info.StatusCode > 299:
		return pass(nil)
	case !x.restores():
		x.resp = response{done: true, delivered: true}
		return ResponseResult{Action: Deliver, Body: bytes.Clone(body)}
	case uint64(len(body)) > x.p.budget.MaxBodyBytes:
		return pass(fault(CodeBodyLimit, StageRestore))
	case kind == mediaOther:
		return pass(nil)
	case info.Framing == RawSSE || (kind == mediaSSE && info.Framing == Auto):
		return x.restoreStream(ctx, body)
	case kind != mediaJSON:
		return pass(nil)
	}
```

### Граничные случаи и совместимость

- **Пустой или `text/plain` `MediaType` с `Framing: RawSSE`:** `kind == mediaOther` -> `PassUpstream` без `Fault`, строго сохраняя контракт [contract.md](../engine/contract.md#L263-L264) и все существующие `TestConformance`.
- **`text/event-stream` с `Framing: JSONDocument`:** `kind == mediaSSE != mediaJSON` -> `PassUpstream` без `Fault` (как и прежде).
- **`application/json` с `Framing: RawSSE`:** восстанавливается через `restoreStream` (единообразно с `StartStream`); если тело на самом деле не валидный SSE, `restoreStream` откатывается в `PassUpstream` с `CodeRestoreFailed` и полной копией исходного тела.
- **Публичный API и `CGO_ENABLED=0`:** без изменений, нулевые новые зависимости.

### Критерии приёмки и тест-план

1. **Табличный unit-тест `TestRestoreFramingMediaTypeMatrix`** в `engine/exchange_test.go`: проверить все комбинации `(MediaType: "", "text/plain", "application/json", "text/event-stream") x (Framing: Auto, RawSSE, JSONDocument)` на JSON-теле и SSE-теле, сверив соответствие doc-комментарию, `StartStream` и `docs/engine/contract.md`.

---

<a id="low-eng-19"></a>
## 19. LOW-ENG-19: Мелкая гигиена движка (`Verify` SHA-256, `CodeWorkBudget` в `Evaluate`, trailing YAML в `DecodeException`, `ConsoleFile` doc/порядок, прямой `time.Now()`)

### Метаданные
- **Критичность:** Low
- **Приоритет:** P3
- **Компонент:** `engine`, `engine/internal/catalog`, `engine/internal/maskcore`
- **Локализация:**
  - **19.1:** [exchange.go](../../engine/exchange.go#L613) (`Exchange.Verify` — вычисление `sha256.Sum256(d.Body)` до проверок состояния/контекста/формата)
  - **19.2:** [evaluate.go](../../engine/evaluate.go#L530-L532) (`evaluation.examples` — захардкоженный `Code: CodeWorkBudget` при `!fe.Coverage.Complete`)
  - **19.3:** [exception.go](../../engine/internal/catalog/exception.go#L70-L76) (`catalog.DecodeException` — `yaml.Unmarshal` пропускает дополнительные YAML-документы после `---`)
  - **19.4:** [policy.go](../../engine/policy.go#L41-L42), [policy.go](../../engine/policy.go#L212-L225) (`Layer` doc-комментарий называет `"rules.yaml"` вместо `catalog.ConsoleFile` = `"console-rules.yaml"` и `Compile` не проверяет порядок консольного слоя)
  - **19.5:** [exchange.go](../../engine/exchange.go#L360), [L451-L454](../../engine/exchange.go#L451-L454), [L462](../../engine/exchange.go#L462), [L475-L477](../../engine/exchange.go#L475-L477), [L934](../../engine/exchange.go#L934), [L940](../../engine/exchange.go#L940), [mask_cache.go](../../engine/internal/maskcore/mask_cache.go#L149-L155) (прямые вызовы `time.Now()` / `time.Since()` вместо внедрённых часов `Clock` / `Cache.now`)

### Описание проблемы и первопричина

Находка объединяет 5 точечных дефектов качества и гигиены кода:

1. **19.1 — Преждевременный `sha256.Sum256(d.Body)` в `Exchange.Verify` ([exchange.go](../../engine/exchange.go#L613)):**
   Под мьютексом `x.mu.Lock()` на строке 613 сначала вычисляется SHA-256 от всего `d.Body`, и лишь затем на строках 614–625 проверяются `x.terminal`, `!x.masked || x.finished`, `ctx.Err()`, `d.Format != x.format`, `d.Operation != x.op`. На отменённом, завершённом или несовпадающем по формату обмене (или при передаче огромного `d.Body`) процессор впустую хеширует весь буфер, удерживая мьютекс `x.mu`.
2. **19.2 — Захардкоженный `CodeWorkBudget` в `evaluation.examples` ([evaluate.go](../../engine/evaluate.go#L530-L532)):**
   ```go
   if !fe.Coverage.Complete {
       return nil, nil, &Fault{Code: CodeWorkBudget, Stage: StageEvaluate, Reason: fe.Coverage.Reason}
   }
   ```
   В `evaluation.fields` ([evaluate.go](../../engine/evaluate.go#L397)) и `sampleField` ([evaluate.go](../../engine/evaluate.go#L450)) в `fe.Coverage.Reason` записывается `coreFault(StageEvaluate, err).Code`, которым может быть не только `CodeWorkBudget`, но и `CodeInvalidInput`, `CodeUnsupported`, `CodeUnavailable` и т. д. Жёсткая подстановка `Code: CodeWorkBudget` искажает классификацию ошибки (например, возвращает `Fault{Code: "work_budget_exceeded", Reason: "invalid_input"}`).
3. **19.3 — Молчаливое игнорирование дополнительных YAML-документов в `catalog.DecodeException` ([exception.go](../../engine/internal/catalog/exception.go#L70-L76)):**
   В отличие от [`DecodeStrictDocument`](../../engine/internal/catalog/decode.go#L35-L40), который читает `yaml.NewDecoder` и требует `errors.Is(decoder.Decode(&trailing), io.EOF)`, функция `DecodeException` использует `yaml.Unmarshal(data, &doc)`, который разбирает только первый YAML-документ и **молча отбрасывает** любые дополнительные документы после `---`.
4. **19.4 — Устаревшее имя консольного слоя в doc-комментарии `Layer` и отсутствие проверки его позиции ([policy.go](../../engine/policy.go#L41-L42), [L212-L225](../../engine/policy.go#L212-L225)):**
   Комментарий на `type Layer` гласит: `"rules.yaml" is the console layer and must come last`. Однако в коде константа [`catalog.ConsoleFile`](../../engine/internal/catalog/load.go#L18) (экспортированная как [`rules.ConsoleFile`](../../engine/rules/rules.go#L146)) равна **`"console-rules.yaml"`**! Кроме того, `Compile` передаёт все `spec.Layers` в `ruleset.Input.Layers` без проверки, что `"console-rules.yaml"` (если присутствует) указан не более одного раза и действительно стоит последним (и не передаёт его отдельно в `ruleset.Input.Console`).
5. **19.5 — Прямые вызовы `time.Now()` / `time.Since()` вместо внедрённых часов (`Clock`) ([exchange.go](../../engine/exchange.go#L360), [L451-L477](../../engine/exchange.go#L451-L477), [L934-L940](../../engine/exchange.go#L934-L940); [mask_cache.go](../../engine/internal/maskcore/mask_cache.go#L149-L155)):**
   Несмотря на то, что `Engine` принимает `Dependencies.Clock` (а `maskcore.Cache` хранит `c.now`), расчёт длительностей `Timing.Processing`, `Timing.Mask`, `Timing.Observe` в `exchange.go` и `CacheUse.Elapsed` в `mask_cache.go` вызывает глобальный `time.Now()` и `time.Since(...)`. Это нарушает детерминизм замеров при тестировании с подменённым `Clock` (и может давать расхождение с `Event.At`, который берётся из `x.e.deps.Clock()`).

### Влияние и сценарий воспроизведения

- **Влияние:**
  - *19.1:* бессмысленное хеширование больших буферов под мьютексом при заведомо ошибочных вызовах `Verify`.
  - *19.2:* некорректный `Fault.Code` в API портала при тестировании примеров правил.
  - *19.3:* администратор, вставивший в форму исключения два YAML-документа через `---`, не получает ошибки, а второе исключение тихо пропадает.
  - *19.4:* интегратор, следующий GoDoc `engine.Layer`, называет консольный слой `"rules.yaml"` — в результате `catalog.Apply` ([load.go](../../engine/internal/catalog/load.go#L164)) не включает консольную семантику (`expires`, сохранение `Orphans`), либо при помещении `"console-rules.yaml"` в середину списка правила перезаписываются не в документированном порядке.
  - *19.5:* недетерминированные значения `Timing` в unit/conformance-тестах с фиктивными часами.
- **Сценарии воспроизведения:**
  - *19.1:* `x.Verify(canceledCtx, Document{Body: make([]byte, 32<<20)})` -> вычисляет SHA-256 32 MiB перед возвратом `CodeCanceled`.
  - *19.2:* `EvaluateExamples` с кейсом, вызывающим `ErrorCodeInvalidOpaqueComponent` в детекторе -> `Fault{Code: CodeWorkBudget, Reason: CodeUnsupported}` вместо `CodeUnsupported`.
  - *19.3:* `rules.DecodeException([]byte("value: a\n---\nvalue: b\n"))` -> возвращает `Exception{Value: "a"}, nil` вместо ошибки.
  - *19.4:* передача `Layer{Name: "rules.yaml", YAML: ...}` с полем `expires` -> отклоняется как не-консольный слой.
  - *19.5:* `Dependencies{Clock: fakeClock}` с фиксированным или управляемым временем -> `Event.Timing.Mask` и `Event.Timing.Cache` отражают реальное системное время вместо `fakeClock`.

### Метод исправления

1. **19.1 (`Exchange.Verify`, [exchange.go](../../engine/exchange.go#L607-L629)):**
   Перенести `digest := sha256.Sum256(d.Body)` **после** проверок `x.terminal`, `!x.masked || x.finished`, `ctx.Err()`, `d.Format`, `d.Operation` (непосредственно перед `subtle.ConstantTimeCompare`).
2. **19.2 (`evaluation.examples`, [evaluate.go](../../engine/evaluate.go#L530-L532)):**
   Использовать `code := cmp.Or(fe.Coverage.Reason, CodeWorkBudget)` в `Fault{Code: code, Stage: StageEvaluate}` (а если `code == CodeWorkBudget`, можно дополнительно пробросить конкретное имя счётчика, сохранив совместимость `Fault.Code`).
3. **19.3 (`catalog.DecodeException`, [exception.go](../../engine/internal/catalog/exception.go#L70-L76)):**
   Перевести разбор на `yaml.NewDecoder(bytes.NewReader(data))` с проверкой `errors.Is(decoder.Decode(&trailing), io.EOF)` — точь-в-точь как в `DecodeStrictDocument` ([decode.go](../../engine/internal/catalog/decode.go#L36-L40)).
4. **19.4 (`Layer` doc и `Compile`, [policy.go](../../engine/policy.go#L40-L46), [L212-L225](../../engine/policy.go#L212-L225)):**
   - Обновить doc-комментарий на `type Layer`: заменить `"rules.yaml"` на `"console-rules.yaml"` (`rules.ConsoleFile`).
   - В `Compile` проверять в цикле по `spec.Layers`: если `l.Name == catalog.ConsoleFile && i != len(spec.Layers)-1`, возвращать `CodeInvalidPolicy` с диагностикой `{Code: "invalid_layer", Field: "layers[" + strconv.Itoa(i) + "].name", Message: "console layer must come last"}`. (Также запрещать дублирующиеся слои с именем `catalog.ConsoleFile` — это автоматически покрывается проверкой `i != len(spec.Layers)-1`!)
5. **19.5 (Инъекция часов в `exchange.go` и `mask_cache.go`):**
   - Добавить хелпер `since(clock func() time.Time, start time.Time) time.Duration`, вычисляющий `d := clock().Sub(start); if d < 0 { d = 0 }; return d` (гарантируя контракт `Timing`: «Durations are nonnegative», [events.go](../../engine/events.go#L102-L103), даже если пользовательские часы немонотонны!).
   - Заменить все 8 вызовов `time.Now()`/`time.Since()` в `exchange.go` на `x.e.deps.Clock()` и `since(x.e.deps.Clock, ...)`.
   - В [`maskcore/mask_cache.go`](../../engine/internal/maskcore/mask_cache.go#L147-L157) заменить `time.Now()`/`time.Since(start)` на `t.Cache.now()` и `max(t.Cache.now().Sub(start), 0)`.
   - *(Примечание: `engine/internal/detect/engine.go:227,236` измеряет CPU-время правил для `Policy.Costs()` внутри `Policy`, до привязки к `Engine` и `Dependencies.Clock`, поэтому остаётся на `time.Now()` — вне области данного пункта.)*

**Фрагменты исправлений:**

*19.1 ([exchange.go](../../engine/exchange.go#L607-L630)):*
```go
func (x *Exchange) Verify(ctx context.Context, d Document) VerificationResult {
	if !x.usable() {
		return VerificationResult{Fault: fault(CodeUnavailable, StageVerify)}
	}
	x.mu.Lock()
	defer x.mu.Unlock()
	switch {
	case x.terminal != nil:
		return VerificationResult{Fault: x.terminal}
	case !x.masked || x.finished:
		return VerificationResult{Fault: fault(CodeInvalidState, StageVerify)}
	case ctx.Err() != nil:
		return VerificationResult{Fault: contextFault(StageVerify, ctx.Err())}
	case d.Format != x.format:
		return VerificationResult{Fault: fault(CodeFormatMismatch, StageVerify)}
	case d.Operation != x.op:
		return VerificationResult{Fault: fault(CodeOperationMismatch, StageVerify)}
	}
	digest := sha256.Sum256(d.Body)
	if subtle.ConstantTimeCompare(digest[:], x.digest[:]) != 1 {
		return VerificationResult{Fault: fault(CodeDigestMismatch, StageVerify)}
	}
	return VerificationResult{Verified: true}
}
```

*19.2 ([evaluate.go](../../engine/evaluate.go#L529-L534)):*
```go
		for _, fe := range fields {
			if !fe.Coverage.Complete {
				code := cmp.Or(fe.Coverage.Reason, CodeWorkBudget)
				return nil, nil, &Fault{Code: code, Stage: StageEvaluate}
			}
```

*19.3 ([exception.go](../../engine/internal/catalog/exception.go#L69-L79)):*
```go
// DecodeException reads one console entry with the same schema as a project layer.
func DecodeException(data []byte) (Exception, error) {
	decoder := yaml.NewDecoder(bytes.NewReader(data))
	var doc, trailing yaml.Node
	if err := decoder.Decode(&doc); err != nil || len(doc.Content) != 1 || !errors.Is(decoder.Decode(&trailing), io.EOF) {
		return Exception{}, &ConfigError{Kind: ConfigErrorInvalidYAML, Field: "exceptions[0]"}
	}
	return decodeException(doc.Content[0], 0)
}
```

*19.4 ([policy.go](../../engine/policy.go#L40-L46), [L212-L220](../../engine/policy.go#L212-L220)):*
```go
// Layer supplies an ordered YAML overlay; later layers override earlier layers.
// Name is the logical file name diagnostics report; "console-rules.yaml"
// (rules.ConsoleFile) is the console layer and must come last.
type Layer struct {
	Name string
	YAML []byte
}
```

```go
	for i, l := range spec.Layers {
		if l.Name == "" {
			return nil, &Fault{Code: CodeInvalidPolicy, Stage: StageCompile, Diagnostics: []Diagnostic{{
				Code: "invalid_layer", Field: "layers[" + strconv.Itoa(i) + "].name", Message: "every layer needs a name"}}}
		}
		if l.Name == catalog.ConsoleFile && i != len(spec.Layers)-1 {
			return nil, &Fault{Code: CodeInvalidPolicy, Stage: StageCompile, Diagnostics: []Diagnostic{{
				Code: "invalid_layer", Field: "layers[" + strconv.Itoa(i) + "].name", Message: "console layer must be the last layer"}}}
		}
		files[i] = catalog.LayerFile{Name: l.Name, Data: append([]byte(nil), l.YAML...)}
	}
```

*19.5 ([exchange.go](../../engine/exchange.go#L359-L361), [events.go](../../engine/events.go#L323), [mask_cache.go](../../engine/internal/maskcore/mask_cache.go#L147-L157)):*
```go
func elapsed(clock func() time.Time, start time.Time) time.Duration {
	if d := clock().Sub(start); d > 0 {
		return d
	}
	return 0
}
```

```go
// engine/internal/maskcore/mask_cache.go
func (t *Turn) cached(id [32]byte) any {
	b := t.batch()
	start := t.Cache.now()
	v := t.lookup(b, id)
	b.use.Lookups++
	if v != nil {
		b.use.Hits++
	}
	if d := t.Cache.now().Sub(start); d > 0 {
		b.use.Elapsed += d
	}
	return v
}
```

### Граничные случаи и совместимость

- **19.1 (`Verify`):** `subtle.ConstantTimeCompare` для самих 32-байтных дайджестов полностью сохранён; отбрасываются до хеширования только явно невалидные вызовы по метаданным (`terminal`, `masked`, `finished`, `ctx`, `Format`, `Operation`).
- **19.3 (`DecodeException`):** пустой YAML или YAML только с комментариями по-прежнему отклоняется (`io.EOF` на первом `Decode` или `len(doc.Content) != 1`); один валидный документ с завершающим `...` или пустыми строками продолжает приниматься (`decoder.Decode(&trailing)` возвращает `io.EOF`).
- **19.4 (`Compile`):** слои без `console-rules.yaml` и слои с `console-rules.yaml` на последней позиции ведут себя идентично прежнему.
- **19.5 (`Clock`):** защита `d > 0` гарантирует неотрицательность `Timing.*` даже при откате системных/тестовых часов назад (wall-clock step без monotonic reading).
- **Публичный API и `CGO_ENABLED=0`:** без ломающих изменений контракта, `TestPublicSurface` без изменений, нулевые новые зависимости.

### Критерии приёмки и тест-план

1. **19.1:** `TestVerifySkipsHashOnInvalidStateOrCanceled` — проверка, что `Verify` с отменённым контекстом / несовпадающим форматом / незамаскированным обменом не тратит время на хеширование большого буфера (проверяется через бенчмарк/тайминг или отсутствие задержки).
2. **19.2:** `TestEvaluateExamplesPreservesNonBudgetFaultCode` — кейс с небюджетной ошибкой детектора (`CodeUnsupported` / `CodeInvalidInput`) возвращает соответствующий `Fault.Code`, а не `CodeWorkBudget`; кейс с исчерпанием бюджета по-прежнему возвращает `CodeWorkBudget`.
3. **19.3:** `TestDecodeExceptionRejectsTrailingDocument` в `engine/internal/catalog/exception_test.go` — `value: foo\n---\nvalue: bar` возвращает `ConfigErrorInvalidYAML`; одиночный документ с `...` проходит.
4. **19.4:** `TestCompileRejectsNonLastConsoleLayer` в `engine/policy_test.go` — `[console-rules.yaml, project.yaml]` и `[console-rules.yaml, console-rules.yaml]` отклоняются с `CodeInvalidPolicy`; `[project.yaml, console-rules.yaml]` проходит.
5. **19.5:** `TestTimingUsesInjectedClock` в `engine/exchange_test.go` — с пошаговыми часами (`+10ms` на каждый вызов `Clock()`) `Event.Timing.Mask`, `Timing.Observe`, `Timing.Cache`, `Timing.Processing` принимают точные детерминированные значения; при шаге часов назад возвращается `0` (не отрицательное значение).

---

## Итоговый чек-лист верификации модуля `engine/` после внедрения всех 19 исправлений

После реализации всех пунктов в порядке приоритетов (**P1 -> P2 -> P3**) необходимо выполнить полный цикл проверок:

```bash
cd engine
gofmt -l .
go vet ./...
CGO_ENABLED=0 go test -count=1 ./...
go test -race -count=1 ./...
go test -fuzz=FuzzStreamCuts -fuzztime=30s .
cd ..
./scripts/check-engine-module.sh
```

Критерии завершения аудита:
- Все 19 ID (`BUG-ENG-01` .. `LOW-ENG-19`) закрыты с соответствующими регрессионными тестами.
- `TestConformance`, `TestContractDefaultBudget`, `TestRegistryCoversEveryFormat`, `TestPublicSurface` проходят без ошибок.
- `scripts/check-engine-module.sh` подтверждает `CGO_ENABLED=0`, отсутствие новых внешних зависимостей и закрытость `engine/internal/...`.
