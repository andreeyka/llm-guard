# Сверка S3 с engine e27c341

> Архив S3. Все пункты «оставшегося списка» закрыты в S9/S8 (FieldSample,
> Fingerprinter, Timing, TotalBytes, AttemptID/BindAttempt, Diagnostic).
> Текущая граница — [контракт движка](../../../engine/contract.md) и
> [контракт консоли](../../../console/contract.md).


Проверены engine/*.go и docs/engine/contract.md рабочей копии
`s2-engine-contract`, HEAD `e27c341` (интегрировано координатором в `f383502`).
Это уточняет ранние эскизы [06](../06-architect-design-v2.md)
и [08](../08-review-engine.md), а не предполагает
наличие ещё не реализованных методов. S3 не импортирует внутренние пакеты.

## Доступное соответствие

| console | engine e27c341 | Преобразование S8 |
|---|---|---|
| DraftRequest.Document, Endpoint | EvaluateDraft.Cases.Document/EndpointID | Полный decoded документ и его format/operation; walker только в engine |
| ExamplesRequest.Examples[].Document/Endpoint | EvaluateExamples.Cases | Expected → WantMatch; текстовые примеры отдельно, см. пробел ниже |
| JournalReader.HitSnippet | EvaluateExamples.Hit | Document/EndpointID/Path, Decoded span, RuleID, historical RuleYAML, ContextBytes |
| BacktestRequest.IncludeObserve | EvaluateReplay.IncludeObserve | Текущая и candidate policy закреплены; observer обеих сторон по флагу |
| Validate, Validation, RegistrySchema | EvaluateEditor | Whole RuleYAML, IncludeRegistries, ExpandedPattern, CaptureNames |
| RegistryEntry | engine.RegistryEntry | Name/Description/Pattern/Examples, без парсинга строк UI |
| RegistrySchema | EditorResult | Templates/Macros/Checks/Boundaries/Layouts/Structures/Categories/Actions/Specificities/Flags/Keywords/EntityTypes |
| Coverage | Event.Coverage | Complete/Reason, FieldsVisited/Protected/Skipped, ObserveSkipped как count, WorkCounters всех восьми счётчиков |
| Hit.Input/Output/Decoded | Finding.Source/Output/Decoded | Nullable spans; nil означает отсутствие, не (0,0) |
| Hit.SourceFlowID/SourceRevision | Finding.SourceExchangeID/SourceRevision | ID связывает историю находки, не внутренние mappings |
| FlowDetail.Shadowed | Event.Shadowed | Rule/By → Rule/CoveredBy, Count; Spans optional и отсутствуют, если engine их не дал |
| ShadowedTruncated, HitsTruncated | Event.ShadowedTruncated, Capture.FindingsTruncated | Обрезка detail отдельно от полных RequestFindings/ObservedFindings |
| Capture.ConfirmedThrough | Event.ConfirmedThrough/ConfirmationKnown | Только при Known; координаты engine output, после translation без mapping — nil |
| FlowSummary.ID/RequestID | Correlation.ExchangeID/HostRequestID | Не подменять attempt логическим request ID |
| Четыре Capture.kind | Capture.OriginalRequest/ProtectedRequest/ReceivedResponse/ClientResponse | ProtectedRequest → sent_request, stage engine_output, не provider_wire |

Draft Alone/Current/Candidate строится отдельными isolated evaluation над
закреплёнными policies; Compile не повторяется для каждого flow. Accepted=false
или Fault не интерпретируются как пустой успешный результат. PrivateCopy сканирует
все members, в отличие от production walker; не повышает production Coverage.
Examples.Hit уже закрывает historical snippet: это больше не пробел S2.

Исходники immutable revision/source сохраняет control при atomic publish.
Их нет в Event и не нужно добавлять туда на каждый запрос. Catalog строит
control из тех же YAML layers, которые прошли Compile; Endpoints/Formats/RulesFile
дополняются control, а не выдумываются из EditorResult. При этом effective
интроспекция Policy нужна для проверки совпадения с реально compiled catalog.

## Точный оставшийся список для архитектора

| Требование → | Зачем консоли → | Где в console/ | Что отсутствует в e27c341 |
|---|---|---|---|
| FieldSample свободного текста с EndpointID/Path/Key и selector-only legacy режимом | sample редактора и положительные/отрицательные текстовые примеры без подмены scope | rules.go: DraftRequest.Sample/Endpoint/Path/Key, Example.Text/Endpoint/Path/Key | Draft/Examples принимают только Document; нужен отдельный field input, не синтетический JSON |
| Keyed fingerprint до удаления Original | distinct values, verdicts при store_originals=false | journal.go: Hit.Fingerprint; observability.go: ValueCount, Verdict | Finding без fingerprint; CaptureMetadata/Redacted удаляет Original; нужен host-owned Fingerprinter callback либо иной explicit pre-redaction hook |
| Processing/mask/observe/cache timings и признак cache hit | latency и стоимость правил без догадок о внутренних фазах | journal.go: Timing; RequestSizeStats | Event не содержит timings; внешнее измерение даёт только total, не split |
| Полные bytes по capture stage до truncation | корректная статистика размера и объяснение усечения | journal.go: Capture.TotalBytes, FlowSummary.RequestBodyBytes | CapturedBody содержит только Body/Available/Truncated; host знает input bytes, но не все intermediate stage totals |
| Attempt correlation | разделить retries одного host request | journal.go: FlowSummary.AttemptID | Correlation имеет ExchangeID/HostRequestID/TraceID; host может обогатить store, но нет явного поля для сквозного event correspondence |
| Интроспекция effective Policy rules | доказать, что UI action/scope/tags/source соответствует compiled revision | rules.go: RulesService.Catalog/Source, Catalog, Rule, RuleSource | Только Policy.Revision; control может хранить YAML, но нужен public compiled view либо совместно зафиксированная ответственность control без повторной семантики в UI |
| Typed diagnostics Code/Field/Rule/File/Detail/Message | подсветка редактора, ошибки pack/promote без разбора человеческих строк | contract.go: Problem; rules.go: Validation.Problems | EditorResult.Diagnostics []string, Fault Code/Stage/Reason; временно только общий message без выдуманных field/rule |

EventID не требует расширения engine: внутренний writer присваивает ID записи.
Тайминги/размеры пока nil, fingerprint отсутствует (аналитика должна показывать
недоступность, не нулевое число уникальных). Не включать CaptureOriginals ради
восстановления fingerprint при запрете оригиналов. Source берётся из pinned
control snapshot. Не выводить AttemptID из TraceID или порядкового номера event.

Legacy sample без endpoint/path/key означает прежний selector-only DetectSample:
контекстные scope-фильтры не моделируют HTTP-запрос. Явно заданный контекст должен
сохраняться буквально. Пока engine не поддерживает это различие, текстовый
sample/examples возвращают unavailable; document-based операции работают через
существующий API. Нельзя незаметно оборачивать текст в Chat JSON. Document и
непустой Sample/Text одновременно — invalid. Endpoint обязателен для Document.

Эти пробелы передаются S2/S9 через координатора; S3 не правит соседнюю ветку.
