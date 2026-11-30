# 09b. Патчи CPA: рекурсия маршрутизаторов, `route_operation`, конец потока

Поток S4, продолжение [09](09-stage0.md). Дата: 2026-11-30.

Стенд и ветка перенесены на постоянный диск (`/home/user/llmguard-research/`). Кеш Go и временный каталог тоже там: `GOCACHE=/home/user/llmguard-research/gocache-s4`, `GOTMPDIR=/home/user/llmguard-research/gotmp-s4` (`env-s4.sh`). Скрипты стенда переведены с `/tmp` на новые пути.

## TL;DR

1. **Ветка** `llmguard/required-and-selected-executor` в `/home/user/llmguard-research/cpa-patches`. Шесть коммитов поверх `dbe641f` (CPA v8.1.8), автор Andreeyka. Весь патч: 24 файла, +1424/−143 строки, из них тестов около 600. Push, форков и PR нет.
2. **(г) Защита от рекурсии** (`aee33481` + `a7e56f67`). Во вложенном `host.model.execute*` копится цепочка вызывающих плагинов. Роутеры из цепочки пропускаются, маршрут обратно в исполнитель из цепочки игнорируется, глубже 4 уровней — ошибка 508.

   На стенде стоковый CPA гонял запрос между двумя плагинами «роутер + исполнитель» 8 секунд (1637 вызовов исполнителей) до таймаута. Патченный ответил за 9 мс, 4/4 запроса замаскированы. Сценарий G1a (чужой роутер → наш исполнитель): было 502, стало 200 и маскирование.
3. **`route_operation`** (`0616b9e8`). `execute`, `stream` или `count` видны в `model.route` и в request-хуках. Gemini countTokens на патченном CPA — 200, `{"totalTokens":15…}`, тело замаскировано before-хуком, к апстриму 0 запросов. На стоковом — 501.
4. **(в) Конец потока и N выходов** (`0912d69e`).
   - `Bodies [][]byte` в ответе потокового хука: один вход даёт N выходов.
   - `EndOfStream`: отдельный вызов после последнего чанка, только для плагинов с `response_stream_interceptor_end`.

   На запасном пути интерсепторов хвост при обрыве теперь доходит: `FRAG tail cut [dlp:secr` вместо `FRAG tail cu` на стоковом. Склейка кадров `"\n\ndata: "` больше не нужна: патченный хост берёт `Bodies`, старый — прежний `Body`.
5. **Совместимость.** Все новые поля и возможности опциональны. Плагин стенда собран на **патченном** SDK и корректно работает на **стоковом** CPA: случаи A4', A6, A7 и B3 перепроверены. Старые плагины без новых capability получают прежнее поведение. Существующие тесты CPA зелёные: две регрессии семантики `DropChunk` и header-init найдены тестами и исправлены до коммита.
6. **Решения §5 отчёта 09 учтены.** Сбой ответного хука обязательного плагина пропускается с маркерами (код (а) не менялся). Автоматический строгий режим — задача S7, хост для него даёт `selected_executor` и `route_operation`.

## Ветка и экспорт

```
a7e56f67 fix(plugins): never route a nested execution back into a caller executor
0912d69e feat(plugins): end-of-stream call and N outputs for stream interceptors
0616b9e8 feat(plugins): tell routers and request hooks the operation
aee33481 feat(plugins): skip the whole caller chain in nested model execution
e47e1c0a feat(plugins): attest the selected executor to request hooks      (09)
fdc4eaba feat(plugins): fail closed on required plugins                    (09)
dbe641f2 (v8.1.8)
```

Экспорт обновлён в `/home/user/llmguard-research/cpa-patches-export/`: `0001…0006-*.patch` (`git format-patch dbe641f..HEAD`) и `llmguard-cpa-patches.bundle` (`git bundle verify` — ок). Патченный бинарь: `scratch-dev/bin/cliproxy-patched`.

Тесты на вершине ветки:

```
$ . env-s4.sh; go test ./internal/pluginhost/ ./sdk/api/handlers/... ./internal/api/ ./internal/config/ ./sdk/pluginapi/
ok  internal/pluginhost 22.3s   ok  sdk/api/handlers 0.82s   ok  …/claude   ok  …/gemini   ok  …/openai 13.7s
ok  internal/api 5.8s           ok  internal/config 11.1s   ok  sdk/pluginapi
$ go build ./...                  # ок
$ go vet ./...                    # только internal/pluginhost/host_test.go:1684 — есть и в исходном dbe641f
$ gofmt -l sdk internal           # пусто
```

Сквозные проверки:
- `scripts/patch-cde-e2e.sh` → `patch-cde-e2e.txt` — новые патчи, сток против патча;
- `scripts/patch-a-e2e.sh` и `patch-ab-e2e.sh` → `patch-ab-rerun.txt` — регрессия (а) и (б) на новом бинаре.

## 1. (г) Защита от рекурсии маршрутизаторов — `aee33481`, `a7e56f67`

**Что делает.**
1. `ExecuteModel` и `ExecuteModelStream` (вход вложенного вызова из плагина) продлевают цепочку вызывающих плагинов и счётчик глубины в контексте (`enterNestedModelExecution`). Цепочка передаётся через контекст колбэка: внешний вызов исполнителя → `host.model.execute*` → `resolveCallbackContext`.
2. Маршрутизация пропускает роутеры **всех** плагинов цепочки (`RouteModelExceptAll`, `HasModelRoutersExceptAll`), а не только прямого вызывающего.
3. Маршрут, нацеленный на исполнитель из цепочки, игнорируется: запрос уходит к следующему роутеру или к обычному провайдеру. Этот пункт добавлен вторым коммитом после сквозной проверки G1a — первый коммит его не закрывал.
4. Глубина больше `MaxNestedModelExecutionDepth = 4` — ответ `508 Loop Detected` с цепочкой в сообщении.

**Размер.**
- Код: +147/−17.
  - Новый файл: `sdk/api/handlers/handlers_nested.go`.
  - Изменены:
    - `internal/pluginhost/model_router.go`;
    - `sdk/api/handlers/{handlers_routing,model_execution}.go`;
    - `internal/api/interceptor_host.go` — делегирование.
- Тесты: +115. Новый `handlers_nested_test.go`, дополнены `required_test.go` и `handlers_model_router_test.go`.

**Тесты:**
- накопление цепочки без дублей и с глубиной;
- 508 на пятом уровне;
- `applyModelRouter` передаёт всю цепочку;
- хост пропускает оба роутера цепочки;
- маршрут обратно в исполнитель вызывающего игнорируется.

**Сквозная проверка:**

| Сценарий | Сток | Патч |
|---|---|---|
| G2: два плагина «роутер + исполнитель» (observer priority 200 → `executor:observer`, сквозной) | `[http=000 t=8.0s]`, `executor_calls=1637`, апстрим 0 | `[http=200 t=0.009s]`, матрица 4/4 masked, апстрим 5, утечек 0 |
| G1a: чужой роутер priority 200 → `executor:llm-guard` | 4/4 **502** | 4/4 **200**, masked |

**Совместимость.**
- Для плагинов изменение прозрачно: вложенные вызовы маршрутизируются с большим набором пропусков.
- Поведение меняется только в цепочках из двух и более плагинов-исполнителей. Раньше там был бесконечный цикл или 502, теперь запрос доходит до провайдера.
- Встроенные хосты без новых интерфейсов (`chainModelRouterHost`) продолжают пропускать только прямого вызывающего.
- Сигнатуры внутренних функций `routeModel` и `modelRoutersEnabled` теперь принимают `[]string`.

**Риск при обновлении CPA.** Средний. Затронут горячий `handlers_routing.go`. Upstream может сам переделать `SkipRouterPluginID` (он помечен как «non-recursive for their caller»). Тогда наш патч надо будет снять и проверить G2 и G1a на их реализации. Тест-контракт: сквозной сценарий G2 в CI стенда.

## 2. `route_operation` — `0616b9e8`

**Что делает.** Ключ metadata `route_operation` со значениями `execute`, `stream`, `count`.
- Ставится в `ModelRouteRequest.Metadata` (`applyModelRouter`).
- Ставится вместе со штампом маршрута перед request-хуками (`stampExecutionRoute`).
- Значение `count` — в обеих точках подсчёта: `executeCountWithAuthManager`, `countWithPluginExecutor`.
- Константы экспортированы в `sdk/pluginapi`.

Причина: у Gemini один шаблон пути `/v1beta/models/*action` для `generateContent` и `countTokens`, и `request_path` их не различает.

**Размер.**
- Код: +33/−7 в `sdk/pluginapi/types.go` и `sdk/api/handlers/{handlers_route_metadata,handlers_routing,handlers_execution,handlers_stream,model_execution}.go`.
- Тесты: +27 в `handlers_route_metadata_test.go`. Роутер видит `execute`, `count` и `stream` на трёх точках входа, штамп пишет операцию.

**Сквозная проверка.** Роутер плагина отказывается (`Handled:false`) при `route_operation == "count"`:

```
[cliproxy]          gemini countTokens -> {"error":{"message":"count_tokens is not routed to the llm-guard executor",…}} [http=501]
[cliproxy-patched]  gemini countTokens -> {"totalTokens":15,"promptTokensDetails":[{"modality":"TEXT","tokenCount":15}]} [http=200]
                    claude count_tokens -> {"input_tokens":15} [http=200] (оба)
                    model.route path=/v1beta/models/*action; masked_before=2; upstream=0 leaks=0
```

**Совместимость.** Один новый ключ metadata, плагины без интереса к нему ничего не замечают. Ключ перезаписывается хостом, клиент его не подделает (как и ключи (б)).

**Риск при обновлении CPA.** Низкий. Если upstream добавит новую точку входа подсчёта, без явного `routeOperation = count` она получит `execute`. Плагин тогда отправит подсчёт в свой исполнитель и получит 501 — безопасная сторона.

## 3. (в) Конец потока и N выходов для интерсепторного пути — `0912d69e`

**Что делает.**
1. **`StreamChunkInterceptResponse.Bodies [][]byte`.** Если поле непусто, чанк заменяется этими payload-ами по порядку, и каждый уходит клиенту отдельным чанком. Цепочка интерсепторов работает над списком «кусков»: следующий плагин обрабатывает каждый кусок. `DropChunk` убирает кусок.
2. **`StreamChunkInterceptRequest.EndOfStream`** и capability **`response_stream_interceptor_end`** (`Capabilities.StreamChunkInterceptorEnd`).
   - После последнего чанка — и при чистом конце, и перед выдачей ошибки апстрима — хост делает ещё один вызов с пустым телом, но только плагинам с этой capability.
   - Ответ (`Body` или `Bodies`) уходит клиенту до закрытия потока.
   - Хвост вышестоящего плагина проходит через нижестоящие как обычные чанки.
   - Сбой до первого доставленного чанка остаётся сбоем bootstrap и вызова конца не получает: попытку могут повторить на другом credential, и выдавать удержанное из неудачной попытки нельзя.
3. **Две точки в `handlers_stream.go`** переведены на списки payload-ов: поток провайдера (включая bootstrap) и поток плагина-исполнителя. Валидатор SSE openai-response применяется к каждому куску.

**Размер.**
- Код: +319/−112.
  - Основное: `internal/pluginhost/adapters_interceptors.go` — цепочка над кусками и `HasStreamEndInterceptors`; `sdk/api/handlers/handlers_stream.go` — оба цикла.
  - Плюс `handlers_interceptors.go`, `sdk/pluginapi/types.go`, `internal/pluginhost/{rpc_schema,rpc_client}.go`, `internal/api/interceptor_host.go`.
- Тесты: +180. Новые `internal/pluginhost/stream_end_test.go` и `sdk/api/handlers/handlers_stream_end_test.go`.

**Тесты:**
- хост: `Bodies` веером через цепочку; хвост конца проходит через следующий плагин; плагин без capability конец не видит; без получателей вызов пуст;
- обработчик: `split → s1, s2`, `hold` удерживается, `end@3` выдаёт `held, tail`; конец перед ошибкой апстрима (`plain, held, tail, ошибка`); при сбое bootstrap вызова конца нет.

Существующие тесты поймали два отличия первой версии от прежней семантики. Обе исправлены до коммита:
- `TestStreamInterceptorsDropChunkStopsChain` — отброшенный чанк сообщает своё последнее тело;
- `TestStreamChunkRequestBodyPolicyBySchemaVersion` — header-init с пустым телом должен дойти до всех плагинов.

**Сквозная проверка.** Запасной путь (`Handled:false`), поток openai и claude, апстрим режет поток и обрывает без финального события. Плагин объявил capability конца, в `EndOfStream` вызывает `Stream.Finish()` и отдаёт кадры через `Bodies`:

| | Сток | Патч |
|---|---|---|
| `FRAG tail cut [dlp:secr`, openai | `got=[FRAG tail cu]` | `got=[FRAG tail cut [dlp:secr]` |
| то же, claude | `got=[FRAG tail cu]` | `got=[FRAG tail cut [dlp:secr]` |
| `FRAG mid <секрет> tail` (openai, claude) | полностью | полностью |
| матрица 4 случаев в запасном режиме | 4/4 masked, восстановлено | 4/4 masked, восстановлено |
| вызовов `EndOfStream` | 0 (хост не умеет) | 6 |

Утечек 0 в обоих. Ответ плагина одновременно содержит `Body` со склейкой (для старого хоста) и `Bodies` (для нового): на стоковом CPA поведение прежнее, на патченном склейка не используется.

**Совместимость.**
- `Bodies` и `EndOfStream` сериализуются с `omitempty`. Старые плагины их не шлют и не получают: вызов конца только по capability.
- Старый хост поля игнорирует, поэтому плагину стоит отдавать и `Body`.
- Схема RPC не повышалась: новые поля аддитивны. Если upstream примет это, стоит ввести schema 12 и отказ хосту ниже неё.
- Порядок вызовов для одного входного чанка в цепочке без `Bodies` прежний.

**Риск при обновлении CPA.** **Высокий**, самый крупный патч. Переписаны оба цикла доставки в `handlers_stream.go` — горячий файл с логикой bootstrap и failover. При rebase возможны конфликты и тонкие изменения семантики. Защита — новые и существующие тесты обработчиков, а также сквозной tail-cut на стенде. На пути потока плагина-исполнителя есть вызов конца, но модульного теста на него нет: он покрыт только чтением кода, а сквозной тест шёл через путь провайдера.

## 4. Регрессия патчей (а) и (б) на итоговом бинаре

Повтор `patch-a-e2e.sh` и `patch-ab-e2e.sh`. Плагин собран на патченном SDK. Результаты совпадают с [09](09-stage0.md) §2:

| Случай | Результат |
|---|---|
| A1 обязательный плагин исправен | 4/4 200, утечек 0 |
| A2, A3, A4, A5, A8 недоступен или упал | 4/4 503, апстрим 0 |
| A2', A7 стоковое поведение (эталон утечки) | 4 LEAK |
| A4', A6, B3 стоковый CPA | 500 / 200 / 403 соответственно, утечек 0 |
| B1 строгий режим, 8 форматов | 8/8 200, masked |
| B2 строгий режим, `Handled:false` | 4/4 403 |
| B4 `execution_attempt` | 1, 2 |

## 5. Сводка рисков при обновлении CPA

| Патч | Код (+/−) | Горячие файлы | Риск | Что проверять после rebase |
|---|---|---|---|---|
| (а) required | +263/−13 | `handlers_execution.go`, `handlers_stream.go`, `adapters_interceptors.go` | средний | новые точки входа без `requiredPluginsError`; A2/A3/A4 |
| (б) selected executor | +72/−0 | те же | низкий | штамп перед каждым `applyRequestInterceptorsBeforeAuth`; B1/B2 |
| (г) рекурсия | +147/−17 | `handlers_routing.go`, `model_router.go` | средний | G2, G1a |
| `route_operation` | +33/−7 | `handlers_execution.go` | низкий | Gemini countTokens |
| (в) конец потока / N | +319/−112 | `handlers_stream.go` (оба цикла) | высокий | tail-cut в запасном режиме, тесты обработчиков потока |

Итого около 840 строк кода и около 600 строк тестов. Для сопровождения стоит держать сквозные скрипты стенда (`patch-*-e2e.sh`) как приёмку каждого rebase на новый тег CPA.

## 6. Что не сделано и вопросы

- Модульного теста вызова конца на пути потока плагина-исполнителя нет. Нужен, если плагин-исполнитель с потоковыми интерсепторами других плагинов станет поддерживаемым сценарием.
- `MaxNestedModelExecutionDepth = 4` — константа, не настройка. Нужна ли настройка в конфиге?
- Если владелец решит предлагать патчи upstream, (в) стоит оформить со schema 12. (г) и `route_operation` — самые независимые и простые для upstream.
