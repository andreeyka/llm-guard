# 07. Рецензия разработчика на архитектуру v2 (06)

Роль: разработчик спайка. Дата: 2026-11-30. Стенд — тот же, что в 03 (CPA v8.1.8/dbe641f, копия в `/tmp/llmguard-research/scratch-dev/`). Код: `plugin/exec.go`, `plugin/plugin.go`, режим `SPIKE_EXEC=1 SPIKE_CONS=1`. Скрипты: `scripts/review-scen.sh`, `scripts/review-bench.sh`. Выводы: `review-scen.txt`, `bench-review-cons.txt`.

## TL;DR

1. **Архитектор прав по §2.2** (высокая). У `model.route` нет request_id, а `intercept_before` идёт раньше executor. Поэтому проверка «есть ли executor-сессия» в before невозможна.
2. **Консервативная схема работает** (высокая). Общий ключ — `Metadata["request_id"]`: он есть в before и в executor и совпадает с `RequestID`. 4/4 случаев и tail-cut прошли, повторного Mask нет.
3. **Страховка закрывает обход роутера** (высокая). `Handled:false` и чужой роутер выше по priority (запрос к provider) уходят к апстриму **замаскированными** и восстанавливаются fallback-хуками. Хвост в fallback-потоке по-прежнему теряется (F2).
4. **Digest ловит чужую правку тела** (высокая). Правка чужим `intercept_after` доходит до executor (156→157 B в `Payload` и `OriginalRequest`), digest не совпадает → 500, апстрим получил 0 запросов.
5. **Надбавка консервативной схемы:** +9 мс на 100 KB и +85 мс на 1.6 MB к E5 «только executor» (66 / 764 мс против 57 / 679 мс).
6. **WBS:** в целом согласен. Мой диапазон MVP+L — **47–83** (у v2 48–82): W1 и W5 чуть ниже, W4 и W8 чуть выше.

## 1. Проверка на стенде

### 1а. Порядок вызовов и идентификаторы

Лог (`run/hooks.log`, режим A):

```
-> model.route src=openai … path=/v1/chat/completions
   route ids: md.request_id=<nil> md.caller_scope=e12b2149b832 keys=[caller_scope request_path requested_model]
-> intercept_before id=591eb823-…
   before ids: RequestID=591eb823-… md.request_id=591eb823-… CallerScope=e12b2149b832
   masked in 457µs found=3 out=156B
-> intercept_after id=591eb823-… body=156B
-> executor.execute … orig=156B payload=156B cb="4"
   exec ids: md.request_id=591eb823-… cb=4 payload=156B orig=156B
   conservative: reused Exchange (match=true), no second Mask
   executor-owned: response hook skipped
```

| Идентификатор | model.route | intercept_before / after | executor | Годится для корреляции |
|---|---|---|---|---|
| `RequestID` (поле) | нет | да | нет поля | — |
| `Metadata["request_id"]` | **нет** (`<nil>`) | да, = RequestID | **да, = RequestID** | **да: before ↔ executor** |
| `CallerScope` / `Metadata["caller_scope"]` | да (metadata) | да | да (metadata) | только scope, не уникален |
| `request_path` | да | да | да | признак операции |
| `host_callback_id` | нет | свой на каждый вызов | свой (`cb=4`) | нет |
| generation / attempt | нет | нет | нет | **хост не даёт** |

Вывод (высокая): route ↔ before связать нечем, before ↔ executor — через `Metadata["request_id"]`. Ключ для `generation` из §2.4 v2 хост не передаёт; ключ map в v0 — `request_id` + `caller_scope`.

### 1б. Консервативная схема: openai и claude, поток и без

Как устроено:
- before делает Mask и сохраняет `Exchange` и sha256 выданного тела по RequestID.
- executor находит запись по `md.request_id` и сверяет digest `Payload` (иначе `OriginalRequest`) и формат. При совпадении берёт `Exchange` без Mask и ставит `owned`. Нет записи или нет совпадения → `pluginabi.Error` 500.
- Внешние response- и stream-хуки при `owned` ничего не делают.

| Сценарий (`review-scen.sh`) | 4 случая: апстрим / клиент | tail-cut | Счётчики |
|---|---|---|---|
| A. Базовый | маркеры / оригинал (4/4) | `FRAG tail cut [dlp:secr]` (полный) | route=5, masked_before=5, exec=5, reused=5, owned_skip=2, upstream=5 |

Повторного Mask нет. Хвост приходит целиком, потому что поток восстанавливает executor.

### 1в. Обходы и чужие участники

| Сценарий | Что получил апстрим | Клиент | tail-cut | Счётчики / вывод |
|---|---|---|---|---|
| B. Наш router вернул `Handled:false` | маркеры (4/4) | оригинал | `FRAG tail cu` (хвост потерян, F2) | exec=0, masked_before=5, resp_restore=2. **Замаскировано**, fallback-восстановление работает |
| C. Чужой router (priority 200) → provider | маркеры (4/4) | оригинал | `FRAG tail cu` | наш route вызван **0 раз**, masked_before=5, exec=0. **Замаскировано**. Первый запуск с `TargetModel=echo-model` дал 503 `auth_not_found` — это ошибка стенда, не CPA |
| D. Чужой `intercept_after` меняет тело (+1 пробел) | **0 запросов** | 500 (4/4) | — | executor получил 157 B в `Payload` и `OriginalRequest` → digest mismatch → отказ. Правка чужого after-хука **доходит до executor** |
| Чужой executor (`TargetKind=executor`) | не проверено | — | — | По коду (`handlers_execution.go:391`, `applyRequestInterceptorsAfterPluginExecutorRoute`) before-хуки вызываются и для чужого executor. Значит, он получит замаскированное тело, а восстановит наш fallback. Уверенность средняя |

Вывод (высокая): консервативная схема закрывает немаскированную отправку при `Handled:false` и при победе чужого роутера, пока наш before-хук активен. Не закрывает (как и пишет v2): плагин выгружен/fused, маршрут без before-хуков. Фактически страховка срабатывает в двух режимах:
- **executor-owned** — полное восстановление, хвост на месте;
- **fallback** — восстановление интерсепторами, с потерей хвоста потока.

Метка `execution_path` в журнале нужна: снаружи эти два режима неотличимы.

### 1г. Надбавка

Метод E3/E5: тело openai chat, медиана из 6 запросов (`bench-review-cons.txt`).

| Путь | 100 KB | 1.6 MB | RSS |
|---|---|---|---|
| E5: только executor, маскирование | 57.4 мс | 679 мс | 242 MB |
| E3: интерсепторы, маскирование | 56 мс | 656 мс | 205 MB |
| **Консервативная схема** | **66.0 мс (+9)** | **764 мс (+85)** | 232 MB |

Mask в before на 1.6 MB занимает 471–484 мс (`found=1276`). Надбавка к E5 — это лишние пересечения ABI: тело from/to before и тела в response-хуках. Оптимизации: `omit_body_after`, не включать stream-хук там, где executor-owned. Переход к strict-route (Mask в executor, before без тела) вернёт примерно −85 мс на 1.6 MB.

## 2. Рецензия WBS (06, §6)

| Строка | v2 | Мой вердикт | Причина из спайка | Мой диапазон |
|---|---:|---|---|---:|
| W0 | 3–5 | согласен | Порядок и корреляция route-gate уже проверены здесь (≈0.5 дня). Остаются два роутера с одним executor, fused/unloaded, format regression и portal spike 2–3 | 3–5 |
| W1 | 7–11 | **завышено** на 1 | Фасад E1 собрался за 45 минут. Перенос `Turn` (6 файлов, ≈1000 строк) прошёл без правок, кроме одной константы. Основная работа — разрез `rulesmgr` (2921 строк) и отвязка `config` | 6–10 |
| W2 | 5–8 | согласен | Push/Finish поверх WireStream — 49 строк, работает. Новое: транзакционные пары, Coverage и события — тут больше дизайна, чем кода | 5–8 |
| W3 | 3–6 | согласен | `audit.go`/`privateCopy`/observe глубоко связаны с `Addon` и `proxy.Flow` | 3–6 |
| W4 | 2.5–6 | **занижено** | Обход быстрого matcher при `measured` даёт в 3–8 раз (подтверждено в 03 E3). Квадратичный observe плюс расследование 9 расхождений — алгоритмическая работа с риском | 3–7 |
| W5 | 10–16 | согласен, нижняя граница чуть ниже | Executor-путь заработал за ~1 час, консервативная схема — за ~30 минут, recover/fail-closed проверены. Неизвестны: executor для Responses (сырой SSE, фрагменты) и Gemini, ownership/tombstone, drain, history binding | 9–16 |
| W8 | 3–5 | **занижено** на 1 | Готовые стенды (e2/f1/f2/e5/review) переносятся быстро. Но race с параллельными exchange, soak 1.6 MB-потоков и shutdown/reload c-shared (два рантайма Go в процессе) в спайке не делались | 4–6 |

W6 и W7-L не рецензирую: в спайке их не было, беру как есть (10–17 и 4–8).

**Итог MVP+L** (W0–W6 + W7-L + W8): 3+6+5+3+3+9+10+4+4 = **47**, 5+10+8+6+7+16+17+8+6 = **83** → **47–83 идеальных дня**. Это совпадает с v2 (48–82) в пределах точности. Структура WBS разумна, двойного счёта не вижу.

## 3. Противоречия v2 доказательствам спайка и замечания к API

### 3.1. Утверждения v2 против данных стенда

| Место в v2 | Утверждение | Что показал стенд | Предложение |
|---|---|---|---|
| §2.3, строка model.route | «Неподдержанное → Handled:false, затем обязательный reject в before» | before **не знает** решения роутера: признака нет (1а). В B before просто замаскировал, и запрос ушёл по fallback | Reject в before возможен только при детерминированной повторной проверке того же предиката (format + `request_path` + operation), а не «по итогам route». Записать это явно |
| §2.4 | «map ключ включает instance + caller scope + execution generation» | generation хост не передаёт ни в before, ни в executor | v0: `request_id` + `caller_scope`; generation — запрос к CPA (§2.5 п.4) |
| §2.3, executor.execute | «Consume prepared Exchange либо Begin+Mask» | Ветка Begin+Mask в executor при отсутствии записи нужна только если before-хука нет. А такой маршрут и есть обход | В консервативном v0: нет записи → Reject (так сделано в спайке, `no admission`). Begin+Mask оставить для strict-route |
| §2.3, after | «omit body, если не нужен digest validation» | Правку тела делают чужие after-хуки, наш after-хук её не видит (он сам может идти раньше по priority). Digest сверяется в executor, тело after-хуку для этого не нужно | Наш after — всегда `omit_body_after` |
| §2.2 | «Закрывает немаскированную отправку при Handled:false, сбое router и победе чужого router» | Подтверждено запуском для Handled:false и чужого роутера (B, C). Сбой роутера (Go error) не проверялся: по коду (`model_router.go:48`) это то же, что Handled:false | Согласен; пометить «сбой router» как подтверждённый по коду |
| TL;DR п.7 | «inline-only не является ограничением SDK» | В 03 E4 было «точные пути без `*`». Отдельный ресурс на каждый файл возможен — v2 прав, моя формулировка в 03 была строже, чем нужно | Принимаю |

Других противоречий данным спайка не нашёл. Цифры E3/E5/F1/F2 в v2 приведены корректно.

### 3.2. API §3: что неудобно и что лишнее для v0

| Элемент | Оценка | Причина |
|---|---|---|
| `Correlation.Generation`, `ParentID` | лишнее для v0 | Хост этого не даёт (1а). Поля будут пустыми, а код начнёт на них опираться |
| `Delivery{Level, WrittenBytes, WrittenBytesKnown}` | лишнее для v0 | `RequestCompletion` не содержит байтов; в CPA доступны только outcome и status |
| `KeyProvider.Lookup`/epoch, `ConfigProvider.Watch`, `Engine.Evaluate` | позже | Для executor-плагина и прокси v0 хватит одного ключа и Reload по reconfigure |
| `Coverage.Fields []FieldCoverage` | неудобно | Сейчас детектор не ведёт учёт по полям. Для v0 хватит `Complete bool` + reason, по полям — когда появится RedactWholeField |
| `ScalingLimit{Base, PerKiB, HardCap}` × 6 | тяжело для v0 | Хватит текущих `WorkLimits` с обязательными явными значениями и Reject по умолчанию. Scaling — с калибровкой в W4 |
| `Action.ForwardUnprotected` | спорно | Fail-open как штатное значение data-path API. Лучше держать режим в адаптере хоста, а не в движке |
| `Stream.Push` → `StreamResult.Output [][]byte` | удобно | Executor-путь эмитит любое число кадров; адаптер склеивает их в один emit или отправляет по одному |
| `StartStream(ResponseInfo{Framing})` | неудобно | Framing известен только по первому чанку (голый JSON в openai/gemini, SSE в claude/responses). Нужен автодетект в адаптере или `Framing=Auto` |
| `Exchange.Mask` один раз + reuse между before и executor | **нужно добавить** | В консервативной схеме Exchange живёт между двумя RPC разных хуков. Нужны `Exchange.Body() / Digest()` или хранение в адаптере (как в спайке) и запрет второго Mask на уже выданном теле |
| `BodyResult` без `error` | согласен | Это ровно тот fail-open, который спайк воспроизвёл в F1 |

## 4. Не проверено

- Чужой executor-плагин (`TargetKind=executor`): описано по коду.
- Сбой `model.route` с Go error: по коду равен `Handled:false`.
- Ретраи CPA между after и executor: повторный after с тем же телом не должен ломать digest — не проверено.
- Responses/Gemini в executor по консервативной схеме.
