# Плагин llm-guard для CLIProxyAPI

Модуль `github.com/andreeyka/llm-guard/plugins/cliproxy` — c-shared плагин для CLIProxyAPI (CPA) v8.1.8, linux/amd64. Он маскирует секреты и персональные данные в запросах к моделям через публичный API движка `engine/` ([контракт](../engine/contract.md)) и восстанавливает их в ответах, в том числе потоковых.

Статус: каркас (поток S7). Движок пока заглушка S2, поэтому плагин регистрируется, но **отказывает во всех защищаемых запросах** (503 `engine_unavailable: not_implemented`). Настоящий движок подключает поток S12.

## Сборка

```sh
cd plugins/cliproxy
go build -buildmode=c-shared -o llm-guard.so .
```

Файл кладётся в `<plugins.dir>/linux/amd64/llm-guard.so`. Модуль требует `github.com/router-for-me/CLIProxyAPI/v8 v8.1.8`, движок подключается через `replace ../../engine`.

## Схема

```text
model.route         → self для 4 форматов и операции generate; count_tokens → Handled:false
intercept_before    → Begin + Mask; Exchange и sha256 выданного тела по (caller_scope, request_id)
intercept_after     → ничего, тело не запрашивается (omit_body_after)
executor.execute*   → найти Exchange по Metadata["request_id"], сверить формат и sha256, Verify;
                      второй Mask запрещён; host.model.execute[_stream] с замаскированным телом;
                      Restore либо Push → emit 0..N кадров → Stream.Finish → emit хвоста → close
response-хуки       → запасное восстановление, только если исполнитель не забрал обмен
request.complete    → Exchange.Finish(outcome) после окончания потока, очистка
```

Это консервативная схема из исследования ([06 §2](../research/engine-extraction/06-architect-design-v2.md), [07](../research/engine-extraction/07-review-developer.md), [09](../research/engine-extraction/09-stage0.md)). Маскирование в before-хуке закрывает обходы исполнителя: наш `Handled:false`, сбой роутера, победу чужого роутера. В этих случаях запрос уходит к провайдеру уже замаскированным.

Объявлены все четыре формата исполнителя: `openai`, `openai-response`, `claude`, `gemini`. Если формат не объявить, CPA транслирует тело и передаёт исполнителю непомеченный оригинал (03 E5.4). Формат, фрейминг потока и форма ошибки клиента для каждого протокола заданы одной таблицей — `internal/guard/formats.go`.

### Владение обменом

У каждого обмена есть внутренний автомат: `prepared` → `executor` или `fallback`. Переход атомарный, поэтому ответ не восстанавливается дважды. Исполнитель, которому достался обмен в состоянии `fallback`, отказывает с 409. Обмен завершается ровно один раз — когда хост прислал `request.complete` и ни поток, ни хук его больше не используют. Если `request.complete` так и не пришёл, обмен закрывает уборщик по `limits.exchange_ttl`.

### Строгий режим

Патч (б) локальной ветки CPA добавляет в metadata `selected_executor`, `route_target_kind` и `route_id`. Если хост их прислал, плагин сам включает строгий режим для запроса:

- before-хук не маскирует, а только проверяет аттестацию и закрепляет политику (`Begin`). Если маршрут ведёт не в наш исполнитель, запрос получает 403;
- исполнитель сверяет `route_id` и маскирует `Payload` ровно один раз;
- запасное восстановление для таких обменов не работает.

Настройка `strict`:

| Значение | Поведение |
|---|---|
| `auto` (по умолчанию) | строгий режим при аттестации, иначе консервативная схема |
| `off` | всегда консервативная схема |
| `required` | before-хук без тела (`omit_body_before`), запрос без аттестации — 403. Только для патченного CPA; на стоковом все запросы получают 403 |

`count_tokens` всегда идёт по консервативной схеме: тело маскируется в before-хуке. В режиме `required` тела в before-хуке нет, поэтому `count_tokens` получает 501.

## Правила отказа

| Точка | Отказ |
|---|---|
| register / reconfigure | Регистрация проходит всегда. При ошибке конфигурации или движка плагин отказывает во всём трафике, а при неудачном reconfigure остаётся прежний рабочий runtime. Если бы регистрация упала, CPA выгрузил бы плагин и пропустил трафик без маскирования |
| model.route | Только `Handled:false`, без RPC-ошибки |
| intercept_before / after | Только `Terminate` с 4xx/5xx и телом в формате клиента. RPC-ошибку CPA считает «пропустить» (03 F1) |
| executor | `pluginabi.Error` с кодом `request_scoped`: CPA не охлаждает и не ротирует credential из-за решения плагина |
| поток после заголовков | `host.stream.close` с `error_detail`. Обрыв апстрима закрывается с `stream_truncated` и никогда не выдаётся за успешный конец |
| response-хуки | Ответ остаётся как есть. В нём только маркеры, оригиналов нет |
| panic | `recover` в каждой экспортируемой функции, в диспетчере и в каждой горутине. Ответ — отказ этого метода |

Дедлайны: на `Mask` и `Verify` — `limits.mask_timeout`, на `Restore` — `limits.restore_timeout`, поток ограничен `stream_idle_timeout` и `stream_timeout`. Если срок вышел, плагин отвечает отказом сразу, а операция движка доделывается в фоне, после чего обмен закрывается. Поток при отмене, дедлайне и panic всегда закрывает `host.model.stream_close`.

Неизвестный протокол получает 415, неизвестная операция — 501. Режима «пропустить без защиты» нет.

## Конфигурация

Секция `plugins.configs.llm-guard` в config.yaml CPA. Ключи хоста `enabled`, `priority` и `required` плагин не читает.

```yaml
plugins:
  enabled: true
  dir: /srv/cpa/plugins
  configs:
    llm-guard:
      enabled: true
      priority: 100
      required: true            # только патченный CPA (патч (а)); стоковый молча игнорирует
      data_dir: /srv/llm-guard  # обязательно, только чистый абсолютный путь
      mode: mask                # mask | redact | observe
      strict: auto              # auto | off | required
      fallback: true            # запасное восстановление в response-хуках
      tenant: cliproxy
      rules:
        layers:                 # порядок важен: поздние слои переопределяют ранние
          - name: local
            path: rules/local.yaml   # относительно data_dir, выход за его пределы запрещён
          - name: inline
            yaml: |
              ...
      style: {aliases: false, alias_domain: ""}
      limits:
        max_exchanges: 1024
        mask_timeout: 30s
        restore_timeout: 30s
        stream_idle_timeout: 5m
        stream_timeout: 60m
        drain_timeout: 30s
        exchange_ttl: 2h
        cleanup_timeout: 5s
        budget:                 # engine.BudgetPolicy; значений по умолчанию в плагине нет
          candidates: {base: 0, per_kib: 0, hard_cap: 0}
          scan_bytes: {base: 0, per_kib: 0, hard_cap: 0}
          input_markers: 0
          item_hash_bytes: 0
          field_hash_bytes: 0
          new_text_bytes: 0
          occurrences: 0
          output_bytes: 0
          max_body_bytes: 0
          max_pending_stream_bytes: 0
          max_pending_frames: 0
```

В `data_dir/keys/marker.key` хранится ключ маркеров: 32 байта, права 0600. Ключ создаётся при первом старте и не попадает ни в статус, ни в события.

Management Center видит только начальные настройки через `ConfigFields`: `data_dir`, `mode`, `strict`, `fallback`, `tenant`. Слои правил и лимиты задаются в YAML или в портале.

Непрерывность истории выключена (`StateStore` = nil). CPA выбирает credential внутри вложенного `host.model.execute` и не сообщает его плагину, поэтому `Backend` привязать нельзя (см. контракт, раздел «Backend»).

## Management API

Только management-маршруты, они требуют ключ администратора CPA. Resource-маршруты CPA не защищены (03 F3), плагин их не регистрирует.

| Метод | Путь | Ответ |
|---|---|---|
| GET | `/v0/management/llm-guard/status` | готовность, причина отказа, ревизия, режим, признак аттестации, активные обмены, счётчики. Без секретов |
| GET | `/v0/management/llm-guard/health` | 200, если плагин готов и не в дренаже, иначе 503 |

Точка расширения для портала (S13) — `(*guard.Plugin).AddManagement(guard.ManagementEndpoint{...})` до `plugin.register`.

## Quiesce и shutdown

`plugin.quiesce` запрещает новые обмены: before-хук отвечает 503 `draining`. Затем плагин ждёт до `limits.drain_timeout`, пока закончатся текущие потоки и обмены. `shutdown` (экспорт C и `plugin.shutdown`) делает то же самое и закрывает движок. Повторная регистрация снимает дренаж.

## Известные ограничения

- **На стоковом CPA запасной путь теряет хвост потока.** Если запрос прошёл мимо исполнителя, удержанный хвост теряется: у интерсепторов стокового CPA нет события конца потока (03 F2). Секрет не утекает, но текст обрезается. Патч (в) локальной ветки CPA добавляет вызов `EndOfStream` и поле `Bodies`. Плагин объявляет `response_stream_interceptor_end`, отдаёт хвост на этом вызове, а кадры — по одному через `Bodies`. Для стокового хоста те же кадры дублируются склеенными в `Body`.
- **Gemini countTokens** на стоковом CPA получает 501: в `model.route` его не отличить от генерации (09 G7). Когда хост присылает `route_operation`, запрос считается count_tokens и маскируется в before-хуке.
- **Два плагина «роутер + исполнитель»** гоняют вложенный вызов друг другу бесконечно (09 G2). Нужен патч CPA (г). Плагин распознать это сам не может.
- **Чужие плагины** с более высоким приоритетом видят исходное тело до нашего before-хука (03 E5(е)).
- **Без патча (а) `required`** выгруженный или сломанный плагин пропускает трафик без маскирования. Это решается только на стороне хоста.

## Сквозной стенд

```sh
plugins/cliproxy/scripts/e2e.sh              # EXPECT=refuse: движок-заглушка, всё отказывает
EXPECT=mask plugins/cliproxy/scripts/e2e.sh  # для S12 с настоящим движком
```

Скрипт собирает `.so`, фейковый апстрим (`internal/e2e/fakeup`) и CPA из снимка `dbe641f` и из ветки патчей. Исходники извлекаются через `git archive`, сами деревья не меняются. Затем скрипт прогоняет сценарии:

- 8 форматов;
- claude count_tokens и gemini countTokens;
- обрыв с удержанным хвостом;
- `strict: required` на стоковом CPA;
- патченный CPA с `required`;
- отсутствующий обязательный плагин;
- management-маршруты.

В каждом сценарии проверяется, что секрет не дошёл до апстрима.
