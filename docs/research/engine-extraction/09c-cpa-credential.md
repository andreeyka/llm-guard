# 09c. Патч CPA: доверенная идентичность выбранного credential

Поток S4, продолжение [09b](09b-cpa-patches.md). Дата: 2026-11-30.

## TL;DR

1. **Коммит** `0da3b96c feat(plugins): attest the selected credential to hooks and nested callers` в ветке `llmguard/required-and-selected-executor` (`/home/user/llmguard-research/cpa-patches`), седьмой поверх v8.1.8. Автор Andreeyka, push нет. Размер: 13 файлов, +264 строки кода и +152 строки тестов, удалений нет.
2. **После каждого выбора credential** хост пишет в metadata исполнения три ключа:
   - `credential_id` — `cred_` + 128 бит HMAC-SHA256 от стабильного seed credential (провайдер, endpoint, API key или файл авторизации) под ключом хоста;
   - `credential_provider`;
   - `credential_namespace` — апстрим, где живёт состояние провайдера: провайдер, имя OpenAI-совместимого провайдера и base URL.

   Ключи видят after-хуки и исполнители. Поколение попытки — `execution_attempt` из патча (б).
3. **Ключ хоста** хранится в `<auth-dir>/credential-identity.key`: 256 бит, права 0600, создаётся при первом старте. Поэтому идентичность переживает перезапуск, не раскрывает секрет и меняется при смене секрета. Если ключ не удалось прочитать или создать, хост работает с ключом процесса и пишет предупреждение.
4. **Путь через собственный исполнитель плагина.** `host.model.execute` и `host.model.execute_stream` возвращают идентичность credential, обслужившего вложенный вызов: поле `credential` с номером попытки. Хуки вызывающего плагина во вложенном вызове пропускаются, поэтому иначе плагин её не узнал бы.
5. **Сквозная проверка на стенде пройдена.** Плагин получает идентичность. Два ключа дают два разных Backend (3 + 3 запроса, совпадает с ключами у апстрима). После перезапуска идентичности те же. При переборе credential у каждой попытки своя идентичность: `cred_4efa…` для `sk-bad`, затем `cred_bdd9…` для `sk-fake`. Before-хуки ключей не видят. Стоковый CPA идентичность не даёт — плагин откатывается к `history.backend`.
6. **Тесты затронутых пакетов CPA зелёные** (`-p 1`). Экспорт обновлён: 7 `.patch` и bundle.

## 1. Что сделано

**Где выставляется.** Единая точка выбора — `publishSelectedAuthMetadata` (`sdk/cliproxy/auth/conductor_execution.go`). Её вызывают все пути исполнения: обычный, потоковый, перебор credential, Home. Рядом с `selected_auth_id` и `selected_auth_index` там же пишутся три ключа идентичности. Колбэк `selected_credential_callback`, по образцу существующего `selected_auth_callback`, получает `pluginapi.CredentialIdentity`. `syncPublishedSelectedAuthMetadata` копирует новые ключи вместе со старыми.

**Кто видит.**

| Точка | Что видно |
|---|---|
| `request.intercept_before` | ничего: штамп маршрута (б) удаляет ключи, до выбора credential идентичности нет |
| `request.intercept_after` (каждая попытка) | `credential_id`, `credential_provider`, `credential_namespace`, `execution_attempt` |
| исполнитель провайдера или плагина с credential | те же ключи в `Options.Metadata` |
| собственный исполнитель плагина (route-to-self) → `host.model.execute*` | `HostModelExecutionResponse.Credential` / `HostModelStreamResponse.Credential`: `{id, provider, namespace, attempt}` последней попытки |

Во вложенном вызове `ExecuteModel` и `ExecuteModelStream` ставят в контекст запись (`credentialRecorder`) и нумеруют выборы, а `pluginhost` переносит результат в RPC-ответ. Для потока идентичность известна к моменту ответа `execute_stream`, потому что выбор credential и перебор при старте завершаются до возврата. Перебор credential посреди уже начатого потока в ответе не отражается — такого перебора в CPA для начатого потока нет.

**Формат идентичности.**
- `ID = "cred_" + hex(HMAC-SHA256(key, "cliproxy/credential-identity/v1\0" + indexSeed)[:16])`. `indexSeed` — тот же стабильный seed, которым CPA уже строит `selected_auth_index`: тип и путь файла авторизации либо провайдер + base URL + API key (+ пул прокси). Запасной вариант — ID записи.
- `Namespace = provider[/compat_name][@scheme://host/path]`, на стенде: `openai-compatible-fake/fake@http://127.0.0.1:18400/v1`.
- Секрет в выход не попадает (тест проверяет, что в ID нет фрагментов ключа). Смена ключа хоста меняет все ID — это ротация, а не утечка.

**Ключ хоста.** `Service.ensureAuthDir` → `LoadOrCreateCredentialIdentityKey(authDir)` → `SetCredentialIdentityKey`. Файл — hex, не короче 32 байт, права 0600. Ошибка чтения не роняет сервис: включается ключ процесса с предупреждением в журнале.

**Файлы.**
- Новые:
  - `sdk/cliproxy/auth/credential_identity.go` и тест к нему;
  - `sdk/api/handlers/handlers_credential_test.go`.
- Изменены:
  - `sdk/pluginapi/types.go` — тип `CredentialIdentity`, три ключа metadata, поля `Credential` в двух ответах;
  - `sdk/cliproxy/executor/types.go` — ключ колбэка;
  - `sdk/cliproxy/auth/conductor_execution.go`;
  - `sdk/cliproxy/service_lifecycle.go`;
  - `sdk/api/handlers/{handlers,handlers_context,handlers_route_metadata,model_execution}.go`;
  - `internal/pluginhost/{host_callbacks,host_model_stream_callbacks}.go`.

## 2. Тесты

Новые:
- `TestCredentialIdentityOf` — стабильность; разные ключи дают разные ID; ID зависит от ключа хоста; формат namespace; в ID нет секрета.
- `TestLoadOrCreateCredentialIdentityKey` — файл создаётся с 0600, перечитывается тем же, короткий ключ отвергается.
- `TestPublishSelectedAuthMetadataPublishesCredentialIdentity` — ключи и колбэк на каждую попытку, перенос в `sync…`.
- `TestCredentialRecorderNumbersAttempts`.
- `TestStampExecutionRouteClearsCredentialIdentity` — подделанные значения стираются до before-хуков.
- `TestExecuteModelReportsCredentialAndAfterAuthSeesIt` — через настоящий менеджер авторизации: after-хук и ответ `ExecuteModel` видят один и тот же `cred_…` с попыткой 1.

Прогон (GOCACHE и GOTMPDIR на диске, `-p 1`):

```
$ go test -p 1 ./sdk/cliproxy/auth/ ./sdk/cliproxy/executor/ ./sdk/pluginapi/ ./sdk/api/handlers/... ./internal/pluginhost/ ./internal/api/
ok  sdk/cliproxy/auth 22.3s   ok  sdk/cliproxy/executor   ok  sdk/pluginapi   ok  sdk/api/handlers 0.44s
ok  …/claude  ok  …/gemini  ok  …/openai 13.2s   ok  internal/pluginhost 25.1s   ok  internal/api 5.1s
$ go test -p 1 ./sdk/cliproxy/ ./internal/config/
ok  sdk/cliproxy 15.0s   ok  internal/config
$ go build ./... ; go vet (затронутые пакеты) ; gofmt -l      # чисто, кроме известного host_test.go:1684 из dbe641f
```

## 3. Сквозная проверка

Скрипт `scratch-dev/scripts/credential-e2e.sh`, вывод `scratch-dev/credential-e2e.txt`. Плагин стенда:
- в исполнителе пишет в журнал `backend = namespace#credential_id (attempt N)` из `reply.Credential`;
- в after-хуке пишет в журнал ключи `credential_*`.

Фейковый апстрим логирует ключ запроса; `sk-bad` отвечает 503.

```
C1 исполнитель, два валидных ключа (round robin), 4 обычных + 2 потоковых [patched]
  http: 200 200 200 200 200 200
  upstream keys: 3 key=sk-fake  3 key=sk-fake2
      3 openai-compatible-fake/fake@http://127.0.0.1:18400/v1#cred_170d4966385db989513c5f01e8b1d89b (attempt 1)
      3 openai-compatible-fake/fake@http://127.0.0.1:18400/v1#cred_bdd92559f425020996a45968c5ba40f0 (attempt 1)
  leaks: 0
  key file: -rw------- …/run/auths/credential-identity.key
C2 перезапуск с тем же файлом ключа
      1 …#cred_170d4966… (attempt 1)
      1 …#cred_bdd92559… (attempt 1)
  identity cred_bdd92559… seen again after restart: yes
C3 исполнитель, перебор credential (sk-bad 503 → sk-fake)
  upstream keys: 1 key=sk-bad  2 key=sk-fake
      1 …#cred_bdd92559… (attempt 1)      # обычный запрос сразу попал на sk-fake
      1 …#cred_bdd92559… (attempt 2)      # поток: sk-bad, затем sk-fake — отдана вторая попытка
C4 запасной путь интерсепторов (Handled:false), перебор
    call#1 credential_id=cred_4efa2150d768842547c6c6e9b45d2ff5 … execution_attempt=1   # sk-bad
    call#2 credential_id=cred_bdd92559f425020996a45968c5ba40f0 … execution_attempt=2   # sk-fake
  before-auth hooks with credential keys: 0
C5 стоковый CPA, тот же плагин
      2 (none: host did not attest a credential; fall back to history.backend)
```

Вывод (высокая уверенность):
- Backend scope можно строить из `credential_namespace#credential_id` без ручного `history.backend`.
- Продолжения диалога через CPA изолируются по учётным данным.
- Перебор credential даёт каждой попытке свою идентичность.
- Сохранять историю нужно под идентичностью **последней** попытки, которую отдаёт ответ вложенного вызова или последний after-хук.

## 4. Совместимость со старыми плагинами

- Добавлены три ключа metadata и необязательное поле `credential` (`omitempty`) в двух ответах колбэков. Старые плагины их не замечают. Схема RPC не менялась.
- Плагин, собранный на новом SDK, на стоковом CPA получает `credential == nil` и ключей нет (C5). Значит, ему нужен запасной путь (`history.backend`) или отказ от продолжений диалога.
- Колбэк в metadata — функция. Через ABI плагинам она не передаётся: metadata для плагинов очищается так же, как существующий `selected_auth_callback`.
- В каталоге авторизации появляется файл `credential-identity.key`. Его надо включать в резервные копии вместе с файлами авторизации: при потере все идентичности сменятся, а сохранённая история станет недоступной, как при ротации ключа.

## 5. Риски при обновлении CPA

| Риск | Оценка | Что делать |
|---|---|---|
| Upstream добавит путь выбора credential мимо `publishSelectedAuthMetadata` | низкий: функция уже единая точка для `selected_auth_id`, от которого зависят существующие плагины | тест `TestExecuteModelReportsCredentialAndAfterAuthSeesIt` и сценарий C4 после rebase |
| Изменится `indexSeed` (например, состав seed) | средний: все `credential_id` сменятся, история станет недоступной | считать это ротацией; если upstream примет патч, зафиксировать seed идентичности отдельно от `selected_auth_index` |
| Конфликты в `model_execution.go` и `handlers.go` | низкий: точечные вставки | — |
| Перебор credential посреди начатого потока (если появится в upstream) | низкий сейчас | расширить `Credential` в ответе потока или отдавать идентичность событием |

## 6. Ветка и экспорт

```
0da3b96c feat(plugins): attest the selected credential to hooks and nested callers    ← этот патч
a7e56f67 fix(plugins): never route a nested execution back into a caller executor
0912d69e feat(plugins): end-of-stream call and N outputs for stream interceptors
0616b9e8 feat(plugins): tell routers and request hooks the operation
aee33481 feat(plugins): skip the whole caller chain in nested model execution
e47e1c0a feat(plugins): attest the selected executor to request hooks
fdc4eaba feat(plugins): fail closed on required plugins
```

Вся ветка: 33 файла, +1840/−143. Экспорт: `/home/user/llmguard-research/cpa-patches-export/0001…0007-*.patch` и `llmguard-cpa-patches.bundle` (`git bundle verify` — ок).

## 7. Для потока плагина (S12)

- Источник Backend: `credential_namespace + "#" + credential_id`.
  - На пути исполнителя — из `HostModelExecutionResponse.Credential` или `HostModelStreamResponse.Credential`.
  - На запасном пути — из metadata последнего after-хука.
- Привязка к попытке: `Credential.Attempt` и `execution_attempt`.
- Если хост идентичность не прислал (стоковый CPA), оставить `history.backend` из конфига и пометить в событии, что Backend задан вручную.
