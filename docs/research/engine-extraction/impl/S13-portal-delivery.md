# S13 — доставка общего портала L, M и S

Дата: 2026-11-30. Ветка `andreeyka/s13-portal`. Работа восстановлена после
перезагрузки: сохранённые изменения закреплены в `f72015a`, интеграционная
ветка с S12 влита коммитом `8364ba6`. Подключение production rule control и
истории — `13c5d15`; последующие исправления и проверки находятся в этой ветке.

## Что сделано

Один Preact UI перенесён в `console/ui`. Клиентский адаптер использует точные
маршруты S3, query-параметры, Meta и revision/version/digest preconditions.
Сохранены экраны обменов, тел/диалога, правил, редактора, аналитики, статистики,
исключений, паков, promote, истории и алертов; доступность определяется
установленными серверными сервисами и правами. UI не является границей защиты:
проверки scopes и privacy выполняет `inspector.Services`.

`inspector.NewHandler` переведён на S3 ContractHandler; production legacy
HTTP-обработчики удалены. Их прежние тесты используют отдельные `_test.go`,
не попадающие в бинарник. Прокси и плагин отдают один набор ассетов.

### L

- `console/portal.Listener`: отдельный bind, TLS по конфигурации, запрет нового
  bind после незавершённого drain, освобождение порта, rebind и terminal close.
- В плагине обязательный отдельный ключ из environment, минимум 32 байта,
  constant-time сравнение SHA-256. Loopback не освобождает от авторизации.
- Публичны только точные пути shell/ассетов; API требует credential.
- Прежний cookie-вход прокси сохранён. Cookie-мутации требуют HMAC-привязанный
  `X-CSRF-Token`, возвращаемый при входе, и same-origin проверку. Bearer UI
  хранится только в памяти, reload требует входа заново.

### M

- `console/portal.CPA` не импортирует SDK CPA: выдаёт списки точных management
  и resource routes и принимает только доверенный management principal хоста.
- В плагине SDK-адаптер регистрирует каждый asset, query передаётся отдельно.
  Динамических маршрутов, wildcard и публичного доступа к данным нет.
- Negotiated ABI schema ниже 6 отключает M/issuer S с видимым fault.
- Management key вводится пользователем в UI и остаётся в памяти; UI не читает
  storage MC. Обновления идут polling, без SSE через буферизующий ABI.
- S4d `management.registered`: учитывается наибольшее generation, каждый исход
  маршрута проверяется. Rejection/missing result/path mismatch видны в status,
  health и логе, закрывают M/S и отзывают sessions. L остаётся независимым.
- Stock CPA: `unconfirmed` до самопроверки; первый проверенный Authorization
  временно используется для проверки всех management routes и содержимого
  ресурсов, включая S menu marker. Проверка не выполняет пользовательские
  операции, не следует redirect, не использует proxy environment. Успех —
  `self_checked`, отказ закрывает M/S и отзывает S.

### S

- `portal.Broker`: ticket 60 секунд, сессия 15 минут, 256-bit случайные значения,
  хранение только SHA-256, bounded store (по умолчанию 1024 выдачи).
- Сервер проверяет audience, instance, HTTPS origin, nonce, scopes и expiry;
  consume и создание session атомарны. Повторный обмен отклоняется.
- TicketID связан с созданной session и после expiry самого билета: отзыв
  каскадный. Проверяются ownership и права на `all_for_subject`.
- Issue/revoke доступны через management; exchange и scoped API — только на
  listener L. Токены не попадают в URL, iframe src или Web Storage.
- Реализованы ready/ticket/status postMessage и renewal S5 с проверками
  source/origin/schema/instance/nonce; `frame-ancestors` задаётся allowlist MC.
- Quiesce, reconfigure и disable прекращают приём, отзывают выдачи и дожидаются
  запросов перед закрытием общих engine/journal. Ошибка drain запрещает замену.

### Подключение S12

Портал использует `Plugin.Rules()` рабочего движка; правки, действия, пакеты и
promote публикуются через существующий `engine.Reload`. Promote отключён для
remote rules. Для анализов используется тот же production engine через Evaluate.
История `data_dir/rules-history.db` принадлежит lifecycle realEngine, подписана
один раз до первоначальной загрузки, фиксирует file reload/expiry и мутации
портала с проверенной identity, audit ID, operation и note. Remount не создаёт
повторных подписок.

Вне первоначальной зоны console/docs изменены разрешённые вторым шагом
`plugins/cliproxy`, а также `cmd/llm-guard/*_test.go` и
`test/acceptance/codex_tools_test.go`: потребители проверок переведены на S3.
`docs/plugins/cliproxy.md` содержит конфигурацию и описание lifecycle/registration.
Исходники MC и CPA не изменены. Push/PR не выполнялись, помощники не запускались.

## Проверки

Все Go-команды используют диск и ограниченный параллелизм:

```sh
export GOCACHE=/home/user/llmguard-research/gocache-shared
export GOTMPDIR=/home/user/llmguard-research/gotmp-s13
export GOMAXPROCS=2
gofmt -l cmd internal test console plugins/cliproxy
git diff --check
# По очереди из корня, console/ и plugins/cliproxy/:
go vet -p 1 ./...
go test -p 1 ./...
# Из корня:
go test -p 1 -tags acceptance ./test/acceptance
node --test console/ui/transport.test.mjs
GOFLAGS='-p=1' plugins/cliproxy/scripts/build.sh /home/user/llmguard-research/s13-stand/plugins/llm-guard.so
```

- Gofmt и diff check: пусто.
- Vet трёх модулей: без замечаний, exit 0.
- Root: все пакеты OK; `cmd/llm-guard` 4.468 s, остальные кешированы.
- Console: все пакеты OK; inspector 24.360 s, portal 0.051 s, rulesmgr 27.447 s.
- Plugin: все пакеты OK; guard 8.548 s, history 1.533 s, journal 0.756 s.
- Acceptance: `ok llm-guard/test/acceptance 5.336s`, exit 0.
- Node: 5/5 tests passed, exit 0.
- Production `.so`: build exit 0; экспорт только `cliproxy_plugin_init`,
  `sqlite3_* exported: 0`. При первом trimpath rebuild были два прежних
  предупреждения C-компилятора sqlite3 о `const`; сборка успешна.

Первый общий последовательный запуск был прерван SIGTERM при переходе к plugin
после успешных root/console. Plugin vet/tests затем выполнены отдельно до exit 0.
Заключительный повтор полного последовательного цикла трёх модулей завершился
exit 0: vet без вывода, все tests OK (cached).
Никаких одновременно работающих экземпляров CPA не оставлено.

HTTP/Go-тесты покрывают анонимный отказ, reveal без права, cross-origin/CSRF,
no-store, точные ресурсы, отсутствие legacy routes, int64/строки через адаптер,
однократность и гонки consume/revoke, серверные сроки, cascade после expiry
ticket, лимит выдач, ownership, TLS, frame-ancestors, drain timeout/close/rebind,
rebind плагина после quiesce, поколения регистрации и stock self-check.
Правка через management HTTP меняет ревизию production engine и создаёт audit
с `subject=cpa-management`, `provider=M`.

### Браузер

Browser plugin not available; использован headless Chromium 141.0.7390.37 через
Playwright. Исходники сценариев и воспроизведение:
[browser-tests.md](../../../console/browser-tests.md).

```sh
# Из корня, с описанными в browser-tests.md environment:
go build -p 1 -o /home/user/llmguard-research/s13-browser/fixture ./console/portal/testdata/browser.go
PORTAL_BROWSER_DIR=/home/user/llmguard-research/s13-browser /home/user/llmguard-research/s13-browser/fixture
node console/ui/browser.mjs
# Настоящий CPA + MC, runner стартует и завершает ровно один CPA:
python3 /home/user/llmguard-research/s13-stand/run-browser.py
```

Среда: `PLAYWRIGHT_MODULE=/home/user/llmguard-research/npm-cache-s13/_npx/d537ee5ee2a13f03/node_modules/playwright/index.mjs`,
`CHROMIUM_PATH=/home/user/llmguard-research/s13-chromium/chrome-linux/headless_shell`,
`LD_LIBRARY_PATH=/home/user/llmguard-research/s13-browser-libs/root/usr/lib/x86_64-linux-gnu`,
`FONTCONFIG_FILE=/home/user/llmguard-research/s13-browser-libs/fonts.conf`.

Изолированный стенд: L reveal opt-in, сохранение существующего правила и reload,
экраны rules/editor/packs/exceptions/report/stats, M reload/storage, S cascade —
PASS, ошибок JavaScript нет. Исправлен обнаруженный адаптером пропуск
`RuleSource.rule → editor.id`; до исправления редактирование существующего
правила ошибочно давало `rule already exists`.

Настоящий MC `b51a175` (ветка `llmguard/portal-s-bridge`) + CPA S4d `a8b4e247`:
69 routes accepted, `host_confirmed`, generation 4, без portal_fault. Сквозной
сценарий: MC login с Remember password → Scoped menu → Open → HTTPS iframe →
exchange → API 200 → переход в M → resource login и каталог с редактором →
подтверждённый ticket revoke → прежняя S session 401 → reload MC с пустым ключом.
Все три группы assertions PASS, exit 0; management key не уходил на listener.
Исправлена найденная здесь гонка: скрытый до ACK iframe откладывал useEffect и
пропускал login event. Подписка теперь синхронная и сверяет состояние в памяти;
тестовый parent тоже скрывает iframe до ready.

На настоящем stock CPA выполнено:
`python3 /home/user/llmguard-research/s13-stand/check-stock.py` — exit 0,
`unconfirmed -> self_checked; exact management and resources accepted: 69`.
Для TLS self-probe тестовый CA передан процессу через `SSL_CERT_FILE`; production
проверка TLS не отключалась. Первый запрос, сделанный во время стартового
reconfigure CPA, получил корректный 503 draining; сценарий затем дождался
завершения стартовой конфигурации. После проверки процесс штатно завершён.

Снимки на диске: `/home/user/llmguard-research/s13-browser/deep.png` и `cpa-s.png`.
Самоподписанные сертификаты принимаются только тестовым Playwright context;
production CA trust этим не проверен. Firefox/Safari/mobile, реальное ожидание
14-минутного renewal в background tab и горячая замена `.so` внутри настоящего
CPA не прогонялись. Renewal/source/origin/nonce проверены JS-тестом, сроки и
отзыв — серверными тестами, lifecycle/rebind — HTTP/Go-тестами.

## Ломающие изменения и миграция

- `/api/v1` прокси теперь S3: точные paths + query, Meta, новые DTO/errors и CAS.
  Старые динамические HTTP paths больше не доступны.
- UI credential только в памяти: reload требует нового входа. Для внешних
  cookie-клиентов L мутации требуют `X-CSRF-Token` из ответа login.
- При включённом портале `/llm-guard/status` — S3 status, статус плагина находится
  в `/llm-guard/plugin-status`; `/health` учитывает ошибки портала.
- M требует ABI schema >=6, S — HTTPS с отдельным origin и разрешённым MC origin.
- Плагин создаёт `data_dir/rules-history.db`; ошибка открытия истории не
  замалчивается. Существующие БД и файлы не удаляются.

## Ограничения и открытые вопросы

Блокеров реализации нет. Независимую рецензию и интеграцию проводит координатор.
Stock CPA не даёт надёжного уведомления о будущих изменениях таблицы routes:
самопроверка относится к текущему mount и повторяется после reconfigure;
S4d устраняет эту неопределённость. В M полномочия полного CPA key вне портала
не ограничиваются scopes UI. Общий CPA management subject не является
персональным пользователем. Ограничения S5 Bun lockfile/verify остаются в отчёте
S5; этот поток не менял MC package manager или патч.
