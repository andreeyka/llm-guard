# S5 — мост Management Center для scoped portal S

Дата: 2026-11-30. Ветка llm-guard: `andreeyka/s3-console-contract`.
Постоянный клон MC: `/home/user/llmguard-research/mc-patches`.
База MC: `3866a16`, ветка `llmguard/portal-s-bridge`, коммит
`b51a175dac5bd65427c0ab03148574c025814e36`.

## Результат

Точечный патч PluginResourcePage открывает PortalSPage для plugin ID `llm-guard`
и точного menu description `llmguard.portal_s.v1`. CPA dbe641f экспортирует
RegisteredPluginMenu только с Path/Menu/Description, поэтому новое metadata-поле
и патч CPA не нужны. Обычные menus не меняются. Выбран iframe на отдельном HTTPS
listener; новая вкладка не реализована. Протокол: [session-s.md](../../../console/session-s.md).

MC получает trusted descriptor и показывает plugin ID, listener URL и scopes.
После явного Open auth-store получает rememberPassword=false; пояснение перед
кнопкой предупреждает об удалении ранее сохранённого ключа. Ключ остаётся в
captured API client, pinned к connection revision. Bridge не читает storage и
не записывает туда credentials/tickets; ключ не передаётся listener.

Iframe загружается с чистым URL. Первый ticket выпускается только после
`llmguard.console.ready` с nonce от listener, точными event.origin и event.source.
Как первый ticket, так и renewal передаются postMessage с точным targetOrigin.
Ticket отсутствует в src/DOM/URL, а expires_at проверяется только синтаксически
и показывается как серверная метка: действительность определяет сервер.
Management URL фиксирован под v0 и сохраняет reverse-proxy prefix apiBase.

При уходе, logout, ошибке и смене connection отзываются только ticket_id этого
портала. Сервер обязан каскадно отзывать полученную сессию и сохранять связь
после consume. Late issuance response отзывается по ID без доставки во frame.
AllForSubject остаётся явным административным действием с server-derived
subject; такой кнопки этот патч не добавляет. При потере ответа/сетевом отказе
TTL сервера остаётся fallback, durable revoke не обещается.

Renewal через 14 минут после ready использует новый nonce; после ack старый
билет отзывается с каскадом. Ошибка renewal сохраняет iframe и правки, показывает
предупреждение, отзывает только pending ticket. Listener определяет дальнейшую
авторизацию; автоматических повторов credential после ошибки нет. Первый вход
при timeout/error удаляет frame. Ошибки origin/expiry имеют понятные тексты;
TLS, сеть и frame-ancestors различить из cross-origin frame нельзя, поэтому
сообщение об отсутствии ответа общее. Raw server errors не показываются.

## Находка → решение

Рецензия сохранена без изменения: [S5-review-claude.md](S5-review-claude.md).

| Находка | Решение | Место |
|---|---|---|
| Ticket остаётся в iframe.src | Чистый URL, ready от точного origin/source, затем postMessage; повтор ready не выпускает ticket | PortalSPage, portalSBridge, session-s.md |
| Cleanup отзывает все вкладки/администраторов | Только собственные ticket_id, каскад на session; late response тоже отзывается по ID | PortalSPage; console/identity.go; session-s.md |
| Expiry зависит от часов клиента | Удалены Date.now и локальное решение expiry; тесты принимают даты 2000 и 2099, серверный expired даёт отказ | parseTicket, component checks, session-s.md |
| Vitest/jsdom отсутствуют в bun.lock; конфликт bun test | Сохранены необходимые DOM-тестам devDependencies; тесты переименованы в portal-checks/*.checks.ts[x], Vitest запускается явно; bun.lock требует обновления Bun | package.json, vitest.portal-s.config.ts; ограничения ниже |
| Marker без plugin ID | Требуется llm-guard + точный marker; ID показан перед Open | isPortalSMenu, PluginResourcePage, unit checks |
| RememberPassword меняется при монтировании | Только после Open и видимого пояснения | PortalSPage, component checks |
| Failed renewal теряет правки | Frame остаётся с warning, только pending ticket отзывается; retry не добавлен, чтобы не повторять credential после отказа | PortalSPage, component checks |
| Теряется префикс reverse proxy | Сохранён pathname apiBase; добавлен тест /cpa/ | managementURL, unit checks |
| Ненадёжный iframe.onError | Удалён; используется ready/ack timeout | PortalSPage |
| Английские строки без i18n | Отложено: текущий патч оставляет фиксированные английские сообщения; потребуется перенос в locale keys при upstream-интеграции | PortalSPage, statusErrors |
| Scopes не показаны | Показываются перед Open; набор всё ещё задаёт trusted server | PortalSPage |
| Недостающие проверки границы | Добавлены sandbox/referrerpolicy, чистый src после ack, storage spies, неверный ready/source, renewal timeout и точный revoke | portal-checks |

## Патч

- Экспорт: `/home/user/llmguard-research/mc-patches-export/0001-feat-plugins-bridge-scoped-console-portal-with-one-t.patch`.
- Копия: [0001-feat-plugins-bridge-scoped-console-portal-with-one-t.patch](../mc-patches/0001-feat-plugins-bridge-scoped-console-portal-with-one-t.patch).
- Размер: **34507 bytes / 961 строк**, **7 файлов, 864 additions / 2 deletions**.
- SHA-256: `936c546c34a96a29fdbce2d3a7c1edf6827334f1945784d8836b258941091f29`.
- Единственный MC-коммит пересобран через commit --amend; package-lock.json и dist отсутствуют в патче.

| Файл MC | Изменение |
|---|---|
| src/features/plugins/PluginResourcePage.tsx | Выбор S по ID и metadata marker, 8 строк |
| src/features/plugins/PortalSPage.tsx | Handshake, iframe, issuance, renewal, точный revoke и UI |
| src/features/plugins/portalSBridge.ts | Descriptor/ticket validation, origin/source/nonce, fixed endpoints |
| portal-checks/portalSBridge.checks.ts | 9 unit-тестов границы протокола |
| portal-checks/portalSPage.checks.tsx | 9 React/jsdom component-тестов |
| vitest.portal-s.config.ts | Явный изолированный runner |
| package.json | test:portal-s, devDependencies vitest/jsdom |

## Проверки

Node `v26.13.1`, npm `12.2.3`. Bun не установлен и не устанавливался.
Зависимости были установлены через npm с дисковым cache; в этой итерации новых
зависимостей не добавлялось. Из постоянного клона MC выполнены:

```sh
npm run test:portal-s
npm run build
npx --cache /home/user/llmguard-research/npm-cache-s5 eslint src/features/plugins/PortalSPage.tsx src/features/plugins/portalSBridge.ts src/features/plugins/PluginResourcePage.tsx portal-checks/portalSBridge.checks.ts portal-checks/portalSPage.checks.tsx vitest.portal-s.config.ts
git diff 3866a16 HEAD --check
```

- Vitest: **2 files / 18 tests passed**, 6.28 s, exit 0.
- Build (tsc && vite build): exit 0, 1047 modules, Vite build 4.63 s;
  dist/index.html 4026.89 kB, gzip 1307.61 kB.
- Прежнее предупреждение Vite: __dirname в vite.config.ts несовместим с будущим
  default native config loader; конфигурация upstream не менялась.
- ESLint и source diff --check: exit 0.
- Prettier применён ко всем изменённым TS/TSX/config/checks.

Покрыты чужие origin/source/instance/nonce, недоступный listener, серверный expired,
неверный descriptor, отсутствие автоматического retry/echo, logout, late ticket
после connection switch, точный renewal и его timeout, отсутствие ticket в DOM,
атрибуты sandbox/referrerpolicy, отсутствие прямых записей bridge в storage.
Auth-store в component checks замокан: переписывание настоящего persist и полная
интеграция меню не проверены в браузере. isPortalSMenu проверен отдельно.

Из рабочей копии llm-guard выполнены:

```sh
cd console
gofmt -l .
GOCACHE=/home/user/llmguard-research/gocache-s3 GOTMPDIR=/home/user/llmguard-research/gotmp-s3 go vet ./...
GOCACHE=/home/user/llmguard-research/gocache-s3 GOTMPDIR=/home/user/llmguard-research/gotmp-s3 go test ./...
```

Gofmt пуст, vet exit 0, tests: `ok github.com/andreeyka/llm-guard/console 0.011s`.
В Go изменён только комментарий RevokeRequest, фиксирующий каскадный отзыв.

Экспорт проверен без изменения исходного снимка:

```sh
git -C /home/user/llmguard-research/Cli-Proxy-API-Management-Center apply --check /home/user/llmguard-research/mc-patches-export/0001-feat-plugins-bridge-scoped-console-portal-with-one-t.patch
cmp /home/user/llmguard-research/mc-patches-export/0001-feat-plugins-bridge-scoped-console-portal-with-one-t.patch docs/research/engine-extraction/mc-patches/0001-feat-plugins-bridge-scoped-console-portal-with-one-t.patch
```

Обе команды exit 0; apply проверен на базе 3866a16. Whitespace контекстных строк
самого format-patch сохранён без изменения; source/docs diff --check чистый.

### Тестовый стек и lockfile

Штатные npm test и verify вызывают Bun, существующие тесты используют bun:test.
Готового DOM harness в MC нет, а Bun недоступен. Поэтому оставлены Vitest/jsdom
для реально выполненных React lifecycle/component checks; перенос только unit
части на bun:test не устранил бы нужду в DOM и сделал бы её непроверенной здесь.
Файлы *.checks.ts[x] не соответствуют стандартным *.test/spec маскам Bun и
подключаются только explicit Vitest include. Это предотвращает захват Vitest API
обычным bun test, но сам Bun/verify здесь не запускался.

Для воспроизведения доступным npm:

```sh
npm install --package-lock=false --cache /home/user/llmguard-research/npm-cache-s5
npm run test:portal-s
npm run build
```

**bun.lock не обновлён, потому что Bun недоступен.** Перед frozen-lockfile CI
в среде с проектной версией Bun нужно выполнить `bun install`, закоммитить
изменённый bun.lock и проверить `bun run verify` и `bun run test:portal-s`.
Frozen install с текущим патчем не объявляется рабочим. Установка Bun из сети
не выполнялась; npm-lock не подменяет lockfile проекта.

## Что реализовать стороне консоли (S13)

1. Resource menu plugin ID llm-guard с точным description marker и safe fallback.
2. GET `/v0/management/llm-guard/portal-s`: schema/instance/listener_url/scopes
   из trusted config, management auth, negotiated plugin schema >= 6.
3. POST `/v0/management/llm-guard/ticket`: binding, grants, server TTL 60 s,
   TicketWire, атомарный одноразовый store общий с listener.
4. POST `/v0/management/llm-guard/ticket/revoke`: ticket_id каскадно отзывает
   derived session даже после consume/expiry ticket; связь хранится до session
   expiry. AllForSubject только явное admin-действие, subject определяет server.
5. Listener с чистым URL отправляет ready/nonce точному parent origin; принимает
   ticket postMessage только от parent с allowlisted MC origin, выполняет
   own-origin exchange на session TTL 15 min. Никакого fragment bootstrap.
6. Status/renewal с точными schema/instance/nonce; server проверяет expiry,
   origin и revocation; API используют scoped bearer без management key.
7. HTTPS, no-store/no-referrer, frame-ancestors allowlist MC; deployment MC
   разрешает listener в frame-src, redirect на иной origin запрещён.

## Интеграционные ограничения и риск обновления

Прежний вывод о несовместимости v8/v0 был ошибочным и снят после проверки
CPA dbe641f: internal/api/server_management.go:24 вызывает registerManagementV8Routes;
server_management_v8.go:13 задаёт /v8/management, строки 21–27 регистрируют config,
65–71 — plugins. Одновременно существуют v0-маршруты. Login/config/list MC
3866a16 имеют соответствующие v8 endpoints, compatibility-слой им не требуется.
Plugin-owned routes остаются только под /v0/management (pluginhost/management.go),
поэтому bridge использует v0. Это проверка исходников, не runtime e2e.

Полный browser/CPA/MC e2e, TLS/CSP и настоящий auth persist требуют listener S13
и здесь не выполнены. Отдельно остаются Bun lockfile/verify и локализация строк.
Риск обновления MC: PluginResourcePage, captureConnection/revision, auth-store
persist/subscribe, styles и menus могут измениться; rebase требует 18 checks,
tsc/build, Bun verify после lockfile update и browser e2e. Патч не меняет общие
экраны auth и не добавляет test runner в production bundle.

Ломающее изменение протокола: первоначальный fragment handshake заменён ready →
ticket postMessage; cleanup требует ticket_id cascade вместо all_for_subject.
S13 должен реализовать актуальный session-s.md до совместного запуска.
Коммиты локальные с идентичностью владельца; push, fork и PR не выполнялись.
Общие снимки и стенды не удалялись и не изменялись.
