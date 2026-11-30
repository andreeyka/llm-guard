# S5 — мост Management Center для scoped portal S

Дата: 2026-11-30. Ветка llm-guard: `andreeyka/s3-console-contract`.
Постоянный клон MC: `/home/user/llmguard-research/mc-patches`.
База MC: `3866a16`, ветка `llmguard/portal-s-bridge`, коммит
`51df7f4dd72743f4419415b8b41bd73d2a4ddfeb`.

## Результат

Сделан точечный patch existing PluginResourcePage: menu с точным metadata
`description: "llmguard.portal_s.v1"` открывает компонент PortalSPage вместо
CPA resource iframe. Выбран прямой iframe на HTTPS listener; новая вкладка
не реализована, задание допускает один из способов.

Почему marker в description: CPA dbe641f экспортирует RegisteredPluginMenu
только с Path/Menu/Description. Дополнительное поле portal_s потребовало бы
патча CPA, который для S не предусмотрен. Признак согласован в обновлённом
[session-s.md](../../../console/session-s.md); description marker не содержит URL
или secrets. Название menu остаётся человекочитаемым, обычные menus не меняются.

MC получает server-configured listener URL и scopes защищённым GET descriptor,
показывает destination, по Open portal S генерирует случайный nonce и выпускает
ticket с существующим captured API client. В iframe передаётся только TicketWire
во фрагменте URL, как требует новое задание координатора. Первоначальный запрет
fragment из S3 заменён этим профилем; изменён только первый handshake.
Фрагмент не передаётся HTTP-серверу и в Referer; listener должен сразу удалить
его через history.replaceState. Management key не передаётся listener.

Bridge проверяет отдельный HTTPS origin, отсутствие URL credentials/query/
fragment в descriptor, schema/instance/audience/nonce/expiry ticket, точный
event.source и event.origin. Он не использует URL от iframe для API-вызовов.
Все credential-bearing requests идут на фиксированные endpoints origin CPA.
CaptureConnection и revision guard закрывают late response после смены login.

При выборе S existing auth-store получает rememberPassword=false: persisted
объект перезаписывается без management key. Bridge не читает storage и не
добавляет туда ticket/credential. Если пользователь сохранял ключ до открытия
S, нельзя утверждать, что он никогда не был на диске; новый путь отключает это
сохранение, оставляя in-memory ключ для management API. Общий экран входа не
переписан, состояние rememberPassword меняется только при входе в S.

Есть понятные сообщения для invalid origin/config, expired ticket, отказа
exchange и недоступного listener/TLS/CSP. Cross-origin iframe не даёт надёжно
различить сеть и frame-ancestors denial: после 15 s без status ack показывается
общее честное сообщение. На ошибку выдачи, включая 401, нет автоповтора ключа;
raw server error bodies не показываются. Frame удаляется при ошибке/logout.

После ready через 14 минут выпускается новый билет с новым nonce и передаётся
postMessage с точным targetOrigin. Повторные ready не отодвигают таймер.
На cleanup/navigation/logout/error выполняется best-effort revoke текущего
server-derived subject, pinned к issuing connection. Это может отозвать другие
вкладки этого subject; серверные TTL остаются fallback при сетевом отказе.

## Патч

- Экспорт: `/home/user/llmguard-research/mc-patches-export/0001-feat-plugins-bridge-scoped-console-portal-with-one-t.patch`.
- Копия: [0001-feat-plugins-bridge-scoped-console-portal-with-one-t.patch](../mc-patches/0001-feat-plugins-bridge-scoped-console-portal-with-one-t.patch).
- Размер после поправки координатора: **29545 bytes**, 7 файлов,
  **743 additions / 2 deletions**; package-lock.json исключён из MC-коммита.
- Dev dependencies jsdom/vitest и скрипт test:portal-s сохранены.
- SHA-256: `1192cdb695f75a1907afac6a1fcc4c053042c6087df5337c0f877a9ee808c4e2`.

Затронутые файлы MC:

| Файл | Изменение |
|---|---|
| src/features/plugins/PluginResourcePage.tsx | Переключение по metadata marker, 8 строк |
| src/features/plugins/PortalSPage.tsx | Компонент, lifecycle, ticket issuance, iframe/status/renewal/revoke |
| src/features/plugins/portalSBridge.ts | Валидация descriptor/ticket/origin, nonce, fixed URLs, fragment serialization |
| tests/portalSBridge.test.ts | 6 unit-тестов protocol boundary |
| tests/portalSPage.test.tsx | 8 React/jsdom component-тестов |
| vitest.portal-s.config.ts | Изолированный runner без bun |
| package.json | test:portal-s, dev dependencies vitest/jsdom |

Build output dist и npm lockfile не коммитились. MC использует bun.lock;
он не обновлён для новых devDependencies, потому что bun недоступен.
Перед frozen-lockfile установкой через bun потребуется обновить bun.lock
в среде с bun. Существующие экраны/сервисы auth не переписывались. Снимки в общих каталогах не изменялись и не удалялись.

## Проверки

Node `v26.13.1`, npm `12.2.3`; bun не установлен и не устанавливался.
Установка через `npm install --cache /home/user/llmguard-research/npm-cache-s5`,
затем `npm install --save-dev vitest jsdom --cache /home/user/llmguard-research/npm-cache-s5`.
Все dependency downloads и npx использовали дисковый npm cache.

Из постоянного клона MC:

```sh
npm run type-check
npm run test:portal-s
npm run build
npx --cache /home/user/llmguard-research/npm-cache-s5 eslint src/features/plugins/PortalSPage.tsx src/features/plugins/portalSBridge.ts src/features/plugins/PluginResourcePage.tsx tests/portalSBridge.test.ts tests/portalSPage.test.tsx vitest.portal-s.config.ts
git diff --cached --check
```

Результаты:

- TypeScript: exit 0; production build повторно включает tsc для финального кода.
- Vitest: **2 files / 14 tests passed**, 2.56 s, exit 0.
- ESLint изменённых TS/TSX/config/tests: exit 0.
- Vite 8.4.0: 1047 modules, built 10.04 s; dist/index.html 4026.08 kB,
  gzip 1307.36 kB; exit 0. Есть прежнее предупреждение про __dirname в
  vite.config.ts при будущем native config loader.
- npm install сообщил 2 moderate audit findings и blocked optional install
  script @parcel/watcher; build прошёл, массовые dependency upgrades не делались.
- git diff --cached --check в MC: чисто.

Первый component test выявил ограничение jsdom: iframe.referrerPolicy property
не реализовано, хотя HTML referrerpolicy attribute присутствует. Это отдельно
воспроизведено на чистом JSDOM; тест проверяет реальный attribute.

Проверяемые отрицательные сценарии: чужие origin/window/instance/nonce,
просрочка/неверный TTL, неверный token, credential URL, extra response properties,
недоступный listener, отказ issuer без retry/echo, logout, late ticket после
connection switch, renewal с новым nonce/точным targetOrigin.

Экспорт проверен на исходном снимке без его изменения:

```sh
git -C /home/user/llmguard-research/Cli-Proxy-API-Management-Center apply --check /home/user/llmguard-research/mc-patches-export/0001-feat-plugins-bridge-scoped-console-portal-with-one-t.patch
```

База подтверждена `3866a16`, apply --check exit 0. Копия патча побайтно совпадает
с экспортом (cmp exit 0). Root git diff --check для самого .patch отмечает
пробелы строк контекста и стандартную подпись format-patch: это синтаксис
артефакта, сохранённый без изменения; документация и исходники проходят check. Обычный `npm test` всё ещё
запускает upstream bun:test suite; он не запускался, не выдаётся за проверенный.
Реальные браузерные/CSP/TLS/CPA end-to-end тесты требуют listener S13 и здесь
не запускались. Go-модули не менялись, Go-тесты не требовались.

## Что реализовать стороне консоли (S13)

1. Resource menu с marker, публичным safe fallback и человекочитаемым Menu.
2. GET `/v0/management/llm-guard/portal-s`: `{schema:1, instance_id,
   listener_url, scopes}` из trusted config; management authentication.
   Это MC-specific bootstrap, не новая общая операция UITransport.
3. POST `/v0/management/llm-guard/ticket`: TicketIssueRequest → TicketWire,
   management authority, grants, binding и одноразовый store TTL 60 s.
4. POST `/v0/management/llm-guard/ticket/revoke`: boolean all_for_subject,
   subject/instance выводятся сервером; атомарный отзыв с учётом in-flight issue.
5. Listener bootstrap читает `#llmguard_portal_s=...`, стирает fragment,
   обменивает на own-origin `/ticket/exchange` и ограниченную сессию 15 min.
   Ticket не попадает в telemetry/storage, full management key отсутствует.
6. Status protocol и postMessage renewal из session-s.md: exact parent/MC origin,
   schema/instance/nonce, bounded ack, обновление/отзыв старой сессии.
7. HTTPS listener, no-store/no-referrer, CSP frame-ancestors allowlist MC;
   deployment MC разрешает listener в frame-src. Нельзя редиректить listener
   на другой origin. Bearer API S не обслуживается public CPA resources.

## Интеграционные ограничения и риск обновления

Прежний вывод о несовместимости v8/v0 был ошибочным и снят после повторной
проверки снимка CPA dbe641f. internal/api/server_management.go:24 вызывает
registerManagementV8Routes; internal/api/server_management_v8.go:13 задаёт
/v8/management, строки 21–27 регистрируют config, строки 65–71 — plugins.
Одновременно существуют v0-маршруты. Поэтому login/config/list MC 3866a16
имеют соответствующие v8 endpoints на этой паре снимков; compatibility-слой
для них не требуется. Plugin-owned management routes остаются только под
/v0/management (internal/pluginhost/management.go:19,121–147), и fixed v0 URL
моста корректны. Это проверка исходного кода, не новый runtime e2e тест: для
полного SSO всё ещё необходим listener S13 и браузерные проверки TLS/CSP.

Риск при обновлении MC: hooks PluginResourcePage, API captureConnection/revision,
auth-store persist/subscribe и формат menus могут измениться; rebase сопровождается
повторным выполнением 14 тестов, tsc/build и проверкой actual routes.
Metadata marker использует существующее description поле; если CPA введёт native
portal metadata, migration требует явного protocol version. Этот patch проверен
через npm; bun.lock не обновлён из-за отсутствия bun, frozen bun install для
новых devDependencies не проверен. Новый dev runner не попадает в production bundle.

Коммиты локальные с идентичностью владельца; push, fork и PR не выполнялись.

## Повторная сдача после поправок координатора

MC-коммит пересобран через commit --amend, экспорт и копия заменены.
Повторный git apply --check на 3866a16 прошёл; размеры, SHA-256 и состав
файлов выше относятся к новому экспорту. Production-код, tests и package.json
не менялись относительно проверенной версии; повторная сборка не требовалась.
Ошибочный блокер также удалён из docs/console/session-s.md.
