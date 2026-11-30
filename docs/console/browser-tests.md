# Проверки портала в браузере

`console/ui/transport.test.mjs` проверяет клиентский адаптер и postMessage без
браузера: `node --test console/ui/transport.test.mjs` (Node 26).

Для headless-проверок нужны Playwright и Chromium. Скрипты принимают путь к
модулю через `PLAYWRIGHT_MODULE` (по умолчанию `playwright`), путь браузера через
`CHROMIUM_PATH`, каталог артефактов через `PORTAL_BROWSER_DIR`.

## Изолированный стенд L/M/S

Из корня репозитория запустить в отдельном терминале:

```sh
export PORTAL_BROWSER_DIR=/path/to/disk/portal-browser
go run -p 1 ./console/portal/testdata/browser.go
```

Стенд создаёт журнал с тестовым email, поднимает HTTPS L и два HTTPS origin для
M/MC и S на свободных портах. Адреса записываются в `urls.json`. MC здесь —
минимальный родитель, повторяющий ready/ticket/status и скрытый до ACK iframe.
Не использовать стенд с пользовательскими данными или ключами.

В другом терминале с тем же `PORTAL_BROWSER_DIR`:

```sh
node console/ui/browser.mjs
```

Проверяются вход, сохранение cookie L после reload, opt-in reveal, переходы по экранам, редактирование и повторная
загрузка правила, memory-only credential M, postMessage S и каскадный отзыв.
Снимок — `deep.png`. После проверки завершить процесс стенда через SIGTERM.

## Настоящие CPA и MC

`console/ui/cpa-browser.mjs` работает с собранным MC из ветки
`llmguard/portal-s-bridge` и CPA с установленным плагином. Нужен отдельный
тестовый instance `stand`, TLS на CPA и listener, разрешённый MC origin и
scopes S `[read,reveal]`. Задать `MC_URL`, `CPA_URL`, `LISTENER_URL` без завершающего
slash и `CPA_TEST_KEY` с тестовым management key. Начальный язык MC — English.

```sh
node console/ui/cpa-browser.mjs
```

Сценарий входит в MC с Remember password, открывает настоящее меню S,
проверяет API с bearer и сохранение S-сессии после двух изменений debug CPA, переходит в M, проверяет каталог/доступность редактора,
дожидается отзыва билета и проверяет HTTP 401 прежней сессии. Reload MC должен
вернуть пустой вход: S5 удалил запомненный ключ. Management key не должен
появиться в запросах listener. Снимок — `cpa-s.png`.

Оба сценария используют `ignoreHTTPSErrors` только для самоподписанных
сертификатов стенда. Они не подтверждают доверие production CA, работу Safari
или Firefox и скрытые вкладки в течение всех 15 минут. Однократность, TTL,
каскадный отзыв, права, Origin, CSRF и lifecycle отдельно проверены Go HTTP-тестами.

При S13_CONSOLE_KEY сценарий настоящего CPA дополнительно входит в L напрямую
и проверяет HttpOnly/Secure cookie и восстановление после reload.
