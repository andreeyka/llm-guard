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

Стенд создаёт журнал с тестовым email, открывает control plane `policyctl`
(`policy.db` и локальные неподписанные тестовые rule-sets из `policyctltest.WriteBuiltin`,
без сети), поднимает HTTPS L и два HTTPS origin для M/MC и S на свободных
портах. L и S обслуживают Portal API v2 под `/api/`, UI L — под `/`, UI S —
под `/console/`. Адреса записываются в `urls.json`. MC здесь —
минимальный родитель, повторяющий ready/ticket/status и скрытый до ACK iframe.
Не использовать стенд с пользовательскими данными или ключами.

В другом терминале с тем же `PORTAL_BROWSER_DIR`:

```sh
node console/ui/browser.mjs
```

Проверяются вход, сохранение cookie L после reload, opt-in reveal, переходы по
экранам Zinc-консоли (таблица ниже), переключатели Playground, настройки
безопасности и экспорт YAML v2 в `#/settings`, конструктор правил, memory-only
credential M, embedded-шапка S без «Выйти», postMessage S и каскадный отзыв.
Снимок — `deep.png`. После проверки завершить процесс стенда через SIGTERM.

## Экраны и маршруты

UI — hash-маршруты `#/<раздел>/<id>/<вкладка>/<деталь>`; все запросы данных идут
в Portal API v2 относительно `base_path` (`/api/` на L и S,
`/v0/management/llm-guard/` на M), см. [contract.md](contract.md#транспорт-и-маршруты-portal-api-v2).

| Маршрут | Экран | Операции API |
| --- | --- | --- |
| Шапка (на всех экранах) | 4 раздела (`Обмены`, `Правила`, `Проверка`, `Настройки`), индикатор статуса и обновлений rule-sets; кнопка `Выйти` только в standalone (в embedded/S скрыта, зарезервирован отступ `.embedded` справа) | `GET status` |
| `#/flows`, `#/flows/<flow>/<tab>` | обмены, левый тулбар (`Раскрыть значения`, фильтры) и карточка обмена | `GET flows`, `GET facets`, `GET flow`, `GET flow-body`, `GET flow-conversation`, `GET hit-snippet` |
| `#/flows?rule=<id>` | срабатывания правила | `GET rule-hits` |
| `#/rules`, `#/rules?group=<id>` | Master-Detail каталог по группам и правилам, полоса всей группы (`Вся группа` и `Чем заменять`) и построчные dropdown-переключатели | `GET rules`, `PUT rules/group-action`, `PUT rules/action`, `PUT rules/group-mask`, `PUT rules/mask` |
| `#/rules?view=exceptions` | исключения политики (редактируемые) и rule-sets (только чтение) | `GET`/`POST`/`DELETE exceptions` |
| `#/rules?view=rulesets` | наборы правил: подписки rule-sets, проверка, предпросмотр, применение, откат, manifest | `GET`/`POST`/`DELETE rulesets`, `POST rulesets/check`, `POST rulesets/preview`, `POST rulesets/apply`, `POST rulesets/rollback`, `POST rulesets/manifest` |
| `#/rules?view=health` | диагностика каталога (конфликты, затенённые/мёртвые правила, стоимость) | `GET rules/health`, `GET rule-costs` |
| `#/rules/<id>`, `#/rules/<id>/versions/<revision>` | устройство правила (шаблон или словарь, наборы данных, `mask`, примеры), переключатели, аналитика и YAML-версия из журнала | `GET rule-detail`, `GET rule-analytics`, `GET`/`PUT rule-verdicts`, `GET rule-version` |
| `#/rules/builder` (`?id=`, `?copy=`, `?sample=`) | визуальный конструктор и Live Playground (кнопка `+ Своё правило`) | `GET builder/meta`, `GET custom-rule`, `POST builder/preview`, `POST builder/backtest`, `PUT`/`DELETE custom-rule` |
| `#/rule-report` | анализ правил по журналу | `GET rule-report`, `GET rule-costs` |
| `#/playground` | проверка текста через каталог (`Как настроено сейчас \| Маркер \| Псевдоним \| Затереть`), маскированный и восстановленный текст, разбор правил | `POST playground` |
| `#/settings` | KPI журнала (диск, потери, подробная статистика, оповещения), безопасность хоста и экспорт/импорт YAML v2 | `GET policy`, `GET stats`, `GET alerts`, `PUT policy/security`, `GET policy/export`, `POST policy/import` |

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
проверяет embedded-шапку без `Выйти`, API `/api/` с bearer и сохранение
S-сессии после двух изменений debug CPA, переходит в M, проверяет каталог
правил и кнопку `+ Своё правило` (и embedded-шапку без `Выйти`), дожидается
отзыва билета и проверяет HTTP 401 прежней сессии. Reload MC должен
вернуть пустой вход: S5 удалил запомненный ключ. Management key не должен
появиться в запросах listener. Снимок — `cpa-s.png`.

Оба сценария используют `ignoreHTTPSErrors` только для самоподписанных
сертификатов стенда. Они не подтверждают доверие production CA, работу Safari
или Firefox и скрытые вкладки в течение всех 15 минут. Однократность, TTL,
каскадный отзыв, права, Origin, CSRF и lifecycle отдельно проверены Go HTTP-тестами.

При S13_CONSOLE_KEY сценарий настоящего CPA дополнительно входит в L напрямую
и проверяет HttpOnly/Secure cookie и восстановление после reload.
