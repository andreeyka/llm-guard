# Portal browser tests

`console/ui/transport.test.mjs` tests the client adapter and postMessage
without a browser: `node --test console/ui/transport.test.mjs` (Node 26).

Headless tests need Playwright and Chromium. The scripts take the module path
from `PLAYWRIGHT_MODULE` (default `playwright`), the browser path from
`CHROMIUM_PATH`, and the artifact directory from `PORTAL_BROWSER_DIR`.

## Isolated L/M/S test bench

From the repository root, run in a separate terminal:

```sh
export PORTAL_BROWSER_DIR=/path/to/disk/portal-browser
go run -p 1 ./console/portal/testdata/browser.go
```

The test bench creates a journal with a test email, opens the `policyctl`
control plane (`policy.db` and local unsigned test rule-sets from
`policyctltest.WriteBuiltin`, no network), and starts HTTPS L and two HTTPS
origins for M/MC and S on free ports. L and S serve Portal API v2 under
`/api/`, the L UI under `/`, and the S UI under `/console/`. The addresses
are written to `urls.json`. MC here is a minimal parent that replays
ready/ticket/status and keeps the iframe hidden until the ACK. Don't use the
test bench with user data or keys.

In another terminal with the same `PORTAL_BROWSER_DIR`:

```sh
node console/ui/browser.mjs
```

The tests cover sign-in, L cookie persistence after reload, opt-in reveal,
navigation across the Zinc console screens (table below), Playground toggles,
host security settings and YAML v2 export in `#/settings`, the rule builder,
memory-only M credentials, the embedded S header without `Выйти` (Sign out),
S postMessage, and cascading revocation. The screenshot is `deep.png`. After
the check, stop the test bench process with SIGTERM.

## Screens and routes

The UI uses hash routes `#/<section>/<id>/<tab>/<detail>`; all data requests
go to Portal API v2 relative to `base_path` (`/api/` on L and S,
`/v0/management/llm-guard/` on M); see
[contract.md](contract.md#transport-and-routes-portal-api-v2).

| Route | Screen | API operations |
| --- | --- | --- |
| Header (on all screens) | 4 sections (**Flows** (`Обмены`), **Rules** (`Правила`), **Playground** (`Проверка`), **Settings** (`Настройки`)), status and rule-set update indicator; the `Выйти` (Sign out) button only in standalone (hidden in embedded/S, with a reserved `.embedded` right margin) | `GET status` |
| `#/flows`, `#/flows/<flow>/<tab>` | exchanges, the left toolbar (`Раскрыть значения` (Reveal values), filters), and the exchange card | `GET flows`, `GET facets`, `GET flow`, `GET flow-body`, `GET flow-conversation`, `GET hit-snippet` |
| `#/flows?rule=<id>` | rule hits | `GET rule-hits` |
| `#/rules`, `#/rules?group=<id>` | master-detail catalog by groups and rules, a whole-group strip (`Вся группа` (Whole group) and `Чем заменять` (Replace with)), and per-row dropdown toggles | `GET rules`, `PUT rules/group-action`, `PUT rules/action`, `PUT rules/group-mask`, `PUT rules/mask` |
| `#/rules?view=exceptions` | policy exceptions (editable) and rule-set exceptions (read-only) | `GET`/`POST`/`DELETE exceptions` |
| `#/rules?view=rulesets` | rule-sets: rule-set subscriptions, check, preview, apply, rollback, manifest | `GET`/`POST`/`DELETE rulesets`, `POST rulesets/check`, `POST rulesets/preview`, `POST rulesets/apply`, `POST rulesets/rollback`, `POST rulesets/manifest` |
| `#/rules?view=health` | catalog diagnostics (conflicts, shadowed/dead rules, cost) | `GET rules/health`, `GET rule-costs` |
| `#/rules/<id>`, `#/rules/<id>/versions/<revision>` | rule structure (pattern or dictionary, datasets, `mask`, examples), toggles, analytics, and the YAML version from the journal | `GET rule-detail`, `GET rule-analytics`, `GET`/`PUT rule-verdicts`, `GET rule-version` |
| `#/rules/builder` (`?id=`, `?copy=`, `?sample=`) | visual builder and Live Playground (the `+ Своё правило` (+ Custom rule) button) | `GET builder/meta`, `GET custom-rule`, `POST builder/preview`, `POST builder/backtest`, `PUT`/`DELETE custom-rule` |
| `#/rule-report` | rule analysis based on the journal | `GET rule-report`, `GET rule-costs` |
| `#/playground` | checking text against the catalog (`Как настроено сейчас \| Маркер \| Псевдоним \| Затереть`: As configured now \| Marker \| Alias \| Redact), masked and restored text, rule breakdown | `POST playground` |
| `#/settings` | journal KPIs (disk, losses, detailed statistics, alerts), host security settings, and YAML v2 export/import | `GET policy`, `GET stats`, `GET alerts`, `PUT policy/security`, `GET policy/export`, `POST policy/import` |

## Real CPA and MC

`console/ui/cpa-browser.mjs` works with an MC built from the
`llmguard/portal-s-bridge` branch and a CPA with the plugin installed. You
need a separate test instance `stand`, TLS on CPA and the listener, an
allowed MC origin, and S scopes `[read,reveal]`. Set `MC_URL`, `CPA_URL`, and
`LISTENER_URL` without a trailing slash, and `CPA_TEST_KEY` to a test
management key. The initial MC language is English.

```sh
node console/ui/cpa-browser.mjs
```

The scenario signs in to MC with Remember password, opens the real S menu,
checks the embedded header without `Выйти`, the `/api/` API with a bearer,
and S session persistence after two CPA debug changes, then switches to M,
checks the rule catalog and the `+ Своё правило` button (and the embedded
header without `Выйти`), waits for ticket revocation, and checks HTTP 401 for
the previous session. Reloading MC must return an empty sign-in form: S5
removed the remembered key. The management key must not appear in listener
requests. The screenshot is `cpa-s.png`.

Both scenarios use `ignoreHTTPSErrors` only for the test bench's self-signed
certificates. They don't confirm trust in a production CA, Safari or Firefox
behavior, or hidden tabs over the full 15 minutes. One-time use, TTL,
cascading revocation, permissions, Origin, CSRF, and the lifecycle are
verified separately by Go HTTP tests.

With S13_CONSOLE_KEY set, the real CPA scenario also signs in to L directly
and checks the HttpOnly/Secure cookie and recovery after reload.
