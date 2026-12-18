# llm-guard plugin for CLIProxyAPI

The `github.com/andreeyka/llm-guard/plugins/cliproxy` module is a c-shared plugin for CLIProxyAPI (CPA) v8.1.8 (`linux/amd64`, `darwin/arm64`, `darwin/amd64`). It masks secrets and personal data in model requests through the public API of the `engine/` engine ([contract](../engine/contract.md)) and restores them in responses, including streamed ones.

Status: the plugin runs on the real engine (stages S7 and S12) and on the same control plane as the proxy (`console/policyctl`). Rules come only from external YAML rule-sets (`rulesets`) and console rules, the runtime policy is stored in `data_dir/policy.db`, and the default budget is `engine.DefaultBudget()`. If no rule-set is enabled, or at least one of them fails to load or validate, the plugin rejects all traffic (fail-closed; there is no fallback catalog). On both stock and patched CPA, the provider sees markers and the client receives the original values in all four protocols, buffered and streamed.

## Contents

- [Requirements](#requirements)
- [Deploying from a clean checkout](#deploying-from-a-clean-checkout)
- [Installation](#installation)
- [Architecture](#architecture)
  - [Exchange ownership](#exchange-ownership)
  - [Strict mode](#strict-mode)
- [Refusal rules](#refusal-rules)
- [Configuration](#configuration)
  - [History (conversation continuations)](#history-conversation-continuations)
  - [Attempts](#attempts)
  - [Events](#events)
- [Policy and rules (control plane)](#policy-and-rules-control-plane)
- [Management API](#management-api)
- [Quiesce and shutdown](#quiesce-and-shutdown)
- [Known limitations](#known-limitations)
- [End-to-end test bench](#end-to-end-test-bench)
- [Migration](#migration)
  - [Unified control plane (policy.db and rule-sets)](#unified-control-plane-policydb-and-rule-sets)
  - [v0.1.0 audit](#v010-audit)
  - [S12 review and the rules pipeline](#s12-review-and-the-rules-pipeline)
  - [Credential identity (S4c)](#credential-identity-s4c)
  - [S12 → after the S9 and S8 reviews](#s12--after-the-s9-and-s8-reviews)
  - [S7 → S12](#s7--s12)
- [Portal L, M, and S (S13)](#portal-l-m-and-s-s13)
  - [Registration confirmation](#registration-confirmation)

## Requirements

| Item | Requirement |
| --- | --- |
| CPA | v8.1.8 (`dbe641f`), linux/amd64. Other SDK versions change often (02 §2.7) and have not been tested |
| Build | Go 1.26.10+, cgo (gcc) |
| Mandatory protection | CPA `dbe641f` with the patch set `plugins/cliproxy/patches/cpa/0001–0009` (see "Deploying from a clean checkout"). On stock CPA, an unloaded or broken plugin lets traffic through unmasked |
| Memory | about 26 MB for the `.so` and about 50 MB idle; masking a 1.6 MB body takes hundreds of megabytes of peak memory |

What each patch provides (files in `plugins/cliproxy/patches/cpa/`, applied in order on top of `dbe641f`):

| File | Patch | What it gives the plugin |
| --- | --- | --- |
| 0001 | (a) `required` | 503 refusal if the plugin is not loaded, disabled, broken, or its hook failed |
| 0002 | (b) route attestation | strict mode, `execution_attempt` for `BindAttempt` |
| 0003 | (d) caller chain skip | coexistence with another "router + executor" plugin without endless ping-pong |
| 0004 | (b') `route_operation` | masking of Gemini countTokens instead of 501 |
| 0005 | (c) `EndOfStream`/`Bodies` | stream tail on the fallback path |
| 0006 | (d') a nested call does not return to the caller's executor | complements (d) |
| 0007 | S4c credential identity (`0da3b96c` in the research branch) | continuation history without manual setup: Backend = `credential_namespace#credential_id` of the selected credential |
| 0008 | S4d management route registration results (`a8b4e247`) | `portal_registration=host_confirmed`: the host itself confirms each M/S portal route |
| 0009 | S4e uninspectable routes (`06d80c90`) | with `required`, routes that bypass the plugin (alpha search, live/realtime, tunnel, Muse Code) return 403 `uninspectable_route`; exceptions go in `plugins.allow-uninspectable-routes` |

The minimal host for history without manual attestation is 0001–0007. The fully tested host for the portal and for closing bypass routes is 0001–0009. Stock v8.1.8 does not report identity (see "History").

## Deploying from a clean checkout

This recipe is for the owner: from an empty directory to CPA with the plugin in
protection mode. The patches live in this repository; publishing them upstream
is not required and has not been done. Below, `$LLMGUARD` is the llm-guard
checkout and `$WORK` is the working directory.

**1. CPA host: `dbe641f` + patches.**

```sh
git clone https://github.com/router-for-me/CLIProxyAPI.git "$WORK/cpa"
cd "$WORK/cpa"
git checkout -b llmguard dbe641f              # v8.1.8, the only tested host
git am "$LLMGUARD"/plugins/cliproxy/patches/cpa/00*.patch   # 0001…0009 in order
git log --oneline dbe641f..HEAD | wc -l       # 9
go build -o "$WORK/bin/cli-proxy-api" ./cmd/server
```

After `git am`, the `llmguard` branch contains 9 commits on top of `dbe641f`, and
its tree is `332f5eb` (`git rev-parse HEAD^{tree}`); the host builds (verified
in S19 and in the final release check, Go 1.26.10).
The minimal host for history is `git am` of 0001–0007 only: it then lacks
portal registration confirmation (0008) and closing of bypass routes (0009);
see "Known limitations". For production, apply all nine.

**2. Plugin.** Build only through `build.sh` (version script, no exported
`sqlite3_*`, reproducible `.so`); for Go and cgo, see "Requirements".

```sh
cd "$LLMGUARD/plugins/cliproxy"
scripts/build.sh "$WORK/llm-guard.so"
install -D -m 0644 "$WORK/llm-guard.so" /srv/cpa/plugins/linux/amd64/llm-guard.so
install -d -m 0700 /srv/llm-guard
sha256sum "$WORK/llm-guard.so"                # record it next to the CPA and Go versions
```

**3. CPA configuration: `required` and `strict`.** The production profile is a
patched host, a required plugin, and strict mode:

```yaml
plugins:
  enabled: true
  dir: /srv/cpa/plugins
  # allow-uninspectable-routes: []   # 0009: open a route that bypasses the plugin only deliberately
  configs:
    llm-guard:
      enabled: true
      required: true          # 0001: no ready plugin means 503; 0009: bypass routes get 403
      data_dir: /srv/llm-guard
      strict: required        # only an attested route into our executor (0002); count_tokens gets 501
      # strict: auto          # compatibility: strict mode with attestation, otherwise the conservative scheme
      rulesets:               # seed an empty policy.db; the token lives in the CPA process environment
        - {id: core-secrets, type: remote, url: 'https://raw.githubusercontent.com/andreeyka/llm-guard-rules/main/rules/core-secrets.yaml', token_env: LLM_GUARD_RULES_TOKEN, update_interval: 6h, enabled: true}
        - {id: pii-ru, type: remote, url: 'https://raw.githubusercontent.com/andreeyka/llm-guard-rules/main/rules/pii-ru.yaml', token_env: LLM_GUARD_RULES_TOKEN, update_interval: 6h, enabled: true}
      bootstrap: {provider_credentials: block}
      history: {store: sqlite, ttl: 24h}
      journal: {store: console, capture: originals, max_body_bytes: 131072, max_findings: 512, include_finding_values: true}
```

`strict: required` gives the strict guarantee but returns 501 for `count_tokens`;
`strict: auto` also masks it in the before hook. Later hooks of other plugins
must be trusted (see "Trust boundary"). The CPA process needs the
`LLM_GUARD_RULES_TOKEN` variable (a GitHub token with read access to
`andreeyka/llm-guard-rules`): the first start downloads and validates the
rule-sets; after that they are read from the `data_dir/rulesets/` cache. The
`data_dir/keys/*` keys are created on first start; back them up separately from
the databases.

**4. Expected state after start.** `GET /v0/management/llm-guard/status`
(with the CPA management key; with the portal enabled, `/plugin-status`):

| Host | `ready` | History (`history.identity`) | Portal (`portal_registration`) | Bypass routes |
| --- | --- | --- | --- | --- |
| 0001–0009, `required: true` | true | `host` after the first request with credential attestation (`none` before it) | `host_confirmed` (0008), health 200 | 403 `uninspectable_route` |
| 0001–0007 | true | `host`, as above | `unconfirmed` → after the first management request `self_checked`, on a mismatch `route_conflict` | open, as on stock |
| stock `dbe641f` | true | `manual` with `history.backend`, otherwise `none` with a warning | same as 0001–0007 | open |
| any, ABI schema < 6 | true | — | M and S closed, `incompatible_plugin_schema`; L works | — |

Without `required`, an unloaded plugin on any host lets traffic through
unmasked; the bench scenario `required-missing` checks this.

**5. Test bench.** End-to-end check of the same set (see "End-to-end test bench"):

```sh
export CPA_STOCK_REPO="$WORK/cpa" STAND="$WORK/stand"   # required
# defaults: CPA_STOCK_REF=dbe641f, CPA_PATCHED_REPO=$CPA_STOCK_REPO, CPA_PATCHED_REF=llmguard
export GOCACHE="$WORK/gocache" GOTMPDIR="$WORK/gotmp"   # optional
"$LLMGUARD"/plugins/cliproxy/scripts/e2e.sh      # EXPECT=mask, all scenarios: all checks passed
```

The bench builds CPA through `git archive` from the given refs and does not
modify the trees. Ports are `CPA_PORT` (18717) and `UP_PORT` (18700); the set is
`SCENARIOS` (all 14 scenarios by default; the list is in the header of `e2e.sh`).

**6. Management Center for model S.** The S ticket bridge is a separate MC patch,
`plugins/cliproxy/patches/mc/0001-feat-plugins-bridge-scoped-console-portal-with-one-t.patch`,
on top of Cli-Proxy-API-Management-Center `3866a16`:

```sh
git clone https://github.com/router-for-me/Cli-Proxy-API-Management-Center.git "$WORK/mc"
cd "$WORK/mc" && git checkout -b llmguard 3866a16
git am "$LLMGUARD"/plugins/cliproxy/patches/mc/0001-*.patch
npm install --package-lock=false && npm run test:portal-s && npm run build   # dist/index.html
install -D -m 0644 dist/index.html /srv/cpa/static/management.html
```

CPA serves `static/management.html` next to its config (or from the
`MANAGEMENT_STATIC_PATH` directory). To keep the host from replacing the patched
page with the stock one from GitHub, set
`remote-management.disable-auto-update-panel: true`. Without the MC patch,
models L and M work, and the "LLM Guard · Scoped" menu shows update
instructions. `bun.lock` is not updated in the patch (Bun was not tested,
S5 report): build with npm, as above.

## Installation

```sh
cd plugins/cliproxy
scripts/build.sh                   # linux -> llm-guard.so, macOS -> llm-guard.dylib
# Linux:
install -D -m 0644 llm-guard.so /srv/cpa/plugins/linux/amd64/llm-guard.so
# macOS (Apple Silicon / Intel):
# install -D -m 0644 llm-guard.dylib /srv/cpa/plugins/darwin/$(go env GOARCH)/llm-guard.dylib
install -d -m 0700 /srv/llm-guard            # data_dir: keys, policy.db, rule-set cache
```

`scripts/build.sh` is the only production build (on Linux it uses the `exports.map` version script and `nm -D`; on macOS, `-Wl,-S,-exported_symbol,_cliproxy_plugin_init` and `nm -gU`). The build is reproducible (`-trimpath`, empty Go build ID) and statically links SQLite (persistent history, S10) without exporting a single `sqlite3_*` symbol. A plain `go build -buildmode=c-shared` exports them, and two plugins with their own SQLite can conflict in one CPA process. If you download the `.dylib` through a browser on macOS, remove the quarantine attribute before running: `xattr -d com.apple.quarantine llm-guard*.dylib`.

On GitHub Actions, the `.github/workflows/release-plugin.yml` workflow runs when a `plugins/cliproxy/v*` tag is pushed (or on a manual `workflow_dispatch`). It builds artifacts for `linux/amd64`, `darwin/arm64`, and `darwin/amd64` and attaches them to the GitHub Release (bare `.so`/`.dylib` files plus `llm-guard_<ver>_<os>_<arch>.zip` archives and `checksums.txt` for the CPA Plugin Store).

Then add the `plugins.configs.llm-guard` section (see "Configuration") and restart CPA or wait for it to reload the config. The module requires `github.com/router-for-me/CLIProxyAPI/v8 v8.1.8`; the engine and console come in through `go.work` at the repository root during development and as published module versions in a release ([docs/release.md](../release.md)).

**Hot update.** Put the new version alongside under the name `llm-guard-v<version>.so` and change the config. CPA calls `plugin.quiesce` on the old copy; the plugin waits for current exchanges and streams (up to `limits.drain_timeout`) and only then confirms the replacement. If the wait times out, it returns an error and CPA keeps the old copy. Verified on the bench: a slow stream during the replacement reaches the client in full.

## Architecture

```text
model.route         → self for 4 formats and the generate operation; count_tokens → Handled:false
intercept_before    → Begin + Mask; Exchange and sha256 of the emitted body by (caller_scope, request_id)
intercept_after     → nothing, the body is not requested (omit_body_after)
executor.execute*   → find the Exchange by Metadata["request_id"], check format and sha256, Verify;
                      a second Mask is forbidden; host.model.execute[_stream] with the masked body;
                      Restore or Push → emit 0..N frames → Stream.Finish → emit the tail → close
response hooks      → fallback restoration, only if the executor did not take the exchange
request.complete    → Exchange.Finish(outcome) after the stream ends, cleanup
```

This is the conservative scheme: masking in the before hook covers cases where the executor is bypassed (our `Handled:false`, a router failure, another plugin's router winning). In these cases the request reaches the provider already masked.

**Trust boundary.** The guarantee applies to the body as it leaves our before hook. The body that arrives in our executor is additionally checked by sha256 and `Verify`. But on the fallback path (executor not called) and in a nested call, hooks of other plugins that run after ours can still modify the body, and the plugin no longer checks it. The conservative scheme assumes that trusted plugins do not add new sensitive values to the body after masking. Only an attested route into our executor (`strict`), together with a ban on modifying plugins on the host, gives the strict guarantee.

All four executor formats are declared: `openai`, `openai-response`, `claude`, `gemini`. If a format is not declared, CPA translates the body and passes the unmarked original to the executor (03 E5.4). The format, stream framing, and client error shape for each protocol are defined in one table, `internal/guard/formats.go`.

### Exchange ownership

Each exchange has an internal state machine: `prepared` → `executor` or `fallback`. The transition is atomic, so a response is never restored twice. An executor that gets an exchange in the `fallback` state refuses with 409. Every user of an exchange holds a reference to it: the hook call, the executor, stream forwarding, and **every engine operation still in progress**, including after the host has already received a deadline refusal. An exchange becomes terminal on `request.complete`, on a plugin refusal, or on `limits.exchange_ttl`. A terminal exchange with no references is finalized exactly once: `Stream.Finish` of the fallback stream, then `Exchange.Finish`, then the admission slot is released. `Exchange.Finish` never runs concurrently with an engine operation.

### Strict mode

Patch (b) of the local CPA branch adds `selected_executor`, `route_target_kind`, and `route_id` to metadata. If the host sends them, the plugin enables strict mode for the request on its own:

- the before hook does not mask; it only checks the attestation and pins the policy (`Begin`). If the route leads anywhere other than our executor, the request gets 403;
- the executor checks `route_id` and masks the `Payload` exactly once;
- fallback restoration does not work for such exchanges.

The `strict` setting:

| Value | Behavior |
| --- | --- |
| `auto` (default) | strict mode with attestation, otherwise the conservative scheme |
| `off` | always the conservative scheme |
| `required` | before hook without a body (`omit_body_before`); a request without attestation gets 403. Patched CPA only; on stock CPA every request gets 403 |

`count_tokens` always follows the conservative scheme: the body is masked in the before hook. In `required` mode the before hook has no body, so `count_tokens` gets 501.

## Refusal rules

| Point | Refusal |
| --- | --- |
| register / reconfigure | Registration always succeeds. On a configuration or engine error, the plugin rejects all traffic; on a failed reconfigure, the previous working runtime stays in place with policy, journal, and history unchanged. Reconfigure never touches `policy.db`. If registration failed, CPA would unload the plugin and let traffic through unmasked |
| model.route | Only `Handled:false`, no RPC error |
| intercept_before / after | Only `Terminate` with 4xx/5xx and a body in the client's format. CPA treats an RPC error as "pass through" (03 F1) |
| executor | `pluginabi.Error` with code `request_scoped`: CPA does not cool down or rotate the credential because of a plugin decision |
| stream after headers | `host.stream.close` with `error_detail`. An upstream disconnect is closed with `stream_truncated` and is never presented as a successful end |
| response hooks | The response stays as is. It contains only markers, no originals |
| panic | `recover` in every exported function, in the dispatcher, in every goroutine, and in cleanup callbacks. The response is that method's refusal. The last ABI barrier returns a pre-rendered method refusal, so even then a request hook responds with `Terminate` rather than an error envelope. `recover` does not protect against native memory faults (`C.free` on a foreign pointer) |

All background goroutines of the plugin start through a single helper; a panic it catches is counted as `panic:<name>` when the launch is given a counter.

Deadlines: `Begin`, `Mask`, and `Verify` use `limits.mask_timeout`; `Restore`, `StartStream`, and fallback stream operations use `limits.restore_timeout`. The executor stream is bounded by `stream_idle_timeout` (reset only by useful progress; empty keep-alive reads do not extend it) and `stream_timeout`. When a deadline expires, the host gets a refusal immediately, but the engine operation still belongs to the exchange: the slot and the exchange are released only when it actually returns, including after a late panic. The engine is not interrupted forcibly: its deadlines are cooperative, and background work is bounded by slots (one operation per exchange). On cancellation, deadline, and panic, the stream is always closed by `host.model.stream_close`. A cancellation that arrives while a nested stream is still opening is not lost.

A single validator checks engine results: `Deliver` and `Hold` are allowed only without a `Fault`, and `Hold` only without bytes and only for `Push`. The only exception is `PassUpstream`. Everything else, including unknown actions, is a refusal. The only allowed request action on success is `ForwardProtected`.

An unknown protocol gets 415, an unknown operation gets 501. There is no "pass through unprotected" mode.

## Configuration

The `plugins.configs.llm-guard` section in the CPA config.yaml. The plugin does not read the host keys `enabled`, `priority`, and `required`.

```yaml
plugins:
  enabled: true
  dir: /srv/cpa/plugins
  configs:
    llm-guard:
      enabled: true
      priority: 100
      required: true            # patched CPA only (patch (a)); stock silently ignores it
      data_dir: /srv/llm-guard  # required, clean absolute path only: keys, policy.db, rule-set cache
      strict: auto              # auto | off | required
      fallback: true            # fallback restoration in response hooks
      tenant: cliproxy
      rulesets:                 # subscriptions that seed an empty policy.db (the portal owns them afterwards)
        - id: core-secrets
          type: remote          # remote | local
          url: https://raw.githubusercontent.com/andreeyka/llm-guard-rules/main/rules/core-secrets.yaml
          token_env: LLM_GUARD_RULES_TOKEN   # private repository: bearer token from the environment
          update_interval: 6h   # 0 means manual only
          auto_apply: false     # true applies validated updates immediately
          enabled: true
      bootstrap:                # seeds an empty policy.db; the portal owns this afterwards
        # group_actions: {'*': observe} # action ceiling per group: enforce | observe | disabled
        # group_masks: {'*': alias}     # mask mode per group: token | alias | redact
        provider_credentials: allow  # allow | block: credentials the provider uses itself (MCP server token); not written to the journal
        observe_strict: false   # false (default): an observe-rule failure is recorded, masking stays in force; true means refusal
        audit_required: false   # true: every event is durably written to the journal before the exchange continues; requires journal.store: console
      cache: {max_bytes: 0, max_entries: 0, ttl: 0}   # masking cache; enabled when all three are > 0
      history:
        store: memory           # memory | sqlite | off
        ttl: 24h
        max_bytes: 268435456     # memory only: memory estimate limit, 256 MiB by default; > 0
        backend: ""             # history namespace; empty means continuations do not work
        path: history-v2.sqlite # sqlite only: absolute or relative to data_dir
        epoch: "1"              # sqlite only: current storage key epoch
        readers: 0              # these five limits are >= 0; 0 means the store defaults
        max_pairs: 0
        max_snapshot_bytes: 0
        max_entries_per_chain: 0
        max_entries_per_scope: 0
      journal:
        store: "off"            # off | console: the S8 console journal in dir
        dir: journal            # absolute or relative to data_dir; directory 0700
        key_dir: keys/journal   # encryption keys and fingerprint.key (default data_dir/keys/journal): absolute or relative to data_dir, outside dir; directory 0700, keys 0600
        key_epoch: "1"          # base journal key epoch, 1–64 characters [A-Za-z0-9_-]; changing it is a rotation (docs/console/journal.md)
        ttl: 720h               # journal record retention; negative values are forbidden, 0 means 30 days
        capture: metadata       # metadata | redacted | originals
        max_body_bytes: 0       # with store enabled: 0 for metadata, 131072 by default for redacted/originals
        max_findings: 512       # with store enabled: 512 by default
        include_finding_values: true  # with store enabled: true by default for metadata/originals (encrypted finding original and replacement), false for redacted
        queue: 1024             # event queue per attached sink
        audit_timeout: 5s       # audit_required: deadline for the durable write of one event
        audit_concurrency: 4    # audit_required: concurrent durable writes
      limits:
        max_exchanges: 1024
        mask_timeout: 30s
        restore_timeout: 30s
        stream_idle_timeout: 5m
        stream_timeout: 60m
        drain_timeout: 30s
        exchange_ttl: 2h
        cleanup_timeout: 5s
        budget:                 # on top of engine.DefaultBudget(); 0 means the engine value
          max_body_bytes: 33554432
          scan_bytes: {base: 0, per_kib: 0, hard_cap: 0}
```

The budget comes from `engine.DefaultBudget()` (single source; [contract, "Budget"](../engine/contract.md#budget)); fields you set override only themselves. `mask_timeout` and `stream_idle_timeout` from `limits` are also passed to the engine as cooperative deadlines.

The EndpointID for rules with `scope.endpoints` comes from the engine registry `engine.DefaultEndpoint`: `openai-chat`, `openai-responses`, `anthropic-messages`, `gemini-generate`/`gemini-stream`, and `compatible` for count_tokens. A rule written for the proxy selects the same traffic in CPA.

The top-level keys `mode`, `style`, `rules`, `failure`, and `provider_credentials`
are removed: a configuration that contains them is rejected with a hint
(`config: rules was removed; use rulesets (subscriptions) and console custom
rules` and so on), and the plugin rejects all traffic. The hint goes to the CPA
host log and to the `config_errors` status field (see "Diagnosing a refusal"
below). `bootstrap` and `rulesets` apply only to an empty `policy.db`: after the
first start, security, group and rule actions and mask modes, rule builder
rules, exceptions, and subscriptions are changed in the portal (`policy.db`,
schema v2), and reconfigure does not overwrite them.
CLIProxyAPI always refuses what cannot be masked and file operations, and does
not support changing the host telemetry policy: the plugin does not accept
`on_unsupported: pass`, `file_operations: allow`, or `telemetry != mask`.

Database file directories (including `data_dir` for `policy.db`) must not allow
writes by the group or others (`chmod 700 <data_dir>` is recommended);
`journal.dir` requires permissions no broader than `0700`. These directories and
database files cannot be symlinks. Database files must have permissions no
broader than `0600`; otherwise opening is rejected, and permissions are not
fixed automatically. All directories on the path to the database, including
ancestors of the parent directory, must not be writable by the group or other
users. The helper checks only the immediate parent; SQLite reopens the path, so
an ancestor writable by others leaves a substitution window (TOCTOU).

`data_dir/keys/marker.key` holds the marker key: 32 bytes, permissions 0600. The `data_dir/keys` directory must be a real directory with permissions no broader than 0700; symlinks to the directory and to key files are rejected. The key is created on first start and never appears in the status or in events.

Management Center sees only the initial settings through `ConfigFields`: `data_dir`, `strict`, `fallback`, `tenant`. Rule-sets, limits, and budgets are set in YAML; the policy (security, groups and rules, exceptions) is set in the portal.

### History (conversation continuations)

By default `engine.MemoryStore` is attached, with cleanup every min(TTL, 1 min).
`history.max_bytes` caps the estimate of memory held by history (default
268435456 bytes, 256 MiB). With `store: memory`, explicitly set zero and
negative values are not allowed. The estimate counts pair snapshots, metadata,
response IDs, and renewals with fixed overhead; it is not a limit on total
process memory. On overflow, whole chains with the earliest expiry are evicted
(the ones published or renewed longest ago); their continuations get
`missing_parent`. If an updated chain is itself larger than the budget,
Publish/Renew returns `history_unavailable` without changing the store.
The budget is shared by the store instance: there are no per-scope or per-tenant
quotas. One client can exhaust it and evict other clients' older chains, after
which their continuations get `missing_parent`.

Publishing and loading history require a `Backend`, a provider and credential
namespace, so that responses from one account are not continued in another.

**Patched CPA (S4c).** After each credential selection, the host reports `credential_id` (`cred_` + 128 bits of HMAC-SHA256 of the credential seed under the host key, without the secret), `credential_provider`, and `credential_namespace` (provider, OpenAI-compatible provider name, base URL). After hooks receive them in metadata, and our executor receives them in the `host.model.execute*` response (the `credential` field of the last attempt). The exchange Backend is `credential_namespace#credential_id/<format>`:

- The credential is selected after Mask, so before Mask the plugin binds a temporary Backend, and the StateStore wrapper resolves it by exchange. Loading the parent searches for the response among the attested Backends of this client and format: exactly one match, otherwise a refusal, with no guessing. The Backend found is pinned as the parent's Backend.
- History is published under the credential of the **last** attempt. When credentials are cycled (`sk-bad` → `sk-fake`), each attempt has its own identity, and pairs from another attempt do not mix.
- A continuation served by a different credential than its parent gets a terminal refusal, 409 `continuation_credential_mismatch`. In the executor the response is not restored and not delivered. On the fallback path, the after hook refuses with `TerminateScope: credential`, and CPA tries the next credential.
- Attested Backends (non-secret: namespace and keyed hash) are stored in `data_dir/history-backends`, so continuations keep working after a restart with `history.store: sqlite`.

**Stock CPA.** There is no identity. The explicit fallback is `history.backend: <name>`: an operator attestation that all upstream credentials of this CPA share one response ID space (for example, one provider account). The status shows `history.identity: manual` and a warning. Without `history.backend`, responses are not published and continuations are rejected (`identity: none`, with a warning in the status).

**Host identity key.** CPA stores it in `<auth-dir>/credential-identity.key` (256 bits, 0600, created on first start). Include this file in backups together with the auth files. If it is lost or replaced, every `credential_id` changes and stored history becomes unavailable: continuations of old conversations are refused, as with a key rotation. The same happens if upstream CPA changes what goes into the identity seed (for example, in an update that changes `selected_auth_index`). Before updating CPA, check this in the notes for patch 09c; otherwise treat the update as a history rotation.

`history.store: sqlite` is the S10 persistent store (`console/store`, [state.md](../console/state.md)): SQLite, AES-256-GCM, key epochs, HMAC indexes, per-scope quotas. No plaintext Tenant, Client, Backend, response IDs, or pair values are stored on disk. The plugin runs background maintenance (Prune, Rewrap); errors appear in the status as `history_maintenance_error`. The code `history_key_rotation_required` means the epoch budget was exhausted during Publish/Renew and the history key must be rotated. History survives a CPA restart and a hot plugin replacement.

Keys are not taken from YAML. Three independent random 32-byte keys live in `data_dir/keys`, each in its own regular file with mode 0600, created on first start. The directory must have permissions no broader than 0700; symlinks to the directory and to keys are rejected. The file type, permissions, and length are checked on the open descriptor, including during concurrent key creation:

| File | Purpose |
| --- | --- |
| `marker.key` | marker HMAC (engine) |
| `history-index.key` | installation index master key; cannot be changed without an offline rebuild |
| `history-epoch-<epoch>.key` | storage key of one epoch |

Rotation: set a new `history.epoch`. The plugin creates the key, the store re-encrypts live chains in the background, and the old epoch file remains for reading. You can delete it only when no references to the epoch remain (`EpochReferences` of the store). A database backup is useless without the key files and dangerous together with them.

Other stores are attached through `guard.RegisterStateStore(name, factory)`.

### Attempts

`execution_attempt` from the after hook (patch (b)) is bound through `Exchange.BindAttempt`. A retry with a different number (credential cycling on the fallback path) keeps the first binding and is counted in `attempt_unbound:attempt_mismatch`: the exchange was masked once.

### Events

The engine emits `request`, `response`, and `finish` events to the plugin's EventSink. The plugin fans them out to attached sinks (`(*guard.Plugin).AddEventSink(name, sink)`).

`journal.store: console` attaches the S8 console journal (`console/journal`) as one of the sinks: exchange records with status, endpoint, format, timing, rule versions, and findings (up to `max_findings`, 512 by default). Finding values are stored as journal fingerprints (Fingerprinter) and, with `include_finding_values: true` (the default for `metadata` and `originals`), as encrypted originals and replacements for `reveal`, without storing bodies in `metadata` mode. Request and response bodies are stored only with `capture: originals` / `redacted` (up to 128 KiB each by default). The journal is attached to the sinks only when a configuration candidate is accepted; a rejected candidate does not route events to it. The journal is opened once per process: a change of `journal.dir` takes effect after a CPA restart (counter `journal_reconfigure_ignored`), changes of `journal.capture` and `include_finding_values` apply on the fly on `reconfigure`, and `journal.store: off` closes an open journal immediately after draining its queue. If the journal fails to open, traffic keeps flowing (fault `journal_unavailable` in the status). Each sink gets its own bounded queue of `journal.queue`; on overflow, the event is dropped and counted. `journal.capture` decides what goes into an event (by default only metadata and findings, no bodies).

**Audit (`audit_required`: `bootstrap.audit_required` or "Host security settings" in the portal).** The exchange continues only after each of its events is committed to the journal: a synchronous SQLite transaction with `synchronous=FULL` (commit to stable storage). At most `journal.audit_concurrency` writes run at once, each within `journal.audit_timeout`. If a write does not finish in time, the request is refused and the response is aborted (Abort, per the EventSink contract). The mode requires `journal.store: console` (for `bootstrap.audit_required`, a configuration error otherwise), and any attached sink without a durable mode makes the audit impossible, which means refusal. The journal without audit writes asynchronously, but also with `synchronous=FULL`: an acknowledged commit is not lost on power failure.

## Policy and rules (control plane)

The plugin opens the same control plane as the proxy (`console/policyctl`), with
`host_kind=cliproxy`:

| Path | Contents |
| --- | --- |
| `data_dir/policy.db` | a single `policy_state` document, schema v2 (`console/policystore`): optimistic locking by `expected_version`, YAML v2 export/import |
| `data_dir/rulesets/` | YAML rule-set cache by SHA-256, `current`/`previous`/`available` index, ETag |
| `data_dir/keys/` | marker key and history keys |

Policy layers: rule-sets in subscription order, then the console layer
`console-custom.yaml` (rule builder rules and exceptions). Rule overlaps are
resolved by the schema v4 `tier`/`priority`/`merge` and do not depend on layer
order ([engine contract](../engine/contract.md#rule-schema-v4)), and rule
actions are computed with a 3-level precedence (explicit rule > explicit group
override > YAML action capped by `group_overrides["*"]`, including
`bootstrap.group_actions`). Every change (a portal edit, an import, an applied
rule-set update) compiles a single engine policy and publishes it to the
**running** engines (`policyctl.Engines`): history, cache, and keys are kept,
and each exchange stays on the policy it started with (`Begin` pins it). A
compilation or publication error keeps the previous policy (counter
`policy_not_applied:<code>`; a successful publication is `policy_published`).

The EndpointID for rules with `scope.endpoints` is a value of the engine registry `engine.DefaultEndpoint` (see "Configuration").

**Rule-sets.** The scheduler checks subscriptions with `update_interval > 0`;
an update it finds waits in the portal's **Rules** → **Rule-sets** section
(`Правила` → `Наборы правил`, `#/rules?view=rulesets`: preview with diff and
catalog audit, apply, rollback); with `auto_apply: true` it is applied
immediately.
An offline restart reads the validated cache; a cold start without network or
without `LLM_GUARD_RULES_TOKEN` (when `token_env` is set) loads no rules, and the
plugin rejects all traffic.

`portal.*` parameters are validated before the engine and journal change: an
invalid candidate on reconfigure is rejected with the counter
`reconfigure_rejected:portal_invalid`, and the previous runtime, policy, journal,
and portal keep working. On first start, a portal error leaves LLM traffic with
masking enabled and is marked as `portal_unavailable`. An activation failure
after the candidate is accepted (for example, the console service is unavailable
or the port is taken) closes the previous portal with a separate
`limits.drain_timeout` budget; after that, remaining connections are closed
forcibly.

The TLS certificate and `portal.tls_key` are read once while preparing the
candidate, each at most 1 MiB. The key must be a regular file with no group
write and no permissions at all for others (`perm & 0o027 == 0`): `0600` and
`0640` are allowed; `0644` and `0660` are rejected. Symlinks to TLS files are
allowed; the opened final file is checked. This supports certbot and Kubernetes
Secrets symlinks. For a Kubernetes Secret, the standard `defaultMode: 0644` does
not work for `tls_key`: set `defaultMode` or `items[].mode` to `0400`, `0440`,
`0600`, or `0640` and make sure the process has access as the owner or as an
allowed group. Change the mode in the Secret volume manifest, not with `chmod`
inside a read-only mount. For example, a Pod spec fragment with a group that is
allowed to read the key:

```yaml
spec:
  securityContext:
    runAsUser: 1000
    runAsGroup: 1000
    fsGroup: 1000
  containers:
    - name: cliproxy
      image: your-cliproxy-image
      volumeMounts:
        - name: portal-tls
          mountPath: /etc/llm-guard/tls
          readOnly: true
  volumes:
    - name: portal-tls
      secret:
        secretName: portal-tls
        defaultMode: 0440
```

Set `portal.tls_cert: /etc/llm-guard/tls/tls.crt` and
`portal.tls_key: /etc/llm-guard/tls/tls.key`. The certificate and key pair is
validated before the candidate is accepted and is used without being read again.

**Diagnosing a refusal.** For `config_invalid`, look for the `configuration
rejected` line in the CPA host log or for the `config_errors` field in the
status: one line per error with the key name and the reason; for removed keys,
with a replacement hint (`config: bootstrap.mode was removed; use ...`).
Configuration values never appear there: no URLs, no paths, and no secret
pasted into the wrong key by mistake (for example, a token in `token_env`). On
first start, a plugin with such a configuration rejects all traffic. A rejected
reconfigure keeps the previous configuration (counter
`reconfigure_rejected:config_invalid`), and `config_errors` explains why the new
one was not applied. The field disappears as soon as CPA sends a configuration
without errors.

For `engine_unavailable`, look for the `engine unavailable` line in the CPA host
log: it contains the refusal code and the cause of a database file/history error
(for example, a `chmod 700` hint); for rule and compilation errors only the code
is written, and when there is a layer error, a separate `layer` field with the
file name, without diagnostic text or rule values.

**Reconfigure.** CPA calls `plugin.reconfigure` every time it applies its configuration. Reconfigure changes only host settings and process resources and **never overwrites `policy.db`**: `bootstrap` and `rulesets` only seed an empty database. If process resources did not change (`data_dir`, `history.*`, `cache`, `journal.store`/`dir`), the engines are reused: the current `policy.db` policy is recompiled with the new budget (`limits.budget`) and capture (`journal.capture` and limits) through `policyctl.PrepareSettings` and published; in-memory continuations are not lost. A change of resources builds a new control plane and engines over the same `data_dir`; the old ones close when the exchanges pinned to them finish. If the policy does not compile with the new settings, the whole candidate is rejected (`reconfigure_rejected:<code>`), and the previous runtime keeps working. A successful publication of the policy, cfg, runtime, and journal attachment happens under the shared exchange admission lock.

## Management API

Management routes only; they require the CPA administrator key. CPA resource routes are not protected (03 F3), so the plugin does not register them.

| Method | Path | Response |
| --- | --- | --- |
| GET | `/v0/management/llm-guard/status` | readiness, refusal reason, errors of the last received configuration (`config_errors`), policy version and revision, attestation, active exchanges (plugin and engine), history, counters (refusals by code, `partial`, `pass_upstream_bytes`, `stream_hold`, `stream_pending_bytes_max`, `attempt_bound`), operation timing (`begin`, `mask`, `verify`, `restore`, `start_stream`, `stream`: count, avg_ms, max_ms), and events (by kind, findings, sinks with dropped events). No secrets |
| GET | `/v0/management/llm-guard/health` | 200 if the plugin is ready and not draining, otherwise 503 |

The extension point for the portal (S13) is `(*guard.Plugin).AddManagement(guard.ManagementEndpoint{...})` before `plugin.register`.

## Quiesce and shutdown

The drain check and slot acquisition are one decision under one lock: once quiesce begins, no exchange starts. `plugin.quiesce` waits up to `limits.drain_timeout` for all slots of the current and retired runtimes to be released: exchanges, streams, late engine operations. If the wait fails, quiesce returns the error `quiesce_timeout`, and CPA does not proceed with the plugin replacement (CPA treats a nil response as confirmation). Re-registration clears the drain.

`shutdown` (the C export and `plugin.shutdown`) is final. After a failed drain, it finishes the remaining exchanges as failed, cancels their streams, and waits another `cleanup_timeout`. The engine is closed only if the work has actually finished; otherwise it stays open. The engine of a runtime retired on reconfigure closes after the exchanges pinned to it finish, with no deadline.

## Known limitations

- **Exchange at a reconfigure boundary.** An exchange admitted before the commit can call `Begin` after it and get the new consistent policy with the old runtime settings (`strict`, `tenant`, `limits`, `history`). Pinning `Begin` to a runtime revision requires a separate engine API change.

- **On stock CPA, the fallback path loses the stream tail.** If a request bypassed the executor, the held tail is lost: stock CPA interceptors have no end-of-stream event (03 F2). No secret leaks, but the text is truncated. Patch (c) of the local CPA branch adds the `EndOfStream` call and the `Bodies` field. The plugin declares `response_stream_interceptor_end`, emits the tail on that call, and emits frames one by one through `Bodies`. For a stock host, the same frames are duplicated concatenated in `Body`. `EndOfStream` arrives both on a clean end and before an upstream error, and carries no cause. So the engine is told of a conservative `UpstreamFailure` end (`end_cause_unknown`): held upstream bytes are delivered as is, but a clean end is not claimed and history is not published. Patch (c) needs to carry the end cause.
- **Gemini countTokens** gets 501 on stock CPA: in `model.route` it cannot be told apart from generation (09 G7). When the host sends `route_operation`, the request is treated as count_tokens and masked in the before hook.
- **Two "router + executor" plugins** on stock CPA bounce a nested call between each other endlessly (09 G2): no secret leaks, but the request never finishes. Patch (d) fixes this. In strict mode, a route attested into another plugin's executor gets 403; this is strict mode policy. With `strict: off`, the request is masked and restored on the fallback path.
- **Unknown content part types are rejected** (S9 core change): a part of an unknown type gets 422; previously its text went to the provider unread. Claude `document` with a text source and nested `tool_result` text are read and masked after the S9 fixes (verified on the bench). A new media type without text is added to the `protocol.mediaParts` registry.
- **History on stock CPA requires `history.backend`** (see "History"). On patched CPA with S4c, manual attestation is not needed.
- **Clients without an API key** (empty `caller_scope`) have no trusted history scope: responses are not published and continuations are rejected (`backend_required`), instead of sharing an anonymous history.
- **The status warns** about unknown configuration keys (typos like `audit_requird` are ignored but visible in `warnings`) and about an `id` that does not match the CPA plugin ID (two copies: `id` must match the `.so` name, and `data_dir` must differ).
- **Changing the credential identity key or seed** in CPA makes old history unavailable.
- **Two llm-guard copies in one CPA** are two "router + executor" plugins. On stock CPA they call each other recursively until admission slots run out: after 12–18 s the request gets 503, with no leak. On patched CPA (patch (d)), two copies work if both have `strict: off`.
- **Strict mode does not speed up masking**: Mask runs once in any mode, only in different places. In `auto`, the body additionally crosses the ABI in the before hook. `strict: required` removes only that body transfer (a few milliseconds per 100 KB). Measurements are in the S12 report, section "Speed".
- **Other plugins** with a higher priority see the original body before our before hook (03 E5(e)).
- **Without patch (a) `required`**, an unloaded or broken plugin lets traffic through unmasked. Only the host side can fix this.
- **CPA routes that bypass the plugin.** Some CPA client routes send content upstream without calling the plugin's interceptors and executor: Codex Alpha Search (`/v1/alpha/search`, `/backend-api/codex/alpha/search`), Codex live and realtime (`/v1/live*`, `/v1/realtime*`, WebRTC and WebSocket), the `/v1/tunnel` tunnel, and Muse Code (`/muse-code/search`, `/muse-code/browser_open`). The plugin does not see these requests and cannot protect them.
  - **Stock CPA:** the routes work as usual, and content goes to the provider unmasked, even in strict mode. If you do not need them, close them on the deployment side (reverse proxy, path filter) or do not give clients keys that use them.
  - **Patched CPA (`git am` 0001–0009 per the "Deploying from a clean checkout" recipe, patch 0009):** while llm-guard is configured with `required: true`, these routes return `403` with `"type": "uninspectable_route"` before the handler. Without `required`, behavior is the same as on stock CPA. If the feature is needed and the owner accepts that it runs without masking, the route can be opened explicitly: `plugins.allow-uninspectable-routes: ["/v1/realtime/sessions"]` (path patterns as in CPA).
  - The list was checked against CPA v8.1.8. After a CPA update, the `TestClientRouteInventory` test from patch 0009 fails on every new unclassified route.

## End-to-end test bench

```sh
plugins/cliproxy/scripts/e2e.sh              # EXPECT=mask (default): all scenarios
EXPECT=refuse plugins/cliproxy/scripts/e2e.sh  # refusal checks only (broken engine)
plugins/cliproxy/scripts/e2e.sh selftest     # validator self-test, no CPA
plugins/cliproxy/scripts/e2e.sh bench        # end-to-end overhead, 100 KB / 1.6 MB
```

The script builds the `.so`, a fake upstream (`internal/e2e/fakeup`), and CPA from a `dbe641f` snapshot and from the patch branch. `CPA_STOCK_REPO` (a CPA clone) and `STAND` (the build and run directory) are required; the patched host defaults to the `llmguard` branch of the same clone (see "Deploying from a clean checkout", step 5). The `selftest` self-check needs no variables. Sources are extracted through `git archive`; the trees themselves are not modified. The script then runs these scenarios:

- 8 formats (4 protocols, buffered and streamed) on stock and patched CPA;
- claude count_tokens and gemini countTokens;
- a fragmented stream without a final event, and a disconnect inside a marker;
- `strict: required` on stock CPA;
- patched CPA with `required`, and a missing required plugin;
- another plugin's after hook that modifies the body (a space and re-insertion of the secret);
- two-router ping-pong on stock and patched CPA;
- hot replacement of the `.so` during a slow stream;
- management routes.

Each case checks that the secret did not reach the upstream, that the provider sees markers, and that the response text assembled per protocol equals the original.

## Migration

### Unified control plane (policy.db and rule-sets)

- The keys `mode`, `style`, `provider_credentials`, `failure`, and `rules` are removed (together with `rules.builtin`, `rules.layers`, packs, and the remote source). The plugin rejects a configuration that contains them. Replacement: `rulesets` (subscriptions to external YAML rule-sets) and `bootstrap.{group_actions, group_masks, provider_credentials, observe_strict, audit_required}`; `style.aliases: true` → `bootstrap.group_masks: {'*': alias}`. The `bootstrap.mode` key was removed in v0.6.0; for it and for `mode`: `observe` → `bootstrap.group_actions: {'*': observe}`, `redact` → `bootstrap.group_masks: {'*': redact}`, and `mask` is the default behavior, so delete the key. The keys `bootstrap.mask_style`, `bootstrap.alias_domain`, and `bootstrap.profile` are removed too: actions and mask modes are set on groups and rules, and the fictitious domain suffix is set with the generator's `domain_suffix` parameter in the rule.
- `bootstrap` and `rulesets` seed only an empty `data_dir/policy.db`. Change an existing policy in the portal or by import (`POST policy/import`); editing YAML and reconfigure do not change it.
- There is no built-in catalog anymore: without an enabled and validated rule-set, the plugin rejects all traffic. Set `LLM_GUARD_RULES_TOKEN` in the CPA environment for the private repository `andreeyka/llm-guard-rules`.
- The files `data_dir/rules/*.yaml`, `data_dir/mask-style`, rule history in `data_dir`, and `(*guard.Plugin).Rules()` are no longer used; create your own rules in the portal's rule builder or publish them as your own YAML rule-set.
- Portal API v2: the L/S listener API is `/api/` (instead of the old versioned prefix), and M is `/v0/management/llm-guard/`.

### v0.1.0 audit

- `plugins/cliproxy/scripts/build.sh ./out.so` now writes the result relative to the caller's current directory, not the `plugins/cliproxy` directory. For the old location, pass `./plugins/cliproxy/out.so` from the repository root. The build supports checkout paths with spaces and commas.
- PL-6: atomic reconfigure through `guard.Engine.Prepare` and the lazy function `Resources.Fingerprinter`. Policy publication is now done by `policyctl.Controller` (`SetPublisher`, `PrepareSettings`).
- An invalid `portal.*` on reconfigure now rejects the whole candidate before the runtime, policy, and journal change (`reconfigure_rejected:portal_invalid`); the previous portal stays available. On first start, `portal_unavailable` is kept without disabling LLM traffic.
- Negative `journal.ttl`, `history.readers`, `history.max_pairs`, `history.max_snapshot_bytes`, `history.max_entries_per_chain`, and `history.max_entries_per_scope` now cause a configuration error.
- Check the permissions of `portal.tls_key`: `0600` and `0640` are allowed; group write and any access by others are forbidden (`perm & 0o027 != 0`). For a regular file, run `chmod 640 <tls_key>` or `chmod 600 <tls_key>` if needed. For a Kubernetes Secret, set `defaultMode`/`items[].mode` to `0400`, `0440`, `0600`, or `0640` in the volume manifest (example above): the standard `0644` is rejected, and `chmod` inside a read-only mount does not work. Symlinks to TLS files do not need to change.

- A `data_dir/keys` directory accessible to the group or other users is now rejected: before updating, run `chmod 700 <data_dir>/keys`. `marker.key`, `history-index.key`, and `history-epoch-*.key` must be regular 32-byte files with permissions no broader than 0600. Replace symlinks to the directory and key files with a real directory and files, keeping the original key bytes; do not generate new keys for existing history.

- The self-check on stock CPA checks all registered routes; a single conflict closes the M/S management and resource routes with `503`, including requests with `X-Management-Key`.

### S12 review and the rules pipeline

- `audit_required` (then `failure.audit_required`, now `bootstrap.audit_required`) means a durable synchronous write and requires `journal.store: console`; previously it only queued the event. New keys: `journal.audit_timeout`, `journal.audit_concurrency`.
- `plugin.reconfigure` no longer recreates the engine when resources are unchanged.
- Clients without an API key no longer share a common history.
- Keys with permissions broader than 0600 are rejected.

### Credential identity (S4c)

- The history Backend is the credential identity attested by the host. `history.backend` is now only a fallback for stock CPA; on patched CPA it is used only until the host sends an identity.
- Conversations published earlier under `history.backend` cannot be continued after switching to patched CPA: the parent is found under the manual Backend, but an attested credential serves it, and the continuation gets 409. Treat the switch as a history rotation. New responses are published under the credential identity.
- A continuation on a different credential now gets 409 `continuation_credential_mismatch`.

### S12 → after the S9 and S8 reviews

- `failure.observe_best_effort` is removed. It is replaced by `observe_strict` (now `bootstrap.observe_strict` and a security setting in the portal) with the opposite meaning and the opposite default: observe is now best-effort by default (an observe-rule failure is recorded in Coverage and the event, and masking stays in force). If you relied on strict-by-default behavior, set `observe_strict: true`. The old key is rejected as a configuration error (the plugin is not ready and refuses traffic) so that the change of meaning does not go unnoticed: delete it.
- New `journal.store: console` (default `off`) with `journal.dir` and `journal.ttl`.
- Claude `document` with a text source and `tool_result` no longer get 422.

### S7 → S12

- The plugin masks (previously the engine stub refused everything).
- The budget is `engine.DefaultBudget()` plus overrides; EndpointID comes from the engine registry.
- Continuation history requires `history.backend`; `history.store: sqlite` is the persistent store.
- The production `.so` is built only with `scripts/build.sh`.

## Portal L, M, and S (S13)

The shared UI is available through the L listener, the M page on CPA resource
routes, and the S iframe with a one-time ticket. Configuration in
plugins.configs.llm-guard:

```yaml
journal:
  store: console
portal:
  enabled: true
  instance_id: production-a
  management_origin: https://cpa.example.org
  remember_login: false        # true enables the "Remember key" (Запомнить ключ) checkbox by default in M
  listen: 127.0.0.1:9082
  listener_url: https://console.example.org/console/
  key_env: LLM_GUARD_CONSOLE_KEY
  tls_cert: /etc/llm-guard/console.crt
  tls_key: /etc/llm-guard/console.key
  scoped: true
  scopes: [read]
  mc_origins: [https://mc.example.org]
```

L requires a separate key from the environment, at least 32 bytes long, even on
loopback. The URL must match TLS; S requires HTTPS and a separate MC origin. For
M-only, listen can be omitted. L UI: /console/, API: /api/ (Portal API v2). M
opens through the LLM Guard menu at the exact
/v0/resource/plugins/llm-guard/console/index.html; each asset is registered
separately. Data goes through /v0/management/llm-guard/… .
The CPA key is entered in M and by default stays only in page memory; if you
check `Запомнить ключ` ("Remember key") on the login form (or set
`portal.remember_login: true` as the default), the validated key is stored in
the browser's `localStorage` until you click `Выйти` ("Sign out") or a `401`/`403`
response arrives. The LLM Guard · Scoped menu uses the marker
llmguard.portal_s.v1 and the S5 bridge; an old MC shows update instructions. The
CPA key is not passed to the iframe. The subject of the shared CPA administrator
is cpa-management; the S scopes list limits delegation (read by default).

The portal serves Portal API v2 on top of the plugin's control plane
(`inspector.WithPolicy` with the `policyctl.Controller` of the working runtime):
security, group and rule actions and mask modes, the rule builder, exceptions,
and rule-sets change `policy.db` (schema v2) and are published to the running
engines (see "Policy and rules"). In the embedded S iframe, the console header
switches to the compact `.embedded` mode without the `Выйти` (Sign out) button.
A remount does not add duplicate subscriptions. `guard.Options.Console` lets you
replace how the services are assembled.

When the runtime is replaced, the portal stops accepting connections, revokes
sessions, waits for HTTP and management operations, releases the listener, and
only then allows a rebind. A drain timeout forbids closing the engine/journal.
With the portal enabled, the plugin status moves to /plugin-status; /status is
now the S3 status. /health takes the portal into account.

### Registration confirmation

The CPA patch S4d calls management.registered when the capability
management_registration_results is present. The plugin keeps the highest
generation and the outcome of each route. /plugin-status exposes
portal_registration=host_confirmed, portal_generation, portal_routes, and
portal_fault. A failure, a missing result, or a full-path mismatch closes M/S,
revokes S, and makes health return 503; the cause and the conflicting plugin ID
are visible in the status, and the error is logged.

On stock CPA, the initial state is unconfirmed / route_check_pending / health
503. The first management request that CPA authenticates through
`Authorization` or `X-Management-Key` starts a self-check of all registered
management and resource routes, including asset contents and `portal-s`,
through management_origin with a total timeout of 15 seconds. The key is passed
to the management probes in the same header (if both are present,
`Authorization` takes precedence) and is not stored; redirects are forbidden,
proxy environment variables are not used, and TLS is verified against the
regular trust store. The probe performs no user operations. Success is
self_checked, not host confirmation; a conflict is route_conflict until
reconfigure: all M/S management and resource routes return `503` regardless of
the authentication method, and the S broker is disabled.
Before the first check, M resources are available for entering the key, and the
S broker is disabled; a management request without either header gets `503`.
Transient probe errors allow a retry with backoff. This check does not prove
future changes to stock CPA route tables; that requires S4d. The management
origin must be trusted and reachable from the plugin. M/S require JSON bridge
schema >=6; with an older ABI, L is available and the status is
incompatible_plugin_schema.
