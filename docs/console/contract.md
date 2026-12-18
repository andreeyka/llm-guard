# Console contract

Module `github.com/andreeyka/llm-guard/console`, Go 1.26.0. This document
describes the **current** console contract (the unified control plane
(`policyctl`, `policystore`, `ruleset`), DTOs, services, Portal API v2, L/M/S
sign-in, and privacy) and how hosts assemble it.

Related documents: [session-s.md](session-s.md) (S ticket protocol),
[journal.md](journal.md) (journal and encryption), [state.md](state.md)
(persistent history), [browser-tests.md](browser-tests.md),
[engine contract](../engine/contract.md),
[configuration](../configuration.md#rules-and-rule-sets).

## Contents

- [Versions](#versions)
- [Packages](#packages)
- [Control plane: `policyctl`](#control-plane-policyctl)
- [Runtime policy: `policystore`](#runtime-policy-policystore)
- [Rule-sets: `ruleset`](#rule-sets-ruleset)
- [Common wire rules](#common-wire-rules)
- [Services](#services)
- [Journal and engine data](#journal-and-engine-data)
- [Rule-sets, rule builder, and catalog health](#rule-sets-rule-builder-and-catalog-health)
- [Privacy and reveal](#privacy-and-reveal)
- [Transport and routes: Portal API v2](#transport-and-routes-portal-api-v2)
- [Sign-in: L, M, and S](#sign-in-l-m-and-s)
- [Assembly points](#assembly-points)
- [Limitations](#limitations)
- [Checks](#checks)

## Versions

- **Module version**: tag `console/vX.Y.Z`; the first release is `console/v0.1.0`.
- **Wire version**: `SchemaV1 = 1` in `Meta.schema` of every request and
  response. A zero or unknown version yields `unsupported_schema`. A v0.x module
  tag does not mean schema 0.
- **CPA plugin ABI version** for M/S: negotiated plugin ABI schema ≥ 6
  (`console.MinCPAPluginSchema`; see "Transport"). This is a third, independent
  version.
- **Policy document**: `policystore.SchemaVersion = 2` (`schema_version` in
  `policy.db` and in the `llm-guard-policy` YAML export; old v1 `policy.db` files
  and imports with `schema_version != 2` are rejected with an explicit error,
  without migration).
- **Rule-set format**: `ruleset.FormatVersion = 1` (YAML sets and
  `manifest.yaml`); the rules inside use engine schema `version: 4`.
- **Journal SQLite schema**: 5 ([journal.md](journal.md)); an old schema is not
  reset, and startup stops.

## Packages

| Package | Contents |
| --- | --- |
| `console` (root) | DTOs, service interfaces, the `Routes` operation manifest, sign-in (`IdentityProvider`, `Principal`, `LocalIdentity`, `TicketBroker`), errors |
| `console/policyctl` | the **unified control plane** of every host (proxy, CPA plugin): owns `policy.db` and the rule-set cache, compiles a single `CompiledBundle` (`DefaultPolicy *engine.Policy`), publishes through the host's `Publisher`; `Engines` holds the current `*engine.Engine` (pinned exchanges finish on the previous engine) |
| `console/policystore` | the runtime policy document `RuntimePolicy` (`SchemaVersion = 2`) in the SQLite `policy.db`: a single `policy_state` row, CAS by `expected_version`, YAML v2 export/import; rule builder recipes (`CompileRecipe`), exceptions |
| `console/ruleset` | external YAML rule-sets (HTTPS with `token_env`, or a local file/directory), `manifest.yaml`, content-addressed cache with ETag, `current`/`available`/`previous`, update scheduler |
| `console/inspector` | `Services`: implementation of all services and `UITransport.Call` on top of the journal and `policyctl`; `BearerL` (L sign-in) |
| `console/portal` | delivery adapters: `Portal` (HTTP listener for L/S, and M), `CPA` (management and resource routes), `Listener` (TLS, drain, rebind), `Broker` (S tickets and sessions) |
| `console/localauth` | L session: cookie, CSRF, same-origin |
| `console/journal` | SQLite journal, `engine.EventSink`, `engine.Fingerprinter`, encryption of originals |
| `console/endpoints` | proxy endpoint table (built-in and `endpoints.extra_dir`) |
| `console/alerts` | alerts |
| `console/store` | persistent continuation history (`engine.StateStore`) |
| `console/ui` | shared UI (Preact) for L, M, and S |
| `console/cmd/journal-maintain` | journal maintenance: `clear-legacy`, `rewrap`, `epochs` |

Subpackages depend on the public `engine` and `engine/rules`. cgo is used only
for SQLite.

## Control plane: `policyctl`

`policyctl.Open(ctx, Config)` opens (or creates) `DataDir/policy.db` and the
`DataDir/rulesets/` cache, seeds an empty store from `Config.Bootstrap`
(rule-set subscriptions, `group_actions`, `group_masks`, security), loads each
enabled rule-set, and compiles the single bundle policy
(`CompiledBundle.DefaultPolicy`).

- **Cold start is fail-closed.** With no enabled rule-sets, `Open` returns
  `ErrNoRuleSets`; if at least one enabled rule-set did not produce a validated
  artifact (from the validated cache or, on a cold start, from the source),
  `Open` returns its error (`ruleset.Manager.Load` is strict). There is no
  built-in fallback catalog: the engine base is `EmptyBuiltins()` with no
  built-in rules, and all rules come from rule-sets and the rule builder.
- **Publication.** Any change (a portal edit, an import, an applied rule-set
  update) first compiles the full bundle, passes it to the host's `Publisher`,
  and makes it current only on success. A bundle that does not compile is not
  published; if publication fails, the store restores the previous `Policy`
  content.
- **Host capabilities.** `HostCapabilities{host_kind, supports_on_unsupported,
  supports_file_operations, supports_telemetry_policy}`. A setting the host does
  not enforce is rejected (`invalid`), not silently ignored. The proxy
  (`mitmproxy`) enforces `on_unsupported`, `file_operations`, and `telemetry`;
  for the plugin (`cliproxy`), `on_unsupported: pass`, `file_operations: allow`,
  and a non-`mask` telemetry policy are forbidden.
- **Host settings** (budget and journal capture, `HostSettings`) apply to the
  bundle policy and are changed through `PrepareSettings` without writing to
  `policy.db`.
- **Background work** (`Controller.Run`): the rule-set scheduler (30 s tick,
  1 min minimum interval).

Bundle policy layers: rule-sets in subscription order (each rendered as a
`<id>@<version>.yaml` layer with effective actions and mask modes), then
`console-custom.yaml`: rule builder rules and enabled policy exceptions.

**Effective action and mask mode of a rule (3 levels).**

1. The rule's base default from the YAML rule-set (empty means `enforce`),
   capped downward (`min`: `enforce` > `observe` > `disabled`) by the group's
   `default_action` in the artifact and by the global wildcard
   `group_overrides["*"]` (a downward cap does not enable YAML-`disabled` rules).
2. An explicit `group_overrides[group]` or `group_overrides[ruleset]` is a
   **direct override**: it moves all rules of the group (those without an
   individual `rule_overrides`) to the chosen action, including rules with YAML
   `observe` or `disabled`. `group_masks[group|ruleset|"*"]` sets the mask mode
   (`token` | `alias` | `redact`); a group's `alias` applies only to rules that
   have an alias source.
3. Individual `rule_overrides[id]` and `rule_masks[id]` take the highest
   precedence.

## Runtime policy: `policystore`

`RuntimePolicy` (`SchemaVersion = 2`) is a flat document of the current state:

| Field | Contents |
| --- | --- |
| `schema_version` | `2` (required; v1 is not supported) |
| `security` | `provider_credentials` (`allow`/`block`), `on_unsupported` (`block`/`pass`), `file_operations` (`block`/`allow`), `telemetry` (`mask`/`drop`/`block`), `observe_strict`, `audit_required` |
| `group_overrides`, `rule_overrides` | `map[string]string` with values `enforce` \| `observe` \| `disabled`; a `group_overrides` key is a group, a rule-set, or `"*"` |
| `group_masks`, `rule_masks` | `map[string]string` with values `token` \| `alias` \| `redact`; a `group_masks` key is a group, a rule-set, or `"*"` |
| `custom_rules` | rule builder rules: metadata (`id`, `group`, `title`, `category`, `action`, `tier`, `priority`, `tags`, `mask_mode`) and a typed `recipe` of one of six kinds: `token_prefix`, `key_value`, `phrase_value`, `json_field`, `dictionary`, `custom_regex`. `CompileRecipe` deterministically builds a `version: 4` rule |
| `exceptions` | `PolicyException{id, value \| pattern, types, rules, endpoints, paths, note, enabled}` |
| `rulesets` | `ruleset.Subscription` subscriptions |

The state is stored in a single row of the SQLite table `policy_state (id INTEGER
PRIMARY KEY CHECK (id = 1), version INTEGER NOT NULL, updated_at TEXT NOT NULL,
policy TEXT NOT NULL)`. If it finds an old `policy_revisions` table without
`policy_state`, or `schema_version != 2`, `Open` returns an explicit error with a
hint to recreate `policy.db`. `Update` is a compare-and-swap on
`expected_version` (otherwise `conflict`; a no-op does not increment `version`).
`Export` returns YAML (`format: llm-guard-policy`, `schema_version: 2`); `Import`
accepts YAML/JSON strictly with `schema_version: 2` (`KnownFields(true)`, up to
8 MiB). `Validate` checks enumerations, ID uniqueness, cross-section
references, regexps, recipes, and subscriptions.

## Rule-sets: `ruleset`

A rule-set is a YAML document `{format: 1, id, name, version, description,
min_engine_version, wordlists, groups[], rules[], exceptions[]}` of up to 16 MiB
(local sources also accept a plain `version: 4` YAML file or a directory of YAML
files). A subscription is `Subscription{id, type: remote|local, url, path,
token_env, update_interval, auto_apply, enabled}`. Access to private
repositories is controlled by Git credentials through `token_env`
(`Authorization: Bearer`).

- **Cache** `rulesets/<id>/<sha256>.yaml|index.json`: `current`, `previous`,
  `available`, ETag, and the time and error of the last check. A restart reads
  the cache and works without network; the source is fetched synchronously only
  on a cold start.
- **`token_env`** is the name of the environment variable holding the bearer
  token for all requests of the subscription (private repositories, e.g.
  `andreeyka/llm-guard-rules` and `LLM_GUARD_RULES_TOKEN`). An empty variable
  blocks loading (fail-closed); a `local` subscription has no `token_env`.
- **Transport.** `http://` is forbidden (except in tests and for loopback with
  `AllowPlainHTTP`), credentials in the URL are forbidden, and GET is
  conditional with `If-None-Match`.
- **Updates.** `CheckUpdate` puts a new validated artifact into `available`
  (with `auto_apply` and no version downgrade, straight into `current`).
  `PreviewUpdate` returns a rule diff; `ApplyUpdate(id, expected_digest)` applies
  only the previewed digest; `Rollback` swaps `current` and `previous`.
- **Manifest.** `manifest.yaml` (or JSON) (`format`, `updated_at`,
  `rulesets[]{id, name, version, url, sha256, rule_count, default_enabled}`) is
  the repository catalog used to subscribe from the UI.

## Common wire rules

- Every top-level request and response carries `Meta{schema, instance_id}`. The
  instance comes from the server configuration and is checked against the
  request and the principal: you cannot switch to another instance by tampering
  with the JSON. Duplicate or conflicting schema/instance/identifiers across
  query, body, and header are rejected.
- Time is RFC3339Nano UTC; durations carry seconds/ms/ns suffixes. Counters are
  int64; Coverage/Work and Shadowed.Count are the engine's uint64. An unknown
  value is nil, not 0.
- Coordinate ranges are half-open UTF-8 byte offsets.
- Pages: `limit` defaults to 50, at most 500 (the journal returns up to 200 at a
  time plus a continuation cursor). The cursor is opaque and bound to the
  instance, filters, and order; a foreign cursor yields `invalid`. A truncated or
  partial result is not treated as complete.
- Errors: `ErrorResponse{schema, instance_id, error:{code, message, field, rule, retryable}}`.
  HTTP: `invalid`/`unsupported_schema` 400, `unauthenticated` 401, `forbidden`
  403, `not_found` 404, `conflict` 409, `budget_exceeded` 422,
  `not_implemented` 501, `unavailable` 503, deadline 504. Internal errors, paths
  with secrets, keys, and stack traces are never returned to the client.
  `ErrNotImplemented` is always 501, never an empty 200.
- **Policy mutations** (`PolicyMutation`): `expected_version` is the integer
  `policy.db` `version` the client read (CAS; operations that do not change the
  policy accept and ignore it).
- In a conversation, `Part.Text` for structured values holds compact JSON
  without indentation; original strings are preserved.
- The overall input JSON limit is 2 MiB. HTTP operations with a body require
  `Content-Type: application/json` (parameters such as `charset=utf-8` are
  allowed).

## Services

`inspector.Services` implements all interfaces; `UnimplementedServices` and
`UnimplementedTicketBroker` are fail-closed stubs for tests and embedding.

| Service | Contents |
| --- | --- |
| `PolicyService` | Portal API v2: policy, security, YAML v2 export/import; rule-sets (list, subscribe, delete, check, preview with audit, apply, rollback, manifest); rule catalog by group, group and rule actions and masks, catalog health (`engine.AuditCatalog`); rule builder (registries, list, preview with sandbox, journal run, save, delete); exceptions |
| `JournalReader` | statistics, flows and facets, details, bodies and conversation, findings, rule source version, finding snippet |
| `Analytics`, `Verdicts` | aggregates, paths and examples with a privacy filter, keyed fingerprints, rule cost, labeling |
| `Health`, `Capabilities`, `Alerts` | host state (`host_kind`, `compiled_revision`, `policy_version`, `rulesets_updates_available`, `host_capabilities`, `rule_control`), capture policy, queue losses, database size, TLS; available operations; alerts |
| `Sessions`, `TicketBroker` | L sign-in; S tickets and sessions |

A service receives a context with a verified principal (`WithPrincipal` /
`PrincipalFromContext`). A principal from JSON is forbidden. Permissions are
checked on the server on every call; UI capability buttons are not
authorization. A host without `inspector.WithPolicy(controller)` answers policy
operations with `not_found`.

The host owns the listener, cancellation and drain, `data_dir`, the single
SQLite writer, and atomic bundle publication. Shutdown: stop new operations,
cancel tasks, wait for the writer with a deadline, close the listener and the
database, and revoke S sessions.

## Journal and engine data

- Records arrive only through `journal.Sink` (`engine.EventSink`); the host
  passes transport fields through `journal.WithExchange` in the Emit context. A
  regular write is asynchronous (bounded queue; losses are visible in
  `dropped`); `AuditRequired` is a synchronous durable write.
- From an engine event, the journal stores: findings with decoded/source/output
  spans, `Shadowed`, Coverage, `Timing` (phases and cache hit), `TotalBytes` per
  capture stage before truncation, `HostRequestID` and `AttemptID`, keyed
  fingerprints (`journal.Fingerprinter`, without originals), the revision of the
  engine policy that masked the exchange, and the rule YAML of that policy
  (`CompiledBundle.RuleSources`).
- An unknown metric is nil with `complete=false`, not zero.
- Originals, finding paths, the HTTP path, the four bodies, and rule YAML
  versions are encrypted (AES-256-GCM, [journal.md](journal.md)).

## Rule-sets, rule builder, and catalog health

**Rule-sets.** `rulesets.upsert` and `rulesets.delete` are policy mutations
(`policy.db` version); you cannot delete the last enabled rule-set.
`rulesets.check` checks one subscription or all enabled remote ones; an update
with `auto_apply` is published immediately (`system:ruleset`).
`rulesets.preview` returns the diff of the available artifact and the
`engine.AuditCatalog` of the catalog that results from applying it.
`rulesets.apply` requires the `expected_digest` of the previewed artifact;
`rulesets.apply` and `rulesets.rollback` change the artifact, not the policy
document, and if the new bundle does not compile or publish, they restore the
previous artifact. `rulesets.manifest` reads `manifest.yaml` (with `token_env`)
to subscribe from the UI.

**Catalog and health.** `rules.catalog` returns groups
(`CatalogGroup{id, title, category, ruleset_id, default_action,
effective_action, override, counts, mask_mode, mask_override, mask_counts{token,
alias, redact, alias_capable}, hits}`) and rules
(`CatalogRule{…, tier, priority, ruleset_id, custom, default_action,
effective_action, override, default_mask_mode, mask_mode, mask_modes,
alias_capable, mask_override, entity_types, has_examples, hits}`).
`rules.group_action` and `rules.action` set or clear (`action: ""`) a string
override; `rules.group_mask` and `rules.mask` do the same for the mask mode
(`mask_mode: token|alias|redact|""`); a rule rejects a mode it does not support
(`alias` without an alias source).
`rules.detail` (`rule`) returns `RuleDetail`: the catalog entry, group, pattern
or `lexicon`, flags, boundary, checks, `mask`, datasets (`DatasetInfo{name,
use, arity, entries, preview}`) and wordlists, examples, and the rule YAML.
`rules.playground` (`sample`, `endpoint_id`, `path`, `key`, up to four `rules`)
runs text through the current catalog: findings with the replacement in their
rule's mode, `masked` (what the provider receives), `restored` (the restored
response), and a separate breakdown of the named rules
(`shadowed`/`merged`/`type_mismatch`).
The optional `mask_mode: token|alias|redact` enables masking for this run and
sets the mask mode for rules that support it. Other rules use their current
mask mode.
`rules.health` returns the `engine.AuditCatalog` of the current default policy
(`include_disabled`, `run_cost`); expected tier fallbacks go in `fallbacks` and
`summary.fallback_count`, separate from warnings; `sample` is a whole-sample
probe.

**Rule builder.** `builder.meta` returns registries (recipe kinds, categories,
tiers, actions, boundaries, entity types, checks, flags, character sets,
wordlists, groups, endpoints). `builder.preview` compiles a recipe and returns
the generated pattern, capture group names, the example check, and a
**sandbox** run on a sample: the rule's findings, catalog findings, and
conflicts (`shadowed`, `merged`, `type_mismatch`). `builder.backtest`
(read+edit+reveal) runs up to the 500 most recent journal exchanges through the
current policy and the policy with the rule, for no more than 30 s, and returns
the per-rule hit changes and up to 50 examples; without available originals, it
returns `partial` with a reason. `builder.save` and `builder.delete` are policy
mutations.

**Exceptions.** `exceptions.list` shows policy exceptions (`source: policy`,
`editable: true`) and rule-set exceptions (`source: ruleset`, `ruleset_id`,
read-only). `exceptions.save` (an empty `id` creates one) and
`exceptions.delete` change only policy exceptions.

## Privacy and reveal

The `read` scope gives metadata and masked journal views; `reveal` gives
originals, finding paths, raw bodies, snippets, and rule YAML versions from the
journal. Reveal cannot return what is not in storage or what the capture policy
forbids. Without reveal, these are hidden: originals, finding paths and
`source_parts`, the exchange path, **all four bodies** (including
`sent_request`; without reveal they are not decrypted), `journal.rule_version`,
finding snippets (`journal.snippet`), and analytics examples. A rule builder run
over the journal requires read+edit+reveal.

The policy document is configuration, not journal data: rule builder rules
(including examples) and exceptions (including values and patterns) are visible
with `read` and changed with `edit`. Do not store real secrets in examples and
exceptions.

The default capture is originals and bodies, 128 KiB per body, up to 512
detailed findings. `Capture.kind` is `original_request`, `sent_request`,
`received_response`, or `client_response`; `stage` is `engine_input`,
`engine_output`, `provider_wire`, `upstream_received`, `client_generated`, or
`client_delivered`. Only the host reports `provider_wire`, after all
transformations. `OriginalsOmitted`, `BodiesOmitted`, and `omission_reason`
explain missing data. Text is returned escaped, not as HTML. The UI never
receives replacement pairs, history snapshots, keys, or bearer tokens.

Journal: the Store returns metadata by default; the service adds WithOriginals
only after checking reveal. A journal maintenance error is reflected in
HealthStatus: healthy=false and problems[].code=journal_maintenance_error.

## Transport and routes: Portal API v2

`Operation` is a stable call ID; `console.Routes` is a declarative manifest for
adapters (copy it before filtering). Paths are relative to `base_path`, without
a leading `/`; the query lists all GET fields of the DTO, including `schema` and
`instance_id`. Bool is `true`/`false` (`findings=1` is accepted as true). GET
has no body. Paths have no dynamic segments. Base paths:

| Surface | `base_path` | UI (`asset_base_path`) |
| --- | --- | --- |
| Proxy L (`admin.listen`) | `/api/` | `/` |
| Plugin L/S listener (`portal.listen`) | `/api/` | `/console/` |
| M (CPA management) | `/v0/management/llm-guard/` | `/v0/resource/plugins/llm-guard/console/` |

Unless noted otherwise, all routes are available on both surfaces (listener and
management) with `session` authentication.

| Method and path | Operation | Service | Query (besides `schema`, `instance_id`) | Scopes |
| --- | --- | --- | --- | --- |
| `GET status` | `health.status` | `Health.Status` | — | read |
| `GET alerts` | `alerts.list` | `Alerts.Alerts` | — | read |
| `GET stats` | `journal.stats` | `JournalReader.RequestSizeStats` | — | read |
| `GET facets` | `journal.facets` | `JournalReader.Facets` | — | read |
| `GET flows` | `journal.flows` | `JournalReader.Flows` | `limit`, `cursor`, `status`, `endpoint`, `findings` | read |
| `GET flow` | `journal.flow` | `JournalReader.Flow` | `flow`, `reveal` | read |
| `GET flow-body` | `journal.body` | `JournalReader.Body` | `flow`, `reveal`, `kind`, `stage` | read |
| `GET flow-conversation` | `journal.conversation` | `JournalReader.Conversation` | `flow`, `reveal`, `kind`, `stage`, `limit`, `cursor`, `before` | read |
| `GET rule-hits` | `journal.hits` | `JournalReader.Hits` | `rule`, `limit`, `cursor`, `reveal` | read |
| `GET rule-version` | `journal.rule_version` | `JournalReader.RuleVersion` | `rule`, `revision` | read,reveal |
| `GET hit-snippet` | `journal.snippet` | `JournalReader.HitSnippet` | `flow`, `reveal`, `hit` | read,reveal |
| `GET rule-analytics` | `analytics.rule` | `Analytics.RuleAnalytics` | `rule`, `top`, `reveal` | read |
| `GET rule-report` | `analytics.report` | `Analytics.Report` | — | read |
| `GET rule-costs` | `analytics.costs` | `Analytics.Costs` | — | read |
| `GET rule-verdicts` | `verdicts.list` | `Verdicts.MarkedValues` | `rule`, `limit`, `cursor` | read |
| `PUT rule-verdicts` | `verdicts.set` | `Verdicts.SetVerdict` | `rule` | read,edit |
| `POST session` | `session.login` | `Sessions.Login` | — | `credential` authentication |
| `DELETE session` | `session.logout` | `Sessions.Logout` | — | read |
| `GET capabilities` | `capabilities.get` | `Capabilities.Capabilities` | — | read |
| `POST ticket` | `ticket.issue` | `TicketBroker.Issue` | — | management only, `management` authentication |
| `POST ticket/exchange` | `ticket.exchange` | `TicketBroker.Exchange` | — | listener only, `ticket` authentication |
| `POST ticket/revoke` | `ticket.revoke` | `TicketBroker.Revoke` | — | read, `session_or_management` |
| `GET policy` | `policy.get` | `PolicyService.Policy` | — | read |
| `PUT policy/security` | `policy.security_set` | `PolicyService.SetSecurity` | — | read,edit |
| `GET policy/export` | `policy.export` | `PolicyService.Export` | — | read |
| `POST policy/import` | `policy.import` | `PolicyService.Import` | — | read,edit |
| `GET rulesets` | `rulesets.list` | `PolicyService.RuleSets` | — | read |
| `POST rulesets` | `rulesets.upsert` | `PolicyService.UpsertRuleSet` | — | read,edit |
| `DELETE rulesets` | `rulesets.delete` | `PolicyService.DeleteRuleSet` | `id` | read,edit |
| `POST rulesets/check` | `rulesets.check` | `PolicyService.CheckRuleSets` | — | read,edit |
| `POST rulesets/preview` | `rulesets.preview` | `PolicyService.PreviewRuleSet` | — | read |
| `POST rulesets/apply` | `rulesets.apply` | `PolicyService.ApplyRuleSet` | — | read,edit |
| `POST rulesets/rollback` | `rulesets.rollback` | `PolicyService.RollbackRuleSet` | — | read,edit |
| `POST rulesets/manifest` | `rulesets.manifest` | `PolicyService.RuleSetManifest` | — | read |
| `GET rules` | `rules.catalog` | `PolicyService.Catalog` | — | read |
| `PUT rules/group-action` | `rules.group_action` | `PolicyService.SetGroupAction` | — | read,edit |
| `PUT rules/action` | `rules.action` | `PolicyService.SetRuleAction` | — | read,edit |
| `PUT rules/group-mask` | `rules.group_mask` | `PolicyService.SetGroupMask` | — | read,edit |
| `PUT rules/mask` | `rules.mask` | `PolicyService.SetRuleMask` | — | read,edit |
| `GET rule-detail` | `rules.detail` | `PolicyService.RuleDetail` | `rule` | read |
| `POST playground` | `rules.playground` | `PolicyService.Playground` | — | read |
| `GET rules/health` | `rules.health` | `PolicyService.RulesHealth` | `include_disabled`, `run_cost` | read |
| `GET builder/meta` | `builder.meta` | `PolicyService.BuilderMeta` | — | read |
| `GET custom-rules` | `builder.list` | `PolicyService.CustomRules` | — | read |
| `GET custom-rule` | `builder.get` | `PolicyService.CustomRule` | `id` | read |
| `POST builder/preview` | `builder.preview` | `PolicyService.PreviewCustomRule` | — | read,edit |
| `POST builder/backtest` | `builder.backtest` | `PolicyService.BacktestCustomRule` | — | read,edit,reveal |
| `PUT custom-rule` | `builder.save` | `PolicyService.SaveCustomRule` | — | read,edit |
| `DELETE custom-rule` | `builder.delete` | `PolicyService.DeleteCustomRule` | `id` | read,edit |
| `GET exceptions` | `exceptions.list` | `PolicyService.Exceptions` | — | read |
| `POST exceptions` | `exceptions.save` | `PolicyService.SaveException` | — | read,edit |
| `DELETE exceptions` | `exceptions.delete` | `PolicyService.DeleteException` | `id` | read,edit |

Example (proxy L, console key in `$KEY`):

```bash
curl -s -H "Authorization: Bearer $KEY" \
  'http://127.0.0.1:9081/api/policy?schema=1&instance_id=local'
curl -s -X PUT -H "Authorization: Bearer $KEY" -H 'Content-Type: application/json' \
  -d '{"schema":1,"instance_id":"local","expected_version":7,"group":"people","action":"observe"}' \
  http://127.0.0.1:9081/api/rules/group-action
```

Scopes in the manifest are the required minimum, not a bypass of reveal,
ownership, and read-only checks. `Route.Authentication`: `session` is the
model's current identity (in M, the CPA management key on every request),
`credential` is sign-in, `management` is ticket issuance, `ticket` is a one-time
proof, and `session_or_management` is revocation; the zero value forbids
registration. `Route.Surfaces`: `ticket.issue` only on CPA management,
`ticket.exchange` only on the listener. In a read-only deployment, write routes
are not registered (404); a missing scope on an existing route yields 403.
Logout is always available.

`UITransportConfig{base_path, asset_base_path, model, updates, poll_interval_ms}`:
both paths are same-origin absolute paths with a trailing `/`, without a query,
`..`, or a scheme. The UI builds URLs from the bootstrap `base_path` and the
manifest's relative path. Updates use polling only (5 s by default, exponential
backoff on transient errors, paused while the tab is hidden); there is no SSE,
because CPA buffers the response. On 401, polling stops, the credential is
wiped from memory, and the sign-in screen is shown; automatically retrying the
same key is forbidden (CPA IP ban).

The listener sets `no-store`, `no-referrer`, CSP `script-src 'self'`,
`frame-ancestors` (the MC allowlist for S, otherwise none), and `nosniff`;
sign-ins, reveal, and policy mutations check the body size. Failed L sign-ins
(POST session and Bearer) and S ticket exchanges are limited to ten checks per
fixed minute per IPv4 address or IPv6 /64 prefix from RemoteAddr (without the
zone). After ten failures, new attempts, including with the correct key, get
429 with Retry-After until the window ends; successful checks do not consume the
limit. The map holds at most 1024 keys. When it is full, expired windows are
evicted first, then unblocked keys; active blocks are kept. If all keys are
blocked, new keys get 429 through a shared overflow window. An unparseable
RemoteAddr uses the shared key unknown. The first failure is logged
immediately; subsequent ones are merged at most once every 10 seconds with a
suppressed counter; repeated blocked requests do not write separate lines.
X-Forwarded-For is ignored: behind a reverse proxy, clients share the proxy's
IP, and such a deployment is not supported. Generic JSON never serializes
Credential/Bearer/Ticket.Token (`json:"-"`); only the dedicated wire types of the
protected auth routes contain them.

HSTS is set only by the portal's own TLS listener and by `RequireKey` for TLS
requests. The embedded `Portal` does not set HSTS on CPA routes.
The shared `console.ValidBrowserOrigin` accepts an HTTPS origin without path,
query, fragment, or userinfo, in canonical URL form; CSP delimiters are
forbidden. The host is an IP literal (IPv6 in brackets, without a zone) or a
name made of ASCII letters, digits, hyphens, and dots with no empty labels. The
port is a non-empty decimal number; wildcards are forbidden. A management origin
may use HTTP only with a literal loopback IP; `localhost` is not allowed. MC and
broker origins require HTTPS.

**CPA ABI.** M and S ticket issuance/revocation require negotiated plugin ABI
schema ≥ 6: an older host HTML-escapes JSON strings and re-encodes numbers. With
a lower schema, M routes are not registered, the status is
`incompatible_plugin_schema`, L works, and S ticket sign-in does not. The M
prefix and the S issuer are `/v0/management/llm-guard/`.

## Sign-in: L, M, and S

Scopes: `read`; `reveal` and `edit` extend read; `promote` extends read+edit
(kept in the L permission set; no Portal API v2 operation requires it). An empty
identity, an unknown scope, a foreign instance, or an expired or revoked session
is rejected. `CapabilitySet` is the intersection of permissions, installed
services, and the deployment policy.

**L: `console.LocalIdentity`.** A separate console key, not the proxy, project,
or CPA key; required even on loopback; explicit grants, no anonymous role.

- Scripts: `Authorization: Bearer <key>`.
- Browser over **HTTP on loopback**: the key lives only in tab memory, bearer,
  no cookie; after a page reload, you sign in again. HTTP outside loopback is
  forbidden.
- Browser over **HTTPS**: `POST session` issues the `__Host-llmguard` cookie
  (Secure, HttpOnly, SameSite=Strict, Path=/) for 7 days and an `X-CSRF-Token`;
  `GET session` restores the sign-in after a reload. Cookie-based mutations
  require `X-CSRF-Token` (an HMAC bound to the cookie) and same-origin; requests
  with their own bearer do not use the cookie/CSRF.
- The cookie is signed with a key derived from the console key and a random
  generation of the process session manager. An authenticated `DELETE session`
  (cookie with CSRF, or a valid Bearer) changes the generation and revokes **all
  cookie sessions** of this manager, including copied cookies. An
  unauthenticated sign-out only deletes the browser cookie; a cookie without
  CSRF gets 403 and does not revoke sessions. After a restart, portal
  re-creation, or a key change, you must sign in again.
- The proxy console key is stored in `ca_dir/console.key` (0600) and printed
  only when created or changed
  ([configuration](../configuration.md#journal-and-console)).

**M: the CPA management key.** You enter it in the UI, and by default it is kept
only in page memory (no URL, cookie, or files); with `Запомнить ключ` ("Remember
key") checked (or `portal.remember_login: true` in the plugin), the validated
key stays in `localStorage` until sign-out or a 401/403 response. CPA checks it
on every management request; the plugin receives the principal from the host
(`portal.CPA.Management`, subject `cpa-management`). Logout wipes the key from
memory. Portal scopes narrow the UI, but not the authority of the full CPA key
outside the portal. CORS for these routes belongs to CPA. Reading MC storage
(`cli-proxy-auth`) is forbidden.

**S: `portal.Broker` (`TicketBroker` and `IdentityProvider`).** MC issues a
one-time ticket through CPA management (`ticket.issue`, TTL 60 s); the portal
page on the listener's separate HTTPS origin exchanges it for a scoped session
(`ticket.exchange`, `ScopedSessionTTL` 15 min, in-memory bearer only, bound to
the Origin). Delegated scopes come from `portal.scopes` (default `read`). For
the protocol, renewal, and revocation, see [session-s.md](session-s.md).

## Assembly points

| Model | Host | Assembly | Routes |
| --- | --- | --- | --- |
| L | proxy (`cmd/llm-guard/console.go`, `consolePortal`) | `policyctl.Open` (`host_kind=mitmproxy`) → `inspector.NewServices(instance, "mitmproxy", reader, status, WithPolicy(ctl), WithAnalytics, WithAlerts, WithTransport)` → `portal.New(portal.Config{Local: console.LocalIdentity{…}, Model: L})` | `admin.listen` (default `127.0.0.1:9081`): UI `/`, API `/api/`, and `/ca.pem` in public mode |
| L | CPA plugin (`plugins/cliproxy/internal/guard/portal.go`) | `policyctl.Open` (`host_kind=cliproxy`) → `inspector.NewServices` → `portal.New(Model: L)` → `portal.NewListener` | `portal.listen`: UI `/console/`, API `/api/`; key from `portal.key_env` (≥ 32 bytes) |
| M | CPA plugin | `portal.New(Model: M)` → `Portal.CPA(abiSchema)`; the host registers `CPA.ManagementRoutes()` and `CPA.ResourceRoutes()` | `/v0/management/llm-guard/…`, assets `/v0/resource/plugins/llm-guard/console/…` |
| S | CPA plugin + MC patch | `portal.NewBroker` + `portal.New(Model: S, Broker)` on the listener; the issuer on management | HTTPS listener `portal.listener_url` (UI `/console/`, API `/api/`); in MC, the "LLM Guard · Scoped" menu |

The proxy and the plugin assemble the same control plane: `policy.db` (schema
v2), the rule-set cache, and `CompiledBundle` work the same way; only
`HostCapabilities` differs (the proxy is `mitmproxy` with support for
`on_unsupported`, `file_operations`, and `telemetry`; the plugin is `cliproxy`,
where these options are fixed). The plugin can replace the services through
`guard.Options.Console`. M/S registration is confirmed by the host (CPA patch
0008, `host_confirmed`) or by a self-check (`self_checked`);
see [docs/plugins/cliproxy.md](../plugins/cliproxy.md).

## Limitations

- **S bearer** is a secret until revoked or expired (15 min), including for an
  HTTP client without an Origin; Origin binding restricts only browsers.
- **M** carries the authority of the shared CPA key: the audit attests the key,
  not a person.
- **No SSE**: updates use polling only.
- **Old records and old policy.db.** A schema 2 journal does not open (explicit
  cleanup with `journal-maintain --action clear-legacy`); a v1 `policy.db`
  (`policy_revisions` table) is not migrated and returns an error on open; a
  snippet without decoded coordinates yields 404 `snippet_unavailable`.
- **Version and revision.** `policy_version` in the status and
  `expected_version` of mutations are the integer `policy.db` version; the
  revision in journal records and `compiled_revision` are the string revision of
  the compiled engine policy. They are not interchangeable
  ([engine contract, "Two revisions"](../engine/contract.md#two-revisions)).
- **A cold start without network** is impossible without a validated rule-set
  cache: fail-closed, with no fallback catalog.
- **The registration self-check** on stock CPA checks route groups, not every
  registration; only patch 0008 gives full confirmation.
- **Unloading the `.so`** during active work is forbidden: replace it through
  quiesce and drain.

## Checks

In `console/`: `gofmt -l . && go vet ./... && go test ./...`. Contract tests
(`contract_test.go`, `review_contract_test.go`) check exact and unique manifest
routing, query parameter transfer, presence of service methods, fail-closed
stubs, absence of credentials in generic JSON, and CAS on mutations;
`policyctl`, `policystore`, and `ruleset` are covered by their own tests
(fail-closed start, publication, explicit group override vs. wildcard cap,
rejection of a v1 `policy.db`, signature, cache, token). Browser checks:
[browser-tests.md](browser-tests.md).
