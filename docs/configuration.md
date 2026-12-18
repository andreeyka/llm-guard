# Configuration

The configuration is a single YAML file passed with the `-config` flag. Unknown
keys are an error. The config sets what the process needs (addresses, TLS,
journal, history, budget, endpoints), rule-set subscriptions, and the initial
policy settings (`bootstrap`). The console owns the runtime policy: actions and
mask modes of groups and rules, host security settings, custom rules,
exceptions, and subscriptions. It stores the policy in `data_dir/policy.db`
(schema v2), and the config only seeds an empty database (see
[Runtime policy](#runtime-policy)).
Ready-made examples:

- [`config.example.yaml`](../config.example.yaml) — local mode;
- [`config.public.example.yaml`](../config.public.example.yaml) — public
  mode. `scripts/run-public.sh` generates the same file;
- [`config.production.example.yaml`](../config.production.example.yaml) —
  production profile: public mode, persistent history `state.store: sqlite`,
  `bootstrap.provider_credentials: block`, one owner per proxy. The proxy does
  not start without all history keys (distinct from each other and from the
  project key).

Secrets do not go into the config; they come from the environment:

| Variable | When required | What it is |
| --- | --- | --- |
| `LLM_GUARD_PROJECT_KEY` | optional | 32 bytes in Base64; the marker key, must stay constant. Without it, the proxy creates a key once in `data_dir/marker.key` (0600) and reads it from there: you can switch groups and rules to `enforce` at runtime without a restart |
| `LLM_GUARD_RULES_TOKEN` | subscriptions with `token_env: LLM_GUARD_RULES_TOKEN` | GitHub token with read access to the private rule-set repository `andreeyka/llm-guard-rules`. The subscription's `token_env` sets the variable name; an empty variable blocks the download (fail-closed) |
| `LLM_GUARD_PROXY_KEY` | `tls` section | proxy client key, `openssl rand -hex 32` |
| `LLM_GUARD_ADMIN_KEY` | `tls` section with the journal enabled; optional in local mode | console key, `openssl rand -hex 32`. Without it, local mode takes the key from `ca_dir/console.key` (0600; derived from `LLM_GUARD_PROJECT_KEY` or generated randomly, printed only when created or changed) |
| `LLM_GUARD_HISTORY_KEY` | `state.store: sqlite` | 32 bytes in Base64; encryption key for the continuation history |
| `LLM_GUARD_HISTORY_INDEX_KEY` | `state.store: sqlite` | 32 bytes in Base64; permanent key for the history file indexes, never changes |
| `LLM_GUARD_HISTORY_KEY_PREVIOUS` | rotation of `LLM_GUARD_HISTORY_KEY` | previous history keys, comma-separated, kept while chains encrypted with them are still alive |

All keys loaded by the process must be pairwise distinct: project, proxy,
console (including a local `LLM_GUARD_ADMIN_KEY`), the current and every
previous history key, and the index key. The check compares decoded bytes, so
the hex and Base64 forms of one secret do not count as different keys. The
check runs before journals, history, and listeners open; the error names the
variables but not the values. A missing project key does not take part; the
derived console key is not in the registry either.

## Contents

- [Basics](#basics)
  - [Rule actions and mask modes](#rule-actions-and-mask-modes)
  - [If a request cannot be processed](#if-a-request-cannot-be-processed)
  - [Provider credentials](#provider-credentials)
  - [Continuation history](#continuation-history)
- [Interception](#interception)
- [Journal and console](#journal-and-console)
- [Rules and rule-sets](#rules-and-rule-sets)
  - [Subscriptions (`rulesets`)](#subscriptions-rulesets)
  - [The `llm-guard rulesets` command](#the-llm-guard-rulesets-command)
  - [Publishing your own rule-set](#publishing-your-own-rule-set)
  - [Rule audit: `llm-guard rules audit`](#rule-audit-llm-guard-rules-audit)
  - [Rule schema v4](#rule-schema-v4)
  - [Where a rule applies](#where-a-rule-applies)
  - [Field rules](#field-rules)
  - [Macros](#macros)
  - [Structural patterns and other rules](#structural-patterns-and-other-rules)
  - [Importing gitleaks rules](#importing-gitleaks-rules)
- [Runtime policy](#runtime-policy)
  - [Applying changes live](#applying-changes-live)
  - [Host security settings](#host-security-settings)
  - [Observe mode](#observe-mode)
  - [Rule and group actions](#rule-and-group-actions)
  - [Rule editor](#rule-editor)
  - [Exceptions](#exceptions)
  - [Rule analytics](#rule-analytics)
- [Alerts](#alerts)
- [Endpoints](#endpoints)
  - [Provider operations and default refusal](#provider-operations-and-default-refusal)
  - [Compatible paths](#compatible-paths)
  - [WebSocket](#websocket)
  - [Matching policy: paths and methods](#matching-policy-paths-and-methods)
- [Public mode (tls)](#public-mode-tls)
  - [Restricting outbound connections](#restricting-outbound-connections)
- [Processing budget](#processing-budget)
  - [Rule speed](#rule-speed)
  - [Long history cache](#long-history-cache)
  - [Migration: unified control plane and rule-sets](#migration-unified-control-plane-and-rule-sets)
  - [Migration: case-insensitive coordinates](#migration-case-insensitive-coordinates)
  - [Migration: budget and default policy](#migration-budget-and-default-policy)
  - [Migration: remaining Codex and Claude Code calls (S17, continued 2)](#migration-remaining-codex-and-claude-code-calls-s17-continued-2)
  - [Migration: Codex operations, Claude Code telemetry, completions responses (S17, continued)](#migration-codex-operations-claude-code-telemetry-completions-responses-s17-continued)
  - [Migration: operations outside the catalog (S17)](#migration-operations-outside-the-catalog-s17)
  - [Migration: WebSocket Responses](#migration-websocket-responses)
  - [Migration: proxy on the public engine API](#migration-proxy-on-the-public-engine-api)

## Basics

```yaml
listen: 127.0.0.1:8080       # proxy address
max_body_bytes: 33554432     # request body limit, 32 MiB
ca_dir: .llm-guard-ca        # MITM CA, owner-only directory
data_dir: .llm-guard         # control plane: policy.db, rule-set cache, marker.key; directory 0700
state: {session_ttl: 24h}    # lifetime of "marker → value" pairs, see "Continuation history"
rulesets: [...]              # YAML rule-set subscriptions, see "Rules and rule-sets"
bootstrap:                   # initial settings for an empty policy.db
  # group_actions: {'*': observe} # per-group action ceiling: enforce | observe | disabled
  # group_masks: {'*': alias}     # group mask mode: token | alias | redact
  on_unsupported: block      # block | pass; pass is unsafe
  provider_credentials: allow  # allow | block
  file_operations: block     # block | allow
  observe_strict: false      # true: an observe-rule failure rejects the request
  audit_required: false      # true: synchronous durable journal write
```

`data_dir` must be a real directory with permissions no wider than `0700`. It
holds `policy.db` (a single `policy_state` document, schema v2), `rulesets/`
(the verified artifact cache), and `marker.key` if `LLM_GUARD_PROJECT_KEY` is
not set.

The `bootstrap` section applies **only to an empty `policy.db`** (first start
or a new `data_dir`). After that, the same settings live in the console:
"Settings → Host security settings" and the group and rule toggles in "Rules".
To move settings or back them up between servers, export and import the single
schema v2 YAML policy document (`Настройки`, Settings). Editing `bootstrap` in
the file does not affect the running policy. The top-level keys `mode`,
`mask_style`, `mask_domain`, `on_unsupported`, `provider_credentials`,
`file_operations`, and the `rules` section are removed, as are `bootstrap.mode`,
`bootstrap.mask_style`, `bootstrap.alias_domain`, and `bootstrap.profile`: a
config with them does not load (unknown key), see
[Migration: unified control plane](#migration-unified-control-plane-and-rule-sets).

Masking, response restoration, history, and journal events are the engine's
job (module `github.com/andreeyka/llm-guard/engine`; its public API is
described in [docs/engine/contract.md](engine/contract.md)). The proxy decides
which traffic to protect, removes and restores body compression, and carries
out the engine's decisions on the wire.

### Rule actions and mask modes

There is no longer a global engine mode (`mode: mask | redact | observe`):
behavior is set by the action and mask mode of each group or rule.

| Action | Provider receives | Agent receives in the response |
| --- | --- | --- |
| `enforce` (`Маскировать`, Mask, in the UI) | what the rule specifies: a marker (`token`), a fictitious value (`alias`), or the type name (`redact`) | the original values for markers (`token`) and aliases (`alias`) |
| `observe` (`Наблюдать`, Observe, in the UI) | the request unchanged | the response unchanged; findings are only written to the journal |
| `disabled` (`Выкл`, Off, in the UI) | the request unchanged | the response unchanged; the rule is not checked |

By default, a rule masks with a marker (`token`): the same value of the same
type within a project always gets the same marker, such as
`[dlp:login:7P-l_po_]`. A rule with `redact` replaces the value with the type
name, with no restoration.

There is no global mask style either: each rule masks as its resulting `mask`
says (`token`, `alias`, or `redact`, see the
[rule schema](engine/contract.md#rule-schema-v4)). The console changes the
action and mask mode for a group or an individual rule ("Rules",
`PUT rules/group-action`, `PUT rules/action`, `PUT rules/group-mask`,
`PUT rules/mask`), and also for the rule builder and subscriptions. The rule
table uses three-level precedence: an explicit rule setting
(`rule_overrides`) beats an explicit group override
(`group_overrides[group]`), which overrides the default action from YAML. The
global key `group_overrides["*"]` (including
`bootstrap.group_actions: {'*': observe}`) only sets a **top-down ceiling** for
rules without an explicit group override. A group's `alias` mode applies only
to rules that have an alias source (a pool or a generator); the others keep
their own mode. The rule table shows the effective mask mode of each rule, and
when modes differ and there is no group override, the group's "Replace with"
(`Чем заменять`) settings bar does not highlight a single option.
A structure rule (`field.structure`) is not masked with a marker.

```yaml
bootstrap:
  group_actions: {'*': observe} # group ceiling: observe without substitution
  group_masks: {'*': alias}     # aliases wherever the rule has a source
```

`alias` substitutes fictitious city names, domain names, logins, time zones,
and coordinates. The `domain_suffix` parameter of the generator in the rule
itself sets the suffix of fictitious domains (default `example.invalid`).
`redact` writes the type name without a pair: the value is not restored in the
response.

The pool contains 100 fictitious names for each of two declension models. For
names from the built-in dictionary, the proxy registers the case forms. For
example, if «в Москве» became «в Велардоре», the model's response «из
Велардоры» turns into «из Москвы». The proxy restores whole issued values and
known forms in regular and streamed responses. For an unfamiliar name from an
explicitly specified field, the proxy uses the available original form. When
the dictionary runs out, the classic marker is used.

The substitution depends only on the project key and the value itself, like
the classic marker. A client that resends the whole history sends the provider
the same prefix, and prompt caching keeps working. The substitution table
belongs to the current request. With `trusted_client` configured, it carries
over to supported OpenAI Responses and Claude continuations until
`state.session_ttl` expires.

Each UTC offset gets one substitute across all records: `UTC+3`, `GMT+03:00`,
and `+03:00` in a timestamp all become the same other offset. The timestamp is
recalculated and keeps the same instant; the offset minutes do not change.
`UTC` and `GMT` without an offset and timestamps with a zero offset stay as
they are. IANA names get a valid zone, and abbreviations get a short
fictitious designation that does not match a real time zone.

The console highlights fictitious values the same way as markers: in the
dialog, in the request body sent to the provider, and in the provider's
response. A tooltip over the substitute names the rule and the type.

#### Coordinate formats

The same rules find coordinates in text for `token` and `alias`. The `token`
mode issues a reversible marker. The `alias` mode preserves the notation,
including axis order, hemisphere designations, and precision.

| Where they occur | Supported forms and examples |
| --- | --- |
| Geographic coordinates | Decimal degrees (DD), degrees with decimal minutes (DDM), and degrees, minutes, and seconds (DMS). For example, `55,7558; 37,6173`, `N55°45.348′ E37°37.038′`, `55°45′21″ с. ш., 37°37′03″ в. д.`. With hemisphere designations, longitude–latitude order is also allowed. |
| Coordinates in text and fields | `GPS: 55, 37`, `longitude=120&latitude=60`, `55.7558 37.6173`. For an unlabeled pair, both fractional parts must have at least three digits, so prices, fractions, and sizes such as `12.50, 99.99` stay as they are. Integers and less precise pairs need coordinate context, for example `coordinates: 55.75, 37.61`. |
| Maps and metadata | `geo:`, the `center=` and `ll=` location parameters, coordinates in Google Maps and OpenStreetMap links, a comma written as `%2C`. Compact ISO 6709 is supported, for example `+4042.768-07400.358/`. |
| Projections and location codes | Zoned UTM and MGRS/USNG, full Plus Codes. Short Plus Codes and geohash need a key or label, for example `geohash: u09tunqu`. A geohash shorter than five characters gets the classic marker. |
| Navigation and GIS records | NMEA GGA, GLL, GNS, RMC, and a standalone quadruple `4807.038,N,01131.000,E`. Also adjacent GPX `lat` and `lon` attributes, WKT Point, LineString, Polygon, and their Multi variants, KML `coordinates` and `gx:coord`. When substituting NMEA, the proxy recalculates the existing checksum. |
| GeoJSON | In a regular message, the point property `"coordinates":[120.5,-33.75,214]` is recognized. Numbers in tool arguments are described below, in "Numeric structures". |

Designations are written as their notations define them: hemispheres `N`, `S`,
`E`, `W` and UTM/MGRS squares in uppercase, Plus Codes in uppercase, and the
degree unit as the `°` sign (`º`, `˚`) or `deg`. The Russian `с. ш.` and
`в. д.` (north latitude, east longitude) are recognized in any case. Lowercase
forms (`55.75°n 37.6°e`, `33u 448251 5411932`, `849vcwc8+r9`) and the `d` unit
(`55d45m21sN`) are not searched for: with them, every hexadecimal string in
code and logs would become a candidate, and the coordinate rules would cost
twice as much.

Altitude and extra dimensions are preserved when horizontal coordinates are
substituted in a realistic format. Long WKT/KML records (over 512 bytes) and
records with coordinates outside the latitude and longitude range get the
classic marker. Substitute geometry is meant for format processing. Distances,
route shape, and the relative position of the geometry and the substitute
`bbox` may change.

#### Numeric structures

In tool arguments, the proxy assembles structures from JSON numbers and shows
them to rules as a single string:

| Structure | Source | Text for rules |
| --- | --- | --- |
| `geo_point` | an object with `lat`/`latitude` and `lon`/`lng`/`long`/`longitude` fields (case-insensitive, numbers in strings too), a GeoJSON geometry position | `55.7558, 37.6173` — latitude first |
| `geo_bbox` | the `bbox` of a GeoJSON object | `55.5, 37.3; 55.9, 37.9` — south-west and north-east corners |

The `coordinates_point` and `coordinates_bbox` rules read these structures. A
structure's path is the path of its object or array, for example
`/input/0/arguments/point`. `scope` works on that path, and exceptions compare
against the whole text: `{value: "55.7558, 37.6173"}`. A structure is either
replaced entirely or left as is.

A number cannot be replaced with a marker, so in any style a structure gets
fictitious numbers of the same shape. A box keeps its corner order, including
across the date line. Altitude does not change. In `redact` mode the numbers
become zeros. The response is restored even if the model wrote the numbers
differently, for example `-41` instead of `-41.0`.

If `lat` and `latitude` in one object differ, the object does not define a
single point, and its numbers stay as they are. Equal values change together.

Coordinate order and message structure are described in the
[GeoJSON](https://www.rfc-editor.org/rfc/rfc7946), [KML](https://developers.google.com/kml/documentation/kmlreference#coordinates) specifications and the [NMEA reference](https://help.fieldsystems.trimble.com/sps/nmea0183-messages-common-message-elements.htm).

### If a request cannot be processed

A request counts as protected if it has a body and targets a catalog endpoint
or a compatible path, whatever the method (`POST`, `post`, `PUT`, `PATCH`…),
or if it has no body and its method is not in the `uninspected_methods` policy
(see [Endpoints](#endpoints)). This is decided from the address and headers
before the body is read. Such a request may be impossible to mask: the format
is not recognized or does not match the path; the body is too large, cannot
be decompressed, or is signed; the detector budget is exhausted; or the client
opens a WebSocket to an operation without a WebSocket protocol (see
[WebSocket](#websocket)).

The `on_unsupported` security setting decides what happens (initial value
`bootstrap.on_unsupported`; at runtime, "Host security settings" in the
console or `PUT policy/security`):

- `on_unsupported: block` (default) — the client gets HTTP 422 with the reason
  in the body, for example `{"reason":"work_budget_exceeded"}`, and the
  provider receives not a single byte. Exceeding `max_body_bytes` returns
  HTTP 413.
- `on_unsupported: pass` — **unsafe**: the request goes to the provider as is,
  without masking. The proxy warns about this at startup, logs
  `WARN request forwarded unmasked` with the reason for every such request,
  and the journal marks the exchange with the status "passed" and the reason.

Refusal reasons:

| Reason | When |
| --- | --- |
| `work_budget_exceeded` | the detector budget is exhausted, see [Processing budget](#processing-budget) |
| `websocket_unsupported` | a WebSocket upgrade to a catalog endpoint or compatible path for which the catalog names no WebSocket protocol |
| `websocket_unknown_message`, `websocket_unexpected_member`, `websocket_binary_message`, `websocket_overlapping_message` | a message inside a WebSocket session that the protocol neither masks nor passes through, see [WebSocket](#websocket) |
| `unsupported_operation` | an endpoint with `support: unsupported` (Bedrock, Cohere) |
| `unregistered_operation` | on a provider host, a request with a body or a WebSocket upgrade to an operation that is not in the catalog, see [Provider operations and default refusal](#provider-operations-and-default-refusal) |
| `file_operation` | a file upload or batch (`support: files`) with `file_operations: block` (default); `on_unsupported: pass` does not let such a request through |
| `provider_credential` | the body passes the provider its own credentials (an MCP server token) with `provider_credentials: block`, see [Provider credentials](#provider-credentials); `on_unsupported: pass` does not let such a request through |
| `format_conflict` | JSON of a different shape than the endpoint or compatible path defines, for example `messages` in `/v1/responses` |
| `unsupported_media_type`, `invalid_json`, `unsupported_encoding`, `invalid_encoding` | the body is not JSON or cannot be decompressed |
| `body_limit` | the body is larger than `max_body_bytes` (HTTP 413) |
| `signed_body` | the body signature would not survive an edit |
| `backend_required` | a continuation with no provider credentials or ambiguous ones: there is no history without a backend, see [Continuation history](#continuation-history) |
| `missing_parent` | a continuation (`previous_response_id`, `thread.type: continue`) without the parent's history: the parent is unknown or expired, or continuations are off (no `trusted_client`) |
| `unsupported_input` | a content container has a part type that the engine's format registry does not know |
| `unsupported_stream`, `history_unavailable`, and others | a format or state that the proxy cannot handle safely |

Traffic outside the catalog depends on the host. On a provider host (the host
of any `endpoints` entry), a request with a body or a WebSocket upgrade to an
operation that is not in the catalog is rejected (`unregistered_operation`);
only `uninspected_operations` and bodyless requests allowed by
`uninspected_methods` pass, see
[Provider operations and default refusal](#provider-operations-and-default-refusal).
Requests to all other hosts, including WebSocket, pass as regular traffic,
without inspection.

### Provider credentials

Some requests pass the provider credentials that the provider uses itself:
for example, the token of a remote MCP server that the provider connects to
on the client's behalf. This is the same as the API key in the
`Authorization` header, which the proxy does not mask either. The format
registry calls such members `provider_credential`:

| Format | Member |
| --- | --- |
| Claude Messages | `mcp_servers[].authorization_token` |
| OpenAI Responses | `tools[]` with `type: mcp` (MCP servers and connectors): `authorization` and all `headers` values |
| Gemini (Vertex AI) | `tools[].retrieval.externalApi.apiAuth.apiKeyConfig.apiKeyString` (in both spellings) |
| OpenAI Chat Completions | none |

Such a member goes to the provider exactly as received: rules do not read it,
because a mask would only break the call. But its original never reaches the
journal. In the stored bodies (original and sent), the mark
`"[provider_credential]"` stands in its place. There are no findings or
snippets for it. If the location of the credentials in the body cannot be
determined (the body is not JSON but mentions their names), the body is not
saved to the journal.

```yaml
bootstrap:
  provider_credentials: allow   # allow (default) | block; at runtime: "Host security settings"
```

`block` rejects a request that passes such credentials to the provider:
HTTP 422 with the reason `provider_credential`, and close code 1008 for
WebSocket. This is a separate decision, not a "request that cannot be
masked", so `on_unsupported: pass` does not let such a request through.

### Continuation history

```yaml
trusted_client: local-single-user  # without it, continuations are rejected
state:
  session_ttl: 24h   # lifetime of a response chain; extended by each new response
  tenant: default    # permanent project namespace
  store: memory      # memory | sqlite
  # path: /var/lib/llm-guard/history.sqlite   # sqlite only
```

OpenAI Responses continuations (`previous_response_id`) and Claude
continuations (`thread.type: continue`) restore markers of parent responses
from the history. The history is isolated by the triple "tenant, client,
backend":

- **tenant** — `state.tenant`. It is not derived from the project key, so
  changing `LLM_GUARD_PROJECT_KEY` does not lose the history. Two proxies with
  a shared history file share the history only if they have the same `tenant`;
- **client** — `trusted_client`, the name of the client the operator vouches
  for. Without `trusted_client`, continuations are off: one client's history
  must not restore secrets for another client with the same provider key;
- **backend** — the provider's format, scheme, and host, plus the credentials
  from all sources of the endpoint registry's `credentials` policy: headers
  (`Authorization`, `X-Api-Key`, `X-Goog-Api-Key`, `OpenAI-Project`, and
  others), query parameters (`?key=`), and URL userinfo
  (`http://user:key@host/…`, from which the transport builds Basic auth). Two
  provider keys never share response identifiers.

A request with no credentials or ambiguous ones (a repeated header or
parameter, userinfo together with the header the transport builds from it)
has no backend: the continuation is rejected with the reason
`backend_required`, and no history is published for it.

A continuation whose parent is unknown, expired, or cannot be loaded is
rejected with the reason `missing_parent` (or `history_unavailable`) instead
of going to the provider as a new conversation: there would be nothing to
restore the parent's markers from. The client starts the conversation over.

`store: memory` keeps the history in process memory: after a restart it is
empty. `store: sqlite` stores it in an encrypted SQLite file (`console/store`;
the layout and key rotation are in [docs/console/state.md](console/state.md)).
The file's directory is created with permissions `0700`, and the file itself
with `0600`. An existing proxy history directory must have permissions no
wider than `0700` (the `securefs.OwnerDir` check): a directory accessible to
the group or others is rejected, and permissions are not changed
automatically. A relative `state.path` resolves from the process working
directory: for `history.sqlite`, the current directory `.` itself is checked.
Use a separate private directory, for example `state/history.sqlite`, or an
absolute path in a directory with permissions `0700`. The directory and the
database file cannot be symlinks, and the file must have permissions no wider
than `0600`. Every directory on the path to any database, including the
ancestors of its parent directory, must not be writable by the group or
others. The helper checks only the immediate parent; SQLite then reopens the
path, so an ancestor writable by others leaves a substitution window (TOCTOU).
Keys come from the environment: `LLM_GUARD_HISTORY_KEY` encrypts records, and
`LLM_GUARD_HISTORY_INDEX_KEY` keys the indexes and never changes. To rotate,
set a new `LLM_GUARD_HISTORY_KEY` and move the old one to
`LLM_GUARD_HISTORY_KEY_PREVIOUS`: maintenance re-encrypts live chains, after
which you can remove the old key.

The default stays `memory`: `sqlite` requires keys, a backup of the keys kept
separately from the file, and a decision on retention, so it is not turned on
silently. For production and for clients that continue Responses responses
(`previous_response_id`), use the ready-made example config
[`config.production.example.yaml`](../config.production.example.yaml).
`sqlite` does not override `session_ttl` or a change of provider credentials:
after those, a continuation still gets `missing_parent`.

Inside a `CONNECT` tunnel, the request always goes to the `CONNECT` target,
so the proxy checks it against the `Host` header (and against the address in
absolute form), ignoring case, a trailing dot, and the default port. On a
mismatch, the client gets HTTP 421 `{"reason":"misdirected_request"}`, and the
provider receives neither the headers nor the request body (a preliminary TLS
handshake to obtain the certificate is possible): otherwise the protection
decision would be made for one address while the request was delivered to
another.

The scheme of an absolute address can only be `http` or `https`; `ws` and
`wss` are allowed for a WebSocket upgrade and are normalized to `http` and
`https` before the rules are checked. Other schemes, and `ws`/`wss` without
an upgrade, get HTTP 400 `{"reason":"unsupported_scheme"}`. Inside `CONNECT`,
the scheme must match the transport: `https` over TLS, `http` in an
unencrypted tunnel. Otherwise the response is HTTP 421
`{"reason":"misdirected_request"}`.
An explicit port in Host and the URL must be a number from 1 to 65535 without
leading zeros; an invalid or empty port (`host:`) gets HTTP 400
`invalid_authority`. IP literals in requests must be canonical: dotted-quad
IPv4 or RFC 5952 IPv6. IPv4-mapped IPv6 and numeric IPv4 aliases (for example
`127.1`, `2130706433`) get the same refusal. DNS names are lowercased without
a trailing dot. The catalog normalizes valid IP literals in matching keys and
rejects ambiguous numeric IPv4 names in YAML entries at load time.

## Interception

```yaml
intercept:
  bypass: ['github.com', '*.github.com']  # no decryption or masking
  sniff_body: true
```

Hosts in `bypass` go through a pass-through tunnel. Clients of these hosts do
not need the MITM CA. In the script, this is the `BYPASS` variable.

## Journal and console

```yaml
admin: {listen: '127.0.0.1:9081'}
journal:
  enabled: true          # false: no journal is written, the console port does not open
  dir: .llm-guard-journal
  key_dir: .llm-guard-keys/journal # must be outside journal.dir; back up keys separately
  key_epoch: "1"        # separate journal encryption key; changing it starts rotation
  ttl: 30d               # retention period; also 12h, 90m
  store_originals: true  # false: only the masked copy of what was sent
  store_bodies: true     # false: only metadata, counters, and markers
```

The console shows the list of exchanges with filters, the dialog message by
message, findings with highlighted substitutions, rules with their hits,
testing on samples, and statistics. It also manages the policy: host security
settings, rule-sets, groups and rules, the rule builder, and exceptions
([Runtime policy](#runtime-policy)). Substitutions are markers,
fictitious values (`alias`), and irreversible redactions (`redact`). The proxy
console key grants all rights (`read`, `reveal`, `edit`): the config has no
separate read-only mode.

The console runs when the journal is enabled (`journal.enabled: true`):
without it, the `admin.listen` port does not open, the policy stays as written
in `policy.db`, and `llm-guard rulesets update` updates the rule-set
artifacts.

The console requires a key in every mode; loopback is no exception.

**Where the key comes from.**

| Mode | Console key | Printed |
| --- | --- | --- |
| public (`tls`) | `LLM_GUARD_ADMIN_KEY`, required | never |
| `LLM_GUARD_ADMIN_KEY` set | the variable's value | never |
| local, `LLM_GUARD_PROJECT_KEY` set | derived from the project key (differs from it), stored in `ca_dir/console.key` | when the file is created or when the derived key changes (the project key changed) |
| local without `LLM_GUARD_PROJECT_KEY` | random, stored in `ca_dir/console.key`, survives restarts | only when the file is created |

The file `ca_dir/console.key` is created atomically with permissions 0600. The
key is **not** printed on every start: the line

```text
console key (LLM_GUARD_ADMIN_KEY overrides): 3f9a…
```

appears in stderr only when the file is created or changed. To see the key
again, read the file explicitly: `cat <ca_dir>/console.key`. For a new random
key, delete the file and restart the proxy.

**Sign-in.** Scripts send `Authorization: Bearer <key>` with every request.
In a browser, you enter the key on the sign-in screen:

- **HTTP on loopback** (`http://127.0.0.1:9081`) — the key is kept only in the
  tab's memory and sent as a bearer header; there is no cookie. After a page
  reload, you enter the key again.
- **HTTPS** — `POST /api/session` issues the cookie `__Host-llmguard` (Secure,
  HttpOnly, SameSite=Strict) for 7 days and an `X-CSRF-Token`; a page reload
  restores the session. Cookie-authenticated mutations require
  `X-CSRF-Token` and same-origin.

**Expiry and sign-out.** The cookie is signed with a derived console key and
a random generation of the process's session manager. An authenticated
sign-out (`DELETE /api/session`, a cookie with CSRF or a valid Bearer) changes
the generation and revokes all of the manager's cookie sessions in the
process, including copies. An unauthenticated sign-out only deletes the
browser cookie; a cookie without CSRF gets 403 and does not revoke sessions.
After a host restart, a plugin portal re-creation, or a key change, you need
to sign in again. Failed sign-ins are limited to 10 attempts per minute per
IPv4 address or IPv6 /64 prefix.

Without a key, only the sign-in screen files and, in public mode, `/ca.pem`
are available.

**Migration.** The local console used to open without a key. Now scripts and
bookmarks for `http://127.0.0.1:9081` must pass the key. Policy changes are
saved to `policy.db` (schema v2) with CAS on `expected_version`.

`store_originals: true` keeps the original values for reveal, but on disk they
are encrypted with AES-256-GCM (database schema 5, ciphertext version 3). All
four bodies, findings, paths, and YAML versions with examples are encrypted
with separate journal keys. The keys are created automatically in
`journal.key_dir/journal-<epoch>.key`; an independent fingerprint key lives in
`journal.key_dir/fingerprint.key` (0600; include it in the key backup separately
from the database; if lost, it is not re-created). `journal.dir` must be a real
directory with permissions no wider than `0700`; `journal.db` must be a regular
file with permissions no wider than `0600`, and symlinks are rejected without
touching their targets. The key directory is outside journal.dir; key and
journal backups are stored separately. By default, the proxy uses
`<parent of ca_dir>/.llm-guard-keys/journal`, and CPA uses
`data_dir/keys/journal`. Move the old journal.dir/keys directory as a whole
rather than copying it. Automatic rotation triggers at up to 2²⁴ encryptions
per epoch. Do not substitute history, index, or marker keys for journal keys.
For plaintext schema 2, moving the keys does not replace the cleanup. All
bodies and historical rule versions are available only with reveal.
[Rotation and schema](console/journal.md).

Console addresses: Portal API v2 under `/api/`, the page and its files under
`/`, and in public mode also `/ca.pem`. The API routes are listed in the
[console contract](console/contract.md#transport-and-routes-portal-api-v2).
The console code lives in the module `github.com/andreeyka/llm-guard/console`
(packages `console/policyctl`, `console/policystore`, `console/ruleset`,
`console/inspector`, `console/journal`, `console/portal`, and others); the
CLIProxyAPI plugin includes the same code. The page gets the API base path
from the server (the `llm-guard-transport` meta tag), so you can mount the
same interface under a different prefix. Only interface files at exact paths
are served: an unknown path returns 404.

A journal with a different table schema (`journal.db` from an older or newer
version) is no longer silently reset: startup stops with an error. The old
schema 2 requires an explicit cleanup: stop the hosts and run
`go run ./console/cmd/journal-maintain --dir <journal.dir> --action clear-legacy --confirm-delete-plaintext`.
The command irreversibly deletes the old journal, including verdicts; the next
start creates an encrypted schema 5. Do not leave the old plaintext file next
to the new one.

A journal record is the engine's final event for an exchange: findings from
the request, observe rules, and restoration, shadowed rules (`shadowed`),
coverage, timings, sizes, and four bodies (the original request, the sent
request, the provider's response, the response to the client), up to 128 KiB
each. An exchange that the proxy rejected or passed before reaching the engine
(unsupported format, compression, WebSocket) is recorded by the proxy itself:
status, reason, size, and, with `store_originals`, the original request body.
What goes into the record:

| Setting | Bodies | Finding values |
| --- | --- | --- |
| `store_originals: true` | all four | original and replacement |
| `store_originals: false` | only a body in which no rule finds anything in any JSON name or value; in practice, the masked request | none |
| `store_bodies: false` | none, only sizes | original and replacement with `store_originals: true`; none with `store_originals: false` |

The rule version in a record is the revision of the engine's compiled policy
(a hash of rules and settings). It differs from the integer `policy.db`
version shown in the "Backup" (`Резервная копия`) block on the Settings tab;
the "Rule version" (`Версия правила`) link from a finding opens the YAML
snapshot of the rule the exchange worked with.

## Rules and rule-sets

The running process has no built-in catalog. Rules come from two places:

1. **YAML rule-sets** — external YAML files (over HTTPS, authorized with Git
   credentials) or local YAML files and directories that the server subscribes
   to. On load, `llm-guard` validates the YAML and compiles the rules with the
   engine directly into memory; the external repository has no compiler. The
   official sets are published in the private repository
   `andreeyka/llm-guard-rules`: `core-secrets` (secrets), `pii-ru` (Russian
   personal data), `pii-global` (international personal data), `pii-infra-geo`
   (infrastructure and geodata), and `saas-gitleaks` (gitleaks rules), which
   is disabled in the example configs.
2. **Custom console rules** — rules from the [rule builder](#rule-editor),
   stored in `policy.db`.

**Fail-closed with no fallback.** Loading is strict: if there are no enabled
rule-sets, or at least one enabled rule-set fails to load and compile (from
the local cache or, on a cold start, from the source), the proxy does not
start, and the CLIProxyAPI plugin refuses all traffic. There is no empty or
built-in "just in case" catalog.

### Subscriptions (`rulesets`)

```yaml
data_dir: .llm-guard
rulesets:
  - id: core-secrets
    type: remote
    url: https://raw.githubusercontent.com/andreeyka/llm-guard-rules/main/rules/core-secrets.yaml
    token_env: LLM_GUARD_RULES_TOKEN
    update_interval: 6h
    enabled: true
  - {id: team, type: local, path: ./rules/team.yaml, enabled: true}
  - {id: team-dir, type: local, path: ./rules.d, enabled: true}
```

| Field | Meaning |
| --- | --- |
| `id` | `[a-z0-9][a-z0-9_-]{0,63}`, unique; must match the `id` of the YAML set (if `format: 1` is set) |
| `type` | `remote` (HTTPS) or `local` (a YAML file or directory) |
| `url` | the YAML file address for `remote`. `http://` and credentials in the URL are forbidden. Load errors show the address without the query string and fragment |
| `path` | for `local`, the path to a YAML file (`format: 1` or plain `version: 4`) or to a directory of YAML files |
| `token_env` | the name of the environment variable with the token (`LLM_GUARD_RULES_TOKEN`), not the token itself. The token is sent as `Authorization: Bearer` in all of the subscription's requests (private repository). An empty variable is a load error (fail-closed); the error names the subscription but not the `token_env` value: a GitHub token pasted here by mistake passes the variable-name check. Not allowed for `local` |
| `update_interval` | how often to check for updates (`6h`); 0 means manual only; at most once a minute |
| `auto_apply` | `true` applies an update immediately (not a version downgrade); otherwise it waits for confirmation in the console |
| `enabled` | a disabled subscription is not loaded |

Like `bootstrap`, the `rulesets` list only seeds an empty `policy.db`. After
that, you add, change, disable, and delete subscriptions in the console
("Rules → Rule-sets", `Правила → Наборы правил`, `#/rules?view=rulesets`).
A change is checked immediately: a subscription that does not load or does
not compile in the engine is not saved. You cannot delete the last enabled
rule-set.

**Cache and offline operation.** Downloaded YAML sets are stored by SHA-256
in `data_dir/rulesets/<id>/` together with an index (`current`, `previous`,
`available`, ETag, and the time and error of the last check). A restart takes
`current` from the cache and works without the network; the server contacts
the source synchronously only on a cold start. An update check is a
conditional GET with `If-None-Match`: a 304 response downloads nothing.

**Updates.** A new valid YAML set becomes `available`. In the console,
"Rule-sets" shows an update dot (when updates are available, a warning lights
up in the console header) and a preview: the rule changes and an audit of the
catalog that would result after applying (dead and shadowed rules, conflicts,
failing examples). "Apply" applies exactly the previewed set
(`expected_digest`), and "Roll back" swaps `current` and `previous`. If the
catalog with the update does not compile, nothing changes. Importing from the
repository's `manifest.yaml` (`POST rulesets/manifest`) shows the sets
available for subscription. Like connecting a subscription, it requires the
`edit` right: the request sends the token from the `token_env` variable to the
given address.

### The `llm-guard rulesets` command

```bash
llm-guard rulesets list -config config.yaml              # same as: status
llm-guard rulesets update -config config.yaml            # all enabled remote subscriptions
llm-guard rulesets update -config config.yaml -apply=false core-secrets
llm-guard rulesets verify rules/core-secrets.yaml        # check a YAML file or directory
```

`list` (`status`) prints the subscriptions from `policy.db` (before the first
start, from the config) with the source, version, available update, and the
time and error of the last check; with no subscriptions, the exit code is 1
("the proxy will not start"). `update` checks one or all enabled remote
subscriptions and, with `-apply` (the default), applies what it found in the
cache; a running proxy picks up the applied set on its next start, while the
console does the same without a restart with the buttons in "Rules →
Rule-sets" (`#/rules?view=rulesets`).

### Publishing your own rule-set

A rule-set is a regular YAML document of up to 16 MiB:

```yaml
format: 1
id: team
name: Team rules
version: 2026.12.1
min_engine_version: 0.2.0
wordlists:
  test_hosts: [localhost, example.invalid]
groups:
  - id: team-secrets
    title: Team secrets
    category: SECRETS
    default_action: enforce
rules:
  - id: team_token
    group: team-secrets
    category: SECRETS
    action: enforce
    pattern: 'team_[A-Za-z0-9]{32}'
    layout:
      value: '$match'
      parts:
        - hide: {capture: '$value', type: secret}
exceptions: []
```

The rules inside use the engine schema `version: 4` (see below); `groups`
describe groups for the console (`category` is `SECRETS`, `PII`, or `MIXED`;
`default_action` is `enforce`, `observe`, or `disabled`). Check the set before
publishing with the `llm-guard` binary itself:

```bash
llm-guard rulesets verify team.yaml                        # validate and compile in the engine
llm-guard rules audit -file team.yaml -no-builtins -strict # conflicts within the set
```

`verify` accepts either a single YAML file or a directory of YAML files and
checks that the set compiles in the engine. Publish the YAML files in a
private Git repository (connected over HTTPS with `token_env`) or distribute
them locally (`type: local`). The repository catalog is `manifest.yaml`
(`format`, `updated_at`,
`rulesets[]{id, name, version, url, sha256, rule_count, default_enabled}`).

### Rule audit: `llm-guard rules audit`

```bash
llm-guard rules audit -file rules/core-secrets.yaml -file rules/pii-ru.yaml -no-builtins
llm-guard rules audit -file team.yaml -probe 'token team_…' -cost -json
```

The command compiles the catalog and shows how its rules interact
(`engine.AuditCatalog`): dead and shadowed rules, overlaps across types and
categories, partial intersections, duplicate patterns, examples that fail in
the full catalog, missing metadata, and, with `-cost`, the cost of each rule.
A YAML rule-set (`format: 1`) and a directory are read the same way the server
reads them (wordlists, rules, exceptions). `-file` can be repeated; `-dir` adds
YAML catalog layers before the files; without `-no-builtins`, the files are
layered over the engine module's reference catalog; `-all-enabled` checks
disabled rules as if they were enabled; `-probe` adds text to the probe
corpus; `-json` outputs the report as JSON; `-strict` sets exit code 1 on a
critical problem. The "Rules → Diagnostics" section (`Правила → Диагностика`,
`#/rules?view=health`, `GET rules/health`) shows the same audit for the
current policy.

### Rule schema v4

A rule in a rule-set or layer is a `version: 4` object.

```yaml
version: 4
wordlists:
  test_hosts: [localhost, example.invalid]
rules:
  - id: inventory
    title: Inventory number
    description: Numbers from the equipment register
    tags: [assets, internal]
    group: inventory
    category: PII
    action: enforce
    tier: vendor          # structured | vendor | contextual | generic; empty means derived
    priority: 0           # -1000…1000, decides within a tier
    merge: auto           # auto (default) | none
    pattern: 'INV-[0-9]{6}'
    boundary: word
    allowlist: [$test_hosts]
    layout: {value: $match, parts: [{hide: {capture: $value, type: asset_id}}]}
    examples:
      match: ['ticket INV-004512']
      skip: ['INV-12']
```

- **`group`** — a rule family. The console shows the catalog by group and
  switches the action and mask mode of a whole group (`Вся группа`, Whole
  group); you can set initial overrides with `bootstrap.group_actions`.
- **`tier`, `priority`, `merge`** resolve overlaps between findings of
  different rules. The order is strict and does not depend on the order of
  rules in YAML or the order of rule-sets: higher tier first
  (`structured` > `vendor` > `contextual` > `generic`), then higher
  `priority`, then `SECRETS` before `PII`, longer match, smaller ID. An empty
  `tier` is derived: `layout.format` or `field` gives `structured`, `keywords`
  or `specificity: explicit-context` gives `contextual`, otherwise `vendor`.
  `merge: auto` merges overlapping findings of the same tier, category, and
  type into one; `merge: none` forbids merging. Details are in the
  [engine contract](engine/contract.md#rule-schema-v4).
- **`wordlists` and `$name`** — named word lists of the document. An entry
  `$name` in `context_dampeners`, `negative_keywords`, `banlist`,
  `stopwords`, or `allowlist` is replaced with the list's words at load time.
  A list cannot refer to another list; an unknown list is the
  `unknown_wordlist` error. A rule-set connected later can redefine a list,
  and all rules that refer to it read the new words.
- **`title`, `description`, `tags`** are for people: the console searches and
  filters by them, and they do not affect detection. Tags use lowercase Latin
  characters (`a-z`, `0-9`, `-`, `_`), up to 16 per rule.
- **`examples`** — texts that the rule must find (`match`) and must skip
  (`skip`). Each example runs through this one rule on every compilation. If
  an example fails, the policy is not published, and the error points to it,
  for example `examples.skip[0]`. An example for a field rule is the whole
  field value.

The policy compiles as a whole or is not applied at all: if a rule-set or
console rule does not compile, the previous policy keeps working, and the
console and log show the layer, rule, and field.

### Where a rule applies

The `scope` field restricts a rule by endpoint ID and by the path of a text
field in the request. For example, this is how a phone rule checks OpenAI
Responses input and an internal gateway while skipping tool call results
together with their nested fields.

```yaml
version: 4
rules:
  - id: phone_local_nine_digit
    # … other rule fields
    scope:
      endpoints: [openai-responses, team-gateway]
      paths: ['/input/**']
      exclude_paths: ['/input/*/output/**']
```

- `endpoints` — IDs from the exchange journal. For a request accepted without
  a match in the endpoint catalog, use `compatible`. An asterisk matches any
  number of characters in an ID, for example `openai-*`.
- `paths` — one match against the full path is enough. A path starts with
  `/`. The `*` segment matches one segment, and `**` matches zero or more.
  So `/input/**` includes the `/input` field itself, and
  `/messages/*/content` includes `/messages/0/content`. Other segments are
  compared literally. In key names, `/` is written as `~1` and `~` as `~0`.
- `exclude_paths` — exclusions with the same syntax. A match with any of them
  skips the field, even if it matches `paths`.

Each list is optional. An empty or omitted list sets no restriction. In the
rule builder, this is the "Where it applies" block (`Где действует`):
endpoints, paths, and excluded paths.

The catalog schema field `scope.immutable` is an optional boolean. It sets
whether the rule applies to immutable request options, identifiers, tokens,
and URL references. Without the field, the category default applies: `true`
for `SECRETS`, `false` for all other categories. An explicit `true` or `false`
overrides the default regardless of category. This filter does not affect
regular text. For example, `scope: {immutable: true}` turns on checking of
immutable values; a finding causes the request to be refused instead of the
value being changed. `scope: {}` restores the category default.

Paths are visible on the rule page in the "Request fields" (`Поля запроса`)
breakdown and in a finding's `path` field with
`journal.store_originals: true`. Masking, observation, and journal replay take
the scope into account. The sandbox and examples check text without it.

If a masking rule has restrictions, the cache reuses a result only for the
same text, path, and endpoint. Whole fragments are re-checked in that case.
Rules in observe mode have a separate detector.

### Field rules

A regular rule looks for matches inside text. A rule with a `field` field
checks one whole value, and the pattern must match the entire value. The
value is selected in one of two ways:

```yaml
- id: username_field
  category: PII
  action: enforce
  field: {keys: [username, user, login]}   # JSON member name, case-insensitive
  pattern: '[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,63}'
  layout: {value: $match, parts: [{hide: {capture: $value, type: username}}]}

- id: coordinates_point
  category: PII
  action: enforce
  field: {structure: geo_point}            # numeric structure, see above
  pattern: '.+'
  layout: {value: $match, parts: [{hide: {capture: $value, type: coordinates}}]}
```

- `keys` selects a string in tool arguments by field name. A value in an
  array belongs to the field that holds the array: `{"user": ["ivan"]}`. The
  field name is the context, so the value needs no label.
- `structure` selects a numeric structure. Regular rules do not read
  structures.

Field rules work in both styles. `scope`, exceptions, `observe`, and shadowing
apply to them the same way as to regular rules. A field rule is derived into
the `structured` tier. In the rule builder, a key-based field rule is the
"JSON field" recipe (`Поле JSON`, `json_field`).

### Macros

Long grammars are substituted into a pattern by name: `{{geohash}}`,
`{{angular_coordinates}}`, `{{known_city}}`, and others. They are stored next
to the parsers that read the same values. An unknown name is a catalog load
error, not literal text. Curly braces that do not form `{{name}}` stay as
they are.

### Structural patterns and other rules

A rule with `layout.format` parses a match by grammar: `uri`, `host_port`,
`pg_dsn`, and others. Such a rule owns the syntax of the value and the parts
it hides. A part it leaves open is available to other rules together with its
label, for example a query parameter key. Adjacent open parts form one region.
That is why the coordinates rule finds `mlon=37.62&mlat=55.75` inside a link,
while `token=...` in the same link stays with the link rule.

A structure yields to a value with explicit context (`specificity:
explicit-context`) that it cuts through or covers entirely. For example, a
project rule that reads single-word hosts sees a host:port pair in
`geo:55,37`, but the coordinates after `geo:` override it, while
`servers geo:8080` stays a host:port pair. Field rules and coordinate rules
with a label, key, or map scheme have explicit context.

The `uri` grammar can extract a map link's point into a separate `map_point`
role: `/@55.75,37.61,15z`, `!3d55.75!4d37.61` in a `data=` segment, and
`#map=15/55.75/37.61`. The role appears only if the rule declares it;
otherwise the point stays part of the segment or fragment. The built-in
`uri_components` rule hides it as coordinates, and the zoom level stays open.

The `explicit_host_port` rule reads a host:port pair only if the host name
contains a dot (`db.internal:5432`, `10.0.0.5:8080`) or the host is an IPv6
address in brackets. A single word before a colon is at least as likely to be
a key, label, or time as a host: `status:200`, `geo:55`, `UTC-05:30`. So
`localhost:8080` and `redis-master:6379` in text stay as they are, while in
links, DSNs, and shell prompts their own rules hide such hosts. Single-word
names and source code positions (`main.go:12`) are listed in the rule's
`allowlist` (through the `$name` wordlist, see "Rule schema v4"); a project
that needs single-word hosts only has to redefine that wordlist in its own
rule-set. The `authority` boundary requires the pair to start a token and the
port to be an integer: `src/app.py:40` and `v1.2:3.4` do not qualify. The
`outside_number_row` check of `coordinates_precise_pair` keeps a pair from a
row of numbers such as `1.234 5.678 9.012` from being taken as coordinates.

### Importing gitleaks rules

The command reads a local gitleaks TOML file and creates a YAML rule layer,
which you then move into your own rule-set:

```bash
llm-guard rules import-gitleaks -o gitleaks-import.yaml gitleaks.toml
llm-guard rules audit -file gitleaks-import.yaml
```

Without `-o`, the YAML goes to stdout and the report to stderr. The top of
the YAML records the source file name and SHA256, the date, counters, and skip
reasons. Skipping individual rules does not abort the import. Exit code 1
means a read, parse, or write error; 2 means an argument error.

The default is `-prefix gl_`: for example, `service-key` becomes
`gl_service_key`. New rules get **`-action observe`**. Publish them in a
rule-set, let them run in observe mode, open "Rule analysis"
(`Анализ правил`), review the findings, and turn on masking for the rules or
group you need in the console. Other `-action` values are `disabled` and
`enforce`.

`-existing` compares identifiers with the engine module's reference catalog:

- `skip` (default) lists rules that already exist and skips them.
- `override` writes only the changed fields and keeps the current `action`.
- `all` adds new rules and updates changed ones, including `action`.

The import carries over the pattern, secret group, entropy threshold,
keywords, tags, description, and text exceptions. General path exceptions from
an "OR" condition are listed in the report: the proxy sees text, not a file
path. A rule is skipped if it itself depends on a path, the whole line, an
`AND` condition, or an unknown field. A `regexTarget = "match"` exception can
be carried over when the checked value is the whole match. Compilation errors
also go into the report, including on import with `-action disabled`.

## Runtime policy

Everything that changes without a restart is a single state document
`policy_state`, schema v2, in `data_dir/policy.db` (SQLite). It is maintained
by the unified control plane `console/policyctl`, shared by the proxy and the
CLIProxyAPI plugin:

| Section | What |
| --- | --- |
| `security` | `on_unsupported`, `provider_credentials`, `file_operations`, `telemetry`, `observe_strict`, `audit_required` |
| `group_overrides`, `rule_overrides` | action overrides for groups and rules (`enforce` \| `observe` \| `disabled`) |
| `group_masks`, `rule_masks` | mask mode of groups and rules (`token` \| `alias` \| `redact`) |
| `custom_rules` | custom rules from the rule builder |
| `exceptions` | policy exceptions |
| `rulesets` | rule-set subscriptions and pinned artifacts |

### Applying changes live

Every change (a console edit, an import, an applied rule-set update)
atomically updates the single `policy_state` row in `policy.db` (schema v2,
with a monotonic `version` counter), compiles into a single engine policy, and
is atomically published to the running process. No restart or `SIGHUP` is
needed. If the policy does not compile or publish, the transaction rolls back
and the previous policy keeps working; the error shows up in the response, in
the status, and in alerts.

Mutations use optimistic locking: a request can pass `expected_version`, the
document version the client read; on a mismatch, `409 conflict` is returned.
The Settings screen (`#/settings`) offers backup and restore: download the
single schema v2 YAML file (`GET policy/export`) and import
(`POST policy/import`, YAML or JSON up to 8 MiB).

### Host security settings

`PUT policy/security` (the "Settings → Host security settings" section,
`Настройки → Безопасность хоста`, `#/settings`) sets `on_unsupported`,
`provider_credentials`, `file_operations`, `telemetry`, `observe_strict`, and
`audit_required`, the same settings that `bootstrap` seeds. The console
rejects, rather than ignores, a setting that the host does not enforce (the
CLIProxyAPI plugin always refuses unmaskable traffic and file operations).

### Observe mode

A rule has three states, set by the `action` field:

| `action` | What it does |
| --- | --- |
| `enforce` | finds and masks |
| `observe` | finds and writes to the journal but does not mask: the value goes to the provider as is |
| `disabled` | not applied |

Observe mode lets you try out a new rule or a gitleaks set on live traffic
before it starts changing requests. Rules in observe mode run separately from
the others: they do not take matches away from masking rules and do not change
what those rules find. They check the original request after masking, with
their own processing budget. If the budget runs out or an error occurs on a
request, only the observation is lost, and the request goes out as usual. Such
an exchange is marked "observation not performed" (`наблюдение не
выполнено`). Rules in observe mode do not check responses.

In the journal, observe findings are marked "Observe" (`Наблюдение`):

- **"sent as is"** (`ушло как есть`): nobody hid the value. This is exactly
  what the rule will add if you turn it on.
- **"hidden by X"** (`скрыто X`): rule X has already masked the same value.

The "Hits" (`Срабатываний`) counters on the rules page include observe
findings. In the exchange list they are shown separately, as `+N набл.`
(+N observed).

You switch a rule, a group, or a whole rule-set to observe mode in the console
("Rules", the "Whole group" (`Вся группа`) bar or the drop-down next to a
rule), see "Rule and group actions".

### Rule and group actions

The Rules screen (`#/rules`) uses a master-detail layout. On the left is the
navigation by rule group, plus links to the "Exceptions" (`Исключения`,
`#/rules?view=exceptions`), "Rule-sets" (`Наборы правил`,
`#/rules?view=rulesets`), and "Diagnostics" (`Диагностика`,
`#/rules?view=health`) sections. On the right is the rule table of the
selected group with the source (rule-set or custom rule), tier, priority,
type, action, mask mode, and hit count. The "Whole group" (`Вся группа`) bar
sets the group action (`Маскировать` · `Наблюдать` · `Выкл`, Mask · Observe ·
Off) and the mask mode ("Replace with", `Чем заменять`: `Маркер` · `Псевдоним`
· `Затереть`, Marker · Alias · Redact); when you choose `Наблюдать` or `Выкл`,
the mask mode choice is hidden. For an individual rule, the toggle sets its
own action or returns it to "Same as group" (`Как у группы (…)`).

API: `PUT rules/group-action` (`group`, `action`, `expected_version`),
`PUT rules/action` (`rules` — a list of IDs, `action`, `expected_version`),
`PUT rules/group-mask` (`group`, `mask_mode`, `expected_version`),
`PUT rules/mask` (`rules` — a list of IDs, `mask_mode`, `expected_version`);
an empty `action` or `mask_mode` removes the override.

A rule's effective action is computed with three-level precedence:

1. **An explicit rule action** (`rule_overrides`) has the highest priority and
   replaces everything else.
2. **An explicit group override** (`group_overrides[group]` or by rule-set ID)
   is a true override: it overrides the action from YAML (and the global `*`
   ceiling), and when the group returns to `enforce`, it also raises the YAML
   rules whose default was `observe` or `disabled`.
3. Otherwise, the rule's default action from YAML applies (capped top-down by
   its group's `default_action` in the rule-set), together with the
   **ceiling** of the global key `group_overrides["*"]` (for example, from
   `bootstrap.group_actions: {'*': observe}`), which only lowers the action
   (`enforce` → `observe` → `disabled`) and never turns on a disabled rule.

The "Diagnostics" section (`#/rules?view=health`, `GET rules/health`) runs an
audit of the current policy: dead and shadowed rules, type and category
conflicts, partial intersections, duplicate patterns, failing examples,
missing metadata, and, on request, rule cost. The top-level Playground screen
(`Проверка`, `#/playground`, `POST playground`) checks a rule and masking on
pasted text in four mask modes: "As currently configured" (`Как настроено
сейчас`), "Marker" (`Маркер`), "Alias" (`Псевдоним`), and "Redact"
(`Затереть`).

### Rule editor

You create custom rules in the visual rule builder (`#/rules/builder`, the
"+ Custom rule" button, `+ Своё правило`; "Edit in builder"
(`Редактировать в конструкторе`) and "Duplicate" (`Дублировать`) on custom
rules). A rule consists of metadata (`id`, `group`, `title`, `description`,
`category`, `action`, `tier`, `priority`, `tags`) and a typed recipe; you do
not need to write a regex. There are six recipes:

| Recipe | What it finds |
| --- | --- |
| `token_prefix` | a literal prefix and a run of characters from a set (`alnum`, `hex`, `digits`, `token`, custom): `acme_` + 32 characters |
| `key_value` | an assignment `key<separator>value`, hides the value |
| `phrase_value` | a natural-language phrase and the value after it ("my password is …") |
| `json_field` | the whole value of a structured field, by key name |
| `dictionary` | any term from a list |
| `custom_regex` | expert mode: RE2 and a capture group for the value |

Common recipe settings: boundary, type of the hidden value, minimum length
and entropy, keywords and stop words, context dampeners (including the
standard ones), `allowlist`, `banlist`, `stopwords`, checks, scope (endpoints,
paths, excluded paths), and `match`/`skip` examples.

- **Preview and sandbox** (`POST builder/preview`) — on every edit: per-field
  errors, the generated pattern, capture group names, example checks, and a
  sandbox on pasted text: what the rule finds (with the marker and the
  fictitious value), what the catalog finds, and where they conflict
  (`shadowed`, `merged`, `type_mismatch`).
- **Journal backtest** (`POST builder/backtest`) — up to the 500 most recent
  exchanges through the current policy and the policy with the rule, for no
  longer than 30 seconds: per-rule changes in hits and up to 50 examples.
  Requires the `reveal` right and stored originals
  (`journal.store_originals: true`). Nothing is published.
- **Save** (`PUT custom-rule`) compiles the rule into schema v4 and publishes
  the updated policy; `DELETE custom-rule?id=…` deletes it.

### Exceptions

General exceptions apply during masking and in observe mode. They come from
two places: the rule-set's `exceptions` list (read-only) and policy exceptions
created in the console ("Rules → Exceptions", `Правила → Исключения`,
`#/rules?view=exceptions`, or the "Exclude" (`Исключить`) button on a finding
or a frequent value). The lists are combined.

```json
{"value": "support@company.example", "note": "public support address", "enabled": true}
{"pattern": "^4111 ?1111 ?1111 ?1111$", "types": ["bank_card"], "note": "test card", "enabled": true}
```

An entry has one of two fields. `value` is compared like `banlist`:
case-insensitively, with whitespace trimmed from the edges of the found value.
An entry made of digits and `+` also matches the value after all other
characters are removed. `pattern` is an RE2 expression searched in the
original value. For a whole-value match, use `^` and `$`.

The `rules` (rule IDs) and `types` (types of hidden parts) lists are optional.
If both are set, both conditions must hold. For a composite rule, the whole
value is compared: for example, a full email address. The restriction
`types: [domain_name]` leaves only the domain of that address open. `note`
explains the purpose of the entry. Skipped parts do not create hits in the
journal. Rule examples are checked with general exceptions taken into
account.

A policy exception can additionally be restricted by `endpoints` and `paths`
(the same syntax as `scope`) and turned off without deleting it
(`enabled: false`). The Exceptions screen shows both sources; you can edit
only policy exceptions, and each change is saved to `policy.db` (schema v2)
and published to the engine. API: `GET exceptions`, `POST exceptions` (an
empty `id` creates an entry), `DELETE exceptions?id=…`.

### Rule analytics

A rule's name in the table opens its analytics for the journal retention
period:

- **Summary.** Hits, what was masked in requests, observe findings ("sent as
  is" and "hidden by others"), what was restored in responses, and the number
  of distinct values and exchanges.
- **"Taken by others"** (`Перехвачено другими`) shows how many times a masking
  rule's match fell entirely inside another rule's finding. The share is
  computed against all of this rule's matches in requests over the journal
  retention period, including masked, taken, and observed ones. The "Yields
  to rules" (`Уступает правилам`) breakdown leads to the rules that got those
  findings. An exchange stores only rule identifiers and counters, even with
  body and original storage turned off. If there are more than 64 pairs, the
  first 64 by rule identifier are kept. The counters appear for new
  exchanges.
- **Daily trend**, broken down by endpoint, value type, and request field.
  Fields are visible only with `journal.store_originals: true`.
- **Frequent values.** Values are recognized by fingerprint: a keyed hash
  whose key is stored in the journal database and never leaves it. So distinct
  values are counted even without storing originals, while the values
  themselves are shown only when the journal stores originals and bodies. If
  one value accounts for half of the hits or more, the console warns about
  it: most often this is a test key or a service address.
- **Labeling.** You can mark a value "False" (`Ложное`) or "True" (`Верное`).
  Labels and the fingerprint key are stored in the journal database and
  survive both the retention period and a journal reset. The "Exclude"
  (`Исключить`) button adds the value to the policy exceptions.
- **Scan time.** The rule's average time per field and its share of the total
  rule time. The first detector call and then every 32nd are measured, so
  that measurement does not slow down requests. Counting starts from the last
  policy publication.

The "Rule analysis" page (`Анализ правил`, `#/rule-report`, the "Journal
analysis" (`Анализ по журналу`) button in the "Rules → Diagnostics" section)
collects rules worth a look:

- with false values;
- noisy: one value produces half of the hits;
- ready to enable: in observe mode, they find what nobody else hides, and
  have no false labels;
- redundant: in observe mode, but everything they find is already hidden by
  other rules;
- "Fully shadowed" (`Полностью перекрыты`): a masking rule yielded to others
  and masked nothing itself. Review such a rule before deleting or reworking
  it.
- "Often yields" (`Часто уступают`): other rules took at least half of a
  masking rule's matches in requests. The report shows which rules took them
  most often.
- silent: enabled or in observe mode, but never hit;
- the most expensive in time.

Portal API v2 returns the same data: `GET rule-analytics?rule=…`,
`GET rule-report`, `GET rule-costs`; labels via
`GET`/`PUT rule-verdicts?rule=…`; and the example text, when the original is
available, via `GET hit-snippet` (requires `reveal`).

## Alerts

The summary and the "Alerts" (`Оповещения`) tile on the Settings tab
(`#/settings`) show active and recently resolved problems. A failed policy
publication ("Policy not applied", `Политика не применена`) appears
immediately; after the next successful publication, a resolution message
follows.

With the journal enabled, the server checks three more indicators:

- **Hit rate.** Masking and observe findings in requests are counted. A spike
  is at least `min_hits` findings in the last hour and at least `factor` times
  the hourly average over the previous 24 hours. A drop is zero findings when
  the average is at least `min_hits`, provided there were any exchanges in the
  hour. The check starts once there are at least six hours of history before
  the last hour and at least one exchange in the comparison period. The
  average accounts for the retention period and the time of the earliest
  exchange.
- **False positives.** Over a day, the share of findings on values marked
  "False" (`Ложное`) is above `false_share`, with at least `min_hits` findings
  in total.
- **Observation.** More than 10% of exchanges in an hour are marked
  "observation not performed" (`наблюдение не выполнено`).

Defaults:

```yaml
alerts:
  interval: 5m
  cooldown: 6h
  spike: {factor: 3, min_hits: 20}
  false_share: 0.2
  webhook: {format: json, timeout: 5s}
```

To send alerts, set `alerts.webhook.url`: HTTPS, or HTTP with a literal
loopback IP (`127.0.0.1`, `[::1]`), but not the name `localhost`. Credentials
and a fragment in the URL are forbidden; redirects are not followed. An HTTPS
webhook can also be on a private network. The `json` format sends the problem
type, rule, severity, message, and time; `slack` sends a `text` field.
Original values never go into messages. While a problem persists in the
journal, a reminder arrives at most once per `cooldown`. The webhook reports
resolution only for policy publication errors. Delivery errors are visible on
the alerts page. The status keeps the last error and the failure count, plus
the time of the last failure (`last_error_at`) and of the last successful
delivery (`last_success_at`). If a successful delivery came after the error,
the console shows "recovered" (`восстановлено`). Without a URL, alerts are
available only in the console. The list shows up to 100 entries, active ones
first. It is kept in memory until restart and is available through
`GET /api/alerts`.

## Endpoints

The built-in catalog recognizes:

| Provider | Operations |
| --- | --- |
| OpenAI | Chat Completions, Responses (and `compact`, `input_tokens`), Conversations (creation, items), Completions, Embeddings |
| ChatGPT (Codex sign-in with an account, including ChatGPT Gov) | Codex Responses and `compact`; cloud tasks and other Codex CLI calls (`wham/*`, `record`, `runtime`, `plugins`, memories, analytics, `api.chatgpt.com` turn-costs) as JSON documents; OTLP on `ab.chatgpt.com/otlp/v1/{metrics,traces,logs}` (JSON and binary OTLP Protobuf); the rest of the ChatGPT web app is refused |
| Anthropic | Messages, `count_tokens`; Claude Code telemetry, flags, metrics, feedback, and account calls (`event_logging`, `eval`, `claude_code/metrics`, `claude_cli_feedback`, `statsig.anthropic.com/v1/*`, `oauth/*`, onboarding, `privacy-consents`) as JSON documents |
| Google Gemini API | generateContent, streamGenerateContent, countTokens, embedContent, batchEmbedContents, OpenAI-compatible Chat |
| Google Antigravity (AGY / Cloud Code `v1internal`: `cloudcode-pa`, `daily-cloudcode-pa`, `daily-cloudcode-pa.sandbox`) | `v1internal:generateContent`, `v1internal:streamGenerateContent`, `v1internal:countTokens` (in `request`/`response` wrappers); metrics (`recordCodeAssistMetrics`, `recordClientEvent`) and service RPCs (`loadCodeAssist`, `onboardUser`, `fetchAvailableModels`, `*CodeAssistGlobalUserSetting`) as JSON documents |
| Google Cloud Telemetry (`telemetry.googleapis.com`) | OTLP/HTTP (`/v1/{traces,metrics,logs}`) and unary OTLP/gRPC (`/opentelemetry.proto.collector.{trace,metrics,logs}.v1.*Service/Export`) in JSON and binary OTLP Protobuf |
| Google Vertex AI (regional endpoints and the global `aiplatform.googleapis.com`) | Gemini (generate, stream, countTokens), Claude (`rawPredict`, `streamRawPredict`, count-tokens), OpenAI-compatible Chat |
| Azure OpenAI | Chat, Completions, Embeddings (deployments), Responses and `compact` |
| DeepSeek | Chat Completions, FIM (`/beta/completions`), Anthropic-compatible Messages |
| Mistral | Chat Completions, FIM, Embeddings |
| xAI | Chat Completions, Responses, Messages |
| Amazon Bedrock, Cohere | recognized but not masked: `on_unsupported` applies to them |
| Files and batches: OpenAI files, uploads, batches; Anthropic files, message batches; Gemini upload, batchGenerateContent | refused with `file_operation`; allowed by `file_operations: allow` |

JSON and streamed responses (SSE), tool calls, and their results are
supported.

`Content-Encoding` is parsed case-insensitively: `gzip` (also `x-gzip`),
`deflate` (zlib and raw deflate), `br`, `zstd`. Comma-separated lists and
multiple header fields form one stack in the order of application; `identity`
and empty elements are skipped. Up to three compression layers are allowed. An
unknown encoding or too many layers are handled as an unsupported encoding.
During buffered decoding, `max_body_bytes` limits the original body and each
removed layer. A modified body gets a normalized header; decoded SSE is sent
without `Content-Encoding`.

To add your own endpoint with a known format, put a YAML file in the
directory from `endpoints.extra_dir` (for example
`endpoints: {extra_dir: ./endpoints.d}`):

```yaml
# endpoints.d/team.yaml
endpoints:
  - {id: team-assistant, url: 'https://llm.corp.example:8443/team/ask', format: openai-responses}
```

Formats: `openai-chat`, `openai-responses`, `claude`, `gemini`, `json`, and
the OTLP formats `otlp-logs`, `otlp-metrics`, `otlp-traces`. `json` is a JSON
object or JSON array without a model protocol (telemetry, cloud tasks): rules
read every string value in it at any depth, keys are not read, and a body that
is not an object or array is rejected. `otlp-logs`, `otlp-metrics`, and
`otlp-traces` accept both OTLP/HTTP JSON (`application/json`, an object at the
root) and binary OTLP v1 Protobuf (`application/x-protobuf`), as well as unary
OTLP/gRPC (`application/grpc`, `application/grpc+proto`, with optional
`Grpc-Encoding: gzip|deflate`). The response to `json` and `otlp-*` is not
restored, so they require the `count_tokens`, `embed`, or `store` operation.
The catalog loader ignores files with the `.example.yaml` suffix in
`endpoints.extra_dir` (see the ready-made template
`endpoints.d/telemetry.example.yaml`). The endpoint catalog is read at
startup; changes take effect after a restart.

The `stream: true` field on an `endpoints` or `compatible` entry declares a
streamed response regardless of the `stream` field in the JSON request. It
defaults to `false`; in that case, `"stream": true` in the body turns on
streaming. The built-in Gemini/Vertex/Antigravity `:streamGenerateContent`
operations and Vertex Claude `:streamRawPredict` are already marked. For your
own streaming operations, add `stream: true`: the path suffix alone does not
turn on streaming.

```yaml
endpoints:
  - {id: team-stream, url: 'https://llm.corp.example/models/*:streamGenerateContent', format: gemini, stream: true}
```

If your own entry does not declare streaming (the field is missing or
`false`) and the body does not contain `"stream": true` either, an SSE
response is rejected before it reaches the client: HTTP 502 with
`{"reason":"unsupported_stream"}`.

### Provider operations and default refusal

The host of any `endpoints` entry is a **provider host**. A request to it with
a body, or a WebSocket upgrade, to an operation that is not in the catalog is
rejected with the reason `unregistered_operation` through the shared
`on_unsupported`: HTTP 422 with `block`, and the provider receives not a
single byte. This way, operations such as `/v1/realtime`, `/v1/vector_stores`,
or a new provider path do not go out unmasked just because someone forgot to
add them to the catalog. The host is determined by the entry's scheme, host,
and port; the path does not matter. A request without a body
(`GET /v1/models`) passes, as before, under `uninspected_methods`. Compatible
paths (`compatible`) do not make any host a provider host.

Each entry names an operation (`operation`):

| `operation` | What it is | Request | Response |
| --- | --- | --- | --- |
| `generate` (default) | generation | masked | restored |
| `count_tokens` | token counting: Claude `count_tokens`, Responses `input_tokens`, Gemini `countTokens` | masked | delivered as is |
| `complete` | legacy completions and FIM (`prompt`, `suffix`) | masked | restored (`choices[].text`, including in a stream) |
| `embed` | embeddings (`input`; Gemini `content`, `requests`) | masked | vectors, as is |
| `store` | what the provider stores: Responses conversations, Codex cloud tasks, telemetry | masked | as is |

The body of each operation is read by its format's member registry, just like
a generation body. `prompt` and `input` are a string or a list of strings.
Rules cannot read a list of tokens (`[1, 2, 3]`), so it is rejected
(`unsupported_input`). The body shape check (`format_conflict`) applies only
to `generate`.

An operation whose data the proxy cannot read (a file upload (multipart) or a
batch with references to uploaded files) is marked `support: files`:

```yaml
bootstrap:
  file_operations: block   # block (default) | allow; at runtime: "Host security settings"
```

`block` rejects such requests with the reason `file_operation`, and
`on_unsupported: pass` does not let them through. `allow` passes them without
masking, and the journal marks them as "passed".

Agent telemetry and analytics endpoints (OTLP, `event_logging`, Claude Code /
Codex / AGY metrics, `statsig.anthropic.com`, and custom entries from
`endpoints.d/` such as Clearcut/Sentry) are marked in the catalog with the
`telemetry: true` flag (functional `store` operations, such as cloud tasks,
`conversations`, `eval/*` feature flags, onboarding, and settings, are not
marked). The `telemetry` policy controls how such endpoints are handled:

```yaml
bootstrap:
  telemetry: mask   # mask (default) | drop | block; at runtime: "Host security settings"
```

- `mask` — regular masking and forwarding (for `support: unsupported`,
  `on_unsupported` applies);
- `drop` — a "silent sinkhole": the proxy answers locally with `200 OK` (`{}`
  for JSON, an empty response for `application/x-protobuf`, an empty 5-byte
  frame and a `Grpc-Status: 0` trailer for `application/grpc`), sends nothing
  out, does not store the body in the journal, and marks the record with a
  separate `dropped` status ("Dropped", `Погашено`, reason
  `telemetry_dropped`; it is not mixed with `blocked` and does not skew rule
  statistics);
- `block` — a hard refusal (`HTTP 422 {"reason":"telemetry_blocked"}` or gRPC
  `PERMISSION_DENIED` with `Grpc-Message: telemetry_blocked`); the
  `on_unsupported: pass` policy does not bypass it.

You can switch between `mask` / `drop` / `block` live in the console, in
"Settings → Host security settings" ("Agent telemetry", `Телеметрия
агентов`), without restarting the proxy.

`uninspected_operations` lists provider host operations that carry no user
data. They pass without inspection with the listed methods, with or without a
body. The built-in list is model listing (`GET`) for OpenAI, Anthropic, and
Gemini. You add your own operations with a layer:

```yaml
# endpoints.d/gateway.yaml
endpoints:
  - {id: team-assistant, url: 'https://llm.corp.example:8443/team/ask', format: openai-responses}
uninspected_operations:
  - {id: team-health, url: 'https://llm.corp.example:8443/health', methods: [POST]}
```

**Codex telemetry and OpenTelemetry (OTLP).** Codex sends OpenTelemetry
metrics, traces, and logs to `ab.chatgpt.com/otlp/v1/*`, and Google Cloud
Telemetry sends them to `telemetry.googleapis.com` (HTTP `/v1/*` and unary
gRPC). Both OTLP JSON (`application/json`) and binary OTLP v1 Protobuf
(`application/x-protobuf` and unary `application/grpc` with
`Grpc-Encoding: gzip` or `deflate`) are supported: all string fields are
masked on the fly with the same canonical `protojson` paths for `scope.paths`
as in OTLP JSON, while unknown length-delimited fields and non-empty
`bytes_value` are rejected fail-closed (`unsupported_input`; for gRPC, in the
`Grpc-Status` / `Grpc-Message` trailers). Raw binary bodies are not stored in
the journal's text fields (only the size and findings are recorded). If you
want, you can still turn off Codex telemetry in `~/.codex/config.toml`:

```toml
[analytics]
enabled = false
```

Your own corporate OpenTelemetry collector (`[otel]`, `exporter`,
`metrics_exporter`, `trace_exporter`) and shared SaaS telemetry hosts
(Datadog Logs, Sentry, Google Clearcut) are not in the built-in catalog by
default, so that they do not become provider hosts without the
administrator's knowledge. A ready-made commented-out template is in
`endpoints.d/telemetry.example.yaml`: copy it to `endpoints.d/telemetry.yaml`,
uncomment the entries you need, and, for non-standard OTLP ports, add them to
`egress.ports` (for example, `[443, 4317, 4318]`).

**ChatGPT in the browser.** `chatgpt.com` is a provider host: Codex with
ChatGPT account sign-in runs on it. All Codex CLI operations on this host are
described; the rest of the ChatGPT web app (`/backend-api/conversation` and
so on) gets the `unregistered_operation` refusal. `intercept.bypass` can only
exclude the whole host:

```yaml
intercept:
  bypass: ['chatgpt.com', '*.chatgpt.com']   # WARNING: also removes protection from Codex
```

This also turns off protection for Codex with ChatGPT sign-in. If you need the
ChatGPT web app without the proxy and Codex through the proxy, route only the
browser around the proxy (exclude `chatgpt.com` in its proxy settings or in a
PAC file), or run a separate proxy instance with this `bypass` for the
browser.

A host that runs other services alongside an AI API becomes a provider host
in its entirety once you add an entry for it. Its other operations with a
body must either be listed in `uninspected_operations` or stay refused.

### Compatible paths

Gateways compatible with OpenAI, Anthropic, and Gemini serve the same paths
on their own hosts. The catalog's `compatible` section lists such paths; a
POST to them on **any** host is protected the same way as a catalog endpoint,
even before the body is read. If the body cannot be masked (not JSON, a
different shape, too large, cannot be decompressed), `on_unsupported`
applies, refusal by default. The journal records such exchanges under the ID
`compatible`.

The built-in list:

| Path | Format |
| --- | --- |
| `/v1/chat/completions`, `/openai/v1/chat/completions`, `/openai/deployments/*/chat/completions` | `openai-chat` |
| `/v1/responses`, `/openai/v1/responses` | `openai-responses` |
| `/v1/messages` | `claude` |
| `/v1/models/*:generateContent`, `/v1beta/models/*:generateContent` and `:streamGenerateContent`, the same Vertex AI paths (`/v1/projects/*/locations/*/publishers/google/models/*:…`) | `gemini` |

Add your own path in `endpoints.d/`:

```yaml
# endpoints.d/gateway.yaml
compatible:
  - {id: team-gateway-chat, path: '/llm/*/chat', format: openai-chat}
```

You need a unique `id`, an absolute `path` without a query, and a known
`format`; an asterisk matches a non-empty part of a segment.

If a service that is not an AI API runs on one of these paths, exclude its
host from interception with `intercept.bypass`: otherwise its requests will be
rejected.

### WebSocket

Codex and other OpenAI Responses clients open a WebSocket to `/v1/responses`
(or to `chatgpt.com/backend-api/codex/responses`) and send
`response.create` events. A session to an operation that names a protocol
(`websocket:` on an `endpoints` or `compatible` entry) is masked message by
message; an upgrade to any other protected operation gets the
`websocket_unsupported` refusal under `on_unsupported`. The catalog's
`websocket` section describes the protocols:

```yaml
websocket:
  - id: openai-responses
    format: openai-responses     # body format of a masked message
    type_field: type             # JSON member that names the message type
    client:                      # what to do with a client message, by type
      response.create: {action: mask}      # a separate request in the format, masked
      response.append: {action: continue}  # same, and continues the session's last response
      # passes as is only if it contains nothing but these members
      response.interrupt: {action: forward, members: {response_id: id, event_id: id}}
    end: [response.completed, response.failed, response.incomplete, error]
    turn_wait: 30s               # how long create waits for the current response to end
    retains_responses: true      # the provider keeps the connection's responses with store: false
```

`members` on `forward` is an allowlist of message members, other than the
type member, with the value kind: `id` (a string of up to 128 characters from
letters, digits, and `._:-`), `boolean`, `number`. Free text is not allowed
in any form. A message with another member, a repeated member (including in a
different case), an object, an array, or a value of the wrong kind is refused
with `websocket_unexpected_member`. `mask` and `continue` have no member list:
the engine's format registry reads their whole body.

The built-in `openai-responses` protocol is assigned to Responses endpoints
(OpenAI, Azure, xAI, ChatGPT Codex) and to the compatible paths
`/v1/responses` and `/openai/v1/responses`. You connect your own endpoint the
same way:
`{id: team, url: 'https://llm.corp.example/v1/responses', format: openai-responses, websocket: openai-responses}`.
The protocol can live in another file in `endpoints.d/`; the entry and the
protocol must have the same format.

How a session is processed:

- Each `mask` or `continue` message is a separate engine exchange, recorded
  in the journal with the method `WEBSOCKET` and the ID
  `<session>/<number>`. The provider receives exactly the body the engine
  returned.
- Server events from that message up to an event from `end` are restored as
  one stream: a marker split across `response.output_text.delta` events is
  restored whole. An event from `end` completes the response and publishes the
  history before the proxy reads the client's next message. So
  `previous_response_id` within a session continues a response through the
  history of the same scope, including with `store: false`
  (`retains_responses`).
- `continue` without `previous_response_id` continues the session's last
  response: markers from past turns that the gateway (CLIProxyAPI) repeats in
  the response are restored. If there is no history for that response (it was
  not published, the response was cut off, or the message went out unmasked
  under `pass`), the continuation is rejected (`missing_parent`) instead of
  being masked as a new conversation.
- The session history is bound to the handshake credentials under the same
  `credentials` policy as HTTP. Without credentials, `continue` and
  `previous_response_id` are rejected (`backend_required`); other credentials
  do not continue another session's responses (`missing_parent`).
- A `mask` or `continue` message that arrives while the previous response is
  still running (the typical case is `response.create` right after
  `response.interrupt`) waits for that response to end for no longer than
  `turn_wait`. While it waits, the proxy does not read the client's next
  messages, so at most one message is queued, and the response events keep
  flowing to the client. When the response ends (`response.incomplete` after
  an interrupt), the message is masked as usual. If the response does not end
  within `turn_wait`, the message is refused with
  `websocket_overlapping_message`. With `turn_wait: 0`, the refusal is
  immediate.
- A message whose type the protocol does not name, a message without a type
  or with two type members (including ones that differ in case), a `forward`
  with a member outside the allowlist, or a binary, non-JSON, or unmaskable
  message is refused under `on_unsupported`. With `block`, the proxy closes the
  session with code 1008 and a reason (`websocket_unknown_message`,
  `websocket_unexpected_member`, `websocket_binary_message`, `invalid_json`,
  `unsupported_input`…), and the provider receives not a single byte of the
  message.
- With `pass`, such a message goes to the provider as is, **together with
  the whole turn**: a `response.create` of an unsupported shape goes out
  unmasked, and its response is not restored. For WebSocket, this costs more
  than for HTTP: one session has many turns. The journal records each such
  message with the status "passed", the reason, and the `partial` flag.
- A message larger than `max_body_bytes` closes the session with code 1009
  before any part of it goes further; the journal records it as "blocked"
  with the reason `body_limit`, as for HTTP. A server event over the limit
  cuts off the current response with the same reason. Fragmented frames are
  assembled into a message before masking.
- Server events outside a response (before the first `response.create` or
  after an event from `end`) go to the client as is, without restoration.
  Nothing leaks to the provider here, but the client sees a marker in such an
  event as a marker.
- Rules read request members that go to the provider but not to the model as
  document fields: in `response.create`, the same way as in an HTTP Responses
  or Chat Completions request. These are `metadata` (keys and values), `user`,
  `safety_identifier`, `prompt_cache_key`, and also `client_metadata`, the
  `prompt` variables, `stop`, `prediction`, and `web_search_options`. Claude
  `metadata.user_id`, `stop_sequences`, `mcp_servers` and Gemini `labels`,
  `stopSequences` are read the same way. Whatever is found is masked. The
  marker is deterministic, so the same `prompt_cache_key` produces the same
  marker, and the provider's prompt cache keeps working. Identifiers
  (`previous_response_id`, `conversation`) must be tokens without text;
  otherwise the request is refused. A member that is not in the format
  registry is read as a whole. Metadata with non-string values is refused
  with `unsupported_input`. Markers in the response's `metadata` are not
  restored.
- WebSocket over HTTP/2 (extended CONNECT, RFC 8441) is not supported. By
  default, the proxy's HTTP/2 server does not advertise
  `ENABLE_CONNECT_PROTOCOL`, and the client opens the WebSocket over
  HTTP/1.1. Such a stream is reset (`PROTOCOL_ERROR`). If the process runs
  with `GODEBUG=http2xconnect=1`, extended CONNECT gets the response 501
  `{"reason":"extended_connect_unsupported"}`; neither addons nor the
  provider see it.
- Compression (permessage-deflate) is negotiated with neither the client nor
  the provider; a compressed frame is a protocol error, and the session
  closes.
- If the engine cannot restore a response, the session closes with code 1011
  and a reason; the client does not receive unrestored events.

### Matching policy: paths and methods

Two catalog policies apply to all of its entries, both `endpoints` and
`compatible`.

`path_normalize` lists, in order, the steps that normalize a request path
before comparison. This keeps spelling variants that a lenient server would
accept anyway under protection: `/V1//chat/./completions/` is
`/v1/chat/completions`, and `/Backend-api/codex/responses/` is
`chatgpt-codex`. The host is always compared case-insensitively.

| Step | What it does |
| --- | --- |
| `decode_percent` | decodes `%XX` once; a decoded `/` splits segments |
| `resolve_dots` | removes `.` segments and resolves `..` |
| `collapse_slashes` | replaces several consecutive `/` with one |
| `trim_trailing_slash` | drops a trailing `/` |
| `fold_case` | compares case-insensitively |

`uninspected_methods` lists the methods that, without a body, pass to a
protected operation without inspection. The method is compared
case-insensitively. A request with a body (non-zero or unknown length, with
`Transfer-Encoding`) is always inspected, and so is a request with any other
method, which is rejected if it cannot be masked.

The query string is not inspected: only bodies are masked. This is a
deliberate decision. Providers accept the prompt and history only in the
body, and a bodyless `GET` to a protected operation reads something already
stored (for example, a response by ID). If some gateway sends data through
the query, remove `GET` from `uninspected_methods`: such a request will then
be rejected, because there is nothing in it to mask.

```yaml
path_normalize: [decode_percent, resolve_dots, collapse_slashes, trim_trailing_slash, fold_case]
uninspected_methods: [GET, HEAD, OPTIONS]
```

`credentials` lists every place where the client passes provider
credentials. The continuation history is bound to all of them (see
"History"), so the list must be complete for your gateway: credentials
outside the list do not separate history. `userinfo` names the header from
`headers` that the HTTP transport builds from the URL userinfo if the header
is missing.

```yaml
credentials:
  headers: [Authorization, X-Api-Key, Api-Key, X-Goog-Api-Key, OpenAI-Organization, OpenAI-Project]
  query: [key]
  userinfo: Authorization
```

These are the built-in values. A file in `endpoints.d/` can redefine any
policy as a whole list; an unknown step or an invalid method does not load.
Normalization affects only the comparison: the provider receives the path as
is.

## Public mode (tls)

In an intercepted `CONNECT`, the public proxy closes a stream that is not
HTTP or TLS, for example SSH. TLS records with an unsupported version go to
the TLS parser and do not turn into a raw tunnel. For deliberate pass-through
access to such services, add their hosts to `intercept.bypass`: this fully
turns off decryption and masking for those hosts. Local mode still passes raw
protocols through.

The `tls` section turns on public mode. Without it, everything works only on
loopback and without keys. With it, both listeners run over HTTPS with one
certificate, require keys, and can listen on external addresses. The
certificate comes from one of two sources.

**Let's Encrypt for an IP address** — no domain and no ready-made
certificate:

```yaml
listen: 0.0.0.0:8080
admin: {listen: '0.0.0.0:443'}
tls:
  acme_ip:
    ip: 203.0.113.10         # public IP for the certificate, required
    directory: https://acme-v02.api.letsencrypt.org/directory
    profile: shortlived
    email: ''
    cache_dir: .llm-guard-tls
    renew_before: 72h        # when to start renewal
    retry_min: 5m            # pause after a failure…
    retry_max: 1h            # …doubles up to this limit
```

The service issues and renews the certificate itself; details are in
[Certificates](certificates.md). Requirements: `ip` is public, and one of the
listeners is on port 443 (if it is the console, the journal must be
enabled).

**Your own certificate** — if you have a domain:

```yaml
listen: 0.0.0.0:8443
admin: {listen: '0.0.0.0:9443'}
tls: {cert_file: /etc/letsencrypt/live/guard.example.com/fullchain.pem, key_file: /etc/letsencrypt/live/guard.example.com/privkey.pem}
```

The certificate is reloaded on `SIGHUP` (`SIGHUP` does not touch the policy).
It must be issued by a CA: Codex (rustls) rejects a self-signed certificate.

`cert_file`/`key_file` and `acme_ip` are mutually exclusive. The proxy and the
console must listen on different ports.

### Restricting outbound connections

```yaml
egress:
  ports: [443]          # where CONNECT is allowed; 443 only by default
  allow_cidrs: []       # exceptions for internal networks, for example ['10.20.0.0/16']
```

The public proxy accepts only an authenticated `CONNECT` to ports from
`ports` and only to public addresses, checking them after DNS resolution.
Loopback, private networks, link-local (including `169.254.169.254`), and
other special-purpose ranges are closed unless listed in `allow_cidrs`.

Public mode ignores `HTTPS_PROXY`, `HTTP_PROXY`, `ALL_PROXY`, and their
lowercase variants from the environment: outbound connections open directly,
so the egress policy checks the actual destination address. Local mode keeps
the previous behavior of using the proxy from the environment. IPv6 addresses
with an interface zone (`%eth0`), including IPv4-mapped addresses, are
rejected even if they match `allow_cidrs`. For IPv6, public addressing is
limited to `2000::/3`; IANA special-purpose ranges (including documentation
ranges) and transition ranges are excluded. The `192.0.0.0/24` and
`2001::/23` blocks are excluded entirely, including narrower globally
reachable destinations: this is a conservative egress policy. IPv4-mapped
addresses are checked against the IPv4 policy; `allow_cidrs` exceptions still
apply to addresses without a zone. The shared IP classification is available
in the `console/egress` package: `Public` checks an address, and `Control`
applies the address policy after DNS; the calling code checks allowed ports.
The section takes effect only together with `tls`.

## Processing budget

The detector spends a limited budget on each request. There is one way of
accounting: physical work is counted (previously this was the `measured`
profile). Counters that grow with input size scale with the size of the
decompressed request body; the others are absolute. If a counter runs out,
`on_unsupported` applies, and the journal records the reason
`work_budget_exceeded`.

```yaml
work:
  # limit = min(hard_cap, base + per_kib × ceil(body / 1024))
  max_scan_bytes: {base: 4194304, per_kib: 65536, hard_cap: 268435456}
  max_candidates: {base: 8192, per_kib: 256, hard_cap: 524288}
  max_input_tokens: 4096          # markers and aliases already present in the input
  max_new_text_bytes: 67108864    # field text read by the detector
  max_item_hash_bytes: 67108864   # item hashing for the cache
  max_field_hash_bytes: 67108864  # field hashing for the cache
  max_occurrences: 262144         # findings in one request
  max_output_bytes: 67108864      # size of the masked body
```

These are the defaults; you can set any key on its own, for example
`work: {max_candidates: {per_kib: 512}}`. A scaled limit requires
`base > 0`, `per_kib >= 0`, and `hard_cap >= base`; `per_kib: 0` makes the
limit absolute. The arithmetic saturates: a body of any size gives no more
than `hard_cap`.

| Counter | What it counts | Limit rule | Usage on 2 MiB of history | Headroom at 2 MiB |
| --- | --- | --- | --- | --- |
| `max_scan_bytes` | every byte the detector reads, across all rules, including rejected spans and marker search | 4 MiB + 64 KiB per KiB, at most 256 MiB | code 23 MB, logs 42 MB, Russian text 41 MB | ×6.0 code, ×3.3 logs, ×3.4 Russian text |
| `max_candidates` | raw matches before overlap resolution | 8192 + 256 per KiB, at most 512 Ki | code 16K, logs 188K, Russian text 44K | ×33 code, ×2.8 logs, ×12 Russian text |
| `max_input_tokens` | markers and aliases in the input | absolute | 0 (in mask, the history arrives with original values) | — |
| `max_new_text_bytes` | field text | absolute, 64 MiB | ≈ 2.1 MB | ×30 |
| `max_item_hash_bytes` | item hashes (cache) | absolute, 64 MiB | ≈ body | ×30 |
| `max_field_hash_bytes` | field hashes (cache) | absolute, 64 MiB | ≈ text | ×30 |
| `max_occurrences` | findings | absolute, 256 Ki | logs 35K | ×7.4 |
| `max_output_bytes` | masked body | absolute, 64 MiB | ≈ 2.4 MB | ×28 |

Calibration uses deterministic code and log corpora (IP, host:port, email,
key=value) from `engine/corpus_test.go`: code uses about 11 KiB of scanning
and 9 candidates per KiB of body, logs about 20 KiB and 90. Russian text
(`engine/corpus_ru_test.go`: correspondence, contracts, logs, and code with
full names, addresses, SNILS (Russian individual insurance account number),
INN (taxpayer ID number), and Russian passports) uses about 19 KiB and 21.
The search charges read bytes in chunks of at most 4 KiB and reserves a full
rescan of a field before starting it, so running out of budget stops the
search no more than one chunk past the limit. The budget unit is a byte read,
not CPU time: a complex regular expression spends more time per byte than a
simple one for the same charge. The cost of individual rules is visible in
rule analytics and is limited when rules are written. By construction, the
absolute byte counters are at most about one body size, so 64 MiB never trips
before `max_body_bytes` (32 MiB) and catches only repeated processing.
Pathological input, for example hundreds of short addresses per kilobyte,
hits `max_candidates` and is refused.

A cold request (masking plus the observe pass, single-thread CPU time, Xeon
Gold 6448H): 100 KB of code takes about 17 ms, 1.6 MB of code about 0.25 s,
100 KB of logs about 45 ms, and 1.6 MB of logs about 0.73 s. Command:
`cd engine && go test . -run '^$' -bench BenchmarkMaskingCorpus/core -benchtime 5x`;
the `cpu-ns/op` metric does not depend on neighboring processes, while
`ns/op` does.

### Rule speed

Almost all detector time goes into Go's `regexp` package. So the engine runs
a rule's expression only where a match is possible. It derives those places
from the expression itself when the catalog loads, with no hints in YAML:

- **Windows around a literal.** If every match contains one of a set of words
  within a bounded distance from its start, the expression is tried only near
  those words. The engine expands alternatives with a shared prefix back into
  whole words: `time[ _-]?zone|tz` is searched by `timezone`, `time zone`, and
  `tz`, not by the letter `t`. The word set is limited to 64 variants, and a
  character class to four.
- **Anchors with a neighborhood.** Words and long runs of digits or base64
  characters, together with the alphabet of the adjacent parts of the
  expression, produce windows that are checked in a single pass over the
  text. If a part of the expression next to a word has unbounded length (a
  leading list `(word, )*` in an address, a tail `(, apt. 5)*`), the
  expression of that part itself bounds the window: the engine reads it
  forward or backward from the word and stops where the match ends. On
  ordinary prose this happens after one or two letters; if the part cannot
  start at that word, there is no window at all.
- **Alphabet runs.** For an expression made of numbers and separators with no
  strong word (phone numbers, IBAN, coordinates), the text is cut into maximal
  chunks of characters that a match can contain. A chunk is checked only if it
  is long enough and contains the required bytes and the required number of
  separate numbers for at least one branch of the top-level alternative.
- Otherwise, the expression scans the whole field.

A rule is cheap if every match contains a word of two or more characters near
its start, or if it consists of a narrow alphabet. Expensive cases: a leading
`[ \t]*` or `.*` before the only word, an alternative in which one branch has
neither a word nor a narrow alphabet, and `IGNORECASE` on expressions of
letters and digits: hexadecimal strings in code become alphabet runs. That is
why the coordinate rules are case-sensitive. "Rule analytics" shows rule time
on live traffic, and the profile shows it on corpora:

```sh
cd engine && LLMGUARD_RULE_PROFILE=5 go test . -run TestRuleCostProfile -v -count=1
# one corpus: code, logs, or ru (correspondence, contracts, logs, and code in Russian)
cd engine && LLMGUARD_RULE_PROFILE=5 LLMGUARD_RULE_PROFILE_KIND=ru go test . -run TestRuleCostProfile -v -count=1
```

Search changes are verified for equal findings: the
`TestMatcherEqualsFindAll` test and its fuzz variant compare the search of
every built-in rule with a full `FindAll`, and `TestDumpFindings`
(`LLMGUARD_FINDINGS_DUMP=<file>`) writes out all findings on the corpora and
on generated texts so you can compare two versions. The soft speed threshold
is `TestMaskingSpeed`: request time on 100 KB of code, logs, and Russian text,
in units of a reference `regexp` run on the same body. To compare with
another revision, run `scripts/bench-masking.sh origin/main`: exit code 1 on a
slowdown of more than 15%, exit code 2 if something could not be measured.

### Long history cache

There is an in-memory cache for repeated long histories. It is commented out
in [`config.example.yaml`](../config.example.yaml):

```yaml
cache: {max_bytes: 33554432, max_entries: 16384, ttl: 30m}
```

Repeating items that were already seen costs no scanning. The observe pass
reads fields through the same cache, with its own entries: on a repeated
1.6 MB history, it costs about 30 ms instead of 66 ms on code, and 35 ms
instead of 97 ms on logs. After a restart, the cache is empty.

### Migration: unified control plane and rule-sets

Rules and policy moved from files into a unified control plane
(`console/policyctl`), shared by the proxy and the CLIProxyAPI plugin.
Breaking changes:

1. **The running process no longer has a built-in catalog or layers.** The
   `rules` section is removed entirely: the `rules.d/` directory, the console
   edit layer, packs, the shared remote source, writing edits back to a file,
   file watching, and the console mode switch. Rules come only from subscribed
   rule-sets (`rulesets`) and custom console rules. If there are no enabled
   rule-sets, or one of them fails the check, the proxy does not start
   (fail-closed). For the private repository `andreeyka/llm-guard-rules`, set
   `LLM_GUARD_RULES_TOKEN`.
2. **Policy settings live in `bootstrap` and `policy.db` (schema v2).** The
   top-level keys `mode`, `mask_style`, `mask_domain`, `on_unsupported`,
   `provider_credentials`, and `file_operations` are removed, as are
   `bootstrap.mode`, `bootstrap.mask_style`, `bootstrap.alias_domain`, and
   `bootstrap.profile`: use `bootstrap.group_actions`,
   `bootstrap.group_masks`, `bootstrap.on_unsupported`,
   `bootstrap.provider_credentials`, `bootstrap.file_operations`,
   `bootstrap.observe_strict`, and `bootstrap.audit_required`. There is no
   global style or mode anymore: `group_masks: {'*': alias}` replaces
   `mask_style: aliases`, and `group_actions: {'*': observe}` replaces
   `mode: observe`; you change the actions and mask modes of individual groups
   and rules in the console. `bootstrap` seeds only an empty
   `data_dir/policy.db`; after that, settings change in the console, and
   backup and transfer use export/import of the single v2 YAML.
3. **Custom rules.** Connect project YAML files as your own rule-set
   (`type: local` for a file or directory, or `type: remote` over HTTPS) or use
   the console rule builder. Check before rollout with `llm-guard rules audit`
   and `llm-guard rulesets verify` (the old catalog check and the commands for
   building and signing sets are removed).
4. **Portal API v2.** The console API is under `/api/` with no version in the
   path; mutations use optimistic locking with `expected_version` on top of
   the schema v2 `policy_state` document
   ([console contract](console/contract.md#transport-and-routes-portal-api-v2)).
5. **`SIGHUP`** reloads only the TLS certificate; the policy applies live on
   every console change, and endpoints are read at startup.

### Migration: case-insensitive coordinates

`coordinates_dms` and `coordinates_grid` no longer search for lowercase
hemispheres, squares, and Plus Codes, or for the `d` degree unit: see
"Coordinate formats". This changes findings only on such records. If you need
them, you can restore the old behavior at the cost of speed in your own
rule-set build: add `flags: [IGNORECASE]` to these rules and remove their
`skip` examples that require lowercase forms not to be found; then sign the
set and check it with `llm-guard rules audit`. For `coordinates_dms`, the flag
brings back lowercase hemispheres, but not the `d` unit: it was removed from
the `{{angular_coordinates}}` macro.

### Migration: budget and default policy

Breaking changes:

1. **`on_unsupported` defaults to `block`.** The default used to be `pass`,
   and a request over budget (about 70 KB of logs or 850 KB of code) went to
   the provider unmasked with a 200 response. To restore the old behavior, set
   `on_unsupported: pass` explicitly (now via `bootstrap.on_unsupported` or
   "Host security settings" in the console); the proxy will warn about every
   such request.
2. **`work.accounting` is removed.** Accounting is always physical (formerly
   `measured`) and uses fast anchor-based search. A config with this key does
   not load: `work.accounting was removed`. Remove the key.
3. **`work.max_scan_bytes` and `work.max_candidates` are now scaled.** A
   number instead of `{base, per_kib, hard_cap}` does not load:
   `work.max_candidates is now a size-scaled limit`. An old absolute `N`
   corresponds to `{base: N, per_kib: 0, hard_cap: N}`, but usually removing
   the key is enough: the defaults are sized for histories of about 2 MiB. The
   units of `max_scan_bytes` changed: legacy accounting multiplied the field
   length by the number of rules, while now the bytes actually read are
   counted.
4. **The other counters (`max_item_hash_bytes` and others) always apply** and
   have defaults; you no longer need to set them together with
   `accounting: measured`.
5. **A WebSocket to catalog endpoints and compatible paths** is rejected with
   the reason `websocket_unsupported` (with `pass`, it passes and is recorded
   in the journal), over any transport, including `ws://` inside CONNECT.
   Previously, any non-POST request passed silently.
6. **Compatible paths are protected before the body is read, and the path is
   compared after normalization.** Previously, a POST to
   `/v1/chat/completions` and similar paths on a host outside the catalog
   became protected only if the body turned out to be JSON of the right shape;
   a body that was too large, could not be decompressed, was corrupted, or was
   JSON of a different shape went to the provider as is. Now the list of paths
   is set by the `compatible` section of the endpoint catalog (extended through
   `endpoints.d/`), and anything on them that cannot be masked is refused
   (`format_conflict`, `unsupported_media_type`, `body_limit`, and others) and
   recorded in the journal. Exclude services that are not AI APIs on such
   paths with `intercept.bypass`. The path is compared after the
   `path_normalize` steps, so `/v1/chat/completions/` or
   `/V1//chat/completions` are protected too; the same policy applies to
   catalog endpoints (`/Backend-api/codex/responses/` is `chatgpt-codex`).
   Responses without `input` but with `previous_response_id`, `prompt`, or
   `conversation`, and Gemini with only `cachedContent`, are not considered a
   shape conflict.
7. **Plain HTTP inside CONNECT** always goes through the proxy's checks,
   however large the header is and however the client splits it. Only a stream
   that cannot be HTTP, for example SSH, goes through a raw tunnel. A space at
   the start of the request line and a tab after the method also count as
   HTTP. A request inside the tunnel whose `Host` names a different address
   than the `CONNECT` target gets HTTP 421 and does not go to the provider.
8. **Any method with a body is protected.** Previously, only an exact `POST`
   was checked, and `post`, `PUT`, or `PATCH` with a body went to the provider
   as is. Now the method is compared case-insensitively, a request with a body
   to a protected operation is always inspected, and without a body only
   methods from the `uninspected_methods` policy pass (by default `GET`,
   `HEAD`, `OPTIONS`).

### Migration: remaining Codex and Claude Code calls (S17, continued 2)

Declared as JSON documents:

- Codex: `chatgpt.com/backend-api/record` (realtime transcript fragments),
  `runtime` and `runtime/*`, `plugins/*`, `wham/remote/control/environments`,
  `api.chatgpt.com/v1/analytics/codex/turn-costs`, OTLP
  `ab.chatgpt.com/otlp/v1/{metrics,traces,logs}`;
- Codex for ChatGPT Gov: Responses, `compact`, and `runtime` on
  `gov.chatgpt.com`;
- Claude Code: `api/oauth/claude_cli/create_api_key`,
  `oauth/account/settings`, `oauth/local_pairing`, organization onboarding,
  `overage_credit_grant`, `referral/redemptions`, `admin_requests`,
  `plugin_ratings`, `v1/privacy-consents`.

`ab.chatgpt.com`, `api.chatgpt.com`, and `gov.chatgpt.com` became provider
hosts: their other operations with a body are rejected. OTLP in protobuf is
rejected (`unsupported_media_type`); you can turn off Codex telemetry
(`[analytics] enabled = false`).

### Migration: Codex operations, Claude Code telemetry, completions responses (S17, continued)

1. **The `json` format** for requests without a model protocol: rules read
   every string value. New entries:
   - Codex CLI on `chatgpt.com`: `wham/tasks` (cloud tasks and their
     actions), usage requests, settings, credits, account check, workspace
     messages, security setup, `codex/memories/*`,
     `codex/analytics-events/events`, connector history, agent identity;
   - Claude Code on `api.anthropic.com`: `api/event_logging/batch` and
     `v2/batch`, `api/eval/*` and `api/eval-authed/*`,
     `api/claude_code/metrics`, `api/claude_cli_feedback`.

   After the first part of S17, these requests were rejected
   (`unregistered_operation`); before S17, they went out as is.
2. **`complete` responses** (legacy completions and FIM) are restored:
   `choices[].text` and stream fragments, like `generate` responses.

### Migration: operations outside the catalog (S17)

1. **On a provider host, an operation outside the catalog is rejected**
   (`unregistered_operation`, HTTP 422 with `block`, the upgrade is closed for
   WebSocket). Previously, any POST to an operation not in the catalog
   (`count_tokens`, `responses/compact`, `conversations`, `completions`,
   `embeddings`, `/v1/realtime`, …) went to the provider as is. A provider
   host is the host of any `endpoints` entry, built-in or custom. Add
   operations without user data to `uninspected_operations`.
2. **New masked operations**: Claude `count_tokens`, Responses `compact` and
   `input_tokens`, Codex `compact`, Conversations, Completions and FIM,
   Embeddings, Gemini `countTokens`, `embedContent`, `batchEmbedContents`,
   Claude and OpenAI-compatible Chat on Vertex AI, Chat and Messages on xAI,
   Messages on DeepSeek. Except for `generate`, their responses are not
   restored.
3. **Files and batches are rejected** (`file_operation`). You can restore the
   old behavior without masking with the `file_operations: allow` setting (now
   `bootstrap.file_operations` or "Host security settings").
4. **Catalog.** New `operation` and `support: files` keys on entries, a new
   `uninspected_operations` section, and `operation` on `compatible`.
5. **Engine.** New operations `engine.Complete`, `engine.Embed`,
   `engine.Store`, and `Operation.Valid`. The stream restorability check
   (`unsupported_stream`) applies only to `Generate`: a stream of another
   operation passes as is.

### Migration: WebSocket Responses

1. **A WebSocket to Responses endpoints is masked** rather than rejected: the
   built-in OpenAI, Azure, xAI, and ChatGPT Codex Responses entries and the
   compatible paths `/v1/responses` and `/openai/v1/responses` name the
   `openai-responses` protocol. An upgrade to other operations still gets
   `websocket_unsupported`. A built-in entry cannot be overridden from
   `endpoints.d/` (IDs are unique), so you cannot restore the old refusal for
   Responses through configuration.
2. **Inside a session, an unknown message closes the session** (1008) with
   `block`. A client that sends types beyond `response.create`,
   `response.append`, and `response.interrupt` adds them to its own protocol
   in `endpoints.d/`. A `response.interrupt` with members beyond
   `response_id` and `event_id` also closes the session
   (`websocket_unexpected_member`). A message action is set with an object
   (`{action: mask}`), not a string: the string form
   `response.create: mask` does not load.
3. **Top-level members are masked according to the registry** in all four
   formats, over HTTP and over WebSocket. Any member that is not in the
   registry is masked, and also:
   - OpenAI: `metadata`, `user`, `safety_identifier`, `prompt_cache_key`,
     `client_metadata`, the `prompt` variables, `stop`, `prediction`,
     `web_search_options`, descriptions in `response_format` and `functions`;
   - Claude: `metadata.user_id`, `stop_sequences`, `mcp_servers` (together
     with `authorization_token` if the rules recognize a secret in it, in
     which case the MCP server will not accept the request), and descriptions
     in `output_format` / `output_config`;
   - Gemini: `labels`, `stopSequences`, and response schema descriptions in
     `generationConfig`.

   Values found by rules go to the provider as markers. Rejected
   (`unsupported_input`):
   - metadata or labels with a non-string value;
   - an identifier that is not a token: `previous_response_id`,
     `conversation`, `prompt.id`, `container`, `thread`, `cachedContent`;
   - a member of unexpected shape.
4. **Catalog.** New `websocket:` keys on entries and a `websocket` section. A
   reference to an unknown protocol or to a protocol of another format is a
   load error.
5. **Engine.** `BeginRequest.ProviderRetains`, `BeginRequest.Continues`,
   `Completion.ResponseID`, and `Completion.Completed` are new fields; existing
   calls do not change.
6. **Absolute form.** A WebSocket upgrade sent to the proxy without CONNECT
   (`GET http://…` in absolute form) is served by the same WebSocket handler
   as an upgrade inside a tunnel, with the same checks.
7. **Provider credentials** (`mcp_servers[].authorization_token`, the
   `authorization` and `headers` of a Responses MCP tool, Vertex
   `apiKeyString`) go to the provider unmasked, even if a rule recognizes
   them. The journal shows `"[provider_credential]"` in their place. New key
   `provider_credentials: allow | block`, default `allow` (now
   `bootstrap.provider_credentials` or "Host security settings").

### Migration: proxy on the public engine API

The proxy no longer contains its own masking logic: every protected exchange
goes through `engine.Exchange` (Begin, Mask, Restore or stream, Finish).
Breaking changes:

1. **A continuation without the parent's history is rejected**
   (`missing_parent`, HTTP 422 with `block`). Previously, it went to the
   provider masked as a new conversation, and the parent's markers in the
   response were not restored. This also applies to continuations after a
   proxy restart with `store: memory`, after `session_ttl` expires, and
   without `trusted_client`: the client starts the conversation over.
2. **History namespace.** The history project used to be derived from the
   project key; now it is `state.tenant`, and the backend is a non-secret
   SHA-256 of the format, the provider address, and the credentials. Existing
   in-memory history is not carried over: after the upgrade, it is empty and
   simply expires with the process. There was no history file before this
   version.
3. **The exchange revision is computed when the body is read**, not when the
   headers arrive: rules saved between a request's headers and body already
   apply to it. The endpoint table is still taken as of the headers.
4. **Journal.** A record's rule version is the engine's policy revision.
   Without `store_originals`, findings are recorded without the original and
   the replacement value (marker); with `store_bodies: false` and
   `store_originals: true`, bodies are not stored, but encrypted finding
   values and markers are. A rejected request no longer gets a local
   `{"reason":…}` response written; the reason is already in the record. For
   a passed (`pass`) request, the original body and metadata are written, but
   the provider's response is not. The engine returns a non-2xx provider
   response as is and marks the exchange as partial (`partial`). Rule cost in
   analytics is computed from the proxy policy since it was loaded.
5. **An unknown content part type** (`unsupported_input`) is rejected: the
   engine's format registry covers every element type and does not guess
   unfamiliar ones.
6. **The long history cache** can keep fragments of a request that the proxy
   rejected after masking (`signed_body`). A repeat of such a fragment yields
   the same deterministic marker, so this does not affect the result.

The configuration is compatible, except for the new keys `state.tenant`,
`state.store`, and `state.path`; the defaults keep the previous in-memory
storage behavior.

Connection timeouts and streaming delivery errors are described in the
[running guide](running.md#proxy-timeouts-and-stream-termination).
