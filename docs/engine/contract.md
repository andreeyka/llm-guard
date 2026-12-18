# Engine contract

Module `github.com/andreeyka/llm-guard/engine`, Go 1.26.0. This document
describes the **current** API and is binding for hosts (the proxy, the CPA
plugin, and the console).

## Contents

- [Versions](#versions)
- [Packages](#packages)
- [Lifecycle](#lifecycle)
- [Actions](#actions)
- [Policy](#policy)
- [Rule schema v4](#rule-schema-v4)
- [Catalog audit](#catalog-audit)
- [Budget](#budget)
- [Request](#request)
- [Response and stream](#response-and-stream)
- [Concurrency and delivery](#concurrency-and-delivery)
- [Backend, history, keys](#backend-history-keys)
- [Events and capture](#events-and-capture)
- [Evaluate](#evaluate)
- [Fault codes](#fault-codes)
- [`engine/rules`: rule model](#enginerules-rule-model)
- [Two revisions](#two-revisions)
- [Checks](#checks)
- [Outside v0](#outside-v0)

## Versions

- **Module version**: the `engine/vX.Y.Z` tag. The first release is
  `engine/v0.1.0`: the surface is still evolving, and v0 may contain breaking
  changes.
- **Event schema version**: `EventSchema = 1`, the `Event.Schema` field. This
  versions the event shape for sinks, not the module: a v0.x tag does not mean
  schema 0, and schema 1 does not require module v1.
- **Rule file version**: `version: 4` in YAML (`rules.Version`); see
  ["Rule schema v4"](#rule-schema-v4). Other versions are not loaded
  (`invalid_version`): there is no compatibility with v2/v3.

## Packages

| Package | Purpose |
| --- | --- |
| `engine` | data path: policy, exchange, stream, history, events, Evaluate, endpoint registry, catalog audit (`AuditCatalog`) |
| `engine/rules` | rule source model for the control plane and tooling: reference catalog, schema v4 YAML model, wordlists, datasets, rule masking, layers, the `Set` control snapshot |
| `engine/internal/…` | core (`alias`, `builtin`, `catalog`, `detect`, `domain`, `geocoord`, `maskcore`, `payload`, `placeholder`, `protocol`, `ruleset`, `state`); other modules cannot import it |

The only third-party dependencies are `gopkg.in/yaml.v3`, `golang.org/x/net`,
and `golang.org/x/text`; there is no cgo. `net/http` comes in transitively
through `x/net/publicsuffix`; the engine has no transport behavior.
`scripts/check-engine-module.sh` checks this purity.

The detector, format walkers, markers, and budget are available only through
`engine`. As a result, every data path goes through the limits, Coverage, and
fail-closed handling.

## Lifecycle

```text
Compile(PolicySpec) → *Policy            immutable policy, Revision
New(Policy, Options, Dependencies)       engine; it owns the cache
  Reload(Policy)                         affects only future exchanges
  Status(), Close()
  Begin(BeginRequest) → Exchange         pins the revision before the body is read
    BindBackend(backend)                 once; see "History"
    BindAttempt(attempt)                 once, before Finish
    Mask(Document) → RequestResult       exactly once
    Verify(Document), Body(), Digest()
    Restore(ResponseInfo, body)          buffered response
    | StartStream(ResponseInfo) → Stream
        Push(chunk)… Finish(StreamEnd)
    Finish(Delivery) → Completion        always; idempotent
  Evaluate(Policy, EvaluationRequest)    isolated portal operations
```

- `Begin` requires a trusted `Scope.Tenant` and `Scope.Client`, `Format`,
  `Operation`, and `EndpointID`. Mask checks `Document.Format/Operation`
  against Begin (`format_mismatch`, `operation_mismatch`), and
  `Document.MediaType` selects the encoding for formats with several wire
  encodings (for `otlp-*`: `application/json` or empty for JSON, and
  `application/x-protobuf` for binary OTLP v1 Protobuf; an incompatible
  `MediaType` yields `invalid_input`).
- After Mask, call either `Restore` or `StartStream`/`Push`/`Stream.Finish`.
  A second Mask is a terminal `invalid_state`: the exchange no longer returns
  Body and Digest, Verify/Restore/StartStream refuse, and Finish performs
  cleanup.
- `Body()` is an independent copy of the result; `Digest()` is the SHA-256 of
  the body. `Verify(ctx, Document)` checks the format, operation, `MediaType`,
  and digest (constant-time comparison). The digest is not authentication and
  does not replace a trusted Scope, Backend binding, or executor ownership.
- `Exchange.Finish` emits no bytes: it reports delivery, publishes or renews
  history, and performs cleanup. An unfinished stream is closed with no output
  and no publication. After Finish, `Body()` returns nil.
- `Close` is idempotent: it stops accepting work and drops the cache;
  exchanges already started run to completion without the cache. Close does
  not close host-owned dependencies.
- `New`/`Reload` refuse if the dependencies cannot serve the policy: no
  `Keys`, `AuditRequired` without `Events`, or a cache without a positive TTL.

## Actions

Zero values are safe. The host must treat unknown actions as a refusal.

| Direction | Action | Rule |
| --- | --- | --- |
| Request | `Reject` = 0 | do not send any bytes |
| Request | `ForwardProtected` | Coverage.Complete, nil Fault; send exactly `Body` (if only observe rules are active, the body is unchanged and `FieldsProtected` = 0) |
| Response | `Abort` = 0 | emit no bytes, terminate the transport |
| Response | `Deliver` | emit the result; Fault is nil |
| Stream | `Hold` | empty output, wait for the next chunk |
| Response/stream | `PassUpstream` | emit exactly the returned upstream bytes; `Partial` = true; Fault may be diagnostic |

The engine has no `ForwardUnprotected`: any request error leaves `Reject`.

## Policy

`Compile` copies and validates `PolicySpec`:

| Field | Meaning |
| --- | --- |
| `RevisionSalt []byte` | optional per-instance salt, used only for the Revision hash; nil and an empty slice keep the previous revision byte for byte |
| `Layers []Layer` | YAML layers on top of the `Builtins` base catalog, in application order; `Layer.Name` is required (it is the File in diagnostics) |
| `Builtins fs.FS` | base catalog under the layers. nil means the module's reference catalog (`rules.FS`); a custom fs.FS is an isolated catalog, including an empty one (`fstest.MapFS{}`): then all rules come from rule-set and console layers, and no placeholder rule is needed |
| `IgnoreExceptions bool` | true compiles without catalog exceptions, for previews by users not allowed to see exceptions; false keeps the previous behavior |
| `Failure` | `ObserveStrict` (default: observe is best-effort), `AuditRequired` |
| `Budget` | see "Budget"; zero and incomplete budgets are rejected |
| `Capture` | see "Events and capture" |
| `ProviderCredentials` | `allow` (empty) or `block`; see "Request" |

Compile never reads the working directory and never downloads rules: the host
(`console/ruleset`) handles download, signature verification, and the rule-set
cache, and the engine receives ready YAML layers. The name `rules.ConsoleFile`
is reserved: a layer with this name is allowed only as the last entry in
`Layers` (otherwise `invalid_policy`); `policyctl` does not use it, and its
console rule layer is `console-custom.yaml`. Example checks during
`Compile(ctx, spec)` honor context cancellation and deadline before each rule
and example; cancellation returns the context code, not `invalid_policy`.
`Policy.Revision()` is the SHA-256 of the rules in order, the exceptions,
**all** policy settings (`IgnoreExceptions`, `Failure`, `Budget`, `Capture`,
`ProviderCredentials`), and the datasets, with a non-empty RevisionSalt
appended. This is the data policy revision. The version of the console policy
document is the `policy.db` integer; see "Two revisions". `Policy.Costs()` is
the sampled rule cost of this policy (`RuleCosts`: rule IDs and measurements
only).

`RevisionSalt` is added to Bound only when its length is non-zero. The salt is
not stored in Policy, is not returned in events or diagnostics, and does not
affect masking, exceptions, or Evaluate. The host is responsible for the
salt's randomness, secrecy, and stable storage; without a salt, the revision
can serve as an oracle for brute-forcing hidden content. Changing the salt
changes the revision but not the policy behavior. A non-empty salt sets the
`s1-<sha256>` format: the prefix lets hosts tell salted revisions from old
ones. An empty salt keeps the unprefixed format.

`IgnoreExceptions=true` removes exceptions from all layers (rule-sets and the
console layer) after loading, before example checks and detector
construction. This also applies to `EvaluateEditor`; the revision differs even
when the exception list is empty. Layer parse errors are still returned from
`Compile`.

Observe rules are best-effort by default: a failed observe pass (budget,
error) does not cancel completed masking, and the request proceeds with
`Coverage.ObserveSkipped=1` and `Coverage.Reason="observe_skipped: <code>"`.
`ObserveStrict=true` rejects such a request (`observe_failed`). Cancellation of
the request context always rejects.

## Rule schema v4

A rule file (`rules.Document`) consists of `version` and the optional
`wordlists`, `datasets`, and `rules`. A rule-set layer (a YAML set, rendered by
`console/ruleset.ToEngineLayerYAML`) and the console layer are documents of the
same `version: 4` kind; the project layer and the console layer can also
contain `groups` (see below).

```yaml
version: 4
wordlists:
  test_hosts: [localhost, example.invalid]
datasets:
  towns:
    arity: 6                      # forms per entry: 1 means an immutable pool
    templates: {f_a: [а, ы, е, у, ой, е], m_0: ['', а, у, '', ом, е]}
    entries:
      - {stem: Москв, template: f_a}
      - {template: m_0, stems: [Омск, Томск]}
      - {forms: [Нижний Новгород, Нижнего Новгорода, Нижнему Новгороду, Нижний Новгород, Нижним Новгородом, Нижнем Новгороде]}
      - {forms: [Сочи]}           # a single form is used for every position
    guess: [m_0]                  # templates for a value not in the table, by ending
    slot_hints: {из: 1, в: 5}     # the word before the value picks the position among equal forms
rules:
  - id: acme_api_key
    title: Acme API key
    group: cloud-ai-keys          # rule family; the console toggles it as a whole
    category: SECRETS
    action: enforce
    tier: vendor                  # structured | vendor | contextual | generic; empty means inferred
    priority: 10                  # -1000…1000, breaks ties within a tier
    merge: none                   # auto (empty) | none
    pattern: 'acme_[A-Za-z0-9]{32}'
    boundary: word
    allowlist: [$test_hosts]      # wordlist reference
    layout: {value: $match, parts: [{hide: {capture: $value, type: secret}}]}
    mask: {mode: redact}          # token (empty) | alias | redact
    examples: {match: ['key=acme_0123456789abcdef0123456789abcdef'], skip: ['acme_short']}
  - id: town
    category: PII
    action: enforce
    lexicon: towns                # instead of pattern: all forms of the dataset, case-insensitive
    boundary: identifier
    layout: {value: $match, parts: [{hide: {capture: $value, type: city}}]}
    mask: {mode: alias, pool: town_aliases}
```

| Field | Meaning |
| --- | --- |
| `group` | rule family (`[a-z0-9_-]`), e.g. `cloud-ai-keys`. A rule-set describes groups in `groups[]` (`title`, `category` `SECRETS`/`PII`/`MIXED`, `default_action`); the console shows the catalog by group and changes a group's action and mask mode with a single toggle |
| `tier` | coarse priority class for overlaps: `structured` (400) > `vendor` (300) > `contextual` (200) > `generic` (100). An empty tier is inferred from the rule's shape (`Rule.EffectiveTier`): `layout.format` or `field` gives `structured`; `specificity: explicit-context` or `keywords` gives `contextual`; otherwise `vendor` |
| `priority` | integer from `rules.MinPriority` (−1000) to `rules.MaxPriority` (1000), default 0; breaks ties within one tier, higher wins |
| `merge` | `auto` (empty means the same): overlapping findings merge into one span if both rules allow it and their tier, category, and entity type match. `none`: never merge; the winning rule's finding keeps its exact span |
| `wordlists` | named word lists of the document (`name: [words]`, name `[a-z0-9_-]{1,64}`). A rule references a list with `$name` in `context_dampeners`, `negative_keywords`, `banlist`, `stopwords`, and `allowlist`; on load the reference is replaced with the words (`rules.ExpandWordlists`). A list cannot reference another list; a reference to an unknown list is `unknown_wordlist`. A later layer can add lists or override a list: every rule in any layer that references it reads the new words |
| `datasets` | named tables of entries with `arity` forms each (`rules.Dataset`). An entry is `stem` + `template`, `stems` + `template` (each stem is its own entry), or explicit `forms`. Templates are expanded once when the YAML loads; the engine knows no grammar. `guess` lists templates for a value not in the table; in `slot_hints`, the word before the value picks the position among equal forms; `case_variants` and `translit` belong to a pool: register case variants and write the replacement in Latin script for a Latin-script source. An error is `invalid_dataset`; a reference to an unknown dataset is `unknown_dataset`. A later layer overrides a dataset as a whole |
| `lexicon` | instead of `pattern`: the rule finds all forms of the dataset with a case-insensitive Aho–Corasick automaton, leftmost-longest, within `boundary`. The finding carries the entry and the form position (`Lexeme`); masking does not look them up again. Cannot be combined with `flags`, `context`, `field`, `layout.format`, or `opaque_tokens` |
| `not_preceded_by` | regular expression: a match is discarded if the expression matches the text of its line immediately before it (no more than 256 bytes back), e.g. a password assignment before the value |
| `mask` | how the rule replaces what it finds (`rules.MaskSpec`). `mode`: `token` (default) is a reversible `[dlp:…]` marker; `alias` is a reversible plausible value of the same kind; `redact` is an irreversible type name (`[SECRET]`, zeros for a structure), and no pair is stored. Alias source: `pool: <dataset>` (a pool entry of the same form as the source; `source: <dataset>` says where to look up the forms of a value not found through `lexicon`) or `generator: <id>` with `params` (registry: `username`, `domain`, `email`, `ipv4`, `ipv6`, `uri`, `phone`, `timezone`, `coordinates`, `bbox`; the `domain_suffix` parameter applies to `domain`, `email`, and `uri`). `types: {<type>: {generator\|pool…}}` sets a per-type source for rules with several components. `mode: alias` without a source is `invalid_mask`; a structure (`field.structure`) cannot be masked with a marker. A source without `mode: alias` only allows an alias; the console turns it on |
| `groups` (layer) | `- {id, action?, mask_mode?, expires?}` sets the action and/or mask mode of all rules in the group. A rule entry in the same layer with `action`/`mask`/`mask_mode` takes precedence over the group; `mask_mode: alias` applies only to rules with an alias source. `expires` is allowed only in the console layer (`Catalog.GroupExpires`), and only with `action` `disabled`/`observe` |
| `mask_mode` (layer entry) | `- {id, override: true, mask_mode: token\|alias\|redact, expires?}` changes only the mode and keeps the sources. `rules.Set.ConfiguredMask` stores the mode below the console layer for rules whose mode the console changed (by rule or by group), like `Configured` does for actions |

The other rule fields (`scope`, `field`, `pattern`, `flags`, `boundary`,
`layout`, `context`, `specificity`, `keywords`, `min_length`, `min_entropy`,
`max_input_runes`, `checks`, `examples`, `title`, `description`, `tags`) are
unchanged; see [configuration, "Rule schema v4"](../configuration.md#rule-schema-v4).
Unknown rule fields, including the former `origin`, are rejected.

**Overlap resolution is deterministic** and depends neither on rule order in
the YAML nor on layer order (`engine/internal/detect/resolve.go`). Candidates
have a strict total order:

1. higher tier rank (`tier`);
2. higher `priority`;
3. `SECRETS` before `PII`;
4. longer span;
5. smaller rule ID (then span start and type).

On an identical span within the same tier and priority, the rule with explicit
context (`specificity: explicit-context`) wins. Overlapping findings merge
according to `merge` (above). Two rules with the same ID in different layers
are a `duplicate_rule`, except for an `override: true` patch in the format of
earlier layers.

## Catalog audit

`engine.AuditCatalog(ctx, *Policy, AuditOptions) (AuditReport, error)`
examines how the rules of a compiled policy interact: each rule runs alone and
as part of the full catalog on its own examples, the built-in probe corpus, and
`AuditOptions.ExtraProbes`, never on traffic.

| `AuditOptions` | Meaning |
| --- | --- |
| `IncludeDisabled` | check disabled rules as if enabled, to see which conflicts they would introduce |
| `ExtraProbes []string` | additional texts for the probe corpus |
| `RunCostBench` | measure the cost of each rule on synthetic text (`Costs`: `ns`, `ns_per_kib`, `candidates`) |

`AuditReport` contains rule counts by action, `dead_rules` (the rule does not
compile, wins none of its own examples, or all of its values are overlapped),
`shadowed` (values the rule finds on its own but yields to another rule;
`same_type`, `same_category`, `observe`), `conflicts` of kinds
`type_mismatch`, `category_mismatch`, `partial_overlap`, and
`duplicate_pattern`, `example_failures` (the example fails in the full
catalog), `missing_metadata`, `fallbacks`, and
`summary{critical_count, warning_count, fallback_count}`. Dead rules, failing
examples, and `duplicate_pattern` with fully identical detection are critical;
everything else is a warning. An expected tier fallback (a value the rule
yields to a rule of the same category and a higher tier, e.g.
`generic_api_key` yielding to a vendor rule) is not a warning: it goes to
`fallbacks` and `fallback_count`, and a rule that loses only this way is not
counted as dead. `AuditReport.Summarize()` recomputes `summary` from the lists;
the host calls it after filtering the report. `AuditReport.HasCritical()`
reports whether there is a critical problem.

Users: `llm-guard rules audit` (`-strict` exits with code 1 on a critical
problem), the console operation `rules.health` (`GET rules/health`), and the
rule-set update preview (`rulesets.preview`), which audits the catalog with
the update before it is applied.

## Budget

There is one accounting mode: measured, with a fast matcher. Only `Candidates`
and `ScanBytes` scale: `min(HardCap, Base + PerKiB·ceil(decodedBytes/1024))`,
with saturating arithmetic. The other limits are absolute and positive.
`ScanBytes` includes verifier work; there is no separate VerificationBytes.
Limits apply to the whole request, not to a field. `MaxBodyBytes` is checked
before the body is captured and parsed: on `body_limit` the event contains only
the size, without the body. This refusal takes precedence over a format or
operation mismatch. Cancellation and terminal state are checked even earlier
and do not capture the body.

`engine.DefaultBudget()` is the only source of default values. The host starts
from it and overrides fields. There is no "zero means default" rule: Compile
rejects a zero limit, so a configuration without a budget stays fail-closed.
The `TestContractDefaultBudget` test (engine/contract_test.go) checks the table
below against `DefaultBudget()`:

<!-- defaults:begin -->
| Field | Default value |
| --- | --- |
| ScanBytes | base 4 MiB, per_kib 64 KiB, hard_cap 256 MiB |
| Candidates | base 8192, per_kib 256, hard_cap 512 Ki |
| InputMarkers | 4096 |
| ItemHashBytes | 64 MiB |
| FieldHashBytes | 64 MiB |
| NewTextBytes | 64 MiB |
| Occurrences | 256 Ki |
| OutputBytes | 64 MiB |
| MaxBodyBytes | 32 MiB |
| MaxPendingStreamBytes | 4 MiB |
| MaxPendingFrames | 8192 |
| MaskTimeout | 0 |
| StreamIdleTimeout | 0 |
<!-- defaults:end -->

Ki/KiB/MiB are powers of 1024. A zero timeout adds no deadline.
`InputMarkers` counts markers in the input, not model tokens; `OutputBytes` is
the peak output size. Absolute limits are independent ceilings on work, not a
promise that any body smaller than `MaxBodyBytes` fits within every counter. A
cache hit charges the actual hashing and output work and the reproducible
logical costs, but not the physical scan that did not happen.

Context deadlines are cooperative: a regexp is not interrupted mid-call.
`MaskTimeout` covers the whole Mask call, including the fingerprint callback,
capture, and the event; a canceled or expired context after the callback
yields Reject (`canceled`/`deadline_exceeded`), even if masking had already
finished.

## Request

### Operations and endpoints

`Operation`: `generate`, `count_tokens`, `complete`, `embed`, `store`
(`Operation.Valid`). Masking is the same for all operations and follows the
format registry. Only `generate` is restored; responses to the other operations
are delivered as is, and the stream restorability check
(`unsupported_stream`) also applies only to `generate`.

`EndpointID` is a name in **the same namespace as `scope.endpoints` in YAML
rules**: 1–128 bytes of printable ASCII without spaces or `*`; otherwise Begin
and Evaluate refuse. The engine uses it as field context for rules with a
scope and for cache isolation; it does no routing and never reads the ID from
the payload.

- A host with its own route table (the proxy, `endpoints`) passes the ID of the
  table entry, and `engine.CompatibleEndpoint` (`compatible`) for accepted
  requests outside the table.
- A host without a table (the CPA plugin) takes the ID from the
  `engine.Endpoints()` / `engine.DefaultEndpoint(format, operation, streaming)`
  registry:

| Format | Operation | Streaming | EndpointID |
| --- | --- | --- | --- |
| openai-chat | generate | any | `openai-chat` |
| openai-responses | generate | any | `openai-responses` |
| claude | generate | any | `anthropic-messages` |
| gemini | generate | no / yes | `gemini-generate` / `gemini-stream` |
| any | other operation | — | `compatible` |

Registry IDs match the proxy's built-in table, so
`scope.endpoints: [anthropic-messages]` selects the same traffic in the proxy
and in CPA.

### Format registry and Coverage

The four model formats are described by closed shapes (`shape`) in
`engine/internal/protocol/registry.go`, shared by HTTP and WebSocket. The fifth
format is `json` (`engine.JSON`): an arbitrary JSON object or JSON array
without a model protocol (telemetry, cloud jobs); rules read every string value
at any depth (keys are not read), primitives at the root are rejected, and
operations with restoration (`generate`, `complete`) are forbidden. The
`otlp-logs` (`engine.OTLPLogs`), `otlp-metrics` (`engine.OTLPMetrics`), and
`otlp-traces` (`engine.OTLPTraces`) formats describe OpenTelemetry v1 export
without restoration (`store`) and accept either a JSON object
(`application/json`) or binary OTLP v1 Protobuf
(`Document.MediaType: "application/x-protobuf"`). The Protobuf walker has no
third-party dependencies, produces canonical `protojson` paths (matching OTLP
JSON for `scope.paths`), limits nesting (`64`), preserves unknown scalar fields
(wire types `0`, `1`, `5`), and is fail-closed: unknown length-delimited fields
(wire type `2`), a non-empty `AnyValue.bytes_value`, and findings in immutable
strings (`KeyValue.key`, `schema_url`, `EntityRef`) are rejected with
`unsupported_input`, while malformed wire format, invalid UTF-8, unsupported
wire types (`3`, `4`, `6`, `7`), and an incorrect `trace_id`/`span_id` length
are rejected with `invalid_input` (`invalid_protobuf`). The model format shapes
define the member kinds of requests, messages, parts, Responses items, and
Gemini settings. Exactly one handler selects each member:

- **text**: a string, content (a string or a list of parts), or arguments (a
  JSON object or JSON in a string); rules read the text and coordinate
  structures;
- **identifier**: a non-empty token of ASCII letters, digits, and `._:-/` up to
  256 bytes, otherwise a refusal; rules read references, and a finding causes a
  refusal, not a replacement;
- **scalar**: only a number, a flag, or `null` (`temperature`, `max_tokens`,
  `stream`, and other numeric/boolean options);
- **token**: recursively only such tokens, numbers, flags, and `null`; object
  keys must also be tokens (`model`, `reasoning`, `tool_choice`,
  `safetySettings`, and other enumerations or structural options); rules read
  all keys and string leaves, and a finding causes a refusal;
- **option-string**: a string without the token character restriction; rules
  read it, and a finding causes a refusal. Used, for example, for Gemini TTS
  speaker and voice names (spaces are allowed);
- **nested shape / list of shapes**: an object or a list of objects, validated
  and read by their own shapes; `null` means no value;
- **opaque**: media or a signature, neither read nor rewritten;
- **provider credentials** (`provider_credential`, the `providerCredentials`
  registry): a value meant for the provider itself: Claude
  `mcp_servers[].authorization_token`; Responses `tools[type=mcp].authorization`
  and `.headers.*`; Gemini/Vertex `…apiKeyConfig.apiKeyString`. Neither read
  nor rewritten; in captured bodies it is replaced with
  `"[provider_credential]"`. `ProviderCredentials: block` refuses with the
  `provider_credential` code. Nested Gemini requests `generateContentRequest`,
  `generate_content_request`, and `requests` items inherit the same registry,
  including further nesting. `RedactProviderCredentials(format, body)` uses the
  same paths.

Rules read every string leaf and object key of a shape, except explicitly
declared opaque values and provider credentials. Text members can be masked,
while a finding in syntax, options, or identifiers causes an
`unsupported_input` refusal: rewriting would change the meaning of the
request. The token character check supplements reading by rules; it does not
replace it. Immutable values (options, tokens, identifiers, and URL references)
are read only by rules that apply to such values. By default this
applicability is on for the `SECRETS` category and off for all other
categories. The catalog field `scope.immutable: true|false` explicitly
overrides this default for any rule; an absent field keeps the category
default. This is an additional filter and does not cancel
`scope.endpoints/paths/exclude_paths`. Text values are still read and masked
by all applicable rules. Residual risk: PII inside identifiers, URL references,
and string options (e.g. Gemini speaker and voiceName names) is not detected by
default; you can enable `scope.immutable: true` for a specific rule and accept
the risk of false refusals on domains, paths, and numeric parts of provider
identifiers. Applicability is part of the field cache key, including for
observe rules. The built-in mixed rule `uri_components` explicitly sets
`scope.immutable: false`: it also marks up non-secret domains and paths.
Passwords and secret query parameters in links are checked by the existing
`basic_auth_url`, `oauth_query_secret`, and API key rules; the new narrow
`url_query_signature` reads only the value of the `sig` query parameter (at
least 12 characters, mixed characters, and entropy of at least 3.5 bits per
character). In text, the existing URI markup is kept, and `sig` is masked in
addition. No other built-in rules are excluded.

An undeclared shape member is read in full: keys, strings, and
`GeoPoint`/`GeoBox` structures at any depth. For example, Chat
`messages[].name`, Claude `citations[].cited_text`, Responses `results[].name`,
and Gemini `toolConfig.retrievalConfig.latLng` are read. Opacity applies only
to a string at a position the shape explicitly declares: for example, the
Claude thinking signature, Gemini thoughtSignature, encrypted_content in
Responses reasoning/compaction, and in Claude web search results. The same
names in undeclared members are read normally. Media containers have nested
shapes: filename is read, and binary data/file_data and data: URLs are opaque
only with a valid base64/base64url alphabet and length (no whitespace,
optional padding). A data: URL requires `;base64`. Invalid encoding in opaque
positions and non-base64 data: URLs are rejected with `unsupported_input` as a
format violation; other URLs are also checked by rules for immutable values.
Tools in all four formats also use closed shapes: function names and
discriminators are immutable tokens, and MCP server_url is an immutable URL
reference. Gemini retrieval.externalApi.endpoint (also external_api) is
checked as an immutable URL reference; descriptions and undeclared members are
read as text. An unknown tool type and an unknown Gemini tools member are read
in full, excluding credentials from the same providerCredentials registry; by
themselves they do not cause a refusal. This is an exception to the refusal on
an unknown message part type. The credential exclusion applies only at request
positions the registry declares; conversational additional_tools do not
inherit it.

The **schema** kind walks JSON Schema recursively. All keys, including property
and definition names, and the values of syntax keywords (type, format, $ref,
pattern, required, and others from schemaKeywords) are immutable and are
checked by rules with scope.immutable applicability. Numeric and boolean
keywords are checked as scalar, and type/format/contentEncoding/contentMediaType
as token. A string instead of a schema is rejected; the exception is an array
of property names inside legacy dependencies. Nested schemas in properties,
$defs, items, anyOf/allOf/oneOf, if/then/else, and others use the same walk.
The values of title, description, default, const, enum, examples, $comment,
and unknown keywords are read as text, including keys and coordinate
structures inside these values. Findings are masked even in enum/const: the
provider receives a schema with markers.

This walk applies to tool parameters, Chat functions and response_format,
Responses text.format and mcp_list_tools / additional_tools declarations,
Claude output_format / output_config.format, Gemini
generationConfig.responseSchema / responseJsonSchema, and their snake_case
forms. Responses text is read in full by its shape, also with
format.type=text/json_object. Responses namespace recursively uses the same
shapes for nested tools: schema syntax is preserved, and descriptions are
masked. The full and fragment tool walks call the same toolsOf handler.

Gemini members are declared in both camelCase and snake_case. A wrong member
shape or a non-token option value is `unsupported_input`;
`systemInstruction` accepts only an object or `null`. A function name is a
token; Chat `tool_calls` requires `type: function` or `type: custom`. An
unknown part/item type or Gemini union member also causes a refusal. Signed
parts (`thought`, `thoughtSignature`, `signature`) are read but not rewritten:
a finding in them is `invalid_opaque_component`.

For a key, `Path` is the path of the named member plus `/~key`; for a value it
stays a plain JSON Pointer. For example, `/messages/0/content/~key` denotes the
name `content`, and `/messages/0/content` denotes its value. The `~key`
segment is reserved: in a plain JSON Pointer the `~` character is escaped as
`~0`, so there is no collision. This distinction is kept in fragments, events,
and Evaluate.

Inside objects, fields are walked in JSON order. The top level keeps the
computation order of the fragment cache; the full and fragment walks select the
same fields in the same order. The registries are covered by the
`TestRegistryCoversEveryFormat` fixtures and by shape tests.

`Coverage`: `Complete` is set only if all text in the format was walked;
`FieldsVisited` counts fields read by rules (including cached fragments);
`FieldsProtected` is the number of distinct paths with a replacement;
`FieldsSkipped` = 0 (the walker refuses instead of skipping); `Work` holds the
actual counters. YAML rules decide what is sensitive in the walked text.

### Continuations and streaming

- Mask reads only the top-level `stream`, `previous_response_id`, `store`, and
  `thread` from the body, with a single-pass scanner; duplicates of these keys
  are a refusal. Parent: Responses `previous_response_id`, Claude
  `thread.previous_message_id` when `thread.type=continue`. Publication:
  Responses when `store` ≠ false, Claude when `thread.type` is
  create/continue; otherwise the ancestor is renewed (Renew).
- `BeginRequest.ProviderRetains`: the transport stores every response
  regardless of `store` (Responses WebSocket), so a completed response
  publishes history as stored. `BeginRequest.Continues` is the parent ID for a
  body that does not name one; the body's own `previous_response_id` takes
  precedence.
- A stream is declared if `BeginRequest.Streaming` is set or the body has
  `"stream": true`. For a declared stream with restoration, Mask checks that
  the response can be restored (`unsupported_stream`). StartStream on an
  undeclared stream refuses.
- The replacement cache works when a Backend is bound; the entry key includes
  the revision, Tenant, Client, Backend, and the marker key ID; the parts are
  length-encoded, so an embedded NUL does not mix cache namespaces.

## Response and stream

A buffered response and complete stream items are walked with the same
message, part, Responses item, tool, and JSON Schema shapes as the request.
Envelopes select only conversation data (`choices[].message/text`,
`output[]`, Claude `content`, Gemini `candidates[].content`); provider
metadata, including `usage`, `id`, `model`, and envelope extensions, is not
rewritten. The Chat response shape extends the request `audio` shape with
`transcript` text: it is restored both in the buffer and in deltas; `id`,
`expires_at`, and binary `data` are preserved. Request audio references stay
immutable. Restoration replaces only issued markers and whole issued aliases,
including coordinate structures. Undeclared members are read in full: keys,
values, and structures. An unknown discriminator of a part, item, or nested
source does not cause a refusal: the object is read in full. An unknown Gemini
alternative is also read in full; adjacent known alternatives keep their
shapes. There is no blanket exclusion by the names `signature`,
`encrypted_content`, and the like.

Immutable positions of known shapes (syntax keys, options, identifiers, URL
references) and declared opaque positions in the response are preserved
unchanged, even if they contain a string that matches an issued marker or
alias. The request could not have issued a replacement at these positions: for
immutable values, a finding under `scope.immutable` leads to a refusal, and
opaque requires valid base64/base64url. The restorer does not apply
sensitivity rules and does not re-check the response encoding. Signed Claude
`thinking` parts with `signature` and Gemini parts with `thought: true`,
`thoughtSignature`, or `thought_signature` are preserved in full, including
unknown members. An unexpected value kind in a declared text field or
container (e.g. an object instead of a `text` string) is also preserved: the
request could not have issued a replacement at such a position. This does not
extend to undeclared members.

JSON in an arguments string is parsed explicitly; a JSON error remains a
restoration error. For Responses with `text.format.type=json_schema`, this also
applies to a non-empty `output_text.text`. An empty `output_text` contains no
replacements and is preserved without error, including completed JSON output
and stream deltas. For tool arguments, an empty string is allowed only in
`.added`, when the field is not yet filled; in a complete item it is an invalid
JSON object. String leaves inside arguments are not parsed again as JSON. Keys
inside arguments and undeclared objects are restored, and their `Path` keeps
the `/~key` suffix; syntax keys of shapes and schemas are immutable.

Stream fragments are described by tables of event families: Chat text,
refusal, and audio.transcript, `function_call.arguments`, regular/custom tool
calls; Claude text and JSON arguments; Responses `output_text`, `refusal`,
`reasoning_text`, `reasoning_summary_text`, `function_call_arguments`,
`mcp_call_arguments`, `custom_tool_call_input`, `code_interpreter_call_code`.
Fragments of one field are joined before restoration; Gemini keeps text
channels and `partialArgs`/`partial_args`. Claude `citations_delta.citation`
goes through the shared citation shape: `cited_text` and titles are restored,
and URLs and opaque fields are preserved. Responses
`output_text.annotation.added.annotation` is read in full, like
`output_text.annotations` in the buffer, including URLs, titles, and keys.
These events contain complete values, not text fragments. Complete parts use
the shared shape walk without restoring again the fields already assigned to a
stream channel. Restoration metadata contains the original `Path`, `Original`,
and all `SourceParts`, including when a marker is split across frames.

`ResponseInfo` contains the actual `Format`, `StatusCode`, `MediaType`, and
`Framing`. A missing or invalid status/framing, a format mismatch, an ordering
violation, cancellation, and a required audit failure yield `Abort`.
`FramingInvalid` = 0; `Auto` is an explicit opt-in. The engine does not
translate between formats.

- **Without restoration.** For `count_tokens` and other non-`generate`
  operations, a 2xx response gets `Deliver` unchanged with any media type on
  both paths. Non-2xx, and with restoration also a media type other than
  JSON/SSE, gets `PassUpstream` without a Fault; an empty MediaType counts as
  non-JSON. A body larger than `MaxBodyBytes` gets `PassUpstream` with
  `body_limit`.
- **Framing.** `RawSSE` accepts any byte splits. `JSONDocument` takes one
  complete bare JSON event per Push (CPA chat/gemini). `Auto` decides by the
  first significant byte after a leading BOM and whitespace: `{`/`[` means
  JSONDocument, `:` or a lowercase letter means RawSSE, anything else means
  PassUpstream; waiting is bounded by `MaxPendingStreamBytes`. This is one
  decision for `Restore` and `StartStream`, including a body that does not
  match its media type. During restoration in Auto, whitespace and a leading
  BOM (including one split across Pushes) do not complete detection. Only on a
  clean EOF with no significant bytes does the media type serve as a hint: JSON
  for a JSON media type, SSE for SSE.

  | Condition | Restore and StartStream |
  | --- | --- |
  | Non-2xx | PassUpstream |
  | 2xx, exchange without restoration | Deliver with any media type |
  | Restoring exchange, media type other than JSON/SSE | PassUpstream |
  | Admitted response, RawSSE | SSE restoration, including with a JSON media type |
  | Admitted response, JSONDocument | JSON restoration, including with an SSE media type |
  | Admitted response, Auto | Byte-based detection described above |

  Explicit framing determines parsing; the media type permits processing. A
  body incompatible with the framing is returned through PassUpstream with
  `restore_failed`. A non-empty JSON block of only whitespace contains no
  event: Restore and the stream return it unchanged with Deliver.

- **Push output.** Each `Output` element is one or more whole frames, or the
  exact upstream bytes after a fallback. `Stream.Finish` emits 0..N frames; a
  repeated call does not emit them again. A payload sent together with Done
  goes through Push first.
- **Fallback.** A parse error, a provider error/refusal, `response.failed`,
  exceeding the hold limits, or an unfinished marker on a clean EOF switches
  the stream to `PassUpstream`. The fallback boundary is what the API has
  already returned to the host: unemitted output is replaced with the original
  upstream bytes **starting from the first input byte not yet emitted**, and
  subsequent Pushes return the input untransformed. The restored prefix is not
  repeated; the host does not substitute its own buffer of the original. A
  buffered Restore with a fallback returns an exact copy of the whole body.
  `Partial` = true until the end. Only the `PassUpstream` action allows output
  when there is a Fault.
- **Failure and cancellation.** `UpstreamFailure` may flush held bytes without
  synthesizing a successful EOF. `ClientCanceled`/`DeadlineExceeded` emit no
  tail. An expired idle timeout and context cancellation are a permanent
  `Abort`.
- **Idle.** Progress is a non-whitespace byte on a line that is not a comment
  (`:`); SSE line state carries over between Pushes. For JSONDocument, progress
  is any non-whitespace byte. The check runs on Push using
  `Dependencies.Clock`; the engine has no timer. Keep-alives, spaces, tabs, and
  a not-yet-decided Auto do not extend idle during restoration. In transparent
  mode and PassUpstream, Auto bytes are not classified: a BOM counts as
  ordinary non-whitespace input. This protects against a lack of progress, not
  against slow delivery.
- Partial, pass-through, failed, and canceled responses do not publish
  history. Restorations already emitted stay in events whatever the outcome.

## Concurrency and delivery

`Exchange` contains a mutex; `Stream` uses the same lock. An incompatible
repeated call is `invalid_state`; Finish is idempotent. After Finish,
references to captured bodies and the stream restorer are released, Body is
empty, and Digest is zero; a repeated Stream.Finish does not return frames
emitted earlier. The host determines the chunk/EOF order; the mutex does not
restore transport order. Exchange and Stream must not be copied. `Engine`,
`StateStore`, `KeyProvider`, `EventSink`, and `Fingerprinter` must be safe for
concurrent use. Input buffers must not change during a call; output slices are
independent.

`Delivery.WrittenBytesKnown` reports the actually written prefix in the
coordinates of the concatenated engine output, including SSE framing. The
engine keeps only restorations within the written part. If the host translates
or re-encodes the output without an exact mapping, the offset is set to
unknown (CPA usually does this); `Event.ConfirmationKnown` preserves the
uncertainty. Written bytes alone do not allow history publication.

The host owns routing, retries, transport closing, plugin availability, and
journal access. For cleanup after cancellation, the host provides a separate
bounded context.

## Backend, history, keys

**Backend.** The host sets `Scope{Tenant, Client, Backend}`, never the request
JSON. Backend includes the provider, the format, and the credential identity
(not the secret). Begin allows an empty Backend (the CPA before hook).
`BindBackend` binds it once: before Mask, or after Mask for a request
**without** a parent ID, before the response and publication. The same Backend
is a no-op; a different one is a terminal `backend_mismatch`. A request with a
parent ID and an unknown Backend is rejected before history is loaded
(`backend_required`). Until the Backend is set, history and the scope-dependent
cache are off.

**Attempt.** `Correlation.AttemptID` is an opaque host ID: set in Begin or once
through `BindAttempt` (before Finish, otherwise `invalid_state`). Repeating the
same ID is a no-op; a different one is `attempt_mismatch`, and the exchange
keeps working. Empty means unknown; it is never derived from TraceID or event
order. A new attempt is a new exchange.

**Marker keys.** `KeyProvider.Current` may receive an empty Backend: a stable
tenant/client key or a global key is acceptable; a provider that requires a
backend must refuse. `KeyMaterial.Bytes` is exactly 32 bytes, otherwise
`key_unavailable`. The key does not change mid-exchange; the key ID isolates
the cache.

**StateStore.** These semantics are mandatory for every implementation, both
`MemoryStore` and the console's persistent store:

1. `Load` returns an independent copy and does not extend the TTL. An empty
   Scope component or ID is an error, not a miss. A missing parent is
   `missing_parent` (fail-closed: a continuation without mappings does not
   start as a new conversation); a store failure is `history_unavailable`.
2. `Publish` is an atomic put-if-absent-or-identical: the mapping and alias
   group are compared regardless of order and provenance. Empty pairs mean a
   known parent with no substitutions (a clean response can be continued too).
   A conflict is an error.
3. The TTL belongs to the **chain**: all responses share one expiry; a new
   publication and Renew extend the chain, an identical repeat does not. An
   expired chain is removed as a whole; Load sees none of its members.
   `MemoryStore.Prune()` removes expired chains; the host calls it on a timer.
4. `Renew` extends only the loaded parent and may republish exactly its
   snapshot after expiry; it does not store the child's pairs. Repeating the
   same completedID is a no-op.

`engine.DefaultMemoryStoreMaxBytes` sets the 256 MiB recommended for hosts;
the constructor does not apply this value automatically.
`MemoryStoreOptions` requires positive `TTL` and `MaxBytes`; a zero or negative
limit yields `CodeInvalidOptions`. `MaxBytes` bounds an estimate of the
retained pair strings and their metadata, keys, response IDs, and renewals,
with a fixed per-entry overhead. Temporary snapshot copies and total process
memory are not bounded by this limit. On overflow, the store evicts whole
chains by earliest expiry (last publication or renewal), and a continuation of
an evicted chain gets `missing_parent`. If the chain being changed does not fit
in the budget by itself, Publish/Renew returns `CodeHistory` without changing
state. Repeated publications/renewals stay idempotent and use no additional
budget. `Prune` removes expired chains from the head of the queue without
walking the rest; a custom `Clock` must be monotonic.

The `MemoryStore` budget is shared by the whole instance; there are no separate
quotas per scope or tenant. One client can exhaust the shared budget and evict
older chains of other clients; their continuations get `missing_parent`. Key
isolation by scope does not mean memory quota isolation.

In `MemoryStore`, a regular continuation `Load` → add pairs → `Publish` stores
only the new pairs and a reference to the base node. Branching from an old ID
keeps that ID's pair set, without the pairs of later turns. The store keeps one
full materialization of the last published node per chain; it and all deltas
count toward `MaxBytes`. With a fixed number of new pairs per turn, retained
memory grows linearly with the number of turns. Loading an old ID assembles the
snapshot in one pass over the nodes, without copying the full set at each
ancestor.

External `StateStore` implementations can use
`StateSnapshot.WithBase(scope, id)` in `Load` and `StateSnapshot.Base(scope)`
in `Publish`. These are additive API methods; `WithBase` returns a copy and
binds the hint to the scope and the current ChainID. `Base` returns no hint if
the scope does not match or the ChainID has changed. The hint passes through
the Exchange but grants no right to inherit pairs: the store must look up the
base in its own scope/chain and verify that all nine pair fields, including
provenance, are contained. The hint does not retain store nodes.

The base ID hint travels inside the snapshot from `Load` and is not trusted:
the scope, the chain, the presence of a live base, and the match of its
pairs/metadata are verified. If the hint is wrong or missing, or the base pairs
were removed or changed, a standalone full snapshot is stored without changing
the operation result. Creating or serializing a snapshot directly, instead of
continuing the snapshot returned by `Load`, can lose this optimization.
Eviction removes the chain as a whole, together with its bases and
descendants; there is no separate removal of a base that a descendant needs.
An independent snapshot of an exchange already in progress can be published
after eviction as a new base.

`Completion.ResponseID` is the ID under which Finish published or renewed
history. `Completion.Completed` is the ID of the response the provider
completed, whether or not it was published; a transport with implicit
continuation uses it as the next `Continues`.

`ReplacementPair.Original` is tagged `json:"-"`, but it is not a log-safe DTO.
The persistent store uses an explicit codec, AEAD, and Scope as associated
data; `MemoryStore` needs no codec.

## Events and capture

There are three event kinds, each a **cumulative snapshot** of the exchange;
the consumer keeps the latest one per `ExchangeID` and does not add events
together:

| Kind | When | What is added |
| --- | --- | --- |
| `request` | after Mask, successful or not | request and observe findings, Shadowed, Coverage, Timing, request bodies |
| `response` | after Restore or Stream.Finish | restorations, response bodies, Partial |
| `finish` | after Exchange.Finish | Delivery; with WrittenBytesKnown, only confirmed restorations and ConfirmedThrough |

- `Event` carries `RequestAction`, the pre-truncation counters
  `RequestFindings`, `RedactedFindings` (the untruncated number of request
  findings from rules with `mask.mode == redact`), `ObservedFindings`, and
  `ResponseFindings`, plus `Shadowed{Rule,By,Count}` and a truncation flag.
  Lists are bounded by `Capture.MaxFindings`; `ShadowedTruncated` is also set
  at the core limit (64 pairs).
- `Finding.ID` is unique within the exchange: `q<n>` for the request, `o<n>`
  for observe, `r<n>` for the response. Spans: Source is the input, Output is
  the engine output (equal to Source for observe findings), Decoded is within
  the field text; nil means no coordinate.
- **Capture.** `CaptureMetadata` (0) stores nothing sensitive.
  `CaptureRedacted` keeps only bodies that pass a check of all JSON members for
  the absence of unconcealed findings, without finding values; a failed check
  omits the body. `CaptureOriginals` with `IncludeFindingValues` allows
  originals and replacements. `MaxBodyBytes` bounds **each** of the four
  bodies; zero limits capture nothing. Limits are applied before copying and
  queueing. `CapturedBody.TotalBytes/TotalBytesKnown` is the decoded size of
  the stage before truncation and is reported even without a body. Binary
  bodies (`application/x-protobuf`, `application/grpc`,
  `application/grpc+proto`) are always only measured (`TotalBytesKnown=true`,
  `Available=false`, `BodiesOmitted=true`) so that raw bytes never land in
  text fields of the journal; `Findings` and their spans are kept in full.
- **Fingerprints.** `Dependencies.Fingerprinter` is called synchronously for
  each retained finding **before Original is removed**, even with
  metadata/redacted capture, and once per finding. The callback must not store
  or log the original. `Finding.Fingerprint/FingerprintKeyID/FingerprintKnown`:
  values are comparable only with the same KeyID; a nil callback, an error, or
  an empty result gives `Known=false`, and masking does not become fail-open.
  Without an EventSink, no events or fingerprints are built. Evaluate does not
  call the callback.
- **Timing.** Optional Processing/Mask/Observe/Cache durations and CacheHit;
  intervals can nest, so they must not be summed. nil means unknown.
- **Audit.** `AuditRequired` means a synchronous durable sink: an error on
  `request` gives Reject, on `response` an Abort with no bytes, and on `finish`
  `Completion{Done:false}`. An error in a regular sink (asynchronous, with
  visible losses) affects nothing. The engine does not promise fsync for a
  regular sink.

## Evaluate

`Engine.Evaluate(ctx, policy, EvaluationRequest)` provides three isolated
portal operations; `policy == nil` means the current policy. Evaluate does not
Reload and does not touch history. Exactly one variant (`EvaluationKind`) is
allowed; zero is a refusal.

| Kind | Input | Result |
| --- | --- | --- |
| `EvaluateReplay` | Document, EndpointID, Against policy, IncludeObserve | both revisions and findings per field |
| `EvaluateExamples` | Cases (Document/EndpointID or FieldSample, WantMatch) or HitExampleRequest | matches; a finding snippet with context, without other findings |
| `EvaluateEditor` | RuleYAML, IncludeRegistries | validation, expanded pattern, capture names, `Diagnostics`; registries of templates/macros/checks/boundaries/layouts/structures/categories/actions/specificities/flags/keywords/entity types |

- The engine extracts the fields; `EvaluationField` is output only (Path, Key,
  Structure, EndpointID). Field text and snippets are returned only with
  `CaptureOriginals`, finding values only with `IncludeFindingValues`.
- `FieldSample{Text, EndpointID, Path, Key, Mode}`: `ContextualSample` (0)
  applies scope literally; `SelectorOnlySample` uses no context, applies the
  rule's `SampleSelector{Keys,Structure}`, and does not apply scope. Mixing
  Document and Sample is `invalid_input`. Samples spend the policy budget.
- `RuleYAML` in Editor and HitExampleRequest is bounded by
  `Budget.MaxBodyBytes`; exceeding it is `invalid_input`. Examples checks
  context cancellation before each case. The search for a composite match for
  a snippet is bounded by a window around the finding whose size is set by the
  context limit.
- The capture check without originals spends the policy budget computed from
  the body size; the main detector and the observer get independent budgets,
  each shared by all JSON fields of the body.
- A field whose budget ran out gets `Coverage{Complete:false}`; in Examples
  this is a refusal of the operation with the original reason code, not always
  `work_budget_exceeded`. `Accepted=false` or a Fault forbids treating empty
  findings as the absence of secrets.
- `Diagnostic{Code, Field, Rule, File, Detail, Message}` appears in
  `EditorResult.Diagnostics` and `Fault.Diagnostics` (Compile/New/Reload).
  Message and Detail contain no source secrets and no raw dependency errors.

## Fault codes

`Fault.Code` is one of the `engine.Code*` constants, and `Fault.Stage` one of
`engine.Stage*` (`compile`, `new`, `reload`, `status`, `close`, `begin`,
`bind`, `mask`, `verify`, `restore`, `stream`, `finish`, `evaluate`). `Reason`
is a safe detail (the budget counter name, the fallback cause).

| Code | When |
| --- | --- |
| `invalid_policy`, `invalid_options` | Compile/New/Reload |
| `engine_unavailable` | zero, nil, or closed engine |
| `invalid_input`, `invalid_state`, `invalid_framing` | arguments, ordering, framing |
| `format_mismatch`, `operation_mismatch`, `digest_mismatch` | check against Begin, Verify |
| `backend_mismatch` (terminal), `backend_required`, `attempt_mismatch` | bindings |
| `key_unavailable` | KeyProvider failed or returned other than 32 bytes |
| `body_limit`, `work_budget_exceeded` | budget (Reason is the counter) |
| `unsupported_input`, `unsupported_stream` | the walker does not cover the input; the stream cannot be restored |
| `provider_credential` | provider credentials with `ProviderCredentialsBlock` |
| `missing_parent`, `history_unavailable` | history |
| `observe_failed`, `audit_failed` | strict observe; required audit |
| `canceled`, `deadline_exceeded`, `idle_timeout`, `client_canceled` | contexts and stream |
| `restore_failed`, `upstream_failure` | diagnostics with PassUpstream |

## `engine/rules`: rule model

Who needs it: the console control plane (`console/policyctl`, the rule builder
`console/policystore`), the `llm-guard rules audit` and `llm-guard rules
import-gitleaks` CLI commands, and rule-set build tools. It holds rule
**sources**, not execution: the package masks and scans nothing. `rules.Set`
contains no detector: there is no direct `Detect` that bypasses the budget,
Coverage, and Begin.

### v0 surface (accepted deliberately)

The model types are core types under public names (type aliases). There is no
translation between two models, so there is no drift either. `internal` only
forbids **importing**: the methods and fields of an alias are visible from
outside. Therefore, for v0 the surface is listed in full and pinned by the
`TestPublicSurface` test (`engine/rules/surface_test.go`, snapshot
`engine/rules/testdata/api.txt`). The test fails on any change: a new exported
name in `rules`, a new field, or a **new exported method of a type from
`engine/internal`** reachable through the model. The same test requires every
reachable core type to have a public name in `rules`. Changing the surface is a
deliberate step: update the snapshot
(`go test ./rules -run TestPublicSurface -update-surface`) and this section.

An external consumer without access to `internal`
(`scripts/check-engine-module.sh`) declares rules in Go with all typed values
(flags, boundaries, specificity, keywords, checks with parameters, examples,
structure, a layout with a literal) and compiles them through `rules.Compile`
and `engine.Compile`.

**Names and constants.**

| Group | Names |
| --- | --- |
| Reference catalog | `FS fs.FS` (the module catalog; production `policyctl` policies do not use it); `Version` = 4; `ConsoleFile` (reserved name of the last layer; see "Policy") |
| Identifiers | `RuleID`, `RuleAction` (`Enforce`, `Observe`, `Disabled`), `Category` (`CategoryPII`, `CategorySecrets`), `EntityType` |
| File and catalog | `Document{Version, Wordlists, Rules}`, `Catalog{Rules, Exceptions, Wordlists, Sources, Expires, Orphans}`, `Source`, `LayerFile{Pack, Name, Data}` |
| Rule | `Rule`, `PriorityTier` (`TierInferred`, `TierStructured`, `TierVendor`, `TierContextual`, `TierGeneric`), `MergePolicy` (`MergeDefault`, `MergeAuto`, `MergeNone`), `MinPriority`/`MaxPriority`, `Scope`, `FieldSelector`, `Structure` (`GeoPoint`, `GeoBox`), `RegexFlag` (`RegexFlagIgnoreCase`, `RegexFlagMultiline`), `Boundary` (`BoundaryNone` … `BoundaryAuthority`, 12), `Specificity` (`SpecificityDefault`, `SpecificityExplicitContext`), `Keyword`, `KeywordBoundary` (`KeywordBoth`, `KeywordLeading`, `KeywordTrailing`, `KeywordNone`), `Check`, `CheckID` (`CheckAssignmentValue`), `AssignmentValue`, `Examples` |
| Layout | `Layout`, `LayoutPart`, `FieldPolicy`, `KeepCapture`, `Hide`, `Literal`, `Capture` (`CaptureMatch`, `CaptureValue`) |
| Exceptions | `Exception{Value, Pattern, Types, Rules, Endpoints, Paths, Note}` |
| Errors | `ConfigError`, `ConfigErrorKind` (all 13 `ConfigError*` kinds, including `ConfigErrorUnknownWordlist`), `LayerError` |
| Control snapshot | `Input`, `Set` |

Check names other than `CheckAssignmentValue` are set as a YAML string
(`CheckID("luhn")`); `Evaluate(EvaluateEditor)` returns the check registry with
groups. The closed registries of entity types (`EntityType`) and structures can
be extended only by engine code.

The `Exception.Endpoints` and `Exception.Paths` fields use the same syntax as
`Scope.Endpoints` and `Scope.Paths`. An empty list means no restriction. If
both lists are set, both the endpoint and the path must match. Exceptions with
these restrictions apply when fields are checked with context.

**Functions.**

| Function | Purpose |
| --- | --- |
| `Load() (Catalog, error)` | built-in catalog |
| `LoadLayers(builtin, extra fs.FS) (Catalog, error)` | built-in catalog with the layers of the extra catalog |
| `ReadLayers(extra fs.FS, excluded ...string) ([]LayerFile, error)` | catalog layers in application order |
| `ExpandWordlists(Rule, map[string][]string) (Rule, error)` | replace the rule's `$name` references with the words of the lists |
| `DecodeRule([]byte) (Rule, error)`, `DecodeException([]byte) (Exception, error)` | strict parsing of one rule / exception |
| `DecodeStrictDocument[T any]([]byte, *T) error` | strict YAML: unknown fields and extra documents are an error |
| `Diff(base, next Rule) (*yaml.Node, error)` | top-layer patch |
| `RuleVersion(string) string` | short hash of the rule YAML |
| `PreserveMultilineText(*yaml.Node)` | multiline text as literal blocks |
| `Validate(Catalog) error` | compilation as for a policy, without keeping the result |
| `Compile(Input) (*Set, error)` | control snapshot: the same validation as `engine.Compile`, including examples |

**Methods.** The complete set of model type methods:

| Type | Methods |
| --- | --- |
| `Catalog` | `Clone() Catalog`, `Index(RuleID) int`, `EffectiveYAML() (map[RuleID]string, error)`, `(*Catalog) Apply(LayerFile) error` |
| `Rule` | `Validate() error` (semantics without compiling the regexp), `EntityTypes() []EntityType`, `EffectiveTier() PriorityTier`, `HasWordlistRefs() bool` |
| `Exception` | `Compile(index int) (*regexp.Regexp, error)` (checks the entry and its regexp), `MarshalYAML() (any, error)` |
| `Check` | `MarshalYAML() (any, error)`, `(*Check) UnmarshalYAML(*yaml.Node) error` |
| `Examples` | `MarshalYAML() (any, error)` |
| `Scope` | `IsZero() bool` |
| `RuleAction`, `Category` | `Description() string`, `Validate() error` |
| `EntityType` | `Description() string`, `Validate() error`, `Category() Category` |
| `PriorityTier` | `Description() string`, `Rank() int` |
| `RegexFlag`, `Boundary`, `Specificity`, `KeywordBoundary`, `CheckID`, `Structure`, `MergePolicy`, `ConfigErrorKind` | `Description() string` |
| `*ConfigError` | `Error() string` |
| `*LayerError` | `Error() string`, `Unwrap() error` |
| `*Set` | `Rule(RuleID) (Rule, bool)`, `Base(RuleID) (Rule, bool)` |

`Set{Revision, RuleYAML, ExceptionsYAML, Versions, Configured, Expires, Sources,
Orphans, Catalog, Below}`: every Compile returns fresh maps and catalogs.
Changing a `Rule` or `Catalog` changes nothing in the running policy until the
YAML is compiled again. `Exception.Compile` is a plain regexp, not access to an
exchange.

**What `engine/rules` does not have:** a detector, `Turn`, walkers, markers;
mutable registries (`LayoutFormatFields` and the like; the editor receives a
copy of them through `Evaluate(EvaluateEditor)`); rule costs
(`Policy.Costs()`).

### v0.2 plan: own DTOs

Type aliases pin the internal model as public. v0.2 plans a recursively public
`rules` model with its own data types without core methods, and explicit
operations on sources (`Apply`, `Clone`, `EffectiveYAML`, `Validate` as `rules`
functions), with conversion to `catalog` only at compile time. This is a
breaking change for consumers of the methods; v0.1 does not implement it.

## Two revisions

| Revision / version | Where | What it covers | Purpose |
| --- | --- | --- | --- |
| engine policy revision | `Policy.Revision()`, `Exchange.Revision()`, `Event`, journal; `compiled_revision` in the console status | rules, exceptions, and all settings of the compiled policy | exchange audit: which policy masked the request |
| `policy.db` version | `console/policystore` (`PolicyState.Version`), `policy_version` in the console status, `version`/`expected_version` in Portal API v2 | current runtime policy state in the `policy_state` table (an integer that grows with every edit) | console CAS mutations |

The strings are not interchangeable: one `policy.db` revision with different
host settings (budget, capture) or different rule-set versions yields
different engine policy revisions. `rules.Set.Revision` is the source revision
of the `rules.Compile` control snapshot; the `policyctl` control plane does not
use it. The host shows revisions under explicit names.

## Checks

- `TestConformance` (`engine/conformance_test.go`): executable contract
  scenarios; their count is pinned in the test itself, not here.
- `FuzzStreamCuts` cuts the stream at every position (marker, UTF-8, JSON
  escaping, CR/LF/CRLF, `data:` without a space).
- `TestContractDefaultBudget` checks the "Budget" table against
  `DefaultBudget()`.
- `TestPublicSurface` pins the `engine/rules` surface.
- `scripts/check-engine-module.sh`: build without cgo, dependency graph, an
  external module without replace (masking and declaring rules in Go), and the
  closedness of `internal`.
- `BenchmarkMaskingCorpus` and `scripts/bench-masking.sh`: speed on corpora.

From `engine/`: `gofmt -l . && go vet ./... && go test ./...`, and before a
release `go test -race ./...`.

## Outside v0

`Correlation.Generation/ParentID`, delivery levels, `KeyProvider.Lookup`,
`ConfigProvider.Watch` (the control plane stays outside), `DeleteChain`, a codec
and epoch in the history snapshot, a universal `RedactWholeField`,
`Coverage.Fields`, a second accounting mode, a public view of the executable
catalog.

### Phone aliases

The `phone` generator replaces the whole number with an international alias.
The `countries` parameter sets the allowed codes and national templates. Each
`#` character is replaced with a digit. At least two distinct codes are
required. For numbers with `+` or `00`, the generator excludes the source code
automatically. For a rule that accepts domestic numbers, set `domestic_code`.
With a custom country list, a domestic number without this parameter gets no
phone alias.

```yaml
mask:
  mode: alias
  generator: phone
  params:
    domestic_code: "+7"
    countries: "+33:1########,+44:20########,+81:3########"
```

By default, the French and British templates are used.
