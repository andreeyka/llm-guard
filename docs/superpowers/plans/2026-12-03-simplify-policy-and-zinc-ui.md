# Simplify Policy Model & Redesign Console in Zinc Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Remove over-engineered policy layers (`PolicyRouter`, `Profiles`, `engine.Mode`, TTL auto-reverter, revision history/diff/rollback, dead `EvaluateDraft`/`EvaluatePrivateCopy`) across the engine, console, MITM proxy, and CLIProxy plugin, and redesign the shared web console into a clean 4-section Zinc UI (light & dark) that works cleanly inside CLIProxy Management Center.

**Architecture:** The engine (`engine/`) becomes a pure substitution/detection core with no routing and no policy-wide `Mode` — every rule is governed solely by its effective `action` (`enforce`/`observe`/`disabled`) and `mask_mode` (`token`/`alias`/`redact`). `console/policystore` shrinks to a single-row SQLite `policy_state` table (`SchemaVersion = 2`, clean break from v1 with no legacy migration shims) plus strict v2 YAML export/import; `console/policyctl` compiles a single `*engine.Policy` with a 3-level resolver (YAML defaults → explicit group/ruleset true override or `"*"` downward cap → rule override). `console/ui/web` (no-bundler Preact+HTM, embedded via `go:embed`) is rebuilt in a Zinc light/dark theme with 4 left-aligned top nav items (`Обмены`, `Правила`, `Проверка`, `Настройки`), embedded-MC top-right safe padding, Master-Detail Rules catalog, and corrected host-security copy.

**Tech Stack:** Go 1.24+ multi-module workspace (`go.work`: `.`, `./engine`, `./console`, `./plugins/cliproxy`), SQLite (`modernc.org/sqlite` via `console/internal/sqlitefile`), `gopkg.in/yaml.v3`, Preact + HTM ES modules (`console/ui/web`), Node 26 (`node --test`), Playwright (`test/browser`).

**Spec:** [docs/superpowers/specs/2026-12-03-simplify-policy-and-zinc-ui-design.md](../specs/2026-12-03-simplify-policy-and-zinc-ui-design.md)

## Global Constraints

- **External YAML rules only:** keep `console/ruleset/*` intact; never add hardcoded rule/group IDs in Go code. Do NOT remove `engine/internal/builtin/*.yaml` or `auditProbes` in this plan (explicit non-goal, separate follow-up).
- **Clean break (`SchemaVersion = 2`):** zero legacy v1 migration shims in `policystore`, `policyctl`, configs, or UI; opening a v1 `policy.db` or importing `schema_version != 2` returns an explicit error.
- **Fail-closed engine guarantees preserved:** `on_unsupported`, `file_operations`, `provider_credentials`, `observe_strict`, `audit_required`, and work budgets remain strictly enforced.
- **No frontend bundler or CDN requirement:** `console/ui/web` stays pure ES modules + one `style.css` embedded via `go:embed`, working offline with system UI/mono font stacks.
- **Both hosts supported:** MITM proxy (Model L, `Выйти` visible, supports `on_unsupported`/`file_operations`/`telemetry`) and CLIProxy plugin (Model S/M inside MC iframe, `Выйти` hidden in embedded mode, top-right safe padding for MC floating pill, supports `provider_credentials`/`observe_strict`/`audit_required`).
- **Zinc palette (light & dark via `prefers-color-scheme`) & exact Russian UI copy:** `Обмены`, `Правила`, `Проверка`, `Настройки`; group strip `Вся группа:` (`Маскировать | Наблюдать | Выкл`) + `Чем заменять:` (`Маркер | Псевдоним | Затереть`); Playground `Способ замены:` (`Как настроено сейчас | Маркер | Псевдоним | Затереть`); accurate `provider_credentials` (remote MCP server tokens) and `audit_required` (synchronous durable journal writes) copy.
- **Unchanged subsystems (spec §6):** keep `console/policyctl/backtest.go` + `EvaluateReplay` and `console/alerts/*` (surfaced inside `Настройки`).

## Review Focus

1. **Pre-v2 `policy.db` opened after upgrade** (`policy_revisions` table exists without `policy_state`, or `policy_state` holds `schema_version != 2`) → `policystore.Open` returns a clear actionable error telling the operator to recreate `policy.db`, never silently overwrites or panics. *(Pinned in Task 2.)*
2. **Explicit group override vs `"*"` wildcard cap vs rule override** → `GroupOverrides[group] = "enforce"` upgrades YAML-`disabled` and YAML-`observe` rules in that group to `enforce`; `GroupOverrides["*"] = "enforce"` stays a downward cap and does NOT enable YAML-`disabled` rules; `RuleOverrides[id]` overrides both. *(Pinned in Task 3.)*
3. **Status derivation when `CaptureMetadata` / `MaxFindings: 0` hides `Event.Findings`** → a request where all replacements used `mask_mode: redact` records `"redacted"` (via `Event.RedactedFindings == Event.RequestFindings`), mixed/token/alias records `"masked"`, observe-only (`RequestFindings == 0 && ObservedFindings > 0`) records `"observed"`, and zero findings records `"clean"`. *(Pinned in Tasks 1 & 3.)*
4. **Embedded CLIProxy MC iframe (`model === 'S' || parent !== window`) vs standalone** → embedded mode omits `Выйти`, adds `.embedded` safe right padding on header, and keeps `Обмены` toolbar left-aligned; standalone mode (`model === 'L'`, `parent === window`) renders `Выйти`. *(Pinned in Tasks 6 & 8.)*
5. **Group switched to `Наблюдать` or `Выкл` in Rules UI** → `Чем заменять` controls disappear from the group strip (replaced by the 1-line note) and inherited rule rows render `—` in the `Чем заменять` column; switching back to `Маскировать` restores them. *(Pinned in Task 8.)*

---

### Task 1: Simplify `engine/` Module

**Files:**
- Delete: `engine/router.go`, `engine/router_test.go`
- Modify: `engine/policy.go`, `engine/exchange.go`, `engine/events.go`, `engine/evaluate.go`, `engine/doc.go`, `engine/internal/maskcore/turn.go`
- Test: `engine/conformance_test.go`, `engine/budget_test.go`, `engine/otlp_test.go`, `engine/review_test.go`, `engine/lifecycle_review_test.go`, `engine/revision_salt_test.go`, `engine/ignore_exceptions_test.go`, `engine/internal/maskcore/argument_fields_test.go`, `engine/internal/maskcore/turn_test.go`

**Interfaces:**
- Consumes: existing `engine/internal/catalog`, `engine/internal/maskcore`, `engine/internal/ruleset`.
- Produces:
  - `engine.PolicySpec` without `Mode` field; `engine.Policy` without `Mode()` method; `engine.Dependencies.accepts` always requires `Keys != nil`.
  - `engine.RequestAction` enum with only `Reject = 0` and `ForwardProtected` (`ForwardObserved` deleted).
  - `engine.Event` without `Mode` field and with `RedactedFindings uint64` (untruncated count of request occurrences whose rule has `catalog.MaskRedact`).
  - `engine.EvaluationKind` with 3 kinds only: `EvaluateReplay`, `EvaluateExamples`, `EvaluateEditor` (`EvaluateDraft`, `EvaluatePrivateCopy`, `DraftRequest`, `PrivateCopyRequest`, `EvaluationCase`, `BacktestResult`, `PrivateCopyResult` deleted).
  - No `engine/router.go` (`PolicyRouter`, `RouteContext`, `RouteMatcher`, `RouteEntry`, `NewPolicyRouter` deleted).

- [ ] **Step 1: Write failing tests for `Event.RedactedFindings` and observe-only `ForwardProtected` behavior**

In `engine/conformance_test.go`, update `observeAction` (`:1295-1311`) to compile a policy with a layer setting `action: observe` on all rules (no `Mode:`), assert `res.Action == engine.ForwardProtected`, `!res.Changed`, `res.Coverage.Complete`, `res.Coverage.FieldsProtected == 0`, `ev.RequestFindings == 0`, `ev.ObservedFindings > 0`, and that malformed JSON still returns `Reject`. Add a check in `engine/conformance_test.go` (or `engine/otlp_test.go`) verifying that a policy with a rule using `mask: {mode: redact}` under `CaptureMetadata` (`MaxFindings: 0`) emits `ev.RequestFindings > 0 && ev.RedactedFindings == ev.RequestFindings` and `res.Action == engine.ForwardProtected`.

- [ ] **Step 2: Run engine tests to verify failure before changes**

Run: `(cd engine && GOWORK=off go test -run 'TestConformance' .)`
Expected: FAIL to compile (`ev.RedactedFindings undefined`).

- [ ] **Step 3: Delete `engine/router.go` and `engine/router_test.go`**

Remove both files completely.

- [ ] **Step 4: Remove `engine.Mode`, `ForwardObserved`, and add `Event.RedactedFindings`**

Apply the following exact changes:
- `engine/policy.go`: delete `type Mode`, `MaskMode`, `RedactMode`, `ObserveMode` (`:25-35`), `PolicySpec.Mode` (`:138`), `Policy.mode` (`:169`), `settings.Mode` (`:180`), mode defaulting/validation (`:193-202`), `(*Policy).Mode()` (`:313-319`). In `Dependencies.accepts` (`:381-389`), change `case p.mode == MaskMode && d.Keys == nil:` to `case d.Keys == nil:`. Update comments (`:45-46`, `:112-113`, `:325`, `:336`).
- `engine/events.go`: delete `Event.Mode` (`:150`), add `RedactedFindings uint64` right after `RequestFindings uint64`, update `RequestAction` comment (`:151`).
- `engine/exchange.go`:
  - Delete `ForwardObserved` (`:123`).
  - Remove `p.mode == MaskMode` guards at `:193`, `:468`, `:481`, `:492`, `:842-844` (`restores()` returns `x.op.restored()`), `:1066-1068`.
  - At `:500-523`: delete the `ObserveMode` branch; always run `turn.Mask(ctx, engine, domain.Mask, wf, body)` and set `x.coverage.FieldsProtected = protectedFields(turn.Occurrences)` unconditionally; always set `x.action = ForwardProtected` (`:548-551`).
  - At `:1136`: drop `Mode: p.mode` and compute `RedactedFindings` by counting `x.turn.Occurrences` where `o.Direction == "request" && !o.Observed && p.set.Masks.Mode(o.RuleID) == catalog.MaskRedact`.
  - Delete `:1152-1156` (`p.mode == ObserveMode` output span override).
- `engine/doc.go`: remove `ForwardObserved`/`ObserveMode` comments (`:17-20`).
- `engine/internal/maskcore/turn.go`: delete unused `(*Turn).Observe` (`:269-277`). Keep `(*Turn).ObserveRules` (`:282-310`) and internal `domain.Mode` as-is (passing `domain.Mask` from `exchange.go` and `domain.Redact` as internal no-mint switch inside `ObserveRules`).

- [ ] **Step 5: Delete `EvaluateDraft` and `EvaluatePrivateCopy` in `engine/evaluate.go`**

Remove unused `"github.com/andreeyka/llm-guard/engine/internal/maskcore"` import (`:17`), `EvaluateDraft` (`:30`), `EvaluatePrivateCopy` (`:31`), `EvaluationRequest.Draft`/`PrivateCopy` (`:45-46`), `DraftRequest` (`:123-129`), `EvaluationCase` (`:131-139`), `PrivateCopyRequest` (`:164-175`), `BacktestResult` (`:205-209`), `PrivateCopyResult` (`:211-215`), `EvaluationResult.Draft`/`PrivateCopy` (`:249-250`), dispatch checks (`:273`, `:289-292`), and handlers `draft` (`:575-598`) and `privateCopy` (`:600-626`). Keep `engine/internal/maskcore/private_copy.go` untouched (`exchange.go:1173` uses `maskcore.Reveals`).

- [ ] **Step 6: Update engine unit and conformance tests**

Update every affected test file:
- `engine/conformance_test.go`: remove `evaluate_draft` (`:58`, `:977-1005`) and `evaluate_private_copy` (`:59`, `:1007-1033`), update scenario count (`:89-91`), replace `RedactMode`/`ObserveMode` usages in `policyPinning` (`:721`), `concurrentEngine` (`:1143`), `jsonArrayDocument` (`:1851-1896`) with per-rule YAML layers (`mask: {mode: redact}` / `action: observe`), and drop `EvaluateDraft`/`EvaluatePrivateCopy` from `evaluateNoSideEffects` (`:1067-1083`).
- `engine/budget_test.go`: delete `TestPrivateCopyHonorsPolicyBudget` (`:31-44`) and `TestPrivateCopyKeepsIndependentObserverBudget` (`:207-225`); drop `ev.draft` in `TestEvaluateCasesCheckContextBeforeInput` (`:270-273`).
- `engine/otlp_test.go`: replace `RedactMode`/`ObserveMode` in `TestOTLPModesObserveRulesAndAliases` (`:174-190`) with per-rule layers (expect `ForwardProtected` + `RedactedFindings` / `ObservedFindings`); remove `EvaluatePrivateCopy` check (`:279-285`).
- `engine/review_test.go`: drop `EvaluateDraft` assertion (`:133-136`).
- `engine/lifecycle_review_test.go`: drop `observe=true` branch (`:13-48`), keeping `CountTokens` (`!x.op.restored()`).
- `engine/revision_salt_test.go` (`:43-50`) & `engine/ignore_exceptions_test.go` (`:105-111`): remove `Mode` from inline `legacy`/`legacySettings` structs.
- `engine/internal/maskcore/argument_fields_test.go` (`:119-123`) & `engine/internal/maskcore/turn_test.go` (`:209-215`): remove `tr.Observe(...)` calls while keeping malformed-field refusal checks.

- [ ] **Step 7: Verify `engine/` module passes vet, tests, and isolation check**

Run: `(cd engine && GOWORK=off go vet ./... && GOWORK=off go test -p 1 ./...) && ./scripts/check-engine-module.sh`
Expected: all PASS, 0 errors.

- [ ] **Step 8: Commit**

```bash
git add engine/
git commit -m "refactor(engine): remove router, policy mode, and unused evaluate kinds"
```

---

### Task 2: Simplify `console/policystore` to `SchemaVersion = 2`

**Files:**
- Delete: `console/policystore/ttl.go`, `console/policystore/diff.go`
- Modify: `console/policystore/model.go`, `console/policystore/validate.go`, `console/policystore/store.go`, `console/policystore/recipe.go` (comment only)
- Test: `console/policystore/store_test.go`

**Interfaces:**
- Consumes: `console/ruleset.Subscription`, `console/internal/sqlitefile`, `gopkg.in/yaml.v3`.
- Produces:
  - `policystore.SchemaVersion = 2`
  - `policystore.RuntimePolicy`: `{SchemaVersion int, Security SecurityPolicy, GroupOverrides map[string]string, RuleOverrides map[string]string, GroupMasks map[string]string, RuleMasks map[string]string, CustomRules []CustomRule, Exceptions []PolicyException, RuleSets []ruleset.Subscription}`
  - `policystore.PolicyState`: `{Version int64, UpdatedAt time.Time, Policy RuntimePolicy}`
  - `(*Store).Current(ctx context.Context) (PolicyState, error)`
  - `(*Store).Update(ctx context.Context, expectedVersion int64, fn func(*RuntimePolicy) error) (PolicyState, error)`
  - `(*Store).Export(ctx context.Context) ([]byte, error)` (YAML `schema_version: 2`)
  - `(*Store).Import(ctx context.Context, expectedVersion int64, data []byte) (PolicyState, error)`
  - `policystore.ValidAction(a string) bool`, `ValidMaskMode(m string) bool`, `ValidTelemetry(v string) bool`, `Validate(p RuntimePolicy) error`, `DecodeImport(data []byte) (RuntimePolicy, error)`.

- [ ] **Step 1: Write failing tests in `console/policystore/store_test.go`**

Rewrite `console/policystore/store_test.go` to pin:
- `TestOpenSeedsDefaultPolicy`: fresh DB creates `policy_state` row with `Version == 1`, `Policy.SchemaVersion == 2`, `DefaultSecurity()`.
- `TestOpenRejectsLegacyV1Database` *(Review Focus #1)*: create a SQLite DB containing `CREATE TABLE policy_revisions (rev INTEGER PRIMARY KEY, policy TEXT)` (no `policy_state`), call `Open` → returns error containing `"schema"` / `"policy.db"`. Also test a `policy_state` row with `schema_version: 1` → `Open` returns explicit error.
- `TestUpdateCASAndNoOp`: `Update(ctx, 1, ...)` bumps to `Version == 2`, stale `expectedVersion == 1` returns `ErrConflict` (`ConflictError{Expected: 1, Current: 2}`), no-op `Update` returns same `Version` without incrementing.
- `TestConcurrentUpdatesExactlyOneWins`: N goroutines competing on `expectedVersion == 1` → exactly 1 succeeds, N-1 return `ErrConflict`.
- `TestValidateFlatOverridesAndWildcard`: `GroupOverrides["*"] = "observe"`, `GroupOverrides["contacts"] = "enforce"`, `RuleOverrides["email"] = "disabled"`, `GroupMasks["*"] = "alias"` all pass; invalid action or `"*"` in `RuleOverrides` fails.
- `TestExportImportYAMLv2AndRejectsV1`: `Export` produces valid YAML with `schema_version: 2` and round-trips via `Import`; importing a `schema_version: 1` backup or unknown keys (`profiles`, `routes`) fails cleanly.
- Delete tests for rollback/diff/TTL/auto-reverter/profiles/routes.

- [ ] **Step 2: Run policystore tests to verify failure**

Run: `(cd console && GOWORK=off go test ./policystore/...)`
Expected: FAIL to compile (`PolicyState`, `ValidAction`, `SchemaVersion == 2`, `Update` signature mismatch).

- [ ] **Step 3: Delete `console/policystore/ttl.go` and `console/policystore/diff.go`**

Remove both files completely.

- [ ] **Step 4: Implement simplified `model.go`, `validate.go`, and `store.go`**

- `console/policystore/model.go`: bump `SchemaVersion = 2`; delete `Mode*`, `Profile*`, `Profile`, `RouteMatch`, `RoutePolicy`, `ActionOverride`, `MaskOverride`, `BuiltInProfiles()`; flatten `GroupOverrides`, `RuleOverrides`, `GroupMasks`, `RuleMasks` to `map[string]string`; update `DefaultPolicy()` to omit `Profiles`.
- `console/policystore/validate.go`: export `ValidAction`; delete `validMode`, `IsBuiltInProfile`, profile/route validation, `normalizeLegacySecurity`, `validateGroupActions`, `validateGroupMasks`; allow `GroupWildcard` (`"*"`) in `GroupOverrides` as well as `GroupMasks`; validate `p.SchemaVersion == SchemaVersion`; simplify `normalize` (drop timestamp normalization, keep empty-map cleanup).
- `console/policystore/store.go`:
  - Replace `policy_revisions`/`policy_head` schema with single-row `policy_state (id INTEGER PRIMARY KEY CHECK (id = 1), version INTEGER NOT NULL, updated_at TEXT NOT NULL, policy TEXT NOT NULL)`.
  - In `init`: check `sqlite_master` for `policy_revisions` (without `policy_state`) → return clear error instructing to remove old v1 `policy.db` so it recreates cleanly. When `policy_state` has a row, decode and verify `p.SchemaVersion == SchemaVersion` (2) or return explicit error.
  - Replace `RevisionSummary`/`RevisionRecord` with `PolicyState`; delete `GetRevision`, `ListRevisions`, `Rollback`, `ExpireDue`, `Kind*`, `Actor*`, `ErrNotFound`.
  - Implement `Current`, `Update(ctx, expectedVersion, fn)` (single SQLite transaction, compare `bytes.Equal(nextBytes, headBytes)` for no-op), `Export` (2-space YAML `ExportDocument` with `Format`, `SchemaVersion`, `Version`, `ExportedAt`, `Policy`), `Import(ctx, expectedVersion, data)`, and strict `DecodeImport` (checks `SchemaVersion == 2` with `DisallowUnknownFields`/`KnownFields(true)`).

- [ ] **Step 5: Run policystore tests to verify pass**

Run: `(cd console && GOWORK=off go vet ./policystore/... && GOWORK=off go test -v ./policystore/...)`
Expected: PASS.

- [ ] **Step 6: Commit**

```bash
git add console/policystore/
git commit -m "refactor(policystore): flatten RuntimePolicy to schema v2 single-row state"
```

---

### Task 3: Simplify `console/` Contract, `policyctl`, `inspector`, and `journal/sink`

**Files:**
- Modify: `console/policy.go`, `console/transport.go`, `console/contract.go`, `console/observability.go`, `console/unimplemented.go`
- Modify: `console/policyctl/compile.go`, `console/policyctl/operations.go`, `console/policyctl/policyctl.go`, `console/policyctl/catalog.go`, `console/policyctl/inspect.go`, `console/policyctl/preview.go`, `console/policyctl/engines.go`, `console/policyctl/rulesets.go`
- Modify: `console/inspector/service_policy.go`, `console/inspector/service_transport.go`, `console/inspector/service_obs.go`, `console/inspector/service.go`
- Modify: `console/journal/sink.go`
- Modify: `console/portal/testdata/browser.go`
- Test: `console/contract_test.go`, `console/review_contract_test.go`, `console/policyctl/policyctl_test.go`, `console/policyctl/masks_test.go`, `console/inspector/service_test.go`, `console/journal/sink_test.go`

**Interfaces:**
- Consumes: Task 1 (`engine.PolicySpec` without `Mode`, `engine.Event.RedactedFindings`, no `PolicyRouter`) and Task 2 (`policystore.PolicyState`, `Store.Update`, flat `RuntimePolicy`).
- Produces:
  - `console.PolicyMutation{Meta, ExpectedVersion int64}` (JSON `expected_version`, no `note`/`reason`/`actor`).
  - `console.HostCapabilities{HostKind, SupportsOnUnsupported, SupportsFileOperations, SupportsTelemetryPolicy}` (route flags removed).
  - `console.PolicyView{Meta, Version int64, UpdatedAt time.Time, Policy, HostKind, HostCapabilities, Endpoints, CompiledRevision, CompiledRuleCount, ActiveRuleCount, ObserveRuleCount, DisabledRuleCount, LastError}`.
  - `console.CatalogGroup` & `console.CatalogRule`: `Override string` (`json:"override,omitempty"`), `MaskOverride string` (`json:"mask_override,omitempty"`).
  - `console.HealthStatus`: `PolicyVersion int64` (`json:"policy_version"`), no `Mode`/`ActiveProfileID`/`ActiveProfileName`.
  - `console.CatalogPlayground`: `Version int64` (`json:"version"`), no `Mode`.
  - `console/transport.go`: 7 removed ops (`policy.profile_activate`, `policy.profile_save`, `policy.profile_delete`, `policy.routes_set`, `policy.revisions`, `policy.revision_diff`, `policy.rollback`).
  - `policyctl.Bootstrap{RuleSets, GroupActions map[string]string, GroupMasks map[string]string, Security}`.
  - `policyctl.CompiledBundle{Version int64, UpdatedAt time.Time, Policy policystore.RuntimePolicy, DefaultPolicy *engine.Policy, Security, CatalogMeta, CompiledAt}` (no `Router`, `Routes`, `Mode`, `Select`, `Policies`).
  - `(*policyctl.Engines).Begin(ctx context.Context, r engine.BeginRequest) (Admission, *engine.Fault)` (no `RouteContext`, `Admission` has no `RouteID`).
  - `(*policyctl.Controller).Mutate(ctx context.Context, expectedVersion int64, fn func(*policystore.RuntimePolicy) error) (*CompiledBundle, error)` and `Republish(ctx context.Context) error`.

- [ ] **Step 1: Write failing tests for new resolver semantics and finding-based journal status**

- In `console/policyctl/policyctl_test.go`, add/update `TestGroupAndRuleActions` *(Review Focus #2)*:
  - Given a ruleset with a group containing 3 rules (YAML actions: `r1: enforce`, `r2: observe`, `r3: disabled`):
    1. Setting `GroupOverrides["*"] = "enforce"` leaves `r2` as `observe` and `r3` as `disabled` (wildcard is downward cap).
    2. Setting `GroupOverrides["*"] = "observe"` lowers `r1` to `observe` and leaves `r3` as `disabled`.
    3. Setting explicit `GroupOverrides[group] = "enforce"` upgrades ALL three (`r1`, `r2`, `r3`) to `enforce` (true override).
    4. Setting `RuleOverrides["r3"] = "disabled"` overrides `GroupOverrides[group] = "enforce"` so `r3` stays `disabled` while `r1`, `r2` stay `enforce`.
- In `console/journal/sink_test.go`, update `TestSinkDerivesStatusAndSeparatesHitsTruncatedFromPartial` *(Review Focus #3)*:
  - `ForwardProtected` + `RequestFindings: 2, RedactedFindings: 2, Findings: nil` (simulating `CaptureMetadata`/`MaxFindings: 0`) → `"redacted"`.
  - `ForwardProtected` + `RequestFindings: 2, RedactedFindings: 1` → `"masked"`.
  - `ForwardProtected` + `RequestFindings: 0, ObservedFindings: 1` → `"observed"`.
  - `ForwardProtected` + `RequestFindings: 0, ObservedFindings: 0` → `"clean"`.
  - `Reject` + `Revision: "r1"` → `"blocked"`.

- [ ] **Step 2: Run console tests to verify failure**

Run: `(cd console && GOWORK=off go test ./policyctl/... ./journal/...)`
Expected: FAIL (compile errors from Task 1/2 removals and new assertions).

- [ ] **Step 3: Update console contract, transport, observability, and unimplemented stubs**

- `console/policy.go`: delete `Profile*Request`, `RoutesRequest`, `Revisions*`, `RevisionDiff*`, `RollbackRequest`, `ActionOverrideView`, `MaskOverrideView`, `Min/MaxActionTTLSeconds`, and 7 `PolicyService` methods; update `PolicyMutation` (`ExpectedVersion`, drop `Note`), `HostCapabilities` (drop 4 route flags), `PolicyView` (`Version`, `UpdatedAt`, drop `Actor`/`Reason`), `CatalogGroup`/`CatalogRule` (`Override string`, `MaskOverride string`), `CatalogPlayground` (`Version`, drop `Mode`), `*ActionRequest`/`*MaskRequest` (drop `TTLSeconds`), and rename `Revision` → `Version` on `PolicyExport`, `RuleSetList`, `RuleDetail`, `RulesCatalog`, `CustomRuleList`, `CustomRuleView`, `ExceptionList`.
- `console/transport.go`: delete 7 `OpPolicy*` constants and their 7 `routeTable()` entries.
- `console/contract.go`: delete `ChangeNote`, `Audit`; update `Mutation` (`ExpectedVersion`, drop `Note`).
- `console/observability.go`: in `HealthStatus`, rename `PolicyRevision` → `PolicyVersion` (`json:"policy_version"`) and delete `Mode`, `ActiveProfileID`, `ActiveProfileName`.
- `console/unimplemented.go`: delete the 7 removed `PolicyService` stub methods.

- [ ] **Step 4: Update `console/policyctl/`**

- `compile.go`: delete `CompiledRoute`, `Router`, `Routes`, `Mode`, `RouteMode`, `Select`, `Policies`, `effectiveMode`, `profileByID`, `enabledRoutes`, route checks in `checkHost`, `lastNamed`. Implement the 3-level `resolver` (`action`, `groupEffectiveAction`, `mask`, `groupEffectiveMask`) per spec §5.3.5. Drop `mode` param from `compileSpec`/`compileSpecWith`.
- `operations.go`: delete `Change`, `ChangeOf`, `ttlExpiry`, `ActivateProfile`, `SaveProfile`, `DeleteProfile`, `SetRoutes`, `Revisions`, `RevisionDiff`, `Rollback`. Update `Mutate`, `SetSecurity`, `Export` (format `"yaml"`), `Import`, `SetGroupAction`, `SetRuleAction`, `SetGroupMask`, `SetRuleMask`, custom rule & exception ops to take `expectedVersion int64` (no TTL, no `Change`). On `c.install` failure in `mutateLocked`, revert via `c.store.Update(context.WithoutCancel(ctx), state.Version, ...)` restoring `head.Policy.Clone()`.
- `policyctl.go`: replace `Bootstrap.Profile` with `Bootstrap.GroupActions map[string]string`; seed `GroupOverrides`/`GroupMasks` as flat maps; delete `ExpireInterval`, `ExpireDue`, TTL loop in `Run` (just run `c.runScheduler(ctx)`); simplify `Republish(ctx context.Context) error`.
- `catalog.go`: delete `overrideView`; populate `Override`/`MaskOverride` strings via `newResolver`; update `Status` (`Version`, drop `Mode`/`ActiveProfileID`/`ActiveProfileName`).
- `inspect.go`: delete `maskOverrideView`; remove `engine.Mode` from `previewPolicy`, `ruleAlone`, `Playground`, `playgroundFindings`.
- `preview.go`: in `engine()`, remove `Mode: engine.ObserveMode` and pass dummy `previewKeys{make([]byte, 32)}` in `engine.Dependencies{Keys: ...}` (since `engine.New` now always requires `Keys`); drop `mode` param from `compilePreview`.
- `engines.go`: simplify `engineSet` to single `eng *engine.Engine`, drop `Admission.RouteID` and `rc engine.RouteContext` from `Begin`.
- `rulesets.go`: replace `ch Change` with `expectedVersion int64`, remove `reason` from `swapRuleSet`, pass `policystore.PolicyState` to `PreviewRuleSet`.

- [ ] **Step 5: Update `console/inspector/`, `console/journal/sink.go`, and `console/portal/testdata/browser.go`**

- `console/inspector/service_policy.go`, `service_transport.go`: remove the 7 deleted operations, `change()` helper, `Note`/`TTLSeconds` handling; pass `ExpectedVersion`.
- `console/inspector/service_obs.go`: remove `Note` validation in `SetVerdict`, update `ExpectedVersion`, `revision()` → `Current().Version`, `Status` → `PolicyVersion` (drop `Mode`/`ActiveProfile*`).
- `console/journal/sink.go`: drop `Mode: string(ev.Mode)` in `Translate`; rewrite `eventStatus` using `ev.RequestAction == engine.ForwardProtected` + `RequestFindings` / `RedactedFindings` / `ObservedFindings` (and `ev.Revision != "" || ev.Reason != "" || ev.Coverage.FieldsVisited > 0` → `"blocked"`).
- `console/portal/testdata/browser.go`: remove `SupportsHostRoutes: true`.

- [ ] **Step 6: Update console unit tests**

Update `console/contract_test.go`, `console/review_contract_test.go`, `console/policyctl/policyctl_test.go`, `console/policyctl/masks_test.go`, `console/inspector/service_test.go`, `console/journal/sink_test.go` to match the simplified API, v2 schema, and single-engine model.

- [ ] **Step 7: Verify entire `console/` module**

Run: `(cd console && GOWORK=off go vet ./... && GOWORK=off go test -p 1 ./...)`
Expected: PASS, 0 errors.

- [ ] **Step 8: Commit**

```bash
git add console/
git commit -m "refactor(console): remove profiles, routes, TTL, revisions and simplify resolver"
```

---

### Task 4: Update MITM Proxy Host (`internal/`, `cmd/llm-guard`, `test/acceptance`)

**Files:**
- Modify: `internal/config/config.go`, `internal/guard/addon.go`, `internal/guard/policy.go`, `internal/guard/journal.go`, `internal/guard/websocket.go`, `cmd/llm-guard/control.go`, `cmd/llm-guard/rulesets.go`
- Test: `internal/config/config_test.go`, `internal/guard/addon_test.go`, `internal/guard/harness_test.go`, `internal/guard/helpers_test.go`, `internal/guard/bbox_test.go`, `internal/guard/journal_test.go`, `internal/guard/review_s11_test.go`, `cmd/llm-guard/main_test.go`, `cmd/llm-guard/public_test.go`, `cmd/llm-guard/px9_test.go`, `cmd/llm-guard/traffic_rules_test.go`, `test/acceptance/masking_limits_test.go`, `test/acceptance/masking_load_test.go`

**Interfaces:**
- Consumes: Task 1 (`engine.ForwardProtected`, `Event.RedactedFindings`, no `RouteContext`/`Mode`) and Task 3 (`policyctl.Bootstrap.GroupActions`, `Engines.Begin(ctx, req)`, `HostCapabilities` without route flags, `PolicyState.Version`).
- Produces: MITM proxy host binary and config struct with `Bootstrap.GroupActions map[string]string` (no `Bootstrap.Profile`), finding-based status derivation, and zero references to removed engine/console symbols.

- [ ] **Step 1: Update `internal/config/config.go` and `internal/config/config_test.go`**

- Replace `Bootstrap.Profile` with `Bootstrap.GroupActions map[string]string` (`yaml:"group_actions"`), validated with `policystore.ValidAction` (allowing group/ruleset keys and `"*"`).
- Remove `policystore.IsBuiltInProfile` check (unknown `bootstrap.profile` is rejected automatically by strict YAML decoding).
- Update `internal/config/config_test.go` to test valid/invalid `bootstrap.group_actions` and verify `bootstrap: {profile: ...}` is rejected as unknown field.

- [ ] **Step 2: Update `internal/guard/` and `cmd/llm-guard/`**

- `internal/guard/policy.go`: replace `fl.bundle.Select(fl.route)` with `fl.bundle.DefaultPolicy`; delete `(*flow).mode()`.
- `internal/guard/addon.go`: remove `flow.route`, `engine.RouteContext`, and `fl.route` argument to `a.engines.Begin(ctx, r)`. Simplify `forwardable(r engine.RequestResult) bool` to `r.Fault == nil && r.Coverage.Complete && r.Action == engine.ForwardProtected`. In `masked()`, set provisional status (`statusMasked` if `res.Changed`, else `statusClean`) and let `hostEvents.Emit` finalize `redacted` / `masked` / `observed` / `clean` from `EventFinish` (`ev.RequestFindings`, `ev.RedactedFindings`, `ev.ObservedFindings`).
- `internal/guard/journal.go`: in `hostEvents.Emit`, set `fl.status` on `EventFinish` for non-refusal flows using `ev.RequestFindings` / `ev.RedactedFindings` / `ev.ObservedFindings` (preserving `blocked`/`dropped`/`passed`); in `refusal()`, drop `Mode: p.Mode()`.
- `internal/guard/websocket.go`: change `if s.lost && fl.mode() == engine.MaskMode` (`:157`) to `if s.lost`.
- `cmd/llm-guard/control.go`: remove `SupportsHostRoutes: true` (`:72`), pass `GroupActions: cfg.Bootstrap.GroupActions` (`:85`) instead of `Profile`.
- `cmd/llm-guard/rulesets.go`: update `head.Rev` → `head.Version` (`:83`, `:89`).

- [ ] **Step 3: Update root/guard/cmd/acceptance tests**

- `cmd/llm-guard/traffic_rules_test.go`: drop `Mode: engine.RedactMode` and supply a dummy `KeyProvider` to `engine.New`.
- `cmd/llm-guard/main_test.go`, `public_test.go`, `px9_test.go`: replace `bootstrap: {profile: audit-only}` with `bootstrap: {group_actions: {'*': observe}}`; replace `expected_revision`/`note` with `expected_version`.
- `internal/guard/helpers_test.go` & `bbox_test.go`: replace `revealing()` helper (previously calling deleted `EvaluatePrivateCopy`) by checking `CaptureRedacted` / `EvaluateExamples` on raw body.
- `internal/guard/addon_test.go`, `harness_test.go`, `journal_test.go`, `review_s11_test.go`: remove `SupportsHostRoutes`, `Profile`, `ActivateProfile`, `Change`, TTL args, `ForwardObserved`, `rec.Mode`; test `group_actions` + `group_masks` (`redact`) producing `observed`/`redacted`/`masked`/`clean`.
- `test/acceptance/masking_limits_test.go` & `masking_load_test.go`: remove `SupportsHostRoutes`, `Profile`, `Mode: engine.MaskMode`.

- [ ] **Step 4: Run root module vet, unit tests, and acceptance tests**

Run: `GOWORK=off go vet ./... && GOWORK=off go test -p 1 ./... && go test -p 1 -tags acceptance ./test/acceptance/`
Expected: PASS, 0 errors.

- [ ] **Step 5: Commit**

```bash
git add internal/ cmd/ test/acceptance/
git commit -m "refactor(proxy): drop policy modes, profiles, and route selection"
```

---

### Task 5: Update CLIProxy Plugin (`plugins/cliproxy`)

**Files:**
- Modify: `plugins/cliproxy/internal/guard/config.go`, `plugins/cliproxy/internal/guard/engine.go`, `plugins/cliproxy/internal/guard/request.go`, `plugins/cliproxy/internal/guard/executor.go`, `plugins/cliproxy/internal/guard/table.go`, `plugins/cliproxy/internal/guard/management.go`
- Test: `plugins/cliproxy/internal/guard/bench_test.go`, `plugins/cliproxy/internal/guard/control_test.go`, `plugins/cliproxy/internal/guard/doubles_test.go`, `plugins/cliproxy/internal/guard/guard_test.go`, `plugins/cliproxy/internal/guard/portal_test.go`, `plugins/cliproxy/internal/guard/realengine_test.go`, `plugins/cliproxy/internal/guard/reconfigure_tx_test.go`, `plugins/cliproxy/internal/guard/review_test.go`

**Interfaces:**
- Consumes: Tasks 1 & 3 (`engine.ForwardProtected`, `policyctl.Engines.Begin(ctx, req)`, `Bootstrap.GroupActions`, `HostCapabilities{HostKind: HostCLIProxy}`).
- Produces: CLIProxy plugin compiling cleanly into the c-shared library with zero route/profile/mode code and working `audit_required` durability.

- [ ] **Step 1: Update CLIProxy plugin production files**

- `plugins/cliproxy/internal/guard/config.go`: replace `BootstrapConfig.Profile` with `GroupActions map[string]string` (`yaml:"group_actions"`), validated with `policystore.ValidAction`; delete `defaultMode()` (`:94-99`); delete `IsBuiltInProfile` check (`:370-371`); clean `removedKeys` references to profiles/routes (let strict YAML decode reject unknown keys).
- `plugins/cliproxy/internal/guard/engine.go`:
  - `hostCapabilities` (`:157`): `policyctl.HostCapabilities{HostKind: policyctl.HostCLIProxy}` (remove all 3 `Supports*Routes` flags).
  - `Bootstrap` (`:197`): pass `GroupActions: cfg.Bootstrap.GroupActions`.
  - Remove `engine.RouteContext` from `ExchangeEngine.Begin` (`:23`) and `(*realEngine).Begin` (`:358-359`); remove `mode` field and `Mode()` method from `realExchange` (`:363`, `:381`, `:387`).
- `plugins/cliproxy/internal/guard/table.go`: remove `entry.mode` (`:35`).
- `plugins/cliproxy/internal/guard/request.go` & `executor.go`: remove `engine.RouteContext` construction (`:122-125`), drop `route` param on `begin` (`:195`), drop `e.mode` (`:135-138`), simplify `forwardable(res engine.RequestResult) bool` (`:262-273`, `executor.go:112`) to `res.Fault == nil && res.Coverage.Complete && res.Action == engine.ForwardProtected`, remove `res.Action == engine.ForwardObserved` counter branch (`:250-252`).
- `plugins/cliproxy/internal/guard/management.go`: remove `Status.Mode` (`:103`, `:156`) and `policyMode` (`:214-219`).

- [ ] **Step 2: Update CLIProxy plugin tests**

Update `bench_test.go`, `control_test.go`, `doubles_test.go`, `guard_test.go`, `portal_test.go`, `realengine_test.go`, `reconfigure_tx_test.go`, `review_test.go` to drop `RouteContext`, `Mode()`, `Status.Mode`, `ForwardObserved`, `bootstrap.profile`, `ActivateProfile`, `policyctl.Change`, TTL args, and `expected_revision`/`note`.

- [ ] **Step 3: Verify plugin unit tests, ABI tests, and c-shared build**

Run: `(cd plugins/cliproxy && GOWORK=off go vet ./... && GOWORK=off go test -p 1 ./...) && ./plugins/cliproxy/scripts/build.sh && ./plugins/cliproxy/scripts/e2e.sh selftest`
Expected: PASS, c-shared plugin builds with verified symbol exports, selftest passes.

- [ ] **Step 4: Commit**

```bash
git add plugins/cliproxy/
git commit -m "refactor(cliproxy): remove policy modes, profiles, and route context"
```

---

### Task 6: Console UI Foundation — Transport, Lib, Shell & Zinc CSS

**Files:**
- Delete: `console/ui/web/modebar.js`
- Modify: `console/ui/web/transport.js`, `console/ui/web/lib.js`, `console/ui/web/app.js`, `console/ui/web/style.css`, `console/ui/web/index.html`, `console/ui/web/login.js`
- Test: `console/ui/transport.test.mjs`

**Interfaces:**
- Consumes: Task 3 Portal API v2 routes (`expected_version`, `policy_version`, 7 removed policy routes).
- Produces:
  - `transport.js`: exports `embedded` (`transport.model === 'S' || parent !== window`), `apiGet`, `apiMutate` (attaches `expected_version`, no `note`/`actor`), updated `routes` table (without 7 deleted ops), `track()` reading `policy_version` / `version`.
  - `lib.js`: clean Russian labels (`actionLabels = { enforce: 'Маскировать', observe: 'Наблюдать', disabled: 'Выкл' }`, `maskLabels = { token: 'Маркер', alias: 'Псевдоним', redact: 'Затереть' }`); removes `getActor`, `setActor`, `cleanActor`, `useNow`, `formatLeft`, `modes`, `modeLabel`, `modeTone`, `ttlOptions`, `ReasonField`.
  - `app.js`: single ~50px left-aligned header (`LLM Guard`, 4 tabs: `Обмены`, `Правила`, `Проверка`, `Настройки`, live status pill `Защита активна` / warning on `last_error` or rule-set updates; `Выйти` rendered ONLY when `!embedded`; `.embedded` class on header reserving `padding-right: 176px` on desktop). Routes: `#/flows`, `#/rules` (with `?view=exceptions|rulesets|health`, `builder`, `:id`, `:id/versions/:rev`), `#/playground`, `#/settings`.
  - `style.css`: Zinc Light (`#fafafa`/`#ffffff`/`#f4f4f5`/`#e4e4e7`/`#09090b`/`#18181b`) & Zinc Dark (`#09090b`/`#111114`/`#18181b`/`#27272a`/`#fafafa`) tokens, semantic emerald/amber/red/blue tokens, `tabular-nums`, quiet 1px borders, Master-Detail & single-line rule table classes, `.top.embedded` safe right padding.

- [ ] **Step 1: Update `console/ui/transport.test.mjs` first (TDD)**

Update tests to assert:
- Mutations (`rules.group_action`, `policy.security_set`) send `expected_version` and do NOT send `note`/`reason`/`actor`.
- Removed routes (`policy.profile_activate`, `policy.routes_set`, `policy.revisions`, `policy.rollback`) are absent and throw unknown-op error.
- 409 conflict returns structured `ApiError` with `conflict: true`.
- `health.status` with `policy_version: 3` seeds `expected_version: 3` for subsequent mutations.
- `embedded` is `true` when `transport.model === 'S'` or `parent !== window`, and `false` for standalone `model === 'L'` with `parent === window` *(Review Focus #4)*.
- `lib.js` exports `byteSlices` (Cyrillic test preserved) and updated Russian `actionLabels`/`maskLabels`; does not require `formatLeft`.

- [ ] **Step 2: Run Node transport test to verify failure**

Run: `node --test console/ui/transport.test.mjs`
Expected: FAIL on old routes, `expected_revision`, `note`, missing `embedded`.

- [ ] **Step 3: Delete `modebar.js` and update `transport.js`, `lib.js`, `app.js`, `index.html`, `login.js`, `style.css`**

- Delete `console/ui/web/modebar.js`.
- `transport.js`: delete the 7 removed route entries, remove `actorLabel`/`setActorLabel`/`note` logic, track `policyVersion` from `policy_version`/`version` and attach `expected_version` on mutating ops, export `embedded`.
- `lib.js`: delete actor storage, `useNow`, `formatLeft`, `modes`/`modeLabel`/`modeTone`, `ttlOptions`, `ReasonField`; set Russian `actionLabels` & `maskLabels` (`Маскировать`/`Наблюдать`/`Выкл`, `Маркер`/`Псевдоним`/`Затереть`).
- `app.js`: implement the single clean 4-tab header (`Обмены`, `Правила`, `Проверка`, `Настройки`) + status indicator + conditional `Выйти` (`!embedded`) + `.embedded` class; wire `#/flows`, `#/rules`, `#/playground`, `#/settings` (rendering `Settings` from `./settings.js` — create minimal stub or wire in Task 7).
- `index.html`: set `<title>LLM Guard</title>`.
- `style.css`: apply full Zinc Light & Dark palette, Quiet Chrome borders, `.top.embedded { padding-right: 176px }` (at desktop widths), Master-Detail `.rules-layout` (`230px` sidebar + right pane), `.policy-strip` (`--bg`), `.r-row` (~42px single-line grid `minmax(0,1fr) 50px 132px 112px 28px`), quiet-inherited vs tinted-override dropdown pills, `.dd-menu`, `.kpi-grid`; delete old `.modebar`, `.actor-signature`, `.profile-*`, `.route-*`, `.group-grid`, `.group-card`, `.diff-list`.

- [ ] **Step 4: Run Node transport test to verify pass**

Run: `node --test console/ui/transport.test.mjs`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add console/ui/web/ console/ui/transport.test.mjs
git commit -m "feat(ui): zinc palette, 4-tab header, MC safe-zone, and simplified v2 transport"
```

---

### Task 7: Console UI Screens — Master-Detail Rules, Flows, Playground, Settings

**Files:**
- Delete: `console/ui/web/policy.js`, `console/ui/web/stats.js`, `console/ui/web/alerts.js`
- Create: `console/ui/web/settings.js`
- Modify: `console/ui/web/rules.js`, `console/ui/web/exceptions.js`, `console/ui/web/rulesets.js`, `console/ui/web/health.js`, `console/ui/web/flows.js`, `console/ui/web/flow.js`, `console/ui/web/findings.js`, `console/ui/web/playground.js`, `console/ui/web/analytics.js`, `console/ui/web/rule-builder.js`, `console/ui/web/app.js`

**Interfaces:**
- Consumes: Task 6 (`transport.js`, `lib.js`, Zinc `style.css`, `app.js` routes).
- Produces: complete, working web console screens embedded in `console/ui` with zero references to deleted files (`modebar.js`, `policy.js`, `stats.js`, `alerts.js`) or deleted API fields (`reason`, `ttl_seconds`, `mode`).

- [ ] **Step 1: Rebuild `console/ui/web/rules.js` as Master-Detail and adapt `exceptions.js`, `rulesets.js`, `health.js`**

- `rules.js`:
  - Remove all TTL/reason/inner-tab/grid-card code.
  - Left sidebar (~230px): search input `Поиск правил…`, `Группы` list (status dot + name + `активных/всего`, showing matching counts when searching), divider → `Дополнительно`: `Исключения (N)`, `Наборы правил (N)` (with update dot when updates exist), `Диагностика`, bottom button `+ Своё правило` (`#/rules/builder`).
  - Right pane for selected group:
    - Title + description.
    - Explicit settings strip (`.policy-strip`): `Вся группа:` segmented `[● Маскировать | ● Наблюдать | Выкл]`. When `Маскировать`: divider + `Чем заменять:` `[Маркер | Псевдоним | Затереть]` (`Псевдоним` disabled with tooltip if `alias_capable === 0`). When `Наблюдать` or `Выкл`: hide `Чем заменять` and show 1-line note (*«Только запись в журнал — текст провайдеру не меняется»* / *«Правила группы отключены и не проверяют трафик»*).
    - Single-line table (`Правило` | `24ч` | `Действие` | `Чем заменять` | `⋯`): quiet-muted dropdown trigger when inherited (`!r.override` / `!r.mask_override`), tinted badge + `своё` tag when manually overridden; `—` in `Чем заменять` when `effective_action !== 'enforce'`; inside each dropdown, include `Как у группы (...)` reset option when overridden. `⋯` popover contains: `Аналитика и примеры`, `Срабатывания в обменах`, `Открыть в «Проверке»`, and for custom rules `Редактировать`, `Дублировать`.
  - Right pane when `?view=exceptions|rulesets|health`: render `<Exceptions embedded/>`, `<RuleSets embedded onChanged/>`, `<HealthTab embedded/>`.
  - Export clean `RuleControls` (using compact dropdowns/segmented controls without TTL/reason) for `analytics.js` `RulePage`, plus `RuleHits` and `RuleVersion`.
- `exceptions.js`: remove `ReasonField` and `reason` from mutations; update `QuickException` link to `#/rules?view=exceptions`; support rendering inside `#/rules` right pane without double `.page` wrapper.
- `rulesets.js`: remove `ReasonField` and `reason` from `SubscriptionForm`, `ManifestBrowser`, `Preview`; support rendering inside `#/rules` right pane.
- `health.js`: left-align toolbar inside `#/rules` right pane; update button copy to `Открыть в «Проверке»`.

- [ ] **Step 2: Update `flows.js`, `flow.js`, `findings.js`, `playground.js`, `analytics.js`, `rule-builder.js`**

- `flows.js`: left-align toolbar (remove `.spacer`), rename `Только с PII` → `Только с находками`, move `Раскрыть значения` toggle (gated on `scopes().includes('reveal')`, calling `setReveal`) into the `Flows` toolbar.
- `flow.js`: omit `Режим` detail row when `flow.mode` is empty.
- `findings.js`: update reveal tooltip (`Включите «Раскрыть значения» в тулбаре «Обменов»`) and Playground button copy (`В «Проверке»`).
- `playground.js`: top-level `Проверка` heading (show back link only when `?rules=` came from a rule page); replace `'По каталогу'` with `Способ замены:` `[Как настроено сейчас | Маркер | Псевдоним | Затереть]`; remove `data.mode === 'observe'`/`'redact'` checks in `RoundTrip` (derive observed-only from `data.findings.length > 0 && masked.length === 0`, redacted from `redacted`).
- `analytics.js`: update `RulePage` for string `override`/`mask_override` (no TTL/`restore_*`), update back link in `RuleReport` to `#/rules?view=health`, update `Playground` labels to `Проверка`.
- `rule-builder.js`: remove `ReasonField` and `reason`; update action/mask labels to match Zinc vocabulary; keep `Backtest` intact.

- [ ] **Step 3: Create `console/ui/web/settings.js` and delete `policy.js`, `stats.js`, `alerts.js`**

- `settings.js` (`#/settings`):
  - Fetches `policy.get`, `journal.stats`, and receives `status` & `alerts` props.
  - Top 3-card KPI strip:
    1. `Журнал на диске`: `formatBytes(status.disk_bytes)` + `Хранение: N дн.` + warning badge if `status.dropped > 0` (`Потеряно: N`).
    2. `Обработка PII`: average PII processing time + total requests & findings (with collapsible/inline detailed metrics grid from old `stats.js`).
    3. `Оповещения`: active alerts count + webhook status + expandable alerts list from old `alerts.js`.
  - `Безопасность хоста`: render ONLY cards supported by `data.host_capabilities`, with exact spec §5.5 Russian copy:
    - `provider_credentials`: **«Запретить передачу токенов удалённых MCP-серверов»** / *«Отклонять (HTTP 422) запросы, в которых клиент передаёт провайдеру токен авторизации внешнего MCP-сервера или коннектора.»*
    - `observe_strict`: **«Строгий режим при ошибке сканирования»** / *«Даже для правил в режиме наблюдения блокировать запрос, если сканирование не удалось выполнить.»*
    - `audit_required`: **«Обязательная запись в журнал»** / *«Синхронно записывать события в журнал и отклонять запрос, если журнал недоступен или не смог сохранить запись.»*
    - `telemetry` (`supports_telemetry_policy`), `on_unsupported` (`supports_on_unsupported`), `file_operations` (`supports_file_operations`).
    - Zero `ReasonField`; toggles call `policy.security_set` directly.
  - `Резервная копия`: `Экспорт YAML` (`policy.export`, downloads `llm-guard-policy-v<version>.yaml`) and `Импорт YAML` (`policy.import`, confirmation panel without `ReasonField`).
- Delete `policy.js`, `stats.js`, `alerts.js` and verify zero dangling imports in `app.js` or any other `.js` file.

- [ ] **Step 4: Verify JS syntax, embedded asset build, and transport tests**

Run: `for f in console/ui/web/*.js; do node --check "$f" || exit 1; done && node --test console/ui/transport.test.mjs && (cd console && GOWORK=off go test -p 1 ./ui/... ./portal/...)`
Expected: every JS file parses cleanly, transport tests PASS, `console/ui` & `console/portal` tests PASS.

- [ ] **Step 5: Commit**

```bash
git add console/ui/web/
git commit -m "feat(ui): rebuild rules master-detail, playground, flows, and settings in zinc"
```

---

### Task 8: Browser E2E Tests, Example Configs, and Documentation

**Files:**
- Modify: `test/browser/fixture/main.go`, `test/browser/rules.spec.ts`, `test/browser/findings.spec.ts`, `console/ui/browser.mjs`, `console/ui/cpa-browser.mjs`
- Modify: `config.example.yaml`, `config.production.example.yaml`, `config.public.example.yaml`
- Modify: `docs/engine/contract.md`, `docs/console/contract.md`, `docs/configuration.md`, `docs/plugins/cliproxy.md`, `docs/console/browser-tests.md`, `README.md`

**Interfaces:**
- Consumes: Tasks 1–7 (complete backend + Zinc UI).
- Produces: green Playwright browser suite, green L/M/S browser stand script, updated example configs and docs matching the shipped code.

- [ ] **Step 1: Update `test/browser/fixture/main.go` and Playwright specs (`rules.spec.ts`, `findings.spec.ts`)**

- `test/browser/fixture/main.go`: remove `SupportsHostRoutes: true` (`:172`).
- `test/browser/rules.spec.ts`:
  - Remove `llm-guard:actor` setup, `.group-card` selectors, `rev #`, `#/policy` checks, and TTL checks.
  - Add/update tests:
    - Single 4-item header (`Обмены`, `Правила`, `Проверка`, `Настройки`) with no global mode/profile/revision chips.
    - Master-Detail sidebar selects groups; explicit `Вся группа` strip switches group to `Наблюдать` / `Выкл`, hiding `Чем заменять` and rendering `—` on inherited rule rows; switching back to `Маскировать` restores `Чем заменять` and upgrades YAML-`observe`/`disabled` rules *(Review Focus #5)*.
    - Rule-level dropdown overrides action/mask (shows `своё` tag + tinted badge) and resets via `Как у группы (...)`; search filters rules.
    - Sidebar switches to `Исключения`, `Наборы правил`, `Диагностика` without a second top tab row.
    - Top-level `Проверка` (`#/playground`) switches `Как настроено сейчас | Маркер | Псевдоним | Затереть` and shows masked & restored output.
    - `Настройки` (`#/settings`) displays accurate `provider_credentials` (remote MCP tokens) and `audit_required` (durable journal) descriptions, toggles security settings, and exports YAML v2.
- `test/browser/findings.spec.ts`:
  - Update `revealValues()` helper to click `Раскрыть значения` in `#/flows` toolbar (instead of `header.top`).
  - Update dropped-records & stats tests to check `#/settings` KPI strip (instead of header chip and `#/stats`).
  - Add check verifying standalone mode renders `Выйти` while simulating embedded iframe (`parent !== window` or `model === 'S'` in `browser.mjs`) omits `Выйти` and applies `.embedded` header padding *(Review Focus #4)*.

- [ ] **Step 2: Update `console/ui/browser.mjs` and `console/ui/cpa-browser.mjs`**

- `console/ui/browser.mjs`: remove `ActorSignature` `Пропустить` click, old `policy`/`stats` headings, profile activation & revision rollback block, and `rev #` assertions; verify `#/flows`, `#/rules`, `#/rules?view=health`, `#/playground` (`Как настроено сейчас`), `#/settings` (security toggle + YAML export), and Model S embedded mode (no `Выйти`, `.embedded` header class).
- `console/ui/cpa-browser.mjs`: update `+ Создать правило` → `+ Своё правило` and assert embedded mode has no `Выйти`.

- [ ] **Step 3: Update example configs and docs**

- `config.example.yaml`, `config.production.example.yaml`, `config.public.example.yaml`: replace commented `# profile: ...` with `# group_actions: {'*': observe}` example; update comments mentioning profiles/routes/revisions.
- Update `docs/engine/contract.md`, `docs/console/contract.md`, `docs/configuration.md`, `docs/plugins/cliproxy.md`, `docs/console/browser-tests.md`, `README.md` to remove deleted features (`PolicyRouter`, `engine.Mode`, `ForwardObserved`, `EvaluateDraft`/`EvaluatePrivateCopy`, `Profiles`, `Routes`, `Revisions`, `TTL`) and document `SchemaVersion = 2`, explicit group override semantics, and the 4-tab Zinc UI.

- [ ] **Step 4: Run full verification suite across all Go modules, Node, and Playwright**

Run:
```bash
gofmt -l .
(cd engine && GOWORK=off go vet ./... && GOWORK=off go test -p 1 ./...)
(cd console && GOWORK=off go vet ./... && GOWORK=off go test -p 1 ./...)
(cd plugins/cliproxy && GOWORK=off go vet ./... && GOWORK=off go test -p 1 ./...)
GOWORK=off go vet ./... && GOWORK=off go test -p 1 ./...
./scripts/check-engine-module.sh
./plugins/cliproxy/scripts/build.sh
./plugins/cliproxy/scripts/e2e.sh selftest
node --test console/ui/transport.test.mjs
(cd test/browser && npm test)
```
Expected: `gofmt -l .` produces no output; all Go vet/test suites, module isolation check, plugin c-shared build + selftest, Node transport tests, and Playwright browser tests PASS.

- [ ] **Step 5: Commit**

```bash
git add test/browser/ console/ui/browser.mjs console/ui/cpa-browser.mjs config*.example.yaml docs/ README.md
git commit -m "test,docs: update browser e2e, example configs, and docs for simplified v2 policy and zinc ui"
```
