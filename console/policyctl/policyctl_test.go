package policyctl_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/andreeyka/llm-guard/console"
	"github.com/andreeyka/llm-guard/console/policyctl"
	"github.com/andreeyka/llm-guard/console/policyctl/policyctltest"
	"github.com/andreeyka/llm-guard/console/policystore"
	"github.com/andreeyka/llm-guard/console/ruleset"
	"github.com/andreeyka/llm-guard/engine"
)

const fixture = `version: 4
rules:
  - id: acme_token
    group: acme-keys
    category: SECRETS
    action: enforce
    pattern: acme_[A-Za-z0-9]{16}
    layout:
      value: $match
      parts:
        - hide:
            capture: $value
            type: secret
  - id: acme_noise
    group: acme-noise
    category: SECRETS
    action: observe
    pattern: noise_[a-z]{8}
    layout:
      value: $match
      parts:
        - hide:
            capture: $value
            type: secret
`

func dataDir(t *testing.T) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "data")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	return dir
}

func fixtureSet(t *testing.T) ruleset.Subscription {
	t.Helper()
	a, err := policyctltest.ArtifactFromYAML("acme", "Acme", "1.0.0", []byte(fixture))
	if err != nil {
		t.Fatal(err)
	}
	a.Groups = []ruleset.GroupMeta{{ID: "acme-keys", Title: "Acme keys", Category: "SECRETS"}, {ID: "acme-noise", Title: "Acme noise", Category: "SECRETS"}}
	subs, err := policyctltest.WriteRuleSets(t.TempDir(), a)
	if err != nil {
		t.Fatal(err)
	}
	return subs[0]
}

func open(t *testing.T, host policyctl.HostCapabilities, subs ...ruleset.Subscription) *policyctl.Controller {
	t.Helper()
	now := time.Date(2026, 12, 2, 10, 0, 0, 0, time.UTC)
	if len(subs) == 0 {
		subs = []ruleset.Subscription{fixtureSet(t)}
	}
	ctl, err := policyctl.Open(context.Background(), policyctl.Config{
		DataDir:   dataDir(t),
		Host:      host,
		Bootstrap: policyctl.Bootstrap{RuleSets: subs},
		Now:       func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ctl.Close() })
	return ctl
}

var mitm = policyctl.HostCapabilities{HostKind: policyctl.HostMITMProxy, SupportsOnUnsupported: true, SupportsFileOperations: true, SupportsTelemetryPolicy: true}
var cpa = policyctl.HostCapabilities{HostKind: policyctl.HostCLIProxy}

func TestOpenFailsClosed(t *testing.T) {
	_, err := policyctl.Open(context.Background(), policyctl.Config{DataDir: dataDir(t), Host: mitm})
	if !errors.Is(err, policyctl.ErrNoRuleSets) {
		t.Fatalf("no rule-sets: %v", err)
	}
	missing := ruleset.Subscription{ID: "gone", Type: ruleset.SourceLocal, Path: filepath.Join(t.TempDir(), "gone.yaml"), Enabled: true}
	if _, err := policyctl.Open(context.Background(), policyctl.Config{DataDir: dataDir(t), Host: mitm, Bootstrap: policyctl.Bootstrap{RuleSets: []ruleset.Subscription{missing}}}); err == nil {
		t.Fatal("a missing rule-set was accepted")
	}
	badFile := filepath.Join(t.TempDir(), "bad.yaml")
	_ = os.WriteFile(badFile, []byte("format: 1\nid: acme\n"), 0o600)
	invalid := ruleset.Subscription{ID: "acme", Type: ruleset.SourceLocal, Path: badFile, Enabled: true}
	if _, err := policyctl.Open(context.Background(), policyctl.Config{DataDir: dataDir(t), Host: mitm, Bootstrap: policyctl.Bootstrap{RuleSets: []ruleset.Subscription{invalid}}}); err == nil {
		t.Fatal("an invalid YAML rule-set was accepted")
	}
}

func TestBootstrapAndCatalog(t *testing.T) {
	ctl := open(t, mitm)
	b := ctl.Current()
	if b.Version != 1 || len(b.Policy.RuleSets) != 1 {
		t.Fatalf("bundle = version %d sets %d", b.Version, len(b.Policy.RuleSets))
	}
	cat := ctl.Catalog(map[string]int64{"acme_token": 3})
	if cat.Version != 1 || len(cat.Rules) != 2 || len(cat.Groups) != 2 {
		t.Fatalf("catalog = %+v", cat)
	}
	for _, r := range cat.Rules {
		if r.ID == "acme_token" && (r.Hits != 3 || r.EffectiveAction != "enforce" || r.RuleSetID != "acme" || len(r.EntityTypes) != 1) {
			t.Fatalf("rule = %+v", r)
		}
		if strings.Contains(r.ID, "placeholder") {
			t.Fatal("the placeholder rule is visible")
		}
	}
	v := ctl.PolicyView()
	if v.Version != 1 || v.UpdatedAt.IsZero() || v.CompiledRuleCount != 2 || v.ActiveRuleCount != 1 || v.ObserveRuleCount != 1 || v.HostKind != "mitmproxy" {
		t.Fatalf("view = %+v", v)
	}
	rep, err := ctl.HealthAudit(context.Background(), true, false)
	if err != nil || rep.TotalRules != 2 {
		t.Fatalf("audit = %+v, %v", rep, err)
	}
}

const triGroupFixture = `version: 4
rules:
  - id: r1
    group: tri-group
    category: SECRETS
    action: enforce
    pattern: tri1_[A-Za-z0-9]{12}
    layout:
      value: $match
      parts:
        - hide:
            capture: $value
            type: secret
  - id: r2
    group: tri-group
    category: SECRETS
    action: observe
    pattern: tri2_[A-Za-z0-9]{12}
    layout:
      value: $match
      parts:
        - hide:
            capture: $value
            type: secret
  - id: r3
    group: tri-group
    category: SECRETS
    action: disabled
    pattern: tri3_[A-Za-z0-9]{12}
    layout:
      value: $match
      parts:
        - hide:
            capture: $value
            type: secret
`

func triGroupSet(t *testing.T) ruleset.Subscription {
	t.Helper()
	a, err := policyctltest.ArtifactFromYAML("tri", "Tri", "1.0.0", []byte(triGroupFixture))
	if err != nil {
		t.Fatal(err)
	}
	a.Groups = []ruleset.GroupMeta{{ID: "tri-group", Title: "Tri Group", Category: "SECRETS"}}
	subs, err := policyctltest.WriteRuleSets(t.TempDir(), a)
	if err != nil {
		t.Fatal(err)
	}
	return subs[0]
}

func assertActions(t *testing.T, ctl *policyctl.Controller, want map[string]string) {
	t.Helper()
	cat := ctl.Current().CatalogMeta
	for id, wantAction := range want {
		r, ok := cat.Rule(id)
		if !ok {
			t.Fatalf("missing rule %s", id)
		}
		if r.EffectiveAction != wantAction {
			t.Fatalf("rule %s effective action = %q, want %q", id, r.EffectiveAction, wantAction)
		}
	}
}

func TestGroupAndRuleActions(t *testing.T) {
	ctl := open(t, mitm, triGroupSet(t))
	ctx := context.Background()
	if _, err := ctl.SetGroupAction(ctx, 99, "tri-group", "observe"); !errors.Is(err, console.ErrConflict) {
		t.Fatalf("stale version: %v", err)
	}
	// Baseline YAML actions: r1=enforce, r2=observe, r3=disabled.
	assertActions(t, ctl, map[string]string{"r1": "enforce", "r2": "observe", "r3": "disabled"})

	// 1. Wildcard "*" = enforce is a downward cap only: r2 stays observe, r3 stays disabled.
	v, err := ctl.SetGroupAction(ctx, ctl.Current().Version, "*", "enforce")
	if err != nil {
		t.Fatal(err)
	}
	if v.Version != 2 {
		t.Fatalf("version = %d, want 2", v.Version)
	}
	assertActions(t, ctl, map[string]string{"r1": "enforce", "r2": "observe", "r3": "disabled"})

	// 2. Wildcard "*" = observe lowers r1 to observe and leaves r3 disabled.
	if _, err := ctl.SetGroupAction(ctx, ctl.Current().Version, "*", "observe"); err != nil {
		t.Fatal(err)
	}
	assertActions(t, ctl, map[string]string{"r1": "observe", "r2": "observe", "r3": "disabled"})

	// 3. Explicit GroupOverrides[group] = enforce is a true override: upgrades ALL three (even with "*"=observe).
	if _, err := ctl.SetGroupAction(ctx, ctl.Current().Version, "tri-group", "enforce"); err != nil {
		t.Fatal(err)
	}
	assertActions(t, ctl, map[string]string{"r1": "enforce", "r2": "enforce", "r3": "enforce"})

	// 4. RuleOverrides["r3"] = disabled overrides GroupOverrides[group] = enforce.
	if _, err := ctl.SetRuleAction(ctx, ctl.Current().Version, []string{"r3"}, "disabled"); err != nil {
		t.Fatal(err)
	}
	assertActions(t, ctl, map[string]string{"r1": "enforce", "r2": "enforce", "r3": "disabled"})

	// Clearing rule override restores group override (enforce).
	if _, err := ctl.SetRuleAction(ctx, ctl.Current().Version, []string{"r3"}, ""); err != nil {
		t.Fatal(err)
	}
	assertActions(t, ctl, map[string]string{"r1": "enforce", "r2": "enforce", "r3": "enforce"})

	// Clearing group override and wildcard returns to YAML defaults.
	if _, err := ctl.SetGroupAction(ctx, ctl.Current().Version, "tri-group", ""); err != nil {
		t.Fatal(err)
	}
	if _, err := ctl.SetGroupAction(ctx, ctl.Current().Version, "*", ""); err != nil {
		t.Fatal(err)
	}
	assertActions(t, ctl, map[string]string{"r1": "enforce", "r2": "observe", "r3": "disabled"})

	// Explicit ruleset-level override also upgrades/disables all rules in the ruleset.
	if _, err := ctl.SetGroupAction(ctx, ctl.Current().Version, "tri", "enforce"); err != nil {
		t.Fatal(err)
	}
	assertActions(t, ctl, map[string]string{"r1": "enforce", "r2": "enforce", "r3": "enforce"})
	if v, err := ctl.SetGroupAction(ctx, ctl.Current().Version, "tri", "disabled"); err != nil || v.DisabledRuleCount != 3 {
		t.Fatalf("ruleset disabled: %+v %v", v, err)
	}

	// Artifact group.default_action caps an enforce rule downward unless explicitly overridden.
	a, err := policyctltest.ArtifactFromYAML("defcap", "DefCap", "1.0.0", []byte(triGroupFixture))
	if err != nil {
		t.Fatal(err)
	}
	a.Groups = []ruleset.GroupMeta{{ID: "tri-group", Title: "Tri Group", Category: "SECRETS", DefaultAction: policystore.ActionObserve}}
	subs, err := policyctltest.WriteRuleSets(t.TempDir(), a)
	if err != nil {
		t.Fatal(err)
	}
	capCtl := open(t, mitm, subs...)
	assertActions(t, capCtl, map[string]string{"r1": "observe", "r2": "observe", "r3": "disabled"})
	if _, err := capCtl.SetGroupAction(ctx, capCtl.Current().Version, "tri-group", "enforce"); err != nil {
		t.Fatal(err)
	}
	assertActions(t, capCtl, map[string]string{"r1": "enforce", "r2": "enforce", "r3": "enforce"})
}

func TestBootstrapGroupActionsAndPublisher(t *testing.T) {
	ctx := context.Background()
	ctl, err := policyctl.Open(ctx, policyctl.Config{
		DataDir: dataDir(t),
		Host:    mitm,
		Bootstrap: policyctl.Bootstrap{
			RuleSets:     []ruleset.Subscription{fixtureSet(t)},
			GroupActions: map[string]string{"*": policystore.ActionObserve},
			GroupMasks:   map[string]string{"*": policystore.MaskRedact},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer ctl.Close()
	if b := ctl.Current(); b.Policy.GroupOverrides["*"] != policystore.ActionObserve || b.Policy.GroupMasks["*"] != policystore.MaskRedact {
		t.Fatalf("bootstrap overrides = %+v / %+v", b.Policy.GroupOverrides, b.Policy.GroupMasks)
	}
	if r, _ := ctl.Current().CatalogMeta.Rule("acme_token"); r.EffectiveAction != policystore.ActionObserve || r.EffectiveMask != policystore.MaskRedact {
		t.Fatalf("bootstrapped rule = %+v", r)
	}

	var published []*policyctl.CompiledBundle
	ctl.SetPublisher(func(_ context.Context, b *policyctl.CompiledBundle) error {
		published = append(published, b)
		return nil
	})
	v, err := ctl.SetRuleAction(ctx, ctl.Current().Version, []string{"acme_token"}, policystore.ActionDisabled)
	if err != nil {
		t.Fatal(err)
	}
	if v.Policy.RuleOverrides["acme_token"] != policystore.ActionDisabled || len(published) != 1 {
		t.Fatalf("override = %+v, published = %d", v.Policy.RuleOverrides, len(published))
	}

	// A failing publisher keeps the active bundle and reverts the store while
	// syncing the bundle version with SQLite so future edits can proceed.
	ctl.SetPublisher(func(context.Context, *policyctl.CompiledBundle) error { return errors.New("host refused") })
	before := ctl.Current()
	if _, err := ctl.SetGroupAction(ctx, ctl.Current().Version, "acme-keys", policystore.ActionEnforce); err == nil {
		t.Fatal("a refused publication succeeded")
	}
	head, err := ctl.Store().Current(ctx)
	if err != nil {
		t.Fatal(err)
	}
	cur := ctl.Current()
	if cur.DefaultPolicy != before.DefaultPolicy || cur.Policy.GroupOverrides["acme-keys"] != "" || cur.Policy.RuleOverrides["acme_token"] != policystore.ActionDisabled {
		t.Fatalf("the active policy changed after a refused publication: %+v", cur.Policy)
	}
	if cur.Version != head.Version || cur.Version != before.Version+2 {
		t.Fatalf("bundle version = %d, store head version = %d, want %d", cur.Version, head.Version, before.Version+2)
	}
	if head.Policy.GroupOverrides["acme-keys"] != "" || head.Policy.RuleOverrides["acme_token"] != policystore.ActionDisabled || ctl.LastError() == "" {
		t.Fatalf("store head after refused publication: %+v, last error %q", head.Policy, ctl.LastError())
	}

	// Re-enabling the publisher allows a follow-up mutation using ctl.Current().Version.
	ctl.SetPublisher(func(_ context.Context, b *policyctl.CompiledBundle) error {
		published = append(published, b)
		return nil
	})
	v2, err := ctl.SetGroupAction(ctx, ctl.Current().Version, "acme-keys", policystore.ActionEnforce)
	if err != nil {
		t.Fatalf("follow-up mutation after publisher recovery failed: %v", err)
	}
	if v2.Version != cur.Version+1 || ctl.Current().Version != cur.Version+1 {
		t.Fatalf("follow-up version = %d / %d, want %d", v2.Version, ctl.Current().Version, cur.Version+1)
	}
	if v2.Policy.GroupOverrides["acme-keys"] != policystore.ActionEnforce || ctl.LastError() != "" || len(published) != 2 {
		t.Fatalf("follow-up view = %+v, lastErr=%q, published=%d", v2.Policy, ctl.LastError(), len(published))
	}
}

func TestSingleEngineBeginReloadAndClose(t *testing.T) {
	ctl := open(t, mitm)
	ctx := context.Background()
	engs, err := policyctl.NewEngines(ctl.Current(), engine.Options{}, engine.Dependencies{Keys: keyProvider{}})
	if err != nil {
		t.Fatal(err)
	}
	defer engs.Close(ctx)
	ctl.SetPublisher(engs.Publish)

	adm, f := engs.Begin(ctx, beginReq("openai-chat"))
	if f != nil || adm.Policy != ctl.Current().DefaultPolicy || adm.Bundle != ctl.Current() {
		t.Fatalf("begin initial: %+v %v", adm, f)
	}
	adm.Exchange.Finish(ctx, engine.Delivery{Outcome: engine.DeliveryRejected})

	if _, err := ctl.SetRuleAction(ctx, ctl.Current().Version, []string{"acme_token"}, policystore.ActionObserve); err != nil {
		t.Fatal(err)
	}
	adm, f = engs.Begin(ctx, beginReq("openai-chat"))
	if f != nil || adm.Policy != ctl.Current().DefaultPolicy || adm.Bundle != ctl.Current() {
		t.Fatalf("begin after reload: %+v %v", adm, f)
	}
	adm.Exchange.Finish(ctx, engine.Delivery{Outcome: engine.DeliveryRejected})
	if engs.Bundle() != ctl.Current() || engs.Default() == nil {
		t.Fatal("engines did not receive the published bundle")
	}
}

func TestHostCapabilitiesRefuseUnenforceableSettings(t *testing.T) {
	ctl := open(t, cpa)
	ctx := context.Background()
	sec := policystore.DefaultSecurity()
	sec.OnUnsupported = policystore.Pass
	if _, err := ctl.SetSecurity(ctx, ctl.Current().Version, sec); !errors.Is(err, console.ErrInvalid) {
		t.Fatalf("on_unsupported pass on cliproxy: %v", err)
	}
	sec = policystore.DefaultSecurity()
	sec.FileOperations = policystore.Allow
	if _, err := ctl.SetSecurity(ctx, ctl.Current().Version, sec); !errors.Is(err, console.ErrInvalid) {
		t.Fatalf("file_operations allow on cliproxy: %v", err)
	}
}

func token() policystore.CustomRule {
	return policystore.CustomRule{ID: "zeta_token", Group: "custom", Title: "Zeta token", Category: "SECRETS", Action: "enforce",
		Recipe: policystore.RuleRecipe{Kind: policystore.KindTokenPrefix, TokenPrefix: &policystore.TokenPrefixRecipe{Prefixes: []string{"zeta_"}, Charset: policystore.CharsetAlnum, MinLen: 12},
			Examples: &policystore.RecipeExamples{Match: []string{"key zeta_ABCDEFGH12345678"}, Skip: []string{"zeta_short"}}}}
}

func TestCustomRulePreviewSaveAndBacktestValidation(t *testing.T) {
	ctl := open(t, mitm)
	ctx := context.Background()
	r := token()
	res, err := ctl.PreviewCustomRule(ctx, r, "use zeta_ABCDEFGH12345678 and acme_ABCDEFGH12345678", "", "", "")
	if err != nil {
		t.Fatal(err)
	}
	if !res.Valid || len(res.ExampleResults) != 2 || !res.ExampleResults[0].Passed || !res.ExampleResults[1].Passed {
		t.Fatalf("preview = %+v", res)
	}
	if len(res.Playground.RuleFindings) != 1 || res.Playground.RuleFindings[0].Text != "zeta_ABCDEFGH12345678" || res.Playground.RuleFindings[0].Mask == "" ||
		res.Playground.RuleFindings[0].MaskMode != "token" {
		t.Fatalf("rule findings = %+v", res.Playground.RuleFindings)
	}
	if len(res.Playground.CatalogFindings) != 2 {
		t.Fatalf("catalog findings = %+v", res.Playground.CatalogFindings)
	}
	bad := r
	bad.Recipe.Examples = &policystore.RecipeExamples{Match: []string{"key zeta_ABCDEFGH12345678"}, Skip: []string{"also zeta_ABCDEFGH12345678"}}
	if res, err := ctl.PreviewCustomRule(ctx, bad, "", "", "", ""); err != nil || res.Valid {
		t.Fatalf("failing skip example: %+v %v", res, err)
	}
	if _, err := ctl.SaveCustomRule(ctx, ctl.Current().Version, bad); !errors.Is(err, console.ErrInvalid) {
		t.Fatalf("saving a failing rule: %v", err)
	}
	broken := token()
	broken.Recipe.TokenPrefix.Charset = "emoji"
	if res, err := ctl.PreviewCustomRule(ctx, broken, "x", "", "", ""); err != nil || res.Valid || len(res.Errors) == 0 {
		t.Fatalf("broken recipe: %+v %v", res, err)
	}
	if _, err := ctl.SaveCustomRule(ctx, ctl.Current().Version, r); err != nil {
		t.Fatal(err)
	}
	if got, err := ctl.CustomRule("zeta_token"); err != nil || got.Rule.ID != "zeta_token" {
		t.Fatalf("custom rule = %+v %v", got, err)
	}
	if m, ok := ctl.Current().CatalogMeta.Rule("zeta_token"); !ok || !m.Custom || ctl.Current().RuleSources()["zeta_token"] == "" {
		t.Fatalf("custom rule in catalog: %+v", m)
	}
	if out, err := ctl.BacktestCustomRule(ctx, r, nil, 50); err != nil || out.Reason != "journal_unavailable" {
		t.Fatalf("backtest without journal: %+v %v", out, err)
	}
	if _, err := ctl.DeleteCustomRule(ctx, ctl.Current().Version, "zeta_token"); err != nil {
		t.Fatal(err)
	}
	if _, err := ctl.DeleteCustomRule(ctx, ctl.Current().Version, "zeta_token"); !errors.Is(err, console.ErrNotFound) {
		t.Fatalf("deleting twice: %v", err)
	}
	meta, err := ctl.BuilderMeta(ctx)
	if err != nil || len(meta.RecipeKinds) != 6 || len(meta.EntityTypes) == 0 || len(meta.Groups) != 2 {
		t.Fatalf("builder meta = %+v %v", meta, err)
	}
}

func TestExceptionsImportExport(t *testing.T) {
	ctl := open(t, mitm)
	ctx := context.Background()
	exception := policystore.PolicyException{
		Value: "acme_ABCDEFGH12345678", Note: "test key", Enabled: true,
		Types: []string{"secret"}, Rules: []string{"acme_token"},
		Endpoints: []string{"openai-chat"}, Paths: []string{"/messages/*/content"},
	}
	if _, err := ctl.SaveException(ctx, ctl.Current().Version, exception); err != nil {
		t.Fatal(err)
	}
	list := ctl.Exceptions()
	if list.Version != 2 || len(list.Items) != 1 || list.Items[0].Exception.ID != "exc-1" || !list.Items[0].Editable {
		t.Fatalf("exceptions = %+v", list)
	}
	exp, err := ctl.Export(ctx)
	if err != nil || exp.Version != 2 || exp.Format != "yaml" || !strings.Contains(exp.Data, "schema_version: 2") {
		t.Fatalf("export = %+v %v", exp, err)
	}
	if _, err := ctl.DeleteException(ctx, ctl.Current().Version, "exc-1"); err != nil {
		t.Fatal(err)
	}
	if list := ctl.Exceptions(); list.Version != 3 || len(list.Items) != 0 {
		t.Fatalf("after delete = %+v", list)
	}
	if v, err := ctl.Import(ctx, ctl.Current().Version, exp.Data); err != nil || len(v.Policy.Exceptions) != 1 || v.Version != 4 {
		t.Fatalf("import = %+v %v", v, err)
	}
	if _, err := ctl.Import(ctx, ctl.Current().Version, "schema_version: 1\n"); !errors.Is(err, console.ErrInvalid) {
		t.Fatalf("v1 import: %v", err)
	}
	// The last rule-set cannot be removed: the policy would be empty.
	if _, err := ctl.DeleteRuleSet(ctx, ctl.Current().Version, "acme"); !errors.Is(err, console.ErrInvalid) {
		t.Fatalf("deleting the last rule-set: %v", err)
	}
}

func TestRuleSetUpsertAndBuiltinFixture(t *testing.T) {
	ctl := open(t, mitm)
	ctx := context.Background()
	subs := policyctltest.Builtin(t)
	for _, s := range subs {
		if _, err := ctl.UpsertRuleSet(ctx, ctl.Current().Version, s); err != nil {
			t.Fatalf("%s: %v", s.ID, err)
		}
	}
	list := ctl.RuleSetList()
	if len(list.Items) != 1+len(subs) {
		t.Fatalf("rule-sets = %+v", list)
	}
	for _, it := range list.Items {
		if !it.Status.Loaded || it.Status.RuleCount == 0 {
			t.Fatalf("status = %+v", it.Status)
		}
	}
	if v := ctl.PolicyView(); v.CompiledRuleCount < 300 {
		t.Fatalf("compiled rules = %d", v.CompiledRuleCount)
	}
	// A broken subscription is refused and changes nothing.
	gone := ruleset.Subscription{ID: "gone", Type: ruleset.SourceLocal, Path: filepath.Join(t.TempDir(), "x.yaml"), Enabled: true}
	ver := ctl.Current().Version
	if _, err := ctl.UpsertRuleSet(ctx, ctl.Current().Version, gone); err == nil {
		t.Fatal("a missing rule-set was subscribed")
	}
	if ctl.Current().Version != ver || len(ctl.RuleSets().Current()) != 1+len(subs) {
		t.Fatal("a refused subscription changed the policy")
	}
}

func TestTelemetryPolicyCapabilities(t *testing.T) {
	ctx := context.Background()

	// MITM accepts mask, drop and block.
	mitmCtl := open(t, mitm)
	for _, mode := range []string{policystore.TelemetryDrop, policystore.TelemetryBlock, policystore.TelemetryMask} {
		sec := mitmCtl.Current().Security
		sec.Telemetry = mode
		v, err := mitmCtl.SetSecurity(ctx, mitmCtl.Current().Version, sec)
		if err != nil || v.Policy.Security.Telemetry != mode {
			t.Fatalf("MITM SetSecurity(%s): view=%+v err=%v", mode, v.Policy.Security, err)
		}
	}
	// Empty telemetry in explicit SetSecurity is rejected.
	secEmpty := mitmCtl.Current().Security
	secEmpty.Telemetry = ""
	if _, err := mitmCtl.SetSecurity(ctx, mitmCtl.Current().Version, secEmpty); !errors.Is(err, console.ErrInvalid) {
		t.Fatalf("MITM SetSecurity(empty) = %v, want ErrInvalid", err)
	}

	// CPA accepts mask and rejects drop/block with console.ErrInvalid.
	cpaCtl := open(t, cpa)
	for _, denied := range []string{policystore.TelemetryDrop, policystore.TelemetryBlock} {
		sec := cpaCtl.Current().Security
		sec.Telemetry = denied
		if _, err := cpaCtl.SetSecurity(ctx, cpaCtl.Current().Version, sec); !errors.Is(err, console.ErrInvalid) {
			t.Fatalf("CPA SetSecurity(%s) = %v, want ErrInvalid", denied, err)
		}
	}
	secMask := cpaCtl.Current().Security
	secMask.Telemetry = policystore.TelemetryMask
	if _, err := cpaCtl.SetSecurity(ctx, cpaCtl.Current().Version, secMask); err != nil {
		t.Fatalf("CPA SetSecurity(mask) failed: %v", err)
	}
}

func TestRuleSetUpsertDerivesID(t *testing.T) {
	ctx := context.Background()
	first := fixtureSet(t)
	newFixture := strings.NewReplacer("acme", "team", "noise_", "team_noise_").Replace(fixture)
	artifact, err := policyctltest.ArtifactFromYAML("team", "Team", "1.0.0", []byte(newFixture))
	if err != nil {
		t.Fatal(err)
	}
	yaml, err := ruleset.Encode(artifact)
	if err != nil {
		t.Fatal(err)
	}
	requests := make(chan string, 8)
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests <- r.Header.Get("Authorization")
		_, _ = w.Write(yaml)
	}))
	defer server.Close()
	t.Setenv("TEAM_RULESET_TOKEN", "test-token")
	dir := dataDir(t)
	ctl, err := policyctl.Open(ctx, policyctl.Config{
		DataDir: dir, Host: mitm, Bootstrap: policyctl.Bootstrap{RuleSets: []ruleset.Subscription{first}},
		HTTPClient: server.Client(),
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ctl.Close() })
	sub := ruleset.Subscription{Type: ruleset.SourceRemote, URL: server.URL + "/different-name.yaml", TokenEnv: "TEAM_RULESET_TOKEN", Enabled: true}
	list, err := ctl.UpsertRuleSet(ctx, ctl.Current().Version, sub)
	if err != nil {
		t.Fatal(err)
	}
	if len(list.Items) != 2 || list.Items[1].Subscription.ID != "team" || !list.Items[1].Status.Loaded {
		t.Fatalf("rule-sets = %+v", list.Items)
	}
	if len(requests) != 1 || <-requests != "Bearer test-token" {
		t.Fatal("expected a single authenticated fetch")
	}
	other := sub
	other.URL = server.URL + "/other.yaml"
	if _, err := ctl.UpsertRuleSet(ctx, ctl.Current().Version, other); !errors.Is(err, console.ErrInvalid) {
		t.Fatalf("duplicate artifact ID: %v", err)
	}
	if current := ctl.RuleSetList(); current.Version != list.Version || current.Items[1].Subscription.URL != sub.URL {
		t.Fatalf("a duplicate ID changed the subscription: %+v", current)
	}

	path := filepath.Join(t.TempDir(), "Plain Rules.yml")
	localYAML := []byte(strings.ReplaceAll(newFixture, "team", "local"))
	if err := os.WriteFile(path, localYAML, 0o600); err != nil {
		t.Fatal(err)
	}
	local := ruleset.Subscription{Type: ruleset.SourceLocal, Path: path, Enabled: true}
	list, err = ctl.UpsertRuleSet(ctx, ctl.Current().Version, local)
	if err != nil {
		t.Fatal(err)
	}
	if len(list.Items) != 3 || !strings.HasPrefix(list.Items[2].Subscription.ID, "plain-rules-") || !list.Items[2].Status.Loaded {
		t.Fatalf("rule-sets = %+v", list.Items)
	}
	retry, err := ctl.UpsertRuleSet(ctx, ctl.Current().Version, local)
	if err != nil || retry.Version != list.Version {
		t.Fatalf("retry = %+v, %v", retry, err)
	}

	folder := t.TempDir()
	if err := os.WriteFile(filepath.Join(folder, "ruleset.yaml"), []byte("id: folder-rules\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	folderYAML := []byte(strings.ReplaceAll(newFixture, "team", "folder"))
	if err := os.WriteFile(filepath.Join(folder, "rules.yaml"), folderYAML, 0o600); err != nil {
		t.Fatal(err)
	}
	list, err = ctl.UpsertRuleSet(ctx, ctl.Current().Version, ruleset.Subscription{Type: ruleset.SourceLocal, Path: folder, Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	item := list.Items[3]
	if item.Subscription.ID != "folder-rules" || item.Status.Name != "folder-rules" {
		t.Fatalf("rule-set without an explicit name = %+v", item)
	}
	loaded, err := ctl.RuleSets().Load(ctx, ctl.Current().Policy.RuleSets)
	if err != nil {
		t.Fatal(err)
	}
	if loaded[3].Digest != item.Status.CurrentDigest {
		t.Fatal("reloading the same folder changed its digest")
	}
}

type keyProvider struct{}

func (keyProvider) Current(context.Context, engine.Scope) (engine.KeyMaterial, error) {
	return engine.KeyMaterial{ID: "k", Bytes: make([]byte, 32)}, nil
}

func beginReq(endpoint string) engine.BeginRequest {
	return engine.BeginRequest{Scope: engine.Scope{Tenant: "t", Client: "c"}, Format: engine.OpenAIChat, Operation: engine.Generate, EndpointID: endpoint}
}
