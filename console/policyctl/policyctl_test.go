package policyctl_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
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

type clock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *clock) Now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.now }
func (c *clock) add(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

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

func open(t *testing.T, host policyctl.HostCapabilities, subs ...ruleset.Subscription) (*policyctl.Controller, *clock) {
	t.Helper()
	c := &clock{now: time.Date(2026, 12, 2, 10, 0, 0, 0, time.UTC)}
	if len(subs) == 0 {
		subs = []ruleset.Subscription{fixtureSet(t)}
	}
	ctl, err := policyctl.Open(context.Background(), policyctl.Config{DataDir: dataDir(t), Host: host, Bootstrap: policyctl.Bootstrap{RuleSets: subs}, Now: c.Now})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ctl.Close() })
	return ctl, c
}

var mitm = policyctl.HostCapabilities{HostKind: policyctl.HostMITMProxy, SupportsOnUnsupported: true, SupportsFileOperations: true, SupportsTelemetryPolicy: true, SupportsHostRoutes: true}
var cpa = policyctl.HostCapabilities{HostKind: policyctl.HostCLIProxy, SupportsProviderRoutes: true, SupportsModelRoutes: true, SupportsCallerRoutes: true}

func ch(ctl *policyctl.Controller) policyctl.Change {
	return policyctl.Change{Actor: "L:test", Reason: "test", ExpectedRevision: ctl.Current().Revision}
}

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
	ctl, _ := open(t, mitm)
	b := ctl.Current()
	if b.Revision != 1 || b.Mode != "mask" || len(b.Policy.RuleSets) != 1 {
		t.Fatalf("bundle = rev %d mode %s sets %d", b.Revision, b.Mode, len(b.Policy.RuleSets))
	}
	cat := ctl.Catalog(map[string]int64{"acme_token": 3})
	if len(cat.Rules) != 2 || len(cat.Groups) != 2 {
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
	if v.CompiledRuleCount != 2 || v.ActiveRuleCount != 1 || v.ObserveRuleCount != 1 || v.HostKind != "mitmproxy" {
		t.Fatalf("view = %+v", v)
	}
	rep, err := ctl.HealthAudit(context.Background(), true, false)
	if err != nil || rep.TotalRules != 2 {
		t.Fatalf("audit = %+v, %v", rep, err)
	}
}

func TestGroupAndRuleActions(t *testing.T) {
	ctl, clk := open(t, mitm)
	ctx := context.Background()
	if _, err := ctl.SetGroupAction(ctx, policyctl.Change{Actor: "L:test", ExpectedRevision: 99}, "acme-keys", "observe", 0); !errors.Is(err, console.ErrConflict) {
		t.Fatalf("stale revision: %v", err)
	}
	v, err := ctl.SetGroupAction(ctx, ch(ctl), "acme-keys", "observe", 120)
	if err != nil {
		t.Fatal(err)
	}
	if v.Revision != 2 || v.ActiveRuleCount != 0 || v.ObserveRuleCount != 2 {
		t.Fatalf("after group observe: %+v", v)
	}
	// A rule override wins over its group.
	if _, err := ctl.SetRuleAction(ctx, ch(ctl), []string{"acme_noise"}, "disabled", 0); err != nil {
		t.Fatal(err)
	}
	if r, _ := ctl.Current().CatalogMeta.Rule("acme_noise"); r.EffectiveAction != "disabled" {
		t.Fatalf("rule override: %+v", r)
	}
	// The TTL group override expires and the rule is enforced again.
	clk.add(3 * time.Minute)
	if err := ctl.ExpireDue(ctx); err != nil {
		t.Fatal(err)
	}
	if r, _ := ctl.Current().CatalogMeta.Rule("acme_token"); r.EffectiveAction != "enforce" {
		t.Fatalf("after expiry: %+v", r)
	}
	if ctl.Current().Record.Actor != policystore.ActorTTL {
		t.Fatalf("expiry actor = %q", ctl.Current().Record.Actor)
	}
	// Clearing an override.
	if _, err := ctl.SetRuleAction(ctx, ch(ctl), []string{"acme_noise"}, "", 0); err != nil {
		t.Fatal(err)
	}
	if r, _ := ctl.Current().CatalogMeta.Rule("acme_noise"); r.EffectiveAction != "observe" {
		t.Fatalf("cleared override: %+v", r)
	}
	// A rule-set level action through the profile-style key.
	if _, err := ctl.SetGroupAction(ctx, ch(ctl), "acme", "disabled", 0); err != nil {
		t.Fatal(err)
	}
	if v := ctl.PolicyView(); v.DisabledRuleCount != 2 {
		t.Fatalf("rule-set action: %+v", v)
	}
}

func TestOverrideTTLAndPublisher(t *testing.T) {
	ctl, clk := open(t, mitm)
	ctx := context.Background()
	var published []*policyctl.CompiledBundle
	ctl.SetPublisher(func(_ context.Context, b *policyctl.CompiledBundle) error {
		published = append(published, b)
		return nil
	})
	v, err := ctl.SetRuleAction(ctx, ch(ctl), []string{"email"}, policystore.ActionObserve, 600)
	if err != nil {
		t.Fatal(err)
	}
	if ov := v.Policy.RuleOverrides["email"]; ov.Action != policystore.ActionObserve || ov.ExpiresAt == nil {
		t.Fatalf("override = %+v", ov)
	}
	clk.add(11 * time.Minute)
	if err := ctl.ExpireDue(ctx); err != nil {
		t.Fatal(err)
	}
	if b := ctl.Current(); b.Policy.RuleOverrides != nil || len(published) != 2 {
		t.Fatalf("after expiry: %+v, %d publications", b.Policy.RuleOverrides, len(published))
	}
	// Activating a profile with mode observe switches the compiled default mode,
	// and deactivating it returns to mask.
	if _, err := ctl.ActivateProfile(ctx, ch(ctl), policystore.ProfileAuditOnly); err != nil {
		t.Fatal(err)
	}
	if b := ctl.Current(); b.Mode != policystore.ModeObserve || b.DefaultPolicy.Mode() != engine.ObserveMode {
		t.Fatalf("after audit-only profile: mode=%s engine=%s", b.Mode, b.DefaultPolicy.Mode())
	}
	if _, err := ctl.ActivateProfile(ctx, ch(ctl), ""); err != nil {
		t.Fatal(err)
	}
	if b := ctl.Current(); b.Mode != policystore.ModeMask || b.DefaultPolicy.Mode() != engine.MaskMode {
		t.Fatalf("after clearing profile: mode=%s engine=%s", b.Mode, b.DefaultPolicy.Mode())
	}
	// A failing publisher keeps the bundle and reverts the store.
	ctl.SetPublisher(func(context.Context, *policyctl.CompiledBundle) error { return errors.New("host refused") })
	before := ctl.Current()
	if _, err := ctl.ActivateProfile(ctx, ch(ctl), policystore.ProfileAuditOnly); err == nil {
		t.Fatal("a refused publication succeeded")
	}
	if ctl.Current() != before {
		t.Fatal("the bundle changed after a refused publication")
	}
	head, _ := ctl.Store().Current(ctx)
	if head.Policy.ActiveProfileID != "" || ctl.LastError() == "" {
		t.Fatalf("store head after refused publication: %q, last error %q", head.Policy.ActiveProfileID, ctl.LastError())
	}
}

func TestProfilesRoutesAndEngines(t *testing.T) {
	ctl, _ := open(t, mitm)
	ctx := context.Background()
	if _, err := ctl.SaveProfile(ctx, ch(ctl), policystore.Profile{ID: "quiet", Name: "Quiet", Mode: "observe", GroupActions: map[string]string{"*": "observe"}}); err != nil {
		t.Fatal(err)
	}
	if _, err := ctl.SaveProfile(ctx, ch(ctl), policystore.Profile{ID: policystore.ProfileStrict, Name: "x"}); err == nil {
		t.Fatal("a built-in profile was changed")
	}
	routes := []policystore.RoutePolicy{
		{ID: "chat-observe", Name: "Chat", Enabled: true, Priority: 10, Match: policystore.RouteMatch{Endpoints: []string{"openai-chat"}}, Mode: "observe"},
		{ID: "corp", Name: "Corp host", Enabled: true, Priority: 5, Match: policystore.RouteMatch{Hosts: []string{"*.corp.example"}}, ProfileID: "quiet"},
	}
	if _, err := ctl.SetRoutes(ctx, ch(ctl), routes); err != nil {
		t.Fatal(err)
	}
	b := ctl.Current()
	if p, id := b.Select(engine.RouteContext{EndpointID: "openai-chat"}); id != "chat-observe" || p.Mode() != engine.ObserveMode {
		t.Fatalf("select chat = %q %s", id, p.Mode())
	}
	if p, id := b.Select(engine.RouteContext{Host: "api.corp.example"}); id != "corp" || p.Mode() != engine.ObserveMode {
		t.Fatalf("select corp = %q %s", id, p.Mode())
	}
	if p, id := b.Select(engine.RouteContext{EndpointID: "anthropic-messages"}); id != "" || p.Mode() != engine.MaskMode {
		t.Fatalf("select default = %q %s", id, p.Mode())
	}
	if _, err := ctl.DeleteProfile(ctx, ch(ctl), "quiet"); !errors.Is(err, console.ErrConflict) {
		t.Fatalf("deleting a used profile: %v", err)
	}

	keys := keyProvider{}
	engs, err := policyctl.NewEngines(b, engine.Options{}, engine.Dependencies{Keys: keys})
	if err != nil {
		t.Fatal(err)
	}
	defer engs.Close(ctx)
	ctl.SetPublisher(engs.Publish)
	adm, f := engs.Begin(ctx, engine.RouteContext{EndpointID: "openai-chat"}, beginReq("openai-chat"))
	if f != nil || adm.RouteID != "chat-observe" || adm.Policy.Mode() != engine.ObserveMode {
		t.Fatalf("begin chat: %+v %v", adm, f)
	}
	adm.Exchange.Finish(ctx, engine.Delivery{Outcome: engine.DeliveryRejected})
	// Removing the routes publishes a bundle without them.
	if _, err := ctl.SetRoutes(ctx, ch(ctl), nil); err != nil {
		t.Fatal(err)
	}
	adm, f = engs.Begin(ctx, engine.RouteContext{EndpointID: "openai-chat"}, beginReq("openai-chat"))
	if f != nil || adm.RouteID != "" || adm.Policy.Mode() != engine.MaskMode {
		t.Fatalf("begin after routes removed: %+v %v", adm, f)
	}
	adm.Exchange.Finish(ctx, engine.Delivery{Outcome: engine.DeliveryRejected})
	if engs.Bundle() != ctl.Current() {
		t.Fatal("engines did not receive the published bundle")
	}
}

func TestHostCapabilitiesRefuseUnenforceableSettings(t *testing.T) {
	ctl, _ := open(t, cpa)
	ctx := context.Background()
	if _, err := ctl.SetRoutes(ctx, ch(ctl), []policystore.RoutePolicy{{ID: "h", Name: "h", Enabled: true, Match: policystore.RouteMatch{Hosts: []string{"x"}}}}); !errors.Is(err, console.ErrInvalid) {
		t.Fatalf("host route on cliproxy: %v", err)
	}
	sec := policystore.DefaultSecurity()
	sec.OnUnsupported = policystore.Pass
	if _, err := ctl.SetSecurity(ctx, ch(ctl), sec); !errors.Is(err, console.ErrInvalid) {
		t.Fatalf("on_unsupported pass on cliproxy: %v", err)
	}
	if _, err := ctl.SetRoutes(ctx, ch(ctl), []policystore.RoutePolicy{{ID: "m", Name: "m", Enabled: true, Match: policystore.RouteMatch{Models: []string{"gpt-*"}}, Mode: "redact"}}); err != nil {
		t.Fatal(err)
	}
	if p, id := ctl.Current().Select(engine.RouteContext{Model: "gpt-5"}); id != "m" || p.Mode() != engine.RedactMode {
		t.Fatalf("model route: %q", id)
	}
}

func token() policystore.CustomRule {
	return policystore.CustomRule{ID: "zeta_token", Group: "custom", Title: "Zeta token", Category: "SECRETS", Action: "enforce",
		Recipe: policystore.RuleRecipe{Kind: policystore.KindTokenPrefix, TokenPrefix: &policystore.TokenPrefixRecipe{Prefixes: []string{"zeta_"}, Charset: policystore.CharsetAlnum, MinLen: 12},
			Examples: &policystore.RecipeExamples{Match: []string{"key zeta_ABCDEFGH12345678"}, Skip: []string{"zeta_short"}}}}
}

func TestCustomRulePreviewSaveAndBacktestValidation(t *testing.T) {
	ctl, _ := open(t, mitm)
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
	if _, err := ctl.SaveCustomRule(ctx, ch(ctl), bad); !errors.Is(err, console.ErrInvalid) {
		t.Fatalf("saving a failing rule: %v", err)
	}
	broken := token()
	broken.Recipe.TokenPrefix.Charset = "emoji"
	if res, err := ctl.PreviewCustomRule(ctx, broken, "x", "", "", ""); err != nil || res.Valid || len(res.Errors) == 0 {
		t.Fatalf("broken recipe: %+v %v", res, err)
	}
	if _, err := ctl.SaveCustomRule(ctx, ch(ctl), r); err != nil {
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
	if _, err := ctl.DeleteCustomRule(ctx, ch(ctl), "zeta_token"); err != nil {
		t.Fatal(err)
	}
	if _, err := ctl.DeleteCustomRule(ctx, ch(ctl), "zeta_token"); !errors.Is(err, console.ErrNotFound) {
		t.Fatalf("deleting twice: %v", err)
	}
	meta, err := ctl.BuilderMeta(ctx)
	if err != nil || len(meta.RecipeKinds) != 6 || len(meta.EntityTypes) == 0 || len(meta.Groups) != 2 {
		t.Fatalf("builder meta = %+v %v", meta, err)
	}
}

func TestExceptionsRevisionsRollbackImportExport(t *testing.T) {
	ctl, _ := open(t, mitm)
	ctx := context.Background()
	exception := policystore.PolicyException{
		Value: "acme_ABCDEFGH12345678", Note: "test key", Enabled: true,
		Types: []string{"secret"}, Rules: []string{"acme_token"},
		Endpoints: []string{"openai-chat"}, Paths: []string{"/messages/*/content"},
	}
	if _, err := ctl.SaveException(ctx, ch(ctl), exception); err != nil {
		t.Fatal(err)
	}
	list := ctl.Exceptions()
	if len(list.Items) != 1 || list.Items[0].Exception.ID != "exc-1" || !list.Items[0].Editable {
		t.Fatalf("exceptions = %+v", list)
	}
	exp, err := ctl.Export(ctx)
	if err != nil || exp.Revision != 2 {
		t.Fatalf("export = %+v %v", exp, err)
	}
	if _, err := ctl.DeleteException(ctx, ch(ctl), "exc-1"); err != nil {
		t.Fatal(err)
	}
	page, err := ctl.Revisions(ctx, 10, 0)
	if err != nil || page.Total != 3 || page.CurrentRevision != 3 {
		t.Fatalf("revisions = %+v %v", page, err)
	}
	diff, err := ctl.RevisionDiff(ctx, 2, 3)
	if err != nil || diff.Exceptions == nil {
		t.Fatalf("diff = %+v %v", diff, err)
	}
	if v, err := ctl.Rollback(ctx, ch(ctl), 2); err != nil || len(v.Policy.Exceptions) != 1 || v.Revision != 4 {
		t.Fatalf("rollback = %+v %v", v, err)
	}
	if _, err := ctl.DeleteException(ctx, ch(ctl), "exc-1"); err != nil {
		t.Fatal(err)
	}
	if v, err := ctl.Import(ctx, ch(ctl), exp.Data); err != nil || len(v.Policy.Exceptions) != 1 {
		t.Fatalf("import = %+v %v", v, err)
	}
	// The last rule-set cannot be removed: the policy would be empty.
	if _, err := ctl.DeleteRuleSet(ctx, ch(ctl), "acme"); !errors.Is(err, console.ErrInvalid) {
		t.Fatalf("deleting the last rule-set: %v", err)
	}
}

func TestRuleSetUpsertAndBuiltinFixture(t *testing.T) {
	ctl, _ := open(t, mitm)
	ctx := context.Background()
	subs := policyctltest.Builtin(t)
	for _, s := range subs {
		if _, err := ctl.UpsertRuleSet(ctx, ch(ctl), s); err != nil {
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
	rev := ctl.Current().Revision
	if _, err := ctl.UpsertRuleSet(ctx, ch(ctl), gone); err == nil {
		t.Fatal("a missing rule-set was subscribed")
	}
	if ctl.Current().Revision != rev || len(ctl.RuleSets().Current()) != 1+len(subs) {
		t.Fatal("a refused subscription changed the policy")
	}
}

func TestTelemetryPolicyCapabilities(t *testing.T) {
	ctx := context.Background()

	// MITM accepts mask, drop and block.
	mitmCtl, _ := open(t, mitm)
	for _, mode := range []string{policystore.TelemetryDrop, policystore.TelemetryBlock, policystore.TelemetryMask} {
		sec := mitmCtl.Current().Security
		sec.Telemetry = mode
		v, err := mitmCtl.SetSecurity(ctx, ch(mitmCtl), sec)
		if err != nil || v.Policy.Security.Telemetry != mode {
			t.Fatalf("MITM SetSecurity(%s): view=%+v err=%v", mode, v.Policy.Security, err)
		}
	}
	// Empty telemetry in explicit SetSecurity is rejected.
	secEmpty := mitmCtl.Current().Security
	secEmpty.Telemetry = ""
	if _, err := mitmCtl.SetSecurity(ctx, ch(mitmCtl), secEmpty); !errors.Is(err, console.ErrInvalid) {
		t.Fatalf("MITM SetSecurity(empty) = %v, want ErrInvalid", err)
	}

	// CPA accepts mask and rejects drop/block with console.ErrInvalid.
	cpaCtl, _ := open(t, cpa)
	for _, denied := range []string{policystore.TelemetryDrop, policystore.TelemetryBlock} {
		sec := cpaCtl.Current().Security
		sec.Telemetry = denied
		if _, err := cpaCtl.SetSecurity(ctx, ch(cpaCtl), sec); !errors.Is(err, console.ErrInvalid) {
			t.Fatalf("CPA SetSecurity(%s) = %v, want ErrInvalid", denied, err)
		}
	}
	secMask := cpaCtl.Current().Security
	secMask.Telemetry = policystore.TelemetryMask
	if _, err := cpaCtl.SetSecurity(ctx, ch(cpaCtl), secMask); err != nil {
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
	list, err := ctl.UpsertRuleSet(ctx, ch(ctl), sub)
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
	if _, err := ctl.UpsertRuleSet(ctx, ch(ctl), other); !errors.Is(err, console.ErrInvalid) {
		t.Fatalf("duplicate artifact ID: %v", err)
	}
	if current := ctl.RuleSetList(); current.Revision != list.Revision || current.Items[1].Subscription.URL != sub.URL {
		t.Fatalf("a duplicate ID changed the subscription: %+v", current)
	}

	path := filepath.Join(t.TempDir(), "Plain Rules.yml")
	localYAML := []byte(strings.ReplaceAll(newFixture, "team", "local"))
	if err := os.WriteFile(path, localYAML, 0o600); err != nil {
		t.Fatal(err)
	}
	local := ruleset.Subscription{Type: ruleset.SourceLocal, Path: path, Enabled: true}
	list, err = ctl.UpsertRuleSet(ctx, ch(ctl), local)
	if err != nil {
		t.Fatal(err)
	}
	if len(list.Items) != 3 || !strings.HasPrefix(list.Items[2].Subscription.ID, "plain-rules-") || !list.Items[2].Status.Loaded {
		t.Fatalf("rule-sets = %+v", list.Items)
	}
	retry, err := ctl.UpsertRuleSet(ctx, ch(ctl), local)
	if err != nil || retry.Revision != list.Revision {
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
	list, err = ctl.UpsertRuleSet(ctx, ch(ctl), ruleset.Subscription{Type: ruleset.SourceLocal, Path: folder, Enabled: true})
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
