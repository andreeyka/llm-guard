package engine_test

import (
	"slices"
	"testing"
	"testing/fstest"

	"github.com/andreeyka/llm-guard/engine"
)

const auditFixture = `version: 3
rules:
  - id: vendor_key
    title: Vendor key
    group: test-keys
    category: SECRETS
    action: enforce
    pattern: 'KEY-[A-Z0-9]{8}'
    layout: {value: $match, parts: [{hide: {capture: $value, type: secret}}]}
    examples: {match: [KEY-ABCD1234]}
  - id: dupe_key
    title: Same pattern, lower tier
    group: test-keys
    category: SECRETS
    action: enforce
    tier: generic
    pattern: 'KEY-[A-Z0-9]{8}'
    layout: {value: $match, parts: [{hide: {capture: $value, type: secret}}]}
  - id: loser
    title: Loses its own example
    group: test-keys
    category: SECRETS
    action: enforce
    tier: generic
    pattern: 'KEY-ZZZZ[0-9]{4}'
    layout: {value: $match, parts: [{hide: {capture: $value, type: secret}}]}
    examples: {match: [KEY-ZZZZ9999]}
  - id: order_id
    category: PII
    action: enforce
    pattern: 'ID-[0-9]{4}-X'
    layout: {value: $match, parts: [{hide: {capture: $value, type: asset_id}}]}
  - id: order_secret
    category: SECRETS
    action: observe
    pattern: '[0-9]{4}-X-[a-z]+'
    layout: {value: $match, parts: [{hide: {capture: $value, type: secret}}]}
  - id: sleeper
    category: PII
    action: disabled
    pattern: 'KEY-[A-Z]+'
    layout: {value: $match, parts: [{hide: {capture: $value, type: asset_id}}]}
`

func auditPolicy(t *testing.T) *engine.Policy {
	t.Helper()
	return compile(t, engine.PolicySpec{Budget: engine.DefaultBudget(), Builtins: fstest.MapFS{"fixture.yaml": {Data: []byte(auditFixture)}}})
}

func TestAuditCatalog(t *testing.T) {
	report, err := engine.AuditCatalog(t.Context(), auditPolicy(t), engine.AuditOptions{ExtraProbes: []string{"ref ID-1234-X-abc", "key KEY-QWERTY12"}, RunCostBench: true})
	if err != nil {
		t.Fatal(err)
	}
	if report.TotalRules != 6 || report.EnforceRules != 4 || report.ObserveRules != 1 || report.DisabledRules != 1 || report.Audited != 5 {
		t.Fatalf("counts: %+v", report)
	}
	dead := map[string]engine.AuditDeadRule{}
	for _, d := range report.DeadRules {
		dead[d.RuleID] = d
	}
	if d, ok := dead["dupe_key"]; !ok || !slices.Equal(d.ShadowedBy, []string{"vendor_key"}) {
		t.Errorf("dupe_key is not dead: %+v", report.DeadRules)
	}
	if _, ok := dead["loser"]; !ok {
		t.Errorf("loser is not dead: %+v", report.DeadRules)
	}
	if _, ok := dead["vendor_key"]; ok {
		t.Errorf("vendor_key reported dead")
	}
	if len(report.ExampleFailures) != 1 || report.ExampleFailures[0].RuleID != "loser" || !report.ExampleFailures[0].WantMatch ||
		!slices.Equal(report.ExampleFailures[0].GotRules, []string{"vendor_key"}) {
		t.Errorf("example failures: %+v", report.ExampleFailures)
	}
	kinds := map[string][]string{}
	for _, c := range report.Conflicts {
		kinds[c.Kind] = c.Rules
	}
	if !slices.Equal(kinds[engine.ConflictDuplicatePattern], []string{"dupe_key", "vendor_key"}) ||
		!slices.Equal(kinds[engine.ConflictPartialOverlap], []string{"order_id", "order_secret"}) ||
		!slices.Equal(kinds[engine.ConflictCategoryMismatch], []string{"order_id", "order_secret"}) {
		t.Errorf("conflicts: %+v", report.Conflicts)
	}
	// The observe rule runs in its own pass: it keeps its value and the
	// enforced rule it overlaps is reported as covering it.
	var covered bool
	for _, s := range report.Shadowed {
		if s.RuleID == "dupe_key" && (s.ShadowedBy != "vendor_key" || !s.SameType || !s.SameCategory) {
			t.Errorf("shadowed: %+v", s)
		}
		if s.RuleID == "order_id" {
			t.Errorf("an observe rule shadowed an enforced one: %+v", s)
		}
		covered = covered || s.Observe && s.RuleID == "order_secret" && s.ShadowedBy == "order_id" && !s.SameCategory
	}
	if !covered {
		t.Errorf("the observe rule is not covered: %+v", report.Shadowed)
	}
	missing := map[string][]string{}
	for _, m := range report.MissingMetadata {
		missing[m.RuleID] = m.Missing
	}
	if _, ok := missing["vendor_key"]; ok || !slices.Equal(missing["dupe_key"], []string{"examples"}) || !slices.Equal(missing["order_id"], []string{"examples", "group", "title"}) {
		t.Errorf("missing metadata: %+v", report.MissingMetadata)
	}
	if len(report.Costs) != 5 || !report.HasCritical() {
		t.Errorf("costs %d, summary %+v", len(report.Costs), report.Summary)
	}

	// Disabled rules join the audit on request.
	report, err = engine.AuditCatalog(t.Context(), auditPolicy(t), engine.AuditOptions{IncludeDisabled: true})
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, c := range report.Conflicts {
		found = found || slices.Contains(c.Rules, "sleeper")
	}
	if report.Audited != 6 || !found {
		t.Errorf("disabled rule not audited: %d %+v", report.Audited, report.Conflicts)
	}
}

func TestAuditCatalogBuiltins(t *testing.T) {
	pol := compile(t, engine.PolicySpec{Budget: engine.DefaultBudget()})
	report, err := engine.AuditCatalog(t.Context(), pol, engine.AuditOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if report.TotalRules == 0 || report.Audited != report.EnforceRules+report.ObserveRules || report.Probes == 0 {
		t.Fatalf("report: %+v", report.Summary)
	}
	// The built-in examples hold in the full catalog, and no two active
	// rules detect the same values.
	if len(report.ExampleFailures) != 0 {
		t.Errorf("example failures: %+v", report.ExampleFailures)
	}
	for _, c := range report.Conflicts {
		if c.Kind == engine.ConflictDuplicatePattern && c.Critical {
			t.Errorf("duplicate: %+v", c)
		}
	}
	all, err := engine.AuditCatalog(t.Context(), pol, engine.AuditOptions{IncludeDisabled: true})
	if err != nil || all.Audited != all.TotalRules {
		t.Fatalf("with disabled rules: %d of %d, %v", all.Audited, all.TotalRules, err)
	}
	if _, err := engine.AuditCatalog(t.Context(), nil, engine.AuditOptions{}); err == nil {
		t.Error("audited a nil policy")
	}
}
