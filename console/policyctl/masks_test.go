package policyctl_test

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/andreeyka/llm-guard/console"
	"github.com/andreeyka/llm-guard/console/policyctl"
	"github.com/andreeyka/llm-guard/console/policyctl/policyctltest"
	"github.com/andreeyka/llm-guard/console/policystore"
	"github.com/andreeyka/llm-guard/console/ruleset"
)

// people has a group whose rules differ in what they can mask with: two
// have an alias source, one does not.
const people = `version: 4
rules:
  - id: person_email
    group: people
    category: PII
    action: enforce
    mask: {types: {email_local_part: {generator: username}, domain_name: {generator: domain}}}
    pattern: (?P<local>[a-z]{3,20})@(?P<domain>[a-z]{3,20}\.test)
    boundary: word
    layout:
      value: $match
      parts:
        - hide: {capture: local, type: email_local_part}
        - literal: '@'
        - hide: {capture: domain, type: domain_name}
  - id: person_login
    group: people
    category: PII
    action: enforce
    mask: {generator: username}
    pattern: 'login=(?P<v>[a-z]{4,20})'
    layout: {value: v, parts: [{hide: {capture: $value, type: username}}]}
  - id: person_badge
    group: people
    category: PII
    action: observe
    pattern: 'BADGE-[0-9]{6}'
    layout: {value: $match, parts: [{hide: {capture: $value, type: national_id}}]}
`

func peopleSet(t *testing.T) ruleset.Subscription {
	t.Helper()
	a, err := policyctltest.ArtifactFromYAML("people", "People", "1.0.0", []byte(people))
	if err != nil {
		t.Fatal(err)
	}
	a.Groups = []ruleset.GroupMeta{{ID: "people", Title: "People", Category: ruleset.CategoryPII}}
	subs, err := policyctltest.WriteRuleSets(t.TempDir(), a)
	if err != nil {
		t.Fatal(err)
	}
	return subs[0]
}

func rule(t *testing.T, cat console.RulesCatalog, id string) console.CatalogRule {
	t.Helper()
	i := slices.IndexFunc(cat.Rules, func(r console.CatalogRule) bool { return r.ID == id })
	if i < 0 {
		t.Fatalf("no rule %s", id)
	}
	return cat.Rules[i]
}

func TestGroupAndRuleMaskModes(t *testing.T) {
	ctl := open(t, mitm, peopleSet(t))
	ctx := context.Background()
	cat := ctl.Catalog(nil)
	g := cat.Groups[0]
	if g.MaskMode != "" || g.MaskCounts != (console.MaskCounts{Token: 3, AliasCapable: 2}) || g.Counts.Enforce != 2 || g.Counts.Observe != 1 {
		t.Fatalf("group = %+v", g)
	}
	if r := rule(t, cat, "person_badge"); r.MaskMode != "token" || r.AliasCapable || !slices.Equal(r.MaskModes, []string{"token", "redact"}) {
		t.Fatalf("badge = %+v", r)
	}

	// A group switch to alias reaches the rules with an alias source only.
	if _, err := ctl.SetGroupMask(ctx, ctl.Current().Version, "people", "alias"); err != nil {
		t.Fatal(err)
	}
	cat = ctl.Catalog(nil)
	if g := cat.Groups[0]; g.MaskMode != "alias" || g.MaskOverride != "alias" || g.MaskCounts.Alias != 2 || g.MaskCounts.Token != 1 {
		t.Fatalf("group after alias = %+v", g)
	}
	if r := rule(t, cat, "person_badge"); r.MaskMode != "token" {
		t.Fatalf("badge took alias: %+v", r)
	}
	src := ctl.Current().RuleSources()
	if !strings.Contains(src["person_login"], "mode: alias") || strings.Contains(src["person_badge"], "mask") {
		t.Fatalf("sources:\n%s\n%s", src["person_login"], src["person_badge"])
	}

	// A rule override wins over its group and resets on demand.
	if _, err := ctl.SetRuleMask(ctx, ctl.Current().Version, []string{"person_login"}, "redact"); err != nil {
		t.Fatal(err)
	}
	if r := rule(t, ctl.Catalog(nil), "person_login"); r.MaskMode != "redact" || r.MaskOverride != "redact" || r.DefaultMaskMode != "token" {
		t.Fatalf("login = %+v", r)
	}
	if _, err := ctl.SetRuleMask(ctx, ctl.Current().Version, []string{"person_badge"}, "alias"); !errors.Is(err, console.ErrInvalid) {
		t.Fatalf("alias without a source: %v", err)
	}
	if _, err := ctl.SetRuleMask(ctx, ctl.Current().Version, []string{"nope"}, "redact"); !errors.Is(err, console.ErrNotFound) {
		t.Fatalf("unknown rule: %v", err)
	}
	if _, err := ctl.SetRuleMask(ctx, ctl.Current().Version, []string{"person_login"}, ""); err != nil {
		t.Fatal(err)
	}
	if r := rule(t, ctl.Catalog(nil), "person_login"); r.MaskMode != "alias" || r.MaskOverride != "" {
		t.Fatalf("login after reset = %+v", r)
	}

	// Clearing the group mask restores token default.
	if _, err := ctl.SetGroupMask(ctx, ctl.Current().Version, "people", ""); err != nil {
		t.Fatal(err)
	}
	if g := ctl.Catalog(nil).Groups[0]; g.MaskMode != "" || g.MaskOverride != "" || g.MaskCounts.Alias != 0 {
		t.Fatalf("group after reset = %+v", g)
	}
	if _, err := ctl.SetGroupMask(ctx, ctl.Current().Version, "people", "classic"); !errors.Is(err, console.ErrInvalid) {
		t.Fatalf("invalid mode: %v", err)
	}
}

func TestRulesetAndWildcardGroupMasks(t *testing.T) {
	ctl, err := policyctl.Open(context.Background(), policyctl.Config{
		DataDir: dataDir(t),
		Host:    mitm,
		Bootstrap: policyctl.Bootstrap{
			RuleSets:   []ruleset.Subscription{peopleSet(t)},
			GroupMasks: map[string]string{"*": "alias"},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer ctl.Close()
	cat := ctl.Catalog(nil)
	if g := cat.Groups[0]; g.MaskMode != "alias" || g.MaskOverride != "" || g.MaskCounts.Alias != 2 {
		t.Fatalf("wildcard group masks = %+v", g)
	}
	// Explicit ruleset mask overrides wildcard "*".
	if _, err := ctl.SetGroupMask(context.Background(), ctl.Current().Version, "people", "redact"); err != nil {
		t.Fatal(err)
	}
	if g := ctl.Catalog(nil).Groups[0]; g.MaskMode != "redact" || g.MaskOverride != "redact" || g.MaskCounts.Redact != 3 {
		t.Fatalf("explicit group masks = %+v", g)
	}
}

func TestRuleDetailAndPlayground(t *testing.T) {
	ctl := open(t, mitm, policyctltest.Builtin(t)...)
	ctx := context.Background()
	d, err := ctl.RuleDetail("city_dictionary", nil)
	if err != nil {
		t.Fatal(err)
	}
	if d.Lexicon != "cities" || len(d.Datasets) != 2 || d.Datasets[0].Name != "cities" || d.Datasets[0].Use != "lexicon" || d.Datasets[0].Entries == 0 ||
		len(d.Datasets[0].Preview) == 0 || d.Datasets[1].Use != "pool" || !d.Rule.AliasCapable || d.YAML == "" {
		t.Fatalf("city_dictionary = %+v", d)
	}
	if d, err := ctl.RuleDetail("email", nil); err != nil || d.Pattern == "" || !slices.Contains(d.Checks, "email_ascii") || !slices.Equal(d.Rule.MaskModes, []string{"token", "alias", "redact"}) {
		t.Fatalf("email = %+v %v", d, err)
	}
	if _, err := ctl.RuleDetail("nope", nil); !errors.Is(err, console.ErrNotFound) {
		t.Fatalf("unknown rule: %v", err)
	}

	const sample = "mail ada@lab.example.com and token: ghp_AbCdEfGhIjKlMnOpQrStUvWxYz0123456789"
	pg, err := ctl.Playground(ctx, console.PlaygroundRequest{Sample: sample, Rules: []string{"email"}})
	if err != nil {
		t.Fatal(err)
	}
	if !pg.RoundTrip || pg.Restored != sample || pg.Masked == sample || strings.Contains(pg.Masked, "ada@lab.example.com") || len(pg.Findings) == 0 {
		t.Fatalf("playground = %+v", pg)
	}
	if len(pg.Rules) != 1 || !pg.Rules[0].Known || len(pg.Rules[0].Findings) == 0 {
		t.Fatalf("inspected = %+v", pg.Rules)
	}
	for _, f := range pg.Findings {
		if f.Observed {
			if f.Mask != "" || f.MaskMode != "" {
				t.Fatalf("observed finding = %+v", f)
			}
			continue
		}
		if f.Mask == "" || f.MaskMode != "token" || !strings.Contains(pg.Masked, f.Mask) {
			t.Fatalf("finding = %+v", f)
		}
	}

	// Switching the rule to alias changes the masked text, not the round trip.
	if _, err := ctl.SetRuleMask(ctx, ctl.Current().Version, []string{"email"}, "alias"); err != nil {
		t.Fatal(err)
	}
	pg, err = ctl.Playground(ctx, console.PlaygroundRequest{Sample: sample})
	if err != nil || !pg.RoundTrip || pg.Restored != sample || strings.Contains(pg.Masked, "[dlp:email") {
		t.Fatalf("alias playground = %+v %v", pg, err)
	}
	i := slices.IndexFunc(pg.Findings, func(f console.PlaygroundFinding) bool { return f.RuleID == "email" })
	if i < 0 || pg.Findings[i].MaskMode != "alias" || strings.HasPrefix(pg.Findings[i].Mask, "[dlp:") {
		t.Fatalf("alias finding = %+v", pg.Findings)
	}

	// Redact replaces without a pair: nothing comes back.
	if _, err := ctl.SetRuleMask(ctx, ctl.Current().Version, []string{"email"}, "redact"); err != nil {
		t.Fatal(err)
	}
	if pg, err = ctl.Playground(ctx, console.PlaygroundRequest{Sample: sample}); err != nil || strings.Contains(pg.Restored, "ada@lab.example.com") {
		t.Fatalf("redact playground = %+v %v", pg, err)
	}
	if _, err := ctl.Playground(ctx, console.PlaygroundRequest{Sample: sample, Rules: []string{"a", "b", "c", "d", "e"}}); !errors.Is(err, console.ErrInvalid) {
		t.Fatalf("too many rules: %v", err)
	}
	if pg, err := ctl.Playground(ctx, console.PlaygroundRequest{Rules: []string{"email", "nope"}}); err != nil || len(pg.Rules) != 2 || pg.Rules[1].Known {
		t.Fatalf("empty sample = %+v %v", pg, err)
	}
}

func TestPlaygroundMaskModes(t *testing.T) {
	ctl := open(t, mitm, peopleSet(t))
	ctx := context.Background()
	if _, err := ctl.SetRuleAction(ctx, ctl.Current().Version, []string{"person_badge"}, policystore.ActionEnforce); err != nil {
		t.Fatal(err)
	}
	if _, err := ctl.SetRuleAction(ctx, ctl.Current().Version, []string{"person_login"}, policystore.ActionObserve); err != nil {
		t.Fatal(err)
	}
	original := ctl.Current()
	const sample = "mail ada@lab.test login=carol BADGE-123456"
	for _, tc := range []struct {
		mode, badgeMode string
		restores        bool
	}{
		{policystore.MaskToken, policystore.MaskToken, true},
		{policystore.MaskAlias, policystore.MaskToken, true},
		{policystore.MaskRedact, policystore.MaskRedact, false},
	} {
		t.Run(tc.mode, func(t *testing.T) {
			pg, err := ctl.Playground(ctx, console.PlaygroundRequest{Sample: sample, MaskMode: tc.mode, Rules: []string{"person_email"}})
			if err != nil || !pg.RoundTrip || (pg.Restored == sample) != tc.restores ||
				strings.Contains(pg.Masked, "ada@lab.test") || strings.Contains(pg.Masked, "BADGE-123456") || !strings.Contains(pg.Masked, "login=carol") {
				t.Fatalf("playground = %+v, err = %v", pg, err)
			}
			if len(pg.Rules) != 1 || len(pg.Rules[0].Findings) != 2 {
				t.Fatalf("isolated rule = %+v", pg.Rules)
			}
			for _, f := range pg.Rules[0].Findings {
				if f.MaskMode != tc.mode || f.Mask == "" {
					t.Fatalf("isolated finding = %+v", f)
				}
			}
			if len(pg.Findings) != 4 {
				t.Fatalf("findings = %+v", pg.Findings)
			}
			for _, f := range pg.Findings {
				switch f.RuleID {
				case "person_email":
					if f.MaskMode != tc.mode || f.Mask == "" || !strings.Contains(pg.Masked, f.Mask) {
						t.Fatalf("email = %+v", f)
					}
				case "person_badge":
					if f.MaskMode != tc.badgeMode || f.Mask == "" || !strings.Contains(pg.Masked, f.Mask) {
						t.Fatalf("badge = %+v", f)
					}
				case "person_login":
					if !f.Observed || f.Mask != "" || f.MaskMode != "" {
						t.Fatalf("login = %+v", f)
					}
				default:
					t.Fatalf("unexpected finding = %+v", f)
				}
			}
		})
	}
	// Empty MaskMode uses the current policy without mutating it.
	pg, err := ctl.Playground(ctx, console.PlaygroundRequest{Sample: sample})
	if err != nil || !pg.RoundTrip || pg.Restored != sample || pg.Version != original.Version || ctl.Current() != original {
		t.Fatalf("default playground = %+v, err = %v", pg, err)
	}
	_, err = ctl.Playground(ctx, console.PlaygroundRequest{MaskMode: "invalid"})
	var serviceErr *console.ServiceError
	if !errors.Is(err, console.ErrInvalid) || !errors.As(err, &serviceErr) || serviceErr.Field != "mask_mode" {
		t.Fatalf("invalid mask_mode: %v", err)
	}
}

func TestBuilderFieldErrors(t *testing.T) {
	ctl := open(t, mitm)
	r := token()
	r.Recipe.TokenPrefix.Prefixes = nil
	res, err := ctl.PreviewCustomRule(context.Background(), r, "", "", "", "")
	if err != nil || res.Valid || len(res.Errors) == 0 || res.Errors[0].Field != "recipe.token_prefix.prefixes" {
		t.Fatalf("prefixes error = %+v %v", res.Errors, err)
	}
	r = token()
	r.ID = "Bad ID"
	if res, _ := ctl.PreviewCustomRule(context.Background(), r, "", "", "", ""); len(res.Errors) == 0 || res.Errors[0].Field != "id" {
		t.Fatalf("id error = %+v", res.Errors)
	}
	_ = policyctl.EmptyBuiltins()
}
