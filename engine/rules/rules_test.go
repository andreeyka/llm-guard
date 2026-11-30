package rules_test

import (
	"errors"
	"testing"

	"github.com/andreeyka/llm-guard/engine"
	"github.com/andreeyka/llm-guard/engine/rules"
)

const layer = `version: 2
rules:
  - id: inventory
    category: PII
    action: enforce
    pattern: 'INV-[0-9]{4,}'
    layout: {value: $match, parts: [{hide: {capture: $value, type: asset_id}}]}
`

// The control Set and the data policy are compiled from the same layers and
// agree on what is valid; the Set describes the rules without running them.
func TestCompileDescribesLayers(t *testing.T) {
	set, err := rules.Compile(rules.Input{Layers: []rules.LayerFile{{Name: "local.yaml", Data: []byte(layer)}},
		Console: &rules.LayerFile{Name: rules.ConsoleFile, Data: []byte("version: 2\nrules:\n  - {id: inventory, override: true, action: observe}\n")}})
	if err != nil {
		t.Fatal(err)
	}
	r, ok := set.Rule("inventory")
	base, baseOK := set.Base("inventory")
	if !ok || !baseOK || r.Action != rules.Observe || base.Action != rules.Enforce || set.Configured["inventory"] != rules.Enforce {
		t.Fatalf("rule %+v base %+v configured %v", r, base, set.Configured)
	}
	if set.Sources["inventory"].File != rules.ConsoleFile || set.Versions["inventory"] == "" || set.Revision == "" {
		t.Fatalf("sources %+v versions %v", set.Sources["inventory"], set.Versions)
	}
	builtins, err := rules.Load()
	if err != nil || len(set.Below.Rules) != len(builtins.Rules)+1 {
		t.Fatalf("below %d, builtins %d: %v", len(set.Below.Rules), len(builtins.Rules), err)
	}
	if _, err := engine.Compile(t.Context(), engine.PolicySpec{Builtins: rules.FS, Budget: engine.DefaultBudget(),
		Layers: []engine.Layer{{Name: "local.yaml", YAML: []byte(layer)}}}); err != nil {
		t.Fatal(err)
	}
}

func TestInvalidRulesAreRefusedWithLocation(t *testing.T) {
	bad := []byte("version: 2\nrules:\n  - id: broken\n    category: PII\n    action: enforce\n    pattern: '(['\n")
	_, err := rules.Compile(rules.Input{Layers: []rules.LayerFile{{Name: "bad.yaml", Data: bad}}})
	var le *rules.LayerError
	if !errors.As(err, &le) || le.File != "bad.yaml" {
		t.Fatalf("got %v", err)
	}
	r, err := rules.DecodeRule([]byte("{id: broken, category: PII, action: enforce, pattern: '([', layout: {value: $match, parts: [{hide: {capture: $value, type: asset_id}}]}}"))
	if err != nil {
		t.Fatal(err)
	}
	if rules.Validate(rules.Catalog{Rules: []rules.Rule{r}}) == nil {
		t.Fatal("an invalid pattern validated")
	}
}
