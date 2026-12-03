package ruleset

import (
	"errors"
	"strings"
	"testing"

	"github.com/andreeyka/llm-guard/engine/internal/builtin"
	"github.com/andreeyka/llm-guard/engine/internal/catalog"
	"github.com/andreeyka/llm-guard/engine/internal/domain"
)

const inventory = "version: 4\nrules:\n  - id: inventory\n    category: PII\n    action: enforce\n    pattern: 'INV-[0-9]+'\n    layout: {value: $match, parts: [{hide: {capture: $value, type: asset_id}}]}\n"

func compile(t *testing.T, in Input) *Set {
	t.Helper()
	in.Builtins = builtin.FS
	s, err := Compile(in)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestRevisionCoversRulesAndBound(t *testing.T) {
	layer := catalog.LayerFile{Name: "local.yaml", Data: []byte(inventory)}
	base := compile(t, Input{})
	same := compile(t, Input{})
	if base.Revision == "" || base.Revision != same.Revision || len(base.Catalog.Rules) == 0 {
		t.Fatal("the same input compiled to another revision")
	}
	withLayer := compile(t, Input{Layers: []catalog.LayerFile{layer}})
	bound := compile(t, Input{Bound: []any{[]string{"route"}}})
	if withLayer.Revision == base.Revision || bound.Revision == base.Revision || bound.Revision == withLayer.Revision {
		t.Fatal("the revision ignores a layer or a bound setting")
	}
	if _, ok := withLayer.Rule("inventory"); !ok || withLayer.Versions["inventory"] == "" || !strings.Contains(withLayer.RuleYAML["inventory"], "INV-") {
		t.Fatal("layer rule missing from the set")
	}
}

func TestConsoleLayerAppliesLast(t *testing.T) {
	layer := catalog.LayerFile{Name: "local.yaml", Data: []byte(inventory)}
	console := catalog.LayerFile{Name: catalog.ConsoleFile, Data: []byte("version: 4\nrules:\n  - id: inventory\n    override: true\n    action: observe\n")}
	s := compile(t, Input{Layers: []catalog.LayerFile{layer}, Console: &console})
	running, ok := s.Rule("inventory")
	base, baseOK := s.Base("inventory")
	if !ok || !baseOK || running.Action != domain.Observe || base.Action != domain.Enforce || s.Configured["inventory"] != domain.Enforce {
		t.Fatalf("running %v, base %v, configured %v", running.Action, base.Action, s.Configured)
	}
}

func TestExamplesGateTheSet(t *testing.T) {
	bad := strings.Replace(inventory, "    layout:", "    examples: {match: [see INV-1], skip: [INV-2]}\n    layout:", 1)
	_, err := Compile(Input{Builtins: builtin.FS, Layers: []catalog.LayerFile{{Name: "local.yaml", Data: []byte(bad)}}})
	var le *catalog.LayerError
	var ce *catalog.ConfigError
	if !errors.As(err, &le) || le.File != "local.yaml" || !errors.As(err, &ce) || ce.Kind != catalog.ConfigErrorExample || ce.Field != "examples.skip[0]" {
		t.Fatal(err)
	}
}

// The console switches mask modes by rule and by group; the set records the
// mode below it, compiles the plans and covers datasets in the revision.
func TestConsoleMaskModesAndDatasets(t *testing.T) {
	console := catalog.LayerFile{Name: catalog.ConsoleFile, Data: []byte("version: 4\nrules:\n  - {id: city_dictionary, override: true, mask_mode: alias}\n  - {id: email, override: true, mask_mode: redact}\n")}
	s := compile(t, Input{Console: &console})
	if s.ConfiguredMask["city_dictionary"] != catalog.MaskToken || s.ConfiguredMask["email"] != catalog.MaskToken || len(s.ConfiguredMask) != 2 {
		t.Fatalf("configured %v", s.ConfiguredMask)
	}
	if s.Masks.Mode("city_dictionary") != catalog.MaskAlias || s.Masks.Mode("email") != catalog.MaskRedact || s.Masks.TokensOnly() {
		t.Fatal("plans ignore the console")
	}
	base := compile(t, Input{})
	if s.Revision == base.Revision || !base.Masks.TokensOnly() {
		t.Fatal("the revision ignores mask modes")
	}
	extra := catalog.LayerFile{Name: "towns.yaml", Data: []byte("version: 4\ndatasets:\n  cities: {arity: 6, entries: [{forms: [Ладожск]}]}\n")}
	if compile(t, Input{Layers: []catalog.LayerFile{extra}}).Revision == base.Revision {
		t.Fatal("the revision ignores datasets")
	}
	pool := catalog.LayerFile{Name: "pool.yaml", Data: []byte("version: 4\ndatasets:\n  city_aliases: {arity: 1, entries: [{forms: [Ny]}]}\n")}
	if _, err := Compile(Input{Builtins: builtin.FS, Layers: []catalog.LayerFile{pool}}); err == nil {
		t.Fatal("a pool of another arity than its lexicon compiled")
	}
}
