package catalog

import (
	"errors"
	"slices"
	"strings"
	"testing"

	catalogdata "github.com/andreeyka/llm-guard/engine/internal/builtin"
	"github.com/andreeyka/llm-guard/engine/internal/domain"
)

const ruleBody = "category: PII\naction: enforce\npattern: x\nlayout: {value: $match, parts: [{hide: {capture: $value, type: username}}]}\n"

func configKind(err error) ConfigErrorKind {
	var ce *ConfigError
	if errors.As(err, &ce) {
		return ce.Kind
	}
	return ""
}

func TestMaskValidation(t *testing.T) {
	for _, tc := range []struct {
		name, mask string
		kind       ConfigErrorKind
	}{
		{"default", "", ""},
		{"alias with a generator", "mask: {mode: alias, generator: username}\n", ""},
		{"capable, still markers", "mask: {generator: username}\n", ""},
		{"redact", "mask: {mode: redact}\n", ""},
		{"per type", "mask: {mode: alias, types: {username: {generator: username}}}\n", ""},
		{"alias without a source", "mask: {mode: alias}\n", ConfigErrorInvalidMask},
		{"phone countries", "mask: {generator: phone, params: {countries: '+81:3########,+49:30########', domestic_code: '+81'}}\n", ""},
		{"one country", "mask: {generator: phone, params: {countries: '+81:3########'}}\n", ConfigErrorInvalidMask},
		{"duplicate calling code", "mask: {generator: phone, params: {countries: '+81:3########,+81:4########'}}\n", ConfigErrorInvalidMask},
		{"unknown mode", "mask: {mode: hide}\n", ConfigErrorInvalidMask},
		{"unknown generator", "mask: {generator: dice}\n", ConfigErrorInvalidMask},
		{"pool and generator", "mask: {pool: p, generator: username}\n", ConfigErrorInvalidMask},
		{"source without a pool", "mask: {source: p, generator: username}\n", ConfigErrorInvalidMask},
		{"unknown parameter", "mask: {generator: username, params: {domain_suffix: x.test}}\n", ConfigErrorInvalidMask},
		{"type the rule does not hide", "mask: {types: {city: {generator: username}}}\n", ConfigErrorInvalidMask},
		{"empty type source", "mask: {types: {username: {}}}\n", ConfigErrorInvalidMask},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := DecodeRule([]byte("id: x\n" + ruleBody + tc.mask))
			if configKind(err) != tc.kind || (err == nil) != (tc.kind == "") {
				t.Fatalf("got %v, want %q", err, tc.kind)
			}
		})
	}
	structure := "id: p\ncategory: PII\naction: enforce\nfield: {structure: geo_point}\npattern: '.+'\nlayout: {value: $match, parts: [{hide: {capture: $value, type: coordinates}}]}\n"
	if _, err := DecodeRule([]byte(structure)); configKind(err) != ConfigErrorInvalidMask {
		t.Fatalf("a structure masked with markers: %v", err)
	}
	if _, err := DecodeRule([]byte(structure + "mask: {mode: redact}\n")); err != nil {
		t.Fatal(err)
	}
}

func TestDatasetValidation(t *testing.T) {
	for _, tc := range []struct{ name, dataset string }{
		{"zero arity", "{arity: 0, entries: [{forms: [a]}]}"},
		{"no entries", "{arity: 1, entries: []}"},
		{"short template", "{arity: 2, templates: {t: [a]}, entries: [{stem: x, template: t}]}"},
		{"unknown template", "{arity: 2, entries: [{stem: x, template: t}]}"},
		{"wrong form count", "{arity: 3, entries: [{forms: [a, b]}]}"},
		{"mixed entry", "{arity: 1, templates: {t: ['']}, entries: [{stem: x, template: t, forms: [a]}]}"},
		{"hint past arity", "{arity: 2, entries: [{forms: [a, b]}], slot_hints: {in: 2}}"},
		{"unknown guess", "{arity: 1, entries: [{forms: [a]}], guess: [t]}"},
		{"blank form", "{arity: 1, entries: [{forms: [' a']}]}"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Decode("doc", []byte("version: 4\ndatasets:\n  d: "+tc.dataset+"\nrules: []\n"))
			if configKind(err) != ConfigErrorInvalidDataset {
				t.Fatalf("got %v", err)
			}
		})
	}
}

func TestDatasetExpansion(t *testing.T) {
	c, err := LoadLayerFiles(catalogdata.FS, []LayerFile{{Name: "places.yaml", Data: []byte(`version: 4
datasets:
  places:
    arity: 3
    templates: {a: [a, y, u], z: ['', '', '']}
    entries:
      - {stem: Lun, template: a}
      - {template: z, stems: [Oslo, Rio]}
      - {forms: [Big Town, Big Towns, Big Townu]}
      - {forms: [Solo]}
    guess: [a]
    slot_hints: {from: 1}
rules:
  - id: place
    category: PII
    action: enforce
    lexicon: places
    boundary: identifier
    layout: {value: $match, parts: [{hide: {capture: $value, type: city}}]}
`)}})
	if err != nil {
		t.Fatal(err)
	}
	table := rule(t, c, "place").Dataset("places")
	if table == nil || table.Len() != 5 || !slices.Equal(table.Entry(0), []string{"Luna", "Luny", "Lunu"}) ||
		!slices.Equal(table.Entry(4), []string{"Solo", "Solo", "Solo"}) {
		t.Fatalf("expanded: %+v", table)
	}
	if l, ok := table.Lookup("BIG TOWNS"); !ok || l != (domain.Lexeme{Entry: 4, Slot: 1}) {
		t.Fatalf("lookup %v %v", l, ok)
	}
	if forms, slot := table.Paradigm("Mirau"); slot != 2 || !slices.Equal(forms, []string{"Miraa", "Miray", "Mirau"}) {
		t.Fatalf("guessed %v %d", forms, slot)
	}
	if forms, slot := table.Paradigm("Xq"); slot != 0 || !slices.Equal(forms, []string{"Xq", "Xq", "Xq"}) {
		t.Fatalf("unknown %v %d", forms, slot)
	}
	if slot, ok := table.Hint("From"); !ok || slot != 1 {
		t.Fatal("hint")
	}
	// A later layer redefines the dataset; the rule reads the new table.
	if err := c.Apply(LayerFile{Name: "more.yaml", Data: []byte("version: 4\ndatasets:\n  places: {arity: 3, entries: [{forms: [Ny]}]}\n")}); err != nil {
		t.Fatal(err)
	}
	if rule(t, c, "place").Dataset("places").Len() != 1 {
		t.Fatal("rule kept the old table")
	}
	_, err = LoadLayerFiles(catalogdata.FS, []LayerFile{layer("bad.yaml",
		"  - {id: lost, category: PII, action: enforce, lexicon: nowhere, layout: {value: $match, parts: [{hide: {capture: $value, type: city}}]}}\n")})
	if configKind(err) != ConfigErrorUnknownDataset {
		t.Fatalf("unknown dataset: %v", err)
	}
	if _, err := DecodeRule([]byte("id: both\npattern: x\nlexicon: places\n" + strings.Replace(ruleBody, "pattern: x\n", "", 1))); err == nil {
		t.Fatal("accepted a pattern and a lexicon")
	}
}

func TestConsoleMaskModes(t *testing.T) {
	base, err := LoadLayerFiles(catalogdata.FS, []LayerFile{layer("local.yaml", `  - id: grouped_a
    group: people
    category: PII
    action: enforce
    pattern: 'A-[0-9]+'
    layout: {value: $match, parts: [{hide: {capture: $value, type: username}}]}
    mask: {generator: username}
  - id: grouped_b
    group: people
    category: PII
    action: enforce
    pattern: 'B-[0-9]+'
    layout: {value: $match, parts: [{hide: {capture: $value, type: username}}]}
  - id: own
    group: people
    category: PII
    action: enforce
    pattern: 'C-[0-9]+'
    layout: {value: $match, parts: [{hide: {capture: $value, type: username}}]}
    mask: {generator: username}
`)})
	if err != nil {
		t.Fatal(err)
	}
	console := LayerFile{Name: ConsoleFile, Data: []byte(`version: 4
groups:
  - {id: people, mask_mode: alias, action: observe, expires: '2030-01-01T00:00:00Z'}
rules:
  - {id: own, override: true, mask_mode: redact}
  - {id: email, override: true, mask_mode: alias, expires: '2030-01-01T00:00:00Z'}
`)}
	c := base.Clone()
	if err := c.Apply(console); err != nil {
		t.Fatal(err)
	}
	a, b, own := rule(t, c, "grouped_a"), rule(t, c, "grouped_b"), rule(t, c, "own")
	if a.MaskMode() != MaskAlias || a.Action != domain.Observe || b.MaskMode() != MaskToken || b.Action != domain.Observe {
		t.Fatalf("group: %v %v %v %v", a.MaskMode(), a.Action, b.MaskMode(), b.Action)
	}
	if own.MaskMode() != MaskRedact || own.Action != domain.Observe || own.Mask.Generator != GeneratorUsername {
		t.Fatalf("a rule entry keeps its own mode: %+v", own.Mask)
	}
	if rule(t, c, "email").MaskMode() != MaskAlias || c.Expires["email"].IsZero() || c.GroupExpires["people"].IsZero() {
		t.Fatalf("temporary modes: %v %v", c.Expires, c.GroupExpires)
	}
	if c.Groups["people"].MaskMode != MaskAlias || c.Sources["grouped_a"].File != ConsoleFile {
		t.Fatalf("group provenance: %+v %+v", c.Groups, c.Sources["grouped_a"])
	}
	// An alias for a rule without a source is refused, by rule.
	bad := base.Clone()
	err = bad.Apply(LayerFile{Name: ConsoleFile, Data: []byte("version: 4\nrules:\n  - {id: grouped_b, override: true, mask_mode: alias}\n")})
	if configKind(err) != ConfigErrorInvalidMask {
		t.Fatalf("alias without a source: %v", err)
	}
	for _, layerYAML := range []string{
		"version: 4\ngroups:\n  - {id: people}\n",
		"version: 4\ngroups:\n  - {id: people, mask_mode: blur}\n",
		"version: 4\ngroups:\n  - {id: people, action: enforce, expires: '2030-01-01T00:00:00Z'}\n",
	} {
		c := base.Clone()
		if err := c.Apply(LayerFile{Name: ConsoleFile, Data: []byte(layerYAML)}); err == nil {
			t.Errorf("accepted %q", layerYAML)
		}
	}
	project := base.Clone()
	if err := project.Apply(LayerFile{Name: "project.yaml", Data: []byte("version: 4\ngroups:\n  - {id: people, mask_mode: alias, expires: '2030-01-01T00:00:00Z'}\n")}); err == nil {
		t.Error("a project layer set a deadline")
	}
}

// The effective YAML keeps every mask spec, also one with per-type sources
// only, so a patch of the rule cannot drop it.
func TestMaskSurvivesYAMLRoundTrip(t *testing.T) {
	c, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	source, err := c.EffectiveYAML()
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range c.Rules {
		if r.Mask == nil {
			continue
		}
		back, err := DecodeRule([]byte(source[r.ID]))
		if err != nil {
			t.Fatal(r.ID, err)
		}
		if back.MaskMode() != r.MaskMode() || back.Mask.AliasCapable() != r.Mask.AliasCapable() || len(back.Mask.Types) != len(r.Mask.Types) {
			t.Fatalf("%s: mask lost in %s", r.ID, source[r.ID])
		}
	}
}
