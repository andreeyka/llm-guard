package catalog

import (
	"encoding/json"
	"errors"
	"reflect"
	"slices"
	"testing"
	"testing/fstest"
)

const wordlistBase = `version: 4
wordlists:
  demo-words: [example, sample]
rules:
  - id: token
    category: SECRETS
    action: enforce
    group: test-keys
    tier: vendor
    priority: 10
    merge: none
    pattern: 'tok_[a-z0-9]{8}'
    layout: {value: $match, parts: [{hide: {capture: $value, type: secret}}]}
    context_dampeners: [$demo-words, literal]
    stopwords: [$demo-words]
    allowlist: [$demo-words]
`

func TestWordlistsExpandAcrossLayers(t *testing.T) {
	builtins := fstest.MapFS{"base.yaml": {Data: []byte(wordlistBase)}}
	c, err := LoadLayerFiles(builtins, nil)
	if err != nil {
		t.Fatal(err)
	}
	r := c.Rules[c.Index("token")]
	if !slices.Equal(r.ContextDampeners, []string{"example", "sample", "literal"}) ||
		!slices.Equal(r.Stopwords, []string{"example", "sample"}) ||
		!slices.Equal(r.Allowlist, []string{"example", "sample"}) {
		t.Fatalf("expanded: %+v", r)
	}
	if r.Tier != TierVendor || r.Priority != 10 || r.Merge != MergeNone || r.Group != "test-keys" {
		t.Fatalf("metadata: %+v", r)
	}
	// A later layer redefines the list: the lower rule reads the new words,
	// and a patch keeps the references of the fields it does not touch.
	c, err = LoadLayerFiles(builtins, []LayerFile{
		{Name: "words.yaml", Data: []byte("version: 4\nwordlists:\n  demo-words: [placeholder]\n")},
		{Name: "patch.yaml", Data: []byte("version: 4\nrules:\n  - {id: token, override: true, stopwords: [$demo-words, dummy]}\n")},
	})
	if err != nil {
		t.Fatal(err)
	}
	r = c.Rules[c.Index("token")]
	if !slices.Equal(r.ContextDampeners, []string{"placeholder", "literal"}) || !slices.Equal(r.Stopwords, []string{"placeholder", "dummy"}) {
		t.Fatalf("redefined: %+v", r)
	}
	_, err = LoadLayerFiles(builtins, []LayerFile{{Name: "bad.yaml", Data: []byte("version: 4\nrules:\n  - {id: token, override: true, banlist: [$nope]}\n")}})
	var ce *ConfigError
	var le *LayerError
	if !errors.As(err, &ce) || ce.Kind != ConfigErrorUnknownWordlist || ce.Field != "banlist[0]" || !errors.As(err, &le) || le.File != "bad.yaml" {
		t.Fatalf("unknown wordlist: %v", err)
	}
	if _, err := Decode("doc", []byte("version: 4\nwordlists: {Bad Name: [x]}\nrules: []\n")); err == nil {
		t.Fatal("accepted an invalid wordlist name")
	}
	for _, old := range []string{"2", "3", "5"} {
		if _, err := Decode("doc", []byte("version: "+old+"\nrules: []\n")); err == nil {
			t.Fatal("accepted version", old)
		}
	}
}

func TestRuleMetadataValidation(t *testing.T) {
	base, err := DecodeRule([]byte("id: x\ncategory: PII\naction: enforce\npattern: x\nlayout: {value: $match, parts: [{hide: {capture: $value, type: asset_id}}]}\n"))
	if err != nil {
		t.Fatal(err)
	}
	if base.EffectiveTier() != TierVendor {
		t.Fatalf("inferred tier %q", base.EffectiveTier())
	}
	for name, mutate := range map[string]func(*Rule){
		"group":    func(r *Rule) { r.Group = "Cloud Keys" },
		"tier":     func(r *Rule) { r.Tier = "top" },
		"priority": func(r *Rule) { r.Priority = 1001 },
		"merge":    func(r *Rule) { r.Merge = "always" },
	} {
		r := base
		mutate(&r)
		var ce *ConfigError
		if err := r.Validate(); !errors.As(err, &ce) || ce.Field != name {
			t.Errorf("%s: %v", name, err)
		}
	}
	keyword := base
	keyword.Keywords = []Keyword{{Value: "id", Boundary: KeywordBoth}}
	if keyword.EffectiveTier() != TierContextual {
		t.Fatalf("keyword tier %q", keyword.EffectiveTier())
	}
	structured := base
	structured.Layout = Layout{Value: CaptureMatch, Format: "cidr", Fields: map[string]FieldPolicy{"host": {Type: "ip_address"}}}
	if structured.EffectiveTier() != TierStructured {
		t.Fatalf("structured tier %q", structured.EffectiveTier())
	}
}

// Every built-in rule survives a JSON round trip unchanged.
func TestRuleJSONRoundTrip(t *testing.T) {
	c, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range c.Rules {
		data, err := json.Marshal(r)
		if err != nil {
			t.Fatal(err)
		}
		var back Rule
		if err := json.Unmarshal(data, &back); err != nil {
			t.Fatal(r.ID, err)
		}
		// Dataset bindings belong to the catalog, not to the rule's source.
		if back, err = c.WithDatasets(back); err != nil {
			t.Fatal(r.ID, err)
		}
		if !reflect.DeepEqual(r, back) {
			t.Fatalf("%s: JSON round trip changed the rule\n%s", r.ID, data)
		}
	}
}
