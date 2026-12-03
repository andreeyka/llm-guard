package ruleset

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

const datasetDoc = `version: 4
datasets:
  towns:
    arity: 2
    templates: {f_a: [а, ы]}
    entries:
      - {stem: Москв, template: f_a}
      - {forms: [Сочи]}
rules:
  - id: town
    category: PII
    action: enforce
    lexicon: towns
    boundary: identifier
    layout: {value: $match, parts: [{hide: {capture: $value, type: city}}]}
    mask: {mode: alias, pool: towns}
`

func TestDatasetsRoundTrip(t *testing.T) {
	a, err := DecodeDocument("towns", []byte(datasetDoc))
	if err != nil {
		t.Fatal(err)
	}
	if len(a.Datasets) != 1 || !strings.Contains(string(a.Datasets["towns"]), `"Москв"`) {
		t.Fatalf("datasets = %s", a.Datasets)
	}
	layer, err := ToEngineLayerYAML(a)
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Version  int                       `yaml:"version"`
		Datasets map[string]map[string]any `yaml:"datasets"`
	}
	if err := yaml.Unmarshal(layer, &doc); err != nil || doc.Version != EngineRuleVersion || doc.Datasets["towns"]["arity"] != 2 {
		t.Fatalf("layer %v:\n%s", err, layer)
	}
	encoded, err := Encode(a)
	if err != nil {
		t.Fatal(err)
	}
	back, err := Decode(encoded)
	if err != nil {
		t.Fatalf("%v\n%s", err, encoded)
	}
	if d := DiffArtifacts(a, back); d.DatasetsChanged {
		t.Fatalf("re-encoded datasets differ:\n%s", encoded)
	}
	changed := back
	changed.Datasets = nil
	if d := DiffArtifacts(a, changed); !d.DatasetsChanged {
		t.Fatal("dropped datasets are not a change")
	}
}

func TestDatasetsInDirectoryAndValidation(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "01.yaml"), []byte(datasetDoc), 0o600); err != nil {
		t.Fatal(err)
	}
	a, _, err := LoadPath("towns", dir)
	if err != nil || len(a.Datasets) != 1 {
		t.Fatalf("directory: %v %+v", err, a.Datasets)
	}
	if err := os.WriteFile(filepath.Join(dir, "02.yaml"), []byte("datasets:\n  towns: {arity: 1, entries: [{forms: [X]}]}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := LoadPath("towns", dir); err == nil || !strings.Contains(err.Error(), `duplicate dataset "towns"`) {
		t.Fatalf("duplicate dataset: %v", err)
	}
	for name, doc := range map[string]string{
		"bad name":  "version: 4\ndatasets:\n  Bad Name: {arity: 1}\nrules: []\n",
		"not a map": "version: 4\ndatasets:\n  towns: [a]\nrules: []\n",
		"version 3": "version: 3\nrules: []\n",
		"list root": "version: 4\ndatasets: [a]\nrules: []\n",
	} {
		if _, err := DecodeDocument("x", []byte(doc)); err == nil {
			t.Errorf("%s: decoded", name)
		}
	}
}
