package catalog

import (
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/andreeyka/llm-guard/engine/internal/domain"
)

func TestExceptionLayers(t *testing.T) {
	var c Catalog
	if err := c.Apply(LayerFile{Name: "a.yaml", Data: []byte("version: 4\nexceptions: [{value: fixture, types: [asset_id], rules: [later], note: known}]")}); err != nil {
		t.Fatal(err)
	}
	clone := c.Clone()
	if err := clone.Apply(LayerFile{Name: ConsoleFile, Data: []byte("version: 4\nrules: []\nexceptions: [{pattern: '^demo'}]")}); err != nil {
		t.Fatal(err)
	}
	want := []Exception{{Value: "fixture", Types: []domain.EntityType{domain.EntityTypeAssetID}, Rules: []domain.RuleID{"later"}, Note: "known"}, {Pattern: "^demo"}}
	if !reflect.DeepEqual(c.Exceptions, want[:1]) || !reflect.DeepEqual(clone.Exceptions, want) {
		t.Fatal("exception layers did not accumulate in order")
	}
}

func TestExceptionLayerErrors(t *testing.T) {
	for _, tc := range []struct{ entries, field string }{
		{"{}", "exceptions"},
		{"[null]", "exceptions[0]"},
		{"[{tk-secret}]", "exceptions[0]"},
		{"[{tk-secret: note}]", "exceptions[0]"},
		{"[{}]", "exceptions[0]"},
		{"[{value: fixture, pattern: p}]", "exceptions[0]"},
		{"[{value: '', pattern: p}]", "exceptions[0]"},
		{"[{value: '  '}]", "exceptions[0].value"},
		{"[{pattern: ''}]", "exceptions[0].pattern"},
		{"[{value: ''}]", "exceptions[0].value"},
		{"[{pattern: '[PRIVATE'}]", "exceptions[0].pattern"},
		{"[{value: 123}]", "exceptions[0].value"},
		{"[{value: fixture, types: [PRIVATE]}]", "exceptions[0].types[0]"},
		{"[{value: fixture, rules: [' ']}]", "exceptions[0].rules[0]"},
		{"[{value: fixture, endpoints: [' ']}]", "exceptions[0].endpoints[0]"},
		{"[{value: fixture, paths: ['$.messages[*].content']}]", "exceptions[0].paths[0]"},
		{"[{value: fixture, typo: PRIVATE}]", "exceptions[0]"},
		{"[{value: fixture, value: PRIVATE}]", "exceptions[0].value"},
		{"[{value: fixture, note: 123}]", "exceptions[0].note"},
	} {
		var c Catalog
		err := c.Apply(LayerFile{Name: "local.yaml", Data: []byte("version: 4\nexceptions: " + tc.entries)})
		var ce *ConfigError
		var le *LayerError
		if !errors.As(err, &le) || le.File != "local.yaml" || !errors.As(err, &ce) || ce.Field != tc.field || strings.Contains(err.Error(), "PRIVATE") {
			t.Errorf("%s: got %v", tc.entries, err)
		}
	}
}
