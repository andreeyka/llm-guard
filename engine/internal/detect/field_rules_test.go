package detect

import (
	"context"
	"slices"
	"strings"
	"testing"

	"github.com/andreeyka/llm-guard/engine/internal/catalog"
	"github.com/andreeyka/llm-guard/engine/internal/domain"
)

func fieldEngine(t *testing.T) *Engine {
	t.Helper()
	rules, err := catalog.Decode("fixture", []byte(`version: 4
rules:
- id: login_field
  action: enforce
  category: PII
  field: {keys: [Login, user]}
  pattern: '[a-z]+'
  layout: {value: $match, parts: [{hide: {capture: $value, type: username}}]}
- id: point_field
  action: enforce
  category: PII
  field: {structure: geo_point}
  pattern: '.+'
  layout: {value: $match, parts: [{hide: {capture: $value, type: coordinates}}]}
  mask: {mode: alias, generator: coordinates}
`))
	if err != nil {
		t.Fatal(err)
	}
	e, err := New(catalog.Catalog{Rules: rules})
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func rulesFound(t *testing.T, e *Engine, text string, field *FieldContext) []string {
	t.Helper()
	var budget domain.WorkBudget
	var res domain.ScanResult
	var err error
	if field == nil {
		res, err = e.DetectWithBudget(context.Background(), text, &budget)
	} else {
		res, err = e.DetectField(context.Background(), text, &budget, *field)
	}
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, f := range res.Findings {
		if strings.HasSuffix(string(f.RuleID), "_field") {
			got = append(got, string(f.RuleID)+"="+text[f.Span.Start:f.Span.End])
		}
	}
	return got
}

func TestFieldRulesReadWholeSelectedValues(t *testing.T) {
	e := fieldEngine(t)
	for _, tc := range []struct {
		text  string
		field *FieldContext
		want  string
	}{
		{"ivan", &FieldContext{Key: "LOGIN"}, "login_field=ivan"},
		{"ivan", &FieldContext{Key: "user"}, "login_field=ivan"},
		{"ivan", &FieldContext{Key: "name"}, ""},
		// A field rule never reads part of a value.
		{"ivan petrov", &FieldContext{Key: "user"}, ""},
		{"ivan", nil, ""},
		{"55.75, 37.61", &FieldContext{Structure: domain.GeoPoint}, "point_field=55.75, 37.61"},
		{"55.75, 37.61", &FieldContext{Structure: domain.GeoBox}, ""},
		// A structure is not a string, whatever member holds it.
		{"ivan", &FieldContext{Key: "user", Structure: domain.GeoPoint}, "point_field=ivan"},
	} {
		got := strings.Join(rulesFound(t, e, tc.text, tc.field), ",")
		if got != tc.want {
			t.Errorf("%q in %+v: got %q want %q", tc.text, tc.field, got, tc.want)
		}
	}
}

// Text rules search strings and never read a structure's rendering.
func TestTextRulesSkipStructures(t *testing.T) {
	builtins, err := catalog.Load()
	if err != nil {
		t.Fatal(err)
	}
	builtins.Rules = slices.DeleteFunc(builtins.Rules, func(r catalog.Rule) bool { return r.Field != nil })
	e, err := New(builtins)
	if err != nil {
		t.Fatal(err)
	}
	var budget domain.WorkBudget
	res, err := e.DetectField(context.Background(), "55.7558, 37.6173", &budget, FieldContext{Structure: domain.GeoPoint})
	if err != nil || len(res.Findings) != 0 {
		t.Fatalf("%+v %v", res.Findings, err)
	}
}

func TestDetectSampleUsesTheSelector(t *testing.T) {
	e := fieldEngine(t)
	for _, tc := range []struct {
		selector *catalog.FieldSelector
		found    bool
	}{
		{&catalog.FieldSelector{Keys: []string{"login"}}, true},
		{&catalog.FieldSelector{Keys: []string{"name"}}, false},
		{nil, false},
	} {
		res, err := e.DetectSample(context.Background(), "ivan", tc.selector)
		if err != nil || (len(res.Findings) > 0) != tc.found {
			t.Errorf("%+v: %+v %v", tc.selector, res.Findings, err)
		}
	}
}

func TestFieldSelectorValidation(t *testing.T) {
	for _, field := range []string{
		`field: {}`,
		`field: {keys: [user], structure: geo_point}`,
		`field: {structure: geo_line}`,
		`field: {keys: [" "]}`,
	} {
		_, err := catalog.Decode("fixture", []byte(`version: 4
rules:
- id: bad
  action: enforce
  category: PII
  `+field+`
  pattern: '.+'
  layout: {value: $match, parts: [{hide: {capture: $value, type: username}}]}
`))
		if err == nil {
			t.Errorf("accepted %s", field)
		}
	}
}

func TestMacros(t *testing.T) {
	expanded, err := expandMacros(`a{{geohash}}b\$?{{[^}]+}}`)
	if err != nil || !strings.Contains(expanded, `\$?{{[^}]+}}`) || strings.Contains(expanded, "{{geohash}}") {
		t.Fatalf("%q %v", expanded, err)
	}
	if _, err := expandMacros(`{{no_such_macro}}`); err == nil {
		t.Fatal("unknown macro accepted")
	}
	for _, m := range Macros() {
		if m.Description == "" || m.expression == "" {
			t.Errorf("macro %s is undocumented or empty", m.Name)
		}
	}
}
