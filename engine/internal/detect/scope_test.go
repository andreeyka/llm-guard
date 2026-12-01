package detect

import (
	"strings"
	"testing"

	"github.com/andreeyka/llm-guard/engine/internal/catalog"
	"github.com/andreeyka/llm-guard/engine/internal/domain"
)

func TestFieldScope(t *testing.T) {
	r, err := catalog.DecodeRule([]byte(`id: inventory
category: PII
action: enforce
pattern: INV-[0-9]+
layout: {value: $match, parts: [{hide: {capture: $value, type: asset_id}}]}
scope:
  endpoints: ['team-*-api*', compatible]
  paths: ['/input/**', '/messages/*/content', '/**/nested/**/text', '/literal.[*]']
  exclude_paths: ['/input/*/output/**']
`))
	if err != nil {
		t.Fatal(err)
	}
	e, err := New(catalog.Catalog{Rules: []catalog.Rule{r}})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		endpoint, path string
		match          bool
	}{
		{"team-us-api", "/input", true}, {"team--api", "/input/0/content/0", true},
		{"team-us-api2", "/input/0/output", false}, {"compatible", "/input/0/output/text", false},
		{"compatible", "/messages/0/content", true}, {"compatible", "/messages/content", false},
		{"compatible", "/messages/0/1/content", false}, {"another", "/input", false},
		{"compatible", "/nested/text", true}, {"compatible", "/a/b/nested/c/d/text", true},
		{"compatible", "/inputExtra", false}, {"compatible", "/literal.[*]", true},
	} {
		res, err := e.DetectField(t.Context(), "INV-42", &domain.WorkBudget{}, FieldContext{Endpoint: tc.endpoint, Path: tc.path})
		if err != nil || (len(res.Findings) > 0) != tc.match {
			t.Errorf("%+v: %+v, %v", tc, res, err)
		}
	}
	if res, err := e.Detect(t.Context(), "INV-42"); err != nil || len(res.Findings) != 1 {
		t.Fatal("context-free scan", res, err)
	}
	r.Action = domain.Observe
	e, err = New(catalog.Catalog{Rules: []catalog.Rule{r}})
	if err != nil || e.HasScope() || !e.Observer().HasScope() {
		t.Fatal("only the observer should need field context", err)
	}
	r.Action, r.Scope = domain.Enforce, catalog.Scope{Paths: []string{}}
	e, err = New(catalog.Catalog{Rules: []catalog.Rule{r}})
	if err != nil || e.HasScope() {
		t.Fatal("empty scope should use the unscoped path", err)
	}
}

func TestImmutableScope(t *testing.T) {
	for _, category := range []string{"PII", "SECRETS"} {
		for _, override := range []string{"", "true", "false"} {
			for _, action := range []string{"enforce", "observe"} {
				yaml := "id: inventory\ncategory: " + category + "\naction: enforce\npattern: INV-[0-9]+\nlayout: {value: $match, parts: [{hide: {capture: $value, type: asset_id}}]}\n"
				if override != "" {
					yaml += "scope: {immutable: " + override + "}\n"
				}
				yaml = strings.ReplaceAll(yaml, "action: enforce", "action: "+action)
				if category == "SECRETS" {
					yaml = strings.ReplaceAll(yaml, "asset_id", "secret")
				}
				r, err := catalog.DecodeRule([]byte(yaml))
				if err != nil {
					t.Fatal(err)
				}
				e, err := New(catalog.Catalog{Rules: []catalog.Rule{r}})
				if err != nil {
					t.Fatal(err)
				}
				if action == "observe" {
					e = e.Observer()
				}
				for _, immutable := range []bool{false, true} {
					result, err := e.DetectField(t.Context(), "INV-42", &domain.WorkBudget{}, FieldContext{Immutable: immutable})
					want := !immutable || override == "true" || (override == "" && category == "SECRETS")
					if err != nil || (len(result.Findings) > 0) != want {
						t.Errorf("%s override=%q immutable=%v: %+v %v", category, override, immutable, result, err)
					}
				}
			}
		}
	}
}
