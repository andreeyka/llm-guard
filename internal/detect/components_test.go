package detect

import (
	"context"
	"llm-guard/internal/catalog"
	"reflect"
	"testing"
)

func fixtureEngine(t *testing.T, extra string) *Engine {
	t.Helper()
	c, e := catalog.Load()
	if e != nil {
		t.Fatal(e)
	}
	if extra != "" {
		rs, e := catalog.Decode("fixture", []byte(extra))
		if e != nil {
			t.Fatal(e)
		}
		c.Rules = append(c.Rules, rs...)
	}
	g, e := New(c)
	if e != nil {
		t.Fatal(e)
	}
	return g
}
func checkParts(t *testing.T, g *Engine, input string, want ...string) {
	t.Helper()
	r, e := g.Detect(context.Background(), input)
	if e != nil {
		t.Fatal(e)
	}
	var got []string
	for _, f := range r.Findings {
		got = append(got, string(f.Type)+"="+input[f.Span.Start:f.Span.End])
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("%q: got %v want %v", input, got, want)
	}
}
func TestComponentCoverage(t *testing.T) {
	g := fixtureEngine(t, `version: 2
rules:
- id: wide
  origin: custom
  action: enforce
  category: SECRETS
  pattern: '(?:XX:)?(?:ada|leo)@lab\.test(?:/ZZ)?'
  layout: {value: $match, parts: [{hide: {capture: $value, type: secret}}]}
`)
	checkParts(t, g, "ada@lab.test leo@lab.test", "email_local_part=ada", "domain_name=lab.test", "email_local_part=leo", "domain_name=lab.test")
	checkParts(t, g, "XX:ada@lab.test/ZZ", "secret=XX:", "email_local_part=ada", "domain_name=lab.test", "secret=/ZZ")
	checkParts(t, g, "~gL7P-l_po_~@lab.test", "domain_name=lab.test")
	checkParts(t, g, "~gZ12345678~")
}
func TestKeepCapture(t *testing.T) {
	g := fixtureEngine(t, `version: 2
rules:
- id: spaced
  origin: custom
  action: enforce
  category: PII
  pattern: '(?P<a>AAA)(?P<ws>[ \t]+)(?P<b>BBB)'
  layout: {value: $match, parts: [{hide: {capture: a, type: person_name}}, {keep_capture: {capture: ws, chars: " \t"}}, {hide: {capture: b, type: person_name}}]}
`)
	checkParts(t, g, "AAA   BBB", "person_name=AAA", "person_name=BBB")
}
