package detect

import (
	"context"
	"github.com/andreeyka/llm-guard/engine/internal/catalog"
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
	g := fixtureEngine(t, `version: 4
rules:
- id: wide
  action: enforce
  category: SECRETS
  pattern: '(?:XX:)?(?:ada|leo)@lab\.test(?:/ZZ)?'
  layout: {value: $match, parts: [{hide: {capture: $value, type: secret}}]}
`)
	checkParts(t, g, "ada@lab.test leo@lab.test", "email_local_part=ada", "domain_name=lab.test", "email_local_part=leo", "domain_name=lab.test")
	checkParts(t, g, "XX:ada@lab.test/ZZ", "secret=XX:", "email_local_part=ada", "domain_name=lab.test", "secret=/ZZ")
	checkParts(t, g, "[dlp:login:7P-l_po_]@lab.test", "domain_name=lab.test")
	checkParts(t, g, "~gZ12345678~")
}
func TestKeepCapture(t *testing.T) {
	g := fixtureEngine(t, `version: 4
rules:
- id: spaced
  action: enforce
  category: PII
  pattern: '(?P<a>AAA)(?P<ws>[ \t]+)(?P<b>BBB)'
  layout: {value: $match, parts: [{hide: {capture: a, type: person_name}}, {keep_capture: {capture: ws, chars: " \t"}}, {hide: {capture: b, type: person_name}}]}
`)
	checkParts(t, g, "AAA   BBB", "person_name=AAA", "person_name=BBB")
}

func TestObserveRulesRunApart(t *testing.T) {
	rules, err := catalog.Decode("fixture", []byte(`version: 4
rules:
  - id: inv
    category: PII
    action: observe
    pattern: 'INV-[0-9]+'
    layout: {value: $match, parts: [{hide: {capture: $value, type: asset_id}}]}
  - id: ticket
    category: PII
    action: enforce
    pattern: 'T-[0-9]+'
    layout: {value: $match, parts: [{hide: {capture: $value, type: asset_id}}]}
`))
	if err != nil {
		t.Fatal(err)
	}
	e, err := New(catalog.Catalog{Rules: rules})
	if err != nil {
		t.Fatal(err)
	}
	text := "INV-42 and T-7"
	res, err := e.Detect(context.Background(), text)
	if err != nil || len(res.Findings) != 1 || res.Findings[0].RuleID != "ticket" {
		t.Fatalf("%+v %v", res, err)
	}
	obs, err := e.Observer().Detect(context.Background(), text)
	if err != nil || len(obs.Findings) != 1 || obs.Findings[0].RuleID != "inv" {
		t.Fatalf("%+v %v", obs, err)
	}
	if enforce, _ := e.RuleCount(); enforce != 1 {
		t.Fatal(enforce)
	}
	if e.Observer().Observer() != nil {
		t.Fatal("observer nests")
	}
}

func TestEngineSamplesRuleCosts(t *testing.T) {
	c, err := catalog.Load()
	if err != nil {
		t.Fatal(err)
	}
	e, err := New(c)
	if err != nil {
		t.Fatal(err)
	}
	for range 2 * CostSample {
		if _, err = e.Detect(context.Background(), "write to ada.lovelace@lab-mail.ru today"); err != nil {
			t.Fatal(err)
		}
	}
	calls, costs := e.Costs()
	if calls != 2*CostSample || len(costs) == 0 {
		t.Fatal(calls, costs)
	}
	for _, c := range costs {
		if c.Scans != 2 || c.NS <= 0 {
			t.Fatalf("%+v", c)
		}
	}
}

func TestBareDomainEnforcedSkipsDocumentSuffixes(t *testing.T) {
	rules, err := catalog.Load()
	if err != nil {
		t.Fatal(err)
	}
	rules.Rules[rules.Index("bare_domain")].Action = "enforce"
	detector, err := New(rules)
	if err != nil {
		t.Fatal(err)
	}
	checkParts(t, detector, "Читайте CLAUDE.md, docs/guide.v2.MD, notes.TXT, draft.rst, README.adoc, handbook.DOCX, report.pdf, plan.odt и data.csv. Хосты git.example.ru, notes.txt.example.com и example.org.",
		"domain_name=git.example.ru", "domain_name=notes.txt.example.com", "domain_name=example.org")
}
