package detect

import (
	"context"
	"strings"
	"testing"

	"github.com/andreeyka/llm-guard/engine/internal/catalog"
	"github.com/andreeyka/llm-guard/engine/internal/domain"
)

const lexiconFixture = `version: 4
datasets:
  towns:
    arity: 2
    templates: {a: [a, y]}
    entries:
      - {stem: Mosk, template: a}
      - {forms: [Nova Vila, Novoy Vily]}
      - {forms: [Vila]}
      - {forms: [Кострома, Костромы]}
rules:
- id: town
  action: enforce
  category: PII
  lexicon: towns
  boundary: identifier
  layout: {value: $match, parts: [{hide: {capture: $value, type: city}}]}
- id: handle
  action: enforce
  category: PII
  pattern: '[a-z]+@[a-z]+'
  not_preceded_by: 'password\s*=\s*"?'
  layout: {value: $match, parts: [{hide: {capture: $value, type: username}}]}
`

func lexiconEngine(t *testing.T) *Engine {
	t.Helper()
	rules, err := catalog.Decode("fixture", []byte(lexiconFixture))
	if err != nil {
		t.Fatal(err)
	}
	e, err := New(catalog.Catalog{Rules: rules})
	if err != nil {
		t.Fatal(err)
	}
	return e
}

// A lexicon finding is the leftmost, longest form within its boundary, in
// any case, and names its entry and slot.
func TestLexiconFindsFormsWithTheirLexemes(t *testing.T) {
	e := lexiconEngine(t)
	text := "MOSKY, nova vila and Vila; Moskau; КОСТРОМЫ"
	res, err := e.Detect(context.Background(), text)
	if err != nil {
		t.Fatal(err)
	}
	type hit struct {
		text   string
		lexeme domain.Lexeme
	}
	var got []hit
	for _, f := range res.Findings {
		got = append(got, hit{text[f.Span.Start:f.Span.End], f.Lexeme})
	}
	want := []hit{{"MOSKY", domain.Lexeme{Entry: 1, Slot: 1}}, {"nova vila", domain.Lexeme{Entry: 2}},
		{"Vila", domain.Lexeme{Entry: 3}}, {"КОСТРОМЫ", domain.Lexeme{Entry: 4, Slot: 1}}}
	if len(got) != len(want) {
		t.Fatalf("got %+v", got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("got %+v, want %+v", got, want)
		}
	}
	// Without any form the prefilter keeps the lexicon from reading the text.
	if res, _ := e.Detect(context.Background(), strings.Repeat("ordinary words ", 100)); len(res.Findings) != 0 {
		t.Fatal(res.Findings)
	}
}

func TestNotPrecededBy(t *testing.T) {
	e := lexiconEngine(t)
	for text, want := range map[string]int{
		`ssh ada@node`:              1,
		`password = "ada@node"`:     0,
		`password="x" ssh ada@node`: 1,
		"password=\nada@node":       1,
	} {
		res, err := e.Detect(context.Background(), text)
		if err != nil {
			t.Fatal(err)
		}
		if len(res.Findings) != want {
			t.Errorf("%q: %+v", text, res.Findings)
		}
	}
}

func TestLexiconRuleShape(t *testing.T) {
	for _, extra := range []string{"  flags: [IGNORECASE]\n", "  context: $match\n"} {
		rules, err := catalog.Decode("fixture", []byte(strings.Replace(lexiconFixture, "  boundary: identifier\n", "  boundary: identifier\n"+extra, 1)))
		if err == nil {
			_, err = New(catalog.Catalog{Rules: rules})
		}
		if err == nil {
			t.Errorf("accepted a lexicon rule with %q", extra)
		}
	}
}
