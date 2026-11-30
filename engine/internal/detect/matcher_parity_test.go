package detect

import (
	"math/rand"
	"reflect"
	"regexp/syntax"
	"strings"
	"testing"

	"github.com/andreeyka/llm-guard/engine/internal/catalog"
	"github.com/andreeyka/llm-guard/engine/internal/domain"
)

// matcherTexts mixes generated matches of every built-in rule, with and
// without separators, with code, logs and the case and width variants that
// fold to the same literal.
func matcherTexts(t testing.TB, e *Engine) []string {
	t.Helper()
	rng := rand.New(rand.NewSource(1414))
	texts := []string{
		"",
		"time zone: PST, TZ=EST, timezone 'CET', TimeZone=\"JST\", часовой пояс MSK",
		"Dear Mr. John Smith, regards to Ms Anna Lee; mrs. Kate Brown, 35ms later",
		"api_key = \"Zx9QmW4tLr8vKp2NcY7bHd5s\", client_secret: abcdEFGH1234ijkl5678, credential=Q1w2E3r4T5y6U7i8",
		"call +34 612 345 678 or 612-345-678, IBAN DE89 3704 0044 0532 0130 00, DE89370400440532013000",
		"\tif err := json.Unmarshal(resp.Body, &cfg.Items); err != nil { return 1 }\n2026-11-28 12:00:01 INFO id=4821 in 35ms status=200\n",
		"10.1.2.3 - alice [30/Nov/2026:10:11:12 +0000] \"GET /api/v1/users/42 HTTP/1.1\" 200 512 user=bob@corp-mail.net upstream=db-3.internal.corp:5432",
		"KEY TOKEN Secret APİ clıent ſecret \u212Aey x\xff@example.org",
	}
	var merged strings.Builder
	for _, engine := range []*Engine{e, e.observer} {
		for i := range engine.rules {
			n, err := syntax.Parse(engine.rules[i].pattern.String(), syntax.Perl)
			if err != nil {
				t.Fatal(err)
			}
			for k := range 6 {
				x := exampleMatch(n, rng)
				switch k % 3 {
				case 0:
					texts = append(texts, "x!"+x+"!y")
				case 1:
					texts = append(texts, strings.ToUpper(x)+" "+x)
				default:
					merged.WriteString(x)
					merged.WriteString(" # ")
				}
			}
		}
	}
	return append(texts, merged.String())
}

// checkMatcherParity requires every rule's matcher to return what FindAll
// returns over the whole text, for several limits.
func checkMatcherParity(t testing.TB, e *Engine, text string) {
	for _, engine := range []*Engine{e, e.observer} {
		s, err := engine.prepare(text, &domain.WorkBudget{})
		if err != nil {
			t.Fatal(err)
		}
		for i := range engine.rules {
			r := &engine.rules[i]
			for _, limit := range []int{-1, 1, 3} {
				got, err := r.matcher.find(text, s, limit, &domain.WorkBudget{})
				if err != nil {
					t.Fatal(err)
				}
				if want := r.pattern.FindAllStringSubmatchIndex(text, limit); !reflect.DeepEqual(got, want) {
					t.Fatalf("%s limit %d on %q:\n got %v\nwant %v", r.rule.ID, limit, text, got, want)
				}
			}
		}
		engine.pool.Put(s)
	}
}

func TestMatcherEqualsFindAll(t *testing.T) {
	e := fixtureEngine(t, "")
	for _, text := range matcherTexts(t, e) {
		checkMatcherParity(t, e, text)
	}
}

func FuzzMatcherEqualsFindAll(f *testing.F) {
	c, err := catalog.Load()
	if err != nil {
		f.Fatal(err)
	}
	e, err := New(c)
	if err != nil {
		f.Fatal(err)
	}
	for _, text := range matcherTexts(f, e) {
		f.Add(text)
	}
	f.Fuzz(func(t *testing.T, text string) {
		checkMatcherParity(t, e, text)
	})
}
