package detect

import (
	"math/rand"
	"reflect"
	"regexp"
	"regexp/syntax"
	"testing"

	"github.com/andreeyka/llm-guard/engine/internal/domain"
)

// The matcher derives anchors, literal sets, alphabets and branch filters
// from the expression. These tests hold every derivation to the plain Go
// regexp as the oracle, on expressions the built-in catalog does not
// contain: captures, assertions, scoped flags, Unicode folding, empty
// branches, factored alternatives and lazy quantifiers.

var oracleAtoms = []string{
	`a`, `b`, `1`, `[0-9]`, `[a-c]`, `[a1]`, `[kKK]`, `[sſ]`, `é`, `中`, `\b`, `^`, `$`, `.`,
	`(?s:.)`, `(?:)`, `\B`, `[\n\t ]`, `time`, `tz`, `[ _-]`, `ab`, `ac`, `(x)`, `[0-9]{3}`,
}

var oracleQuantifiers = []string{"", "?", "*", "+", "{0,2}", "{1,3}", "{2}", "??", "+?"}

// oracleExpression builds a random expression of the given depth.
func oracleExpression(rng *rand.Rand, depth int) string {
	if depth == 0 {
		return oracleAtoms[rng.Intn(len(oracleAtoms))]
	}
	switch rng.Intn(5) {
	case 0:
		return "(?:" + oracleExpression(rng, depth-1) + "|" + oracleExpression(rng, depth-1) + ")"
	case 1:
		return "(?:" + oracleExpression(rng, depth-1) + ")" + oracleQuantifiers[rng.Intn(len(oracleQuantifiers))]
	case 2:
		return "(?i:" + oracleExpression(rng, depth-1) + ")"
	case 3:
		return "(" + oracleExpression(rng, depth-1) + ")"
	default:
		return oracleExpression(rng, depth-1) + oracleExpression(rng, depth-1)
	}
}

// checkOracle compiles the expression as a one-rule engine and requires
// the prefilter, the anchor plan and the matcher to return what FindAll
// returns.
func checkOracle(t testing.TB, re *regexp.Regexp, texts []string) {
	m, err := compileMatcher(re)
	if err != nil {
		t.Fatal(err)
	}
	e := &Engine{rules: []compiledRule{{pattern: re, matcher: m}}}
	e.compilePrepass()
	r := &e.rules[0]
	for _, text := range texts {
		for _, limit := range []int{-1, 0, 1, 3} {
			want := re.FindAllStringSubmatchIndex(text, limit)
			s, err := e.prepare(text, &domain.WorkBudget{})
			if err != nil {
				t.Fatal(err)
			}
			got, err := r.matcher.find(text, s, limit, &domain.WorkBudget{})
			if err != nil {
				t.Fatal(err)
			}
			if !r.matcher.possible(text, s) && len(want) > 0 {
				t.Fatalf("%q on %q: the prefilter rules out %v", re, text, want)
			}
			if !reflect.DeepEqual(got, want) {
				t.Fatalf("%q on %q limit %d: matcher %v, FindAll %v", re, text, limit, got, want)
			}
			if r.anchorPlan != nil && s.validUTF8 {
				planned, complete, err := r.anchorPlan.find(text, s, limit, &domain.WorkBudget{})
				if err != nil {
					t.Fatal(err)
				}
				if complete && !reflect.DeepEqual(planned, want) && !(len(planned) == 0 && len(want) == 0) {
					t.Fatalf("%q on %q limit %d: anchor plan %v, FindAll %v", re, text, limit, planned, want)
				}
			}
			e.pool.Put(s)
		}
	}
}

// oracleTexts surrounds generated matches with word, digit, Unicode and
// invalid UTF-8 context, and repeats them.
func oracleTexts(rng *rand.Rand, parsed *syntax.Regexp) []string {
	var texts []string
	for i := range 12 {
		x := exampleMatch(parsed, rng)
		switch i % 4 {
		case 0:
			x = "a1" + x + "2b"
		case 1:
			x = "Kſé\n" + x + "中1"
		case 2:
			x += " " + x + x
		default:
			x = "\xff" + x
		}
		texts = append(texts, x)
	}
	return texts
}

func TestGeneratedExpressionsMatchFindAll(t *testing.T) {
	n := 20000
	if testing.Short() {
		n = 2000
	}
	rng := rand.New(rand.NewSource(721))
	for range n {
		pattern := oracleExpression(rng, 3)
		re, err := regexp.Compile(pattern)
		if err != nil {
			continue
		}
		parsed, err := syntax.Parse(pattern, syntax.Perl)
		if err != nil {
			t.Fatal(err)
		}
		checkOracle(t, re, oracleTexts(rng, parsed))
	}
}

func TestExpressionFeaturesMatchFindAll(t *testing.T) {
	texts := []string{"ab12\nac3", "a\nb", "Ké123 ſÉ2", "abcd abc acd", "aaaaab", "ABCD abcd", "a1aba22", "000a0123", "éabcd中", "\xffabcd", "",
		"TimeZone: PST, time_zone=EST tz CET", "Mr. John Smith, ms Anna Lee, MRS. K", "x-api-key: Zx9QmW4tLr8vKp2N"}
	for _, pattern := range []string{
		`(?m)^(ab|ac)[0-9]{1,3}$`, `(?s)(a|ab).{0,3}?(b)`, `(?i)(K|k|ſ|s)(?:é|É)?[0-9]{1,3}`, `\b(?:a|ab)(?:c|cd)\b`,
		`(a*?)(b?)`, `(?i:ab)(?-i:CD)`, `((?:a[12]|ab){1,3}?)([0-9]?)`, `(?:[0-9]+|a(?:b|c))[0-9]?`,
		`(?:^|[^\pL])(?i:time[ _-]?zone|tz)[ \t]*[:=]?[ \t]*(?P<zone>PST|EST|CET)`,
		`(?i:(?:mrs?\.?|ms\.?)[ ]+)(?P<value>[A-Z][a-z]+(?: [A-Z][a-z]+)?)`,
		`(?i)(?:x-)?(?:api|auth)-?key: ?([A-Za-z0-9]{8,})`, `(?:ab|ac){0,4}x?`, `(?:)a|b(?:)`,
	} {
		checkOracle(t, regexp.MustCompile(pattern), texts)
	}
}

func FuzzGeneratedExpressionsMatchFindAll(f *testing.F) {
	for seed := range int64(16) {
		f.Add(seed, "a1 TimeZone tz Kſé ab12 中 \xff")
	}
	f.Fuzz(func(t *testing.T, seed int64, text string) {
		rng := rand.New(rand.NewSource(seed))
		pattern := oracleExpression(rng, 3)
		re, err := regexp.Compile(pattern)
		if err != nil {
			return
		}
		parsed, err := syntax.Parse(pattern, syntax.Perl)
		if err != nil {
			t.Fatal(err)
		}
		checkOracle(t, re, append(oracleTexts(rng, parsed), text))
	})
}
