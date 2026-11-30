package detect

import (
	"math/rand"
	"regexp"
	"regexp/syntax"
	"testing"
	"unicode/utf8"
)

// TestSideMachineMatchesRegexp holds the side machine and the reversal to
// the Go regexp: read forward, the longest match is what a leftmost-longest
// \A(?:x) finds; read backwards with the reversed expression, it is the
// longest suffix ending at the position that x matches in full. A limit
// either yields the same answer or reports that it was exhausted.
func TestSideMachineMatchesRegexp(t *testing.T) {
	n := 3000
	if testing.Short() {
		n = 500
	}
	rng := rand.New(rand.NewSource(1408))
	var m sideMachine
	checked := 0
	for range n {
		pattern := oracleExpression(rng, 3)
		parsed, err := syntax.Parse(pattern, syntax.Perl)
		if err != nil || sideAssertion(parsed) {
			continue
		}
		forward, backward := newSideExpr(parsed), newSideExpr(reversed(parsed))
		if forward == nil || backward == nil {
			t.Fatalf("%q: no side machine", pattern)
		}
		prefix := regexp.MustCompile(`\A(?:` + pattern + `)`)
		prefix.Longest()
		whole := regexp.MustCompile(`\A(?:` + pattern + `)\z`)
		for _, text := range oracleTexts(rng, parsed) {
			for range 4 {
				at := rng.Intn(len(text) + 1)
				for at > 0 && at < len(text) && !utf8.RuneStart(text[at]) {
					at--
				}
				want := -1
				if loc := prefix.FindStringIndex(text[at:]); loc != nil {
					want = loc[1]
				}
				checkSide(t, pattern, text, at, false, forward, &m, want)
				want = -1
				for i := at; ; {
					if whole.MatchString(text[i:at]) {
						want = at - i
					}
					if i == 0 {
						break
					}
					_, k := utf8.DecodeLastRuneInString(text[:i])
					i -= k
				}
				checkSide(t, pattern, text, at, true, backward, &m, want)
				checked++
			}
		}
	}
	if checked < n {
		t.Fatalf("only %d positions checked", checked)
	}
}

func checkSide(t *testing.T, pattern, text string, at int, left bool, x *sideExpr, m *sideMachine, want int) {
	t.Helper()
	got, _, exhausted := x.longest(text, at, left, len(text)+1, m)
	if exhausted || got != want {
		t.Fatalf("%q on %q at %d left=%v: side machine %d (exhausted %v), regexp %d", pattern, text, at, left, got, exhausted, want)
	}
	for limit := range 6 {
		got, read, exhausted := x.longest(text, at, left, limit, m)
		if read > limit || !exhausted && got != want {
			t.Fatalf("%q on %q at %d left=%v limit %d: %d read %d exhausted %v, want %d", pattern, text, at, left, limit, got, read, exhausted, want)
		}
	}
}
