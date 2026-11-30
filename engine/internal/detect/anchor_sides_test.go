package detect

import (
	"math/rand"
	"regexp"
	"regexp/syntax"
	"sync"
	"testing"
	"unicode/utf8"
)

// TestSideMachineMatchesRegexp holds the side machine and the reversal to
// the Go regexp: read forward, the longest match is what a leftmost-longest
// \A(?:x) finds; read backwards with the reversed expression, it is the
// longest suffix ending at the position that x matches in full. A limit
// either yields the same answer or reports that it was exhausted. Each
// expression also runs with a one-state cache, where every later state is
// built per step, and from four goroutines sharing one cache.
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
		uncached := []*sideExpr{newSideExpr(parsed), newSideExpr(reversed(parsed))}
		for _, x := range uncached {
			x.stateCap = 1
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
				checkSide(t, pattern, text, at, false, uncached[0], &m, want)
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
				checkSide(t, pattern, text, at, true, uncached[1], &m, want)
				checked++
			}
		}
	}
	if checked < n {
		t.Fatalf("only %d positions checked", checked)
	}
}

func TestSideMachineConcurrent(t *testing.T) {
	parsed, err := syntax.Parse(`(?i:[a-f0-9]*:[.a-f0-9]*|к[а-я]+)(?:, ?[a-z]+)*`, syntax.Perl)
	if err != nil {
		t.Fatal(err)
	}
	prefix := regexp.MustCompile(`\A(?:` + parsed.String() + `)`)
	prefix.Longest()
	texts := []string{"fe80::1, ab, cd x", "Кот, a,b", "DEAD:BEEF.12,zz", "к", "ABC", ", ab"}
	x := newSideExpr(parsed)
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			var m sideMachine
			for range 200 {
				for _, text := range texts {
					want := -1
					if loc := prefix.FindStringIndex(text); loc != nil {
						want = loc[1]
					}
					if got, _, _ := x.longest(text, 0, false, len(text)+1, &m); got != want {
						t.Errorf("%q: %d, want %d", text, got, want)
						return
					}
				}
			}
		})
	}
	wg.Wait()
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
