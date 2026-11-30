package detect

import (
	"fmt"
	"math/rand"
	"regexp"
	"regexp/syntax"
	"runtime"
	"strings"
	"testing"
)

// The side cache names sides by the addresses of their expression nodes.
// The tree of one rule is garbage once its plan is built, and a later tree
// can be allocated at the same address; a cache that let its nodes go
// would hand the later expression the side of the earlier one. Found in
// review of S14b: (?:а{12})* got the side of another repetition and cut
// the match short, which would leave the tail of a value unmasked.

// TestSideCacheSurvivesGC compiles independent expressions into one cache
// with a collection before each, as the review did.
func TestSideCacheSurvivesGC(t *testing.T) {
	e := &Engine{}
	text := strings.Repeat("а", 40)
	var m sideMachine
	n := 1000
	if testing.Short() {
		n = 300
	}
	for i := range n {
		runtime.GC()
		pattern := fmt.Sprintf("(?:а{%d})*", i%17+1)
		n, err := syntax.Parse(pattern, syntax.Perl)
		if err != nil {
			t.Fatal(err)
		}
		x := e.compileSide([]*syntax.Regexp{n}, false)
		got, _, _ := x.longest(text, 0, false, 1000, &m)
		re := regexp.MustCompile(`\A(?:` + pattern + `)`)
		re.Longest()
		if want := re.FindStringIndex(text)[1]; got != want {
			t.Fatalf("iteration %d %s: side matched %d bytes, want %d (cache %d entries)", i, pattern, got, want, len(e.sideExpressions))
		}
	}
}

// sideCacheEngine is shared by fuzz runs so the cache outlives many trees.
var sideCacheEngine = &Engine{}

// checkSideCache builds the sides of every exact witness of generated
// expressions through the shared cache, collecting garbage between them,
// and requires each to match like a side built without the cache.
func checkSideCache(t *testing.T, rng *rand.Rand, extra string) {
	var m sideMachine
	for range 8 {
		runtime.GC()
		pattern := "(?:" + oracleExpression(rng, 2) + ")*(?:ключ|ab)(?:" + oracleExpression(rng, 2) + ")*"
		parsed, err := syntax.Parse(pattern, syntax.Perl)
		if err != nil {
			continue
		}
		texts := append(oracleTexts(rng, parsed), extra)
		w, _ := requiredWitnesses(parsed)
		for _, a := range w {
			if !a.nodes.exact {
				continue
			}
			for _, left := range []bool{true, false} {
				nodes := a.nodes.right
				if left {
					nodes = a.nodes.left
				}
				cached, fresh := sideCacheEngine.compileSide(nodes, left), buildSide(nodes, left)
				if (cached == nil) != (fresh == nil) {
					t.Fatalf("%q left=%v: cached side %v, fresh %v", pattern, left, cached != nil, fresh != nil)
				}
				if fresh == nil {
					continue
				}
				for _, text := range texts {
					for _, at := range []int{0, len(text) / 2, len(text)} {
						for at > 0 && at < len(text) && text[at]&0xC0 == 0x80 {
							at--
						}
						got, _, _ := cached.longest(text, at, left, len(text)+1, &m)
						want, _, _ := fresh.longest(text, at, left, len(text)+1, &m)
						if got != want {
							t.Fatalf("%q left=%v on %q at %d: cached side %d, fresh %d", pattern, left, text, at, got, want)
						}
					}
				}
			}
		}
	}
}

func TestSideCacheAcrossCollections(t *testing.T) {
	n := 100
	if testing.Short() {
		n = 20
	}
	rng := rand.New(rand.NewSource(1430))
	for range n {
		checkSideCache(t, rng, "")
	}
}

func FuzzSideCacheAcrossCollections(f *testing.F) {
	for seed := range int64(8) {
		f.Add(seed, "ключ ab аааа ключ")
	}
	f.Fuzz(func(t *testing.T, seed int64, text string) {
		checkSideCache(t, rand.New(rand.NewSource(seed)), text)
	})
}
