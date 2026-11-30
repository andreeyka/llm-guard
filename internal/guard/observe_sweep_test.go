package guard

import (
	"math/rand/v2"
	"slices"
	"testing"

	"github.com/andreeyka/llm-guard/engine/domain"
)

// quadraticCoveredBy is the pairwise comparison coverObserved replaced.
func quadraticCoveredBy(observed, applied []domain.Occurrence) []domain.RuleID {
	covered := make([]domain.RuleID, len(observed))
	for i, o := range observed {
		for _, m := range applied {
			if m.Direction == o.Direction && m.Source.Start < o.Source.End && o.Source.Start < m.Source.End {
				covered[i] = m.RuleID
				break
			}
		}
	}
	return covered
}

func coveredBy(observed []domain.Occurrence) []domain.RuleID {
	out := make([]domain.RuleID, len(observed))
	for i, o := range observed {
		out[i] = o.CoveredBy
	}
	return out
}

func randomOccurrences(r *rand.Rand, n int, prefix string, sorted bool) []domain.Occurrence {
	out := make([]domain.Occurrence, n)
	for i := range out {
		start := domain.ByteOffset(r.IntN(400))
		out[i] = domain.Occurrence{
			RuleID:    domain.RuleID(prefix + string(rune('a'+i%26)) + string(rune('a'+i/26%26))),
			Direction: []string{"request", "response"}[r.IntN(2)],
			Source:    domain.Span{Start: start, End: start + domain.ByteOffset(r.IntN(30))},
		}
	}
	if sorted {
		// Applied occurrences come sorted by source start, ties in any order.
		slices.SortStableFunc(out, func(a, b domain.Occurrence) int { return int(a.Source.Start) - int(b.Source.Start) })
	}
	return out
}

// The sweep names the same covering rule as the pairwise loop, including
// overlapping applied spans, empty spans, ties and unsorted observed hits.
func TestCoverObservedMatchesPairwise(t *testing.T) {
	r := rand.New(rand.NewPCG(7, 11))
	for round := range 3000 {
		applied := randomOccurrences(r, r.IntN(40), "m", true)
		observed := randomOccurrences(r, r.IntN(40), "o", round%2 == 0)
		want := quadraticCoveredBy(observed, applied)
		coverObserved(observed, applied)
		if got := coveredBy(observed); !slices.Equal(got, want) {
			t.Fatalf("round %d: got %v want %v", round, got, want)
		}
	}
}

// On the generated corpora the proxy's observe pass reports what the
// pairwise loop reported.
func TestObserveRulesCoverageOnCorpus(t *testing.T) {
	a, _ := fixtureAddon(t)
	for _, kind := range []corpusKind{corpusCode, corpusLogs} {
		f := startTurn(a, "/v1/messages", string(corpusRequest(kind, 256<<10)))
		x := a.flow(f)
		if x == nil || x.status != "masked" || len(x.turn.Observed) == 0 {
			t.Fatalf("%s: no observed hits", kind)
		}
		got := coveredBy(x.turn.Observed)
		want := quadraticCoveredBy(x.turn.Observed, x.turn.Occurrences)
		covered := 0
		for _, id := range got {
			if id != "" {
				covered++
			}
		}
		if !slices.Equal(got, want) || covered == 0 {
			t.Fatalf("%s: covered %d, sweep and pairwise differ", kind, covered)
		}
		t.Logf("%s: %d observed, %d covered, %d applied", kind, len(got), covered, len(x.turn.Occurrences))
		a.RequestError(f, nil)
	}
}
