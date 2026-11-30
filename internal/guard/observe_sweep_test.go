package guard

import (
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
