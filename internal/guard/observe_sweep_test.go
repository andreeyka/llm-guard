package guard

import (
	"testing"

	"github.com/andreeyka/llm-guard/engine"
)

// On the generated corpora every observed finding names, as CoveredBy, the
// first applied request finding that overlaps it, as the pairwise loop the
// sweep replaced did; the engine's events carry both lists in full.
func TestObserveRulesCoverageOnCorpus(t *testing.T) {
	rec := &recorder{}
	capture := engine.CapturePolicy{Mode: engine.CaptureMetadata, MaxFindings: 1 << 20}
	a := newAddon(t, fixtureConfig(t), fixtureRules(t), Services{Journal: rec, Capture: capture})
	for _, kind := range []corpusKind{corpusCode, corpusLogs} {
		f := startTurn(a, "/v1/messages", string(corpusRequest(kind, 256<<10)))
		if x := a.flow(f); x == nil || x.status != statusMasked {
			t.Fatalf("%s: not masked", kind)
		}
		a.FlowFinished(f, 0, false)
		ev := rec.event(t, f)
		var applied, observed []engine.Finding
		for _, h := range ev.Findings {
			if h.Observed {
				observed = append(observed, h)
			} else if h.Direction == "request" {
				applied = append(applied, h)
			}
		}
		if len(observed) == 0 || uint64(len(observed)) != ev.ObservedFindings || uint64(len(applied)) != ev.RequestFindings {
			t.Fatalf("%s: %d observed, %d applied of %d/%d", kind, len(observed), len(applied), ev.ObservedFindings, ev.RequestFindings)
		}
		covered := 0
		for _, o := range observed {
			want := ""
			for _, m := range applied {
				if m.Source.Start < o.Source.End && o.Source.Start < m.Source.End {
					want = m.RuleID
					break
				}
			}
			if o.CoveredBy != want {
				t.Fatalf("%s: %s covered by %q, pairwise %q", kind, o.ID, o.CoveredBy, want)
			}
			if want != "" {
				covered++
			}
		}
		if covered == 0 {
			t.Fatalf("%s: nothing covered", kind)
		}
		t.Logf("%s: %d observed, %d covered, %d applied", kind, len(observed), covered, len(applied))
	}
}
