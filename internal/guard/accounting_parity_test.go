package guard

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"llm-guard/internal/config"
	"llm-guard/internal/domain"
	"llm-guard/internal/rulesmgr"
	"llm-guard/internal/state"
)

// Measured accounting uses the same fast matcher as legacy accounting, so
// both must find exactly the same occurrences on one corpus.
func TestMeasuredAccountingFindsWhatLegacyFinds(t *testing.T) {
	m, err := rulesmgr.New(t.TempDir(), false)
	if err != nil {
		t.Fatal(err)
	}
	limits := map[string]string{
		"legacy":   "{accounting: legacy, max_scan_bytes: 4000000000, max_input_tokens: 4096, max_candidates: 100000000}",
		"measured": "{accounting: measured, max_scan_bytes: 4000000000, max_input_tokens: 4096, max_candidates: 100000000, max_item_hash_bytes: 1000000000, max_field_hash_bytes: 1000000000, max_new_text_bytes: 1000000000, max_occurrences: 100000000, max_output_bytes: 1000000000}",
	}
	for _, kind := range []corpusKind{corpusCode, corpusLogs} {
		body := corpusRequest(kind, 1600<<10)
		sets := map[string]map[string]bool{}
		for acct, work := range limits {
			cfg, err := config.Read(strings.NewReader("on_unsupported: block\nwork: " + work))
			if err != nil {
				t.Fatal(err)
			}
			a := New(cfg, m, state.NewMemoryHistory(time.Hour, time.Now), domain.SessionKey{})
			f := startTurn(a, "/v1/messages", string(body))
			x := a.flow(f)
			if x == nil || x.status != "masked" {
				t.Fatalf("%s %s: not masked", acct, kind)
			}
			set := map[string]bool{}
			for _, o := range append(x.turn.Occurrences, x.turn.Observed...) {
				set[fmt.Sprintf("%s|%s|%d-%d|%t", o.RuleID, o.Type, o.Source.Start, o.Source.End, o.Observed)] = true
			}
			sets[acct] = set
			a.RequestError(f, nil)
		}
		onlyLegacy, onlyMeasured := 0, 0
		for k := range sets["legacy"] {
			if !sets["measured"][k] {
				onlyLegacy++
			}
		}
		for k := range sets["measured"] {
			if !sets["legacy"][k] {
				onlyMeasured++
			}
		}
		t.Logf("%s 1600 KiB: legacy=%d measured=%d only-legacy=%d only-measured=%d", kind, len(sets["legacy"]), len(sets["measured"]), onlyLegacy, onlyMeasured)
		if onlyLegacy+onlyMeasured != 0 || len(sets["legacy"]) == 0 {
			t.Fatalf("%s: finding sets differ", kind)
		}
	}
}
