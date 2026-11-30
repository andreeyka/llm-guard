package engine

import (
	"cmp"
	"context"
	"fmt"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/andreeyka/llm-guard/engine/internal/detect"
	"github.com/andreeyka/llm-guard/engine/internal/domain"
	"github.com/andreeyka/llm-guard/engine/internal/protocol"
)

// TestRuleCostProfile prints what each rule costs on the masking corpora,
// as Engine.Costs reports it. Every field is timed: empty calls precede it
// until it is the sampled call. LLMGUARD_RULE_PROFILE sets the number of
// rounds; each rule shows its fastest round, which filters out the noise of
// a shared machine.
//
//	LLMGUARD_RULE_PROFILE=5 go test . -run TestRuleCostProfile -v -count=1
//
// LLMGUARD_RULE_PROFILE_KIND=ru profiles one corpus.
func TestRuleCostProfile(t *testing.T) {
	rounds, _ := strconv.Atoi(os.Getenv("LLMGUARD_RULE_PROFILE"))
	if rounds <= 0 {
		t.Skip("set LLMGUARD_RULE_PROFILE to a number of rounds to profile rule costs")
	}
	ctx := context.Background()
	for _, kind := range []corpusKind{corpusCode, corpusLogs, corpusRussian} {
		if only := os.Getenv("LLMGUARD_RULE_PROFILE_KIND"); only != "" && only != string(kind) {
			continue
		}
		for _, kib := range []int{100, 1600} {
			body := corpusRequest(kind, kib<<10)
			for _, role := range []string{"enforce", "observe"} {
				best := map[domain.RuleID]detect.RuleCost{}
				fastest := time.Duration(-1)
				for range rounds {
					total, costs := profileRules(t, ctx, body, role == "observe")
					if fastest < 0 || total < fastest {
						fastest = total
					}
					for _, c := range costs {
						if old, ok := best[c.Rule]; !ok || c.NS < old.NS {
							best[c.Rule] = c
						}
					}
				}
				costs := slices.Collect(func(yield func(detect.RuleCost) bool) {
					for _, c := range best {
						if !yield(c) {
							return
						}
					}
				})
				slices.SortFunc(costs, func(a, b detect.RuleCost) int { return cmp.Compare(b.NS, a.NS) })
				var ruleNS int64
				for _, c := range costs {
					ruleNS += c.NS
				}
				var out strings.Builder
				fmt.Fprintf(&out, "%s %dKiB %s: detect %v, rules %v, %d rules ran\n", kind, kib, role, fastest.Round(time.Millisecond), time.Duration(ruleNS).Round(time.Millisecond), len(costs))
				for i, c := range costs {
					if i == 25 {
						break
					}
					fmt.Fprintf(&out, "  %-40s %8.2f ms %5.1f%% candidates=%d\n", c.Rule, float64(c.NS)/1e6, 100*float64(c.NS)/float64(ruleNS), c.Candidates)
				}
				t.Log("\n" + out.String())
			}
		}
	}
}

// profileRules runs every field of body through a fresh engine once and
// returns the Detect time and the costs of the rules.
func profileRules(t *testing.T, ctx context.Context, body []byte, observe bool) (time.Duration, []detect.RuleCost) {
	p, err := Compile(ctx, PolicySpec{Budget: DefaultBudget()})
	if err != nil {
		t.Fatal(err)
	}
	engine := p.set.Engine
	if observe {
		engine = engine.Observer()
	}
	var total time.Duration
	err = protocol.VisitJSON(body, func(f protocol.Field) error {
		for calls, _ := engine.Costs(); calls%detect.CostSample != 0; calls++ {
			if _, err := engine.Detect(ctx, ""); err != nil {
				return err
			}
		}
		start := time.Now()
		_, err := engine.DetectField(ctx, f.Text, new(domain.WorkBudget), detect.FieldContext{Endpoint: "anthropic-messages", Path: f.Path, Key: f.Key, Structure: f.Structure})
		total += time.Since(start)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	_, costs := engine.Costs()
	return total, costs
}
