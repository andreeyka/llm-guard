package policyctl

import (
	"cmp"
	"context"
	"errors"
	"slices"
	"time"

	"github.com/andreeyka/llm-guard/console"
	"github.com/andreeyka/llm-guard/console/endpoints"
	"github.com/andreeyka/llm-guard/console/journal"
	"github.com/andreeyka/llm-guard/console/policystore"
	"github.com/andreeyka/llm-guard/engine"
)

// FlowReader reads journaled flows for backtests (*journal.Store and the
// inspector's privacy views implement it).
type FlowReader interface {
	Flows(context.Context, journal.FlowQuery) (journal.FlowPage, error)
	Flow(context.Context, string) (journal.Record, error)
}

// Backtest limits.
const (
	maxBacktestFlows    = 500
	maxBacktestExamples = 50
	backtestBudget      = 30 * time.Second
	snippetContext      = 40
)

// replayCapture lets replay return field text: backtests require reveal.
var replayCapture = engine.CapturePolicy{Mode: engine.CaptureOriginals, MaxBodyBytes: journal.BodyLimit, MaxFindings: journal.HitLimit, IncludeFindingValues: true}

// BacktestCustomRule replays the latest journaled requests (at most limit)
// against the current default policy and against the policy with r, and
// reports the per-rule hit changes and example spans that were added or
// removed. The reader decides what is visible: without stored originals
// nothing replays and Reason says so.
func (c *Controller) BacktestCustomRule(ctx context.Context, r policystore.CustomRule, flows FlowReader, limit int) (console.BuilderBacktest, error) {
	out := console.BuilderBacktest{Deltas: []console.BacktestDelta{}, Examples: []console.BacktestExample{}}
	if limit <= 0 {
		limit = 200
	}
	if limit > maxBacktestFlows {
		return out, &console.ServiceError{Kind: console.ErrInvalid, Field: "limit", Message: "limit must be at most 500"}
	}
	if _, err := policystore.CompileRecipe(r); err != nil {
		return out, mapError(err)
	}
	if flows == nil {
		out.Reason = "journal_unavailable"
		return out, nil
	}
	current := c.Current().DefaultPolicy
	candidate, err := c.CandidatePolicy(ctx, r)
	if err != nil {
		return out, mapError(err)
	}
	ctx, cancel := context.WithTimeout(journal.WithOriginals(ctx), backtestBudget)
	defer cancel()
	before, after := map[string]int64{}, map[string]int64{}
	cursor := ""
	skipped := 0
	for out.ScannedFlows+skipped < limit {
		page, err := flows.Flows(ctx, journal.FlowQuery{Limit: min(journal.MaxPage, limit-out.ScannedFlows-skipped), Cursor: cursor})
		if err != nil {
			if ctx.Err() != nil {
				out.Partial = true
				break
			}
			return out, mapError(err)
		}
		for _, row := range page.Items {
			if ctx.Err() != nil {
				out.Partial = true
				break
			}
			rec, err := flows.Flow(ctx, row.ID)
			body := rec.OriginalRequest
			if err != nil || !body.Available || body.Truncated || body.Text == "" {
				skipped++
				continue
			}
			doc := engine.Document{Format: engine.Format(rec.Format), Operation: engine.Generate, Body: []byte(body.Text)}
			res, err := c.Evaluate(ctx, current, engine.EvaluationRequest{Kind: engine.EvaluateReplay, Capture: replayCapture,
				Replay: &engine.ReplayRequest{Against: candidate, Document: doc, EndpointID: cmp.Or(rec.Endpoint, endpoints.CompatibleID)}})
			if err != nil {
				var f *engine.Fault
				if errors.As(err, &f) && ctx.Err() == nil {
					skipped++
					continue
				}
				out.Partial = true
				break
			}
			out.ScannedFlows++
			rp := res.Replay
			if len(rp.Current) != len(rp.Against) {
				out.Partial = true
				continue
			}
			for i, old := range rp.Current {
				next := rp.Against[i]
				if old.Field.Path != next.Field.Path {
					out.Partial = true
					continue
				}
				oldF, newF := masked(old.Findings), masked(next.Findings)
				for _, f := range oldF {
					before[f.RuleID]++
					if !containsFinding(newF, f) {
						out.RemovedHits++
						addExample(&out, rec.ID, old.Field.Path, old.Field.Text, f, "removed")
					}
				}
				for _, f := range newF {
					after[f.RuleID]++
					if !containsFinding(oldF, f) {
						out.AddedHits++
						addExample(&out, rec.ID, next.Field.Path, next.Field.Text, f, "added")
					}
				}
			}
		}
		if page.Next == "" || out.Partial {
			break
		}
		cursor = page.Next
	}
	if out.ScannedFlows == 0 && skipped > 0 {
		out.Reason = "originals_unavailable"
	}
	ids := map[string]bool{r.ID: true}
	for id := range before {
		ids[id] = true
	}
	for id := range after {
		ids[id] = true
	}
	for _, id := range slices.Sorted(func(yield func(string) bool) {
		for id := range ids {
			if !yield(id) {
				return
			}
		}
	}) {
		if id == r.ID || before[id] != after[id] {
			out.Deltas = append(out.Deltas, console.BacktestDelta{RuleID: id, BeforeCount: before[id], AfterCount: after[id]})
		}
	}
	return out, nil
}

func masked(fs []engine.Finding) []engine.Finding {
	out := fs[:0:0]
	for _, f := range fs {
		if !f.Observed {
			out = append(out, f)
		}
	}
	return out
}

func spanOf(f engine.Finding) (engine.Span, bool) {
	switch {
	case f.Decoded != nil:
		return *f.Decoded, true
	case f.Source != nil:
		return *f.Source, true
	}
	return engine.Span{}, false
}

func containsFinding(list []engine.Finding, f engine.Finding) bool {
	s, ok := spanOf(f)
	for _, g := range list {
		t, tok := spanOf(g)
		if g.RuleID == f.RuleID && ok == tok && s == t {
			return true
		}
	}
	return false
}

// addExample records one changed span with context.
func addExample(out *console.BuilderBacktest, flow, path, text string, f engine.Finding, kind string) {
	if len(out.Examples) >= maxBacktestExamples {
		return
	}
	s, ok := spanOf(f)
	if !ok || s.Start < 0 || s.End > len(text) || s.Start > s.End {
		return
	}
	from := max(0, s.Start-snippetContext)
	to := min(len(text), s.End+snippetContext)
	for from > 0 && !utf8Start(text[from]) {
		from--
	}
	for to < len(text) && !utf8Start(text[to]) {
		to++
	}
	out.Examples = append(out.Examples, console.BacktestExample{FlowID: flow, Path: path, RuleID: f.RuleID,
		Before: text[from:s.Start], Text: text[s.Start:s.End], After: text[s.End:to], Kind: kind})
}

func utf8Start(b byte) bool { return b&0xC0 != 0x80 }

// Costs reports the sampled rule costs of the default policy since it was
// compiled.
func (c *Controller) Costs() console.Costs {
	b := c.Current()
	rc := b.DefaultPolicy.Costs()
	out := console.Costs{Since: b.CompiledAt.UTC(), SampleRate: rc.SampleRate, Calls: rc.Calls, ObserveCalls: rc.ObserveCalls, Rules: []console.RuleCost{}}
	for _, r := range rc.Rules {
		if r.Rule == placeholderRule {
			continue
		}
		mode := policystore.ActionEnforce
		if r.Observe {
			mode = policystore.ActionObserve
		}
		out.Rules = append(out.Rules, console.RuleCost{Rule: r.Rule, Mode: mode, Scans: r.Scans, NS: r.NS, Candidates: r.Candidates})
	}
	return out
}
