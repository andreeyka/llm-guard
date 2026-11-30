package inspector

import (
	"cmp"
	"context"
	"github.com/andreeyka/llm-guard/console"

	"github.com/andreeyka/llm-guard/console/endpoints"
	"github.com/andreeyka/llm-guard/console/evaluation"
	"github.com/andreeyka/llm-guard/console/journal"
	"github.com/andreeyka/llm-guard/engine"
)

type replayCounts struct {
	Available bool `json:"available"`
	Flows     int  `json:"flows"`
	Fields    int  `json:"fields"`
	Skipped   int  `json:"skipped"`
	Partial   bool `json:"partial"`
	// SkipReasons counts skipped flows by cause: original_unavailable for a
	// missing or truncated original, else the engine's refusal code, such as
	// invalid_input for a request whose parts the walker does not know.
	SkipReasons map[string]int `json:"skip_reasons,omitempty"`
}

func (c *replayCounts) skip(reason string) {
	c.Skipped++
	if c.SkipReasons == nil {
		c.SkipReasons = map[string]int{}
	}
	c.SkipReasons[reason]++
}

type replayFindings struct {
	masked, observed []engine.Finding
}

func split(fs []engine.Finding) replayFindings {
	var out replayFindings
	for _, f := range fs {
		if f.Observed {
			out.observed = append(out.observed, f)
		} else {
			out.masked = append(out.masked, f)
		}
	}
	return out
}

// requestDocument is a journaled request as the engine walks it. The proxy
// journals only generation requests: other operations are refused at admission.
func requestDocument(rec journal.Record) (engine.Document, string) {
	return engine.Document{Format: engine.Format(rec.Format), Operation: engine.Generate, Body: []byte(rec.OriginalRequest.Text)},
		cmp.Or(rec.Endpoint, endpoints.CompatibleID)
}

// replayCapture lets replay return field text: backtest requires reveal.
var replayCapture = engine.CapturePolicy{Mode: engine.CaptureOriginals, MaxBodyBytes: journal.BodyLimit, MaxFindings: journal.HitLimit, IncludeFindingValues: true}

// compareReplay asks the engine to walk the saved request once and evaluate
// both pinned policies on the same fields.
func (h handlers) compareReplay(ctx context.Context, rec journal.Record, current, against *engine.Policy, observe bool, counts *replayCounts,
	visit func(flow, path, text string, old, next replayFindings)) error {
	doc, endpoint := requestDocument(rec)
	res, err := h.eval.Evaluate(ctx, current, engine.EvaluationRequest{Kind: engine.EvaluateReplay, Capture: replayCapture,
		Replay: &engine.ReplayRequest{Against: against, Document: doc, EndpointID: endpoint, IncludeObserve: observe}})
	if err != nil {
		return err
	}
	r := res.Replay
	if len(r.Current) != len(r.Against) {
		counts.Partial = true
		return nil
	}
	for i, old := range r.Current {
		next := r.Against[i]
		if !old.Coverage.Complete || !next.Coverage.Complete || old.Field.Path != next.Field.Path {
			counts.Partial = true
			continue
		}
		counts.Fields++
		visit(rec.ID, old.Field.Path, old.Field.Text, split(old.Findings), split(next.Findings))
	}
	return nil
}

// replay compares both policies on the saved requests using the inspector's
// privacy-filtered reader. An evaluation failure other than a budget stop on
// one flow ends the replay with that error.
func (h handlers) replay(ctx context.Context, limit int, current, against *engine.Policy, observe bool,
	visit func(flow, path, text string, old, next replayFindings)) (replayCounts, error) {
	var out replayCounts
	if h.hideReplay || h.reader == nil {
		return out, nil
	}
	if limit <= 0 {
		limit = 200
	}
	limit = min(limit, maxBacktest)
	ctx, cancel := context.WithTimeout(ctx, backtestBudget)
	defer cancel()
	if h.replaySlots != nil {
		select {
		case h.replaySlots <- struct{}{}:
			defer func() { <-h.replaySlots }()
		case <-ctx.Done():
			return out, &console.ServiceError{Kind: console.ErrUnavailable, Message: "journal replays are busy; retry later"}
		}
	}
	cursor := ""
	for out.Flows+out.Skipped < limit {
		page, err := h.reader.Flows(ctx, journal.FlowQuery{Limit: min(journal.MaxPage, limit-out.Flows-out.Skipped), Cursor: cursor})
		if err != nil {
			if ctx.Err() != nil {
				out.Partial = true
				return out, nil
			}
			return out, err
		}
		for _, row := range page.Items {
			if ctx.Err() != nil {
				out.Partial = true
				return out, nil
			}
			rec, err := h.reader.Flow(ctx, row.ID)
			if ctx.Err() != nil {
				out.Partial = true
				return out, nil
			}
			body := rec.OriginalRequest
			if err != nil || !body.Available || body.Truncated || body.Text == "" {
				out.skip("original_unavailable")
				continue
			}
			if err := h.compareReplay(ctx, rec, current, against, observe, &out, visit); err != nil {
				if f := evaluation.Fault(err); f != nil && f.Code != "not_implemented" && ctx.Err() == nil {
					// A body the engine cannot parse or finish within budget.
					out.skip(f.Code)
					continue
				}
				if ctx.Err() != nil {
					out.Partial = true
					return out, nil
				}
				return out, err
			}
			out.Available = true
			out.Flows++
		}
		if page.Next == "" {
			break
		}
		cursor = page.Next
	}
	return out, nil
}
