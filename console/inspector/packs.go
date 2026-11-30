package inspector

import (
	"context"
	"github.com/andreeyka/llm-guard/console/evaluation"
	"github.com/andreeyka/llm-guard/engine"
	"maps"
	"net/http"
	"slices"

	"github.com/andreeyka/llm-guard/console/rulesmgr"
	"github.com/andreeyka/llm-guard/engine/catalog"
	"github.com/andreeyka/llm-guard/engine/domain"
)

type packRuleChange struct {
	Rule         domain.RuleID     `json:"rule"`
	Change       string            `json:"change"`
	Fields       []string          `json:"fields,omitempty"`
	BeforeAction domain.RuleAction `json:"before_action,omitempty"`
	AfterAction  domain.RuleAction `json:"after_action,omitempty"`
}

func packDiff(before, after *rulesmgr.Snapshot) ([]packRuleChange, error) {
	ids := slices.AppendSeq(slices.Collect(maps.Keys(before.RuleYAML)), maps.Keys(after.RuleYAML))
	slices.Sort(ids)
	rows := []packRuleChange{}
	for _, id := range slices.Compact(ids) {
		if before.RuleYAML[id] == after.RuleYAML[id] {
			continue
		}
		was, exists := before.Rule(id)
		next, remains := after.Rule(id)
		row := packRuleChange{Rule: id, BeforeAction: was.Action, AfterAction: next.Action}
		switch {
		case !exists:
			row.Change = "added"
		case !remains:
			row.Change = "removed"
		default:
			row.Change = "changed"
			diff, err := catalog.Diff(was, next)
			if err != nil {
				return nil, err
			}
			for i := 0; i < len(diff.Content); i += 2 {
				row.Fields = append(row.Fields, diff.Content[i].Value)
			}
		}
		rows = append(rows, row)
	}
	return rows, nil
}

type packHitDelta struct {
	Rule           domain.RuleID `json:"rule"`
	Before         int           `json:"before"`
	After          int           `json:"after"`
	ObservedBefore int           `json:"observed_before"`
	ObservedAfter  int           `json:"observed_after"`
}

type packReplay struct {
	replayCounts
	Rules []packHitDelta `json:"rules"`
}

type packPreview struct {
	Digest            string           `json:"digest"`
	Changes           []packRuleChange `json:"changes"`
	ExceptionsChanged bool             `json:"exceptions_changed"`
	Replay            packReplay       `json:"replay"`
}

func (h handlers) packPreview(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Source   string `json:"source"`
		Rollback bool   `json:"rollback"`
		Flows    int    `json:"flows"`
	}
	if !readChange(w, r, maxAuditBody, &req) {
		return
	}
	if req.Source == "" || req.Flows < 0 || req.Flows > maxBacktest {
		http.Error(w, "Укажите источник и число обменов от 1 до 500.", http.StatusBadRequest)
		return
	}
	out, _, err := h.packPreviewResult(r.Context(), req.Source, req.Rollback, req.Flows)
	if err != nil {
		if _, _, known := rulePackError(err); known {
			sendProblem(w, err)
			return
		}
		send(w, nil, err)
		return
	}
	send(w, out, nil)
}

// rulePackError tells a preview failure of the pack itself from a journal failure.
func rulePackError(err error) (ruleProblem, int, bool) {
	if _, ok := ruleError(err); ok {
		p, code := problem(err)
		return p, code, true
	}
	return ruleProblem{}, 0, false
}

// packPreviewResult is the one pack preview of both transports: the
// effective rule diff, exception changes and, when the engine and retained
// originals allow it, the journal replay under both catalogs.
func (h handlers) packPreviewResult(ctx context.Context, source string, rollback bool, flows int) (packPreview, string, error) {
	before, after, digest, err := h.previewPack(source, rollback)
	if err != nil {
		return packPreview{}, "", err
	}
	changes, err := packDiff(before, after)
	if err != nil {
		return packPreview{}, "", err
	}
	out := packPreview{
		Digest:            digest,
		Changes:           changes,
		ExceptionsChanged: before.ExceptionsYAML != after.ExceptionsYAML,
		Replay:            packReplay{Rules: []packHitDelta{}},
	}
	type counts struct{ enforce, observe int }
	current, candidate := map[string]counts{}, map[string]counts{}
	add := func(totals map[string]counts, fs replayFindings) {
		for _, f := range fs.masked {
			n := totals[f.RuleID]
			n.enforce++
			totals[f.RuleID] = n
		}
		for _, f := range fs.observed {
			n := totals[f.RuleID]
			n.observe++
			totals[f.RuleID] = n
		}
	}
	// The catalog diff stands on its own; replay counts need the engine.
	beforePolicy, err := h.eval.Compile(ctx, before.Spec())
	var afterPolicy *engine.Policy
	if err == nil {
		afterPolicy, err = h.eval.Compile(ctx, after.Spec())
	}
	if err == nil {
		out.Replay.replayCounts, err = h.replay(ctx, flows, beforePolicy, afterPolicy, true,
			func(_, _, _ string, old, next replayFindings) {
				add(current, old)
				add(candidate, next)
			})
	}
	if err != nil && !evaluation.NotImplemented(err) {
		return packPreview{}, "", err
	}
	ids := slices.AppendSeq(slices.Collect(maps.Keys(current)), maps.Keys(candidate))
	slices.Sort(ids)
	for _, id := range slices.Compact(ids) {
		a, b := current[id], candidate[id]
		if a != b {
			out.Replay.Rules = append(out.Replay.Rules, packHitDelta{
				Rule: domain.RuleID(id), Before: a.enforce, After: b.enforce,
				ObservedBefore: a.observe, ObservedAfter: b.observe,
			})
		}
	}
	return out, after.Revision, nil
}

func (h handlers) packChange(rollback bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			changeNote
			Source string `json:"source"`
			Digest string `json:"digest"`
		}
		if !readChange(w, r, maxAuditBody+4096, &req) {
			return
		}
		if req.Source == "" || req.Digest == "" {
			http.Error(w, "Сначала откройте изменения набора.", http.StatusBadRequest)
			return
		}
		audit, ok := req.audit(w, r)
		if !ok {
			return
		}
		if err := h.control.ChangePack(req.Source, rollback, req.Digest, audit); err != nil {
			sendProblem(w, err)
			return
		}
		send(w, struct {
			OK bool `json:"ok"`
		}{true}, nil)
	}
}
