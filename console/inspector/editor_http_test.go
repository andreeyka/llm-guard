package inspector

import (
	"context"
	"encoding/json"
	"errors"
	"github.com/andreeyka/llm-guard/console/evaluation"
	"github.com/andreeyka/llm-guard/engine"
	yaml "gopkg.in/yaml.v3"
	"log/slog"
	"mime"
	"net/http"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/andreeyka/llm-guard/console/rulesmgr"
	"github.com/andreeyka/llm-guard/engine/catalog"
	"github.com/andreeyka/llm-guard/engine/domain"
)

func (h handlers) ruleSchema(w http.ResponseWriter, r *http.Request) {
	s, err := h.schema(r.Context())
	if err != nil {
		sendEvaluationError(w, err)
		return
	}
	send(w, s, nil)
}
func (h handlers) ruleSource(w http.ResponseWriter, r *http.Request) {
	src, err := h.control.Source(domain.RuleID(r.PathValue("rule")))
	if errors.Is(err, rulesmgr.ErrUnknownRule) {
		http.Error(w, "unknown rule", http.StatusNotFound)
		return
	}
	if err != nil {
		http.Error(w, "rule source unavailable", http.StatusInternalServerError)
		return
	}
	model, _ := ruleModel(src.YAML)
	send(w, struct {
		rulesmgr.RuleSource
		Model any `json:"model"`
	}{src, model}, nil)
}

// readChange accepts only same-site JSON, like the rule switch.
func readChange(w http.ResponseWriter, r *http.Request, limit int64, into any) bool {
	if !sameOrigin(r) {
		http.Error(w, "cross-site request", http.StatusForbidden)
		return false
	}
	if t, _, err := mime.ParseMediaType(r.Header.Get("Content-Type")); err != nil || t != "application/json" {
		http.Error(w, "expected application/json", http.StatusUnsupportedMediaType)
		return false
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, limit))
	dec.DisallowUnknownFields()
	if err := dec.Decode(into); err != nil {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return false
	}
	return true
}
func sendProblem(w http.ResponseWriter, err error) {
	p, code := problem(err)
	writeProblem(w, code, p)
}
func writeProblem(w http.ResponseWriter, code int, p ruleProblem) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(struct {
		Error ruleProblem `json:"error"`
	}{p})
}

// sendEvaluationError reports an analysis the engine refused or cannot run yet.
func sendEvaluationError(w http.ResponseWriter, err error) {
	code := http.StatusUnprocessableEntity
	if evaluation.NotImplemented(err) {
		code = http.StatusNotImplemented
	}
	writeProblem(w, code, evaluationProblem(err))
}
func (h handlers) ruleDraft(w http.ResponseWriter, r *http.Request) {
	var req draftRequest
	if !readChange(w, r, 6*(maxRuleSource+maxSample)+1024, &req) {
		return
	}
	if len(req.Sample) > maxSample || len(req.Source) > maxRuleSource || !utf8.ValidString(req.Sample) {
		http.Error(w, "draft too large", http.StatusRequestEntityTooLarge)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	out := draftResponse{Segments: []segment{}, Shadowed: []match{}, Lost: []match{}, Observed: []match{}}
	out.Model, _ = ruleModel(req.Source)
	d, err := h.control.Draft([]byte(req.Source), domain.RuleID(req.Replaces))
	if err != nil {
		p, _ := problem(err)
		out.Error = &p
		out.Captures = h.captureNames(ctx, req.Source)
		if req.Sample != "" {
			out.Segments = append(out.Segments, segment{Text: req.Sample})
		}
		send(w, out, nil)
		return
	}
	canonical, err := yaml.Marshal(d.Rule)
	if err != nil {
		send(w, nil, err)
		return
	}
	out.YAML = string(canonical)
	out.Model, _ = ruleModel(out.YAML)
	out.Captures = h.captureNames(ctx, out.YAML)
	if req.Sample == "" {
		send(w, out, nil)
		return
	}
	fail := func(err error) {
		p := evaluationProblem(err)
		out.Error = &p
		out.Segments = append(out.Segments[:0], segment{Text: req.Sample})
		send(w, out, nil)
	}
	current, candidate, solo, err := h.draftPolicies(ctx, d)
	if err != nil {
		fail(err)
		return
	}
	withDraft, err := h.sampleFindings(ctx, current, candidate, req.Sample, d.Rule.Field)
	if err != nil {
		fail(err)
		return
	}
	alone, err := h.sampleFindings(ctx, current, solo, req.Sample, d.Rule.Field)
	if err != nil {
		fail(err)
		return
	}
	drafted, observed := split(findingsOf(withDraft.Draft)).masked, split(findingsOf(withDraft.Draft)).observed
	at := 0
	text := func(f engine.Finding) string { s := sampleSpan(f); return req.Sample[s.Start:s.End] }
	for _, f := range drafted {
		s := sampleSpan(f)
		if s.Start > at {
			out.Segments = append(out.Segments, segment{Text: req.Sample[at:s.Start]})
		}
		out.Segments = append(out.Segments, segment{Text: text(f), Rule: f.RuleID, Type: f.EntityType, Category: string(domain.EntityType(f.EntityType).Category())})
		at = s.End
	}
	if at < len(req.Sample) {
		out.Segments = append(out.Segments, segment{Text: req.Sample[at:]})
	}
	if d.Rule.Action == domain.Enforce {
		for _, f := range split(findingsOf(alone.Draft)).masked {
			if g := findingAt(drafted, sampleSpan(f)); g == nil || g.RuleID != string(d.Rule.ID) {
				m := match{Text: text(f), Rule: f.RuleID, Type: f.EntityType}
				if g != nil {
					m.By = g.RuleID
				}
				out.Shadowed = append(out.Shadowed, m)
			}
		}
	}
	for _, f := range observed {
		m := match{Text: text(f), Rule: f.RuleID, Type: f.EntityType}
		if g := findingAt(drafted, sampleSpan(f)); g != nil {
			m.By = g.RuleID
		}
		out.Observed = append(out.Observed, m)
	}
	for _, f := range split(findingsOf(withDraft.Current)).masked {
		if !sameFinding(drafted, f) {
			m := match{Text: text(f), Rule: f.RuleID, Type: f.EntityType}
			if g := findingAt(drafted, sampleSpan(f)); g != nil {
				m.By = g.RuleID
			}
			out.Lost = append(out.Lost, m)
		}
	}
	send(w, out, nil)
}

// ruleBacktest replays the original requests of recent flows through the
// catalog in service and through the draft, and reports what changes. It needs
// journal.store_originals: the private view leaves nothing to replay.
func (h handlers) ruleBacktest(w http.ResponseWriter, r *http.Request) {
	var req draftRequest
	if !readChange(w, r, 6*maxRuleSource+1024, &req) {
		return
	}
	if len(req.Source) > maxRuleSource {
		http.Error(w, "rule source too large", http.StatusRequestEntityTooLarge)
		return
	}
	d, err := h.control.Draft([]byte(req.Source), domain.RuleID(req.Replaces))
	if err != nil {
		sendProblem(w, err)
		return
	}
	out := backtestResponse{Rule: ruleDelta{Rule: string(d.Rule.ID)}, Others: []ruleDelta{}, Added: []example{}, Gone: []example{}}
	current, candidate, _, err := h.draftPolicies(r.Context(), d)
	if err != nil {
		sendEvaluationError(w, err)
		return
	}
	before, after := map[string]int{}, map[string]int{}
	out.replayCounts, err = h.replay(r.Context(), req.Flows, current, candidate, d.Rule.Action == domain.Observe,
		func(flow, path, text string, old, now replayFindings) {
			for _, f := range old.masked {
				before[f.RuleID]++
				if len(out.Gone) < maxExamples && !sameFinding(now.masked, f) {
					out.Gone = append(out.Gone, snippet(text, sampleSpan(f), flow, path, f.RuleID))
				}
			}
			for _, f := range now.observed {
				if f.RuleID == string(d.Rule.ID) {
					out.Rule.Observed++
				}
			}
			for _, f := range now.masked {
				after[f.RuleID]++
				if len(out.Added) < maxExamples && !sameFinding(old.masked, f) {
					out.Added = append(out.Added, snippet(text, sampleSpan(f), flow, path, f.RuleID))
				}
			}
		})
	if err != nil {
		sendEvaluationError(w, err)
		return
	}
	id := string(d.Rule.ID)
	out.Rule.Before, out.Rule.After = before[id], after[id]
	for rule := range before {
		if _, ok := after[rule]; !ok {
			after[rule] = 0
		}
	}
	for rule, n := range after {
		if rule != id && n != before[rule] {
			out.Others = append(out.Others, ruleDelta{Rule: rule, Before: before[rule], After: n})
		}
	}
	slices.SortFunc(out.Others, func(a, b ruleDelta) int { return strings.Compare(a.Rule, b.Rule) })
	send(w, out, nil)
}

// saveRule creates or replaces a rule: PUT {"source": "...", "create": bool}.
func (h handlers) saveRule(w http.ResponseWriter, r *http.Request) {
	var req struct {
		changeNote
		Source  string `json:"source"`
		Create  bool   `json:"create"`
		Version string `json:"version"`
	}
	if !readChange(w, r, 6*maxRuleSource+maxAuditBody, &req) {
		return
	}
	if len(req.Source) > maxRuleSource {
		http.Error(w, "rule source too large", http.StatusRequestEntityTooLarge)
		return
	}
	audit, ok := req.audit(w, r)
	if !ok {
		return
	}
	id := domain.RuleID(r.PathValue("rule"))
	replaces := id
	if req.Create {
		replaces = ""
	}
	rule, err := catalog.DecodeRule([]byte(req.Source))
	if err == nil && rule.ID != id {
		err = rulesmgr.ErrRename
	}
	if err == nil {
		_, err = h.control.SaveRuleAtVersion([]byte(req.Source), replaces, req.Version, audit)
	}
	if err != nil {
		p, _ := problem(err)
		slog.Warn("console rule save rejected", "rule", id, "kind", p.Kind, "field", p.Field)
		sendProblem(w, err)
		return
	}
	slog.Info("rule saved from console", "rule", id, "created", req.Create, "action", rule.Action, "remote", r.RemoteAddr)
	src, err := h.control.Source(id)
	send(w, src, err)
}

// deleteRule drops the console version: a built-in returns to its shipped
// state, a console-made rule leaves the catalog.
func (h handlers) deleteRule(w http.ResponseWriter, r *http.Request) {
	if !sameOrigin(r) {
		http.Error(w, "cross-site request", http.StatusForbidden)
		return
	}
	id := domain.RuleID(r.PathValue("rule"))
	var note changeNote
	if r.ContentLength != 0 && !readChange(w, r, maxAuditBody, &note) {
		return
	}
	audit, ok := note.audit(w, r)
	if !ok {
		return
	}
	if err := h.control.DeleteRule(id, audit); err != nil {
		sendProblem(w, err)
		return
	}
	slog.Info("console rule version removed", "rule", id, "remote", r.RemoteAddr)
	send(w, struct {
		ID string `json:"id"`
	}{string(id)}, nil)
}
