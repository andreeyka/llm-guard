package inspector

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"

	"github.com/andreeyka/llm-guard/console/journal"
	"github.com/andreeyka/llm-guard/console/rulesmgr"
)

// Analytics aggregates the journal per rule. *journal.Store implements it.
type Analytics interface {
	RuleAnalytics(ctx context.Context, rule string, top int) (journal.RuleAnalytics, error)
	Report(context.Context) ([]journal.RuleStats, int, error)
	SetVerdict(context.Context, journal.Verdict) error
	MarkedValues(context.Context, string) ([]journal.Verdict, error)
}

// analyticsView mirrors the journal views: paths only with originals,
// example values only with originals and bodies. Fingerprints are keyed and
// stay visible, like placeholders.
type analyticsView struct {
	Analytics
	paths, examples bool
}

// WithAnalytics serves per-rule analytics and the report over all rules.
// originals and bodies are the journal settings, which decide what is shown.
func WithAnalytics(a Analytics, originals, bodies bool) Option {
	return func(h *handlers) {
		h.analytics = analyticsView{a, originals, originals && bodies}
		h.hideReplay = !originals || !bodies
	}
}

// WithRuleCosts serves the sampled scanning cost of each rule.
func WithRuleCosts(f func() rulesmgr.Costs) Option { return func(h *handlers) { h.costs = f } }

const maxTopValues = 50

func (h handlers) ruleAnalytics(w http.ResponseWriter, r *http.Request) {
	top, ok := number(r, "top", 20, 1, maxTopValues)
	if !ok {
		http.Error(w, "invalid top", http.StatusBadRequest)
		return
	}
	a, err := h.analytics.RuleAnalytics(r.Context(), r.PathValue("rule"), top)
	if err == nil {
		if !h.analytics.paths {
			a.Paths = []journal.Count{}
		}
		for i := range a.Top {
			if !h.analytics.examples {
				a.Top[i].Example, a.Top[i].ExampleFlow, a.Top[i].ExampleHit = "", "", ""
			}
		}
	}
	send(w, struct {
		journal.RuleAnalytics
		Paths    bool `json:"paths_kept"`
		Examples bool `json:"examples_kept"`
	}{a, h.analytics.paths, h.analytics.examples}, err)
}

// markedValues includes verdicts outside the analytics top and those whose
// last exchange has expired. It only returns references and fingerprints.
func (h handlers) markedValues(w http.ResponseWriter, r *http.Request) {
	rows, err := h.analytics.MarkedValues(r.Context(), r.PathValue("rule"))
	send(w, rows, err)
}

func (h handlers) ruleReport(w http.ResponseWriter, r *http.Request) {
	rows, flows, err := h.analytics.Report(r.Context())
	out := struct {
		Flows int                 `json:"flows"`
		Rules []journal.RuleStats `json:"rules"`
		Costs *rulesmgr.Costs     `json:"costs,omitempty"`
	}{Flows: flows, Rules: rows}
	if h.costs != nil {
		c := h.costs()
		out.Costs = &c
	}
	send(w, out, err)
}

func (h handlers) ruleCosts(w http.ResponseWriter, r *http.Request) { send(w, h.costs(), nil) }

// setVerdict marks a value a rule found: PUT {"value": fingerprint,
// "verdict": "false_positive"|"confirmed"|"", "flow": id, "hit": id}.
func (h handlers) setVerdict(w http.ResponseWriter, r *http.Request) {
	var body struct {
		changeNote
		Value   string `json:"value"`
		Verdict string `json:"verdict"`
		Flow    string `json:"flow"`
		Hit     string `json:"hit"`
	}
	if !readChange(w, r, maxAuditBody, &body) {
		return
	}
	if _, ok := body.audit(w, r); !ok {
		return
	}
	if len(body.Value) != 16 || len(body.Flow) > 64 || len(body.Hit) > 16 {
		http.Error(w, "invalid value", http.StatusBadRequest)
		return
	}
	v := journal.Verdict{Rule: r.PathValue("rule"), Value: body.Value, Verdict: body.Verdict, FlowID: body.Flow, HitID: body.Hit}
	if err := h.analytics.SetVerdict(r.Context(), v); err != nil {
		http.Error(w, "invalid verdict", http.StatusBadRequest)
		return
	}
	slog.Info("rule value marked from console", "rule", v.Rule, "verdict", v.Verdict, "remote", r.RemoteAddr)
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	_ = json.NewEncoder(w).Encode(body)
}
