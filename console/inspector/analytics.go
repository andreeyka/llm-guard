package inspector

import (
	"context"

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

// analyticsView mirrors the journal views: paths and example values only with
// originals; context snippets also require stored bodies. Fingerprints are
// keyed and stay visible, like placeholders.
type analyticsView struct {
	Analytics
	paths, examples, bodies bool
}

// WithAnalytics serves per-rule analytics and the report over all rules.
// originals and bodies are the journal settings, which decide what is shown.
func WithAnalytics(a Analytics, originals, bodies bool) Option {
	return func(h *handlers) {
		h.analytics = analyticsView{a, originals, originals, bodies}
		h.hideReplay = !originals || !bodies
	}
}

// WithRuleCosts serves the sampled scanning cost of each rule.
func WithRuleCosts(f func() rulesmgr.Costs) Option { return func(h *handlers) { h.costs = f } }

const maxTopValues = 50
