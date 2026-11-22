package inspector

import (
	"context"
	"slices"
	"strings"

	"llm-guard/internal/domain"
	"llm-guard/internal/journal"
	"llm-guard/internal/rulesmgr"
)

// WithCatalog also exposes the currently loaded rules before their first exchange.
func WithCatalog(history Reader, rules *rulesmgr.Manager) Reader {
	return &activeCatalog{history, rules}
}

type activeCatalog struct {
	Reader
	rules *rulesmgr.Manager
}

func (c *activeCatalog) Rules(ctx context.Context) ([]journal.Rule, error) {
	rows, err := c.Reader.Rules(ctx)
	if err != nil {
		return nil, err
	}
	current := c.rules.Snapshot()
	seen := make(map[string]bool, len(rows))
	for i, r := range rows {
		seen[r.ID] = true
		if _, ok := current.RuleYAML[domain.RuleID(r.ID)]; ok {
			rows[i].Revision = current.Revision
		}
	}
	for id := range current.RuleYAML {
		if !seen[string(id)] {
			rows = append(rows, journal.Rule{ID: string(id), Revision: current.Revision})
		}
	}
	slices.SortFunc(rows, func(a, b journal.Rule) int { return strings.Compare(a.ID, b.ID) })
	return rows, nil
}
func (c *activeCatalog) RuleVersion(ctx context.Context, id, version string) (string, error) {
	curr := c.rules.Snapshot()
	if curr.Revision == version {
		if yaml, ok := curr.RuleYAML[domain.RuleID(id)]; ok {
			return yaml, nil
		}
	}
	return c.Reader.RuleVersion(ctx, id, version)
}

// PrivateView also hides bodies captured during an earlier run with originals enabled.
type PrivateView struct{ Reader }

func (v PrivateView) List(ctx context.Context, l, o int) ([]journal.Record, error) {
	rows, e := v.Reader.List(ctx, l, o)
	for i := range rows {
		rows[i].Path = ""
	}
	return rows, e
}
func (v PrivateView) Flow(ctx context.Context, id string) (journal.Record, error) {
	r, e := v.Reader.Flow(ctx, id)
	r.Hits = slices.Clone(r.Hits)
	r.Path = ""
	r.OriginalRequest, r.ReceivedResponse, r.ClientResponse = journal.Body{}, journal.Body{}, journal.Body{}
	if !r.OriginalsOmitted {
		r.SentRequest = journal.Body{}
	}
	for i := range r.Hits {
		r.Hits[i].Original = ""
		r.Hits[i].Path = ""
	}
	return r, e
}
func (v PrivateView) Hits(ctx context.Context, id string, l, o int) ([]journal.Hit, error) {
	hs, e := v.Reader.Hits(ctx, id, l, o)
	hs = slices.Clone(hs)
	for i := range hs {
		hs[i].Original = ""
		hs[i].Path = ""
	}
	return hs, e
}
