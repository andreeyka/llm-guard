package inspector

import (
	"context"
	"slices"
	"strings"

	"gopkg.in/yaml.v3"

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
		if source, ok := current.RuleYAML[domain.RuleID(r.ID)]; ok {
			rows[i].Revision, rows[i].Active = current.Revision, true
			describe(&rows[i], source)
			rows[i].Configured = string(current.Configured[domain.RuleID(r.ID)])
		} else if r.Revision != "" {
			// A rule removed from the catalog keeps the attributes of its last version.
			if source, e := c.Reader.RuleVersion(ctx, r.ID, r.Revision); e == nil {
				describe(&rows[i], source)
			}
		}
	}
	for id, source := range current.RuleYAML {
		if !seen[string(id)] {
			r := journal.Rule{ID: string(id), Revision: current.Revision, Active: true, Configured: string(current.Configured[id])}
			describe(&r, source)
			rows = append(rows, r)
		}
	}
	slices.SortFunc(rows, func(a, b journal.Rule) int { return strings.Compare(a.ID, b.ID) })
	return rows, nil
}

// describe copies the attributes the console filters by from a rule source.
func describe(r *journal.Rule, source string) {
	var attrs struct {
		Category string `yaml:"category"`
		Action   string `yaml:"action"`
		Origin   string `yaml:"origin"`
	}
	if yaml.Unmarshal([]byte(source), &attrs) == nil {
		r.Category, r.Action, r.Origin = attrs.Category, attrs.Action, attrs.Origin
	}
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

func (v PrivateView) Flows(ctx context.Context, q journal.FlowQuery) (journal.FlowPage, error) {
	p, e := v.Reader.Flows(ctx, q)
	for i := range p.Items {
		p.Items[i].Path = ""
	}
	return p, e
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
func (v PrivateView) Hits(ctx context.Context, id string, l int, cursor string) (journal.HitPage, error) {
	p, e := v.Reader.Hits(ctx, id, l, cursor)
	p.Items = slices.Clone(p.Items)
	for i := range p.Items {
		p.Items[i].Original = ""
		p.Items[i].Path = ""
	}
	return p, e
}

// MetadataView hides every stored text, including records captured before
// bodies were disabled. Placeholders and metrics stay visible.
type MetadataView struct{ Reader }

func (v MetadataView) Flow(ctx context.Context, id string) (journal.Record, error) {
	r, e := v.Reader.Flow(ctx, id)
	r.BodiesOmitted = true
	r.OriginalRequest, r.SentRequest, r.ReceivedResponse, r.ClientResponse = journal.Body{}, journal.Body{}, journal.Body{}, journal.Body{}
	r.Hits = slices.Clone(r.Hits)
	for i := range r.Hits {
		r.Hits[i].Original = ""
	}
	return r, e
}
func (v MetadataView) Hits(ctx context.Context, id string, l int, cursor string) (journal.HitPage, error) {
	p, e := v.Reader.Hits(ctx, id, l, cursor)
	p.Items = slices.Clone(p.Items)
	for i := range p.Items {
		p.Items[i].Original = ""
	}
	return p, e
}
