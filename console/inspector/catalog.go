package inspector

import (
	"context"
	"slices"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/andreeyka/llm-guard/console"
	"github.com/andreeyka/llm-guard/console/journal"
	"github.com/andreeyka/llm-guard/console/rulesmgr"
	"github.com/andreeyka/llm-guard/engine/rules"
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
	// Historical source YAML can contain originals in examples. Read-only
	// principals may list removed rules, but cannot decrypt their old source.
	if p, e := console.PrincipalFromContext(ctx); e == nil {
		if p.Allows(console.ScopeReveal) == nil {
			ctx = journal.WithOriginals(ctx)
		} else {
			ctx = journal.WithoutOriginals(ctx)
		}
	}
	rows, err := c.Reader.Rules(ctx)
	if err != nil {
		return nil, err
	}
	current := c.rules.Snapshot()
	seen := make(map[string]bool, len(rows))
	for i, r := range rows {
		seen[r.ID] = true
		if rule, ok := current.Rule(rules.RuleID(r.ID)); ok {
			rows[i].Revision, rows[i].Active = current.Revision, true
			fill(&rows[i], rule, current)
		} else if r.Revision != "" {
			// A rule removed from the catalog keeps the attributes of its last version.
			if source, e := c.Reader.RuleVersion(ctx, r.ID, r.Revision); e == nil {
				describe(&rows[i], source)
			}
		}
	}
	for id := range current.RuleYAML {
		if !seen[string(id)] {
			r := journal.Rule{ID: string(id), Revision: current.Revision, Active: true}
			rule, _ := current.Rule(id)
			fill(&r, rule, current)
			rows = append(rows, r)
		}
	}
	// Use the same snapshot as fill: a concurrent edit must not classify a
	// version using a different rule's examples. Historical sources stay private.
	for i := range rows {
		rows[i].Version = visibleSourceVersion(rows[i].Version, current.RuleYAML[rules.RuleID(rows[i].ID)], journal.Disclosed(ctx))
	}
	slices.SortFunc(rows, func(a, b journal.Rule) int { return strings.Compare(a.ID, b.ID) })
	return rows, nil
}

// fill copies the attributes the console shows and filters by from a running rule.
func fill(r *journal.Rule, rule rules.Rule, snap *rulesmgr.Snapshot) {
	r.Category, r.Action, r.Title, r.Tags = string(rule.Category), string(rule.Action), rule.Title, rule.Tags
	r.Scope = rule.Scope
	r.Types = nil
	for _, t := range rule.EntityTypes() {
		r.Types = append(r.Types, string(t))
	}
	src := snap.Sources[rule.ID]
	r.Set, r.File, r.Pack, r.Version = src.Set, src.File, src.Pack, snap.Versions[rule.ID]
	r.Configured = string(snap.Configured[rule.ID])
	if deadline, ok := snap.Expires[rule.ID]; ok {
		r.Expires = &deadline
	}
}

// describe copies the attributes of a rule known only by its stored source.
func describe(r *journal.Rule, source string) {
	if rule, err := rules.DecodeRule([]byte(source)); err == nil {
		r.Category, r.Action, r.Title, r.Tags = string(rule.Category), string(rule.Action), rule.Title, rule.Tags
		r.Scope = rule.Scope
		for _, t := range rule.EntityTypes() {
			r.Types = append(r.Types, string(t))
		}
		return
	}
	// An old version may not decode with the current schema: keep what parses.
	var attrs struct {
		Category string `yaml:"category"`
		Action   string `yaml:"action"`
		Title    string `yaml:"title"`
	}
	if yaml.Unmarshal([]byte(source), &attrs) == nil {
		r.Category, r.Action, r.Title = attrs.Category, attrs.Action, attrs.Title
	}
}

func (c *activeCatalog) RuleVersion(ctx context.Context, id, version string) (string, error) {
	if !journal.Disclosed(ctx) {
		return "", journal.ErrRevealRequired
	}
	curr := c.rules.Snapshot()
	if curr.Revision == version {
		if yaml, ok := curr.RuleYAML[rules.RuleID(id)]; ok {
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
	r, e := v.Reader.Flow(journal.WithoutOriginals(ctx), id)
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
	p, e := v.Reader.Hits(journal.WithoutOriginals(ctx), id, l, cursor)
	p.Items = slices.Clone(p.Items)
	for i := range p.Items {
		p.Items[i].Original = ""
		p.Items[i].Path = ""
	}
	return p, e
}

// MetadataView hides every stored body, including records captured before
// bodies were disabled. Placeholders, metrics and disclosed finding values
// stay visible unless PrivateView also withholds originals.
type MetadataView struct{ Reader }

func (v MetadataView) Flow(ctx context.Context, id string) (journal.Record, error) {
	r, e := v.Reader.Flow(ctx, id)
	r.BodiesOmitted = true
	r.OriginalRequest = journal.Body{TotalBytes: r.OriginalRequest.TotalBytes}
	r.SentRequest = journal.Body{TotalBytes: r.SentRequest.TotalBytes}
	r.ReceivedResponse = journal.Body{TotalBytes: r.ReceivedResponse.TotalBytes}
	r.ClientResponse = journal.Body{TotalBytes: r.ClientResponse.TotalBytes}
	if !journal.Disclosed(ctx) {
		r.Hits = slices.Clone(r.Hits)
		for i := range r.Hits {
			r.Hits[i].Original = ""
		}
	}
	return r, e
}
func (v MetadataView) Hits(ctx context.Context, id string, l int, cursor string) (journal.HitPage, error) {
	p, e := v.Reader.Hits(ctx, id, l, cursor)
	if !journal.Disclosed(ctx) {
		p.Items = slices.Clone(p.Items)
		for i := range p.Items {
			p.Items[i].Original = ""
		}
	}
	return p, e
}
