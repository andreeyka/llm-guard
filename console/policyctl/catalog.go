package policyctl

import (
	"context"
	"slices"

	"github.com/andreeyka/llm-guard/console"
	"github.com/andreeyka/llm-guard/console/policystore"
	"github.com/andreeyka/llm-guard/engine"
)

func overrideView(m map[string]policystore.ActionOverride, key string) *console.ActionOverrideView {
	ov, ok := m[key]
	if !ok {
		return nil
	}
	return &console.ActionOverrideView{Action: ov.Action, ExpiresAt: ov.ExpiresAt, RestoreAction: ov.RestoreAction}
}

// Catalog is the grouped rule catalog of the current bundle. hits are the
// journal counts by rule (nil without a journal).
func (c *Controller) Catalog(hits map[string]int64) console.RulesCatalog {
	b := c.Current()
	m := b.CatalogMeta
	out := console.RulesCatalog{Revision: b.Revision, CompiledRevision: string(b.DefaultPolicy.Revision()),
		Groups: []console.CatalogGroup{}, Rules: []console.CatalogRule{}}
	groupIndex := map[string]int{}
	res := newResolver(b.Policy, b.ruleSets, profileByID(b.Policy, b.Policy.ActiveProfileID), nil)
	for _, g := range m.Groups {
		def := g.DefaultAction
		if def == "" {
			def = policystore.ActionEnforce
		}
		eff := res.groupCap(g.ID, g.RuleSetID)
		if eff == "" {
			eff = policystore.ActionEnforce
		}
		groupIndex[g.ID] = len(out.Groups)
		out.Groups = append(out.Groups, console.CatalogGroup{ID: g.ID, Title: g.Title, Description: g.Description, Category: g.Category,
			RuleSetID: g.RuleSetID, DefaultAction: def, EffectiveAction: eff, Override: overrideView(b.Policy.GroupOverrides, g.ID)})
	}
	for _, r := range m.Rules {
		tags := r.Tags
		if tags == nil {
			tags = []string{}
		}
		out.Rules = append(out.Rules, console.CatalogRule{ID: r.ID, Group: r.Group, Title: r.Title, Description: r.Description, Tags: tags,
			Category: r.Category, Tier: r.Tier, Priority: r.Priority, RuleSetID: r.RuleSetID, Custom: r.Custom, DefaultAction: r.DefaultAction,
			EffectiveAction: r.EffectiveAction, Override: overrideView(b.Policy.RuleOverrides, r.ID), EntityTypes: r.EntityTypes,
			HasExamples: r.HasExamples, Hits: hits[r.ID]})
		if i, ok := groupIndex[r.Group]; ok {
			g := &out.Groups[i]
			g.Counts.Total++
			switch r.EffectiveAction {
			case policystore.ActionEnforce:
				g.Counts.Enforce++
			case policystore.ActionObserve:
				g.Counts.Observe++
			default:
				g.Counts.Disabled++
			}
			g.Hits += hits[r.ID]
		}
	}
	return out
}

// RecipeKinds are the visual builder's recipe kinds.
var RecipeKinds = []string{policystore.KindTokenPrefix, policystore.KindKeyValue, policystore.KindPhraseValue,
	policystore.KindJSONField, policystore.KindDictionary, policystore.KindCustomRegex}

// Charsets are the named charsets of token and value recipes.
var Charsets = []string{policystore.CharsetAlnum, policystore.CharsetHex, policystore.CharsetBase64URL, policystore.CharsetBase64,
	policystore.CharsetDigits, policystore.CharsetToken, policystore.CharsetCustom}

func items(entries []engine.RegistryEntry) []console.RegistryItem {
	out := make([]console.RegistryItem, 0, len(entries))
	for _, e := range entries {
		out = append(out, console.RegistryItem{Name: e.Name, Description: e.Description, Group: e.Group})
	}
	return out
}

// BuilderMeta returns every registry the visual builder needs.
func (c *Controller) BuilderMeta(ctx context.Context) (console.BuilderMeta, error) {
	res, err := c.Evaluate(ctx, nil, engine.EvaluationRequest{Kind: engine.EvaluateEditor, Editor: &engine.EditorRequest{IncludeRegistries: true}})
	if err != nil {
		return console.BuilderMeta{}, mapError(err)
	}
	e := res.Editor
	b := c.Current()
	out := console.BuilderMeta{RecipeKinds: slices.Clone(RecipeKinds), Categories: items(e.Categories), Tiers: items(e.Tiers), Actions: items(e.Actions),
		Boundaries: items(e.Boundaries), EntityTypes: items(e.EntityTypes), Checks: items(e.Checks), Flags: items(e.Flags),
		Charsets: slices.Clone(Charsets), Wordlists: slices.Clone(b.CatalogMeta.Wordlists), Groups: []console.RegistryItem{},
		Endpoints: append([]console.EndpointInfo{}, c.cfg.Endpoints...)}
	for _, g := range b.CatalogMeta.Groups {
		out.Groups = append(out.Groups, console.RegistryItem{Name: g.ID, Description: g.Title, Group: g.Category})
	}
	return out, nil
}

// Status is what the health status reports about the policy.
type Status struct {
	Revision          int64
	CompiledRevision  string
	Mode              string
	MaskStyle         string
	AliasDomain       string
	ModeExpiresAt     string
	ActiveProfileID   string
	ActiveProfileName string
	UpdatesAvailable  int
	Host              HostCapabilities
	LastError         string
}

// Status summarizes the current bundle for the health status.
func (c *Controller) Status() Status {
	b := c.Current()
	s := Status{Revision: b.Revision, CompiledRevision: string(b.DefaultPolicy.Revision()), Mode: b.Mode, MaskStyle: b.MaskStyle,
		AliasDomain: b.AliasDomain, ActiveProfileID: b.Policy.ActiveProfileID, UpdatesAvailable: c.UpdatesAvailable(), Host: c.cfg.Host, LastError: c.LastError()}
	if t := b.Policy.GlobalMode.ExpiresAt; t != nil {
		s.ModeExpiresAt = t.UTC().Format("2006-01-02T15:04:05Z07:00")
	}
	if p := profileByID(b.Policy, b.Policy.ActiveProfileID); p != nil {
		s.ActiveProfileName = p.Name
	}
	return s
}
