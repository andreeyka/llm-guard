package policyctl

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing/fstest"

	"github.com/andreeyka/llm-guard/console"
	"github.com/andreeyka/llm-guard/console/policystore"
	"github.com/andreeyka/llm-guard/console/ruleset"
	"github.com/andreeyka/llm-guard/engine"
	"github.com/andreeyka/llm-guard/engine/rules"
)

// maxPlaygroundRules bounds the rules a playground inspects on their own.
const maxPlaygroundRules = 4

// datasetPreview is how many entries the rule page shows of a dataset or
// wordlist.
const datasetPreview = 12

func maskOverrideView(m map[string]policystore.MaskOverride, key string) *console.MaskOverrideView {
	ov, ok := m[key]
	if !ok {
		return nil
	}
	return &console.MaskOverrideView{MaskMode: ov.MaskMode, ExpiresAt: ov.ExpiresAt, RestoreMaskMode: ov.RestoreMaskMode}
}

// catalogRule is the catalog entry of a rule.
func catalogRule(p policystore.RuntimePolicy, r RuleMeta, hits int64) console.CatalogRule {
	tags := r.Tags
	if tags == nil {
		tags = []string{}
	}
	return console.CatalogRule{ID: r.ID, Group: r.Group, Title: r.Title, Description: r.Description, Tags: tags,
		Category: r.Category, Tier: r.Tier, Priority: r.Priority, RuleSetID: r.RuleSetID, Custom: r.Custom, DefaultAction: r.DefaultAction,
		EffectiveAction: r.EffectiveAction, Override: overrideView(p.RuleOverrides, r.ID), DefaultMaskMode: r.Mask.Base,
		MaskMode: r.EffectiveMask, MaskModes: r.Mask.Modes(), AliasCapable: r.Mask.AliasCapable, MaskOverride: maskOverrideView(p.RuleMasks, r.ID),
		EntityTypes: r.EntityTypes, HasExamples: r.HasExamples, Hits: hits}
}

// RuleDetail describes one rule of the current catalog for the rule page.
func (c *Controller) RuleDetail(id string, hits map[string]int64) (console.RuleDetail, error) {
	b := c.Current()
	meta, ok := b.CatalogMeta.Rule(id)
	if !ok {
		return console.RuleDetail{}, &console.ServiceError{Kind: console.ErrNotFound, Field: "rule", Rule: id, Message: "unknown rule " + id}
	}
	out := console.RuleDetail{Revision: b.Revision, Rule: catalogRule(b.Policy, meta, hits[id]), Datasets: []console.DatasetInfo{}, Wordlists: []console.WordlistInfo{}}
	out.Examples.Match, out.Examples.Skip = []string{}, []string{}
	for _, g := range c.Catalog(hits).Groups {
		if g.ID == meta.Group && meta.Group != "" {
			out.Group = &g
			break
		}
	}
	out.YAML = b.RuleSources()[id]
	var r struct {
		Pattern  string          `json:"pattern"`
		Flags    []string        `json:"flags"`
		Lexicon  string          `json:"lexicon"`
		Boundary string          `json:"boundary"`
		Keywords json.RawMessage `json:"keywords"`
		Checks   json.RawMessage `json:"checks"`
		Mask     json.RawMessage `json:"mask"`
		Examples struct {
			Match []string `json:"match"`
			Skip  []string `json:"skip"`
		} `json:"examples"`
	}
	if len(meta.Raw) == 0 || json.Unmarshal(meta.Raw, &r) != nil {
		return out, nil
	}
	out.Pattern, out.Flags, out.Lexicon, out.Boundary, out.Mask = r.Pattern, r.Flags, r.Lexicon, r.Boundary, r.Mask
	out.Keywords, out.Checks = keywordValues(r.Keywords), checkIDs(r.Checks)
	out.Examples.Match = append(out.Examples.Match, r.Examples.Match...)
	out.Examples.Skip = append(out.Examples.Skip, r.Examples.Skip...)
	refs := wordlistRefs(meta.Raw)
	uses := datasetUses(r.Lexicon, r.Mask)
	if len(refs) == 0 && len(uses) == 0 {
		return out, nil
	}
	cat, err := c.ruleCatalog(b, meta)
	if err != nil {
		return out, nil
	}
	for _, u := range uses {
		info := console.DatasetInfo{Name: u[0], Use: u[1], Preview: [][]string{}}
		if d := cat.Datasets[u[0]]; d != nil {
			t := d.Table()
			info.Arity, info.Entries = t.Arity, t.Len()
			for i := 0; i < t.Len() && i < datasetPreview; i++ {
				info.Preview = append(info.Preview, slices.Clone(t.Entry(i)))
			}
		}
		out.Datasets = append(out.Datasets, info)
	}
	for _, name := range sortedNames(refs) {
		words := cat.Wordlists[name]
		info := console.WordlistInfo{Name: name, Use: refs[name], Words: len(words), Preview: slices.Clone(words[:min(len(words), datasetPreview)])}
		out.Wordlists = append(out.Wordlists, info)
	}
	return out, nil
}

// ruleCatalog loads the rule-set layer of a rule, or the custom layer, as
// the engine reads it: wordlists and expanded datasets.
func (c *Controller) ruleCatalog(b *CompiledBundle, meta RuleMeta) (rules.Catalog, error) {
	name := policystore.CustomLayerName
	if !meta.Custom {
		for _, l := range b.ruleSets {
			if l.Artifact.ID == meta.RuleSetID {
				name = ruleset.LayerName(l.Artifact)
			}
		}
	}
	for _, l := range b.layers {
		if l.Name == name {
			return rules.LoadLayers(emptyBuiltins, fstest.MapFS{name: {Data: l.YAML}})
		}
	}
	return rules.Catalog{}, fmt.Errorf("no layer %s", name)
}

// keywordValues lists the keywords of a rule (strings or {value} objects).
func keywordValues(raw json.RawMessage) []string {
	var items []json.RawMessage
	if json.Unmarshal(raw, &items) != nil {
		return nil
	}
	out := []string{}
	for _, it := range items {
		var s string
		var k struct {
			Value string `json:"value"`
		}
		switch {
		case json.Unmarshal(it, &s) == nil:
			out = append(out, s)
		case json.Unmarshal(it, &k) == nil && k.Value != "":
			out = append(out, k.Value)
		}
	}
	return out
}

// checkIDs lists the checks of a rule (IDs or {id} objects).
func checkIDs(raw json.RawMessage) []string {
	var items []json.RawMessage
	if json.Unmarshal(raw, &items) != nil {
		return nil
	}
	out := []string{}
	for _, it := range items {
		var s string
		var k struct {
			ID string `json:"id"`
		}
		switch {
		case json.Unmarshal(it, &s) == nil:
			out = append(out, s)
		case json.Unmarshal(it, &k) == nil && k.ID != "":
			out = append(out, k.ID)
		}
	}
	return out
}

// wordlistFields are the rule fields that may reference a wordlist ($name).
var wordlistFields = []string{"allowlist", "banlist", "stopwords", "context_dampeners", "negative_keywords"}

// wordlistRefs maps each wordlist a raw rule references to the fields that
// reference it.
func wordlistRefs(raw json.RawMessage) map[string][]string {
	var fields map[string]json.RawMessage
	if json.Unmarshal(raw, &fields) != nil {
		return nil
	}
	out := map[string][]string{}
	for _, f := range wordlistFields {
		var items []string
		if json.Unmarshal(fields[f], &items) != nil {
			continue
		}
		for _, it := range items {
			if name, ok := strings.CutPrefix(it, "$"); ok && !slices.Contains(out[name], f) {
				out[name] = append(out[name], f)
			}
		}
	}
	return out
}

// datasetUses lists the datasets a rule searches or draws aliases from, as
// {name, use} pairs in a stable order.
func datasetUses(lexicon string, mask json.RawMessage) [][2]string {
	var out [][2]string
	add := func(name, use string) {
		if name != "" && !slices.Contains(out, [2]string{name, use}) {
			out = append(out, [2]string{name, use})
		}
	}
	add(lexicon, "lexicon")
	type source struct {
		Pool   string `json:"pool"`
		Source string `json:"source"`
	}
	var m struct {
		source
		Types map[string]source `json:"types"`
	}
	if json.Unmarshal(mask, &m) == nil {
		add(m.Pool, "pool")
		add(m.Source, "source")
		for _, t := range sortedNames(m.Types) {
			add(m.Types[t].Pool, "pool")
			add(m.Types[t].Source, "source")
		}
	}
	return out
}

func sortedNames[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}

// preview caches the bundle's compiled playground policies by mask mode.
type preview struct {
	mu       sync.Mutex
	policies map[string]*engine.Policy
}

func (c *Controller) previewPolicy(ctx context.Context, b *CompiledBundle, mode engine.Mode, maskMode string) (*engine.Policy, error) {
	cache := &b.preview
	cache.mu.Lock()
	defer cache.mu.Unlock()
	if p := cache.policies[maskMode]; p != nil {
		return p, nil
	}
	layers := b.layers
	if maskMode != "" {
		res := newResolver(b.Policy, b.ruleSets, profileByID(b.Policy, b.Policy.ActiveProfileID), nil)
		for _, rule := range b.CatalogMeta.Rules {
			if rule.Mask.Allows(maskMode) {
				res.ruleMask[rule.ID] = maskMode
			}
		}
		var err error
		layers, err = renderLayers(b.Policy, b.ruleSets, res)
		if err != nil {
			return nil, err
		}
	}
	p, err := c.compilePreview(ctx, layers, mode)
	if err != nil {
		return nil, err
	}
	if cache.policies == nil {
		cache.policies = make(map[string]*engine.Policy)
	}
	cache.policies[maskMode] = p
	return p, nil
}

// ruleAlone compiles one catalog rule on its own, enforced, with its
// effective mask mode and the wordlists, datasets and exceptions of its
// rule-set.
func (c *Controller) ruleAlone(ctx context.Context, b *CompiledBundle, meta RuleMeta) (*engine.Policy, error) {
	if meta.Custom {
		for _, r := range b.Policy.CustomRules {
			if r.ID == meta.ID {
				r.Action = policystore.ActionEnforce
				if r.MaskMode = meta.EffectiveMask; r.MaskMode == policystore.MaskToken {
					r.MaskMode = ""
				}
				r.Recipe.Examples = nil
				return c.compileSingle(ctx, r)
			}
		}
		return nil, fmt.Errorf("no custom rule %s", meta.ID)
	}
	for _, l := range b.ruleSets {
		if l.Artifact.ID != meta.RuleSetID {
			continue
		}
		raw, err := withOverrides(meta.Raw, policystore.ActionEnforce, meta.EffectiveMask)
		if err != nil {
			return nil, err
		}
		a := l.Artifact
		a.Rules = []json.RawMessage{raw}
		data, err := ruleset.ToEngineLayerYAML(a)
		if err != nil {
			return nil, err
		}
		return c.compilePreview(ctx, []engine.Layer{{Name: ruleset.LayerName(a), YAML: data}}, engine.MaskMode)
	}
	return nil, fmt.Errorf("no rule-set %s", meta.RuleSetID)
}

// Playground runs a sample through the current catalog: every finding with
// its replacement under the preview mask mode, the masked text and the
// text restored from it, and for each named rule what it finds alone and
// where the catalog overrides it.
func (c *Controller) Playground(ctx context.Context, req console.PlaygroundRequest) (console.CatalogPlayground, error) {
	if len(req.Sample) > maxSample {
		return console.CatalogPlayground{}, &console.ServiceError{Kind: console.ErrInvalid, Field: "sample", Message: fmt.Sprintf("sample exceeds %d bytes", maxSample)}
	}
	if len(req.Rules) > maxPlaygroundRules {
		return console.CatalogPlayground{}, &console.ServiceError{Kind: console.ErrInvalid, Field: "rules", Message: fmt.Sprintf("name at most %d rules", maxPlaygroundRules)}
	}
	if req.MaskMode != "" && !policystore.ValidMaskMode(req.MaskMode) {
		return console.CatalogPlayground{}, &console.ServiceError{Kind: console.ErrInvalid, Field: "mask_mode", Message: "expected token, alias or redact"}
	}
	b := c.Current()
	mode := engine.Mode(b.Mode)
	if req.MaskMode != "" {
		mode = engine.MaskMode
	}
	out := console.CatalogPlayground{Revision: b.Revision, Mode: string(mode), Findings: []console.PlaygroundFinding{}, Rules: []console.PlaygroundRule{}}
	if req.Sample == "" {
		for _, id := range req.Rules {
			_, known := b.CatalogMeta.Rule(id)
			out.Rules = append(out.Rules, console.PlaygroundRule{RuleID: id, Known: known, Findings: []console.PlaygroundFinding{}, Conflicts: []console.PlaygroundConflict{}})
		}
		return out, nil
	}
	pol, err := c.previewPolicy(ctx, b, mode, req.MaskMode)
	if err != nil {
		return out, mapError(err)
	}
	fs := engine.FieldSample{Text: req.Sample, Mode: engine.SelectorOnlySample}
	if req.EndpointID != "" || req.Path != "" || req.Key != "" {
		fs = engine.FieldSample{Text: req.Sample, EndpointID: req.EndpointID, Path: req.Path, Key: req.Key, Mode: engine.ContextualSample}
	}
	found, err := c.sampleFindings(ctx, pol, fs)
	if err != nil {
		return out, mapError(err)
	}
	trip := c.roundTrip(ctx, pol, req.Sample)
	out.Masked, out.Restored, out.RoundTrip = trip.masked, trip.restored, trip.ok
	out.Findings = playgroundFindings(b, req.Sample, found, trip, mode, req.MaskMode)
	for _, id := range req.Rules {
		pr := console.PlaygroundRule{RuleID: id, Findings: []console.PlaygroundFinding{}, Conflicts: []console.PlaygroundConflict{}}
		meta, known := b.CatalogMeta.Rule(id)
		pr.Known = known
		if known {
			if meta.Mask.Allows(req.MaskMode) {
				meta.EffectiveMask = req.MaskMode
			}
			alone, err := c.ruleAlone(ctx, b, meta)
			if err != nil {
				return out, mapError(err)
			}
			own, err := c.sampleFindings(ctx, alone, fs)
			if err != nil {
				return out, mapError(err)
			}
			own = slices.DeleteFunc(own, func(f engine.Finding) bool { return f.RuleID != id })
			pr.Findings = playgroundFindings(b, req.Sample, own, c.roundTrip(ctx, alone, req.Sample), engine.MaskMode, req.MaskMode)
			pr.Conflicts = conflicts(id, pr.Findings, out.Findings)
		}
		out.Rules = append(out.Rules, pr)
	}
	return out, nil
}

// playgroundFindings describes findings with their replacements and the
// effective mask modes of their rules.
func playgroundFindings(b *CompiledBundle, sample string, found []engine.Finding, t trip, mode engine.Mode, maskMode string) []console.PlaygroundFinding {
	out := []console.PlaygroundFinding{}
	for _, f := range found {
		sp, ok := spanOf(f)
		if !ok {
			continue
		}
		span := [2]int{sp.Start, sp.End}
		pf := console.PlaygroundFinding{RuleID: f.RuleID, Start: span[0], End: span[1], Text: slice(sample, span), EntityType: f.EntityType,
			Observed: f.Observed, CoveredBy: f.CoveredBy}
		if !f.Observed {
			pf.Mask = t.replacements[span]
			switch mode {
			case engine.RedactMode:
				pf.MaskMode = policystore.MaskRedact
			case engine.MaskMode:
				if m, ok := b.CatalogMeta.Rule(f.RuleID); ok {
					pf.MaskMode = m.EffectiveMask
					if m.Mask.Allows(maskMode) {
						pf.MaskMode = maskMode
					}
				}
			}
		}
		out = append(out, pf)
	}
	return out
}
