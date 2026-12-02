package policyctl

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io/fs"
	"slices"
	"sort"
	"strings"
	"sync"
	"testing/fstest"
	"time"

	"github.com/andreeyka/llm-guard/console"
	"github.com/andreeyka/llm-guard/console/policystore"
	"github.com/andreeyka/llm-guard/console/ruleset"
	"github.com/andreeyka/llm-guard/engine"
	"gopkg.in/yaml.v3"
)

// DefaultAliasDomain is the DNS suffix of fictional domain names when the
// policy names none.
const DefaultAliasDomain = "example.invalid"

// placeholderRule is the only rule of the engine's built-in layer: every
// rule comes from rule-sets and custom rules, and the engine needs a
// non-empty base catalog. It is disabled and can never match; catalogs,
// counts and audits never show it.
const placeholderRule = "policyctl_placeholder"

var placeholderBuiltins = fstest.MapFS{"policyctl-placeholder.yaml": {Data: []byte(`version: 3
rules:
  - id: ` + placeholderRule + `
    category: SECRETS
    action: disabled
    pattern: 'a\Ab'
    layout:
      value: $match
      parts:
        - hide:
            capture: $value
            type: secret
`)}}

// EmptyBuiltins is the engine's base catalog for policies built only from
// rule-set layers: one disabled placeholder rule that never matches. Use
// FilterAudit on audits of such policies.
func EmptyBuiltins() fs.FS { return placeholderBuiltins }

// FilterAudit removes the placeholder rule of EmptyBuiltins from a report.
func FilterAudit(r *engine.AuditReport) { filterAudit(r) }

// CompiledRoute is one enabled route policy of a bundle.
type CompiledRoute struct {
	ID          string
	Name        string
	Priority    int
	Mode        string
	MaskStyle   string
	ProfileID   string
	Match       engine.RouteMatcher
	Policy      *engine.Policy
	ruleActions map[string]string
}

// CompiledBundle is everything one policy revision compiles into. It is
// immutable once published.
type CompiledBundle struct {
	// Revision is the PolicyStore revision; Record its audit metadata.
	Revision int64
	Record   policystore.RevisionSummary
	Policy   policystore.RuntimePolicy
	// Router selects the policy of an exchange: the first matching route
	// (by priority) or DefaultPolicy.
	Router        *engine.PolicyRouter
	DefaultPolicy *engine.Policy
	Routes        []CompiledRoute
	// Mode, MaskStyle and AliasDomain are the effective settings of the
	// default policy; Security the effective security settings.
	Mode        string
	MaskStyle   string
	AliasDomain string
	Security    policystore.SecurityPolicy
	CatalogMeta CatalogMeta
	CompiledAt  time.Time

	ruleSets []ruleset.LoadedRuleSet
	layers   []engine.Layer // the default policy's rule layers
	sources  func() map[string]string
}

// RouteMode is the mode of a route ("" selects the default policy).
func (b *CompiledBundle) RouteMode(routeID string) string {
	if r := b.route(routeID); r != nil {
		return r.Mode
	}
	return b.Mode
}

// RouteMaskStyle is the mask style of a route ("" selects the default).
func (b *CompiledBundle) RouteMaskStyle(routeID string) string {
	if r := b.route(routeID); r != nil {
		return r.MaskStyle
	}
	return b.MaskStyle
}

func (b *CompiledBundle) route(id string) *CompiledRoute {
	if b == nil || id == "" {
		return nil
	}
	for i := range b.Routes {
		if b.Routes[i].ID == id {
			return &b.Routes[i]
		}
	}
	return nil
}

// Select returns the policy and route ID of an exchange.
func (b *CompiledBundle) Select(rc engine.RouteContext) (*engine.Policy, string) {
	return b.Router.Select(rc)
}

// Policies returns every compiled policy by route ID ("" is the default).
func (b *CompiledBundle) Policies() map[string]*engine.Policy {
	out := map[string]*engine.Policy{"": b.DefaultPolicy}
	for _, r := range b.Routes {
		out[r.ID] = r.Policy
	}
	return out
}

// RuleSources maps each rule ID of the default policy to its YAML source,
// for the journal's rule versions.
func (b *CompiledBundle) RuleSources() map[string]string {
	if b == nil || b.sources == nil {
		return nil
	}
	return b.sources()
}

// CatalogMeta describes the rules of a bundle.
type CatalogMeta struct {
	Groups     []GroupMeta
	Rules      []RuleMeta
	RuleSets   []RuleSetMeta
	Exceptions []console.ExceptionItem
	Wordlists  []string
}

// GroupMeta is a group of a rule-set (or of custom rules).
type GroupMeta struct {
	ruleset.GroupMeta
	RuleSetID string
}

// RuleMeta is one rule with its provenance and effective action.
type RuleMeta struct {
	ruleset.RuleSummary
	Priority        int
	RuleSetID       string
	Custom          bool
	DefaultAction   string
	EffectiveAction string
	EntityTypes     []string
	HasExamples     bool
}

// RuleSetMeta is a loaded rule-set.
type RuleSetMeta struct {
	ID, Name, Version, Digest string
	RuleCount, GroupCount     int
	Signed                    bool
}

// Rule returns the metadata of a rule.
func (m CatalogMeta) Rule(id string) (RuleMeta, bool) {
	for _, r := range m.Rules {
		if r.ID == id {
			return r, true
		}
	}
	return RuleMeta{}, false
}

// compile builds a bundle for a policy revision from loaded rule-sets with
// the current host settings.
func (c *Controller) compile(ctx context.Context, rec policystore.RevisionRecord, loaded []ruleset.LoadedRuleSet) (*CompiledBundle, error) {
	return c.compileWith(ctx, rec, loaded, *c.settings.Load())
}

func (c *Controller) compileWith(ctx context.Context, rec policystore.RevisionRecord, loaded []ruleset.LoadedRuleSet, hs HostSettings) (*CompiledBundle, error) {
	p := rec.Policy
	if len(loaded) == 0 {
		return nil, ErrNoRuleSets
	}
	if err := c.checkHost(p); err != nil {
		return nil, err
	}
	b := &CompiledBundle{Revision: rec.Rev, Record: rec.RevisionSummary, Policy: p.Clone(), ruleSets: loaded, CompiledAt: c.cfg.Now()}
	b.Mode, b.MaskStyle, b.AliasDomain = effectiveMode(p)
	b.Security = p.Security
	profile := profileByID(p, p.ActiveProfileID)
	def := newResolver(p, loaded, profile, nil)
	layers, err := renderLayers(p, loaded, def)
	if err != nil {
		return nil, err
	}
	b.layers = layers
	if b.DefaultPolicy, err = c.compileSpecWith(ctx, p, layers, b.Mode, b.MaskStyle, b.AliasDomain, hs); err != nil {
		return nil, err
	}
	routes := enabledRoutes(p.Routes)
	entries := make([]engine.RouteEntry, 0, len(routes))
	for _, r := range routes {
		rp := profile
		if r.ProfileID != "" {
			rp = profileByID(p, r.ProfileID)
		}
		res := newResolver(p, loaded, rp, r.GroupActions)
		mode, style := b.Mode, b.MaskStyle
		if rp != nil && r.ProfileID != "" {
			if rp.Mode != "" {
				mode = rp.Mode
			}
			if rp.MaskStyle != "" {
				style = rp.MaskStyle
			}
		}
		if r.Mode != "" {
			mode = r.Mode
		}
		if r.MaskStyle != "" {
			style = r.MaskStyle
		}
		if mode != policystore.ModeMask {
			style = ""
		} else if style == "" {
			style = policystore.StyleClassic
		}
		rl, err := renderLayers(p, loaded, res)
		if err != nil {
			return nil, err
		}
		pol, err := c.compileSpecWith(ctx, p, rl, mode, style, b.AliasDomain, hs)
		if err != nil {
			return nil, fmt.Errorf("route %q: %w", r.ID, err)
		}
		m := engine.RouteMatcher{Endpoints: r.Match.Endpoints, Hosts: r.Match.Hosts, Providers: r.Match.Providers,
			Models: r.Match.Models, Operations: r.Match.Operations, Callers: r.Match.Callers}
		b.Routes = append(b.Routes, CompiledRoute{ID: r.ID, Name: r.Name, Priority: r.Priority, Mode: mode, MaskStyle: style,
			ProfileID: r.ProfileID, Match: m, Policy: pol, ruleActions: res.actions})
		entries = append(entries, engine.RouteEntry{ID: r.ID, Name: r.Name, Match: m, Policy: pol})
	}
	if b.Router, err = engine.NewPolicyRouter(b.DefaultPolicy, entries); err != nil {
		return nil, err
	}
	b.CatalogMeta = catalogMeta(p, loaded, def)
	b.sources = sync.OnceValue(func() map[string]string { return ruleSources(p, loaded, def) })
	return b, nil
}

// checkHost refuses settings the host cannot enforce.
func (c *Controller) checkHost(p policystore.RuntimePolicy) error {
	h := c.cfg.Host
	if !h.SupportsOnUnsupported && p.Security.OnUnsupported == policystore.Pass {
		return invalidf("security.on_unsupported: %s always blocks requests it cannot mask", h.HostKind)
	}
	if !h.SupportsFileOperations && p.Security.FileOperations == policystore.Allow {
		return invalidf("security.file_operations: %s always blocks file operations", h.HostKind)
	}
	for _, r := range p.Routes {
		for _, f := range []struct {
			name      string
			used, cap bool
		}{
			{"hosts", len(r.Match.Hosts) > 0, h.SupportsHostRoutes},
			{"providers", len(r.Match.Providers) > 0, h.SupportsProviderRoutes},
			{"models", len(r.Match.Models) > 0, h.SupportsModelRoutes},
			{"callers", len(r.Match.Callers) > 0, h.SupportsCallerRoutes},
		} {
			if f.used && !f.cap {
				return invalidf("routes[%s].match.%s: %s cannot route by %s", r.ID, f.name, h.HostKind, f.name)
			}
		}
	}
	return nil
}

// effectiveMode is the global mode, style and alias domain.
func effectiveMode(p policystore.RuntimePolicy) (mode, style, domain string) {
	mode = p.GlobalMode.Mode
	if mode == "" {
		mode = policystore.ModeMask
	}
	style = p.GlobalMode.MaskStyle
	if mode != policystore.ModeMask {
		style = ""
	} else if style == "" {
		style = policystore.StyleClassic
	}
	domain = p.GlobalMode.AliasDomain
	if domain == "" {
		domain = DefaultAliasDomain
	}
	return mode, style, domain
}

func profileByID(p policystore.RuntimePolicy, id string) *policystore.Profile {
	if id == "" {
		return nil
	}
	for i := range p.Profiles {
		if p.Profiles[i].ID == id {
			return &p.Profiles[i]
		}
	}
	return nil
}

// enabledRoutes are the enabled routes by descending priority, stable.
func enabledRoutes(routes []policystore.RoutePolicy) []policystore.RoutePolicy {
	var out []policystore.RoutePolicy
	for _, r := range routes {
		if r.Enabled {
			out = append(out, r)
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Priority > out[j].Priority })
	return out
}

func (c *Controller) compileSpec(ctx context.Context, p policystore.RuntimePolicy, layers []engine.Layer, mode, style, domain string) (*engine.Policy, error) {
	return c.compileSpecWith(ctx, p, layers, mode, style, domain, *c.settings.Load())
}

func (c *Controller) compileSpecWith(ctx context.Context, p policystore.RuntimePolicy, layers []engine.Layer, mode, style, domain string, hs HostSettings) (*engine.Policy, error) {
	spec := engine.PolicySpec{
		RevisionSalt: c.cfg.RevisionSalt,
		Layers:       layers,
		Builtins:     placeholderBuiltins,
		Mode:         engine.Mode(mode),
		Style:        engine.Style{Aliases: style == policystore.StyleAliases, AliasDomain: domain},
		Failure:      engine.FailurePolicy{ObserveStrict: p.Security.ObserveStrict, AuditRequired: p.Security.AuditRequired},
		Budget:       hs.Budget,
		Capture:      hs.Capture,
	}
	spec.ProviderCredentials = engine.ProviderCredentialsAllow
	if p.Security.ProviderCredentials == policystore.Block {
		spec.ProviderCredentials = engine.ProviderCredentialsBlock
	}
	return engine.Compile(ctx, spec)
}

// resolver computes effective rule actions for one policy context.
type resolver struct {
	groupDefault map[string]string    // group -> artifact default_action
	caps         []map[string]string  // group action layers, later wins
	ruleOverride map[string]string    // rule -> exact action
	ruleGroup    map[string][2]string // rule -> {group, ruleset}
	actions      map[string]string    // computed: rule -> effective action
}

var actionRank = map[string]int{policystore.ActionDisabled: 0, policystore.ActionObserve: 1, policystore.ActionEnforce: 2}

func newResolver(p policystore.RuntimePolicy, loaded []ruleset.LoadedRuleSet, profile *policystore.Profile, routeActions map[string]string) *resolver {
	r := &resolver{groupDefault: map[string]string{}, ruleOverride: map[string]string{}, ruleGroup: map[string][2]string{}, actions: map[string]string{}}
	for _, l := range loaded {
		for _, g := range l.Artifact.Groups {
			if g.DefaultAction != "" {
				r.groupDefault[g.ID] = g.DefaultAction
			}
		}
	}
	if profile != nil && len(profile.GroupActions) > 0 {
		r.caps = append(r.caps, profile.GroupActions)
	}
	if len(p.GroupOverrides) > 0 {
		m := make(map[string]string, len(p.GroupOverrides))
		for k, v := range p.GroupOverrides {
			m[k] = v.Action
		}
		r.caps = append(r.caps, m)
	}
	if len(routeActions) > 0 {
		r.caps = append(r.caps, routeActions)
	}
	for k, v := range p.RuleOverrides {
		r.ruleOverride[k] = v.Action
	}
	return r
}

// groupCap is the action a group's rules may at most have: the last layer
// that names the group, its rule-set or the wildcard; "" without a cap.
func (r *resolver) groupCap(group, set string) string {
	cap := r.groupDefault[group]
	for _, layer := range r.caps {
		for _, key := range []string{group, set, policystore.GroupWildcard} {
			if key == "" {
				continue
			}
			if a, ok := layer[key]; ok {
				cap = a
				break
			}
		}
	}
	return cap
}

// action is the effective action of a rule whose own action is base.
func (r *resolver) action(id, group, set, base string) string {
	if base == "" {
		base = policystore.ActionEnforce
	}
	out := base
	if a, ok := r.ruleOverride[id]; ok {
		out = a
	} else if cap := r.groupCap(group, set); cap != "" && actionRank[cap] < actionRank[base] {
		out = cap
	}
	r.actions[id] = out
	r.ruleGroup[id] = [2]string{group, set}
	return out
}

// renderLayers renders every rule-set with its effective actions, then the
// policy's custom rules and exceptions.
func renderLayers(p policystore.RuntimePolicy, loaded []ruleset.LoadedRuleSet, res *resolver) ([]engine.Layer, error) {
	layers := make([]engine.Layer, 0, len(loaded)+1)
	for _, l := range loaded {
		a := l.Artifact
		a.Rules = make([]json.RawMessage, len(l.Artifact.Rules))
		for i, raw := range l.Artifact.Rules {
			meta, err := ruleset.ExtractRuleMeta(raw)
			if err != nil {
				return nil, err
			}
			action := res.action(meta.ID, meta.Group, a.ID, meta.Action)
			if action == meta.Action {
				a.Rules[i] = raw
				continue
			}
			if a.Rules[i], err = withAction(raw, action); err != nil {
				return nil, err
			}
		}
		data, err := ruleset.ToEngineLayerYAML(a)
		if err != nil {
			return nil, fmt.Errorf("rule-set %q: %w", a.ID, err)
		}
		layers = append(layers, engine.Layer{Name: ruleset.LayerName(a), YAML: data})
	}
	custom, err := customLayer(p, res)
	if err != nil {
		return nil, err
	}
	if custom != nil {
		layers = append(layers, *custom)
	}
	return layers, nil
}

// customLayer renders custom rules (with effective actions) and enabled
// exceptions; nil when the policy has neither.
func customLayer(p policystore.RuntimePolicy, res *resolver) (*engine.Layer, error) {
	enabled := 0
	for _, e := range p.Exceptions {
		if e.Enabled {
			enabled++
		}
	}
	if len(p.CustomRules) == 0 && enabled == 0 {
		return nil, nil
	}
	q := p.Clone()
	for i, r := range q.CustomRules {
		q.CustomRules[i].Action = res.action(r.ID, r.Group, "", r.Action)
	}
	data, err := policystore.CustomLayerYAML(q)
	if err != nil {
		return nil, err
	}
	return &engine.Layer{Name: policystore.CustomLayerName, YAML: data}, nil
}

// withAction replaces the action of a raw rule.
func withAction(raw json.RawMessage, action string) (json.RawMessage, error) {
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil {
		return nil, err
	}
	a, _ := json.Marshal(action)
	fields["action"] = a
	return json.Marshal(fields)
}

// ruleInfo reads the catalog attributes of a raw rule.
type ruleInfo struct {
	Priority int `json:"priority"`
	Layout   struct {
		Parts []struct {
			Hide *struct {
				Type string `json:"type"`
			} `json:"hide"`
		} `json:"parts"`
	} `json:"layout"`
	Examples json.RawMessage `json:"examples"`
}

func readRuleInfo(raw json.RawMessage) (priority int, types []string, examples bool) {
	var info ruleInfo
	if json.Unmarshal(raw, &info) != nil {
		return 0, []string{}, false
	}
	types = []string{}
	for _, part := range info.Layout.Parts {
		if part.Hide != nil && part.Hide.Type != "" && !slices.Contains(types, part.Hide.Type) {
			types = append(types, part.Hide.Type)
		}
	}
	ex := bytes.TrimSpace(info.Examples)
	return info.Priority, types, len(ex) > 0 && !bytes.Equal(ex, []byte("null")) && !bytes.Equal(ex, []byte("{}"))
}

// catalogMeta describes the rules of the default policy.
func catalogMeta(p policystore.RuntimePolicy, loaded []ruleset.LoadedRuleSet, res *resolver) CatalogMeta {
	m := CatalogMeta{Groups: []GroupMeta{}, Rules: []RuleMeta{}, RuleSets: []RuleSetMeta{}, Exceptions: []console.ExceptionItem{}, Wordlists: []string{}}
	groups := map[string]bool{}
	for _, l := range loaded {
		a := l.Artifact
		m.RuleSets = append(m.RuleSets, RuleSetMeta{ID: a.ID, Name: a.Name, Version: a.Version, Digest: l.Digest,
			RuleCount: len(a.Rules), GroupCount: len(a.Groups), Signed: !l.Subscription.InsecureUnsigned})
		for _, g := range a.Groups {
			if !groups[g.ID] {
				groups[g.ID] = true
				m.Groups = append(m.Groups, GroupMeta{GroupMeta: g, RuleSetID: a.ID})
			}
		}
		for name := range a.Wordlists {
			if !slices.Contains(m.Wordlists, name) {
				m.Wordlists = append(m.Wordlists, name)
			}
		}
		for _, raw := range a.Rules {
			s, err := ruleset.ExtractRuleMeta(raw)
			if err != nil {
				continue
			}
			prio, types, examples := readRuleInfo(raw)
			m.Rules = append(m.Rules, RuleMeta{RuleSummary: s, Priority: prio, RuleSetID: a.ID, DefaultAction: defaultAction(s.Action),
				EffectiveAction: res.actions[s.ID], EntityTypes: types, HasExamples: examples})
		}
		for i, raw := range a.Exceptions {
			m.Exceptions = append(m.Exceptions, console.ExceptionItem{Exception: rulesetException(a.ID, i, raw), Source: console.ExceptionSourceRuleSet, RuleSetID: a.ID})
		}
	}
	for _, r := range p.CustomRules {
		compiled, err := policystore.CompileRecipe(r)
		types := []string{}
		if err == nil {
			if data, err := json.Marshal(compiled); err == nil {
				_, types, _ = readRuleInfo(data)
			}
		}
		if r.Group != "" && !groups[r.Group] {
			groups[r.Group] = true
			m.Groups = append(m.Groups, GroupMeta{GroupMeta: ruleset.GroupMeta{ID: r.Group, Title: r.Group, Category: r.Category}})
		}
		examples := r.Recipe.Examples != nil && (len(r.Recipe.Examples.Match) > 0 || len(r.Recipe.Examples.Skip) > 0)
		m.Rules = append(m.Rules, RuleMeta{RuleSummary: ruleset.RuleSummary{ID: r.ID, Group: r.Group, Title: r.Title, Description: r.Description,
			Category: r.Category, Action: r.Action, Tier: r.Tier, Tags: r.Tags}, Priority: r.Priority, Custom: true,
			DefaultAction: defaultAction(r.Action), EffectiveAction: res.actions[r.ID], EntityTypes: types, HasExamples: examples})
	}
	// A custom rule replaces a rule-set rule of the same ID.
	seen := map[string]int{}
	out := m.Rules[:0]
	for _, r := range m.Rules {
		if i, ok := seen[r.ID]; ok {
			out[i] = r
			continue
		}
		seen[r.ID] = len(out)
		out = append(out, r)
	}
	m.Rules = out
	for _, e := range p.Exceptions {
		m.Exceptions = append(m.Exceptions, console.ExceptionItem{Exception: e, Source: console.ExceptionSourcePolicy, Editable: true})
	}
	slices.Sort(m.Wordlists)
	return m
}

func defaultAction(a string) string {
	if a == "" {
		return policystore.ActionEnforce
	}
	return a
}

// rulesetException shows a rule-set exception in the policy shape.
func rulesetException(set string, i int, raw json.RawMessage) policystore.PolicyException {
	var e policystore.PolicyException
	_ = json.Unmarshal(raw, &e)
	e.ID = fmt.Sprintf("%s:%d", set, i)
	e.Enabled = true
	return e
}

// ruleSources renders each effective rule as YAML.
func ruleSources(p policystore.RuntimePolicy, loaded []ruleset.LoadedRuleSet, res *resolver) map[string]string {
	out := map[string]string{}
	render := func(raw json.RawMessage) (string, bool) {
		var v any
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.UseNumber()
		if dec.Decode(&v) != nil {
			return "", false
		}
		node, err := ruleset.JSONValueToYAML(v)
		if err != nil {
			return "", false
		}
		var buf bytes.Buffer
		enc := yaml.NewEncoder(&buf)
		enc.SetIndent(2)
		if enc.Encode(node) != nil || enc.Close() != nil {
			return "", false
		}
		return buf.String(), true
	}
	for _, l := range loaded {
		for _, raw := range l.Artifact.Rules {
			s, err := ruleset.ExtractRuleMeta(raw)
			if err != nil {
				continue
			}
			if a := res.actions[s.ID]; a != "" && a != s.Action {
				if raw, err = withAction(raw, a); err != nil {
					continue
				}
			}
			if src, ok := render(raw); ok {
				out[s.ID] = src
			}
		}
	}
	for _, r := range p.CustomRules {
		r.Action = res.actions[r.ID]
		compiled, err := policystore.CompileRecipe(r)
		if err != nil {
			continue
		}
		data, err := json.Marshal(compiled)
		if err != nil {
			continue
		}
		if src, ok := render(data); ok {
			out[r.ID] = src
		}
	}
	return out
}

// counts tallies the effective actions of the catalog.
func (m CatalogMeta) counts() (total, enforce, observe, disabled int) {
	for _, r := range m.Rules {
		total++
		switch r.EffectiveAction {
		case policystore.ActionEnforce:
			enforce++
		case policystore.ActionObserve:
			observe++
		default:
			disabled++
		}
	}
	return
}

func invalidf(format string, args ...any) error {
	return &console.ServiceError{Kind: console.ErrInvalid, Message: fmt.Sprintf(format, args...)}
}

func containsFold(list []string, v string) bool {
	return slices.ContainsFunc(list, func(s string) bool { return strings.EqualFold(s, v) })
}
