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

// emptyBuiltins is the engine's base catalog: every rule comes from
// rule-sets and custom rules.
var emptyBuiltins = fstest.MapFS{}

// EmptyBuiltins is the engine's base catalog for policies built only from
// rule-set layers.
func EmptyBuiltins() fs.FS { return emptyBuiltins }

// CompiledRoute is one enabled route policy of a bundle.
type CompiledRoute struct {
	ID          string
	Name        string
	Priority    int
	Mode        string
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
	// Mode is the effective mode of the default policy; Security the
	// effective security settings.
	Mode        string
	Security    policystore.SecurityPolicy
	CatalogMeta CatalogMeta
	CompiledAt  time.Time

	ruleSets []ruleset.LoadedRuleSet
	layers   []engine.Layer // the default policy's rule layers
	sources  func() map[string]string
	preview  preview // policies compiled for previews
}

// RouteMode is the mode of a route ("" selects the default policy).
func (b *CompiledBundle) RouteMode(routeID string) string {
	if r := b.route(routeID); r != nil {
		return r.Mode
	}
	return b.Mode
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

// RuleMeta is one rule with its provenance, effective action and mask mode.
type RuleMeta struct {
	ruleset.RuleSummary
	Priority        int
	RuleSetID       string
	Custom          bool
	DefaultAction   string
	EffectiveAction string
	EntityTypes     []string
	HasExamples     bool
	Mask            maskInfo
	EffectiveMask   string
	Raw             json.RawMessage // the rule as its rule-set (or the builder) defines it
}

// RuleSetMeta is a loaded rule-set.
type RuleSetMeta struct {
	ID, Name, Version, Digest string
	RuleCount, GroupCount     int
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
	b.Mode = effectiveMode(p)
	b.Security = p.Security
	profile := profileByID(p, p.ActiveProfileID)
	def := newResolver(p, loaded, profile, nil)
	layers, err := renderLayers(p, loaded, def)
	if err != nil {
		return nil, err
	}
	b.layers = layers
	if b.DefaultPolicy, err = c.compileSpecWith(ctx, p, layers, b.Mode, hs); err != nil {
		return nil, err
	}
	routes := enabledRoutes(p.Routes)
	entries := make([]engine.RouteEntry, 0, len(routes))
	for _, r := range routes {
		rp := profile
		if r.ProfileID != "" {
			rp = profileByID(p, r.ProfileID)
		}
		res := newResolver(p, loaded, rp, &r)
		mode := b.Mode
		if rp != nil && r.ProfileID != "" && rp.Mode != "" {
			mode = rp.Mode
		}
		if r.Mode != "" {
			mode = r.Mode
		}
		rl, err := renderLayers(p, loaded, res)
		if err != nil {
			return nil, err
		}
		pol, err := c.compileSpecWith(ctx, p, rl, mode, hs)
		if err != nil {
			return nil, fmt.Errorf("route %q: %w", r.ID, err)
		}
		m := engine.RouteMatcher{Endpoints: r.Match.Endpoints, Hosts: r.Match.Hosts, Providers: r.Match.Providers,
			Models: r.Match.Models, Operations: r.Match.Operations, Callers: r.Match.Callers}
		b.Routes = append(b.Routes, CompiledRoute{ID: r.ID, Name: r.Name, Priority: r.Priority, Mode: mode,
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
	if !h.SupportsTelemetryPolicy && p.Security.Telemetry != "" && p.Security.Telemetry != policystore.TelemetryMask {
		return invalidf("security.telemetry: %s does not handle telemetry endpoints", h.HostKind)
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

// effectiveMode returns the active profile's mode, or ModeMask when no
// profile sets one.
func effectiveMode(p policystore.RuntimePolicy) string {
	if pr := profileByID(p, p.ActiveProfileID); pr != nil && pr.Mode != "" {
		return pr.Mode
	}
	return policystore.ModeMask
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

func (c *Controller) compileSpec(ctx context.Context, p policystore.RuntimePolicy, layers []engine.Layer, mode string) (*engine.Policy, error) {
	return c.compileSpecWith(ctx, p, layers, mode, *c.settings.Load())
}

func (c *Controller) compileSpecWith(ctx context.Context, p policystore.RuntimePolicy, layers []engine.Layer, mode string, hs HostSettings) (*engine.Policy, error) {
	spec := engine.PolicySpec{
		RevisionSalt: c.cfg.RevisionSalt,
		Layers:       layers,
		Builtins:     emptyBuiltins,
		Mode:         engine.Mode(mode),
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

// resolver computes effective rule actions and mask modes for one policy
// context.
type resolver struct {
	groupDefault map[string]string    // group -> artifact default_action
	caps         []map[string]string  // group action layers, later wins
	ruleOverride map[string]string    // rule -> exact action
	maskLayers   []map[string]string  // group mask mode layers, later wins
	ruleMask     map[string]string    // rule -> exact mask mode
	ruleGroup    map[string][2]string // rule -> {group, ruleset}
	actions      map[string]string    // computed: rule -> effective action
	masks        map[string]string    // computed: rule -> effective mask mode
}

var actionRank = map[string]int{policystore.ActionDisabled: 0, policystore.ActionObserve: 1, policystore.ActionEnforce: 2}

// newResolver layers the rule-set defaults, the profile, the policy's
// overrides and the route (nil for the default policy).
func newResolver(p policystore.RuntimePolicy, loaded []ruleset.LoadedRuleSet, profile *policystore.Profile, route *policystore.RoutePolicy) *resolver {
	r := &resolver{groupDefault: map[string]string{}, ruleOverride: map[string]string{}, ruleMask: map[string]string{},
		ruleGroup: map[string][2]string{}, actions: map[string]string{}, masks: map[string]string{}}
	for _, l := range loaded {
		for _, g := range l.Artifact.Groups {
			if g.DefaultAction != "" {
				r.groupDefault[g.ID] = g.DefaultAction
			}
		}
	}
	add := func(layers *[]map[string]string, m map[string]string) {
		if len(m) > 0 {
			*layers = append(*layers, m)
		}
	}
	if profile != nil {
		add(&r.caps, profile.GroupActions)
		add(&r.maskLayers, profile.GroupMasks)
	}
	groupActions := make(map[string]string, len(p.GroupOverrides))
	for k, v := range p.GroupOverrides {
		groupActions[k] = v.Action
	}
	add(&r.caps, groupActions)
	groupMasks := make(map[string]string, len(p.GroupMasks))
	for k, v := range p.GroupMasks {
		groupMasks[k] = v.MaskMode
	}
	add(&r.maskLayers, groupMasks)
	if route != nil {
		add(&r.caps, route.GroupActions)
		add(&r.maskLayers, route.GroupMasks)
	}
	for k, v := range p.RuleOverrides {
		r.ruleOverride[k] = v.Action
	}
	for k, v := range p.RuleMasks {
		r.ruleMask[k] = v.MaskMode
	}
	return r
}

// lastNamed is the value of the last layer that names the group, its
// rule-set or the wildcard; "" when none does.
func lastNamed(layers []map[string]string, group, set string) string {
	out := ""
	for _, layer := range layers {
		for _, key := range []string{group, set, policystore.GroupWildcard} {
			if key == "" {
				continue
			}
			if a, ok := layer[key]; ok {
				out = a
				break
			}
		}
	}
	return out
}

// groupCap is the action a group's rules may at most have; "" without a cap.
func (r *resolver) groupCap(group, set string) string {
	if cap := lastNamed(r.caps, group, set); cap != "" {
		return cap
	}
	return r.groupDefault[group]
}

// groupMask is the mask mode the layers set for a group; "" when none does.
func (r *resolver) groupMask(group, set string) string { return lastNamed(r.maskLayers, group, set) }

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

// mask is the effective mask mode of a rule: its own override, else its
// group's mode when the rule supports it, else the mode the rule declares.
func (r *resolver) mask(id, group, set string, info maskInfo) string {
	out := info.Base
	if m, ok := r.ruleMask[id]; ok && info.Allows(m) {
		out = m
	} else if g := r.groupMask(group, set); g != "" && info.Allows(g) {
		out = g
	}
	r.masks[id] = out
	return out
}

// maskInfo is what a rule declares about masking.
type maskInfo struct {
	Base         string // the declared mode: token, alias or redact
	AliasCapable bool   // the rule names an alias source
	Structure    bool   // a structure rule never masks with a marker
	Source       json.RawMessage
}

// Allows reports whether the rule can mask in mode m.
func (i maskInfo) Allows(m string) bool {
	switch m {
	case policystore.MaskToken:
		return !i.Structure
	case policystore.MaskAlias:
		return i.AliasCapable
	case policystore.MaskRedact:
		return true
	}
	return false
}

// Modes lists the modes the rule can mask in.
func (i maskInfo) Modes() []string {
	out := []string{}
	for _, m := range []string{policystore.MaskToken, policystore.MaskAlias, policystore.MaskRedact} {
		if i.Allows(m) {
			out = append(out, m)
		}
	}
	return out
}

// readMask reads the mask declaration of a raw rule.
func readMask(raw json.RawMessage) maskInfo {
	var r struct {
		Mask  json.RawMessage `json:"mask"`
		Field *struct {
			Structure string `json:"structure"`
		} `json:"field"`
	}
	info := maskInfo{Base: policystore.MaskToken}
	if json.Unmarshal(raw, &r) != nil {
		return info
	}
	info.Structure = r.Field != nil && r.Field.Structure != ""
	var m struct {
		Mode      string          `json:"mode"`
		Pool      string          `json:"pool"`
		Generator string          `json:"generator"`
		Types     json.RawMessage `json:"types"`
	}
	if len(r.Mask) > 0 && json.Unmarshal(r.Mask, &m) == nil {
		if m.Mode != "" {
			info.Base = m.Mode
		}
		types := bytes.TrimSpace(m.Types)
		info.AliasCapable = m.Pool != "" || m.Generator != "" || len(types) > 0 && !bytes.Equal(types, []byte("null")) && !bytes.Equal(types, []byte("{}"))
		info.Source = r.Mask
	}
	return info
}

// customMask is the mask declaration of a custom rule.
func customMask(r policystore.CustomRule) maskInfo {
	if r.MaskMode == "" {
		return maskInfo{Base: policystore.MaskToken}
	}
	return maskInfo{Base: r.MaskMode}
}

// effectiveRaw renders a rule-set rule with its effective action and mask
// mode, unchanged when both are the declared ones.
func (r *resolver) effectiveRaw(raw json.RawMessage, set string) (json.RawMessage, error) {
	meta, err := ruleset.ExtractRuleMeta(raw)
	if err != nil {
		return nil, err
	}
	info := readMask(raw)
	action := r.action(meta.ID, meta.Group, set, meta.Action)
	mode := r.mask(meta.ID, meta.Group, set, info)
	if action == meta.Action && mode == info.Base {
		return raw, nil
	}
	return withOverrides(raw, action, mode)
}

// renderLayers renders every rule-set with its effective actions and mask
// modes, then the policy's custom rules and exceptions.
func renderLayers(p policystore.RuntimePolicy, loaded []ruleset.LoadedRuleSet, res *resolver) ([]engine.Layer, error) {
	layers := make([]engine.Layer, 0, len(loaded)+1)
	for _, l := range loaded {
		a := l.Artifact
		a.Rules = make([]json.RawMessage, len(l.Artifact.Rules))
		for i, raw := range l.Artifact.Rules {
			var err error
			if a.Rules[i], err = res.effectiveRaw(raw, a.ID); err != nil {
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

// effectiveCustom is a custom rule with its effective action and mask mode.
func (r *resolver) effectiveCustom(c policystore.CustomRule) policystore.CustomRule {
	c.Action = r.action(c.ID, c.Group, "", c.Action)
	c.MaskMode = r.mask(c.ID, c.Group, "", customMask(c))
	if c.MaskMode == policystore.MaskToken {
		c.MaskMode = ""
	}
	return c
}

// customLayer renders custom rules (with effective actions and mask modes)
// and enabled exceptions; nil when the policy has neither.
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
		q.CustomRules[i] = res.effectiveCustom(r)
	}
	data, err := policystore.CustomLayerYAML(q)
	if err != nil {
		return nil, err
	}
	return &engine.Layer{Name: policystore.CustomLayerName, YAML: data}, nil
}

// withOverrides replaces the action and the mask mode of a raw rule,
// keeping its alias sources.
func withOverrides(raw json.RawMessage, action, mode string) (json.RawMessage, error) {
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil {
		return nil, err
	}
	a, _ := json.Marshal(action)
	fields["action"] = a
	mask := map[string]json.RawMessage{}
	if m := fields["mask"]; len(m) > 0 && !bytes.Equal(bytes.TrimSpace(m), []byte("null")) {
		if err := json.Unmarshal(m, &mask); err != nil {
			return nil, err
		}
	}
	mask["mode"], _ = json.Marshal(mode)
	if fields["mask"], _ = json.Marshal(mask); mode == policystore.MaskToken && len(mask) == 1 {
		delete(fields, "mask")
	}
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
			RuleCount: len(a.Rules), GroupCount: len(a.Groups)})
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
				EffectiveAction: res.actions[s.ID], EntityTypes: types, HasExamples: examples,
				Mask: readMask(raw), EffectiveMask: res.masks[s.ID], Raw: raw})
		}
		for i, raw := range a.Exceptions {
			m.Exceptions = append(m.Exceptions, console.ExceptionItem{Exception: rulesetException(a.ID, i, raw), Source: console.ExceptionSourceRuleSet, RuleSetID: a.ID})
		}
	}
	for _, r := range p.CustomRules {
		compiled, err := policystore.CompileRecipe(r)
		types := []string{}
		var raw json.RawMessage
		if err == nil {
			if data, err := json.Marshal(compiled); err == nil {
				_, types, _ = readRuleInfo(data)
				raw = data
			}
		}
		if r.Group != "" && !groups[r.Group] {
			groups[r.Group] = true
			m.Groups = append(m.Groups, GroupMeta{GroupMeta: ruleset.GroupMeta{ID: r.Group, Title: r.Group, Category: r.Category}})
		}
		examples := r.Recipe.Examples != nil && (len(r.Recipe.Examples.Match) > 0 || len(r.Recipe.Examples.Skip) > 0)
		m.Rules = append(m.Rules, RuleMeta{RuleSummary: ruleset.RuleSummary{ID: r.ID, Group: r.Group, Title: r.Title, Description: r.Description,
			Category: r.Category, Action: r.Action, Tier: r.Tier, Tags: r.Tags}, Priority: r.Priority, Custom: true,
			DefaultAction: defaultAction(r.Action), EffectiveAction: res.actions[r.ID], EntityTypes: types, HasExamples: examples,
			Mask: customMask(r), EffectiveMask: res.masks[r.ID], Raw: raw})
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
			if a, m := res.actions[s.ID], res.masks[s.ID]; a != "" && (a != s.Action || m != readMask(raw).Base) {
				if raw, err = withOverrides(raw, a, m); err != nil {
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
		if r.MaskMode = res.masks[r.ID]; r.MaskMode == policystore.MaskToken {
			r.MaskMode = ""
		}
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
