package policyctl

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io/fs"
	"slices"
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

// CompiledBundle is everything one policy version compiles into. It is
// immutable once published.
type CompiledBundle struct {
	Version       int64
	UpdatedAt     time.Time
	Policy        policystore.RuntimePolicy
	DefaultPolicy *engine.Policy
	Security      policystore.SecurityPolicy
	CatalogMeta   CatalogMeta
	CompiledAt    time.Time

	ruleSets []ruleset.LoadedRuleSet
	layers   []engine.Layer
	sources  func() map[string]string
	preview  preview // policies compiled for previews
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

// compile builds a bundle for a policy state from loaded rule-sets with
// the current host settings.
func (c *Controller) compile(ctx context.Context, state policystore.PolicyState, loaded []ruleset.LoadedRuleSet) (*CompiledBundle, error) {
	return c.compileWith(ctx, state, loaded, *c.settings.Load())
}

func (c *Controller) compileWith(ctx context.Context, state policystore.PolicyState, loaded []ruleset.LoadedRuleSet, hs HostSettings) (*CompiledBundle, error) {
	p := state.Policy
	if len(loaded) == 0 {
		return nil, ErrNoRuleSets
	}
	if err := c.checkHost(p); err != nil {
		return nil, err
	}
	b := &CompiledBundle{
		Version:    state.Version,
		UpdatedAt:  state.UpdatedAt,
		Policy:     p.Clone(),
		Security:   p.Security,
		ruleSets:   loaded,
		CompiledAt: c.cfg.Now(),
	}
	res := newResolver(p, loaded)
	layers, err := renderLayers(p, loaded, res)
	if err != nil {
		return nil, err
	}
	b.layers = layers
	if b.DefaultPolicy, err = c.compileSpecWith(ctx, p, layers, hs); err != nil {
		return nil, err
	}
	b.CatalogMeta = catalogMeta(p, loaded, res)
	b.sources = sync.OnceValue(func() map[string]string { return ruleSources(p, loaded, res) })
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
	return nil
}

func (c *Controller) compileSpec(ctx context.Context, p policystore.RuntimePolicy, layers []engine.Layer) (*engine.Policy, error) {
	return c.compileSpecWith(ctx, p, layers, *c.settings.Load())
}

func (c *Controller) compileSpecWith(ctx context.Context, p policystore.RuntimePolicy, layers []engine.Layer, hs HostSettings) (*engine.Policy, error) {
	spec := engine.PolicySpec{
		RevisionSalt: c.cfg.RevisionSalt,
		Layers:       layers,
		Builtins:     emptyBuiltins,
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

// resolver computes effective rule actions and mask modes in 3 levels:
//  1. YAML rule base (default enforce) capped downward by group.default_action
//     and wildcard GroupOverrides["*"].
//  2. Explicit GroupOverrides[group] / GroupOverrides[ruleset] (true override)
//     and GroupMasks[group|ruleset|"*"].
//  3. RuleOverrides[id] / RuleMasks[id] (highest priority).
type resolver struct {
	groupDefault  map[string]string    // group -> artifact default_action
	groupOverride map[string]string    // group / ruleset / "*" -> action
	ruleOverride  map[string]string    // rule -> exact action
	groupMask     map[string]string    // group / ruleset / "*" -> mask mode
	ruleMask      map[string]string    // rule -> exact mask mode
	ruleGroup     map[string][2]string // rule -> {group, ruleset}
	actions       map[string]string    // computed: rule -> effective action
	masks         map[string]string    // computed: rule -> effective mask mode
}

var actionRank = map[string]int{policystore.ActionDisabled: 0, policystore.ActionObserve: 1, policystore.ActionEnforce: 2}

func newResolver(p policystore.RuntimePolicy, loaded []ruleset.LoadedRuleSet) *resolver {
	r := &resolver{
		groupDefault:  map[string]string{},
		groupOverride: p.GroupOverrides,
		ruleOverride:  map[string]string{},
		groupMask:     p.GroupMasks,
		ruleMask:      map[string]string{},
		ruleGroup:     map[string][2]string{},
		actions:       map[string]string{},
		masks:         map[string]string{},
	}
	for _, l := range loaded {
		for _, g := range l.Artifact.Groups {
			if g.DefaultAction != "" {
				r.groupDefault[g.ID] = g.DefaultAction
			}
		}
	}
	for k, v := range p.RuleOverrides {
		r.ruleOverride[k] = v
	}
	for k, v := range p.RuleMasks {
		r.ruleMask[k] = v
	}
	return r
}

func (r *resolver) explicitGroupAction(group, set string) string {
	if group != "" {
		if a, ok := r.groupOverride[group]; ok {
			return a
		}
	}
	if set != "" {
		if a, ok := r.groupOverride[set]; ok {
			return a
		}
	}
	return ""
}

// groupEffectiveAction resolves the effective action of a group: explicit
// group/ruleset override wins; otherwise the artifact group default (default
// enforce) is capped downward by wildcard GroupOverrides["*"].
func (r *resolver) groupEffectiveAction(group, set string) string {
	if a := r.explicitGroupAction(group, set); a != "" {
		return a
	}
	eff := r.groupDefault[group]
	if eff == "" {
		eff = policystore.ActionEnforce
	}
	if cap := r.groupOverride[policystore.GroupWildcard]; cap != "" && actionRank[cap] < actionRank[eff] {
		eff = cap
	}
	return eff
}

// groupEffectiveMask returns the mask mode set for group, its ruleset, or "*".
func (r *resolver) groupEffectiveMask(group, set string) string {
	for _, key := range []string{group, set, policystore.GroupWildcard} {
		if key == "" {
			continue
		}
		if m, ok := r.groupMask[key]; ok {
			return m
		}
	}
	return ""
}

// action resolves the effective action of a rule whose YAML action is base:
//  1. RuleOverrides[id]
//  2. explicit GroupOverrides[group] or GroupOverrides[ruleset] (true override)
//  3. YAML base (default enforce), capped downward by group.default_action and
//     by wildcard GroupOverrides["*"].
func (r *resolver) action(id, group, set, base string) string {
	if base == "" {
		base = policystore.ActionEnforce
	}
	out := base
	switch {
	case r.ruleOverride[id] != "":
		out = r.ruleOverride[id]
	case r.explicitGroupAction(group, set) != "":
		out = r.explicitGroupAction(group, set)
	default:
		if cap := r.groupDefault[group]; cap != "" && actionRank[cap] < actionRank[out] {
			out = cap
		}
		if cap := r.groupOverride[policystore.GroupWildcard]; cap != "" && actionRank[cap] < actionRank[out] {
			out = cap
		}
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
	} else if g := r.groupEffectiveMask(group, set); g != "" && info.Allows(g) {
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
