package policyctl

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"

	"github.com/andreeyka/llm-guard/console"
	"github.com/andreeyka/llm-guard/console/policystore"
	"github.com/andreeyka/llm-guard/console/ruleset"
	"github.com/andreeyka/llm-guard/engine"
)

// mapError turns store, rule-set and engine errors into contract errors
// with safe messages.
func mapError(err error) error {
	if err == nil {
		return nil
	}
	var se *console.ServiceError
	if errors.As(err, &se) {
		return err
	}
	var conflict *policystore.ConflictError
	var fault *engine.Fault
	switch {
	case errors.As(err, &conflict):
		return &console.ServiceError{Kind: console.ErrConflict, Message: conflict.Error(), Field: "expected_version"}
	case errors.Is(err, policystore.ErrInvalidPolicy), errors.Is(err, policystore.ErrInvalidRecipe),
		errors.Is(err, ruleset.ErrInvalidSubscription), errors.Is(err, ruleset.ErrInvalidManifest):
		return console.Fail(console.ErrInvalid, err.Error())
	case errors.Is(err, ruleset.ErrUnknownSubscription), errors.Is(err, ruleset.ErrNoUpdate), errors.Is(err, ruleset.ErrNoPrevious):
		return console.Fail(console.ErrNotFound, err.Error())
	case errors.Is(err, ruleset.ErrDigestMismatch):
		return &console.ServiceError{Kind: console.ErrConflict, Message: err.Error(), Field: "expected_digest"}
	case errors.Is(err, ErrNoRuleSets):
		return console.Fail(console.ErrInvalid, err.Error())
	case errors.As(err, &fault):
		if fault.Code == engine.CodeInvalidPolicy && len(fault.Diagnostics) > 0 {
			d := fault.Diagnostics[0]
			return &console.ServiceError{Kind: console.ErrInvalid, Message: cmpOr(d.Message, "the policy does not compile"), Field: d.Field, Rule: d.Rule, File: d.File, Detail: d.Detail}
		}
		return console.Fail(console.ErrInvalid, "the policy does not compile: "+fault.Code)
	case errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
		return err
	}
	return console.Fail(console.ErrUnavailable, err.Error())
}

func cmpOr(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

// Mutate applies fn to a copy of the head policy under compare-and-swap,
// compiles the result (loading changed rule-sets) and only then stores and
// publishes it. A change that alters nothing returns the head unchanged.
func (c *Controller) Mutate(ctx context.Context, expectedVersion int64, fn func(*policystore.RuntimePolicy) error) (*CompiledBundle, error) {
	return c.mutate(ctx, expectedVersion, fn, nil)
}

func (c *Controller) mutate(ctx context.Context, expectedVersion int64, fn func(*policystore.RuntimePolicy) error, resolved *ruleset.ResolvedSubscription) (*CompiledBundle, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	b, err := c.mutateLocked(ctx, expectedVersion, fn, resolved)
	return b, mapError(err)
}

func (c *Controller) mutateLocked(ctx context.Context, expectedVersion int64, fn func(*policystore.RuntimePolicy) error, resolved *ruleset.ResolvedSubscription) (*CompiledBundle, error) {
	head, err := c.store.Current(ctx)
	if err != nil {
		return nil, err
	}
	if expectedVersion != head.Version {
		return nil, &policystore.ConflictError{Expected: expectedVersion, Current: head.Version}
	}
	next := head.Policy.Clone()
	if err := fn(&next); err != nil {
		return nil, err
	}
	if err := policystore.Validate(next); err != nil {
		return nil, err
	}
	loaded := c.sets.Current()
	setsChanged := !reflect.DeepEqual(head.Policy.RuleSets, next.RuleSets)
	if setsChanged {
		if loaded, err = c.loadRuleSets(ctx, next.RuleSets, resolved); err != nil {
			c.restoreRuleSets(ctx, head.Policy.RuleSets)
			return nil, err
		}
	}
	candidate, err := c.compile(ctx, policystore.PolicyState{Version: head.Version, UpdatedAt: head.UpdatedAt, Policy: next}, loaded)
	if err != nil {
		if setsChanged {
			c.restoreRuleSets(ctx, head.Policy.RuleSets)
		}
		return nil, err
	}
	state, err := c.store.Update(ctx, head.Version, func(p *policystore.RuntimePolicy) error {
		*p = next.Clone()
		return nil
	})
	if err != nil {
		if setsChanged {
			c.restoreRuleSets(ctx, head.Policy.RuleSets)
		}
		return nil, err
	}
	if state.Version == head.Version {
		return c.Current(), nil
	}
	candidate.Version, candidate.UpdatedAt, candidate.Policy = state.Version, state.UpdatedAt, state.Policy.Clone()
	if err := c.install(ctx, candidate); err != nil {
		c.lastErr.Store(err.Error())
		if reverted, rerr := c.store.Update(context.WithoutCancel(ctx), state.Version, func(p *policystore.RuntimePolicy) error {
			*p = head.Policy.Clone()
			return nil
		}); rerr != nil {
			err = errors.Join(err, rerr)
		} else if cur := c.current.Load(); cur != nil {
			updated := &CompiledBundle{
				Version:       reverted.Version,
				UpdatedAt:     reverted.UpdatedAt,
				Policy:        cur.Policy,
				DefaultPolicy: cur.DefaultPolicy,
				Security:      cur.Security,
				CatalogMeta:   cur.CatalogMeta,
				CompiledAt:    cur.CompiledAt,
				ruleSets:      cur.ruleSets,
				layers:        cur.layers,
				sources:       cur.sources,
			}
			c.current.Store(updated)
		}
		if setsChanged {
			c.restoreRuleSets(ctx, head.Policy.RuleSets)
		}
		return nil, err
	}
	return candidate, nil
}

// restoreRuleSets reloads the previous subscriptions after a refused change.
func (c *Controller) restoreRuleSets(ctx context.Context, subs []ruleset.Subscription) {
	if _, err := c.sets.Load(context.WithoutCancel(ctx), subs); err != nil {
		c.lastErr.Store(err.Error())
	}
}

// View renders the policy payload of a bundle.
func (c *Controller) View(b *CompiledBundle) console.PolicyView {
	total, enforce, observe, disabled := b.CatalogMeta.counts()
	endpoints := append([]console.EndpointInfo{}, c.cfg.Endpoints...)
	return console.PolicyView{
		Version: b.Version, UpdatedAt: b.UpdatedAt, Policy: b.Policy.Clone(),
		HostKind: c.cfg.Host.HostKind, HostCapabilities: c.cfg.Host, Endpoints: endpoints,
		CompiledRevision: string(b.DefaultPolicy.Revision()), CompiledRuleCount: total, ActiveRuleCount: enforce,
		ObserveRuleCount: observe, DisabledRuleCount: disabled, LastError: c.LastError(),
	}
}

// PolicyView is the GET policy payload of the current bundle.
func (c *Controller) PolicyView() console.PolicyView { return c.View(c.Current()) }

func (c *Controller) viewOf(b *CompiledBundle, err error) (console.PolicyView, error) {
	if err != nil {
		return console.PolicyView{}, err
	}
	return c.View(b), nil
}

// SetSecurity replaces the security settings.
func (c *Controller) SetSecurity(ctx context.Context, expectedVersion int64, s policystore.SecurityPolicy) (console.PolicyView, error) {
	return c.viewOf(c.Mutate(ctx, expectedVersion, func(p *policystore.RuntimePolicy) error {
		p.Security = s
		return nil
	}))
}

// Export renders the current policy as a portable YAML backup.
func (c *Controller) Export(ctx context.Context) (console.PolicyExport, error) {
	data, err := c.store.Export(ctx)
	if err != nil {
		return console.PolicyExport{}, mapError(err)
	}
	head, err := c.store.Current(ctx)
	if err != nil {
		return console.PolicyExport{}, mapError(err)
	}
	return console.PolicyExport{Version: head.Version, Format: "yaml", Data: string(data)}, nil
}

// Import replaces the policy with a validated backup.
func (c *Controller) Import(ctx context.Context, expectedVersion int64, data string) (console.PolicyView, error) {
	p, err := policystore.DecodeImport([]byte(data))
	if err != nil {
		return console.PolicyView{}, mapError(err)
	}
	return c.viewOf(c.Mutate(ctx, expectedVersion, func(q *policystore.RuntimePolicy) error {
		*q = p.Clone()
		return nil
	}))
}

// SetGroupAction overrides (or, with action "", clears the override of) a
// group, rule-set or the wildcard "*".
func (c *Controller) SetGroupAction(ctx context.Context, expectedVersion int64, group, action string) (console.PolicyView, error) {
	return c.setOverride(ctx, expectedVersion, []string{group}, action, "group", func(p *policystore.RuntimePolicy) *map[string]string {
		return &p.GroupOverrides
	})
}

// SetRuleAction overrides (or clears the override of) rules.
func (c *Controller) SetRuleAction(ctx context.Context, expectedVersion int64, rules []string, action string) (console.PolicyView, error) {
	return c.setOverride(ctx, expectedVersion, rules, action, "rules", func(p *policystore.RuntimePolicy) *map[string]string {
		return &p.RuleOverrides
	})
}

func (c *Controller) setOverride(ctx context.Context, expectedVersion int64, keys []string, action, field string, target func(*policystore.RuntimePolicy) *map[string]string) (console.PolicyView, error) {
	if len(keys) == 0 || slices.Contains(keys, "") {
		return console.PolicyView{}, &console.ServiceError{Kind: console.ErrInvalid, Field: field, Message: "name at least one " + field}
	}
	if action != "" && !policystore.ValidAction(action) {
		return console.PolicyView{}, &console.ServiceError{Kind: console.ErrInvalid, Field: "action", Message: "action must be enforce, observe, disabled or empty"}
	}
	return c.viewOf(c.Mutate(ctx, expectedVersion, func(p *policystore.RuntimePolicy) error {
		m := target(p)
		if *m == nil {
			*m = map[string]string{}
		}
		for _, key := range keys {
			if action == "" {
				delete(*m, key)
				continue
			}
			(*m)[key] = action
		}
		return nil
	}))
}

// SetGroupMask overrides (or, with mode "", clears the override of) the mask
// mode of a group, rule-set or the wildcard "*".
func (c *Controller) SetGroupMask(ctx context.Context, expectedVersion int64, group, mode string) (console.PolicyView, error) {
	return c.setMask(ctx, expectedVersion, []string{group}, mode, "group", func(p *policystore.RuntimePolicy) *map[string]string {
		return &p.GroupMasks
	})
}

// SetRuleMask overrides (or clears the override of) the mask mode of rules.
// Every rule must support the mode: alias needs an alias source and a
// structure rule never masks with a marker.
func (c *Controller) SetRuleMask(ctx context.Context, expectedVersion int64, rules []string, mode string) (console.PolicyView, error) {
	if mode != "" {
		meta := c.Current().CatalogMeta
		for _, id := range rules {
			r, ok := meta.Rule(id)
			switch {
			case !ok:
				return console.PolicyView{}, &console.ServiceError{Kind: console.ErrNotFound, Field: "rules", Rule: id, Message: "unknown rule " + id}
			case !r.Mask.Allows(mode):
				return console.PolicyView{}, &console.ServiceError{Kind: console.ErrInvalid, Field: "mask_mode", Rule: id,
					Message: fmt.Sprintf("rule %s cannot mask with %s; it supports %s", id, mode, strings.Join(r.Mask.Modes(), ", "))}
			}
		}
	}
	return c.setMask(ctx, expectedVersion, rules, mode, "rules", func(p *policystore.RuntimePolicy) *map[string]string {
		return &p.RuleMasks
	})
}

func (c *Controller) setMask(ctx context.Context, expectedVersion int64, keys []string, mode, field string, target func(*policystore.RuntimePolicy) *map[string]string) (console.PolicyView, error) {
	if len(keys) == 0 || slices.Contains(keys, "") {
		return console.PolicyView{}, &console.ServiceError{Kind: console.ErrInvalid, Field: field, Message: "name at least one " + field}
	}
	if mode != "" && !policystore.ValidMaskMode(mode) {
		return console.PolicyView{}, &console.ServiceError{Kind: console.ErrInvalid, Field: "mask_mode", Message: "mask_mode must be token, alias, redact or empty"}
	}
	return c.viewOf(c.Mutate(ctx, expectedVersion, func(p *policystore.RuntimePolicy) error {
		m := target(p)
		if *m == nil {
			*m = map[string]string{}
		}
		for _, key := range keys {
			if mode == "" {
				delete(*m, key)
				continue
			}
			(*m)[key] = mode
		}
		return nil
	}))
}

// SaveCustomRule creates or updates a custom rule. The rule must compile,
// pass its own examples and compile into the full catalog.
func (c *Controller) SaveCustomRule(ctx context.Context, expectedVersion int64, r policystore.CustomRule) (console.PolicyView, error) {
	if res, err := c.PreviewCustomRule(ctx, r, "", "", "", ""); err != nil {
		return console.PolicyView{}, err
	} else if !res.Valid {
		e := res.Errors[0]
		return console.PolicyView{}, &console.ServiceError{Kind: console.ErrInvalid, Field: e.Field, Message: e.Message, Rule: r.ID}
	}
	return c.viewOf(c.Mutate(ctx, expectedVersion, func(p *policystore.RuntimePolicy) error {
		for i := range p.CustomRules {
			if p.CustomRules[i].ID == r.ID {
				p.CustomRules[i] = r
				return nil
			}
		}
		p.CustomRules = append(p.CustomRules, r)
		return nil
	}))
}

// DeleteCustomRule removes a custom rule and its rule overrides.
func (c *Controller) DeleteCustomRule(ctx context.Context, expectedVersion int64, id string) (console.PolicyView, error) {
	return c.viewOf(c.Mutate(ctx, expectedVersion, func(p *policystore.RuntimePolicy) error {
		i := slices.IndexFunc(p.CustomRules, func(r policystore.CustomRule) bool { return r.ID == id })
		if i < 0 {
			return &console.ServiceError{Kind: console.ErrNotFound, Field: "id", Message: "unknown custom rule " + id}
		}
		p.CustomRules = slices.Delete(p.CustomRules, i, i+1)
		delete(p.RuleOverrides, id)
		delete(p.RuleMasks, id)
		return nil
	}))
}

// CustomRules lists the custom rules of the head policy.
func (c *Controller) CustomRules() console.CustomRuleList {
	b := c.Current()
	items := append([]policystore.CustomRule{}, b.Policy.Clone().CustomRules...)
	return console.CustomRuleList{Version: b.Version, Items: items}
}

// CustomRule returns one custom rule.
func (c *Controller) CustomRule(id string) (console.CustomRuleView, error) {
	b := c.Current()
	for _, r := range b.Policy.Clone().CustomRules {
		if r.ID == id {
			return console.CustomRuleView{Version: b.Version, Rule: r}, nil
		}
	}
	return console.CustomRuleView{}, &console.ServiceError{Kind: console.ErrNotFound, Field: "id", Message: "unknown custom rule " + id}
}

// Exceptions lists policy exceptions (editable) and rule-set exceptions.
func (c *Controller) Exceptions() console.ExceptionList {
	b := c.Current()
	return console.ExceptionList{Version: b.Version, Items: append([]console.ExceptionItem{}, b.CatalogMeta.Exceptions...)}
}

// SaveException creates (empty ID) or updates an exception.
func (c *Controller) SaveException(ctx context.Context, expectedVersion int64, e policystore.PolicyException) (console.PolicyView, error) {
	return c.viewOf(c.Mutate(ctx, expectedVersion, func(p *policystore.RuntimePolicy) error {
		if e.ID == "" {
			e.ID = nextExceptionID(p.Exceptions)
			p.Exceptions = append(p.Exceptions, e)
			return nil
		}
		for i := range p.Exceptions {
			if p.Exceptions[i].ID == e.ID {
				p.Exceptions[i] = e
				return nil
			}
		}
		if strings.Contains(e.ID, ":") {
			return &console.ServiceError{Kind: console.ErrInvalid, Field: "exception.id", Message: "rule-set exceptions are read-only"}
		}
		p.Exceptions = append(p.Exceptions, e)
		return nil
	}))
}

func nextExceptionID(list []policystore.PolicyException) string {
	for n := len(list) + 1; ; n++ {
		id := fmt.Sprintf("exc-%d", n)
		if !slices.ContainsFunc(list, func(e policystore.PolicyException) bool { return e.ID == id }) {
			return id
		}
	}
}

// DeleteException removes a policy exception.
func (c *Controller) DeleteException(ctx context.Context, expectedVersion int64, id string) (console.PolicyView, error) {
	return c.viewOf(c.Mutate(ctx, expectedVersion, func(p *policystore.RuntimePolicy) error {
		i := slices.IndexFunc(p.Exceptions, func(e policystore.PolicyException) bool { return e.ID == id })
		if i < 0 {
			return &console.ServiceError{Kind: console.ErrNotFound, Field: "id", Message: "unknown exception " + id}
		}
		p.Exceptions = slices.Delete(p.Exceptions, i, i+1)
		return nil
	}))
}
