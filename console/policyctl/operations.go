package policyctl

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"time"

	"github.com/andreeyka/llm-guard/console"
	"github.com/andreeyka/llm-guard/console/policystore"
	"github.com/andreeyka/llm-guard/console/ruleset"
	"github.com/andreeyka/llm-guard/engine"
)

// Change attributes a mutation: the authenticated actor and the caller's
// note. ExpectedRevision is the compare-and-swap revision.
type Change struct {
	Actor            string
	Reason           string
	ExpectedRevision int64
}

// ChangeOf builds the attribution of a v2 mutation.
func ChangeOf(actor string, m console.PolicyMutation) Change {
	reason := strings.TrimSpace(m.Note.Reason)
	if label := strings.TrimSpace(m.Note.Label); label != "" {
		reason = strings.TrimSpace("[" + label + "] " + reason)
	}
	return Change{Actor: actor, Reason: reason, ExpectedRevision: m.ExpectedRevision}
}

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
		return &console.ServiceError{Kind: console.ErrConflict, Message: conflict.Error(), Field: "expected_revision"}
	case errors.Is(err, policystore.ErrNotFound):
		return console.Fail(console.ErrNotFound, err.Error())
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
func (c *Controller) Mutate(ctx context.Context, ch Change, fn func(*policystore.RuntimePolicy) error) (*CompiledBundle, error) {
	return c.mutate(ctx, ch, fn, nil)
}

func (c *Controller) mutate(ctx context.Context, ch Change, fn func(*policystore.RuntimePolicy) error, resolved *ruleset.ResolvedSubscription) (*CompiledBundle, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	b, err := c.mutateLocked(ctx, ch, fn, resolved)
	return b, mapError(err)
}

func (c *Controller) mutateLocked(ctx context.Context, ch Change, fn func(*policystore.RuntimePolicy) error, resolved *ruleset.ResolvedSubscription) (*CompiledBundle, error) {
	if strings.TrimSpace(ch.Actor) == "" {
		return nil, console.Fail(console.ErrForbidden, "an authenticated actor is required")
	}
	head, err := c.store.Current(ctx)
	if err != nil {
		return nil, err
	}
	if ch.ExpectedRevision != head.Rev {
		return nil, &policystore.ConflictError{Expected: ch.ExpectedRevision, Current: head.Rev}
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
	candidate, err := c.compile(ctx, policystore.RevisionRecord{RevisionSummary: head.RevisionSummary, Policy: next}, loaded)
	if err != nil {
		if setsChanged {
			c.restoreRuleSets(ctx, head.Policy.RuleSets)
		}
		return nil, err
	}
	rec, err := c.store.Update(ctx, head.Rev, ch.Actor, ch.Reason, func(p *policystore.RuntimePolicy) error {
		*p = next.Clone()
		return nil
	})
	if err != nil {
		if setsChanged {
			c.restoreRuleSets(ctx, head.Policy.RuleSets)
		}
		return nil, err
	}
	if rec.Rev == head.Rev {
		return c.Current(), nil
	}
	candidate.Revision, candidate.Record, candidate.Policy = rec.Rev, rec.RevisionSummary, rec.Policy.Clone()
	if err := c.install(ctx, candidate); err != nil {
		c.lastErr.Store(err.Error())
		if _, rerr := c.store.Rollback(context.WithoutCancel(ctx), rec.Rev, head.Rev, "system:publish", "revert: the new policy could not be published"); rerr != nil {
			err = errors.Join(err, rerr)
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
		Revision: b.Revision, CreatedAt: b.Record.CreatedAt, Actor: b.Record.Actor, Reason: b.Record.Reason, Policy: b.Policy.Clone(),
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

func ttlExpiry(now time.Time, ttl int64) (*time.Time, error) {
	if ttl == 0 {
		return nil, nil
	}
	if ttl < console.MinActionTTLSeconds || ttl > console.MaxActionTTLSeconds {
		return nil, &console.ServiceError{Kind: console.ErrInvalid, Field: "ttl_seconds",
			Message: fmt.Sprintf("ttl_seconds must be 0 or between %d and %d", console.MinActionTTLSeconds, console.MaxActionTTLSeconds)}
	}
	t := now.Add(time.Duration(ttl) * time.Second).UTC()
	return &t, nil
}

// SetMode switches the gateway-wide mode, optionally for ttl seconds after
// which the previous mode returns.
func (c *Controller) SetMode(ctx context.Context, ch Change, mode string, ttl int64) (console.PolicyView, error) {
	expires, err := ttlExpiry(c.cfg.Now(), ttl)
	if err != nil {
		return console.PolicyView{}, err
	}
	return c.viewOf(c.Mutate(ctx, ch, func(p *policystore.RuntimePolicy) error {
		g := p.GlobalMode
		next := policystore.GlobalMode{Mode: mode}
		if expires != nil {
			next.ExpiresAt, next.RestoreMode = expires, g.Mode
			if g.ExpiresAt != nil { // a temporary switch over a temporary switch restores the original
				next.RestoreMode = g.RestoreMode
			}
		}
		p.GlobalMode = next
		return nil
	}))
}

// SetSecurity replaces the security settings.
func (c *Controller) SetSecurity(ctx context.Context, ch Change, s policystore.SecurityPolicy) (console.PolicyView, error) {
	return c.viewOf(c.Mutate(ctx, ch, func(p *policystore.RuntimePolicy) error {
		p.Security = s
		return nil
	}))
}

// ActivateProfile makes a profile active and applies its mode and
// security; "" deactivates the active profile.
func (c *Controller) ActivateProfile(ctx context.Context, ch Change, id string) (console.PolicyView, error) {
	return c.viewOf(c.Mutate(ctx, ch, func(p *policystore.RuntimePolicy) error {
		if id == "" {
			p.ActiveProfileID = ""
			return nil
		}
		pr := profileByID(*p, id)
		if pr == nil {
			return &console.ServiceError{Kind: console.ErrNotFound, Field: "profile_id", Message: "unknown profile " + id}
		}
		p.ActiveProfileID = id
		if pr.Mode != "" {
			p.GlobalMode = policystore.GlobalMode{Mode: pr.Mode}
		}
		if pr.Security != nil {
			p.Security = *pr.Security
		}
		return nil
	}))
}

// SaveProfile creates or updates a custom profile. Built-in profiles are
// read-only.
func (c *Controller) SaveProfile(ctx context.Context, ch Change, pr policystore.Profile) (console.PolicyView, error) {
	return c.viewOf(c.Mutate(ctx, ch, func(p *policystore.RuntimePolicy) error {
		pr.BuiltIn = false
		for i, existing := range p.Profiles {
			if existing.ID != pr.ID {
				continue
			}
			if existing.BuiltIn {
				return &console.ServiceError{Kind: console.ErrInvalid, Field: "profile.id", Message: "built-in profiles cannot be changed"}
			}
			p.Profiles[i] = pr
			return nil
		}
		p.Profiles = append(p.Profiles, pr)
		return nil
	}))
}

// DeleteProfile removes a custom profile no route or activation uses.
func (c *Controller) DeleteProfile(ctx context.Context, ch Change, id string) (console.PolicyView, error) {
	return c.viewOf(c.Mutate(ctx, ch, func(p *policystore.RuntimePolicy) error {
		i := slices.IndexFunc(p.Profiles, func(pr policystore.Profile) bool { return pr.ID == id })
		switch {
		case i < 0:
			return &console.ServiceError{Kind: console.ErrNotFound, Field: "id", Message: "unknown profile " + id}
		case p.Profiles[i].BuiltIn:
			return &console.ServiceError{Kind: console.ErrInvalid, Field: "id", Message: "built-in profiles cannot be deleted"}
		case p.ActiveProfileID == id:
			return &console.ServiceError{Kind: console.ErrConflict, Field: "id", Message: "the active profile cannot be deleted"}
		}
		for _, r := range p.Routes {
			if r.ProfileID == id {
				return &console.ServiceError{Kind: console.ErrConflict, Field: "id", Message: "route " + r.ID + " uses the profile"}
			}
		}
		p.Profiles = slices.Delete(p.Profiles, i, i+1)
		return nil
	}))
}

// SetRoutes replaces the route policies.
func (c *Controller) SetRoutes(ctx context.Context, ch Change, routes []policystore.RoutePolicy) (console.PolicyView, error) {
	return c.viewOf(c.Mutate(ctx, ch, func(p *policystore.RuntimePolicy) error {
		p.Routes = append([]policystore.RoutePolicy(nil), routes...)
		return nil
	}))
}

// Revisions lists revision summaries, newest first.
func (c *Controller) Revisions(ctx context.Context, limit, offset int) (console.RevisionsPage, error) {
	if limit < 0 || limit > 500 || offset < 0 {
		return console.RevisionsPage{}, console.Fail(console.ErrInvalid, "limit must be between 0 and 500 and offset not negative")
	}
	items, total, err := c.store.ListRevisions(ctx, limit, offset)
	if err != nil {
		return console.RevisionsPage{}, mapError(err)
	}
	head, err := c.store.Current(ctx)
	if err != nil {
		return console.RevisionsPage{}, mapError(err)
	}
	return console.RevisionsPage{Items: items, Total: total, CurrentRevision: head.Rev}, nil
}

// RevisionDiff compares two revisions.
func (c *Controller) RevisionDiff(ctx context.Context, from, to int64) (console.RevisionDiff, error) {
	d, err := c.store.DiffRevisions(ctx, from, to)
	if err != nil {
		return console.RevisionDiff{}, mapError(err)
	}
	return console.RevisionDiff{PolicyDiff: d}, nil
}

// Rollback restores an earlier revision as a new one.
func (c *Controller) Rollback(ctx context.Context, ch Change, target int64) (console.PolicyView, error) {
	target_, err := c.store.GetRevision(ctx, target)
	if err != nil {
		return console.PolicyView{}, mapError(err)
	}
	return c.viewOf(c.Mutate(ctx, ch, func(p *policystore.RuntimePolicy) error {
		*p = target_.Policy.Clone()
		return nil
	}))
}

// Export renders the head policy as a portable JSON backup.
func (c *Controller) Export(ctx context.Context) (console.PolicyExport, error) {
	data, err := c.store.Export(ctx)
	if err != nil {
		return console.PolicyExport{}, mapError(err)
	}
	head, err := c.store.Current(ctx)
	if err != nil {
		return console.PolicyExport{}, mapError(err)
	}
	return console.PolicyExport{Revision: head.Rev, Format: "json", Data: string(data)}, nil
}

// Import replaces the policy with a validated backup.
func (c *Controller) Import(ctx context.Context, ch Change, data string) (console.PolicyView, error) {
	p, err := policystore.DecodeImport([]byte(data))
	if err != nil {
		return console.PolicyView{}, mapError(err)
	}
	return c.viewOf(c.Mutate(ctx, ch, func(q *policystore.RuntimePolicy) error {
		*q = p.Clone()
		return nil
	}))
}

// SetGroupAction overrides (or, with action "", clears the override of) a
// group, rule-set or the wildcard "*".
func (c *Controller) SetGroupAction(ctx context.Context, ch Change, group, action string, ttl int64) (console.PolicyView, error) {
	return c.setOverride(ctx, ch, []string{group}, action, ttl, "group", func(p *policystore.RuntimePolicy) *map[string]policystore.ActionOverride {
		return &p.GroupOverrides
	})
}

// SetRuleAction overrides (or clears the override of) rules.
func (c *Controller) SetRuleAction(ctx context.Context, ch Change, rules []string, action string, ttl int64) (console.PolicyView, error) {
	return c.setOverride(ctx, ch, rules, action, ttl, "rules", func(p *policystore.RuntimePolicy) *map[string]policystore.ActionOverride {
		return &p.RuleOverrides
	})
}

func (c *Controller) setOverride(ctx context.Context, ch Change, keys []string, action string, ttl int64, field string, target func(*policystore.RuntimePolicy) *map[string]policystore.ActionOverride) (console.PolicyView, error) {
	if len(keys) == 0 || slices.Contains(keys, "") {
		return console.PolicyView{}, &console.ServiceError{Kind: console.ErrInvalid, Field: field, Message: "name at least one " + field}
	}
	if action != "" && !ruleset.ValidAction(action) {
		return console.PolicyView{}, &console.ServiceError{Kind: console.ErrInvalid, Field: "action", Message: "action must be enforce, observe, disabled or empty"}
	}
	expires, err := ttlExpiry(c.cfg.Now(), ttl)
	if err != nil {
		return console.PolicyView{}, err
	}
	if action == "" && expires != nil {
		return console.PolicyView{}, &console.ServiceError{Kind: console.ErrInvalid, Field: "ttl_seconds", Message: "clearing an override takes no ttl"}
	}
	return c.viewOf(c.Mutate(ctx, ch, func(p *policystore.RuntimePolicy) error {
		m := target(p)
		if *m == nil {
			*m = map[string]policystore.ActionOverride{}
		}
		for _, key := range keys {
			if action == "" {
				delete(*m, key)
				continue
			}
			ov := policystore.ActionOverride{Action: action}
			if expires != nil {
				ov.ExpiresAt = expires
				if prev, ok := (*m)[key]; ok {
					ov.RestoreAction = prev.Action
					if prev.ExpiresAt != nil {
						ov.RestoreAction = prev.RestoreAction
					}
				}
			}
			(*m)[key] = ov
		}
		return nil
	}))
}

// SetGroupMask overrides (or, with mode "", clears the override of) the mask
// mode of a group, rule-set or the wildcard "*".
func (c *Controller) SetGroupMask(ctx context.Context, ch Change, group, mode string, ttl int64) (console.PolicyView, error) {
	return c.setMask(ctx, ch, []string{group}, mode, ttl, "group", func(p *policystore.RuntimePolicy) *map[string]policystore.MaskOverride {
		return &p.GroupMasks
	})
}

// SetRuleMask overrides (or clears the override of) the mask mode of rules.
// Every rule must support the mode: alias needs an alias source and a
// structure rule never masks with a marker.
func (c *Controller) SetRuleMask(ctx context.Context, ch Change, rules []string, mode string, ttl int64) (console.PolicyView, error) {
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
	return c.setMask(ctx, ch, rules, mode, ttl, "rules", func(p *policystore.RuntimePolicy) *map[string]policystore.MaskOverride {
		return &p.RuleMasks
	})
}

func (c *Controller) setMask(ctx context.Context, ch Change, keys []string, mode string, ttl int64, field string, target func(*policystore.RuntimePolicy) *map[string]policystore.MaskOverride) (console.PolicyView, error) {
	if len(keys) == 0 || slices.Contains(keys, "") {
		return console.PolicyView{}, &console.ServiceError{Kind: console.ErrInvalid, Field: field, Message: "name at least one " + field}
	}
	if mode != "" && !policystore.ValidMaskMode(mode) {
		return console.PolicyView{}, &console.ServiceError{Kind: console.ErrInvalid, Field: "mask_mode", Message: "mask_mode must be token, alias, redact or empty"}
	}
	expires, err := ttlExpiry(c.cfg.Now(), ttl)
	if err != nil {
		return console.PolicyView{}, err
	}
	if mode == "" && expires != nil {
		return console.PolicyView{}, &console.ServiceError{Kind: console.ErrInvalid, Field: "ttl_seconds", Message: "clearing an override takes no ttl"}
	}
	return c.viewOf(c.Mutate(ctx, ch, func(p *policystore.RuntimePolicy) error {
		m := target(p)
		if *m == nil {
			*m = map[string]policystore.MaskOverride{}
		}
		for _, key := range keys {
			if mode == "" {
				delete(*m, key)
				continue
			}
			ov := policystore.MaskOverride{MaskMode: mode}
			if expires != nil {
				ov.ExpiresAt = expires
				if prev, ok := (*m)[key]; ok {
					ov.RestoreMaskMode = prev.MaskMode
					if prev.ExpiresAt != nil {
						ov.RestoreMaskMode = prev.RestoreMaskMode
					}
				}
			}
			(*m)[key] = ov
		}
		return nil
	}))
}

// SaveCustomRule creates or updates a custom rule. The rule must compile,
// pass its own examples and compile into the full catalog.
func (c *Controller) SaveCustomRule(ctx context.Context, ch Change, r policystore.CustomRule) (console.PolicyView, error) {
	if res, err := c.PreviewCustomRule(ctx, r, "", "", "", ""); err != nil {
		return console.PolicyView{}, err
	} else if !res.Valid {
		e := res.Errors[0]
		return console.PolicyView{}, &console.ServiceError{Kind: console.ErrInvalid, Field: e.Field, Message: e.Message, Rule: r.ID}
	}
	return c.viewOf(c.Mutate(ctx, ch, func(p *policystore.RuntimePolicy) error {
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
func (c *Controller) DeleteCustomRule(ctx context.Context, ch Change, id string) (console.PolicyView, error) {
	return c.viewOf(c.Mutate(ctx, ch, func(p *policystore.RuntimePolicy) error {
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
	return console.CustomRuleList{Revision: b.Revision, Items: items}
}

// CustomRule returns one custom rule.
func (c *Controller) CustomRule(id string) (console.CustomRuleView, error) {
	b := c.Current()
	for _, r := range b.Policy.Clone().CustomRules {
		if r.ID == id {
			return console.CustomRuleView{Revision: b.Revision, Rule: r}, nil
		}
	}
	return console.CustomRuleView{}, &console.ServiceError{Kind: console.ErrNotFound, Field: "id", Message: "unknown custom rule " + id}
}

// Exceptions lists policy exceptions (editable) and rule-set exceptions.
func (c *Controller) Exceptions() console.ExceptionList {
	b := c.Current()
	return console.ExceptionList{Revision: b.Revision, Items: append([]console.ExceptionItem{}, b.CatalogMeta.Exceptions...)}
}

// SaveException creates (empty ID) or updates an exception.
func (c *Controller) SaveException(ctx context.Context, ch Change, e policystore.PolicyException) (console.PolicyView, error) {
	return c.viewOf(c.Mutate(ctx, ch, func(p *policystore.RuntimePolicy) error {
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
func (c *Controller) DeleteException(ctx context.Context, ch Change, id string) (console.PolicyView, error) {
	return c.viewOf(c.Mutate(ctx, ch, func(p *policystore.RuntimePolicy) error {
		i := slices.IndexFunc(p.Exceptions, func(e policystore.PolicyException) bool { return e.ID == id })
		if i < 0 {
			return &console.ServiceError{Kind: console.ErrNotFound, Field: "id", Message: "unknown exception " + id}
		}
		p.Exceptions = slices.Delete(p.Exceptions, i, i+1)
		return nil
	}))
}
