package policyctl

import (
	"context"
	"slices"

	"github.com/andreeyka/llm-guard/console"
	"github.com/andreeyka/llm-guard/console/policystore"
	"github.com/andreeyka/llm-guard/console/ruleset"
	"github.com/andreeyka/llm-guard/engine"
)

// RuleSetList lists the subscriptions of the current policy with their
// cache state.
func (c *Controller) RuleSetList() console.RuleSetList {
	b := c.Current()
	out := console.RuleSetList{Revision: b.Revision, Items: []console.RuleSetItem{}}
	metas := map[string]RuleSetMeta{}
	for _, m := range b.CatalogMeta.RuleSets {
		metas[m.ID] = m
	}
	for _, sub := range b.Policy.RuleSets {
		st := console.RuleSetStatus{ID: sub.ID}
		if idx, err := c.sets.Status(sub.ID); err == nil {
			st.Version, st.CurrentDigest, st.PreviousDigest = idx.Version, idx.CurrentDigest, idx.PreviousDigest
			st.AvailableDigest, st.AvailableVersion, st.ETag, st.LastError = idx.AvailableDigest, idx.AvailableVersion, idx.ETag, idx.LastError
			if !idx.LastCheckAt.IsZero() {
				t := idx.LastCheckAt.UTC()
				st.LastCheckAt = &t
			}
		}
		if m, ok := metas[sub.ID]; ok {
			st.Name, st.Version, st.CurrentDigest = m.Name, m.Version, m.Digest
			st.RuleCount, st.GroupCount, st.Loaded = m.RuleCount, m.GroupCount, true
		}
		out.Items = append(out.Items, console.RuleSetItem{Subscription: sub, Status: st})
	}
	return out
}

// UpdatesAvailable counts subscriptions with a staged update.
func (c *Controller) UpdatesAvailable() int {
	n := 0
	for _, it := range c.RuleSetList().Items {
		if it.Status.AvailableDigest != "" && it.Status.AvailableDigest != it.Status.CurrentDigest {
			n++
		}
	}
	return n
}

// UpsertRuleSet adds or replaces a subscription and loads it (fail-closed).
func (c *Controller) UpsertRuleSet(ctx context.Context, ch Change, sub ruleset.Subscription) (console.RuleSetList, error) {
	if sub.ID == "" {
		return c.connectRuleSet(ctx, ch, sub)
	}
	if err := sub.Validate(); err != nil {
		return console.RuleSetList{}, mapError(err)
	}
	if _, err := c.Mutate(ctx, ch, func(p *policystore.RuntimePolicy) error {
		for i := range p.RuleSets {
			if p.RuleSets[i].ID == sub.ID {
				p.RuleSets[i] = sub
				return nil
			}
		}
		p.RuleSets = append(p.RuleSets, sub)
		return nil
	}); err != nil {
		return console.RuleSetList{}, err
	}
	return c.RuleSetList(), nil
}

// connectRuleSet resolves a new subscription's ID without replacing an
// existing subscription. The revision check runs before reading the source.
func (c *Controller) connectRuleSet(ctx context.Context, ch Change, sub ruleset.Subscription) (console.RuleSetList, error) {
	var resolved ruleset.ResolvedSubscription
	if _, err := c.mutate(ctx, ch, func(p *policystore.RuntimePolicy) error {
		for _, existing := range p.RuleSets {
			if existing.Type == sub.Type && existing.URL == sub.URL && existing.Path == sub.Path {
				sub.ID = existing.ID
				if existing == sub {
					return nil
				}
				return console.Fail(console.ErrInvalid, "Этот источник уже подключён. Его параметры можно изменить в настройках набора.")
			}
		}
		var err error
		resolved, err = c.sets.ResolveSubscription(ctx, sub)
		if err != nil {
			return err
		}
		sub = resolved.Subscription()
		if slices.ContainsFunc(p.RuleSets, func(existing ruleset.Subscription) bool { return existing.ID == sub.ID }) {
			return console.Fail(console.ErrInvalid, "Уже подключён набор с идентификатором «"+sub.ID+"».")
		}
		p.RuleSets = append(p.RuleSets, sub)
		return nil
	}, &resolved); err != nil {
		return console.RuleSetList{}, err
	}
	return c.RuleSetList(), nil
}

// DeleteRuleSet removes a subscription. The last enabled one cannot go.
func (c *Controller) DeleteRuleSet(ctx context.Context, ch Change, id string) (console.RuleSetList, error) {
	if _, err := c.Mutate(ctx, ch, func(p *policystore.RuntimePolicy) error {
		i := slices.IndexFunc(p.RuleSets, func(s ruleset.Subscription) bool { return s.ID == id })
		if i < 0 {
			return &console.ServiceError{Kind: console.ErrNotFound, Field: "id", Message: "unknown rule-set " + id}
		}
		p.RuleSets = slices.Delete(p.RuleSets, i, i+1)
		return nil
	}); err != nil {
		return console.RuleSetList{}, err
	}
	return c.RuleSetList(), nil
}

// CheckRuleSets checks one ("" all enabled remote) subscription for
// updates. An update a subscription auto-applies is published at once.
func (c *Controller) CheckRuleSets(ctx context.Context, id string) (console.RuleSetList, error) {
	b := c.Current()
	applied := false
	found := id == ""
	for _, sub := range b.Policy.RuleSets {
		if id != "" && sub.ID != id {
			continue
		}
		found = true
		if !sub.Enabled || (id == "" && sub.Type != ruleset.SourceRemote) {
			continue
		}
		res, err := c.sets.CheckUpdate(ctx, sub)
		if err != nil {
			if id != "" {
				return console.RuleSetList{}, mapError(err)
			}
			continue
		}
		applied = applied || res.Applied
	}
	if !found {
		return console.RuleSetList{}, &console.ServiceError{Kind: console.ErrNotFound, Field: "id", Message: "unknown rule-set " + id}
	}
	if applied {
		if err := c.Republish(ctx, "system:ruleset", "auto-applied rule-set update"); err != nil {
			return console.RuleSetList{}, mapError(err)
		}
	}
	return c.RuleSetList(), nil
}

// PreviewRuleSet compares the staged update with the current artifact and
// audits the catalog the update would produce.
func (c *Controller) PreviewRuleSet(ctx context.Context, id string) (console.RuleSetPreview, error) {
	diff, err := c.sets.PreviewUpdate(id)
	if err != nil {
		return console.RuleSetPreview{}, mapError(err)
	}
	out := console.RuleSetPreview{Diff: diff}
	b := c.Current()
	loaded := slices.Clone(b.ruleSets)
	staged, err := c.stagedArtifact(id, diff.AvailableDigest)
	if err != nil {
		return console.RuleSetPreview{}, mapError(err)
	}
	for i := range loaded {
		if loaded[i].Subscription.ID == id {
			loaded[i] = staged
		}
	}
	nb, err := c.compile(ctx, recordOf(b), loaded)
	if err != nil {
		return console.RuleSetPreview{}, mapError(err)
	}
	if out.Audit, err = engine.AuditCatalog(ctx, nb.DefaultPolicy, engine.AuditOptions{}); err != nil {
		return console.RuleSetPreview{}, mapError(err)
	}
	return out, nil
}

// stagedArtifact verifies the staged artifact of a subscription by
// applying it to a scratch copy of the index view: the manager exposes it
// only through ApplyUpdate, so this reloads it from the cache by digest.
func (c *Controller) stagedArtifact(id, digest string) (ruleset.LoadedRuleSet, error) {
	return c.sets.Cached(id, digest)
}

func recordOf(b *CompiledBundle) policystore.RevisionRecord {
	return policystore.RevisionRecord{RevisionSummary: b.Record, Policy: b.Policy}
}

// ApplyRuleSet promotes the staged update (the previewed digest) and
// publishes it. The update must compile, or nothing changes.
func (c *Controller) ApplyRuleSet(ctx context.Context, id, digest string) (console.RuleSetList, error) {
	return c.swapRuleSet(ctx, "applied rule-set "+id, func() (ruleset.LoadedRuleSet, error) { return c.sets.ApplyUpdate(id, digest) }, func() { _, _ = c.sets.Rollback(id) })
}

// RollbackRuleSet swaps a subscription back to its previous artifact.
func (c *Controller) RollbackRuleSet(ctx context.Context, id string) (console.RuleSetList, error) {
	return c.swapRuleSet(ctx, "rolled back rule-set "+id, func() (ruleset.LoadedRuleSet, error) { return c.sets.Rollback(id) }, func() { _, _ = c.sets.Rollback(id) })
}

func (c *Controller) swapRuleSet(ctx context.Context, reason string, swap func() (ruleset.LoadedRuleSet, error), undo func()) (console.RuleSetList, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, err := swap(); err != nil {
		return console.RuleSetList{}, mapError(err)
	}
	head, err := c.store.Current(ctx)
	if err != nil {
		undo()
		return console.RuleSetList{}, mapError(err)
	}
	b, err := c.compile(ctx, head, c.sets.Current())
	if err == nil {
		err = c.install(ctx, b)
	}
	if err != nil {
		undo()
		return console.RuleSetList{}, mapError(err)
	}
	return c.RuleSetList(), nil
}

// RuleSetManifest fetches a manifest so the UI can browse and subscribe.
func (c *Controller) RuleSetManifest(ctx context.Context, url, tokenEnv string) (console.RuleSetManifest, error) {
	m, err := c.sets.FetchManifest(ctx, url, tokenEnv)
	if err != nil {
		return console.RuleSetManifest{}, mapError(err)
	}
	return console.RuleSetManifest{Manifest: m}, nil
}
