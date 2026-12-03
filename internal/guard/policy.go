package guard

import (
	"context"

	"github.com/andreeyka/llm-guard/console/policyctl"
	"github.com/andreeyka/llm-guard/engine"
)

// bundle is the published policy bundle new exchanges begin on.
func (a *Addon) bundle() *policyctl.CompiledBundle { return a.engines.Bundle() }

// Publish installs a new bundle: the engine reloads its policy;
// exchanges already begun keep theirs. It is the controller's Publisher.
func (a *Addon) Publish(ctx context.Context, b *policyctl.CompiledBundle) error {
	if err := a.engines.Publish(ctx, b); err != nil {
		return err
	}
	if b.Security.OnUnsupported == "pass" {
		warnPass()
	}
	return nil
}

// PolicyRevision is the revision of the default engine policy new
// exchanges use.
func (a *Addon) PolicyRevision() string { return string(a.bundle().DefaultPolicy.Revision()) }

// policy is the policy of a flow: the one its exchange pinned, or before
// Begin the default policy of the bundle that admitted it.
func (fl *flow) policy() *engine.Policy {
	if fl.adm.Policy != nil {
		return fl.adm.Policy
	}
	return fl.bundle.DefaultPolicy
}

// RuleCosts is the sampled scanning cost of the rules of the default policy
// since it was compiled.
func (a *Addon) RuleCosts() engine.RuleCosts { return a.bundle().DefaultPolicy.Costs() }
