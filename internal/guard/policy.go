package guard

import (
	"context"

	"github.com/andreeyka/llm-guard/console/policyctl"
	"github.com/andreeyka/llm-guard/engine"
)

// bundle is the published policy bundle new exchanges begin on.
func (a *Addon) bundle() *policyctl.CompiledBundle { return a.engines.Bundle() }

// Publish installs a new bundle: every route's engine reloads its policy;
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
// Begin the one its route selects in the bundle that admitted it.
func (fl *flow) policy() *engine.Policy {
	if fl.adm.Policy != nil {
		return fl.adm.Policy
	}
	p, _ := fl.bundle.Select(fl.route)
	return p
}

// mode is the processing mode of a flow.
func (fl *flow) mode() engine.Mode { return fl.policy().Mode() }

// maskStyle is the replacement style a flow's route uses in mask mode.
func (fl *flow) maskStyle() string {
	if fl.mode() != engine.MaskMode {
		return ""
	}
	b, id := fl.bundle, ""
	if fl.adm.Bundle != nil {
		b, id = fl.adm.Bundle, fl.adm.RouteID
	} else {
		_, id = b.Select(fl.route)
	}
	return b.RouteMaskStyle(id)
}

// RuleCosts is the sampled scanning cost of the rules of the default policy
// since it was compiled.
func (a *Addon) RuleCosts() engine.RuleCosts { return a.bundle().DefaultPolicy.Costs() }
