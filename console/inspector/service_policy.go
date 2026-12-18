package inspector

import (
	"context"
	"strings"

	"github.com/andreeyka/llm-guard/console"
	"github.com/andreeyka/llm-guard/console/journal"
	"github.com/andreeyka/llm-guard/console/policyctl"
)

// policyOperations are the Portal API v2 policy control plane operations.
var policyOperations = map[console.Operation]bool{
	console.OpPolicyGet: true, console.OpPolicySecuritySet: true,
	console.OpPolicyExport: true, console.OpPolicyImport: true,
	console.OpRuleSetsList: true, console.OpRuleSetsUpsert: true, console.OpRuleSetsDelete: true, console.OpRuleSetsCheck: true,
	console.OpRuleSetsPreview: true, console.OpRuleSetsApply: true, console.OpRuleSetsRollback: true, console.OpRuleSetsManifest: true,
	console.OpRulesCatalog: true, console.OpRulesGroupAction: true, console.OpRulesAction: true, console.OpRulesHealth: true,
	console.OpRulesGroupMask: true, console.OpRulesMask: true, console.OpRulesDetail: true, console.OpRulesPlayground: true,
	console.OpBuilderMeta: true, console.OpBuilderList: true, console.OpBuilderGet: true, console.OpBuilderPreview: true,
	console.OpBuilderBacktest: true, console.OpBuilderSave: true, console.OpBuilderDelete: true,
	console.OpExceptionsList: true, console.OpExceptionsSave: true, console.OpExceptionsDelete: true,
}

func policyOperation(op console.Operation) bool { return policyOperations[op] }

type stamped[R any] interface {
	*R
	SetMeta(console.Meta)
}

// call authorizes a policy operation and runs it on the controller.
func call[R any, P stamped[R]](s *Services, ctx context.Context, meta console.Meta, op console.Operation, f func(*policyctl.Controller, console.Principal) (R, error)) (R, error) {
	var zero R
	p, err := s.authorize(ctx, meta, op)
	if err != nil {
		return zero, err
	}
	if s.h.policy == nil {
		return zero, console.Fail(console.ErrNotFound, "the policy control plane is not installed")
	}
	out, err := f(s.h.policy, p)
	if err != nil {
		return zero, mapped(err)
	}
	P(&out).SetMeta(s.meta())
	return out, nil
}

// mutate runs a policy mutation.
func mutate[R any, P stamped[R]](s *Services, ctx context.Context, m console.PolicyMutation, op console.Operation, f func(*policyctl.Controller, int64) (R, error)) (R, error) {
	return call[R, P](s, ctx, m.Meta, op, func(c *policyctl.Controller, _ console.Principal) (R, error) {
		return f(c, m.ExpectedVersion)
	})
}

// Policy returns the current policy view.
func (s *Services) Policy(ctx context.Context, req console.Request) (console.PolicyView, error) {
	return call(s, ctx, req.Meta, console.OpPolicyGet, func(c *policyctl.Controller, _ console.Principal) (console.PolicyView, error) {
		return c.PolicyView(), nil
	})
}

// SetSecurity replaces the security settings. The change applies only if
// the expected version is current.
func (s *Services) SetSecurity(ctx context.Context, req console.SecurityRequest) (console.PolicyView, error) {
	return mutate(s, ctx, req.PolicyMutation, console.OpPolicySecuritySet, func(c *policyctl.Controller, expectedVersion int64) (console.PolicyView, error) {
		return c.SetSecurity(ctx, expectedVersion, req.Security)
	})
}

// Export returns the current policy as a portable YAML backup.
func (s *Services) Export(ctx context.Context, req console.Request) (console.PolicyExport, error) {
	return call(s, ctx, req.Meta, console.OpPolicyExport, func(c *policyctl.Controller, _ console.Principal) (console.PolicyExport, error) {
		return c.Export(ctx)
	})
}

// Import replaces the policy with a validated backup. The change applies only if
// the expected version is current.
func (s *Services) Import(ctx context.Context, req console.ImportRequest) (console.PolicyView, error) {
	return mutate(s, ctx, req.PolicyMutation, console.OpPolicyImport, func(c *policyctl.Controller, expectedVersion int64) (console.PolicyView, error) {
		return c.Import(ctx, expectedVersion, req.Data)
	})
}

// RuleSets lists the rule-set subscriptions with their cache state.
func (s *Services) RuleSets(ctx context.Context, req console.Request) (console.RuleSetList, error) {
	return call(s, ctx, req.Meta, console.OpRuleSetsList, func(c *policyctl.Controller, _ console.Principal) (console.RuleSetList, error) {
		return c.RuleSetList(), nil
	})
}

// UpsertRuleSet adds or replaces a subscription and loads it, failing
// closed. The change applies only if the expected version is current.
func (s *Services) UpsertRuleSet(ctx context.Context, req console.RuleSetUpsertRequest) (console.RuleSetList, error) {
	return mutate(s, ctx, req.PolicyMutation, console.OpRuleSetsUpsert, func(c *policyctl.Controller, expectedVersion int64) (console.RuleSetList, error) {
		return c.UpsertRuleSet(ctx, expectedVersion, req.Subscription)
	})
}

// DeleteRuleSet removes a subscription; the last enabled one cannot be
// removed. The change applies only if the expected version is current.
func (s *Services) DeleteRuleSet(ctx context.Context, req console.IDRequest) (console.RuleSetList, error) {
	return mutate(s, ctx, req.PolicyMutation, console.OpRuleSetsDelete, func(c *policyctl.Controller, expectedVersion int64) (console.RuleSetList, error) {
		return c.DeleteRuleSet(ctx, expectedVersion, req.ID)
	})
}

// CheckRuleSets checks one subscription, or every enabled remote one when
// the ID is empty, for updates. Auto-applied updates are published at once.
func (s *Services) CheckRuleSets(ctx context.Context, req console.RuleSetCheckRequest) (console.RuleSetList, error) {
	return call(s, ctx, req.Meta, console.OpRuleSetsCheck, func(c *policyctl.Controller, _ console.Principal) (console.RuleSetList, error) {
		return c.CheckRuleSets(ctx, req.ID)
	})
}

// PreviewRuleSet compares the staged update of a subscription with its
// current artifact and audits the catalog the update would produce.
func (s *Services) PreviewRuleSet(ctx context.Context, req console.RuleSetCheckRequest) (console.RuleSetPreview, error) {
	return call(s, ctx, req.Meta, console.OpRuleSetsPreview, func(c *policyctl.Controller, _ console.Principal) (console.RuleSetPreview, error) {
		return c.PreviewRuleSet(ctx, req.ID)
	})
}

// ApplyRuleSet promotes the staged update with the expected digest and
// publishes it. Nothing changes when the update does not compile.
func (s *Services) ApplyRuleSet(ctx context.Context, req console.RuleSetApplyRequest) (console.RuleSetList, error) {
	return call(s, ctx, req.Meta, console.OpRuleSetsApply, func(c *policyctl.Controller, _ console.Principal) (console.RuleSetList, error) {
		return c.ApplyRuleSet(ctx, req.ID, req.ExpectedDigest)
	})
}

// RollbackRuleSet swaps a subscription back to its previous artifact.
func (s *Services) RollbackRuleSet(ctx context.Context, req console.RuleSetCheckRequest) (console.RuleSetList, error) {
	return call(s, ctx, req.Meta, console.OpRuleSetsRollback, func(c *policyctl.Controller, _ console.Principal) (console.RuleSetList, error) {
		return c.RollbackRuleSet(ctx, req.ID)
	})
}

// RuleSetManifest fetches a rule-set manifest so the UI can browse and
// subscribe. TokenEnv names the environment variable holding the token.
func (s *Services) RuleSetManifest(ctx context.Context, req console.ManifestRequest) (console.RuleSetManifest, error) {
	return call(s, ctx, req.Meta, console.OpRuleSetsManifest, func(c *policyctl.Controller, _ console.Principal) (console.RuleSetManifest, error) {
		return c.RuleSetManifest(ctx, req.URL, req.TokenEnv)
	})
}

// Catalog adds the journal's hit counts to the grouped catalog.
func (s *Services) Catalog(ctx context.Context, req console.Request) (console.RulesCatalog, error) {
	return call(s, ctx, req.Meta, console.OpRulesCatalog, func(c *policyctl.Controller, _ console.Principal) (console.RulesCatalog, error) {
		hits := map[string]int64{}
		if s.h.reader != nil {
			rows, err := s.h.reader.Rules(journal.WithoutOriginals(ctx))
			if err != nil {
				return console.RulesCatalog{}, err
			}
			for _, r := range rows {
				hits[r.ID] += int64(r.Count)
			}
		}
		return c.Catalog(hits), nil
	})
}

// SetGroupAction sets or, with an empty action, clears the action override
// of a group, rule set or the wildcard "*". The change applies only if
// the expected version is current.
func (s *Services) SetGroupAction(ctx context.Context, req console.GroupActionRequest) (console.PolicyView, error) {
	return mutate(s, ctx, req.PolicyMutation, console.OpRulesGroupAction, func(c *policyctl.Controller, expectedVersion int64) (console.PolicyView, error) {
		return c.SetGroupAction(ctx, expectedVersion, strings.TrimSpace(req.Group), req.Action)
	})
}

// SetRuleAction sets or, with an empty action, clears the action override
// of rules. The change applies only if
// the expected version is current.
func (s *Services) SetRuleAction(ctx context.Context, req console.RuleActionRequest) (console.PolicyView, error) {
	return mutate(s, ctx, req.PolicyMutation, console.OpRulesAction, func(c *policyctl.Controller, expectedVersion int64) (console.PolicyView, error) {
		return c.SetRuleAction(ctx, expectedVersion, req.Rules, req.Action)
	})
}

// SetGroupMask sets or, with an empty mode, clears the mask mode override
// of a group, rule set or the wildcard "*". The change applies only if
// the expected version is current.
func (s *Services) SetGroupMask(ctx context.Context, req console.GroupMaskRequest) (console.PolicyView, error) {
	return mutate(s, ctx, req.PolicyMutation, console.OpRulesGroupMask, func(c *policyctl.Controller, expectedVersion int64) (console.PolicyView, error) {
		return c.SetGroupMask(ctx, expectedVersion, strings.TrimSpace(req.Group), req.MaskMode)
	})
}

// SetRuleMask sets or, with an empty mode, clears the mask mode override of
// rules. Every rule must support the mode. The change applies only if
// the expected version is current.
func (s *Services) SetRuleMask(ctx context.Context, req console.RuleMaskRequest) (console.PolicyView, error) {
	return mutate(s, ctx, req.PolicyMutation, console.OpRulesMask, func(c *policyctl.Controller, expectedVersion int64) (console.PolicyView, error) {
		return c.SetRuleMask(ctx, expectedVersion, req.Rules, req.MaskMode)
	})
}

// RuleDetail adds the journal's hit count to the rule page.
func (s *Services) RuleDetail(ctx context.Context, req console.RuleRequest) (console.RuleDetail, error) {
	return call(s, ctx, req.Meta, console.OpRulesDetail, func(c *policyctl.Controller, _ console.Principal) (console.RuleDetail, error) {
		hits := map[string]int64{}
		if s.h.reader != nil {
			rows, err := s.h.reader.Rules(journal.WithoutOriginals(ctx))
			if err != nil {
				return console.RuleDetail{}, err
			}
			for _, r := range rows {
				hits[r.ID] += int64(r.Count)
			}
		}
		return c.RuleDetail(strings.TrimSpace(req.Rule), hits)
	})
}

// Playground runs a sample through the current catalog and returns the
// findings, the masked text and the text restored from it.
func (s *Services) Playground(ctx context.Context, req console.PlaygroundRequest) (console.CatalogPlayground, error) {
	return call(s, ctx, req.Meta, console.OpRulesPlayground, func(c *policyctl.Controller, _ console.Principal) (console.CatalogPlayground, error) {
		return c.Playground(ctx, req)
	})
}

// RulesHealth audits the current default policy, optionally including
// disabled rules and measuring rule cost.
func (s *Services) RulesHealth(ctx context.Context, req console.RulesHealthRequest) (console.RulesHealth, error) {
	return call(s, ctx, req.Meta, console.OpRulesHealth, func(c *policyctl.Controller, _ console.Principal) (console.RulesHealth, error) {
		rep, err := c.HealthAudit(ctx, req.IncludeDisabled, req.RunCost)
		return console.RulesHealth{AuditReport: rep}, err
	})
}

// BuilderMeta returns the registries the visual rule builder needs.
func (s *Services) BuilderMeta(ctx context.Context, req console.Request) (console.BuilderMeta, error) {
	return call(s, ctx, req.Meta, console.OpBuilderMeta, func(c *policyctl.Controller, _ console.Principal) (console.BuilderMeta, error) {
		return c.BuilderMeta(ctx)
	})
}

// CustomRules lists the custom rules of the current policy.
func (s *Services) CustomRules(ctx context.Context, req console.Request) (console.CustomRuleList, error) {
	return call(s, ctx, req.Meta, console.OpBuilderList, func(c *policyctl.Controller, _ console.Principal) (console.CustomRuleList, error) {
		return c.CustomRules(), nil
	})
}

// CustomRule returns one custom rule, or a not found error for an unknown
// ID.
func (s *Services) CustomRule(ctx context.Context, req console.CustomRuleRequest) (console.CustomRuleView, error) {
	return call(s, ctx, req.Meta, console.OpBuilderGet, func(c *policyctl.Controller, _ console.Principal) (console.CustomRuleView, error) {
		return c.CustomRule(req.ID)
	})
}

// PreviewCustomRule compiles and evaluates a custom rule without saving it.
// An invalid rule is reported in the result (Valid=false), not as an error.
func (s *Services) PreviewCustomRule(ctx context.Context, req console.BuilderPreviewRequest) (console.BuilderPreview, error) {
	return call(s, ctx, req.Meta, console.OpBuilderPreview, func(c *policyctl.Controller, _ console.Principal) (console.BuilderPreview, error) {
		return c.PreviewCustomRule(ctx, req.Rule, req.Sample, req.EndpointID, req.Path, req.Key)
	})
}

// BacktestCustomRule replays the journal through the privacy views: without
// stored originals and bodies nothing replays.
func (s *Services) BacktestCustomRule(ctx context.Context, req console.BuilderBacktestRequest) (console.BuilderBacktest, error) {
	return call(s, ctx, req.Meta, console.OpBuilderBacktest, func(c *policyctl.Controller, _ console.Principal) (console.BuilderBacktest, error) {
		var flows policyctl.FlowReader
		if s.h.reader != nil && !s.h.hideReplay {
			flows = s.h.reader
		}
		out, err := c.BacktestCustomRule(ctx, req.Rule, flows, req.Limit)
		if err == nil && s.h.hideReplay {
			out.Reason = "originals_not_stored"
		}
		return out, err
	})
}

// SaveCustomRule creates or updates a custom rule. The rule must compile,
// pass its own examples and compile into the full catalog. The change
// applies only if the expected version is current.
func (s *Services) SaveCustomRule(ctx context.Context, req console.CustomRuleSaveRequest) (console.PolicyView, error) {
	return mutate(s, ctx, req.PolicyMutation, console.OpBuilderSave, func(c *policyctl.Controller, expectedVersion int64) (console.PolicyView, error) {
		return c.SaveCustomRule(ctx, expectedVersion, req.Rule)
	})
}

// DeleteCustomRule removes a custom rule and its rule overrides. The
// change applies only if the expected version is current.
func (s *Services) DeleteCustomRule(ctx context.Context, req console.IDRequest) (console.PolicyView, error) {
	return mutate(s, ctx, req.PolicyMutation, console.OpBuilderDelete, func(c *policyctl.Controller, expectedVersion int64) (console.PolicyView, error) {
		return c.DeleteCustomRule(ctx, expectedVersion, req.ID)
	})
}

// Exceptions lists the editable policy exceptions and the rule-set
// exceptions.
func (s *Services) Exceptions(ctx context.Context, req console.Request) (console.ExceptionList, error) {
	return call(s, ctx, req.Meta, console.OpExceptionsList, func(c *policyctl.Controller, _ console.Principal) (console.ExceptionList, error) {
		return c.Exceptions(), nil
	})
}

// SaveException creates (empty ID) or updates a policy exception. The
// change applies only if the expected version is current.
func (s *Services) SaveException(ctx context.Context, req console.ExceptionSaveRequest) (console.PolicyView, error) {
	return mutate(s, ctx, req.PolicyMutation, console.OpExceptionsSave, func(c *policyctl.Controller, expectedVersion int64) (console.PolicyView, error) {
		return c.SaveException(ctx, expectedVersion, req.Exception)
	})
}

// DeleteException removes a policy exception. The change applies only if
// the expected version is current.
func (s *Services) DeleteException(ctx context.Context, req console.IDRequest) (console.PolicyView, error) {
	return mutate(s, ctx, req.PolicyMutation, console.OpExceptionsDelete, func(c *policyctl.Controller, expectedVersion int64) (console.PolicyView, error) {
		return c.DeleteException(ctx, expectedVersion, req.ID)
	})
}
