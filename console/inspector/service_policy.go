package inspector

import (
	"context"
	"strings"
	"unicode/utf8"

	"github.com/andreeyka/llm-guard/console"
	"github.com/andreeyka/llm-guard/console/journal"
	"github.com/andreeyka/llm-guard/console/policyctl"
)

// policyOperations are the Portal API v2 policy control plane operations.
var policyOperations = map[console.Operation]bool{
	console.OpPolicyGet: true, console.OpPolicyModeSet: true, console.OpPolicySecuritySet: true, console.OpPolicyProfileActivate: true,
	console.OpPolicyProfileSave: true, console.OpPolicyProfileDelete: true, console.OpPolicyRoutesSet: true, console.OpPolicyRevisions: true,
	console.OpPolicyRevisionDiff: true, console.OpPolicyRollback: true, console.OpPolicyExport: true, console.OpPolicyImport: true,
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

// change attributes a mutation to the verified principal.
func change(p console.Principal, m console.PolicyMutation) (policyctl.Change, error) {
	if utf8.RuneCountInString(m.Note.Reason) > 500 || utf8.RuneCountInString(m.Note.Label) > 64 {
		return policyctl.Change{}, &console.ServiceError{Kind: console.ErrInvalid, Field: "note", Message: "note too long"}
	}
	return policyctl.ChangeOf(principalName(p), m), nil
}

// mutate runs a policy mutation.
func mutate[R any, P stamped[R]](s *Services, ctx context.Context, m console.PolicyMutation, op console.Operation, f func(*policyctl.Controller, policyctl.Change) (R, error)) (R, error) {
	return call[R, P](s, ctx, m.Meta, op, func(c *policyctl.Controller, p console.Principal) (R, error) {
		ch, err := change(p, m)
		if err != nil {
			var zero R
			return zero, err
		}
		return f(c, ch)
	})
}

func (s *Services) Policy(ctx context.Context, req console.Request) (console.PolicyView, error) {
	return call(s, ctx, req.Meta, console.OpPolicyGet, func(c *policyctl.Controller, _ console.Principal) (console.PolicyView, error) {
		return c.PolicyView(), nil
	})
}

func (s *Services) SetMode(ctx context.Context, req console.ModeRequest) (console.PolicyView, error) {
	return mutate(s, ctx, req.PolicyMutation, console.OpPolicyModeSet, func(c *policyctl.Controller, ch policyctl.Change) (console.PolicyView, error) {
		return c.SetMode(ctx, ch, req.Mode, req.TTLSeconds)
	})
}

func (s *Services) SetSecurity(ctx context.Context, req console.SecurityRequest) (console.PolicyView, error) {
	return mutate(s, ctx, req.PolicyMutation, console.OpPolicySecuritySet, func(c *policyctl.Controller, ch policyctl.Change) (console.PolicyView, error) {
		return c.SetSecurity(ctx, ch, req.Security)
	})
}

func (s *Services) ActivateProfile(ctx context.Context, req console.ProfileActivateRequest) (console.PolicyView, error) {
	return mutate(s, ctx, req.PolicyMutation, console.OpPolicyProfileActivate, func(c *policyctl.Controller, ch policyctl.Change) (console.PolicyView, error) {
		return c.ActivateProfile(ctx, ch, req.ProfileID)
	})
}

func (s *Services) SaveProfile(ctx context.Context, req console.ProfileSaveRequest) (console.PolicyView, error) {
	return mutate(s, ctx, req.PolicyMutation, console.OpPolicyProfileSave, func(c *policyctl.Controller, ch policyctl.Change) (console.PolicyView, error) {
		return c.SaveProfile(ctx, ch, req.Profile)
	})
}

func (s *Services) DeleteProfile(ctx context.Context, req console.IDRequest) (console.PolicyView, error) {
	return mutate(s, ctx, req.PolicyMutation, console.OpPolicyProfileDelete, func(c *policyctl.Controller, ch policyctl.Change) (console.PolicyView, error) {
		return c.DeleteProfile(ctx, ch, req.ID)
	})
}

func (s *Services) SetRoutes(ctx context.Context, req console.RoutesRequest) (console.PolicyView, error) {
	return mutate(s, ctx, req.PolicyMutation, console.OpPolicyRoutesSet, func(c *policyctl.Controller, ch policyctl.Change) (console.PolicyView, error) {
		return c.SetRoutes(ctx, ch, req.Routes)
	})
}

func (s *Services) Revisions(ctx context.Context, req console.RevisionsRequest) (console.RevisionsPage, error) {
	return call(s, ctx, req.Meta, console.OpPolicyRevisions, func(c *policyctl.Controller, _ console.Principal) (console.RevisionsPage, error) {
		return c.Revisions(ctx, req.Limit, req.Offset)
	})
}

func (s *Services) RevisionDiff(ctx context.Context, req console.RevisionDiffRequest) (console.RevisionDiff, error) {
	return call(s, ctx, req.Meta, console.OpPolicyRevisionDiff, func(c *policyctl.Controller, _ console.Principal) (console.RevisionDiff, error) {
		return c.RevisionDiff(ctx, req.From, req.To)
	})
}

func (s *Services) Rollback(ctx context.Context, req console.RollbackRequest) (console.PolicyView, error) {
	return mutate(s, ctx, req.PolicyMutation, console.OpPolicyRollback, func(c *policyctl.Controller, ch policyctl.Change) (console.PolicyView, error) {
		return c.Rollback(ctx, ch, req.TargetRevision)
	})
}

func (s *Services) Export(ctx context.Context, req console.Request) (console.PolicyExport, error) {
	return call(s, ctx, req.Meta, console.OpPolicyExport, func(c *policyctl.Controller, _ console.Principal) (console.PolicyExport, error) {
		return c.Export(ctx)
	})
}

func (s *Services) Import(ctx context.Context, req console.ImportRequest) (console.PolicyView, error) {
	return mutate(s, ctx, req.PolicyMutation, console.OpPolicyImport, func(c *policyctl.Controller, ch policyctl.Change) (console.PolicyView, error) {
		return c.Import(ctx, ch, req.Data)
	})
}

func (s *Services) RuleSets(ctx context.Context, req console.Request) (console.RuleSetList, error) {
	return call(s, ctx, req.Meta, console.OpRuleSetsList, func(c *policyctl.Controller, _ console.Principal) (console.RuleSetList, error) {
		return c.RuleSetList(), nil
	})
}

func (s *Services) UpsertRuleSet(ctx context.Context, req console.RuleSetUpsertRequest) (console.RuleSetList, error) {
	return mutate(s, ctx, req.PolicyMutation, console.OpRuleSetsUpsert, func(c *policyctl.Controller, ch policyctl.Change) (console.RuleSetList, error) {
		return c.UpsertRuleSet(ctx, ch, req.Subscription)
	})
}

func (s *Services) DeleteRuleSet(ctx context.Context, req console.IDRequest) (console.RuleSetList, error) {
	return mutate(s, ctx, req.PolicyMutation, console.OpRuleSetsDelete, func(c *policyctl.Controller, ch policyctl.Change) (console.RuleSetList, error) {
		return c.DeleteRuleSet(ctx, ch, req.ID)
	})
}

func (s *Services) CheckRuleSets(ctx context.Context, req console.RuleSetCheckRequest) (console.RuleSetList, error) {
	return call(s, ctx, req.Meta, console.OpRuleSetsCheck, func(c *policyctl.Controller, _ console.Principal) (console.RuleSetList, error) {
		return c.CheckRuleSets(ctx, req.ID)
	})
}

func (s *Services) PreviewRuleSet(ctx context.Context, req console.RuleSetCheckRequest) (console.RuleSetPreview, error) {
	return call(s, ctx, req.Meta, console.OpRuleSetsPreview, func(c *policyctl.Controller, _ console.Principal) (console.RuleSetPreview, error) {
		return c.PreviewRuleSet(ctx, req.ID)
	})
}

func (s *Services) ApplyRuleSet(ctx context.Context, req console.RuleSetApplyRequest) (console.RuleSetList, error) {
	return call(s, ctx, req.Meta, console.OpRuleSetsApply, func(c *policyctl.Controller, _ console.Principal) (console.RuleSetList, error) {
		return c.ApplyRuleSet(ctx, req.ID, req.ExpectedDigest)
	})
}

func (s *Services) RollbackRuleSet(ctx context.Context, req console.RuleSetCheckRequest) (console.RuleSetList, error) {
	return call(s, ctx, req.Meta, console.OpRuleSetsRollback, func(c *policyctl.Controller, _ console.Principal) (console.RuleSetList, error) {
		return c.RollbackRuleSet(ctx, req.ID)
	})
}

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

func (s *Services) SetGroupAction(ctx context.Context, req console.GroupActionRequest) (console.PolicyView, error) {
	return mutate(s, ctx, req.PolicyMutation, console.OpRulesGroupAction, func(c *policyctl.Controller, ch policyctl.Change) (console.PolicyView, error) {
		return c.SetGroupAction(ctx, ch, strings.TrimSpace(req.Group), req.Action, req.TTLSeconds)
	})
}

func (s *Services) SetRuleAction(ctx context.Context, req console.RuleActionRequest) (console.PolicyView, error) {
	return mutate(s, ctx, req.PolicyMutation, console.OpRulesAction, func(c *policyctl.Controller, ch policyctl.Change) (console.PolicyView, error) {
		return c.SetRuleAction(ctx, ch, req.Rules, req.Action, req.TTLSeconds)
	})
}

func (s *Services) SetGroupMask(ctx context.Context, req console.GroupMaskRequest) (console.PolicyView, error) {
	return mutate(s, ctx, req.PolicyMutation, console.OpRulesGroupMask, func(c *policyctl.Controller, ch policyctl.Change) (console.PolicyView, error) {
		return c.SetGroupMask(ctx, ch, strings.TrimSpace(req.Group), req.MaskMode, req.TTLSeconds)
	})
}

func (s *Services) SetRuleMask(ctx context.Context, req console.RuleMaskRequest) (console.PolicyView, error) {
	return mutate(s, ctx, req.PolicyMutation, console.OpRulesMask, func(c *policyctl.Controller, ch policyctl.Change) (console.PolicyView, error) {
		return c.SetRuleMask(ctx, ch, req.Rules, req.MaskMode, req.TTLSeconds)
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

func (s *Services) Playground(ctx context.Context, req console.PlaygroundRequest) (console.CatalogPlayground, error) {
	return call(s, ctx, req.Meta, console.OpRulesPlayground, func(c *policyctl.Controller, _ console.Principal) (console.CatalogPlayground, error) {
		return c.Playground(ctx, req)
	})
}

func (s *Services) RulesHealth(ctx context.Context, req console.RulesHealthRequest) (console.RulesHealth, error) {
	return call(s, ctx, req.Meta, console.OpRulesHealth, func(c *policyctl.Controller, _ console.Principal) (console.RulesHealth, error) {
		rep, err := c.HealthAudit(ctx, req.IncludeDisabled, req.RunCost)
		return console.RulesHealth{AuditReport: rep}, err
	})
}

func (s *Services) BuilderMeta(ctx context.Context, req console.Request) (console.BuilderMeta, error) {
	return call(s, ctx, req.Meta, console.OpBuilderMeta, func(c *policyctl.Controller, _ console.Principal) (console.BuilderMeta, error) {
		return c.BuilderMeta(ctx)
	})
}

func (s *Services) CustomRules(ctx context.Context, req console.Request) (console.CustomRuleList, error) {
	return call(s, ctx, req.Meta, console.OpBuilderList, func(c *policyctl.Controller, _ console.Principal) (console.CustomRuleList, error) {
		return c.CustomRules(), nil
	})
}

func (s *Services) CustomRule(ctx context.Context, req console.CustomRuleRequest) (console.CustomRuleView, error) {
	return call(s, ctx, req.Meta, console.OpBuilderGet, func(c *policyctl.Controller, _ console.Principal) (console.CustomRuleView, error) {
		return c.CustomRule(req.ID)
	})
}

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

func (s *Services) SaveCustomRule(ctx context.Context, req console.CustomRuleSaveRequest) (console.PolicyView, error) {
	return mutate(s, ctx, req.PolicyMutation, console.OpBuilderSave, func(c *policyctl.Controller, ch policyctl.Change) (console.PolicyView, error) {
		return c.SaveCustomRule(ctx, ch, req.Rule)
	})
}

func (s *Services) DeleteCustomRule(ctx context.Context, req console.IDRequest) (console.PolicyView, error) {
	return mutate(s, ctx, req.PolicyMutation, console.OpBuilderDelete, func(c *policyctl.Controller, ch policyctl.Change) (console.PolicyView, error) {
		return c.DeleteCustomRule(ctx, ch, req.ID)
	})
}

func (s *Services) Exceptions(ctx context.Context, req console.Request) (console.ExceptionList, error) {
	return call(s, ctx, req.Meta, console.OpExceptionsList, func(c *policyctl.Controller, _ console.Principal) (console.ExceptionList, error) {
		return c.Exceptions(), nil
	})
}

func (s *Services) SaveException(ctx context.Context, req console.ExceptionSaveRequest) (console.PolicyView, error) {
	return mutate(s, ctx, req.PolicyMutation, console.OpExceptionsSave, func(c *policyctl.Controller, ch policyctl.Change) (console.PolicyView, error) {
		return c.SaveException(ctx, ch, req.Exception)
	})
}

func (s *Services) DeleteException(ctx context.Context, req console.IDRequest) (console.PolicyView, error) {
	return mutate(s, ctx, req.PolicyMutation, console.OpExceptionsDelete, func(c *policyctl.Controller, ch policyctl.Change) (console.PolicyView, error) {
		return c.DeleteException(ctx, ch, req.ID)
	})
}
