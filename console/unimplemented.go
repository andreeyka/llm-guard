package console

import "context"

// UnimplementedServices fails every operation without side effects.
type UnimplementedServices struct{}

var _ JournalReader = UnimplementedServices{}

func (UnimplementedServices) RequestSizeStats(context.Context, Request) (RequestSizeStats, error) {
	return RequestSizeStats{}, ErrNotImplemented
}

func (UnimplementedServices) Flows(context.Context, FlowQuery) (Page[FlowSummary], error) {
	return Page[FlowSummary]{}, ErrNotImplemented
}

func (UnimplementedServices) Facets(context.Context, Request) (Facets, error) {
	return Facets{}, ErrNotImplemented
}

func (UnimplementedServices) Flow(context.Context, FlowRequest) (FlowDetail, error) {
	return FlowDetail{}, ErrNotImplemented
}

func (UnimplementedServices) Body(context.Context, BodyRequest) (BodyResponse, error) {
	return BodyResponse{}, ErrNotImplemented
}

func (UnimplementedServices) Conversation(context.Context, ConversationRequest) (ConversationPage, error) {
	return ConversationPage{}, ErrNotImplemented
}

func (UnimplementedServices) Hits(context.Context, HitsRequest) (Page[Hit], error) {
	return Page[Hit]{}, ErrNotImplemented
}

func (UnimplementedServices) RuleVersion(context.Context, RuleVersionRequest) (RuleSource, error) {
	return RuleSource{}, ErrNotImplemented
}

func (UnimplementedServices) HitSnippet(context.Context, SnippetRequest) (Snippet, error) {
	return Snippet{}, ErrNotImplemented
}

var _ Analytics = UnimplementedServices{}

func (UnimplementedServices) RuleAnalytics(context.Context, AnalyticsRequest) (RuleAnalytics, error) {
	return RuleAnalytics{}, ErrNotImplemented
}

func (UnimplementedServices) Report(context.Context, Request) (AnalyticsReport, error) {
	return AnalyticsReport{}, ErrNotImplemented
}

func (UnimplementedServices) Costs(context.Context, Request) (Costs, error) {
	return Costs{}, ErrNotImplemented
}

var _ Verdicts = UnimplementedServices{}

func (UnimplementedServices) SetVerdict(context.Context, VerdictRequest) (ChangeResult, error) {
	return ChangeResult{}, ErrNotImplemented
}

func (UnimplementedServices) MarkedValues(context.Context, RulePageRequest) (Page[Verdict], error) {
	return Page[Verdict]{}, ErrNotImplemented
}

var _ Health = UnimplementedServices{}

func (UnimplementedServices) Status(context.Context, Request) (HealthStatus, error) {
	return HealthStatus{}, ErrNotImplemented
}

var _ Capabilities = UnimplementedServices{}

func (UnimplementedServices) Capabilities(context.Context, Request) (CapabilitySet, error) {
	return CapabilitySet{}, ErrNotImplemented
}

var _ Alerts = UnimplementedServices{}

func (UnimplementedServices) Alerts(context.Context, Request) (AlertsStatus, error) {
	return AlertsStatus{}, ErrNotImplemented
}

var _ Sessions = UnimplementedServices{}

func (UnimplementedServices) Login(context.Context, LoginRequest) (Session, error) {
	return Session{}, ErrNotImplemented
}

func (UnimplementedServices) Logout(context.Context, LogoutRequest) (SessionClosed, error) {
	return SessionClosed{}, ErrNotImplemented
}

var _ PolicyService = UnimplementedServices{}

func (UnimplementedServices) Policy(context.Context, Request) (PolicyView, error) {
	return PolicyView{}, ErrNotImplemented
}

func (UnimplementedServices) SetMode(context.Context, ModeRequest) (PolicyView, error) {
	return PolicyView{}, ErrNotImplemented
}

func (UnimplementedServices) SetSecurity(context.Context, SecurityRequest) (PolicyView, error) {
	return PolicyView{}, ErrNotImplemented
}

func (UnimplementedServices) ActivateProfile(context.Context, ProfileActivateRequest) (PolicyView, error) {
	return PolicyView{}, ErrNotImplemented
}

func (UnimplementedServices) SaveProfile(context.Context, ProfileSaveRequest) (PolicyView, error) {
	return PolicyView{}, ErrNotImplemented
}

func (UnimplementedServices) DeleteProfile(context.Context, IDRequest) (PolicyView, error) {
	return PolicyView{}, ErrNotImplemented
}

func (UnimplementedServices) SetRoutes(context.Context, RoutesRequest) (PolicyView, error) {
	return PolicyView{}, ErrNotImplemented
}

func (UnimplementedServices) Revisions(context.Context, RevisionsRequest) (RevisionsPage, error) {
	return RevisionsPage{}, ErrNotImplemented
}

func (UnimplementedServices) RevisionDiff(context.Context, RevisionDiffRequest) (RevisionDiff, error) {
	return RevisionDiff{}, ErrNotImplemented
}

func (UnimplementedServices) Rollback(context.Context, RollbackRequest) (PolicyView, error) {
	return PolicyView{}, ErrNotImplemented
}

func (UnimplementedServices) Export(context.Context, Request) (PolicyExport, error) {
	return PolicyExport{}, ErrNotImplemented
}

func (UnimplementedServices) Import(context.Context, ImportRequest) (PolicyView, error) {
	return PolicyView{}, ErrNotImplemented
}

func (UnimplementedServices) RuleSets(context.Context, Request) (RuleSetList, error) {
	return RuleSetList{}, ErrNotImplemented
}

func (UnimplementedServices) UpsertRuleSet(context.Context, RuleSetUpsertRequest) (RuleSetList, error) {
	return RuleSetList{}, ErrNotImplemented
}

func (UnimplementedServices) DeleteRuleSet(context.Context, IDRequest) (RuleSetList, error) {
	return RuleSetList{}, ErrNotImplemented
}

func (UnimplementedServices) CheckRuleSets(context.Context, RuleSetCheckRequest) (RuleSetList, error) {
	return RuleSetList{}, ErrNotImplemented
}

func (UnimplementedServices) PreviewRuleSet(context.Context, RuleSetCheckRequest) (RuleSetPreview, error) {
	return RuleSetPreview{}, ErrNotImplemented
}

func (UnimplementedServices) ApplyRuleSet(context.Context, RuleSetApplyRequest) (RuleSetList, error) {
	return RuleSetList{}, ErrNotImplemented
}

func (UnimplementedServices) RollbackRuleSet(context.Context, RuleSetCheckRequest) (RuleSetList, error) {
	return RuleSetList{}, ErrNotImplemented
}

func (UnimplementedServices) RuleSetManifest(context.Context, ManifestRequest) (RuleSetManifest, error) {
	return RuleSetManifest{}, ErrNotImplemented
}

func (UnimplementedServices) Catalog(context.Context, Request) (RulesCatalog, error) {
	return RulesCatalog{}, ErrNotImplemented
}

func (UnimplementedServices) SetGroupAction(context.Context, GroupActionRequest) (PolicyView, error) {
	return PolicyView{}, ErrNotImplemented
}

func (UnimplementedServices) SetRuleAction(context.Context, RuleActionRequest) (PolicyView, error) {
	return PolicyView{}, ErrNotImplemented
}

func (UnimplementedServices) SetGroupMask(context.Context, GroupMaskRequest) (PolicyView, error) {
	return PolicyView{}, ErrNotImplemented
}

func (UnimplementedServices) SetRuleMask(context.Context, RuleMaskRequest) (PolicyView, error) {
	return PolicyView{}, ErrNotImplemented
}

func (UnimplementedServices) RuleDetail(context.Context, RuleRequest) (RuleDetail, error) {
	return RuleDetail{}, ErrNotImplemented
}

func (UnimplementedServices) Playground(context.Context, PlaygroundRequest) (CatalogPlayground, error) {
	return CatalogPlayground{}, ErrNotImplemented
}

func (UnimplementedServices) RulesHealth(context.Context, RulesHealthRequest) (RulesHealth, error) {
	return RulesHealth{}, ErrNotImplemented
}

func (UnimplementedServices) BuilderMeta(context.Context, Request) (BuilderMeta, error) {
	return BuilderMeta{}, ErrNotImplemented
}

func (UnimplementedServices) CustomRules(context.Context, Request) (CustomRuleList, error) {
	return CustomRuleList{}, ErrNotImplemented
}

func (UnimplementedServices) CustomRule(context.Context, CustomRuleRequest) (CustomRuleView, error) {
	return CustomRuleView{}, ErrNotImplemented
}

func (UnimplementedServices) PreviewCustomRule(context.Context, BuilderPreviewRequest) (BuilderPreview, error) {
	return BuilderPreview{}, ErrNotImplemented
}

func (UnimplementedServices) BacktestCustomRule(context.Context, BuilderBacktestRequest) (BuilderBacktest, error) {
	return BuilderBacktest{}, ErrNotImplemented
}

func (UnimplementedServices) SaveCustomRule(context.Context, CustomRuleSaveRequest) (PolicyView, error) {
	return PolicyView{}, ErrNotImplemented
}

func (UnimplementedServices) DeleteCustomRule(context.Context, IDRequest) (PolicyView, error) {
	return PolicyView{}, ErrNotImplemented
}

func (UnimplementedServices) Exceptions(context.Context, Request) (ExceptionList, error) {
	return ExceptionList{}, ErrNotImplemented
}

func (UnimplementedServices) SaveException(context.Context, ExceptionSaveRequest) (PolicyView, error) {
	return PolicyView{}, ErrNotImplemented
}

func (UnimplementedServices) DeleteException(context.Context, IDRequest) (PolicyView, error) {
	return PolicyView{}, ErrNotImplemented
}
