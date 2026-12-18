package console

import "context"

// UnimplementedServices fails every operation without side effects.
type UnimplementedServices struct{}

var _ JournalReader = UnimplementedServices{}

// RequestSizeStats returns ErrNotImplemented.
func (UnimplementedServices) RequestSizeStats(context.Context, Request) (RequestSizeStats, error) {
	return RequestSizeStats{}, ErrNotImplemented
}

// Flows returns ErrNotImplemented.
func (UnimplementedServices) Flows(context.Context, FlowQuery) (Page[FlowSummary], error) {
	return Page[FlowSummary]{}, ErrNotImplemented
}

// Facets returns ErrNotImplemented.
func (UnimplementedServices) Facets(context.Context, Request) (Facets, error) {
	return Facets{}, ErrNotImplemented
}

// Flow returns ErrNotImplemented.
func (UnimplementedServices) Flow(context.Context, FlowRequest) (FlowDetail, error) {
	return FlowDetail{}, ErrNotImplemented
}

// Body returns ErrNotImplemented.
func (UnimplementedServices) Body(context.Context, BodyRequest) (BodyResponse, error) {
	return BodyResponse{}, ErrNotImplemented
}

// Conversation returns ErrNotImplemented.
func (UnimplementedServices) Conversation(context.Context, ConversationRequest) (ConversationPage, error) {
	return ConversationPage{}, ErrNotImplemented
}

// Hits returns ErrNotImplemented.
func (UnimplementedServices) Hits(context.Context, HitsRequest) (Page[Hit], error) {
	return Page[Hit]{}, ErrNotImplemented
}

// RuleVersion returns ErrNotImplemented.
func (UnimplementedServices) RuleVersion(context.Context, RuleVersionRequest) (RuleSource, error) {
	return RuleSource{}, ErrNotImplemented
}

// HitSnippet returns ErrNotImplemented.
func (UnimplementedServices) HitSnippet(context.Context, SnippetRequest) (Snippet, error) {
	return Snippet{}, ErrNotImplemented
}

var _ Analytics = UnimplementedServices{}

// RuleAnalytics returns ErrNotImplemented.
func (UnimplementedServices) RuleAnalytics(context.Context, AnalyticsRequest) (RuleAnalytics, error) {
	return RuleAnalytics{}, ErrNotImplemented
}

// Report returns ErrNotImplemented.
func (UnimplementedServices) Report(context.Context, Request) (AnalyticsReport, error) {
	return AnalyticsReport{}, ErrNotImplemented
}

// Costs returns ErrNotImplemented.
func (UnimplementedServices) Costs(context.Context, Request) (Costs, error) {
	return Costs{}, ErrNotImplemented
}

var _ Verdicts = UnimplementedServices{}

// SetVerdict returns ErrNotImplemented.
func (UnimplementedServices) SetVerdict(context.Context, VerdictRequest) (ChangeResult, error) {
	return ChangeResult{}, ErrNotImplemented
}

// MarkedValues returns ErrNotImplemented.
func (UnimplementedServices) MarkedValues(context.Context, RulePageRequest) (Page[Verdict], error) {
	return Page[Verdict]{}, ErrNotImplemented
}

var _ Health = UnimplementedServices{}

// Status returns ErrNotImplemented.
func (UnimplementedServices) Status(context.Context, Request) (HealthStatus, error) {
	return HealthStatus{}, ErrNotImplemented
}

var _ Capabilities = UnimplementedServices{}

// Capabilities returns ErrNotImplemented.
func (UnimplementedServices) Capabilities(context.Context, Request) (CapabilitySet, error) {
	return CapabilitySet{}, ErrNotImplemented
}

var _ Alerts = UnimplementedServices{}

// Alerts returns ErrNotImplemented.
func (UnimplementedServices) Alerts(context.Context, Request) (AlertsStatus, error) {
	return AlertsStatus{}, ErrNotImplemented
}

var _ Sessions = UnimplementedServices{}

// Login returns ErrNotImplemented.
func (UnimplementedServices) Login(context.Context, LoginRequest) (Session, error) {
	return Session{}, ErrNotImplemented
}

// Logout returns ErrNotImplemented.
func (UnimplementedServices) Logout(context.Context, LogoutRequest) (SessionClosed, error) {
	return SessionClosed{}, ErrNotImplemented
}

var _ PolicyService = UnimplementedServices{}

// Policy returns ErrNotImplemented.
func (UnimplementedServices) Policy(context.Context, Request) (PolicyView, error) {
	return PolicyView{}, ErrNotImplemented
}

// SetSecurity returns ErrNotImplemented.
func (UnimplementedServices) SetSecurity(context.Context, SecurityRequest) (PolicyView, error) {
	return PolicyView{}, ErrNotImplemented
}

// Export returns ErrNotImplemented.
func (UnimplementedServices) Export(context.Context, Request) (PolicyExport, error) {
	return PolicyExport{}, ErrNotImplemented
}

// Import returns ErrNotImplemented.
func (UnimplementedServices) Import(context.Context, ImportRequest) (PolicyView, error) {
	return PolicyView{}, ErrNotImplemented
}

// RuleSets returns ErrNotImplemented.
func (UnimplementedServices) RuleSets(context.Context, Request) (RuleSetList, error) {
	return RuleSetList{}, ErrNotImplemented
}

// UpsertRuleSet returns ErrNotImplemented.
func (UnimplementedServices) UpsertRuleSet(context.Context, RuleSetUpsertRequest) (RuleSetList, error) {
	return RuleSetList{}, ErrNotImplemented
}

// DeleteRuleSet returns ErrNotImplemented.
func (UnimplementedServices) DeleteRuleSet(context.Context, IDRequest) (RuleSetList, error) {
	return RuleSetList{}, ErrNotImplemented
}

// CheckRuleSets returns ErrNotImplemented.
func (UnimplementedServices) CheckRuleSets(context.Context, RuleSetCheckRequest) (RuleSetList, error) {
	return RuleSetList{}, ErrNotImplemented
}

// PreviewRuleSet returns ErrNotImplemented.
func (UnimplementedServices) PreviewRuleSet(context.Context, RuleSetCheckRequest) (RuleSetPreview, error) {
	return RuleSetPreview{}, ErrNotImplemented
}

// ApplyRuleSet returns ErrNotImplemented.
func (UnimplementedServices) ApplyRuleSet(context.Context, RuleSetApplyRequest) (RuleSetList, error) {
	return RuleSetList{}, ErrNotImplemented
}

// RollbackRuleSet returns ErrNotImplemented.
func (UnimplementedServices) RollbackRuleSet(context.Context, RuleSetCheckRequest) (RuleSetList, error) {
	return RuleSetList{}, ErrNotImplemented
}

// RuleSetManifest returns ErrNotImplemented.
func (UnimplementedServices) RuleSetManifest(context.Context, ManifestRequest) (RuleSetManifest, error) {
	return RuleSetManifest{}, ErrNotImplemented
}

// Catalog returns ErrNotImplemented.
func (UnimplementedServices) Catalog(context.Context, Request) (RulesCatalog, error) {
	return RulesCatalog{}, ErrNotImplemented
}

// SetGroupAction returns ErrNotImplemented.
func (UnimplementedServices) SetGroupAction(context.Context, GroupActionRequest) (PolicyView, error) {
	return PolicyView{}, ErrNotImplemented
}

// SetRuleAction returns ErrNotImplemented.
func (UnimplementedServices) SetRuleAction(context.Context, RuleActionRequest) (PolicyView, error) {
	return PolicyView{}, ErrNotImplemented
}

// SetGroupMask returns ErrNotImplemented.
func (UnimplementedServices) SetGroupMask(context.Context, GroupMaskRequest) (PolicyView, error) {
	return PolicyView{}, ErrNotImplemented
}

// SetRuleMask returns ErrNotImplemented.
func (UnimplementedServices) SetRuleMask(context.Context, RuleMaskRequest) (PolicyView, error) {
	return PolicyView{}, ErrNotImplemented
}

// RuleDetail returns ErrNotImplemented.
func (UnimplementedServices) RuleDetail(context.Context, RuleRequest) (RuleDetail, error) {
	return RuleDetail{}, ErrNotImplemented
}

// Playground returns ErrNotImplemented.
func (UnimplementedServices) Playground(context.Context, PlaygroundRequest) (CatalogPlayground, error) {
	return CatalogPlayground{}, ErrNotImplemented
}

// RulesHealth returns ErrNotImplemented.
func (UnimplementedServices) RulesHealth(context.Context, RulesHealthRequest) (RulesHealth, error) {
	return RulesHealth{}, ErrNotImplemented
}

// BuilderMeta returns ErrNotImplemented.
func (UnimplementedServices) BuilderMeta(context.Context, Request) (BuilderMeta, error) {
	return BuilderMeta{}, ErrNotImplemented
}

// CustomRules returns ErrNotImplemented.
func (UnimplementedServices) CustomRules(context.Context, Request) (CustomRuleList, error) {
	return CustomRuleList{}, ErrNotImplemented
}

// CustomRule returns ErrNotImplemented.
func (UnimplementedServices) CustomRule(context.Context, CustomRuleRequest) (CustomRuleView, error) {
	return CustomRuleView{}, ErrNotImplemented
}

// PreviewCustomRule returns ErrNotImplemented.
func (UnimplementedServices) PreviewCustomRule(context.Context, BuilderPreviewRequest) (BuilderPreview, error) {
	return BuilderPreview{}, ErrNotImplemented
}

// BacktestCustomRule returns ErrNotImplemented.
func (UnimplementedServices) BacktestCustomRule(context.Context, BuilderBacktestRequest) (BuilderBacktest, error) {
	return BuilderBacktest{}, ErrNotImplemented
}

// SaveCustomRule returns ErrNotImplemented.
func (UnimplementedServices) SaveCustomRule(context.Context, CustomRuleSaveRequest) (PolicyView, error) {
	return PolicyView{}, ErrNotImplemented
}

// DeleteCustomRule returns ErrNotImplemented.
func (UnimplementedServices) DeleteCustomRule(context.Context, IDRequest) (PolicyView, error) {
	return PolicyView{}, ErrNotImplemented
}

// Exceptions returns ErrNotImplemented.
func (UnimplementedServices) Exceptions(context.Context, Request) (ExceptionList, error) {
	return ExceptionList{}, ErrNotImplemented
}

// SaveException returns ErrNotImplemented.
func (UnimplementedServices) SaveException(context.Context, ExceptionSaveRequest) (PolicyView, error) {
	return PolicyView{}, ErrNotImplemented
}

// DeleteException returns ErrNotImplemented.
func (UnimplementedServices) DeleteException(context.Context, IDRequest) (PolicyView, error) {
	return PolicyView{}, ErrNotImplemented
}
