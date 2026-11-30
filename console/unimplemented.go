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

var _ JournalSink = UnimplementedServices{}

func (UnimplementedServices) Accept(context.Context, JournalEvent) (Acceptance, error) {
	return Acceptance{}, ErrNotImplemented
}

var _ RulesService = UnimplementedServices{}

func (UnimplementedServices) Catalog(context.Context, Request) (Catalog, error) {
	return Catalog{}, ErrNotImplemented
}

func (UnimplementedServices) Schema(context.Context, Request) (RegistrySchema, error) {
	return RegistrySchema{}, ErrNotImplemented
}

func (UnimplementedServices) Source(context.Context, RuleRequest) (RuleSource, error) {
	return RuleSource{}, ErrNotImplemented
}

func (UnimplementedServices) Draft(context.Context, DraftRequest) (DraftResult, error) {
	return DraftResult{}, ErrNotImplemented
}

func (UnimplementedServices) Validate(context.Context, DraftRequest) (Validation, error) {
	return Validation{}, ErrNotImplemented
}

func (UnimplementedServices) Examples(context.Context, ExamplesRequest) (ExamplesResult, error) {
	return ExamplesResult{}, ErrNotImplemented
}

func (UnimplementedServices) Backtest(context.Context, BacktestRequest) (BacktestResult, error) {
	return BacktestResult{}, ErrNotImplemented
}

func (UnimplementedServices) SetActions(context.Context, ActionsRequest) (ChangeResult, error) {
	return ChangeResult{}, ErrNotImplemented
}

func (UnimplementedServices) Save(context.Context, SaveRuleRequest) (ChangeResult, error) {
	return ChangeResult{}, ErrNotImplemented
}

func (UnimplementedServices) Delete(context.Context, DeleteRuleRequest) (ChangeResult, error) {
	return ChangeResult{}, ErrNotImplemented
}

func (UnimplementedServices) Reload(context.Context, Mutation) (ChangeResult, error) {
	return ChangeResult{}, ErrNotImplemented
}

func (UnimplementedServices) Exceptions(context.Context, ListRequest) (Page[Exception], error) {
	return Page[Exception]{}, ErrNotImplemented
}

func (UnimplementedServices) AddException(context.Context, ExceptionRequest) (ChangeResult, error) {
	return ChangeResult{}, ErrNotImplemented
}

func (UnimplementedServices) RemoveException(context.Context, ExceptionRequest) (ChangeResult, error) {
	return ChangeResult{}, ErrNotImplemented
}

func (UnimplementedServices) PackPreview(context.Context, PackPreviewRequest) (PackPreview, error) {
	return PackPreview{}, ErrNotImplemented
}

func (UnimplementedServices) PackApply(context.Context, PackChangeRequest) (ChangeResult, error) {
	return ChangeResult{}, ErrNotImplemented
}

func (UnimplementedServices) PackRollback(context.Context, PackChangeRequest) (ChangeResult, error) {
	return ChangeResult{}, ErrNotImplemented
}

func (UnimplementedServices) PromotePreview(context.Context, PromotePreviewRequest) (PromotionPreview, error) {
	return PromotionPreview{}, ErrNotImplemented
}

func (UnimplementedServices) PromoteCommit(context.Context, PromoteRequest) (ChangeResult, error) {
	return ChangeResult{}, ErrNotImplemented
}

func (UnimplementedServices) History(context.Context, HistoryRequest) (HistoryPage, error) {
	return HistoryPage{}, ErrNotImplemented
}

func (UnimplementedServices) Audit(context.Context, AuditRequest) (Page[Audit], error) {
	return Page[Audit]{}, ErrNotImplemented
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

func (UnimplementedServices) RuleStatus(context.Context, Request) (RuleStatus, error) {
	return RuleStatus{}, ErrNotImplemented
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
