package console

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
)

// Operation identifies a transport-neutral service call.
type Operation string

const (
	OpHealthStatus         Operation = "health.status"
	OpMaskStyleSet         Operation = "mask_style.set"
	OpAlertsList           Operation = "alerts.list"
	OpJournalStats         Operation = "journal.stats"
	OpJournalFacets        Operation = "journal.facets"
	OpJournalFlows         Operation = "journal.flows"
	OpJournalFlow          Operation = "journal.flow"
	OpJournalBody          Operation = "journal.body"
	OpJournalConversation  Operation = "journal.conversation"
	OpRulesCatalog         Operation = "rules.catalog"
	OpJournalHits          Operation = "journal.hits"
	OpJournalRuleVersion   Operation = "journal.rule_version"
	OpRulesExceptions      Operation = "rules.exceptions"
	OpHealthRuleStatus     Operation = "health.rule_status"
	OpRulesPackPreview     Operation = "rules.pack_preview"
	OpRulesHistory         Operation = "rules.history"
	OpAnalyticsRule        Operation = "analytics.rule"
	OpAnalyticsReport      Operation = "analytics.report"
	OpVerdictsSet          Operation = "verdicts.set"
	OpVerdictsList         Operation = "verdicts.list"
	OpJournalSnippet       Operation = "journal.snippet"
	OpAnalyticsCosts       Operation = "analytics.costs"
	OpRulesPackApply       Operation = "rules.pack_apply"
	OpRulesPackRollback    Operation = "rules.pack_rollback"
	OpRulesExceptionAdd    Operation = "rules.exception_add"
	OpRulesExceptionRemove Operation = "rules.exception_remove"
	OpRulesAction          Operation = "rules.action"
	OpRulesActions         Operation = "rules.actions"
	OpRulesReload          Operation = "rules.reload"
	OpRulesPromotePreview  Operation = "rules.promote_preview"
	OpRulesPromoteCommit   Operation = "rules.promote_commit"
	OpRulesSchema          Operation = "rules.schema"
	OpRulesSource          Operation = "rules.source"
	OpRulesDraft           Operation = "rules.draft"
	OpRulesBacktest        Operation = "rules.backtest"
	OpRulesSave            Operation = "rules.save"
	OpRulesDelete          Operation = "rules.delete"
	OpSessionLogin         Operation = "session.login"
	OpSessionLogout        Operation = "session.logout"
	OpCapabilitiesGet      Operation = "capabilities.get"
	OpRulesValidate        Operation = "rules.validate"
	OpRulesExamples        Operation = "rules.examples"
	OpRulesAudit           Operation = "rules.audit"
	OpTicketIssue          Operation = "ticket.issue"
	OpTicketExchange       Operation = "ticket.exchange"
	OpTicketRevoke         Operation = "ticket.revoke"
)

// RouteAuth is mandatory; its zero value denies registration. RequiredScopes
// alone must never be used to decide whether an operation is authenticated.
type RouteAuth string

const (
	AuthSession             RouteAuth = "session"
	AuthCredential          RouteAuth = "credential"
	AuthManagement          RouteAuth = "management"
	AuthTicket              RouteAuth = "ticket"
	AuthSessionOrManagement RouteAuth = "session_or_management"
)

type RouteSurface string

const (
	SurfaceListener   RouteSurface = "listener"
	SurfaceManagement RouteSurface = "management"
)

// CPA plugin ABI schema is independent of console DTO SchemaV1.
const MinCPAPluginSchema = 6
const CPACompatibilityVersion = "v8.1.8"
const DefaultManagementBasePath = "/v0/management/llm-guard/"

type Route struct {
	Surfaces       []RouteSurface
	Authentication RouteAuth
	Operation      Operation
	Method         string
	// Path is relative to UITransportConfig.BasePath, without a leading slash.
	Path           string
	LegacyPath     string
	Query          []string
	Service        string
	RequiredScopes []Scope
}

// Routes is a declarative manifest. Adapters must copy it before filtering;
// applications must not mutate this shared description.
var Routes = []Route{
	{Surfaces: []RouteSurface{SurfaceListener, SurfaceManagement}, Authentication: AuthSession, Operation: OpHealthStatus, Method: "GET", Path: "status", LegacyPath: "/api/v1/status", Query: []string{"schema", "instance_id"}, Service: "Health.Status", RequiredScopes: []Scope{ScopeRead}},
	{Surfaces: []RouteSurface{SurfaceListener, SurfaceManagement}, Authentication: AuthSession, Operation: OpMaskStyleSet, Method: "PUT", Path: "mask-style", Query: []string{}, Service: "MaskStyleControl.SetMaskStyle", RequiredScopes: []Scope{ScopeRead, ScopeEdit}},
	{Surfaces: []RouteSurface{SurfaceListener, SurfaceManagement}, Authentication: AuthSession, Operation: OpAlertsList, Method: "GET", Path: "alerts", LegacyPath: "/api/v1/alerts", Query: []string{"schema", "instance_id"}, Service: "Alerts.Alerts", RequiredScopes: []Scope{ScopeRead}},
	{Surfaces: []RouteSurface{SurfaceListener, SurfaceManagement}, Authentication: AuthSession, Operation: OpJournalStats, Method: "GET", Path: "stats", LegacyPath: "/api/v1/stats", Query: []string{"schema", "instance_id"}, Service: "JournalReader.RequestSizeStats", RequiredScopes: []Scope{ScopeRead}},
	{Surfaces: []RouteSurface{SurfaceListener, SurfaceManagement}, Authentication: AuthSession, Operation: OpJournalFacets, Method: "GET", Path: "facets", LegacyPath: "/api/v1/facets", Query: []string{"schema", "instance_id"}, Service: "JournalReader.Facets", RequiredScopes: []Scope{ScopeRead}},
	{Surfaces: []RouteSurface{SurfaceListener, SurfaceManagement}, Authentication: AuthSession, Operation: OpJournalFlows, Method: "GET", Path: "flows", LegacyPath: "/api/v1/flows", Query: []string{"schema", "instance_id", "limit", "cursor", "status", "endpoint", "findings"}, Service: "JournalReader.Flows", RequiredScopes: []Scope{ScopeRead}},
	{Surfaces: []RouteSurface{SurfaceListener, SurfaceManagement}, Authentication: AuthSession, Operation: OpJournalFlow, Method: "GET", Path: "flow", LegacyPath: "/api/v1/flows/{flow}", Query: []string{"schema", "instance_id", "flow", "reveal"}, Service: "JournalReader.Flow", RequiredScopes: []Scope{ScopeRead}},
	{Surfaces: []RouteSurface{SurfaceListener, SurfaceManagement}, Authentication: AuthSession, Operation: OpJournalBody, Method: "GET", Path: "flow-body", LegacyPath: "/api/v1/flows/{flow}/bodies/{kind}", Query: []string{"schema", "instance_id", "flow", "reveal", "kind", "stage"}, Service: "JournalReader.Body", RequiredScopes: []Scope{ScopeRead}},
	{Surfaces: []RouteSurface{SurfaceListener, SurfaceManagement}, Authentication: AuthSession, Operation: OpJournalConversation, Method: "GET", Path: "flow-conversation", LegacyPath: "/api/v1/flows/{flow}/conversation/{kind}", Query: []string{"schema", "instance_id", "flow", "reveal", "kind", "stage", "limit", "cursor", "before"}, Service: "JournalReader.Conversation", RequiredScopes: []Scope{ScopeRead}},
	{Surfaces: []RouteSurface{SurfaceListener, SurfaceManagement}, Authentication: AuthSession, Operation: OpRulesCatalog, Method: "GET", Path: "rules", LegacyPath: "/api/v1/rules", Query: []string{"schema", "instance_id"}, Service: "RulesService.Catalog", RequiredScopes: []Scope{ScopeRead}},
	{Surfaces: []RouteSurface{SurfaceListener, SurfaceManagement}, Authentication: AuthSession, Operation: OpJournalHits, Method: "GET", Path: "rule-hits", LegacyPath: "/api/v1/rules/{rule}/hits", Query: []string{"schema", "instance_id", "rule", "limit", "cursor", "reveal"}, Service: "JournalReader.Hits", RequiredScopes: []Scope{ScopeRead}},
	{Surfaces: []RouteSurface{SurfaceListener, SurfaceManagement}, Authentication: AuthSession, Operation: OpJournalRuleVersion, Method: "GET", Path: "rule-version", LegacyPath: "/api/v1/rules/{rule}/versions/{revision}", Query: []string{"schema", "instance_id", "rule", "revision"}, Service: "JournalReader.RuleVersion", RequiredScopes: []Scope{ScopeRead, ScopeReveal}},
	{Surfaces: []RouteSurface{SurfaceListener, SurfaceManagement}, Authentication: AuthSession, Operation: OpRulesExceptions, Method: "GET", Path: "exceptions", LegacyPath: "/api/v1/exceptions", Query: []string{"schema", "instance_id", "limit", "cursor"}, Service: "RulesService.Exceptions", RequiredScopes: []Scope{ScopeRead}},
	{Surfaces: []RouteSurface{SurfaceListener, SurfaceManagement}, Authentication: AuthSession, Operation: OpHealthRuleStatus, Method: "GET", Path: "rule-status", LegacyPath: "/api/v1/rule-status", Query: []string{"schema", "instance_id"}, Service: "Health.RuleStatus", RequiredScopes: []Scope{ScopeRead}},
	{Surfaces: []RouteSurface{SurfaceListener, SurfaceManagement}, Authentication: AuthSession, Operation: OpRulesPackPreview, Method: "POST", Path: "rule-packs/preview", LegacyPath: "/api/v1/rule-packs/preview", Query: []string{}, Service: "RulesService.PackPreview", RequiredScopes: []Scope{ScopeRead}},
	{Surfaces: []RouteSurface{SurfaceListener, SurfaceManagement}, Authentication: AuthSession, Operation: OpRulesHistory, Method: "GET", Path: "rule-history", LegacyPath: "/api/v1/rule-history", Query: []string{"schema", "instance_id", "rule", "limit", "cursor"}, Service: "RulesService.History", RequiredScopes: []Scope{ScopeRead}},
	{Surfaces: []RouteSurface{SurfaceListener, SurfaceManagement}, Authentication: AuthSession, Operation: OpAnalyticsRule, Method: "GET", Path: "rule-analytics", LegacyPath: "/api/v1/rules/{rule}/analytics", Query: []string{"schema", "instance_id", "rule", "top", "reveal"}, Service: "Analytics.RuleAnalytics", RequiredScopes: []Scope{ScopeRead}},
	{Surfaces: []RouteSurface{SurfaceListener, SurfaceManagement}, Authentication: AuthSession, Operation: OpAnalyticsReport, Method: "GET", Path: "rule-report", LegacyPath: "/api/v1/rule-report", Query: []string{"schema", "instance_id"}, Service: "Analytics.Report", RequiredScopes: []Scope{ScopeRead}},
	{Surfaces: []RouteSurface{SurfaceListener, SurfaceManagement}, Authentication: AuthSession, Operation: OpVerdictsSet, Method: "PUT", Path: "rule-verdicts", LegacyPath: "/api/v1/rules/{rule}/verdicts", Query: []string{"rule"}, Service: "Verdicts.SetVerdict", RequiredScopes: []Scope{ScopeRead, ScopeEdit}},
	{Surfaces: []RouteSurface{SurfaceListener, SurfaceManagement}, Authentication: AuthSession, Operation: OpVerdictsList, Method: "GET", Path: "rule-verdicts", LegacyPath: "/api/v1/rules/{rule}/verdicts", Query: []string{"schema", "instance_id", "rule", "limit", "cursor"}, Service: "Verdicts.MarkedValues", RequiredScopes: []Scope{ScopeRead}},
	{Surfaces: []RouteSurface{SurfaceListener, SurfaceManagement}, Authentication: AuthSession, Operation: OpJournalSnippet, Method: "GET", Path: "hit-snippet", LegacyPath: "/api/v1/flows/{flow}/hits/{hit}/snippet", Query: []string{"schema", "instance_id", "flow", "reveal", "hit"}, Service: "JournalReader.HitSnippet", RequiredScopes: []Scope{ScopeRead, ScopeReveal}},
	{Surfaces: []RouteSurface{SurfaceListener, SurfaceManagement}, Authentication: AuthSession, Operation: OpAnalyticsCosts, Method: "GET", Path: "rule-costs", LegacyPath: "/api/v1/rule-costs", Query: []string{"schema", "instance_id"}, Service: "Analytics.Costs", RequiredScopes: []Scope{ScopeRead}},
	{Surfaces: []RouteSurface{SurfaceListener, SurfaceManagement}, Authentication: AuthSession, Operation: OpRulesPackApply, Method: "POST", Path: "rule-packs/apply", LegacyPath: "/api/v1/rule-packs/apply", Query: []string{}, Service: "RulesService.PackApply", RequiredScopes: []Scope{ScopeRead, ScopeEdit}},
	{Surfaces: []RouteSurface{SurfaceListener, SurfaceManagement}, Authentication: AuthSession, Operation: OpRulesPackRollback, Method: "POST", Path: "rule-packs/rollback", LegacyPath: "/api/v1/rule-packs/rollback", Query: []string{}, Service: "RulesService.PackRollback", RequiredScopes: []Scope{ScopeRead, ScopeEdit}},
	{Surfaces: []RouteSurface{SurfaceListener, SurfaceManagement}, Authentication: AuthSession, Operation: OpRulesExceptionAdd, Method: "POST", Path: "exceptions", LegacyPath: "/api/v1/exceptions", Query: []string{}, Service: "RulesService.AddException", RequiredScopes: []Scope{ScopeRead, ScopeEdit}},
	{Surfaces: []RouteSurface{SurfaceListener, SurfaceManagement}, Authentication: AuthSession, Operation: OpRulesExceptionRemove, Method: "DELETE", Path: "exceptions", LegacyPath: "/api/v1/exceptions", Query: []string{}, Service: "RulesService.RemoveException", RequiredScopes: []Scope{ScopeRead, ScopeEdit}},
	{Surfaces: []RouteSurface{SurfaceListener, SurfaceManagement}, Authentication: AuthSession, Operation: OpRulesAction, Method: "PUT", Path: "rule-action", LegacyPath: "/api/v1/rules/{rule}/action", Query: []string{"rule"}, Service: "RulesService.SetActions", RequiredScopes: []Scope{ScopeRead, ScopeEdit}},
	{Surfaces: []RouteSurface{SurfaceListener, SurfaceManagement}, Authentication: AuthSession, Operation: OpRulesActions, Method: "PUT", Path: "rule-actions", LegacyPath: "/api/v1/rule-actions", Query: []string{}, Service: "RulesService.SetActions", RequiredScopes: []Scope{ScopeRead, ScopeEdit}},
	{Surfaces: []RouteSurface{SurfaceListener, SurfaceManagement}, Authentication: AuthSession, Operation: OpRulesReload, Method: "POST", Path: "rule-reload", LegacyPath: "/api/v1/rule-reload", Query: []string{}, Service: "RulesService.Reload", RequiredScopes: []Scope{ScopeRead, ScopeEdit}},
	{Surfaces: []RouteSurface{SurfaceListener, SurfaceManagement}, Authentication: AuthSession, Operation: OpRulesPromotePreview, Method: "GET", Path: "rule-promote", LegacyPath: "/api/v1/rule-promote", Query: []string{"schema", "instance_id", "target", "rules"}, Service: "RulesService.PromotePreview", RequiredScopes: []Scope{ScopeRead}},
	{Surfaces: []RouteSurface{SurfaceListener, SurfaceManagement}, Authentication: AuthSession, Operation: OpRulesPromoteCommit, Method: "POST", Path: "rule-promote", LegacyPath: "/api/v1/rule-promote", Query: []string{}, Service: "RulesService.PromoteCommit", RequiredScopes: []Scope{ScopeRead, ScopeEdit, ScopePromote}},
	{Surfaces: []RouteSurface{SurfaceListener, SurfaceManagement}, Authentication: AuthSession, Operation: OpRulesSchema, Method: "GET", Path: "rule-schema", LegacyPath: "/api/v1/rule-schema", Query: []string{"schema", "instance_id"}, Service: "RulesService.Schema", RequiredScopes: []Scope{ScopeRead}},
	{Surfaces: []RouteSurface{SurfaceListener, SurfaceManagement}, Authentication: AuthSession, Operation: OpRulesSource, Method: "GET", Path: "rule-source", LegacyPath: "/api/v1/rules/{rule}/source", Query: []string{"schema", "instance_id", "rule"}, Service: "RulesService.Source", RequiredScopes: []Scope{ScopeRead}},
	{Surfaces: []RouteSurface{SurfaceListener, SurfaceManagement}, Authentication: AuthSession, Operation: OpRulesDraft, Method: "POST", Path: "rule-drafts", LegacyPath: "/api/v1/rule-drafts", Query: []string{}, Service: "RulesService.Draft", RequiredScopes: []Scope{ScopeRead, ScopeEdit}},
	{Surfaces: []RouteSurface{SurfaceListener, SurfaceManagement}, Authentication: AuthSession, Operation: OpRulesBacktest, Method: "POST", Path: "rule-drafts/backtest", LegacyPath: "/api/v1/rule-drafts/backtest", Query: []string{}, Service: "RulesService.Backtest", RequiredScopes: []Scope{ScopeRead, ScopeEdit, ScopeReveal}},
	{Surfaces: []RouteSurface{SurfaceListener, SurfaceManagement}, Authentication: AuthSession, Operation: OpRulesSave, Method: "PUT", Path: "rule", LegacyPath: "/api/v1/rules/{rule}", Query: []string{"rule"}, Service: "RulesService.Save", RequiredScopes: []Scope{ScopeRead, ScopeEdit}},
	{Surfaces: []RouteSurface{SurfaceListener, SurfaceManagement}, Authentication: AuthSession, Operation: OpRulesDelete, Method: "DELETE", Path: "rule", LegacyPath: "/api/v1/rules/{rule}", Query: []string{"rule"}, Service: "RulesService.Delete", RequiredScopes: []Scope{ScopeRead, ScopeEdit}},
	{Surfaces: []RouteSurface{SurfaceListener, SurfaceManagement}, Authentication: AuthCredential, Operation: OpSessionLogin, Method: "POST", Path: "session", LegacyPath: "/api/v1/session", Query: []string{}, Service: "Sessions.Login", RequiredScopes: []Scope{}},
	{Surfaces: []RouteSurface{SurfaceListener, SurfaceManagement}, Authentication: AuthSession, Operation: OpSessionLogout, Method: "DELETE", Path: "session", LegacyPath: "/api/v1/session", Query: []string{}, Service: "Sessions.Logout", RequiredScopes: []Scope{ScopeRead}},
	{Surfaces: []RouteSurface{SurfaceListener, SurfaceManagement}, Authentication: AuthSession, Operation: OpCapabilitiesGet, Method: "GET", Path: "capabilities", LegacyPath: "", Query: []string{"schema", "instance_id"}, Service: "Capabilities.Capabilities", RequiredScopes: []Scope{ScopeRead}},
	{Surfaces: []RouteSurface{SurfaceListener, SurfaceManagement}, Authentication: AuthSession, Operation: OpRulesValidate, Method: "POST", Path: "rule-validate", LegacyPath: "", Query: []string{}, Service: "RulesService.Validate", RequiredScopes: []Scope{ScopeRead, ScopeEdit}},
	{Surfaces: []RouteSurface{SurfaceListener, SurfaceManagement}, Authentication: AuthSession, Operation: OpRulesExamples, Method: "POST", Path: "rule-examples", LegacyPath: "", Query: []string{}, Service: "RulesService.Examples", RequiredScopes: []Scope{ScopeRead, ScopeEdit, ScopeReveal}},
	{Surfaces: []RouteSurface{SurfaceListener, SurfaceManagement}, Authentication: AuthSession, Operation: OpRulesAudit, Method: "GET", Path: "audit", LegacyPath: "", Query: []string{"schema", "instance_id", "limit", "cursor", "subject", "operation"}, Service: "RulesService.Audit", RequiredScopes: []Scope{ScopeRead}},
	{Surfaces: []RouteSurface{SurfaceManagement}, Authentication: AuthManagement, Operation: OpTicketIssue, Method: "POST", Path: "ticket", LegacyPath: "", Query: []string{}, Service: "TicketBroker.Issue", RequiredScopes: []Scope{}},
	{Surfaces: []RouteSurface{SurfaceListener}, Authentication: AuthTicket, Operation: OpTicketExchange, Method: "POST", Path: "ticket/exchange", LegacyPath: "", Query: []string{}, Service: "TicketBroker.Exchange", RequiredScopes: []Scope{}},
	{Surfaces: []RouteSurface{SurfaceListener, SurfaceManagement}, Authentication: AuthSessionOrManagement, Operation: OpTicketRevoke, Method: "POST", Path: "ticket/revoke", LegacyPath: "", Query: []string{}, Service: "TicketBroker.Revoke", RequiredScopes: []Scope{ScopeRead}},
}

type UpdateMode string

const (
	UpdatePoll UpdateMode = "poll"
)

// UITransportConfig is public bootstrap data, never a credential container.
// BasePath and AssetBasePath are same-origin mount paths ending in "/".
type UITransportConfig struct {
	Meta
	BasePath       string      `json:"base_path"`
	AssetBasePath  string      `json:"asset_base_path"`
	Model          AccessModel `json:"model"`
	Updates        UpdateMode  `json:"updates"`
	PollIntervalMS int64       `json:"poll_interval_ms"`
	RememberLogin  bool        `json:"remember_login,omitempty"`
}

// Validate checks the mount paths: same-origin absolute paths ending in "/",
// without scheme, host, query, fragment, dot segments or escapes.
func (c UITransportConfig) Validate() error {
	for _, p := range []string{c.BasePath, c.AssetBasePath} {
		if !validMountPath(p) {
			return fmt.Errorf("console: invalid mount path %q: want an absolute path ending in /", p)
		}
	}
	return nil
}

func validMountPath(p string) bool {
	if !strings.HasPrefix(p, "/") || !strings.HasSuffix(p, "/") || strings.HasPrefix(p, "//") || strings.ContainsAny(p, "?#%\\") {
		return false
	}
	for _, seg := range strings.Split(strings.Trim(p, "/"), "/") {
		if seg == "." || seg == ".." || (seg == "" && p != "/") {
			return false
		}
	}
	return true
}

// UITransport describes the common client seam, including a future JS adapter.
// Bodies are the JSON encoding of the typed DTO for the selected operation.
// Credentials come from the identity adapter, never from arbitrary headers here.
type UITransport interface {
	Call(context.Context, OperationRequest) (OperationResponse, error)
}
type OperationRequest struct {
	Meta
	Operation Operation           `json:"operation"`
	Query     map[string][]string `json:"query,omitempty"`
	Body      json.RawMessage     `json:"body,omitempty"`
}
type OperationResponse struct {
	Meta
	Body    json.RawMessage `json:"body,omitempty"`
	Problem *Problem        `json:"problem,omitempty"`
}
type UnimplementedTransport struct{}

func (UnimplementedTransport) Call(context.Context, OperationRequest) (OperationResponse, error) {
	return OperationResponse{}, ErrNotImplemented
}

var _ UITransport = UnimplementedTransport{}
