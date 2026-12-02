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
	OpHealthStatus        Operation = "health.status"
	OpAlertsList          Operation = "alerts.list"
	OpJournalStats        Operation = "journal.stats"
	OpJournalFacets       Operation = "journal.facets"
	OpJournalFlows        Operation = "journal.flows"
	OpJournalFlow         Operation = "journal.flow"
	OpJournalBody         Operation = "journal.body"
	OpJournalConversation Operation = "journal.conversation"
	OpJournalHits         Operation = "journal.hits"
	OpJournalRuleVersion  Operation = "journal.rule_version"
	OpJournalSnippet      Operation = "journal.snippet"
	OpAnalyticsRule       Operation = "analytics.rule"
	OpAnalyticsReport     Operation = "analytics.report"
	OpAnalyticsCosts      Operation = "analytics.costs"
	OpVerdictsSet         Operation = "verdicts.set"
	OpVerdictsList        Operation = "verdicts.list"
	OpSessionLogin        Operation = "session.login"
	OpSessionLogout       Operation = "session.logout"
	OpCapabilitiesGet     Operation = "capabilities.get"
	OpTicketIssue         Operation = "ticket.issue"
	OpTicketExchange      Operation = "ticket.exchange"
	OpTicketRevoke        Operation = "ticket.revoke"

	// Policy control plane (Portal API v2).
	OpPolicyGet             Operation = "policy.get"
	OpPolicyModeSet         Operation = "policy.mode_set"
	OpPolicySecuritySet     Operation = "policy.security_set"
	OpPolicyProfileActivate Operation = "policy.profile_activate"
	OpPolicyProfileSave     Operation = "policy.profile_save"
	OpPolicyProfileDelete   Operation = "policy.profile_delete"
	OpPolicyRoutesSet       Operation = "policy.routes_set"
	OpPolicyRevisions       Operation = "policy.revisions"
	OpPolicyRevisionDiff    Operation = "policy.revision_diff"
	OpPolicyRollback        Operation = "policy.rollback"
	OpPolicyExport          Operation = "policy.export"
	OpPolicyImport          Operation = "policy.import"

	OpRuleSetsList     Operation = "rulesets.list"
	OpRuleSetsUpsert   Operation = "rulesets.upsert"
	OpRuleSetsDelete   Operation = "rulesets.delete"
	OpRuleSetsCheck    Operation = "rulesets.check"
	OpRuleSetsPreview  Operation = "rulesets.preview"
	OpRuleSetsApply    Operation = "rulesets.apply"
	OpRuleSetsRollback Operation = "rulesets.rollback"
	OpRuleSetsManifest Operation = "rulesets.manifest"

	OpRulesCatalog     Operation = "rules.catalog"
	OpRulesGroupAction Operation = "rules.group_action"
	OpRulesAction      Operation = "rules.action"
	OpRulesGroupMask   Operation = "rules.group_mask"
	OpRulesMask        Operation = "rules.mask"
	OpRulesDetail      Operation = "rules.detail"
	OpRulesPlayground  Operation = "rules.playground"
	OpRulesHealth      Operation = "rules.health"

	OpBuilderMeta     Operation = "builder.meta"
	OpBuilderList     Operation = "builder.list"
	OpBuilderGet      Operation = "builder.get"
	OpBuilderPreview  Operation = "builder.preview"
	OpBuilderBacktest Operation = "builder.backtest"
	OpBuilderSave     Operation = "builder.save"
	OpBuilderDelete   Operation = "builder.delete"

	OpExceptionsList   Operation = "exceptions.list"
	OpExceptionsSave   Operation = "exceptions.save"
	OpExceptionsDelete Operation = "exceptions.delete"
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
	Query          []string
	Service        string
	RequiredScopes []Scope
}

// Routes is a declarative manifest. Adapters must copy it before filtering;
// applications must not mutate this shared description.
var Routes = routeTable()

func routeTable() []Route {
	both := []RouteSurface{SurfaceListener, SurfaceManagement}
	meta := []string{"schema", "instance_id"}
	q := func(extra ...string) []string { return append(append([]string{}, meta...), extra...) }
	read := []Scope{ScopeRead}
	edit := []Scope{ScopeRead, ScopeEdit}
	reveal := []Scope{ScopeRead, ScopeReveal}
	get := func(op Operation, path, service string, query []string, scopes []Scope) Route {
		return Route{Surfaces: both, Authentication: AuthSession, Operation: op, Method: "GET", Path: path, Query: query, Service: service, RequiredScopes: scopes}
	}
	mut := func(method string, op Operation, path, service string, query []string, scopes []Scope) Route {
		if query == nil {
			query = []string{}
		}
		return Route{Surfaces: both, Authentication: AuthSession, Operation: op, Method: method, Path: path, Query: query, Service: service, RequiredScopes: scopes}
	}
	return []Route{
		get(OpHealthStatus, "status", "Health.Status", q(), read),
		get(OpAlertsList, "alerts", "Alerts.Alerts", q(), read),
		get(OpJournalStats, "stats", "JournalReader.RequestSizeStats", q(), read),
		get(OpJournalFacets, "facets", "JournalReader.Facets", q(), read),
		get(OpJournalFlows, "flows", "JournalReader.Flows", q("limit", "cursor", "status", "endpoint", "findings"), read),
		get(OpJournalFlow, "flow", "JournalReader.Flow", q("flow", "reveal"), read),
		get(OpJournalBody, "flow-body", "JournalReader.Body", q("flow", "reveal", "kind", "stage"), read),
		get(OpJournalConversation, "flow-conversation", "JournalReader.Conversation", q("flow", "reveal", "kind", "stage", "limit", "cursor", "before"), read),
		get(OpJournalHits, "rule-hits", "JournalReader.Hits", q("rule", "limit", "cursor", "reveal"), read),
		get(OpJournalRuleVersion, "rule-version", "JournalReader.RuleVersion", q("rule", "revision"), reveal),
		get(OpJournalSnippet, "hit-snippet", "JournalReader.HitSnippet", q("flow", "reveal", "hit"), reveal),
		get(OpAnalyticsRule, "rule-analytics", "Analytics.RuleAnalytics", q("rule", "top", "reveal"), read),
		get(OpAnalyticsReport, "rule-report", "Analytics.Report", q(), read),
		get(OpAnalyticsCosts, "rule-costs", "Analytics.Costs", q(), read),
		get(OpVerdictsList, "rule-verdicts", "Verdicts.MarkedValues", q("rule", "limit", "cursor"), read),
		mut("PUT", OpVerdictsSet, "rule-verdicts", "Verdicts.SetVerdict", []string{"rule"}, edit),
		{Surfaces: both, Authentication: AuthCredential, Operation: OpSessionLogin, Method: "POST", Path: "session", Query: []string{}, Service: "Sessions.Login", RequiredScopes: []Scope{}},
		mut("DELETE", OpSessionLogout, "session", "Sessions.Logout", nil, read),
		get(OpCapabilitiesGet, "capabilities", "Capabilities.Capabilities", q(), read),
		{Surfaces: []RouteSurface{SurfaceManagement}, Authentication: AuthManagement, Operation: OpTicketIssue, Method: "POST", Path: "ticket", Query: []string{}, Service: "TicketBroker.Issue", RequiredScopes: []Scope{}},
		{Surfaces: []RouteSurface{SurfaceListener}, Authentication: AuthTicket, Operation: OpTicketExchange, Method: "POST", Path: "ticket/exchange", Query: []string{}, Service: "TicketBroker.Exchange", RequiredScopes: []Scope{}},
		{Surfaces: both, Authentication: AuthSessionOrManagement, Operation: OpTicketRevoke, Method: "POST", Path: "ticket/revoke", Query: []string{}, Service: "TicketBroker.Revoke", RequiredScopes: read},

		get(OpPolicyGet, "policy", "PolicyService.Policy", q(), read),
		mut("PUT", OpPolicyModeSet, "policy/mode", "PolicyService.SetMode", nil, edit),
		mut("PUT", OpPolicySecuritySet, "policy/security", "PolicyService.SetSecurity", nil, edit),
		mut("PUT", OpPolicyProfileActivate, "policy/profile", "PolicyService.ActivateProfile", nil, edit),
		mut("POST", OpPolicyProfileSave, "policy/profiles", "PolicyService.SaveProfile", nil, edit),
		mut("DELETE", OpPolicyProfileDelete, "policy/profiles", "PolicyService.DeleteProfile", []string{"id"}, edit),
		mut("PUT", OpPolicyRoutesSet, "policy/routes", "PolicyService.SetRoutes", nil, edit),
		get(OpPolicyRevisions, "policy/revisions", "PolicyService.Revisions", q("limit", "offset"), read),
		get(OpPolicyRevisionDiff, "policy/revisions/diff", "PolicyService.RevisionDiff", q("from", "to"), read),
		mut("POST", OpPolicyRollback, "policy/rollback", "PolicyService.Rollback", nil, edit),
		get(OpPolicyExport, "policy/export", "PolicyService.Export", q(), read),
		mut("POST", OpPolicyImport, "policy/import", "PolicyService.Import", nil, edit),

		get(OpRuleSetsList, "rulesets", "PolicyService.RuleSets", q(), read),
		mut("POST", OpRuleSetsUpsert, "rulesets", "PolicyService.UpsertRuleSet", nil, edit),
		mut("DELETE", OpRuleSetsDelete, "rulesets", "PolicyService.DeleteRuleSet", []string{"id"}, edit),
		mut("POST", OpRuleSetsCheck, "rulesets/check", "PolicyService.CheckRuleSets", nil, edit),
		mut("POST", OpRuleSetsPreview, "rulesets/preview", "PolicyService.PreviewRuleSet", nil, read),
		mut("POST", OpRuleSetsApply, "rulesets/apply", "PolicyService.ApplyRuleSet", nil, edit),
		mut("POST", OpRuleSetsRollback, "rulesets/rollback", "PolicyService.RollbackRuleSet", nil, edit),
		mut("POST", OpRuleSetsManifest, "rulesets/manifest", "PolicyService.RuleSetManifest", nil, read),

		get(OpRulesCatalog, "rules", "PolicyService.Catalog", q(), read),
		mut("PUT", OpRulesGroupAction, "rules/group-action", "PolicyService.SetGroupAction", nil, edit),
		mut("PUT", OpRulesAction, "rules/action", "PolicyService.SetRuleAction", nil, edit),
		mut("PUT", OpRulesGroupMask, "rules/group-mask", "PolicyService.SetGroupMask", nil, edit),
		mut("PUT", OpRulesMask, "rules/mask", "PolicyService.SetRuleMask", nil, edit),
		get(OpRulesDetail, "rule-detail", "PolicyService.RuleDetail", q("rule"), read),
		mut("POST", OpRulesPlayground, "playground", "PolicyService.Playground", nil, read),
		get(OpRulesHealth, "rules/health", "PolicyService.RulesHealth", q("include_disabled", "run_cost"), read),

		get(OpBuilderMeta, "builder/meta", "PolicyService.BuilderMeta", q(), read),
		get(OpBuilderList, "custom-rules", "PolicyService.CustomRules", q(), read),
		get(OpBuilderGet, "custom-rule", "PolicyService.CustomRule", q("id"), read),
		mut("POST", OpBuilderPreview, "builder/preview", "PolicyService.PreviewCustomRule", nil, edit),
		mut("POST", OpBuilderBacktest, "builder/backtest", "PolicyService.BacktestCustomRule", nil, []Scope{ScopeRead, ScopeEdit, ScopeReveal}),
		mut("PUT", OpBuilderSave, "custom-rule", "PolicyService.SaveCustomRule", nil, edit),
		mut("DELETE", OpBuilderDelete, "custom-rule", "PolicyService.DeleteCustomRule", []string{"id"}, edit),

		get(OpExceptionsList, "exceptions", "PolicyService.Exceptions", q(), read),
		mut("POST", OpExceptionsSave, "exceptions", "PolicyService.SaveException", nil, edit),
		mut("DELETE", OpExceptionsDelete, "exceptions", "PolicyService.DeleteException", []string{"id"}, edit),
	}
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
