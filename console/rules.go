package console

import (
	"context"
	"encoding/json"
	"time"
)

type RulesService interface {
	Catalog(context.Context, Request) (Catalog, error)
	Schema(context.Context, Request) (RegistrySchema, error)
	Source(context.Context, RuleRequest) (RuleSource, error)
	Draft(context.Context, DraftRequest) (DraftResult, error)
	Validate(context.Context, DraftRequest) (Validation, error)
	Examples(context.Context, ExamplesRequest) (ExamplesResult, error)
	Backtest(context.Context, BacktestRequest) (BacktestResult, error)
	SetActions(context.Context, ActionsRequest) (ChangeResult, error)
	Save(context.Context, SaveRuleRequest) (ChangeResult, error)
	Delete(context.Context, DeleteRuleRequest) (ChangeResult, error)
	Reload(context.Context, Mutation) (ChangeResult, error)
	Exceptions(context.Context, ListRequest) (Page[Exception], error)
	AddException(context.Context, ExceptionRequest) (ChangeResult, error)
	RemoveException(context.Context, ExceptionRequest) (ChangeResult, error)
	PackPreview(context.Context, PackPreviewRequest) (PackPreview, error)
	PackApply(context.Context, PackChangeRequest) (ChangeResult, error)
	PackRollback(context.Context, PackChangeRequest) (ChangeResult, error)
	PromotePreview(context.Context, PromotePreviewRequest) (PromotionPreview, error)
	PromoteCommit(context.Context, PromoteRequest) (ChangeResult, error)
	History(context.Context, HistoryRequest) (HistoryPage, error)
	Audit(context.Context, AuditRequest) (Page[Audit], error)
}

type RuleRequest struct {
	Meta
	Rule string `json:"rule"`
}
type RulePageRequest struct {
	RuleRequest
	PageQuery
}
type RuleScope struct {
	Endpoints    []string `json:"endpoints"`
	Paths        []string `json:"paths"`
	ExcludePaths []string `json:"exclude_paths"`
}
type Rule struct {
	ID         string     `json:"id"`
	Revision   string     `json:"revision"`
	Version    string     `json:"version"`
	Title      string     `json:"title"`
	Category   string     `json:"category"`
	Scope      RuleScope  `json:"scope"`
	Tags       []string   `json:"tags"`
	Types      []string   `json:"types"`
	Source     string     `json:"source"`
	Pack       string     `json:"pack"`
	Set        string     `json:"set"`
	File       string     `json:"file"`
	Action     RuleAction `json:"action"`
	Configured RuleAction `json:"configured"`
	Active     bool       `json:"active"`
	Expires    *time.Time `json:"expires,omitempty"`
	Count      int64      `json:"count"`
	LastFlow   string     `json:"last_flow,omitempty"`
	LastHit    string     `json:"last_hit,omitempty"`
	LastSeen   *time.Time `json:"last_seen,omitempty"`
}
type Catalog struct {
	Meta
	Revision string `json:"revision"`
	Rules    []Rule `json:"rules"`
}
type RegistryEntry struct {
	Name        string   `json:"name"`
	Group       string   `json:"group,omitempty"`
	Category    string   `json:"category,omitempty"`
	Description string   `json:"description"`
	Pattern     string   `json:"pattern,omitempty"`
	Examples    []string `json:"examples"`
}
type RegistrySchema struct {
	Meta
	Templates     []RegistryEntry     `json:"templates"`
	Layouts       []RegistryEntry     `json:"layouts"`
	Revision      string              `json:"revision"`
	Checks        []RegistryEntry     `json:"checks"`
	Boundaries    []RegistryEntry     `json:"boundaries"`
	Macros        []RegistryEntry     `json:"macros"`
	Structures    []RegistryEntry     `json:"structures"`
	Categories    []RegistryEntry     `json:"categories"`
	Actions       []RegistryEntry     `json:"actions"`
	EntityTypes   []RegistryEntry     `json:"entity_types"`
	Specificities []RegistryEntry     `json:"specificities"`
	Flags         []RegistryEntry     `json:"flags"`
	Keywords      []RegistryEntry     `json:"keyword_boundaries"`
	Endpoints     []string            `json:"endpoints"`
	Formats       map[string][]string `json:"formats"`
	RulesFile     string              `json:"rules_file"`
}
type RuleSource struct {
	Meta
	Rule     string          `json:"rule"`
	Revision string          `json:"revision"`
	Version  string          `json:"version"`
	YAML     string          `json:"yaml"`
	Model    json.RawMessage `json:"model"`
	Editable bool            `json:"editable"`
	Console  bool            `json:"console"`
	BaseYAML string          `json:"base_yaml,omitempty"`
	Patch    string          `json:"patch,omitempty"`
	Source   string          `json:"source"`
	Pack     string          `json:"pack,omitempty"`
	Set      string          `json:"set,omitempty"`
	File     string          `json:"file,omitempty"`
}

// EvaluationLimits are server-clamped ceilings, separate from production work.
type EvaluationLimits struct {
	TimeoutMS   int64 `json:"timeout_ms"`
	MaxBytes    int64 `json:"max_bytes"`
	MaxFindings int   `json:"max_findings"`
	MaxFlows    int   `json:"max_flows"`
}

// EvaluationDocument is a full decoded request, walked by engine, never by console.
type EvaluationDocument struct {
	Format    string `json:"format"`
	Operation string `json:"operation"`
	Body      string `json:"body"`
}

// DraftRequest.Sample is a field fragment, not a synthetic protocol document. Until engine
// supports field samples the service must return unavailable for that input.
type DraftRequest struct {
	Meta
	Endpoint string              `json:"endpoint,omitempty"`
	Path     string              `json:"path,omitempty"`
	Key      string              `json:"key,omitempty"`
	Document *EvaluationDocument `json:"document,omitempty"`
	Revision string              `json:"revision"`
	Source   string              `json:"source"`
	Replaces string              `json:"replaces,omitempty"`
	Sample   string              `json:"sample,omitempty"`
	Limits   EvaluationLimits    `json:"limits"`
}
type Validation struct {
	Meta
	ExpandedPattern string    `json:"expanded_pattern"`
	Valid           bool      `json:"valid"`
	Problems        []Problem `json:"problems"`
	Captures        []string  `json:"captures"`
}
type SampleFinding struct {
	Rule      string `json:"rule"`
	Type      string `json:"type"`
	Span      Span   `json:"span"`
	CoveredBy string `json:"covered_by,omitempty"`
	Observed  bool   `json:"observed"`
}
type Evaluation struct {
	Complete bool            `json:"complete"`
	Reason   string          `json:"reason,omitempty"`
	Findings []SampleFinding `json:"findings"`
	Coverage Coverage        `json:"coverage"`
}
type DraftResult struct {
	Meta
	Revision   string          `json:"revision"`
	YAML       string          `json:"yaml"`
	Model      json.RawMessage `json:"model"`
	Validation Validation      `json:"validation"`
	Alone      Evaluation      `json:"alone"`
	Current    Evaluation      `json:"current"`
	Candidate  Evaluation      `json:"candidate"`
	Shadowed   []SampleFinding `json:"shadowed"`
	Lost       []SampleFinding `json:"lost"`
}

// Exactly one of Document or Text is evaluated. Endpoint/Path/Key bind text
// samples explicitly; absent context keeps the legacy selector-only semantics.
type Example struct {
	Endpoint string              `json:"endpoint,omitempty"`
	Key      string              `json:"key,omitempty"`
	Document *EvaluationDocument `json:"document,omitempty"`
	Text     string              `json:"text"`
	Expected bool                `json:"expected"`
	Flow     string              `json:"flow,omitempty"`
	Path     string              `json:"path,omitempty"`
}
type ExamplesRequest struct {
	DraftRequest
	Examples []Example `json:"examples"`
}
type ExampleResult struct {
	Index      int        `json:"index"`
	Passed     bool       `json:"passed"`
	Evaluation Evaluation `json:"evaluation"`
}
type ExamplesResult struct {
	Meta
	Results  []ExampleResult `json:"results"`
	Complete bool            `json:"complete"`
}
type BacktestRequest struct {
	IncludeObserve bool `json:"include_observe"`
	DraftRequest
	Query FlowQuery `json:"query"`
}
type RuleDelta struct {
	Rule     string `json:"rule"`
	Before   int64  `json:"before"`
	After    int64  `json:"after"`
	Observed int64  `json:"observed"`
}
type BacktestResult struct {
	Meta
	Revision    string         `json:"revision"`
	Available   bool           `json:"available"`
	Flows       int            `json:"flows"`
	Fields      int            `json:"fields"`
	Skipped     int            `json:"skipped"`
	SkipReasons map[string]int `json:"skip_reasons"`
	Partial     bool           `json:"partial"`
	Reason      string         `json:"reason,omitempty"`
	Deltas      []RuleDelta    `json:"deltas"`
	Added       []Example      `json:"added"`
	Gone        []Example      `json:"gone"`
}
type RuleAction string

const (
	ActionEnforce  RuleAction = "enforce"
	ActionObserve  RuleAction = "observe"
	ActionDisabled RuleAction = "disabled"
)

const (
	MinActionTTLSeconds int64 = 60
	MaxActionTTLSeconds int64 = 30 * 24 * 60 * 60
)

// TTLSeconds is zero (permanent) or within the inclusive min/max limits.
type ActionsRequest struct {
	Mutation
	Rules      []string   `json:"rules"`
	Action     RuleAction `json:"action"`
	TTLSeconds int64      `json:"ttl_seconds"`
}
type SaveRuleRequest struct {
	Mutation
	Rule            string `json:"rule"`
	Source          string `json:"source"`
	Create          bool   `json:"create"`
	ExpectedVersion string `json:"expected_version"`
}
type DeleteRuleRequest struct {
	Mutation
	Rule            string `json:"rule"`
	ExpectedVersion string `json:"expected_version"`
}
type Exception struct {
	ID      string `json:"id"`
	YAML    string `json:"yaml"`
	Source  string `json:"source"`
	Version string `json:"version"`
}
type ExceptionRequest struct {
	Mutation
	Exception Exception `json:"exception"`
}

// Flows bounds the journal replay of the preview (0: server default, at most 500).
type PackPreviewRequest struct {
	Meta
	Source   string `json:"source"`
	Rollback bool   `json:"rollback"`
	Flows    int    `json:"flows"`
}

// RuleChange is one effective rule difference. Fields names the changed rule
// fields; Before/After are the actions. JournalHits counts retained hits.
type RuleChange struct {
	Rule        string   `json:"rule"`
	Change      string   `json:"change"`
	Fields      []string `json:"fields"`
	Before      string   `json:"before"`
	After       string   `json:"after"`
	JournalHits int64    `json:"journal_hits"`
}

// PackRuleDelta compares masked and observed findings of a rule on replayed flows.
type PackRuleDelta struct {
	Rule           string `json:"rule"`
	Before         int64  `json:"before"`
	After          int64  `json:"after"`
	ObservedBefore int64  `json:"observed_before"`
	ObservedAfter  int64  `json:"observed_after"`
}

// PackReplay is the journal replay of a preview. Available=false means no
// retained originals or no evaluation engine, not "no differences".
type PackReplay struct {
	Available   bool            `json:"available"`
	Flows       int             `json:"flows"`
	Fields      int             `json:"fields"`
	Skipped     int             `json:"skipped"`
	SkipReasons map[string]int  `json:"skip_reasons"`
	Partial     bool            `json:"partial"`
	Reason      string          `json:"reason,omitempty"`
	Rules       []PackRuleDelta `json:"rules"`
}
type PackPreview struct {
	Meta
	Source            string       `json:"source"`
	Revision          string       `json:"revision"`
	Digest            string       `json:"digest"`
	Rollback          bool         `json:"rollback"`
	Changes           []RuleChange `json:"changes"`
	ExceptionsChanged bool         `json:"exceptions_changed"`
	Replay            PackReplay   `json:"replay"`
	Problems          []Problem    `json:"problems"`
}
type PackChangeRequest struct {
	Mutation
	Source string `json:"source"`
	Digest string `json:"digest"`
}
type PromotePreviewRequest struct {
	Meta
	Target string   `json:"target"`
	Rules  []string `json:"rules"`
}
type PromotionPreview struct {
	Meta
	Revision string `json:"revision"`
	Patch    string `json:"patch"`
	Digest   string `json:"digest"`
	Target   string `json:"target"`
}
type PromoteRequest struct {
	Mutation
	Target string   `json:"target"`
	Rules  []string `json:"rules"`
	Digest string   `json:"digest"`
}
type HistoryRequest struct {
	RuleRequest
	PageQuery
}
type HistoryEntry struct {
	Sequence      int64      `json:"sequence"`
	Audit         Audit      `json:"audit"`
	Trigger       string     `json:"trigger"`
	Rule          string     `json:"rule"`
	Target        string     `json:"target,omitempty"`
	Change        string     `json:"change"`
	Before        string     `json:"before"`
	After         string     `json:"after"`
	BeforeVersion string     `json:"before_version"`
	AfterVersion  string     `json:"after_version"`
	BeforeExpires *time.Time `json:"before_expires,omitempty"`
	AfterExpires  *time.Time `json:"after_expires,omitempty"`
}
type HistoryPage struct {
	Page[HistoryEntry]
	Since time.Time `json:"since"`
}
type AuditRequest struct {
	Meta
	PageQuery
	Subject   string    `json:"subject,omitempty"`
	Operation Operation `json:"operation,omitempty"`
}
