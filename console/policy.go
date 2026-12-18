package console

import (
	"context"
	"encoding/json"
	"time"

	"github.com/andreeyka/llm-guard/console/policystore"
	"github.com/andreeyka/llm-guard/console/ruleset"
	"github.com/andreeyka/llm-guard/engine"
)

// Portal API v2: the unified policy control plane. Every policy mutation is
// a compare-and-swap on the integer PolicyStore version (expected_version).

// PolicyMutation is the envelope of every v2 mutation. ExpectedVersion is
// the PolicyStore version the caller last read; operations that do not
// change the policy accept and ignore it.
type PolicyMutation struct {
	Meta
	ExpectedVersion int64 `json:"expected_version"`
}

// HostCapabilities describe which policy settings the host enforces. A
// setting the host cannot enforce is refused rather than silently ignored.
type HostCapabilities struct {
	HostKind                string `json:"host_kind"`
	SupportsOnUnsupported   bool   `json:"supports_on_unsupported"`
	SupportsFileOperations  bool   `json:"supports_file_operations"`
	SupportsTelemetryPolicy bool   `json:"supports_telemetry_policy"`
}

// EndpointInfo describes a host endpoint.
type EndpointInfo struct {
	ID       string `json:"id"`
	Provider string `json:"provider,omitempty"`
	Label    string `json:"label,omitempty"`
}

// PolicyView is the GET policy payload and the result of policy mutations.
type PolicyView struct {
	Meta
	Version           int64                     `json:"version"`
	UpdatedAt         time.Time                 `json:"updated_at"`
	Policy            policystore.RuntimePolicy `json:"policy"`
	HostKind          string                    `json:"host_kind"`
	HostCapabilities  HostCapabilities          `json:"host_capabilities"`
	Endpoints         []EndpointInfo            `json:"endpoints"`
	CompiledRevision  string                    `json:"compiled_revision"`
	CompiledRuleCount int                       `json:"compiled_rule_count"`
	ActiveRuleCount   int                       `json:"active_rule_count"`
	ObserveRuleCount  int                       `json:"observe_rule_count"`
	DisabledRuleCount int                       `json:"disabled_rule_count"`
	LastError         string                    `json:"last_error"`
}

// SecurityRequest replaces the security settings of the policy.
type SecurityRequest struct {
	PolicyMutation
	Security policystore.SecurityPolicy `json:"security"`
}

// IDRequest deletes one item by ID (body or query).
type IDRequest struct {
	PolicyMutation
	ID string `json:"id"`
}

// PolicyExport is the policy as an exported document. Format names the
// encoding of Data and Version the policy version exported.
type PolicyExport struct {
	Meta
	Version int64  `json:"version"`
	Format  string `json:"format"`
	Data    string `json:"data"`
}

// ImportRequest replaces the policy with an exported document in Data.
type ImportRequest struct {
	PolicyMutation
	Data string `json:"data"`
}

// RuleSetStatus is the cache state of one subscription.
type RuleSetStatus struct {
	ID               string     `json:"id"`
	Name             string     `json:"name,omitempty"`
	Version          string     `json:"version"`
	CurrentDigest    string     `json:"current_digest"`
	PreviousDigest   string     `json:"previous_digest"`
	AvailableDigest  string     `json:"available_digest"`
	AvailableVersion string     `json:"available_version"`
	ETag             string     `json:"etag"`
	LastCheckAt      *time.Time `json:"last_check_at,omitempty"`
	LastError        string     `json:"last_error"`
	RuleCount        int        `json:"rule_count"`
	GroupCount       int        `json:"group_count"`
	Loaded           bool       `json:"loaded"`
}

// RuleSetItem is one rule-set subscription with its cache state.
type RuleSetItem struct {
	Subscription ruleset.Subscription `json:"subscription"`
	Status       RuleSetStatus        `json:"status"`
}

// RuleSetList is the rule-set subscriptions at a policy version.
type RuleSetList struct {
	Meta
	Version int64         `json:"version"`
	Items   []RuleSetItem `json:"items"`
}

// RuleSetUpsertRequest adds or replaces a rule-set subscription.
type RuleSetUpsertRequest struct {
	PolicyMutation
	// An empty ID connects a new source using its declared or generated ID.
	Subscription ruleset.Subscription `json:"subscription"`
}

// RuleSetCheckRequest names a rule-set subscription. For a check an empty ID
// checks every enabled remote subscription.
type RuleSetCheckRequest struct {
	PolicyMutation
	ID string `json:"id,omitempty"`
}

// RuleSetPreview is the difference the available artifact of a rule-set would
// make and the catalog audit after applying it.
type RuleSetPreview struct {
	Meta
	Diff  ruleset.UpdateDiff `json:"diff"`
	Audit engine.AuditReport `json:"audit"`
}

// RuleSetApplyRequest applies the available artifact of a rule-set.
// ExpectedDigest must be the digest that was previewed.
type RuleSetApplyRequest struct {
	PolicyMutation
	ID             string `json:"id"`
	ExpectedDigest string `json:"expected_digest"`
}

// ManifestRequest fetches a rule-set repository manifest from URL. TokenEnv
// names the environment variable holding its bearer token.
type ManifestRequest struct {
	PolicyMutation
	URL      string `json:"url"`
	TokenEnv string `json:"token_env,omitempty"`
}

// RuleSetManifest is a fetched rule-set repository manifest.
type RuleSetManifest struct {
	Meta
	ruleset.Manifest
}

// ActionCounts counts the effective actions of a group's rules.
type ActionCounts struct {
	Total    int `json:"total"`
	Enforce  int `json:"enforce"`
	Observe  int `json:"observe"`
	Disabled int `json:"disabled"`
}

// MaskCounts counts the effective mask modes of a group's rules.
// AliasCapable counts the rules that have an alias source.
type MaskCounts struct {
	Token        int `json:"token"`
	Alias        int `json:"alias"`
	Redact       int `json:"redact"`
	AliasCapable int `json:"alias_capable"`
}

// CatalogGroup is one rule group of the catalog with its default and effective
// action. Override is the action the policy sets for the group, empty when
// none.
type CatalogGroup struct {
	ID              string       `json:"id"`
	Title           string       `json:"title"`
	Description     string       `json:"description,omitempty"`
	Category        string       `json:"category"`
	RuleSetID       string       `json:"ruleset_id,omitempty"`
	DefaultAction   string       `json:"default_action"`
	EffectiveAction string       `json:"effective_action"`
	Override        string       `json:"override,omitempty"`
	Counts          ActionCounts `json:"counts"`
	// MaskMode is the mode the policy sets for the group ("" when none);
	// MaskCounts the effective modes of its rules.
	MaskMode     string     `json:"mask_mode"`
	MaskOverride string     `json:"mask_override,omitempty"`
	MaskCounts   MaskCounts `json:"mask_counts"`
	Hits         int64      `json:"hits"`
}

// CatalogRule is one rule of the catalog with its default and effective
// action. Override is the action the policy sets for the rule, empty when
// none.
type CatalogRule struct {
	ID              string   `json:"id"`
	Group           string   `json:"group,omitempty"`
	Title           string   `json:"title,omitempty"`
	Description     string   `json:"description,omitempty"`
	Tags            []string `json:"tags"`
	Category        string   `json:"category"`
	Tier            string   `json:"tier,omitempty"`
	Priority        int      `json:"priority"`
	RuleSetID       string   `json:"ruleset_id,omitempty"`
	Custom          bool     `json:"custom"`
	DefaultAction   string   `json:"default_action"`
	EffectiveAction string   `json:"effective_action"`
	Override        string   `json:"override,omitempty"`
	// DefaultMaskMode is the mode the rule declares, MaskMode the effective
	// one; MaskModes the modes the rule supports (alias needs an alias
	// source, a structure rule never masks with a marker).
	DefaultMaskMode string   `json:"default_mask_mode"`
	MaskMode        string   `json:"mask_mode"`
	MaskModes       []string `json:"mask_modes"`
	AliasCapable    bool     `json:"alias_capable"`
	MaskOverride    string   `json:"mask_override,omitempty"`
	EntityTypes     []string `json:"entity_types"`
	HasExamples     bool     `json:"has_examples"`
	Hits            int64    `json:"hits"`
}

// DatasetInfo describes a dataset a rule searches (lexicon) or draws
// aliases from (pool, source), with the first forms of its entries.
type DatasetInfo struct {
	Name    string     `json:"name"`
	Use     string     `json:"use"` // "lexicon" | "pool" | "source"
	Arity   int        `json:"arity"`
	Entries int        `json:"entries"`
	Preview [][]string `json:"preview"`
}

// WordlistInfo describes a wordlist a rule references.
type WordlistInfo struct {
	Name    string   `json:"name"`
	Use     []string `json:"use"` // the rule fields that reference it
	Words   int      `json:"words"`
	Preview []string `json:"preview"`
}

// RuleDetail is everything the rule page shows about one rule: its catalog
// entry, how it detects (pattern or lexicon), what it references, how it
// masks and its examples.
type RuleDetail struct {
	Meta
	Version   int64           `json:"version"`
	Rule      CatalogRule     `json:"rule"`
	Group     *CatalogGroup   `json:"group,omitempty"`
	Pattern   string          `json:"pattern,omitempty"`
	Flags     []string        `json:"flags,omitempty"`
	Lexicon   string          `json:"lexicon,omitempty"`
	Boundary  string          `json:"boundary,omitempty"`
	Keywords  []string        `json:"keywords,omitempty"`
	Checks    []string        `json:"checks,omitempty"`
	Mask      json.RawMessage `json:"mask,omitempty"`
	Datasets  []DatasetInfo   `json:"datasets"`
	Wordlists []WordlistInfo  `json:"wordlists"`
	Examples  struct {
		Match []string `json:"match"`
		Skip  []string `json:"skip"`
	} `json:"examples"`
	YAML string `json:"yaml"`
}

// RulesCatalog is the rule groups and rules of the current policy.
type RulesCatalog struct {
	Meta
	Version          int64          `json:"version"`
	CompiledRevision string         `json:"compiled_revision"`
	Groups           []CatalogGroup `json:"groups"`
	Rules            []CatalogRule  `json:"rules"`
}

// GroupActionRequest sets the action of a group, a rule-set or "*". An empty
// Action removes the override.
type GroupActionRequest struct {
	PolicyMutation
	Group  string `json:"group"`
	Action string `json:"action"`
}

// RuleActionRequest sets the action of rules. An empty Action removes the
// override.
type RuleActionRequest struct {
	PolicyMutation
	Rules  []string `json:"rules"`
	Action string   `json:"action"`
}

// GroupMaskRequest sets the mask mode of a group, a rule-set or "*". An empty
// MaskMode removes the override.
type GroupMaskRequest struct {
	PolicyMutation
	Group    string `json:"group"`
	MaskMode string `json:"mask_mode"`
}

// RuleMaskRequest sets the mask mode of rules. An empty MaskMode removes the
// override; a rule refuses a mode it does not support.
type RuleMaskRequest struct {
	PolicyMutation
	Rules    []string `json:"rules"`
	MaskMode string   `json:"mask_mode"`
}

// RulesHealthRequest asks for the catalog audit, optionally including disabled
// rules and measuring run cost.
type RulesHealthRequest struct {
	Meta
	IncludeDisabled bool `json:"include_disabled"`
	RunCost         bool `json:"run_cost"`
}

// RulesHealth is the catalog audit of the current default policy.
type RulesHealth struct {
	Meta
	engine.AuditReport
}

// RegistryItem is one entry of a visual builder registry.
type RegistryItem struct {
	Name        string `json:"name"`
	Description string `json:"description,omitempty"`
	Group       string `json:"group,omitempty"`
}

// BuilderMeta is the registries the visual rule builder offers.
type BuilderMeta struct {
	Meta
	RecipeKinds []string       `json:"recipe_kinds"`
	Categories  []RegistryItem `json:"categories"`
	Tiers       []RegistryItem `json:"tiers"`
	Actions     []RegistryItem `json:"actions"`
	Boundaries  []RegistryItem `json:"boundaries"`
	EntityTypes []RegistryItem `json:"entity_types"`
	Checks      []RegistryItem `json:"checks"`
	Flags       []RegistryItem `json:"flags"`
	Charsets    []string       `json:"charsets"`
	Wordlists   []string       `json:"wordlists"`
	Groups      []RegistryItem `json:"groups"`
	Endpoints   []EndpointInfo `json:"endpoints"`
}

// CustomRuleList is the builder rules of the policy at a version.
type CustomRuleList struct {
	Meta
	Version int64                    `json:"version"`
	Items   []policystore.CustomRule `json:"items"`
}

// CustomRuleRequest names one builder rule.
type CustomRuleRequest struct {
	Meta
	ID string `json:"id"`
}

// CustomRuleView is one builder rule at a policy version.
type CustomRuleView struct {
	Meta
	Version int64                  `json:"version"`
	Rule    policystore.CustomRule `json:"rule"`
}

// CustomRuleSaveRequest creates or replaces a builder rule.
type CustomRuleSaveRequest struct {
	PolicyMutation
	Rule policystore.CustomRule `json:"rule"`
}

// BuilderPreviewRequest compiles a builder rule and runs it on Sample,
// optionally as found at an endpoint, path and key.
type BuilderPreviewRequest struct {
	PolicyMutation
	Rule       policystore.CustomRule `json:"rule"`
	Sample     string                 `json:"sample"`
	EndpointID string                 `json:"endpoint_id,omitempty"`
	Path       string                 `json:"path,omitempty"`
	Key        string                 `json:"key,omitempty"`
}

// FieldError is a validation error of one field.
type FieldError struct {
	Field   string `json:"field"`
	Message string `json:"message"`
}

// ExampleCheck is the result of one rule example. Passed reports whether
// Matched equals WantMatch; GotRules lists the rules that matched.
type ExampleCheck struct {
	Text      string   `json:"text"`
	WantMatch bool     `json:"want_match"`
	Matched   bool     `json:"matched"`
	Passed    bool     `json:"passed"`
	GotRules  []string `json:"got_rules"`
}

// PlaygroundFinding is one finding of a sample. Mask is its replacement
// under the rule's effective mask mode (empty for observed findings).
type PlaygroundFinding struct {
	RuleID     string `json:"rule_id,omitempty"`
	Start      int    `json:"start"`
	End        int    `json:"end"`
	Text       string `json:"text"`
	EntityType string `json:"entity_type"`
	Mask       string `json:"mask,omitempty"`
	MaskMode   string `json:"mask_mode,omitempty"`
	Observed   bool   `json:"observed"`
	CoveredBy  string `json:"covered_by,omitempty"`
}

// Conflict kinds of the playground.
const (
	ConflictShadowed     = "shadowed"
	ConflictMerged       = "merged"
	ConflictTypeMismatch = "type_mismatch"
)

// PlaygroundConflict reports where ByRule overrides RuleID on a sample. Kind
// is one of the Conflict constants.
type PlaygroundConflict struct {
	Kind   string `json:"kind"`
	RuleID string `json:"rule_id"`
	ByRule string `json:"by_rule"`
	Start  int    `json:"start"`
	End    int    `json:"end"`
	Detail string `json:"detail"`
}

// Playground is a builder rule run on a sample: its findings, the catalog's
// findings and their conflicts.
type Playground struct {
	RuleFindings    []PlaygroundFinding  `json:"rule_findings"`
	CatalogFindings []PlaygroundFinding  `json:"catalog_findings"`
	Conflicts       []PlaygroundConflict `json:"conflicts"`
}

// BuilderPreview is the result of builder.preview: validation errors, the
// generated pattern and capture names, example results and the sample run.
type BuilderPreview struct {
	Meta
	Valid            bool           `json:"valid"`
	Errors           []FieldError   `json:"errors"`
	GeneratedPattern string         `json:"generated_pattern"`
	CaptureNames     []string       `json:"capture_names"`
	ExampleResults   []ExampleCheck `json:"example_results"`
	Playground       Playground     `json:"playground"`
}

// PlaygroundRequest evaluates a sample against the current catalog. Rules
// names up to four rules to inspect: each is also run alone, and the
// playground reports where the catalog shadows or merges it.
// MaskMode optionally simulates token, alias or redact on rules that
// support it. An empty value uses the current policy.
type PlaygroundRequest struct {
	Meta
	Sample     string   `json:"sample"`
	MaskMode   string   `json:"mask_mode,omitempty"`
	EndpointID string   `json:"endpoint_id,omitempty"`
	Path       string   `json:"path,omitempty"`
	Key        string   `json:"key,omitempty"`
	Rules      []string `json:"rules,omitempty"`
}

// PlaygroundRule is one inspected rule: what it finds alone and where the
// catalog overrides it.
type PlaygroundRule struct {
	RuleID    string               `json:"rule_id"`
	Known     bool                 `json:"known"`
	Findings  []PlaygroundFinding  `json:"findings"`
	Conflicts []PlaygroundConflict `json:"conflicts"`
}

// CatalogPlayground is a sample run through the current catalog: every
// finding with its replacement in the preview, the masked text the
// provider would receive and the text restored from it.
type CatalogPlayground struct {
	Meta
	Version   int64               `json:"version"`
	Findings  []PlaygroundFinding `json:"findings"`
	Masked    string              `json:"masked"`
	Restored  string              `json:"restored"`
	RoundTrip bool                `json:"round_trip"`
	Rules     []PlaygroundRule    `json:"rules"`
}

// BuilderBacktestRequest replays recent journal flows with a builder rule
// added. Limit bounds the flows scanned.
type BuilderBacktestRequest struct {
	PolicyMutation
	Rule  policystore.CustomRule `json:"rule"`
	Limit int                    `json:"limit"`
}

// BacktestDelta is how a rule's hit count changes when the builder rule is
// added.
type BacktestDelta struct {
	RuleID      string `json:"rule_id"`
	BeforeCount int64  `json:"before_count"`
	AfterCount  int64  `json:"after_count"`
}

// BacktestExample is one added or removed hit with its surrounding text.
type BacktestExample struct {
	FlowID string `json:"flow_id"`
	Path   string `json:"path"`
	RuleID string `json:"rule_id"`
	Before string `json:"before"`
	Text   string `json:"text"`
	After  string `json:"after"`
	Kind   string `json:"kind"` // "added" | "removed"
}

// BuilderBacktest is the result of builder.backtest. Partial is set, with a
// Reason, when not every flow could be replayed.
type BuilderBacktest struct {
	Meta
	ScannedFlows int               `json:"scanned_flows"`
	AddedHits    int               `json:"added_hits"`
	RemovedHits  int               `json:"removed_hits"`
	Deltas       []BacktestDelta   `json:"deltas"`
	Examples     []BacktestExample `json:"examples"`
	Partial      bool              `json:"partial,omitempty"`
	Reason       string            `json:"reason,omitempty"`
}

// Exception sources.
const (
	ExceptionSourcePolicy  = "policy"
	ExceptionSourceRuleSet = "ruleset"
)

// ExceptionItem is one exception and where it comes from. Only policy
// exceptions are editable; rule-set exceptions name their rule-set.
type ExceptionItem struct {
	Exception policystore.PolicyException `json:"exception"`
	Source    string                      `json:"source"`
	RuleSetID string                      `json:"ruleset_id,omitempty"`
	Editable  bool                        `json:"editable"`
}

// ExceptionList is the policy and rule-set exceptions at a policy version.
type ExceptionList struct {
	Meta
	Version int64           `json:"version"`
	Items   []ExceptionItem `json:"items"`
}

// ExceptionSaveRequest creates or replaces a policy exception. An empty ID
// creates one.
type ExceptionSaveRequest struct {
	PolicyMutation
	Exception policystore.PolicyException `json:"exception"`
}

// PolicyService is the v2 control plane. Every method authorizes the
// principal of ctx against the scopes of its operation.
type PolicyService interface {
	Policy(context.Context, Request) (PolicyView, error)
	SetSecurity(context.Context, SecurityRequest) (PolicyView, error)
	Export(context.Context, Request) (PolicyExport, error)
	Import(context.Context, ImportRequest) (PolicyView, error)

	RuleSets(context.Context, Request) (RuleSetList, error)
	UpsertRuleSet(context.Context, RuleSetUpsertRequest) (RuleSetList, error)
	DeleteRuleSet(context.Context, IDRequest) (RuleSetList, error)
	CheckRuleSets(context.Context, RuleSetCheckRequest) (RuleSetList, error)
	PreviewRuleSet(context.Context, RuleSetCheckRequest) (RuleSetPreview, error)
	ApplyRuleSet(context.Context, RuleSetApplyRequest) (RuleSetList, error)
	RollbackRuleSet(context.Context, RuleSetCheckRequest) (RuleSetList, error)
	RuleSetManifest(context.Context, ManifestRequest) (RuleSetManifest, error)

	Catalog(context.Context, Request) (RulesCatalog, error)
	SetGroupAction(context.Context, GroupActionRequest) (PolicyView, error)
	SetRuleAction(context.Context, RuleActionRequest) (PolicyView, error)
	SetGroupMask(context.Context, GroupMaskRequest) (PolicyView, error)
	SetRuleMask(context.Context, RuleMaskRequest) (PolicyView, error)
	RuleDetail(context.Context, RuleRequest) (RuleDetail, error)
	Playground(context.Context, PlaygroundRequest) (CatalogPlayground, error)
	RulesHealth(context.Context, RulesHealthRequest) (RulesHealth, error)

	BuilderMeta(context.Context, Request) (BuilderMeta, error)
	CustomRules(context.Context, Request) (CustomRuleList, error)
	CustomRule(context.Context, CustomRuleRequest) (CustomRuleView, error)
	PreviewCustomRule(context.Context, BuilderPreviewRequest) (BuilderPreview, error)
	BacktestCustomRule(context.Context, BuilderBacktestRequest) (BuilderBacktest, error)
	SaveCustomRule(context.Context, CustomRuleSaveRequest) (PolicyView, error)
	DeleteCustomRule(context.Context, IDRequest) (PolicyView, error)

	Exceptions(context.Context, Request) (ExceptionList, error)
	SaveException(context.Context, ExceptionSaveRequest) (PolicyView, error)
	DeleteException(context.Context, IDRequest) (PolicyView, error)
}
