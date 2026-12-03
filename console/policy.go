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
// a compare-and-swap on the integer PolicyStore revision (expected_revision)
// and is recorded as an immutable revision with the authenticated actor and
// the caller's note.

// PolicyMutation is the envelope of every v2 mutation. ExpectedRevision is
// the PolicyStore revision the caller last read; operations that do not
// change the policy accept and ignore it.
type PolicyMutation struct {
	Meta
	ExpectedRevision int64      `json:"expected_revision"`
	Note             ChangeNote `json:"note"`
}

// HostCapabilities describe which policy settings the host enforces. A
// setting the host cannot enforce is refused rather than silently ignored.
type HostCapabilities struct {
	HostKind                string `json:"host_kind"`
	SupportsOnUnsupported   bool   `json:"supports_on_unsupported"`
	SupportsFileOperations  bool   `json:"supports_file_operations"`
	SupportsTelemetryPolicy bool   `json:"supports_telemetry_policy"`
	SupportsHostRoutes      bool   `json:"supports_host_routes"`
	SupportsProviderRoutes  bool   `json:"supports_provider_routes"`
	SupportsModelRoutes     bool   `json:"supports_model_routes"`
	SupportsCallerRoutes    bool   `json:"supports_caller_routes"`
}

// EndpointInfo is one endpoint routes may select.
type EndpointInfo struct {
	ID       string `json:"id"`
	Provider string `json:"provider,omitempty"`
	Label    string `json:"label,omitempty"`
}

// PolicyView is the GET policy payload and the result of policy mutations.
type PolicyView struct {
	Meta
	Revision          int64                     `json:"revision"`
	CreatedAt         time.Time                 `json:"created_at"`
	Actor             string                    `json:"actor"`
	Reason            string                    `json:"reason,omitempty"`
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

type ModeRequest struct {
	PolicyMutation
	Mode       string `json:"mode"`
	TTLSeconds int64  `json:"ttl_seconds,omitempty"`
}

type SecurityRequest struct {
	PolicyMutation
	Security policystore.SecurityPolicy `json:"security"`
}

type ProfileActivateRequest struct {
	PolicyMutation
	ProfileID string `json:"profile_id"`
}

type ProfileSaveRequest struct {
	PolicyMutation
	Profile policystore.Profile `json:"profile"`
}

// IDRequest deletes one item by ID (body or query).
type IDRequest struct {
	PolicyMutation
	ID string `json:"id"`
}

type RoutesRequest struct {
	PolicyMutation
	Routes []policystore.RoutePolicy `json:"routes"`
}

type RevisionsRequest struct {
	Meta
	Limit  int `json:"limit"`
	Offset int `json:"offset"`
}

type RevisionsPage struct {
	Meta
	Items           []policystore.RevisionSummary `json:"items"`
	Total           int                           `json:"total"`
	CurrentRevision int64                         `json:"current_revision"`
}

type RevisionDiffRequest struct {
	Meta
	From int64 `json:"from"`
	To   int64 `json:"to"`
}

type RevisionDiff struct {
	Meta
	policystore.PolicyDiff
}

type RollbackRequest struct {
	PolicyMutation
	TargetRevision int64 `json:"target_revision"`
}

type PolicyExport struct {
	Meta
	Revision int64  `json:"revision"`
	Format   string `json:"format"`
	Data     string `json:"data"`
}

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

type RuleSetItem struct {
	Subscription ruleset.Subscription `json:"subscription"`
	Status       RuleSetStatus        `json:"status"`
}

type RuleSetList struct {
	Meta
	Revision int64         `json:"revision"`
	Items    []RuleSetItem `json:"items"`
}

type RuleSetUpsertRequest struct {
	PolicyMutation
	// An empty ID connects a new source using its declared or generated ID.
	Subscription ruleset.Subscription `json:"subscription"`
}

type RuleSetCheckRequest struct {
	PolicyMutation
	ID string `json:"id,omitempty"`
}

type RuleSetPreview struct {
	Meta
	Diff  ruleset.UpdateDiff `json:"diff"`
	Audit engine.AuditReport `json:"audit"`
}

type RuleSetApplyRequest struct {
	PolicyMutation
	ID             string `json:"id"`
	ExpectedDigest string `json:"expected_digest"`
}

type ManifestRequest struct {
	PolicyMutation
	URL      string `json:"url"`
	TokenEnv string `json:"token_env,omitempty"`
}

type RuleSetManifest struct {
	Meta
	ruleset.Manifest
}

// ActionOverrideView is a group or rule override as the catalog shows it.
type ActionOverrideView struct {
	Action        string     `json:"action"`
	ExpiresAt     *time.Time `json:"expires_at,omitempty"`
	RestoreAction string     `json:"restore_action,omitempty"`
}

// MaskOverrideView is a group or rule mask mode override as the catalog
// shows it.
type MaskOverrideView struct {
	MaskMode        string     `json:"mask_mode"`
	ExpiresAt       *time.Time `json:"expires_at,omitempty"`
	RestoreMaskMode string     `json:"restore_mask_mode,omitempty"`
}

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

type CatalogGroup struct {
	ID              string              `json:"id"`
	Title           string              `json:"title"`
	Description     string              `json:"description,omitempty"`
	Category        string              `json:"category"`
	RuleSetID       string              `json:"ruleset_id,omitempty"`
	DefaultAction   string              `json:"default_action"`
	EffectiveAction string              `json:"effective_action"`
	Override        *ActionOverrideView `json:"override"`
	Counts          ActionCounts        `json:"counts"`
	// MaskMode is the mode the policy sets for the group ("" when none);
	// MaskCounts the effective modes of its rules.
	MaskMode     string            `json:"mask_mode"`
	MaskOverride *MaskOverrideView `json:"mask_override"`
	MaskCounts   MaskCounts        `json:"mask_counts"`
	Hits         int64             `json:"hits"`
}

type CatalogRule struct {
	ID              string              `json:"id"`
	Group           string              `json:"group,omitempty"`
	Title           string              `json:"title,omitempty"`
	Description     string              `json:"description,omitempty"`
	Tags            []string            `json:"tags"`
	Category        string              `json:"category"`
	Tier            string              `json:"tier,omitempty"`
	Priority        int                 `json:"priority"`
	RuleSetID       string              `json:"ruleset_id,omitempty"`
	Custom          bool                `json:"custom"`
	DefaultAction   string              `json:"default_action"`
	EffectiveAction string              `json:"effective_action"`
	Override        *ActionOverrideView `json:"override"`
	// DefaultMaskMode is the mode the rule declares, MaskMode the effective
	// one; MaskModes the modes the rule supports (alias needs an alias
	// source, a structure rule never masks with a marker).
	DefaultMaskMode string            `json:"default_mask_mode"`
	MaskMode        string            `json:"mask_mode"`
	MaskModes       []string          `json:"mask_modes"`
	AliasCapable    bool              `json:"alias_capable"`
	MaskOverride    *MaskOverrideView `json:"mask_override"`
	EntityTypes     []string          `json:"entity_types"`
	HasExamples     bool              `json:"has_examples"`
	Hits            int64             `json:"hits"`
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
	Revision  int64           `json:"revision"`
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

type RulesCatalog struct {
	Meta
	Revision         int64          `json:"revision"`
	CompiledRevision string         `json:"compiled_revision"`
	Groups           []CatalogGroup `json:"groups"`
	Rules            []CatalogRule  `json:"rules"`
}

type GroupActionRequest struct {
	PolicyMutation
	Group      string `json:"group"`
	Action     string `json:"action"`
	TTLSeconds int64  `json:"ttl_seconds,omitempty"`
}

type RuleActionRequest struct {
	PolicyMutation
	Rules      []string `json:"rules"`
	Action     string   `json:"action"`
	TTLSeconds int64    `json:"ttl_seconds,omitempty"`
}

type GroupMaskRequest struct {
	PolicyMutation
	Group      string `json:"group"`
	MaskMode   string `json:"mask_mode"`
	TTLSeconds int64  `json:"ttl_seconds,omitempty"`
}

type RuleMaskRequest struct {
	PolicyMutation
	Rules      []string `json:"rules"`
	MaskMode   string   `json:"mask_mode"`
	TTLSeconds int64    `json:"ttl_seconds,omitempty"`
}

type RulesHealthRequest struct {
	Meta
	IncludeDisabled bool `json:"include_disabled"`
	RunCost         bool `json:"run_cost"`
}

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

type CustomRuleList struct {
	Meta
	Revision int64                    `json:"revision"`
	Items    []policystore.CustomRule `json:"items"`
}

type CustomRuleRequest struct {
	Meta
	ID string `json:"id"`
}

type CustomRuleView struct {
	Meta
	Revision int64                  `json:"revision"`
	Rule     policystore.CustomRule `json:"rule"`
}

type CustomRuleSaveRequest struct {
	PolicyMutation
	Rule policystore.CustomRule `json:"rule"`
}

type BuilderPreviewRequest struct {
	PolicyMutation
	Rule       policystore.CustomRule `json:"rule"`
	Sample     string                 `json:"sample"`
	EndpointID string                 `json:"endpoint_id,omitempty"`
	Path       string                 `json:"path,omitempty"`
	Key        string                 `json:"key,omitempty"`
}

type FieldError struct {
	Field   string `json:"field"`
	Message string `json:"message"`
}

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

type PlaygroundConflict struct {
	Kind   string `json:"kind"`
	RuleID string `json:"rule_id"`
	ByRule string `json:"by_rule"`
	Start  int    `json:"start"`
	End    int    `json:"end"`
	Detail string `json:"detail"`
}

type Playground struct {
	RuleFindings    []PlaygroundFinding  `json:"rule_findings"`
	CatalogFindings []PlaygroundFinding  `json:"catalog_findings"`
	Conflicts       []PlaygroundConflict `json:"conflicts"`
}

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
	Revision  int64               `json:"revision"`
	Mode      string              `json:"mode"`
	Findings  []PlaygroundFinding `json:"findings"`
	Masked    string              `json:"masked"`
	Restored  string              `json:"restored"`
	RoundTrip bool                `json:"round_trip"`
	Rules     []PlaygroundRule    `json:"rules"`
}

type BuilderBacktestRequest struct {
	PolicyMutation
	Rule  policystore.CustomRule `json:"rule"`
	Limit int                    `json:"limit"`
}

type BacktestDelta struct {
	RuleID      string `json:"rule_id"`
	BeforeCount int64  `json:"before_count"`
	AfterCount  int64  `json:"after_count"`
}

type BacktestExample struct {
	FlowID string `json:"flow_id"`
	Path   string `json:"path"`
	RuleID string `json:"rule_id"`
	Before string `json:"before"`
	Text   string `json:"text"`
	After  string `json:"after"`
	Kind   string `json:"kind"` // "added" | "removed"
}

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

type ExceptionItem struct {
	Exception policystore.PolicyException `json:"exception"`
	Source    string                      `json:"source"`
	RuleSetID string                      `json:"ruleset_id,omitempty"`
	Editable  bool                        `json:"editable"`
}

type ExceptionList struct {
	Meta
	Revision int64           `json:"revision"`
	Items    []ExceptionItem `json:"items"`
}

type ExceptionSaveRequest struct {
	PolicyMutation
	Exception policystore.PolicyException `json:"exception"`
}

// PolicyService is the v2 control plane. Every method authorizes the
// principal of ctx against the scopes of its operation.
type PolicyService interface {
	Policy(context.Context, Request) (PolicyView, error)
	SetMode(context.Context, ModeRequest) (PolicyView, error)
	SetSecurity(context.Context, SecurityRequest) (PolicyView, error)
	ActivateProfile(context.Context, ProfileActivateRequest) (PolicyView, error)
	SaveProfile(context.Context, ProfileSaveRequest) (PolicyView, error)
	DeleteProfile(context.Context, IDRequest) (PolicyView, error)
	SetRoutes(context.Context, RoutesRequest) (PolicyView, error)
	Revisions(context.Context, RevisionsRequest) (RevisionsPage, error)
	RevisionDiff(context.Context, RevisionDiffRequest) (RevisionDiff, error)
	Rollback(context.Context, RollbackRequest) (PolicyView, error)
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

// Bounds of temporary switches.
const (
	MinActionTTLSeconds int64 = 60
	MaxActionTTLSeconds int64 = 30 * 24 * 60 * 60
)
