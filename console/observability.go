package console

import (
	"context"
	"time"
)

// Analytics reports rule statistics and costs from the journal and the current
// policy.
type Analytics interface {
	RuleAnalytics(context.Context, AnalyticsRequest) (RuleAnalytics, error)
	Report(context.Context, Request) (AnalyticsReport, error)
	Costs(context.Context, Request) (Costs, error)
}

// Verdicts records and lists operator verdicts on value fingerprints of a
// rule.
type Verdicts interface {
	SetVerdict(context.Context, VerdictRequest) (ChangeResult, error)
	MarkedValues(context.Context, RulePageRequest) (Page[Verdict], error)
}

// Health reports the state of the host and the console.
type Health interface {
	Status(context.Context, Request) (HealthStatus, error)
}

// Capabilities reports what the caller may do in this deployment.
type Capabilities interface {
	Capabilities(context.Context, Request) (CapabilitySet, error)
}

// Alerts reports the alerts and the webhook state.
type Alerts interface {
	Alerts(context.Context, Request) (AlertsStatus, error)
}

// AnalyticsRequest asks for the analytics of one rule. Top bounds the top
// values (zero selects the default). Reveal asks for paths and examples and
// needs the reveal scope.
type AnalyticsRequest struct {
	RuleRequest
	Top    int  `json:"top"`
	Reveal bool `json:"reveal"`
}

// Count is the number of occurrences of Key.
type Count struct {
	Key   string `json:"key"`
	Count int64  `json:"count"`
}

// DayCount is a rule's hits on one UTC day (YYYY-MM-DD) by outcome.
type DayCount struct {
	Day      string `json:"day"`
	Masked   int64  `json:"masked"`
	Observed int64  `json:"observed"`
	Restored int64  `json:"restored"`
}

// ValueCount is one value of a rule, identified by its keyed fingerprint. The
// Example fields are set only when examples are kept and revealed.
type ValueCount struct {
	Fingerprint string      `json:"fingerprint"`
	Count       int64       `json:"count"`
	Flows       int64       `json:"flows"`
	Example     string      `json:"example,omitempty"`
	ExampleFlow string      `json:"example_flow,omitempty"`
	ExampleHit  string      `json:"example_hit,omitempty"`
	LastFlow    string      `json:"last_flow"`
	LastHit     string      `json:"last_hit"`
	LastSeen    time.Time   `json:"last_seen"`
	Verdict     VerdictKind `json:"verdict"`
}

// RuleStats sums the hits of one rule in the retention window. Covered counts
// observed values another rule masked anyway; Lost counts candidates shadowed
// by other rules.
type RuleStats struct {
	Rule        string    `json:"rule"`
	Total       int64     `json:"total"`
	Masked      int64     `json:"masked"`
	Observed    int64     `json:"observed"`
	Covered     int64     `json:"covered"`
	Lost        int64     `json:"lost"`
	TopBy       string    `json:"top_by,omitempty"`
	Restored    int64     `json:"restored"`
	Flows       int64     `json:"flows"`
	Values      int64     `json:"values"`
	TopValue    int64     `json:"top_value"`
	LastSeen    time.Time `json:"last_seen"`
	FalseValues int64     `json:"false_values"`
	FalseHits   int64     `json:"false_hits"`
}

// RuleAnalytics is the detailed analytics of one rule. Paths and Top examples
// are empty unless PathsKept and ExamplesKept.
type RuleAnalytics struct {
	Meta
	RuleStats
	Since         time.Time     `json:"since"`
	Fingerprinted int64         `json:"fingerprinted"`
	Days          []DayCount    `json:"days"`
	Endpoints     []Count       `json:"endpoints"`
	Types         []Count       `json:"types"`
	Paths         []Count       `json:"paths"`
	Top           []ValueCount  `json:"top"`
	PathsKept     bool          `json:"paths_kept"`
	ExamplesKept  bool          `json:"examples_kept"`
	LostTo        []Count       `json:"lost_to"`
	CoveredBy     []Count       `json:"covered_by"`
	Verdicts      VerdictCounts `json:"verdicts"`
}

// VerdictCounts counts the verdicts on a rule's values; FalseHits counts the
// request hits of values marked false positive.
type VerdictCounts struct {
	FalsePositive int64 `json:"false_positive"`
	Confirmed     int64 `json:"confirmed"`
	FalseHits     int64 `json:"false_hits"`
}

// AnalyticsReport is the statistics of every rule seen in the retention window
// and the number of flows it holds.
type AnalyticsReport struct {
	Meta
	Flows int64       `json:"flows"`
	Rules []RuleStats `json:"rules"`
	Costs *Costs      `json:"costs,omitempty"`
}

// RuleCost is the sampled scanning cost of one rule. Mode is the action the
// rule ran under (enforce or observe); NS is in nanoseconds.
type RuleCost struct {
	Rule       string `json:"rule"`
	Mode       string `json:"mode"`
	Scans      int64  `json:"scans"`
	NS         int64  `json:"ns"`
	Candidates int64  `json:"candidates"`
}

// Costs is the sampled rule costs of the current policy since it was compiled.
// One detection call in SampleRate is timed per rule; Calls and ObserveCalls
// count every call of the enforcing and the observe pass.
type Costs struct {
	Meta
	Since        time.Time  `json:"since"`
	SampleRate   int        `json:"sample_rate"`
	Calls        int64      `json:"calls"`
	ObserveCalls int64      `json:"observe_calls"`
	Rules        []RuleCost `json:"rules"`
}

// VerdictKind is an operator verdict on a value. The empty kind clears the
// verdict.
type VerdictKind string

const (
	VerdictClear         VerdictKind = ""
	VerdictFalsePositive VerdictKind = "false_positive"
	VerdictConfirmed     VerdictKind = "confirmed"
)

// Verdict is an operator verdict on a value fingerprint of a rule, with the
// flow and hit it was given on.
type Verdict struct {
	Rule        string      `json:"rule"`
	Fingerprint string      `json:"fingerprint"`
	Verdict     VerdictKind `json:"verdict"`
	At          time.Time   `json:"at"`
	FlowID      string      `json:"flow_id"`
	HitID       string      `json:"hit_id"`
}

// VerdictRequest records a verdict. Verdicts annotate journal values, not the
// policy: ExpectedVersion is required but not compared.
type VerdictRequest struct {
	Mutation
	Verdict Verdict `json:"verdict"`
}

// CapturePolicy is what the journal keeps of each flow and for how long.
type CapturePolicy struct {
	StoreOriginals      bool  `json:"store_originals"`
	StoreBodies         bool  `json:"store_bodies"`
	BodyLimitBytes      int64 `json:"body_limit_bytes"`
	HitLimit            int   `json:"hit_limit"`
	HitDetailLimitBytes int64 `json:"hit_detail_limit_bytes"`
	RetentionSeconds    int64 `json:"retention_seconds"`
}

// DefaultBodyLimitBytes is the default capture limit of one body, 128 KiB.
const DefaultBodyLimitBytes int64 = 128 << 10

// TLSStatus is the state of the console listener's TLS.
type TLSStatus struct {
	Enabled bool       `json:"enabled"`
	Managed bool       `json:"managed"`
	Expires *time.Time `json:"expires,omitempty"`
	Problem *Problem   `json:"problem,omitempty"`
}

// HealthStatus is the result of health.status. Healthy is false when Problems
// lists a fault such as an unapplied policy or a journal maintenance error.
type HealthStatus struct {
	Meta
	HostKind      string `json:"host_kind"`
	EngineVersion string `json:"engine_version"`
	APIVersion    string `json:"api_version"`
	UIVersion     string `json:"ui_version"`
	// CompiledRevision is the engine policy revision, the revision journal
	// flows record. PolicyVersion is the PolicyStore version mutations compare
	// as expected_version.
	CompiledRevision         string           `json:"compiled_revision,omitempty"`
	PolicyVersion            int64            `json:"policy_version"`
	RuleSetsUpdatesAvailable int              `json:"rulesets_updates_available"`
	HostCapabilities         HostCapabilities `json:"host_capabilities"`
	// RuleControl is true when the caller may edit the policy.
	RuleControl bool          `json:"rule_control"`
	Healthy     bool          `json:"healthy"`
	Capture     CapturePolicy `json:"capture"`
	Dropped     uint64        `json:"dropped"`
	QueueLagMS  int64         `json:"queue_lag_ms"`
	DiskBytes   int64         `json:"disk_bytes"`
	TLS         TLSStatus     `json:"tls"`
	Problems    []Problem     `json:"problems"`
}

// CapabilitySet describes what the caller may do in this deployment.
// Operations is the intersection of installed services, deployment policy and
// caller permissions. It is descriptive; the server still authorizes every call.
type CapabilitySet struct {
	Meta
	Model      AccessModel       `json:"model"`
	Scopes     []Scope           `json:"scopes"`
	Operations []Operation       `json:"operations"`
	Replay     bool              `json:"replay"`
	Transport  UITransportConfig `json:"transport"`
}

// Alert is one alert raised for a rule.
type Alert struct {
	Kind     string    `json:"kind"`
	Rule     string    `json:"rule"`
	Severity string    `json:"severity"`
	Message  string    `json:"message"`
	At       time.Time `json:"at"`
	Resolved bool      `json:"resolved"`
}

// WebhookStatus reports the delivery state of the alert webhook.
type WebhookStatus struct {
	Configured    bool      `json:"configured"`
	Failures      uint64    `json:"failures"`
	LastError     string    `json:"last_error,omitempty"`
	LastErrorAt   time.Time `json:"last_error_at,omitzero"`
	LastSuccessAt time.Time `json:"last_success_at,omitzero"`
}

// AlertsStatus is the result of alerts.list. Active counts unresolved alerts.
type AlertsStatus struct {
	Meta
	Active  int           `json:"active"`
	Alerts  []Alert       `json:"alerts"`
	Webhook WebhookStatus `json:"webhook"`
}
