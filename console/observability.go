package console

import (
	"context"
	"time"
)

type Analytics interface {
	RuleAnalytics(context.Context, AnalyticsRequest) (RuleAnalytics, error)
	Report(context.Context, Request) (AnalyticsReport, error)
	Costs(context.Context, Request) (Costs, error)
}
type Verdicts interface {
	SetVerdict(context.Context, VerdictRequest) (ChangeResult, error)
	MarkedValues(context.Context, RulePageRequest) (Page[Verdict], error)
}
type Health interface {
	Status(context.Context, Request) (HealthStatus, error)
	RuleStatus(context.Context, Request) (RuleStatus, error)
}

type MaskStyleControl interface {
	SetMaskStyle(context.Context, MaskStyleRequest) (MaskStyleResult, error)
}

type MaskStyleRequest struct {
	Meta
	ExpectedStyle string `json:"expected_style"`
	Style         string `json:"style"`
}

type MaskStyleResult struct {
	Meta
	Style string `json:"style"`
}
type Capabilities interface {
	Capabilities(context.Context, Request) (CapabilitySet, error)
}
type Alerts interface {
	Alerts(context.Context, Request) (AlertsStatus, error)
}

type AnalyticsRequest struct {
	RuleRequest
	Top    int  `json:"top"`
	Reveal bool `json:"reveal"`
}
type Count struct {
	Key   string `json:"key"`
	Count int64  `json:"count"`
}
type DayCount struct {
	Day      string `json:"day"`
	Masked   int64  `json:"masked"`
	Observed int64  `json:"observed"`
	Restored int64  `json:"restored"`
}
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
type VerdictCounts struct {
	FalsePositive int64 `json:"false_positive"`
	Confirmed     int64 `json:"confirmed"`
	FalseHits     int64 `json:"false_hits"`
}
type AnalyticsReport struct {
	Meta
	Flows int64       `json:"flows"`
	Rules []RuleStats `json:"rules"`
	Costs *Costs      `json:"costs,omitempty"`
}
type RuleCost struct {
	Rule       string `json:"rule"`
	Mode       string `json:"mode"`
	Scans      int64  `json:"scans"`
	NS         int64  `json:"ns"`
	Candidates int64  `json:"candidates"`
}
type Costs struct {
	Meta
	Since        time.Time  `json:"since"`
	SampleRate   int        `json:"sample_rate"`
	Calls        int64      `json:"calls"`
	ObserveCalls int64      `json:"observe_calls"`
	Rules        []RuleCost `json:"rules"`
}
type VerdictKind string

const (
	VerdictClear         VerdictKind = ""
	VerdictFalsePositive VerdictKind = "false_positive"
	VerdictConfirmed     VerdictKind = "confirmed"
)

type Verdict struct {
	Rule        string      `json:"rule"`
	Fingerprint string      `json:"fingerprint"`
	Verdict     VerdictKind `json:"verdict"`
	At          time.Time   `json:"at"`
	FlowID      string      `json:"flow_id"`
	HitID       string      `json:"hit_id"`
}
type VerdictRequest struct {
	Mutation
	Verdict Verdict `json:"verdict"`
}

type CapturePolicy struct {
	StoreOriginals      bool  `json:"store_originals"`
	StoreBodies         bool  `json:"store_bodies"`
	BodyLimitBytes      int64 `json:"body_limit_bytes"`
	HitLimit            int   `json:"hit_limit"`
	HitDetailLimitBytes int64 `json:"hit_detail_limit_bytes"`
	RetentionSeconds    int64 `json:"retention_seconds"`
}

const DefaultBodyLimitBytes int64 = 128 << 10

type TLSStatus struct {
	Enabled bool       `json:"enabled"`
	Managed bool       `json:"managed"`
	Expires *time.Time `json:"expires,omitempty"`
	Problem *Problem   `json:"problem,omitempty"`
}
type HealthStatus struct {
	Meta
	HostKind      string `json:"host_kind"`
	EngineVersion string `json:"engine_version"`
	APIVersion    string `json:"api_version"`
	UIVersion     string `json:"ui_version"`
	// Revision is the source revision of the published rules (rules.Set):
	// the one mutations compare as expected_revision. PolicyRevision is the
	// engine policy compiled from it with the host settings, the revision
	// journal flows record. The two are different strings by design.
	Revision       string        `json:"revision"`
	PolicyRevision string        `json:"policy_revision,omitempty"`
	MaskStyle      string        `json:"mask_style,omitempty"`
	Healthy        bool          `json:"healthy"`
	Capture        CapturePolicy `json:"capture"`
	Dropped        uint64        `json:"dropped"`
	QueueLagMS     int64         `json:"queue_lag_ms"`
	DiskBytes      int64         `json:"disk_bytes"`
	TLS            TLSStatus     `json:"tls"`
	Problems       []Problem     `json:"problems"`
}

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
type FileChange struct {
	File   string `json:"file"`
	Change string `json:"change"`
}
type FileInfo struct {
	Name  string `json:"name"`
	Kind  string `json:"kind"`
	Rules int    `json:"rules"`
}
type PackStatus struct {
	ID             string     `json:"id"`
	Name           string     `json:"name"`
	Version        string     `json:"version"`
	Signed         bool       `json:"signed"`
	Update         string     `json:"update"`
	Available      string     `json:"available,omitempty"`
	LastFetch      *time.Time `json:"last_fetch,omitempty"`
	Source         string     `json:"source"`
	Digest         string     `json:"digest"`
	PreviousDigest string     `json:"previous_digest,omitempty"`
	LoadedAt       time.Time  `json:"loaded_at"`
	Problem        *Problem   `json:"problem,omitempty"`
}
type RuleStatus struct {
	Meta
	Revision     string       `json:"revision"`
	LoadedAt     time.Time    `json:"loaded_at"`
	LoadedBy     string       `json:"loaded_by"`
	AttemptAt    time.Time    `json:"attempt_at"`
	AttemptBy    string       `json:"attempt_by"`
	Error        *Problem     `json:"error,omitempty"`
	Expiry       *Problem     `json:"expiry,omitempty"`
	Changed      []FileChange `json:"changed"`
	Files        []FileInfo   `json:"files"`
	Orphans      []string     `json:"orphans"`
	Packs        []PackStatus `json:"packs"`
	WatchSeconds float64      `json:"watch_seconds"`
}
type Alert struct {
	Kind     string    `json:"kind"`
	Rule     string    `json:"rule"`
	Severity string    `json:"severity"`
	Message  string    `json:"message"`
	At       time.Time `json:"at"`
	Resolved bool      `json:"resolved"`
}
type WebhookStatus struct {
	Configured    bool      `json:"configured"`
	Failures      uint64    `json:"failures"`
	LastError     string    `json:"last_error,omitempty"`
	LastErrorAt   time.Time `json:"last_error_at,omitzero"`
	LastSuccessAt time.Time `json:"last_success_at,omitzero"`
}
type AlertsStatus struct {
	Meta
	Active  int           `json:"active"`
	Alerts  []Alert       `json:"alerts"`
	Webhook WebhookStatus `json:"webhook"`
}
