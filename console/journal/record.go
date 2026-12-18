package journal

import (
	"time"

	"github.com/andreeyka/llm-guard/engine/rules"
)

// Body is one captured body stage. Available is false when the stage was
// not captured or not stored; Truncated reports that Text was cut to
// BodyLimit.
type Body struct {
	Text      string `json:"text"`
	Available bool   `json:"available"`
	Truncated bool   `json:"truncated"`
	// TotalBytes is the stage size before truncation or omission; nil when unmeasured.
	TotalBytes *int64 `json:"total_bytes,omitempty"`
}

// Coverage is the engine's account of a request scan, kept as reported.
type Coverage struct {
	Complete        bool         `json:"complete"`
	Reason          string       `json:"reason,omitempty"`
	FieldsVisited   uint64       `json:"fields_visited"`
	FieldsProtected uint64       `json:"fields_protected"`
	FieldsSkipped   uint64       `json:"fields_skipped"`
	ObserveSkipped  uint64       `json:"observe_skipped"`
	Work            WorkCounters `json:"work"`
}

// WorkCounters are the engine's work counters for a request, kept as
// reported.
type WorkCounters struct {
	Candidates     uint64 `json:"candidates"`
	ScanBytes      uint64 `json:"scan_bytes"`
	InputMarkers   uint64 `json:"input_markers"`
	ItemHashBytes  uint64 `json:"item_hash_bytes"`
	FieldHashBytes uint64 `json:"field_hash_bytes"`
	NewTextBytes   uint64 `json:"new_text_bytes"`
	Occurrences    uint64 `json:"occurrences"`
	OutputBytes    uint64 `json:"output_bytes"`
}

// Hit is one finding of a rule in a flow. Start and End locate it in the
// request input, OutputStart and OutputEnd in the output, and DecodedStart
// and DecodedEnd in the decoded text; zero pairs mean unknown. Original and
// Path are empty when originals are not stored.
type Hit struct {
	HasOriginal  bool   `json:"has_original,omitempty"`
	ID           string `json:"id"`
	FlowID       string `json:"flow_id"`
	Direction    string `json:"direction"`
	Path         string `json:"path"`
	RuleID       string `json:"rule_id"`
	Revision     string `json:"revision"`
	Type         string `json:"type"`
	Original     string `json:"original"`
	Replacement  string `json:"replacement"`
	SourceID     string `json:"source_id"`
	SourceFlowID string `json:"source_flow_id"`
	Start        int    `json:"start"`
	End          int    `json:"end"`
	OutputStart  int    `json:"output_start"`
	OutputEnd    int    `json:"output_end"`
	DecodedStart int    `json:"decoded_start"`
	DecodedEnd   int    `json:"decoded_end"`
	Frame        int    `json:"frame"`
	Frames       []int  `json:"frames"`
	// Observed marks a match of a rule in observe mode: the value was not replaced.
	Observed bool `json:"observed,omitempty"`
	// CoveredBy is the rule whose masking already hid an observed value.
	CoveredBy string `json:"covered_by,omitempty"`
	// Value is a keyed fingerprint of the original, the same for equal values.
	Value string `json:"value,omitempty"`
	// FingerprintKeyID names the key namespace Value compares in.
	FingerprintKeyID string `json:"fingerprint_key_id,omitempty"`
	// SourceRevision is the revision of the rule that found the original.
	SourceRevision string `json:"source_revision,omitempty"`
	SourceParts    []Span `json:"source_parts"`
}

// Span is a byte range [Start, End).
type Span struct {
	Start int `json:"start"`
	End   int `json:"end"`
}

// Rule summarizes a rule seen in the retained journal: its latest revision,
// hit count and most recent hit.
type Rule struct {
	ID       string     `json:"id"`
	Revision string     `json:"revision"`
	LastFlow string     `json:"last_flow"`
	LastHit  string     `json:"last_hit"`
	LastSeen *time.Time `json:"last_seen,omitempty"`
	Count    int        `json:"count"`
	// Catalog attributes are filled by the inspector from the rule source.
	Category string      `json:"category,omitempty"`
	Action   string      `json:"action,omitempty"`
	Title    string      `json:"title,omitempty"`
	Scope    rules.Scope `json:"scope,omitzero"`
	Tags     []string    `json:"tags,omitempty"`
	Types    []string    `json:"types,omitempty"`
	// Set names the built-in file of a built-in rule; File the topmost project layer.
	Pack    string `json:"pack,omitempty"`
	Set     string `json:"set,omitempty"`
	File    string `json:"file,omitempty"`
	Version string `json:"version,omitempty"`
	Active  bool   `json:"active"`
	// Configured is the file-defined action when the console switched the rule.
	Configured string     `json:"configured,omitempty"`
	Expires    *time.Time `json:"expires,omitempty"`
}

// RequestSizeStats aggregates retained flows. Measured, TimedRequests and
// ScannedRequests count the flows with a known size, processing time and
// finding count; the maxima are nil when no flow has the value.
type RequestSizeStats struct {
	Requests          int64  `json:"requests"`
	Measured          int64  `json:"measured"`
	TotalBytes        int64  `json:"total_bytes"`
	MaxBytes          *int64 `json:"max_bytes"`
	TimedRequests     int64  `json:"timed_requests"`
	TotalProcessingNS int64  `json:"total_processing_ns"`
	MaxProcessingNS   *int64 `json:"max_processing_ns"`
	ScannedRequests   int64  `json:"scanned_requests"`
	TotalFindings     int64  `json:"total_findings"`
}

// ShadowedLimit is the maximum number of shadowed entries stored per record.
const ShadowedLimit = 64

// Record is one journaled exchange: its metadata, the four body captures,
// hits and engine-reported coverage and timings.
type Record struct {
	OriginalsOmitted    bool      `json:"originals_omitted"`
	BodiesOmitted       bool      `json:"bodies_omitted"`
	ID                  string    `json:"id"`
	Endpoint            string    `json:"endpoint"`
	Format              string    `json:"format"`
	Method              string    `json:"method"`
	Path                string    `json:"path"`
	Status              string    `json:"status"`
	Reason              string    `json:"reason"`
	Revision            string    `json:"revision"`
	Mode                string    `json:"mode"`
	Started             time.Time `json:"started"`
	Finished            time.Time `json:"finished"`
	RequestBodyBytes    *int64    `json:"request_body_bytes"`    // Full decoded input before masking, when known.
	RequestProcessingNS *int64    `json:"request_processing_ns"` // Local guard time for the incoming request body.
	RequestFindings     *int64    `json:"request_findings"`      // Request occurrences before journal truncation.
	// Engine data kept as reported; nil means unknown, not zero.
	RequestID         string    `json:"request_id,omitempty"`
	AttemptID         string    `json:"attempt_id,omitempty"`
	Coverage          *Coverage `json:"coverage,omitempty"`
	MaskNS            *int64    `json:"mask_ns,omitempty"`
	ObserveNS         *int64    `json:"observe_ns,omitempty"`
	CacheNS           *int64    `json:"cache_ns,omitempty"`
	CacheHit          *bool     `json:"cache_hit,omitempty"`
	ShadowedTruncated bool      `json:"shadowed_truncated,omitempty"`
	// ConfirmedThrough is the confirmed delivered prefix of the engine output.
	ConfirmedThrough *int64 `json:"confirmed_through,omitempty"`
	OriginalRequest  Body   `json:"original_request"`
	SentRequest      Body   `json:"sent_request"`
	ReceivedResponse Body   `json:"received_response"`
	ClientResponse   Body   `json:"client_response"`
	Partial          bool   `json:"partial"`
	HitsTruncated    bool   `json:"hits_truncated,omitempty"`
	// ObservedFindings counts matches of rules in observe mode; nil when none ran.
	ObservedFindings *int64     `json:"observed_findings,omitempty"`
	Shadowed         []Shadowed `json:"shadowed,omitempty"`
	// ObserveSkipped tells that the observe-mode rules could not run on this request.
	ObserveSkipped bool              `json:"observe_skipped,omitempty"`
	Hits           []Hit             `json:"hits"`
	RuleYAML       map[string]string `json:"-"`
}

// Shadowed counts candidates of Rule fully covered by a finding of By.
type Shadowed struct {
	Rule  rules.RuleID `json:"rule"`
	By    rules.RuleID `json:"by"`
	Count int          `json:"count"`
}
