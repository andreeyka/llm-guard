package console

import (
	"context"
	"time"
)

// JournalReader returns privacy-filtered views using the authenticated context.
// read never implies reveal; a reveal request also needs retained originals.
type JournalReader interface {
	RequestSizeStats(context.Context, Request) (RequestSizeStats, error)
	Flows(context.Context, FlowQuery) (Page[FlowSummary], error)
	Facets(context.Context, Request) (Facets, error)
	Flow(context.Context, FlowRequest) (FlowDetail, error)
	Body(context.Context, BodyRequest) (BodyResponse, error)
	Conversation(context.Context, ConversationRequest) (ConversationPage, error)
	Hits(context.Context, HitsRequest) (Page[Hit], error)
	RuleVersion(context.Context, RuleVersionRequest) (RuleSource, error)
	HitSnippet(context.Context, SnippetRequest) (Snippet, error)
}

// FlowQuery selects a page of journal flows, optionally filtered by status and
// endpoint. WithFindings keeps only flows with findings.
type FlowQuery struct {
	Meta
	PageQuery
	Status       string `json:"status,omitempty"`
	Endpoint     string `json:"endpoint,omitempty"`
	WithFindings bool   `json:"findings"`
}

// FlowRequest names one journal flow. Reveal asks for originals and needs the
// reveal scope.
type FlowRequest struct {
	Meta
	Flow   string `json:"flow"`
	Reveal bool   `json:"reveal"`
}

// BodyKind names one of the four bodies the journal captures for a flow.
type BodyKind string

const (
	OriginalRequest  BodyKind = "original_request"
	SentRequest      BodyKind = "sent_request"
	ReceivedResponse BodyKind = "received_response"
	ClientResponse   BodyKind = "client_response"
)

// BodyRequest asks for one captured body of a flow. Stage, when set, must be
// the capture stage of Kind.
type BodyRequest struct {
	FlowRequest
	Kind  BodyKind `json:"kind"`
	Stage string   `json:"stage,omitempty"`
}

// ConversationRequest asks for a page of the messages of a request body, read
// from the end. Before is the exclusive end index (nil is the last message);
// it and Cursor are mutually exclusive.
type ConversationRequest struct {
	BodyRequest
	PageQuery
	Before *int `json:"before,omitempty"`
}

// HitsRequest asks for a page of the journal findings of one rule.
type HitsRequest struct {
	RuleRequest
	PageQuery
	Reveal bool `json:"reveal"`
}

// RuleVersionRequest asks for the YAML source of a rule as recorded in the
// journal for a compiled policy revision.
type RuleVersionRequest struct {
	RuleRequest
	Revision string `json:"revision"`
}

// SnippetRequest asks for the text around one finding of a flow.
type SnippetRequest struct {
	FlowRequest
	Hit string `json:"hit"`
}

// Capture is one captured body of a flow. Available is false when the body was
// not kept or may not be shown, with OmissionReason explaining why; Text is
// never HTML. TotalBytes is the size before truncation, nil when
// unknown.
type Capture struct {
	Kind           BodyKind `json:"kind"`
	Stage          string   `json:"stage"`
	Format         string   `json:"format"`
	Text           string   `json:"text,omitempty"`
	Available      bool     `json:"available"`
	Truncated      bool     `json:"truncated"`
	Complete       bool     `json:"complete"`
	OmissionReason string   `json:"omission_reason,omitempty"`
	TotalBytes     *int64   `json:"total_bytes,omitempty"`
	// ConfirmedThrough is the exclusive byte offset confirmed delivered by host;
	// nil means unknown, not zero delivery. Generated output is not wire capture.
	ConfirmedThrough *int64 `json:"confirmed_through,omitempty"`
}

// BodyResponse is the result of journal.body.
type BodyResponse struct {
	Meta
	Body Capture `json:"body"`
}

// Message is one message of a parsed conversation. Text joins its text parts;
// Parts lists all of them.
type Message struct {
	Index     int           `json:"index"`
	Role      string        `json:"role"`
	Text      string        `json:"text"`
	Path      string        `json:"path,omitempty"`
	Truncated bool          `json:"truncated"`
	Parts     []MessagePart `json:"parts"`
}

// MessagePart is one part of a message, such as text or a structured value.
// Structured values are compact JSON.
type MessagePart struct {
	Kind string `json:"kind"`
	Name string `json:"name,omitempty"`
	Text string `json:"text"`
}

// ConversationPage is a page of conversation messages. Items run from index
// Start; Total counts all messages. Parsed is false when the body is not a
// recognized conversation.
type ConversationPage struct {
	Page[Message]
	Available bool `json:"available"`
	Complete  bool `json:"complete"`
	Parsed    bool `json:"parsed"`
	Truncated bool `json:"truncated"`
	Total     int  `json:"total"`
	Start     int  `json:"start"`
}

// Span is a half-open range [Start, End) of UTF-8 byte offsets.
type Span struct {
	Start int `json:"start"`
	End   int `json:"end"`
}

// Hit is one finding recorded in the journal.
// Hit offsets are half-open UTF-8 byte offsets, not JavaScript character indices.
// Original and sensitive Path/SourceParts are omitted unless reveal is allowed.
type Hit struct {
	ID             string `json:"id"`
	FlowID         string `json:"flow_id"`
	Direction      string `json:"direction"`
	Path           string `json:"path,omitempty"`
	RuleID         string `json:"rule_id"`
	Revision       string `json:"revision"`
	SourceRevision string `json:"source_revision,omitempty"`
	Type           string `json:"type"`
	Original       string `json:"original,omitempty"`
	Replacement    string `json:"replacement,omitempty"`
	SourceID       string `json:"source_id,omitempty"`
	SourceFlowID   string `json:"source_flow_id,omitempty"`
	Input          *Span  `json:"input"`
	Output         *Span  `json:"output"`
	Decoded        *Span  `json:"decoded"`
	Frame          int    `json:"frame"`
	Frames         []int  `json:"frames,omitempty"`
	SourceParts    []Span `json:"source_parts,omitempty"`
	Observed       bool   `json:"observed"`
	CoveredBy      string `json:"covered_by,omitempty"`
	Fingerprint    string `json:"fingerprint,omitempty"`
}

// WorkCounters is the scanning work the engine reported for a flow.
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

// Coverage reports how much of a flow the engine inspected. Complete is false,
// with a Reason, when some fields were not protected.
type Coverage struct {
	Complete        bool         `json:"complete"`
	Reason          string       `json:"reason,omitempty"`
	FieldsVisited   uint64       `json:"fields_visited"`
	FieldsProtected uint64       `json:"fields_protected"`
	FieldsSkipped   uint64       `json:"fields_skipped"`
	ObserveSkipped  uint64       `json:"observe_skipped"`
	Work            WorkCounters `json:"work"`
}

// Timing is the engine time spent on a flow by phase, in nanoseconds. Nil
// means unknown, not zero.
type Timing struct {
	ProcessingNS *int64 `json:"processing_ns,omitempty"`
	MaskNS       *int64 `json:"mask_ns,omitempty"`
	ObserveNS    *int64 `json:"observe_ns,omitempty"`
	CacheNS      *int64 `json:"cache_ns,omitempty"`
	CacheHit     *bool  `json:"cache_hit"`
}

// FlowSummary is one journal flow in a listing. Revision is the compiled
// policy revision that masked it. Nil counters are unknown, not zero.
type FlowSummary struct {
	ID               string    `json:"id"`
	RequestID        string    `json:"request_id"`
	AttemptID        string    `json:"attempt_id"`
	Endpoint         string    `json:"endpoint"`
	Format           string    `json:"format"`
	Method           string    `json:"method"`
	Status           string    `json:"status"`
	Reason           string    `json:"reason"`
	Revision         string    `json:"revision"`
	Mode             string    `json:"mode"`
	Started          time.Time `json:"started"`
	Finished         time.Time `json:"finished"`
	RequestBodyBytes *int64    `json:"request_body_bytes,omitempty"`
	RequestFindings  *int64    `json:"request_findings,omitempty"`
	ObservedFindings *int64    `json:"observed_findings,omitempty"`
	Timing           Timing    `json:"timing"`
	Coverage         Coverage  `json:"coverage"`
	Partial          bool      `json:"partial"`
}

// ShadowedFinding counts candidates of Rule that a finding of CoveredBy fully
// covered.
type ShadowedFinding struct {
	Rule      string `json:"rule"`
	CoveredBy string `json:"covered_by"`
	Count     uint64 `json:"count"`
	Spans     []Span `json:"spans,omitempty"`
}

// FlowDetail is one journal flow with its captures, findings and shadowed
// candidates. OriginalsOmitted and BodiesOmitted tell that data was withheld;
// the Truncated flags tell that the lists are incomplete.
type FlowDetail struct {
	Meta
	ShadowedTruncated bool `json:"shadowed_truncated"`
	FlowSummary
	Path             string            `json:"path,omitempty"`
	OriginalsOmitted bool              `json:"originals_omitted"`
	BodiesOmitted    bool              `json:"bodies_omitted"`
	Captures         []Capture         `json:"captures"`
	Hits             []Hit             `json:"hits"`
	HitsTruncated    bool              `json:"hits_truncated"`
	Shadowed         []ShadowedFinding `json:"shadowed"`
}

// Snippet is an editor example derived from the text around one recorded
// request hit. It requires the reveal scope.
type Snippet struct {
	Meta
	Text        string `json:"text"`
	Rule        string `json:"rule"`
	Fingerprint string `json:"fingerprint"`
}

// Facets lists the endpoint and status values the flow filters can use.
type Facets struct {
	Meta
	Endpoints []string `json:"endpoints"`
	Statuses  []string `json:"statuses"`
}

// RequestSizeStats aggregates the journal's requests: body sizes over Measured
// requests, processing time over TimedRequests and findings over
// ScannedRequests. Nil maxima are unknown.
type RequestSizeStats struct {
	Meta
	Requests          int64  `json:"requests"`
	Measured          int64  `json:"measured"`
	TotalBytes        int64  `json:"total_bytes"`
	MaxBytes          *int64 `json:"max_bytes,omitempty"`
	TimedRequests     int64  `json:"timed_requests"`
	TotalProcessingNS int64  `json:"total_processing_ns"`
	MaxProcessingNS   *int64 `json:"max_processing_ns,omitempty"`
	ScannedRequests   int64  `json:"scanned_requests"`
	TotalFindings     int64  `json:"total_findings"`
}
