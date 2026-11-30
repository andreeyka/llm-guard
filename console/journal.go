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

// JournalSink is an internal ingest boundary, never a public portal route.
// Accept must report queue overflow; Accepted does not promise disk durability.
// The caller applies capture limits/privacy BEFORE copying or enqueueing.
type JournalSink interface {
	Accept(context.Context, JournalEvent) (Acceptance, error)
}

type FlowQuery struct {
	Meta
	PageQuery
	Status       string `json:"status,omitempty"`
	Endpoint     string `json:"endpoint,omitempty"`
	WithFindings bool   `json:"with_findings"`
}

type FlowRequest struct {
	Meta
	Flow   string `json:"flow"`
	Reveal bool   `json:"reveal"`
}
type BodyKind string

const (
	OriginalRequest  BodyKind = "original_request"
	SentRequest      BodyKind = "sent_request"
	ReceivedResponse BodyKind = "received_response"
	ClientResponse   BodyKind = "client_response"
)

type BodyRequest struct {
	FlowRequest
	Kind  BodyKind `json:"kind"`
	Stage string   `json:"stage,omitempty"`
}
type ConversationRequest struct {
	BodyRequest
	PageQuery
	Before *int `json:"before,omitempty"`
}
type HitsRequest struct {
	RuleRequest
	PageQuery
	Reveal bool `json:"reveal"`
}
type RuleVersionRequest struct {
	RuleRequest
	Revision string `json:"revision"`
}
type SnippetRequest struct {
	FlowRequest
	Hit string `json:"hit"`
}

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

type BodyResponse struct {
	Meta
	Body Capture `json:"body"`
}
type Message struct {
	Index     int           `json:"index"`
	Role      string        `json:"role"`
	Text      string        `json:"text"`
	Path      string        `json:"path,omitempty"`
	Truncated bool          `json:"truncated"`
	Parts     []MessagePart `json:"parts"`
}
type MessagePart struct {
	Kind string `json:"kind"`
	Name string `json:"name,omitempty"`
	Text string `json:"text"`
}
type ConversationPage struct {
	Page[Message]
	Available bool `json:"available"`
	Complete  bool `json:"complete"`
	Parsed    bool `json:"parsed"`
	Truncated bool `json:"truncated"`
	Total     int  `json:"total"`
	Start     int  `json:"start"`
}
type Span struct {
	Start int `json:"start"`
	End   int `json:"end"`
}

// Hit offsets are half-open UTF-8 byte offsets, not JavaScript character indices.
// Original and sensitive Path/SourceParts are omitted unless reveal is allowed.
type Hit struct {
	ID           string `json:"id"`
	FlowID       string `json:"flow_id"`
	Direction    string `json:"direction"`
	Path         string `json:"path,omitempty"`
	RuleID       string `json:"rule_id"`
	Revision     string `json:"revision"`
	Type         string `json:"type"`
	Original     string `json:"original,omitempty"`
	Replacement  string `json:"replacement,omitempty"`
	SourceID     string `json:"source_id,omitempty"`
	SourceFlowID string `json:"source_flow_id,omitempty"`
	Input        Span   `json:"input"`
	Output       Span   `json:"output"`
	Decoded      Span   `json:"decoded"`
	Frame        int    `json:"frame"`
	Frames       []int  `json:"frames,omitempty"`
	SourceParts  []Span `json:"source_parts,omitempty"`
	Observed     bool   `json:"observed"`
	CoveredBy    string `json:"covered_by,omitempty"`
	Fingerprint  string `json:"fingerprint,omitempty"`
}

type Coverage struct {
	Complete       bool   `json:"complete"`
	Reason         string `json:"reason,omitempty"`
	Fields         int64  `json:"fields"`
	ScannedBytes   int64  `json:"scanned_bytes"`
	Candidates     int64  `json:"candidates"`
	ObserveSkipped bool   `json:"observe_skipped"`
}
type Timing struct {
	ProcessingNS *int64 `json:"processing_ns,omitempty"`
	MaskNS       *int64 `json:"mask_ns,omitempty"`
	ObserveNS    *int64 `json:"observe_ns,omitempty"`
	CacheNS      *int64 `json:"cache_ns,omitempty"`
	CacheHit     bool   `json:"cache_hit"`
}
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
	MaskStyle        string    `json:"mask_style"`
	Started          time.Time `json:"started"`
	Finished         time.Time `json:"finished"`
	RequestBodyBytes *int64    `json:"request_body_bytes,omitempty"`
	RequestFindings  *int64    `json:"request_findings,omitempty"`
	ObservedFindings *int64    `json:"observed_findings,omitempty"`
	Timing           Timing    `json:"timing"`
	Coverage         Coverage  `json:"coverage"`
	Partial          bool      `json:"partial"`
}
type ShadowedFinding struct {
	Rule      string `json:"rule"`
	CoveredBy string `json:"covered_by"`
	Span      Span   `json:"span"`
}
type FlowDetail struct {
	Meta
	FlowSummary
	Path             string            `json:"path,omitempty"`
	OriginalsOmitted bool              `json:"originals_omitted"`
	BodiesOmitted    bool              `json:"bodies_omitted"`
	Captures         []Capture         `json:"captures"`
	Hits             []Hit             `json:"hits"`
	HitsTruncated    bool              `json:"hits_truncated"`
	Shadowed         []ShadowedFinding `json:"shadowed"`
}

type JournalEvent struct {
	Meta
	EventID string     `json:"event_id"`
	Kind    string     `json:"kind"`
	Stage   string     `json:"stage"`
	Record  FlowDetail `json:"record"`
	// Immutable sources referenced by hits; no restoration mappings or keys.
	RuleSources []RuleSource `json:"rule_sources"`
}
type Acceptance struct {
	Meta
	Accepted bool   `json:"accepted"`
	Durable  bool   `json:"durable"`
	Dropped  uint64 `json:"dropped"`
}
type Snippet struct {
	Meta
	Text        string `json:"text"`
	Rule        string `json:"rule"`
	Fingerprint string `json:"fingerprint"`
}
type Facets struct {
	Meta
	Endpoints []string `json:"endpoints"`
	Statuses  []string `json:"statuses"`
}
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
