package journal

import (
	"time"

	"github.com/andreeyka/llm-guard/engine/catalog"
	"github.com/andreeyka/llm-guard/engine/domain"
)

type Body struct {
	Text      string `json:"text"`
	Available bool   `json:"available"`
	Truncated bool   `json:"truncated"`
}

type Hit struct {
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
	Value       string `json:"value,omitempty"`
	SourceParts []Span `json:"source_parts"`
}

type Span struct {
	Start int `json:"start"`
	End   int `json:"end"`
}

type Rule struct {
	ID       string     `json:"id"`
	Revision string     `json:"revision"`
	LastFlow string     `json:"last_flow"`
	LastHit  string     `json:"last_hit"`
	LastSeen *time.Time `json:"last_seen,omitempty"`
	Count    int        `json:"count"`
	// Catalog attributes are filled by the inspector from the rule source.
	Category string        `json:"category,omitempty"`
	Action   string        `json:"action,omitempty"`
	Title    string        `json:"title,omitempty"`
	Scope    catalog.Scope `json:"scope,omitzero"`
	Tags     []string      `json:"tags,omitempty"`
	Types    []string      `json:"types,omitempty"`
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

const ShadowedLimit = 64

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
	MaskStyle           string    `json:"mask_style,omitempty"` // classic or enhanced in mask mode; empty in other modes.
	Started             time.Time `json:"started"`
	Finished            time.Time `json:"finished"`
	RequestBodyBytes    *int64    `json:"request_body_bytes"`    // Full decoded input before masking, when known.
	RequestProcessingNS *int64    `json:"request_processing_ns"` // Local guard time for the incoming request body.
	RequestFindings     *int64    `json:"request_findings"`      // Request occurrences before journal truncation.
	OriginalRequest     Body      `json:"original_request"`
	SentRequest         Body      `json:"sent_request"`
	ReceivedResponse    Body      `json:"received_response"`
	ClientResponse      Body      `json:"client_response"`
	Partial             bool      `json:"partial"`
	// ObservedFindings counts matches of rules in observe mode; nil when none ran.
	ObservedFindings *int64            `json:"observed_findings,omitempty"`
	Shadowed         []domain.Shadowed `json:"shadowed,omitempty"`
	// ObserveSkipped tells that the observe-mode rules could not run on this request.
	ObserveSkipped bool              `json:"observe_skipped,omitempty"`
	Hits           []Hit             `json:"hits"`
	RuleYAML       map[string]string `json:"-"`
}
