package engine

import (
	"context"
	"time"
)

// CaptureMode controls payload disclosure; zero captures metadata only.
type CaptureMode uint8

const (
	CaptureMetadata CaptureMode = iota
	CaptureRedacted
	CaptureOriginals
)

// CapturePolicy is applied before copying payloads into events or enqueueing them.
// MaxBodyBytes caps EACH of the four bodies; MaxFindings caps findings. Zero caps
// capture none. IncludeFindingValues additionally permits original/replacement
// text only with CaptureOriginals. The host explicitly selects 128 KiB to preserve
// legacy journal defaults; a zero policy never captures secrets.
type CapturePolicy struct {
	Mode                      CaptureMode
	MaxBodyBytes, MaxFindings uint64
	IncludeFindingValues      bool
}

// Span is a half-open byte interval; absent coordinates are represented by nil
// *Span, not by ambiguous negative offsets or zero-length matches.
type Span struct{ Start, End int }

// Finding describes a rule match without depending on journal persistence IDs.
// Original/Replacement are populated only under CapturePolicy (or explicit portal
// evaluation capture). SourceParts/Frames preserve cross-frame provenance.
type Finding struct {
	ID, Direction, Path, RuleID            string
	Revision                               Revision
	EntityType, SourceID, SourceExchangeID string
	SourceRevision                         Revision // Revision of the original occurrence's rule.
	Source, Output, Decoded                *Span
	SourceParts                            []Span
	Frame                                  int
	Frames                                 []int
	Observed                               bool
	CoveredBy                              string
	Fingerprint                            string // Keyed original-value fingerprint, never a raw hash.
	Original, Replacement                  string
}

// CapturedBody distinguishes omitted, empty and truncated bodies.
type CapturedBody struct {
	Body                 []byte
	Available, Truncated bool
}

// Capture contains privacy-filtered, bounded processing-stage bodies. They are
// not evidence of provider-wire or client-wire delivery after host translation.
type Capture struct {
	OriginalRequest, ProtectedRequest, ReceivedResponse, ClientResponse CapturedBody
	OriginalsOmitted, BodiesOmitted, FindingsTruncated                  bool
}

// Event is an immutable snapshot owned by its recipient. Schema is the event
// schema version, independent of policy revision and durable store codecs.
type Event struct {
	Schema              uint32
	InstanceID          string
	Correlation         Correlation
	Revision            Revision
	At                  time.Time
	Kind, Stage, Reason string
	Coverage            Coverage
	Findings            []Finding
	Capture             *Capture
	Delivery            Delivery
	Partial             bool
	ConfirmedThrough    int64 // Contiguous processed response prefix, not socket bytes.
}

// EventSink accepts detached events concurrently. Optional journaling normally
// uses a bounded asynchronous adapter with visible drop counters. AuditRequired
// instead requires synchronous durable acceptance within ctx; an error becomes a
// terminal engine fault. A nil error from an ordinary sink does not imply fsync.
type EventSink interface {
	Emit(context.Context, Event) error
}
