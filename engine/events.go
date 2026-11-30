package engine

import (
	"context"
	"time"
)

// CaptureMode controls payload disclosure; zero captures metadata only.
type CaptureMode uint8

const (
	CaptureMetadata CaptureMode = iota
	CaptureRedacted             // Keep only bodies that pass all-member privateCopy checks; omit all finding values.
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
	Fingerprint                            string // Host-keyed value fingerprint, computed before Original is removed.
	FingerprintKeyID                       string // Comparison namespace/epoch; compare values only within this ID.
	FingerprintKnown                       bool   // False means unavailable, not a new/distinct value.
	Original, Replacement                  string
}

// FingerprintRequest lends an original value to the trusted host before capture
// redaction, even for CaptureMetadata/Redacted. Original must not be retained,
// logged, enqueued or serialized by the callback. Scope is trusted exchange scope;
// Backend may be empty before binding, so the host must choose a stable namespace
// (e.g. tenant/client) or report unavailable, never silently change keys mid-flow.
type FingerprintRequest struct {
	Scope    Scope
	Original string `json:"-"`
}

// ValueFingerprint identifies equal originals under one host-owned secret key.
// KeyID includes the comparison namespace and key epoch, never the key itself.
// Value and KeyID must both be nonempty. Unkeyed hashes and marker keys are not
// suitable substitutes for the journal's separately managed fingerprint key.
type ValueFingerprint struct{ Value, KeyID string }

// Fingerprinter runs synchronously, before Original/Replacement removal and before
// EventSink/queue handoff, for retained live-event findings. It must be concurrent
// safe and context bounded. The engine never copies Original into an event merely
// to enable fingerprinting. Nil service, empty result or error leaves Known=false;
// raw callback errors are not emitted. This optional analytics failure does not
// change masking decisions or bypass audit requirements. Evaluate has no trusted
// scope and does not call this service. Complete distinct analytics beyond retained
// findings requires host capture limits sufficient for that workload.
type Fingerprinter interface {
	Fingerprint(context.Context, FingerprintRequest) (ValueFingerprint, error)
}

// CapturedBody distinguishes omitted, empty and truncated bodies. Totals measure
// decoded bytes at the named engine stage; a broken stream reports only bytes
// actually consumed/produced (Event.Partial=true), never an estimated full length.
type CapturedBody struct {
	Body                 []byte
	Available, Truncated bool
	TotalBytes           uint64 // Stage bytes before truncation/privacy omission, not len(Body).
	TotalBytesKnown      bool   // True even for a measured empty body; false for an unvisited stage.
}

// Timing reports request-side Mask processing for this exchange. Nil means
// unavailable/not yet measured; nonnil zero is a measured zero. Durations are
// nonnegative. Processing includes the full Mask call (including fingerprinting),
// not body reading, upstream wait, response restoration or Finish cleanup. Mask is
// enforcing-rule work; Observe is observer work; Cache is aggregate cache lookup/
// replay/store time inside those phases. These intervals may nest: do not sum them.
// CacheHit is true if any request cache lookup hit, false if lookups all missed,
// nil if caching was disabled or no lookup ran. Completion events carry the same
// cumulative request measurements, not deltas to be summed across events.
type Timing struct {
	Processing, Mask, Observe, Cache *time.Duration
	CacheHit                         *bool
}

// Capture contains privacy-filtered, bounded processing-stage bodies. They are
// not evidence of provider-wire or client-wire delivery after host translation.
// Metadata-only capture may still have a nonnil Capture with totals and no Body.
// When stage totals were measured they must be included even if privacy omitted
// the body; an entirely nil Capture means stage measurements are unavailable.
type Capture struct {
	OriginalRequest, ProtectedRequest, ReceivedResponse, ClientResponse CapturedBody
	OriginalsOmitted, BodiesOmitted, FindingsTruncated                  bool
}

// Shadowed reports rules suppressed by overlap resolution, before capture limits.
type Shadowed struct {
	Rule, By string
	Count    uint64
}

// Event is an immutable snapshot owned by its recipient. Schema is the event
// schema version, independent of policy revision and durable store codecs.
type Event struct {
	Schema                            uint32
	InstanceID                        string
	Correlation                       Correlation
	Revision                          Revision
	Mode                              Mode
	RequestAction                     RequestAction // Distinguishes protected from explicitly observed traffic.
	At                                time.Time
	Kind, Stage, Reason               string
	Coverage                          Coverage
	Timing                            Timing
	Findings                          []Finding
	Shadowed                          []Shadowed // At most CapturePolicy.MaxFindings entries; counts remain untruncated.
	RequestFindings, ObservedFindings uint64     // Totals before capture truncation.
	ShadowedTruncated                 bool
	Capture                           *Capture
	Delivery                          Delivery
	Partial                           bool
	ConfirmedThrough                  uint64 // Fully confirmed engine-output prefix when ConfirmationKnown.
	ConfirmationKnown                 bool   // False when delivery byte offset cannot be mapped (e.g. CPA).
}

// EventSink accepts detached events concurrently. Optional journaling normally
// uses a bounded asynchronous adapter with visible drop counters. AuditRequired
// instead requires synchronous durable acceptance within ctx; an error becomes a
// terminal engine fault. A nil error from an ordinary sink does not imply fsync.
type EventSink interface {
	Emit(context.Context, Event) error
}
