package engine

import (
	"context"
	"time"
	"unicode/utf8"

	"github.com/andreeyka/llm-guard/engine/internal/domain"
	"github.com/andreeyka/llm-guard/engine/internal/maskcore"
	"github.com/andreeyka/llm-guard/engine/internal/protocol"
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
// Direction is "request" or "response". Request findings have ID "q<n>",
// observed ones "o<n>", response restorations "r<n>"; the ID is unique within
// its exchange. Source is the input byte span, Output the span of the
// replacement (request) or the restored value (response) in engine output,
// Decoded the span inside the decoded field text.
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
// findings requires host capture limits sufficient for that workload. Without
// an EventSink nothing is retained and the callback is not called.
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

// Event kinds. Every event of an exchange is a cumulative snapshot of what is
// known at that point: a consumer keeps the latest event per ExchangeID and
// never adds counts or findings across events.
const (
	EventRequest  = "request"  // after Mask, successful or not
	EventResponse = "response" // after Restore or Stream.Finish, before the host delivers its tail
	EventFinish   = "finish"   // after Exchange.Finish: delivery outcome and confirmation
)

// EventSchema is the version of the Event layout.
const EventSchema uint32 = 1

// Event is an immutable snapshot owned by its recipient. Schema is the event
// schema version, independent of policy revision and durable store codecs.
type Event struct {
	Schema                            uint32
	InstanceID                        string
	Correlation                       Correlation
	Revision                          Revision
	RequestAction                     RequestAction // Reject or ForwardProtected.
	At                                time.Time
	Kind, Stage, Reason               string
	Coverage                          Coverage
	Timing                            Timing
	Findings                          []Finding
	Shadowed                          []Shadowed // At most CapturePolicy.MaxFindings entries; counts remain untruncated.
	RequestFindings                   uint64     // Totals before capture truncation.
	RedactedFindings                  uint64     // Untruncated count of request occurrences whose rule redacts.
	ObservedFindings                  uint64     // Totals before capture truncation.
	ResponseFindings                  uint64     // Restorations before capture truncation and delivery filtering.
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

// spanOf returns nil for an absent coordinate. The core marks absence with
// an empty span at zero; a real finding always covers at least one byte.
func spanOf(s domain.Span) *Span {
	if s.Start == 0 && s.End == 0 {
		return nil
	}
	return &Span{Start: int(s.Start), End: int(s.End)}
}

func spans(in []domain.Span) []Span {
	if len(in) == 0 {
		return nil
	}
	out := make([]Span, len(in))
	for i, s := range in {
		out[i] = Span{Start: int(s.Start), End: int(s.End)}
	}
	return out
}

// finding converts an occurrence. Values are copied only when withValues.
func finding(o domain.Occurrence, rev Revision, withValues bool) Finding {
	f := Finding{ID: o.ID, Direction: o.Direction, Path: o.Path, RuleID: string(o.RuleID), Revision: rev, EntityType: string(o.Type),
		Source: spanOf(o.Source), Output: spanOf(o.Result), Decoded: spanOf(o.Decoded), SourceParts: spans(o.SourceParts),
		Frames: append([]int(nil), o.Frames...), Observed: o.Observed, CoveredBy: string(o.CoveredBy)}
	if len(o.Frames) > 0 {
		f.Frame = o.Frames[0]
	}
	if o.Origin != nil {
		f.SourceExchangeID, f.SourceID, f.SourceRevision = o.Origin.ExchangeID, o.Origin.OccurrenceID, Revision(o.Origin.RuleVersion)
	}
	if withValues {
		f.Original, f.Replacement = o.Original.Reveal(), string(o.Replacement)
	}
	return f
}

// capturedStage keeps one processing stage within the capture policy: its
// measured total always, and a bounded prefix only when the policy may keep
// a body at all.
type capturedStage struct {
	total   uint64
	visited bool
	body    []byte
	limit   uint64
	keep    bool
	// The private-copy verdict of the body as it was at checked bytes.
	checked  uint64
	verified bool
	clean    bool
	withheld bool // a provider credential could not be located: no body is kept
}

func newStage(p CapturePolicy) capturedStage {
	return capturedStage{limit: p.MaxBodyBytes, keep: p.Mode != CaptureMetadata && p.MaxBodyBytes > 0}
}

func (c *capturedStage) add(b []byte) {
	c.visited = true
	c.total += uint64(len(b))
	if c.keep && uint64(len(c.body)) <= c.limit {
		n := min(uint64(len(b)), c.limit+1-uint64(len(c.body)))
		c.body = append(c.body, b[:n]...)
	}
}

// RedactProviderCredentials returns a request body with every provider
// credential (the provider_credential role of the format registry) replaced
// by a mark, for a host that keeps a body itself. An empty format, for a
// request refused before its format was known, marks the credentials of
// every format. ok is false when the credentials cannot be located: the
// host must not keep the body.
func RedactProviderCredentials(format Format, body []byte) ([]byte, bool) {
	out, _, ok := protocol.RedactProviderCredentials(domain.WireFormat(format), body)
	return out, ok
}

// measure records withheld input without parsing or retaining its bytes.
func (c *capturedStage) measure(n int) {
	c.visited, c.withheld = true, true
	c.total += uint64(n)
}

// addRequest captures a request body with every provider credential
// replaced by its mark, and reports whether it may carry one: false only
// for a body located free of credentials. A body whose credentials cannot
// be located is measured, never kept.
func (c *capturedStage) addRequest(format Format, b []byte) bool {
	if !c.keep {
		c.add(b)
		return true
	}
	redacted, n, ok := protocol.RedactProviderCredentials(domain.WireFormat(format), b)
	if !ok {
		c.measure(len(b))
		return true
	}
	total := c.total + uint64(len(b))
	c.add(redacted)
	c.total = total
	return n > 0
}

func (c *capturedStage) truncated() bool {
	return c.total > c.limit || uint64(len(c.body)) > c.limit
}

// redactedCheck runs the all-member private-copy scan on a whole captured
// body; a truncated body, a failure or any finding withholds it.
type redactedCheck func(body []byte) bool

// captured renders a stage under the policy. Originals keep a UTF-8 safe
// prefix; redacted keeps only a complete body that passes the check.
func (c *capturedStage) captured(p CapturePolicy, check redactedCheck) (CapturedBody, bool) {
	if p.Mode == CaptureRedacted && c.keep && !c.truncated() && check != nil && (!c.verified || c.checked != c.total) {
		c.verified, c.checked, c.clean = true, c.total, check(c.body)
	}
	out := CapturedBody{TotalBytes: c.total, TotalBytesKnown: c.visited}
	if !c.visited || !c.keep || c.withheld {
		return out, c.visited && c.total > 0
	}
	switch p.Mode {
	case CaptureOriginals:
		b := c.body
		if uint64(len(b)) > c.limit {
			b = b[:c.limit]
		}
		truncated := c.truncated()
		if truncated {
			for len(b) > 0 && !utf8.FullRune(b[lastRuneStart(b):]) {
				b = b[:lastRuneStart(b)]
			}
		}
		out.Body, out.Available, out.Truncated = append([]byte(nil), b...), true, truncated
		return out, false
	case CaptureRedacted:
		if c.truncated() || !c.verified || c.checked != c.total || !c.clean {
			return out, true
		}
		out.Body, out.Available = append([]byte(nil), c.body...), true
		return out, false
	}
	return out, true
}

func lastRuneStart(b []byte) int {
	i := len(b) - 1
	for i > 0 && !utf8.RuneStart(b[i]) {
		i--
	}
	return max(i, 0)
}

// timing converts measured request phases into the optional event form.
func durationPtr(d time.Duration) *time.Duration { return &d }

func cacheTiming(t *Timing, use maskcore.CacheUse, enabled bool) {
	if !enabled || use.Lookups == 0 {
		return
	}
	t.Cache = durationPtr(use.Elapsed)
	hit := use.Hits > 0
	t.CacheHit = &hit
}

func cloneTiming(t Timing) Timing {
	c := func(d *time.Duration) *time.Duration {
		if d == nil {
			return nil
		}
		return durationPtr(*d)
	}
	out := Timing{Processing: c(t.Processing), Mask: c(t.Mask), Observe: c(t.Observe), Cache: c(t.Cache)}
	if t.CacheHit != nil {
		hit := *t.CacheHit
		out.CacheHit = &hit
	}
	return out
}
