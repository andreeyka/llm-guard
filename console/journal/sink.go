package journal

import (
	"cmp"
	"context"
	"errors"
	"time"

	"github.com/andreeyka/llm-guard/engine"
	"github.com/andreeyka/llm-guard/engine/rules"
)

// Exchange carries what only the host knows about one exchange: the transport
// and the pinned control snapshot. The engine never sees these fields; the host
// attaches them to the context it hands to EventSink.Emit (see WithExchange).
type Exchange struct {
	Started  time.Time
	Method   string
	Path     string // Request path; the writer drops it unless originals are kept.
	Endpoint string
	Format   string
	Status   string // Proxy outcome: passed, dropped, clean, masked, redacted, observed or blocked.
	// Reason and Partial report what the host decided on its own: a refusal
	// before or after masking, or a response it delivered without the engine.
	// The engine never saw these; its own reason applies when Reason is empty.
	Reason  string
	Partial bool
	// Sent is what the host forwarded upstream when it overrode the engine
	// result: nothing (a refusal) or the original request (an explicit pass).
	// Empty means the engine's protected request, as the event reports it.
	Sent Sent
	// RuleSources maps rule IDs to the YAML of the pinned policy revision, so
	// the journal can show the version that produced a hit.
	RuleSources map[string]string
}

// Sent names the request body a host forwarded instead of the engine output.
type Sent uint8

const (
	SentProtected Sent = iota // the engine's protected request
	SentNothing               // refused: no request left the host
	SentOriginal              // passed: the original request, unprotected
)

type exchangeKey struct{}

// WithExchange attaches host transport fields to the context of an Emit call.
func WithExchange(ctx context.Context, x *Exchange) context.Context {
	return context.WithValue(ctx, exchangeKey{}, x)
}

func exchangeFrom(ctx context.Context) *Exchange {
	x, _ := ctx.Value(exchangeKey{}).(*Exchange)
	if x == nil {
		return &Exchange{}
	}
	return x
}

// Sink records engine events in the journal. It is the only way records enter
// the journal: there is no public ingest that bypasses engine events. Emit never
// blocks the exchange; a saturated writer drops the record and counts it.
type Sink struct{ w *Writer }

// NewSink returns a sink that records events through w.
func NewSink(w *Writer) *Sink { return &Sink{w: w} }

var _ engine.EventSink = (*Sink)(nil)

// ErrDropped reports that the bounded writer queue refused an event.
var ErrDropped = errors.New("journal: event dropped")

// Emit translates ev with the host fields attached by [WithExchange] and
// queues the record. It returns ErrDropped when the writer refuses it.
func (s *Sink) Emit(ctx context.Context, ev engine.Event) error {
	if !s.w.TryRecord(Translate(ev, exchangeFrom(ctx))) {
		return ErrDropped
	}
	return nil
}

// EmitDurable records an event synchronously (audit mode): nil means the
// journal transaction committed.
func (s *Sink) EmitDurable(ctx context.Context, ev engine.Event) error {
	return s.w.RecordDurable(ctx, Translate(ev, exchangeFrom(ctx)))
}

// Dropped counts events the writer could not accept or store.
func (s *Sink) Dropped() uint64 { return s.w.Dropped() }

// Translate maps an engine event and its host fields onto a journal record.
// Privacy and size limits are applied later by Writer.TryRecord.
func Translate(ev engine.Event, x *Exchange) Record {
	r := Record{
		ID: ev.Correlation.ExchangeID, Revision: string(ev.Revision),
		Reason: cmp.Or(x.Reason, ev.Reason), Partial: ev.Partial || x.Partial, Started: x.Started, Finished: ev.At,
		Method: x.Method, Path: x.Path, Endpoint: x.Endpoint, Format: x.Format, Status: cmp.Or(x.Status, eventStatus(ev)),
		RuleYAML:       x.RuleSources,
		ObserveSkipped: ev.Coverage.ObserveSkipped > 0,
	}
	r.RequestID, r.AttemptID = ev.Correlation.HostRequestID, ev.Correlation.AttemptID
	r.RequestProcessingNS = nanos(ev.Timing.Processing)
	r.MaskNS, r.ObserveNS, r.CacheNS, r.CacheHit = nanos(ev.Timing.Mask), nanos(ev.Timing.Observe), nanos(ev.Timing.Cache), ev.Timing.CacheHit
	c := ev.Coverage
	r.Coverage = &Coverage{Complete: c.Complete, Reason: c.Reason, FieldsVisited: c.FieldsVisited, FieldsProtected: c.FieldsProtected,
		FieldsSkipped: c.FieldsSkipped, ObserveSkipped: c.ObserveSkipped, Work: WorkCounters(c.Work)}
	r.ShadowedTruncated = ev.ShadowedTruncated
	if ev.ConfirmationKnown {
		r.ConfirmedThrough = new(saturate(ev.ConfirmedThrough))
	}
	if scanned(ev) {
		r.RequestFindings = new(saturate(ev.RequestFindings))
		r.ObservedFindings = new(saturate(ev.ObservedFindings))
	}
	if c := ev.Capture; c != nil {
		r.OriginalsOmitted, r.BodiesOmitted = c.OriginalsOmitted, c.BodiesOmitted
		r.HitsTruncated = c.FindingsTruncated
		if c.OriginalRequest.TotalBytesKnown {
			r.RequestBodyBytes = new(saturate(c.OriginalRequest.TotalBytes))
		}
		r.OriginalRequest = body(c.OriginalRequest)
		switch x.Sent {
		case SentNothing:
			// The protected request was generated but never sent.
			r.SentRequest = Body{}
		case SentOriginal:
			r.SentRequest = body(c.OriginalRequest)
		default:
			r.SentRequest = body(c.ProtectedRequest)
		}
		r.ReceivedResponse = body(c.ReceivedResponse)
		r.ClientResponse = body(c.ClientResponse)
	}
	for _, s := range ev.Shadowed {
		r.Shadowed = append(r.Shadowed, Shadowed{Rule: rules.RuleID(s.Rule), By: rules.RuleID(s.By), Count: int(min(s.Count, uint64(maxInt)))})
	}
	r.Hits = make([]Hit, 0, len(ev.Findings))
	for _, f := range ev.Findings {
		r.Hits = append(r.Hits, hit(f))
	}
	return r
}

// eventStatus derives the journal status from an engine event when the host
// did not override it (for example before or during asynchronous masking).
func eventStatus(ev engine.Event) string {
	switch ev.RequestAction {
	case engine.ForwardProtected:
		switch {
		case ev.RequestFindings > 0 && ev.RedactedFindings == ev.RequestFindings:
			return "redacted"
		case ev.RequestFindings > 0:
			return "masked"
		case ev.ObservedFindings > 0:
			return "observed"
		default:
			return "clean"
		}
	default:
		if ev.Revision != "" || ev.Reason != "" || ev.Coverage.FieldsVisited > 0 {
			return "blocked"
		}
		return ""
	}
}

const maxInt = int(^uint(0) >> 1)

// scanned distinguishes "no findings" from "never scanned": a request refused
// before the engine looked at it has no finding counts at all.
func scanned(ev engine.Event) bool {
	return ev.Coverage.Complete || ev.Coverage.FieldsVisited > 0 || ev.RequestFindings > 0 || ev.ObservedFindings > 0
}

func saturate(n uint64) int64 { return int64(min(n, uint64(1<<63-1))) }

func nanos(d *time.Duration) *int64 {
	if d == nil {
		return nil
	}
	return new(d.Nanoseconds())
}

func body(b engine.CapturedBody) Body {
	var out Body
	if b.TotalBytesKnown {
		out.TotalBytes = new(saturate(b.TotalBytes))
	}
	if b.Available {
		out.Text, out.Available, out.Truncated = string(b.Body), true, b.Truncated
	}
	return out
}

func hit(f engine.Finding) Hit {
	h := Hit{
		ID: f.ID, Direction: f.Direction, Path: f.Path, RuleID: f.RuleID, Revision: string(f.Revision),
		Type: f.EntityType, Original: f.Original, Replacement: f.Replacement,
		SourceID: f.SourceID, SourceFlowID: f.SourceExchangeID, SourceRevision: string(f.SourceRevision),
		Frame: f.Frame, Frames: f.Frames, Observed: f.Observed, CoveredBy: f.CoveredBy,
	}
	if f.FingerprintKnown {
		h.Value, h.FingerprintKeyID = f.Fingerprint, f.FingerprintKeyID
	}
	h.Start, h.End = span(f.Source)
	h.OutputStart, h.OutputEnd = span(f.Output)
	h.DecodedStart, h.DecodedEnd = span(f.Decoded)
	for _, s := range f.SourceParts {
		h.SourceParts = append(h.SourceParts, Span{Start: s.Start, End: s.End})
	}
	return h
}

func span(s *engine.Span) (int, int) {
	if s == nil {
		return 0, 0
	}
	return s.Start, s.End
}

// Fingerprinter keys finding values with the journal's salt, so equal values
// share a fingerprint across flows and verdicts keep their meaning. The engine
// calls it before redaction; the original is not retained.
type Fingerprinter struct{ store *Store }

// NewFingerprinter returns a fingerprinter keyed by the salt of s.
func NewFingerprinter(s *Store) Fingerprinter { return Fingerprinter{store: s} }

var _ engine.Fingerprinter = Fingerprinter{}

// FingerprintKeyID names the journal's comparison namespace.
const FingerprintKeyID = "journal/v1"

// Fingerprint returns the keyed fingerprint of req.Original under
// FingerprintKeyID. An empty original is an error.
func (f Fingerprinter) Fingerprint(_ context.Context, req engine.FingerprintRequest) (engine.ValueFingerprint, error) {
	if req.Original == "" {
		return engine.ValueFingerprint{}, errors.New("empty value")
	}
	return engine.ValueFingerprint{Value: f.store.Fingerprint(req.Original), KeyID: FingerprintKeyID}, nil
}
