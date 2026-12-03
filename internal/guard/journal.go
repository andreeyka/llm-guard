package guard

import (
	"context"
	"io"
	"log/slog"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/andreeyka/llm-guard/console/journal"
	"github.com/andreeyka/llm-guard/engine"
)

type durableSink interface {
	EmitDurable(context.Context, engine.Event) error
}

type flowKey struct{}

// withFlow lets the event sink find the host state of the exchange whose
// engine call emits the event.
func withFlow(ctx context.Context, fl *flow) context.Context {
	return context.WithValue(ctx, flowKey{}, fl)
}

// hostEvents is the engine's event sink in the proxy. Every event is a
// cumulative snapshot of its exchange; the journal keeps one record per
// exchange, so only the final event, emitted by Exchange.Finish, reaches it,
// together with what only the host knows (journal.WithExchange).
type hostEvents struct{ a *Addon }

func (h hostEvents) Emit(ctx context.Context, ev engine.Event) error {
	fl, _ := ctx.Value(flowKey{}).(*flow)
	if fl == nil {
		return nil
	}
	switch ev.Kind {
	case engine.EventFinish:
		if fl.status != statusBlocked && fl.status != statusDropped && fl.status != statusPassed {
			if ev.RequestAction == engine.ForwardProtected {
				switch {
				case ev.RequestFindings > 0 && ev.RedactedFindings == ev.RequestFindings:
					fl.status = statusRedacted
				case ev.RequestFindings > 0:
					fl.status = statusMasked
				case ev.ObservedFindings > 0:
					fl.status = statusObserved
				default:
					fl.status = statusClean
				}
			} else {
				fl.status = statusBlocked
			}
		}
		return h.a.journal.Emit(journal.WithExchange(ctx, fl.journalRecord()), ev)
	}
	return nil
}

// journalRecord completes the host fields of the flow's journal record.
func (fl *flow) journalRecord() *journal.Exchange {
	r := &fl.record
	r.Format, r.Status, r.Reason, r.Partial = string(fl.format), fl.status, fl.reason, fl.partial
	b := fl.bundle
	if fl.adm.Bundle != nil {
		b = fl.adm.Bundle
	}
	r.RuleSources = b.RuleSources()
	return r
}

// refusal reports a flow the engine never saw: refused or passed by the host
// before an exchange began. It carries what the host measured, and the
// request body only when the capture policy keeps originals.
func (a *Addon) refusal(ctx context.Context, fl *flow, d engine.Delivery) {
	if a.journal == nil {
		return
	}
	p := fl.policy()
	ev := engine.Event{Schema: engine.EventSchema, Revision: p.Revision(),
		At: time.Now(), Kind: engine.EventFinish, Stage: "admission", Reason: fl.reason, Partial: fl.partial, Delivery: d, Correlation: fl.corr}
	ev.Timing.Processing = fl.processing
	if fl.requestSize != nil {
		fl.requestBytes = fl.requestSize.complete.Load()
	}
	c := &engine.Capture{OriginalsOmitted: a.capture.Mode != engine.CaptureOriginals}
	if fl.requestBytes != nil {
		c.OriginalRequest = a.captured(fl.format, fl.original, *fl.requestBytes)
	}
	c.BodiesOmitted = c.OriginalRequest.TotalBytes > 0 && !c.OriginalRequest.Available
	ev.Capture = c
	jctx := journal.WithExchange(ctx, fl.journalRecord())
	if fl.bundle != nil && fl.bundle.Security.AuditRequired {
		if ds, ok := a.journal.(durableSink); ok {
			if err := ds.EmitDurable(jctx, ev); err != nil {
				slog.Warn("durable audit write failed", "status", fl.status, "reason", fl.reason, "error", err)
			}
			return
		}
	}
	_ = a.journal.Emit(jctx, ev)
}

// captured keeps a request body under the capture policy, as the engine keeps
// its stages: a UTF-8 safe prefix of at most MaxBodyBytes, originals only,
// with every provider credential replaced by its mark.
func (a *Addon) captured(format engine.Format, body []byte, total uint64) engine.CapturedBody {
	out := engine.CapturedBody{TotalBytes: total, TotalBytesKnown: true}
	p := a.capture
	if p.Mode != engine.CaptureOriginals || p.MaxBodyBytes == 0 || body == nil {
		return out
	}
	body, ok := engine.RedactProviderCredentials(format, body)
	if !ok {
		return out
	}
	b := body[:min(uint64(len(body)), p.MaxBodyBytes)]
	out.Truncated = len(b) < len(body)
	for out.Truncated && len(b) > 0 && !utf8.Valid(b[max(len(b)-utf8.UTFMax, 0):]) {
		b = b[:len(b)-1]
	}
	if !utf8.Valid(b) {
		return out
	}
	out.Body, out.Available = append([]byte(nil), b...), true
	return out
}

// requestSizeReader measures a request body forwarded unread. The upstream
// transport may still be reading when a response finishes early, so the size
// is published only once the whole body has been read.
type requestSizeReader struct {
	src      io.Reader
	read     uint64
	complete atomic.Pointer[uint64]
}

func (r *requestSizeReader) Read(p []byte) (int, error) {
	n, err := r.src.Read(p)
	r.read += uint64(n)
	if err == io.EOF {
		r.complete.Store(new(r.read))
	}
	return n, err
}

// JournalCapture is the capture policy of the journal settings: originals
// keep every body (when bodies is set) and finding value within the journal
// limits; without originals a body is kept only when no rule finds anything
// in it (the engine's privateCopy check); without bodies no body bytes are
// copied, while finding values still follow originals.
func JournalCapture(originals, bodies bool) engine.CapturePolicy {
	p := engine.CapturePolicy{MaxFindings: journal.HitLimit}
	if bodies {
		p.MaxBodyBytes = journal.BodyLimit
	}
	switch {
	case originals:
		p.Mode, p.IncludeFindingValues = engine.CaptureOriginals, true
	case bodies:
		p.Mode = engine.CaptureRedacted
	default:
		p.Mode = engine.CaptureMetadata
	}
	return p
}
