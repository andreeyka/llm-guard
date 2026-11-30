package guard

import (
	"bytes"
	"context"
	"io"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/andreeyka/llm-guard/console/journal"
	"github.com/andreeyka/llm-guard/engine"
	"github.com/andreeyka/llm-guard/engine/detect"
	"github.com/andreeyka/llm-guard/engine/domain"
	"github.com/andreeyka/llm-guard/engine/maskcore"
	"github.com/andreeyka/llm-guard/engine/protocol"
	"github.com/lqqyt2423/go-mitmproxy/proxy"
)

// Audited reports each finished flow to an engine.EventSink, the way the
// engine will once the proxy runs on its public API (S11). Until then this
// adapter assembles the engine.Event from the Turn and attaches the transport
// fields with journal.WithExchange. It is removed together with the Turn path.
type Audited struct {
	*Addon
	events       engine.EventSink
	fingerprints engine.Fingerprinter
	originals    bool
	bodies       bool
	pending      sync.Map
}

// WithEvents records each AI exchange. Without bodies no request or response
// text is buffered, so the journal costs only metadata per exchange.
func WithEvents(a *Addon, events engine.EventSink, fingerprints engine.Fingerprinter, originals, bodies bool) *Audited {
	return &Audited{Addon: a, events: events, fingerprints: fingerprints, originals: originals, bodies: bodies}
}

// keepOriginals reports whether unmasked texts are buffered for the journal.
func (a *Audited) keepOriginals() bool { return a.originals && a.bodies }

type capturedFlow struct {
	captureOriginals          bool
	x                         *activeFlow
	exchange                  journal.Exchange
	event                     engine.Event
	requestBytes              *int64
	requestFindings           *int64
	bodies                    engine.Capture
	request, received, client *capture
	requestSize               *requestSizeReader
	responseHits              []domain.Occurrence
	wire                      *protocol.WireStream
	upstream, clientEncoded   bool
}

// The upstream transport may still be reading when a response finishes early.
// Publish a streaming measurement only once the full body has been read.
type requestSizeReader struct {
	src      io.Reader
	read     int64
	complete atomic.Pointer[int64]
}

func (r *requestSizeReader) Read(p []byte) (int, error) {
	n, err := r.src.Read(p)
	r.read += int64(n)
	if err == io.EOF {
		r.complete.Store(new(r.read))
	}
	return n, err
}

type capture struct {
	mu  sync.Mutex
	buf bytes.Buffer
	n   int64
}

func (c *capture) Write(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.n += int64(len(p))
	c.buf.Write(p[:min(len(p), journal.BodyLimit-c.buf.Len())])
	return len(p), nil
}
func (c *capture) body(limit int64) engine.CapturedBody {
	c.mu.Lock()
	defer c.mu.Unlock()
	n := min(limit, c.n)
	b := c.buf.Bytes()[:min(n, int64(c.buf.Len()))]
	return textBody(b, n > int64(len(b)))
}
func textBody(b []byte, truncated bool) engine.CapturedBody {
	if len(b) > journal.BodyLimit {
		b = b[:journal.BodyLimit]
		truncated = true
	}
	if truncated && len(b) > 0 {
		i := len(b) - 1
		for i > 0 && len(b)-i < utf8.UTFMax && !utf8.RuneStart(b[i]) {
			i--
		}
		if !utf8.FullRune(b[i:]) {
			b = b[:i]
		}
	}
	if !utf8.Valid(b) {
		return engine.CapturedBody{}
	}
	return engine.CapturedBody{Body: b, Available: true, Truncated: truncated}
}

// privateCopy keeps a sent body in a journal that stores no originals only
// when no rule finds anything in it. A truncated body is never kept.
func privateCopy(ctx context.Context, rules *detect.Engine, b engine.CapturedBody, turn *maskcore.Turn) engine.CapturedBody {
	if !b.Available || b.Truncated || !maskcore.RevealsNothing(ctx, rules, b.Body, turn, 2*journal.BodyLimit) {
		return engine.CapturedBody{}
	}
	return b
}
func bufferedBody(b []byte, enc string) engine.CapturedBody {
	if enc == "" || enc == "identity" {
		return textBody(b, false)
	}
	d, err := decoder(enc, bytes.NewReader(b))
	if err != nil {
		return engine.CapturedBody{}
	}
	defer d.Close()
	v, err := io.ReadAll(io.LimitReader(d, journal.BodyLimit+1))
	if err != nil {
		return engine.CapturedBody{}
	}
	return textBody(v, false)
}
func (a *Audited) capture(f *proxy.Flow) *capturedFlow {
	v, ok := a.pending.Load(f)
	if !ok {
		return nil
	}
	return v.(*capturedFlow)
}
func (a *Audited) Requestheaders(f *proxy.Flow) {
	a.Addon.Requestheaders(f)
	x := a.flow(f)
	if x == nil {
		return
	}
	id := f.Id.String()
	x.turn.ExchangeID = id
	x.turn.RuleVersion = x.policy.Revision
	c := &capturedFlow{x: x}
	c.event = engine.Event{Correlation: engine.Correlation{ExchangeID: id}, Mode: engine.Mode(a.cfg.Mode), Revision: engine.Revision(x.policy.Revision)}
	c.exchange = journal.Exchange{Started: f.StartTime, Method: f.Request.Method, Endpoint: x.turn.Endpoint}
	if a.cfg.Mode == "mask" {
		c.exchange.MaskStyle = a.cfg.MaskStyle
	}
	if a.originals {
		c.exchange.Path = f.Request.URL.EscapedPath()
	}
	c.captureOriginals = a.keepOriginals()
	x.audit = c
	a.pending.Store(f, c)
	if x.websocket {
		// The upgrade was decided with the headers and no request or
		// delivery callback follows it. A passed session is never inspected.
		c.event.Partial = x.status == "passed"
		a.FlowFinished(f, 0, true)
	}
}
func (a *Audited) Request(f *proxy.Flow) {
	c := a.capture(f)
	if c == nil {
		a.Addon.Request(f)
		return
	}
	enc := f.Request.Header.Get("Content-Encoding")
	before := f.Request.Body
	start := time.Now()
	a.Addon.Request(f)
	elapsed := time.Since(start).Nanoseconds()
	if !c.x.known && c.x.format == "" {
		return
	}
	c.event.Timing.Processing = new(time.Duration(elapsed))
	// Unsupported operations can be decided before the decoder is called.
	if c.requestBytes == nil && (enc == "" || enc == "identity") {
		c.requestBytes = new(int64(len(before)))
	}
	if a.keepOriginals() {
		c.bodies.OriginalRequest = bufferedBody(before, enc)
	}
	if c.x.status != "blocked" && a.bodies && (a.originals || c.x.admitted) {
		c.bodies.ProtectedRequest = bufferedBody(f.Request.Body, enc)
		if !a.originals {
			c.bodies.ProtectedRequest = privateCopy(flowContext(f), c.x.policy.Engine, c.bodies.ProtectedRequest, &c.x.turn)
		}
	}
}
func (a *Audited) StreamRequestModifier(f *proxy.Flow, r io.Reader) io.Reader {
	r = a.Addon.StreamRequestModifier(f, r)
	c := a.capture(f)
	if c == nil || !f.Stream || r == nil || !c.x.known || c.x.status == "blocked" {
		return r
	}
	enc := f.Request.Header.Get("Content-Encoding")
	if enc != "" && enc != "identity" {
		return r
	}
	if a.keepOriginals() && enc == "" {
		c.request = &capture{}
		r = io.TeeReader(r, c.request)
	}
	c.requestSize = &requestSizeReader{src: r}
	return c.requestSize
}
func (a *Audited) Responseheaders(f *proxy.Flow) {
	if c := a.capture(f); c != nil {
		c.upstream = true
	}
	a.Addon.Responseheaders(f)
}
func (a *Audited) Response(f *proxy.Flow) {
	c := a.capture(f)
	if c == nil || (!c.x.known && c.x.format == "") {
		a.Addon.Response(f)
		return
	}
	enc := f.Response.Header.Get("Content-Encoding")
	if a.keepOriginals() {
		c.bodies.ReceivedResponse = bufferedBody(f.Response.Body, enc)
	}
	a.Addon.Response(f)
	c.clientEncoded = enc != "" && enc != "identity"
	if a.keepOriginals() {
		c.bodies.ClientResponse = bufferedBody(f.Response.Body, enc)
	}
}
func (a *Audited) StreamResponseModifier(f *proxy.Flow, r io.Reader) io.Reader {
	c := a.capture(f)
	if c == nil || (!c.x.known && c.x.format == "") || !f.Stream {
		return a.Addon.StreamResponseModifier(f, r)
	}
	restoring := c.x.streamType != ""
	if !restoring && c.x.admitted && a.cfg.Mode == "mask" && f.Response.StatusCode >= 200 && f.Response.StatusCode < 300 {
		c.event.Partial = true
		if c.x.reason == "" {
			c.x.reason = "uninspected_stream_response"
		}
	}
	if a.keepOriginals() && !restoring && r != nil && f.Response.Header.Get("Content-Encoding") == "" {
		c.received = &capture{}
		r = io.TeeReader(r, c.received)
	}
	r = a.Addon.StreamResponseModifier(f, r)
	if a.keepOriginals() && r != nil && f.Response.Header.Get("Content-Encoding") == "" {
		c.client = &capture{}
		r = io.TeeReader(r, c.client)
	}
	return r
}

// findings converts Turn occurrences into engine findings, as the engine
// does for its own events: coordinates of observed matches are not output
// coordinates, and a response hit restored from history keeps the revision
// of the rule that found the original.
func (a *Audited) findings(ctx context.Context, c *capturedFlow, hits []domain.Occurrence) {
	for _, o := range hits {
		if len(c.event.Findings) >= journal.HitLimit {
			c.bodies.FindingsTruncated = true
			return
		}
		f := engine.Finding{ID: o.ID, Direction: o.Direction, RuleID: string(o.RuleID), Revision: c.event.Revision, EntityType: string(o.Type), Replacement: string(o.Replacement),
			Source: spanOf(o.Source), Output: spanOf(o.Result), Decoded: spanOf(o.Decoded), Frames: o.Frames}
		if c.exchange.Status == "observed" && o.Direction == "request" {
			f.Output = f.Source
		}
		if o.Observed {
			f.Observed, f.CoveredBy, f.Output = true, string(o.CoveredBy), nil
		}
		if v := o.Original.Reveal(); v != "" && a.fingerprints != nil {
			if fp, err := a.fingerprints.Fingerprint(ctx, engine.FingerprintRequest{Original: v}); err == nil {
				f.Fingerprint, f.FingerprintKeyID, f.FingerprintKnown = fp.Value, fp.KeyID, true
			}
		}
		if a.originals {
			f.Original = o.Original.Reveal()
			f.Path = o.Path
		}
		for _, s := range o.SourceParts {
			f.SourceParts = append(f.SourceParts, engine.Span{Start: int(s.Start), End: int(s.End)})
		}
		if len(f.Frames) > 0 {
			f.Frame = f.Frames[0]
		}
		if o.Origin != nil {
			f.SourceID = o.Origin.OccurrenceID
			f.SourceExchangeID = o.Origin.ExchangeID
			if o.Direction == "response" && o.Origin.RuleVersion != "" {
				f.Revision = engine.Revision(o.Origin.RuleVersion)
			}
		}
		c.event.Findings = append(c.event.Findings, f)
	}
}

func spanOf(s domain.Span) *engine.Span { return &engine.Span{Start: int(s.Start), End: int(s.End)} }

// FlowFinished is called synchronously after the final downstream write/flush.
func (a *Audited) FlowFinished(f *proxy.Flow, written int64, complete bool) {
	v, ok := a.pending.LoadAndDelete(f)
	if !ok {
		return
	}
	c := v.(*capturedFlow)
	x := c.x
	if !x.known && x.format == "" {
		return
	}
	ctx := flowContext(f)
	ev := &c.event
	ev.At = time.Now()
	ev.Reason = x.reason
	ev.Partial = ev.Partial || !complete
	c.exchange.Format = string(x.format)
	c.exchange.Status = x.status
	if c.exchange.Status == "" {
		c.exchange.Status = "passed"
		ev.Reason = "request_interrupted"
		ev.Partial = true
	}
	c.exchange.RuleSources = make(map[string]string, len(x.policy.RuleYAML))
	for id, src := range x.policy.RuleYAML {
		c.exchange.RuleSources[string(id)] = src
	}
	if c.request != nil {
		c.bodies.OriginalRequest = c.request.body(1 << 62)
		c.bodies.ProtectedRequest = c.bodies.OriginalRequest
	}
	if c.requestSize != nil {
		c.requestBytes = c.requestSize.complete.Load()
	}
	if c.requestFindings != nil {
		ev.RequestFindings = uint64(*c.requestFindings)
		ev.Coverage.Complete = true
	}
	if !c.upstream {
		c.bodies.ProtectedRequest = engine.CapturedBody{}
	} else {
		for _, s := range x.turn.Shadowed {
			ev.Shadowed = append(ev.Shadowed, engine.Shadowed{Rule: string(s.Rule), By: string(s.By), Count: uint64(s.Count)})
		}
		a.findings(ctx, c, x.turn.Occurrences)
		a.findings(ctx, c, x.turn.Observed)
		if x.policy.Engine.Observer() != nil {
			ev.ObservedFindings = uint64(len(x.turn.Observed))
			if x.observeFailed {
				ev.Coverage.ObserveSkipped = 1
			}
		}
	}
	if x.status == "blocked" && a.keepOriginals() && f.Response != nil {
		c.bodies.ClientResponse = bufferedBody(f.Response.Body, "")
	}
	if c.received != nil {
		c.bodies.ReceivedResponse = c.received.body(1 << 62)
	}
	if c.client != nil {
		c.bodies.ClientResponse = c.client.body(written)
	} else if !complete {
		if c.clientEncoded {
			c.bodies.ClientResponse = engine.CapturedBody{}
		} else if b := c.bodies.ClientResponse; b.Available && written < int64(len(b.Body)) {
			c.bodies.ClientResponse = textBody(b.Body[:written], true)
		}
	}
	if c.wire != nil {
		a.findings(ctx, c, c.wire.ConfirmedThrough(int(written)))
		ev.Partial = ev.Partial || c.wire.Incomplete()
	} else {
		for _, hit := range c.responseHits {
			if complete || !c.clientEncoded && int64(hit.Result.End) <= written {
				a.findings(ctx, c, []domain.Occurrence{hit})
			}
		}
	}
	if c.requestBytes != nil {
		c.bodies.OriginalRequest.TotalBytes, c.bodies.OriginalRequest.TotalBytesKnown = uint64(*c.requestBytes), true
	}
	ev.Delivery = engine.Delivery{WrittenBytes: uint64(max(written, 0)), WrittenBytesKnown: true}
	ev.Capture = &c.bodies
	_ = a.events.Emit(journal.WithExchange(ctx, &c.exchange), c.event)
}
