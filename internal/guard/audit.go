package guard

import (
	"bytes"
	"context"
	"github.com/andreeyka/llm-guard/console/journal"
	"github.com/andreeyka/llm-guard/engine/detect"
	"github.com/andreeyka/llm-guard/engine/domain"
	"github.com/andreeyka/llm-guard/engine/maskcore"
	"github.com/andreeyka/llm-guard/engine/protocol"
	"github.com/lqqyt2423/go-mitmproxy/proxy"
	"io"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"
)

// Audited records a flow after the proxy has finished writing it.
type Audited struct {
	*Addon
	writer    *journal.Writer
	originals bool
	bodies    bool
	pending   sync.Map
}

// WithJournal records each AI exchange. Without bodies no request or response
// text is buffered, so the journal costs only metadata per exchange.
func WithJournal(a *Addon, w *journal.Writer, originals, bodies bool) *Audited {
	return &Audited{Addon: a, writer: w, originals: originals, bodies: bodies}
}

// keepOriginals reports whether unmasked texts are buffered for the journal.
func (a *Audited) keepOriginals() bool { return a.originals && a.bodies }

type capturedFlow struct {
	captureOriginals          bool
	x                         *activeFlow
	record                    journal.Record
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
func (c *capture) body(limit int64) journal.Body {
	c.mu.Lock()
	defer c.mu.Unlock()
	n := min(limit, c.n)
	b := c.buf.Bytes()[:min(n, int64(c.buf.Len()))]
	return textBody(b, n > int64(len(b)))
}
func textBody(b []byte, truncated bool) journal.Body {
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
		return journal.Body{}
	}
	return journal.Body{Text: string(b), Available: true, Truncated: truncated}
}

// privateCopy keeps a sent body in a journal that stores no originals only
// when no rule finds anything in it. A truncated body is never kept.
func privateCopy(ctx context.Context, engine *detect.Engine, b journal.Body, turn *maskcore.Turn) journal.Body {
	if !b.Available || b.Truncated || !maskcore.RevealsNothing(ctx, engine, []byte(b.Text), turn, 2*journal.BodyLimit) {
		return journal.Body{}
	}
	return b
}
func bufferedBody(b []byte, enc string) journal.Body {
	if enc == "" || enc == "identity" {
		return textBody(b, false)
	}
	d, err := decoder(enc, bytes.NewReader(b))
	if err != nil {
		return journal.Body{}
	}
	defer d.Close()
	v, err := io.ReadAll(io.LimitReader(d, journal.BodyLimit+1))
	if err != nil {
		return journal.Body{}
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
	r := journal.Record{ID: id, Started: f.StartTime, Mode: a.cfg.Mode, Method: f.Request.Method, Revision: x.policy.Revision, Endpoint: x.turn.Endpoint}
	if a.cfg.Mode == "mask" {
		r.MaskStyle = a.cfg.MaskStyle
	}
	if a.originals {
		r.Path = f.Request.URL.EscapedPath()
	}
	c := &capturedFlow{x: x, record: r}
	c.captureOriginals = a.keepOriginals()
	x.audit = c
	a.pending.Store(f, c)
	if x.websocket {
		// The upgrade was decided with the headers and no request or
		// delivery callback follows it. A passed session is never inspected.
		c.record.Partial = x.status == "passed"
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
	c.record.RequestProcessingNS = &elapsed
	// Unsupported operations can be decided before the decoder is called.
	if c.record.RequestBodyBytes == nil && (enc == "" || enc == "identity") {
		c.record.RequestBodyBytes = new(int64(len(before)))
	}
	if a.keepOriginals() {
		c.record.OriginalRequest = bufferedBody(before, enc)
	}
	if c.x.status != "blocked" && a.bodies && (a.originals || c.x.admitted) {
		c.record.SentRequest = bufferedBody(f.Request.Body, enc)
		if !a.originals {
			c.record.SentRequest = privateCopy(flowContext(f), c.x.policy.Engine, c.record.SentRequest, &c.x.turn)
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
		c.record.ReceivedResponse = bufferedBody(f.Response.Body, enc)
	}
	a.Addon.Response(f)
	c.clientEncoded = enc != "" && enc != "identity"
	if a.keepOriginals() {
		c.record.ClientResponse = bufferedBody(f.Response.Body, enc)
	}
}
func (a *Audited) StreamResponseModifier(f *proxy.Flow, r io.Reader) io.Reader {
	c := a.capture(f)
	if c == nil || (!c.x.known && c.x.format == "") || !f.Stream {
		return a.Addon.StreamResponseModifier(f, r)
	}
	restoring := c.x.streamType != ""
	if !restoring && c.x.admitted && a.cfg.Mode == "mask" && f.Response.StatusCode >= 200 && f.Response.StatusCode < 300 {
		c.record.Partial = true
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
func (a *Audited) addHits(r *journal.Record, hits []domain.Occurrence) {
	originals := a.originals
	for _, o := range hits {
		if len(r.Hits) >= journal.HitLimit {
			r.Partial = true
			return
		}
		h := journal.Hit{ID: o.ID, Direction: o.Direction, RuleID: string(o.RuleID), Revision: r.Revision, Type: string(o.Type), Replacement: string(o.Replacement), Start: int(o.Source.Start), End: int(o.Source.End), OutputStart: int(o.Result.Start), OutputEnd: int(o.Result.End), DecodedStart: int(o.Decoded.Start), DecodedEnd: int(o.Decoded.End), Frames: o.Frames}
		if r.Status == "observed" && o.Direction == "request" {
			h.OutputStart, h.OutputEnd = h.Start, h.End
		}
		if o.Observed {
			h.Observed, h.CoveredBy = true, string(o.CoveredBy)
			h.OutputStart, h.OutputEnd = 0, 0
		}
		if v := o.Original.Reveal(); v != "" {
			h.Value = a.writer.Fingerprint(v)
		}
		if originals {
			h.Original = o.Original.Reveal()
			h.Path = o.Path
		}
		for _, s := range o.SourceParts {
			h.SourceParts = append(h.SourceParts, journal.Span{Start: int(s.Start), End: int(s.End)})
		}
		if len(h.Frames) > 0 {
			h.Frame = h.Frames[0]
		}
		if o.Origin != nil {
			h.SourceID = o.Origin.OccurrenceID
			h.SourceFlowID = o.Origin.ExchangeID
			if o.Direction == "response" && o.Origin.RuleVersion != "" {
				h.Revision = o.Origin.RuleVersion
			}
		}
		r.Hits = append(r.Hits, h)
	}
}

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
	r := c.record
	r.Finished = time.Now()
	r.Format = string(x.format)
	r.Status = x.status
	r.Reason = x.reason
	r.Partial = r.Partial || !complete
	if r.Status == "" {
		r.Status = "passed"
		r.Reason = "request_interrupted"
		r.Partial = true
	}
	r.RuleYAML = make(map[string]string, len(x.policy.RuleYAML))
	for id, src := range x.policy.RuleYAML {
		r.RuleYAML[string(id)] = src
	}
	if c.request != nil {
		r.OriginalRequest = c.request.body(1 << 62)
		r.SentRequest = r.OriginalRequest
	}
	if c.requestSize != nil {
		r.RequestBodyBytes = c.requestSize.complete.Load()
	}
	if !c.upstream {
		r.SentRequest = journal.Body{}
	} else {
		r.Shadowed = x.turn.Shadowed
		a.addHits(&r, x.turn.Occurrences)
		a.addHits(&r, x.turn.Observed)
		if x.policy.Engine.Observer() != nil {
			r.ObservedFindings = new(int64(len(x.turn.Observed)))
			r.ObserveSkipped = x.observeFailed
		}
	}
	if x.status == "blocked" && a.keepOriginals() && f.Response != nil {
		r.ClientResponse = bufferedBody(f.Response.Body, "")
	}
	if c.received != nil {
		r.ReceivedResponse = c.received.body(1 << 62)
	}
	if c.client != nil {
		r.ClientResponse = c.client.body(written)
	} else if !complete {
		if c.clientEncoded {
			r.ClientResponse = journal.Body{}
		} else if r.ClientResponse.Available && written < int64(len(r.ClientResponse.Text)) {
			r.ClientResponse = textBody([]byte(r.ClientResponse.Text)[:written], true)
		}
	}
	if c.wire != nil {
		a.addHits(&r, c.wire.ConfirmedThrough(int(written)))
		r.Partial = r.Partial || c.wire.Incomplete()
	} else {
		for _, hit := range c.responseHits {
			if complete || !c.clientEncoded && int64(hit.Result.End) <= written {
				a.addHits(&r, []domain.Occurrence{hit})
			}
		}
	}
	a.writer.TryRecord(r)
}
