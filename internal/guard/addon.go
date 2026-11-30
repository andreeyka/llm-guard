package guard

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"github.com/andreeyka/llm-guard/console/endpoints"
	"github.com/andreeyka/llm-guard/console/rulesmgr"
	"github.com/andreeyka/llm-guard/engine/domain"
	"github.com/andreeyka/llm-guard/engine/maskcore"
	"github.com/andreeyka/llm-guard/engine/protocol"
	"github.com/andreeyka/llm-guard/engine/state"
	"github.com/lqqyt2423/go-mitmproxy/proxy"
	"io"
	"llm-guard/internal/config"
	"log/slog"
	"strconv"
	"strings"
	"sync"
	"time"
)

type Addon struct {
	cache *maskcore.Cache
	proxy.BaseAddon
	cfg     config.Config
	rules   *rulesmgr.Manager
	history state.History
	key     domain.SessionKey
	flows   sync.Map
}
type activeFlow struct {
	audit          *capturedFlow
	status, reason string
	ctx            context.Context
	cancel         context.CancelFunc
	streamType     string
	turn           maskcore.Turn
	policy         *rulesmgr.Snapshot
	endpoint       endpoints.Entry
	scope          state.Scope
	format         domain.WireFormat
	keep           bool
	renewParent    string
	ancestor       state.Snapshot
	admitted       bool
	id             string
	stream         bool
	responsesJSON  bool
	observeFailed  bool
	// websocket marks an upgrade, decided entirely at the request headers.
	websocket bool
}

// StyleFor is the replacement style the configuration asks for.
func StyleFor(cfg config.Config) maskcore.Style {
	return maskcore.Style{Aliases: cfg.MaskStyle == config.MaskStyleEnhanced, AliasDomain: cfg.MaskDomain}
}

func New(cfg config.Config, rules *rulesmgr.Manager, h state.History, key domain.SessionKey) *Addon {
	a := &Addon{cfg: cfg, rules: rules, history: h, key: key}
	if cfg.Unsupported == config.UnsupportedPass {
		slog.Warn("on_unsupported: pass forwards every request that cannot be masked to the provider unmasked")
	}
	if cfg.Cache != nil && cfg.Mode == "mask" {
		a.cache = maskcore.NewCache(maskcore.CacheLimits(*cfg.Cache), time.Now)
	}
	return a
}

// Close releases the in-memory performance cache when the proxy shuts down.
func (a *Addon) Close() {
	if a.cache != nil {
		a.cache.Close()
	}
}
func (a *Addon) flow(f *proxy.Flow) *activeFlow {
	v, ok := a.flows.Load(f)
	if !ok {
		return nil
	}
	return v.(*activeFlow)
}
func flowContext(f *proxy.Flow) context.Context {
	if r := f.Request.Raw(); r != nil {
		return r.Context()
	}
	return context.Background()
}
func (a *Addon) Requestheaders(f *proxy.Flow) {
	r := f.Request
	if a.cfg.Bypassed(r.URL.Hostname()) {
		return
	}
	// Whether an operation is protected is decided here, before the body is
	// read: a registered endpoint, or a compatible AI path on any host, and a
	// method the registry inspects. From now on every failure goes through
	// unsupported.
	upgrade := websocketUpgrade(r.Header)
	policy := a.rules.Snapshot()
	endpoint, known := policy.Endpoints.Match(r.URL)
	if path, compatible := policy.Endpoints.Compatible(r.URL); !known && compatible {
		endpoint, known = path, true
	} else if known && endpoint.Format == "auto" && compatible {
		endpoint.Format = path.Format
	}
	if !known || !upgrade && !policy.Endpoints.Inspects(r.Method, requestHasBody(r)) {
		return
	}
	ctx, cancel := context.WithCancel(context.WithoutCancel(flowContext(f)))
	turn := maskcore.Turn{Key: a.key, Endpoint: cmp.Or(endpoint.ID, endpoints.CompatibleID), Style: StyleFor(a.cfg)}
	a.flows.Store(f, &activeFlow{policy: policy, endpoint: endpoint, turn: turn, ctx: ctx, cancel: cancel, websocket: upgrade})
	if done := f.Done(); done != nil {
		go func() {
			select {
			case <-done:
				a.release(f)
			case <-ctx.Done():
			}
		}()
	}
	if upgrade {
		// Messages of a WebSocket session are not masked. The upgrade to a
		// registered endpoint is an unsupported request like any other.
		a.unsupported(f, "websocket_unsupported")
	}
}
func (a *Addon) pass(f *proxy.Flow, reason string) {
	if x := a.flow(f); x != nil && reason != "" && x.audit != nil {
		x.audit.event.Partial = true
		x.reason = reason
	}
	a.release(f)
	if reason != "" {
		slog.Info("request passed without processing", "reason", reason)
	}
}
func (a *Addon) RequestError(f *proxy.Flow, _ error) { a.release(f) }
func (a *Addon) StreamRequestModifier(f *proxy.Flow, r io.Reader) io.Reader {
	if f.Stream && a.flow(f) != nil {
		a.unsupported(f, "body_limit")
	}
	return r
}
func (a *Addon) Request(f *proxy.Flow) {
	active := a.flow(f)
	if active == nil {
		return
	}
	req := f.Request
	if active.endpoint.Support == "unsupported" {
		a.unsupported(f, "unsupported_operation")
		return
	}
	if !jsonMedia(req.Header) {
		a.unsupported(f, "unsupported_media_type")
		return
	}
	body, e := decode(req.Body, req.Header.Get("Content-Encoding"), a.cfg.MaxBodyBytes)
	if e != nil {
		reason := "invalid_encoding"
		switch {
		case errors.Is(e, errBodyLimit):
			reason = "body_limit"
		case errors.Is(e, errUnknownEncoding):
			reason = "unsupported_encoding"
		}
		a.unsupported(f, reason)
		return
	}
	if active.audit != nil {
		active.audit.requestBytes = new(int64(len(body)))
	}
	var meta inputMeta
	if json.Unmarshal(body, &meta) != nil {
		a.unsupported(f, "invalid_json")
		return
	}
	format, reason := route(active.endpoint, req.Header, meta, a.cfg.Intercept.Sniff)
	if format == "" {
		a.unsupported(f, reason)
		return
	}
	active.format = format
	active.stream = meta.Stream || strings.HasSuffix(req.URL.Path, ":streamGenerateContent")
	if active.stream && a.cfg.Mode == "mask" {
		doc, e := protocol.PrepareRequestDocument(body)
		if e != nil {
			a.unsupported(f, "invalid_document")
			return
		}
		if supported, _ := doc.MaskedStreamSupport(format); !supported {
			a.unsupported(f, "unsupported_stream")
			return
		}
		active.responsesJSON = format == domain.WireFormatOpenAIResponses && doc.ResponsesJSONOutput()
	}
	ctx := flowContext(f)
	work := a.cfg.Work
	if work == (domain.WorkPolicy{}) {
		work = domain.DefaultWorkPolicy()
	}
	limits := work.Limits(len(body))
	budget, err := domain.NewWorkBudget(limits)
	if err != nil {
		a.unsupported(f, "invalid_work_limits")
		return
	}
	active.turn.Budget = budget
	active.turn.Cache = a.cache
	active.turn.Revision = active.policy.Revision
	active.scope = a.scope(f, format)
	parent := ""
	if active.scope.Client != "" && a.cfg.Mode == "mask" {
		switch format {
		case domain.WireFormatOpenAIResponses:
			active.keep = meta.Store == nil || *meta.Store
			parent = meta.Previous
		case domain.WireFormatClaude:
			active.keep = meta.Thread.Type == "create" || meta.Thread.Type == "continue"
			if meta.Thread.Type == "continue" {
				parent = meta.Thread.Previous
			}
		}
	}
	if parent != "" {
		s, ok, e := a.history.Load(ctx, active.scope, parent)
		if e != nil {
			a.unsupported(f, "history_unavailable")
			return
		}
		if ok {
			active.turn.Snapshot = s
			if !active.keep {
				active.renewParent = parent
				active.ancestor = s
			}
		}
	}
	if a.cfg.Mode == "observe" {
		hits, shadowed, err := active.turn.Observe(ctx, active.policy.Engine, format, body)
		if err != nil {
			a.unsupported(f, "unsupported_or_observe_failed")
			return
		}
		if active.audit != nil {
			active.audit.requestFindings = new(int64(len(hits)))
		}
		active.status = "clean"
		if len(hits) > 0 {
			active.status = "observed"
		}
		active.turn.Occurrences, active.turn.Shadowed = hits, shadowed
		a.observeRules(ctx, active, format, body, limits)
		return
	}
	stage := active.turn
	defer stage.DiscardCache()
	masked, e := stage.Mask(ctx, active.policy.Engine, domain.Mode(a.cfg.Mode), format, body)
	if e != nil {
		reason := "unsupported_or_mask_failed"
		var de *domain.Error
		if errors.As(e, &de) {
			reason = string(de.Code)
		}
		a.unsupported(f, reason)
		return
	}

	if active.audit != nil {
		active.audit.requestFindings = new(int64(len(stage.Occurrences)))
	}
	active.status = "clean"
	if !bytes.Equal(masked, body) {
		if signedBody(req) {
			a.unsupported(f, "signed_body")
			return
		}
		wire, e := encode(masked, req.Header.Get("Content-Encoding"))
		if e != nil {
			a.unsupported(f, "encoding_failed")
			return
		}
		active.status = "masked"
		if a.cfg.Mode == "redact" {
			active.status = "redacted"
		}
		if ctx.Err() != nil {
			a.unsupported(f, "unsupported_or_mask_failed")
			return
		}
		req.Body = wire
		req.Header.Set("Content-Length", strconv.Itoa(len(wire)))
	}
	stage.PublishCache()
	active.turn = stage
	active.admitted = true
	a.observeRules(ctx, active, format, body, limits)
}

// observeRules records what the rules in observe mode find in the original
// request. A failure only loses the observation; the request goes on as is.
func (a *Addon) observeRules(ctx context.Context, active *activeFlow, format domain.WireFormat, body []byte, limits domain.WorkLimits) {
	observer := active.policy.Engine.Observer()
	if observer == nil {
		return
	}
	hits, err := active.turn.ObserveRules(ctx, observer, format, body, limits)
	if err != nil {
		slog.Debug("observe-mode rules skipped", "error", err)
		active.observeFailed = true
		return
	}
	active.turn.Observed = hits
}
func (a *Addon) Response(f *proxy.Flow) {
	x := a.flow(f)
	if x == nil || !x.admitted || a.cfg.Mode != "mask" {
		return
	}
	res := f.Response
	if res.StatusCode < 200 || res.StatusCode >= 300 || !jsonMedia(res.Header) {
		a.pass(f, "")
		return
	}
	b, e := decode(res.Body, res.Header.Get("Content-Encoding"), a.cfg.MaxBodyBytes)
	if e != nil {
		a.pass(f, "uninspected_response")
		return
	}
	original, hits, e := protocol.DemaskObserved(x.ctx, b, x.format, &x.turn)
	if e != nil {
		slog.Debug("response restoration failed", "error", e, "context", flowContext(f).Err())
		a.pass(f, "unsupported_response")
		return
	}
	if !bytes.Equal(b, original) {
		wire, e := encode(original, res.Header.Get("Content-Encoding"))
		if e != nil {
			a.pass(f, "encoding_failed")
			return
		}
		res.Body = wire
		res.Header.Set("Content-Length", strconv.Itoa(len(wire)))
	}
	if x.audit != nil {
		x.audit.responseHits = hits
	}
	if x.keep || x.renewParent != "" {
		var m struct {
			ID, Status string
			Stop       string `json:"stop_reason"`
		}
		if json.Unmarshal(b, &m) == nil && (x.format == domain.WireFormatOpenAIResponses && m.Status == "completed" || x.format == domain.WireFormatClaude && m.Stop != "" && m.Stop != "refusal") {
			x.id = m.ID
		}
	}
}
func (a *Addon) complete(f *proxy.Flow, x *activeFlow) {
	if a.flow(f) != x {
		return
	}
	defer a.release(f)
	if x.id == "" {
		return
	}
	var err error
	switch {
	case x.keep:
		err = a.history.Save(x.ctx, x.scope, x.id, x.turn.Snapshot)
	case x.renewParent != "":
		err = a.history.Renew(x.ctx, x.scope, x.renewParent, x.id, x.ancestor)
	}
	if err != nil {
		slog.Warn("could not update completed response history")
	}
}

type completionReader struct {
	r          io.Reader
	complete   func()
	pendingEOF bool
}

func (r *completionReader) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if r.pendingEOF {
		if r.complete != nil {
			r.complete()
			r.complete = nil
		}
		return 0, io.EOF
	}
	n, e := r.r.Read(p)
	if e == io.EOF {
		r.pendingEOF = true
		if n > 0 {
			return n, nil
		}
		return r.Read(p)
	}
	return n, e
}
func (a *Addon) StreamResponseModifier(f *proxy.Flow, r io.Reader) io.Reader {
	x := a.flow(f)
	if x == nil || !x.admitted {
		return r
	}
	if x.streamType != "" {
		return a.streamResponse(f, x, r)
	}
	if !f.Stream && x.id != "" {
		reader := bytes.NewReader(f.Response.Body)
		f.Response.Body = nil
		return &completionReader{r: reader, complete: func() { a.complete(f, x) }}
	}
	return r
}

func (a *Addon) release(f *proxy.Flow) {
	if v, ok := a.flows.LoadAndDelete(f); ok {
		v.(*activeFlow).cancel()
	}
}
