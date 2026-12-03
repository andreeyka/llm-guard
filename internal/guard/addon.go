package guard

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/andreeyka/llm-guard/console/endpoints"
	"github.com/andreeyka/llm-guard/console/journal"
	"github.com/andreeyka/llm-guard/console/policyctl"
	"github.com/andreeyka/llm-guard/engine"
	"github.com/lqqyt2423/go-mitmproxy/proxy"
	"llm-guard/internal/config"
)

// Addon is the proxy host of the masking engine. It admits AI requests by
// address and headers, maps every admitted HTTP exchange onto an
// engine.Exchange and carries out the engine's decisions on the wire. What is
// sensitive, masking, restoration, history and events belong to the engine;
// the addon owns transport, content codings and the on_unsupported policy.
// The policy of every exchange is selected per request by the published
// bundle's router (endpoint, host, operation) and runs on that route's
// engine; mode and security switch at runtime without a restart.
type Addon struct {
	proxy.BaseAddon
	cfg     config.Config
	catalog *endpoints.Catalog
	engines *policyctl.Engines
	journal engine.EventSink
	capture engine.CapturePolicy
	flows   sync.Map
}

// Services are the host-owned dependencies the addon hands to the engine.
type Services struct {
	// State keeps replacement history for continuations. It is used only
	// with trusted_client: without a trusted client continuity is off and a
	// continuation is refused (missing_parent).
	State engine.StateStore
	// Journal receives one final event per exchange; nil records nothing.
	Journal       engine.EventSink
	Fingerprinter engine.Fingerprinter
	// Capture limits what events carry; the zero value carries metadata only.
	Capture engine.CapturePolicy
}

// New starts the engines of the controller's current bundle and installs
// itself as the controller's publisher, so every later bundle (console
// edits, TTL expiry, rule-set updates) reaches new exchanges at once. key is
// the 32-byte marker key: it is always set, so switching to mask mode at
// runtime needs no restart. catalog is the endpoint table.
func New(cfg config.Config, ctl *policyctl.Controller, catalog *endpoints.Catalog, key []byte, s Services) (*Addon, error) {
	a := &Addon{cfg: cfg, catalog: catalog, journal: s.Journal, capture: s.Capture}
	if catalog == nil {
		return nil, errors.New("guard: an endpoint catalog is required")
	}
	deps := engine.Dependencies{Fingerprinter: s.Fingerprinter}
	if cfg.TrustedClient != "" {
		deps.State = s.State
	}
	if s.Journal != nil {
		deps.Events = hostEvents{a}
	}
	if len(key) != 32 {
		return nil, errors.New("the marker key must be 32 bytes")
	}
	deps.Keys = markerKey(key)
	var opts engine.Options
	if c := cfg.Cache; c != nil {
		opts.Cache = engine.CacheOptions{MaxBytes: uint64(c.MaxBytes), MaxEntries: uint64(c.MaxEntries), TTL: c.TTL}
	}
	b := ctl.Current()
	var err error
	if a.engines, err = policyctl.NewEngines(b, opts, deps); err != nil {
		return nil, err
	}
	ctl.SetPublisher(a.Publish)
	if b.Security.OnUnsupported == "pass" {
		warnPass()
	}
	return a, nil
}

func warnPass() {
	slog.Warn("on_unsupported: pass forwards every request that cannot be masked to the provider unmasked")
}

// Close stops admission and releases the engine caches when the proxy shuts down.
func (a *Addon) Close() {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = a.engines.Close(ctx)
}

// flow is the host state of one admitted HTTP exchange.
type flow struct {
	bundle   *policyctl.CompiledBundle // the bundle published when the flow was admitted
	adm      policyctl.Admission       // the exchange and the policy it runs (Begin)
	route    engine.RouteContext       // what selects the flow's policy
	endpoint endpoints.Entry
	ctx      context.Context // outlives the client request until release
	cancel   context.CancelFunc
	corr     engine.Correlation
	// socket is the protocol of an admitted WebSocket session: the relay
	// (WebSocketRelay) takes the flow over and masks its messages.
	socket *endpoints.WebSocket

	exchange   *engine.Exchange
	format     engine.Format
	forwarded  bool   // the exchange's output went upstream: the response is the engine's
	streamType string // Content-Type of a restored event stream
	// identity reports that the client receives exactly the engine output,
	// so written bytes are engine output coordinates.
	identity bool

	status, reason string
	partial        bool // the host delivered a response the engine did not see
	record         journal.Exchange
	original       []byte // decoded request, kept only for a refusal record with originals
	requestBytes   *uint64
	requestSize    *requestSizeReader
	processing     *time.Duration
}

func (a *Addon) flow(f *proxy.Flow) *flow {
	v, ok := a.flows.Load(f)
	if !ok {
		return nil
	}
	return v.(*flow)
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
	catalog := a.catalog
	endpoint, known := catalog.Match(r.URL)
	if path, compatible := catalog.Compatible(r.URL); !known && compatible {
		endpoint, known = path, true
	} else if known && endpoint.Format == "auto" && compatible {
		endpoint.Format = path.Format
		endpoint.Stream = endpoint.Stream || path.Stream
	}
	// On a provider host, an operation the registry does not list is
	// refused when it carries a body or opens a WebSocket session, unless
	// the registry names it among the uninspected operations.
	unregistered := !known && (upgrade || requestHasBody(r)) && catalog.Unregistered(r.URL, r.Method)
	if unregistered {
		endpoint, known = endpoints.Entry{ID: endpoints.UnregisteredID}, true
	}
	if !known || !upgrade && !catalog.Inspects(r.Method, requestHasBody(r)) {
		return
	}
	ctx, cancel := context.WithCancel(context.WithoutCancel(flowContext(f)))
	fl := &flow{bundle: a.bundle(), endpoint: endpoint, ctx: ctx, cancel: cancel}
	if f.Id.ID() != 0 || f.Id.Version() != 0 {
		fl.corr.ExchangeID = f.Id.String()
	}
	fl.record = journal.Exchange{Started: f.StartTime, Method: r.Method, Path: r.URL.EscapedPath(), Endpoint: endpointID(endpoint)}
	fl.route = engine.RouteContext{EndpointID: fl.record.Endpoint, Host: strings.ToLower(r.URL.Hostname()), Operation: string(cmp.Or(endpoint.Operation, engine.Generate))}
	a.flows.Store(f, fl)
	if done := f.Done(); done != nil {
		go func() {
			select {
			case <-done:
				a.finish(f, engine.Delivery{Outcome: engine.DeliveryCanceled})
			case <-ctx.Done():
			}
		}()
	}
	switch {
	case unregistered:
		a.unsupported(f, reasonUnregistered)
	case endpoint.Support == endpoints.SupportFiles:
		a.fileOperation(f, fl)
	case endpoint.Telemetry && fl.bundle.Security.Telemetry == config.TelemetryDrop:
		a.dropTelemetry(f, fl)
	case endpoint.Telemetry && fl.bundle.Security.Telemetry == config.TelemetryBlock:
		a.blockTelemetry(f, fl)
	case !upgrade:
		return
	}
	if !upgrade {
		// A refusal is answered now; a request passed by policy goes on
		// without masking. FlowFinished journals either.
		return
	}
	if fl.status != "" {
		a.finish(f, upgradeDelivery(f))
		return
	}
	// A WebSocket session to an operation whose registry entry names a
	// protocol is relayed message by message (WebSocketRelay). Any other
	// upgrade is an unsupported request like any other, and no request or
	// delivery callback follows it.
	if proto, ok := catalog.WebSocket(endpoint); ok && endpoint.Support != "unsupported" {
		fl.socket = &proto
		return
	}
	a.unsupported(f, "websocket_unsupported")
	a.finish(f, upgradeDelivery(f))
}

// upgradeDelivery reports whether admission refused an unrelayed upgrade.
func upgradeDelivery(f *proxy.Flow) engine.Delivery {
	if f.Response != nil {
		return engine.Delivery{Outcome: engine.DeliveryRejected, StatusCode: f.Response.StatusCode}
	}
	return engine.Delivery{Outcome: engine.DeliverySucceeded}
}

// endpointID is the engine endpoint: the catalog ID, or the compatible
// endpoint for a compatible path outside the catalog.
func endpointID(e endpoints.Entry) string { return cmp.Or(e.ID, engine.CompatibleEndpoint) }

func (a *Addon) RequestError(f *proxy.Flow, _ error) {
	a.finish(f, engine.Delivery{Outcome: engine.DeliveryFailed})
}

func (a *Addon) StreamRequestModifier(f *proxy.Flow, r io.Reader) io.Reader {
	fl := a.flow(f)
	if fl == nil || !f.Stream {
		return r
	}
	if fl.status == "" {
		// A request already decided at its headers keeps its reason.
		a.unsupported(f, "body_limit")
	}
	if fl.status == statusBlocked || fl.status == statusDropped || r == nil || a.journal == nil {
		return r
	}
	// A body forwarded unread is measured for the journal only as it
	// streams by, and only without a content coding.
	if cs, err := codings(f.Request.Header); err == nil && len(cs) == 0 {
		fl.requestSize = &requestSizeReader{src: r}
		return fl.requestSize
	}
	return r
}

func (a *Addon) Request(f *proxy.Flow) {
	fl := a.flow(f)
	if fl == nil || fl.status != "" {
		return
	}
	start := time.Now()
	defer func() { fl.processing = new(time.Since(start)) }()
	req := f.Request
	if fl.socket != nil {
		// An upgrade the transport did not hand to the relay is never
		// forwarded as plain HTTP.
		a.unsupported(f, "websocket_unsupported")
		return
	}
	if fl.endpoint.Support == "unsupported" {
		a.unsupported(f, "unsupported_operation")
		return
	}
	isGRPC := grpcMedia(req.Header)
	isProto := protoMedia(req.Header)
	isJSON := jsonMedia(req.Header)
	if isGRPC || isProto {
		if !isOTLPFormat(fl.endpoint.Format) {
			a.unsupported(f, "unsupported_media_type")
			return
		}
	} else if !isJSON {
		a.unsupported(f, "unsupported_media_type")
		return
	}

	var (
		cs             []string
		body           []byte
		docMediaType   string
		format         engine.Format
		meta           inputMeta
		grpcCompressed bool
		grpcEnc        string
	)
	if isGRPC {
		httpCS, e := codings(req.Header)
		if e != nil || len(httpCS) > 0 {
			reason := "unsupported_encoding"
			if e != nil && !errors.Is(e, errUnknownEncoding) {
				reason = "invalid_encoding"
			}
			a.unsupported(f, reason)
			return
		}
		var reason string
		body, grpcCompressed, grpcEnc, reason = unwrapUnaryGRPC(req.Body, req.Header, a.cfg.MaxBodyBytes)
		if reason != "" {
			a.unsupported(f, reason)
			return
		}
		fl.requestBytes = new(uint64(len(body)))
		docMediaType = "application/x-protobuf"
		format = fl.endpoint.Format
	} else {
		var e error
		cs, e = codings(req.Header)
		if e == nil && len(cs) == 0 {
			fl.requestBytes = new(uint64(len(req.Body)))
		}
		if e == nil {
			body, e = decode(req.Body, cs, a.cfg.MaxBodyBytes)
		}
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
		fl.requestBytes = new(uint64(len(body)))
		if isProto {
			docMediaType = "application/x-protobuf"
			format = fl.endpoint.Format
		} else {
			if a.capture.Mode == engine.CaptureOriginals {
				fl.original = body
			}
			if fl.endpoint.Format == engine.JSON {
				trimmed := bytes.TrimSpace(body)
				if len(trimmed) == 0 || (trimmed[0] != '{' && trimmed[0] != '[') || !json.Valid(body) {
					a.unsupported(f, "invalid_json")
					return
				}
			} else if isOTLPFormat(fl.endpoint.Format) {
				trimmed := bytes.TrimSpace(body)
				if len(trimmed) == 0 || trimmed[0] != '{' || !json.Valid(body) {
					a.unsupported(f, "invalid_json")
					return
				}
			} else if json.Unmarshal(body, &meta) != nil {
				a.unsupported(f, "invalid_json")
				return
			}
			var reason string
			format, reason = route(fl.endpoint, req.Header, meta, a.cfg.Intercept.Sniff)
			if format == "" {
				a.unsupported(f, reason)
				return
			}
		}
	}
	fl.format = format
	streaming := meta.Stream || fl.endpoint.Stream
	if fault := a.begin(f, fl, streaming); fault != nil {
		a.unsupported(f, fault.Code)
		return
	}
	// The exchange captures the request from now on.
	fl.original = nil
	res := fl.exchange.Mask(withFlow(flowContext(f), fl), engine.Document{Format: format, Operation: cmp.Or(fl.endpoint.Operation, engine.Generate), MediaType: docMediaType, Body: body})
	if reason, ok := a.masked(fl, res); !ok {
		a.unsupported(f, reason)
		return
	}
	if res.Changed {
		if signedBody(req) {
			a.unsupported(f, "signed_body")
			return
		}
		if isGRPC {
			wire, e := wrapUnaryGRPC(res.Body, grpcCompressed, grpcEnc)
			if e != nil {
				a.unsupported(f, "encoding_failed")
				return
			}
			req.Body = wire
			if req.Header.Get("Content-Length") != "" {
				req.Header.Set("Content-Length", strconv.Itoa(len(wire)))
			}
		} else {
			wire, e := encode(res.Body, cs)
			if e != nil {
				a.unsupported(f, "encoding_failed")
				return
			}
			req.Body = wire
			setCodings(req.Header, cs)
			req.Header.Set("Content-Length", strconv.Itoa(len(wire)))
		}
	}
	fl.forwarded = true
}

// masked records the journal status of a Mask result the host may forward
// (forwardable), or names the reason a refused one cannot be forwarded.
func (a *Addon) masked(fl *flow, res engine.RequestResult) (string, bool) {
	switch {
	case !forwardable(fl.mode(), res):
	case res.Action == engine.ForwardProtected:
		fl.status = statusClean
		if res.Changed {
			fl.status = statusMasked
			if fl.mode() == engine.RedactMode {
				fl.status = statusRedacted
			}
		}
		return "", true
	default:
		// Clean when the final event reports no findings (hostEvents).
		fl.status = statusObserved
		return "", true
	}
	reason := "unsupported_or_mask_failed"
	if res.Fault != nil {
		reason = res.Fault.Code
		if reason == engine.CodeWorkBudget {
			slog.Info("masking work limit reached", "counter", res.Fault.Reason)
		}
	}
	return reason, false
}

// forwardable checks a Mask result at the host boundary: only a complete,
// faultless ForwardProtected, or ForwardObserved in observe mode, may leave
// the proxy. Anything else, unknown actions included, is a refusal. mode is
// the mode of the policy the exchange pinned.
func forwardable(mode engine.Mode, r engine.RequestResult) bool {
	if r.Fault != nil || !r.Coverage.Complete {
		return false
	}
	switch r.Action {
	case engine.ForwardProtected:
		return mode != engine.ObserveMode
	case engine.ForwardObserved:
		return mode == engine.ObserveMode && !r.Changed
	}
	return false
}

// begin opens the exchange on the current bundle: scope, endpoint and
// declared streaming come from HTTP, never from the body.
func (a *Addon) begin(f *proxy.Flow, fl *flow, streaming bool) *engine.Fault {
	r := engine.BeginRequest{Scope: a.scope(f.Request, fl.format, a.catalog), Correlation: fl.corr, Format: fl.format, Operation: cmp.Or(fl.endpoint.Operation, engine.Generate),
		EndpointID: fl.record.Endpoint, Streaming: streaming}
	return a.beginWith(flowContext(f), fl, r)
}

// beginWith opens the exchange of a flow on the engine of the policy its
// route selects in the current bundle.
func (a *Addon) beginWith(ctx context.Context, fl *flow, r engine.BeginRequest) *engine.Fault {
	adm, fault := a.engines.Begin(ctx, fl.route, r)
	if fault != nil {
		return fault
	}
	fl.adm, fl.exchange = adm, adm.Exchange
	return nil
}

func (a *Addon) Response(f *proxy.Flow) {
	fl := a.flow(f)
	if fl == nil || !fl.forwarded {
		return
	}
	res := f.Response
	cs, e := codings(res.Header)
	var body []byte
	if e == nil {
		body, e = decode(res.Body, cs, a.cfg.MaxBodyBytes)
	}
	if e != nil {
		fl.degrade("uninspected_response")
		return
	}
	info := engine.ResponseInfo{Format: fl.format, StatusCode: res.StatusCode, Framing: engine.Auto, MediaType: res.Header.Get("Content-Type")}
	r := fl.exchange.Restore(withFlow(fl.ctx, fl), info, body)
	switch {
	case r.Action == engine.Deliver && r.Fault == nil:
		fl.identity = len(cs) == 0
		if !r.Changed {
			return
		}
		wire, e := encode(r.Body, cs)
		if e != nil {
			a.abort(f, fl, "encoding_failed")
			return
		}
		res.Body = wire
		setCodings(res.Header, cs)
		res.Header.Set("Content-Length", strconv.Itoa(len(wire)))
	case r.Action == engine.PassUpstream && r.Partial && bytes.Equal(r.Body, body):
		// The upstream wire bytes stay as they are: they decode to exactly
		// the body the engine passes back.
		fl.identity = len(cs) == 0
		if r.Fault != nil {
			fl.reason = cmp.Or(fl.reason, r.Fault.Code)
		}
	default:
		reason := engine.CodeUnavailable
		if r.Fault != nil {
			reason = r.Fault.Code
		}
		a.abort(f, fl, reason)
	}
}

func (a *Addon) StreamResponseModifier(f *proxy.Flow, r io.Reader) io.Reader {
	fl := a.flow(f)
	if fl == nil || !fl.forwarded {
		return r
	}
	if fl.streamType != "" {
		return a.streamResponse(f, fl, r)
	}
	if f.Stream {
		// A response too large to buffer reaches the client as upstream
		// bytes; the engine never sees it.
		fl.degrade("uninspected_stream_response")
	}
	return r
}

// degrade records a response the host delivers without the engine.
func (fl *flow) degrade(reason string) {
	fl.partial, fl.identity = true, false
	fl.reason = cmp.Or(fl.reason, reason)
	slog.Info("response passed without processing", "reason", reason)
}

// FlowFinished is called synchronously after the final downstream write and
// flush: the delivery the engine finishes the exchange with.
func (a *Addon) FlowFinished(f *proxy.Flow, written int64, complete bool) {
	fl := a.flow(f)
	if fl == nil {
		return
	}
	d := engine.Delivery{Outcome: engine.DeliveryFailed}
	switch {
	case !fl.forwarded:
		d.Outcome = engine.DeliveryRejected
	case complete:
		d.Outcome = engine.DeliverySucceeded
	}
	if f.Response != nil {
		d.StatusCode = f.Response.StatusCode
	}
	if fl.forwarded && fl.identity && written >= 0 {
		d.WrittenBytes, d.WrittenBytesKnown = uint64(written), true
	}
	a.finish(f, d)
}

// finish ends a flow once: the exchange publishes history for a delivered
// response and reports its final event; a flow the engine never saw is
// reported by the host.
func (a *Addon) finish(f *proxy.Flow, d engine.Delivery) {
	v, ok := a.flows.LoadAndDelete(f)
	if !ok {
		return
	}
	fl := v.(*flow)
	defer fl.cancel()
	a.complete(fl, d)
}

// complete reports the end of a flow: the exchange publishes history for a
// delivered response and emits its final event; a flow the engine never saw
// is reported by the host. It returns the exchange's completion.
func (a *Addon) complete(fl *flow, d engine.Delivery) engine.Completion {
	ctx, cancel := context.WithTimeout(fl.ctx, finishTimeout)
	defer cancel()
	if fl.status == "" {
		fl.status, fl.reason, fl.partial = statusPassed, "request_interrupted", true
	}
	if fl.exchange == nil {
		a.refusal(ctx, fl, d)
		return engine.Completion{}
	}
	c := fl.exchange.Finish(withFlow(ctx, fl), d)
	if c.Fault != nil {
		slog.Warn("could not update completed response history", "reason", c.Fault.Code)
	}
	return c
}

// finishTimeout bounds history publication and the final event.
const finishTimeout = 5 * time.Second
