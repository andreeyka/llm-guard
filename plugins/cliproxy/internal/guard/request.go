package guard

import (
	"cmp"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"strconv"
	"time"

	"github.com/andreeyka/llm-guard/engine"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginabi"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginapi"
)

type routeRequest struct {
	pluginapi.ModelRouteRequest
	HostCallbackID string `json:"host_callback_id,omitempty"`
}

// route sends supported generation requests to our own executor. Everything
// else is left to the host (Handled=false) and is still masked or refused by
// intercept_before, which re-evaluates the same predicate: the before-hook
// cannot see the router decision (07 §3.1). count_tokens is never routed to
// self because CPA has no host.model.count_tokens callback (06 §2.3).
func (p *Plugin) route(_ context.Context, r routeRequest) (pluginapi.ModelRouteResponse, *pluginabi.Error) {
	if r.PluginID != "" {
		p.hostPluginID.Store(r.PluginID)
	}
	if _, ok := formatBySDK(r.SourceFormat); !ok {
		return pluginapi.ModelRouteResponse{}, nil
	}
	if op, ok := operationOf(r.Metadata); !ok || op != engine.Generate {
		return pluginapi.ModelRouteResponse{}, nil
	}
	p.counters.inc("routed")
	return pluginapi.ModelRouteResponse{Handled: true, TargetKind: pluginapi.ModelRouteTargetSelf}, nil
}

type interceptRequest struct {
	pluginapi.RequestInterceptRequest
	HostCallbackID string `json:"host_callback_id,omitempty"`
}

// interceptBefore admits every protected request. In the conservative
// scheme it masks here, so a request that never reaches our executor (our
// Handled=false, a router failure, a foreign router) still leaves masked
// (07 §1в). In strict mode it only verifies the host attestation and pins
// the policy; the executor masks.
//
// Trust boundary (review V5): masking here protects the body as it leaves
// this hook. Hooks of other trusted plugins that run later may still change
// it; only our own executor re-checks the payload (digest + Verify).
func (p *Plugin) interceptBefore(ctx context.Context, r interceptRequest) (pluginapi.RequestInterceptResponse, *pluginabi.Error) {
	wf, ok := formatBySDK(r.SourceFormat)
	if !ok {
		return p.refuse(genericRefusal, http.StatusUnsupportedMediaType, codeUnsupportedFmt, "llm-guard does not support this request protocol"), nil
	}
	att := attestationOf(r.Metadata)
	if att.present {
		p.attested.Store(true)
	}
	op, ok := operationOf(r.Metadata)
	if !ok {
		return p.refuse(wf.refusalBody, http.StatusNotImplemented, codeUnsupportedOp, "llm-guard does not support this operation"), nil
	}
	key := keyOf(r.Metadata, r.CallerScope)
	if r.RequestID != "" {
		key.requestID = r.RequestID
	}
	if key.requestID == "" {
		return p.refuse(wf.refusalBody, http.StatusInternalServerError, codeNoRequestID, "llm-guard cannot correlate the request"), nil
	}

	rt, code := p.admit()
	switch code {
	case codeDraining:
		return p.refuse(wf.refusalBody, http.StatusServiceUnavailable, codeDraining, "llm-guard is shutting down"), nil
	case codeNotReady:
		return p.refuse(wf.refusalBody, http.StatusServiceUnavailable, codeNotReady, "llm-guard is not ready: "+rt.fault), nil
	case codeOverloaded:
		return p.refuse(wf.refusalBody, http.StatusServiceUnavailable, codeOverloaded, "llm-guard is at its exchange limit"), nil
	}
	// From here this call owns the slot until ownership transfers to begin.
	slotOwned := true
	defer func() {
		if slotOwned {
			rt.release()
		}
	}()
	cfg := rt.cfg
	strict := op == engine.Generate && (cfg.Strict == StrictRequired || cfg.Strict == StrictAuto && att.present)
	if strict && !att.selects(cfg.ID) {
		code := codeBypass
		if !att.present {
			code = codeNotAttested
		}
		return p.refuse(wf.refusalBody, http.StatusForbidden, code, "the request is not routed through the llm-guard executor"), nil
	}
	if !strict && cfg.Strict == StrictRequired {
		// count_tokens in strict-required mode: the host omits the body.
		return p.refuse(wf.refusalBody, http.StatusNotImplemented, codeStrictCountToken, "count_tokens needs the conservative scheme"), nil
	}

	note := &exchangeNote{}
	annotate := p.annotator(ExchangeInfo{Started: p.clock(), Method: http.MethodPost, Path: mdString(r.Metadata, mdRequestPath),
		Endpoint: engine.DefaultEndpoint(wf.Engine, op, r.Stream), Format: string(wf.Engine), Stream: r.Stream,
		State: note.snapshot})
	if annotate != nil {
		ctx = annotate(ctx)
	}
	beginReq := engine.BeginRequest{
		Scope:       engine.Scope{Tenant: cfg.Tenant, Client: clientOf(key)},
		Correlation: engine.Correlation{ExchangeID: newExchangeID(), HostRequestID: key.requestID, TraceID: r.TraceID, AttemptID: attemptOf(r.Metadata)},
		Format:      wf.Engine,
		Operation:   op,
		EndpointID:  engine.DefaultEndpoint(wf.Engine, op, r.Stream),
		Streaming:   r.Stream,
	}
	route := engine.RouteContext{EndpointID: beginReq.EndpointID, Provider: cmp.Or(r.SourceFormat, string(wf.Engine)),
		Model: cmp.Or(r.RequestedModel, r.Model), Operation: string(op), Caller: key.scope}
	slotOwned = false
	ex, refusal := p.begin(ctx, rt, wf, route, beginReq)
	if refusal != nil {
		return *refusal, nil
	}
	if src, ok := ex.(interface{ RuleSources() map[string]string }); ok {
		note.setSources(src.RuleSources())
	}
	if styled, ok := ex.(interface{ MaskStyle() string }); ok {
		note.setMaskStyle(styled.MaskStyle())
	}
	// The entry now owns the slot; this call holds its first reference.
	e := newEntry(rt, ex, key, wf, op, p.clock())
	e.strict, e.routeID, e.annotate, e.note = strict, att.routeID, annotate, note
	e.mode = engine.Mode(cfg.Bootstrap.Mode)
	if m, ok := ex.(interface{ Mode() engine.Mode }); ok {
		e.mode = m.Mode()
	}
	inserted := false
	defer func() {
		if !inserted {
			p.table.terminate(e, engine.Delivery{Outcome: engine.DeliveryRejected})
		}
		p.table.release(e)
	}()
	if cfg.History.Store != historyOff && key.scope == "" {
		// No downstream API key: no trusted client scope. Continuity is
		// off for such callers instead of a shared anonymous history: no
		// Backend is bound, so nothing is published and a parent ID is
		// refused by the engine (backend_required).
		p.counters.inc("history_anonymous")
	}
	if cfg.History.Store != historyOff && key.scope != "" {
		// The credential is chosen after Mask; the StateStore wrapper resolves
		// the pending Backend per exchange (credential.go).
		if cfg.History.Backend != "" {
			e.history = historyRoute{served: cfg.History.Backend + "/" + string(wf.Engine), source: identityManual}
		}
		bound, _ := entryOp(ctx, p.table, e, "bind_backend", cfg.Limits.MaskTimeout, func(ctx context.Context) engine.BindingResult {
			return e.ex.BindBackend(ctx, pendingBackend)
		})
		if !bound.Bound || bound.Fault != nil {
			code := engineCode(bound.Fault, "backend_unbound")
			e.note.refuse(code)
			return p.refuse(wf.refusalBody, http.StatusServiceUnavailable, code, "llm-guard could not bind the history namespace"), nil
		}
	}

	var out pluginapi.RequestInterceptResponse
	if !strict {
		masked, refusal := p.mask(ctx, e, r.Body)
		if refusal != nil {
			return *refusal, nil
		}
		e.digest = sha256.Sum256(masked)
		out.Body = masked
	}
	if !p.table.insert(e) {
		e.note.refuse(codeDuplicate)
		return p.refuse(wf.refusalBody, http.StatusConflict, codeDuplicate, "llm-guard already holds an exchange for this request"), nil
	}
	inserted = true
	p.counters.inc(map[bool]string{true: "admitted_strict", false: "masked_before"}[strict])
	return out, nil
}

type begun struct {
	ex    Exchange
	fault *engine.Fault
}

// begin runs Begin under mask_timeout. The caller's slot moves to the
// returned exchange; on any refusal the slot is released exactly once,
// here or, after a deadline, by the worker when Begin finally returns.
func (p *Plugin) begin(ctx context.Context, rt *runtime, wf wireFormat, route engine.RouteContext, req engine.BeginRequest) (Exchange, *pluginapi.RequestInterceptResponse) {
	res, outcome := bounded(ctx, rt.cfg.Limits.MaskTimeout, func(ctx context.Context) begun {
		start := time.Now()
		defer func() { p.table.timings.observe("begin", time.Since(start)) }()
		ex, f := rt.eng.Begin(ctx, route, req)
		return begun{ex, f}
	}, func(b begun, _ bool) {
		if b.ex != nil {
			c, cancel := p.table.cleanup()
			defer cancel()
			guarded(func() { b.ex.Finish(c, engine.Delivery{Outcome: engine.DeliveryRejected}) })
		}
		rt.release()
	})
	var r pluginapi.RequestInterceptResponse
	switch {
	case outcome == boundedTimeout:
		r = p.refuse(wf.refusalBody, http.StatusGatewayTimeout, codeMaskTimeout, "llm-guard admission timed out")
	case outcome == boundedPanic:
		rt.release()
		r = p.refuse(wf.refusalBody, http.StatusInternalServerError, codeInternal, "llm-guard admission failed")
	case res.fault != nil || res.ex == nil:
		rt.release()
		f := faultOr(res.fault, "begin_refused")
		r = p.refuse(wf.refusalBody, engineRefusalStatus(f), engineCode(f, "begin_refused"), "llm-guard refused the request")
	default:
		return res.ex, nil
	}
	return nil, &r
}

// mask runs Mask once under the plugin deadline. The operation keeps the
// entry referenced until it really returns, so a deadline refusal never
// lets Exchange.Finish run concurrently with it.
func (p *Plugin) mask(ctx context.Context, e *entry, body []byte) ([]byte, *pluginapi.RequestInterceptResponse) {
	render := e.format.refusalBody
	res, outcome := entryOp(ctx, p.table, e, "mask", e.rt.cfg.Limits.MaskTimeout, func(ctx context.Context) engine.RequestResult {
		return e.ex.Mask(ctx, engine.Document{Format: e.format.Engine, Operation: e.op, Body: body})
	})
	var r pluginapi.RequestInterceptResponse
	switch {
	case outcome == boundedTimeout:
		e.note.refuse(codeMaskTimeout)
		r = p.refuse(render, http.StatusGatewayTimeout, codeMaskTimeout, "llm-guard masking timed out")
	case outcome == boundedPanic:
		e.note.refuse(codeInternal)
		r = p.refuse(render, http.StatusInternalServerError, codeInternal, "llm-guard masking failed")
	case !forwardable(res, e.mode):
		code := engineCode(res.Fault, "mask_refused")
		e.note.refuse(code)
		r = p.refuse(render, engineRefusalStatus(res.Fault), code, "llm-guard could not protect the request")
	case len(res.Body) == 0:
		e.note.refuse(codeEmptyBody)
		r = p.refuse(render, http.StatusUnprocessableEntity, codeEmptyBody, "llm-guard produced no protected body")
	default:
		if res.Action == engine.ForwardObserved {
			p.counters.inc("observed")
		}
		return res.Body, nil
	}
	return nil, &r
}

// forwardable is the only request result that may leave the plugin. The
// permitting action must match the mode of the policy the exchange pinned
// (review V9): ForwardObserved only in observe mode, ForwardProtected only
// in mask/redact.
func forwardable(r engine.RequestResult, mode engine.Mode) bool {
	if r.Fault != nil || !r.Coverage.Complete {
		return false
	}
	switch r.Action {
	case engine.ForwardProtected:
		return mode != engine.ObserveMode
	case engine.ForwardObserved:
		return mode == engine.ObserveMode
	}
	return false
}

func (p *Plugin) refuse(render func(int, string, string) []byte, status int, code, message string) pluginapi.RequestInterceptResponse {
	p.counters.inc("refused:" + code)
	return terminate(render, status, code, message)
}

// interceptAfter never needs the body (omit_body_after): foreign body edits
// are caught by the executor's digest check (07 §1в D). Every credential
// attempt passes here on the interceptor path: the attested credential
// (patch S4c) of the latest attempt becomes the exchange's history Backend,
// and a continuation selected onto another credential than its parent is
// terminated for this credential only, so CPA tries the next one. It also
// binds the execution attempt (patch (б), contract section "Backend, история, ключи"); a later
// attempt keeps the first binding and counts attempt_mismatch.
func (p *Plugin) interceptAfter(ctx context.Context, r interceptRequest) (pluginapi.RequestInterceptResponse, *pluginabi.Error) {
	key := keyOf(r.Metadata, r.CallerScope)
	if r.RequestID != "" {
		key.requestID = r.RequestID
	}
	e := p.table.retain(key)
	if e == nil {
		return pluginapi.RequestInterceptResponse{}, nil
	}
	defer p.table.release(e)
	if cred := credentialFromMetadata(r.Metadata); cred != nil {
		if !p.serveCredential(e, cred) {
			out := p.refuse(e.format.refusalBody, http.StatusConflict, codeCredentialMismatch, "the conversation continues on another upstream credential")
			out.TerminateScope = "credential"
			return out, nil
		}
	}
	attempt := attemptOf(r.Metadata)
	if attempt == "" {
		return pluginapi.RequestInterceptResponse{}, nil
	}
	res, outcome := entryOp(ctx, p.table, e, "bind_attempt", e.rt.cfg.Limits.MaskTimeout, func(ctx context.Context) engine.BindingResult {
		return e.ex.BindAttempt(ctx, attempt)
	})
	switch {
	case outcome == boundedDone && res.Bound && res.Fault == nil:
		p.counters.inc("attempt_bound")
	default:
		p.counters.inc("attempt_unbound:" + engineCode(res.Fault, "deadline"))
	}
	return pluginapi.RequestInterceptResponse{}, nil
}

// serveCredential records the attested credential of the latest attempt as
// the exchange's history Backend. It reports false for a continuation
// served by another credential than its parent (terminal refusal).
func (p *Plugin) serveCredential(e *entry, cred *credentialIdentity) bool {
	b := cred.backend(e.format)
	if b == "" {
		return true
	}
	p.attestedCredential.Store(true)
	if !e.serve(b, identityHost) {
		p.counters.inc("continuation_credential_mismatch")
		return false
	}
	return true
}

type completionRequest struct {
	pluginapi.RequestCompletion
	HostCallbackID string `json:"host_callback_id,omitempty"`
}

var outcomes = map[pluginapi.RequestCompletionOutcome]engine.Outcome{
	pluginapi.RequestCompletionSucceeded: engine.DeliverySucceeded,
	pluginapi.RequestCompletionFailed:    engine.DeliveryFailed,
	pluginapi.RequestCompletionRejected:  engine.DeliveryRejected,
	pluginapi.RequestCompletionCanceled:  engine.DeliveryCanceled,
}

// requestComplete records the host outcome; the exchange finishes once no
// executor stream or hook still uses it. CPA reports no written bytes.
func (p *Plugin) requestComplete(_ context.Context, c completionRequest) (struct{}, *pluginabi.Error) {
	key := keyOf(c.Metadata, "")
	key.requestID = c.RequestID
	outcome, ok := outcomes[c.Outcome]
	if !ok {
		outcome = engine.DeliveryFailed
	}
	if p.table.complete(key, engine.Delivery{Outcome: outcome, StatusCode: c.StatusCode}) {
		p.counters.inc("completed")
	}
	return struct{}{}, nil
}

// clientOf maps the opaque caller scope to the engine client identity.
// Requests without a downstream API key share one unauthenticated client.
func clientOf(k exchangeKey) string {
	if k.scope == "" {
		return "unauthenticated"
	}
	return k.scope
}

func newExchangeID() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

// attemptOf passes the host execution attempt through unchanged. Patch (b)
// stamps execution_attempt only on after-auth hooks, so the before-hook
// normally has none and AttemptID stays empty (unknown).
func attemptOf(md map[string]any) string {
	switch v := md[mdAttempt].(type) {
	case string:
		return v
	case float64:
		return strconv.FormatInt(int64(v), 10)
	}
	return ""
}

// annotator binds the host annotation hook to one exchange.
func (p *Plugin) annotator(info ExchangeInfo) func(context.Context) context.Context {
	if p.annotate == nil {
		return nil
	}
	return func(ctx context.Context) context.Context { return p.annotate(ctx, info) }
}
