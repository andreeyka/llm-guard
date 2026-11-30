package guard

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"strconv"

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
func (p *Plugin) interceptBefore(ctx context.Context, r interceptRequest) (pluginapi.RequestInterceptResponse, *pluginabi.Error) {
	wf, ok := formatBySDK(r.SourceFormat)
	if !ok {
		return p.refuse(genericRefusal, http.StatusUnsupportedMediaType, codeUnsupportedFmt, "llm-guard does not support this request protocol"), nil
	}
	att := attestationOf(r.Metadata)
	if att.present {
		p.attested.Store(true)
	}
	if p.draining.Load() {
		return p.refuse(wf.refusalBody, http.StatusServiceUnavailable, codeDraining, "llm-guard is shutting down"), nil
	}
	op, ok := operationOf(r.Metadata)
	if !ok {
		return p.refuse(wf.refusalBody, http.StatusNotImplemented, codeUnsupportedOp, "llm-guard does not support this operation"), nil
	}
	rt := p.runtime()
	if !rt.ready() {
		return p.refuse(wf.refusalBody, http.StatusServiceUnavailable, codeNotReady, "llm-guard is not ready: "+rt.fault), nil
	}
	key := keyOf(r.Metadata, r.CallerScope)
	if r.RequestID != "" {
		key.requestID = r.RequestID
	}
	if key.requestID == "" {
		return p.refuse(wf.refusalBody, http.StatusInternalServerError, codeNoRequestID, "llm-guard cannot correlate the request"), nil
	}

	strict := op == engine.Generate && (rt.cfg.Strict == StrictRequired || rt.cfg.Strict == StrictAuto && att.present)
	if strict {
		switch {
		case !att.present:
			return p.refuse(wf.refusalBody, http.StatusForbidden, codeNotAttested, "the host did not attest the route to the llm-guard executor"), nil
		case !att.selects(rt.cfg.ID):
			return p.refuse(wf.refusalBody, http.StatusForbidden, codeBypass, "the request is not routed through the llm-guard executor"), nil
		}
	}
	if !strict && rt.cfg.Strict == StrictRequired {
		// count_tokens in strict-required mode: the host omits the body.
		return p.refuse(wf.refusalBody, http.StatusNotImplemented, codeStrictCountToken, "count_tokens needs the conservative scheme"), nil
	}

	if !rt.acquire() {
		return p.refuse(wf.refusalBody, http.StatusServiceUnavailable, codeOverloaded, "llm-guard is at its exchange limit"), nil
	}
	ex, fault := rt.eng.Begin(ctx, engine.BeginRequest{
		Scope:       engine.Scope{Tenant: rt.cfg.Tenant, Client: clientOf(key)},
		Correlation: engine.Correlation{ExchangeID: newExchangeID(), HostRequestID: key.requestID, TraceID: r.TraceID, AttemptID: attemptOf(r.Metadata)},
		Format:      wf.Engine,
		Operation:   op,
		EndpointID:  endpointID(wf, r.Metadata),
		Streaming:   r.Stream,
	})
	if fault != nil || ex == nil {
		rt.release()
		f := faultOr(fault, "begin_refused")
		return p.refuse(wf.refusalBody, engineRefusalStatus(f), engineCode(f, "begin_refused"), "llm-guard refused the request"), nil
	}
	e := &entry{key: key, rt: rt, ex: ex, format: wf, op: op, strict: strict, routeID: att.routeID, created: p.clock()}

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
		p.abandon(e)
		return p.refuse(wf.refusalBody, http.StatusConflict, codeDuplicate, "llm-guard already holds an exchange for this request"), nil
	}
	p.counters.inc(map[bool]string{true: "admitted_strict", false: "masked_before"}[strict])
	return out, nil
}

// mask runs Mask once under the plugin deadline. On refusal the exchange is
// finished and its slot released (late, if Mask outlives the deadline).
func (p *Plugin) mask(ctx context.Context, e *entry, body []byte) ([]byte, *pluginapi.RequestInterceptResponse) {
	render := e.format.refusalBody
	res, outcome := bounded(ctx, e.rt.cfg.Limits.MaskTimeout, func(ctx context.Context) engine.RequestResult {
		return e.ex.Mask(ctx, engine.Document{Format: e.format.Engine, Operation: e.op, Body: body})
	}, func(engine.RequestResult) { p.abandon(e) })
	switch outcome {
	case boundedTimeout:
		r := p.refuse(render, http.StatusGatewayTimeout, codeMaskTimeout, "llm-guard masking timed out")
		return nil, &r
	case boundedPanic:
		p.abandon(e)
		r := p.refuse(render, http.StatusInternalServerError, codeInternal, "llm-guard masking failed")
		return nil, &r
	}
	if !forwardable(res) {
		p.abandon(e)
		r := p.refuse(render, engineRefusalStatus(res.Fault), engineCode(res.Fault, "mask_refused"), "llm-guard could not protect the request")
		return nil, &r
	}
	if len(res.Body) == 0 {
		p.abandon(e)
		r := p.refuse(render, http.StatusUnprocessableEntity, codeEmptyBody, "llm-guard produced no protected body")
		return nil, &r
	}
	if res.Action == engine.ForwardObserved {
		p.counters.inc("observed")
	}
	return res.Body, nil
}

// forwardable is the only request result that may leave the plugin.
func forwardable(r engine.RequestResult) bool {
	if r.Fault != nil || !r.Coverage.Complete {
		return false
	}
	return r.Action == engine.ForwardProtected || r.Action == engine.ForwardObserved
}

// abandon finishes an exchange that will never be forwarded.
func (p *Plugin) abandon(e *entry) {
	ctx, cancel := p.table.cleanup()
	defer cancel()
	guarded(func() { e.ex.Finish(ctx, engine.Delivery{Outcome: engine.DeliveryRejected}) })
	e.rt.release()
}

func (p *Plugin) refuse(render func(int, string, string) []byte, status int, code, message string) pluginapi.RequestInterceptResponse {
	p.counters.inc("refused:" + code)
	return terminate(render, status, code, message)
}

// interceptAfter never needs the body (omit_body_after): foreign body edits
// are caught by the executor's digest check (07 §1в D).
func (p *Plugin) interceptAfter(context.Context, interceptRequest) (pluginapi.RequestInterceptResponse, *pluginabi.Error) {
	return pluginapi.RequestInterceptResponse{}, nil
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

// endpointID names the host route for rule selectors: the route template of
// the request, or the protocol when the host gave no path.
func endpointID(wf wireFormat, md map[string]any) string {
	if path := mdString(md, mdRequestPath); path != "" {
		return path
	}
	return wf.SDK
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
