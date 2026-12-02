package guard

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"net/http"
	"strconv"
	"strings"

	"github.com/andreeyka/llm-guard/engine"
	"github.com/andreeyka/llm-guard/plugins/cliproxy/internal/abi"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginabi"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginapi"
)

type executorRequest struct {
	pluginapi.ExecutorRequest
	StreamID       string `json:"stream_id,omitempty"`
	HostCallbackID string `json:"host_callback_id,omitempty"`
}

type hostModelRequest struct {
	pluginapi.HostModelExecutionRequest
	HostCallbackID string `json:"host_callback_id,omitempty"`
}

// executorResponse mirrors pluginapi.ExecutorResponse without the stream
// channel, which cannot be encoded.
// hostExecution and hostStream add the credential of the last attempt
// (patch S4c) to the v8.1.8 SDK responses; stock CPA omits it.
type hostExecution struct {
	pluginapi.HostModelExecutionResponse
	Credential *credentialIdentity `json:"credential,omitempty"`
}

type hostStream struct {
	pluginapi.HostModelStreamResponse
	Credential *credentialIdentity `json:"credential,omitempty"`
}

type executorResponse struct {
	Payload []byte      `json:"payload"`
	Headers http.Header `json:"headers,omitempty"`
}

type executorStreamHeaders struct {
	Headers http.Header `json:"headers,omitempty"`
}

func (p *Plugin) executorIdentifier(context.Context, struct{}) (map[string]string, *pluginabi.Error) {
	return map[string]string{"identifier": p.runtime().cfg.ID}, nil
}

// claimExchange finds the admission of intercept_before and authorizes the
// payload. The conservative path never masks again: it compares the SHA-256
// of the payload with the body it released and lets the engine Verify
// format, operation and digest. A missing admission is a bypass and refuses
// (07 §3.1). Strict entries are masked here exactly once.
func (p *Plugin) claimExchange(ctx context.Context, r executorRequest) (*entry, []byte, *pluginabi.Error) {
	key := keyOf(r.Metadata, "")
	if key.requestID == "" {
		return nil, nil, p.execRefusal(http.StatusInternalServerError, codeNoAdmission, "the request has no request_id")
	}
	e, claim := p.table.claim(key, ownerExecutor)
	switch claim {
	case claimMissing:
		return nil, nil, p.execRefusal(http.StatusInternalServerError, codeNoAdmission, "the request was not admitted by llm-guard")
	case claimConflict:
		return nil, nil, p.execRefusal(http.StatusConflict, codeDoubleExecution, "the exchange is already being executed")
	}
	keep := false
	defer func() {
		if !keep {
			p.table.release(e)
		}
	}()
	body, perr := p.authorize(ctx, e, r)
	if perr != nil {
		return nil, nil, perr
	}
	keep = true
	return e, body, nil
}

func (p *Plugin) authorize(ctx context.Context, e *entry, r executorRequest) ([]byte, *pluginabi.Error) {
	refuse := func(status int, code, message string) ([]byte, *pluginabi.Error) {
		e.note.refuse(code)
		return nil, p.execRefusal(status, code, message)
	}
	// Format must be the admitted client protocol on both sides: otherwise the
	// host translated the payload and OriginalRequest is not what we masked.
	if r.Format != e.format.SDK || r.SourceFormat != e.format.SDK {
		return refuse(http.StatusInternalServerError, codeFormatMismatch, "executor format differs from the admitted protocol")
	}
	if e.op != engine.Generate {
		return refuse(http.StatusNotImplemented, codeCountTokens, "token counting is not executed by llm-guard")
	}
	doc := engine.Document{Format: e.format.Engine, Operation: e.op, Body: r.Payload}
	limit := e.rt.cfg.Limits.MaskTimeout
	if e.strict {
		att := attestationOf(r.Metadata)
		if !att.selects(e.rt.cfg.ID) || att.routeID != e.routeID {
			return refuse(http.StatusForbidden, codeRouteMismatch, "executor route differs from the attested route")
		}
		res, outcome := entryOp(ctx, p.table, e, "mask_executor", limit, func(ctx context.Context) engine.RequestResult { return e.ex.Mask(ctx, doc) })
		switch {
		case outcome == boundedTimeout:
			return refuse(http.StatusGatewayTimeout, codeMaskTimeout, "masking timed out")
		case outcome == boundedPanic:
			return refuse(http.StatusInternalServerError, codeInternal, "masking failed")
		case !forwardable(res, e.rt.cfg.Mode):
			return refuse(engineRefusalStatus(res.Fault), engineCode(res.Fault, "mask_refused"), "the request could not be protected")
		case len(res.Body) == 0:
			return refuse(http.StatusUnprocessableEntity, codeEmptyBody, "no protected body")
		}
		p.counters.inc("masked_executor")
		return res.Body, nil
	}
	sum := sha256.Sum256(r.Payload)
	if subtle.ConstantTimeCompare(sum[:], e.digest[:]) != 1 {
		return refuse(http.StatusInternalServerError, codeDigestMismatch, "the payload differs from the protected body")
	}
	v, outcome := entryOp(ctx, p.table, e, "verify", limit, func(ctx context.Context) engine.VerificationResult { return e.ex.Verify(ctx, doc) })
	switch {
	case outcome == boundedTimeout:
		return refuse(http.StatusGatewayTimeout, codeMaskTimeout, "verification timed out")
	case outcome == boundedPanic:
		return refuse(http.StatusInternalServerError, codeInternal, "verification failed")
	}
	if !v.Verified || v.Fault != nil {
		return refuse(http.StatusInternalServerError, engineCode(v.Fault, codeDigestMismatch), "the engine did not verify the protected body")
	}
	p.counters.inc("reused_exchange")
	return r.Payload, nil
}

func (p *Plugin) execRefusal(status int, code, message string) *pluginabi.Error {
	p.counters.inc("refused:" + code)
	return execError(status, code, message)
}

func nestedRequest(r executorRequest, body []byte, stream bool) hostModelRequest {
	return hostModelRequest{HostCallbackID: r.HostCallbackID, HostModelExecutionRequest: pluginapi.HostModelExecutionRequest{
		EntryProtocol: r.Format,
		ExitProtocol:  r.Format,
		Model:         r.Model,
		Stream:        stream,
		Body:          body,
		Headers:       r.Headers,
		Query:         r.Query,
		Alt:           r.Alt,
		Path:          mdString(r.Metadata, mdRequestPath),
		CallerScope:   mdString(r.Metadata, pluginapi.CallerScopeMetadataKey),
	}}
}

// execute runs the protected body through CPA's normal routing, auth and
// translation (our own hooks are skipped on the nested call) and restores
// the buffered response.
func (p *Plugin) execute(ctx context.Context, r executorRequest) (executorResponse, *pluginabi.Error) {
	e, body, perr := p.claimExchange(ctx, r)
	if perr != nil {
		return executorResponse{}, perr
	}
	defer p.table.release(e)
	reply, herr := abi.HostCall[hostExecution](p.transport(), pluginabi.MethodHostModelExecute, nestedRequest(r, body, false))
	if herr != nil {
		return executorResponse{}, herr
	}
	if reply.Credential != nil && !p.serveCredential(e, reply.Credential) {
		// The response came from another account than the stored parent:
		// it is neither restored nor delivered (contract "Backend").
		e.note.refuse(codeCredentialMismatch)
		p.table.terminate(e, engine.Delivery{Outcome: engine.DeliveryFailed})
		return executorResponse{}, p.execRefusal(http.StatusConflict, codeCredentialMismatch, "the conversation continues on another upstream credential")
	}
	if reply.StatusCode >= 300 {
		// Non-2xx bodies are never restored (contract "PassUpstream"); they
		// carry markers at most and surface as the upstream error status.
		p.markPartial(e)
		return executorResponse{}, upstreamError(reply.StatusCode, reply.Headers, reply.Body)
	}
	info := engine.ResponseInfo{Format: e.format.Engine, StatusCode: reply.StatusCode, Framing: engine.JSONDocument, MediaType: mediaType(reply.Headers)}
	res, outcome := entryOp(ctx, p.table, e, "restore", e.rt.cfg.Limits.RestoreTimeout, func(ctx context.Context) engine.ResponseResult {
		return e.ex.Restore(ctx, info, reply.Body)
	})
	switch {
	case outcome == boundedTimeout:
		return executorResponse{}, p.execRefusal(http.StatusGatewayTimeout, codeRestoreTimeout, "response restoration timed out")
	case outcome == boundedPanic:
		return executorResponse{}, p.execRefusal(http.StatusBadGateway, codeInternal, "response restoration failed")
	case !validResponse(res):
		return executorResponse{}, p.execRefusal(http.StatusBadGateway, engineCode(res.Fault, codeResponseAborted), "the response could not be delivered")
	case res.Action == engine.PassUpstream:
		// Restoration failed recoverably: the exact upstream bytes (markers,
		// no originals) pass with the partial marker (contract "PassUpstream").
		p.markPartial(e)
	}
	p.counters.inc("restored_executor")
	return executorResponse{Payload: res.Body, Headers: contentType(reply.Headers, "application/json")}, nil
}

func (p *Plugin) markPartial(e *entry) {
	e.mu.Lock()
	e.partial = true
	e.mu.Unlock()
	e.note.markPartial()
	p.counters.inc("partial")
}

const maxErrorBody = 64 << 10

// upstreamError surfaces a non-2xx upstream answer. 429 keeps the
// provider's Retry-After and the transient rate-limit code, which clients
// (Codex, Claude Code) use to back off.
func upstreamError(status int, h http.Header, body []byte) *pluginabi.Error {
	e := &pluginabi.Error{Code: codeUpstreamStatus, Message: string(truncate(body, maxErrorBody)), HTTPStatus: status}
	if status == http.StatusTooManyRequests {
		e.Code = pluginabi.ErrorCodeTransientRateLimit
		if s, err := strconv.Atoi(strings.TrimSpace(h.Get("Retry-After"))); err == nil && s > 0 {
			e.RetryAfterSeconds = s
		}
	}
	return e
}

func truncate(b []byte, n int) []byte {
	if len(b) > n {
		return b[:n]
	}
	return b
}

func contentType(h http.Header, fallback string) http.Header {
	ct := h.Get("Content-Type")
	if ct == "" {
		ct = fallback
	}
	return http.Header{"Content-Type": {ct}}
}

// countTokens is reached only when the host cannot tell countTokens from
// generation in model.route (Gemini before route_operation, 09 G7). There is
// no host.model.count_tokens callback, so it refuses honestly; the masked
// body never leaves.
func (p *Plugin) countTokens(context.Context, executorRequest) (executorResponse, *pluginabi.Error) {
	p.counters.inc("refused:" + codeCountTokens)
	return executorResponse{}, &pluginabi.Error{Code: pluginabi.ErrorCodeNotImplemented,
		Message: "llm-guard " + codeCountTokens + ": token counting is not routed through llm-guard", HTTPStatus: http.StatusNotImplemented}
}

func (p *Plugin) httpRequest(context.Context, struct{}) (struct{}, *pluginabi.Error) {
	return struct{}{}, p.execRefusal(http.StatusNotImplemented, codeHTTPUnsupported, "raw HTTP bridging is not protected")
}
