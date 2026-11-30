package guard

import (
	"bytes"
	"context"
	"net/http"

	"github.com/andreeyka/llm-guard/engine"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginabi"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginapi"
)

// Interceptor fallback (06 §2.2 "pilot security fallback"): a request masked
// by intercept_before that did not reach our executor (Handled=false, router
// failure, foreign router) is restored by the response hooks. Exchanges the
// executor owns are skipped; strict exchanges never fall back. Stream tails
// held at the end of the stream are lost because CPA gives interceptors no
// stream end (03 F2): the secret does not leak, the text is truncated.
// CPA patch (в) adds an EndOfStream call and N outputs per chunk (Bodies);
// with it the fallback releases the held tail like the executor does.

type responseRequest struct {
	pluginapi.ResponseInterceptRequest
	HostCallbackID string `json:"host_callback_id,omitempty"`
}

func (p *Plugin) fallbackKey(md map[string]any, requestID string) exchangeKey {
	k := keyOf(md, "")
	k.requestID = requestID
	return k
}

func (p *Plugin) responseAfter(ctx context.Context, r responseRequest) (pluginapi.ResponseInterceptResponse, *pluginabi.Error) {
	if r.Kind != pluginapi.ResponseInterceptKindExecution && r.Kind != "" {
		return pluginapi.ResponseInterceptResponse{}, nil // count_tokens numbers and model lists hold no markers to restore
	}
	e, claim := p.table.claim(p.fallbackKey(r.Metadata, r.RequestID), ownerFallback)
	if claim != claimOK {
		return pluginapi.ResponseInterceptResponse{}, nil
	}
	defer p.table.release(e)
	if e.op != engine.Generate {
		return pluginapi.ResponseInterceptResponse{}, nil
	}
	status := r.StatusCode
	if status == 0 {
		status = http.StatusOK // the host intercepts successful responses only
	}
	info := engine.ResponseInfo{Format: e.format.Engine, StatusCode: status, Framing: engine.JSONDocument, MediaType: mediaType(r.ResponseHeaders)}
	res, outcome := entryOp(ctx, p.table, e, "restore_fallback", e.rt.cfg.Limits.RestoreTimeout, func(ctx context.Context) engine.ResponseResult {
		return e.ex.Restore(ctx, info, r.Body)
	})
	if outcome != boundedDone || !validResponse(res) || res.Action != engine.Deliver {
		// The masked body passes unchanged: markers, never originals.
		p.markPartial(e)
		return pluginapi.ResponseInterceptResponse{}, nil
	}
	p.counters.inc("restored_fallback")
	return pluginapi.ResponseInterceptResponse{Body: res.Body}, nil
}

type chunkRequest struct {
	pluginapi.StreamChunkInterceptRequest
	// EndOfStream is the patch (в) call after the last payload chunk.
	EndOfStream    bool   `json:"EndOfStream,omitempty"`
	HostCallbackID string `json:"host_callback_id,omitempty"`
}

// chunkResponse adds the patch (в) Bodies field. Stock CPA ignores it and
// uses Body; patched CPA delivers each element as a separate chunk.
type chunkResponse struct {
	pluginapi.StreamChunkInterceptResponse
	Bodies [][]byte `json:"Bodies,omitempty"`
}

// fallbackEnd is the end reported to the engine on the patch (в)
// EndOfStream call. The host sends it on clean end and before an upstream
// error alike, without the cause (09b §3), so a clean EOF is not proven:
// the engine is told the conservative UpstreamFailure, which still lets it
// pass the exact retained upstream bytes but never claims a clean end and
// never publishes history (review V6).
var fallbackEnd = engine.StreamEnd{Kind: engine.UpstreamFailure, Fault: &engine.Fault{Code: "end_cause_unknown"}}

func (p *Plugin) streamChunk(ctx context.Context, r chunkRequest) (chunkResponse, *pluginabi.Error) {
	e, claim := p.table.claim(p.fallbackKey(r.Metadata, r.RequestID), ownerFallback)
	if claim != claimOK {
		return chunkResponse{}, nil
	}
	defer p.table.release(e)
	e.fbMu.Lock()
	defer e.fbMu.Unlock()
	fb := &e.fb
	if fb.aborted || e.op != engine.Generate {
		return dropOrKeep(fb.aborted && r.ChunkIndex >= 0), nil
	}
	limit := e.rt.cfg.Limits.RestoreTimeout
	if !fb.started && !r.EndOfStream {
		info := engine.ResponseInfo{Format: e.format.Engine, StatusCode: http.StatusOK, Framing: e.format.Framing, MediaType: mediaType(r.ResponseHeaders)}
		type started struct {
			s Stream
			f *engine.Fault
		}
		st, outcome := entryOp(ctx, p.table, e, "start_stream_fallback", limit, func(ctx context.Context) started {
			s, f := e.ex.StartStream(ctx, info)
			return started{s, f}
		})
		if outcome != boundedDone || st.f != nil || st.s == nil {
			p.abortFallback(e)
			return dropOrKeep(r.ChunkIndex >= 0), nil
		}
		fb.stream, fb.started = st.s, true
	}
	var (
		res     engine.StreamResult
		outcome boundedOutcome
		valid   func(engine.StreamResult) bool
	)
	switch {
	case r.EndOfStream:
		if !fb.started {
			return chunkResponse{}, nil
		}
		fb.started = false
		s := fb.stream
		res, outcome = entryOp(ctx, p.table, e, "finish_stream_fallback", limit, func(ctx context.Context) engine.StreamResult { return s.Finish(ctx, fallbackEnd) })
		valid = validFinish
	case r.ChunkIndex == pluginapi.StreamChunkHeaderInitIndex:
		return chunkResponse{}, nil
	default:
		s, body := fb.stream, r.Body
		res, outcome = entryOp(ctx, p.table, e, "push_fallback", limit, func(ctx context.Context) engine.StreamResult { return s.Push(ctx, body) })
		valid = validPush
	}
	if outcome != boundedDone || !valid(res) {
		// An interceptor cannot terminate the stream: nothing more is
		// delivered from this exchange.
		p.abortFallback(e)
		return drop, nil
	}
	if res.Action == engine.Hold {
		return drop, nil
	}
	if res.Action == engine.PassUpstream || res.Partial {
		p.markPartial(e)
	}
	frames := nonEmpty(res.Output)
	if len(frames) == 0 {
		return drop, nil
	}
	out := chunkResponse{Bodies: frames}
	out.Body = joinFrames(e.format.Framing, frames)
	return out, nil
}

// abortFallback must be called with e.fbMu held.
func (p *Plugin) abortFallback(e *entry) {
	e.fb.aborted = true
	p.markPartial(e)
	p.counters.inc("fallback_aborted")
}

var drop = chunkResponse{StreamChunkInterceptResponse: pluginapi.StreamChunkInterceptResponse{DropChunk: true}}

func dropOrKeep(d bool) chunkResponse {
	if d {
		return drop
	}
	return chunkResponse{}
}

func nonEmpty(frames [][]byte) [][]byte {
	var out [][]byte
	for _, f := range frames {
		if len(f) > 0 {
			out = append(out, f)
		}
	}
	return out
}

// joinFrames packs 0..N engine frames into one interceptor chunk. Raw SSE
// frames concatenate. Bare JSON chunks are written by CPA as
// "data: <chunk>\n\n" (sdk/api/handlers/openai/openai_handlers.go), so
// several JSON events in one chunk need that separator between them. Only
// stock CPA uses this Body; patched CPA takes Bodies, and the executor path
// emits each frame separately.
func joinFrames(framing engine.Framing, frames [][]byte) []byte {
	frames = nonEmpty(frames)
	if framing == engine.JSONDocument {
		return bytes.Join(frames, []byte("\n\ndata: "))
	}
	return bytes.Join(frames, nil)
}
