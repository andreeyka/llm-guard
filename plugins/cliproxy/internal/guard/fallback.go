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
	if !p.runtime().cfg.FallbackEnabled() {
		return pluginapi.ResponseInterceptResponse{}, nil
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
	res, outcome := bounded(ctx, e.rt.cfg.Limits.RestoreTimeout, func(ctx context.Context) engine.ResponseResult {
		return e.ex.Restore(ctx, info, r.Body)
	}, nil)
	if outcome != boundedDone || res.Action != engine.Deliver || res.Fault != nil {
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

func (p *Plugin) streamChunk(ctx context.Context, r chunkRequest) (chunkResponse, *pluginabi.Error) {
	if !p.runtime().cfg.FallbackEnabled() {
		return chunkResponse{}, nil
	}
	e, claim := p.table.claim(p.fallbackKey(r.Metadata, r.RequestID), ownerFallback)
	if claim != claimOK {
		return chunkResponse{}, nil
	}
	defer p.table.release(e)
	e.mu.Lock()
	defer e.mu.Unlock()
	fb := &e.fb
	if fb.aborted || e.op != engine.Generate {
		return dropOrKeep(fb.aborted), nil
	}
	end := r.EndOfStream
	if !fb.started && !end {
		info := engine.ResponseInfo{Format: e.format.Engine, StatusCode: http.StatusOK, Framing: e.format.Framing, MediaType: mediaType(r.ResponseHeaders)}
		s, fault := startStream(ctx, e.ex, info)
		if fault != nil {
			fb.aborted = true
			e.partial = true
			return dropOrKeep(r.ChunkIndex >= 0), nil
		}
		fb.stream, fb.started = s, true
	}
	var res engine.StreamResult
	switch {
	case end:
		if !fb.started {
			return chunkResponse{}, nil
		}
		fb.started = false
		res = fb.stream.Finish(ctx, engine.StreamEnd{Kind: engine.CleanEOF})
	case r.ChunkIndex == pluginapi.StreamChunkHeaderInitIndex:
		return chunkResponse{}, nil
	default:
		res = fb.stream.Push(ctx, r.Body)
	}
	switch res.Action {
	case engine.Hold:
		return drop, nil
	case engine.Deliver, engine.PassUpstream:
		if res.Action == engine.PassUpstream || res.Partial {
			e.partial = true
		}
		frames := nonEmpty(res.Output)
		if len(frames) == 0 {
			return drop, nil
		}
		out := chunkResponse{Bodies: frames}
		out.Body = joinFrames(e.format.Framing, frames)
		return out, nil
	default:
		// Abort: an interceptor cannot terminate the stream, so nothing more
		// is delivered from this exchange.
		fb.aborted = true
		e.partial = true
		p.counters.inc("fallback_aborted")
		return drop, nil
	}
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
