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

// streamEndIndex is the provisional "stream end" chunk index of CPA patch (в)
// (09 §2.3). Stock CPA never sends it.
const streamEndIndex = -2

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
	HostCallbackID string `json:"host_callback_id,omitempty"`
}

func (p *Plugin) streamChunk(ctx context.Context, r chunkRequest) (pluginapi.StreamChunkInterceptResponse, *pluginabi.Error) {
	if !p.runtime().cfg.FallbackEnabled() {
		return pluginapi.StreamChunkInterceptResponse{}, nil
	}
	e, claim := p.table.claim(p.fallbackKey(r.Metadata, r.RequestID), ownerFallback)
	if claim != claimOK {
		return pluginapi.StreamChunkInterceptResponse{}, nil
	}
	defer p.table.release(e)
	e.mu.Lock()
	defer e.mu.Unlock()
	fb := &e.fb
	if fb.aborted || e.op != engine.Generate {
		return dropOrKeep(fb.aborted), nil
	}
	if !fb.started && r.ChunkIndex != streamEndIndex {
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
	case r.ChunkIndex == pluginapi.StreamChunkHeaderInitIndex:
		return pluginapi.StreamChunkInterceptResponse{}, nil
	case r.ChunkIndex == streamEndIndex:
		if !fb.started {
			return pluginapi.StreamChunkInterceptResponse{}, nil
		}
		fb.started = false
		res = fb.stream.Finish(ctx, engine.StreamEnd{Kind: engine.CleanEOF})
	default:
		res = fb.stream.Push(ctx, r.Body)
	}
	switch res.Action {
	case engine.Hold:
		return pluginapi.StreamChunkInterceptResponse{DropChunk: true}, nil
	case engine.Deliver, engine.PassUpstream:
		if res.Action == engine.PassUpstream || res.Partial {
			e.partial = true
		}
		body := joinFrames(e.format.Framing, res.Output)
		if len(body) == 0 {
			return pluginapi.StreamChunkInterceptResponse{DropChunk: true}, nil
		}
		return pluginapi.StreamChunkInterceptResponse{Body: body}, nil
	default:
		// Abort: an interceptor cannot terminate the stream, so nothing more
		// is delivered from this exchange.
		fb.aborted = true
		e.partial = true
		p.counters.inc("fallback_aborted")
		return pluginapi.StreamChunkInterceptResponse{DropChunk: true}, nil
	}
}

func dropOrKeep(drop bool) pluginapi.StreamChunkInterceptResponse {
	return pluginapi.StreamChunkInterceptResponse{DropChunk: drop}
}

// joinFrames packs 0..N engine frames into one interceptor chunk. Raw SSE
// frames concatenate. Bare JSON chunks are written by CPA as
// "data: <chunk>\n\n" (sdk/api/handlers/openai/openai_handlers.go), so
// several JSON events in one chunk need that separator between them. This is
// a host-specific property of the interceptor path only; the executor path
// emits each frame separately.
func joinFrames(framing engine.Framing, frames [][]byte) []byte {
	var nonEmpty [][]byte
	for _, f := range frames {
		if len(f) > 0 {
			nonEmpty = append(nonEmpty, f)
		}
	}
	if framing == engine.JSONDocument {
		return bytes.Join(nonEmpty, []byte("\n\ndata: "))
	}
	return bytes.Join(nonEmpty, nil)
}
