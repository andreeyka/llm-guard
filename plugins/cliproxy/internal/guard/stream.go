package guard

import (
	"context"
	"errors"
	"net/http"
	"sync"
	"time"

	"github.com/andreeyka/llm-guard/engine"
	"github.com/andreeyka/llm-guard/plugins/cliproxy/internal/abi"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginabi"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginapi"
)

type streamUpdate struct {
	StreamID    string           `json:"stream_id"`
	Payload     []byte           `json:"payload,omitempty"`
	Error       string           `json:"error,omitempty"`
	ErrorDetail *pluginabi.Error `json:"error_detail,omitempty"`
}

// executeStream masks/claims, opens the nested host stream and starts the
// forwarding goroutine. Every failure before the response headers is an
// executor error; afterwards failures close the client stream with an
// error_detail (06 §2.3).
func (p *Plugin) executeStream(ctx context.Context, r executorRequest) (executorStreamHeaders, *pluginabi.Error) {
	e, body, perr := p.claimExchange(ctx, r)
	if perr != nil {
		return executorStreamHeaders{}, perr
	}
	host := p.transport()
	up, herr := abi.HostCall[pluginapi.HostModelStreamResponse](host, pluginabi.MethodHostModelExecuteStream, nestedRequest(r, body, true))
	if herr != nil {
		p.table.release(e)
		return executorStreamHeaders{}, herr
	}
	closeNested := sync.OnceFunc(func() {
		_, _ = abi.HostCall[struct{}](host, pluginabi.MethodHostModelStreamClose, pluginapi.HostModelStreamCloseRequest{StreamID: up.StreamID})
	})
	info := engine.ResponseInfo{Format: e.format.Engine, StatusCode: up.StatusCode, Framing: e.format.Framing, MediaType: mediaType(up.Headers)}
	s, fault := startStream(ctx, e.ex, info)
	if fault != nil {
		closeNested()
		p.table.release(e)
		return executorStreamHeaders{}, p.execRefusal(http.StatusBadGateway, engineCode(fault, codeStreamAborted), "the response stream could not be started")
	}
	f := &forwarder{p: p, e: e, s: s, host: host, upID: up.StreamID, outID: r.StreamID, closeNested: closeNested}
	f.ctx, f.cancel = context.WithCancelCause(context.Background())
	e.mu.Lock()
	e.cancel = f.cancel
	e.mu.Unlock()
	p.streams.Add(1)
	go f.run()
	return executorStreamHeaders{Headers: contentType(up.Headers, "text/event-stream")}, nil
}

func startStream(ctx context.Context, ex Exchange, info engine.ResponseInfo) (s Stream, f *engine.Fault) {
	defer func() {
		if recover() != nil {
			s, f = nil, &engine.Fault{Code: "stream_panic"}
		}
	}()
	s, f = ex.StartStream(ctx, info)
	if f == nil && s == nil {
		f = &engine.Fault{Code: "stream_refused"}
	}
	return s, f
}

// forwarder pumps one nested model stream into the client stream:
// stream_read → Push → emit 0..N frames; Done/Error → Stream.Finish → emit
// the allowed tail → close. The nested stream is detached from client
// cancellation by CPA (03 E5.4), so the forwarder always calls
// host.model.stream_close, including on deadlines, cancellation and panics.
type forwarder struct {
	p           *Plugin
	e           *entry
	s           Stream
	host        abi.Transport
	upID, outID string
	closeNested func()

	ctx    context.Context
	cancel context.CancelCauseFunc

	finished   bool // Stream.Finish was called
	closedOut  bool
	clientGone bool
}

func (f *forwarder) run() {
	defer f.p.streams.Done()
	defer f.p.table.release(f.e)
	defer f.closeNested()
	defer f.cancel(nil)
	defer func() {
		if rec := recover(); rec != nil {
			f.p.counters.inc("panic:stream")
			f.finishStream(engine.StreamEnd{Kind: engine.UpstreamFailure, Fault: &engine.Fault{Code: "plugin_panic"}}, false)
			f.closeOut(execError(http.StatusBadGateway, codeStreamAborted, "llm-guard stream failure"))
		}
	}()

	limits := f.e.rt.cfg.Limits
	total := time.AfterFunc(limits.StreamTimeout, func() { f.cancel(context.DeadlineExceeded) })
	defer total.Stop()
	idle := time.AfterFunc(limits.StreamIdleTimeout, func() { f.cancel(errStreamIdle) })
	defer idle.Stop()
	// Cancellation unblocks a pending stream_read by closing the nested stream.
	stopWatch := context.AfterFunc(f.ctx, f.closeNested)
	defer stopWatch()

	for {
		read, herr := abi.HostCall[pluginapi.HostModelStreamReadResponse](f.host, pluginabi.MethodHostModelStreamRead, pluginapi.HostModelStreamReadRequest{StreamID: f.upID})
		idle.Reset(limits.StreamIdleTimeout)
		if f.ctx.Err() != nil {
			f.end(f.endKind(), "")
			return
		}
		if herr != nil {
			f.end(engine.UpstreamFailure, herr.Message)
			return
		}
		if len(read.Payload) > 0 {
			if !f.deliver(f.s.Push(f.ctx, read.Payload)) {
				return
			}
		}
		switch {
		case read.Error != "":
			f.end(engine.UpstreamFailure, read.Error)
			return
		case read.Done:
			f.end(engine.CleanEOF, "")
			return
		}
	}
}

func (f *forwarder) endKind() engine.EndKind {
	cause := context.Cause(f.ctx)
	switch {
	case errors.Is(cause, context.DeadlineExceeded), errors.Is(cause, errStreamIdle):
		return engine.DeadlineExceeded
	default:
		return engine.ClientCanceled
	}
}

// deliver emits a Push/Finish result. It returns false once the stream is
// terminated (abort or client gone).
func (f *forwarder) deliver(res engine.StreamResult) bool {
	switch res.Action {
	case engine.Hold:
		return true
	case engine.Deliver, engine.PassUpstream:
		if res.Action == engine.PassUpstream || res.Partial {
			f.p.markPartial(f.e)
		}
		for _, frame := range res.Output {
			if len(frame) == 0 {
				continue
			}
			if _, herr := abi.HostCall[struct{}](f.host, pluginabi.MethodHostStreamEmit, streamUpdate{StreamID: f.outID, Payload: frame}); herr != nil {
				f.clientGone = true
				f.end(engine.ClientCanceled, "")
				return false
			}
		}
		return true
	default:
		f.finishStream(engine.StreamEnd{Kind: engine.UpstreamFailure, Fault: res.Fault}, false)
		f.closeOut(execError(http.StatusBadGateway, engineCode(res.Fault, codeStreamAborted), "the response stream was aborted"))
		return false
	}
}

// end finishes the engine stream, emits its tail when the client can still
// receive it and closes the client stream. An upstream failure is reported
// to the client as an error, never as a successful end (contract "Stream.Finish").
func (f *forwarder) end(kind engine.EndKind, upstreamErr string) {
	var fault *engine.Fault
	if kind == engine.UpstreamFailure {
		fault = &engine.Fault{Code: "upstream_failure"}
	}
	_, ok := f.finishStream(engine.StreamEnd{Kind: kind, Fault: fault}, !f.clientGone)
	switch {
	case !ok:
		f.closeOut(execError(http.StatusBadGateway, codeStreamAborted, "the response stream was aborted"))
	case f.clientGone || kind == engine.ClientCanceled:
		f.closeOut(nil)
	case kind == engine.DeadlineExceeded:
		f.closeOut(execError(http.StatusGatewayTimeout, "stream_deadline", "the response stream exceeded its deadline"))
	case kind == engine.UpstreamFailure:
		f.closeOut(&pluginabi.Error{Code: pluginabi.ErrorCodeStreamTruncated, Message: upstreamErr, HTTPStatus: http.StatusBadGateway})
	default:
		f.closeOut(nil)
	}
}

// finishStream calls Stream.Finish once and, when emit is set, writes the
// tail frames. It reports false when the engine aborted a stream that the
// client could still have received.
func (f *forwarder) finishStream(end engine.StreamEnd, emit bool) (engine.StreamResult, bool) {
	if f.finished {
		return engine.StreamResult{}, true
	}
	f.finished = true
	ctx, cancel := f.p.table.cleanup()
	defer cancel()
	var res engine.StreamResult
	panicked := true
	func() {
		defer func() { _ = recover() }()
		res = f.s.Finish(ctx, end)
		panicked = false
	}()
	if panicked {
		return res, false
	}
	switch res.Action {
	case engine.Deliver, engine.PassUpstream:
		if res.Action == engine.PassUpstream || res.Partial {
			f.p.markPartial(f.e)
		}
		for _, frame := range res.Output {
			if !emit || f.clientGone {
				break
			}
			if len(frame) == 0 {
				continue
			}
			if _, herr := abi.HostCall[struct{}](f.host, pluginabi.MethodHostStreamEmit, streamUpdate{StreamID: f.outID, Payload: frame}); herr != nil {
				f.clientGone = true
			}
		}
		return res, true
	default:
		return res, end.Kind == engine.ClientCanceled || end.Kind == engine.DeadlineExceeded
	}
}

func (f *forwarder) closeOut(detail *pluginabi.Error) {
	if f.closedOut {
		return
	}
	f.closedOut = true
	f.closeNested() // release the upstream before the client sees the end
	u := streamUpdate{StreamID: f.outID, ErrorDetail: detail}
	if detail != nil {
		u.Error = detail.Message
		f.p.counters.inc("stream_error:" + detail.Code)
	}
	_, _ = abi.HostCall[struct{}](f.host, pluginabi.MethodHostStreamClose, u)
}
