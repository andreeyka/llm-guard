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

var errClientCanceledOpen = errors.New("request completed while the stream was opening")

// executeStream claims the exchange, opens the nested host stream and starts
// the forwarding goroutine. Every failure before the response headers is an
// executor error; afterwards failures close the client stream with an
// error_detail (06 §2.3).
//
// The stream's cancel function is installed before the nested stream is
// opened, so a request.complete(failed/canceled) that arrives while
// host.model.execute_stream is still running is not lost (review V2).
func (p *Plugin) executeStream(ctx context.Context, r executorRequest) (executorStreamHeaders, *pluginabi.Error) {
	e, body, perr := p.claimExchange(ctx, r)
	if perr != nil {
		return executorStreamHeaders{}, perr
	}
	host := p.transport()
	f := &forwarder{p: p, e: e, host: host, outID: r.StreamID}
	handed := false
	defer func() {
		if !handed {
			if f.closeNested != nil {
				f.closeNested()
			}
			if f.cancel != nil {
				f.cancel(nil)
			}
			p.table.release(e)
		}
	}()
	f.ctx, f.cancel = context.WithCancelCause(e.ctx(context.Background()))
	e.setCancel(f.cancel)

	up, herr := abi.HostCall[hostStream](host, pluginabi.MethodHostModelExecuteStream, nestedRequest(r, body, true))
	if herr != nil {
		return executorStreamHeaders{}, herr
	}
	f.upID = up.StreamID
	f.closeNested = sync.OnceFunc(func() {
		guarded(func() {
			_, _ = abi.HostCall[struct{}](host, pluginabi.MethodHostModelStreamClose, pluginapi.HostModelStreamCloseRequest{StreamID: up.StreamID})
		})
	})
	if f.ctx.Err() != nil {
		return executorStreamHeaders{}, p.execRefusal(499, codeStreamAborted, errClientCanceledOpen.Error())
	}
	if up.Credential != nil && !p.serveCredential(e, up.Credential) {
		e.note.refuse(codeCredentialMismatch)
		p.table.terminate(e, engine.Delivery{Outcome: engine.DeliveryFailed})
		return executorStreamHeaders{}, p.execRefusal(http.StatusConflict, codeCredentialMismatch, "the conversation continues on another upstream credential")
	}
	info := engine.ResponseInfo{Format: e.format.Engine, StatusCode: up.StatusCode, Framing: e.format.Framing, MediaType: mediaType(up.Headers)}
	type started struct {
		s Stream
		f *engine.Fault
	}
	st, outcome := entryOp(ctx, p.table, e, "start_stream", e.rt.cfg.Limits.RestoreTimeout, func(ctx context.Context) started {
		s, fault := e.ex.StartStream(ctx, info)
		return started{s, fault}
	})
	if outcome != boundedDone || st.f != nil || st.s == nil {
		code := codeStreamAborted
		if outcome == boundedDone {
			code = engineCode(st.f, codeStreamAborted)
		}
		return executorStreamHeaders{}, p.execRefusal(http.StatusBadGateway, code, "the response stream could not be started")
	}
	f.s = st.s
	hdrs := contentType(up.Headers, "text/event-stream")
	handed = true
	spawn(p.counters.inc, "stream", f.run)
	return executorStreamHeaders{Headers: hdrs}, nil
}

// forwarder pumps one nested model stream into the client stream:
// stream_read → Push → emit 0..N frames; Done/Error → Stream.Finish → emit
// the allowed tail → close. The nested stream is detached from client
// cancellation by CPA (03 E5.4), so the forwarder always calls
// host.model.stream_close, including on deadlines, cancellation and panics.
// It holds the exchange reference claimed by executeStream until it exits.
type forwarder struct {
	p           *Plugin
	e           *entry
	s           Stream
	host        abi.Transport
	upID, outID string
	closeNested func() // idempotent and panic-safe

	ctx    context.Context
	cancel context.CancelCauseFunc

	finished   bool // Stream.Finish was called
	closedOut  bool
	clientGone bool
}

func (f *forwarder) run() {
	start := time.Now()
	defer func() { f.p.table.timings.observe("stream", time.Since(start)) }()
	defer f.p.table.release(f.e)
	defer f.cancel(nil)
	defer f.closeNested()
	defer func() {
		if rec := recover(); rec != nil {
			f.p.counters.inc("panic:stream")
			guarded(func() {
				f.finishStream(engine.StreamEnd{Kind: engine.UpstreamFailure, Fault: &engine.Fault{Code: "plugin_panic"}}, false)
			})
			guarded(func() { f.closeOut(execError(http.StatusBadGateway, codeStreamAborted, "llm-guard stream failure")) })
		}
	}()

	limits := f.e.rt.cfg.Limits
	total := time.AfterFunc(limits.StreamTimeout, func() { f.cancel(context.DeadlineExceeded) })
	defer total.Stop()
	idle := time.AfterFunc(limits.StreamIdleTimeout, func() { f.cancel(errStreamIdle) })
	defer idle.Stop()
	// Cancellation unblocks a pending stream_read by closing the nested
	// stream; closeNested recovers its own panics (review V3).
	stopWatch := context.AfterFunc(f.ctx, f.closeNested)
	defer stopWatch()

	for {
		read, herr := abi.HostCall[pluginapi.HostModelStreamReadResponse](f.host, pluginabi.MethodHostModelStreamRead, pluginapi.HostModelStreamReadRequest{StreamID: f.upID})
		if f.ctx.Err() != nil {
			f.end(f.endKind(), "")
			return
		}
		if herr != nil {
			f.end(engine.UpstreamFailure, herr.Message)
			return
		}
		// Only useful progress extends the idle deadline: empty keep-alive
		// reads do not (review V8).
		if len(read.Payload) > 0 {
			idle.Reset(limits.StreamIdleTimeout)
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

// deliver emits a Push result. It returns false once the stream is
// terminated (invalid result, abort or client gone).
func (f *forwarder) deliver(res engine.StreamResult) bool {
	if !validPush(res) {
		f.abort(res.Fault)
		return false
	}
	f.p.counters.peak("stream_pending_bytes_max", res.PendingBytes)
	if res.Action == engine.Hold {
		f.p.counters.inc("stream_hold")
		return true
	}
	f.p.notePassUpstream(f.e, res)
	if !f.emit(res.Output) {
		f.end(engine.ClientCanceled, "")
		return false
	}
	return true
}

func (f *forwarder) abort(fault *engine.Fault) {
	f.finishStream(engine.StreamEnd{Kind: engine.UpstreamFailure, Fault: fault}, false)
	f.closeOut(execError(http.StatusBadGateway, engineCode(fault, codeStreamAborted), "the response stream was aborted"))
}

// emit writes frames to the client stream; false means the client is gone.
func (f *forwarder) emit(frames [][]byte) bool {
	for _, frame := range frames {
		if f.clientGone {
			return false
		}
		if len(frame) == 0 {
			continue
		}
		if _, herr := abi.HostCall[struct{}](f.host, pluginabi.MethodHostStreamEmit, streamUpdate{StreamID: f.outID, Payload: frame}); herr != nil {
			f.clientGone = true
			return false
		}
	}
	return !f.clientGone
}

// end finishes the engine stream, emits its tail when the client can still
// receive it and closes the client stream. An upstream failure is reported
// to the client as an error, never as a successful end (contract "Stream.Finish").
func (f *forwarder) end(kind engine.EndKind, upstreamErr string) {
	var fault *engine.Fault
	if kind == engine.UpstreamFailure {
		fault = &engine.Fault{Code: "upstream_failure"}
	}
	ok := f.finishStream(engine.StreamEnd{Kind: kind, Fault: fault}, !f.clientGone)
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
// tail frames. It reports false when the engine aborted (or returned an
// invalid result for) a stream that the client could still have received.
func (f *forwarder) finishStream(end engine.StreamEnd, emit bool) bool {
	if f.finished {
		return true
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
	stopped := end.Kind == engine.ClientCanceled || end.Kind == engine.DeadlineExceeded
	switch {
	case panicked:
		return false
	case !validFinish(res):
		return stopped
	}
	f.p.notePassUpstream(f.e, res)
	if emit && !stopped {
		f.emit(res.Output)
	}
	return true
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
	guarded(func() { _, _ = abi.HostCall[struct{}](f.host, pluginabi.MethodHostStreamClose, u) })
}

// notePassUpstream marks a degraded exchange and counts pass-through bytes.
func (p *Plugin) notePassUpstream(e *entry, res engine.StreamResult) {
	if res.Action != engine.PassUpstream && !res.Partial {
		return
	}
	p.markPartial(e)
	if res.Action == engine.PassUpstream {
		var n uint64
		for _, f := range res.Output {
			n += uint64(len(f))
		}
		p.counters.add("pass_upstream_bytes", n)
	}
}
