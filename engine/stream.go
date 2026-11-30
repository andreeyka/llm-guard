package engine

import (
	"bytes"
	"context"
	"errors"
	"io"
	"time"

	"github.com/andreeyka/llm-guard/engine/internal/domain"
	"github.com/andreeyka/llm-guard/engine/internal/protocol"
)

// Stream is the sequential streaming half of an Exchange; it never owns transport.
// It shares the Exchange mutex.
type Stream struct {
	x *Exchange
	// mode is how input becomes output.
	mode      streamMode
	info      ResponseInfo
	framing   Framing
	ws        *protocol.WireStream
	undecided []byte // Auto framing input before its first significant byte
	reported  bool   // the pass-through fault was returned once
	progress  time.Time
	lines     lines // SSE line state for idle progress
	bare      bool  // input is one JSON document per Push
	finished  bool
	final     StreamResult
}

type streamMode uint8

const (
	streamRestore     streamMode = iota // restore markers
	streamTransparent                   // nothing to restore: deliver input as is
	streamPass                          // pass upstream bytes, partial
)

// StreamStart refuses streaming when Stream is nil or Fault is non-nil.
type StreamStart struct {
	Stream *Stream
	Fault  *Fault
}

// StartStream chooses the streaming response path after successful Mask. Non-2xx
// responses start in PassUpstream mode, as do non-SSE/non-JSON media types
// when restoration is required; metadata validation
// (including explicit framing and matching format) still precedes this decision.
// A masked request whose streaming the request did not declare (Begin.Streaming
// or "stream": true) was not checked for restorable streaming and refuses.
func (x *Exchange) StartStream(ctx context.Context, info ResponseInfo) StreamStart {
	if !x.usable() {
		return StreamStart{Fault: fault(CodeUnavailable, StageStream)}
	}
	x.mu.Lock()
	defer x.mu.Unlock()
	if x.restores() && x.masked && !x.streaming {
		return StreamStart{Fault: fault(CodeUnsupportedStream, StageStream)}
	}
	if f := x.respond(ctx, info, StageStream); f != nil {
		return StreamStart{Fault: f}
	}
	s := &Stream{x: x, info: info, framing: info.Framing, progress: x.e.deps.Clock()}
	shape := classifyResponse(info, nil, false)
	switch {
	case info.StatusCode < 200 || info.StatusCode > 299:
		s.mode = streamPass
	case !x.restores():
		s.mode = streamTransparent
	case shape == passResponse:
		s.mode = streamPass
	case shape == sseResponse:
		s.ws = x.wireStream(ctx, false)
	case shape == jsonResponse:
		s.ws, s.bare = x.wireStream(ctx, true), true
	}
	x.stream = s
	return StreamStart{Stream: s}
}

// StreamResult carries zero to many ordered frames. Deliver may have zero frames
// at clean terminal completion. Hold has no output and no fault; Abort has a fault
// and no output. PassUpstream has Partial=true and may carry a diagnostic Fault;
// it flushes exact retained upstream bytes from the first un-emitted input byte,
// then stays in pass-through for subsequent Push calls. Never duplicate an emitted
// prefix or reconstruct raw bytes from restored text. PendingBytes is all lanes.
type StreamResult struct {
	Action       ResponseAction
	Output       [][]byte
	PendingBytes uint64
	Partial      bool
	Fault        *Fault
}

// Push consumes a chunk; raw SSE may split at any UTF-8, JSON or marker byte.
// Choice/tool lanes remain isolated. A Hold result is explicit, never zero action.
// Under JSONDocument each Push is one complete JSON event. Cancellation and an
// expired StreamIdleTimeout abort the stream for good; keep-alive comments and
// blank lines are not progress.
func (s *Stream) Push(ctx context.Context, chunk []byte) StreamResult {
	if s == nil || !s.x.usable() {
		return StreamResult{Fault: fault(CodeUnavailable, StageStream)}
	}
	x := s.x
	x.mu.Lock()
	defer x.mu.Unlock()
	switch {
	case s.finished || x.finished:
		return StreamResult{Fault: fault(CodeInvalidState, StageStream)}
	case x.terminal != nil:
		return s.abort(x.terminal)
	case ctx.Err() != nil:
		return s.abort(contextFault(StageStream, ctx.Err()))
	}
	now := x.e.deps.Clock()
	if idle := x.p.budget.StreamIdleTimeout; idle > 0 && now.Sub(s.progress) > idle {
		return s.abort(fault(CodeIdleTimeout, StageStream))
	}
	x.capture[stageReceivedResponse].add(chunk)
	progressChunk := chunk
	if s.framing == Auto && s.mode == streamRestore && s.ws == nil {
		if r, decided := s.decide(ctx, chunk, false); !decided {
			return r
		}
		chunk = s.undecided
		progressChunk = bytes.TrimPrefix(chunk, []byte("\xef\xbb\xbf"))
		s.undecided = nil
	}
	if s.lines.useful(progressChunk, s.framing == JSONDocument || s.bare) {
		s.progress = now
	}
	var out [][]byte
	switch s.mode {
	case streamPass, streamTransparent:
		if len(chunk) > 0 {
			out = [][]byte{bytes.Clone(chunk)}
		}
	default:
		s.ws.Feed(ctx, chunk)
		out = s.ws.Take()
	}
	return s.result(out)
}

// decide resolves Auto framing from the first significant byte: '{' or '['
// starts bare JSON events, an SSE field or comment starts raw SSE, anything
// else passes upstream. Leading whitespace is held within pending limits.
func (s *Stream) decide(ctx context.Context, chunk []byte, eof bool) (StreamResult, bool) {
	s.undecided = append(s.undecided, chunk...)
	switch classifyResponse(s.info, s.undecided, eof) {
	case pendingResponse:
		if uint64(len(s.undecided)) > s.x.p.budget.MaxPendingStreamBytes {
			s.mode = streamPass
			return StreamResult{}, true
		}
		return StreamResult{Action: Hold, PendingBytes: uint64(len(s.undecided))}, false
	case jsonResponse:
		s.ws, s.bare = s.x.wireStream(ctx, true), true
	case sseResponse:
		s.ws = s.x.wireStream(ctx, false)
	default:
		s.mode = streamPass
	}
	return StreamResult{}, true
}

// lines follows SSE line state across pushes. Progress is any non-space byte of a line
// that is neither a comment (":") nor blank, wherever chunks split it; a
// comment cut into "\: keep-" and "alive\n\n" stays a keep-alive. Bare JSON
// documents have no comments: any non-space byte is progress.
type lines struct{ mid, comment bool }

func (l *lines) useful(chunk []byte, bare bool) bool {
	if bare {
		return len(bytes.TrimSpace(chunk)) > 0
	}
	useful := false
	for _, b := range chunk {
		switch {
		case b == '\n' || b == '\r':
			l.mid, l.comment = false, false
		case !l.mid:
			l.mid, l.comment = true, b == ':'
			useful = useful || !l.comment && b != ' ' && b != '\t'
		case !l.comment && b != ' ' && b != '\t':
			useful = true
		}
	}
	return useful
}

func (s *Stream) result(out [][]byte) StreamResult {
	x := s.x
	for _, b := range out {
		x.capture[stageClientResponse].add(b)
	}
	r := StreamResult{Output: out}
	if s.ws != nil {
		pending, _ := s.ws.Pending()
		r.PendingBytes = uint64(pending)
	}
	switch {
	case s.mode == streamPass:
		r.Action, r.Partial = PassUpstream, true
	case s.ws != nil && s.ws.PassThrough():
		r.Action, r.Partial = PassUpstream, true
		if !s.reported {
			s.reported = true
			r.Fault = &Fault{Code: CodeRestoreFailed, Stage: StageStream, Reason: passReason(s.ws.Cause())}
		}
	case len(out) == 0:
		r.Action = Hold
	default:
		r.Action = Deliver
	}
	return r
}

// passReason names why a stream fell back to pass-through, without payload.
func passReason(err error) string {
	switch {
	case err == nil:
		return ""
	case errors.Is(err, protocol.ErrSSEFrameTooLarge):
		return "pending_limit"
	case errors.Is(err, protocol.ErrSSEInvalidUTF8), errors.Is(err, protocol.ErrSSEIncompleteFrame):
		return "invalid_framing"
	case errors.Is(err, errUpstreamFailure):
		return CodeUpstreamFailure
	}
	return "unrestorable_stream"
}

var errUpstreamFailure = errors.New("upstream failure")

func (s *Stream) abort(f *Fault) StreamResult {
	s.finished = true
	s.final = StreamResult{Fault: f}
	s.x.resp = response{done: true, partial: true}
	s.keepDelivered()
	return s.final
}

// keepDelivered records the restorations already handed to the host, so a
// degraded or interrupted stream still reports what it delivered. Partial
// keeps history unpublished either way.
func (s *Stream) keepDelivered() {
	if ws := s.ws; ws != nil {
		s.x.resp.hits, s.x.resp.truncated = ws.Restored(), ws.Truncated()
		s.x.resp.confirmed = func(written int) []domain.Occurrence { return ws.ConfirmedThrough(written) }
	}
}

// EndKind states why no further upstream input will arrive; zero is failure.
type EndKind uint8

const (
	UpstreamFailure EndKind = iota
	CleanEOF
	ClientCanceled
	DeadlineExceeded
)

// StreamEnd carries a safe cause; final upstream payload must be Push-ed first.
type StreamEnd struct {
	Kind  EndKind
	Fault *Fault
}

// Finish flushes a valid clean tail before transport closes. Incomplete markers,
// parse failures, provider refusal/error events and pending-limit failures switch
// to PassUpstream with the exact retained upstream bytes, Partial=true. Upstream
// failure may flush that retained prefix but never synthesizes a successful EOF.
// Client cancellation/deadline aborts without output. No partial/pass-through
// response publishes child history. Repeated Finish emits no frames: it repeats
// the first action without output.
func (s *Stream) Finish(ctx context.Context, end StreamEnd) StreamResult {
	if s == nil || !s.x.usable() {
		return StreamResult{Fault: fault(CodeUnavailable, StageStream)}
	}
	x := s.x
	x.mu.Lock()
	defer x.mu.Unlock()
	if s.finished {
		return s.final
	}
	switch {
	case end.Kind == ClientCanceled:
		return s.abort(fault(CodeClientCanceled, StageStream))
	case end.Kind == DeadlineExceeded:
		return s.abort(fault(CodeDeadline, StageStream))
	case end.Kind > DeadlineExceeded:
		return s.abort(&Fault{Code: CodeInvalidInput, Stage: StageStream, Reason: "unknown end kind"})
	case x.terminal != nil:
		return s.abort(x.terminal)
	case ctx.Err() != nil:
		return s.abort(contextFault(StageStream, ctx.Err()))
	}
	var out [][]byte
	if s.framing == Auto && s.mode == streamRestore && s.ws == nil && end.Kind == CleanEOF {
		s.decide(ctx, nil, true)
		if s.ws != nil {
			s.ws.Feed(ctx, s.undecided)
			s.undecided = nil
		}
	}
	if len(s.undecided) > 0 {
		out = [][]byte{s.undecided}
		s.undecided = nil
		s.mode = streamPass
	}
	if s.ws != nil {
		cause := io.EOF
		if end.Kind == UpstreamFailure {
			cause = errUpstreamFailure
		}
		s.ws.End(ctx, cause)
		out = append(out, s.ws.Take()...)
	}
	r := s.result(out)
	if r.Action == Hold {
		r.Action = Deliver
	}
	if end.Kind == UpstreamFailure {
		r.Action, r.Partial = PassUpstream, true
		r.Fault = end.Fault
		if r.Fault == nil {
			r.Fault = fault(CodeUpstreamFailure, StageStream)
		}
	}
	x.resp = response{done: true, delivered: r.Action == Deliver, partial: r.Partial}
	s.keepDelivered()
	if s.ws != nil && r.Action == Deliver {
		x.resp.completedID = s.ws.CompletedID()
	}
	s.finished = true
	if err := x.emit(ctx, EventResponse, StageStream, time.Time{}); err != nil {
		x.resp.delivered = false
		return s.abort(fault(CodeAuditFailed, StageStream))
	}
	s.final = r
	s.final.Output, s.final.PendingBytes = nil, 0
	return r
}
