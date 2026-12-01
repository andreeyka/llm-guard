package guard

import (
	"bytes"
	"cmp"
	"errors"
	"io"
	"mime"
	"sync"

	"github.com/andreeyka/llm-guard/engine"
	"github.com/lqqyt2423/go-mitmproxy/proxy"
)

func (a *Addon) Responseheaders(f *proxy.Flow) {
	fl := a.flow(f)
	if fl == nil || !fl.forwarded {
		return
	}
	ct := f.Response.Header.Get("Content-Type")
	media, _, err := mime.ParseMediaType(ct)
	if err != nil || media != "text/event-stream" {
		return
	}
	fl.streamType = ct
	f.Stream = true
	// The library's built-in SSE recorder retains every event. Stream directly
	// to the engine, then restore the header before the response is sent.
	f.Response.Header.Del("Content-Type")
}

type prefixReader struct {
	src    io.Reader
	prefix *bytes.Buffer
}

func (r *prefixReader) Read(b []byte) (int, error) {
	n, e := r.src.Read(b)
	if r.prefix != nil {
		r.prefix.Write(b[:n])
	}
	return n, e
}

// streamResponse hands an event stream to the engine. Content codings are
// removed first, so the client receives exactly the engine output and the
// written byte count confirms restorations.
func (a *Addon) streamResponse(f *proxy.Flow, fl *flow, r io.Reader) io.Reader {
	h := f.Response.Header
	h.Set("Content-Type", fl.streamType)
	if r == nil {
		return nil
	}
	var closeFn func()
	cs, err := codings(h)
	if err != nil {
		fl.degrade("unsupported_stream_encoding")
		return r
	}
	if len(cs) > 0 {
		var initial bytes.Buffer
		src := &prefixReader{r, &initial}
		var decoded io.Reader = src
		var opened []io.ReadCloser
		closeFn = sync.OnceFunc(func() {
			for i := len(opened) - 1; i >= 0; i-- {
				opened[i].Close()
			}
		})
		for i := len(cs) - 1; i >= 0; i-- {
			var d io.ReadCloser
			d, err = decoder(cs[i], decoded)
			if err != nil {
				break
			}
			opened = append(opened, d)
			decoded = d
		}
		src.prefix = nil
		if err != nil {
			closeFn()
			fl.degrade("unsupported_stream_encoding")
			return io.MultiReader(&initial, r)
		}
		r = decoded
		if done := f.Done(); done != nil {
			go func() { <-done; closeFn() }()
		}
	}
	setCodings(h, nil)
	h.Del("Content-Length")
	ctx := withFlow(fl.ctx, fl)
	start := fl.exchange.StartStream(ctx, engine.ResponseInfo{Format: fl.format, StatusCode: f.Response.StatusCode, Framing: engine.RawSSE, MediaType: fl.streamType})
	if start.Fault != nil {
		// Nothing of a stream the engine refuses reaches the client.
		if closeFn != nil {
			closeFn()
		}
		a.abort(f, fl, start.Fault.Code)
		return nil
	}
	fl.identity = true
	return &engineStream{src: r, stream: start.Stream, fl: fl, close: closeFn, buf: make([]byte, 32<<10)}
}

var errStreamAborted = errors.New("response stream aborted by the masking engine")

// engineStream reads upstream bytes, pushes them through the engine stream
// and yields exactly what the engine returns: restored frames, or retained
// upstream bytes after a pass-through switch. Abort ends the transport.
type engineStream struct {
	src    io.Reader
	stream *engine.Stream
	fl     *flow
	close  func()
	buf    []byte
	out    [][]byte
	err    error
}

func (s *engineStream) Read(p []byte) (int, error) {
	for len(s.out) == 0 {
		if s.err != nil {
			if s.close != nil {
				s.close()
			}
			return 0, s.err
		}
		s.fill()
	}
	n := copy(p, s.out[0])
	if s.out[0] = s.out[0][n:]; len(s.out[0]) == 0 {
		s.out = s.out[1:]
	}
	return n, nil
}

// fill pushes one upstream read and, at its end, finishes the stream.
func (s *engineStream) fill() {
	ctx := withFlow(s.fl.ctx, s.fl)
	n, err := s.src.Read(s.buf)
	if n > 0 {
		s.take(s.stream.Push(ctx, s.buf[:n]))
	}
	if err == nil || s.err != nil {
		return
	}
	end := engine.StreamEnd{Kind: engine.CleanEOF}
	if err != io.EOF {
		end.Kind = engine.UpstreamFailure
	}
	s.take(s.stream.Finish(ctx, end))
	if s.err == nil {
		s.err = err
	}
}

// take carries out one stream result checked by acceptStream.
func (s *engineStream) take(r engine.StreamResult) {
	if !acceptStream(s.fl, r) {
		s.out, s.err = nil, errStreamAborted
		return
	}
	for _, b := range r.Output {
		if len(b) > 0 {
			s.out = append(s.out, b)
		}
	}
}

// acceptStream checks a stream result at the host boundary and keeps its
// diagnosis as the flow reason. Only the combinations the contract allows
// emit bytes: Deliver without a fault, PassUpstream marked partial (its
// fault is a diagnosis), Hold with neither output nor fault. Anything else,
// Abort and unknown actions included, ends the transport with nothing sent.
func acceptStream(fl *flow, r engine.StreamResult) bool {
	valid := false
	switch r.Action {
	case engine.Deliver:
		valid = r.Fault == nil
	case engine.PassUpstream:
		valid = r.Partial
	case engine.Hold:
		valid = r.Fault == nil && len(r.Output) == 0
	}
	if r.Fault != nil {
		fl.reason = cmp.Or(fl.reason, r.Fault.Code)
	}
	if !valid && r.Action != engine.Abort {
		fl.reason = cmp.Or(fl.reason, "invalid_stream_result")
	}
	return valid
}
