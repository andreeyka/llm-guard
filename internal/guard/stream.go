package guard

import (
	"bytes"
	"github.com/andreeyka/llm-guard/engine/protocol"
	"github.com/lqqyt2423/go-mitmproxy/proxy"
	"io"
	"mime"
	"sync"
)

func (a *Addon) Responseheaders(f *proxy.Flow) {
	x := a.flow(f)
	if x == nil || !x.admitted || a.cfg.Mode != "mask" || f.Response.StatusCode < 200 || f.Response.StatusCode >= 300 {
		return
	}
	ct := f.Response.Header.Get("Content-Type")
	media, _, err := mime.ParseMediaType(ct)
	if err != nil || media != "text/event-stream" {
		return
	}
	x.streamType = ct
	f.Stream = true
	// The library's built-in SSE recorder retains every event. Stream directly
	// to our bounded framer, then restore the header before the response is sent.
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
func (a *Addon) streamResponse(f *proxy.Flow, x *activeFlow, r io.Reader) io.Reader {
	h := f.Response.Header
	h.Set("Content-Type", x.streamType)
	if r == nil {
		return nil
	}
	var closeFn func()
	enc := h.Get("Content-Encoding")
	if enc != "" && enc != "identity" {
		var initial bytes.Buffer
		src := &prefixReader{r, &initial}
		decoded, err := decoder(enc, src)
		src.prefix = nil
		if err != nil {
			a.pass(f, "unsupported_stream_encoding")
			return io.MultiReader(&initial, r)
		}
		h.Del("Content-Encoding")
		r = decoded
		closeFn = sync.OnceFunc(func() { decoded.Close() })
	}
	h.Del("Content-Length")
	if x.audit != nil && x.audit.captureOriginals {
		x.audit.received = &capture{}
		r = io.TeeReader(r, x.audit.received)
	}
	limit := int(min(a.cfg.MaxBodyBytes, 4<<20))
	var wire *protocol.WireStream
	if x.responsesJSON {
		wire = protocol.NewResponsesJSONStream(x.ctx, r, &x.turn, limit)
	} else {
		wire = protocol.NewWireStream(x.ctx, r, x.format, &x.turn, limit)
	}
	if x.audit != nil {
		x.audit.wire = wire
	}
	if closeFn != nil && f.Done() != nil {
		go func() { <-f.Done(); closeFn() }()
	}
	return &completionReader{r: wire, complete: func() {
		if closeFn != nil {
			closeFn()
		}
		x.id = wire.CompletedID()
		a.complete(f, x)
	}}
}
