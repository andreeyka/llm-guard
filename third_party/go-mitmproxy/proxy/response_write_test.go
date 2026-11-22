package proxy

import (
	"errors"
	"io"
	"net/http/httptest"
	"testing"
)

type failedFlush struct {
	*httptest.ResponseRecorder
	err error
}

func (w failedFlush) FlushError() error { return w.err }

type deliveryProbe struct {
	data      string
	sent, ack bool
}

func (p *deliveryProbe) Read(b []byte) (int, error) {
	if !p.sent {
		p.sent = true
		return copy(b, p.data), nil
	}
	p.ack = true
	return 0, io.EOF
}
func TestCopyStopsOnFlushError(t *testing.T) {
	cause := errors.New("client closed during flush")
	for _, body := range []string{`{"output":[]}`, "data: [DONE]\n\n"} {
		for _, failure := range []error{nil, cause} {
			p := &deliveryProbe{data: body}
			rec := httptest.NewRecorder()
			err := copyResponseStream(failedFlush{rec, failure}, p)
			if !errors.Is(err, failure) || p.ack != (failure == nil) || rec.Body.String() != body {
				t.Fatalf("completion=%v copy error=%v, want %v", p.ack, err, failure)
			}
		}
	}
}
