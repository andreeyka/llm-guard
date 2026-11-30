package guard

import (
	"context"
	"errors"
	"net"
	"net/http"
	"syscall"
	"testing"

	"github.com/lqqyt2423/go-mitmproxy/proxy"
)

// The end-to-end tests bound their waits by the test, never by the wall
// clock: on a loaded machine a request may take seconds, and only a real
// hang fails, through go test -timeout with a goroutine dump.

// loopbackListener opens the listener a test proxy serves on, or skips on
// a runner without loopback sockets.
func loopbackListener(t *testing.T) net.Listener {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if errors.Is(err, syscall.EPERM) || errors.Is(err, syscall.EACCES) {
		t.Skipf("loopback unavailable: %v", err)
	}
	if err != nil {
		t.Fatal(err)
	}
	return ln
}

// serveTestProxy serves p on a listener that stays open from the start, so
// no other process can take the port and no readiness polling is needed.
// The proxy is closed and drained when the test ends.
func serveTestProxy(t *testing.T, p *proxy.Proxy) string {
	t.Helper()
	ln := loopbackListener(t)
	done := make(chan error, 1)
	go func() { done <- p.Serve(ln) }()
	t.Cleanup(func() {
		p.Close()
		<-done
	})
	return ln.Addr().String()
}

// testTransport binds every request to the test's context.
type testTransport struct {
	ctx  context.Context
	base http.RoundTripper
}

func (r testTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	return r.base.RoundTrip(req.WithContext(r.ctx))
}

func testClient(t *testing.T, base http.RoundTripper) *http.Client {
	return &http.Client{Transport: testTransport{ctx: t.Context(), base: base}}
}

// dialTest opens a raw connection that the end of the test closes.
func dialTest(t *testing.T, addr string) net.Conn {
	t.Helper()
	var d net.Dialer
	c, err := d.DialContext(t.Context(), "tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return c
}
