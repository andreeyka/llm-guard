package guard

import (
	"context"
	"errors"
	"net"
	"net/http"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/lqqyt2423/go-mitmproxy/proxy"
)

// The end-to-end tests bound their waits by the test, never by the wall
// clock: on a loaded machine a request may take seconds, and only a real
// hang fails, through go test -timeout with a goroutine dump. Graceful proxy
// shutdown uses the production 15-second drain budget and reports a timeout.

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
	addr, _ := serveTestProxyShutdown(t, p)
	return addr
}

func serveTestProxyShutdown(t *testing.T, p *proxy.Proxy) (string, func()) {
	t.Helper()
	ln := loopbackListener(t)
	done := make(chan error, 1)
	go func() { done <- p.Serve(ln) }()
	shutdown := sync.OnceFunc(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		if err := p.Shutdown(ctx); err != nil {
			_ = p.Close()
			t.Errorf("shutdown proxy: %v", err)
		}
		<-done
	})
	t.Cleanup(shutdown)
	return ln.Addr().String(), shutdown
}

func startGuardProxyShutdown(t *testing.T, addon proxy.Addon, maxBody int64) (string, func()) {
	t.Helper()
	p, err := proxy.NewProxy(&proxy.Options{CaRootPath: t.TempDir(), StreamLargeBodies: maxBody + 1})
	if err != nil {
		t.Fatal(err)
	}
	p.AddAddon(addon)
	p.SetShouldInterceptRule(func(*http.Request) bool { return true })
	return serveTestProxyShutdown(t, p)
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
