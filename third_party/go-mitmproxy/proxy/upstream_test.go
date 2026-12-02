package proxy

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/lqqyt2423/go-mitmproxy/internal/helper"
)

func TestDialControlIgnoresEnvironmentProxy(t *testing.T) {
	// ProxyFromEnvironment caches process environment; isolate this test from
	// other tests that may already have initialized that cache.
	if os.Getenv("GUARD_TEST_PROXY_ENV") != "1" {
		for _, name := range []string{"HTTPS_PROXY", "HTTP_PROXY", "ALL_PROXY"} {
			t.Setenv(name, "http://127.0.0.1:1")
		}
		for _, name := range []string{"NO_PROXY", "no_proxy", "REQUEST_METHOD"} {
			t.Setenv(name, "")
		}
		t.Setenv("GUARD_TEST_PROXY_ENV", "1")
		out, err := exec.Command(os.Args[0], "-test.v", "-test.run=^TestDialControlIgnoresEnvironmentProxy$").CombinedOutput()
		if err != nil || !strings.Contains(string(out), "--- PASS: TestDialControlIgnoresEnvironmentProxy (") {
			t.Fatalf("subprocess: %v\n%s", err, out)
		}
		return
	}
	var calls atomic.Int32
	denied := errors.New("destination denied")
	p := &Proxy{Opts: &Options{DialControl: func(_, _ string, _ syscall.RawConn) error { calls.Add(1); return denied }}}
	req := &http.Request{Host: "destination.test:443", URL: &url.URL{Scheme: "https", Host: "127.0.0.1:1"}}
	u, err := p.getUpstreamProxyUrl(req)
	if err != nil || u != nil {
		t.Errorf("controlled proxy: URL=%v err=%v", u, err)
	}
	conn, err := p.getUpstreamConn(context.Background(), req)
	if conn != nil {
		conn.Close()
	}
	if !errors.Is(err, denied) || calls.Load() != 1 {
		t.Errorf("dial: err=%v calls=%d", err, calls.Load())
	}
	p.Opts.DialControl = nil
	u, err = p.getUpstreamProxyUrl(req)
	if err != nil || u == nil || u.String() != "http://127.0.0.1:1" {
		t.Fatalf("local proxy: URL=%v err=%v", u, err)
	}
}

func TestDialControlIgnoresMutatedUpstream(t *testing.T) {
	p, err := NewProxy(&Options{CaRootPath: t.TempDir(), DialControl: func(_, _ string, _ syscall.RawConn) error { return nil }})
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	p.Opts.Upstream = "http://127.0.0.1:1"
	req := &http.Request{Host: "destination.test:443"}
	if u, err := p.getUpstreamProxyUrl(req); err != nil || u != nil {
		t.Fatalf("mutated upstream: URL=%v err=%v", u, err)
	}
	trusted, _ := url.Parse("http://127.0.0.1:2")
	p.SetUpstreamProxy(func(*http.Request) (*url.URL, error) { return trusted, nil })
	if u, err := p.getUpstreamProxyUrl(req); err != nil || u != trusted {
		t.Fatalf("trusted callback: URL=%v err=%v", u, err)
	}
}

func TestGetProxyConnDialerRejectsUpstream(t *testing.T) {
	for _, scheme := range []string{"http", "https", "socks5"} {
		t.Run(scheme, func(t *testing.T) {
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer ln.Close()
			denied := errors.New("upstream denied")
			var calls atomic.Int32
			d := &net.Dialer{Timeout: time.Second, Control: func(_, address string, _ syscall.RawConn) error {
				if address != ln.Addr().String() {
					t.Errorf("dial address=%s", address)
				}
				calls.Add(1)
				return denied
			}}
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			c, err := helper.GetProxyConn(ctx, d, &url.URL{Scheme: scheme, Host: ln.Addr().String()}, "destination.test:443", false)
			if c != nil {
				c.Close()
				t.Error("returned a connection despite refusal")
			}
			if !errors.Is(err, denied) || calls.Load() != 1 {
				t.Fatalf("err=%v calls=%d", err, calls.Load())
			}
		})
	}
}

func TestNewProxyRejectsUpstreamWithDialControl(t *testing.T) {
	p, err := NewProxy(&Options{CaRootPath: t.TempDir(), Upstream: "http://127.0.0.1:1", DialControl: func(_, _ string, _ syscall.RawConn) error { return nil }})
	if p != nil {
		p.Close()
	}
	if err == nil {
		t.Fatal("accepted Upstream with DialControl")
	}
}

func TestGetProxyConnUsesDialer(t *testing.T) {
	for _, secure := range []bool{false, true} {
		name := "http"
		if secure {
			name = "https"
		}
		t.Run(name, func(t *testing.T) {
			s := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodConnect || r.Host != "destination.test:443" {
					t.Errorf("unexpected request: %s %s", r.Method, r.Host)
				}
				w.WriteHeader(http.StatusOK)
			}))
			if secure {
				s.StartTLS()
			} else {
				s.Start()
			}
			defer s.Close()
			var calls atomic.Int32
			p := &Proxy{Opts: &Options{SslInsecure: secure, DialControl: func(_, _ string, _ syscall.RawConn) error { calls.Add(1); return nil }}}
			u, _ := url.Parse(s.URL)
			p.SetUpstreamProxy(func(*http.Request) (*url.URL, error) { return u, nil })
			c, err := p.getUpstreamConn(context.Background(), &http.Request{URL: &url.URL{Scheme: "https", Host: "destination.test:443"}})
			if err != nil {
				t.Fatal(err)
			}
			c.Close()
			if calls.Load() != 1 {
				t.Fatalf("dialer Control calls = %d, want 1", calls.Load())
			}
		})
	}
}
