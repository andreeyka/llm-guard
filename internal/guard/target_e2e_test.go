package guard

import (
	"bufio"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"syscall"

	"strings"
	"sync/atomic"
	"testing"
	"testing/fstest"

	"github.com/andreeyka/llm-guard/console/endpoints"
	"github.com/lqqyt2423/go-mitmproxy/proxy"
	"llm-guard/internal/access"
)

type targetListener struct {
	net.Listener
	accepted, wire *atomic.Int64
}

func (l targetListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	l.accepted.Add(1)
	return countingConn{c, l.wire}, nil
}

func targetProvider(t *testing.T) (*httptest.Server, *atomic.Int64, *atomic.Int64, *atomic.Int64) {
	t.Helper()
	accepted, wire, requests := &atomic.Int64{}, &atomic.Int64{}, &atomic.Int64{}
	p := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { requests.Add(1); w.WriteHeader(204) }))
	p.Listener = targetListener{p.Listener, accepted, wire}
	p.StartTLS()
	t.Cleanup(p.Close)
	return p, accepted, wire, requests
}

// Lazy certificate lookup is local to these tests. Production retains the
// eager handshake; it may send TLS records, but never a refused HTTP request.
func targetGuard(t *testing.T, provider *httptest.Server, eager bool) (string, *x509.CertPool) {
	t.Helper()
	a := guardWithEndpoint(t, "bootstrap: {on_unsupported: block}", &recordingProvider{Server: provider})
	ca := t.TempDir()
	p, err := proxy.NewProxy(&proxy.Options{CaRootPath: ca})
	if err != nil {
		t.Fatal(err)
	}
	p.AddAddon(proxy.NewUpstreamCertAddon(eager))
	p.AddAddon(a)
	p.SetShouldInterceptRule(func(*http.Request) bool { return true })
	addr := serveTestProxy(t, p)
	raw, err := os.ReadFile(filepath.Join(ca, "mitmproxy-ca-cert.pem"))
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(raw) {
		t.Fatal("missing MITM CA")
	}
	if provider.TLS != nil {
		trustForTest(provider.Certificate())
	}
	return addr, roots
}

func targetConnect(t *testing.T, addr, host string) net.Conn {
	t.Helper()
	c := dialTest(t, addr)
	fmt.Fprintf(c, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", host, host)
	r, err := http.ReadResponse(bufio.NewReader(c), nil)
	if err != nil || r.StatusCode != 200 {
		t.Fatalf("CONNECT: %v %v", r, err)
	}
	return c
}

func TestAbsoluteWebSocketSchemeIsJudged(t *testing.T) {
	for _, eager := range []bool{false, true} {
		t.Run(fmt.Sprintf("eager=%v", eager), func(t *testing.T) {
			for _, tc := range []struct {
				scheme string
				status int
				reason string
			}{
				{"wss", 422, "unregistered_operation"}, {"http", 421, "misdirected_request"},
			} {
				t.Run(tc.scheme, func(t *testing.T) {
					p, accepted, wire, requests := targetProvider(t)
					addr, roots := targetGuard(t, p, eager)
					host := strings.TrimPrefix(p.URL, "https://")
					c := tls.Client(targetConnect(t, addr, host), &tls.Config{RootCAs: roots, ServerName: "127.0.0.1"})
					defer c.Close()
					if err := c.HandshakeContext(t.Context()); err != nil {
						t.Fatal(err)
					}
					fmt.Fprintf(c, "GET %s://%s/v1/unlisted HTTP/1.1\r\nHost: %s\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n", tc.scheme, host, host)
					r, err := http.ReadResponse(bufio.NewReader(c), nil)
					if err != nil {
						t.Fatal(err)
					}
					b, _ := io.ReadAll(r.Body)
					r.Body.Close()
					if r.StatusCode != tc.status || !strings.Contains(string(b), tc.reason) {
						t.Errorf("response %d %s", r.StatusCode, b)
					}
					if requests.Load() != 0 {
						t.Error("refused HTTP request reached upstream")
					}
					if !eager && (accepted.Load() != 0 || wire.Load() != 0) {
						t.Errorf("upstream accepted %d connections and %d bytes", accepted.Load(), wire.Load())
					}
				})
			}
		})
	}
}

// Only the first TLS record header is changed; the handshake remains a real
// crypto/tls ClientHello, sent exclusively to a loopback listener.
type recordVersionConn struct {
	net.Conn
	first bool
}

func (c *recordVersionConn) Write(b []byte) (int, error) {
	if !c.first {
		c.first = true
		b = append([]byte(nil), b...)
		if len(b) >= 3 && b[0] == 0x16 {
			b[2] = 4
		}
	}
	return c.Conn.Write(b)
}

func TestTLSRecordVersionStillIntercepted(t *testing.T) {
	for _, eager := range []bool{false, true} {
		t.Run(fmt.Sprintf("eager=%v", eager), func(t *testing.T) {
			p, accepted, wire, requests := targetProvider(t)
			addr, roots := targetGuard(t, p, eager)
			host := strings.TrimPrefix(p.URL, "https://")
			c := tls.Client(&recordVersionConn{Conn: targetConnect(t, addr, host)}, &tls.Config{InsecureSkipVerify: true})
			defer c.Close()
			err := c.HandshakeContext(t.Context())
			if !eager && (accepted.Load() != 0 || wire.Load() != 0) {
				t.Fatalf("ClientHello escaped interception: %d connections, %d bytes", accepted.Load(), wire.Load())
			}
			if err != nil {
				t.Fatalf("MITM handshake failed: %v", err)
			}
			if _, err := c.ConnectionState().PeerCertificates[0].Verify(x509.VerifyOptions{Roots: roots, DNSName: "127.0.0.1"}); err != nil {
				t.Fatalf("not a MITM certificate: %v", err)
			}
			fmt.Fprintf(c, "GET /v1/unlisted HTTP/1.1\r\nHost: %s\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n", host)
			r, err := http.ReadResponse(bufio.NewReader(c), nil)
			if err != nil {
				t.Fatal(err)
			}
			b, _ := io.ReadAll(r.Body)
			r.Body.Close()
			if r.StatusCode != 422 || !strings.Contains(string(b), "unregistered_operation") {
				t.Fatalf("addon did not refuse: %d %s", r.StatusCode, b)
			}
			if requests.Load() != 0 || (!eager && accepted.Load() != 0) {
				t.Fatal("refused request reached upstream")
			}
		})
	}
}

func TestTargetNoncanonicalPort(t *testing.T) {
	for _, tunnel := range []bool{false, true} {
		t.Run(fmt.Sprintf("tunnel=%v", tunnel), func(t *testing.T) {
			p, _, _, requests := targetProvider(t)
			if !tunnel {
				p.Close()
				p = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { requests.Add(1); w.WriteHeader(204) }))
				t.Cleanup(p.Close)
			}
			addr, roots := targetGuard(t, p, false)
			host := strings.TrimPrefix(strings.TrimPrefix(p.URL, "https://"), "http://")
			h, port, _ := net.SplitHostPort(host)
			padded := net.JoinHostPort(h, "0"+port)
			var c net.Conn
			target := "http://" + padded + "/v1/unlisted"
			if tunnel {
				tc := tls.Client(targetConnect(t, addr, padded), &tls.Config{RootCAs: roots, ServerName: h})
				if err := tc.HandshakeContext(t.Context()); err != nil {
					t.Fatal(err)
				}
				c, target = tc, "/v1/unlisted"
			} else {
				c = dialTest(t, addr)
			}
			defer c.Close()
			body := `{"input":"secret"}`
			fmt.Fprintf(c, "POST %s HTTP/1.1\r\nHost: %s\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s", target, padded, len(body), body)
			r, err := http.ReadResponse(bufio.NewReader(c), nil)
			if err != nil {
				t.Fatal(err)
			}
			b, _ := io.ReadAll(r.Body)
			r.Body.Close()
			if r.StatusCode != 400 || !strings.Contains(string(b), "invalid_authority") {
				t.Errorf("response %d %s", r.StatusCode, b)
			}
			if requests.Load() != 0 {
				t.Errorf("upstream got %d requests", requests.Load())
			}
		})
	}
}

func TestAbsoluteHTTPSDialControl(t *testing.T) {
	for _, public := range []bool{false, true} {
		for _, deny := range []bool{false, true} {
			t.Run(fmt.Sprintf("public=%v/deny=%v", public, deny), func(t *testing.T) {
				var accepted, wire, requests, controls atomic.Int64
				bodies := make(chan string, 1)
				upstream := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					b, _ := io.ReadAll(r.Body)
					bodies <- string(b)
					requests.Add(1)
					w.WriteHeader(204)
				}))
				upstream.Listener = targetListener{upstream.Listener, &accepted, &wire}
				upstream.StartTLS()
				t.Cleanup(upstream.Close)
				trustForTest(upstream.Certificate())
				_, port, _ := net.SplitHostPort(upstream.Listener.Addr().String())
				portNumber, _ := strconv.Atoi(port)
				policy := access.DialControl([]int{portNumber}, []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")})
				opts := &proxy.Options{CaRootPath: t.TempDir(), DenyRawTunnel: public}
				opts.DialControl = func(network, address string, c syscall.RawConn) error {
					controls.Add(1)
					if deny {
						return errors.New("test: upstream denied")
					}
					if public {
						return policy(network, address, c)
					}
					return nil
				}
				if public {
					opts.TLSConfig = upstream.TLS.Clone()
				}
				p, err := proxy.NewProxy(opts)
				if err != nil {
					t.Fatal(err)
				}
				a := guardWithEndpoint(t, "bootstrap: {on_unsupported: block}", &recordingProvider{Server: upstream})
				p.AddAddon(a)
				addr := serveTestProxy(t, p)
				send := func(body string) int {
					var c net.Conn = dialTest(t, addr)
					if public {
						c = tls.Client(c, &tls.Config{InsecureSkipVerify: true})
					}
					defer c.Close()
					fmt.Fprintf(c, "POST %s/v1/responses HTTP/1.1\r\nHost: %s\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s", upstream.URL, upstream.Listener.Addr(), len(body), body)
					r, err := http.ReadResponse(bufio.NewReader(c), nil)
					if err != nil {
						t.Fatal(err)
					}
					io.Copy(io.Discard, r.Body)
					r.Body.Close()
					return r.StatusCode
				}
				if status := send(`{"input":`); status != 422 {
					t.Fatalf("addon refusal: %d", status)
				}
				if controls.Load() != 0 || accepted.Load() != 0 {
					t.Fatal("addon refusal dialed upstream")
				}
				status := send(`{"input":"` + canaryEmail + `"}`)
				want := 204
				if deny {
					want = 502
				}
				if status != want {
					t.Errorf("status=%d want=%d", status, want)
				}
				if controls.Load() != 1 {
					t.Errorf("DialControl called %d times", controls.Load())
				}
				if deny {
					if accepted.Load() != 0 || requests.Load() != 0 {
						t.Fatal("denied dial reached upstream")
					}
				} else {
					if accepted.Load() != 1 || requests.Load() != 1 {
						t.Fatalf("upstream connections=%d requests=%d", accepted.Load(), requests.Load())
					}
					if body := <-bodies; strings.Contains(body, canaryEmail) {
						t.Fatalf("unmasked request: %s", body)
					}
				}
			})
		}
	}
}

// A failed CONNECT closes the entry connection, so a subsequent request
// cannot inherit its authority on keep-alive.
func TestTargetFailedConnectClosesConnection(t *testing.T) {
	var controls atomic.Int64
	p, err := proxy.NewProxy(&proxy.Options{CaRootPath: t.TempDir(), DialControl: func(string, string, syscall.RawConn) error {
		controls.Add(1)
		return errors.New("test: CONNECT denied")
	}})
	if err != nil {
		t.Fatal(err)
	}
	c := dialTest(t, serveTestProxy(t, p))
	defer c.Close()
	br := bufio.NewReader(c)
	fmt.Fprint(c, "CONNECT 127.0.0.1:443 HTTP/1.1\r\nHost: 127.0.0.1:443\r\n\r\n")
	r, err := http.ReadResponse(br, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.Copy(io.Discard, r.Body); err != nil {
		t.Fatal(err)
	}
	r.Body.Close()
	if r.StatusCode != 502 || !r.Close {
		t.Fatalf("CONNECT status=%d close=%v", r.StatusCode, r.Close)
	}
	if _, err := br.ReadByte(); err != io.EOF {
		t.Fatalf("connection not closed: %v", err)
	}
	if controls.Load() != 1 {
		t.Fatalf("dial attempts: %d", controls.Load())
	}
}

// The fork and catalog deliberately remain independent modules. This table
// tests their shared authority contract through the real proxy entry points.
type authorityProbe struct {
	proxy.BaseAddon
	targets chan string
}

func (a *authorityProbe) Requestheaders(f *proxy.Flow) {
	if f.Request.Method == "CONNECT" {
		return
	}
	a.targets <- f.Request.URL.String()
	f.Response = &proxy.Response{StatusCode: 204, Header: http.Header{}}
}

func TestTargetAuthorityCatalogAgreement(t *testing.T) {
	var controls atomic.Int64
	upstream, _, _, requests := targetProvider(t)
	local := strings.TrimPrefix(upstream.URL, "https://")
	p, err := proxy.NewProxy(&proxy.Options{CaRootPath: t.TempDir(), DialControl: func(string, string, syscall.RawConn) error {
		controls.Add(1)
		return errors.New("test: unexpected dial")
	}})
	if err != nil {
		t.Fatal(err)
	}
	probe := &authorityProbe{targets: make(chan string, 1)}
	p.AddAddon(proxy.NewUpstreamCertAddon(false))
	p.AddAddon(probe)
	addr := serveTestProxy(t, p)
	for _, tc := range []struct {
		authority, canonical string
		accept               bool
	}{
		{local, local, true}, {"LOCALHOST.", "localhost", true},
		{"пример.рф", "xn--e1afmkfd.xn--p1ai", false},
		{"xn--e1afmkfd.xn--p1ai", "xn--e1afmkfd.xn--p1ai", true},
		{"[::1]", "[::1]", true}, {"[2001:db8::a]:443", "[2001:db8::a]:443", true},
		{"127.0.0.1", "127.0.0.1", true},
		{"[0:0:0:0:0:0:0:1]", "[::1]", false},
		{"[::ffff:127.0.0.1]", "127.0.0.1", false},
		{"[2001:DB8::a]", "[2001:db8::a]", false},
		{"127.1", "127.0.0.1", false}, {"0x7f.0.0.1", "127.0.0.1", false},
		{"0177.0.0.1", "127.0.0.1", false}, {"2130706433", "127.0.0.1", false},
		{"1.2.3.04", "1.2.3.4", false}, {"127.0.0.1:080", "127.0.0.1:80", false},
	} {
		for _, tunnel := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/tunnel=%v", tc.authority, tunnel), func(t *testing.T) {
				if tc.authority == "пример.рф" {
					// net/http rejects a Unicode Host before the proxy handler,
					// including CONNECT before a TLS tunnel can be established.
					_, err := endpoints.Load(nil, fstest.MapFS{"unicode.yaml": {Data: []byte("endpoints:\n  - {id: agreement, url: 'http://" + tc.authority + "/custom', format: openai-responses}\n")}})
					if err == nil {
						t.Fatal("catalog accepted Unicode authority")
					}
					c := dialTest(t, addr)
					defer c.Close()
					method, target := "POST", "http://"+tc.authority+"/custom"
					if tunnel {
						method, target = "CONNECT", tc.authority+":443"
					}
					fmt.Fprintf(c, "%s %s HTTP/1.1\r\nHost: %s\r\nContent-Length: 0\r\n\r\n", method, target, tc.authority)
					r, err := http.ReadResponse(bufio.NewReader(c), nil)
					if err != nil {
						t.Fatal(err)
					}
					io.Copy(io.Discard, r.Body)
					r.Body.Close()
					if r.StatusCode != 400 {
						t.Fatalf("Unicode authority status=%d", r.StatusCode)
					}
					select {
					case observed := <-probe.targets:
						t.Fatalf("Unicode authority reached addon: %s", observed)
					default:
					}
					return
				}
				var c net.Conn
				scheme, target := "http", "http://"+tc.authority+"/custom"
				if tunnel {
					c = tls.Client(targetConnect(t, addr, tc.authority), &tls.Config{InsecureSkipVerify: true})
					scheme, target = "https", "/custom"
				} else {
					c = dialTest(t, addr)
				}
				defer c.Close()
				fmt.Fprintf(c, "POST %s HTTP/1.1\r\nHost: %s\r\nContent-Length: 2\r\n\r\n{}", target, tc.authority)
				r, err := http.ReadResponse(bufio.NewReader(c), nil)
				if err != nil {
					t.Fatal(err)
				}
				b, _ := io.ReadAll(r.Body)
				r.Body.Close()
				select {
				case observed := <-probe.targets:
					if !tc.accept {
						t.Errorf("invalid authority reached addon: %s", observed)
						return
					}
					want := scheme + "://" + tc.canonical + "/custom"
					if observed != want {
						t.Errorf("fork target=%s want=%s", observed, want)
					}
					catalog, err := endpoints.Load(nil, fstest.MapFS{"local.yaml": {Data: []byte("endpoints:\n  - {id: agreement, url: '" + want + "', format: openai-responses}\n")}})
					if err != nil {
						t.Fatal(err)
					}
					u, err := url.Parse(observed)
					if err != nil {
						t.Fatal(err)
					}
					if e, ok := catalog.Match(u); !ok || e.ID != "agreement" {
						t.Errorf("catalog disagrees for %s", observed)
					}
				default:
					if tc.accept {
						t.Error("accepted authority did not reach addon")
					}
				}
				wantStatus := 400
				if tc.accept {
					wantStatus = 204
				}
				if r.StatusCode != wantStatus {
					t.Errorf("status=%d body=%s", r.StatusCode, b)
				}
				if !tc.accept && !strings.Contains(string(b), "invalid_authority") {
					t.Errorf("wrong refusal: %s", b)
				}
			})
		}
	}
	if controls.Load() != 0 || requests.Load() != 0 {
		t.Fatalf("unexpected upstream traffic: controls=%d requests=%d", controls.Load(), requests.Load())
	}
}
