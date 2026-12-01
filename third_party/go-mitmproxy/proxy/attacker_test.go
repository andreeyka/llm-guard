package proxy

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	log "github.com/sirupsen/logrus"
	"golang.org/x/net/http2"
)

func px4Proxy(t *testing.T, opts *Options, addons ...Addon) (*Proxy, string) {
	t.Helper()
	opts.CaRootPath = t.TempDir()
	// Keep every test independent of the machine's proxy environment.
	if opts.DialControl == nil {
		opts.DialControl = func(string, string, syscall.RawConn) error { return nil }
	}
	p, err := NewProxy(opts)
	if err != nil {
		t.Fatal(err)
	}
	for _, addon := range addons {
		p.AddAddon(addon)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- p.Serve(ln) }()
	t.Cleanup(func() { p.Close(); <-done; p.attacker.client.CloseIdleConnections() })
	return p, ln.Addr().String()
}

func px4Dial(t *testing.T, addr string) net.Conn {
	t.Helper()
	c, err := net.DialTimeout("tcp", addr, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	c.SetDeadline(time.Now().Add(5 * time.Second))
	t.Cleanup(func() { c.Close() })
	return c
}

func TestPlainProxyKeepAliveDeliversToEachHost(t *testing.T) {
	var mu sync.Mutex
	got := map[string][]string{}
	server := func(name string) *httptest.Server {
		return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			got[name] = append(got[name], r.URL.Path)
			mu.Unlock()
			io.WriteString(w, name)
		}))
	}
	a, b := server("A"), server("B")
	defer a.Close()
	defer b.Close()
	_, addr := px4Proxy(t, &Options{})
	c := px4Dial(t, addr)
	br := bufio.NewReader(c)
	for _, target := range []string{a.URL + "/1", b.URL + "/2", a.URL + "/3"} {
		fmt.Fprintf(c, "GET %s HTTP/1.1\r\nHost: %s\r\n\r\n", target, strings.Split(strings.TrimPrefix(target, "http://"), "/")[0])
		r, err := http.ReadResponse(br, nil)
		if err != nil {
			t.Fatal(err)
		}
		_, err = io.Copy(io.Discard, r.Body)
		r.Body.Close()
		if err != nil || r.StatusCode != 200 {
			t.Fatalf("response: %d, %v", r.StatusCode, err)
		}
	}
	mu.Lock()
	defer mu.Unlock()
	if !reflect.DeepEqual(got, map[string][]string{"A": {"/1", "/3"}, "B": {"/2"}}) {
		t.Fatalf("upstream paths: %v", got)
	}
}

func TestTunnelSNIMustMatchAuthority(t *testing.T) {
	for _, lazy := range []bool{false, true} {
		t.Run(fmt.Sprintf("lazy=%v", lazy), func(t *testing.T) {
			var hellos atomic.Int64
			s := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
			s.TLS = &tls.Config{GetConfigForClient: func(*tls.ClientHelloInfo) (*tls.Config, error) { hellos.Add(1); return nil, nil }}
			s.StartTLS()
			defer s.Close()
			_, addr := px4Proxy(t, &Options{SslInsecure: true}, NewUpstreamCertAddon(!lazy))
			c := px4Dial(t, addr)
			authority := s.Listener.Addr().String()
			fmt.Fprintf(c, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", authority, authority)
			r, err := http.ReadResponse(bufio.NewReader(c), nil)
			if err != nil || r.StatusCode != 200 {
				t.Fatalf("CONNECT: %v %v", r, err)
			}
			tc := tls.Client(c, &tls.Config{InsecureSkipVerify: true, ServerName: "b.test"})
			if err := tc.Handshake(); err == nil {
				t.Error("mismatched SNI accepted")
			}
			tc.Close()
			if n := hellos.Load(); n != 0 {
				t.Errorf("upstream saw %d ClientHellos", n)
			}
		})
	}
}

func TestUpstreamTLSAtLeast12(t *testing.T) {
	for _, version := range []uint16{tls.VersionTLS11, tls.VersionTLS12, tls.VersionTLS13} {
		t.Run(fmt.Sprint(version), func(t *testing.T) {
			s := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
			s.TLS = &tls.Config{MinVersion: tls.VersionTLS10, MaxVersion: version}
			s.StartTLS()
			defer s.Close()
			c := px4Dial(t, s.Listener.Addr().String())
			a := &attacker{proxy: &Proxy{Opts: &Options{SslInsecure: true}}}
			cc := &ConnContext{ClientConn: &ClientConn{clientHello: &tls.ClientHelloInfo{SupportedVersions: []uint16{tls.VersionTLS10, tls.VersionTLS11, tls.VersionTLS12, tls.VersionTLS13}}}, ServerConn: &ServerConn{Conn: c, Address: s.Listener.Addr().String()}}
			err := a.serverTlsHandshake(context.Background(), cc)
			if version < tls.VersionTLS12 {
				if err == nil {
					t.Fatalf("negotiated forbidden TLS version %x", cc.ServerConn.tlsState.Version)
				}
			} else if err != nil {
				t.Fatal(err)
			} else if cc.ServerConn.tlsState.Version != version {
				t.Fatalf("version %x", cc.ServerConn.tlsState.Version)
			}
		})
	}
}

func TestUpstreamTLSUsesIndependentCipherSuites(t *testing.T) {
	for _, versions := range [][]uint16{
		{tls.VersionTLS12},
		{tls.VersionTLS10, tls.VersionTLS11, 0x1a1a},
	} {
		s := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
		s.TLS = &tls.Config{MinVersion: tls.VersionTLS12, MaxVersion: tls.VersionTLS12}
		s.StartTLS()
		c := px4Dial(t, s.Listener.Addr().String())
		a := &attacker{proxy: &Proxy{Opts: &Options{SslInsecure: true}}}
		cc := &ConnContext{ClientConn: &ClientConn{clientHello: &tls.ClientHelloInfo{
			SupportedVersions: versions,
			CipherSuites:      []uint16{tls.TLS_RSA_WITH_AES_128_CBC_SHA},
		}}, ServerConn: &ServerConn{Conn: c, Address: s.Listener.Addr().String()}}
		err := a.serverTlsHandshake(t.Context(), cc)
		c.Close()
		s.Close()
		if err != nil {
			t.Fatalf("client versions %x constrained upstream ciphers/versions: %v", versions, err)
		}
		if cc.ServerConn.tlsState.Version != tls.VersionTLS12 || cc.ServerConn.tlsState.CipherSuite == tls.TLS_RSA_WITH_AES_128_CBC_SHA {
			t.Fatalf("unexpected upstream TLS state: %+v", cc.ServerConn.tlsState)
		}
	}
}

func TestPlainProxyPinnedDialRejectsDifferentAddress(t *testing.T) {
	s := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer s.Close()
	p, addr := px4Proxy(t, &Options{})
	client := newWrapClientConn(px4Dial(t, addr), p)
	cc := newConnContext(client, p)
	client.connCtx = cc
	r := httptest.NewRequest("GET", s.URL, nil)
	r = r.WithContext(context.WithValue(r.Context(), connContextKey, cc))
	p.attacker.initHttpDialFn(r)
	if err := cc.dialFn(t.Context()); err != nil {
		t.Fatal(err)
	}
	defer cc.ServerConn.Conn.Close()
	tr := cc.ServerConn.client.Transport.(*http.Transport)
	if _, err := tr.DialContext(t.Context(), "tcp", "other.test:80"); !errors.Is(err, errPinnedTransport) {
		t.Fatalf("wrong destination accepted: %v", err)
	}
}

type px4Trust struct {
	BaseAddon
	roots *x509.CertPool
}

func (a *px4Trust) ServerConnected(c *ConnContext) {
	c.ServerConn.client.Transport.(*http.Transport).TLSClientConfig = &tls.Config{RootCAs: a.roots}
}

func TestTLSEntryConnectionCloseDeliversFullResponse(t *testing.T) {
	for _, limit := range []int64{0, 1024} {
		t.Run(fmt.Sprintf("stream_limit=%d", limit), func(t *testing.T) {
			body := strings.Repeat("response payload\n", 8192)
			s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, body) }))
			defer s.Close()
			roots := x509.NewCertPool()
			roots.AddCert(s.Certificate())
			_, addr := px4Proxy(t, &Options{TLSConfig: s.TLS.Clone(), StreamLargeBodies: limit}, &px4Trust{roots: roots})
			c := tls.Client(px4Dial(t, addr), &tls.Config{RootCAs: roots, ServerName: "127.0.0.1"})
			fmt.Fprintf(c, "GET %s HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", s.URL, s.Listener.Addr())
			br := bufio.NewReader(c)
			r, err := http.ReadResponse(br, nil)
			if err != nil {
				t.Fatal(err)
			}
			got, err := io.ReadAll(r.Body)
			r.Body.Close()
			if err != nil || r.StatusCode != 200 || string(got) != body {
				t.Fatalf("response: status=%d bytes=%d err=%v", r.StatusCode, len(got), err)
			}
			if _, err := br.ReadByte(); err != io.EOF {
				t.Fatalf("connection not closed: %v", err)
			}

		})
	}
}

type px4Disconnected struct {
	BaseAddon
	closed chan struct{}
}

func (a *px4Disconnected) ServerDisconnected(*ConnContext) {
	select {
	case a.closed <- struct{}{}:
	default:
	}
}

func TestProxyKeepAliveAfterPinnedUpstreamCloses(t *testing.T) {
	for _, tunnel := range []bool{false, true} {
		for _, deny := range []bool{false, true} {
			t.Run(fmt.Sprintf("tunnel=%v/deny_redial=%v", tunnel, deny), func(t *testing.T) {
				hellos := make(chan string, 4)
				s := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "complete response") }))
				if tunnel {
					s.TLS = &tls.Config{GetConfigForClient: func(chi *tls.ClientHelloInfo) (*tls.Config, error) { hellos <- chi.ServerName; return nil, nil }}
					s.StartTLS()
				} else {
					s.Start()
				}
				defer s.Close()
				var controls atomic.Int64
				closed := &px4Disconnected{closed: make(chan struct{}, 4)}
				_, addr := px4Proxy(t, &Options{SslInsecure: true, DialControl: func(network, address string, c syscall.RawConn) error {
					// localhost may resolve to IPv6 too; only the fixture's socket is allowed.
					if address != s.Listener.Addr().String() {
						return errors.New("test: address outside fixture")
					}
					n := controls.Add(1)
					if deny && n > 1 {
						return errors.New("test: redial denied")
					}
					return nil
				}}, closed)
				var c net.Conn = px4Dial(t, addr)
				authority := s.Listener.Addr().String()
				target := s.URL + "/"
				if tunnel {
					_, port, _ := net.SplitHostPort(authority)
					authority = net.JoinHostPort("localhost", port)
					fmt.Fprintf(c, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", authority, authority)
					r, err := http.ReadResponse(bufio.NewReader(c), nil)
					if err != nil || r.StatusCode != 200 {
						t.Fatalf("CONNECT: %v %v", r, err)
					}
					c = tls.Client(c, &tls.Config{InsecureSkipVerify: true, ServerName: "localhost"})
					target = "/"
				}
				br := bufio.NewReader(c)
				request := func(target string, status int) {
					t.Helper()
					fmt.Fprintf(c, "GET %s HTTP/1.1\r\nHost: %s\r\n\r\n", target, authority)
					r, err := http.ReadResponse(br, nil)
					if err != nil {
						t.Fatal(err)
					}
					b, err := io.ReadAll(r.Body)
					r.Body.Close()
					if err != nil || r.StatusCode != status {
						t.Fatalf("response: %d %q %v", r.StatusCode, b, err)
					}
					if status == 200 && string(b) != "complete response" {
						t.Fatalf("incomplete response: %q", b)
					}
				}
				request(target, 200)
				s.CloseClientConnections()
				select {
				case <-closed.closed:
				case <-time.After(5 * time.Second):
					t.Fatal("pinned upstream not closed")
				}
				if tunnel {
					request("https://other.test/", http.StatusMisdirectedRequest)
					if controls.Load() != 1 {
						t.Fatal("misdirected target reached dial control")
					}
				}
				want := 200
				if deny {
					want = 502
				}
				request(target, want)
				if controls.Load() != 2 {
					t.Fatalf("dial control calls: %d", controls.Load())
				}
				if tunnel {
					count := 2
					if deny {
						count = 1
					}
					for range count {
						select {
						case name := <-hellos:
							if name != "localhost" {
								t.Fatalf("upstream SNI = %q", name)
							}
						case <-time.After(time.Second):
							t.Fatal("missing upstream ClientHello")
						}
					}
				}
			})
		}
	}
}

type dualChanListener struct {
	ch     chan net.Conn
	addr   net.Addr
	closed chan struct{}
	once   sync.Once
}

func (l *dualChanListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.ch:
		return c, nil
	case <-l.closed:
		return nil, net.ErrClosed
	}
}

func (l *dualChanListener) Close() error {
	l.once.Do(func() { close(l.closed) })
	return nil
}

func (l *dualChanListener) Addr() net.Addr { return l.addr }

type dualBufferedConn struct {
	net.Conn
	r  *bufio.Reader
	id int64
}

func (c *dualBufferedConn) Read(p []byte) (int, error) { return c.r.Read(p) }

type dualIDKey struct{}

func TestPlainProxyKeepAliveSchemeSwitchDoesNotReusePinnedSocket(t *testing.T) {
	// Borrow a valid self-signed TLS config from httptest.
	certSrv := httptest.NewTLSServer(http.NotFoundHandler())
	tlsCfg := certSrv.TLS.Clone()
	certSrv.Close()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	plainLn := &dualChanListener{ch: make(chan net.Conn, 16), addr: ln.Addr(), closed: make(chan struct{})}
	tlsLn := &dualChanListener{ch: make(chan net.Conn, 16), addr: ln.Addr(), closed: make(chan struct{})}

	newServer := func(kind string) *http.Server {
		return &http.Server{
			ConnContext: func(ctx context.Context, c net.Conn) context.Context {
				if tc, ok := c.(*tls.Conn); ok {
					c = tc.NetConn()
				}
				return context.WithValue(ctx, dualIDKey{}, c.(*dualBufferedConn).id)
			},
			Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				id := r.Context().Value(dualIDKey{}).(int64)
				fmt.Fprintf(w, "%s:%d:%s", kind, id, r.URL.Path)
			}),
		}
	}
	plainSrv := newServer("plain")
	tlsSrv := newServer("tls")
	go plainSrv.Serve(plainLn)
	go tlsSrv.Serve(tlsLn)
	defer func() {
		plainSrv.Close()
		tlsSrv.Close()
		plainLn.Close()
		tlsLn.Close()
	}()

	var nextID atomic.Int64
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			id := nextID.Add(1)
			go func(c net.Conn, id int64) {
				br := bufio.NewReader(c)
				b, err := br.Peek(1)
				if err != nil {
					c.Close()
					return
				}
				bc := &dualBufferedConn{Conn: c, r: br, id: id}
				if b[0] == 0x16 {
					select {
					case tlsLn.ch <- tls.Server(bc, tlsCfg):
					case <-tlsLn.closed:
						c.Close()
					}
				} else {
					select {
					case plainLn.ch <- bc:
					case <-plainLn.closed:
						c.Close()
					}
				}
			}(c, id)
		}
	}()

	_, proxyAddr := px4Proxy(t, &Options{SslInsecure: true})
	hostPort := ln.Addr().String()

	for _, tc := range []struct {
		name         string
		firstScheme  string
		secondScheme string
		firstKind    string
		secondKind   string
	}{
		{"http-then-https", "http", "https", "plain", "tls"},
		{"https-then-http", "https", "http", "tls", "plain"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := px4Dial(t, proxyAddr)
			br := bufio.NewReader(c)
			do := func(scheme, path string) string {
				t.Helper()
				fmt.Fprintf(c, "GET %s://%s%s HTTP/1.1\r\nHost: %s\r\n\r\n", scheme, hostPort, path, hostPort)
				r, err := http.ReadResponse(br, nil)
				if err != nil {
					t.Fatalf("%s %s: %v", scheme, path, err)
				}
				body, err := io.ReadAll(r.Body)
				r.Body.Close()
				if err != nil || r.StatusCode != 200 {
					t.Fatalf("%s %s: status=%d body=%q err=%v", scheme, path, r.StatusCode, body, err)
				}
				return string(body)
			}

			r1 := do(tc.firstScheme, "/a")
			r2 := do(tc.secondScheme, "/b")
			r3 := do(tc.firstScheme, "/c")

			p1 := strings.Split(r1, ":")
			p2 := strings.Split(r2, ":")
			p3 := strings.Split(r3, ":")
			if p1[0] != tc.firstKind || p1[2] != "/a" {
				t.Fatalf("req1 = %q", r1)
			}
			if p2[0] != tc.secondKind || p2[2] != "/b" {
				t.Fatalf("req2 = %q", r2)
			}
			if p3[0] != tc.firstKind || p3[2] != "/c" {
				t.Fatalf("req3 = %q", r3)
			}
			if p1[1] == p2[1] {
				t.Fatalf("scheme switch reused pinned socket id=%s (%q then %q)", p1[1], r1, r2)
			}
			if p1[1] != p3[1] {
				t.Fatalf("same-scheme follow-up did not reuse pinned socket: %q then %q", r1, r3)
			}
		})
	}
}

func TestPinnedTransportsRefuseSecondDial(t *testing.T) {
	t.Run("initHttpDialFn", func(t *testing.T) {
		s := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
		defer s.Close()
		p, addr := px4Proxy(t, &Options{})
		client := newWrapClientConn(px4Dial(t, addr), p)
		cc := newConnContext(client, p)
		client.connCtx = cc
		r := httptest.NewRequest("GET", s.URL, nil)
		r = r.WithContext(context.WithValue(r.Context(), connContextKey, cc))
		p.attacker.initHttpDialFn(r)
		if err := cc.dialFn(t.Context()); err != nil {
			t.Fatal(err)
		}
		defer cc.ServerConn.Conn.Close()
		tr := cc.ServerConn.client.Transport.(*http.Transport)
		if _, err := tr.DialContext(t.Context(), "tcp", "other.test:80"); !errors.Is(err, errPinnedTransport) {
			t.Fatalf("wrong destination: got %v, want errPinnedTransport", err)
		}
		got, err := tr.DialContext(t.Context(), "tcp", cc.ServerConn.Address)
		if err != nil || got != cc.ServerConn.Conn {
			t.Fatalf("first dial: conn=%v err=%v", got, err)
		}
		if _, err := tr.DialContext(t.Context(), "tcp", cc.ServerConn.Address); !errors.Is(err, errPinnedTransport) {
			t.Fatalf("second dial: got %v, want errPinnedTransport", err)
		}
	})

	t.Run("serverTlsHandshake", func(t *testing.T) {
		s := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
		defer s.Close()
		c := px4Dial(t, s.Listener.Addr().String())
		a := &attacker{proxy: &Proxy{Opts: &Options{SslInsecure: true}}}
		cc := &ConnContext{
			ClientConn: &ClientConn{clientHello: &tls.ClientHelloInfo{}},
			ServerConn: &ServerConn{Conn: c, Address: s.Listener.Addr().String()},
		}
		if err := a.serverTlsHandshake(t.Context(), cc); err != nil {
			t.Fatal(err)
		}
		tr := cc.ServerConn.client.Transport.(*http.Transport)
		got, err := tr.DialTLSContext(t.Context(), "tcp", cc.ServerConn.Address)
		if err != nil || got != cc.ServerConn.tlsConn {
			t.Fatalf("first dial: conn=%v err=%v", got, err)
		}
		if _, err := tr.DialTLSContext(t.Context(), "tcp", cc.ServerConn.Address); !errors.Is(err, errPinnedTransport) {
			t.Fatalf("second dial: got %v, want errPinnedTransport", err)
		}
	})

	t.Run("serveTunnel", func(t *testing.T) {
		p, _ := px4Proxy(t, &Options{})
		c1, c2 := net.Pipe()
		defer c1.Close()
		defer c2.Close()
		u1, u2 := net.Pipe()
		defer u1.Close()
		defer u2.Close()

		// Only the method token and separator are needed for plainHTTP to classify
		// the stream; keeping the request incomplete stops attacker.server from
		// calling DialContext concurrently with this unit check.
		go io.WriteString(c1, "GET ")
		wc := newWrapClientConn(c2, p)
		cc := newConnContext(wc, p)
		wc.connCtx = cc
		cc.ServerConn = newServerConn()
		cc.ServerConn.Conn = u1
		f := newFlow()
		f.ConnContext = cc

		p.entry.serveTunnel(wc, u1, f, log.NewEntry(log.StandardLogger()))
		tr := cc.ServerConn.client.Transport.(*http.Transport)
		got, err := tr.DialContext(t.Context(), "tcp", "example.test:80")
		if err != nil || got != u1 {
			t.Fatalf("first dial: conn=%v err=%v", got, err)
		}
		if _, err := tr.DialContext(t.Context(), "tcp", "example.test:80"); !errors.Is(err, errPinnedTransport) {
			t.Fatalf("second dial: got %v, want errPinnedTransport", err)
		}
	})

	t.Run("serveConnH2", func(t *testing.T) {
		s := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
		s.EnableHTTP2 = true
		s.StartTLS()
		defer s.Close()

		p, _ := px4Proxy(t, &Options{SslInsecure: true})
		c1, c2 := net.Pipe()
		defer c1.Close()
		defer c2.Close()
		wc := newWrapClientConn(c2, p)
		cc := newConnContext(wc, p)
		wc.connCtx = cc

		upConn := px4Dial(t, s.Listener.Addr().String())
		cc.ServerConn = &ServerConn{
			Conn:    upConn,
			Address: s.Listener.Addr().String(),
		}
		cc.ClientConn.clientHello = &tls.ClientHelloInfo{SupportedProtos: []string{"h2"}}
		if err := p.attacker.serverTlsHandshake(t.Context(), cc); err != nil {
			t.Fatal(err)
		}

		serverTLS := tls.Server(wc, &tls.Config{
			Certificates: s.TLS.Certificates,
			NextProtos:   []string{"h2"},
		})
		clientTLS := tls.Client(c1, &tls.Config{
			InsecureSkipVerify: true,
			NextProtos:         []string{"h2"},
		})
		errCh := make(chan error, 1)
		go func() { errCh <- clientTLS.Handshake() }()
		if err := serverTLS.Handshake(); err != nil {
			t.Fatal(err)
		}
		if err := <-errCh; err != nil {
			t.Fatal(err)
		}

		p.attacker.serveConn(serverTLS, cc)
		tr := cc.ServerConn.client.Transport.(*http2.Transport)
		got, err := tr.DialTLSContext(t.Context(), "tcp", cc.ServerConn.Address, nil)
		if err != nil || got != cc.ServerConn.tlsConn {
			t.Fatalf("first h2 dial: conn=%v err=%v", got, err)
		}
		if _, err := tr.DialTLSContext(t.Context(), "tcp", cc.ServerConn.Address, nil); !errors.Is(err, errPinnedTransport) {
			t.Fatalf("second h2 dial: got %v, want errPinnedTransport", err)
		}
		clientTLS.Close()
		serverTLS.Close()
	})
}

func TestAbsoluteHTTPSHonorsSslInsecure(t *testing.T) {
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "secure-ok")
	}))
	defer s.Close()

	for _, insecure := range []bool{true, false} {
		t.Run(fmt.Sprintf("SslInsecure=%v", insecure), func(t *testing.T) {
			_, proxyAddr := px4Proxy(t, &Options{SslInsecure: insecure})
			c := px4Dial(t, proxyAddr)
			fmt.Fprintf(c, "GET %s/ HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", s.URL, s.Listener.Addr())
			r, err := http.ReadResponse(bufio.NewReader(c), nil)
			if err != nil {
				t.Fatal(err)
			}
			body, err := io.ReadAll(r.Body)
			r.Body.Close()
			if err != nil {
				t.Fatal(err)
			}
			if insecure {
				if r.StatusCode != 200 || string(body) != "secure-ok" {
					t.Fatalf("got %d %q, want 200 secure-ok", r.StatusCode, body)
				}
			} else {
				if r.StatusCode != 502 {
					t.Fatalf("got %d %q, want 502 with SslInsecure=false", r.StatusCode, body)
				}
			}
		})
	}
}
