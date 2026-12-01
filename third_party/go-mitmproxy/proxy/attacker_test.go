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
