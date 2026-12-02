package proxy

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"testing/iotest"
	"time"

	"github.com/gorilla/websocket"
	"golang.org/x/net/http2"
)

func timeoutOptions() *Options {
	return &Options{SslInsecure: true, ReadHeaderTimeout: 100 * time.Millisecond, IdleTimeout: 100 * time.Millisecond, HandshakeTimeout: 100 * time.Millisecond}
}

func px5Connect(t *testing.T, addr, authority string) (net.Conn, *bufio.Reader) {
	t.Helper()
	c := px4Dial(t, addr)
	fmt.Fprintf(c, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", authority, authority)
	br := bufio.NewReader(c)
	r, err := http.ReadResponse(br, nil)
	if err != nil || r.StatusCode != 200 {
		t.Fatalf("CONNECT: %v %v", r, err)
	}
	return c, br
}

func expectClosed(t *testing.T, c net.Conn, br *bufio.Reader) {
	t.Helper()
	c.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := br.ReadByte(); err == nil {
		t.Fatal("connection still produced bytes")
	} else if e, ok := err.(net.Error); ok && e.Timeout() {
		t.Fatal("connection was not closed within one second")
	}
}

func TestConnectHandshakeTimeout(t *testing.T) {
	s := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer s.Close()
	for _, lazy := range []bool{false, true} {
		for _, prefix := range []string{"", "\x16", "GET", "\x16\x03\x01"} {
			t.Run(fmt.Sprintf("lazy=%v/%x", lazy, prefix), func(t *testing.T) {
				_, addr := px4Proxy(t, timeoutOptions(), NewUpstreamCertAddon(!lazy))
				c, br := px5Connect(t, addr, s.Listener.Addr().String())
				io.WriteString(c, prefix)
				expectClosed(t, c, br)
			})
		}
	}
}

func TestAttackerIdleTimeout(t *testing.T) {
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "ok") }))
	defer s.Close()
	for _, tunnel := range []bool{false, true} {
		t.Run(fmt.Sprint(tunnel), func(t *testing.T) {
			_, addr := px4Proxy(t, timeoutOptions())
			var c net.Conn
			var br *bufio.Reader
			target := s.URL
			if tunnel {
				c, br = px5Connect(t, addr, s.Listener.Addr().String())
				target = "/"
			} else {
				c = px4Dial(t, addr)
				br = bufio.NewReader(c)
			}
			fmt.Fprintf(c, "GET %s HTTP/1.1\r\nHost: %s\r\n\r\n", target, s.Listener.Addr())
			r, e := http.ReadResponse(br, nil)
			if e != nil {
				t.Fatal(e)
			}
			b, e := io.ReadAll(r.Body)
			r.Body.Close()
			if e != nil || string(b) != "ok" {
				t.Fatalf("%q %v", b, e)
			}
			// Upstream closure must not leave an idle downstream alive indefinitely.
			s.CloseClientConnections()
			expectClosed(t, c, br)
		})
	}
}

type brokenReply struct {
	BaseAddon
	reader   bool
	finished chan bool
}

func (a *brokenReply) Requestheaders(f *Flow) {
	if f.Request.Method == "CONNECT" {
		return
	}
	f.Response = &Response{StatusCode: 200, Header: make(http.Header)}
	if a.reader {
		f.Response.BodyReader = io.MultiReader(strings.NewReader("first"), iotest.ErrReader(errors.New("broken")))
	}
}
func (a *brokenReply) FlowFinished(_ *Flow, _ int64, complete bool) { a.finished <- complete }
func TestReplyAbortsOnStreamError(t *testing.T) {
	a := &brokenReply{reader: true, finished: make(chan bool, 1)}
	_, addr := px4Proxy(t, &Options{}, a)
	c := px4Dial(t, addr)
	fmt.Fprint(c, "GET http://example.test/ HTTP/1.1\r\nHost: example.test\r\n\r\n")
	r, e := http.ReadResponse(bufio.NewReader(c), nil)
	if e != nil {
		t.Fatal(e)
	}
	b, e := io.ReadAll(r.Body)
	r.Body.Close()
	if string(b) != "first" || !errors.Is(e, io.ErrUnexpectedEOF) {
		t.Fatalf("body=%q err=%v", b, e)
	}
	if <-a.finished {
		t.Fatal("failed delivery marked complete")
	}
}

type forceStream struct{ BaseAddon }

func (*forceStream) Responseheaders(f *Flow) { f.Stream = true }

func TestCloseStopsHTTP2(t *testing.T) {
	for _, mode := range []string{"close", "close-active", "idle", "drain", "deadline"} {
		t.Run(mode, func(t *testing.T) {
			entered, release := make(chan struct{}), make(chan struct{})
			var calls atomic.Int32
			s := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				close(entered)
				w.WriteHeader(200)
				io.WriteString(w, "first")
				w.(http.Flusher).Flush()
				if mode == "drain" || mode == "deadline" || mode == "close-active" {
					select {
					case <-release:
					case <-r.Context().Done():
						return
					}
				}
				io.WriteString(w, "complete")
			}))
			s.EnableHTTP2 = true
			s.StartTLS()
			defer s.Close()
			defer close(release)
			p, addr := px4Proxy(t, &Options{SslInsecure: true}, &forceStream{})
			c, _ := px5Connect(t, addr, s.Listener.Addr().String())
			tc := tls.Client(c, &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"h2"}})
			if e := tc.Handshake(); e != nil {
				t.Fatal(e)
			}
			if tc.ConnectionState().NegotiatedProtocol != "h2" {
				t.Fatal("ALPN did not select h2")
			}
			tr := &http2.Transport{}
			cc, e := tr.NewClientConn(tc)
			if e != nil {
				t.Fatal(e)
			}
			defer cc.Close()
			req, _ := http.NewRequestWithContext(t.Context(), "GET", s.URL, nil)
			r, e := cc.RoundTrip(req)
			if e != nil {
				t.Fatal(e)
			}
			<-entered
			if mode == "idle" || mode == "close" {
				if b, e := io.ReadAll(r.Body); e != nil || string(b) != "firstcomplete" {
					t.Fatalf("%q %v", b, e)
				}
			}
			ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
			defer cancel()
			if mode == "deadline" {
				cancel()
				ctx, cancel = context.WithTimeout(t.Context(), 100*time.Millisecond)
				defer cancel()
			}
			done := make(chan error, 1)
			go func() {
				if mode == "close" || mode == "close-active" {
					done <- p.Close()
				} else {
					done <- p.Shutdown(ctx)
				}
			}()
			if mode == "drain" {
				select {
				case e := <-done:
					t.Fatalf("returned before active response: %v", e)
				case <-time.After(50 * time.Millisecond):
				}
				release <- struct{}{}
				b, e := io.ReadAll(r.Body)
				if e != nil || string(b) != "firstcomplete" {
					t.Fatalf("drain %q %v", b, e)
				}
			}
			e = <-done
			if mode == "deadline" {
				if !errors.Is(e, context.DeadlineExceeded) {
					t.Fatalf("deadline: %v", e)
				}
				if _, e := io.ReadAll(r.Body); e == nil {
					t.Fatal("active response not aborted")
				}
			} else if e != nil {
				t.Fatal(e)
			}
			if mode == "close-active" {
				if _, err := io.ReadAll(r.Body); err == nil {
					t.Fatal("Close did not abort active response")
				}
			}
			pingCtx, stop := context.WithTimeout(t.Context(), time.Second)
			defer stop()
			if e := cc.Ping(pingCtx); e == nil {
				t.Fatal("H2 connection survived shutdown")
			}
			if calls.Load() != 1 {
				t.Fatalf("request served %d times", calls.Load())
			}
			r.Body.Close()
			p.attacker.h2Mu.Lock()
			remaining := len(p.attacker.h2Conns)
			p.attacker.h2Mu.Unlock()
			if remaining != 0 {
				t.Fatalf("%d ServeConn goroutines remain", remaining)
			}
		})
	}
}

func TestTimeoutDefaults(t *testing.T) {
	p, _ := px4Proxy(t, &Options{})
	if p.Opts.ReadHeaderTimeout != 30*time.Second || p.Opts.IdleTimeout != 2*time.Minute || p.Opts.HandshakeTimeout != 30*time.Second {
		t.Fatalf("defaults: %+v", p.Opts)
	}
	if p.attacker.server.ReadHeaderTimeout != p.Opts.ReadHeaderTimeout || p.attacker.server.IdleTimeout != p.Opts.IdleTimeout || p.entry.server.IdleTimeout != p.Opts.IdleTimeout {
		t.Fatal("server timeouts not propagated")
	}
}

func TestAttackerReadHeaderTimeout(t *testing.T) {
	s := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Error("incomplete request reached upstream") }))
	defer s.Close()
	_, addr := px4Proxy(t, timeoutOptions())
	c, br := px5Connect(t, addr, s.Listener.Addr().String())
	fmt.Fprintf(c, "GET / HTTP/1.1\r\nHost: %s\r\n", s.Listener.Addr())
	expectClosed(t, c, br)
}

func TestActiveStreamSurvivesTimeouts(t *testing.T) {
	for _, tlsTunnel := range []bool{false, true} {
		t.Run(fmt.Sprint(tlsTunnel), func(t *testing.T) {
			s := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				io.WriteString(w, "first")
				w.(http.Flusher).Flush()
				time.Sleep(300 * time.Millisecond)
				io.WriteString(w, "last")
			}))
			if tlsTunnel {
				s.StartTLS()
			} else {
				s.Start()
			}
			defer s.Close()
			_, addr := px4Proxy(t, timeoutOptions(), &forceStream{})
			c, br := px5Connect(t, addr, s.Listener.Addr().String())
			if tlsTunnel {
				tc := tls.Client(c, &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"http/1.1"}})
				if err := tc.Handshake(); err != nil {
					t.Fatal(err)
				}
				c = tc
				br = bufio.NewReader(c)
			}
			fmt.Fprintf(c, "GET / HTTP/1.1\r\nHost: %s\r\n\r\n", s.Listener.Addr())
			r, err := http.ReadResponse(br, nil)
			if err != nil {
				t.Fatal(err)
			}
			b, err := io.ReadAll(r.Body)
			r.Body.Close()
			if err != nil || string(b) != "firstlast" {
				t.Fatalf("active stream: %q %v", b, err)
			}
			expectClosed(t, c, br)
		})
	}
}

func TestUpstreamTLSHandshakeTimeout(t *testing.T) {
	for _, lazy := range []bool{false, true} {
		t.Run(fmt.Sprint(lazy), func(t *testing.T) {
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer ln.Close()
			accepted := make(chan net.Conn, 1)
			go func() {
				c, e := ln.Accept()
				if e == nil {
					accepted <- c
				}
			}()
			_, addr := px4Proxy(t, timeoutOptions(), NewUpstreamCertAddon(!lazy))
			c, _ := px5Connect(t, addr, ln.Addr().String())
			tc := tls.Client(c, &tls.Config{InsecureSkipVerify: true})
			start := time.Now()
			if lazy {
				if err := tc.Handshake(); err != nil {
					t.Fatal(err)
				}
				fmt.Fprintf(tc, "GET / HTTP/1.1\r\nHost: %s\r\n\r\n", ln.Addr())
			}
			upstream := <-accepted
			defer upstream.Close()
			if lazy {
				tc.SetReadDeadline(time.Now().Add(time.Second))
				r, e := http.ReadResponse(bufio.NewReader(tc), nil)
				if e == nil {
					r.Body.Close()
					if r.StatusCode != 502 {
						t.Fatalf("status %d", r.StatusCode)
					}
				} else if ne, ok := e.(net.Error); ok && ne.Timeout() {
					t.Fatalf("lazy upstream TLS did not time out: %v", e)
				}
			} else {
				err = tc.Handshake()
				if err == nil || time.Since(start) > time.Second {
					t.Fatalf("TLS handshake: %v after %v", err, time.Since(start))
				}
			}
		})
	}
}

func TestUpstreamTLSHandshakeClientCancellation(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	accepted := make(chan net.Conn, 1)
	go func() {
		c, e := ln.Accept()
		if e == nil {
			accepted <- c
		}
	}()
	opts := timeoutOptions()
	opts.HandshakeTimeout = 5 * time.Second
	_, addr := px4Proxy(t, opts, NewUpstreamCertAddon(false))
	c, _ := px5Connect(t, addr, ln.Addr().String())
	tc := tls.Client(c, &tls.Config{InsecureSkipVerify: true})
	if err := tc.Handshake(); err != nil {
		t.Fatal(err)
	}
	fmt.Fprintf(tc, "GET / HTTP/1.1\r\nHost: %s\r\n\r\n", ln.Addr())
	upstream := <-accepted
	defer upstream.Close()
	upstream.SetReadDeadline(time.Now().Add(time.Second))
	buf := make([]byte, 4096)
	if _, err := upstream.Read(buf); err != nil {
		t.Fatal(err)
	}
	// Cancel the downstream request while upstream is waiting for ServerHello.
	c.Close()
	upstream.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := io.Copy(io.Discard, upstream); err != nil {
		t.Fatalf("client cancellation did not close upstream before HandshakeTimeout: %v", err)
	}
}

func TestRequestBodyIdleTimeout(t *testing.T) {
	for _, kind := range []string{"stalled", "partial", "live", "near-limit"} {
		live := kind == "live" || kind == "near-limit"
		for _, limit := range []int64{2, 1024} {
			t.Run(fmt.Sprintf("%s/limit=%d", kind, limit), func(t *testing.T) {
				s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					b, err := io.ReadAll(r.Body)
					if err != nil {
						return
					}
					if string(b) != "0123456789" {
						t.Errorf("body=%q", b)
					}
					time.Sleep(350 * time.Millisecond)
					io.WriteString(w, "ok")
				}))
				defer s.Close()
				opts := timeoutOptions()
				opts.IdleTimeout = 250 * time.Millisecond
				opts.StreamLargeBodies = limit
				_, addr := px4Proxy(t, opts)
				c, br := px5Connect(t, addr, s.Listener.Addr().String())
				defer c.Close()
				fmt.Fprintf(c, "POST / HTTP/1.1\r\nHost: %s\r\nContent-Length: 10\r\n\r\n", s.Listener.Addr())
				if kind == "partial" {
					io.WriteString(c, "01")
				}
				if live {
					for i, b := range []byte("0123456789") {
						if _, err := c.Write([]byte{b}); err != nil {
							t.Fatal(err)
						}
						if kind == "near-limit" {
							if i == 0 {
								time.Sleep(50 * time.Millisecond)
							}
							if i == 1 {
								time.Sleep(225 * time.Millisecond)
							}
						} else {
							time.Sleep(60 * time.Millisecond)
						}
					}
				}
				c.SetReadDeadline(time.Now().Add(2 * time.Second))
				r, err := http.ReadResponse(br, nil)
				if live {
					if err != nil {
						t.Fatal(err)
					}
					b, e := io.ReadAll(r.Body)
					r.Body.Close()
					if r.StatusCode != 200 || string(b) != "ok" || e != nil {
						t.Fatalf("status=%d body=%q err=%v", r.StatusCode, b, e)
					}
				} else {
					if err == nil {
						io.Copy(io.Discard, r.Body)
						r.Body.Close()
						expectClosed(t, c, br)
					} else if ne, ok := err.(net.Error); ok && ne.Timeout() {
						t.Fatal("stalled body kept connection open")
					}
				}
			})
		}
	}
}

func TestNegativeTimeoutDefaults(t *testing.T) {
	p, _ := px4Proxy(t, &Options{ReadHeaderTimeout: -1, IdleTimeout: -1, HandshakeTimeout: -1})
	if p.Opts.ReadHeaderTimeout != 30*time.Second || p.Opts.IdleTimeout != 2*time.Minute || p.Opts.HandshakeTimeout != 30*time.Second {
		t.Fatalf("defaults: %+v", p.Opts)
	}
}

func px5H2Client(t *testing.T, opts *Options, addons ...Addon) (*http2.ClientConn, string) {
	t.Helper()
	s := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "ok") }))
	s.EnableHTTP2 = true
	s.StartTLS()
	t.Cleanup(s.Close)
	_, addr := px4Proxy(t, opts, addons...)
	c, _ := px5Connect(t, addr, s.Listener.Addr().String())
	tc := tls.Client(c, &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"h2"}})
	if err := tc.Handshake(); err != nil {
		t.Fatal(err)
	}
	tr := &http2.Transport{}
	cc, err := tr.NewClientConn(tc)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cc.Close() })
	return cc, s.URL
}

func TestHTTP2IdleTimeout(t *testing.T) {
	for _, request := range []bool{false, true} {
		t.Run(fmt.Sprint(request), func(t *testing.T) {
			cc, target := px5H2Client(t, timeoutOptions())
			if request {
				req, _ := http.NewRequestWithContext(t.Context(), "GET", target, nil)
				res, err := cc.RoundTrip(req)
				if err != nil {
					t.Fatal(err)
				}
				_, err = io.ReadAll(res.Body)
				res.Body.Close()
				if err != nil {
					t.Fatal(err)
				}
			}
			// HTTP/2 sends GOAWAY at IdleTimeout and allows a one-second grace period.
			deadline := time.NewTimer(3 * time.Second)
			defer deadline.Stop()
			tick := time.NewTicker(10 * time.Millisecond)
			defer tick.Stop()
			for !cc.State().Closed {
				select {
				case <-deadline.C:
					t.Fatal("idle H2 connection remained open")
				case <-tick.C:
				}
			}
		})
	}
}

func TestHTTP2ReplyAbortsOnlyStream(t *testing.T) {
	a := &brokenReply{reader: true, finished: make(chan bool, 1)}
	cc, target := px5H2Client(t, &Options{SslInsecure: true}, a)
	req, _ := http.NewRequestWithContext(t.Context(), "GET", target, nil)
	res, err := cc.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	b, err := io.ReadAll(res.Body)
	res.Body.Close()
	var streamErr http2.StreamError
	if string(b) != "first" || !errors.As(err, &streamErr) || streamErr.Code != http2.ErrCodeInternal {
		t.Fatalf("body=%q error=%v", b, err)
	}
	if <-a.finished {
		t.Fatal("aborted stream marked complete")
	}
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	if err := cc.Ping(ctx); err != nil {
		t.Fatalf("RST_STREAM closed connection: %v", err)
	}
}

func TestHTTP2RequestBodyIdleTimeout(t *testing.T) {
	cc, target := px5H2Client(t, timeoutOptions())
	rd, wr := io.Pipe()
	defer rd.Close()
	defer wr.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, "POST", target, rd)
	req.ContentLength = 10
	res, err := cc.RoundTrip(req)
	if err == nil {
		_, err = io.ReadAll(res.Body)
		res.Body.Close()
		if err == nil && res.StatusCode != 502 {
			t.Fatal("stalled request succeeded")
		}
	}
	if ctx.Err() != nil {
		t.Fatal("body was not interrupted before client timeout")
	}
	if err := cc.Ping(ctx); err != nil {
		t.Fatalf("body timeout closed unrelated streams: %v", err)
	}
}

type refuseRequestHeaders struct{ BaseAddon }

func (*refuseRequestHeaders) Requestheaders(f *Flow) {
	if f.Request.Method != "CONNECT" {
		f.Response = &Response{StatusCode: 422, Header: make(http.Header), Body: []byte("refused")}
	}
}
func TestEarlyRefusalClosesStalledBody(t *testing.T) {
	for _, status := range []int{422, 421} {
		t.Run(fmt.Sprint(status), func(t *testing.T) {
			s := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Error("refused request reached upstream") }))
			defer s.Close()
			_, addr := px4Proxy(t, timeoutOptions(), &refuseRequestHeaders{})
			c, br := px5Connect(t, addr, s.Listener.Addr().String())
			defer c.Close()
			host := s.Listener.Addr().String()
			if status == 421 {
				host = "other.test"
			}
			c.SetReadDeadline(time.Now().Add(time.Second))
			fmt.Fprintf(c, "POST / HTTP/1.1\r\nHost: %s\r\nContent-Length: 100000\r\n\r\nhello", host)
			res, err := http.ReadResponse(br, nil)
			if err != nil {
				t.Fatal(err)
			}
			if res.StatusCode != status {
				t.Fatalf("status=%d", res.StatusCode)
			}
			if _, err := io.Copy(io.Discard, res.Body); err != nil {
				t.Fatal(err)
			}
			res.Body.Close()
			if _, err := br.ReadByte(); err != io.EOF {
				t.Fatalf("connection not closed: %v", err)
			}
		})
	}
}

type deadlineCounter struct {
	*httptest.ResponseRecorder
	calls int
	last  time.Time
}

func (w *deadlineCounter) SetReadDeadline(deadline time.Time) error {
	w.calls++
	w.last = deadline
	return nil
}
func TestBodyDeadlineUpdatesAreCoalesced(t *testing.T) {
	w := &deadlineCounter{ResponseRecorder: httptest.NewRecorder()}
	r := &idleBodyReader{src: strings.NewReader(strings.Repeat("x", 100)), controller: http.NewResponseController(w), timeout: time.Hour, remaining: 100}
	b := make([]byte, 1)
	for range 100 {
		if _, err := r.Read(b); err != nil {
			t.Fatal(err)
		}
	}
	r.release()
	if w.calls > 2 || !w.last.IsZero() {
		t.Fatalf("100 immediate reads: deadline updates=%d last=%v", w.calls, w.last)
	}
}

func TestHijackedConnectClearsBodyDeadline(t *testing.T) {
	upstream, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer upstream.Close()
	done := make(chan struct{})
	go func() {
		defer close(done)
		c, err := upstream.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(3 * time.Second))
		buf := make([]byte, 5)
		if _, err := io.ReadFull(c, buf); err == nil {
			c.Write(buf)
		}
	}()
	opts := timeoutOptions()
	opts.CaRootPath = t.TempDir()
	p, err := NewProxy(opts)
	if err != nil {
		t.Fatal(err)
	}
	p.SetShouldInterceptRule(func(*http.Request) bool { return false })
	p.SetUpstreamProxy(func(*http.Request) (*url.URL, error) { return nil, nil })
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	served := make(chan error, 1)
	go func() { served <- p.Serve(ln) }()
	defer func() { p.Close(); <-served }()
	c := px4Dial(t, ln.Addr().String())
	defer func() { c.Close(); <-done }()
	fmt.Fprintf(c, "CONNECT %s HTTP/1.1\r\nHost: %s\r\nContent-Length: 10\r\n\r\n", upstream.Addr(), upstream.Addr())
	br := bufio.NewReader(c)
	res, err := http.ReadResponse(br, nil)
	if err != nil || res.StatusCode != 200 {
		t.Fatalf("CONNECT: %v %v", res, err)
	}
	time.Sleep(3 * opts.IdleTimeout)
	if _, err := io.WriteString(c, "alive"); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 5)
	if _, err := io.ReadFull(br, buf); err != nil || string(buf) != "alive" {
		t.Fatalf("tunnel after IdleTimeout: %q %v", buf, err)
	}
}

func TestHijackedWebSocketClearsBodyDeadline(t *testing.T) {
	for _, tunnel := range []bool{false, true} {
		t.Run(fmt.Sprint(tunnel), func(t *testing.T) {
			s := wsEcho(t)
			opts := timeoutOptions()
			_, addr := px4Proxy(t, opts)
			d := &websocket.Dialer{HandshakeTimeout: time.Second}
			if tunnel {
				c, _ := px5Connect(t, addr, s.Listener.Addr().String())
				d.NetDialContext = func(context.Context, string, string) (net.Conn, error) { return c, nil }
			} else {
				u, _ := url.Parse("http://" + addr)
				d.Proxy = http.ProxyURL(u)
			}
			ws, res, err := d.Dial("ws"+strings.TrimPrefix(s.URL, "http"), http.Header{"Content-Length": {"10"}})
			if err != nil {
				t.Fatalf("upgrade: %v %v", res, err)
			}
			defer ws.Close()
			time.Sleep(3 * opts.IdleTimeout)
			ws.SetReadDeadline(time.Now().Add(time.Second))
			if err := ws.WriteMessage(websocket.TextMessage, []byte("alive")); err != nil {
				t.Fatal(err)
			}
			_, b, err := ws.ReadMessage()
			if err != nil || string(b) != "alive" {
				t.Fatalf("WebSocket after IdleTimeout: %q %v", b, err)
			}
		})
	}
}

type retainedDeadlineHijacker struct {
	*httptest.ResponseRecorder
	conn net.Conn
}

func (w *retainedDeadlineHijacker) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	return w.conn, bufio.NewReadWriter(bufio.NewReader(w.conn), bufio.NewWriter(w.conn)), nil
}

// Hijacker's contract permits deadlines on the returned connection even though
// the current net/http implementation clears them itself.
func TestHijackedConnectClearsRetainedDeadline(t *testing.T) {
	server, client := net.Pipe()
	defer server.Close()
	defer client.Close()
	server.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
	result := make(chan error, 1)
	go func() { _, err := http.ReadResponse(bufio.NewReader(client), nil); result <- err }()
	e := &entry{proxy: &Proxy{}}
	c, err := e.establishConnection(&retainedDeadlineHijacker{httptest.NewRecorder(), server}, &Flow{})
	if err != nil {
		t.Fatal(err)
	}
	if err := <-result; err != nil {
		t.Fatal(err)
	}
	time.Sleep(200 * time.Millisecond)
	go func() { _, err := io.WriteString(client, "alive"); result <- err }()
	b := make([]byte, 5)
	if _, err := io.ReadFull(c, b); err != nil {
		t.Fatalf("deadline survived Hijack: %v", err)
	}
	if err := <-result; err != nil {
		t.Fatal(err)
	}
}
