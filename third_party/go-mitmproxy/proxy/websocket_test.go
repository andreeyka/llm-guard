package proxy

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gorilla/websocket"
)

func wsTestProxy(t *testing.T, addons ...Addon) *websocket.Dialer {
	t.Helper()
	return wsTestProxyOptions(t, &Options{CaRootPath: t.TempDir(), SslInsecure: true}, addons...)
}

func wsTestProxyOptions(t *testing.T, options *Options, addons ...Addon) *websocket.Dialer {
	t.Helper()
	p, err := NewProxy(options)
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range addons {
		p.AddAddon(a)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- p.Serve(ln) }()
	t.Cleanup(func() { p.Close(); <-done })
	u := &url.URL{Scheme: "http", Host: ln.Addr().String()}
	return &websocket.Dialer{Proxy: http.ProxyURL(u), TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, HandshakeTimeout: 3 * time.Second}
}

func wsEcho(t *testing.T) *httptest.Server {
	t.Helper()
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := (&websocket.Upgrader{}).Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer c.Close()
		for {
			k, rd, err := c.NextReader()
			if err != nil {
				return
			}
			wr, err := c.NextWriter(k)
			if err != nil {
				return
			}
			_, err = io.Copy(wr, rd)
			if err != nil {
				return
			}
			if wr.Close() != nil {
				return
			}
		}
	}))
	t.Cleanup(s.Close)
	return s
}
func wsURL(s *httptest.Server) string { return "ws" + strings.TrimPrefix(s.URL, "http") + "/socket" }
func wsFailure(t *testing.T, d *websocket.Dialer, target string, status int, reason string) {
	t.Helper()
	c, res, err := d.Dial(target, nil)
	if c != nil {
		c.Close()
	}
	if err == nil || res == nil {
		t.Fatalf("wanted HTTP failure, response=%v error=%v", res, err)
	}
	defer res.Body.Close()
	b, _ := io.ReadAll(res.Body)
	if res.StatusCode != status || !res.Close || !strings.Contains(string(b), `"reason":"`+reason+`"`) {
		t.Fatalf("status=%d close=%v body=%q", res.StatusCode, res.Close, b)
	}
	if strings.Contains(string(b), "provider-secret") || res.Header.Get("X-Secret") != "" {
		t.Fatal("upstream response leaked")
	}
}

type wsWaitForRefusal struct {
	BaseAddon
	ready <-chan struct{}
}

func (a *wsWaitForRefusal) Requestheaders(f *Flow) {
	if isWebSocketUpgrade(f.Request.raw) {
		<-a.ready
	}
}

func TestWebSocketUpstreamUnavailable(t *testing.T) {
	// Refuse the second connection (the first is the CONNECT tunnel probe).
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ready := make(chan struct{})
	go func() {
		c, e := ln.Accept()
		ln.Close()
		close(ready)
		if e == nil {
			defer c.Close()
			io.Copy(io.Discard, c)
		}
	}()
	t.Cleanup(func() { ln.Close() })
	wsFailure(t, wsTestProxy(t, &wsWaitForRefusal{ready: ready}), "ws://"+ln.Addr().String()+"/", 502, "upstream_unavailable")
}
func TestWebSocketUpstreamRefusesUpgrade(t *testing.T) {
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Secret", "secret")
		w.WriteHeader(401)
		io.WriteString(w, "provider-secret")
	}))
	defer s.Close()
	wsFailure(t, wsTestProxy(t), wsURL(s), 502, "upstream_refused_upgrade")
}

type wsRewrite struct {
	BaseAddon
	host string
}

func (a *wsRewrite) Requestheaders(f *Flow) {
	if isWebSocketUpgrade(f.Request.raw) {
		u := *f.Request.URL
		u.Host = a.host
		f.Request.URL = &u
	}
}
func TestWebSocketTargetFromFlowURL(t *testing.T) {
	first := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { http.Error(w, "wrong target", 401) }))
	defer first.Close()
	second := wsEcho(t)
	u, _ := url.Parse(second.URL)
	d := wsTestProxy(t, &wsRewrite{host: u.Host})
	c, _, err := d.Dial(wsURL(first), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if err = c.WriteMessage(websocket.TextMessage, []byte("second")); err != nil {
		t.Fatal(err)
	}
	_, b, err := c.ReadMessage()
	if err != nil || string(b) != "second" {
		t.Fatalf("%q %v", b, err)
	}
}

type wsPanicAddon struct {
	BaseAddon
	direction string
	ends      chan error
}

func (a *wsPanicAddon) WebSocketRelay(f *Flow) WebSocketRelay {
	return &wsPanicRelay{addon: a, panicHere: f.Request.URL.Query().Get("panic") == "yes"}
}

type wsPanicRelay struct {
	addon     *wsPanicAddon
	panicHere bool
}

func (r *wsPanicRelay) MaxMessageBytes() int64 { return 1 << 20 }
func (r *wsPanicRelay) Client(k int, b []byte, s WebSocketSend) error {
	if r.panicHere && r.addon.direction == "client" {
		panic("client boom")
	}
	return s(k, b)
}
func (r *wsPanicRelay) Server(k int, b []byte, s WebSocketSend) error {
	if r.panicHere && r.addon.direction == "server" {
		panic("server boom")
	}
	return s(k, b)
}
func (r *wsPanicRelay) End(err error) { r.addon.ends <- err }
func TestWebSocketRelayPanicClosesSession(t *testing.T) {
	for _, dir := range []string{"client", "server"} {
		t.Run(dir, func(t *testing.T) {
			a := &wsPanicAddon{direction: dir, ends: make(chan error, 2)}
			d := wsTestProxy(t, a)
			s := wsEcho(t)
			c, _, err := d.Dial(wsURL(s)+"?panic=yes", nil)
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			c.SetReadDeadline(time.Now().Add(3 * time.Second))
			c.WriteMessage(websocket.TextMessage, []byte("boom"))
			_, _, err = c.ReadMessage()
			if !websocket.IsCloseError(err, 1011) {
				t.Fatalf("close: %v", err)
			}
			select {
			case err = <-a.ends:
				var closed *WebSocketClose
				if !errors.As(err, &closed) || closed.Code != 1011 || closed.Client != (dir == "client") {
					t.Fatalf("End: %v", err)
				}
			case <-time.After(3 * time.Second):
				t.Fatal("End blocked")
			}
			next, _, err := d.Dial(wsURL(s), nil)
			if err != nil {
				t.Fatal(err)
			}
			defer next.Close()
			next.SetReadDeadline(time.Now().Add(3 * time.Second))
			next.WriteMessage(websocket.TextMessage, []byte("alive"))
			_, b, err := next.ReadMessage()
			if err != nil || string(b) != "alive" {
				t.Fatalf("next session: %q %v", b, err)
			}
		})
	}
}

func TestWebSocketHandshakeTimeout(t *testing.T) {
	old := wsHandshakeTimeout
	wsHandshakeTimeout = 100 * time.Millisecond
	defer func() { wsHandshakeTimeout = old }()
	release := make(chan struct{})
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { <-release }))
	defer s.Close()
	defer close(release)
	observe := &wsObserveFlow{flows: make(chan *Flow, 1)}
	d := wsTestProxy(t, observe)
	wsFailure(t, d, wsURL(s), 504, "upstream_timeout")
	wsWaitFlowDone(t, observe)
}

func TestWebSocketPassThroughStreamsFrames(t *testing.T) {
	s := wsEcho(t)
	c, _, err := wsTestProxy(t).Dial(wsURL(s), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetReadDeadline(time.Now().Add(30 * time.Second))
	block := bytes.Repeat([]byte("streaming data! "), 16384)
	for i := 0; i < 200; i++ {
		if err := c.WriteMessage(websocket.BinaryMessage, block); err != nil {
			t.Fatal(err)
		}
		k, b, err := c.ReadMessage()
		if err != nil || k != websocket.BinaryMessage || !bytes.Equal(b, block) {
			t.Fatalf("message %d: %v", i, err)
		}
	}
	// Hash a 64 MiB message while producing and receiving it incrementally.
	writeDone := make(chan error, 1)
	go func() {
		w, e := c.NextWriter(websocket.BinaryMessage)
		if e == nil {
			_, e = io.CopyN(w, &wsRepeater{}, 64<<20)
			if e == nil {
				e = w.Close()
			}
		}
		writeDone <- e
	}()
	_, r, err := c.NextReader()
	if err != nil {
		t.Fatal(err)
	}
	got := sha256.New()
	n, err := io.Copy(got, r)
	if err != nil || n != 64<<20 {
		t.Fatalf("large message: %d %v", n, err)
	}
	if err := <-writeDone; err != nil {
		t.Fatal(err)
	}
	want := sha256.New()
	io.CopyN(want, &wsRepeater{}, 64<<20)
	if !bytes.Equal(got.Sum(nil), want.Sum(nil)) {
		t.Fatal("large message changed")
	}
	// A partial message must reach the peer before its writer closes.
	w, err := c.NextWriter(websocket.BinaryMessage)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = w.Write(block); err != nil {
		t.Fatal(err)
	}
	c.SetReadDeadline(time.Now().Add(time.Second))
	_, r, err = c.NextReader()
	if err != nil {
		t.Fatalf("message buffered in full: %v", err)
	}
	prefix := make([]byte, 1024)
	if _, err = io.ReadFull(r, prefix); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(prefix, block[:1024]) {
		t.Fatal("prefix changed")
	}
	w.Close()
}

type wsRepeater struct{}

func (*wsRepeater) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = 'x'
	}
	return len(p), nil
}

func TestWebSocketTLSUpstreamRefusesUpgrade(t *testing.T) {
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(401); io.WriteString(w, "provider-secret") }))
	defer s.Close()
	wsFailure(t, wsTestProxy(t), wsURL(s), 502, "upstream_refused_upgrade")
}

func TestWebSocketRejectedUpgradeClosesTLSTunnel(t *testing.T) {
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := (&websocket.Upgrader{}).Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer c.Close()
		_, _, _ = c.ReadMessage()
	}))
	defer upstream.Close()
	for _, method := range []string{"GET", "POST"} {
		t.Run(method, func(t *testing.T) {
			d := wsTestProxy(t)
			proxyURL, err := d.Proxy(&http.Request{})
			if err != nil {
				t.Fatal(err)
			}
			conn, err := net.Dial("tcp", proxyURL.Host)
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
			target, _ := url.Parse(upstream.URL)
			fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", target.Host, target.Host)
			response, err := http.ReadResponse(bufio.NewReader(conn), &http.Request{Method: "CONNECT"})
			if err != nil {
				t.Fatal(err)
			}
			if response.StatusCode != 200 {
				t.Fatalf("CONNECT: %s", response.Status)
			}
			client := tls.Client(conn, &tls.Config{InsecureSkipVerify: true})
			if err := client.Handshake(); err != nil {
				t.Fatal(err)
			}
			reader := bufio.NewReader(client)
			fmt.Fprintf(client, "%s /socket HTTP/1.1\r\nHost: %s\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\n\r\n", method, target.Host)
			response, err = http.ReadResponse(reader, &http.Request{Method: method})
			if err != nil {
				t.Fatal(err)
			}
			io.Copy(io.Discard, response.Body)
			response.Body.Close()
			want := 400
			if method == "POST" {
				want = 405
			}
			if response.StatusCode != want {
				t.Fatalf("upgrade: %s", response.Status)
			}
			if !response.Close {
				t.Error("upgrade refusal permits keep-alive")
			}
			if _, err = fmt.Fprintf(client, "GET /next HTTP/1.1\r\nHost: %s\r\n\r\n", target.Host); err != nil {
				return
			}
			response, err = http.ReadResponse(reader, &http.Request{Method: "GET"})
			if err == nil {
				response.Body.Close()
				t.Fatalf("second request received %s, want closed connection", response.Status)
			}
			if timeout, ok := err.(net.Error); ok && timeout.Timeout() {
				t.Fatalf("connection remained open: %v", err)
			}
		})
	}
}

// wsObserveFlow lets timeout tests wait for serve's final defer, without
// counting unrelated goroutines belonging to the test HTTP servers.
type wsObserveFlow struct {
	BaseAddon
	flows chan *Flow
}

func (a *wsObserveFlow) Requestheaders(f *Flow) {
	if isWebSocketUpgrade(f.Request.raw) {
		a.flows <- f
	}
}
func wsWaitFlowDone(t *testing.T, a *wsObserveFlow) {
	t.Helper()
	select {
	case f := <-a.flows:
		select {
		case <-f.Done():
		case <-time.After(time.Second):
			t.Fatal("WebSocket handler did not finish")
		}
	case <-time.After(time.Second):
		t.Fatal("WebSocket handler did not start")
	}
}

func wsAbsoluteUpgrade(t *testing.T, d *websocket.Dialer, target string) (net.Conn, *http.Response, error) {
	t.Helper()
	proxyURL, err := d.Proxy(&http.Request{})
	if err != nil {
		t.Fatal(err)
	}
	conn, err := net.Dial("tcp", proxyURL.Host)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	conn.SetDeadline(time.Now().Add(2 * time.Second))
	u, err := url.Parse(target)
	if err != nil {
		t.Fatal(err)
	}
	req := &http.Request{Method: "GET", URL: u, Host: u.Host, Header: http.Header{
		"Connection": {"Upgrade"}, "Upgrade": {"websocket"}, "Sec-Websocket-Version": {"13"}, "Sec-Websocket-Key": {"dGhlIHNhbXBsZSBub25jZQ=="},
	}}
	if err = req.WriteProxy(conn); err != nil {
		return conn, nil, err
	}
	res, err := http.ReadResponse(bufio.NewReader(conn), req)
	return conn, res, err
}

func TestWebSocketUpstreamProxyHandshakeTimeout(t *testing.T) {
	old := wsHandshakeTimeout
	wsHandshakeTimeout = 100 * time.Millisecond
	defer func() { wsHandshakeTimeout = old }()
	for _, scheme := range []string{"http", "https", "socks5"} {
		t.Run(scheme, func(t *testing.T) {
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer ln.Close()
			accepted := make(chan net.Conn, 1)
			stopped := make(chan struct{})
			go func() {
				defer close(stopped)
				c, err := ln.Accept()
				if err != nil {
					return
				}
				accepted <- c
				defer c.Close()
				io.Copy(io.Discard, c)
			}()
			defer func() {
				ln.Close()
				select {
				case c := <-accepted:
					c.Close()
				default:
				}
				<-stopped
			}()
			observe := &wsObserveFlow{flows: make(chan *Flow, 1)}
			d := wsTestProxyOptions(t, &Options{CaRootPath: t.TempDir(), Upstream: scheme + "://" + ln.Addr().String(), SslInsecure: true}, observe)
			started := time.Now()
			_, res, err := wsAbsoluteUpgrade(t, d, "ws://127.0.0.1:1/socket")
			if err != nil {
				t.Fatalf("upstream proxy did not time out: %v", err)
			}
			defer res.Body.Close()
			body, _ := io.ReadAll(res.Body)
			if res.StatusCode != 504 || !strings.Contains(string(body), "upstream_timeout") {
				t.Fatalf("%s: %s", res.Status, body)
			}
			if time.Since(started) > time.Second {
				t.Fatal("upstream proxy exceeded handshake timeout allowance")
			}
			wsWaitFlowDone(t, observe)
			select {
			case <-stopped:
			case <-time.After(time.Second):
				t.Fatal("upstream proxy connection remained open")
			}
		})
	}
}

type wsHandlerPanicAddon struct {
	wsPanicAddon
	stage string
}

func (a *wsHandlerPanicAddon) WebSocketStart(*Flow) {
	if a.stage == "start" {
		panic("handler start boom")
	}
}
func (a *wsHandlerPanicAddon) WebSocketEnd(*Flow) {
	if a.stage == "end" {
		panic("handler end boom")
	}
}
func TestWebSocketHandlerPanicReportsFailure(t *testing.T) {
	for _, stage := range []string{"start", "end"} {
		t.Run(stage, func(t *testing.T) {
			addon := &wsHandlerPanicAddon{stage: stage, wsPanicAddon: wsPanicAddon{ends: make(chan error, 1)}}
			d := wsTestProxy(t, addon)
			c, _, err := d.Dial(wsURL(wsEcho(t)), nil)
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			if stage == "end" {
				if err := c.WriteControl(websocket.CloseMessage, websocket.FormatCloseMessage(1000, ""), time.Now().Add(time.Second)); err != nil {
					t.Fatal(err)
				}
			}
			select {
			case err := <-addon.ends:
				var closed *WebSocketClose
				if !errors.As(err, &closed) || closed.Code != 1011 || closed.Reason != "internal_error" {
					t.Fatalf("relay.End got %v, want internal failure", err)
				}
			case <-time.After(time.Second):
				t.Fatal("relay.End was not called")
			}
		})
	}
}

func TestWebSocketAbsoluteFormUpgrade(t *testing.T) {
	for _, scheme := range []string{"ws", "wss"} {
		for _, status := range []int{101, 403} {
			t.Run(fmt.Sprintf("%s/%d", scheme, status), func(t *testing.T) {
				upstream := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					if status != 101 {
						w.Header().Set("X-Secret", "secret")
						w.WriteHeader(status)
						io.WriteString(w, "provider-secret")
						return
					}
					c, err := (&websocket.Upgrader{}).Upgrade(w, r, nil)
					if err != nil {
						return
					}
					defer c.Close()
					_, _, _ = c.ReadMessage()
				}))
				if scheme == "wss" {
					upstream.StartTLS()
				} else {
					upstream.Start()
				}
				defer upstream.Close()
				observe := &wsObserveFlow{flows: make(chan *Flow, 1)}
				conn, response, err := wsAbsoluteUpgrade(t, wsTestProxy(t, observe), wsURL(upstream))
				if err != nil {
					t.Fatal(err)
				}
				if status == 101 {
					if response.StatusCode != 101 || !strings.EqualFold(response.Header.Get("Upgrade"), "websocket") {
						t.Fatalf("upgrade: %s", response.Status)
					}
					// A successful hijack must not inherit the refusal's Connection: close.
					if !strings.EqualFold(response.Header.Get("Connection"), "upgrade") {
						t.Fatalf("Connection: %q", response.Header.Get("Connection"))
					}
				} else {
					body, _ := io.ReadAll(response.Body)
					response.Body.Close()
					if response.StatusCode != 502 || !response.Close || !strings.Contains(string(body), "upstream_refused_upgrade") {
						t.Fatalf("%s: %s", response.Status, body)
					}
					if strings.Contains(string(body), "provider-secret") || response.Header.Get("X-Secret") != "" {
						t.Fatal("upstream response leaked")
					}
				}
				conn.Close()
				wsWaitFlowDone(t, observe)
			})
		}
	}
}

func TestWebSocketEagerConnectClosesFirstUpstream(t *testing.T) {
	var mu sync.Mutex
	connIDs := map[net.Conn]int{}
	nextID := 0
	opened := make(chan int, 8)
	closed := make(chan int, 8)
	wsClosed := make(chan struct{}, 1)

	upstream := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := (&websocket.Upgrader{}).Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer func() {
			c.Close()
			wsClosed <- struct{}{}
		}()
		for {
			k, msg, err := c.ReadMessage()
			if err != nil {
				return
			}
			if err := c.WriteMessage(k, msg); err != nil {
				return
			}
		}
	}))
	upstream.Config.ConnState = func(c net.Conn, state http.ConnState) {
		mu.Lock()
		defer mu.Unlock()
		switch state {
		case http.StateNew:
			nextID++
			connIDs[c] = nextID
			opened <- nextID
		case http.StateClosed:
			if id, ok := connIDs[c]; ok {
				delete(connIDs, c)
				closed <- id
			}
		}
	}
	upstream.StartTLS()
	defer upstream.Close()

	d := wsTestProxy(t, NewUpstreamCertAddon(true))
	target := "wss" + strings.TrimPrefix(upstream.URL, "https") + "/socket"
	c, _, err := d.Dial(target, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()

	// Both the eager CONNECT probe (#1) and the WSS upgrade (#2) must have opened.
	for i := 1; i <= 2; i++ {
		select {
		case id := <-opened:
			if id != i {
				t.Fatalf("opened conn %d, want %d", id, i)
			}
		case <-time.After(3 * time.Second):
			t.Fatalf("timed out waiting for upstream conn %d to open", i)
		}
	}

	// Conn #1 (eager CONNECT) must close promptly while the WSS session is still open.
	select {
	case id := <-closed:
		if id != 1 {
			t.Fatalf("closed conn %d while WSS open, want 1", id)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("eager CONNECT upstream connection leaked (not closed on WSS upgrade)")
	}

	// Verify the WSS session on conn #2 is still active and echoing messages.
	c.SetReadDeadline(time.Now().Add(3 * time.Second))
	if err := c.WriteMessage(websocket.TextMessage, []byte("still-open")); err != nil {
		t.Fatal(err)
	}
	_, msg, err := c.ReadMessage()
	if err != nil || string(msg) != "still-open" {
		t.Fatalf("echo after conn #1 close: %q %v", msg, err)
	}

	// Closing the WSS session must close conn #2 as well (hijacked by Upgrader,
	// so net/http stops firing ConnState and we observe the handler's defer).
	c.Close()
	select {
	case <-wsClosed:
	case <-time.After(3 * time.Second):
		t.Fatal("WSS upstream connection did not close")
	}
}

type wsCancelOnConnectAddon struct {
	BaseAddon
	cancel       context.CancelFunc
	disconnected atomic.Int32
}

func (a *wsCancelOnConnectAddon) ServerConnected(*ConnContext) {
	a.cancel()
}

func (a *wsCancelOnConnectAddon) ServerDisconnected(*ConnContext) {
	a.disconnected.Add(1)
}

func TestWebSocketDialFailureClosesUpstreamConn(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	peerClosed := make(chan struct{}, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		_, _ = io.Copy(io.Discard, c)
		peerClosed <- struct{}{}
	}()

	reqCtx, cancel := context.WithCancel(t.Context())
	defer cancel()
	addon := &wsCancelOnConnectAddon{cancel: cancel}
	p, err := NewProxy(&Options{CaRootPath: t.TempDir(), SslInsecure: true})
	if err != nil {
		t.Fatal(err)
	}
	p.AddAddon(addon)

	clientPipe, serverPipe := net.Pipe()
	defer clientPipe.Close()
	defer serverPipe.Close()
	wc := newWrapClientConn(serverPipe, p)
	cc := newConnContext(wc, p)
	wc.connCtx = cc

	req := httptest.NewRequest("GET", "http://"+ln.Addr().String()+"/socket", nil).WithContext(
		context.WithValue(reqCtx, connContextKey, cc),
	)
	req.Header.Set("Connection", "Upgrade")
	req.Header.Set("Upgrade", "websocket")
	req.Header.Set("Sec-WebSocket-Version", "13")
	req.Header.Set("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ==")
	f := newFlow()
	f.Request = newRequest(req)
	f.ConnContext = cc
	w := httptest.NewRecorder()

	if err := p.webSocketHandler.handleWSS(w, req, f, nil); err == nil {
		t.Fatal("expected dial failure on cancelled context")
	}
	select {
	case <-peerClosed:
	case <-time.After(3 * time.Second):
		t.Fatal("upstream TCP connection leaked after DialContext failure")
	}
	if n := addon.disconnected.Load(); n != 1 {
		t.Fatalf("ServerDisconnected called %d times, want 1", n)
	}
}
