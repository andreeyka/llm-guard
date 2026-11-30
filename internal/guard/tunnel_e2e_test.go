package guard

import (
	"bufio"
	"bytes"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// tunnelProvider records every request and every WebSocket upgrade it sees.
type tunnelProvider struct {
	*httptest.Server
	mu       sync.Mutex
	requests int
	upgrades int
	bodies   [][]byte
}

func newTunnelProvider(t *testing.T) *tunnelProvider {
	p := &tunnelProvider{}
	p.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		p.mu.Lock()
		p.requests++
		if websocketUpgrade(r.Header) {
			p.upgrades++
		}
		p.bodies = append(p.bodies, b)
		p.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{"id":"r","status":"completed","output":[]}`)
	}))
	t.Cleanup(p.Close)
	return p
}

func (p *tunnelProvider) seen() (int, int, [][]byte) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.requests, p.upgrades, p.bodies
}

// throughTunnel opens CONNECT to host and writes the pieces inside the plain
// tunnel with a pause between them, as separate TCP writes.
func throughTunnel(t *testing.T, proxyAddr, host string, pieces ...string) (int, string) {
	t.Helper()
	c, err := net.Dial("tcp", proxyAddr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(15 * time.Second))
	io.WriteString(c, "CONNECT "+host+" HTTP/1.1\r\nHost: "+host+"\r\n\r\n")
	br := bufio.NewReader(c)
	res, err := http.ReadResponse(br, nil)
	if err != nil || res.StatusCode != http.StatusOK {
		t.Fatalf("CONNECT: %v %v", res, err)
	}
	for i, p := range pieces {
		if i > 0 {
			time.Sleep(150 * time.Millisecond)
		}
		io.WriteString(c, p)
	}
	res, err = http.ReadResponse(br, nil)
	if err != nil {
		return 0, err.Error()
	}
	b, _ := io.ReadAll(res.Body)
	return res.StatusCode, string(b)
}

// Plain HTTP inside a CONNECT tunnel reaches the addons however large its
// header and however the client splits it: a protected request that cannot
// be masked never reaches the provider, and one that can is masked.
func TestTunnelHeaderNeverBypassesGuard(t *testing.T) {
	provider := newTunnelProvider(t)
	host := strings.TrimPrefix(provider.URL, "http://")
	addr, _ := websocketGuard(t, "{}", &echoProvider{Server: provider.Server})
	pad := "X-Pad: " + strings.Repeat("a", 5000) + "\r\n"
	post := func(body, extra string) string {
		return "POST /v1/responses HTTP/1.1\r\nHost: " + host + "\r\nContent-Type: application/json\r\nContent-Length: " + strconv.Itoa(len(body)) + "\r\n" + extra
	}
	invalid := `{"input":"contact ` + canaryEmail + `"`
	ws := "GET /v1/responses HTTP/1.1\r\nHost: " + host + "\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
	for _, tc := range []struct {
		name   string
		pieces []string
		reason string
	}{
		{"invalid json, header over 4 KiB", []string{post(invalid, pad) + "\r\n" + invalid}, "invalid_json"},
		{"invalid json, header in two writes", []string{post(invalid, "")[:20], post(invalid, "")[20:] + "\r\n" + invalid}, "invalid_json"},
		{"invalid json, method in two writes", []string{"PO", post(invalid, "")[2:] + "\r\n" + invalid}, "invalid_json"},
		{"websocket, header over 4 KiB", []string{ws + "Connection: Upgrade\r\nUpgrade: websocket\r\n" + pad + "\r\n"}, "websocket_unsupported"},
		{"websocket, header in two writes", []string{ws[:20], ws[20:] + "Connection: Upgrade\r\nUpgrade: websocket\r\n\r\n"}, "websocket_unsupported"},
		{"websocket, two Connection lines", []string{ws + "Connection: keep-alive\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n"}, "websocket_unsupported"},
		{"websocket, Upgrade token list", []string{ws + "Connection: keep-alive, Upgrade\r\nUpgrade: h2c, WebSocket\r\n\r\n"}, "websocket_unsupported"},
	} {
		status, body := throughTunnel(t, addr, host, tc.pieces...)
		if status != http.StatusUnprocessableEntity || !strings.Contains(body, `"reason":"`+tc.reason+`"`) {
			t.Errorf("%s: client got %d %s", tc.name, status, body)
		}
		if n, upgrades, _ := provider.seen(); n != 0 || upgrades != 0 {
			t.Fatalf("%s: provider received %d requests, %d upgrades", tc.name, n, upgrades)
		}
	}
	valid := `{"input":"contact ` + canaryEmail + `"}`
	for _, pieces := range [][]string{
		{post(valid, pad) + "\r\n" + valid},
		{post(valid, "")[:20], post(valid, "")[20:] + "\r\n" + valid},
	} {
		if status, body := throughTunnel(t, addr, host, pieces...); status != http.StatusOK {
			t.Fatalf("valid request: %d %s", status, body)
		}
	}
	if n, _, bodies := provider.seen(); n != 2 || bytes.Contains(bodies[0], []byte(canaryEmail)) || bytes.Contains(bodies[1], []byte(canaryEmail)) {
		t.Fatalf("provider received %d requests, canary in clear", n)
	}
}

// A stream that cannot be HTTP keeps the raw tunnel, such as SSH.
func TestTunnelKeepsOtherProtocols(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Skip(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { defer c.Close(); io.Copy(c, c) }()
		}
	}()
	a, _ := fixtureAddon(t)
	addr := startGuardProxy(t, a, a.cfg.MaxBodyBytes)
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(10 * time.Second))
	host := ln.Addr().String()
	io.WriteString(c, "CONNECT "+host+" HTTP/1.1\r\nHost: "+host+"\r\n\r\n")
	br := bufio.NewReader(c)
	if res, err := http.ReadResponse(br, nil); err != nil || res.StatusCode != http.StatusOK {
		t.Fatalf("CONNECT: %v %v", res, err)
	}
	const banner = "SSH-2.0-OpenSSH_9.6\r\n"
	io.WriteString(c, banner)
	got := make([]byte, len(banner))
	if _, err := io.ReadFull(br, got); err != nil || string(got) != banner {
		t.Fatalf("raw tunnel: %q %v", got, err)
	}
}

// Spelling variants of a compatible path stay protected: a body that cannot
// be masked is refused and the provider receives nothing.
func TestCompatiblePathVariantsStayProtected(t *testing.T) {
	provider := newRecordingProvider(t)
	a := guardWithEndpoint(t, "{}", provider)
	addr := startGuardProxy(t, a, a.cfg.MaxBodyBytes)
	pu, _ := url.Parse("http://" + addr)
	tr := &http.Transport{Proxy: http.ProxyURL(pu), DisableKeepAlives: true}
	defer tr.CloseIdleConnections()
	for _, p := range []string{"/v1/chat/completions/", "/v1//chat/completions", "/V1/Chat/Completions", "/v1/chat/./completions", "/v1/chat%2Fcompletions", "/v1/%63hat/completions"} {
		req, err := http.NewRequest(http.MethodPost, provider.URL, strings.NewReader(`{"messages":[{"role":"user","content":"`+canaryEmail+`"}`))
		if err != nil {
			t.Fatal(err)
		}
		req.URL.Opaque = "//" + req.URL.Host + p
		req.Header.Set("Content-Type", "application/json")
		res, err := (&http.Client{Transport: tr, Timeout: 15 * time.Second}).Do(req)
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(res.Body)
		res.Body.Close()
		if n, _ := provider.received(); res.StatusCode != http.StatusUnprocessableEntity || !strings.Contains(string(body), "invalid_json") || n != 0 {
			t.Fatalf("%s: client %d %s, provider received %d requests", p, res.StatusCode, body, n)
		}
	}
}
