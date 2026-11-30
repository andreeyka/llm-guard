package guard

import (
	"bufio"
	"bytes"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/andreeyka/llm-guard/console/rulesmgr"
	"github.com/andreeyka/llm-guard/engine/domain"
	"github.com/andreeyka/llm-guard/engine/state"
	"llm-guard/internal/config"
)

// tunnelProvider records every request and every WebSocket upgrade it sees,
// and every byte read from its sockets, parsed or not.
type tunnelProvider struct {
	*httptest.Server
	mu       sync.Mutex
	requests int
	upgrades int
	bodies   [][]byte
	wire     atomic.Int64
}

type countingListener struct {
	net.Listener
	n *atomic.Int64
}

func (l countingListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return countingConn{c, l.n}, nil
}

type countingConn struct {
	net.Conn
	n *atomic.Int64
}

func (c countingConn) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	c.n.Add(int64(n))
	return n, err
}

func newTunnelProvider(t *testing.T) *tunnelProvider {
	p := &tunnelProvider{}
	p.Server = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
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
	p.Listener = countingListener{p.Listener, &p.wire}
	p.Start()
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
	c := dialTest(t, proxyAddr)
	defer c.Close()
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
		if n, upgrades, _ := provider.seen(); n != 0 || upgrades != 0 || provider.wire.Load() != 0 {
			t.Fatalf("%s: provider received %d requests, %d upgrades, %d bytes", tc.name, n, upgrades, provider.wire.Load())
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
	c := dialTest(t, addr)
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
		res, err := testClient(t, tr).Do(req)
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

// Any method with a body to a protected operation is inspected, whatever its
// case, and a registered path is matched after the same normalization as a
// compatible one. A body that cannot be masked never reaches the provider.
func TestMethodsAndRegisteredPathsStayProtected(t *testing.T) {
	provider := newRecordingProvider(t)
	a := guardWithEndpoint(t, "{}", provider)
	addr := startGuardProxy(t, a, a.cfg.MaxBodyBytes)
	pu, _ := url.Parse("http://" + addr)
	tr := &http.Transport{Proxy: http.ProxyURL(pu), DisableKeepAlives: true}
	defer tr.CloseIdleConnections()
	invalid := `{"input":"contact ` + canaryEmail + `"`
	send := func(method, path string) (int, string) {
		req, err := http.NewRequest(method, provider.URL, strings.NewReader(invalid))
		if err != nil {
			t.Fatal(err)
		}
		req.URL.Opaque = "//" + req.URL.Host + path
		req.Header.Set("Content-Type", "application/json")
		res, err := testClient(t, tr).Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		b, _ := io.ReadAll(res.Body)
		return res.StatusCode, string(b)
	}
	for _, tc := range []struct{ method, path string }{
		{"post", "/v1/responses"}, {"Post", "/v1/responses"}, {"PUT", "/v1/responses"},
		{"PATCH", "/v1/responses"}, {"DELETE", "/v1/responses"}, {"GET", "/v1/responses"},
		{"POST", "/backend-api/codex/responses/"}, {"POST", "/Backend-api/codex/responses"},
		{"POST", "/backend-api//codex/./responses"}, {"put", "/BACKEND-API/codex/responses/"},
	} {
		status, body := send(tc.method, tc.path)
		if n, _ := provider.received(); status != http.StatusUnprocessableEntity || !strings.Contains(body, "invalid_json") || n != 0 {
			t.Fatalf("%s %s: client %d %s, provider received %d requests", tc.method, tc.path, status, body, n)
		}
	}
	// Without a body, the methods of the uninspected_methods policy pass.
	req, _ := http.NewRequest(http.MethodGet, provider.URL+"/v1/responses", nil)
	res, err := testClient(t, tr).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if n, _ := provider.received(); res.StatusCode != http.StatusOK || n != 1 {
		t.Fatalf("bodiless GET: %d, provider %d", res.StatusCode, n)
	}
}

// Inside a plain CONNECT tunnel, request lines that a lenient server would
// accept never take the raw tunnel: whitespace before the method, a tab after
// it, a lowercase or other method with a body.
func TestTunnelLenientRequestLines(t *testing.T) {
	provider := newTunnelProvider(t)
	host := strings.TrimPrefix(provider.URL, "http://")
	addr, _ := websocketGuard(t, "{}", &echoProvider{Server: provider.Server})
	invalid := `{"input":"contact ` + canaryEmail + `"`
	rest := " HTTP/1.1\r\nHost: " + host + "\r\nContent-Type: application/json\r\nContent-Length: " + strconv.Itoa(len(invalid)) + "\r\n\r\n" + invalid
	for _, line := range []string{
		" POST /v1/responses", "\tPOST /v1/responses", "POST\t/v1/responses", "post /v1/responses",
		"PUT /v1/responses", "PATCH /v1/responses", "POST /v1/responses/", "POST /V1//responses",
	} {
		status, body := throughTunnel(t, addr, host, line+rest)
		if n, upgrades, _ := provider.seen(); n != 0 || upgrades != 0 || provider.wire.Load() != 0 || status == http.StatusOK {
			t.Fatalf("%q: client %d %s, provider received %d requests, %d bytes", line, status, body, n, provider.wire.Load())
		}
	}
}

// Inside a CONNECT tunnel the target is the CONNECT authority: a request is
// delivered there whatever its Host says. A Host or absolute URL naming
// another authority is answered 421 and the provider reads nothing.
func TestTunnelHostMustMatchAuthority(t *testing.T) {
	provider := newTunnelProvider(t)
	host := strings.TrimPrefix(provider.URL, "http://")
	cfg, err := config.Read(strings.NewReader("{}"))
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	// A registered path outside compatible: protected on this host only.
	entry := "endpoints:\n  - {id: custom, url: '" + provider.URL + "/custom/generate', format: openai-responses}\n"
	if err := os.WriteFile(filepath.Join(dir, "custom.yaml"), []byte(entry), 0o600); err != nil {
		t.Fatal(err)
	}
	m, err := rulesmgr.NewWithEndpoints(t.TempDir(), false, dir, false)
	if err != nil {
		t.Fatal(err)
	}
	a := New(cfg, m, state.NewMemoryHistory(time.Hour, time.Now), domain.SessionKey{})
	addr := startGuardProxy(t, a, a.cfg.MaxBodyBytes)
	body := `{"input":"contact ` + canaryEmail + `"}`
	request := func(target, hostHeader string) string {
		return "POST " + target + " HTTP/1.1\r\nHost: " + hostHeader + "\r\nContent-Type: application/json\r\nContent-Length: " + strconv.Itoa(len(body)) + "\r\n\r\n" + body
	}
	_, port, _ := net.SplitHostPort(host)
	for _, tc := range []struct{ name, target, host string }{
		{"other host", "/custom/generate", "other.example"},
		{"other port", "/custom/generate", "127.0.0.1:1"},
		{"default port", "/custom/generate", "127.0.0.1"},
		{"absolute URL to another host", "http://other.example/custom/generate", host},
	} {
		status, reply := throughTunnel(t, addr, host, request(tc.target, tc.host))
		if n, _, _ := provider.seen(); status != http.StatusMisdirectedRequest || !strings.Contains(reply, "misdirected_request") || n != 0 || provider.wire.Load() != 0 {
			t.Fatalf("%s: client %d %s, provider received %d requests, %d bytes", tc.name, status, reply, n, provider.wire.Load())
		}
	}
	// localhost names the same machine but not the CONNECT authority.
	if status, _ := throughTunnel(t, addr, host, request("/custom/generate", "localhost:"+port)); status != http.StatusMisdirectedRequest {
		t.Fatalf("localhost: %d", status)
	}
	// The tunnel's own authority is protected and masked.
	if status, reply := throughTunnel(t, addr, host, request("/custom/generate", host)); status != http.StatusOK {
		t.Fatalf("own host: %d %s", status, reply)
	}
	if n, _, bodies := provider.seen(); n != 1 || bytes.Contains(bodies[0], []byte(canaryEmail)) {
		t.Fatalf("provider received %d requests or the canary", n)
	}
}
