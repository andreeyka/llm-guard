package guard

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/andreeyka/llm-guard/console/journal"
	"github.com/andreeyka/llm-guard/console/rulesmgr"
	"github.com/andreeyka/llm-guard/engine/domain"
	"github.com/andreeyka/llm-guard/engine/state"
	"github.com/google/uuid"
	"github.com/lqqyt2423/go-mitmproxy/proxy"
	"llm-guard/internal/config"
)

// recordingProvider stands for the model provider and keeps every byte and
// connection it receives.
type recordingProvider struct {
	*httptest.Server
	mu       sync.Mutex
	requests int
	bodies   [][]byte
}

func newRecordingProvider(t *testing.T) *recordingProvider {
	p := &recordingProvider{}
	p.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		p.mu.Lock()
		p.requests++
		p.bodies = append(p.bodies, b)
		p.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{"id":"msg_1","type":"message","role":"assistant","content":[{"type":"text","text":"ok"}],"stop_reason":"end_turn"}`)
	}))
	t.Cleanup(p.Close)
	return p
}

func (p *recordingProvider) received() (int, [][]byte) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.requests, p.bodies
}

// startGuardProxy serves addon on a real proxy listener and returns its address.
func startGuardProxy(t *testing.T, addon proxy.Addon, maxBody int64) string {
	t.Helper()
	return startGuardProxyCA(t, addon, maxBody, t.TempDir())
}

// startGuardProxyCA keeps the MITM CA in caDir, for clients that verify it.
func startGuardProxyCA(t *testing.T, addon proxy.Addon, maxBody int64, caDir string) string {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if errors.Is(err, syscall.EPERM) || errors.Is(err, syscall.EACCES) {
		t.Skipf("loopback unavailable: %v", err)
	}
	if err != nil {
		t.Fatal(err)
	}
	addr := listener.Addr().String()
	listener.Close()
	p, err := proxy.NewProxy(&proxy.Options{Addr: addr, CaRootPath: caDir, StreamLargeBodies: maxBody + 1})
	if err != nil {
		t.Fatal(err)
	}
	p.AddAddon(addon)
	p.SetShouldInterceptRule(func(*http.Request) bool { return true })
	done := make(chan error, 1)
	go func() { done <- p.Start() }()
	t.Cleanup(func() {
		p.Close()
		select {
		case <-done:
		case <-time.After(time.Second):
			t.Error("proxy did not stop")
		}
	})
	for deadline := time.Now().Add(10 * time.Second); ; {
		c, err := net.DialTimeout("tcp", addr, 100*time.Millisecond)
		if err == nil {
			c.Close()
			return addr
		}
		if time.Now().After(deadline) {
			t.Fatal(err)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// guardWithEndpoint builds the factory configuration with an extra
// registered endpoint for the local provider.
func guardWithEndpoint(t *testing.T, source string, provider *recordingProvider) *Addon {
	t.Helper()
	cfg, err := config.Read(strings.NewReader(source))
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	entry := fmt.Sprintf("endpoints:\n  - {id: local-messages, url: '%[1]s/v1/messages', format: claude}\n  - {id: local-responses, url: '%[1]s/v1/responses', format: openai-responses}\n  - {id: local-codex, url: '%[1]s/backend-api/codex/responses', format: openai-responses}\n", provider.URL)
	if err := os.WriteFile(filepath.Join(dir, "local.yaml"), []byte(entry), 0o600); err != nil {
		t.Fatal(err)
	}
	m, err := rulesmgr.NewWithEndpoints(t.TempDir(), false, dir, false)
	if err != nil {
		t.Fatal(err)
	}
	return New(cfg, m, state.NewMemoryHistory(time.Hour, time.Now), domain.SessionKey{})
}

func postThroughProxy(t *testing.T, proxyAddr, target string, body []byte) (int, []byte) {
	t.Helper()
	u, _ := url.Parse("http://" + proxyAddr)
	tr := &http.Transport{Proxy: http.ProxyURL(u), DisableKeepAlives: true}
	t.Cleanup(tr.CloseIdleConnections)
	client := &http.Client{Transport: tr, Timeout: 60 * time.Second}
	req, err := http.NewRequest(http.MethodPost, target, bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Anthropic-Version", "2023-06-01")
	res, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	out, _ := io.ReadAll(res.Body)
	return res.StatusCode, out
}

// A request over the work budget is refused under the factory policy: the
// provider receives no byte and the client learns the reason.
func TestBudgetRefusalNeverReachesProvider(t *testing.T) {
	provider := newRecordingProvider(t)
	a := guardWithEndpoint(t, "{}", provider)
	addr := startGuardProxy(t, a, a.cfg.MaxBodyBytes)
	// 256 KiB of minimal addresses yields about 290 candidates per KiB,
	// past the default 256 per KiB: input built to exhaust the detector.
	dense := strings.Repeat("a@b.co ", (256<<10)/7)
	body, _ := json.Marshal(map[string]any{"model": "m", "max_tokens": 1, "messages": []map[string]string{{"role": "user", "content": dense + canaryEmail + " " + canaryKey}}})
	status, reply := postThroughProxy(t, addr, provider.URL+"/v1/messages", body)
	if status != http.StatusUnprocessableEntity || !strings.Contains(string(reply), `"reason":"work_budget_exceeded"`) {
		t.Fatalf("client got %d %s", status, reply)
	}
	if n, bodies := provider.received(); n != 0 || len(bodies) != 0 {
		t.Fatalf("provider received %d requests", n)
	}
}

// Typical coding histories of about 2 MiB are masked with the factory
// limits, end to end, and no canary reaches the provider.
func TestTwoMiBHistoriesMaskedByDefault(t *testing.T) {
	if testing.Short() {
		t.Skip("masks 4 MiB of corpus")
	}
	provider := newRecordingProvider(t)
	a := guardWithEndpoint(t, "{}", provider)
	addr := startGuardProxy(t, a, a.cfg.MaxBodyBytes)
	for i, kind := range []corpusKind{corpusCode, corpusLogs} {
		body := corpusRequest(kind, 2<<20)
		status, reply := postThroughProxy(t, addr, provider.URL+"/v1/messages", body)
		if status != http.StatusOK {
			t.Fatalf("%s: client got %d %s", kind, status, reply)
		}
		n, bodies := provider.received()
		if n != i+1 {
			t.Fatalf("%s: provider received %d requests", kind, n)
		}
		sent := bodies[i]
		if bytes.Contains(sent, []byte(canaryEmail)) || bytes.Contains(sent, []byte(canaryKey)) || bytes.Equal(sent, body) {
			t.Fatalf("%s: provider saw the canaries", kind)
		}
	}
}

// rawUpgrade sends a WebSocket handshake with the given header lines through
// the proxy in absolute form and returns the status and body.
func rawUpgrade(t *testing.T, proxyAddr, target, headers string) (int, string) {
	t.Helper()
	conn, err := net.DialTimeout("tcp", proxyAddr, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(10 * time.Second))
	u, _ := url.Parse(target)
	fmt.Fprintf(conn, "GET %s HTTP/1.1\r\nHost: %s\r\n%sSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n", target, u.Host, headers)
	res, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(res.Body, 4096))
	return res.StatusCode, string(b)
}

func websocketUpgradeThroughProxy(t *testing.T, proxyAddr, target string) (int, string) {
	return rawUpgrade(t, proxyAddr, target, "Connection: Upgrade\r\nUpgrade: websocket\r\n")
}

// Messages of a WebSocket session are not masked, so an upgrade to a
// registered endpoint is refused before the provider sees a connection.
func TestWebSocketUpgradeToEndpointRefused(t *testing.T) {
	provider := newRecordingProvider(t)
	a := guardWithEndpoint(t, "{}", provider)
	addr := startGuardProxy(t, a, a.cfg.MaxBodyBytes)
	status, body := websocketUpgradeThroughProxy(t, addr, provider.URL+"/v1/responses")
	if status != http.StatusUnprocessableEntity || !strings.Contains(body, `"reason":"websocket_unsupported"`) {
		t.Fatalf("client got %d %s", status, body)
	}
	if n, _ := provider.received(); n != 0 {
		t.Fatalf("provider received %d requests", n)
	}
}

// Under the explicit pass policy the upgrade goes through, unmasked, and the
// journal records it as passed with the reason.
func TestWebSocketPassIsJournaled(t *testing.T) {
	provider := newRecordingProvider(t)
	a := guardWithEndpoint(t, "on_unsupported: pass", provider)
	store, err := journal.Open(filepath.Join(t.TempDir(), "journal"), time.Hour, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	w := journal.NewWriter(store, true, true)
	audit := withJournal(a, w, true, true)
	u, _ := url.Parse(provider.URL + "/v1/responses")
	f := &proxy.Flow{Id: uuid.New(), StartTime: time.Now(), Request: &proxy.Request{Method: http.MethodGet, URL: u, Header: http.Header{"Connection": {"keep-alive, Upgrade"}, "Upgrade": {"websocket"}}}}
	audit.Requestheaders(f)
	if f.Response != nil {
		t.Fatal("pass must not answer the upgrade")
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	rec, err := store.Flow(context.Background(), f.Id.String())
	if err != nil || rec.Status != "passed" || rec.Reason != "websocket_unsupported" || !rec.Partial {
		t.Fatalf("record %+v err=%v", rec, err)
	}
	// Upgrades to hosts outside the endpoint registry are not AI traffic.
	other, _ := url.Parse("https://chat.example.test/socket")
	g := &proxy.Flow{Id: uuid.New(), Request: &proxy.Request{Method: http.MethodGet, URL: other, Header: http.Header{"Connection": {"Upgrade"}, "Upgrade": {"websocket"}}}}
	a.Requestheaders(g)
	if a.flow(g) != nil || g.Response != nil {
		t.Fatal("unregistered upgrade intercepted")
	}
}
