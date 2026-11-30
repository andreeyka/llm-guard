package guard

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/andreeyka/llm-guard/console/rulesmgr"
	"github.com/gorilla/websocket"
	"llm-guard/internal/config"
)

// echoProvider is a real WebSocket server that returns every frame.
type echoProvider struct {
	*httptest.Server
	upgrades atomic.Int32
}

func newEchoProvider(t *testing.T, secure bool) *echoProvider {
	p := &echoProvider{}
	upgrader := websocket.Upgrader{CheckOrigin: func(*http.Request) bool { return true }}
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		p.upgrades.Add(1)
		defer c.Close()
		for {
			kind, msg, err := c.ReadMessage()
			if err != nil || c.WriteMessage(kind, msg) != nil {
				return
			}
		}
	})
	if secure {
		p.Server = httptest.NewTLSServer(handler)
	} else {
		p.Server = httptest.NewServer(handler)
	}
	t.Cleanup(p.Close)
	return p
}

// websocketGuard registers /v1/responses of the provider as an AI endpoint
// and serves the guard on a real proxy listener.
func websocketGuard(t *testing.T, source string, provider *echoProvider) (string, *x509.CertPool) {
	t.Helper()
	cfg, err := config.Read(strings.NewReader(source))
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	entry := fmt.Sprintf("endpoints:\n  - {id: local-responses, url: '%s/v1/responses', format: openai-responses}\n", provider.URL)
	if err := os.WriteFile(filepath.Join(dir, "local.yaml"), []byte(entry), 0o600); err != nil {
		t.Fatal(err)
	}
	m, err := rulesmgr.NewWithEndpoints(t.TempDir(), false, dir, false)
	if err != nil {
		t.Fatal(err)
	}
	a := newAddon(t, cfg, m, Services{State: memoryStore(t, nil)})
	ca := t.TempDir()
	addr := startGuardProxyCA(t, a, a.cfg.MaxBodyBytes, ca)
	raw, err := os.ReadFile(filepath.Join(ca, "mitmproxy-ca-cert.pem"))
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(raw)
	if block == nil {
		t.Fatal("no MITM CA")
	}
	mitm, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(mitm)
	trustForTest(mitm)
	if provider.TLS != nil {
		roots.AddCert(provider.Certificate())
		trustForTest(provider.Certificate())
	}
	return addr, roots
}

func dialThroughProxy(t *testing.T, proxyAddr string, roots *x509.CertPool, target string) (*websocket.Conn, int, error) {
	t.Helper()
	pu, _ := url.Parse("http://" + proxyAddr)
	d := websocket.Dialer{Proxy: http.ProxyURL(pu), TLSClientConfig: &tls.Config{RootCAs: roots}}
	c, res, err := d.DialContext(t.Context(), target, nil)
	status := 0
	if res != nil {
		status = res.StatusCode
	}
	return c, status, err
}

func echoOnce(t *testing.T, c *websocket.Conn) {
	t.Helper()
	defer c.Close()
	stop := context.AfterFunc(t.Context(), func() { c.Close() })
	defer stop()
	if err := c.WriteMessage(websocket.TextMessage, []byte("frame "+canaryEmail)); err != nil {
		t.Fatal(err)
	}
	if _, msg, err := c.ReadMessage(); err != nil || string(msg) != "frame "+canaryEmail {
		t.Fatalf("echo %q %v", msg, err)
	}
}

// Over ws and wss through the real proxy: an upgrade to a registered endpoint
// is refused before the provider sees it; other paths and the explicit pass
// policy keep the handshake and the frames.
func TestWebSocketTransport(t *testing.T) {
	for _, secure := range []bool{false, true} {
		scheme := "ws"
		if secure {
			scheme = "wss"
		}
		t.Run(scheme, func(t *testing.T) {
			// The proxy verifies the provider against the fallback roots
			// (see trustForTest).
			provider := newEchoProvider(t, secure)
			host := strings.TrimPrefix(strings.TrimPrefix(provider.URL, "http://"), "https://")
			addr, roots := websocketGuard(t, "{}", provider)
			if _, status, err := dialThroughProxy(t, addr, roots, scheme+"://"+host+"/v1/responses"); err == nil || status != http.StatusUnprocessableEntity {
				t.Fatalf("registered upgrade: status %d, err %v", status, err)
			}
			if n := provider.upgrades.Load(); n != 0 {
				t.Fatalf("provider upgraded %d connections", n)
			}
			// Another operation of the provider host is not in the registry:
			// refused like a request with a body (S17).
			if _, status, err := dialThroughProxy(t, addr, roots, scheme+"://"+host+"/socket"); err == nil || status != http.StatusUnprocessableEntity {
				t.Fatalf("unregistered operation of the provider host: status %d, err %v", status, err)
			}
			if n := provider.upgrades.Load(); n != 0 {
				t.Fatalf("provider upgraded %d connections", n)
			}
			// A host outside the registry is not a provider: its sessions are relayed.
			other := newEchoProvider(t, secure)
			otherHost := strings.TrimPrefix(strings.TrimPrefix(other.URL, "http://"), "https://")
			c, status, err := dialThroughProxy(t, addr, roots, scheme+"://"+otherHost+"/socket")
			if err != nil || status != http.StatusSwitchingProtocols {
				t.Fatalf("upgrade to another host: status %d, err %v", status, err)
			}
			echoOnce(t, c)
			passAddr, passRoots := websocketGuard(t, "on_unsupported: pass", provider)
			c, status, err = dialThroughProxy(t, passAddr, passRoots, scheme+"://"+host+"/v1/responses")
			if err != nil || status != http.StatusSwitchingProtocols {
				t.Fatalf("pass upgrade: status %d, err %v", status, err)
			}
			echoOnce(t, c)
		})
	}
}

// Connection and Upgrade are token lists; every spelling the HTTP parser
// accepts selects the WebSocket decision.
func TestWebSocketHeaderVariants(t *testing.T) {
	provider := newEchoProvider(t, false)
	addr, _ := websocketGuard(t, "{}", provider)
	for _, headers := range []string{
		"Connection: Upgrade\r\nUpgrade: websocket\r\n",
		"Connection: keep-alive, Upgrade\r\nUpgrade: WebSocket\r\n",
		"connection: keep-alive\r\nconnection: upgrade\r\nupgrade: websocket\r\n",
		"Connection: Upgrade , keep-alive\r\nUpgrade: h2c, websocket\r\n",
	} {
		status, body := rawUpgrade(t, addr, provider.URL+"/v1/responses", headers)
		if status != http.StatusUnprocessableEntity || !strings.Contains(body, "websocket_unsupported") {
			t.Errorf("%q: %d %s", headers, status, body)
		}
	}
	if n := provider.upgrades.Load(); n != 0 {
		t.Fatalf("provider upgraded %d connections", n)
	}
}
