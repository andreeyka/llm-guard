package guard

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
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
	"syscall"
	"testing"
	"time"

	"github.com/lqqyt2423/go-mitmproxy/proxy"
	"llm-guard/internal/domain"
)

// Each case traverses the real proxy listener and an independent HTTP server.
// An EPERM from socket creation identifies a restricted runner, not a passing E2E.
func TestProxyEndToEnd(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if errors.Is(err, syscall.EPERM) || errors.Is(err, syscall.EACCES) {
		t.Skipf("loopback unavailable: %v", err)
	}
	if err != nil {
		t.Fatal(err)
	}
	addr := listener.Addr().String()
	listener.Close()
	a, _ := fixtureAddon(t)
	var key [32]byte
	for i := range key {
		key[i] = byte(i)
	}
	a.key = domain.NewSessionKey(key)
	const emailMarker = "~gL7P-l_po_~@~gDO88xZYid~"
	p, e := proxy.NewProxy(&proxy.Options{Addr: addr, CaRootPath: t.TempDir(), StreamLargeBodies: a.cfg.MaxBodyBytes + 1})
	if e != nil {
		t.Fatal(e)
	}
	p.AddAddon(a)
	var bypass atomic.Bool
	p.SetShouldInterceptRule(func(*http.Request) bool { return !bypass.Load() })
	type incoming struct{ body, host, path, auth, beta string }
	received := make(chan incoming, 1)
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, e := io.ReadAll(r.Body)
		if e != nil {
			t.Error(e)
			return
		}
		received <- incoming{string(b), r.Host, r.URL.Path, r.Header.Get("Authorization"), r.Header.Get("Anthropic-Beta")}
		var meta map[string]any
		json.Unmarshal(b, &meta)
		i := bytes.Index(b, []byte("~gL"))
		text := "unchanged"
		if i >= 0 && i+25 <= len(b) {
			text = string(b[i : i+25])
		}
		if meta["stream"] == true || strings.Contains(r.URL.Path, ":streamGenerateContent") {
			w.Header().Set("Content-Type", "text/event-stream")
			wf := domain.WireFormatOpenAIChat
			switch r.URL.Path {
			case "/v1/messages":
				wf = domain.WireFormatClaude
			case "/v1/responses":
				wf = domain.WireFormatOpenAIResponses
			case "/v1/models/demo:streamGenerateContent":
				wf = domain.WireFormatGemini
			}
			io.WriteString(w, wireDelta(wf, 0, text[:1]))
			w.(http.Flusher).Flush()
			io.WriteString(w, wireDelta(wf, 0, text[1:]))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/v1/responses":
			io.WriteString(w, `{"id":"r","status":"completed","output":[{"type":"message","content":[{"type":"output_text","text":"`+text+`"}]}]}`)
		case "/v1/messages":
			io.WriteString(w, `{"content":[{"type":"text","text":"`+text+`"}]}`)
		case "/v1/models/demo:generateContent":
			io.WriteString(w, `{"candidates":[{"content":{"parts":[{"text":"`+text+`"}]}}]}`)
		default:
			io.WriteString(w, `{"choices":[{"message":{"content":"`+text+`"}}]}`)
		}
	})
	plain := httptest.NewServer(handler)
	defer plain.Close()
	secure := httptest.NewTLSServer(handler)
	defer secure.Close()
	roots := x509.NewCertPool()
	roots.AddCert(secure.Certificate())
	ca := p.GetCertificate()
	roots.AddCert(&ca)
	// Isolated test process trusts exactly the two fixture CAs on both TLS legs.
	t.Setenv("GODEBUG", "x509usefallbackroots=1")
	setTestRoots(roots)
	done := make(chan error, 1)
	go func() { done <- p.Start() }()
	defer func() {
		p.Close()
		select {
		case <-done:
		case <-time.After(time.Second):
			t.Error("proxy did not stop")
		}
	}()
	deadline := time.Now().Add(10 * time.Second)
	for {
		c, e := net.DialTimeout("tcp", addr, 100*time.Millisecond)
		if e == nil {
			c.Close()
			break
		}
		if time.Now().After(deadline) {
			t.Fatal(e)
		}
		time.Sleep(time.Millisecond * 10)
	}
	u, _ := url.Parse("http://" + addr)
	dialer := &net.Dialer{}
	tr := &http.Transport{Proxy: http.ProxyURL(u), DialContext: dialer.DialContext, TLSClientConfig: &tls.Config{RootCAs: roots, ServerName: "example.com"}, DisableKeepAlives: true}
	t.Cleanup(tr.CloseIdleConnections)
	client := &http.Client{Transport: tr, Timeout: 10 * time.Second}
	post := func(server, path, body string) (*http.Response, error) {
		req, err := http.NewRequest("POST", server+path, strings.NewReader(body))
		if err != nil {
			return nil, err
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer synthetic-credential")
		if path == "/v1/messages" {
			req.Header.Set("Anthropic-Beta", "message-threads-2026-08-12")
		}
		return client.Do(req)
	}
	checkUpstream := func(server, path, body string) {
		t.Helper()
		sent := <-received
		u, _ := url.Parse(server)
		if sent.body != strings.ReplaceAll(body, "ada@lab.test", emailMarker) || sent.host != u.Host || sent.path != path || sent.auth != "Bearer synthetic-credential" {
			t.Fatalf("unexpected %s upstream request: %+v", path, sent)
		}
		if path == "/v1/messages" && sent.beta != "message-threads-2026-08-12" {
			t.Fatal("beta header missing")
		}
	}
	for _, server := range []string{plain.URL, secure.URL} {
		for path, body := range map[string]string{"/v1/responses": `{"input":"ada@lab.test"}`, "/v1/messages": `{"messages":[{"content":"ada@lab.test"}]}`, "/v1/chat/completions": `{"messages":[{"content":"ada@lab.test"}]}`, "/v1/models/demo:generateContent": `{"contents":[{"parts":[{"text":"ada@lab.test"}]}]}`} {
			res, e := post(server, path, body)
			if e != nil {
				t.Fatal(e)
			}
			out, e := io.ReadAll(res.Body)
			res.Body.Close()
			if e != nil {
				t.Fatal(e)
			}
			checkUpstream(server, path, body)
			if !bytes.Contains(out, []byte("ada@lab.test")) {
				t.Fatal(path, string(out))
			}
			if res.TLS != nil && res.TLS.PeerCertificates[0].Equal(secure.Certificate()) {
				t.Fatal("expected intercepted TLS")
			}
		}
	}
	for _, server := range []string{plain.URL, secure.URL} {
		for path, body := range map[string]string{"/v1/responses": `{"stream":true,"model":"demo","input":[{"role":"user","content":"ada@lab.test"}]}`, "/v1/messages": `{"stream":true,"messages":[{"role":"user","content":"ada@lab.test"}]}`, "/v1/chat/completions": `{"stream":true,"messages":[{"role":"user","content":"ada@lab.test"}]}`, "/v1/models/demo:streamGenerateContent": `{"contents":[{"parts":[{"text":"ada@lab.test"}]}]}`} {
			res, e := post(server, path, body)
			if e != nil {
				t.Fatal(e)
			}
			b, e := io.ReadAll(res.Body)
			res.Body.Close()
			if e != nil {
				t.Fatal(e)
			}
			checkUpstream(server, path, body)
			if bytes.Contains(b, []byte("~g")) || !bytes.Contains(b, []byte("lab.test")) || !bytes.Contains(b, []byte("ada")) {
				t.Fatal(fmt.Sprintf("SSE %s: %s", path, b))
			}
		}
	}
	bypass.Store(true)
	res, e := client.Post(secure.URL+"/v1/responses", "application/json", strings.NewReader(`{"input":"ada@lab.test"}`))
	if e != nil {
		t.Fatal(e)
	}
	io.Copy(io.Discard, res.Body)
	res.Body.Close()
	if !res.TLS.PeerCertificates[0].Equal(secure.Certificate()) || !strings.Contains((<-received).body, "ada@lab.test") {
		t.Fatal("TLS bypass")
	}
}

var fixtureRootsOnce sync.Once

func setTestRoots(roots *x509.CertPool) { fixtureRootsOnce.Do(func() { x509.SetFallbackRoots(roots) }) }
