package guard

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"

	"github.com/andreeyka/llm-guard/console/rulesmgr"
	"llm-guard/internal/config"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/andreeyka/llm-guard/engine/domain"
	"github.com/lqqyt2423/go-mitmproxy/proxy"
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
		text := "unchanged"
		if bytes.Contains(b, []byte(syntheticEmailMarker)) {
			text = syntheticEmailMarker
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
	// Isolated test process trusts only fixture CAs on both TLS legs.
	t.Setenv("GODEBUG", "x509usefallbackroots=1")
	trustForTest(secure.Certificate(), &ca)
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
		if sent.body != strings.ReplaceAll(body, "ada@lab.test", syntheticEmailMarker) || sent.host != u.Host || sent.path != path || sent.auth != "Bearer synthetic-credential" {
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
			if bytes.Contains(b, []byte("[dlp:")) || !bytes.Contains(b, []byte("lab.test")) || !bytes.Contains(b, []byte("ada")) {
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

// fixtureRoots is the process fallback root pool; tests add their fixture
// certificates to it, since the fallback can be installed only once.
var fixtureRoots = x509.NewCertPool()

func trustForTest(certs ...*x509.Certificate) {
	for _, c := range certs {
		fixtureRoots.AddCert(c)
	}
	fixtureRootsOnce.Do(func() { x509.SetFallbackRoots(fixtureRoots) })
}

func TestUnsupportedNeverReachesUpstream(t *testing.T) {
	// Check configuration even on runners that cannot create a TCP listener.
	if _, err := config.Read(strings.NewReader("on_unsupported: block")); err != nil {
		t.Fatal(err)
	}
	probe, err := net.Listen("tcp", "127.0.0.1:0")
	if errors.Is(err, syscall.EPERM) || errors.Is(err, syscall.EACCES) {
		t.Skipf("loopback unavailable: %v", err)
	}
	if err != nil {
		t.Fatal(err)
	}
	probe.Close()

	for _, policy := range []string{"block", "pass"} {
		t.Run(policy, func(t *testing.T) {
			type delivery struct {
				body          []byte
				ct, enc, auth string
				length        int64
			}
			var mu sync.Mutex
			var deliveries []delivery
			backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				data, err := io.ReadAll(r.Body)
				if err != nil {
					return
				}
				mu.Lock()
				deliveries = append(deliveries, delivery{data, r.Header.Get("Content-Type"), r.Header.Get("Content-Encoding"), r.Header.Get("Authorization"), r.ContentLength})
				mu.Unlock()
				w.WriteHeader(http.StatusNoContent)
			}))
			defer backend.Close()
			a, _ := fixtureAddon(t)
			a.cfg.Unsupported = policy
			a.cfg.MaxBodyBytes = 256
			dir := t.TempDir()
			routes := fmt.Sprintf("endpoints:\n  - {id: team, url: '%s/team/ask', format: openai-responses}\n", backend.URL)
			if err := os.WriteFile(filepath.Join(dir, "team.yaml"), []byte(routes), 0600); err != nil {
				t.Fatal(err)
			}
			a.rules, err = rulesmgr.NewWithEndpoints(t.TempDir(), false, dir, false)
			if err != nil {
				t.Fatal(err)
			}
			l, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			addr := l.Addr().String()
			l.Close()
			p, err := proxy.NewProxy(&proxy.Options{Addr: addr, CaRootPath: t.TempDir(), StreamLargeBodies: a.cfg.MaxBodyBytes + 1})
			if err != nil {
				t.Fatal(err)
			}
			p.AddAddon(a)
			done := make(chan error, 1)
			go func() { done <- p.Start() }()
			defer func() {
				p.Close()
				select {
				case <-done:
				case <-time.After(2 * time.Second):
					t.Error("proxy did not stop")
				}
			}()
			deadline := time.Now().Add(5 * time.Second)
			for {
				c, err := net.DialTimeout("tcp", addr, 50*time.Millisecond)
				if err == nil {
					c.Close()
					break
				}
				if time.Now().After(deadline) {
					t.Fatal(err)
				}
				time.Sleep(5 * time.Millisecond)
			}
			pu, _ := url.Parse("http://" + addr)
			tr := &http.Transport{Proxy: http.ProxyURL(pu), DisableKeepAlives: true}
			defer tr.CloseIdleConnections()
			client := &http.Client{Transport: tr, Timeout: 5 * time.Second}
			large := []byte(`{"input":"` + strings.Repeat("a", 270) + `"}`)
			zipped, err := encode(large, "gzip")
			if err != nil {
				t.Fatal(err)
			}
			const sig = "AWS4-HMAC-SHA256 synthetic"
			for _, tc := range []struct {
				name, path, ct, enc, auth string
				data                      []byte
				chunk                     bool
				code                      int
				reason                    string
			}{
				{"bad_json", "/team/ask", "application/json", "", "", []byte("{"), false, 422, "invalid_json"},
				{"opaque", "/team/ask", "application/octet-stream", "", "", []byte{1, 2, 3}, false, 422, "unsupported_media_type"},
				{"encoding", "/team/ask", "application/json", "fixture", "", []byte("opaque data"), false, 422, "unsupported_encoding"},
				{"signed", "/team/ask", "application/json", "", sig, []byte(`{"input":"ada@lab.test"}`), false, 422, "signed_body"},
				{"format", "/team/ask", "application/json", "", "", []byte(`{"messages":[{"content":"ada@lab.test"}]}`), false, 422, "format_conflict"},
				{"decoded_size", "/team/ask", "application/json", "gzip", "", zipped, false, 413, "body_limit"},
				{"chunked_size", "/team/ask", "application/json", "", "", large, true, 413, "body_limit"},
				{"fixed_size", "/team/ask", "application/json", "", "", large, false, 413, "body_limit"},
				{"clean", "/team/ask", "application/json", "", sig, []byte(`{"input":"hello"}`), false, 204, ""},
				{"chunked_clean", "/team/ask", "application/json", "", "", []byte(`{"input":"hello"}`), true, 204, ""},
				{"tracker", "/tasks", "application/json", "", "", []byte(`{"model":"fixture","messages":[{"role":"user","content":"ada@lab.test"}]}`), false, 204, ""},
			} {
				t.Run(tc.name, func(t *testing.T) {
					mu.Lock()
					deliveries = nil
					mu.Unlock()
					req, err := http.NewRequest("POST", backend.URL+tc.path, bytes.NewReader(tc.data))
					if err != nil {
						t.Fatal(err)
					}
					req.Header.Set("Content-Type", tc.ct)
					if tc.enc != "" {
						req.Header.Set("Content-Encoding", tc.enc)
					}
					if tc.auth != "" {
						req.Header.Set("Authorization", tc.auth)
					}
					if tc.chunk {
						req.ContentLength = -1
					}
					resp, err := client.Do(req)
					if err != nil {
						t.Fatal(err)
					}
					out, err := io.ReadAll(resp.Body)
					resp.Body.Close()
					if err != nil {
						t.Fatal(err)
					}
					mu.Lock()
					defer mu.Unlock()
					if policy == "block" && tc.code != 204 {
						var rejection struct{ Reason string }
						if json.Unmarshal(out, &rejection) != nil || rejection.Reason != tc.reason || resp.StatusCode != tc.code || len(deliveries) != 0 {
							t.Fatalf("status %d, body %s, delivered %d", resp.StatusCode, out, len(deliveries))
						}
						return
					}
					if resp.StatusCode != 204 || len(deliveries) != 1 {
						t.Fatalf("status %d, expected one delivery, got %d", resp.StatusCode, len(deliveries))
					}
					d := deliveries[0]
					if !bytes.Equal(d.body, tc.data) || d.ct != tc.ct || d.enc != tc.enc || d.auth != tc.auth || d.length != req.ContentLength {
						t.Fatalf("received %+v, expected original bytes, headers and framing", d)
					}
				})
			}
		})
	}
}
