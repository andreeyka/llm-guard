//go:build acceptance

package acceptance

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/andreeyka/llm-guard/console/endpoints"
	"github.com/andreeyka/llm-guard/console/journal"
	"github.com/andreeyka/llm-guard/console/policyctl"
	"github.com/andreeyka/llm-guard/console/policyctl/policyctltest"
	"github.com/andreeyka/llm-guard/engine"
	"github.com/lqqyt2423/go-mitmproxy/proxy"
	"llm-guard/internal/config"
	"llm-guard/internal/guard"
)

const acceptanceWorkProfile = `
work:
  max_scan_bytes: {base: 1073741824, per_kib: 0, hard_cap: 1073741824}
  max_input_tokens: 4096
  max_candidates: {base: 262144, per_kib: 0, hard_cap: 262144}
  max_item_hash_bytes: 33554432
  max_field_hash_bytes: 2097152
  max_new_text_bytes: 2097152
  max_occurrences: 65536
  max_output_bytes: 35651584
cache: {max_bytes: 67108864, max_entries: 16384, ttl: 1h}
`

type limitsTLS struct {
	client *http.Client
	base   string
	store  *journal.Store
}

// Both TLS legs stay on loopback. Registration uses custom paths as well as a
// normal Responses path, as it would for a privately hosted AI endpoint.
func newLimitsTLS(t *testing.T, yaml string, originals bool, handler http.Handler) *limitsTLS {
	t.Helper()
	cfg, err := config.Read(strings.NewReader(yaml))
	must(t, err)
	addr := port(t)
	up := httptest.NewTLSServer(handler)
	t.Cleanup(up.Close)
	dir := t.TempDir()
	paths := "endpoints:\n"
	for _, op := range [][3]string{{"responses", "/v1/responses", "openai-responses"}, {"claude", "/team/claude", "claude"}, {"chat", "/team/chat", "openai-chat"}, {"gemini", "/v1/models/study:generateContent", "gemini"}} {
		paths += fmt.Sprintf("  - {id: %s, url: '%s%s', format: %s}\n", op[0], up.URL, op[1], op[2])
	}
	must(t, os.WriteFile(filepath.Join(dir, "local.yaml"), []byte(paths), 0600))
	catalog, err := endpoints.Load(endpoints.Builtin, os.DirFS(dir))
	must(t, err)
	dataDir := filepath.Join(t.TempDir(), "data")
	must(t, os.Mkdir(dataDir, 0o700))
	sec := cfg.Bootstrap.Security()
	ctl, err := policyctl.Open(context.Background(), policyctl.Config{DataDir: dataDir, Host: policyctl.HostCapabilities{HostKind: policyctl.HostMITMProxy, SupportsOnUnsupported: true, SupportsFileOperations: true, SupportsTelemetryPolicy: true, SupportsHostRoutes: true},
		Bootstrap: policyctl.Bootstrap{RuleSets: policyctltest.Builtin(t), Profile: cfg.Bootstrap.Profile, GroupMasks: cfg.Bootstrap.GroupMasks, Security: &sec},
		Budget:    cfg.Budget(), Capture: guard.JournalCapture(originals, true)})
	must(t, err)
	t.Cleanup(func() { ctl.Close() })
	s, err := journal.Open(filepath.Join(t.TempDir(), "db"), time.Hour, time.Now)
	must(t, err)
	t.Cleanup(func() {
		if err := s.Close(); err != nil {
			t.Error(err)
		}
	})
	w := journal.NewWriter(s, originals, true)
	t.Cleanup(func() {
		if err := w.Close(); err != nil {
			t.Error(err)
		}
	})
	history, err := engine.NewMemoryStore(engine.MemoryStoreOptions{MaxBytes: engine.DefaultMemoryStoreMaxBytes, TTL: time.Hour})
	must(t, err)
	a, err := guard.New(cfg, ctl, catalog, make([]byte, 32), guard.Services{State: history, Journal: journal.NewSink(w), Fingerprinter: w.Fingerprinter(),
		Capture: guard.JournalCapture(originals, true)})
	must(t, err)
	t.Cleanup(a.Close)
	p, err := proxy.NewProxy(&proxy.Options{Addr: addr, CaRootPath: t.TempDir(), SslInsecure: true, StreamLargeBodies: cfg.MaxBodyBytes + 1})
	must(t, err)
	p.SetShouldInterceptRule(func(*http.Request) bool { return true })
	p.SetUpstreamProxy(func(*http.Request) (*url.URL, error) { return nil, nil })
	p.AddAddon(a)
	done := make(chan error, 1)
	go func() { done <- p.Start() }()
	t.Cleanup(func() {
		p.Close()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Error("proxy shutdown timeout")
		}
	})
	until := time.Now().Add(5 * time.Second)
	for {
		c, err := net.DialTimeout("tcp", addr, 100*time.Millisecond)
		if err == nil {
			c.Close()
			break
		}
		if time.Now().After(until) {
			t.Fatal(err)
		}
		time.Sleep(10 * time.Millisecond)
	}
	roots := x509.NewCertPool()
	cert := p.GetCertificate()
	roots.AddCert(&cert)
	u, err := url.Parse("http://" + addr)
	must(t, err)
	tr := &http.Transport{Proxy: http.ProxyURL(u), TLSClientConfig: &tls.Config{RootCAs: roots}}
	t.Cleanup(tr.CloseIdleConnections)
	return &limitsTLS{&http.Client{Transport: tr, Timeout: 2 * time.Minute}, up.URL, s}
}

func (s *limitsTLS) post(path string, b []byte, headers http.Header) (int, []byte, error) {
	req, err := http.NewRequest("POST", s.base+path, bytes.NewReader(b))
	if err != nil {
		return 0, nil, err
	}
	req.Header = headers.Clone()
	if req.Header == nil {
		req.Header = make(http.Header)
	}
	req.Header.Set("Content-Type", "application/json")
	if req.Header.Get("Authorization") == "" {
		// Continuations are bound to the provider credential.
		req.Header.Set("Authorization", "Bearer acceptance")
	}
	res, err := s.client.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer res.Body.Close()
	body, err := io.ReadAll(res.Body)
	return res.StatusCode, body, err
}

func (s *limitsTLS) flows(t *testing.T, n int) []journal.Record {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		page, err := s.store.Flows(context.Background(), journal.FlowQuery{Limit: n + 1})
		must(t, err)
		list := page.Items
		if len(list) == n {
			for i := range list {
				list[i], err = s.store.Flow(context.Background(), list[i].ID)
				must(t, err)
			}
			return list
		}
		if time.Now().After(deadline) {
			t.Fatalf("journal recorded %d/%d exchanges", len(list), n)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestMaskingLimitsTLS(t *testing.T) {
	const body = `{"input":[{"role":"user","content":"ada@lab.test"}]}`
	for _, policy := range []string{"pass", "block"} {
		for _, originals := range []bool{true, false} {
			t.Run(fmt.Sprintf("%s/originals=%t", policy, originals), func(t *testing.T) {
				var calls atomic.Int32
				s := newLimitsTLS(t, "bootstrap: {on_unsupported: "+policy+"}\n"+strings.Replace(acceptanceWorkProfile, "max_occurrences: 65536", "max_occurrences: 2", 1), originals, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					calls.Add(1)
					in, err := io.ReadAll(r.Body)
					if err != nil {
						t.Error(err)
						return
					}
					if r.TLS == nil {
						t.Error("fixture received a non-TLS request")
					}
					if r.URL.Query().Has("pass") {
						if !bytes.Equal(in, []byte(strings.Replace(body, userAddress, userAddress+" "+reviewer, 1))) {
							t.Error("partial substitution on pass")
						}
						w.WriteHeader(204)
						return
					}
					if r.Header.Get("Content-Encoding") == "gzip" {
						z, err := gzip.NewReader(bytes.NewReader(in))
						if err != nil {
							t.Error(err)
							return
						}
						in, err = io.ReadAll(z)
						z.Close()
						if err != nil {
							t.Error(err)
							return
						}
					}
					token := mailToken.Find(in)
					if token == nil || bytes.Contains(in, []byte(userAddress)) {
						t.Error("provider received missing or incorrect substitutions")
					}
					w.Header().Set("Content-Type", "application/json")
					fmt.Fprintf(w, `{"output":[{"type":"message","content":[{"type":"output_text","text":%q}]}]}`, token)
				}))
				var z bytes.Buffer
				zipper := gzip.NewWriter(&z)
				_, err := zipper.Write([]byte(body))
				must(t, err)
				must(t, zipper.Close())
				for _, blob := range [][]byte{[]byte(body), z.Bytes()} {
					h := make(http.Header)
					if !bytes.Equal(blob, []byte(body)) {
						h.Set("Content-Encoding", "gzip")
					}
					status, out, err := s.post("/v1/responses", blob, h)
					must(t, err)
					if status != 200 || !bytes.Contains(out, []byte(userAddress)) {
						t.Fatalf("restored reply: %d %s", status, out)
					}
				}
				big := []byte(strings.Replace(body, userAddress, userAddress+" "+reviewer, 1))
				status, out, err := s.post("/v1/responses?pass", big, nil)
				must(t, err)
				wantStatus, wantCalls := 204, int32(3)
				wantRecord := "passed"
				if policy == "block" {
					wantStatus, wantCalls, wantRecord = 422, 2, "blocked"
					if !bytes.Contains(out, []byte("work_budget_exceeded")) {
						t.Fatal(string(out))
					}
				}
				if status != wantStatus || calls.Load() != wantCalls {
					t.Fatalf("status=%d upstream=%d", status, calls.Load())
				}
				var checked bool
				for _, flow := range s.flows(t, 3) {
					if flow.Reason == "work_budget_exceeded" {
						checked = flow.Status == wantRecord
					}
					if !originals {
						serialized, err := json.Marshal(flow)
						must(t, err)
						if bytes.Contains(serialized, []byte(userAddress)) || bytes.Contains(serialized, []byte(reviewer)) {
							t.Error("original retained in private journal")
						}
					}
				}
				if !checked {
					t.Fatal("missing work-budget decision in SQLite")
				}
			})
		}
	}
}

func TestMaskingLimitsTLSProviderPaths(t *testing.T) {
	const responses = `{"input":[{"role":"user","content":"ada@lab.test"}]}`
	for _, originals := range []bool{true, false} {
		t.Run(fmt.Sprintf("originals=%t", originals), func(t *testing.T) {
			var calls atomic.Int32
			var remembered atomic.Value
			s := newLimitsTLS(t, "trusted_client: synthetic\nbootstrap: {on_unsupported: block}\n"+acceptanceWorkProfile, originals, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				body, err := io.ReadAll(r.Body)
				if err != nil {
					t.Error(err)
					return
				}
				if bytes.Contains(body, []byte(userAddress)) {
					t.Error("plaintext on upstream")
					return
				}
				token := mailToken.FindString(string(body))
				w.Header().Set("Content-Type", "application/json")
				switch r.URL.Path {
				case "/team/claude":
					fmt.Fprintf(w, `{"content":[{"type":"text","text":%q}]}`, token)
				case "/team/chat":
					fmt.Fprintf(w, `{"choices":[{"message":{"role":"assistant","content":%q}}]}`, token)
				case "/v1/models/study:generateContent":
					fmt.Fprintf(w, `{"candidates":[{"content":{"parts":[{"text":%q}]}}]}`, token)
				default:
					if r.URL.Query().Has("stream") {
						emit := streamWriter(w)
						args := `{"address":"` + token + `"}`
						for _, d := range []string{args[:14], args[14:]} {
							emit("response.function_call_arguments.delta", obj{"item_id": "fc_demo", "output_index": 0, "delta": d})
						}
						emit("response.function_call_arguments.done", obj{"item_id": "fc_demo", "output_index": 0, "name": "document", "arguments": args})
						emit("response.completed", obj{"response": responseObject("fixture_sse", "completed", []obj{})})
						return
					}
					if r.URL.Query().Has("remember") {
						remembered.Store(token)
					}
					if r.URL.Query().Has("continue") {
						token, _ = remembered.Load().(string)
					}
					fmt.Fprintf(w, `{"id":"saved_fixture","status":"completed","output":[{"type":"message","content":[{"type":"output_text","text":%q}]}]}`, token)
				}
			}))
			type check struct{ path, body string }
			cases := []check{
				{"/team/claude", `{"messages":[{"role":"user","content":"ada@lab.test"}]}`},
				{"/team/chat", `{"messages":[{"role":"user","content":"ada@lab.test"}]}`},
				{"/v1/models/study:generateContent", `{"contents":[{"parts":[{"text":"ada@lab.test"}]}]}`},
				{"/v1/responses?remember", responses},
				{"/v1/responses?continue", `{"previous_response_id":"saved_fixture","input":"Again"}`},
				{"/v1/responses?stream", `{"stream":true,"input":[{"role":"user","content":"ada@lab.test"}],"tools":[{"type":"function","name":"document","parameters":{"type":"object"}}]}`},
				{"/v1/responses", `{"input":[{"role":"user","content":"` + strings.Repeat(userAddress+" ", journal.HitLimit/2+1) + `"}]}`},
			}
			for _, test := range cases {
				status, body, err := s.post(test.path, []byte(test.body), nil)
				must(t, err)
				if status != 200 || !bytes.Contains(body, []byte(userAddress)) {
					t.Fatalf("%s expected restored reply, got %d: %.180s", test.path, status, body)
				}
				if strings.HasSuffix(test.path, "?stream") {
					var joined strings.Builder
					for line := range strings.SplitSeq(string(body), "\n") {
						payload, ok := strings.CutPrefix(line, "data: ")
						if !ok {
							continue
						}
						var event struct{ Type, Delta string }
						must(t, json.Unmarshal([]byte(payload), &event))
						if event.Type == "response.function_call_arguments.delta" {
							joined.WriteString(event.Delta)
						}
					}
					if got := joined.String(); got != `{"address":"ada@lab.test"}` {
						t.Fatalf("tool received %q", got)
					}
				}
			}
			status, _, err := s.post("/v1/responses", []byte(responses), http.Header{"Digest": {"sha-256=fixture"}})
			must(t, err)
			if status != 422 || calls.Load() != int32(len(cases)) {
				t.Fatalf("signed body: status=%d calls=%d", status, calls.Load())
			}
			var hitsTruncated, signed bool
			for _, rec := range s.flows(t, len(cases)+1) {
				if rec.HitsTruncated && !rec.Partial && len(rec.Hits) == journal.HitLimit {
					hitsTruncated = true
				}
				if rec.Status == "blocked" && rec.Reason == "signed_body" {
					signed = true
				}
			}
			if !hitsTruncated || !signed {
				t.Fatalf("missing hits_truncated (%t) or signed-body (%t) journal record", hitsTruncated, signed)
			}
		})
	}
}
