package guard

import (
	"bytes"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/andreeyka/llm-guard/console/rulesmgr"
	"llm-guard/internal/config"
)

// The probes of the final security review (B1, ops.log) through a real
// proxy. The provider host registers /v1/messages, /v1/responses and the
// Codex path; every other operation with a body on it is either a registered
// or compatible operation, masked, or refused with nothing sent upstream.
func TestProviderOperationsMaskedOrRefused(t *testing.T) {
	provider := newRecordingProvider(t)
	a := guardWithEndpoint(t, "{}", provider)
	addr := startGuardProxy(t, a, a.cfg.MaxBodyBytes)
	c := canaryEmail
	claude := `{"model":"m","max_tokens":10,"messages":[{"role":"user","content":"mail ` + c + `"}]}`
	resp := `{"model":"m","input":"mail ` + c + `"}`
	for _, tc := range []struct{ name, path, body, refused string }{
		{"control /v1/messages", "/v1/messages", claude, ""},
		{"/v1/messages?beta=true", "/v1/messages?beta=true", claude, ""},
		{"/v1/messages/count_tokens", "/v1/messages/count_tokens", `{"model":"m","system":"` + c + `","messages":[{"role":"user","content":"mail ` + c + `"}]}`, ""},
		{"/v1/messages/batches", "/v1/messages/batches", `{"requests":[{"custom_id":"a","params":` + claude + `}]}`, "unregistered_operation"},
		{"/v1/responses/compact", "/v1/responses/compact", resp, ""},
		{"/v1/responses/input_tokens", "/v1/responses/input_tokens", resp, ""},
		{"codex /responses/compact", "/backend-api/codex/responses/compact", resp, "unregistered_operation"},
		{"/v1/completions", "/v1/completions", `{"model":"m","prompt":"mail ` + c + `","suffix":"` + c + `"}`, ""},
		{"/v1/completions tokens", "/v1/completions", `{"model":"m","prompt":[[1,2,3]]}`, "unsupported_input"},
		{"/v1/embeddings", "/v1/embeddings", `{"model":"m","input":"mail ` + c + `"}`, ""},
		{"/v1/embeddings list", "/v1/embeddings", `{"model":"m","input":["mail ` + c + `","x"]}`, ""},
		{"gemini :countTokens", "/v1beta/models/m:countTokens", `{"contents":[{"parts":[{"text":"mail ` + c + `"}]}]}`, ""},
		{"gemini :countTokens wrapped", "/v1beta/models/m:countTokens", `{"generateContentRequest":{"contents":[{"parts":[{"text":"mail ` + c + `"}]}]}}`, ""},
		{"gemini :embedContent", "/v1beta/models/m:embedContent", `{"content":{"parts":[{"text":"mail ` + c + `"}]}}`, "unregistered_operation"},
		{"/v1/conversations", "/v1/conversations", `{"items":[{"type":"message","role":"user","content":"mail ` + c + `"}]}`, "unregistered_operation"},
		{"/v1/realtime/sessions", "/v1/realtime/sessions", `{"instructions":"` + c + `"}`, "unregistered_operation"},
		{"responses metadata", "/v1/responses", `{"model":"m","input":"hi","metadata":{"note":"` + c + `"}}`, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			before, _ := provider.received()
			status, reply := postThroughProxy(t, addr, provider.URL+tc.path, []byte(tc.body))
			n, bodies := provider.received()
			if tc.refused != "" {
				if status != http.StatusUnprocessableEntity || !strings.Contains(string(reply), `"reason":"`+tc.refused+`"`) || n != before {
					t.Fatalf("status %d %s, provider read %d requests", status, reply, n-before)
				}
				return
			}
			if n != before+1 || bytes.Contains(bodies[n-1], []byte(c)) {
				t.Fatalf("status %d, provider read %d requests: %s", status, n-before, bodies[before:])
			}
		})
	}
}

// A WebSocket upgrade to an operation of a provider host that the registry
// does not list (/v1/realtime) is refused before the provider sees it.
func TestRealtimeUpgradeRefused(t *testing.T) {
	provider := newRecordingProvider(t)
	a := guardWithEndpoint(t, "{}", provider)
	addr := startGuardProxy(t, a, a.cfg.MaxBodyBytes)
	status, body := rawUpgrade(t, addr, provider.URL+"/v1/realtime?model=gpt-realtime", "Connection: Upgrade\r\nUpgrade: websocket\r\n")
	if status != http.StatusUnprocessableEntity || !strings.Contains(body, "unregistered_operation") {
		t.Fatalf("realtime upgrade: %d %s", status, body)
	}
	if n, _ := provider.received(); n != 0 {
		t.Fatalf("provider received %d requests", n)
	}
}

// Only the hosts of registered endpoints are provider hosts. Elsewhere a
// request passes as before; on a provider host a request without a body
// (GET models) passes, and uninspected_operations lets a data-free operation
// with a body through. Under on_unsupported: pass an unregistered operation
// is forwarded and journaled as passed, like any refusal.
func TestUnregisteredOperationScope(t *testing.T) {
	provider := newRecordingProvider(t)
	other := newRecordingProvider(t)
	dir := t.TempDir()
	extra := "endpoints:\n  - {id: local-messages, url: '" + provider.URL + "/v1/messages', format: claude}\n" +
		"uninspected_operations:\n  - {id: local-health, url: '" + provider.URL + "/v1/health', methods: [POST]}\n"
	if err := os.WriteFile(filepath.Join(dir, "local.yaml"), []byte(extra), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, policy := range []string{config.UnsupportedBlock, config.UnsupportedPass} {
		t.Run(policy, func(t *testing.T) {
			cfg, err := config.Read(strings.NewReader("on_unsupported: " + policy))
			if err != nil {
				t.Fatal(err)
			}
			m, err := rulesmgr.NewWithEndpoints(t.TempDir(), false, dir, false)
			if err != nil {
				t.Fatal(err)
			}
			a := newAddon(t, cfg, m, Services{State: memoryStore(t, nil)})
			addr := startGuardProxy(t, a, a.cfg.MaxBodyBytes)
			before, _ := other.received()
			if status, _ := postThroughProxy(t, addr, other.URL+"/v1/tasks", []byte(`{"note":"`+canaryEmail+`"}`)); status != 200 {
				t.Fatalf("other host: %d", status)
			}
			if n, _ := other.received(); n != before+1 {
				t.Fatal("a host outside the registry did not receive its request")
			}
			p0, _ := provider.received()
			if status, _ := postThroughProxy(t, addr, provider.URL+"/v1/health", []byte(`{"ping":1}`)); status != 200 {
				t.Fatalf("uninspected operation: %d", status)
			}
			res, err := testClient(t, &http.Transport{Proxy: http.ProxyURL(mustURL(t, "http://"+addr))}).Get(provider.URL + "/v1/models")
			if err != nil || res.StatusCode != 200 {
				t.Fatalf("GET models: %v %v", res, err)
			}
			res.Body.Close()
			status, reply := postThroughProxy(t, addr, provider.URL+"/v1/tasks", []byte(`{"note":"`+canaryEmail+`"}`))
			n, _ := provider.received()
			switch policy {
			case config.UnsupportedBlock:
				if status != http.StatusUnprocessableEntity || !strings.Contains(string(reply), "unregistered_operation") || n != p0+2 {
					t.Fatalf("block: %d %s, provider read %d", status, reply, n-p0)
				}
			default:
				if status != 200 || n != p0+3 {
					t.Fatalf("pass: %d, provider read %d", status, n-p0)
				}
			}
		})
	}
}

func mustURL(t *testing.T, raw string) *url.URL {
	t.Helper()
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	return u
}
