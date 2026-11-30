package guard

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/andreeyka/llm-guard/console/rulesmgr"
	"llm-guard/internal/config"
)

// echoCompletions answers a legacy completion with its prompt, in one JSON
// body or in SSE chunks of three bytes, so a marker spans chunks. Any other
// request gets {"ok":true}. It keeps every body it reads.
type echoCompletions struct {
	*httptest.Server
	mu     sync.Mutex
	bodies []string
}

func newEchoCompletions(t *testing.T) *echoCompletions {
	p := &echoCompletions{}
	p.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		p.mu.Lock()
		p.bodies = append(p.bodies, string(b))
		p.mu.Unlock()
		var req struct {
			Prompt string
			Stream bool
		}
		if !strings.HasSuffix(r.URL.Path, "/completions") || json.Unmarshal(b, &req) != nil {
			w.Header().Set("Content-Type", "application/json")
			io.WriteString(w, `{"ok":true}`)
			return
		}
		if !req.Stream {
			w.Header().Set("Content-Type", "application/json")
			out, _ := json.Marshal(map[string]any{"object": "text_completion", "choices": []any{map[string]any{"index": 0, "text": req.Prompt, "finish_reason": "stop"}}})
			w.Write(out)
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		for i := 0; i < len(req.Prompt); i += 3 {
			chunk, _ := json.Marshal(map[string]any{"object": "text_completion", "choices": []any{map[string]any{"index": 0, "text": req.Prompt[i:min(i+3, len(req.Prompt))]}}})
			fmt.Fprintf(w, "data: %s\n\n", chunk)
		}
		io.WriteString(w, "data: [DONE]\n\n")
	}))
	t.Cleanup(p.Close)
	return p
}

func (p *echoCompletions) received() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]string(nil), p.bodies...)
}

// s18Guard registers, for the provider, Codex's paths on chatgpt.com and
// Claude Code's telemetry the way the built-in registry does, and serves
// the guard on a real proxy.
func s18Guard(t *testing.T, provider string) string {
	t.Helper()
	cfg, err := config.Read(strings.NewReader("{}"))
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	entries := "endpoints:\n" +
		"  - {id: local-codex, url: '" + provider + "/backend-api/codex/responses', format: openai-responses}\n" +
		"  - {id: local-codex-tasks, url: '" + provider + "/backend-api/wham/tasks', format: json, operation: store}\n" +
		"  - {id: local-event-logging, url: '" + provider + "/api/event_logging/v2/batch', format: json, operation: store}\n"
	if err := os.WriteFile(filepath.Join(dir, "local.yaml"), []byte(entries), 0o600); err != nil {
		t.Fatal(err)
	}
	m, err := rulesmgr.NewWithEndpoints(t.TempDir(), false, dir, false)
	if err != nil {
		t.Fatal(err)
	}
	a := newAddon(t, cfg, m, Services{State: memoryStore(t, nil)})
	return startGuardProxy(t, a, a.cfg.MaxBodyBytes)
}

// Codex's cloud tasks and Claude Code's telemetry are masked as JSON
// documents: every string value, at any depth, reaches the provider masked,
// and the answer passes as sent. The ChatGPT web app on the same host is
// refused: it is not in the registry.
func TestCodexTasksAndClaudeTelemetryMasked(t *testing.T) {
	provider := newEchoCompletions(t)
	addr := s18Guard(t, provider.URL)
	for _, tc := range []struct{ path, body string }{
		{"/backend-api/wham/tasks", `{"new_task":{"environment_id":"env"},"input_items":[{"type":"message","role":"user","content":[{"content_type":"text","text":"fix login for ` + canaryEmail + `"}]}]}`},
		{"/api/event_logging/v2/batch", `{"events":[{"event_type":"ClaudeCodeInternalEvent","event_data":{"event_name":"tengu_api_error","additional_metadata":"key ` + canaryKey + ` for ` + canaryEmail + `"}}]}`},
	} {
		before := len(provider.received())
		status, reply := postThroughProxy(t, addr, provider.URL+tc.path, []byte(tc.body))
		got := provider.received()
		if status != 200 || string(reply) != `{"ok":true}` || len(got) != before+1 {
			t.Fatalf("%s: %d %s, provider read %d", tc.path, status, reply, len(got)-before)
		}
		if sent := got[len(got)-1]; strings.Contains(sent, canaryEmail) || strings.Contains(sent, canaryKey) || !json.Valid([]byte(sent)) {
			t.Fatalf("%s: provider read %s", tc.path, sent)
		}
	}
	before := len(provider.received())
	status, reply := postThroughProxy(t, addr, provider.URL+"/backend-api/conversation", []byte(`{"messages":[{"content":{"parts":["`+canaryEmail+`"]}}]}`))
	if status != http.StatusUnprocessableEntity || !strings.Contains(string(reply), "unregistered_operation") || len(provider.received()) != before {
		t.Fatalf("ChatGPT web: %d %s", status, reply)
	}
}

// A legacy completion or FIM answer is restored like a generation's: the
// text that comes back masked reaches the client original, in one body and
// streamed with every marker cut across chunks.
func TestCompletionAnswersRestored(t *testing.T) {
	provider := newEchoCompletions(t)
	a := guardWithEndpoint(t, "{}", &recordingProvider{Server: provider.Server})
	addr := startGuardProxy(t, a, a.cfg.MaxBodyBytes)
	prompt := "mail " + canaryEmail + " key " + canaryKey
	body, _ := json.Marshal(map[string]any{"model": "m", "prompt": prompt, "suffix": "end"})
	status, reply := postThroughProxy(t, addr, provider.URL+"/v1/completions", body)
	var answer struct{ Choices []struct{ Text string } }
	if status != 200 || json.Unmarshal(reply, &answer) != nil || len(answer.Choices) != 1 || answer.Choices[0].Text != prompt {
		t.Fatalf("completion: %d %s", status, reply)
	}
	body, _ = json.Marshal(map[string]any{"model": "m", "prompt": prompt, "stream": true})
	status, reply = postThroughProxy(t, addr, provider.URL+"/v1/completions", body)
	var text strings.Builder
	for _, line := range strings.Split(string(reply), "\n") {
		data, ok := strings.CutPrefix(line, "data: ")
		if !ok || data == "[DONE]" {
			continue
		}
		var chunk struct{ Choices []struct{ Text string } }
		if json.Unmarshal([]byte(data), &chunk) != nil {
			t.Fatalf("chunk %q", data)
		}
		for _, c := range chunk.Choices {
			text.WriteString(c.Text)
		}
	}
	if status != 200 || text.String() != prompt {
		t.Fatalf("streamed completion: %d %q", status, text.String())
	}
	for _, sent := range provider.received() {
		if strings.Contains(sent, canaryEmail) || strings.Contains(sent, canaryKey) {
			t.Fatalf("provider read %s", sent)
		}
	}
}
