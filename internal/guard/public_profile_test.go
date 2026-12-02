package guard

import (
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/andreeyka/llm-guard/engine"
	"github.com/gorilla/websocket"
	"llm-guard/internal/config"
	"llm-guard/internal/config/configtest"
)

// publicProfiles are the configurations public mode runs with: the example
// and the config.yaml scripts/run-public.sh writes, with sample values for
// the script's variables.
func publicProfiles(t *testing.T) map[string]config.Config {
	t.Helper()
	read := func(name, source string) config.Config {
		cfg, err := config.Read(strings.NewReader(configtest.WithPublicIP(source)))
		if err != nil {
			t.Fatalf("%s: %v\n%s", name, err, source)
		}
		if !cfg.Public() {
			t.Fatalf("%s is not a public profile", name)
		}
		return cfg
	}
	root := filepath.Join("..", "..")
	example, err := os.ReadFile(filepath.Join(root, "config.public.example.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	script, err := os.ReadFile(filepath.Join(root, "scripts", "run-public.sh"))
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`(?s)cat >"\$run_dir/config\.yaml" <<EOF\n(.*?)\nEOF\n`).FindSubmatch(script)
	if m == nil {
		t.Fatal("run-public.sh writes no config.yaml here-document")
	}
	vars := map[string]string{
		"proxy_listen": "0.0.0.0:8080", "admin_listen": "0.0.0.0:443", "ip": "203.0.113.10",
		"directory": "https://acme-v02.api.letsencrypt.org/directory", "ACME_EMAIL:-": "",
		"bypass": "", "mask_style": "classic", "mask_domain": "example.invalid",
		"rules_console": "read", "trusted_client": "owner",
	}
	generated := os.Expand(string(m[1]), func(name string) string {
		v, ok := vars[name]
		if !ok {
			t.Fatalf("run-public.sh config uses $%s: give the test a sample value", name)
		}
		return v
	})
	return map[string]config.Config{
		"config.public.example.yaml": read("config.public.example.yaml", string(example)),
		"run-public.sh":              read("run-public.sh", generated),
	}
}

// Public mode names one owner per proxy (trusted_client), so continuations
// work as they do locally: over HTTP and over a Responses WebSocket session,
// where Codex continues with previous_response_id. Another provider
// credential still never continues the owner's history. Without the name
// every continuation would be refused with missing_parent.
func TestPublicProfileContinues(t *testing.T) {
	for name, cfg := range publicProfiles(t) {
		t.Run(name, func(t *testing.T) {
			if cfg.TrustedClient == "" {
				t.Fatal("public mode sets no trusted_client: continuations get missing_parent")
			}
			t.Run("http", func(t *testing.T) { publicHTTPContinuation(t, cfg) })
			t.Run("ws", func(t *testing.T) { publicSocketContinuation(t, cfg) })
		})
	}
}

func publicHTTPContinuation(t *testing.T, cfg config.Config) {
	a := newAddon(t, cfg, fixtureRules(t), Services{State: memoryStore(t, nil)})
	root := startTurn(a, "/v1/responses", `{"input":"ada@lab.test"}`)
	if root.Response != nil {
		t.Fatalf("first turn refused: %s", root.Response.Body)
	}
	finishJSON(t, a, root, `{"id":"A","status":"completed","output":[]}`)

	const again = `{"input":"bob@lab.test again","previous_response_id":"A"}`
	other := flowFor("/v1/responses", again)
	other.Request.Header.Set("Authorization", "Bearer other-key")
	a.Requestheaders(other)
	a.Request(other)
	if other.Response == nil || !strings.Contains(string(other.Response.Body), engine.CodeMissingParent) || string(other.Request.Body) != again {
		t.Fatalf("another credential continued the owner's response: %+v", other.Response)
	}
	a.FlowFinished(other, 0, true)

	next := startTurn(a, "/v1/responses", again)
	if next.Response != nil || strings.Contains(string(next.Request.Body), "bob@lab.test") {
		t.Fatalf("the owner's continuation: %+v %s", next.Response, next.Request.Body)
	}
	finishJSON(t, a, next, `{"id":"B","status":"completed","output":[]}`)

	// The same profile without the owner's name: what N1 of the final
	// release check found in public mode.
	cfg.TrustedClient = ""
	b := newAddon(t, cfg, fixtureRules(t), Services{State: memoryStore(t, nil)})
	finishJSON(t, b, startTurn(b, "/v1/responses", `{"input":"ada@lab.test"}`), `{"id":"A","status":"completed","output":[]}`)
	lost := startTurn(b, "/v1/responses", again)
	if lost.Response == nil || !strings.Contains(string(lost.Response.Body), engine.CodeMissingParent) {
		t.Fatalf("without trusted_client a continuation passed: %+v", lost.Response)
	}
	b.FlowFinished(lost, 0, true)
}

func publicSocketContinuation(t *testing.T, cfg config.Config) {
	provider := newResponsesSocket(t, true)
	addr, roots := socketGuardConfig(t, cfg, provider.Server, "", Services{Journal: &recorder{}})
	target := socketURL(provider.Server)
	write := func(c *websocket.Conn, msg []byte) {
		t.Helper()
		if err := c.WriteMessage(websocket.TextMessage, msg); err != nil {
			t.Fatal(err)
		}
	}
	text := "mail " + canaryEmail + " and key " + canaryKey
	owner, _ := dialSocketAs(t, addr, roots, target, http.Header{"Authorization": {"Bearer owner-key"}})
	write(owner, create(text))
	if deltas, _, _ := readAnswer(t, owner); deltas != text {
		t.Fatalf("first answer %q", deltas)
	}
	parent := "resp_1"
	if got := provider.messages(); len(got) != 1 || strings.Contains(got[0], canaryEmail) {
		t.Fatalf("provider read %q", got)
	}

	// Another credential, in a session of its own, is refused before the
	// provider reads its message.
	other, _ := dialSocketAs(t, addr, roots, target, http.Header{"Authorization": {"Bearer other-key"}})
	write(other, create("again", `,"previous_response_id":"`+parent+`"`))
	if code, reason := closeReason(t, other); code != websocket.ClosePolicyViolation || reason != engine.CodeMissingParent {
		t.Fatalf("another credential: closed %d %q", code, reason)
	}
	if got := provider.messages(); len(got) != 1 {
		t.Fatalf("provider read another credential's continuation: %q", got[1:])
	}

	// The owner continues within the session: the provider echoes the masked
	// text of the parent, the client reads it restored.
	write(owner, create("again", `,"previous_response_id":"`+parent+`"`))
	if deltas, completed, _ := readAnswer(t, owner); deltas != text || completed != text {
		t.Fatalf("continuation: deltas %q, completion %q", deltas, completed)
	}
	if got := provider.messages(); len(got) != 2 || strings.Contains(got[1], canaryEmail) {
		t.Fatalf("provider read %q", got)
	}
}
