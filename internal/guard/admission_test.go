package guard

import (
	"github.com/andreeyka/llm-guard/console/rulesmgr"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestEndpointAdmission(t *testing.T) {
	a, _ := fixtureAddon(t)
	d := t.TempDir()
	if err := os.WriteFile(filepath.Join(d, "team.yaml"), []byte(`endpoints:
  - {id: team, url: https://ai.test/team/ask}
  - {id: override, url: https://ai.test/v1/messages, format: openai-responses}
`), 0600); err != nil {
		t.Fatal(err)
	}
	var err error
	a.rules, err = rulesmgr.NewWithEndpoints(t.TempDir(), false, d, false)
	if err != nil {
		t.Fatal(err)
	}
	const messages = `{"model":"test","messages":[{"role":"user","content":"ada@lab.test"}]}`
	const responses = `{"input":"ada@lab.test"}`
	for _, tc := range []struct {
		name, address, body              string
		anthropic, sniff, bypass, masked bool
		// A protected operation, registered or on a compatible path, whose
		// format stays unknown or conflicts with the body is refused.
		blocked bool
	}{
		{"declared", "https://ai.test/v1/messages", responses, false, false, false, true, false},
		{"tracker", "https://tracker.test/items", messages, true, true, false, false, false},
		{"ambiguous", "https://ai.test/team/ask", messages, false, true, false, false, true},
		{"anthropic", "https://ai.test/team/ask", messages, true, true, false, true, false},
		{"sniff_disabled", "https://ai.test/team/ask", messages, true, false, false, false, true},
		{"compatible", "https://gateway.test/v1/responses", responses, false, false, false, true, false},
		{"incompatible", "https://gateway.test/v1/responses", messages, false, true, false, false, true},
		{"bypass", "https://ai.test/v1/messages", responses, false, true, true, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := flowFor("/", tc.body)
			f.Request.URL, _ = url.Parse(tc.address)
			if tc.anthropic {
				f.Request.Header.Set("Anthropic-Version", "2023-06-01")
			}
			a.cfg.Intercept.Sniff = tc.sniff
			a.cfg.Intercept.Bypass = nil
			if tc.bypass {
				a.cfg.Intercept.Bypass = []string{"ai.test"}
			}
			a.Requestheaders(f)
			a.Request(f)
			blocked := f.Response != nil && f.Response.StatusCode == http.StatusUnprocessableEntity
			if masked := !strings.Contains(string(f.Request.Body), "ada@lab.test"); masked != tc.masked || blocked != tc.blocked || f.Response != nil && !blocked {
				t.Errorf("got %s", f.Request.Body)
			}
		})
	}
}
