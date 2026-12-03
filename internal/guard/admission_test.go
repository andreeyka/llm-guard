package guard

import (
	"encoding/json"
	"github.com/andreeyka/llm-guard/console/endpoints"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestEndpointAdmission(t *testing.T) {
	d := t.TempDir()
	if err := os.WriteFile(filepath.Join(d, "team.yaml"), []byte(`endpoints:
  - {id: team, url: https://ai.test/team/ask}
  - {id: override, url: https://ai.test/v1/messages, format: openai-responses}
`), 0600); err != nil {
		t.Fatal(err)
	}
	rules, err := withEndpoints(t, d)
	if err != nil {
		t.Fatal(err)
	}
	a := newAddon(t, fixtureConfig(t), rules, Services{})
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

// A path's format admits the turns that legitimately carry no new content:
// a Responses continuation and Gemini over cached content. Other shapes on
// the same path stay a format conflict.
func TestRouteContinuations(t *testing.T) {
	for body, want := range map[string]string{
		`{"previous_response_id":"resp_1","model":"m"}`:                           "openai-responses",
		`{"prompt":{"id":"pmpt_1"}}`:                                              "openai-responses",
		`{"conversation":"conv_1"}`:                                               "openai-responses",
		`{"tracker":"ada@lab.test"}`:                                              "",
		`{"messages":[{"role":"user","content":"x"}],"previous_response_id":"r"}`: "",
	} {
		var m inputMeta
		if err := json.Unmarshal([]byte(body), &m); err != nil {
			t.Fatal(err)
		}
		got, reason := route(endpoints.Entry{Format: "openai-responses", Support: "supported"}, http.Header{}, m, true)
		if string(got) != want || want == "" && reason != "format_conflict" {
			t.Errorf("%s: %q %q", body, got, reason)
		}
	}
	for body, want := range map[string]string{
		`{"cachedContent":"cachedContents/1"}`:                                                       "gemini",
		`{"contents":[{"parts":[{"text":"x"}]}]}`:                                                    "gemini",
		`{"project":"p","model":"m","request":{"contents":[{"parts":[{"text":"x"}]}]}}`:              "gemini",
		`{"request":{"cachedContent":"cachedContents/1"}}`:                                           "gemini",
		`{"request":{"cached_content":"cachedContents/1"}}`:                                          "gemini",
		`{"request":"bad"}`:                                                                          "",
		`{"request":{"contents":[{"parts":[{"text":"x"}]}]},"messages":[{"role":"user","content":"x"}]}`: "",
		`{"cachedContent":"c","input":"x"}`:                                                          "",
	} {
		var m inputMeta
		if err := json.Unmarshal([]byte(body), &m); err != nil {
			t.Fatalf("unmarshal %s: %v", body, err)
		}
		if got, _ := route(endpoints.Entry{Format: "gemini", Support: "supported"}, http.Header{}, m, true); string(got) != want {
			t.Errorf("%s: %q, want %q", body, got, want)
		}
	}

	// A format: json endpoint with a string "request" field must not fail JSON decoding.
	var jm inputMeta
	if err := json.Unmarshal([]byte(`{"request":"not-an-object","event":"ping"}`), &jm); err != nil {
		t.Fatalf("inputMeta rejected string request: %v", err)
	}
}
