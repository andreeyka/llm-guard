package protocol

import (
	"strings"
	"testing"

	"github.com/andreeyka/llm-guard/engine/internal/domain"
)

// The provider credentials of each format are located in any spelling,
// marked in a captured copy, and never read by the rules: they reach the
// provider exactly as sent.
func TestProviderCredentials(t *testing.T) {
	const tok = "sk-live-" + secret
	for _, tc := range []struct {
		format domain.WireFormat
		body   string
		want   int
	}{
		{domain.WireFormatClaude, `{"messages":[],"mcp_servers":[{"type":"url","url":"https://m.test","name":"a","authorization_token":"@T"},{"type":"url","url":"https://n.test","name":"b"}]}`, 1},
		{domain.WireFormatClaude, `{"messages":[],"mcp_servers":[{"name":"a","\u0061uthorization_token":"@T"}]}`, 1},
		{domain.WireFormatClaude, `{"messages":[],"mcp_servers":[{"name":"a","authorization_token":{"t":"@T","u":["@T"]}}]}`, 2},
		{domain.WireFormatOpenAIResponses, `{"input":[],"tools":[{"type":"mcp","server_label":"s","server_url":"https://m.test","authorization":"@T","headers":{"X-Api-Key":"@T","X-Team":"@T"}},{"type":"function","name":"f","authorization":"kept"}]}`, 3},
		{domain.WireFormatGemini, `{"contents":[],"tools":[{"retrieval":{"externalApi":{"apiSpec":"ELASTIC_SEARCH","endpoint":"https://es.test","apiAuth":{"apiKeyConfig":{"apiKeyString":"@T"}}}}}]}`, 1},
		{domain.WireFormatGemini, `{"contents":[],"tools":[{"retrieval":{"external_api":{"api_auth":{"api_key_config":{"api_key_string":"@T"}}}}}]}`, 1},
		{domain.WireFormatOpenAIChat, `{"messages":[],"tools":[{"type":"mcp","authorization":"@T"}]}`, 0},
		{"", `{"mcp_servers":[{"authorization_token":"@T"}],"tools":[{"type":"mcp","headers":{"A":"@T"}}]}`, 2},
	} {
		body := strings.ReplaceAll(tc.body, "@T", tok)
		spans, ok := ProviderCredentials(tc.format, []byte(body))
		if !ok || len(spans) != tc.want {
			t.Errorf("%s %s: %d credentials, ok %v", tc.format, tc.body, len(spans), ok)
			continue
		}
		marked, n, ok := RedactProviderCredentials(tc.format, []byte(body))
		if !ok || n != tc.want || tc.want > 0 && (strings.Contains(string(marked), tok) || !strings.Contains(string(marked), CredentialMark)) {
			t.Errorf("%s: marked %d: %s", tc.format, n, marked)
		}
		if tc.format == "" {
			continue
		}
		out, _, err := walkMasked(t, tc.format, body)
		if err != nil || strings.Count(out, tok) != strings.Count(body, tok) && tc.want > 0 {
			t.Errorf("%s: the walker changed a credential (%v): %s", tc.format, err, out)
		}
	}
	// A body that is not JSON is kept only when it names no credential.
	for body, ok := range map[string]bool{`{"model":`: true, `{"mcp_servers":[{"authorization_token":"x"`: false, `{"x":"\u0061`: false} {
		if _, got := ProviderCredentials("", []byte(body)); got != ok {
			t.Errorf("%s: ok %v", body, got)
		}
	}
	// The other members of an MCP server are still read.
	out, _, err := walkMasked(t, domain.WireFormatClaude, `{"messages":[],"mcp_servers":[{"url":"https://m.test/`+secret+`","authorization_token":"`+tok+`"}]}`)
	if err != nil || !strings.Contains(out, tok) || strings.Count(out, secret) != 1 {
		t.Errorf("mcp server members: %v %s", err, out)
	}
}
