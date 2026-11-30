package engine_test

import (
	"strings"
	"testing"

	"github.com/andreeyka/llm-guard/engine"
)

const probeKey = "sk-proj-Q8zX4mN2pL7vR1tK9wB3cY6hJ5"

func TestReviewEN2Protection(t *testing.T) {
	for _, tc := range []struct {
		name   string
		format engine.Format
		body   string
	}{
		{"control-content", engine.OpenAIResponses, `{"model":"gpt-5","input":"KEY ada@lab.test"}`},
		{"audit-4.6-reasoning-extra", engine.OpenAIResponses, `{"model":"gpt-5","reasoning":{"summary":"auto","extra":"KEY"},"input":"hi"}`},
		{"tool_choice-name-key", engine.OpenAIResponses, `{"model":"gpt-5","tool_choice":{"type":"function","name":"KEY"},"input":"hi"}`},
		{"model-key-claude-fast", engine.Claude, `{"model":"KEY","max_tokens":5,"messages":[{"role":"user","content":"hi"}]}`},
		{"chat-tool_call_id-key", engine.OpenAIChat, `{"model":"m","messages":[{"role":"tool","tool_call_id":"KEY","content":"ok"}]}`},

		{"claude-top-signature", engine.Claude, `{"model":"m","max_tokens":5,"signature":"ada@lab.test KEY","messages":[{"role":"user","content":"hi"}]}`},
		{"claude-top-encrypted-obj", engine.Claude, `{"model":"m","max_tokens":5,"encrypted_content":{"note":"ada@lab.test"},"messages":[{"role":"user","content":"hi"}]}`},
		{"claude-mcp-signature", engine.Claude, `{"model":"m","max_tokens":5,"mcp_servers":[{"type":"url","url":"https://x","name":"x","signature":"ada@lab.test"}],"messages":[{"role":"user","content":"hi"}]}`},
		{"chat-msg-signature", engine.OpenAIChat, `{"model":"m","messages":[{"role":"user","content":"hi","signature":"ada@lab.test"}]}`},
		{"resp-msg-encrypted", engine.OpenAIResponses, `{"model":"m","input":[{"role":"user","content":"hi","encrypted_content":"ada@lab.test"}]}`},
		{"chat-unlisted-deep-signature", engine.OpenAIChat, `{"model":"m","messages":[{"role":"user","content":"hi","extra":{"signature":{"x":"ada@lab.test"}}}]}`},
		{"chat-file-filename", engine.OpenAIChat, `{"model":"m","messages":[{"role":"user","content":[{"type":"file","file":{"filename":"ada@lab.test.pdf","file_id":"file-1"}}]}]}`},
		{"chat-image-data-extra", engine.OpenAIChat, `{"messages":[{"content":[{"type":"image_url","image_url":{"url":"data:image/png;base64,AAAA","note":"ada@lab.test"}}]}]}`},
		{"chat-image-detail", engine.OpenAIChat, `{"model":"m","messages":[{"role":"user","content":[{"type":"image_url","image_url":{"url":"https://x/a.png","note":"ada@lab.test"}}]}]}`},
		{"gemini-part-thoughtsig", engine.Gemini, `{"contents":[{"role":"user","parts":[{"text":"hi","thoughtSignature":"ada@lab.test"}]}]}`},

		{"claude-store-fast", engine.Claude, `{"model":"m","store":true,"max_tokens":5,"messages":[{"role":"user","content":"hi"}]}`},
	} {
		body := strings.ReplaceAll(tc.body, "KEY", probeKey)
		w := newWorld(t, withCache())
		x := w.begin(tc.format, false)
		r := x.Mask(bg, doc(tc.format, body))

		switch tc.name {
		case "gemini-part-thoughtsig":
			if r.Action == engine.Reject || !strings.Contains(string(r.Body), "ada@lab.test") {
				t.Errorf("%s: explicit opaque signature changed: %+v", tc.name, r)
			}
		case "gemini-speaker", "claude-store-fast":
			if r.Action == engine.Reject {
				t.Errorf("%s: valid request rejected: %+v", tc.name, r.Fault)
			}
		case "chat-image-detail", "audit-4.6-reasoning-extra", "tool_choice-name-key", "model-key-claude-fast", "chat-tool_call_id-key":
			if r.Action != engine.Reject || r.Body != nil {
				t.Errorf("%s: secret in immutable value forwarded", tc.name)
			}
		default:
			if r.Action == engine.Reject || strings.Contains(string(r.Body), "ada@lab.test") || strings.Contains(string(r.Body), probeKey) {
				t.Errorf("%s: text not masked: fault=%v body=%s", tc.name, r.Fault, r.Body)
			}
		}
	}
}
