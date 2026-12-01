package engine_test

import (
	"fmt"
	"math/rand/v2"
	"strings"
	"testing"

	"github.com/andreeyka/llm-guard/engine"
)

func TestReview2ProbeEN2(t *testing.T) {
	for _, tc := range []struct {
		name   string
		format engine.Format
		body   string
	}{
		{"resp-prev-id", engine.OpenAIResponses, `{"model":"gpt-5","previous_response_id":"resp_67ccd2bed1ec8190b14f964abc0542670bb6a6b452d3795b","input":"hi"}`},
		{"resp-conv", engine.OpenAIResponses, `{"model":"gpt-5","conversation":"conv_689667905b048191b4740501625afd940c7533ace33a2dab","input":"hi"}`},
		{"resp-items-ids", engine.OpenAIResponses, `{"model":"gpt-5","include":["reasoning.encrypted_content"],"input":[{"type":"reasoning","id":"rs_68af4030592c81938ec0a5fbab4a3e9f05438e46b5f69a3b","summary":[],"encrypted_content":"gAAAAABoXyz"},{"type":"function_call","id":"fc_68af4031b2e88193a5c0e8a5e4d6b77e05438e46b5f69a3b","call_id":"call_DdmO9pD3xa9XTPNJ32zg2hcA","name":"get_weather","arguments":"{}"},{"type":"function_call_output","call_id":"call_DdmO9pD3xa9XTPNJ32zg2hcA","output":"ok"}]}`},
		{"chat-tool-ids", engine.OpenAIChat, `{"model":"gpt-4o","messages":[{"role":"assistant","tool_calls":[{"id":"call_DdmO9pD3xa9XTPNJ32zg2hcA","type":"function","function":{"name":"get_weather","arguments":"{}"}}]},{"role":"tool","tool_call_id":"call_DdmO9pD3xa9XTPNJ32zg2hcA","content":"ok"}]}`},
		{"claude-tool-ids", engine.Claude, `{"model":"claude-sonnet-4-5","max_tokens":5,"messages":[{"role":"assistant","content":[{"type":"thinking","thinking":"hmm","signature":"c2lnbmF0dXJl"},{"type":"tool_use","id":"toolu_01A09q90qw90lq917835lq9","name":"get_weather","input":{}}]},{"role":"user","content":[{"type":"tool_result","tool_use_id":"toolu_01A09q90qw90lq917835lq9","content":"ok"}]}]}`},
		{"chat-image-https", engine.OpenAIChat, `{"model":"gpt-4o","messages":[{"role":"user","content":[{"type":"text","text":"what"},{"type":"image_url","image_url":{"url":"https://upload.wikimedia.org/wikipedia/commons/a/a7/Camponotus_flavomarginatus_ant.jpg","detail":"high"}}]}]}`},
		{"chat-image-x", engine.OpenAIChat, `{"model":"gpt-4o","messages":[{"role":"user","content":[{"type":"image_url","image_url":{"url":"https://x/a.png"}}]}]}`},
		{"resp-image-https", engine.OpenAIResponses, `{"model":"gpt-5","input":[{"role":"user","content":[{"type":"input_image","image_url":"https://example.com/cat.png"}]}]}`},
		{"resp-file-url", engine.OpenAIResponses, `{"model":"gpt-5","input":[{"role":"user","content":[{"type":"input_file","file_url":"https://www.berkshirehathaway.com/letters/2024ltr.pdf"}]}]}`},
		{"claude-image-url", engine.Claude, `{"model":"m","max_tokens":5,"messages":[{"role":"user","content":[{"type":"image","source":{"type":"url","url":"https://upload.wikimedia.org/wikipedia/commons/a/a7/Camponotus_flavomarginatus_ant.jpg"}}]}]}`},
		{"gemini-filedata", engine.Gemini, `{"contents":[{"role":"user","parts":[{"fileData":{"mimeType":"image/jpeg","fileUri":"gs://cloud-samples-data/generative-ai/image/scones.jpg"}},{"file_data":{"mime_type":"application/pdf","file_uri":"https://generativelanguage.googleapis.com/v1beta/files/abc123xyz"}}]}]}`},
		{"gemini-cached", engine.Gemini, `{"cachedContent":"cachedContents/lc2fy8d6oq3x","contents":[{"role":"user","parts":[{"text":"hi"}]}]}`},
		{"claude-container", engine.Claude, `{"model":"m","max_tokens":5,"container":"container_011CQUqWzABcdEfGhIjKlMnO","messages":[{"role":"user","content":"hi"}]}`},
		{"claude-thinking-opt", engine.Claude, `{"model":"m","max_tokens":5,"thinking":{"type":"enabled","budget_tokens":1024},"context_management":{"edits":[{"type":"clear_tool_uses_20250919","trigger":{"type":"input_tokens","value":30000}}]},"messages":[{"role":"user","content":"hi"}]}`},
		{"data-url-plaintext", engine.OpenAIChat, `{"model":"m","messages":[{"role":"user","content":[{"type":"image_url","image_url":{"url":"data:text/plain,ada@lab.test sk-proj-Q8zX4mN2pL7vR1tK9wB3cY6hJ5"}}]}]}`},
		{"opaque-signature-text", engine.Claude, `{"model":"m","max_tokens":5,"messages":[{"role":"assistant","content":[{"type":"thinking","thinking":"x","signature":"ada@lab.test"}]}]}`},
		{"redacted-thinking-text", engine.Claude, `{"model":"m","max_tokens":5,"messages":[{"role":"assistant","content":[{"type":"redacted_thinking","data":"ada@lab.test"}]}]}`},
		{"unlisted-key-email", engine.OpenAIChat, `{"model":"m","messages":[{"role":"user","content":"hi","ada@lab.test":1}]}`},
		{"option-array-key", engine.OpenAIResponses, `{"model":"m","include":["ada.lab.test","sk-proj-Q8zX4mN2pL7vR1tK9wB3cY6hJ5"],"input":"hi"}`},
		{"option-objkey", engine.Claude, `{"model":"m","max_tokens":5,"thinking":{"sk-proj-Q8zX4mN2pL7vR1tK9wB3cY6hJ5":1},"messages":[{"role":"user","content":"hi"}]}`},
		{"nested-gemini-secret", engine.Gemini, `{"generateContentRequest":{"model":"sk-proj-Q8zX4mN2pL7vR1tK9wB3cY6hJ5","contents":[{"parts":[{"text":"hi"}]}]}}`},
		{"escaped-key-model", engine.Claude, `{"model":"sk-proj-Q8zX4mN2pL7vR1tK9wB3cY6hJ5","max_tokens":5,"messages":[{"role":"user","content":"hi"}]}`},
		{"dup-key", engine.Claude, `{"model":"m","model":"sk-proj-Q8zX4mN2pL7vR1tK9wB3cY6hJ5","max_tokens":5,"messages":[{"role":"user","content":"hi"}]}`},
		{"dup-key-deep", engine.OpenAIChat, `{"model":"m","messages":[{"role":"user","content":"hi","name":"ok","name":"ada@lab.test"}]}`},
		{"tool-args-key", engine.Claude, `{"model":"m","max_tokens":5,"messages":[{"role":"assistant","content":[{"type":"tool_use","id":"toolu_1","name":"f","input":{"ada@lab.test":"v"}}]}]}`},
	} {
		for _, cache := range []bool{false, true} {
			var w *world
			if cache {
				w = newWorld(t, withCache())
			} else {
				w = newWorld(t)
			}
			x := w.begin(tc.format, false)
			r := x.Mask(bg, doc(tc.format, tc.body))

			reject := tc.name == "opaque-signature-text" || tc.name == "redacted-thinking-text" || tc.name == "resp-prev-id" || strings.Contains(tc.name, "plaintext") || tc.name == "option-array-key" || tc.name == "option-objkey" || tc.name == "nested-gemini-secret" || tc.name == "escaped-key-model" || strings.HasPrefix(tc.name, "dup-key")
			if (r.Action == engine.Reject) != reject {
				t.Errorf("%s cache=%v: action=%v fault=%v", tc.name, cache, r.Action, r.Fault)
			}
		}
	}
}

func TestReview2ProviderIdentifiers(t *testing.T) {
	rng := rand.New(rand.NewPCG(13, 27))
	for _, cache := range []bool{false, true} {
		w := newWorld(t)
		if cache {
			w = newWorld(t, withCache())
		}
		for i := 0; i < 1000; i++ {
			alphabet := "0123456789abcdef"
			if i%2 != 0 {
				alphabet = "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"
			}
			b := make([]byte, 48)
			for j := range b {
				b[j] = alphabet[rng.IntN(len(alphabet))]
			}
			prefix := []string{"call_", "fc_", "conv_", "resp_", "msg_", "toolu_", "rs_"}[i%7]
			id := prefix + string(b)
			body := fmt.Sprintf(`{"model":"gpt-5","conversation":"%s","input":[{"type":"function_call","id":"%s","call_id":"%s","name":"f","arguments":"{}"},{"type":"function_call_output","call_id":"%s","output":"ok"}]}`, id, id, id, id)
			r := w.begin(engine.OpenAIResponses, false).Mask(bg, doc(engine.OpenAIResponses, body))
			if r.Action == engine.Reject {
				t.Errorf("cache=%v id=%s: %v", cache, id, r.Fault)
			}
		}
	}
}

func TestReview2ImmutableSecrets(t *testing.T) {
	for _, value := range []string{"https://example.com/docs/page?id=42&key=" + probeKey, "data:text/plain," + probeKey, "data:image/png;base64, invalid " + probeKey, "invalid " + probeKey} {
		for _, body := range []string{
			fmt.Sprintf(`{"messages":[{"content":[{"type":"image_url","image_url":{"url":%q}}]}]}`, value),
			fmt.Sprintf(`{"messages":[{"content":[{"type":"file","file":{"file_data":%q}}]}]}`, value),
		} {
			w := newWorld(t, withCache())
			r := w.begin(engine.OpenAIChat, false).Mask(bg, doc(engine.OpenAIChat, body))
			if r.Action != engine.Reject {
				t.Errorf("secret forwarded: %s", body)
			}
		}
	}
}

// The same bytes must not share cached findings between text and syntax.
func TestReview2ImmutableCacheIsolation(t *testing.T) {
	w := newWorld(t, withCache())
	for i := 0; i < 3; i++ {
		body := `{"contents":[{"parts":[{"text":"ada@lab.test"}]}],"generationConfig":{"speechConfig":{"multiSpeakerVoiceConfig":{"speakerVoiceConfigs":[{"speaker":"ada@lab.test","voiceConfig":{"prebuiltVoiceConfig":{"voiceName":"Kore"}}}]}}}}`
		r := w.begin(engine.Gemini, false).Mask(bg, doc(engine.Gemini, body))
		if r.Action == engine.Reject || strings.Count(string(r.Body), "ada@lab.test") != 1 || !strings.Contains(string(r.Body), `"speaker":"ada@lab.test"`) {
			t.Fatalf("text/syntax cache collision: %s %v", r.Body, r.Fault)
		}
	}
}

func TestReview2WebSearchHistory(t *testing.T) {
	body := `{"model":"claude-sonnet-4-5","max_tokens":1024,"messages":[{"role":"user","content":"Find documentation"},{"role":"assistant","content":[{"type":"server_tool_use","id":"srvtoolu_01A09q90qw90lq917835lq9","name":"web_search","input":{"query":"documentation"}},{"type":"web_search_tool_result","tool_use_id":"srvtoolu_01A09q90qw90lq917835lq9","content":[{"type":"web_search_result","url":"https://example.com/docs/page?id=42","title":"Documentation","encrypted_content":"YWJjZA==","page_age":"2 days ago"}]},{"type":"text","text":"Found documentation","citations":[{"type":"web_search_result_location","url":"https://example.com/docs/page?id=42","title":"Documentation","encrypted_index":"YWJjZA==","cited_text":"Documentation"}]}]},{"role":"user","content":"Continue"}]}`
	for _, cache := range []bool{false, true} {
		w := newWorld(t)
		if cache {
			w = newWorld(t, withCache())
		}
		r := w.begin(engine.Claude, false).Mask(bg, doc(engine.Claude, body))
		if r.Action == engine.Reject || !strings.Contains(string(r.Body), "https://example.com/docs/page?id=42") {
			t.Fatalf("cache=%v: %s %v", cache, r.Body, r.Fault)
		}
	}
}

func TestReview2MediaURLSecrets(t *testing.T) {
	for _, value := range []string{
		"https://alice:Q8zX4mN2pL7vR1tK9wB3@example.com/a.png",
		"https://example.com/a.png?token=Q8zX4mN2pL7vR1tK9wB3cY6hJ5",
		"https://example.com/a.png?key=" + probeKey,
		"https://example.com/a.png?access_token=Q8zX4mN2pL7vR1tK9wB3cY6hJ5",
		"https://example.com/a.png?sig=Q8zX4mN2pL7vR1tK9wB3cY6hJ5dF2gH7jK8lM9nP0qR4%3D",
		"https://example.com/" + probeKey + "/a.png",
	} {
		for _, cache := range []bool{false, true} {
			w := newWorld(t)
			if cache {
				w = newWorld(t, withCache())
			}
			body := fmt.Sprintf(`{"messages":[{"content":[{"type":"image_url","image_url":{"url":%q}}]}]}`, value)
			r := w.begin(engine.OpenAIChat, false).Mask(bg, doc(engine.OpenAIChat, body))
			if r.Action != engine.Reject {
				t.Errorf("cache=%v secret URL forwarded: %s", cache, value)
			}
		}
	}
}

func TestReview2IdentifierSecret(t *testing.T) {
	for _, cache := range []bool{false, true} {
		w := newWorld(t)
		if cache {
			w = newWorld(t, withCache())
		}
		for _, prefix := range []string{"call_", "fc_", "conv_", "resp_", "msg_", "toolu_", "rs_"} {
			body := fmt.Sprintf(`{"model":"gpt-5","conversation":"%s%s","input":"hi"}`, prefix, probeKey)
			r := w.begin(engine.OpenAIResponses, false).Mask(bg, doc(engine.OpenAIResponses, body))
			if r.Action != engine.Reject {
				t.Errorf("cache=%v prefix=%s: secret identifier forwarded", cache, prefix)
			}
		}
	}
}

func TestReview2InvalidOpaqueSecrets(t *testing.T) {
	for _, tc := range []struct {
		format engine.Format
		body   string
	}{
		{engine.Claude, `{"messages":[{"role":"assistant","content":[{"type":"thinking","thinking":"ok","signature":"invalid KEY"}]}]}`},
		{engine.Claude, `{"messages":[{"role":"assistant","content":[{"type":"redacted_thinking","data":"invalid KEY"}]}]}`},
		{engine.OpenAIResponses, `{"input":[{"type":"reasoning","summary":[],"encrypted_content":"invalid KEY"}]}`},
		{engine.Gemini, `{"contents":[{"parts":[{"text":"ok","thoughtSignature":"invalid KEY"}]}]}`},
	} {
		for _, cache := range []bool{false, true} {
			w := newWorld(t)
			if cache {
				w = newWorld(t, withCache())
			}
			body := strings.ReplaceAll(tc.body, "KEY", probeKey)
			r := w.begin(tc.format, false).Mask(bg, doc(tc.format, body))
			if r.Action != engine.Reject {
				t.Errorf("cache=%v secret opaque forwarded: %s", cache, body)
			}
		}
	}
}
