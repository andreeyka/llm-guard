package inspector

import (
	"fmt"
	"strings"
	"testing"
)

func summary(c Conversation) string {
	var b []string
	for _, m := range c.Messages {
		for _, p := range m.Parts {
			b = append(b, fmt.Sprintf("%s/%s/%s:%s", m.Role, p.Kind, p.Name, strings.Join(strings.Fields(p.Text), "")))
		}
	}
	return strings.Join(b, " | ")
}

func TestParseConversationFormats(t *testing.T) {
	for _, tc := range []struct{ name, body, want string }{
		{"openai-chat", `{"model":"m","tools":[{"type":"function"}],"messages":[{"role":"system","content":"be brief"},{"role":"user","content":[{"type":"text","text":"hi"},{"type":"image_url","image_url":{"url":"data:"}}]},{"role":"assistant","content":null,"tool_calls":[{"id":"c1","function":{"name":"grep","arguments":"{\"q\":1}"}}]},{"role":"tool","tool_call_id":"c1","content":"found"}]}`,
			`system/text/:bebrief | user/text/:hi | user/media/image_url: | assistant/tool_call/grep:{"q":1} | tool/tool_result/c1:found`},
		{"openai-responses", `{"instructions":"sys","input":[{"role":"user","content":[{"type":"input_text","text":"q"}]},{"type":"reasoning","summary":[{"type":"summary_text","text":"think"}]},{"type":"function_call","name":"shell","arguments":"ls","call_id":"k"},{"type":"function_call_output","call_id":"k","output":"a.go"},{"type":"message","role":"assistant","content":[{"type":"output_text","text":"done"}]}]}`,
			`system/text/:sys | user/text/:q | assistant/reasoning/:think | assistant/tool_call/shell:ls | tool/tool_result/k:a.go | assistant/text/:done`},
		{"responses-string", `{"input":"just text"}`, `user/text/:justtext`},
		{"claude", `{"system":[{"type":"text","text":"sys"}],"messages":[{"role":"user","content":"q"},{"role":"assistant","content":[{"type":"thinking","thinking":"hm"},{"type":"tool_use","name":"read","input":{"p":"x"}}]},{"role":"user","content":[{"type":"tool_result","tool_use_id":"t1","content":[{"type":"text","text":"body"}]}]}]}`,
			`system/text/:sys | user/text/:q | assistant/reasoning/:hm | assistant/tool_call/read:{"p":"x"} | user/tool_result/t1:body`},
		{"gemini", `{"systemInstruction":{"parts":[{"text":"sys"}]},"contents":[{"role":"user","parts":[{"text":"q"}]},{"role":"model","parts":[{"functionCall":{"name":"f","args":{"a":1}}}]},{"role":"user","parts":[{"functionResponse":{"name":"f","response":{"ok":true}}}]}]}`,
			`system/text/:sys | user/text/:q | assistant/tool_call/f:{"a":1} | user/tool_result/f:{"ok":true}`},
		{"gemini-cli", `{"model":"m","project":"p","request":{"contents":[{"role":"user","parts":[{"text":"wrapped"}]}],"generationConfig":{"x":[1,{"y":2}]}}}`,
			`user/text/:wrapped`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, found := ParseConversation(tc.body)
			if got := summary(c); !found || !c.Complete || got != tc.want {
				t.Fatalf("found=%t complete=%t\n got %s\nwant %s", found, c.Complete, got, tc.want)
			}
		})
	}
}

func TestParseTruncatedConversation(t *testing.T) {
	body := `{"messages":[{"role":"user","content":"one"},{"role":"assistant","content":"two"},{"role":"user","content":"thr`
	c, found := ParseConversation(body)
	if !found || c.Complete || summary(c) != "user/text/:one | assistant/text/:two" || c.Messages[1].Index != 1 {
		t.Fatalf("%+v", c)
	}
	if c, found := ParseConversation(`not json`); found || len(c.Messages) != 0 {
		t.Fatalf("%+v", c)
	}
	if _, found := ParseConversation(`{"prompt":"x"}`); found {
		t.Fatal("unknown shape reported as a conversation")
	}
}
