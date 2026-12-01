package inspector

import (
	"encoding/json"
	"fmt"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/andreeyka/llm-guard/console/journal"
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

func conversationTextBytes(c Conversation) int {
	n := 0
	for _, m := range c.Messages {
		for _, p := range m.Parts {
			n += len(p.Text)
		}
	}
	return n
}

func checkDeepConversation(t *testing.T, body string) {
	t.Helper()
	runtime.GC()
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	start := time.Now()
	c, found := ParseConversation(body)
	elapsed := time.Since(start)
	runtime.ReadMemStats(&after)
	allocated := after.TotalAlloc - before.TotalAlloc
	t.Logf("input=%d allocated=%d elapsed=%s text=%d", len(body), allocated, elapsed, conversationTextBytes(c))
	if allocated >= 64<<20 {
		t.Errorf("allocated %d bytes, want <64 MiB", allocated)
	}
	if elapsed >= 2*time.Second {
		t.Errorf("parse took %s, want <2s", elapsed)
	}
	if !found || !c.Complete || len(c.Messages) != 1 {
		t.Errorf("found=%t complete=%t messages=%d", found, c.Complete, len(c.Messages))
	}
	if n := conversationTextBytes(c); n > 4*journal.BodyLimit {
		t.Errorf("text bytes=%d exceed budget", n)
	}
}

func TestParseConversationDeepObjectIsLinear(t *testing.T) {
	deep := strings.Repeat("[", 9990) + strings.Repeat("0,", 50000) + "0" + strings.Repeat("]", 9990)
	checkDeepConversation(t, `{"messages":[{"type":"custom","x":`+deep+`}]}`)
}

func TestParseConversationDeepPartsIsLinear(t *testing.T) {
	deep := strings.Repeat("[", 9990) + strings.Repeat("0,", 50000) + "0" + strings.Repeat("]", 9990)
	checkDeepConversation(t, `{"messages":[`+deep+`]}`)
}

func TestParseConversationBudgetMarksIncomplete(t *testing.T) {
	arg := strings.Repeat("x", 1024)
	msg := `{"type":"function_call","name":"f","arguments":"` + arg + `"}`
	c, found := ParseConversation(`{"input":[` + strings.Repeat(msg+",", 599) + msg + `]}`)
	if !found || c.Complete {
		t.Errorf("found=%t complete=%t", found, c.Complete)
	}
	if n := conversationTextBytes(c); n > 4*journal.BodyLimit {
		t.Errorf("text bytes=%d exceed budget", n)
	}
	if len(c.Messages) == 0 || c.Messages[0].Parts[0].Text != arg {
		t.Fatal("first message was lost")
	}
}

func TestParseConversationCompactJSON(t *testing.T) {
	c, _ := ParseConversation(`{"messages":[{"type":"custom","x":"<>&"}]}`)
	if got := c.Messages[0].Parts[0].Text; got != `{"type":"custom","x":"<>&"}` {
		t.Fatalf("unexpected JSON: %q", got)
	}
}

func TestParseConversationWidePartsBudget(t *testing.T) {
	const prefix, suffix = `{"messages":[[`, `]]}`
	count := (journal.BodyLimit - len(prefix) - len(suffix) + 1) / 2
	body := prefix + strings.Repeat("0,", count-1) + "0" + suffix
	if len(body) > journal.BodyLimit {
		t.Fatal("fixture exceeds journal body limit")
	}
	c, found := ParseConversation(body)
	if !found || c.Complete {
		t.Errorf("found=%t complete=%t", found, c.Complete)
	}
	if len(c.Messages) != 1 || len(c.Messages[0].Parts) == 0 {
		t.Fatal("preceding parts were lost")
	}
	for _, part := range c.Messages[0].Parts {
		if part.Kind != "other" || part.Text != "0" {
			t.Fatalf("unexpected part: %+v", part)
		}
	}
	encoded, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	if len(encoded) > 4*journal.BodyLimit {
		t.Errorf("conversation JSON=%d bytes exceeds display budget", len(encoded))
	}
	t.Logf("input=%d parts=%d JSON=%d", len(body), len(c.Messages[0].Parts), len(encoded))
}

func TestParseConversationToolCallIDAmplificationBudget(t *testing.T) {
	id := strings.Repeat("x", 64<<10)
	prefix := `{"messages":[{"role":"tool","tool_call_id":"` + id + `","content":[`
	suffix := `]}]}`
	// Fill up to journal.BodyLimit (~128 KiB) with 1-byte "a" elements (4 bytes each: `"a",`).
	count := (journal.BodyLimit - len(prefix) - len(suffix) + 1) / 4
	if count < 10000 {
		t.Fatalf("expected thousands of content elements, got %d", count)
	}
	body := prefix + strings.Repeat(`"a",`, count-1) + `"a"` + suffix
	if len(body) > journal.BodyLimit {
		t.Fatalf("fixture %d exceeds journal body limit %d", len(body), journal.BodyLimit)
	}
	page, found := ParseConversation(body)
	if !found || page.Complete {
		t.Fatalf("found=%t complete=%t, want found=true complete=false", found, page.Complete)
	}
	if len(page.Messages) != 1 || len(page.Messages[0].Parts) == 0 {
		t.Fatalf("expected truncated first message with kept parts, got %d messages", len(page.Messages))
	}
	encoded, err := json.Marshal(page)
	if err != nil {
		t.Fatal(err)
	}
	if len(encoded) > maxConversationBytes {
		t.Fatalf("conversation JSON=%d bytes exceeds budget %d", len(encoded), maxConversationBytes)
	}
	t.Logf("input=%d elements=%d kept=%d JSON=%d", len(body), count, len(page.Messages[0].Parts), len(encoded))
}

func TestParseConversationHugeRoleBudget(t *testing.T) {
	t.Run("single role exceeds budget", func(t *testing.T) {
		hugeRole := strings.Repeat("r", maxConversationBytes)
		body := `{"messages":[{"role":"` + hugeRole + `","content":"hi"},{"role":"user","content":"later"}]}`
		page, found := ParseConversation(body)
		if !found || page.Complete {
			t.Fatalf("found=%t complete=%t, want found=true complete=false", found, page.Complete)
		}
		if len(page.Messages) != 0 {
			t.Fatalf("expected 0 messages when role exceeds budget, got %d", len(page.Messages))
		}
		encoded, err := json.Marshal(page)
		if err != nil {
			t.Fatal(err)
		}
		if len(encoded) > maxConversationBytes {
			t.Fatalf("conversation JSON=%d bytes exceeds budget %d", len(encoded), maxConversationBytes)
		}
	})

	t.Run("many large roles bounded", func(t *testing.T) {
		bigRole := strings.Repeat("r", 64<<10)
		msg := `{"role":"` + bigRole + `","content":"a"}`
		body := `{"messages":[` + strings.Repeat(msg+",", 15) + msg + `]}`
		page, found := ParseConversation(body)
		if !found || page.Complete {
			t.Fatalf("found=%t complete=%t, want found=true complete=false", found, page.Complete)
		}
		if len(page.Messages) == 0 {
			t.Fatal("expected preceding messages before budget limit")
		}
		encoded, err := json.Marshal(page)
		if err != nil {
			t.Fatal(err)
		}
		if len(encoded) > maxConversationBytes {
			t.Fatalf("conversation JSON=%d bytes exceeds budget %d", len(encoded), maxConversationBytes)
		}
	})
}
