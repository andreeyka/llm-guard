package guard

import (
	"bytes"
	"fmt"
	"github.com/andreeyka/llm-guard/engine/domain"
	"github.com/andreeyka/llm-guard/engine/maskcore"
	"github.com/andreeyka/llm-guard/engine/protocol"
	"github.com/andreeyka/llm-guard/engine/state"
	"github.com/lqqyt2423/go-mitmproxy/proxy"
	"io"
	"net/http"
	"strings"
	"testing"
	"testing/iotest"
	"time"
)

func wireDelta(f domain.WireFormat, idx int, s string) string {
	switch f {
	case domain.WireFormatOpenAIChat:
		return fmt.Sprintf("data: {\"choices\":[{\"index\":%d,\"delta\":{\"content\":%q}}]}\r\n\r\n", idx, s)
	case domain.WireFormatGemini:
		return fmt.Sprintf("data: {\"candidates\":[{\"index\":%d,\"content\":{\"parts\":[{\"text\":%q}]}}]}\r\n\r\n", idx, s)
	case domain.WireFormatClaude:
		return fmt.Sprintf("event: content_block_delta\r\ndata: {\"type\":\"content_block_delta\",\"index\":%d,\"delta\":{\"type\":\"text_delta\",\"text\":%q}}\r\n\r\n", idx, s)
	default:
		return fmt.Sprintf("event: response.output_text.delta\r\ndata: {\"type\":\"response.output_text.delta\",\"item_id\":\"i%d\",\"output_index\":%d,\"content_index\":0,\"sequence_number\":7,\"delta\":%q}\r\n\r\n", idx, idx, s)
	}
}
func TestStreamWire(t *testing.T) {
	var tr maskcore.Turn
	v, _ := domain.NewSecretText("lab.test")
	token, _ := tr.Mint(t.Context(), domain.Value{Type: "domain_name", Category: "PII", Original: v})
	for _, f := range []domain.WireFormat{domain.WireFormatOpenAIChat, domain.WireFormatOpenAIResponses, domain.WireFormatClaude, domain.WireFormatGemini} {
		for cut := 1; cut < len(token); cut++ {
			middle := ": ping\r\n\r\n" + wireDelta(f, 1, "unchanged")
			text := wireDelta(f, 0, string(token[:cut])) + middle + wireDelta(f, 0, string(token[cut:])+"@") + wireDelta(f, 0, "literal [")
			want := wireDelta(f, 0, "lab.test") + middle + wireDelta(f, 0, "@") + wireDelta(f, 0, "literal [")
			for split := 0; split <= len(text); split++ {
				input := io.MultiReader(strings.NewReader(text[:split]), strings.NewReader(text[split:]))
				r := protocol.NewWireStream(t.Context(), input, f, &tr, 1<<20)
				got, e := io.ReadAll(r)
				if e != nil || string(got) != want {
					t.Fatalf("%s token split %d wire split %d: %s %v", f, cut, split, got, e)
				}
			}
		}
	}
}
func TestStreamLifecycle(t *testing.T) {
	a, h := fixtureAddon(t)
	f := startTurn(a, "/v1/responses", `{"input":"ada@lab.test","stream":true}`)
	scope := a.scope(f, domain.WireFormatOpenAIResponses)
	f.Response = &proxy.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"text/event-stream"}}}
	a.Responseheaders(f)
	f.Stream = true
	raw := `event: response.completed
data: {"type":"response.completed","response":{"id":"C","status":"completed","output":[]}}

`
	r := a.StreamResponseModifier(f, strings.NewReader(raw))
	buf := make([]byte, len(raw))
	if _, e := io.ReadFull(r, buf); e != nil {
		t.Fatal(e)
	}
	if _, ok, _ := h.Load(t.Context(), scope, "C"); ok {
		t.Fatal("published before write completion")
	}
	io.ReadAll(r)
	if _, ok, _ := h.Load(t.Context(), scope, "C"); !ok {
		t.Fatal("missing completed SSE")
	}
	f = startTurn(a, "/v1/responses", `{"input":"ada@lab.test","stream":true}`)
	f.Response = &proxy.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"text/event-stream"}}}
	a.Responseheaders(f)
	f.Stream = true
	r = a.StreamResponseModifier(f, strings.NewReader(strings.ReplaceAll(raw, "\"C\"", "\"D\"")))
	io.ReadFull(r, buf)
	a.RequestError(f, io.ErrUnexpectedEOF)
	io.ReadAll(r)
	if _, ok, _ := h.Load(t.Context(), scope, "D"); ok {
		t.Fatal("aborted history")
	}
	if !bytes.Contains(buf, []byte("response.completed")) {
		t.Fatal("terminal lost")
	}
}
func TestContinuationStreamAdmission(t *testing.T) {
	a, _ := fixtureAddon(t)
	f := startTurn(a, "/v1/responses", `{"previous_response_id":"A","input":"ada@lab.test","stream":true}`)
	if !strings.Contains(string(f.Request.Body), "[dlp:login:") {
		t.Fatal("server-managed continuation passed unmasked")
	}
}
func TestStreamRollback(t *testing.T) {
	var tr maskcore.Turn
	v, _ := domain.NewSecretText("lab.test")
	tok, _ := tr.Mint(t.Context(), domain.Value{Type: "domain_name", Category: "PII", Original: v})
	f := domain.WireFormatOpenAIChat
	ok := wireDelta(f, 1, string(tok))
	pending := wireDelta(f, 0, string(tok[:5]))
	bad := "data: {bad json}\n\n"
	input := ok + pending + bad + wireDelta(f, 0, string(tok))
	r := protocol.NewWireStream(t.Context(), iotest.OneByteReader(strings.NewReader(input)), f, &tr, 1024)
	got, e := io.ReadAll(r)
	if e != nil || string(got) != wireDelta(f, 1, "lab.test")+input[len(ok):] {
		t.Fatalf("rollback %q %v", got, e)
	}
}
func TestStreamSnapshotAndTool(t *testing.T) {
	var tr maskcore.Turn
	v, _ := domain.NewSecretText("lab.test")
	tok, _ := tr.Mint(t.Context(), domain.Value{Type: "domain_name", Category: "PII", Original: v})
	frame := func(kind, fields string) string {
		return "event: " + kind + "\ndata: {\"type\":\"" + kind + "\"," + fields + "}\n\n"
	}
	item := frame("response.output_item.added", `"item":{"type":"function_call","arguments":""}`)
	part := frame("response.content_part.done", `"part":{"type":"output_text","text":"`+string(tok)+`"}`)
	got, e := io.ReadAll(protocol.NewWireStream(t.Context(), strings.NewReader(item+part), domain.WireFormatOpenAIResponses, &tr, 8192))
	if e != nil || string(got) != item+strings.Replace(part, string(tok), "lab.test", 1) {
		t.Fatal("snapshot/tool start", string(got), e)
	}
}
func TestClaudeStreamExpiryAndEncoding(t *testing.T) {
	a, _ := fixtureAddon(t)
	now := time.Unix(1000, 0)
	hist := state.NewMemoryHistory(time.Hour, func() time.Time { return now })
	a.history = hist
	f := startTurn(a, "/v1/messages", `{"thread":{"type":"create"},"messages":[{"content":"ada@lab.test"}]}`)
	scope := a.scope(f, domain.WireFormatClaude)
	token := markerIn(t, string(f.Request.Body), domain.EntityTypeDomainName)
	finishJSON(t, a, f, `{"id":"A","stop_reason":"end_turn","content":[]}`)
	now = now.Add(time.Hour - time.Second)
	f = startTurn(a, "/v1/messages", `{"stream":true,"thread":{"type":"continue","previous_message_id":"A"},"messages":[{"content":"repeat"}]}`)
	now = now.Add(2 * time.Second)
	hist.Prune()
	raw := "event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"id\":\"B\"}}\n\n" + wireDelta(domain.WireFormatClaude, 0, token) + "event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n"
	zipped, e := encode([]byte(raw), "gzip")
	if e != nil {
		t.Fatal(e)
	}
	f.Response = &proxy.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"text/event-stream"}, "Content-Encoding": {"gzip"}, "Content-Length": {"100"}}}
	a.Responseheaders(f)
	r := a.StreamResponseModifier(f, bytes.NewReader(zipped))
	out, e := io.ReadAll(r)
	if e != nil || !bytes.Contains(out, []byte("lab.test")) || f.Response.Header.Get("Content-Encoding") != "" || f.Response.Header.Get("Content-Length") != "" {
		t.Fatal(string(out), e)
	}
	if _, ok, _ := hist.Load(t.Context(), scope, "B"); !ok {
		t.Fatal("missing descendant")
	}
}
