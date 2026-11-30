package guard

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"testing/iotest"
	"time"

	"github.com/andreeyka/llm-guard/engine"
	"github.com/lqqyt2423/go-mitmproxy/proxy"
)

func wireDelta(f engine.Format, idx int, s string) string {
	switch f {
	case engine.OpenAIChat:
		return fmt.Sprintf("data: {\"choices\":[{\"index\":%d,\"delta\":{\"content\":%q}}]}\r\n\r\n", idx, s)
	case engine.Gemini:
		return fmt.Sprintf("data: {\"candidates\":[{\"index\":%d,\"content\":{\"parts\":[{\"text\":%q}]}}]}\r\n\r\n", idx, s)
	case engine.Claude:
		return fmt.Sprintf("event: content_block_delta\r\ndata: {\"type\":\"content_block_delta\",\"index\":%d,\"delta\":{\"type\":\"text_delta\",\"text\":%q}}\r\n\r\n", idx, s)
	default:
		return fmt.Sprintf("event: response.output_text.delta\r\ndata: {\"type\":\"response.output_text.delta\",\"item_id\":\"i%d\",\"output_index\":%d,\"content_index\":0,\"sequence_number\":7,\"delta\":%q}\r\n\r\n", idx, idx, s)
	}
}

// streamRequests are streaming requests of each format with an e-mail.
var streamRequests = map[engine.Format][2]string{
	engine.OpenAIChat:      {"/v1/chat/completions", `{"stream":true,"messages":[{"role":"user","content":"ada@lab.test"}]}`},
	engine.OpenAIResponses: {"/v1/responses", `{"stream":true,"input":"ada@lab.test"}`},
	engine.Claude:          {"/v1/messages", `{"stream":true,"messages":[{"role":"user","content":"ada@lab.test"}]}`},
	engine.Gemini:          {"/v1beta/models/demo:streamGenerateContent", `{"contents":[{"parts":[{"text":"ada@lab.test"}]}]}`},
}

// streamTurn masks a streaming request of the format and returns its flow
// and the marker of lab.test.
func streamTurn(t *testing.T, a *Addon, f engine.Format) (*proxy.Flow, string) {
	t.Helper()
	r := streamRequests[f]
	flow := startTurn(a, r[0], r[1])
	if flow.Response != nil {
		t.Fatalf("%s refused: %s", f, flow.Response.Body)
	}
	return flow, markerIn(t, string(flow.Request.Body), "domain")
}

// A marker cut anywhere, across frames and across reads, is restored; a
// keep-alive and another lane in between pass unchanged.
func TestStreamWire(t *testing.T) {
	a, _ := fixtureAddon(t)
	for _, f := range []engine.Format{engine.OpenAIChat, engine.OpenAIResponses, engine.Claude, engine.Gemini} {
		_, token := streamTurn(t, a, f)
		for cut := 1; cut < len(token); cut++ {
			middle := ": ping\r\n\r\n" + wireDelta(f, 1, "unchanged")
			text := wireDelta(f, 0, token[:cut]) + middle + wireDelta(f, 0, token[cut:]+"@") + wireDelta(f, 0, "literal [")
			want := wireDelta(f, 0, "lab.test") + middle + wireDelta(f, 0, "@") + wireDelta(f, 0, "literal [")
			for split := 0; split <= len(text); split += 7 {
				flow, _ := streamTurn(t, a, f)
				input := io.MultiReader(strings.NewReader(text[:split]), strings.NewReader(text[split:]))
				if got := streamThrough(t, a, flow, input); got != want {
					t.Fatalf("%s token split %d wire split %d: %s", f, cut, split, got)
				}
			}
		}
	}
}

func TestStreamLifecycle(t *testing.T) {
	a, h := fixtureAddon(t)
	f := startTurn(a, "/v1/responses", `{"input":"ada@lab.test","stream":true}`)
	scope := a.scope(f.Request, engine.OpenAIResponses, a.current().snap.Endpoints)
	f.Response = &proxy.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"text/event-stream"}}}
	a.Responseheaders(f)
	f.Stream = true
	raw := `event: response.completed
data: {"type":"response.completed","response":{"id":"C","status":"completed","output":[]}}

`
	r := a.StreamResponseModifier(f, strings.NewReader(raw))
	out, e := io.ReadAll(r)
	if e != nil || string(out) != raw {
		t.Fatal(string(out), e)
	}
	if _, ok, _ := h.Load(t.Context(), scope, "C"); ok {
		t.Fatal("published before delivery completed")
	}
	a.FlowFinished(f, int64(len(out)), true)
	if _, ok, _ := h.Load(t.Context(), scope, "C"); !ok {
		t.Fatal("missing completed SSE")
	}
	f = startTurn(a, "/v1/responses", `{"input":"ada@lab.test","stream":true}`)
	f.Response = &proxy.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"text/event-stream"}}}
	a.Responseheaders(f)
	f.Stream = true
	r = a.StreamResponseModifier(f, strings.NewReader(strings.ReplaceAll(raw, "\"C\"", "\"D\"")))
	buf := make([]byte, len(raw))
	io.ReadFull(r, buf)
	a.RequestError(f, io.ErrUnexpectedEOF)
	if _, ok, _ := h.Load(t.Context(), scope, "D"); ok {
		t.Fatal("aborted history")
	}
	if !bytes.Contains(buf, []byte("response.completed")) {
		t.Fatal("terminal lost")
	}
}

// A streamed continuation is masked against its parent; one whose parent is
// unknown never reaches the provider unmasked: the engine refuses it.
func TestContinuationStreamAdmission(t *testing.T) {
	a, _ := fixtureAddon(t)
	first := startTurn(a, "/v1/responses", `{"input":"ada@lab.test"}`)
	finishJSON(t, a, first, `{"id":"A","status":"completed","output":[]}`)
	f := startTurn(a, "/v1/responses", `{"previous_response_id":"A","input":"ada@lab.test","stream":true}`)
	if !strings.Contains(string(f.Request.Body), "[dlp:login:") || f.Response != nil {
		t.Fatal("server-managed continuation passed unmasked")
	}
	const unknown = `{"previous_response_id":"X","input":"ada@lab.test","stream":true}`
	g := startTurn(a, "/v1/responses", unknown)
	if string(g.Request.Body) != unknown || g.Response == nil || g.Response.StatusCode != http.StatusUnprocessableEntity ||
		!strings.Contains(string(g.Response.Body), engine.CodeMissingParent) {
		t.Fatalf("continuation of an unknown parent: %+v", g.Response)
	}
}

// A broken frame after a held marker prefix rolls back to the exact
// upstream bytes from the first byte not yet delivered.
func TestStreamRollback(t *testing.T) {
	a, _ := fixtureAddon(t)
	f := engine.OpenAIChat
	flow, tok := streamTurn(t, a, f)
	ok := wireDelta(f, 1, tok)
	pending := wireDelta(f, 0, tok[:5])
	bad := "data: {bad json}\n\n"
	input := ok + pending + bad + wireDelta(f, 0, tok)
	if got := streamThrough(t, a, flow, iotest.OneByteReader(strings.NewReader(input))); got != wireDelta(f, 1, "lab.test")+input[len(ok):] {
		t.Fatalf("rollback %q", got)
	}
}

func TestStreamSnapshotAndTool(t *testing.T) {
	a, _ := fixtureAddon(t)
	flow, tok := streamTurn(t, a, engine.OpenAIResponses)
	frame := func(kind, fields string) string {
		return "event: " + kind + "\ndata: {\"type\":\"" + kind + "\"," + fields + "}\n\n"
	}
	item := frame("response.output_item.added", `"item":{"type":"function_call","arguments":""}`)
	part := frame("response.content_part.done", `"part":{"type":"output_text","text":"`+tok+`"}`)
	if got := streamThrough(t, a, flow, strings.NewReader(item+part)); got != item+strings.Replace(part, tok, "lab.test", 1) {
		t.Fatal("snapshot/tool start", got)
	}
}

func TestClaudeStreamExpiryAndEncoding(t *testing.T) {
	now := time.Unix(1000, 0)
	hist := memoryStore(t, func() time.Time { return now })
	a := newAddon(t, fixtureConfig(t), fixtureRules(t), Services{State: hist})
	f := startTurn(a, "/v1/messages", `{"thread":{"type":"create"},"messages":[{"content":"ada@lab.test"}]}`)
	scope := a.scope(f.Request, engine.Claude, a.current().snap.Endpoints)
	token := markerIn(t, string(f.Request.Body), "domain")
	finishJSON(t, a, f, `{"id":"A","stop_reason":"end_turn","content":[]}`)
	now = now.Add(time.Hour - time.Second)
	f = startTurn(a, "/v1/messages", `{"stream":true,"thread":{"type":"continue","previous_message_id":"A"},"messages":[{"content":"repeat"}]}`)
	now = now.Add(2 * time.Second)
	hist.Prune()
	raw := "event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"id\":\"B\"}}\n\n" + wireDelta(engine.Claude, 0, token) + "event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n"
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
	a.FlowFinished(f, int64(len(out)), true)
	if _, ok, _ := hist.Load(t.Context(), scope, "B"); !ok {
		t.Fatal("missing descendant")
	}
}

// The final event confirms only restorations the client fully received.
func TestStreamConfirmsWrittenRestorations(t *testing.T) {
	a, rec := recordedAddon(t)
	flow, tok := streamTurn(t, a, engine.OpenAIChat)
	first, second := wireDelta(engine.OpenAIChat, 0, tok), wireDelta(engine.OpenAIChat, 1, tok)
	flow.Response = &proxy.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"text/event-stream"}}}
	a.Responseheaders(flow)
	flow.Stream = true
	out, err := io.ReadAll(a.StreamResponseModifier(flow, strings.NewReader(first+second)))
	if err != nil {
		t.Fatal(err)
	}
	written := len(wireDelta(engine.OpenAIChat, 0, "lab.test"))
	a.FlowFinished(flow, int64(written), false)
	ev := rec.event(t, flow)
	var restored []engine.Finding
	for _, f := range ev.Findings {
		if f.Direction == "response" {
			restored = append(restored, f)
		}
	}
	if !ev.ConfirmationKnown || ev.ConfirmedThrough != uint64(written) || ev.ResponseFindings != 2 || len(restored) != 1 || len(out) <= written {
		data, _ := json.Marshal(ev)
		t.Fatalf("confirmation: %s", data)
	}
}
