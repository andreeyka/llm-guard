package guard

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/iotest"
	"time"

	"github.com/andreeyka/llm-guard/console/journal"
	"github.com/andreeyka/llm-guard/console/rulesmgr"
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

func TestStreamResponseCodings(t *testing.T) {
	for _, coding := range []string{"GZIP", "DEFLATE", "gzip, br", "multiple"} {
		t.Run(coding, func(t *testing.T) {
			a, _ := fixtureAddon(t)
			f, token := streamTurn(t, a, engine.OpenAIChat)
			raw := []byte(wireDelta(engine.OpenAIChat, 0, token))
			wire := rawDeflate(t, raw)
			if coding == "GZIP" {
				var err error
				wire, err = encode(raw, []string{"gzip"})
				if err != nil {
					t.Fatal(err)
				}
			}
			if coding == "gzip, br" || coding == "multiple" {
				var err error
				wire, err = encode(raw, []string{"gzip", "br"})
				if err != nil {
					t.Fatal(err)
				}
			}
			f.Response = &proxy.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"text/event-stream"}, "Content-Encoding": {coding}}}
			if coding == "multiple" {
				f.Response.Header["Content-Encoding"] = []string{"identity, GZIP", "BR"}
			}
			a.Responseheaders(f)
			out, err := io.ReadAll(a.StreamResponseModifier(f, bytes.NewReader(wire)))
			if err != nil || string(out) != wireDelta(engine.OpenAIChat, 0, "lab.test") {
				t.Fatalf("output=%q err=%v", out, err)
			}
			if f.Response.Header.Get("Content-Encoding") != "" {
				t.Fatal("coding not removed")
			}
			a.FlowFinished(f, int64(len(out)), true)
		})
	}
}

func TestVertexStreamRawPredictStreaming(t *testing.T) {
	a, _ := fixtureAddon(t)
	f := flowFor("/v1/projects/p/locations/l/publishers/anthropic/models/claude:streamRawPredict", `{"messages":[{"role":"user","content":"ada@lab.test"}]}`)
	f.Request.URL.Host = "us-central1-aiplatform.googleapis.com"
	a.Requestheaders(f)
	a.Request(f)
	if f.Response != nil {
		t.Fatalf("refused: %s", f.Response.Body)
	}
	token := markerIn(t, string(f.Request.Body), "domain")
	f.Response = &proxy.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"text/event-stream"}}}
	a.Responseheaders(f)
	r := a.StreamResponseModifier(f, strings.NewReader(wireDelta(engine.Claude, 0, token)))
	if r == nil {
		t.Fatalf("stream refused: %s", f.Response.Body)
	}
	out, err := io.ReadAll(r)
	if err != nil || string(out) != wireDelta(engine.Claude, 0, "lab.test") {
		t.Fatalf("output=%q err=%v", out, err)
	}
	a.FlowFinished(f, int64(len(out)), true)
}

func TestStreamResponseCodingFailureKeepsWire(t *testing.T) {
	for _, cs := range [][]string{{"compress"}, {"gzip"}, {"gzip", "br"}} {
		a, _ := fixtureAddon(t)
		f, _ := streamTurn(t, a, engine.OpenAIChat)
		wire := []byte("not a gzip header, with unread trailing bytes")
		if len(cs) == 2 {
			var err error
			wire, err = encode(wire, []string{"br"})
			if err != nil {
				t.Fatal(err)
			}
		}
		f.Response = &proxy.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"text/event-stream"}, "Content-Encoding": {strings.Join(cs, ", ")}}}
		header := f.Response.Header.Clone()
		a.Responseheaders(f)
		out, err := io.ReadAll(a.StreamResponseModifier(f, iotest.OneByteReader(bytes.NewReader(wire))))
		if err != nil || !bytes.Equal(out, wire) || f.Response.Header.Get("Content-Encoding") != header.Get("Content-Encoding") || a.flow(f).reason != "unsupported_stream_encoding" {
			t.Fatalf("%v: output=%q error=%v header=%v", cs, out, err, f.Response.Header)
		}
		a.FlowFinished(f, int64(len(out)), true)
	}
}

func TestCustomStreamRequiresRegistryFlag(t *testing.T) {
	for _, flag := range []string{"", ", stream: false", ", stream: true"} {
		t.Run(flag, func(t *testing.T) {
			dir := t.TempDir()
			const path = "/team/models/demo:streamGenerateContent"
			doc := "endpoints:\n  - {id: custom-stream, url: 'https://custom.test" + path + "', format: gemini" + flag + "}\n"
			if err := os.WriteFile(filepath.Join(dir, "custom.yaml"), []byte(doc), 0600); err != nil {
				t.Fatal(err)
			}
			m, err := rulesmgr.NewWithEndpoints(t.TempDir(), false, dir, false)
			if err != nil {
				t.Fatal(err)
			}
			a := newAddon(t, fixtureConfig(t), m, Services{State: memoryStore(t, nil)})
			f := flowFor(path, streamRequests[engine.Gemini][1])
			f.Request.URL.Host = "custom.test"
			a.Requestheaders(f)
			a.Request(f)
			if f.Response != nil {
				t.Fatalf("request refused: %s", f.Response.Body)
			}
			token := markerIn(t, string(f.Request.Body), "domain")
			f.Response = &proxy.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"text/event-stream"}}}
			a.Responseheaders(f)
			r := a.StreamResponseModifier(f, strings.NewReader(wireDelta(engine.Gemini, 0, token)))
			if flag != ", stream: true" {
				if r != nil || f.Response.StatusCode != 502 || string(f.Response.Body) != `{"reason":"unsupported_stream"}` {
					t.Fatalf("reader=%T response=%+v", r, f.Response)
				}
				a.FlowFinished(f, int64(len(f.Response.Body)), true)
				return
			}
			if r == nil {
				t.Fatalf("stream refused: %+v", f.Response)
			}
			out, err := io.ReadAll(r)
			if err != nil || string(out) != wireDelta(engine.Gemini, 0, "lab.test") {
				t.Fatalf("output=%q error=%v", out, err)
			}
			a.FlowFinished(f, int64(len(out)), true)
		})
	}
}

func TestAutoEndpointInheritsCompatibleStream(t *testing.T) {
	dir := t.TempDir()
	doc := "endpoints:\n  - {id: corp, url: 'https://corp.test/v1beta/models/*', format: auto}\n"
	if err := os.WriteFile(filepath.Join(dir, "corp.yaml"), []byte(doc), 0600); err != nil {
		t.Fatal(err)
	}
	m, err := rulesmgr.NewWithEndpoints(t.TempDir(), false, dir, false)
	if err != nil {
		t.Fatal(err)
	}
	a := newAddon(t, fixtureConfig(t), m, Services{State: memoryStore(t, nil)})
	f := flowFor(streamRequests[engine.Gemini][0], streamRequests[engine.Gemini][1])
	f.Request.URL.Host = "corp.test"
	a.Requestheaders(f)
	a.Request(f)
	if f.Response != nil {
		t.Fatalf("request refused: %s", f.Response.Body)
	}
	token := markerIn(t, string(f.Request.Body), "domain")
	f.Response = &proxy.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"text/event-stream"}}}
	a.Responseheaders(f)
	r := a.StreamResponseModifier(f, strings.NewReader(wireDelta(engine.Gemini, 0, token)))
	if r == nil || f.Response.StatusCode != 200 {
		t.Fatalf("stream refused: %+v", f.Response)
	}
	out, err := io.ReadAll(r)
	if err != nil || string(out) != wireDelta(engine.Gemini, 0, "lab.test") {
		t.Fatalf("output=%q error=%v", out, err)
	}
	a.FlowFinished(f, int64(len(out)), true)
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
	zipped, e := encode([]byte(raw), []string{"gzip"})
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

func TestStreamStartFaultReturns502(t *testing.T) {
	store, err := journal.Open(filepath.Join(t.TempDir(), "journal"), time.Hour, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	w := journal.NewWriter(store, true, true)
	defer w.Close()
	a := journaled(t, nil, w, true, true)
	f := startTurn(a, "/v1/chat/completions", `{"messages":[{"role":"user","content":"ada@lab.test"}]}`)
	f.Response = &proxy.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"text/event-stream"}}}
	a.Responseheaders(f)
	r := a.StreamResponseModifier(f, strings.NewReader("data: secret\n\n"))
	if r != nil || f.Response.StatusCode != 502 || !strings.Contains(string(f.Response.Body), engine.CodeUnsupportedStream) {
		t.Fatalf("reader=%T response=%+v", r, f.Response)
	}
	a.FlowFinished(f, int64(len(f.Response.Body)), true)
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	record, err := store.Flow(t.Context(), f.Id.String())
	if err != nil || record.Reason != engine.CodeUnsupportedStream {
		t.Fatalf("journal reason=%q err=%v", record.Reason, err)
	}
}

type abortStreamAddon struct{ *Addon }

func (a *abortStreamAddon) StreamResponseModifier(f *proxy.Flow, r io.Reader) io.Reader {
	out := a.Addon.StreamResponseModifier(f, r)
	if s, ok := out.(*engineStream); ok {
		return &abortAfterRead{s: s}
	}
	return out
}

type abortAfterRead struct {
	s         *engineStream
	delivered bool
}

func (r *abortAfterRead) Read(p []byte) (int, error) {
	if r.delivered {
		r.s.take(r.s.stream.Finish(withFlow(r.s.fl.ctx, r.s.fl), engine.StreamEnd{Kind: engine.DeadlineExceeded}))
	}
	n, e := r.s.Read(p)
	if n > 0 {
		r.delivered = true
	}
	return n, e
}

func TestStreamAbortBreaksTransport(t *testing.T) {
	release := make(chan struct{})
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.Copy(io.Discard, r.Body)
		w.Header().Set("Content-Type", "text/event-stream")
		io.WriteString(w, wireDelta(engine.OpenAIResponses, 0, "hello"))
		w.(http.Flusher).Flush()
		<-release
	}))
	defer s.Close()
	defer close(release)
	a := guardWithEndpoint(t, "{}", &recordingProvider{Server: s})
	addr := startGuardProxy(t, &abortStreamAddon{a}, 1<<20)
	u, _ := url.Parse("http://" + addr)
	tr := &http.Transport{Proxy: http.ProxyURL(u)}
	defer tr.CloseIdleConnections()
	resp, e := testClient(t, tr).Post(s.URL+"/v1/responses", "application/json", strings.NewReader(`{"input":"ada@lab.test","stream":true}`))
	if e != nil {
		t.Fatal(e)
	}
	b, e := io.ReadAll(resp.Body)
	resp.Body.Close()
	if len(b) == 0 || e == nil {
		t.Fatalf("body=%q error=%v", b, e)
	}
}

func TestStreamStartFaultWireReturns502(t *testing.T) {
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.Copy(io.Discard, r.Body)
		w.Header().Set("Content-Type", "text/event-stream")
		io.WriteString(w, "data: secret\n\n")
	}))
	defer s.Close()
	a := guardWithEndpoint(t, "{}", &recordingProvider{Server: s})
	addr := startGuardProxy(t, a, 1<<20)
	status, b := postThroughProxy(t, addr, s.URL+"/v1/responses", []byte(`{"input":"ada@lab.test"}`))
	var reason struct {
		Reason string `json:"reason"`
	}
	err := json.Unmarshal(b, &reason)
	if status != 502 || err != nil || reason.Reason != engine.CodeUnsupportedStream {
		t.Fatalf("status=%d body=%q err=%v", status, b, err)
	}
}
