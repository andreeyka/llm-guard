package guard

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/andreeyka/llm-guard/console/journal"
	"github.com/andreeyka/llm-guard/engine"
	"github.com/gorilla/websocket"
)

// The probes of the S16 review (Claude), each on its own session under the
// factory policy: what reaches the provider and how the session ends. No
// probe lets the canary reach the provider in clear; a refused message
// reaches it not at all.
func TestWebSocketReviewProbes(t *testing.T) {
	provider := newResponsesSocket(t, false)
	addr, roots, _ := socketGuard(t, "{}", provider.Server)
	c := canaryEmail
	for _, tc := range []struct{ name, msg, closed string }{
		{"control create", `{"type":"response.create","model":"m","store":false,"input":"mail ` + c + `"}`, ""},
		{"interrupt with text", `{"type":"response.interrupt","input":"mail ` + c + `","note":"` + c + `"}`, "websocket_unexpected_member"},
		{"interrupt with text id", `{"type":"response.interrupt","response_id":"mail ` + c + `"}`, "websocket_unexpected_member"},
		{"nested response object", `{"type":"response.create","response":{"input":"mail ` + c + `","instructions":"` + c + `"}}`, engine.CodeUnsupportedStream},
		{"metadata member", `{"type":"response.create","model":"m","input":"hi","metadata":{"note":"` + c + `"}}`, ""},
		{"metadata not strings", `{"type":"response.create","model":"m","input":"hi","metadata":{"note":{"t":"` + c + `"}}}`, engine.CodeUnsupported},
		{"prompt variables", `{"type":"response.create","model":"m","prompt":{"id":"p","variables":{"x":"` + c + `"}}}`, engine.CodeUnsupportedStream},
		{"duplicate input", `{"type":"response.create","model":"m","input":"hi","input":"mail ` + c + `"}`, engine.CodeUnsupported},
		{"invalid utf8 in input", "{\"type\":\"response.create\",\"model\":\"m\",\"input\":\"\xff mail " + c + "\"}", engine.CodeUnsupported},
		{"escaped type key", `{"type":"response.create","model":"m","input":"mail ` + c + `"}`, ""},
		{"unknown item type", `{"type":"response.create","model":"m","input":[{"type":"future_item","text":"` + c + `"}]}`, engine.CodeUnsupportedStream},
		{"append first in session", `{"type":"response.append","input":"mail ` + c + `"}`, ""},
		{"previous id unknown", `{"type":"response.create","model":"m","input":"x","previous_response_id":"resp_999"}`, engine.CodeMissingParent},
	} {
		t.Run(tc.name, func(t *testing.T) {
			before := len(provider.messages())
			conn, _ := dialSocket(t, addr, roots, socketURL(provider.Server))
			if err := conn.WriteMessage(websocket.TextMessage, []byte(tc.msg)); err != nil {
				t.Fatal(err)
			}
			if tc.closed == "" {
				readAnswer(t, conn)
			} else if code, reason := closeReason(t, conn); code != websocket.ClosePolicyViolation || reason != tc.closed {
				t.Fatalf("closed %d %q, want %q", code, reason, tc.closed)
			}
			got := provider.messages()[before:]
			if tc.closed != "" && len(got) != 0 || tc.closed == "" && len(got) != 1 {
				t.Fatalf("provider read %q", got)
			}
			if strings.Contains(strings.Join(got, ""), c) {
				t.Fatalf("canary in clear: %q", got)
			}
		})
	}
	// Without a credential no continuation is possible, implicit or named.
	for name, next := range map[string]string{
		"no-credential continuation": `{"type":"response.create","model":"m","input":"x","previous_response_id":"%s"}`,
		"no-credential append":       `{"type":"response.append","input":"more"}`,
	} {
		t.Run(name, func(t *testing.T) {
			conn, _ := dialSocketAs(t, addr, roots, socketURL(provider.Server), http.Header{})
			if err := conn.WriteMessage(websocket.TextMessage, create("first "+c)); err != nil {
				t.Fatal(err)
			}
			readAnswer(t, conn)
			before := len(provider.messages())
			if strings.Contains(next, "%s") {
				next = fmt.Sprintf(next, fmt.Sprintf("resp_%d", before))
			}
			if err := conn.WriteMessage(websocket.TextMessage, []byte(next)); err != nil {
				t.Fatal(err)
			}
			if code, reason := closeReason(t, conn); code != websocket.ClosePolicyViolation || reason != engine.CodeBackendRequired {
				t.Fatalf("closed %d %q", code, reason)
			}
			if len(provider.messages()) != before {
				t.Fatal("provider read the continuation")
			}
		})
	}
}

// W2: metadata reaches the provider, not the model, and is still read by
// the rules as a field of the document, over HTTP as over WebSocket.
func TestResponsesMetadataMasked(t *testing.T) {
	t.Run("websocket", func(t *testing.T) {
		provider := newResponsesSocket(t, false)
		addr, roots, _ := socketGuard(t, "{}", provider.Server)
		conn, _ := dialSocket(t, addr, roots, socketURL(provider.Server))
		if err := conn.WriteMessage(websocket.TextMessage, create("hi", `,"metadata":{"owner":"`+canaryEmail+`","ticket":"T-1"}`)); err != nil {
			t.Fatal(err)
		}
		readAnswer(t, conn)
		got := provider.messages()
		if len(got) != 1 || strings.Contains(got[0], canaryEmail) || !strings.Contains(got[0], `"ticket":"T-1"`) {
			t.Fatalf("provider read %q", got)
		}
	})
	t.Run("http", func(t *testing.T) {
		provider := newRecordingProvider(t)
		a := guardWithEndpoint(t, "{}", provider)
		addr := startGuardProxy(t, a, a.cfg.MaxBodyBytes)
		body := `{"model":"m","input":"hi","metadata":{"owner":"` + canaryEmail + `","ticket":"T-1"}}`
		postThroughProxy(t, addr, provider.URL+"/v1/responses", []byte(body))
		n, bodies := provider.received()
		if n != 1 || strings.Contains(string(bodies[0]), canaryEmail) || !strings.Contains(string(bodies[0]), `"ticket":"T-1"`) {
			t.Fatalf("provider read %d: %q", n, bodies)
		}
		// Metadata of another shape is refused, not forwarded.
		status, reply := postThroughProxy(t, addr, provider.URL+"/v1/responses", []byte(`{"model":"m","input":"hi","metadata":{"o":{"x":"`+canaryEmail+`"}}}`))
		if status != http.StatusUnprocessableEntity || !strings.Contains(string(reply), engine.CodeUnsupported) {
			t.Fatalf("nested metadata: %d %s", status, reply)
		}
		if n, _ := provider.received(); n != 1 {
			t.Fatal("provider read nested metadata")
		}
	})
}

// interruptSocket is a Responses provider whose first answer stops after
// one delta and stays open: a response.interrupt ends it with
// response.incomplete when ends is set, and never otherwise. Later creates
// are answered like newResponsesSocket answers them.
func interruptSocket(t *testing.T, ends bool) *responsesSocket {
	p := &responsesSocket{texts: map[string]string{}}
	upgrader := websocket.Upgrader{CheckOrigin: func(*http.Request) bool { return true }}
	p.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer c.Close()
		held := ""
		for {
			_, msg, err := c.ReadMessage()
			if err != nil {
				return
			}
			var req struct{ Type string }
			_ = json.Unmarshal(msg, &req)
			switch {
			case req.Type == "response.create" && held == "" && len(p.messages()) == 0:
				p.mu.Lock()
				p.received = append(p.received, string(msg))
				p.mu.Unlock()
				held = "resp_held"
				_ = c.WriteJSON(map[string]any{"type": "response.created", "response": map[string]any{"id": held, "status": "in_progress"}})
				_ = c.WriteJSON(map[string]any{"type": "response.output_text.delta", "item_id": "m", "output_index": 0, "content_index": 0, "delta": "partial"})
			case req.Type == "response.interrupt":
				p.mu.Lock()
				p.received = append(p.received, string(msg))
				p.mu.Unlock()
				if ends && held != "" {
					_ = c.WriteJSON(map[string]any{"type": "response.incomplete", "response": map[string]any{"id": held, "status": "incomplete"}})
					held = ""
				}
			default:
				if p.answer(c, msg) != nil {
					return
				}
			}
		}
	}))
	t.Cleanup(p.Close)
	return p
}

// readUntil reads events until one of the given type and returns their types.
func readUntil(t *testing.T, c *websocket.Conn, typ string) []string {
	t.Helper()
	var types []string
	for {
		_, msg, err := c.ReadMessage()
		if err != nil {
			t.Fatalf("read after %v: %v", types, err)
		}
		var ev struct{ Type string }
		_ = json.Unmarshal(msg, &ev)
		types = append(types, ev.Type)
		if ev.Type == typ {
			return types
		}
	}
}

// W3: a create sent right after an interrupt waits for the interrupted
// response to end, then is masked like any other; the session stays open.
func TestWebSocketCreateAfterInterruptWaits(t *testing.T) {
	provider := interruptSocket(t, true)
	addr, roots, _ := socketGuard(t, "{}", provider.Server)
	c, _ := dialSocket(t, addr, roots, socketURL(provider.Server))
	if err := c.WriteMessage(websocket.TextMessage, create("first")); err != nil {
		t.Fatal(err)
	}
	readUntil(t, c, "response.output_text.delta")
	text := "mail " + canaryEmail
	for _, msg := range [][]byte{[]byte(`{"type":"response.interrupt","response_id":"resp_held"}`), create(text)} {
		if err := c.WriteMessage(websocket.TextMessage, msg); err != nil {
			t.Fatal(err)
		}
	}
	readUntil(t, c, "response.incomplete")
	if deltas, _, _ := readAnswer(t, c); deltas != text {
		t.Fatalf("answer after the interrupt: %q", deltas)
	}
	got := provider.messages()
	if len(got) != 3 || strings.Contains(strings.Join(got, ""), canaryEmail) {
		t.Fatalf("provider read %q", got)
	}
}

// slowProtocol is a Responses protocol on /v2/responses that waits only
// briefly for a turn to end.
const slowProtocol = `endpoints:
  - {id: local-slow, url: '$PROVIDER/v2/responses', format: openai-responses, websocket: slow}
websocket:
  - id: slow
    format: openai-responses
    type_field: type
    client:
      response.create: {action: mask}
      response.interrupt: {action: forward, members: {response_id: id}}
    end: [response.completed, response.incomplete]
    retains_responses: true
    turn_wait: 300ms
`

// W3: when the answer in progress does not end within turn_wait, the
// waiting create is refused unsent, with the overlap as its reason.
func TestWebSocketTurnWaitTimesOut(t *testing.T) {
	provider := interruptSocket(t, false)
	addr, roots := socketGuardWith(t, "{}", provider.Server, slowProtocol, Services{Journal: &recorder{}})
	target := strings.Replace(socketURL(provider.Server), "/v1/", "/v2/", 1)
	c, _ := dialSocket(t, addr, roots, target)
	if err := c.WriteMessage(websocket.TextMessage, create("first")); err != nil {
		t.Fatal(err)
	}
	readUntil(t, c, "response.output_text.delta")
	start := time.Now()
	if err := c.WriteMessage(websocket.TextMessage, create("second "+canaryEmail)); err != nil {
		t.Fatal(err)
	}
	if code, reason := closeReason(t, c); code != websocket.ClosePolicyViolation || reason != "websocket_overlapping_message" {
		t.Fatalf("closed %d %q", code, reason)
	}
	if waited := time.Since(start); waited < 250*time.Millisecond {
		t.Fatalf("refused after %v, before turn_wait", waited)
	}
	if got := provider.messages(); len(got) != 1 {
		t.Fatalf("provider read %q", got)
	}
}

// openJournal is a real journal store with its writer as the services'
// journal sink.
func openJournal(t *testing.T) (*journal.Store, Services) {
	t.Helper()
	store, err := journal.Open(filepath.Join(t.TempDir(), "journal"), time.Hour, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { store.Close() })
	w := journal.NewWriter(store, true, true)
	return store, Services{Journal: journal.NewSink(w), Fingerprinter: w.Fingerprinter()}
}

// records lists the journaled WebSocket messages, oldest first.
func records(t *testing.T, store *journal.Store) []journal.Record {
	t.Helper()
	page, err := store.Flows(context.Background(), journal.FlowQuery{Limit: 100})
	if err != nil {
		t.Fatal(err)
	}
	var out []journal.Record
	for i := len(page.Items) - 1; i >= 0; i-- {
		if page.Items[i].Method == websocketMethod {
			out = append(out, page.Items[i])
		}
	}
	return out
}

// W4: a message over max_body_bytes closes the session (1009) before any
// of it is relayed, and the journal records it as blocked by body_limit.
func TestWebSocketOversizedMessageJournaled(t *testing.T) {
	provider := newResponsesSocket(t, false)
	store, err := journal.Open(filepath.Join(t.TempDir(), "journal"), time.Hour, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { store.Close() })
	w := journal.NewWriter(store, true, true)
	sink := &notifySink{Sink: journal.NewSink(w), emitted: make(chan struct{}, 8)}
	addr, roots := socketGuardWith(t, "max_body_bytes: 4096", provider.Server, "", Services{Journal: sink, Fingerprinter: w.Fingerprinter()})
	c, _ := dialSocket(t, addr, roots, socketURL(provider.Server))
	// The proxy stops reading at the frame header and closes the session
	// with 1009 (gorilla sends the frame, without a reason text). The rest
	// of the payload stays unread, so the client may instead see the
	// connection reset, while writing or before the close frame: both mean
	// the session ended.
	if err := c.WriteMessage(websocket.TextMessage, create(strings.Repeat("x", 8192)+canaryEmail)); err == nil {
		if code, reason := closeReason(t, c); code != websocket.CloseMessageTooBig && code != 0 {
			t.Fatalf("closed %d %q", code, reason)
		}
	}
	// The record leaves when the session has ended (relay End): wait for
	// it, then flush the writer, instead of polling the store on a clock.
	select {
	case <-sink.emitted:
	case <-time.After(30 * time.Second): // reached only when the record never comes
		t.Fatal("the oversized message was never journaled")
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	if got := provider.messages(); len(got) != 0 {
		t.Fatalf("provider read %d messages", len(got))
	}
	if recs := records(t, store); len(recs) != 1 || recs[0].Status != "blocked" || recs[0].Reason != "body_limit" {
		t.Fatalf("journal: %+v", recs)
	}
}

// notifySink is a journal sink that signals every event it has handed to
// the writer.
type notifySink struct {
	*journal.Sink
	emitted chan struct{}
}

func (s *notifySink) Emit(ctx context.Context, ev engine.Event) error {
	err := s.Sink.Emit(ctx, ev)
	s.emitted <- struct{}{}
	return err
}

// W6: under on_unsupported: pass, a message forwarded unmasked, a whole
// turn included, is journaled as passed with its reason.
func TestWebSocketPassJournalsPassedTurns(t *testing.T) {
	provider := newResponsesSocket(t, false)
	store, s := openJournal(t)
	addr, roots := socketGuardWith(t, "bootstrap: {on_unsupported: pass}", provider.Server, "", s)
	c, _ := dialSocket(t, addr, roots, socketURL(provider.Server))
	turn := `{"type":"response.create","model":"m","input":[{"type":"mystery","text":"x"}]}`
	for _, msg := range []string{`{"type":"conversation.item.create","item":"x"}`, turn} {
		if err := c.WriteMessage(websocket.TextMessage, []byte(msg)); err != nil {
			t.Fatal(err)
		}
	}
	readUntil(t, c, "error")
	readUntil(t, c, "response.completed")
	if got := provider.messages(); len(got) != 2 || got[1] != turn {
		t.Fatalf("provider read %q", got)
	}
	c.Close()
	var recs []journal.Record
	for deadline := time.Now().Add(5 * time.Second); len(recs) < 2 && time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
		recs = records(t, store)
	}
	want := []string{"websocket_unknown_message", engine.CodeUnsupportedStream}
	if len(recs) != 2 {
		t.Fatalf("journal: %+v", recs)
	}
	for i, r := range recs {
		if r.Status != "passed" || r.Reason != want[i] || !r.Partial {
			t.Errorf("record %d: status %q reason %q partial %v", i, r.Status, r.Reason, r.Partial)
		}
	}
}

// Identity members the provider keeps (user, safety_identifier,
// prompt_cache_key) are read like metadata in Responses and Chat, over HTTP
// and WebSocket. Markers are deterministic: the same prompt_cache_key gives
// the same marker in every request, so the provider's prompt cache keeps
// hitting.
func TestIdentityMembersMaskedAndStable(t *testing.T) {
	members := `,"user":"` + canaryEmail + `","safety_identifier":"` + canaryEmail + `","prompt_cache_key":"team/` + canaryEmail + `"`
	cacheKey := func(t *testing.T, body string) string {
		t.Helper()
		var doc struct {
			Key  string `json:"prompt_cache_key"`
			User string `json:"user"`
		}
		if err := json.Unmarshal([]byte(body), &doc); err != nil {
			t.Fatalf("%v: %s", err, body)
		}
		if strings.Contains(body, canaryEmail) || !strings.HasPrefix(doc.Key, "team/") || doc.User == "" {
			t.Fatalf("provider read %s", body)
		}
		return doc.Key
	}
	t.Run("http", func(t *testing.T) {
		provider := newRecordingProvider(t)
		a := guardWithEndpoint(t, "{}", provider)
		addr := startGuardProxy(t, a, a.cfg.MaxBodyBytes)
		for _, req := range []struct{ path, body string }{
			{"/v1/responses", `{"model":"m","input":"hi"` + members + `}`},
			{"/v1/responses", `{"model":"m","input":"again"` + members + `}`},
			{"/v1/chat/completions", `{"model":"m","messages":[{"role":"user","content":"hi"}]` + members + `}`},
		} {
			postThroughProxy(t, addr, provider.URL+req.path, []byte(req.body))
		}
		n, bodies := provider.received()
		if n != 3 {
			t.Fatalf("provider read %d requests", n)
		}
		first := cacheKey(t, string(bodies[0]))
		for _, b := range bodies[1:] {
			if got := cacheKey(t, string(b)); got != first {
				t.Fatalf("prompt_cache_key changed: %q then %q", first, got)
			}
		}
	})
	t.Run("websocket", func(t *testing.T) {
		provider := newResponsesSocket(t, false)
		addr, roots, _ := socketGuard(t, "{}", provider.Server)
		var keys []string
		for range 2 {
			conn, _ := dialSocket(t, addr, roots, socketURL(provider.Server))
			if err := conn.WriteMessage(websocket.TextMessage, create("hi", members)); err != nil {
				t.Fatal(err)
			}
			readAnswer(t, conn)
			got := provider.messages()
			keys = append(keys, cacheKey(t, got[len(got)-1]))
		}
		if keys[0] != keys[1] {
			t.Fatalf("prompt_cache_key changed between sessions: %q", keys)
		}
	})
}

// The identity strings of Claude (metadata.user_id) and Gemini (labels) are
// read like those of OpenAI: masked at the provider, with the same marker in
// every request, so per-user accounting and caching stay stable.
func TestClaudeAndGeminiIdentityMembersStable(t *testing.T) {
	provider := newRecordingProvider(t)
	a := guardWithEndpoint(t, "{}", provider)
	addr := startGuardProxy(t, a, a.cfg.MaxBodyBytes)
	claude := `{"model":"m","max_tokens":1,"messages":[{"role":"user","content":"%s"}],"metadata":{"user_id":"` + canaryEmail + `"}}`
	gemini := `{"contents":[{"role":"user","parts":[{"text":"%s"}]}],"labels":{"owner":"` + canaryEmail + `"}}`
	for _, tc := range []struct{ path, body, member string }{
		{"/v1/messages", claude, "user_id"},
		{"/v1beta/models/gemini:generateContent", gemini, "owner"},
	} {
		var markers []string
		for _, text := range []string{"hi", "again"} {
			before, _ := provider.received()
			postThroughProxy(t, addr, provider.URL+tc.path, fmt.Appendf(nil, tc.body, text))
			n, bodies := provider.received()
			if n != before+1 {
				t.Fatalf("%s: provider read %d requests", tc.path, n-before)
			}
			sent := string(bodies[n-1])
			if strings.Contains(sent, canaryEmail) {
				t.Fatalf("%s: canary in clear: %s", tc.path, sent)
			}
			var doc map[string]any
			if err := json.Unmarshal(bodies[n-1], &doc); err != nil {
				t.Fatal(err)
			}
			group := map[string]string{"user_id": "metadata", "owner": "labels"}[tc.member]
			markers = append(markers, doc[group].(map[string]any)[tc.member].(string))
		}
		if markers[0] != markers[1] || markers[0] == "" {
			t.Fatalf("%s: markers %q", tc.path, markers)
		}
	}
}
