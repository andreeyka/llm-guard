package guard

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/andreeyka/llm-guard/console/rulesmgr"
	"github.com/andreeyka/llm-guard/engine"
	"github.com/gorilla/websocket"
	"llm-guard/internal/config"
)

// responsesSocket is a real Responses WebSocket provider. Every
// response.create is answered by the events of one response that echoes the
// request's input text, cut into deltas of a few bytes, so a marker always
// spans events. A continuation echoes the text of the response it continues.
type responsesSocket struct {
	*httptest.Server
	mu       sync.Mutex
	received []string          // every data message, as the provider read it
	texts    map[string]string // response ID → echoed text
}

func newResponsesSocket(t *testing.T, secure bool) *responsesSocket {
	p := &responsesSocket{texts: map[string]string{}}
	upgrader := websocket.Upgrader{CheckOrigin: func(*http.Request) bool { return true }}
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer c.Close()
		for {
			_, msg, err := c.ReadMessage()
			if err != nil {
				return
			}
			if p.answer(c, msg) != nil {
				return
			}
		}
	})
	if secure {
		p.Server = httptest.NewTLSServer(handler)
	} else {
		p.Server = httptest.NewServer(handler)
	}
	t.Cleanup(p.Close)
	return p
}

func (p *responsesSocket) messages() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]string(nil), p.received...)
}

func (p *responsesSocket) answer(c *websocket.Conn, msg []byte) error {
	var req struct {
		Type     string `json:"type"`
		Input    string `json:"input"`
		Previous string `json:"previous_response_id"`
	}
	_ = json.Unmarshal(msg, &req)
	p.mu.Lock()
	p.received = append(p.received, string(msg))
	n := len(p.received)
	text := req.Input
	if req.Previous != "" {
		text = p.texts[req.Previous]
	}
	id := fmt.Sprintf("resp_%d", n)
	p.texts[id] = text
	p.mu.Unlock()
	if req.Type == "response.append" {
		// A gateway (CPA) continues the session's last response.
		text = p.texts[fmt.Sprintf("resp_%d", n-1)]
		p.texts[id] = text
	}
	if req.Type != "response.create" && req.Type != "response.append" {
		return c.WriteJSON(map[string]any{"type": "error", "error": map[string]any{"message": "unexpected " + req.Type}})
	}
	events := []any{map[string]any{"type": "response.created", "response": map[string]any{"id": id, "status": "in_progress"}}}
	for i := 0; i < len(text); i += 5 {
		events = append(events, map[string]any{"type": "response.output_text.delta", "item_id": "msg_" + id, "output_index": 0,
			"content_index": 0, "delta": text[i:min(i+5, len(text))]})
	}
	events = append(events,
		map[string]any{"type": "response.output_text.done", "item_id": "msg_" + id, "output_index": 0, "content_index": 0, "text": text},
		map[string]any{"type": "response.completed", "response": map[string]any{"id": id, "status": "completed", "output": []any{
			map[string]any{"type": "message", "id": "msg_" + id, "role": "assistant", "content": []any{map[string]any{"type": "output_text", "text": text}}}}}})
	for _, e := range events {
		if err := c.WriteJSON(e); err != nil {
			return err
		}
	}
	return nil
}

// socketGuard registers /v1/responses of the provider with the Responses
// WebSocket protocol and serves the guard, with a recorded journal, on a
// real proxy listener.
func socketGuard(t *testing.T, source string, provider *httptest.Server) (string, *x509.CertPool, *recorder) {
	t.Helper()
	rec := &recorder{}
	addr, roots := socketGuardWith(t, source, provider, "", Services{Journal: rec})
	return addr, roots, rec
}

// socketGuardWith adds extra to the registry layer of the provider and
// journals to the services' journal.
func socketGuardWith(t *testing.T, source string, provider *httptest.Server, extra string, s Services) (string, *x509.CertPool) {
	t.Helper()
	cfg, err := config.Read(strings.NewReader(source))
	if err != nil {
		t.Fatal(err)
	}
	cfg.TrustedClient = "tester"
	return socketGuardConfig(t, cfg, provider, extra, s)
}

// socketGuardConfig serves the guard of a ready configuration, its trusted
// client as it is, with the provider's socket registered.
func socketGuardConfig(t *testing.T, cfg config.Config, provider *httptest.Server, extra string, s Services) (string, *x509.CertPool) {
	t.Helper()
	dir := t.TempDir()
	entry := fmt.Sprintf("endpoints:\n  - {id: local-responses, url: '%s/v1/responses', format: openai-responses, websocket: openai-responses}\n", provider.URL)
	if err := os.WriteFile(filepath.Join(dir, "local.yaml"), []byte(entry), 0o600); err != nil {
		t.Fatal(err)
	}
	if extra != "" {
		if err := os.WriteFile(filepath.Join(dir, "extra.yaml"), []byte(strings.ReplaceAll(extra, "$PROVIDER", provider.URL)), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	m, err := rulesmgr.NewWithEndpoints(t.TempDir(), false, dir, false)
	if err != nil {
		t.Fatal(err)
	}
	s.State, s.Capture = memoryStore(t, nil), JournalCapture(true, true)
	a := newAddon(t, cfg, m, s)
	ca := t.TempDir()
	addr := startGuardProxyCA(t, a, a.cfg.MaxBodyBytes, ca)
	raw, err := os.ReadFile(filepath.Join(ca, "mitmproxy-ca-cert.pem"))
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(raw)
	mitm, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(mitm)
	trustForTest(mitm)
	if provider.TLS != nil {
		trustForTest(provider.Certificate())
	}
	return addr, roots
}

// socketURL is the provider's Responses socket over ws or wss.
func socketURL(p *httptest.Server) string {
	u, _ := url.Parse(p.URL)
	u.Scheme = map[string]string{"http": "ws", "https": "wss"}[u.Scheme]
	u.Path = "/v1/responses"
	return u.String()
}

// dialSocket opens a session with the provider credential of the tests:
// history is bound to it.
func dialSocket(t *testing.T, addr string, roots *x509.CertPool, target string, edit ...func(*websocket.Dialer)) (*websocket.Conn, *http.Response) {
	t.Helper()
	return dialSocketAs(t, addr, roots, target, http.Header{"Authorization": {"Bearer ws-test"}}, edit...)
}

func dialSocketAs(t *testing.T, addr string, roots *x509.CertPool, target string, header http.Header, edit ...func(*websocket.Dialer)) (*websocket.Conn, *http.Response) {
	t.Helper()
	pu, _ := url.Parse("http://" + addr)
	d := websocket.Dialer{Proxy: http.ProxyURL(pu), TLSClientConfig: &tls.Config{RootCAs: roots}}
	for _, e := range edit {
		e(&d)
	}
	c, res, err := d.DialContext(t.Context(), target, header)
	if err != nil {
		t.Fatalf("dial %s: %v", target, err)
	}
	// A session the proxy should have closed fails the test, not hangs it.
	c.SetReadDeadline(time.Now().Add(30 * time.Second))
	stop := context.AfterFunc(t.Context(), func() { c.Close() })
	t.Cleanup(func() { stop(); c.Close() })
	return c, res
}

// answer reads the events of one response: the text its deltas carry and
// the text of its completion.
func readAnswer(t *testing.T, c *websocket.Conn) (deltas, completed string, events int) {
	t.Helper()
	var b strings.Builder
	for {
		_, msg, err := c.ReadMessage()
		if err != nil {
			t.Fatalf("read after %d events: %v", events, err)
		}
		events++
		var ev struct {
			Type     string
			Delta    string
			Response struct {
				Output []struct{ Content []struct{ Text string } }
			}
		}
		if err := json.Unmarshal(msg, &ev); err != nil {
			t.Fatalf("event %q: %v", msg, err)
		}
		switch ev.Type {
		case "response.output_text.delta":
			b.WriteString(ev.Delta)
		case "response.completed":
			return b.String(), ev.Response.Output[0].Content[0].Text, events
		case "error", "response.failed":
			t.Fatalf("provider error %s", msg)
		}
	}
}

func create(input string, extra ...string) []byte {
	b, _ := json.Marshal(input)
	return []byte(`{"type":"response.create","model":"gpt-test","store":false,"input":` + string(b) + strings.Join(extra, "") + `}`)
}

// Over ws and wss inside CONNECT, each response.create reaches the provider
// masked, the events come back restored although every marker is cut
// between deltas, and previous_response_id continues within the session
// through the history of the same scope, with store: false.
func TestWebSocketResponsesMasked(t *testing.T) {
	for _, secure := range []bool{false, true} {
		name := map[bool]string{false: "ws", true: "wss"}[secure]
		t.Run(name, func(t *testing.T) {
			provider := newResponsesSocket(t, secure)
			addr, roots, rec := socketGuard(t, "{}", provider.Server)
			c, _ := dialSocket(t, addr, roots, socketURL(provider.Server))
			text := "mail " + canaryEmail + " and key " + canaryKey + " today"
			if err := c.WriteMessage(websocket.TextMessage, create(text)); err != nil {
				t.Fatal(err)
			}
			deltas, completed, events := readAnswer(t, c)
			if deltas != text || completed != text {
				t.Fatalf("client got deltas %q, completion %q", deltas, completed)
			}
			got := provider.messages()
			if len(got) != 1 || strings.Contains(got[0], canaryEmail) || strings.Contains(got[0], canaryKey) {
				t.Fatalf("provider read %q", got)
			}
			// The provider cut its echo of the masked input into 5-byte
			// deltas: every marker spans several events.
			var sent struct{ Input string }
			if err := json.Unmarshal([]byte(got[0]), &sent); err != nil {
				t.Fatal(err)
			}
			if marker := markerIn(t, sent.Input, "secret"); len(marker) <= 5 || events != 3+(len(sent.Input)+4)/5 {
				t.Fatalf("marker %q, %d events for %q", marker, events, sent.Input)
			}

			// A continuation of the first response, unstored like it.
			if err := c.WriteMessage(websocket.TextMessage, create("again", `,"previous_response_id":"resp_1"`)); err != nil {
				t.Fatal(err)
			}
			// The provider echoes the masked text of resp_1: the client
			// gets it restored from the history the first answer published.
			deltas, completed, _ = readAnswer(t, c)
			if deltas != text || completed != text {
				t.Fatalf("continuation: deltas %q, completion %q", deltas, completed)
			}
			if got := provider.messages(); len(got) != 2 || strings.Contains(got[1], canaryEmail) {
				t.Fatalf("provider read %q", got)
			}
			c.Close()

			// The relay journals an answer right after its end event left
			// for the client: wait for the second record.
			deadline := time.Now().Add(5 * time.Second)
			for {
				rec.mu.Lock()
				var masked int
				for id, ev := range rec.events {
					if !strings.Contains(id, "/") {
						t.Errorf("event %s is not a message of the session", id)
					}
					if ev.Kind == engine.EventFinish && ev.Delivery.Outcome == engine.DeliverySucceeded && ev.ResponseFindings > 0 {
						masked++
					}
				}
				n := len(rec.events)
				rec.mu.Unlock()
				if masked == 2 && n == 2 {
					break
				}
				if time.Now().After(deadline) {
					t.Fatalf("journal: %d delivered restorations in %d records", masked, n)
				}
				time.Sleep(10 * time.Millisecond)
			}
		})
	}
}

// closeReason reads until the proxy closes the session and returns the close status.
func closeReason(t *testing.T, c *websocket.Conn) (int, string) {
	t.Helper()
	for {
		_, _, err := c.ReadMessage()
		if ce, ok := err.(*websocket.CloseError); ok {
			return ce.Code, ce.Text
		}
		if err != nil {
			return 0, err.Error()
		}
	}
}

// A message the protocol does not mask, or that cannot be read, closes the
// session under block with a reason; the provider reads none of it.
func TestWebSocketRefusesUnknownMessages(t *testing.T) {
	provider := newResponsesSocket(t, false)
	addr, roots, rec := socketGuard(t, "{}", provider.Server)
	for _, tc := range []struct {
		name, reason string
		kind         int
		msg          string
	}{
		{"unknown type", "websocket_unknown_message", websocket.TextMessage, `{"type":"conversation.item.create","item":{"text":"` + canaryEmail + `"}}`},
		{"no type", "websocket_unknown_message", websocket.TextMessage, `{"input":"` + canaryEmail + `"}`},
		{"second type", "websocket_unknown_message", websocket.TextMessage, `{"type":"response.create","Type":"x","input":"` + canaryEmail + `"}`},
		{"repeated type", "websocket_unknown_message", websocket.TextMessage, `{"type":"x","input":"` + canaryEmail + `","type":"response.create"}`},
		{"binary", "websocket_binary_message", websocket.BinaryMessage, string(create(canaryEmail))},
		{"not json", "invalid_json", websocket.TextMessage, `{"type":"response.create","input":"` + canaryEmail + `"`},
		{"unmaskable", engine.CodeUnsupportedStream, websocket.TextMessage, `{"type":"response.create","input":[{"type":"mystery","text":"` + canaryEmail + `"}]}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, _ := dialSocket(t, addr, roots, socketURL(provider.Server))
			if err := c.WriteMessage(tc.kind, []byte(tc.msg)); err != nil {
				t.Fatal(err)
			}
			code, reason := closeReason(t, c)
			if code != websocket.ClosePolicyViolation || reason != tc.reason {
				t.Fatalf("closed %d %q", code, reason)
			}
		})
	}
	if got := provider.messages(); len(got) != 0 {
		t.Fatalf("provider read %q", got)
	}
	rec.mu.Lock()
	defer rec.mu.Unlock()
	if len(rec.events) != 7 {
		t.Fatalf("journal has %d records", len(rec.events))
	}
	for id, ev := range rec.events {
		if ev.Delivery.Outcome != engine.DeliveryRejected {
			t.Errorf("%s: %+v", id, ev.Delivery)
		}
	}
}

// Under on_unsupported: pass a message the relay cannot mask is forwarded
// as it is, and journaled as passed.
func TestWebSocketPassForwardsUnknownMessages(t *testing.T) {
	provider := newResponsesSocket(t, false)
	addr, roots, _ := socketGuard(t, "on_unsupported: pass", provider.Server)
	c, _ := dialSocket(t, addr, roots, socketURL(provider.Server))
	msg := `{"type":"conversation.item.create","item":"x"}`
	if err := c.WriteMessage(websocket.TextMessage, []byte(msg)); err != nil {
		t.Fatal(err)
	}
	if _, got, err := c.ReadMessage(); err != nil || !bytes.Contains(got, []byte(`"error"`)) {
		t.Fatalf("client got %q %v", got, err)
	}
	if got := provider.messages(); len(got) != 1 || got[0] != msg {
		t.Fatalf("provider read %q", got)
	}
}

// A message cut into many frames is joined before it is masked. Compression
// is never negotiated, and a compressed frame closes the session unread.
func TestWebSocketFramesAndCompression(t *testing.T) {
	provider := newResponsesSocket(t, false)
	addr, roots, _ := socketGuard(t, "{}", provider.Server)

	c, res := dialSocket(t, addr, roots, socketURL(provider.Server), func(d *websocket.Dialer) {
		d.WriteBufferSize = 64 // gorilla flushes a frame per buffer
		d.EnableCompression = true
	})
	if ext := res.Header.Get("Sec-WebSocket-Extensions"); ext != "" {
		t.Fatalf("negotiated %q", ext)
	}
	text := strings.Repeat("line of text ", 20) + canaryEmail
	if err := c.WriteMessage(websocket.TextMessage, create(text)); err != nil {
		t.Fatal(err)
	}
	if deltas, _, _ := readAnswer(t, c); deltas != text {
		t.Fatalf("deltas %q", deltas)
	}
	if got := provider.messages(); len(got) != 1 || strings.Contains(got[0], canaryEmail) {
		t.Fatalf("provider read %q", got)
	}

	// A masked text frame with RSV1 (permessage-deflate) set.
	c2, _ := dialSocket(t, addr, roots, socketURL(provider.Server))
	payload := create(canaryEmail)
	frame := []byte{0x80 | 0x40 | 0x1, 0x80 | 126, byte(len(payload) >> 8), byte(len(payload)), 0, 0, 0, 0}
	frame = append(frame, payload...) // zero mask key: payload as is
	if _, err := c2.NetConn().Write(frame); err != nil {
		t.Fatal(err)
	}
	if code, _ := closeReason(t, c2); code != websocket.CloseProtocolError && code != 0 {
		t.Fatalf("closed %d", code)
	}
	if got := provider.messages(); len(got) != 1 {
		t.Fatalf("provider read %q", got)
	}
}

// An upgrade sent to the proxy in absolute form is relayed by the same
// handler, with every spelling of the upgrade headers.
func TestWebSocketAbsoluteFormRelayed(t *testing.T) {
	provider := newResponsesSocket(t, false)
	addr, _, _ := socketGuard(t, "{}", provider.Server)
	for _, headers := range []string{
		"Connection: Upgrade\r\nUpgrade: websocket\r\n",
		"Connection: keep-alive, Upgrade\r\nUpgrade: WebSocket\r\n",
		"connection: keep-alive\r\nconnection: upgrade\r\nupgrade: websocket\r\n",
	} {
		if status, body := rawUpgrade(t, addr, provider.URL+"/v1/responses", headers); status != http.StatusSwitchingProtocols {
			t.Errorf("%q: %d %s", headers, status, body)
		}
	}
}

// response.append continues the session's last response on a gateway
// without naming it: it is masked, and the markers of the earlier turn the
// gateway replays come back restored from the history of that response. A
// response.interrupt carries no model text and passes as is.
func TestWebSocketAppendContinuesLastResponse(t *testing.T) {
	provider := newResponsesSocket(t, false)
	addr, roots, _ := socketGuard(t, "{}", provider.Server)
	c, _ := dialSocket(t, addr, roots, socketURL(provider.Server))
	text := "mail " + canaryEmail
	if err := c.WriteMessage(websocket.TextMessage, create(text)); err != nil {
		t.Fatal(err)
	}
	readAnswer(t, c)
	if err := c.WriteMessage(websocket.TextMessage, []byte(`{"type":"response.append","input":[{"role":"user","content":"more"}]}`)); err != nil {
		t.Fatal(err)
	}
	if deltas, completed, _ := readAnswer(t, c); deltas != text || completed != text {
		t.Fatalf("append: deltas %q, completion %q", deltas, completed)
	}
	interrupt := `{"type":"response.interrupt"}`
	if err := c.WriteMessage(websocket.TextMessage, []byte(interrupt)); err != nil {
		t.Fatal(err)
	}
	if _, got, err := c.ReadMessage(); err != nil || !bytes.Contains(got, []byte(`"error"`)) {
		t.Fatalf("client got %q %v", got, err)
	}
	got := provider.messages()
	if len(got) != 3 || strings.Contains(strings.Join(got, ""), canaryEmail) || got[2] != interrupt {
		t.Fatalf("provider read %q", got)
	}
}

// WebSocket sessions are bound to the provider credential of their
// handshake by the same registry policy as HTTP: without one, neither an
// implicit response.append nor previous_response_id continues anything, and
// one credential never continues another's response. Each refusal closes
// the session before the provider reads the continuation.
func TestWebSocketCredentialsIsolateHistory(t *testing.T) {
	provider := newResponsesSocket(t, false)
	addr, roots, _ := socketGuard(t, "{}", provider.Server)
	target := socketURL(provider.Server)
	write := func(c *websocket.Conn, msg []byte) {
		t.Helper()
		if err := c.WriteMessage(websocket.TextMessage, msg); err != nil {
			t.Fatal(err)
		}
	}
	refused := func(c *websocket.Conn, want string) {
		t.Helper()
		if code, reason := closeReason(t, c); code != websocket.ClosePolicyViolation || reason != want {
			t.Fatalf("closed %d %q, want %q", code, reason, want)
		}
	}
	text := "mail " + canaryEmail
	for name, next := range map[string][]byte{
		"append":   []byte(`{"type":"response.append","input":[{"role":"user","content":"more"}]}`),
		"previous": nil, // filled below with the ID of the first answer
	} {
		t.Run("anonymous "+name, func(t *testing.T) {
			c, _ := dialSocketAs(t, addr, roots, target, nil)
			write(c, create(text))
			readAnswer(t, c)
			before := len(provider.messages())
			if next == nil {
				next = create("again", fmt.Sprintf(`,"previous_response_id":"resp_%d"`, before))
			}
			write(c, next)
			refused(c, engine.CodeBackendRequired)
			if got := provider.messages(); len(got) != before {
				t.Fatalf("provider read the continuation: %q", got[before:])
			}
		})
	}

	alice, _ := dialSocketAs(t, addr, roots, target, http.Header{"Authorization": {"Bearer alice"}})
	write(alice, create(text))
	readAnswer(t, alice)
	parent := fmt.Sprintf("resp_%d", len(provider.messages()))
	bob, _ := dialSocketAs(t, addr, roots, target, http.Header{"Authorization": {"Bearer bob"}})
	before := len(provider.messages())
	write(bob, create("again", `,"previous_response_id":"`+parent+`"`))
	refused(bob, engine.CodeMissingParent)
	if len(provider.messages()) != before {
		t.Fatal("provider read Bob's continuation of Alice's response")
	}
	// Alice herself continues it, restored.
	write(alice, create("again", `,"previous_response_id":"`+parent+`"`))
	if deltas, _, _ := readAnswer(t, alice); deltas != text {
		t.Fatalf("Alice's continuation: %q", deltas)
	}
}

// A message forwarded unmasked under pass gets an answer the relay never
// read: a response.append after it has no known parent and is refused, not
// masked as a fresh conversation.
func TestWebSocketAppendAfterUnknownAnswerRefused(t *testing.T) {
	provider := newResponsesSocket(t, false)
	addr, roots, rec := socketGuard(t, "on_unsupported: pass\n", provider.Server)
	c, _ := dialSocket(t, addr, roots, socketURL(provider.Server))
	// An unmaskable part: passed to the provider as it is.
	if err := c.WriteMessage(websocket.TextMessage, []byte(`{"type":"response.create","input":[{"type":"mystery","text":"x"}]}`)); err != nil {
		t.Fatal(err)
	}
	for {
		_, msg, err := c.ReadMessage()
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Contains(msg, []byte(`"response.completed"`)) {
			break
		}
	}
	if err := c.WriteMessage(websocket.TextMessage, []byte(`{"type":"response.append","input":[{"role":"user","content":"more"}]}`)); err != nil {
		t.Fatal(err)
	}
	// Under pass the refusal forwards the append as it is: the provider
	// reads it, unmasked, rather than a continuation of a wrong parent.
	readAnswer(t, c)
	if got := provider.messages(); len(got) != 2 || !strings.Contains(got[1], `"more"`) {
		t.Fatalf("provider read %q", got)
	}
	// A passed message is journaled once it has been sent: wait for it.
	var reasons []string
	for deadline := time.Now().Add(5 * time.Second); len(reasons) == 0 && time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
		rec.mu.Lock()
		for id, ev := range rec.events {
			if strings.HasSuffix(id, "/2") {
				reasons = append(reasons, ev.Reason)
			}
		}
		rec.mu.Unlock()
	}
	if len(reasons) != 1 || reasons[0] != engine.CodeMissingParent {
		t.Fatalf("append journaled with %q", reasons)
	}
}
