package guard

// Plugin over the real engine (S9): the default configuration compiles the
// built-in catalog with engine.DefaultBudget and masks.

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/andreeyka/llm-guard/engine"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginabi"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginapi"
)

var markerRE = regexp.MustCompile(`\[dlp:[^\]]+\]`)

func newRealHarness(t *testing.T, yaml string) *harness {
	t.Helper()
	p := New(Options{})
	h := &harness{t: t, p: p, host: newFakeHost()}
	p.SetHost(h.host)
	h.register(yaml)
	t.Cleanup(func() {
		p.table.sweep(time.Now().Add(1000*time.Hour), time.Hour)
		p.Shutdown()
	})
	if !p.Status().Ready {
		t.Fatalf("real engine not ready: %+v", p.Status())
	}
	return h
}

// responseText is what the fake provider answers: every marker it received.
func responseText(masked []byte) string {
	return "echo " + strings.Join(markerRE.FindAllString(string(masked), -1), " ") + " done"
}

func bufferedResponse(format, text string) []byte {
	switch format {
	case "claude":
		return mustJSON(map[string]any{"type": "message", "role": "assistant", "content": []any{map[string]any{"type": "text", "text": text}}})
	case "openai-response":
		return mustJSON(map[string]any{"object": "response", "output": []any{map[string]any{"type": "message", "role": "assistant", "content": []any{map[string]any{"type": "output_text", "text": text}}}}})
	case "gemini":
		return mustJSON(map[string]any{"candidates": []any{map[string]any{"content": map[string]any{"role": "model", "parts": []any{map[string]any{"text": text}}}}}})
	}
	return mustJSON(map[string]any{"object": "chat.completion", "choices": []any{map[string]any{"index": 0, "message": map[string]any{"role": "assistant", "content": text}, "finish_reason": "stop"}}})
}

// streamReads cuts text into 3-byte deltas (markers split at every
// position across events) in the framing CPA uses per protocol (09 G5).
func streamReads(format, text string) []pluginapi.HostModelStreamReadResponse {
	var out []pluginapi.HostModelStreamReadResponse
	add := func(b []byte) { out = append(out, pluginapi.HostModelStreamReadResponse{Payload: b}) }
	for i := 0; i < len(text); i += 3 {
		piece := text[i:min(i+3, len(text))]
		switch format {
		case "claude":
			add([]byte("event: content_block_delta\ndata: " + string(mustJSON(map[string]any{"type": "content_block_delta", "index": 0, "delta": map[string]any{"type": "text_delta", "text": piece}})) + "\n\n"))
		case "openai-response":
			add([]byte("event: response.output_text.delta\ndata: " + string(mustJSON(map[string]any{"type": "response.output_text.delta", "output_index": 0, "content_index": 0, "delta": piece})) + "\n\n"))
		case "gemini":
			add(mustJSON(map[string]any{"candidates": []any{map[string]any{"content": map[string]any{"role": "model", "parts": []any{map[string]any{"text": piece}}}}}}))
		default:
			add(mustJSON(map[string]any{"choices": []any{map[string]any{"index": 0, "delta": map[string]any{"content": piece}}}}))
		}
	}
	return append(out, pluginapi.HostModelStreamReadResponse{Done: true})
}

// clientText assembles the client-visible text of emitted frames.
func clientText(t *testing.T, format string, frames []byte) string {
	t.Helper()
	var b strings.Builder
	for _, line := range strings.Split(string(frames), "\n") {
		line = strings.TrimPrefix(strings.TrimSpace(line), "data: ")
		if !strings.HasPrefix(line, "{") {
			continue
		}
		// bare JSON events may be concatenated without separators
		dec := json.NewDecoder(strings.NewReader(line))
		for dec.More() {
			var ev map[string]any
			if dec.Decode(&ev) != nil {
				break
			}
			b.WriteString(eventText(format, ev))
		}
	}
	return b.String()
}

func eventText(format string, ev map[string]any) string {
	get := func(v any, path ...any) any {
		for _, k := range path {
			switch k := k.(type) {
			case string:
				m, _ := v.(map[string]any)
				v = m[k]
			case int:
				a, _ := v.([]any)
				if len(a) <= k {
					return nil
				}
				v = a[k]
			}
		}
		return v
	}
	var s any
	switch format {
	case "claude":
		s = get(ev, "delta", "text")
	case "openai-response":
		s = get(ev, "delta")
	case "gemini":
		s = get(ev, "candidates", 0, "content", "parts", 0, "text")
	default:
		s = get(ev, "choices", 0, "delta", "content")
	}
	str, _ := s.(string)
	return str
}

func TestRealEngineMasksAndRestoresAllFormats(t *testing.T) {
	for _, f := range formats {
		t.Run(f.SDK+"/buffered", func(t *testing.T) {
			h := newRealHarness(t, "")
			out := h.before("r1", f.SDK, nil)
			if out.Terminate || contains(out.Body, secret) || !markerRE.Match(out.Body) {
				t.Fatalf("before: %+v %s", out, out.ResponseBody)
			}
			h.host.respond = func(body []byte) pluginapi.HostModelExecutionResponse {
				return pluginapi.HostModelExecutionResponse{StatusCode: 200, Headers: http.Header{"Content-Type": {"application/json"}}, Body: bufferedResponse(f.SDK, responseText(body))}
			}
			var resp executorResponse
			if perr := h.call(pluginabi.MethodExecutorExecute, h.executorReq("r1", f.SDK, out.Body, nil), &resp); perr != nil {
				t.Fatalf("execute: %+v", perr)
			}
			h.host.assertNoUpstreamSecret(t)
			if !contains(resp.Payload, secret) || markerRE.Match(resp.Payload) {
				t.Fatalf("client payload: %s", resp.Payload)
			}
			h.complete("r1", pluginapi.RequestCompletionSucceeded)
			h.idle()
		})
		t.Run(f.SDK+"/stream", func(t *testing.T) {
			h := newRealHarness(t, "")
			out := h.beforeStream("r1", f.SDK)
			if out.Terminate {
				t.Fatalf("%s", out.ResponseBody)
			}
			text := responseText(out.Body)
			h.host.chunks = streamReads(f.SDK, text)
			h.startStreamBody("r1", f.SDK, out.Body)
			c := h.host.waitClosed(t)
			got := clientText(t, f.SDK, []byte(h.host.emittedText()))
			want := markerRE.ReplaceAllString(text, secret)
			if c.ErrorDetail != nil || got != want {
				t.Fatalf("client text %q, want %q (close %+v)", got, want, c.ErrorDetail)
			}
			h.host.assertNoUpstreamSecret(t)
			h.complete("r1", pluginapi.RequestCompletionSucceeded)
			h.idle()
		})
	}
}

// A stream that ends inside a marker passes the exact retained upstream
// bytes (contract "PassUpstream", S9 behavior change 5): no original, no loss.
func TestRealEngineStreamCutInsideMarker(t *testing.T) {
	h := newRealHarness(t, "")
	out := h.beforeStream("r1", "openai")
	text := responseText(out.Body)
	cut := text[:strings.Index(text, "[dlp:")+7]
	h.host.chunks = streamReads("openai", cut)[:len(streamReads("openai", cut))-1] // no Done: upstream breaks
	h.host.chunks = append(h.host.chunks, pluginapi.HostModelStreamReadResponse{Done: true, Error: "upstream closed"})
	h.startStreamBody("r1", "openai", out.Body)
	h.host.waitClosed(t)
	got := clientText(t, "openai", []byte(h.host.emittedText()))
	if got != cut || strings.Contains(got, secret) {
		t.Fatalf("got %q want exact upstream %q", got, cut)
	}
}

func TestRealEngineCountTokensMasked(t *testing.T) {
	h := newRealHarness(t, "")
	md := meta("c1")
	md[mdRequestPath] = "/v1/messages/count_tokens"
	out := h.before("c1", "claude", md)
	if out.Terminate || contains(out.Body, secret) || !markerRE.Match(out.Body) {
		t.Fatalf("%+v %s", out, out.ResponseBody)
	}
}

// After the S9 review fixes, a Claude document with a text source and the
// nested text of a tool_result are masked (S12 saw 422 before them). A part
// type the walker does not know is still refused, never forwarded unread.
func TestRealEngineClaudeDocumentAndToolResult(t *testing.T) {
	h := newRealHarness(t, "")
	masked := map[string]string{
		"document": `{"model":"echo","max_tokens":10,"messages":[{"role":"user","content":[{"type":"document","source":{"type":"text","media_type":"text/plain","data":"token ` + secret + `"}}]}]}`,
		"tool_result": `{"model":"echo","max_tokens":10,"messages":[{"role":"assistant","content":[{"type":"tool_use","id":"t1","name":"read","input":{}}]},` +
			`{"role":"user","content":[{"type":"tool_result","tool_use_id":"t1","content":[{"type":"text","text":"token ` + secret + `"}]}]}]}`,
	}
	for name, body := range masked {
		var out pluginapi.RequestInterceptResponse
		h.call(pluginabi.MethodRequestInterceptBefore, interceptRequest{RequestInterceptRequest: pluginapi.RequestInterceptRequest{
			RequestID: name, SourceFormat: "claude", Body: []byte(body), CallerScope: "scope-1", Metadata: meta(name)}}, &out)
		if out.Terminate || contains(out.Body, secret) || !markerRE.Match(out.Body) {
			t.Fatalf("%s not masked: %+v %s", name, out, out.ResponseBody)
		}
	}
	unknown := `{"model":"echo","max_tokens":10,"messages":[{"role":"user","content":[{"type":"future_part","text":"token ` + secret + `"}]}]}`
	var out pluginapi.RequestInterceptResponse
	h.call(pluginabi.MethodRequestInterceptBefore, interceptRequest{RequestInterceptRequest: pluginapi.RequestInterceptRequest{
		RequestID: "u1", SourceFormat: "claude", Body: []byte(unknown), CallerScope: "scope-1", Metadata: meta("u1")}}, &out)
	if !out.Terminate || contains(out.ResponseBody, secret) {
		t.Fatalf("unknown part forwarded: %+v", out)
	}
	t.Logf("unknown part refusal %d %s", out.StatusCode, out.ResponseBody)
}

func TestRealEngineInvalidLayerRefusesInClientFormat(t *testing.T) {
	p := New(Options{})
	h := &harness{t: t, p: p, host: newFakeHost()}
	p.SetHost(h.host)
	t.Cleanup(func() { p.Shutdown() })
	h.register("rules: {layers: [{name: broken, yaml: 'rules: [ {id: x'}]}\n")
	if p.Status().Ready {
		t.Fatal("broken layer compiled")
	}
	shape := map[string]string{"openai": `"error":{`, "openai-response": `"error":{`, "claude": `"type":"error"`, "gemini": `"status":"UNAVAILABLE"`}
	for sdk, want := range shape {
		out := h.before("x", sdk, nil)
		if !out.Terminate || out.StatusCode != 503 || !bytes.Contains(out.ResponseBody, []byte(want)) {
			t.Errorf("%s: %d %s", sdk, out.StatusCode, out.ResponseBody)
		}
	}
	if len(h.host.upstreamBodies()) != 0 {
		t.Fatal("upstream reached")
	}
}

func TestRealEngineHistoryBackendAndAttempt(t *testing.T) {
	h := newRealHarness(t, "history: {backend: acct-1}\n")
	if !h.p.Status().History.BackendBound {
		t.Fatal("backend not reported")
	}
	out := h.before("r1", "openai", nil)
	if out.Terminate {
		t.Fatalf("%s", out.ResponseBody)
	}
	h.call(pluginabi.MethodRequestInterceptAfter, interceptRequest{RequestInterceptRequest: pluginapi.RequestInterceptRequest{
		RequestID: "r1", SourceFormat: "openai", CallerScope: "scope-1", Metadata: meta("r1", mdAttempt, "1")}}, nil)
	if h.p.counters.get("attempt_bound") != 1 {
		t.Fatalf("attempt not bound: %v", h.p.counters.snapshot())
	}
	// A retry with another attempt keeps the first binding.
	h.call(pluginabi.MethodRequestInterceptAfter, interceptRequest{RequestInterceptRequest: pluginapi.RequestInterceptRequest{
		RequestID: "r1", SourceFormat: "openai", CallerScope: "scope-1", Metadata: meta("r1", mdAttempt, "2")}}, nil)
	if h.p.counters.get("attempt_unbound:attempt_mismatch") != 1 {
		t.Fatalf("%v", h.p.counters.snapshot())
	}
}

type recordingSink struct {
	mu    chanMutex
	kinds []string
}

type chanMutex chan struct{}

func (s *recordingSink) Emit(_ context.Context, ev engine.Event) error {
	s.mu <- struct{}{}
	s.kinds = append(s.kinds, ev.Kind)
	<-s.mu
	return nil
}

func TestRealEngineEventsReachAttachedSink(t *testing.T) {
	h := newRealHarness(t, "")
	sink := &recordingSink{mu: make(chanMutex, 1)}
	h.p.AddEventSink("test", sink)
	out := h.before("r1", "openai", nil)
	h.host.respond = func(body []byte) pluginapi.HostModelExecutionResponse {
		return pluginapi.HostModelExecutionResponse{StatusCode: 200, Headers: http.Header{"Content-Type": {"application/json"}}, Body: bufferedResponse("openai", responseText(body))}
	}
	h.call(pluginabi.MethodExecutorExecute, h.executorReq("r1", "openai", out.Body, nil), nil)
	h.complete("r1", pluginapi.RequestCompletionSucceeded)
	h.idle()
	waitFor(t, func() bool {
		sink.mu <- struct{}{}
		defer func() { <-sink.mu }()
		return len(sink.kinds) >= 3
	})
	st := h.p.Status()
	if st.Events.Emitted < 3 || st.Events.Findings == 0 || st.Timings["mask"].Count != 1 || st.Timings["restore"].Count != 1 {
		t.Fatalf("status: %+v", st)
	}
}

// beforeStream admits a streaming request: the body asks for a stream
// (Gemini streams by endpoint, not by body) and the host says so.
func (h *harness) beforeStream(id, format string) pluginapi.RequestInterceptResponse {
	h.t.Helper()
	var body map[string]any
	_ = json.Unmarshal(reqBody(format), &body)
	if format != "gemini" {
		body["stream"] = true
	}
	var out pluginapi.RequestInterceptResponse
	if err := h.call(pluginabi.MethodRequestInterceptBefore, interceptRequest{RequestInterceptRequest: pluginapi.RequestInterceptRequest{
		RequestID: id, SourceFormat: format, Stream: true, Body: mustJSON(body), CallerScope: "scope-1", Metadata: meta(id),
	}}, &out); err != nil {
		h.t.Fatalf("intercept_before: %+v", err)
	}
	return out
}

func responsesResponse(id, text string) []byte {
	return mustJSON(map[string]any{"id": id, "object": "response", "status": "completed", "output": []any{map[string]any{
		"type": "message", "id": "m1", "role": "assistant", "status": "completed",
		"content": []any{map[string]any{"type": "output_text", "text": text, "annotations": []any{}}}}}})
}

// responsesTurn runs one buffered Responses exchange through the plugin and
// returns the client payload; previous continues a stored response.
func (h *harness) responsesTurn(id, input, previous, respID string) (pluginapi.RequestInterceptResponse, []byte, *pluginabi.Error) {
	h.t.Helper()
	req := map[string]any{"model": "echo", "input": input}
	if previous != "" {
		req["previous_response_id"] = previous
	}
	var out pluginapi.RequestInterceptResponse
	h.call(pluginabi.MethodRequestInterceptBefore, interceptRequest{RequestInterceptRequest: pluginapi.RequestInterceptRequest{
		RequestID: id, SourceFormat: "openai-response", Body: mustJSON(req), CallerScope: "scope-1", Metadata: meta(id)}}, &out)
	if out.Terminate {
		return out, nil, nil
	}
	h.host.respond = func(body []byte) pluginapi.HostModelExecutionResponse {
		return pluginapi.HostModelExecutionResponse{StatusCode: 200, Headers: http.Header{"Content-Type": {"application/json"}},
			Body: responsesResponse(respID, "ok "+strings.Join(markerRE.FindAllString(string(body), -1), " ")+" "+previousMarker)}
	}
	var resp executorResponse
	perr := h.call(pluginabi.MethodExecutorExecute, h.executorReq(id, "openai-response", out.Body, nil), &resp)
	h.complete(id, pluginapi.RequestCompletionSucceeded)
	h.idle()
	return out, resp.Payload, perr
}

// previousMarker is echoed by the fake provider in every response: the
// marker the first turn issued, as a model would quote earlier context.
var previousMarker string

// Continuity (contract "История"): a response published under its ID lets a
// previous_response_id continuation restore the parent's markers. Without
// history.backend the continuation is refused, never guessed.
func TestRealEngineContinuity(t *testing.T) {
	t.Run("backend bound", func(t *testing.T) {
		h := newRealHarness(t, "history: {backend: acct-1}\n")
		out, payload, perr := h.responsesTurn("r1", "token "+secret+" please", "", "resp_1")
		if perr != nil || out.Terminate || !contains(payload, secret) {
			t.Fatalf("turn 1: %+v %v %s", out, perr, payload)
		}
		previousMarker = markerRE.FindString(string(out.Body))
		defer func() { previousMarker = "" }()
		out, payload, perr = h.responsesTurn("r2", "again", "resp_1", "resp_2")
		if perr != nil || out.Terminate || !contains(payload, secret) {
			t.Fatalf("continuation did not restore the parent's marker: %+v %v %s", out, perr, payload)
		}
	})
	t.Run("no backend", func(t *testing.T) {
		h := newRealHarness(t, "")
		h.responsesTurn("r1", "token "+secret+" please", "", "resp_1")
		out, _, _ := h.responsesTurn("r2", "again", "resp_1", "resp_2")
		if !out.Terminate {
			t.Fatal("continuation without a bound backend was forwarded")
		}
		t.Logf("refusal %d %s", out.StatusCode, out.ResponseBody)
	})
}

// Callers without an API key have no trusted scope: no shared anonymous
// history, and a continuation is refused.
func TestAnonymousCallersHaveNoHistory(t *testing.T) {
	h := newRealHarness(t, "history: {backend: acct-1}\n")
	turn := func(id string, req map[string]any) pluginapi.RequestInterceptResponse {
		md := meta(id)
		delete(md, pluginapi.CallerScopeMetadataKey)
		var out pluginapi.RequestInterceptResponse
		h.call(pluginabi.MethodRequestInterceptBefore, interceptRequest{RequestInterceptRequest: pluginapi.RequestInterceptRequest{
			RequestID: id, SourceFormat: "openai-response", Body: mustJSON(req), Metadata: md}}, &out)
		return out
	}
	if out := turn("a1", map[string]any{"model": "echo", "input": "token " + secret}); out.Terminate {
		t.Fatalf("anonymous request refused: %s", out.ResponseBody)
	}
	out := turn("a2", map[string]any{"model": "echo", "input": "again", "previous_response_id": "resp_1"})
	if !out.Terminate || !contains(out.ResponseBody, "backend_required") {
		t.Fatalf("anonymous continuation not refused: %+v %s", out, out.ResponseBody)
	}
	if h.p.counters.get("history_anonymous") != 2 {
		t.Fatalf("%v", h.p.counters.snapshot())
	}
}

// CPA sends plugin.reconfigure on every ApplyConfig: the engine is
// reloaded in place, so history (memory store) and the cache survive.
func TestReconfigureKeepsHistory(t *testing.T) {
	h := newRealHarness(t, "history: {backend: acct-1}\n")
	out, payload, _ := h.responsesTurn("r1", "token "+secret+" please", "", "resp_1")
	if !contains(payload, secret) {
		t.Fatal("turn 1")
	}
	previousMarker = markerRE.FindString(string(out.Body))
	defer func() { previousMarker = "" }()
	before := h.p.runtime().eng
	h.register("history: {backend: acct-1}\nmode: mask\nstyle: {aliases: false}\n") // same resources, policy settings re-applied
	if h.p.runtime().eng != before || h.p.counters.get("engine_reloaded") == 0 {
		t.Fatalf("engine rebuilt on reconfigure: %v", h.p.counters.snapshot())
	}
	_, payload, perr := h.responsesTurn("r2", "again", "resp_1", "resp_2")
	if perr != nil || !contains(payload, secret) {
		t.Fatalf("continuation lost after reconfigure: %v %s", perr, payload)
	}
}

func TestMaskStyleSwitchPinsExistingExchanges(t *testing.T) {
	h := newRealHarness(t, "mode: mask\nstyle: {alias_domain: aliases.example.invalid}\n")
	r := h.p.runtime().eng.(*realEngine)
	begin := func() realExchange {
		t.Helper()
		x, fault := r.Begin(t.Context(), engine.BeginRequest{
			Scope:  engine.Scope{Tenant: "test", Client: "client"},
			Format: engine.OpenAIChat, Operation: engine.Generate, EndpointID: "openai-chat",
		})
		if fault != nil {
			t.Fatal(fault)
		}
		return x.(realExchange)
	}
	before := begin()
	if err := r.setMaskStyle(t.Context(), "classic", "enhanced"); err != nil {
		t.Fatal(err)
	}
	if err := r.setMaskStyle(t.Context(), "classic", "classic"); err == nil {
		t.Fatal("accepted stale style")
	}
	after := begin()
	doc := engine.Document{Format: engine.OpenAIChat, Operation: engine.Generate, Body: []byte(`{"messages":[{"role":"user","content":"https://private.example"}]}`)}
	for _, tc := range []struct {
		x            realExchange
		style, token string
	}{
		{before, "classic", "[dlp:domain:"},
		{after, "enhanced", ".aliases.example.invalid"},
	} {
		result := tc.x.Mask(t.Context(), doc)
		if result.Fault != nil || tc.x.MaskStyle() != tc.style || !bytes.Contains(result.Body, []byte(tc.token)) {
			t.Fatalf("style %q: body %s, fault %v", tc.x.MaskStyle(), result.Body, result.Fault)
		}
		tc.x.Finish(t.Context(), engine.Delivery{Outcome: engine.DeliveryRejected})
	}
	if err := r.setMaskStyle(t.Context(), "enhanced", "classic"); err != nil {
		t.Fatal(err)
	}
}

func TestMaskStyleSurvivesRestart(t *testing.T) {
	h := newRealHarness(t, "mode: mask\n")
	r := h.p.runtime().eng.(*realEngine)
	if err := r.setMaskStyle(t.Context(), "classic", "enhanced"); err != nil {
		t.Fatal(err)
	}
	h.register("mode: mask\n")
	if got := r.maskStyle(); got != "enhanced" {
		t.Errorf("style after reconfigure = %q", got)
	}
	h.p.Shutdown()
	cfg, err := ParseConfig([]byte("data_dir: " + h.dataDir + "\nmode: mask\n"))
	if err != nil {
		t.Fatal(err)
	}
	eng, err := NewEngine(t.Context(), cfg, Resources{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = eng.Close(context.Background()) })
	if got := eng.(*realEngine).maskStyle(); got != "enhanced" {
		t.Errorf("style after restart = %q", got)
	}
}

func TestMaskStyleSaveFailureKeepsPolicy(t *testing.T) {
	h := newRealHarness(t, "mode: mask\n")
	r := h.p.runtime().eng.(*realEngine)
	if err := os.Mkdir(filepath.Join(h.dataDir, maskStyleFile), 0700); err != nil {
		t.Fatal(err)
	}
	before, _ := r.ControlStatus()
	if err := r.setMaskStyle(t.Context(), "classic", "enhanced"); err == nil {
		t.Fatal("style switch succeeded without saving")
	}
	after, _ := r.ControlStatus()
	if style := r.maskStyle(); before != after || style != "classic" {
		t.Fatalf("published %s with style %q after failed save", after, style)
	}
}
