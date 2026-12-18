package guard

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/andreeyka/llm-guard/engine"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginabi"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginapi"
)

func TestRegisterMetadataAndCapabilities(t *testing.T) {
	h := newHarness(t, "")
	reg := h.register("")
	m := reg.Metadata
	if m.Name == "" || m.Version == "" || m.Author == "" || m.GitHubRepository == "" {
		t.Fatalf("CPA rejects incomplete metadata: %+v", m)
	}
	if reg.SchemaVersion != 11 {
		t.Fatalf("schema=%d", reg.SchemaVersion)
	}
	c := reg.Capabilities
	for _, k := range []string{"model_router", "executor", "request_interceptor", "request_lifecycle_plugin", "management_api", "request_interceptor_omit_body_after", "response_interceptor", "response_stream_interceptor", "response_stream_interceptor_end"} {
		if c[k] != true {
			t.Errorf("capability %s=%v", k, c[k])
		}
	}
	if c["request_interceptor_omit_body_before"] != false {
		t.Error("conservative scheme must receive the body in intercept_before")
	}
	for _, k := range []string{"executor_input_formats", "executor_output_formats"} {
		got, _ := json.Marshal(c[k])
		if string(got) != `["openai","openai-response","claude","gemini"]` {
			t.Errorf("%s=%s: all four formats must be declared (03 E5.4)", k, got)
		}
	}
}

func TestRegisterSchemaIsMinimum(t *testing.T) {
	h := newHarness(t, "")
	var reg registration
	h.call(pluginabi.MethodPluginRegister, map[string]any{"config_yaml": []byte("data_dir: " + t.TempDir()), "schema_version": 7}, &reg)
	if reg.SchemaVersion != 7 {
		t.Fatalf("schema=%d, want min(host=7, plugin)", reg.SchemaVersion)
	}
	var reg2 registration
	h.call(pluginabi.MethodPluginRegister, map[string]any{"config_yaml": []byte("data_dir: " + t.TempDir()), "schema_version": 99}, &reg2)
	if reg2.SchemaVersion != pluginabi.SchemaVersion {
		t.Fatalf("schema=%d, want plugin version", reg2.SchemaVersion)
	}
}

func TestStrictRequiredOmitsBeforeBodyAndFallback(t *testing.T) {
	h := newHarness(t, "strict: required\n")
	c := h.register("strict: required\n").Capabilities
	if c["request_interceptor_omit_body_before"] != true || c["response_interceptor"] != false || c["response_stream_interceptor"] != false {
		t.Fatalf("caps=%v", c)
	}
}

func TestInvalidConfigRegistersAndRefuses(t *testing.T) {
	h := newHarness(t, "")
	var reg registration
	h.call(pluginabi.MethodPluginRegister, map[string]any{"config_yaml": []byte("data_dir: relative/dir"), "schema_version": 11}, &reg)
	// Previous ready runtime is kept on a failed reconfigure.
	if !h.p.Status().Ready || h.p.counters.get("reconfigure_rejected:config_invalid") != 1 {
		t.Fatalf("failed reconfigure must keep the ready runtime: %+v", h.p.Status())
	}
	fresh := New(Options{Factory: func(context.Context, Config, Resources) (Engine, error) { return &fakeEngine{}, nil }})
	t.Cleanup(func() { fresh.Shutdown() })
	fh := &harness{t: t, p: fresh, host: newFakeHost()}
	fh.call(pluginabi.MethodPluginRegister, map[string]any{"config_yaml": []byte("mode: [broken"), "schema_version": 11}, &reg)
	if reg.Metadata.Name == "" {
		t.Fatal("invalid config must still register")
	}
	out := fh.before("r1", "openai", nil)
	if !out.Terminate || fresh.Status().Fault != "config_invalid" {
		t.Fatalf("out=%+v status=%+v", out, fresh.Status())
	}
}

func TestRoute(t *testing.T) {
	h := newHarness(t, "")
	route := func(src string, md map[string]any) pluginapi.ModelRouteResponse {
		var out pluginapi.ModelRouteResponse
		h.call(pluginabi.MethodModelRoute, routeRequest{ModelRouteRequest: pluginapi.ModelRouteRequest{SourceFormat: src, Metadata: md}}, &out)
		return out
	}
	for _, f := range formats {
		if r := route(f.SDK, map[string]any{mdRequestPath: "/v1/x"}); !r.Handled || r.TargetKind != pluginapi.ModelRouteTargetSelf {
			t.Errorf("%s not routed to self: %+v", f.SDK, r)
		}
	}
	for name, c := range map[string]struct {
		src string
		md  map[string]any
	}{
		"claude count_tokens":    {"claude", map[string]any{mdRequestPath: "/v1/messages/count_tokens"}},
		"gemini route_operation": {"gemini", map[string]any{mdRequestPath: "/v1beta/models/*action", mdRouteOperation: "count_tokens"}},
		"unknown attested op":    {"gemini", map[string]any{mdRouteOperation: "images"}},
		"unsupported format":     {"gemini-cli", nil},
	} {
		if r := route(c.src, c.md); r.Handled {
			t.Errorf("%s routed: %+v", name, r)
		}
	}
}

func TestConservativeExecutorPath(t *testing.T) {
	for _, f := range formats {
		t.Run(f.SDK, func(t *testing.T) {
			h := newHarness(t, "")
			out := h.before("r1", f.SDK, nil)
			if out.Terminate || !contains(out.Body, marker) || contains(out.Body, secret) {
				t.Fatalf("before: %+v", out)
			}
			var resp executorResponse
			if perr := h.call(pluginabi.MethodExecutorExecute, h.executorReq("r1", f.SDK, out.Body, nil), &resp); perr != nil {
				t.Fatalf("execute: %+v", perr)
			}
			if !contains(resp.Payload, secret) || contains(resp.Payload, marker) {
				t.Fatalf("client payload not restored: %s", resp.Payload)
			}
			h.host.assertNoUpstreamSecret(t)
			x := h.eng.all()[0]
			if x.maskCalls() != 1 {
				t.Fatalf("Mask called %d times; the executor must not remask", x.maskCalls())
			}
			// Executor-owned: the outer response hook must not restore again.
			var rr pluginapi.ResponseInterceptResponse
			h.call(pluginabi.MethodResponseInterceptAfter, responseRequest{ResponseInterceptRequest: pluginapi.ResponseInterceptRequest{
				Kind: "execution", RequestID: "r1", Body: resp.Payload, StatusCode: 200, Metadata: meta("r1")}}, &rr)
			if len(rr.Body) != 0 {
				t.Fatal("response hook touched an executor-owned exchange")
			}
			h.complete("r1", pluginapi.RequestCompletionSucceeded)
			if d := finishedN(t, x, 1); len(d) != 1 || d[0].Outcome != engine.DeliverySucceeded {
				t.Fatalf("finish=%+v", d)
			}
			h.idle()
			if h.p.table.len() != 0 {
				t.Fatal("state not cleaned")
			}
		})
	}
}

func TestExecutorRefusals(t *testing.T) {
	cases := map[string]func(h *harness) (*pluginabi.Error, int){
		"no admission": func(h *harness) (*pluginabi.Error, int) {
			return h.call(pluginabi.MethodExecutorExecute, h.executorReq("never", "openai", reqBody("openai"), nil), nil), 500
		},
		"digest mismatch (foreign after-hook edit)": func(h *harness) (*pluginabi.Error, int) {
			out := h.before("r1", "openai", nil)
			edited := append(bytes.Clone(out.Body), ' ')
			return h.call(pluginabi.MethodExecutorExecute, h.executorReq("r1", "openai", edited, nil), nil), 500
		},
		"original payload instead of masked": func(h *harness) (*pluginabi.Error, int) {
			h.before("r1", "openai", nil)
			return h.call(pluginabi.MethodExecutorExecute, h.executorReq("r1", "openai", reqBody("openai"), nil), nil), 500
		},
		"engine verify refuses": func(h *harness) (*pluginabi.Error, int) {
			out := h.before("r1", "openai", nil)
			h.eng.verifyNo = true
			return h.call(pluginabi.MethodExecutorExecute, h.executorReq("r1", "openai", out.Body, nil), nil), 500
		},
		"format mismatch (host translated)": func(h *harness) (*pluginabi.Error, int) {
			out := h.before("r1", "openai-response", nil)
			r := h.executorReq("r1", "openai", out.Body, nil)
			r.SourceFormat = "openai"
			return h.call(pluginabi.MethodExecutorExecute, r, nil), 500
		},
		"double execution": func(h *harness) (*pluginabi.Error, int) {
			out := h.before("r1", "openai", nil)
			h.host.blockRead = make(chan struct{})
			if perr := h.call(pluginabi.MethodExecutorExecuteStream, h.executorReq("r1", "openai", out.Body, nil), nil); perr != nil {
				h.t.Fatal(perr)
			}
			perr := h.call(pluginabi.MethodExecutorExecute, h.executorReq("r1", "openai", out.Body, nil), nil)
			h.complete("r1", pluginapi.RequestCompletionCanceled)
			h.host.waitClosed(h.t)
			return perr, 409
		},
	}
	for name, run := range cases {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t, "")
			before := len(h.host.upstreamBodies())
			perr, status := run(h)
			if perr == nil || perr.HTTPStatus != status || perr.Code != pluginabi.ErrorCodeRequestScoped {
				t.Fatalf("perr=%+v want status %d", perr, status)
			}
			if name != "double execution" && len(h.host.upstreamBodies()) != before {
				t.Fatal("refused execution reached the upstream")
			}
			h.host.assertNoUpstreamSecret(t)
		})
	}
}

func TestBeforeRefusals(t *testing.T) {
	cases := map[string]struct {
		setup  func(h *harness)
		status int
		code   string
	}{
		"mask refused":  {func(h *harness) { h.eng.maskFault = &engine.Fault{Code: "budget_exceeded"} }, 413, "budget_exceeded"},
		"begin refused": {func(h *harness) { h.eng.beginErr = &engine.Fault{Code: "not_implemented"} }, 503, "not_implemented"},
		"mask panic":    {func(h *harness) { h.eng.onMask = func(context.Context) { panic(secret) } }, 500, codeInternal},
		"mask timeout": {func(h *harness) {
			h.register("limits: {mask_timeout: 20ms}\n")
			h.eng.onMask = func(context.Context) { time.Sleep(200 * time.Millisecond) }
		}, 504, codeMaskTimeout},
		"draining": {func(h *harness) { h.call(pluginabi.MethodPluginQuiesce, struct{}{}, nil) }, 503, codeDraining},
		"overloaded": {func(h *harness) {
			h.register("limits: {max_exchanges: 1}\n")
			h.before("other", "openai", nil)
		}, 503, codeOverloaded},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t, "")
			c.setup(h)
			out := h.before("r1", "openai", nil)
			if !out.Terminate || out.StatusCode != c.status || !contains(out.ResponseBody, c.code) || len(out.Body) != 0 {
				t.Fatalf("out=%+v body=%s", out, out.ResponseBody)
			}
			if contains(out.ResponseBody, secret) {
				t.Fatal("refusal leaks the secret")
			}
		})
	}
}

func TestMaskTimeoutFinishesLateExchange(t *testing.T) {
	h := newHarness(t, "limits: {mask_timeout: 20ms}\n")
	h.register("limits: {mask_timeout: 20ms}\n")
	h.eng.onMask = func(context.Context) { time.Sleep(100 * time.Millisecond) }
	if out := h.before("r1", "openai", nil); !out.Terminate {
		t.Fatal("timeout not refused")
	}
	deadline := time.Now().Add(2 * time.Second)
	for h.p.runtime().active() != 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	x := h.eng.all()[0]
	if d := x.finished(); len(d) != 1 || d[0].Outcome != engine.DeliveryRejected || h.p.runtime().active() != 0 {
		t.Fatalf("late exchange not finished: %+v active=%d", d, h.p.runtime().active())
	}
}

func TestUnsupportedFormatAndOperation(t *testing.T) {
	h := newHarness(t, "")
	if out := h.before("r1", "gemini-cli", nil); !out.Terminate || out.StatusCode != 415 {
		t.Fatalf("%+v", out)
	}
	if out := h.before("r2", "gemini", meta("r2", mdRouteOperation, "images")); !out.Terminate || out.StatusCode != 501 {
		t.Fatalf("%+v", out)
	}
	if h.eng.begins.Load() != 0 {
		t.Fatal("unsupported requests reached the engine")
	}
}

func TestDuplicateBeforeReplacesUnclaimed(t *testing.T) {
	h := newHarness(t, "")
	h.before("r1", "openai", nil)
	out := h.before("r1", "openai", nil)
	if out.Terminate {
		t.Fatal("repeated before for an unclaimed exchange must re-admit")
	}
	first := h.eng.all()[0]
	if d := finishedN(t, first, 1); len(d) != 1 || d[0].Outcome != engine.DeliveryRejected {
		t.Fatalf("replaced exchange not finished: %+v", d)
	}
	if perr := h.call(pluginabi.MethodExecutorExecute, h.executorReq("r1", "openai", out.Body, nil), nil); perr != nil {
		t.Fatal(perr)
	}
}

func TestCountTokens(t *testing.T) {
	h := newHarness(t, "")
	md := meta("c1")
	md[mdRequestPath] = "/v1/messages/count_tokens"
	out := h.before("c1", "claude", md)
	if out.Terminate || !contains(out.Body, marker) {
		t.Fatalf("claude count_tokens must be masked in before: %+v", out)
	}
	if h.eng.all()[0].req.Operation != engine.CountTokens {
		t.Fatal("operation not count_tokens")
	}
	// Numbers are not restored.
	var rr pluginapi.ResponseInterceptResponse
	h.call(pluginabi.MethodResponseInterceptAfter, responseRequest{ResponseInterceptRequest: pluginapi.ResponseInterceptRequest{
		Kind: pluginapi.ResponseInterceptKindCountTokens, RequestID: "c1", Body: []byte(`{"input_tokens":15}`), StatusCode: 200, Metadata: md}}, &rr)
	if len(rr.Body) != 0 {
		t.Fatal("count_tokens response was rewritten")
	}
	// Gemini countTokens before route_operation reaches the executor: honest 501.
	perr := h.call(pluginabi.MethodExecutorCountTokens, h.executorReq("g1", "gemini", nil, nil), nil)
	if perr == nil || perr.HTTPStatus != 501 || perr.Code != pluginabi.ErrorCodeNotImplemented {
		t.Fatalf("%+v", perr)
	}
	// With route_operation the before-hook masks as count_tokens.
	h.before("g2", "gemini", meta("g2", mdRouteOperation, "count_tokens"))
	if h.eng.all()[1].req.Operation != engine.CountTokens {
		t.Fatal("route_operation ignored")
	}
}

func TestFallbackRestoresUnclaimedExchange(t *testing.T) {
	h := newHarness(t, "")
	out := h.before("r1", "openai", nil) // our router lost: no executor call
	var rr pluginapi.ResponseInterceptResponse
	h.call(pluginabi.MethodResponseInterceptAfter, responseRequest{ResponseInterceptRequest: pluginapi.ResponseInterceptRequest{
		Kind: "execution", RequestID: "r1", Body: out.Body, StatusCode: 200, Metadata: meta("r1"),
		ResponseHeaders: http.Header{"Content-Type": {"application/json"}}}}, &rr)
	if !contains(rr.Body, secret) {
		t.Fatalf("fallback did not restore: %s", rr.Body)
	}
	// The executor must now refuse the exchange owned by the fallback.
	if perr := h.call(pluginabi.MethodExecutorExecute, h.executorReq("r1", "openai", out.Body, nil), nil); perr == nil || perr.HTTPStatus != 409 {
		t.Fatalf("%+v", perr)
	}
}

func TestFallbackDisabled(t *testing.T) {
	h := newHarness(t, "fallback: false\n")
	h.register("fallback: false\n")
	out := h.before("r1", "openai", nil)
	var rr pluginapi.ResponseInterceptResponse
	h.call(pluginabi.MethodResponseInterceptAfter, responseRequest{ResponseInterceptRequest: pluginapi.ResponseInterceptRequest{
		Kind: "execution", RequestID: "r1", Body: out.Body, StatusCode: 200, Metadata: meta("r1")}}, &rr)
	if len(rr.Body) != 0 {
		t.Fatal("disabled fallback restored")
	}
}

func TestFallbackStreamChunks(t *testing.T) {
	h := newHarness(t, "")
	h.eng.holdBytes = "[dlp:"
	h.before("r1", "claude", nil)
	chunk := func(idx int, body string) chunkResponse {
		var out chunkResponse
		h.call(pluginabi.MethodResponseInterceptStreamChunk, chunkRequest{StreamChunkInterceptRequest: pluginapi.StreamChunkInterceptRequest{
			RequestID: "r1", ChunkIndex: idx, Body: []byte(body), Metadata: meta("r1"),
			ResponseHeaders: http.Header{"Content-Type": {"text/event-stream"}}}}, &out)
		return out
	}
	if r := chunk(-1, ""); r.DropChunk || len(r.Body) != 0 {
		t.Fatalf("header init: %+v", r)
	}
	if r := chunk(0, "data: a [dlp:"); !r.DropChunk {
		t.Fatalf("held chunk not dropped: %+v", r)
	}
	if r := chunk(1, "secret:FAKE0001] b\n\n"); !contains(r.Body, secret) {
		t.Fatalf("released chunk: %s", r.Body)
	}
	if r := chunk(2, "tail [dlp:"); !r.DropChunk {
		t.Fatalf("held tail not dropped: %+v", r)
	}
	// Patch (c) end-of-stream call releases the held tail as separate bodies.
	var end chunkResponse
	h.call(pluginabi.MethodResponseInterceptStreamChunk, chunkRequest{EndOfStream: true, StreamChunkInterceptRequest: pluginapi.StreamChunkInterceptRequest{
		RequestID: "r1", ChunkIndex: 3, Metadata: meta("r1")}}, &end)
	if len(end.Bodies) != 1 || string(end.Bodies[0]) != "tail [dlp:" {
		t.Fatalf("end of stream: %+v", end)
	}
	h.complete("r1", pluginapi.RequestCompletionSucceeded)
	x := h.eng.all()[0]
	finishedN(t, x, 1)
	// EndOfStream carries no cause (09b §3): never reported as a clean EOF (review V6).
	if len(x.streamEnds) != 1 || x.streamEnds[0].Kind != engine.UpstreamFailure || len(x.finished()) != 1 {
		t.Fatalf("fallback stream not finished once: %+v %+v", x.streamEnds, x.finished())
	}
}

func TestFallbackStreamWithoutEndIsFinishedAtCompletion(t *testing.T) {
	h := newHarness(t, "")
	h.before("r1", "openai", nil)
	var out chunkResponse
	h.call(pluginabi.MethodResponseInterceptStreamChunk, chunkRequest{StreamChunkInterceptRequest: pluginapi.StreamChunkInterceptRequest{
		RequestID: "r1", ChunkIndex: 0, Body: []byte(`{"x":1}`), Metadata: meta("r1")}}, &out)
	h.complete("r1", pluginapi.RequestCompletionSucceeded)
	x := h.eng.all()[0]
	finishedN(t, x, 1)
	if len(x.streamEnds) != 1 || x.streamEnds[0].Kind != engine.ClientCanceled {
		t.Fatalf("stock CPA: stream must be finished without output at completion: %+v", x.streamEnds)
	}
}

func TestJoinFrames(t *testing.T) {
	frames := [][]byte{[]byte(`{"a":1}`), nil, []byte(`{"b":2}`)}
	if got := string(joinFrames(engine.JSONDocument, frames)); got != "{\"a\":1}\n\ndata: {\"b\":2}" {
		t.Fatalf("%q", got)
	}
	if got := string(joinFrames(engine.RawSSE, [][]byte{[]byte("data: x\n\n"), []byte("data: y\n\n")})); got != "data: x\n\ndata: y\n\n" {
		t.Fatalf("%q", got)
	}
}

func TestRestorePassUpstreamAndAbort(t *testing.T) {
	h := newHarness(t, "")
	out := h.before("r1", "openai", nil)
	h.eng.restore = "pass"
	var resp executorResponse
	if perr := h.call(pluginabi.MethodExecutorExecute, h.executorReq("r1", "openai", out.Body, nil), &resp); perr != nil {
		t.Fatal(perr)
	}
	if contains(resp.Payload, secret) || !contains(resp.Payload, marker) || h.p.counters.get("partial") != 1 {
		t.Fatalf("PassUpstream must deliver exact upstream bytes: %s", resp.Payload)
	}
	out = h.before("r2", "openai", nil)
	h.eng.restore = "abort"
	if perr := h.call(pluginabi.MethodExecutorExecute, h.executorReq("r2", "openai", out.Body, nil), nil); perr == nil || perr.HTTPStatus != 502 {
		t.Fatalf("abort: %+v", perr)
	}
}

func TestUpstreamErrorStatusPassesWithoutRestore(t *testing.T) {
	h := newHarness(t, "")
	out := h.before("r1", "openai", nil)
	h.host.respond = func(body []byte) pluginapi.HostModelExecutionResponse {
		return pluginapi.HostModelExecutionResponse{StatusCode: 429, Body: []byte(`{"error":"echo ` + marker + `"}`)}
	}
	perr := h.call(pluginabi.MethodExecutorExecute, h.executorReq("r1", "openai", out.Body, nil), nil)
	if perr == nil || perr.HTTPStatus != 429 || contains([]byte(perr.Message), secret) {
		t.Fatalf("%+v", perr)
	}
}

func TestHostExecutionErrorPropagates(t *testing.T) {
	h := newHarness(t, "")
	out := h.before("r1", "openai", nil)
	h.host.execErr = pluginabi.NewError("auth_not_found", "no auth", 503)
	if perr := h.call(pluginabi.MethodExecutorExecute, h.executorReq("r1", "openai", out.Body, nil), nil); perr == nil || perr.HTTPStatus != 503 {
		t.Fatalf("%+v", perr)
	}
	h.complete("r1", pluginapi.RequestCompletionFailed)
	h.idle()
}

func TestStrictAutoAttested(t *testing.T) {
	h := newHarness(t, "")
	md := meta("r1", mdSelected, "llm-guard", mdRouteKind, routeKindPluginExecutor, mdRouteID, "route-a")
	out := h.before("r1", "openai", md)
	if out.Terminate || len(out.Body) != 0 {
		t.Fatalf("strict before must only admit: %+v", out)
	}
	if x := h.eng.all()[0]; x.maskCalls() != 0 {
		t.Fatal("strict before masked")
	}
	var resp executorResponse
	if perr := h.call(pluginabi.MethodExecutorExecute, h.executorReq("r1", "openai", reqBody("openai"), md), &resp); perr != nil {
		t.Fatal(perr)
	}
	h.host.assertNoUpstreamSecret(t)
	if !contains(resp.Payload, secret) || h.eng.all()[0].maskCalls() != 1 || !h.p.Status().HostAttestation {
		t.Fatalf("payload=%s", resp.Payload)
	}
}

func TestStrictRefusals(t *testing.T) {
	attested := func(id, sel, kind, route string) map[string]any {
		return meta(id, mdSelected, sel, mdRouteKind, kind, mdRouteID, route)
	}
	t.Run("attested to provider", func(t *testing.T) {
		h := newHarness(t, "")
		if out := h.before("r1", "openai", attested("r1", "", "provider", "x")); !out.Terminate || out.StatusCode != 403 {
			t.Fatalf("%+v", out)
		}
	})
	t.Run("attested to another executor", func(t *testing.T) {
		h := newHarness(t, "")
		if out := h.before("r1", "openai", attested("r1", "other", routeKindPluginExecutor, "x")); !out.Terminate || out.StatusCode != 403 {
			t.Fatalf("%+v", out)
		}
	})
	t.Run("route id mismatch", func(t *testing.T) {
		h := newHarness(t, "")
		h.before("r1", "openai", attested("r1", "llm-guard", routeKindPluginExecutor, "a"))
		perr := h.call(pluginabi.MethodExecutorExecute, h.executorReq("r1", "openai", reqBody("openai"), attested("r1", "llm-guard", routeKindPluginExecutor, "b")), nil)
		if perr == nil || perr.HTTPStatus != 403 || len(h.host.upstreamBodies()) != 0 {
			t.Fatalf("%+v", perr)
		}
	})
	t.Run("required without attestation (stock CPA)", func(t *testing.T) {
		h := newHarness(t, "strict: required\n")
		h.register("strict: required\n")
		if out := h.before("r1", "openai", nil); !out.Terminate || out.StatusCode != 403 {
			t.Fatalf("%+v", out)
		}
	})
	t.Run("off ignores attestation", func(t *testing.T) {
		h := newHarness(t, "strict: off\n")
		h.register("strict: off\n")
		out := h.before("r1", "openai", attested("r1", "", "provider", "x"))
		if out.Terminate || !contains(out.Body, marker) {
			t.Fatalf("conservative scheme expected: %+v", out)
		}
	})
}

func TestStatusAndHealth(t *testing.T) {
	h := newHarness(t, "")
	var routes managementRoutes
	h.call(pluginabi.MethodManagementRegister, pluginapi.ManagementRegistrationRequest{BasePath: "/v0/management"}, &routes)
	if len(routes.Routes) != 2 {
		t.Fatalf("%+v", routes)
	}
	var resp pluginapi.ManagementResponse
	h.call(pluginabi.MethodManagementHandle, managementRequest{ManagementRequest: pluginapi.ManagementRequest{Method: "GET", Path: "/v0/management/llm-guard/status"}}, &resp)
	var s Status
	if resp.StatusCode != 200 || json.Unmarshal(resp.Body, &s) != nil || !s.Ready || s.Revision != "fake-rev" {
		t.Fatalf("%d %s", resp.StatusCode, resp.Body)
	}
	h.call(pluginabi.MethodPluginQuiesce, struct{}{}, nil)
	h.call(pluginabi.MethodManagementHandle, managementRequest{ManagementRequest: pluginapi.ManagementRequest{Method: "GET", Path: "/v0/management/llm-guard/health"}}, &resp)
	if resp.StatusCode != 503 {
		t.Fatalf("draining plugin reported healthy: %d", resp.StatusCode)
	}
	h.call(pluginabi.MethodManagementHandle, managementRequest{ManagementRequest: pluginapi.ManagementRequest{Method: "GET", Path: "/v0/management/llm-guard/nope"}}, &resp)
	if resp.StatusCode != 404 {
		t.Fatal(resp.StatusCode)
	}
}

func TestManagementExtensionPoint(t *testing.T) {
	h := newHarness(t, "")
	h.p.AddManagement(ManagementEndpoint{Method: "POST", Path: "/llm-guard/portal/x", Handle: func(context.Context, pluginapi.ManagementRequest) pluginapi.ManagementResponse {
		return pluginapi.ManagementResponse{StatusCode: 201}
	}})
	var resp pluginapi.ManagementResponse
	h.call(pluginabi.MethodManagementHandle, managementRequest{ManagementRequest: pluginapi.ManagementRequest{Method: "POST", Path: "/v0/management/llm-guard/portal/x"}}, &resp)
	if resp.StatusCode != 201 {
		t.Fatal(resp.StatusCode)
	}
}

func TestSweepExpiresOrphans(t *testing.T) {
	h := newHarness(t, "")
	h.before("r1", "openai", nil)
	if n := h.p.table.sweep(time.Now().Add(3*time.Hour), time.Hour); n != 1 {
		t.Fatalf("swept %d", n)
	}
	h.idle()
	if d := finishedN(t, h.eng.all()[0], 1); len(d) != 1 || d[0].Outcome != engine.DeliveryFailed {
		t.Fatalf("%+v", d)
	}
}

func TestShutdownClosesEngineAndRefuses(t *testing.T) {
	h := newHarness(t, "")
	h.p.Shutdown()
	if !h.eng.closed.Load() {
		t.Fatal("engine not closed")
	}
	if out := h.before("r1", "openai", nil); !out.Terminate {
		t.Fatal("admission after shutdown")
	}
}

func TestReconfigureRetiresOldEngine(t *testing.T) {
	h := newHarness(t, "")
	old := h.eng
	next := &fakeEngine{}
	h.p.factory = func(context.Context, Config, Resources) (Engine, error) { return next, nil }
	h.register("")
	deadline := time.Now().Add(2 * time.Second)
	for !old.closed.Load() && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if !old.closed.Load() {
		t.Fatal("old engine not closed")
	}
}

func TestConfig(t *testing.T) {
	dir := t.TempDir()
	if _, err := ParseConfig([]byte("data_dir: rel")); err == nil {
		t.Fatal("relative data_dir accepted")
	}
	if _, err := ParseConfig([]byte("data_dir: " + dir + "/../x")); err == nil {
		t.Fatal("unclean data_dir accepted")
	}
	if _, err := ParseConfig(nil); err == nil {
		t.Fatal("missing data_dir accepted")
	}
	c, err := ParseConfig([]byte("data_dir: " + dir + "\nenabled: true\npriority: 100\nlimits: {mask_timeout: 2s}\n"))
	if err != nil || c.Limits.MaskTimeout != 2*time.Second || c.Strict != StrictAuto || !c.FallbackEnabled() || c.budget().MaskTimeout != 2*time.Second {
		t.Fatalf("%+v %v", c, err)
	}
	if len(c.Bootstrap.GroupActions) != 0 || c.Bootstrap.GroupMasks != nil || c.Bootstrap.ProviderCredentials != "allow" {
		t.Fatalf("bootstrap defaults %+v", c.Bootstrap)
	}
	if sec := c.Bootstrap.Security(); sec.OnUnsupported != "block" || sec.FileOperations != "block" || sec.Telemetry != "mask" {
		t.Fatalf("cliproxy security seed %+v", sec)
	}
	// Settings that moved into the control plane or were retired are refused, not ignored.
	for _, removed := range []string{"mode: observe", "bootstrap: {mode: observe}", "bootstrap: {profile: audit-only}", "bootstrap: {profile: other}", "rules: {layers: []}", "style: {aliases: true}", "failure: {observe_strict: true}", "provider_credentials: block"} {
		if _, err := ParseConfig([]byte("data_dir: " + dir + "\n" + removed + "\n")); err == nil || !strings.Contains(err.Error(), "removed") {
			t.Fatalf("%s: %v", removed, err)
		}
	}
	for _, bad := range []string{"bootstrap: {group_actions: {'*': mask}}", "bootstrap: {group_actions: {contacts: allow}}", "bootstrap: {group_actions: {'': observe}}",
		"bootstrap: {mask_style: aliases}", "bootstrap: {group_masks: {'*': classic}}", "bootstrap: {provider_credentials: mask}",
		"rulesets: [{id: x, type: remote, url: 'file:///etc/passwd', enabled: true}]"} {
		if _, err := ParseConfig([]byte("data_dir: " + dir + "\n" + bad + "\n")); err == nil {
			t.Fatalf("accepted %s", bad)
		}
	}
	c, err = ParseConfig([]byte("data_dir: " + dir + "\nrulesets: [{id: core, type: remote, url: 'https://r.example/core.yaml', token_env: RULES_TOKEN, enabled: true}]\nbootstrap: {group_actions: {'*': observe, contacts: enforce}}\n"))
	if err != nil || len(c.RuleSets) != 1 || c.Bootstrap.GroupActions["*"] != "observe" || c.Bootstrap.GroupActions["contacts"] != "enforce" || len(c.Unknown) != 0 {
		t.Fatalf("%+v %v", c, err)
	}
}

func TestMarkerKeyFile(t *testing.T) {
	dir := t.TempDir()
	a, err := loadKeyFile(dir)
	if err != nil {
		t.Fatal(err)
	}
	b, err := loadKeyFile(dir)
	if err != nil || !bytes.Equal(a.material.Bytes, b.material.Bytes) || a.material.ID != b.material.ID || len(a.material.Bytes) != 32 {
		t.Fatal("key not persisted")
	}
	st, _ := os.Stat(filepath.Join(dir, keyDir, keyFile))
	if st.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v", st.Mode())
	}
	if err := os.WriteFile(filepath.Join(dir, keyDir, keyFile), []byte("short"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadKeyFile(dir); err == nil {
		t.Fatal("short key accepted")
	}
}

func TestObserveStrictConfig(t *testing.T) {
	dir := t.TempDir()
	c, err := ParseConfig([]byte("data_dir: " + dir))
	if err != nil || c.Bootstrap.ObserveStrict {
		t.Fatalf("default must be best-effort: %+v %v", c.Bootstrap, err)
	}
	if c, err := ParseConfig([]byte("data_dir: " + dir + "\nbootstrap: {observe_strict: true}\n")); err != nil || !c.Bootstrap.ObserveStrict || !c.Bootstrap.Security().ObserveStrict {
		t.Fatalf("%+v %v", c.Bootstrap, err)
	}
}

func TestUnknownKeysAndPluginIDWarnings(t *testing.T) {
	got := unknownKeys([]byte("data_dir: /x\nenabled: true\npriority: 1\nbootstrap: {audit_requird: true}\nmodee: mask\nhistory: {backend: a}\n"))
	if strings.Join(got, ",") != "bootstrap.audit_requird,modee" {
		t.Fatalf("%v", got)
	}
	h := newHarness(t, "modee: mask\n")
	h.register("modee: mask\n")
	var out pluginapi.ModelRouteResponse
	h.call(pluginabi.MethodModelRoute, routeRequest{ModelRouteRequest: pluginapi.ModelRouteRequest{PluginID: "guard-two", SourceFormat: "openai"}}, &out)
	w := strings.Join(h.p.Status().Warnings, "\n")
	if !strings.Contains(w, "modee") || !strings.Contains(w, "guard-two") {
		t.Fatalf("warnings: %q", w)
	}
}

func TestRateLimitKeepsRetryAfter(t *testing.T) {
	e := upstreamError(429, http.Header{"Retry-After": {"7"}}, []byte(`{"error":"slow down"}`))
	if e.Code != "transient_rate_limit" || e.RetryAfterSeconds != 7 || e.HTTPStatus != 429 {
		t.Fatalf("%+v", e)
	}
}
