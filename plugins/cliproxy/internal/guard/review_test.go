package guard

// Regression tests for the S7 review (impl/S7-review-codex.md). The first
// four are the reviewer's Go-overlay probes, kept verbatim in intent.

import (
	"context"
	"encoding/json"
	"net/http"
	"sync"
	"testing"
	"time"

	"github.com/andreeyka/llm-guard/engine"
	"github.com/andreeyka/llm-guard/plugins/cliproxy/internal/abi"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginabi"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginapi"
)

// B1 probe: a Mask that panics after the deadline must not leak the slot or
// the exchange.
func TestReviewLatePanicLeaksSlot(t *testing.T) {
	h := newHarness(t, "limits: {mask_timeout: 10ms, drain_timeout: 10ms}\n")
	h.eng.onMask = func(context.Context) { time.Sleep(50 * time.Millisecond); panic("late") }
	out := h.before("r1", "openai", nil)
	// Under load the worker may finish (panicking) before the timer fires:
	// then the caller sees the panic (500) instead of the deadline (504).
	// Either way the slot and the exchange must be released exactly once.
	if !out.Terminate || out.StatusCode != http.StatusGatewayTimeout && out.StatusCode != http.StatusInternalServerError {
		t.Fatalf("%+v", out)
	}
	h.idle()
	if d := finishedN(t, h.eng.all()[0], 1); d[0].Outcome != engine.DeliveryRejected || h.p.table.len() != 0 {
		t.Fatalf("%+v", d)
	}
}

// B2 probe: quiesce must not report success while an exchange is live.
func TestReviewQuiesceReportsSuccessWithLiveEntry(t *testing.T) {
	h := newHarness(t, "limits: {drain_timeout: 10ms}\n")
	h.before("r1", "openai", nil)
	err := h.call(pluginabi.MethodPluginQuiesce, struct{}{}, nil)
	if err == nil || err.Code != "quiesce_timeout" {
		t.Fatalf("quiesce reported success with %d live slots: %+v", h.p.busy(), err)
	}
	h.complete("r1", pluginapi.RequestCompletionSucceeded)
	h.idle()
	if err := h.call(pluginabi.MethodPluginQuiesce, struct{}{}, nil); err != nil {
		t.Fatalf("quiesce after drain: %+v", err)
	}
}

// B1 probe: a strict Mask that outlives its deadline keeps the exchange;
// Exchange.Finish waits for it and the slot is released exactly once.
func TestReviewStrictLateMaskFinishedEarly(t *testing.T) {
	h := newHarness(t, "limits: {mask_timeout: 10ms, drain_timeout: 10ms}\n")
	md := meta("r1", mdSelected, "llm-guard", mdRouteKind, routeKindPluginExecutor, mdRouteID, "route1")
	h.before("r1", "openai", md)
	gate := make(chan struct{})
	h.eng.onMask = func(context.Context) { <-gate }
	perr := h.call(pluginabi.MethodExecutorExecute, h.executorReq("r1", "openai", reqBody("openai"), md), nil)
	if perr == nil || perr.HTTPStatus != http.StatusGatewayTimeout {
		t.Fatalf("%+v", perr)
	}
	h.complete("r1", pluginapi.RequestCompletionFailed)
	time.Sleep(20 * time.Millisecond)
	x := h.eng.all()[0]
	if n := len(x.finished()); n != 0 || h.p.busy() != 1 {
		t.Fatalf("Exchange.Finish ran before the timed-out Mask completed: finishes=%d busy=%d", n, h.p.busy())
	}
	close(gate)
	finishedN(t, x, 1)
	h.idle()
	if x.finishedDuringOp.Load() != 0 || len(h.host.upstreamBodies()) != 0 {
		t.Fatal("finish overlapped Mask or the timed-out request reached the upstream")
	}
}

// V1 probe: Deliver with a Fault is not emitted.
func TestReviewDeliverFaultStillEmits(t *testing.T) {
	h := newHarness(t, "")
	h.before("r1", "openai", nil)
	e := h.p.table.get(keyOf(meta("r1"), ""))
	f := forwarder{p: h.p, e: e, host: h.host, outID: "out1", s: &fakeStream{x: h.eng.all()[0]}, closeNested: func() {}}
	ok := f.deliver(engine.StreamResult{Action: engine.Deliver, Output: [][]byte{[]byte("forbidden")}, Fault: &engine.Fault{Code: "failed"}})
	if ok || h.host.emittedText() != "" {
		t.Fatalf("Deliver plus Fault emitted bytes: continued=%v emitted=%q", ok, h.host.emittedText())
	}
}

func TestResultValidators(t *testing.T) {
	f := &engine.Fault{Code: "x"}
	out := [][]byte{[]byte("b")}
	cases := []struct {
		name      string
		r         engine.StreamResult
		push, fin bool
	}{
		{"deliver", engine.StreamResult{Action: engine.Deliver, Output: out}, true, true},
		{"deliver+fault", engine.StreamResult{Action: engine.Deliver, Output: out, Fault: f}, false, false},
		{"hold", engine.StreamResult{Action: engine.Hold}, true, false},
		{"hold+fault", engine.StreamResult{Action: engine.Hold, Fault: f}, false, false},
		{"hold+bytes", engine.StreamResult{Action: engine.Hold, Output: out}, false, false},
		{"pass+fault", engine.StreamResult{Action: engine.PassUpstream, Output: out, Fault: f, Partial: true}, true, true},
		{"abort", engine.StreamResult{Fault: f}, false, false},
		{"unknown", engine.StreamResult{Action: 42}, false, false},
	}
	for _, c := range cases {
		if validPush(c.r) != c.push || validFinish(c.r) != c.fin {
			t.Errorf("%s: push=%v finish=%v", c.name, validPush(c.r), validFinish(c.r))
		}
	}
	if validResponse(engine.ResponseResult{Action: engine.Deliver, Fault: f}) || !validResponse(engine.ResponseResult{Action: engine.PassUpstream, Fault: f}) {
		t.Error("response validator")
	}
}

func TestStreamInvalidResultsAbort(t *testing.T) {
	for name, set := range map[string]func(*fakeEngine){
		"push deliver+fault": func(e *fakeEngine) {
			e.pushResult = &engine.StreamResult{Action: engine.Deliver, Output: [][]byte{[]byte("x")}, Fault: &engine.Fault{Code: "f"}}
		},
		"push hold+fault": func(e *fakeEngine) {
			e.pushResult = &engine.StreamResult{Action: engine.Hold, Fault: &engine.Fault{Code: "f"}}
		},
		"finish deliver+fault": func(e *fakeEngine) {
			e.finResult = &engine.StreamResult{Action: engine.Deliver, Output: [][]byte{[]byte("tail")}, Fault: &engine.Fault{Code: "f"}}
		},
		"finish hold": func(e *fakeEngine) { e.finResult = &engine.StreamResult{Action: engine.Hold} },
	} {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t, "")
			set(h.eng)
			h.host.chunks = reads("data: ok\n\n")
			h.startStream("r1", "openai")
			c := h.host.waitClosed(t)
			if c.ErrorDetail == nil {
				t.Fatalf("invalid result closed as success: %+v", c)
			}
			if got := h.host.emittedText(); got != "" && got != "data: ok\n\n" {
				t.Fatalf("forbidden bytes emitted: %q", got)
			}
		})
	}
}

// B1: late success of each bounded engine operation keeps ownership.
func TestLateOperationsKeepOwnership(t *testing.T) {
	cases := map[string]struct {
		setup func(h *harness, gate chan struct{})
		run   func(h *harness) *pluginabi.Error
	}{
		"before mask": {
			func(h *harness, gate chan struct{}) { h.eng.onMask = func(context.Context) { <-gate } },
			func(h *harness) *pluginabi.Error {
				if out := h.before("r1", "openai", nil); !out.Terminate {
					return pluginabi.NewError("x", "not refused", 0)
				}
				return nil
			},
		},
		"executor verify": {
			func(h *harness, gate chan struct{}) { h.eng.onVerify = func(context.Context) { <-gate } },
			func(h *harness) *pluginabi.Error {
				out := h.before("r1", "openai", nil)
				return h.call(pluginabi.MethodExecutorExecute, h.executorReq("r1", "openai", out.Body, nil), nil)
			},
		},
		"executor restore": {
			func(h *harness, gate chan struct{}) { h.eng.onRestore = func(context.Context) { <-gate } },
			func(h *harness) *pluginabi.Error {
				out := h.before("r1", "openai", nil)
				return h.call(pluginabi.MethodExecutorExecute, h.executorReq("r1", "openai", out.Body, nil), nil)
			},
		},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t, "limits: {mask_timeout: 20ms, restore_timeout: 20ms}\n")
			gate := make(chan struct{})
			c.setup(h, gate)
			if perr := c.run(h); name != "before mask" && (perr == nil || perr.HTTPStatus != http.StatusGatewayTimeout) {
				t.Fatalf("%+v", perr)
			}
			h.complete("r1", pluginapi.RequestCompletionFailed)
			time.Sleep(30 * time.Millisecond)
			x := h.eng.all()[0]
			if len(x.finished()) != 0 || h.p.busy() != 1 {
				t.Fatalf("ownership lost before the operation returned: finishes=%d busy=%d", len(x.finished()), h.p.busy())
			}
			close(gate)
			finishedN(t, x, 1)
			h.idle()
			if x.finishedDuringOp.Load() != 0 {
				t.Fatal("Finish overlapped an engine operation")
			}
		})
	}
}

func TestBeginLateAndPanic(t *testing.T) {
	t.Run("late success", func(t *testing.T) {
		h := newHarness(t, "limits: {mask_timeout: 20ms}\n")
		gate := make(chan struct{})
		h.eng.onBegin = func() { <-gate }
		if out := h.before("r1", "openai", nil); !out.Terminate || out.StatusCode != http.StatusGatewayTimeout {
			t.Fatalf("%+v", out)
		}
		if h.p.busy() != 1 {
			t.Fatal("slot released while Begin still runs")
		}
		close(gate)
		waitFor(t, func() bool { return len(h.eng.all()) == 1 })
		finishedN(t, h.eng.all()[0], 1)
		h.idle()
	})
	t.Run("panic", func(t *testing.T) {
		h := newHarness(t, "")
		h.eng.onBegin = func() { panic(secret) }
		if out := h.before("r1", "openai", nil); !out.Terminate || out.StatusCode != 500 {
			t.Fatalf("%+v", out)
		}
		h.idle()
	})
	t.Run("late panic", func(t *testing.T) {
		h := newHarness(t, "limits: {mask_timeout: 10ms}\n")
		h.eng.onBegin = func() { time.Sleep(40 * time.Millisecond); panic("late") }
		h.before("r1", "openai", nil)
		h.idle()
	})
}

// B2: admission and drain are one decision. Concurrent requests during
// quiesce either completed before it returned or were refused.
func TestQuiesceAdmissionRace(t *testing.T) {
	h := newHarness(t, "limits: {drain_timeout: 2s}\n")
	var wg sync.WaitGroup
	stop := make(chan struct{})
	for i := range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for n := 0; ; n++ {
				select {
				case <-stop:
					return
				default:
				}
				id := "w" + string(rune('a'+i)) + "-" + string(rune('0'+n%10))
				var out pluginapi.RequestInterceptResponse
				raw, _ := json.Marshal(interceptRequest{RequestInterceptRequest: pluginapi.RequestInterceptRequest{
					RequestID: id, SourceFormat: "openai", Body: reqBody("openai"), CallerScope: "scope-1", Metadata: meta(id)}})
				var env struct {
					Result json.RawMessage `json:"result"`
				}
				_ = json.Unmarshal(h.p.Call(pluginabi.MethodRequestInterceptBefore, raw), &env)
				_ = json.Unmarshal(env.Result, &out)
				craw, _ := json.Marshal(completionRequest{RequestCompletion: pluginapi.RequestCompletion{RequestID: id, Outcome: pluginapi.RequestCompletionSucceeded, Metadata: meta(id)}})
				h.p.Call(pluginabi.MethodRequestComplete, craw)
			}
		}()
	}
	time.Sleep(20 * time.Millisecond)
	if err := h.call(pluginabi.MethodPluginQuiesce, struct{}{}, nil); err != nil {
		t.Fatalf("quiesce: %+v", err)
	}
	if h.p.busy() != 0 {
		t.Fatalf("work admitted after quiesce succeeded: busy=%d", h.p.busy())
	}
	close(stop)
	wg.Wait()
	if h.p.busy() != 0 {
		t.Fatal("admission after quiesce")
	}
}

func TestShutdownEndsLiveExchangesAndClosesEngine(t *testing.T) {
	h := newHarness(t, "limits: {drain_timeout: 20ms}\n")
	h.before("r1", "openai", nil) // no completion will arrive
	if !h.p.Shutdown() || !h.eng.closed.Load() {
		t.Fatal("shutdown did not drain or close")
	}
	if d := finishedN(t, h.eng.all()[0], 1); d[0].Outcome != engine.DeliveryFailed {
		t.Fatalf("%+v", d)
	}
}

func TestShutdownKeepsEngineOpenUnderLiveOperation(t *testing.T) {
	h := newHarness(t, "limits: {drain_timeout: 20ms, cleanup_timeout: 20ms, mask_timeout: 10ms}\n")
	gate := make(chan struct{})
	h.eng.onMask = func(context.Context) { <-gate }
	h.before("r1", "openai", nil)
	if h.p.Shutdown() || h.eng.closed.Load() {
		t.Fatal("engine closed under a running operation")
	}
	close(gate)
	h.idle()
}

func TestRetiredRuntimeClosesAfterPinnedWork(t *testing.T) {
	h := newHarness(t, "")
	old := h.eng
	h.before("r1", "openai", nil)
	h.p.factory = func(context.Context, Config, Resources) (Engine, error) { return &fakeEngine{}, nil }
	h.register("limits: {drain_timeout: 30ms}\n")
	time.Sleep(80 * time.Millisecond)
	if old.closed.Load() {
		t.Fatal("retired engine closed under a pinned exchange")
	}
	// The retired runtime's live exchange counts against drain.
	if err := h.call(pluginabi.MethodPluginQuiesce, struct{}{}, nil); err == nil {
		t.Fatal("quiesce ignored a live exchange on a retired runtime")
	}
	h.complete("r1", pluginapi.RequestCompletionSucceeded)
	waitFor(t, old.closed.Load)
	if err := h.call(pluginabi.MethodPluginQuiesce, struct{}{}, nil); err != nil {
		t.Fatalf("%+v", err)
	}
}

// V2: request.complete(canceled) during the opening of the nested stream.
func TestCancelWhileOpeningStream(t *testing.T) {
	h := newHarness(t, "")
	out := h.before("r1", "openai", nil)
	h.host.openGate = make(chan struct{})
	done := make(chan *pluginabi.Error, 1)
	go func() {
		done <- h.call(pluginabi.MethodExecutorExecuteStream, h.executorReq("r1", "openai", out.Body, nil), nil)
	}()
	waitFor(t, func() bool { return len(h.host.upstreamBodies()) == 1 })
	h.complete("r1", pluginapi.RequestCompletionCanceled)
	close(h.host.openGate)
	perr := <-done
	if perr == nil || h.host.nestedClosed.Load() != 1 {
		t.Fatalf("canceled request kept the upstream stream: %+v closed=%d", perr, h.host.nestedClosed.Load())
	}
	finishedN(t, h.eng.all()[0], 1)
	h.idle()
}

// V3: a panicking stream_close callback (also from context.AfterFunc) does
// not escape the plugin.
func TestPanickingNestedCloseIsContained(t *testing.T) {
	h := newHarness(t, "")
	h.host.closePanic = true
	h.host.chunks = reads("data: x\n\n")
	h.startStream("r1", "openai")
	h.host.waitClosed(t)
	h.complete("r1", pluginapi.RequestCompletionSucceeded)
	h.idle()
}

// V4: the last-resort reply of request hooks is a successful Terminate.
func TestLastResortTerminatesRequestHooks(t *testing.T) {
	h := newHarness(t, "")
	for _, m := range []string{pluginabi.MethodRequestInterceptBefore, pluginabi.MethodRequestInterceptAfter} {
		var env struct {
			OK     bool                               `json:"ok"`
			Result pluginapi.RequestInterceptResponse `json:"result"`
		}
		if err := json.Unmarshal(h.p.LastResort(m), &env); err != nil || !env.OK || !env.Result.Terminate || env.Result.StatusCode != 500 {
			t.Fatalf("%s last resort: %+v %v", m, env, err)
		}
	}
	var env struct {
		OK bool `json:"ok"`
	}
	_ = json.Unmarshal(h.p.LastResort(pluginabi.MethodExecutorExecute), &env)
	if env.OK {
		t.Fatal("executor last resort must be an error envelope")
	}
}

func TestRefusalBuilderPanicAtCallTimeStillTerminates(t *testing.T) {
	d := abi.NewDispatcher()
	calls := 0
	abi.Handle(d, "request.intercept_before", func(c abi.Cause) []byte {
		calls++
		if calls > 1 {
			panic("renderer broken")
		}
		return abi.OK(terminate(genericRefusal, 500, "x", "refused"))
	}, func(context.Context, struct{}) (struct{}, *pluginabi.Error) { panic("handler") })
	var env struct {
		OK     bool                               `json:"ok"`
		Result pluginapi.RequestInterceptResponse `json:"result"`
	}
	_ = json.Unmarshal(d.Call(context.Background(), "request.intercept_before", nil), &env)
	if !env.OK || !env.Result.Terminate {
		t.Fatalf("broken renderer degraded to pass-through: %+v", env)
	}
}

// V8: empty keep-alive reads do not extend the idle deadline.
func TestKeepAliveDoesNotExtendIdle(t *testing.T) {
	h := newHarness(t, "limits: {stream_idle_timeout: 60ms}\n")
	h.host.keepAlive = true
	h.startStream("r1", "openai")
	c := h.host.waitClosed(t)
	if c.ErrorDetail == nil || c.ErrorDetail.HTTPStatus != http.StatusGatewayTimeout {
		t.Fatalf("%+v", c)
	}
}

// V9: the permitting action must match the pinned mode.
func TestForwardActionMustMatchMode(t *testing.T) {
	observed := &engine.RequestResult{Action: engine.ForwardObserved, Coverage: engine.Coverage{Complete: true}}
	protected := &engine.RequestResult{Action: engine.ForwardProtected, Coverage: engine.Coverage{Complete: true}}
	t.Run("observed in mask mode", func(t *testing.T) {
		h := newHarness(t, "")
		h.eng.maskResult = observed
		if out := h.before("r1", "openai", nil); !out.Terminate {
			t.Fatal("ForwardObserved accepted in mask mode")
		}
		md := meta("r2", mdSelected, "llm-guard", mdRouteKind, routeKindPluginExecutor, mdRouteID, "x")
		h.before("r2", "openai", md)
		if perr := h.call(pluginabi.MethodExecutorExecute, h.executorReq("r2", "openai", reqBody("openai"), md), nil); perr == nil {
			t.Fatal("strict executor forwarded ForwardObserved in mask mode")
		}
		if len(h.host.upstreamBodies()) != 0 {
			t.Fatal("upstream reached")
		}
	})
	t.Run("protected in observe mode", func(t *testing.T) {
		h := newHarness(t, "bootstrap: {profile: audit-only}\n")
		h.register("bootstrap: {profile: audit-only}\n")
		h.eng.maskResult = protected
		if out := h.before("r1", "openai", nil); !out.Terminate {
			t.Fatal("ForwardProtected accepted in observe mode")
		}
	})
	t.Run("observed in observe mode", func(t *testing.T) {
		h := newHarness(t, "bootstrap: {profile: audit-only}\n")
		h.register("bootstrap: {profile: audit-only}\n")
		h.eng.maskResult = observed
		if out := h.before("r1", "openai", nil); out.Terminate {
			t.Fatalf("%s", out.ResponseBody)
		}
	})
}

// M2: an exchange keeps the fallback setting of the runtime it was admitted on.
func TestFallbackSettingIsPinned(t *testing.T) {
	h := newHarness(t, "")
	out := h.before("r1", "openai", nil)
	h.register("fallback: false\n")
	var rr pluginapi.ResponseInterceptResponse
	h.call(pluginabi.MethodResponseInterceptAfter, responseRequest{ResponseInterceptRequest: pluginapi.ResponseInterceptRequest{
		Kind: "execution", RequestID: "r1", Body: out.Body, StatusCode: 200, Metadata: meta("r1")}}, &rr)
	if !contains(rr.Body, secret) {
		t.Fatal("reconfigure changed the fallback of a pinned exchange")
	}
	out = h.before("r2", "openai", nil)
	h.call(pluginabi.MethodResponseInterceptAfter, responseRequest{ResponseInterceptRequest: pluginapi.ResponseInterceptRequest{
		Kind: "execution", RequestID: "r2", Body: out.Body, StatusCode: 200, Metadata: meta("r2")}}, &rr)
	if len(rr.Body) != 0 {
		t.Fatal("new exchange ignored fallback=false")
	}
}
