package guard

import (
	"context"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/andreeyka/llm-guard/engine"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginabi"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginapi"
)

func waitLifecycle(t *testing.T, ok func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !ok() {
		if time.Now().After(deadline) {
			t.Fatal("lifecycle did not settle")
		}
		time.Sleep(time.Millisecond)
	}
}

func TestFinalizeRecoversAnnotatePanic(t *testing.T) {
	h := newHarness(t, "")
	h.before("finalize", "openai", nil)
	e := h.p.table.get(keyOf(meta("finalize"), "scope-1"))
	var calls atomic.Int32
	e.annotate = func(ctx context.Context) context.Context {
		if calls.Add(1) == 2 {
			panic("annotate")
		}
		return ctx
	}
	e.ctx(context.Background())
	h.complete("finalize", pluginapi.RequestCompletionSucceeded)
	waitLifecycle(t, func() bool { return h.p.counters.get("panic:finalize") == 1 && e.rt.active() == 0 })
	finished := h.eng.all()[0].finished()
	if len(finished) != 1 || finished[0].Outcome != engine.DeliverySucceeded {
		t.Fatalf("Finish after annotation panic = %+v, want one successful delivery", finished)
	}
	if _, err := h.p.quiesce(context.Background(), struct{}{}); err != nil {
		t.Fatal(err)
	}
}

type lifecycleExchange struct {
	Exchange
	running  atomic.Int32
	finished atomic.Bool
	overlap  atomic.Bool
	finishes atomic.Int32
	entered  chan struct{}
	unblock  chan struct{}
}

func (x *lifecycleExchange) BindAttempt(context.Context, string) engine.BindingResult {
	x.running.Add(1)
	defer x.running.Add(-1)
	if x.finished.Load() {
		x.overlap.Store(true)
	}
	if x.entered != nil {
		close(x.entered)
		<-x.unblock
	}
	return engine.BindingResult{Bound: true}
}
func (x *lifecycleExchange) Finish(context.Context, engine.Delivery) engine.Completion {
	x.finished.Store(true)
	if x.running.Load() != 0 {
		x.overlap.Store(true)
	}
	time.Sleep(100 * time.Microsecond)
	if x.running.Load() != 0 {
		x.overlap.Store(true)
	}
	x.finishes.Add(1)
	return engine.Completion{Done: true}
}
func afterLifecycle(h *harness, id string) {
	h.p.interceptAfter(context.Background(), interceptRequest{RequestInterceptRequest: pluginapi.RequestInterceptRequest{RequestID: id, CallerScope: "scope-1", Metadata: meta(id, mdAttempt, "1")}})
}
func TestInterceptAfterNeverOverlapsFinish(t *testing.T) {
	h := newHarness(t, "")
	for i := 0; i < 300; i++ {
		id := fmt.Sprint(i)
		h.before(id, "openai", nil)
		e := h.p.table.get(keyOf(meta(id), "scope-1"))
		x := &lifecycleExchange{Exchange: e.ex}
		e.ex = x
		start := make(chan struct{})
		var wg sync.WaitGroup
		wg.Add(2)
		go func() { defer wg.Done(); <-start; afterLifecycle(h, id) }()
		go func() { defer wg.Done(); <-start; h.complete(id, pluginapi.RequestCompletionSucceeded) }()
		close(start)
		wg.Wait()
		waitLifecycle(t, func() bool { return x.finishes.Load() == 1 })
		if x.overlap.Load() {
			t.Fatalf("iteration %d: BindAttempt overlapped/followed Finish", i)
		}
	}
}
func TestInterceptAfterBindHoldsFinish(t *testing.T) {
	h := newHarness(t, "limits:\n  mask_timeout: 10ms\n")
	h.before("blocked", "openai", nil)
	e := h.p.table.get(keyOf(meta("blocked"), "scope-1"))
	x := &lifecycleExchange{Exchange: e.ex, entered: make(chan struct{}), unblock: make(chan struct{})}
	e.ex = x
	var once sync.Once
	unblock := func() { once.Do(func() { close(x.unblock) }) }
	defer unblock()
	done := make(chan struct{})
	go func() { defer close(done); afterLifecycle(h, "blocked") }()
	select {
	case <-x.entered:
	case <-time.After(5 * time.Second):
		t.Fatal("BindAttempt did not start")
	}
	h.complete("blocked", pluginapi.RequestCompletionSucceeded)
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("after hook exceeded deadline")
	}
	if x.finishes.Load() != 0 || e.rt.active() != 1 {
		t.Fatal("Finish did not wait for BindAttempt")
	}
	unblock()
	waitLifecycle(t, func() bool { return x.finishes.Load() == 1 && e.rt.active() == 0 })
	if x.overlap.Load() {
		t.Fatal("Finish overlapped BindAttempt")
	}
}

func TestEntryOpRejectsFinishedEntry(t *testing.T) {
	e := &entry{done: true}
	_, outcome := entryOp(context.Background(), nil, e, "invalid", time.Second, func(context.Context) bool { t.Error("operation ran after Finish"); return true })
	if outcome != boundedTimeout || e.refs != 0 {
		t.Fatalf("outcome=%v refs=%d", outcome, e.refs)
	}
}

func TestRetainRejectsTerminalEntry(t *testing.T) {
	for _, done := range []bool{false, true} {
		tab := newTable(nil)
		e := &entry{done: done, delivery: &engine.Delivery{}, owner: ownerExecutor}
		tab.m[e.key] = e
		if tab.retain(e.key) != nil || e.refs != 0 || e.owner != ownerExecutor {
			t.Fatal("terminal entry retained or owner changed")
		}
	}
	tab := newTable(nil)
	e := &entry{owner: ownerFallback}
	tab.m[e.key] = e
	if tab.retain(e.key) != e || e.refs != 1 || e.owner != ownerFallback {
		t.Fatal("live retain changed ownership")
	}
	tab.release(e)
}

func TestEntryOpAnnotatePanicReleasesAdmission(t *testing.T) {
	cfg, err := ParseConfig([]byte("data_dir: " + t.TempDir() + "\n"))
	if err != nil {
		t.Fatal(err)
	}
	rt := newRuntime(cfg, &fakeEngine{}, "")
	if !rt.acquire() {
		t.Fatal("admission failed")
	}
	tab := newTable(func() (context.Context, context.CancelFunc) {
		return context.WithTimeout(context.Background(), time.Second)
	})
	x := &fakeExchange{}
	e := newEntry(rt, x, exchangeKey{}, wireFormat{}, engine.Generate, time.Now())
	var calls atomic.Int32
	e.annotate = func(ctx context.Context) context.Context {
		if calls.Add(1) == 1 {
			panic("annotation failed")
		}
		return ctx
	}
	tab.insert(e)
	panicked := false
	func() {
		defer func() { panicked = recover() != nil }()
		entryOp(context.Background(), tab, e, "annotate", time.Second, func(context.Context) bool {
			t.Error("operation ran despite annotation panic")
			return true
		})
	}()
	if !panicked {
		t.Fatal("annotation panic was not exercised")
	}
	tab.terminate(e, engine.Delivery{Outcome: engine.DeliveryFailed})
	tab.release(e) // Drop the caller's reference, as the RPC handler does.
	e.mu.Lock()
	refs := e.refs
	e.mu.Unlock()
	if refs != 0 {
		t.Fatalf("annotation panic leaked %d references (active=%d)", refs, rt.active())
	}
	waitLifecycle(t, func() bool { return rt.active() == 0 })
	if len(x.finished()) != 1 {
		t.Fatalf("Finish calls = %d, want 1", len(x.finished()))
	}
}

func TestInterceptAfterSkipsTerminalReferencedCredential(t *testing.T) {
	h := newHarness(t, "")
	h.before("terminal-credential", "openai", nil)
	e := h.p.table.retain(keyOf(meta("terminal-credential"), "scope-1"))
	if e == nil {
		t.Fatal("missing prepared exchange")
	}
	defer h.p.table.release(e) // Keep the terminal entry published throughout the hook.
	e.serve("original-backend", identityHost)
	original := e.route()
	h.complete("terminal-credential", pluginapi.RequestCompletionSucceeded)
	e.mu.Lock()
	terminal, done, refs := e.delivery != nil, e.done, e.refs
	e.mu.Unlock()
	if !terminal || done || refs != 1 {
		t.Fatalf("invalid fixture: terminal=%v done=%v refs=%d", terminal, done, refs)
	}
	_, err := h.p.interceptAfter(context.Background(), interceptRequest{RequestInterceptRequest: pluginapi.RequestInterceptRequest{
		RequestID: "terminal-credential", CallerScope: "scope-1",
		Metadata: meta("terminal-credential", mdAttempt, "late-attempt", mdCredentialID, "new-credential", mdCredentialNamespace, "provider"),
	}})
	if err != nil {
		t.Fatal(err)
	}
	if got := e.route(); got != original {
		t.Errorf("terminal credential changed: got %+v, want %+v", got, original)
	}
	if h.p.attestedCredential.Load() {
		t.Error("serveCredential ran on a terminal entry")
	}
	x := h.eng.all()[0]
	x.mu.Lock()
	attempt := x.attempt
	x.mu.Unlock()
	if attempt != "" {
		t.Errorf("BindAttempt ran on a terminal entry: %q", attempt)
	}
}

func TestAnnotatePanicDoesNotLeakSlots(t *testing.T) {
	t.Run("interceptBefore_before_begin", func(t *testing.T) {
		h := newHarness(t, "")
		h.p.annotate = func(context.Context, ExchangeInfo) context.Context {
			panic("annotate before begin")
		}
		out := h.before("panic-before-begin", "openai", nil)
		if !out.Terminate {
			t.Fatal("expected fail-closed refusal after annotate panic")
		}
		if got := h.p.runtime().active(); got != 0 {
			t.Fatalf("rt.active() = %d, want 0", got)
		}
		if got := h.p.busy(); got != 0 {
			t.Fatalf("p.busy() = %d, want 0", got)
		}
	})

	t.Run("interceptBefore_during_mask", func(t *testing.T) {
		h := newHarness(t, "")
		var calls atomic.Int32
		h.p.annotate = func(ctx context.Context, _ ExchangeInfo) context.Context {
			if calls.Add(1) == 2 {
				panic("annotate during mask")
			}
			return ctx
		}
		out := h.before("panic-before-mask", "openai", nil)
		if !out.Terminate {
			t.Fatal("expected fail-closed refusal after annotate panic in mask")
		}
		waitLifecycle(t, func() bool { return h.p.busy() == 0 && h.p.runtime().active() == 0 })
		if xs := h.eng.all(); len(xs) != 1 || len(xs[0].finished()) != 1 {
			t.Fatalf("expected exchange to be finalized after panic before insert: %d", len(xs))
		}
	})

	t.Run("claimExchange", func(t *testing.T) {
		h := newHarness(t, "")
		out := h.before("panic-claim", "openai", nil)
		e := h.p.table.get(keyOf(meta("panic-claim"), "scope-1"))
		if e == nil {
			t.Fatal("missing prepared exchange")
		}
		var calls atomic.Int32
		e.annotate = func(ctx context.Context) context.Context {
			if calls.Add(1) == 1 {
				panic("annotate in claimExchange authorize")
			}
			return ctx
		}
		perr := h.call(pluginabi.MethodExecutorExecute, h.executorReq("panic-claim", "openai", out.Body, nil), nil)
		if perr == nil {
			t.Fatal("expected error envelope on panic in claimExchange")
		}
		h.complete("panic-claim", pluginapi.RequestCompletionFailed)
		waitLifecycle(t, func() bool { return h.p.busy() == 0 && h.p.runtime().active() == 0 })
		if xs := h.eng.all(); len(xs) != 1 || len(xs[0].finished()) != 1 {
			t.Fatalf("expected exchange Finish after claimExchange panic")
		}
	})

	t.Run("executeStream_before_open", func(t *testing.T) {
		h := newHarness(t, "")
		out := h.before("panic-stream-pre", "openai", nil)
		e := h.p.table.get(keyOf(meta("panic-stream-pre"), "scope-1"))
		if e == nil {
			t.Fatal("missing prepared exchange")
		}
		var calls atomic.Int32
		e.annotate = func(ctx context.Context) context.Context {
			// Call 1: verify in claimExchange; Call 2: e.ctx in executeStream before HostCall.
			if calls.Add(1) == 2 {
				panic("annotate in executeStream before open")
			}
			return ctx
		}
		perr := h.call(pluginabi.MethodExecutorExecuteStream, h.executorReq("panic-stream-pre", "openai", out.Body, nil), nil)
		if perr == nil {
			t.Fatal("expected error envelope on panic in executeStream")
		}
		h.complete("panic-stream-pre", pluginapi.RequestCompletionFailed)
		waitLifecycle(t, func() bool { return h.p.busy() == 0 && h.p.runtime().active() == 0 })
		if xs := h.eng.all(); len(xs) != 1 || len(xs[0].finished()) != 1 {
			t.Fatalf("expected exchange Finish after executeStream pre-open panic")
		}
	})

	t.Run("executeStream_after_open_closes_nested", func(t *testing.T) {
		h := newHarness(t, "")
		out := h.before("panic-stream-post", "openai", nil)
		e := h.p.table.get(keyOf(meta("panic-stream-post"), "scope-1"))
		if e == nil {
			t.Fatal("missing prepared exchange")
		}
		var calls atomic.Int32
		e.annotate = func(ctx context.Context) context.Context {
			// Call 1: verify in claimExchange; Call 2: f.ctx in executeStream;
			// Call 3: entryOp(start_stream) after HostCall opened the nested stream.
			if calls.Add(1) == 3 {
				panic("annotate in executeStream start_stream")
			}
			return ctx
		}
		perr := h.call(pluginabi.MethodExecutorExecuteStream, h.executorReq("panic-stream-post", "openai", out.Body, nil), nil)
		if perr == nil {
			t.Fatal("expected error envelope on panic in executeStream start_stream")
		}
		if got := h.host.nestedClosed.Load(); got != 1 {
			t.Fatalf("nestedClosed = %d, want 1", got)
		}
		h.complete("panic-stream-post", pluginapi.RequestCompletionFailed)
		waitLifecycle(t, func() bool { return h.p.busy() == 0 && h.p.runtime().active() == 0 })
		if xs := h.eng.all(); len(xs) != 1 || len(xs[0].finished()) != 1 {
			t.Fatalf("expected exchange Finish after executeStream post-open panic")
		}
	})
}
