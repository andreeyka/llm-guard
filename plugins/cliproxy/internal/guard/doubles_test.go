package guard

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"github.com/andreeyka/llm-guard/console/policyctl/policyctltest"
	"gopkg.in/yaml.v3"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/andreeyka/llm-guard/engine"
	"github.com/andreeyka/llm-guard/plugins/cliproxy/internal/abi"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginabi"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginapi"
)

// The secret and its marker used by the fake engine. Leak checks look for
// the secret in everything that leaves towards the host's upstream.
const (
	secret = "ghp_A1b2C3d4E5A1b2C3d4E5A1b2C3d4E5abcdef"
	marker = "[dlp:secret:FAKE0001]"
)

// fakeEngine is a deterministic double: Mask replaces the secret with the
// marker, Restore/Push do the reverse. Hooks inject failures.
type fakeEngine struct {
	mu        sync.Mutex
	exchanges []*fakeExchange
	begins    atomic.Int64
	beginErr  *engine.Fault
	onMask    func(ctx context.Context) // runs inside Mask (sleep, panic)
	maskFault *engine.Fault
	verifyNo  bool
	restore   string // "", "pass" or "abort"
	holdBytes string // Push holds output ending with this prefix until Finish
	pushAbort bool
	panicPush bool
	closed    atomic.Bool

	onBegin    func()                    // runs inside Begin (sleep, panic)
	onVerify   func(ctx context.Context) // runs inside Verify
	onRestore  func(ctx context.Context) // runs inside Restore
	maskResult *engine.RequestResult     // overrides the Mask result
	pushResult *engine.StreamResult      // overrides Push results
	finResult  *engine.StreamResult      // overrides Stream.Finish results
}

func (f *fakeEngine) Begin(_ context.Context, _ engine.RouteContext, req engine.BeginRequest) (Exchange, *engine.Fault) {
	f.begins.Add(1)
	if f.onBegin != nil {
		f.onBegin()
	}
	if f.beginErr != nil {
		return nil, f.beginErr
	}
	x := &fakeExchange{eng: f, req: req}
	f.mu.Lock()
	f.exchanges = append(f.exchanges, x)
	f.mu.Unlock()
	return x, nil
}

func (f *fakeEngine) Status() engine.Status {
	return engine.Status{Ready: true, Revision: "fake-rev"}
}
func (f *fakeEngine) Close(context.Context) error { f.closed.Store(true); return nil }

// Prepare never reuses: tests rebuild through their factory.
func (f *fakeEngine) Prepare(context.Context, Config) (Prepared, bool, error) { return nil, false, nil }

func (f *fakeEngine) all() []*fakeExchange {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]*fakeExchange(nil), f.exchanges...)
}

type fakeExchange struct {
	eng        *fakeEngine
	req        engine.BeginRequest
	mu         sync.Mutex
	masks      int
	body       []byte
	finishes   []engine.Delivery
	streamEnds []engine.StreamEnd
	// running counts engine operations in progress; finishedDuringOp records
	// an Exchange.Finish that overlapped one (review B1).
	backend, attempt string
	running          atomic.Int64
	finishedDuringOp atomic.Int64
}

func (x *fakeExchange) BindBackend(_ context.Context, b string) engine.BindingResult {
	x.mu.Lock()
	defer x.mu.Unlock()
	if x.backend != "" && x.backend != b {
		return engine.BindingResult{Fault: &engine.Fault{Code: "backend_mismatch"}}
	}
	x.backend = b
	return engine.BindingResult{Bound: true}
}

func (x *fakeExchange) BindAttempt(_ context.Context, a string) engine.BindingResult {
	x.mu.Lock()
	defer x.mu.Unlock()
	if x.attempt != "" && x.attempt != a {
		return engine.BindingResult{Fault: &engine.Fault{Code: "attempt_mismatch"}}
	}
	x.attempt = a
	return engine.BindingResult{Bound: true}
}

func (x *fakeExchange) enter() func() {
	x.running.Add(1)
	return func() { x.running.Add(-1) }
}

func (x *fakeExchange) Mask(ctx context.Context, d engine.Document) engine.RequestResult {
	defer x.enter()()
	x.mu.Lock()
	x.masks++
	second := x.masks > 1
	x.mu.Unlock()
	if x.eng.onMask != nil {
		x.eng.onMask(ctx)
	}
	if second {
		return engine.RequestResult{Fault: &engine.Fault{Code: "invalid_state"}}
	}
	if x.eng.maskFault != nil {
		return engine.RequestResult{Fault: x.eng.maskFault}
	}
	if r := x.eng.maskResult; r != nil {
		out := *r
		out.Body = bytes.ReplaceAll(d.Body, []byte(secret), []byte(marker))
		return out
	}
	if d.Format != x.req.Format || d.Operation != x.req.Operation {
		return engine.RequestResult{Fault: &engine.Fault{Code: "format_mismatch"}}
	}
	out := bytes.ReplaceAll(d.Body, []byte(secret), []byte(marker))
	x.mu.Lock()
	x.body = out
	x.mu.Unlock()
	return engine.RequestResult{Action: engine.ForwardProtected, Body: bytes.Clone(out), Changed: true, Coverage: engine.Coverage{Complete: true}}
}

func (x *fakeExchange) Verify(ctx context.Context, d engine.Document) engine.VerificationResult {
	defer x.enter()()
	if x.eng.onVerify != nil {
		x.eng.onVerify(ctx)
	}
	x.mu.Lock()
	defer x.mu.Unlock()
	if x.eng.verifyNo || x.body == nil || !bytes.Equal(d.Body, x.body) || d.Format != x.req.Format {
		return engine.VerificationResult{Fault: &engine.Fault{Code: "digest_mismatch"}}
	}
	return engine.VerificationResult{Verified: true}
}

func (x *fakeExchange) Restore(ctx context.Context, info engine.ResponseInfo, body []byte) engine.ResponseResult {
	defer x.enter()()
	if x.eng.onRestore != nil {
		x.eng.onRestore(ctx)
	}
	switch x.eng.restore {
	case "pass":
		return engine.ResponseResult{Action: engine.PassUpstream, Body: bytes.Clone(body), Partial: true, Fault: &engine.Fault{Code: "parse"}}
	case "abort":
		return engine.ResponseResult{Fault: &engine.Fault{Code: "abort"}}
	}
	if info.Format != x.req.Format || info.StatusCode == 0 {
		return engine.ResponseResult{Fault: &engine.Fault{Code: "identity"}}
	}
	return engine.ResponseResult{Action: engine.Deliver, Body: bytes.ReplaceAll(body, []byte(marker), []byte(secret)), Changed: true}
}

func (x *fakeExchange) StartStream(_ context.Context, info engine.ResponseInfo) (Stream, *engine.Fault) {
	if info.Format != x.req.Format || info.Framing == engine.FramingInvalid {
		return nil, &engine.Fault{Code: "identity"}
	}
	return &fakeStream{x: x}, nil
}

func (x *fakeExchange) Finish(_ context.Context, d engine.Delivery) engine.Completion {
	if x.running.Load() > 0 {
		x.finishedDuringOp.Add(1)
	}
	x.mu.Lock()
	x.finishes = append(x.finishes, d)
	x.mu.Unlock()
	return engine.Completion{Done: true}
}

func (x *fakeExchange) finished() []engine.Delivery {
	x.mu.Lock()
	defer x.mu.Unlock()
	return append([]engine.Delivery(nil), x.finishes...)
}

func (x *fakeExchange) maskCalls() int {
	x.mu.Lock()
	defer x.mu.Unlock()
	return x.masks
}

type fakeStream struct {
	x       *fakeExchange
	pending []byte
}

func (s *fakeStream) Push(_ context.Context, chunk []byte) engine.StreamResult {
	if s.x.eng.panicPush {
		panic("push " + secret)
	}
	if r := s.x.eng.pushResult; r != nil {
		return *r
	}
	if s.x.eng.pushAbort {
		return engine.StreamResult{Fault: &engine.Fault{Code: "abort"}}
	}
	s.pending = append(s.pending, chunk...)
	if h := s.x.eng.holdBytes; h != "" && bytes.HasSuffix(s.pending, []byte(h)) {
		return engine.StreamResult{Action: engine.Hold}
	}
	out := bytes.ReplaceAll(s.pending, []byte(marker), []byte(secret))
	s.pending = nil
	return engine.StreamResult{Action: engine.Deliver, Output: [][]byte{out}}
}

func (s *fakeStream) Finish(_ context.Context, end engine.StreamEnd) engine.StreamResult {
	s.x.mu.Lock()
	s.x.streamEnds = append(s.x.streamEnds, end)
	s.x.mu.Unlock()
	if r := s.x.eng.finResult; r != nil {
		return *r
	}
	if end.Kind == engine.ClientCanceled || end.Kind == engine.DeadlineExceeded {
		return engine.StreamResult{Fault: &engine.Fault{Code: "canceled"}}
	}
	tail := s.pending
	s.pending = nil
	if len(tail) == 0 {
		return engine.StreamResult{Action: engine.Deliver}
	}
	return engine.StreamResult{Action: engine.PassUpstream, Output: [][]byte{tail}, Partial: true}
}

// fakeHost implements the host callbacks of CPA: nested model execution
// (recording every body that would reach the upstream), stream reads from a
// script and the client stream sink.
type fakeHost struct {
	mu           sync.Mutex
	upstream     [][]byte // bodies of host.model.execute*
	chunks       []pluginapi.HostModelStreamReadResponse
	readDelay    time.Duration
	blockRead    chan struct{} // when set, reads block until closed/stream_close
	respond      func(body []byte) pluginapi.HostModelExecutionResponse
	execErr      *pluginabi.Error
	emitErr      bool
	emitted      [][]byte
	closes       []streamUpdate
	nestedClosed atomic.Int64
	closedCh     chan struct{}
	reads        int

	openGate   chan struct{}       // when set, execute_stream blocks until closed
	closePanic bool                // host.model.stream_close panics (review V3)
	keepAlive  bool                // reads return empty payloads forever
	credential *credentialIdentity // patch S4c: credential of the last attempt
}

func newFakeHost() *fakeHost {
	return &fakeHost{closedCh: make(chan struct{}, 16)}
}

func (h *fakeHost) Call(method string, req []byte) ([]byte, error) {
	switch method {
	case pluginabi.MethodHostModelExecute, pluginabi.MethodHostModelExecuteStream:
		var r hostModelRequest
		_ = json.Unmarshal(req, &r)
		h.mu.Lock()
		h.upstream = append(h.upstream, bytes.Clone(r.Body))
		h.mu.Unlock()
		if h.execErr != nil {
			return abi.Fail(h.execErr), errors.New("rc")
		}
		if method == pluginabi.MethodHostModelExecuteStream {
			if h.openGate != nil {
				<-h.openGate
			}
			return abi.OK(pluginapi.HostModelStreamResponse{StatusCode: 200, StreamID: "up-1",
				Headers: map[string][]string{"Content-Type": {"text/event-stream"}}}), nil
		}
		resp := pluginapi.HostModelExecutionResponse{StatusCode: 200, Body: bytes.Clone(r.Body)}
		resp.Headers = map[string][]string{"Content-Type": {"application/json"}}
		if h.respond != nil {
			resp = h.respond(r.Body)
		}
		return abi.OK(hostExecution{HostModelExecutionResponse: resp, Credential: h.credential}), nil
	case pluginabi.MethodHostModelStreamRead:
		if h.blockRead != nil {
			<-h.blockRead
			return abi.Fail(pluginabi.NewError("closed", "stream closed", 499)), errors.New("rc")
		}
		time.Sleep(h.readDelay)
		if h.keepAlive {
			time.Sleep(5 * time.Millisecond)
			return abi.OK(pluginapi.HostModelStreamReadResponse{}), nil
		}
		h.mu.Lock()
		defer h.mu.Unlock()
		if h.reads >= len(h.chunks) {
			return abi.OK(pluginapi.HostModelStreamReadResponse{Done: true}), nil
		}
		c := h.chunks[h.reads]
		h.reads++
		return abi.OK(c), nil
	case pluginabi.MethodHostModelStreamClose:
		if h.closePanic {
			h.nestedClosed.Add(1)
			panic("stream_close transport failure")
		}
		if h.nestedClosed.Add(1) == 1 && h.blockRead != nil {
			close(h.blockRead)
		}
		return abi.OK(struct{}{}), nil
	case pluginabi.MethodHostStreamEmit:
		var u streamUpdate
		_ = json.Unmarshal(req, &u)
		if h.emitErr {
			return abi.Fail(pluginabi.NewError("gone", "client gone", 499)), errors.New("rc")
		}
		h.mu.Lock()
		h.emitted = append(h.emitted, u.Payload)
		h.mu.Unlock()
		return abi.OK(struct{}{}), nil
	case pluginabi.MethodHostStreamClose:
		var u streamUpdate
		_ = json.Unmarshal(req, &u)
		h.mu.Lock()
		h.closes = append(h.closes, u)
		h.mu.Unlock()
		h.closedCh <- struct{}{}
		return abi.OK(struct{}{}), nil
	}
	return abi.Fail(pluginabi.NewError("unknown_method", method, 501)), errors.New("rc")
}

func (h *fakeHost) upstreamBodies() [][]byte {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([][]byte(nil), h.upstream...)
}

func (h *fakeHost) waitClosed(t *testing.T) streamUpdate {
	t.Helper()
	select {
	case <-h.closedCh:
	case <-time.After(5 * time.Second):
		t.Fatal("client stream was not closed")
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.closes[len(h.closes)-1]
}

func (h *fakeHost) emittedText() string {
	h.mu.Lock()
	defer h.mu.Unlock()
	return string(bytes.Join(h.emitted, nil))
}

// assertNoUpstreamSecret is the leak check of every scenario.
func (h *fakeHost) assertNoUpstreamSecret(t *testing.T) {
	t.Helper()
	for i, b := range h.upstreamBodies() {
		if bytes.Contains(b, []byte(secret)) {
			t.Fatalf("LEAK: upstream body %d contains the secret: %s", i, b)
		}
	}
}

// harness wires a Plugin with a fake engine and host.
type harness struct {
	t       *testing.T
	dataDir string // one data_dir per harness, like a real deployment
	p       *Plugin
	eng     *fakeEngine
	host    *fakeHost
}

func newHarness(t *testing.T, yaml string) *harness {
	t.Helper()
	eng := &fakeEngine{}
	h := &harness{t: t, eng: eng, host: newFakeHost()}
	h.p = New(Options{Factory: func(ctx context.Context, _ Config, res Resources) (Engine, error) {
		if res.Fingerprinter != nil {
			if _, err := res.Fingerprinter(ctx); err != nil {
				return nil, err
			}
		}
		return eng, nil
	}})
	h.p.SetHost(h.host)
	h.register(yaml)
	t.Cleanup(func() {
		h.p.table.sweep(time.Now().Add(1000*time.Hour), time.Hour)
		h.p.Shutdown()
	})
	return h
}

func (h *harness) register(yaml string) registration {
	h.t.Helper()
	if h.dataDir == "" {
		h.dataDir = h.t.TempDir()
		if err := os.Chmod(h.dataDir, 0700); err != nil {
			h.t.Fatal(err)
		}
	}
	cfg := "data_dir: " + h.dataDir + "\n" + yaml
	if !strings.Contains(yaml, "rulesets:") {
		cfg += "\n" + referenceRuleSets(h.t)
	}
	var reg registration
	h.call(pluginabi.MethodPluginRegister, map[string]any{"config_yaml": []byte(cfg), "schema_version": 11}, &reg)
	return reg
}

// call performs an RPC through the dispatcher and decodes the envelope.
// It returns the envelope error, if any.
func (h *harness) call(method string, req any, out any) *pluginabi.Error {
	h.t.Helper()
	raw, err := json.Marshal(req)
	if err != nil {
		h.t.Fatal(err)
	}
	reply := h.p.Call(method, raw)
	var env struct {
		OK     bool             `json:"ok"`
		Result json.RawMessage  `json:"result"`
		Error  *pluginabi.Error `json:"error"`
	}
	if err := json.Unmarshal(reply, &env); err != nil {
		h.t.Fatalf("%s: bad envelope %s", method, reply)
	}
	if !env.OK {
		if env.Error == nil {
			h.t.Fatalf("%s: failed envelope without error", method)
		}
		return env.Error
	}
	if out != nil && len(env.Result) > 0 {
		if err := json.Unmarshal(env.Result, out); err != nil {
			h.t.Fatalf("%s: decode result: %v", method, err)
		}
	}
	return nil
}

func reqBody(format string) []byte {
	text := "deploy with token " + secret + " please"
	switch format {
	case "claude":
		return mustJSON(map[string]any{"model": "echo", "max_tokens": 10, "messages": []any{map[string]any{"role": "user", "content": text}}})
	case "openai-response":
		return mustJSON(map[string]any{"model": "echo", "input": text})
	case "gemini":
		return mustJSON(map[string]any{"contents": []any{map[string]any{"role": "user", "parts": []any{map[string]any{"text": text}}}}})
	}
	return mustJSON(map[string]any{"model": "echo", "messages": []any{map[string]any{"role": "user", "content": text}}})
}

func meta(requestID string, extra ...string) map[string]any {
	md := map[string]any{mdRequestID: requestID, pluginapi.CallerScopeMetadataKey: "scope-1", mdRequestPath: "/v1/chat/completions"}
	for i := 0; i+1 < len(extra); i += 2 {
		md[extra[i]] = extra[i+1]
	}
	return md
}

// before calls intercept_before for a request id and format.
func (h *harness) before(id, format string, md map[string]any) pluginapi.RequestInterceptResponse {
	h.t.Helper()
	if md == nil {
		md = meta(id)
	}
	var out pluginapi.RequestInterceptResponse
	if err := h.call(pluginabi.MethodRequestInterceptBefore, interceptRequest{RequestInterceptRequest: pluginapi.RequestInterceptRequest{
		RequestID: id, SourceFormat: format, Body: reqBody(format), CallerScope: "scope-1", Metadata: md,
	}}, &out); err != nil {
		h.t.Fatalf("intercept_before returned an RPC error (fail-open in CPA): %+v", err)
	}
	if out.Terminate && bytes.Contains(out.ResponseBody, []byte(secret)) {
		h.t.Fatalf("refusal body leaks the secret")
	}
	return out
}

func (h *harness) executorReq(id, format string, payload []byte, md map[string]any) executorRequest {
	if md == nil {
		md = meta(id)
	}
	return executorRequest{ExecutorRequest: pluginapi.ExecutorRequest{
		Model: "echo", Format: format, SourceFormat: format, Payload: payload, OriginalRequest: payload, Metadata: md,
	}, StreamID: "out-1", HostCallbackID: "cb-1"}
}

func (h *harness) complete(id string, outcome pluginapi.RequestCompletionOutcome) {
	h.t.Helper()
	h.call(pluginabi.MethodRequestComplete, completionRequest{RequestCompletion: pluginapi.RequestCompletion{
		RequestID: id, Outcome: outcome, StatusCode: 200, Metadata: meta(id),
	}}, nil)
}

func contains(b []byte, s string) bool { return strings.Contains(string(b), s) }

// finishedN waits until the exchange was finished n times (finalization is
// asynchronous) and returns the deliveries.
func finishedN(t *testing.T, x *fakeExchange, n int) []engine.Delivery {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for len(x.finished()) < n {
		if time.Now().After(deadline) {
			t.Fatalf("exchange finished %d times, want %d", len(x.finished()), n)
		}
		time.Sleep(2 * time.Millisecond)
	}
	return x.finished()
}

// idle waits until no admission slot is held.
func (h *harness) idle() {
	h.t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for h.p.busy() != 0 {
		if time.Now().After(deadline) {
			h.t.Fatalf("slots still held: %d", h.p.busy())
		}
		time.Sleep(2 * time.Millisecond)
	}
}

var (
	referenceOnce sync.Once
	referenceYAML string
	referenceErr  error
)

// referenceRuleSets is the rulesets section of the test configurations:
// the engine's reference catalog as local rule-sets, converted once per
// test binary.
func referenceRuleSets(t testing.TB) string {
	t.Helper()
	referenceOnce.Do(func() {
		dir, err := os.MkdirTemp("", "cliproxy-rulesets-")
		if err != nil {
			referenceErr = err
			return
		}
		subs, err := policyctltest.WriteBuiltin(dir)
		if err != nil {
			referenceErr = err
			return
		}
		out, err := yaml.Marshal(map[string]any{"rulesets": subs})
		referenceYAML, referenceErr = string(out), err
	})
	if referenceErr != nil {
		t.Fatal(referenceErr)
	}
	return referenceYAML
}
