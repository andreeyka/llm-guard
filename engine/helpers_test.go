package engine_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"sync"
	"testing"
	"testing/fstest"
	"time"

	"github.com/andreeyka/llm-guard/engine"
)

const (
	email  = "canary.person@corp-example.com"
	email2 = "other.person@corp-example.com"
)

var bg = context.Background()

type keys struct {
	mu   sync.Mutex
	err  error
	size int
}

func (k *keys) Current(context.Context, engine.Scope) (engine.KeyMaterial, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.err != nil {
		return engine.KeyMaterial{}, k.err
	}
	size := 32
	if k.size != 0 {
		size = k.size
	}
	return engine.KeyMaterial{ID: "k1", Bytes: bytes.Repeat([]byte{7}, size)}, nil
}

type sink struct {
	mu     sync.Mutex
	events []engine.Event
	err    error
}

func (s *sink) Emit(_ context.Context, e engine.Event) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.events = append(s.events, e)
	return s.err
}

func (s *sink) all() []engine.Event {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]engine.Event(nil), s.events...)
}

func (s *sink) last(t *testing.T, kind string) engine.Event {
	t.Helper()
	events := s.all()
	for i := len(events) - 1; i >= 0; i-- {
		if events[i].Kind == kind {
			return events[i]
		}
	}
	t.Fatalf("no %s event", kind)
	return engine.Event{}
}

// countingStore counts store calls around a memory store.
type countingStore struct {
	engine.StateStore
	mu                     sync.Mutex
	loads, publish, renews int
	err                    error
}

func (c *countingStore) Load(ctx context.Context, s engine.Scope, id string) (engine.StateSnapshot, bool, error) {
	c.mu.Lock()
	c.loads++
	err := c.err
	c.mu.Unlock()
	if err != nil {
		return engine.StateSnapshot{}, false, err
	}
	return c.StateStore.Load(ctx, s, id)
}

func (c *countingStore) Publish(ctx context.Context, s engine.Scope, id string, snap engine.StateSnapshot) error {
	c.mu.Lock()
	c.publish++
	c.mu.Unlock()
	return c.StateStore.Publish(ctx, s, id, snap)
}

func (c *countingStore) Renew(ctx context.Context, s engine.Scope, parent, id string, snap engine.StateSnapshot) error {
	c.mu.Lock()
	c.renews++
	c.mu.Unlock()
	return c.StateStore.Renew(ctx, s, parent, id, snap)
}

func (c *countingStore) counts() (int, int, int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.loads, c.publish, c.renews
}

type world struct {
	t     testing.TB
	eng   *engine.Engine
	pol   *engine.Policy
	spec  engine.PolicySpec
	keys  *keys
	sink  *sink
	store *countingStore
	mu    sync.Mutex
	now   time.Time
}

type option func(*engine.PolicySpec, *engine.Dependencies, *engine.Options)

func withSpec(f func(*engine.PolicySpec)) option {
	return func(s *engine.PolicySpec, _ *engine.Dependencies, _ *engine.Options) { f(s) }
}

func withDeps(f func(*engine.Dependencies)) option {
	return func(_ *engine.PolicySpec, d *engine.Dependencies, _ *engine.Options) { f(d) }
}

func withCache() option {
	return func(_ *engine.PolicySpec, _ *engine.Dependencies, o *engine.Options) {
		o.Cache = engine.CacheOptions{MaxBytes: 64 << 20, MaxEntries: 1 << 16, TTL: time.Hour}
	}
}

func newWorld(t testing.TB, opts ...option) *world {
	t.Helper()
	w := &world{t: t, keys: &keys{}, sink: &sink{}, now: time.Unix(1_700_000_000, 0)}
	mem, err := engine.NewMemoryStore(engine.MemoryStoreOptions{TTL: time.Hour, Clock: w.clock})
	if err != nil {
		t.Fatal(err)
	}
	w.store = &countingStore{StateStore: mem}
	w.spec = engine.PolicySpec{Budget: engine.DefaultBudget(), Failure: engine.FailurePolicy{ObserveBestEffort: true},
		Capture: engine.CapturePolicy{Mode: engine.CaptureOriginals, MaxBodyBytes: 128 << 10, MaxFindings: 1000, IncludeFindingValues: true}}
	deps := engine.Dependencies{State: w.store, Events: w.sink, Keys: w.keys, Clock: w.clock}
	var o engine.Options
	for _, opt := range opts {
		opt(&w.spec, &deps, &o)
	}
	w.pol = compile(t, w.spec)
	w.eng, err = engine.New(w.pol, o, deps)
	if err != nil {
		t.Fatal(err)
	}
	return w
}

// on returns the world reporting failures to t, for fuzz targets.
func (w *world) on(t testing.TB) *world {
	return &world{t: t, eng: w.eng, pol: w.pol, spec: w.spec, keys: w.keys, sink: w.sink, store: w.store}
}

func (w *world) clock() time.Time {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.now
}

func (w *world) advance(d time.Duration) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.now = w.now.Add(d)
}

func compile(t testing.TB, spec engine.PolicySpec) *engine.Policy {
	t.Helper()
	p, err := engine.Compile(bg, spec)
	if err != nil {
		var f *engine.Fault
		errors.As(err, &f)
		t.Fatalf("compile: %v %+v", err, f)
	}
	return p
}

var scope = engine.Scope{Tenant: "t", Client: "c", Backend: "b"}

func (w *world) beginWith(r engine.BeginRequest) *engine.Exchange {
	w.t.Helper()
	if r.Scope == (engine.Scope{}) {
		r.Scope = scope
	}
	if r.Operation == "" {
		r.Operation = engine.Generate
	}
	if r.EndpointID == "" {
		r.EndpointID = engine.DefaultEndpoint(r.Format, r.Operation, r.Streaming)
	}
	b := w.eng.Begin(bg, r)
	if b.Fault != nil || b.Exchange == nil {
		w.t.Fatalf("begin: %+v", b.Fault)
	}
	return b.Exchange
}

func (w *world) begin(format engine.Format, streaming bool) *engine.Exchange {
	w.t.Helper()
	return w.beginWith(engine.BeginRequest{Format: format, Streaming: streaming})
}

func doc(format engine.Format, body string) engine.Document {
	return engine.Document{Format: format, Operation: engine.Generate, Body: []byte(body)}
}

func (w *world) mask(x *engine.Exchange, format engine.Format, body string) engine.RequestResult {
	w.t.Helper()
	r := x.Mask(bg, doc(format, body))
	if r.Fault != nil || r.Action != engine.ForwardProtected || !r.Coverage.Complete {
		w.t.Fatalf("mask: %+v", r)
	}
	return r
}

var tokenRE = regexp.MustCompile(`##(.*?)##`)

// tokens returns the replacements of the values written as ##value##.
func tokens(t testing.TB, masked []byte, originals ...string) []string {
	t.Helper()
	for _, o := range originals {
		if bytes.Contains(masked, []byte(o)) {
			t.Fatalf("original leaked: %s", masked)
		}
	}
	var out []string
	for _, m := range tokenRE.FindAllSubmatch(masked, -1) {
		out = append(out, string(m[1]))
	}
	if len(out) < len(originals) {
		t.Fatalf("no tokens in %s", masked)
	}
	return out
}

func quote(s string) string {
	b, _ := json.Marshal(s)
	return string(bytes.ReplaceAll(bytes.ReplaceAll(b, []byte(`<`), []byte("<")), []byte(`>`), []byte(">")))
}

func chatRequest(text string, stream bool) string {
	return fmt.Sprintf(`{"model":"m","stream":%t,"messages":[{"role":"user","content":%s}]}`, stream, quote(text))
}

func chatResponse(text string) string {
	return `{"id":"x","object":"chat.completion","choices":[{"index":0,"message":{"role":"assistant","content":` + quote(text) + `},"finish_reason":"stop"}]}`
}

func chatFrame(index int, text string) string {
	return fmt.Sprintf("data: {\"choices\":[{\"index\":%d,\"delta\":{\"content\":%s}}]}\n\n", index, quote(text))
}

func chatEnd(index int) string {
	return fmt.Sprintf("data: {\"choices\":[{\"index\":%d,\"delta\":{},\"finish_reason\":\"stop\"}]}\n\n", index)
}

const chatDone = "data: [DONE]\n\n"

func claudeRequest(text, thread string) string {
	t := ""
	if thread != "" {
		t = `"thread":` + thread + `,`
	}
	return `{"model":"m","max_tokens":64,"stream":true,` + t + `"messages":[{"role":"user","content":` + quote(text) + `}]}`
}

func claudeStream(id string, texts ...string) string {
	var b strings.Builder
	frame := func(kind, data string) { fmt.Fprintf(&b, "event: %s\ndata: %s\n\n", kind, data) }
	frame("message_start", `{"type":"message_start","message":{"id":"`+id+`","type":"message","role":"assistant","content":[]}}`)
	frame("content_block_start", `{"type":"content_block_start","index":0,"content_block":{"type":"text","text":""}}`)
	for _, t := range texts {
		frame("content_block_delta", `{"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":`+quote(t)+`}}`)
	}
	frame("content_block_stop", `{"type":"content_block_stop","index":0}`)
	frame("message_delta", `{"type":"message_delta","delta":{"stop_reason":"end_turn"}}`)
	frame("message_stop", `{"type":"message_stop"}`)
	return b.String()
}

func responsesRequest(text, previous string) string {
	p := ""
	if previous != "" {
		p = `"previous_response_id":"` + previous + `",`
	}
	return `{"model":"m",` + p + `"input":` + quote(text) + `}`
}

func responsesResponse(id, text string) string {
	return `{"id":"` + id + `","object":"response","status":"completed","output":[{"type":"message","id":"m1","role":"assistant","status":"completed","content":[{"type":"output_text","text":` + quote(text) + `,"annotations":[]}]}]}`
}

var (
	jsonInfo = func(f engine.Format) engine.ResponseInfo {
		return engine.ResponseInfo{Format: f, StatusCode: 200, Framing: engine.JSONDocument, MediaType: "application/json"}
	}
	sseInfo = func(f engine.Format) engine.ResponseInfo {
		return engine.ResponseInfo{Format: f, StatusCode: 200, Framing: engine.RawSSE, MediaType: "text/event-stream"}
	}
)

func (w *world) stream(x *engine.Exchange, info engine.ResponseInfo) *engine.Stream {
	w.t.Helper()
	s := x.StartStream(bg, info)
	if s.Fault != nil {
		w.t.Fatalf("start stream: %+v", s.Fault)
	}
	return s.Stream
}

// run pushes chunks and a clean end, returning the concatenated output and
// the last action seen.
func run(t testing.TB, s *engine.Stream, chunks ...string) (string, engine.StreamResult) {
	t.Helper()
	var out strings.Builder
	var last engine.StreamResult
	collect := func(r engine.StreamResult) {
		if r.Action == engine.Abort {
			t.Fatalf("stream aborted: %+v", r.Fault)
		}
		for _, f := range r.Output {
			out.Write(f)
		}
		last = r
	}
	for _, c := range chunks {
		collect(s.Push(bg, []byte(c)))
	}
	collect(s.Finish(bg, engine.StreamEnd{Kind: engine.CleanEOF}))
	return out.String(), last
}

// streamedChat masks a streaming chat request holding the values and returns
// the exchange and the replacement of each value.
func (w *world) streamedChat(values ...string) (*engine.Exchange, []string) {
	w.t.Helper()
	x := w.begin(engine.OpenAIChat, true)
	var text []string
	for _, v := range values {
		text = append(text, "##"+v+"##")
	}
	r := w.mask(x, engine.OpenAIChat, chatRequest(strings.Join(text, " "), true))
	return x, tokens(w.t, r.Body, values...)
}

func mapFS(files map[string]string) fstest.MapFS {
	fs := fstest.MapFS{}
	for name, data := range files {
		fs[name] = &fstest.MapFile{Data: []byte(data)}
	}
	return fs
}

const inventoryRule = `version: 2
rules:
  - id: inventory
    category: PII
    action: enforce
    pattern: 'INV-[0-9]+'
    layout: {value: $match, parts: [{hide: {capture: $value, type: asset_id}}]}
`

func fault(t *testing.T, f *engine.Fault, code string) {
	t.Helper()
	if f == nil || f.Code != code {
		t.Fatalf("want fault %s, got %+v", code, f)
	}
}

// laneText joins the streamed chat content of each choice.
func laneText(t testing.TB, sse string) map[int]string {
	t.Helper()
	out := map[int]string{}
	for _, block := range strings.Split(sse, "\n\n") {
		data, ok := strings.CutPrefix(strings.TrimSpace(block), "data: ")
		if !ok || data == "[DONE]" {
			continue
		}
		var ev struct {
			Choices []struct {
				Index int
				Delta struct{ Content string }
			}
		}
		if err := json.Unmarshal([]byte(data), &ev); err != nil {
			t.Fatalf("frame %q: %v", data, err)
		}
		for _, c := range ev.Choices {
			out[c.Index] += c.Delta.Content
		}
	}
	return out
}
