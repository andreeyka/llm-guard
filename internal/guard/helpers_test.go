package guard

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/andreeyka/llm-guard/engine"
	"github.com/google/uuid"
	"github.com/lqqyt2423/go-mitmproxy/proxy"
	"llm-guard/internal/config"
)

// testKey is the all-zero marker key of the fixtures.
var testKey = make([]byte, 32)

// fixtureConfig is the factory configuration with a trusted client, so
// continuations keep history, edited before the engine compiles it.
func fixtureConfig(t testing.TB, edits ...func(*config.Config)) config.Config {
	t.Helper()
	cfg, err := config.Read(strings.NewReader("{}"))
	if err != nil {
		t.Fatal(err)
	}
	cfg.TrustedClient = "tester"
	for _, edit := range edits {
		edit(&cfg)
	}
	return cfg
}

// newAddon starts the addon on the rules with the zero marker key and a
// control plane of its own.
func newAddon(t testing.TB, cfg config.Config, r *testRules, s Services) *Addon {
	t.Helper()
	return newAddonKey(t, cfg, r, testKey, s)
}

// newAddonKey is newAddon with another marker key.
func newAddonKey(t testing.TB, cfg config.Config, r *testRules, key []byte, s Services) *Addon {
	t.Helper()
	ctl := r.controller(cfg, s.Capture)
	a, err := New(cfg, ctl, r.catalog, key, s)
	if err != nil {
		t.Fatal(err)
	}
	r.ctl = ctl
	controllers.Store(a, ctl)
	t.Cleanup(func() { controllers.Delete(a) })
	t.Cleanup(a.Close)
	return a
}

// memoryStore is a history store on the given clock (nil: time.Now).
func memoryStore(t testing.TB, clock func() time.Time) *engine.MemoryStore {
	t.Helper()
	s, err := engine.NewMemoryStore(engine.MemoryStoreOptions{MaxBytes: engine.DefaultMemoryStoreMaxBytes, TTL: time.Hour, Clock: clock})
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// fixtureAddon is the factory proxy with a trusted client and a memory history.
func fixtureAddon(t testing.TB, edits ...func(*config.Config)) (*Addon, *engine.MemoryStore) {
	t.Helper()
	h := memoryStore(t, nil)
	return newAddon(t, fixtureConfig(t, edits...), fixtureRules(t), Services{State: h}), h
}

// recorder is an event sink that keeps the final event of every exchange.
type recorder struct {
	mu     sync.Mutex
	events map[string]engine.Event
}

func (r *recorder) Emit(_ context.Context, ev engine.Event) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.events == nil {
		r.events = map[string]engine.Event{}
	}
	r.events[ev.Correlation.ExchangeID] = ev
	return nil
}

func (r *recorder) event(t testing.TB, f *proxy.Flow) engine.Event {
	t.Helper()
	r.mu.Lock()
	defer r.mu.Unlock()
	ev, ok := r.events[f.Id.String()]
	if !ok {
		t.Fatalf("no event for flow %s", f.Id)
	}
	return ev
}

// recordedAddon is the factory proxy whose final events, with originals,
// go to a recorder.
func recordedAddon(t testing.TB, edits ...func(*config.Config)) (*Addon, *recorder) {
	t.Helper()
	rec := &recorder{}
	a := newAddon(t, fixtureConfig(t, edits...), fixtureRules(t), Services{State: memoryStore(t, nil), Journal: rec, Capture: JournalCapture(true, true)})
	return a, rec
}

func flowFor(path, body string) *proxy.Flow {
	return &proxy.Flow{Id: uuid.New(), Request: &proxy.Request{Method: "POST", URL: &url.URL{Scheme: "https", Host: "api.test", Path: path}, Header: http.Header{"Content-Type": []string{"application/json"}, "Authorization": []string{"Bearer fixture-key"}}, Body: []byte(body)}}
}

func startTurn(a *Addon, path, body string) *proxy.Flow {
	f := flowFor(path, body)
	a.Requestheaders(f)
	a.Request(f)
	return f
}

// markerIn returns the first marker of a kind ("login", "domain", …) in text.
func markerIn(t testing.TB, text, kind string) string {
	t.Helper()
	m := regexp.MustCompile(`\[dlp:` + regexp.QuoteMeta(kind) + `:[^\]\s]+\]`).FindString(text)
	if m == "" {
		t.Fatalf("missing %s marker in %q", kind, text)
	}
	return m
}

// respond runs the buffered response path and the delivery of what reaches
// the client, then finishes the flow.
func respond(t testing.TB, a *Addon, f *proxy.Flow, status int, header http.Header, body string) string {
	t.Helper()
	f.Response = &proxy.Response{StatusCode: status, Header: header, Body: []byte(body)}
	a.Responseheaders(f)
	a.Response(f)
	var out []byte
	if r := a.StreamResponseModifier(f, nil); r != nil {
		var err error
		if out, err = io.ReadAll(r); err != nil {
			t.Fatal(err)
		}
	} else {
		out = bytes.Clone(f.Response.Body)
	}
	a.FlowFinished(f, int64(len(out)), true)
	return string(out)
}

func finishJSON(t testing.TB, a *Addon, f *proxy.Flow, body string) string {
	t.Helper()
	return respond(t, a, f, 200, http.Header{"Content-Type": []string{"application/json"}}, body)
}

// streamThrough runs an event-stream response through the addon and
// delivers all of it.
func streamThrough(t testing.TB, a *Addon, f *proxy.Flow, upstream io.Reader) string {
	t.Helper()
	f.Response = &proxy.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"text/event-stream"}}}
	a.Responseheaders(f)
	f.Stream = true
	out, err := io.ReadAll(a.StreamResponseModifier(f, upstream))
	if err != nil {
		t.Fatal(err)
	}
	a.FlowFinished(f, int64(len(out)), true)
	return string(out)
}

// revealing reports whether the engine's privateCopy check finds anything in
// a request document, every JSON name and value included.
func revealing(t testing.TB, a *Addon, format engine.Format, body string) bool {
	t.Helper()
	r := a.engines.Default().Evaluate(t.Context(), nil, engine.EvaluationRequest{Kind: engine.EvaluatePrivateCopy, PrivateCopy: &engine.PrivateCopyRequest{
		Document: engine.Document{Format: format, Operation: engine.Generate, Body: []byte(body)}, EndpointID: engine.CompatibleEndpoint, ContainsOnly: true}})
	if r.Fault != nil || !r.Accepted || r.PrivateCopy == nil {
		t.Fatalf("privateCopy refused: %+v", r.Fault)
	}
	return r.PrivateCopy.Contains
}

// enhanced masks with aliases every rule that has an alias source.
func enhanced(c *config.Config) { c.Bootstrap.GroupMasks = map[string]string{"*": "alias"} }
