package guard

import (
	"bufio"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/andreeyka/llm-guard/console/journal"
	"github.com/andreeyka/llm-guard/engine"
	"github.com/lqqyt2423/go-mitmproxy/proxy"
	"llm-guard/internal/config"
)

// Regression tests for the S11 review (S11-review-codex.md): each one is a
// reviewer probe turned into an assertion.

// B1: two clients whose only credential is URL userinfo, through the real
// proxy listener: Bob never continues Alice's response, and his
// continuation is refused before the provider sees it.
func TestUserinfoCredentialsIsolateHistory(t *testing.T) {
	a, _ := fixtureAddon(t)
	var mu sync.Mutex
	var seen []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		user, pass, _ := r.BasicAuth()
		mu.Lock()
		seen = append(seen, user+"/"+pass)
		mu.Unlock()
		io.Copy(io.Discard, r.Body)
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{"id":"A","status":"completed","output":[]}`)
	}))
	defer server.Close()
	p, err := proxy.NewProxy(&proxy.Options{CaRootPath: t.TempDir(), StreamLargeBodies: a.cfg.MaxBodyBytes + 1})
	if err != nil {
		t.Fatal(err)
	}
	p.AddAddon(a)
	addr := serveTestProxy(t, p)
	send := func(user, pass, body string) (int, string) {
		u, _ := url.Parse(server.URL + "/v1/responses")
		u.User = url.UserPassword(user, pass)
		conn := dialTest(t, addr)
		defer conn.Close()
		// Raw absolute form without Authorization: the transport derives
		// Basic credentials from the userinfo, as a client may rely on.
		fmt.Fprintf(conn, "POST %s HTTP/1.1\r\nHost: %s\r\nContent-Type: application/json\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", u, u.Host, len(body), body)
		res, err := http.ReadResponse(bufio.NewReader(conn), nil)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		out, _ := io.ReadAll(res.Body)
		return res.StatusCode, string(out)
	}
	if status, body := send("alice", "key-a", `{"input":"ada@lab.test"}`); status != http.StatusOK {
		t.Fatal(status, body)
	}
	status, body := send("bob", "key-b", `{"input":"hello again","previous_response_id":"A"}`)
	if status != http.StatusUnprocessableEntity || !strings.Contains(body, engine.CodeMissingParent) {
		t.Fatalf("Bob continued Alice's response: %d %s", status, body)
	}
	if status, body := send("alice", "key-a", `{"input":"hello again","previous_response_id":"A"}`); status != http.StatusOK {
		t.Fatalf("Alice lost her own history: %d %s", status, body)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(seen) != 2 || seen[0] != "alice/key-a" || seen[1] != "alice/key-a" {
		t.Fatalf("provider saw %v", seen)
	}
}

// B1: the credential identity covers every source of the registry policy,
// and a request without a credential, or with an ambiguous one, has no
// backend, so its continuation is refused.
func TestCredentialSourcesBindTheScope(t *testing.T) {
	a, h := fixtureAddon(t)
	catalog := a.catalog
	scopeOf := func(mutate func(*proxy.Flow)) engine.Scope {
		f := flowFor("/v1/responses", "{}")
		f.Request.Header.Del("Authorization")
		mutate(f)
		return a.scope(f.Request, engine.OpenAIResponses, catalog)
	}
	alice := scopeOf(func(f *proxy.Flow) { f.Request.URL.User = url.UserPassword("alice", "key-a") })
	bob := scopeOf(func(f *proxy.Flow) { f.Request.URL.User = url.UserPassword("bob", "key-b") })
	keyA := scopeOf(func(f *proxy.Flow) { f.Request.URL.RawQuery = "key=a" })
	keyB := scopeOf(func(f *proxy.Flow) { f.Request.URL.RawQuery = "key=b" })
	if alice.Backend == "" || alice == bob || keyA == keyB || keyA.Backend == "" {
		t.Fatal("credential sources share a scope", alice, bob, keyA, keyB)
	}
	for name, mutate := range map[string]func(*proxy.Flow){
		"none": func(*proxy.Flow) {},
		"userinfo + header": func(f *proxy.Flow) {
			f.Request.URL.User = url.User("u")
			f.Request.Header.Set("Authorization", "Bearer x")
		},
		"repeated header": func(f *proxy.Flow) { f.Request.Header["X-Api-Key"] = []string{"a", "b"} },
	} {
		if s := scopeOf(mutate); s.Backend != "" {
			t.Errorf("%s: backend %q", name, s.Backend)
		}
	}
	// A parent stored for the fixture credential is unreachable without one.
	first := startTurn(a, "/v1/responses", `{"input":"ada@lab.test"}`)
	finishJSON(t, a, first, `{"id":"A","status":"completed","output":[]}`)
	if _, ok, _ := h.Load(t.Context(), a.scope(first.Request, engine.OpenAIResponses, catalog), "A"); !ok {
		t.Fatal("missing root")
	}
	for name, mutate := range map[string]func(*proxy.Flow){
		"none":      func(f *proxy.Flow) { f.Request.Header.Del("Authorization") },
		"ambiguous": func(f *proxy.Flow) { f.Request.Header.Add("Authorization", "Bearer other") },
	} {
		const body = `{"input":"again","previous_response_id":"A"}`
		f := flowFor("/v1/responses", body)
		mutate(f)
		a.Requestheaders(f)
		a.Request(f)
		if f.Response == nil || !strings.Contains(string(f.Response.Body), engine.CodeBackendRequired) || string(f.Request.Body) != body {
			t.Errorf("%s: continuation without an attested credential: %+v", name, f.Response)
		}
		a.FlowFinished(f, 0, true)
	}
}

// I1: a clean response, with nothing masked, is a known parent: its
// continuation is masked, buffered and streamed alike.
func TestCleanParentContinues(t *testing.T) {
	a, _ := fixtureAddon(t)
	root := startTurn(a, "/v1/responses", `{"input":"hello"}`)
	finishJSON(t, a, root, `{"id":"A","status":"completed","output":[]}`)
	next := startTurn(a, "/v1/responses", `{"input":"ada@lab.test","previous_response_id":"A"}`)
	if next.Response != nil || !strings.Contains(string(next.Request.Body), "[dlp:login:") {
		t.Fatalf("continuation of a clean root: %+v %s", next.Response, next.Request.Body)
	}
	finishJSON(t, a, next, `{"id":"B","status":"completed","output":[]}`)
	stream := startTurn(a, "/v1/responses", `{"input":"hi","stream":true}`)
	streamThrough(t, a, stream, strings.NewReader("event: response.completed\ndata: {\"type\":\"response.completed\",\"response\":{\"id\":\"S\",\"status\":\"completed\",\"output\":[]}}\n\n"))
	if g := startTurn(a, "/v1/responses", `{"input":"again","previous_response_id":"S"}`); g.Response != nil {
		t.Fatalf("continuation of a clean streamed root: %s", g.Response.Body)
	}
}

// I2: after a successful Mask the host may still refuse (signed body) or,
// under pass, forward the original; the journal reports what really left.
func TestJournalSentRequestIsWhatWasSent(t *testing.T) {
	for _, policy := range []string{config.UnsupportedBlock, config.UnsupportedPass} {
		store, err := journal.Open(filepath.Join(t.TempDir(), "journal"), time.Hour, time.Now)
		if err != nil {
			t.Fatal(err)
		}
		w := journal.NewWriter(store, true, true)
		a := journaled(t, nil, w, true, true, func(c *config.Config) { c.Bootstrap.OnUnsupported = policy })
		const original = `{"input":"ada@lab.test"}`
		f := flowFor("/v1/responses", original)
		f.Request.Header.Set("Content-MD5", "signed")
		a.Requestheaders(f)
		a.Request(f)
		a.FlowFinished(f, 0, true)
		if err := w.Close(); err != nil {
			t.Fatal(err)
		}
		rec, err := store.Flow(journal.WithOriginals(t.Context()), f.Id.String())
		if err != nil || rec.Reason != "signed_body" {
			t.Fatal(policy, rec, err)
		}
		if policy == config.UnsupportedPass && (string(f.Request.Body) != original || rec.SentRequest.Text != original) {
			t.Errorf("pass: upstream %s, journal %q", f.Request.Body, rec.SentRequest.Text)
		}
		if policy == config.UnsupportedBlock && rec.SentRequest.Available {
			t.Errorf("block: an unsent body reported as sent: %q", rec.SentRequest.Text)
		}
		store.Close()
	}
}

// I3: a response passed upstream keeps the engine's diagnosis as the reason.
func TestPassUpstreamKeepsReason(t *testing.T) {
	store, err := journal.Open(filepath.Join(t.TempDir(), "journal"), time.Hour, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	w := journal.NewWriter(store, true, true)
	a := journaled(t, nil, w, true, true)
	f := startTurn(a, "/v1/responses", `{"input":"ada@lab.test"}`)
	if got := finishJSON(t, a, f, `{"malformed"`); got != `{"malformed"` {
		t.Fatal(got)
	}
	g, tok := streamTurn(t, a, engine.OpenAIChat)
	streamThrough(t, a, g, strings.NewReader(wireDelta(engine.OpenAIChat, 0, tok[:5])+"data: {bad json}\n\n"))
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{f.Id.String(), g.Id.String()} {
		rec, err := store.Flow(journal.WithOriginals(t.Context()), id)
		if err != nil || !rec.Partial || rec.Reason != engine.CodeRestoreFailed {
			t.Errorf("record %s: partial %v reason %q err %v", id, rec.Partial, rec.Reason, err)
		}
	}
}

// I4: the host emits only what the contract allows; any other stream result,
// unknown actions included, ends the transport without its output.
func TestStreamResultsCheckedAtHostBoundary(t *testing.T) {
	out := [][]byte{[]byte("frame")}
	diag := &engine.Fault{Code: engine.CodeRestoreFailed}
	for _, tc := range []struct {
		name string
		r    engine.StreamResult
		ok   bool
	}{
		{"deliver", engine.StreamResult{Action: engine.Deliver, Output: out}, true},
		{"deliver with fault", engine.StreamResult{Action: engine.Deliver, Output: out, Fault: diag}, false},
		{"pass upstream", engine.StreamResult{Action: engine.PassUpstream, Output: out, Partial: true, Fault: diag}, true},
		{"pass upstream not partial", engine.StreamResult{Action: engine.PassUpstream, Output: out}, false},
		{"hold", engine.StreamResult{Action: engine.Hold}, true},
		{"hold with output", engine.StreamResult{Action: engine.Hold, Output: out}, false},
		{"abort", engine.StreamResult{Action: engine.Abort, Output: out, Fault: diag}, false},
		{"unknown", engine.StreamResult{Action: engine.ResponseAction(99), Output: out}, false},
	} {
		s := engineStream{fl: &flow{}}
		s.take(tc.r)
		if tc.ok != (s.err == nil) || !tc.ok && len(s.out) != 0 {
			t.Errorf("%s: queued %d, err %v", tc.name, len(s.out), s.err)
		}
	}
}

// I4: a Mask result leaves the proxy only as a complete, faultless forward
// action that matches the configured mode.
func TestMaskResultsCheckedAtHostBoundary(t *testing.T) {
	mask, _ := fixtureAddon(t)
	observe, _ := fixtureAddon(t, func(c *config.Config) { c.Bootstrap.Profile = "audit-only" })
	complete := engine.Coverage{Complete: true}
	for _, tc := range []struct {
		name string
		a    *Addon
		r    engine.RequestResult
		ok   bool
	}{
		{"protected", mask, engine.RequestResult{Action: engine.ForwardProtected, Coverage: complete}, true},
		{"protected incomplete", mask, engine.RequestResult{Action: engine.ForwardProtected}, false},
		{"protected with fault", mask, engine.RequestResult{Action: engine.ForwardProtected, Coverage: complete, Fault: &engine.Fault{Code: "x"}}, false},
		{"observed in mask mode", mask, engine.RequestResult{Action: engine.ForwardObserved, Coverage: complete}, false},
		{"observed", observe, engine.RequestResult{Action: engine.ForwardObserved, Coverage: complete}, true},
		{"observed changed", observe, engine.RequestResult{Action: engine.ForwardObserved, Coverage: complete, Changed: true}, false},
		{"protected in observe mode", observe, engine.RequestResult{Action: engine.ForwardProtected, Coverage: complete}, false},
		{"reject", mask, engine.RequestResult{Action: engine.Reject, Coverage: complete}, false},
		{"unknown", mask, engine.RequestResult{Action: engine.RequestAction(99), Coverage: complete}, false},
	} {
		if got := forwardable(tc.a.bundle().DefaultPolicy.Mode(), tc.r); got != tc.ok {
			t.Errorf("%s: %v", tc.name, got)
		}
	}
}

// M1: in observe mode a request without findings is journaled clean.
func TestObserveWithoutFindingsIsClean(t *testing.T) {
	store, err := journal.Open(filepath.Join(t.TempDir(), "journal"), time.Hour, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	w := journal.NewWriter(store, true, true)
	a := journaled(t, nil, w, true, true, func(c *config.Config) { c.Bootstrap.Profile = "audit-only" })
	clean := startTurn(a, "/v1/responses", `{"input":"hello"}`)
	finishJSON(t, a, clean, `{"id":"A","status":"completed","output":[]}`)
	found := startTurn(a, "/v1/responses", `{"input":"ada@lab.test"}`)
	finishJSON(t, a, found, `{"id":"B","status":"completed","output":[]}`)
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	for f, want := range map[*proxy.Flow]string{clean: "clean", found: "observed"} {
		if rec, err := store.Flow(journal.WithOriginals(t.Context()), f.Id.String()); err != nil || rec.Status != want {
			t.Errorf("status %q, want %q (%v)", rec.Status, want, err)
		}
	}
}
