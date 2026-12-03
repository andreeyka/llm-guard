package portal

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"github.com/andreeyka/llm-guard/console"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

type testService struct{}

func (testService) Call(ctx context.Context, r console.OperationRequest) (console.OperationResponse, error) {
	p, err := console.PrincipalFromContext(ctx)
	if err != nil {
		return console.OperationResponse{}, err
	}
	if r.Query["reveal"] != nil && r.Query["reveal"][0] == "true" {
		if err = p.Allows(console.ScopeReveal); err != nil {
			return console.OperationResponse{}, err
		}
	}
	return console.OperationResponse{Meta: r.Meta, Body: json.RawMessage(`{"text":"<&>","n":9223372036854775807}`)}, nil
}
func portalFixture(t *testing.T) (*Portal, *Broker, console.TicketIssueRequest, context.Context) {
	t.Helper()
	b, ctx, q, _ := fixture(t)
	p, err := New(Config{Transport: console.UITransportConfig{Meta: q.Meta, BasePath: "/api/", AssetBasePath: "/console/", Model: console.ModelS}, Service: testService{}, Broker: b, ListenerURL: "https://listener.test/console/", MCOrigins: []string{"https://mc.test"}, Local: console.LocalIdentity{Credential: testKey("local"), Subject: "owner", InstanceID: "one", Grants: []console.Scope{console.ScopeRead, console.ScopeReveal}}})
	if err != nil {
		t.Fatal(err)
	}
	return p, b, q, ctx
}

type testKey string

func (k testKey) Derive(s string) []byte { h := sha256.Sum256([]byte(string(k) + s)); return h[:] }
func (k testKey) Match(v string) bool    { return v == string(k) }
func request(h http.Handler, method, path, token, origin string, body any) *httptest.ResponseRecorder {
	var buf bytes.Buffer
	if body != nil {
		_ = json.NewEncoder(&buf).Encode(body)
	}
	r := httptest.NewRequest(method, "https://listener.test"+path, &buf)
	if token != "" {
		r.Header.Set("Authorization", "Bearer "+token)
	}
	if origin != "" {
		r.Header.Set("Origin", origin)
	}
	if body != nil {
		r.Header.Set("Content-Type", "application/json")
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}
func TestListenerHTTPBoundary(t *testing.T) {
	p, b, q, ctx := portalFixture(t)
	for _, path := range []string{"/api/status?schema=1&instance_id=one", "/api/flow?schema=1&instance_id=one&flow=x", "/api/ticket"} {
		w := request(p, http.MethodGet, path, "", "", nil)
		if w.Code != 401 && w.Code != 404 {
			t.Fatalf("anonymous %s %d", path, w.Code)
		}
		if w.Header().Get("Cache-Control") != "no-store" {
			t.Fatal("cache")
		}
	}
	ticket, _ := b.Issue(ctx, q)
	exchange := console.TicketExchangeWire{Meta: q.Meta, Ticket: ticket.Token, Binding: q.Binding}
	if w := request(p, "POST", "/api/ticket/exchange", "", "https://evil.test", exchange); w.Code != 403 {
		t.Fatalf("origin %d", w.Code)
	}
	w := request(p, "POST", "/api/ticket/exchange", "", q.Binding.Origin, exchange)
	if w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	var session console.SessionWire
	_ = json.Unmarshal(w.Body.Bytes(), &session)
	if w = request(p, "POST", "/api/ticket/exchange", "", q.Binding.Origin, exchange); w.Code != 401 {
		t.Fatal("replay", w.Code)
	}
	if w = request(p, "GET", "/api/status?schema=1&instance_id=one", session.Session, "", nil); w.Code != 200 {
		t.Fatal(w.Code)
	}
	if w = request(p, "GET", "/api/flow?schema=1&instance_id=one&flow=x&reveal=true", session.Session, "", nil); w.Code != 403 {
		t.Fatal("reveal", w.Code)
	}
	if w = request(p, "PUT", "/api/rules/action", session.Session, q.Binding.Origin, map[string]any{"schema": 1, "instance_id": "one", "expected_version": 1, "rules": []string{"email"}, "action": "observe"}); w.Code != 403 {
		t.Fatal("edit", w.Code)
	}
	if w = request(p, "GET", "/console/", "", "", nil); w.Code != 200 || !strings.Contains(w.Header().Get("Content-Security-Policy"), "frame-ancestors https://mc.test") {
		t.Fatal("shell CSP", w.Code, w.Header())
	}
	if w = request(p, "GET", "/console/no-such-file", "", "", nil); w.Code != 404 {
		t.Fatal("asset catchall", w.Code)
	}
}
func TestManagementBoundary(t *testing.T) {
	p, _, q, ctx := portalFixture(t)
	principal, _ := console.PrincipalFromContext(ctx)
	adapter, err := p.CPA(6)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = p.CPA(5); err == nil {
		t.Fatal("old ABI")
	}
	r := httptest.NewRequest("GET", "https://cpa.test/v0/management/llm-guard/status?schema=1&instance_id=one", nil)
	w := httptest.NewRecorder()
	adapter.Management(w, r, principal)
	if w.Code != 200 || !strings.Contains(w.Body.String(), "9223372036854775807") {
		t.Fatal(w.Code, w.Body.String())
	}
	w = httptest.NewRecorder()
	adapter.Management(w, r, console.Principal{})
	if w.Code != 401 {
		t.Fatal("unverified management")
	}
	r = httptest.NewRequest("POST", "https://cpa.test/v0/management/llm-guard/ticket", strings.NewReader(`{"schema":1,"instance_id":"one","binding":{"audience":"llm-guard-console","instance_id":"one","origin":"https://listener.test","nonce":"`+q.Binding.Nonce+`"},"scopes":["read"]}`))
	r.Header.Set("Content-Type", "application/json")
	w = httptest.NewRecorder()
	adapter.Management(w, r, principal)
	if w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	for _, route := range adapter.ManagementRoutes() {
		if strings.ContainsAny(route.Path, "{*") {
			t.Fatal("dynamic route", route)
		}
	}
}

func TestHTTPSessionExpiryAndCascade(t *testing.T) {
	p, b, q, ctx := portalFixture(t)
	now := time.Now()
	b.cfg.Now = func() time.Time { return now }
	issue := func() (console.Ticket, console.SessionWire) {
		ticket, err := b.Issue(ctx, q)
		if err != nil {
			t.Fatal(err)
		}
		w := request(p, "POST", "/api/ticket/exchange", "", q.Binding.Origin, console.TicketExchangeWire{Meta: q.Meta, Ticket: ticket.Token, Binding: q.Binding})
		if w.Code != 200 {
			t.Fatal(w.Code, w.Body.String())
		}
		var session console.SessionWire
		if err := json.Unmarshal(w.Body.Bytes(), &session); err != nil {
			t.Fatal(err)
		}
		return ticket, session
	}
	ticket, session := issue()
	now = now.Add(console.TicketTTL + time.Second)
	adapter, err := p.CPA(6)
	if err != nil {
		t.Fatal(err)
	}
	principal, _ := console.PrincipalFromContext(ctx)
	body, _ := json.Marshal(console.RevokeRequest{Meta: q.Meta, TicketID: ticket.ID})
	r := httptest.NewRequest("POST", "https://cpa.test/v0/management/llm-guard/ticket/revoke", bytes.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	adapter.Management(w, r, principal)
	if w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	if w = request(p, "GET", "/api/status?schema=1&instance_id=one", session.Session, "", nil); w.Code != 401 || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("cascade", w.Code, w.Header())
	}
	_, session = issue()
	now = now.Add(console.ScopedSessionTTL)
	if w = request(p, "GET", "/api/status?schema=1&instance_id=one", session.Session, "", nil); w.Code != 401 {
		t.Fatal("expired session", w.Code)
	}
}

func TestScopedLogoutNotInterceptedByLocalCookie(t *testing.T) {
	p, b, q, ctx := portalFixture(t)
	ticket, err := b.Issue(ctx, q)
	if err != nil {
		t.Fatal(err)
	}
	session, err := b.Exchange(ctx, console.TicketExchangeRequest{Meta: q.Meta, Ticket: ticket.Token, Binding: q.Binding})
	if err != nil {
		t.Fatal(err)
	}
	w := request(p, "DELETE", "/api/session", session.Bearer, q.Binding.Origin, q.Meta)
	if w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	if w = request(p, "GET", "/api/status?schema=1&instance_id=one", session.Bearer, "", nil); w.Code != 401 {
		t.Fatal("S logout kept bearer", w.Code)
	}
}

func TestPortalLocalLogoutRevokes(t *testing.T) {
	p, _, _, _ := portalFixture(t)
	cfg := p.cfg
	cfg.Transport.Model = console.ModelL
	cfg.Broker = nil
	cfg.MCOrigins = nil
	var err error
	p, err = New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	w := request(p, "POST", "/api/session", "", "", map[string]string{"key": "local"})
	c := w.Result().Cookies()[0]
	r := httptest.NewRequest("DELETE", "https://listener.test/api/session", nil)
	r.AddCookie(c)
	r.Header.Set("X-CSRF-Token", w.Header().Get("X-CSRF-Token"))
	w = httptest.NewRecorder()
	p.ServeHTTP(w, r)
	if w.Code != 204 {
		t.Fatal(w.Code)
	}
	r = httptest.NewRequest("GET", "https://listener.test/api/session", nil)
	r.AddCookie(c)
	w = httptest.NewRecorder()
	p.ServeHTTP(w, r)
	if w.Code != 401 {
		t.Fatal("cookie survived logout", w.Code)
	}
}
func TestPortalAuthRateLimit(t *testing.T) {
	for _, local := range []bool{false, true} {
		p, _, q, _ := portalFixture(t)
		if !local {
			p.sessions = nil
			p.cfg.Local = console.LocalIdentity{}
		}
		for i := 0; i < 11; i++ {
			w := request(p, "GET", "/api/status?schema=1&instance_id=one", "wrong", "", nil)
			want := 401
			if i == 10 {
				want = 429
			}
			if w.Code != want {
				t.Fatalf("local %v attempt %d: %d", local, i, w.Code)
			}
			if want == 429 && w.Header().Get("Retry-After") == "" {
				t.Fatal("missing retry")
			}
		}
		p, _, q, _ = portalFixture(t)
		if !local {
			p.sessions = nil
			p.cfg.Local = console.LocalIdentity{}
		}
		for i := 0; i < 11; i++ {
			w := request(p, "POST", "/api/ticket/exchange", "", q.Binding.Origin, console.TicketExchangeWire{Meta: q.Meta, Ticket: "wrong", Binding: q.Binding})
			want := 401
			if i == 10 {
				want = 429
			}
			if w.Code != want {
				t.Fatalf("exchange local %v attempt %d: %d", local, i, w.Code)
			}
		}
	}
}
func TestManagementOriginRejectsUnsafe(t *testing.T) {
	p, _, _, _ := portalFixture(t)
	for _, origin := range []string{"https://a.com;x", "https://a.com,evil", "http://10.0.0.1", "http://localhost", "https://a.com?", "https://a.com#"} {
		cfg := p.cfg
		cfg.ManagementOrigin = origin
		if _, err := New(cfg); err == nil {
			t.Errorf("accepted %q", origin)
		}
	}
}

func TestPortalLogoutBearerHasNoOriginOracle(t *testing.T) {
	p, _, _, _ := portalFixture(t)
	var baseline *httptest.ResponseRecorder
	for _, tt := range []struct{ key, origin string }{
		{"wrong", ""}, {"wrong", "https://listener.test"}, {"wrong", "https://evil.test"}, {"local", "https://evil.test"},
	} {
		w := request(p, "DELETE", "/api/session", tt.key, tt.origin, nil)
		if baseline == nil {
			baseline = w
		}
		if w.Code != baseline.Code || w.Body.String() != baseline.Body.String() || w.Header().Get("Content-Type") != baseline.Header().Get("Content-Type") {
			t.Errorf("key=%q origin=%q: %d %q, want %d %q", tt.key, tt.origin, w.Code, w.Body.String(), baseline.Code, baseline.Body.String())
		}
	}
}

func TestPortalLogoutCrossOriginFailuresAreLimited(t *testing.T) {
	p, _, _, _ := portalFixture(t)
	for i := 0; i < 10; i++ {
		w := request(p, "DELETE", "/api/session", "wrong", "https://evil.test", nil)
		if w.Code != 403 {
			t.Fatal(i, w.Code)
		}
	}
	for _, key := range []string{"wrong", "local"} {
		w := request(p, "DELETE", "/api/session", key, "https://evil.test", nil)
		if w.Code != 429 || w.Header().Get("Retry-After") == "" {
			t.Fatal(key, w.Code, w.Header())
		}
	}
}
