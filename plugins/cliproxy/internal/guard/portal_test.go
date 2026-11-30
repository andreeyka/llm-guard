package guard

import (
	"context"
	"encoding/json"
	"fmt"
	"github.com/andreeyka/llm-guard/console"
	"github.com/andreeyka/llm-guard/console/portal"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	cj "github.com/andreeyka/llm-guard/console/journal"
	"github.com/andreeyka/llm-guard/engine"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginapi"
)

type portalJournal struct{ store *cj.Store }

func (j portalJournal) Store() *cj.Store { return j.store }
func (j portalJournal) Close() error     { return j.store.Close() }

func (j portalJournal) Emit(context.Context, engine.Event) error { return nil }
func (j portalJournal) Fingerprinter() engine.Fingerprinter      { return nil }
func (j portalJournal) Dropped() uint64                          { return 0 }
func TestPortalRegistrationAndLifecycle(t *testing.T) {
	_ = RegisterJournal("portal-test", func(_ context.Context, s JournalSpec) (Journal, error) {
		store, e := cj.Open(t.TempDir()+"/journal", time.Hour, time.Now)
		return portalJournal{store}, e
	})
	t.Setenv("S13_TEST_KEY", strings.Repeat("k", 32))
	h := newHarness(t, "journal:\n  store: portal-test\nportal:\n  enabled: true\n  instance_id: test\n  listen: 127.0.0.1:0\n  listener_url: http://127.0.0.1:19081/console/\n  management_origin: https://cpa.test\n  mc_origins: [https://mc.test]\n  key_env: S13_TEST_KEY\n")
	m := h.p.currentPortal()
	if m == nil {
		t.Fatal("portal not started", h.p.Status(), h.p.configurePortal(context.Background(), h.p.runtime().cfg))
	}
	reg, _ := h.p.managementRegister(context.Background(), pluginapi.ManagementRegistrationRequest{})
	paths := map[string]bool{}
	for _, r := range reg.Routes {
		key := r.Method + " " + r.Path
		if paths[key] {
			t.Fatal("duplicate", key)
		}
		paths[key] = true
		if strings.ContainsAny(r.Path, "{*") {
			t.Fatal("wildcard", r.Path)
		}
	}
	if !paths["GET /llm-guard/capabilities"] || len(reg.Resources) < 20 {
		t.Fatal("missing console registrations", reg)
	}
	for _, r := range reg.Resources {
		if strings.HasSuffix(r.Path, "/") {
			t.Fatal("host strips trailing slash", r.Path)
		}
	}
	response, err := h.p.managementHandle(context.Background(), managementRequest{ManagementRequest: pluginapi.ManagementRequest{Method: "GET", Path: "/v0/management/llm-guard/capabilities", Query: url.Values{"schema": {"1"}, "instance_id": {"test"}}}})
	if err != nil || response.StatusCode != 200 {
		t.Fatal(response, err)
	}
	address := "http://" + m.listener.Addr().String() + "/api/v1/status?schema=1&instance_id=test"
	resp, e := http.Get(address)
	if e != nil {
		t.Fatal(e)
	}
	resp.Body.Close()
	if resp.StatusCode != 401 {
		t.Fatal("anonymous", resp.StatusCode)
	}
	req, _ := http.NewRequest("GET", address, nil)
	req.Header.Set("Authorization", "Bearer "+strings.Repeat("k", 32))
	resp, e = http.DefaultClient.Do(req)
	if e != nil {
		t.Fatal(e)
	}
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatal("local", resp.StatusCode)
	}
	if _, err := h.p.quiesce(context.Background(), struct{}{}); err != nil {
		t.Fatal(err)
	}
	if _, e = http.Get(address); e == nil {
		t.Fatal("listener alive after quiesce")
	}
	response, _ = h.p.managementHandle(context.Background(), managementRequest{ManagementRequest: pluginapi.ManagementRequest{Method: "GET", Path: "/v0/management/llm-guard/capabilities", Query: url.Values{"schema": {"1"}, "instance_id": {"test"}}}})
	if response.StatusCode != 503 {
		t.Fatal("management admitted after quiesce", response.StatusCode)
	}
	h.register("journal: {store: portal-test}\nportal:\n  enabled: true\n  instance_id: test\n  listen: " + m.listener.Addr().String() + "\n  listener_url: http://127.0.0.1:19081/console/\n  management_origin: https://cpa.test\n  key_env: S13_TEST_KEY\n")
	if next := h.p.currentPortal(); next == nil || next == m || next.listener.Addr().String() != m.listener.Addr().String() {
		t.Fatal("plugin did not rebind the drained listener", h.p.Status())
	}
	resp, e = http.DefaultClient.Do(req)
	if e != nil {
		t.Fatal(e)
	}
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatal("rebound listener", resp.StatusCode)
	}
}

func TestPortalRegistrationAcknowledgement(t *testing.T) {
	_ = RegisterJournal("portal-ack", func(_ context.Context, s JournalSpec) (Journal, error) {
		store, e := cj.Open(t.TempDir()+"/journal", time.Hour, time.Now)
		return portalJournal{store}, e
	})
	h := newHarness(t, "journal:\n  store: portal-ack\nportal:\n  enabled: true\n  instance_id: test\n  management_origin: https://cpa.test\n")
	m := h.p.currentPortal()
	if m == nil {
		t.Fatal(h.p.Status())
	}
	routes, resources := m.registration()
	result := registrationResult{Generation: 2}
	for _, r := range routes {
		result.Routes = append(result.Routes, registrationRoute{Kind: "management", Method: r.Method, Path: r.Path, FullPath: "/v0/management" + r.Path, Accepted: true})
	}
	for _, r := range resources {
		result.Routes = append(result.Routes, registrationRoute{Kind: "resource", Method: "GET", Path: r.Path, FullPath: r.Path, Accepted: true})
	}
	h.p.managementRegistered(context.Background(), result)
	if s := h.p.Status(); s.PortalFault != "" || s.PortalRegistration != "host_confirmed" || s.PortalGeneration != 2 {
		t.Fatal(s)
	}
	result.Generation = 1
	result.Routes[0].Accepted = false
	result.Routes[0].Reason = "plugin_conflict"
	result.Routes[0].ConflictPluginID = "other"
	h.p.managementRegistered(context.Background(), result)
	if h.p.Status().PortalFault != "" {
		t.Fatal("stale generation won")
	}
	result.Generation = 3
	h.p.managementRegistered(context.Background(), result)
	if h.p.Status().PortalFault != "route_conflict" {
		t.Fatal(h.p.Status())
	}
	out, _ := m.handle(context.Background(), pluginapi.ManagementRequest{Method: "GET", Path: "/v0/management/llm-guard/capabilities"})
	if out.StatusCode != 503 {
		t.Fatal("rejected mount admitted", out.StatusCode)
	}
	if h.p.healthEndpoint(context.Background(), pluginapi.ManagementRequest{}).StatusCode != 503 {
		t.Fatal("health ignores route conflict")
	}
}

func TestPortalStockSelfCheck(t *testing.T) {
	for _, conflict := range []bool{false, true} {
		t.Run(fmt.Sprint(conflict), func(t *testing.T) {
			_ = RegisterJournal("portal-probe", func(_ context.Context, s JournalSpec) (Journal, error) {
				store, e := cj.Open(t.TempDir()+"/journal", time.Hour, time.Now)
				return portalJournal{store}, e
			})
			h := newHarness(t, "journal:\n  store: portal-probe\nportal:\n  enabled: true\n  instance_id: test\n  management_origin: https://cpa.test\n")
			m := h.p.currentPortal()
			if m == nil {
				t.Fatal(h.p.Status())
			}
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if strings.HasPrefix(r.URL.Path, "/v0/management/") && r.Header.Get("Authorization") != "Bearer admin" {
					t.Error("probe missing transient authentication")
				}
				if conflict && r.URL.Path == "/v0/management/llm-guard/capabilities" {
					http.Error(w, "other plugin", 409)
					return
				}
				out, ok := m.handle(r.Context(), pluginapi.ManagementRequest{Method: r.Method, Path: r.URL.Path, Headers: r.Header, Query: r.URL.Query()})
				if !ok {
					http.NotFound(w, r)
					return
				}
				for k, v := range out.Headers {
					w.Header()[k] = v
				}
				w.WriteHeader(out.StatusCode)
				w.Write(out.Body)
			}))
			defer srv.Close()
			m.checkOrigin = srv.URL
			m.broker, _ = portal.NewBroker(portal.BrokerConfig{InstanceID: "test", Origin: "https://listener.test", Grants: []console.Scope{console.ScopeRead}})
			ctx, _ := console.WithPrincipal(context.Background(), m.managementPrincipal())
			meta := console.Meta{Schema: 1, InstanceID: "test"}
			binding := console.TicketBinding{Audience: console.TicketAudience, InstanceID: "test", Origin: "https://listener.test", Nonce: strings.Repeat("A", 43)}
			ticket, issueErr := m.broker.Issue(ctx, console.TicketIssueRequest{Meta: meta, Binding: binding, Scopes: []console.Scope{console.ScopeRead}})
			if issueErr != nil {
				t.Fatal(issueErr)
			}
			session, exchangeErr := m.broker.Exchange(ctx, console.TicketExchangeRequest{Meta: meta, Ticket: ticket.Token, Binding: binding})
			if exchangeErr != nil {
				t.Fatal(exchangeErr)
			}
			err := m.checkRoutes(context.Background(), "Bearer admin")
			if (err != nil) != conflict {
				t.Fatal(err)
			}
			s := h.p.Status()
			if conflict && s.PortalFault != "route_conflict" {
				t.Fatal(s)
			}
			if !conflict && s.PortalRegistration != "self_checked" {
				t.Fatal(s)
			}
			_, authErr := m.broker.Authenticate(ctx, console.Credentials{Model: console.ModelS, InstanceID: "test", Session: session.Bearer})
			if (authErr != nil) != conflict {
				t.Fatal("self-check did not revoke S on conflict", authErr)
			}
		})
	}
}

func TestPortalRuleWritesPublishAndAudit(t *testing.T) {
	_ = RegisterJournal("portal-control", func(_ context.Context, s JournalSpec) (Journal, error) {
		store, e := cj.Open(t.TempDir()+"/journal", time.Hour, time.Now)
		return portalJournal{store}, e
	})
	h := newRealHarness(t, "journal: {store: portal-control}\nportal: {enabled: true, instance_id: test, management_origin: https://cpa.test}\n")
	m := h.p.currentPortal()
	if m == nil {
		t.Fatal(h.p.Status())
	}
	call := func(method, path string, body []byte) pluginapi.ManagementResponse {
		query := url.Values{}
		if method == "GET" {
			query = url.Values{"schema": {"1"}, "instance_id": {"test"}}
		}
		out, ok := m.handle(context.Background(), pluginapi.ManagementRequest{Method: method, Path: "/v0/management/llm-guard/" + path, Query: query, Headers: http.Header{"Content-Type": {"application/json"}}, Body: body})
		if !ok || out.StatusCode != 200 {
			t.Fatalf("%s: %v %s", path, ok, out.Body)
		}
		return out
	}
	out := call("GET", "capabilities", nil)
	var caps console.CapabilitySet
	if err := json.Unmarshal(out.Body, &caps); err != nil {
		t.Fatal(err)
	}
	found := false
	for _, op := range caps.Operations {
		found = found || op == console.OpRulesActions
	}
	if !found {
		t.Fatal("write service not installed")
	}
	before := h.p.Status().Revision
	body := mustJSON(map[string]any{"schema": 1, "instance_id": "test", "expected_revision": h.p.Rules().Snapshot().Revision, "rules": []string{"github_token"}, "action": "disabled", "note": map[string]string{"reason": "portal integration"}})
	call("PUT", "rule-actions", body)
	if h.p.Status().Revision == before {
		t.Fatal("engine did not publish portal edit")
	}
	out = call("GET", "rule-history", nil)
	if !strings.Contains(string(out.Body), `"subject":"cpa-management"`) || !strings.Contains(string(out.Body), "portal integration") {
		t.Fatal("missing verified audit", string(out.Body))
	}
}

func (j portalJournal) EmitDurable(context.Context, engine.Event) error { return nil }
