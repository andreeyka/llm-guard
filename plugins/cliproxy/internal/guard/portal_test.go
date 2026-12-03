package guard

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"github.com/andreeyka/llm-guard/console"
	"github.com/andreeyka/llm-guard/console/portal"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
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
	cfg := "journal:\n  store: portal-test\nportal:\n  enabled: true\n  instance_id: test\n  listen: 127.0.0.1:0\n  listener_url: http://127.0.0.1:19081/console/\n  management_origin: https://cpa.test\n  mc_origins: [https://mc.test]\n  key_env: S13_TEST_KEY\n"
	h := newHarness(t, cfg)
	m := h.p.currentPortal()
	if m == nil {
		t.Fatal("portal not started", h.p.Status())
	}
	acceptPortalRegistration(h.p, m)
	originalAddr := m.listener.Addr().String()
	h.register(cfg)
	if h.p.currentPortal() != m || m.listener.Addr().String() != originalAddr {
		t.Fatal("unchanged configuration replaced listener")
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
	address := "http://" + m.listener.Addr().String() + "/api/status?schema=1&instance_id=test"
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
			requests := 0
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				requests++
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
			err := m.checkRoutes(context.Background(), probeCredential{{"Authorization", "Bearer admin"}})
			if (err != nil) != conflict {
				t.Fatal(err)
			}
			routes, resources := m.registration()
			if requests != len(routes)+len(resources) {
				t.Fatal("expected one probe per route", requests)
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
	acceptPortalRegistration(h.p, m)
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
		found = found || op == console.OpRulesAction
	}
	if !found {
		t.Fatal("write service not installed")
	}
	status := call("GET", "status", nil)
	if strings.Contains(string(status.Body), `"mask_style"`) || !strings.Contains(string(status.Body), `"host_kind":"cliproxy"`) ||
		strings.Contains(string(status.Body), `"supports_model_routes"`) || !strings.Contains(string(status.Body), `"policy_version":1`) ||
		!strings.Contains(string(status.Body), `"rule_control":true`) {
		t.Fatal("status", string(status.Body))
	}
	ctl := h.p.Controller()
	mutation := func(ver int64, extra map[string]any) []byte {
		body := map[string]any{"schema": 1, "instance_id": "test", "expected_version": ver}
		for k, v := range extra {
			body[k] = v
		}
		return mustJSON(body)
	}
	call("PUT", "rules/group-mask", mutation(ctl.Current().Version, map[string]any{"group": "*", "mask_mode": "alias"}))
	before := h.p.Status().Revision
	call("PUT", "rules/action", mutation(ctl.Current().Version, map[string]any{"rules": []string{"github_token"}, "action": "disabled"}))
	if h.p.Status().Revision == before {
		t.Fatal("engine did not publish portal edit")
	}
	if got := ctl.Current().Policy.GroupMasks["*"]; got != "alias" {
		t.Fatal("rule edit reset the group mask mode", got)
	}
	out = call("GET", "policy", nil)
	var view console.PolicyView
	if err := json.Unmarshal(out.Body, &view); err != nil || view.Version != ctl.Current().Version ||
		view.Policy.GroupMasks["*"] != "alias" || view.Policy.RuleOverrides["github_token"] != "disabled" {
		t.Fatalf("unexpected policy view: %s (%v)", out.Body, err)
	}
	// A publication the engines refuse is not acknowledged and leaves the
	// active policy as it was while syncing the reverted store version.
	prevRev := ctl.Current().DefaultPolicy.Revision()
	ver := ctl.Current().Version
	re := h.p.runtime().eng.(*realEngine)
	if err := re.engines.Close(context.Background()); err != nil {
		t.Fatal(err)
	}
	failed, ok := m.handle(context.Background(), pluginapi.ManagementRequest{Method: "PUT", Path: "/v0/management/llm-guard/rules/action", Headers: http.Header{"Content-Type": {"application/json"}},
		Body: mutation(ver, map[string]any{"rules": []string{"github_token"}, "action": "enforce"})})
	if !ok || failed.StatusCode < 400 || ctl.Current().DefaultPolicy.Revision() != prevRev || ctl.Current().Version != ver+2 {
		t.Fatal("failed publication acknowledged", failed)
	}
	if r, _ := ctl.Current().CatalogMeta.Rule("github_token"); r.EffectiveAction != "disabled" {
		t.Fatal("failed publication changed the catalog")
	}
}

func (j portalJournal) EmitDurable(context.Context, engine.Event) error { return nil }

func TestSafeProbeOrigin(t *testing.T) {
	for _, origin := range []string{"http://cpa.test", "http://192.0.2.1", "http://localhost", "https://cpa.test/path", "https://u:p@cpa.test"} {
		if safeProbeOrigin(origin) == nil {
			t.Fatal("unsafe origin", origin)
		}
	}
	for _, origin := range []string{"https://cpa.test", "http://127.0.0.1:9000", "http://[::1]:9000"} {
		if err := safeProbeOrigin(origin); err != nil {
			t.Fatal(err)
		}
	}
}
func TestPortalProbeTransientRetry(t *testing.T) {
	n := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n++
		if n == 1 {
			w.WriteHeader(503)
			return
		}
		w.Header().Set("X-LLMGuard-Route-Probe", "proof")
		w.WriteHeader(204)
	}))
	defer srv.Close()
	m := &portalMount{checkOrigin: srv.URL, probe: "proof", checks: map[string]string{}, management: []portal.Registration{{Method: "GET", Path: "/probe"}}}
	if m.checkRoutes(context.Background(), probeCredential{{"Authorization", "Bearer admin"}}) == nil || m.checked {
		t.Fatal("transient became final")
	}
	if m.checkRoutes(context.Background(), probeCredential{{"Authorization", "Bearer admin"}}) == nil || n != 1 {
		t.Fatal("backoff skipped")
	}
	m.retryAt = time.Time{}
	if err := m.checkRoutes(context.Background(), probeCredential{{"Authorization", "Bearer admin"}}); err != nil || !m.checked || n != 2 {
		t.Fatal("retry failed", err, n)
	}
}

func TestPortalReplacementAfterDrainTimeout(t *testing.T) {
	_ = RegisterJournal("portal-timeout", func(_ context.Context, s JournalSpec) (Journal, error) {
		store, e := cj.Open(t.TempDir()+"/journal", time.Hour, time.Now)
		return portalJournal{store}, e
	})
	t.Setenv("S13_KEY_A", strings.Repeat("a", 32))
	t.Setenv("S13_KEY_B", strings.Repeat("b", 32))
	h := newHarness(t, "journal: {store: portal-timeout}\nportal: {enabled: true, instance_id: test, listen: '127.0.0.1:0', listener_url: 'http://127.0.0.1:19081/console/', management_origin: 'https://cpa.test', key_env: S13_KEY_A}\n")
	old := h.p.currentPortal()
	if old == nil || !old.enter() {
		t.Fatal("missing portal")
	}
	defer old.leave()
	cfg := h.p.runtime().cfg
	cfg.Portal.KeyEnv = "S13_KEY_B"
	plan, err := planPortal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if err := h.p.configurePortal(ctx, cfg, plan); err != nil {
		t.Fatal(err)
	}
	next := h.p.currentPortal()
	if next == nil || next == old || next.isDraining() {
		t.Fatal("replacement stayed unavailable")
	}
	req, _ := http.NewRequest("GET", "http://"+next.listener.Addr().String()+"/api/status?schema=1&instance_id=test", nil)
	req.Header.Set("Authorization", "Bearer "+strings.Repeat("b", 32))
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatal(resp.StatusCode)
	}
}

// stockPortal forwards probes through the same entry point as the CPA bridge.
func stockPortal(t *testing.T, intercept func(http.ResponseWriter, *http.Request) bool) (*Plugin, *portalMount, *atomic.Int64) {
	t.Helper()
	_ = RegisterJournal("portal-regression", func(_ context.Context, s JournalSpec) (Journal, error) {
		store, err := cj.Open(t.TempDir()+"/journal", time.Hour, time.Now)
		return portalJournal{store}, err
	})
	t.Setenv("PL1_SCOPED_KEY", strings.Repeat("k", 32))
	tlsServer := httptest.NewTLSServer(http.NotFoundHandler())
	cert := tlsServer.TLS.Certificates[0]
	tlsServer.Close()
	key, err := x509.MarshalPKCS8PrivateKey(cert.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	certPath, keyPath := filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
	for path, block := range map[string]*pem.Block{
		certPath: {Type: "CERTIFICATE", Bytes: cert.Certificate[0]},
		keyPath:  {Type: "PRIVATE KEY", Bytes: key},
	} {
		if err := os.WriteFile(path, pem.EncodeToMemory(block), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	cfg := fmt.Sprintf("journal: {store: portal-regression}\nportal: {enabled: true, instance_id: test, management_origin: 'https://cpa.test', listen: '127.0.0.1:0', listener_url: 'https://listener.test/console/', mc_origins: ['https://mc.test'], key_env: PL1_SCOPED_KEY, scoped: true, scopes: [read], tls_cert: %q, tls_key: %q}\n", certPath, keyPath)
	h := newRealHarness(t, cfg)
	m := h.p.currentPortal()
	if m == nil {
		t.Fatal(h.p.Status())
	}
	if m.broker == nil {
		t.Fatal("scoped broker not configured")
	}
	m.broker.SetEnabled(false)
	count := &atomic.Int64{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		count.Add(1)
		if intercept != nil && intercept(w, r) {
			return
		}
		out, err := h.p.managementHandle(r.Context(), managementRequest{ManagementRequest: pluginapi.ManagementRequest{Method: r.Method, Path: r.URL.Path, Headers: r.Header, Query: r.URL.Query()}})
		if err != nil {
			http.Error(w, "bridge failure", 500)
			return
		}
		for k, v := range out.Headers {
			w.Header()[k] = v
		}
		w.WriteHeader(out.StatusCode)
		_, _ = w.Write(out.Body)
	}))
	t.Cleanup(srv.Close)
	m.checkOrigin = srv.URL
	return h.p, m, count
}

func portalRead(m *portalMount, path string, headers http.Header) pluginapi.ManagementResponse {
	out, _ := m.handle(context.Background(), pluginapi.ManagementRequest{Method: "GET", Path: path, Headers: headers, Query: url.Values{"schema": {"1"}, "instance_id": {"test"}}})
	return out
}

func assertPortalConflict(t *testing.T, p *Plugin, m *portalMount) {
	t.Helper()
	if s := p.Status(); s.PortalFault != "route_conflict" {
		t.Errorf("fault = %q", s.PortalFault)
	}
	for _, path := range []string{"/v0/management/llm-guard/capabilities", m.resourceBase + "index.html", "/v0/resource/plugins/llm-guard/portal-s"} {
		if out := portalRead(m, path, http.Header{"X-Management-Key": {"admin"}}); out.StatusCode != 503 {
			t.Errorf("%s: status %d, want 503", path, out.StatusCode)
		}
	}
	ctx, _ := console.WithPrincipal(context.Background(), m.managementPrincipal())
	_, err := m.broker.Issue(ctx, console.TicketIssueRequest{Meta: console.Meta{Schema: 1, InstanceID: "test"}, Binding: console.TicketBinding{Audience: console.TicketAudience, InstanceID: "test", Origin: "https://listener.test", Nonce: strings.Repeat("A", 43)}, Scopes: []console.Scope{console.ScopeRead}})
	if err == nil {
		t.Error("broker enabled after conflict")
	}
}

func TestPortalStockSelfCheckCoversEveryRoute(t *testing.T) {
	for _, kind := range []string{"management", "ticket", "last_asset", "portal_s"} {
		t.Run(kind, func(t *testing.T) {
			target := ""
			var mount *portalMount
			p, m, count := stockPortal(t, func(w http.ResponseWriter, r *http.Request) bool {
				if r.URL.Path != target {
					return false
				}
				if kind == "management" || kind == "ticket" {
					w.WriteHeader(409)
				} else {
					expected := httptest.NewRecorder()
					if kind == "portal_s" {
						expected.WriteString(scopedPortalHelp)
					} else {
						mount.adapter.Resource(expected, r)
					}
					body := expected.Body.Bytes()
					body[0] ^= 1
					w.WriteHeader(200)
					_, _ = w.Write(body)
				}
				return true
			})
			mount = m
			switch kind {
			case "management":
				target = "/v0/management/llm-guard/rules/action"
			case "ticket":
				target = "/v0/management/llm-guard/ticket"
			case "last_asset":
				target = m.resources[len(m.resources)-1].Path
			case "portal_s":
				target = "/v0/resource/plugins/llm-guard/portal-s"
			}
			portalRead(m, "/v0/management/llm-guard/capabilities", http.Header{"Authorization": {"Bearer admin"}})
			routes, resources := m.registration()
			if got := count.Load(); got != int64(len(routes)+len(resources)) {
				t.Errorf("probes = %d, want %d", got, len(routes)+len(resources))
			}
			assertPortalConflict(t, p, m)
		})
	}
}

func TestPortalStockSelfCheckWithManagementKeyHeader(t *testing.T) {
	p, m, count := stockPortal(t, func(w http.ResponseWriter, r *http.Request) bool {
		if strings.HasPrefix(r.URL.Path, "/v0/management/") {
			if r.Header.Get("X-Management-Key") != "admin" || r.Header.Get("Authorization") != "" {
				t.Error("probe changed authentication header")
			}
			if r.URL.Path == "/v0/management/llm-guard/capabilities" {
				w.WriteHeader(409)
				return true
			}
		}
		return false
	})
	portalRead(m, "/v0/management/llm-guard/capabilities", http.Header{"X-Management-Key": {"admin"}})
	if count.Load() == 0 {
		t.Error("no probes")
	}
	assertPortalConflict(t, p, m)
}

func TestPortalRouteConflictClosesResources(t *testing.T) {
	p, m, _ := stockPortal(t, func(w http.ResponseWriter, r *http.Request) bool {
		if r.URL.Path == "/v0/management/llm-guard/capabilities" {
			w.WriteHeader(409)
			return true
		}
		return false
	})
	if out := portalRead(m, m.resourceBase+"index.html", nil); out.StatusCode != 200 {
		t.Fatal("pending resource", out.StatusCode)
	}
	portalRead(m, "/v0/management/llm-guard/capabilities", http.Header{"Authorization": {"Bearer admin"}})
	assertPortalConflict(t, p, m)
}

func TestPortalPendingWithoutCredentialRefused(t *testing.T) {
	_, m, count := stockPortal(t, nil)
	if out := portalRead(m, "/v0/management/llm-guard/capabilities", nil); out.StatusCode != 503 {
		t.Errorf("pending management = %d", out.StatusCode)
	}
	if count.Load() != 0 {
		t.Fatal("anonymous request triggered probes")
	}
}

func TestPortalSelfCheckConcurrentRequests(t *testing.T) {
	started := make(chan struct{})
	var first atomic.Bool
	p, m, count := stockPortal(t, func(w http.ResponseWriter, r *http.Request) bool {
		if first.CompareAndSwap(false, true) {
			close(started)
			time.Sleep(50 * time.Millisecond)
		}
		return false
	})
	t.Run("requests", func(t *testing.T) {
		for i := 0; i < 12; i++ {
			t.Run(fmt.Sprint(i), func(t *testing.T) {
				t.Parallel()
				path := "/v0/management/llm-guard/capabilities"
				if i%2 == 1 {
					select {
					case <-started:
					case <-time.After(3 * time.Second):
						t.Fatal("self-check never started")
					}
					path = m.resourceBase + "index.html"
				}
				ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
				defer cancel()
				out, _ := m.handle(ctx, pluginapi.ManagementRequest{Method: "GET", Path: path, Headers: http.Header{"Authorization": {"Bearer admin"}}, Query: url.Values{"schema": {"1"}, "instance_id": {"test"}}})
				if out.StatusCode != 200 {
					t.Errorf("concurrent status %d", out.StatusCode)
				}
			})
		}
	})
	routes, resources := m.registration()
	if count.Load() != int64(len(routes)+len(resources)) || p.Status().PortalFault != "" {
		t.Fatal("incomplete concurrent self-check", count.Load(), p.Status())
	}
}

func acceptPortalRegistration(p *Plugin, m *portalMount) {
	routes, resources := m.registration()
	result := registrationResult{Generation: 1}
	for _, r := range routes {
		result.Routes = append(result.Routes, registrationRoute{Kind: "management", Method: r.Method, Path: r.Path, FullPath: "/v0/management" + r.Path, Accepted: true})
	}
	for _, r := range resources {
		result.Routes = append(result.Routes, registrationRoute{Kind: "resource", Method: "GET", Path: r.Path, FullPath: r.Path, Accepted: true})
	}
	p.managementRegistered(context.Background(), result)
}

func TestPortalStockSelfCheckIncludesScopedRoutes(t *testing.T) {
	_, m, _ := stockPortal(t, nil)
	routes, _ := m.registration()
	registered := map[string]bool{}
	for _, route := range routes {
		registered[route.Method+" "+route.Path] = true
	}
	for _, route := range []string{"POST /llm-guard/ticket", "POST /llm-guard/ticket/revoke", "GET /llm-guard/portal-s"} {
		if !registered[route] {
			t.Errorf("missing scoped route %s", route)
		}
	}
}

func TestPortalStockSelfCheckForwardsBothAuthHeaders(t *testing.T) {
	var managementProbes atomic.Int64
	p, m, count := stockPortal(t, func(w http.ResponseWriter, r *http.Request) bool {
		if strings.HasPrefix(r.URL.Path, "/v0/management/") {
			managementProbes.Add(1)
			if r.Header.Get("Authorization") != "Basic dXNlcjpwYXNz" || r.Header.Get("X-Management-Key") != "admin" {
				w.WriteHeader(http.StatusUnauthorized)
				return true
			}
		}
		return false
	})
	headers := http.Header{
		"Authorization":    {"Basic dXNlcjpwYXNz"},
		"X-Management-Key": {"admin"},
	}
	out := portalRead(m, "/v0/management/llm-guard/capabilities", headers)
	if out.StatusCode != 200 {
		t.Fatalf("status = %d, want 200 (body=%s, portal=%+v)", out.StatusCode, out.Body, p.Status())
	}
	if managementProbes.Load() == 0 || count.Load() == 0 {
		t.Fatalf("expected probes to run: management=%d total=%d", managementProbes.Load(), count.Load())
	}
	if s := p.Status(); s.PortalFault != "" || s.PortalRegistration != "self_checked" {
		t.Fatalf("unexpected portal status after dual-header self-check: %+v", s)
	}
}

func TestPortalRememberLoginBootstrapAndReconfigure(t *testing.T) {
	_ = RegisterJournal("portal-remember", func(_ context.Context, s JournalSpec) (Journal, error) {
		store, e := cj.Open(t.TempDir()+"/journal", time.Hour, time.Now)
		return portalJournal{store}, e
	})
	base := "journal:\n  store: portal-remember\nportal:\n  enabled: true\n  instance_id: test\n  management_origin: https://cpa.test\n"
	h := newHarness(t, base)
	if len(h.p.Status().Warnings) != 0 {
		t.Fatalf("unexpected warnings: %v", h.p.Status().Warnings)
	}
	m := h.p.currentPortal()
	acceptPortalRegistration(h.p, m)
	indexResp, ok := m.handle(context.Background(), pluginapi.ManagementRequest{Method: "GET", Path: "/v0/resource/plugins/llm-guard/console/index.html"})
	if !ok || indexResp.StatusCode != 200 || strings.Contains(string(indexResp.Body), "remember_login") {
		t.Fatalf("default index should omit remember_login: ok=%v status=%d", ok, indexResp.StatusCode)
	}

	withRemember := base + "  remember_login: true\n"
	h.register(withRemember)
	if len(h.p.Status().Warnings) != 0 {
		t.Fatalf("remember_login treated as unknown: %v", h.p.Status().Warnings)
	}
	m2 := h.p.currentPortal()
	acceptPortalRegistration(h.p, m2)
	indexResp, ok = m2.handle(context.Background(), pluginapi.ManagementRequest{Method: "GET", Path: "/v0/resource/plugins/llm-guard/console/index.html"})
	if !ok || indexResp.StatusCode != 200 || !strings.Contains(string(indexResp.Body), `&#34;remember_login&#34;:true`) && !strings.Contains(string(indexResp.Body), `"remember_login":true`) {
		t.Fatalf("expected remember_login:true in bootstrap HTML, got status=%d body=%s", indexResp.StatusCode, indexResp.Body)
	}
}
