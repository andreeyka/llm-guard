package guard

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"reflect"
	"strings"
	"sync"
	"time"

	"github.com/andreeyka/llm-guard/console"
	"github.com/andreeyka/llm-guard/console/evaluation"
	"github.com/andreeyka/llm-guard/console/inspector"
	consolejournal "github.com/andreeyka/llm-guard/console/journal"
	"github.com/andreeyka/llm-guard/console/portal"
	"github.com/andreeyka/llm-guard/engine"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginapi"
)

const scopedPortalHelp = "Open this portal using Management Center with the llmguard.portal_s.v1 bridge. Update Management Center if this instruction appears."

type PortalConfig struct {
	Enabled          bool            `yaml:"enabled"`
	InstanceID       string          `yaml:"instance_id"`
	Listen           string          `yaml:"listen"`
	ListenerURL      string          `yaml:"listener_url"`
	KeyEnv           string          `yaml:"key_env"`
	TLSCert          string          `yaml:"tls_cert"`
	TLSKey           string          `yaml:"tls_key"`
	ManagementOrigin string          `yaml:"management_origin"`
	MCOrigins        []string        `yaml:"mc_origins"`
	Scoped           bool            `yaml:"scoped"`
	Scopes           []console.Scope `yaml:"scopes"`
}

type portalMount struct {
	mu           sync.Mutex
	config       PortalConfig
	material     [32]byte
	schema       uint32
	service      *portalService
	operations   []console.Operation
	draining     bool
	active       int
	idle         chan struct{}
	listener     *portal.Listener
	broker       *portal.Broker
	adapter      *portal.CPA
	management   []portal.Registration
	resources    []portal.Registration
	instance     string
	resourceBase string
	checkMu      sync.Mutex
	checks       map[string]string
	checked      bool
	retryAt      time.Time
	retryDelay   time.Duration
	generation   uint64
	confirmed    bool
	checkOrigin  string
	probe        string
	grants       []console.Scope
}

func (m *portalMount) enter() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.draining {
		return false
	}
	if m.active == 0 {
		m.idle = make(chan struct{})
	}
	m.active++
	return true
}
func (m *portalMount) leave() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.active--
	if m.active == 0 {
		close(m.idle)
	}
}
func (m *portalMount) guard(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !m.enter() {
			w.Header().Set("Cache-Control", "no-store")
			http.Error(w, "portal draining", 503)
			return
		}
		defer m.leave()
		h.ServeHTTP(w, r)
	})
}
func (m *portalMount) drain(ctx context.Context) error {
	m.mu.Lock()
	m.draining = true
	idle := m.idle
	m.mu.Unlock()
	if m.broker != nil {
		m.broker.SetEnabled(false)
	}
	if m.listener != nil {
		if err := m.listener.Quiesce(ctx); err != nil {
			return err
		}
	}
	select {
	case <-idle:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

type portalKey [32]byte

func (k portalKey) Match(s string) bool {
	h := sha256.Sum256([]byte(s))
	return subtle.ConstantTimeCompare(k[:], h[:]) == 1
}

// The host has one shared management administrator, not per-key identities.
// The constant subject describes that authority; no browser claim is read.
func (m *portalMount) managementPrincipal() console.Principal {
	return console.Principal{Subject: "cpa-management", Model: console.ModelM, InstanceID: m.instance, Scopes: append([]console.Scope(nil), m.grants...)}
}

func (p *Plugin) currentPortal() *portalMount {
	p.portalMu.RLock()
	defer p.portalMu.RUnlock()
	return p.portal
}
func (p *Plugin) drainPortal(ctx context.Context) error {
	if m := p.currentPortal(); m != nil {
		return m.drain(ctx)
	}
	return nil
}

func (p *Plugin) configurePortal(ctx context.Context, cfg Config) error {
	c := cfg.Portal
	if !c.Enabled {
		if err := p.replacePortal(ctx); err != nil {
			return err
		}
		return nil
	}
	if cfg.ID != "llm-guard" || c.InstanceID == "" || c.ManagementOrigin == "" {
		return fmt.Errorf("portal requires llm-guard id, instance_id and management_origin")
	}
	if err := safeProbeOrigin(c.ManagementOrigin); err != nil {
		return err
	}
	if c.Listen != "" && c.ListenerURL == "" {
		return fmt.Errorf("listener_url is required with listen")
	}
	if c.ListenerURL == "" {
		c.ListenerURL = c.ManagementOrigin + "/console/"
	}
	if len(c.Scopes) == 0 {
		c.Scopes = []console.Scope{console.ScopeRead}
	}
	p.journalMu.Lock()
	j := p.journal
	p.journalMu.Unlock()
	journal, ok := j.(interface{ Store() *consolejournal.Store })
	if !ok {
		return fmt.Errorf("portal requires journal.store: console")
	}
	store := journal.Store()
	status := func() inspector.Status {
		st := inspector.Status{StoreOriginals: cfg.Journal.Capture == "originals", StoreBodies: cfg.Journal.Capture != "metadata", RetentionSeconds: int64(cfg.Journal.TTL.Seconds()), Dropped: j.Dropped(), DiskBytes: store.DiskBytes(), JournalMaintenanceError: store.MaintenanceError(), ConsoleAuth: true}
		if c, ok := p.runtime().eng.(controlled); ok {
			revision, _ := c.ControlStatus()
			st.PolicyRevision = string(revision)
		}
		return st
	}
	// No independent rule manager is created: it would report edits that the
	// production engine never uses. Capabilities expose installed services only.
	opts := []inspector.Option{inspector.WithAnalytics(store, cfg.Journal.Capture == "originals", cfg.Journal.Capture != "metadata"), inspector.WithTransport(console.UITransportConfig{Meta: console.Meta{Schema: 1, InstanceID: c.InstanceID}, BasePath: console.DefaultManagementBasePath, AssetBasePath: "/v0/resource/plugins/llm-guard/console/", Model: console.ModelM, Updates: console.UpdatePoll, PollIntervalMS: 5000})}
	var reader inspector.Reader = store
	if rules := p.Rules(); rules != nil {
		reader = inspector.WithCatalog(store, rules)
		opts = append(opts, inspector.WithRuleControl(rules), inspector.WithRuleStatus(rules.Status), inspector.WithPackPreview(rules.PreviewPack), inspector.WithRulePromotion(cfg.Rules.Remote == nil))
	}
	var svc console.UITransport = inspector.NewServices(c.InstanceID, "cpa", reader, status, opts...)
	if real, ok := p.runtime().eng.(*realEngine); ok {
		svc = inspector.NewServices(c.InstanceID, "cpa", reader, status, append(opts, inspector.WithRuleHistory(real.ruleHistory), inspector.WithRuleCosts(real.RuleCosts), inspector.WithEvaluation(evaluation.New(real.e, engine.Compile)))...)
	}
	if p.consoleServices != nil {
		var err error
		svc, err = p.consoleServices(cfg, p.runtime().eng, j)
		if err != nil || svc == nil {
			return fmt.Errorf("console services unavailable")
		}
	}
	principal := console.Principal{Subject: "cpa-management", Model: console.ModelM, InstanceID: c.InstanceID, Scopes: []console.Scope{console.ScopeRead, console.ScopeReveal, console.ScopeEdit, console.ScopePromote}}
	capctx, _ := console.WithPrincipal(ctx, principal)
	capout, err := svc.Call(capctx, console.OperationRequest{Meta: console.Meta{Schema: 1, InstanceID: c.InstanceID}, Operation: console.OpCapabilitiesGet, Query: map[string][]string{"schema": {"1"}, "instance_id": {c.InstanceID}}})
	var caps console.CapabilitySet
	if err != nil || capout.Problem != nil || json.Unmarshal(capout.Body, &caps) != nil {
		return fmt.Errorf("console capabilities unavailable")
	}
	if caps.Operations == nil {
		caps.Operations = []console.Operation{}
	}
	grants := []console.Scope{console.ScopeRead, console.ScopeReveal}
	for _, scope := range []console.Scope{console.ScopeEdit, console.ScopePromote} {
		installed := false
		for _, route := range console.Routes {
			for _, op := range caps.Operations {
				if route.Operation == op {
					for _, required := range route.RequiredScopes {
						installed = installed || required == scope
					}
				}
			}
		}
		if installed {
			grants = append(grants, scope)
		}
	}

	material := sha256.New()
	material.Write([]byte(os.Getenv(c.KeyEnv)))
	for _, path := range []string{c.TLSCert, c.TLSKey} {
		if path != "" {
			b, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			material.Write(b)
		}
	}
	digest := [32]byte(material.Sum(nil))
	if old := p.currentPortal(); old != nil && !old.isDraining() && old.material == digest && reflect.DeepEqual(old.config, c) && old.schema == p.schema.Load() && reflect.DeepEqual(old.operations, caps.Operations) {
		old.service.replace(svc, p.runtime())
		return nil
	}
	if err := p.replacePortal(ctx); err != nil {
		return err
	}
	closed := make(chan struct{})
	close(closed)
	m := &portalMount{config: c, material: digest, schema: p.schema.Load(), operations: caps.Operations, service: &portalService{service: svc, rt: p.runtime()}, idle: closed, instance: c.InstanceID, resourceBase: "/v0/resource/plugins/llm-guard/console/", checkOrigin: c.ManagementOrigin, probe: rand.Text(), checks: map[string]string{}, grants: grants}
	if c.Scoped {
		if c.Listen == "" {
			return fmt.Errorf("scoped portal requires a listener")
		}
		u, err := url.Parse(c.ListenerURL)
		if err != nil {
			return err
		}
		m.broker, err = portal.NewBroker(portal.BrokerConfig{InstanceID: c.InstanceID, Origin: u.Scheme + "://" + u.Host, Grants: c.Scopes, Now: p.clock})
		if err != nil {
			return err
		}
	}
	pc := portal.Config{Transport: console.UITransportConfig{Meta: console.Meta{Schema: 1, InstanceID: c.InstanceID}, BasePath: console.DefaultManagementBasePath, AssetBasePath: m.resourceBase, Model: console.ModelM, Updates: console.UpdatePoll, PollIntervalMS: 5000}, Service: m.service, Broker: m.broker, ListenerURL: c.ListenerURL, MCOrigins: c.MCOrigins, ManagementOrigin: c.ManagementOrigin, Operations: caps.Operations}
	mp, err := portal.New(pc)
	if err != nil {
		return err
	}
	if p.schema.Load() >= console.MinCPAPluginSchema {
		m.adapter, err = mp.CPA(p.schema.Load())
		if err != nil {
			return err
		}
		m.management = m.adapter.ManagementRoutes()
		m.resources = m.adapter.ResourceRoutes()
		slog.Warn("console registration awaiting host confirmation or self-check", "instance", c.InstanceID, "code", "route_check_pending")
	}
	if c.Listen != "" {
		raw := os.Getenv(c.KeyEnv)
		if c.KeyEnv == "" || len(raw) < 32 {
			return fmt.Errorf("portal key_env must name a dedicated key of at least 32 bytes")
		}
		pc.Local = console.LocalIdentity{Credential: portalKey(sha256.Sum256([]byte(raw))), Subject: "console-key", InstanceID: c.InstanceID, Grants: grants}
		pc.Transport.BasePath = "/api/v1/"
		pc.Transport.AssetBasePath = "/console/"
		pc.Transport.Model = console.ModelL
		if c.Scoped {
			pc.Transport.Model = console.ModelS
		}
		lp, err := portal.New(pc)
		if err != nil {
			return err
		}
		var tc *tls.Config
		if c.TLSCert != "" || c.TLSKey != "" {
			cert, err := tls.LoadX509KeyPair(c.TLSCert, c.TLSKey)
			if err != nil {
				return err
			}
			tc = &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{cert}}
		}
		u, _ := url.Parse(c.ListenerURL)
		if (u.Scheme == "https") != (tc != nil) {
			return fmt.Errorf("listener_url TLS mismatch")
		}
		m.listener, err = portal.NewListener(portal.ListenerConfig{Address: c.Listen, Handler: m.guard(lp), TLS: tc, Broker: m.broker})
		if err != nil {
			return err
		}
		if err = m.listener.Start(); err != nil {
			return err
		}
	}
	p.portalMu.Lock()
	p.portal = m
	p.portalMu.Unlock()
	return nil
}

func (m *portalMount) handle(ctx context.Context, r pluginapi.ManagementRequest) (pluginapi.ManagementResponse, bool) {
	if m.adapter == nil {
		return pluginapi.ManagementResponse{}, false
	}
	resource := false
	found := false
	for _, route := range m.management {
		if r.Method == route.Method && r.Path == route.Path {
			found = true
			break
		}
	}
	for _, route := range m.resources {
		if r.Method == route.Method && r.Path == route.Path {
			found = true
			resource = true
			break
		}
	}
	marker := "/v0/resource/plugins/llm-guard/portal-s"
	if r.Method == "GET" && r.Path == marker && m.broker != nil {
		found = true
		resource = true
	}
	if !found {
		return pluginapi.ManagementResponse{}, false
	}
	if !m.enter() {
		return jsonResponse(503, map[string]string{"error": "portal draining"}), true
	}
	defer m.leave()
	isProbe := subtle.ConstantTimeCompare([]byte(r.Headers.Get("X-LLMGuard-Route-Probe")), []byte(m.probe)) == 1
	if isProbe && !resource {
		return pluginapi.ManagementResponse{StatusCode: 204, Headers: http.Header{"X-LLMGuard-Route-Probe": {m.probe}, "Cache-Control": {"no-store"}}}, true
	}
	// Resource probes must also bypass checkMu: checkRoutes holds it while probing.
	if !isProbe {
		m.checkMu.Lock()
		verdict := m.verdictLocked()
		m.checkMu.Unlock()
		if verdict == routesRejected {
			return jsonResponse(503, map[string]string{"error": "portal route registration rejected"}), true
		}
		if verdict == routesPending && !resource {
			cred, ok := probeCredentialFrom(r.Headers)
			if !ok {
				return jsonResponse(503, map[string]string{"error": "portal route verification pending"}), true
			}
			if err := m.checkRoutes(ctx, cred); err != nil {
				return jsonResponse(503, map[string]string{"error": "portal route verification failed"}), true
			}
		}
	}
	u := &url.URL{Scheme: "https", Host: "cpa.invalid", Path: r.Path, RawQuery: r.Query.Encode()}
	req, err := http.NewRequestWithContext(ctx, r.Method, u.String(), bytes.NewReader(r.Body))
	if err != nil {
		return jsonResponse(400, map[string]string{"error": "invalid request"}), true
	}
	req.Header = r.Headers.Clone()
	w := httptest.NewRecorder()
	if r.Path == marker {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		_, _ = w.WriteString(scopedPortalHelp)
	} else if resource {
		m.adapter.Resource(w, req)
	} else {
		m.adapter.Management(w, req, m.managementPrincipal())
	}
	return pluginapi.ManagementResponse{StatusCode: w.Code, Headers: w.Header(), Body: w.Body.Bytes()}, true
}

func (m *portalMount) registration() (routes []pluginapi.ManagementRoute, resources []pluginapi.ResourceRoute) {
	for _, r := range m.management {
		routes = append(routes, pluginapi.ManagementRoute{Method: r.Method, Path: strings.TrimPrefix(r.Path, "/v0/management")})
	}
	for _, r := range m.resources {
		item := pluginapi.ResourceRoute{Path: r.Path}
		if r.Path == m.resourceBase+"index.html" {
			item.Menu = "LLM Guard"
			item.Description = "Console with CPA management authentication"
		}
		resources = append(resources, item)
	}
	if m.broker != nil && m.adapter != nil {
		resources = append(resources, pluginapi.ResourceRoute{Path: "/v0/resource/plugins/llm-guard/portal-s", Menu: "LLM Guard · Scoped", Description: portal.MenuMarker})
	}
	return
}

// Literal loopback only: a DNS name can resolve elsewhere after validation.
func safeProbeOrigin(origin string) error {
	u, err := url.Parse(origin)
	if err != nil || u.Host == "" || u.User != nil || u.Path != "" || u.RawQuery != "" || u.Fragment != "" {
		return fmt.Errorf("invalid management_origin")
	}
	ip := net.ParseIP(u.Hostname())
	if u.Scheme != "https" && (u.Scheme != "http" || ip == nil || !ip.IsLoopback()) {
		return fmt.Errorf("management_origin requires HTTPS or a literal loopback address")
	}
	return nil
}

// Calls pin their runtime until completion, including after a forced drain.
type portalService struct {
	mu      sync.RWMutex
	service console.UITransport
	rt      *runtime
}

func (s *portalService) Call(ctx context.Context, r console.OperationRequest) (console.OperationResponse, error) {
	s.mu.RLock()
	rt, service := s.rt, s.service
	if !rt.acquire() {
		s.mu.RUnlock()
		return console.OperationResponse{}, console.ErrUnavailable
	}
	s.mu.RUnlock()
	defer rt.release()
	return service.Call(ctx, r)
}
func (s *portalService) replace(next console.UITransport, rt *runtime) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.service = next
	s.rt = rt
}
func (p *Plugin) replacePortal(ctx context.Context) error {
	if old := p.currentPortal(); old != nil {
		if err := old.drain(ctx); err != nil {
			slog.Warn("console drain timed out; forcing listener close", "instance", old.instance, "error", err)
			if old.listener != nil {
				if err := old.listener.ForceClose(); err != nil {
					return err
				}
			}
		}
	}
	p.portalMu.Lock()
	p.portal = nil
	p.portalMu.Unlock()
	return nil
}

func (k portalKey) Derive(label string) []byte {
	mac := hmac.New(sha256.New, k[:])
	mac.Write([]byte(label))
	return mac.Sum(nil)
}

func (m *portalMount) isDraining() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.draining
}
