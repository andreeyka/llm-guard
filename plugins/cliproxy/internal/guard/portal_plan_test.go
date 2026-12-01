package guard

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/andreeyka/llm-guard/console"
	cj "github.com/andreeyka/llm-guard/console/journal"
	"github.com/andreeyka/llm-guard/engine"
)

func TestPortalRejectionLogsSafeReasonOnce(t *testing.T) {
	cfg := pl3Config(t)
	h := newHarness(t, cfg)
	var logs bytes.Buffer
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(&logs, nil)))
	defer slog.SetDefault(previous)
	privatePath := filepath.Join(t.TempDir(), "private-certificate-name")
	broken := strings.Replace(cfg, "key_env: PL3_KEY", fmt.Sprintf("key_env: PL3_KEY, tls_cert: %q, tls_key: %q", privatePath, privatePath+"-key"), 1)
	h.register(broken)
	if strings.Count(logs.String(), "console configuration rejected") != 1 || !strings.Contains(logs.String(), "TLS certificate file") {
		t.Fatalf("expected one rejection with its reason: %s", logs.String())
	}
	if strings.Contains(logs.String(), privatePath) || strings.Contains(logs.String(), strings.Repeat("k", 32)) {
		t.Fatal("rejection log exposed configuration material")
	}
}

func TestPlanPortalRejectsInvalidPortal(t *testing.T) {
	cfg, err := ParseConfig([]byte("data_dir: " + t.TempDir() + "\n" + pl3Config(t)))
	if err != nil {
		t.Fatal(err)
	}
	cases := map[string]func(*Config){
		"instance":      func(c *Config) { c.Portal.InstanceID = "" },
		"origin":        func(c *Config) { c.Portal.ManagementOrigin = "http://example.com" },
		"journal":       func(c *Config) { c.Journal.Store = "off" },
		"url":           func(c *Config) { c.Portal.ListenerURL = "" },
		"tls":           func(c *Config) { c.Portal.ListenerURL = "https://listener.test/console/" },
		"scoped-listen": func(c *Config) { c.Portal.Scoped = true; c.Portal.Listen = "" },
		"scoped-tls":    func(c *Config) { c.Portal.Scoped = true },
		"mc":            func(c *Config) { c.Portal.MCOrigins = []string{"not an origin"} },
		"scope":         func(c *Config) { c.Portal.Scoped = true; c.Portal.Scopes = []console.Scope{"unknown"} },
		"key":           func(c *Config) { c.Portal.KeyEnv = "PL3_SHORT_KEY" },
		"address":       func(c *Config) { c.Portal.Listen = "bad-address" },
		"public-http":   func(c *Config) { c.Portal.Listen = "0.0.0.0:1234" },
	}
	t.Setenv("PL3_SHORT_KEY", "short")
	for name, change := range cases {
		t.Run(name, func(t *testing.T) {
			c := cfg
			change(&c)
			if _, err := planPortal(c); err == nil {
				t.Fatal("invalid portal accepted")
			}
		})
	}
	if _, err := planPortal(cfg); err != nil {
		t.Fatal(err)
	}
	cfg.Portal.Enabled = false
	if plan, err := planPortal(cfg); err != nil || plan != nil {
		t.Fatal(plan, err)
	}
}

func TestPortalTLSKeyReadOnceAndPermissions(t *testing.T) {
	h := newHarness(t, pl3Config(t))
	cfg := h.p.runtime().cfg
	server := httptest.NewTLSServer(http.NotFoundHandler())
	cert := server.TLS.Certificates[0]
	server.Close()
	key, err := x509.MarshalPKCS8PrivateKey(cert.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	cfg.Portal.TLSCert = filepath.Join(dir, "cert.pem")
	cfg.Portal.TLSKey = filepath.Join(dir, "key.pem")
	cfg.Portal.ListenerURL = "https://listener.test/console/"
	if err := os.WriteFile(cfg.Portal.TLSCert, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Certificate[0]}), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfg.Portal.TLSKey, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key}), 0600); err != nil {
		t.Fatal(err)
	}
	for _, mode := range []os.FileMode{0644, 0620, 0600, 0640} {
		if err := os.Chmod(cfg.Portal.TLSKey, mode); err != nil {
			t.Fatal(err)
		}
		_, err := planPortal(cfg)
		if (err == nil) != (mode == 0600 || mode == 0640) {
			t.Fatalf("mode %o: %v", mode, err)
		}
	}
	scoped := cfg
	scoped.Portal.Scoped = true
	scoped.Portal.MCOrigins = []string{"https://mc.test"}
	if _, err := planPortal(scoped); err != nil {
		t.Fatal("valid scoped plan", err)
	}
	scoped.Portal.Scopes = []console.Scope{"unknown"}
	if _, err := planPortal(scoped); err == nil {
		t.Fatal("unknown scope accepted with otherwise valid TLS configuration")
	}
	original := cfg.Portal.TLSKey
	cfg.Portal.TLSKey = filepath.Join(dir, "linked.pem")
	if err := os.Chmod(original, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(original, cfg.Portal.TLSKey); err != nil {
		t.Fatal(err)
	}
	plan, err := planPortal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{original, cfg.Portal.TLSKey, cfg.Portal.TLSCert} {
		if err := os.Remove(p); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PL3_KEY", "changed")
	if err := h.p.configurePortal(context.Background(), cfg, plan); err != nil {
		t.Fatal(err)
	}
	client := server.Client()
	resp, err := client.Get("https://" + h.p.currentPortal().listener.Addr().String() + "/console/")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatal(resp.StatusCode)
	}
	req, _ := http.NewRequest("GET", "https://"+h.p.currentPortal().listener.Addr().String()+"/api/v1/status?schema=1&instance_id=test", nil)
	req.Header.Set("Authorization", "Bearer "+strings.Repeat("k", 32))
	resp, err = client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatal("planned credential was not retained", resp.StatusCode)
	}
}

func TestParseConfigRejectsNegativeDurationsAndLimits(t *testing.T) {
	for _, field := range []string{"journal.ttl", "history.readers", "history.max_pairs", "history.max_snapshot_bytes", "history.max_entries_per_chain", "history.max_entries_per_scope"} {
		t.Run(field, func(t *testing.T) {
			parts := strings.Split(field, ".")
			value := "-1"
			if parts[1] == "ttl" {
				value = "-1s"
			}
			if _, err := ParseConfig([]byte(fmt.Sprintf("data_dir: %s\n%s: {%s: %s}", t.TempDir(), parts[0], parts[1], value))); err == nil {
				t.Fatal("negative value accepted")
			}
		})
	}
}

func TestRulesLayerPathStaysInDataDir(t *testing.T) {
	dir, outside := t.TempDir(), t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{filepath.Join(outside, "x.yaml"), "../x.yaml", ".", ".."} {
		if _, err := ParseConfig([]byte(fmt.Sprintf("data_dir: %s\nrules: {layers: [{path: %q}]}", dir, path))); err == nil {
			t.Errorf("accepted %s", path)
		}
	}
	if err := os.WriteFile(filepath.Join(outside, "x.yaml"), []byte("version: 2\nrules: []\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(dir, "linked-dir")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(outside, "x.yaml"), filepath.Join(dir, "linked.yaml")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "ok.yaml"), []byte("version: 2\nrules: []\n"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"linked-dir/x.yaml", "linked.yaml", "ok.yaml"} {
		c := Config{DataDir: dir, Rules: RulesConfig{Layers: []LayerConfig{{Path: path}}}}
		_, err := c.loadLayers()
		if (err == nil) != (path == "ok.yaml") {
			t.Errorf("%s: %v", path, err)
		}
		p := New(Options{})
		cfg, err := ParseConfig([]byte(fmt.Sprintf("data_dir: %s\nrules: {layers: [{path: %q}]}", dir, path)))
		if err != nil {
			t.Fatal(err)
		}
		cand := p.prepareCandidate(context.Background(), cfg, p.runtime())
		rt := cand.rt
		if rt.ready() != (path == "ok.yaml") {
			t.Errorf("runtime for %s: ready=%t fault=%s", path, rt.ready(), rt.fault)
		}
		cand.close(p)
		p.Shutdown()
	}
}

func pl3Config(t *testing.T) string {
	t.Helper()
	_ = RegisterJournal("pl3-test", func(context.Context, JournalSpec) (Journal, error) {
		s, e := cj.Open(t.TempDir()+"/journal", time.Hour, time.Now)
		return portalJournal{s}, e
	})
	t.Setenv("PL3_KEY", strings.Repeat("k", 32))
	return "journal: {store: pl3-test}\nportal: {enabled: true, instance_id: test, listen: '127.0.0.1:0', listener_url: 'http://127.0.0.1:19081/console/', management_origin: 'https://cpa.test', key_env: PL3_KEY}\n"
}

func TestReconfigureWithBrokenPortalKeepsRunningPortal(t *testing.T) {
	cfg := pl3Config(t)
	h := newRealHarness(t, cfg)
	old, rt, j, rev := h.p.currentPortal(), h.p.runtime(), h.p.journal, h.p.Status().Revision
	if old == nil {
		t.Fatal(h.p.Status())
	}
	acceptPortalRegistration(h.p, old)
	h.register(strings.Replace(cfg, "https://cpa.test", "http://example.com", 1) + "mode: redact\n")
	if h.p.currentPortal() != old || h.p.runtime() != rt || h.p.journal != j || h.p.Status().Revision != rev || h.p.Status().PortalFault != "" {
		t.Errorf("rejected candidate changed running state: %+v", h.p.Status())
	}
	if h.p.counters.get("reconfigure_rejected:portal_invalid") != 1 {
		t.Error("missing rejection counter")
	}
	// This candidate would close the journal and replace process resources if built.
	h.register(strings.Replace(cfg, "store: pl3-test", "store: off", 1) + "history: {store: off}\n")
	if h.p.currentPortal() != old || h.p.runtime() != rt || h.p.journal != j || h.p.Status().Revision != rev || h.p.Status().PortalFault != "" || h.p.counters.get("engine_built") != 1 || h.p.counters.get("engine_reloaded") != 0 {
		t.Fatal("invalid candidate reached engine or journal effects", h.p.Status())
	}
	resp, err := http.Get("http://" + old.listener.Addr().String() + "/console/")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatal(resp.StatusCode)
	}
}

func TestPortalInvalidOnFirstStartKeepsLLMTraffic(t *testing.T) {
	cfg := strings.Replace(pl3Config(t), "https://cpa.test", "http://example.com", 1)
	h := newRealHarness(t, cfg)
	if h.p.currentPortal() != nil || h.p.Status().PortalFault != "portal_unavailable" {
		t.Fatal(h.p.Status())
	}
	if out := h.before("pl3-first", "openai", nil); out.Terminate || !markerRE.Match(out.Body) {
		t.Fatal("LLM masking unavailable", out)
	}
}

type pl3SlowService struct {
	entered chan struct{}
	release chan struct{}
}

func (s *pl3SlowService) Call(_ context.Context, r console.OperationRequest) (console.OperationResponse, error) {
	if r.Operation == console.OpCapabilitiesGet {
		return console.OperationResponse{Body: []byte(`{"operations":["status.get"]}`)}, nil
	}
	close(s.entered)
	<-s.release
	return console.OperationResponse{Body: []byte(`{}`)}, nil
}

func TestPortalReconfigureFailureDrainsGracefully(t *testing.T) {
	testPL3Drain(t, 2*time.Second, false, false)
}
func TestPortalReconfigureFailureDrainsWithCanceledParent(t *testing.T) {
	testPL3Drain(t, 2*time.Second, false, true)
}
func TestPortalReconfigureFailureForceClosesAfterDrainTimeout(t *testing.T) {
	testPL3Drain(t, 50*time.Millisecond, true, false)
}
func testPL3Drain(t *testing.T, timeout time.Duration, force, canceledParent bool) {
	cfg := pl3Config(t) + fmt.Sprintf("limits: {drain_timeout: %s}\n", timeout)
	h := newHarness(t, cfg)
	m := h.p.currentPortal()
	if m == nil {
		t.Fatal(h.p.Status())
	}
	s := &pl3SlowService{make(chan struct{}), make(chan struct{})}
	release := sync.OnceFunc(func() { close(s.release) })
	defer release()
	m.service.replace(s, h.p.runtime())
	result := make(chan error, 1)
	spawn(h.p.counters.inc, "pl3-client", func() {
		req, _ := http.NewRequest("GET", "http://"+m.listener.Addr().String()+"/api/v1/status?schema=1&instance_id=test", nil)
		req.Header.Set("Authorization", "Bearer "+strings.Repeat("k", 32))
		resp, err := http.DefaultClient.Do(req)
		if err == nil {
			resp.Body.Close()
			if resp.StatusCode != 200 {
				err = fmt.Errorf("status %d", resp.StatusCode)
			}
		}
		result <- err
	})
	select {
	case <-s.entered:
	case <-time.After(3 * time.Second):
		t.Fatal("handler not entered")
	}
	h.p.consoleServices = func(Config, Engine, Journal) (console.UITransport, error) { return nil, fmt.Errorf("unavailable") }
	if !force {
		spawn(h.p.counters.inc, "pl3-release", func() { time.Sleep(150 * time.Millisecond); release() })
	}
	start := time.Now()
	if canceledParent {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		_, err := h.p.register(ctx, lifecycleRequest{ConfigYAML: []byte("data_dir: " + h.dataDir + "\n" + cfg), SchemaVersion: 11})
		if err != nil {
			t.Fatal(err)
		}
	} else {
		h.register(cfg)
	}
	elapsed := time.Since(start)
	if force {
		release()
		if elapsed < timeout || elapsed > time.Second {
			t.Errorf("drain took %s", elapsed)
		}
	}
	err := <-result
	if !force && err != nil {
		t.Errorf("request interrupted: %v", err)
	}
	if h.p.currentPortal() != nil {
		t.Fatal("portal retained after failure")
	}
}

type trackedPortalJournal struct {
	store  *cj.Store
	closed atomic.Bool
}

func (j *trackedPortalJournal) Store() *cj.Store                         { return j.store }
func (j *trackedPortalJournal) Emit(context.Context, engine.Event) error { return nil }
func (j *trackedPortalJournal) EmitDurable(context.Context, engine.Event) error {
	return nil
}
func (j *trackedPortalJournal) Fingerprinter() engine.Fingerprinter { return nil }
func (j *trackedPortalJournal) Dropped() uint64                     { return 0 }
func (j *trackedPortalJournal) Close() error {
	j.closed.Store(true)
	return j.store.Close()
}

type journalReadSlowService struct {
	store   *cj.Store
	entered chan struct{}
	release chan struct{}
	readErr chan error
}

func (s *journalReadSlowService) Call(ctx context.Context, r console.OperationRequest) (console.OperationResponse, error) {
	if r.Operation == console.OpCapabilitiesGet {
		return console.OperationResponse{Body: []byte(`{"operations":["status.get"]}`)}, nil
	}
	close(s.entered)
	<-s.release
	// ForceClose cancels the listener's request context on drain timeout; use
	// WithoutCancel to verify the underlying SQLite journal DB is still open.
	_, err := s.store.Flows(context.WithoutCancel(ctx), cj.FlowQuery{Limit: 10})
	s.readErr <- err
	if err != nil {
		return console.OperationResponse{}, err
	}
	return console.OperationResponse{Body: []byte(`{}`)}, nil
}

func TestPortalJournalRemainsOpenUntilInFlightHandlerFinishes(t *testing.T) {
	for _, drainTimeout := range []bool{false, true} {
		name := "graceful_drain"
		if drainTimeout {
			name = "drain_timeout_and_reopen"
		}
		t.Run(name, func(t *testing.T) {
			var mu sync.Mutex
			var opened []*trackedPortalJournal
			storeName := "rh8-" + name
			_ = RegisterJournal(storeName, func(context.Context, JournalSpec) (Journal, error) {
				s, err := cj.Open(t.TempDir()+"/journal", time.Hour, time.Now)
				if err != nil {
					return nil, err
				}
				j := &trackedPortalJournal{store: s}
				mu.Lock()
				opened = append(opened, j)
				mu.Unlock()
				return j, nil
			})
			t.Setenv("RH8_KEY", strings.Repeat("k", 32))
			timeout := "2s"
			if drainTimeout {
				timeout = "30ms"
			}
			portalCfg := fmt.Sprintf("journal: {store: %s}\nlimits: {drain_timeout: %s}\nportal: {enabled: true, instance_id: test, listen: '127.0.0.1:0', listener_url: 'http://127.0.0.1:19081/console/', management_origin: 'https://cpa.test', key_env: RH8_KEY}\n", storeName, timeout)
			h := newHarness(t, portalCfg)
			m := h.p.currentPortal()
			if m == nil {
				t.Fatal("missing portal", h.p.Status())
			}
			mu.Lock()
			firstJournal := opened[0]
			mu.Unlock()
			svc := &journalReadSlowService{
				store:   firstJournal.store,
				entered: make(chan struct{}),
				release: make(chan struct{}),
				readErr: make(chan error, 1),
			}
			release := sync.OnceFunc(func() { close(svc.release) })
			defer release()
			m.service.replace(svc, h.p.runtime())

			reqDone := make(chan struct{})
			spawn(h.p.counters.inc, "rh8-client", func() {
				defer close(reqDone)
				req, _ := http.NewRequest("GET", "http://"+m.listener.Addr().String()+"/api/v1/status?schema=1&instance_id=test", nil)
				req.Header.Set("Authorization", "Bearer "+strings.Repeat("k", 32))
				resp, err := http.DefaultClient.Do(req)
				if err == nil {
					resp.Body.Close()
				}
			})
			select {
			case <-svc.entered:
			case <-time.After(3 * time.Second):
				t.Fatal("portal handler did not enter")
			}

			reconfigDone := make(chan struct{})
			spawn(h.p.counters.inc, "rh8-reconfig", func() {
				defer close(reconfigDone)
				h.register(fmt.Sprintf("journal: {store: off}\nlimits: {drain_timeout: %s}\nportal: {enabled: false}\n", timeout))
			})

			if !drainTimeout {
				// Reconfigure must wait for the in-flight portal handler rather than closing the journal early.
				select {
				case <-reconfigDone:
					t.Fatal("reconfigure finished before in-flight portal handler drained")
				case <-time.After(50 * time.Millisecond):
				}
				if firstJournal.closed.Load() {
					t.Fatal("journal closed while portal handler was still in flight")
				}
				release()
				select {
				case <-reconfigDone:
				case <-time.After(3 * time.Second):
					t.Fatal("reconfigure did not finish after portal handler released")
				}
			} else {
				// Drain times out, reconfigure returns, but the detached journal must stay open until the handler exits.
				select {
				case <-reconfigDone:
				case <-time.After(3 * time.Second):
					t.Fatal("reconfigure did not return after drain timeout")
				}
				if firstJournal.closed.Load() {
					t.Fatal("journal closed before timed-out portal handler finished")
				}
				// Re-opening a fresh journal before the old handler finishes must not be closed by the old retire goroutine.
				h.register(fmt.Sprintf("journal: {store: %s}\nlimits: {drain_timeout: %s}\nportal: {enabled: false}\n", storeName, timeout))
				mu.Lock()
				if len(opened) < 2 {
					mu.Unlock()
					t.Fatal("expected second journal to open after re-enabling")
				}
				secondJournal := opened[1]
				mu.Unlock()
				if firstJournal.closed.Load() {
					t.Fatal("first journal closed prematurely while old portal handler was still running")
				}
				release()
				waitLifecycle(t, firstJournal.closed.Load)
				if secondJournal.closed.Load() || !h.p.hasJournal() {
					t.Fatal("re-opened journal was closed by old retire goroutine")
				}
			}

			select {
			case err := <-svc.readErr:
				if err != nil {
					t.Fatalf("in-flight portal journal read failed: %v", err)
				}
			case <-time.After(3 * time.Second):
				t.Fatal("portal handler did not complete journal read")
			}
			<-reqDone
			waitLifecycle(t, firstJournal.closed.Load)
		})
	}
}
