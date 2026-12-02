package guard

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/andreeyka/llm-guard/console"
	"github.com/andreeyka/llm-guard/console/policyctl"
	"github.com/andreeyka/llm-guard/engine"
)

// Engine is the plugin-side view of the engines of the control plane. It is
// deliberately narrow: the plugin needs admission, status, close and
// reconfiguration. Tests substitute doubles; the production implementation
// is realEngine.
type Engine interface {
	// Begin selects the policy of the exchange by its route context and
	// begins it on that policy's engine.
	Begin(context.Context, engine.RouteContext, engine.BeginRequest) (Exchange, *engine.Fault)
	Status() engine.Status
	Close(context.Context) error
	// Prepare validates a candidate without visible effects. The caller owns
	// the returned preparation and must close it. reused=false requests a factory.
	Prepare(context.Context, Config) (prep Prepared, reused bool, err error)
}

// Prepared is a staged in-place reconfiguration of a running engine.
type Prepared interface {
	Stage(context.Context) error
	Commit() error
	Close()
}

// controlled is implemented by engines with a control plane (realEngine).
type controlled interface {
	Controller() *policyctl.Controller
	ControlStatus() (engine.Revision, string)
}

// Exchange is the plugin-side view of *engine.Exchange.
type Exchange interface {
	BindBackend(context.Context, string) engine.BindingResult
	BindAttempt(context.Context, string) engine.BindingResult
	Mask(context.Context, engine.Document) engine.RequestResult
	Verify(context.Context, engine.Document) engine.VerificationResult
	Restore(context.Context, engine.ResponseInfo, []byte) engine.ResponseResult
	StartStream(context.Context, engine.ResponseInfo) (Stream, *engine.Fault)
	Finish(context.Context, engine.Delivery) engine.Completion
}

// Stream is the plugin-side view of *engine.Stream.
type Stream interface {
	Push(context.Context, []byte) engine.StreamResult
	Finish(context.Context, engine.StreamEnd) engine.StreamResult
}

// Resources are the plugin-owned services an engine is built with. They
// outlive a single engine: reconfiguration builds a new engine over them.
type Resources struct {
	Events engine.EventSink
	// Fingerprinter lazily opens the candidate journal. Nil means no value
	// fingerprints; an error refuses the engine only when audit is required.
	Fingerprinter func(context.Context) (engine.Fingerprinter, error)
	Report        func(code string) // secret-free problem counter
	// Audit switches the durable synchronous event path when the running
	// policy's security.audit_required changes (nil: no switch).
	Audit func(on bool)
}

// Factory builds an engine from a validated configuration. A failure leaves
// the plugin registered but refusing all traffic (fail closed): a failed
// registration would unload the plugin and let CPA forward unmasked traffic.
type Factory func(context.Context, Config, Resources) (Engine, error)

// StoreConfig is what a continuity store is built from.
type StoreConfig struct {
	DataDir string
	History HistoryConfig
	TTL     time.Duration
	Clock   func() time.Time
	// Report counts a secret-free store problem (for example a failed
	// background maintenance) on the status page.
	Report func(code string)
}

// ResolvePath maps a configured path like rule layers do: absolute as is,
// relative under data_dir without escaping it.
func (c StoreConfig) ResolvePath(p string) (string, error) {
	return Config{DataDir: c.DataDir}.resolve(p)
}

// StateStoreFactory builds a continuity store. close releases it after the
// engine using it has been closed.
type StateStoreFactory func(context.Context, StoreConfig) (store engine.StateStore, close func() error, err error)

var (
	storesMu sync.RWMutex
	stores   = map[string]StateStoreFactory{historyMemory: newMemoryStore}
)

// RegisterStateStore makes a continuity store selectable as history.store.
// It is the connection point of the durable S10 store; "memory" and "off"
// are reserved.
func RegisterStateStore(name string, f StateStoreFactory) error {
	if name == "" || name == historyMemory || name == historyOff || f == nil {
		return fmt.Errorf("state store %q cannot be registered", name)
	}
	storesMu.Lock()
	defer storesMu.Unlock()
	stores[name] = f
	return nil
}

func stateStore(ctx context.Context, cfg Config, report func(string)) (engine.StateStore, func() error, error) {
	if cfg.History.Store == historyOff {
		return nil, func() error { return nil }, nil
	}
	storesMu.RLock()
	f, ok := stores[cfg.History.Store]
	storesMu.RUnlock()
	if !ok {
		return nil, nil, fmt.Errorf("history.store %q is not registered", cfg.History.Store)
	}
	return f(ctx, StoreConfig{DataDir: cfg.DataDir, History: cfg.History, TTL: cfg.History.TTL, Clock: time.Now, Report: report})
}

// newMemoryStore is the default continuity store with periodic Prune
// (contract "История": the host prunes every min(TTL, 1 min)).
func newMemoryStore(_ context.Context, c StoreConfig) (engine.StateStore, func() error, error) {
	s, err := engine.NewMemoryStore(engine.MemoryStoreOptions{TTL: c.TTL, MaxBytes: c.History.MaxBytes, Clock: c.Clock})
	if err != nil {
		return nil, nil, err
	}
	stop := make(chan struct{})
	spawn(c.Report, "memory_prune", func() {
		t := time.NewTicker(min(c.TTL, time.Minute))
		defer t.Stop()
		for {
			select {
			case <-stop:
				return
			case <-t.C:
				s.Prune()
			}
		}
	})
	return s, sync.OnceValue(func() error { close(stop); return nil }), nil
}

// hostCapabilities is what the plugin enforces of a policy: CLIProxyAPI is
// always fail-closed (no on_unsupported pass, no file operations) and
// routes by provider, model and caller, not by host.
var hostCapabilities = policyctl.HostCapabilities{HostKind: policyctl.HostCLIProxy,
	SupportsProviderRoutes: true, SupportsModelRoutes: true, SupportsCallerRoutes: true}

// endpointInfos are the engine registry endpoints routes may name.
func endpointInfos() []console.EndpointInfo {
	seen := map[string]bool{engine.CompatibleEndpoint: true}
	out := []console.EndpointInfo{{ID: engine.CompatibleEndpoint, Label: "compatible"}}
	for _, e := range engine.Endpoints() {
		if !seen[e.ID] {
			seen[e.ID] = true
			out = append(out, console.EndpointInfo{ID: e.ID, Provider: string(e.Format), Label: string(e.Format)})
		}
	}
	return out
}

// hostSettings are the compilation settings the plugin configuration owns.
func hostSettings(cfg Config) policyctl.HostSettings {
	return policyctl.HostSettings{Budget: cfg.budget(), Capture: cfg.capture()}
}

// NewEngine is the production Factory. It builds the process-local
// resources of an engine (marker key, continuity store, cache) and opens the
// control plane in data_dir: policy.db, seeded from the bootstrap settings
// and rule-sets, and the verified rule-set cache. Every policy change
// (portal edits, TTL expiry, rule-set updates) is published to the engines
// at once; configuration reloads change host settings only and never
// overwrite policy.db.
func NewEngine(ctx context.Context, cfg Config, res Resources) (Engine, error) {
	keys, err := loadKeyFile(cfg.DataDir)
	if err != nil {
		return nil, err
	}
	report := res.Report
	if report == nil {
		report = func(string) {}
	}
	sec := cfg.Bootstrap.Security()
	ctl, err := policyctl.Open(ctx, policyctl.Config{
		DataDir: cfg.DataDir,
		Bootstrap: policyctl.Bootstrap{RuleSets: cfg.RuleSets, Mode: cfg.Bootstrap.Mode, MaskStyle: cfg.Bootstrap.MaskStyle,
			AliasDomain: cfg.Bootstrap.AliasDomain, Security: &sec},
		Host:      hostCapabilities,
		Endpoints: endpointInfos(),
		Budget:    cfg.budget(),
		Capture:   cfg.capture(),
	})
	if err != nil {
		return nil, err
	}
	r := &realEngine{ctl: ctl, key: resourceKey(cfg), cfg: cfg, report: report, audit: res.Audit}
	complete := false
	defer func() {
		if !complete {
			_ = ctl.Close()
		}
	}()
	store, closeStore, err := stateStore(ctx, cfg, report)
	if err != nil {
		return nil, err
	}
	deps := engine.Dependencies{Keys: keys, Events: res.Events}
	if store != nil {
		routed, err := newCredentialStore(store, cfg.DataDir, cfg.History.Backend)
		if err != nil {
			_ = closeStore()
			return nil, err
		}
		deps.State = routed
	}
	if res.Fingerprinter != nil {
		deps.Fingerprinter, err = res.Fingerprinter(ctx)
		if err != nil {
			deps.Fingerprinter = nil
			if ctl.Current().Security.AuditRequired {
				_ = closeStore()
				return nil, err
			}
		}
	}
	engines, err := policyctl.NewEngines(ctl.Current(), engine.Options{Cache: engine.CacheOptions{
		MaxBytes: cfg.Cache.MaxBytes, MaxEntries: cfg.Cache.MaxEntries, TTL: cfg.Cache.TTL,
	}}, deps)
	if err != nil {
		_ = closeStore()
		return nil, err
	}
	r.engines, r.closeStore = engines, closeStore
	ctl.SetPublisher(r.publish)
	r.run()
	complete = true
	return r, nil
}

// resourceKey names the process-local resources of an engine. Settings
// outside it (budget, capture, limits) are host settings that change in
// place; the policy lives in policy.db. A different key builds a new engine.
func resourceKey(cfg Config) string {
	b, _ := json.Marshal(struct {
		DataDir string
		History HistoryConfig
		Cache   CacheConfig
		Journal [2]string
	}{cfg.DataDir, cfg.History, cfg.Cache, [2]string{cfg.Journal.Store, cfg.Journal.Dir}})
	return string(b)
}

// realEngine is the control plane of the plugin with one engine per
// compiled policy. Exchanges keep the policy they began with.
type realEngine struct {
	ctl        *policyctl.Controller
	engines    *policyctl.Engines
	closeStore func() error
	key        string
	report     func(string)
	audit      func(on bool)
	stop       context.CancelFunc
	done       chan struct{}

	mu  sync.Mutex
	cfg Config
}

// run starts the control plane's background work: TTL expiry and rule-set
// updates.
func (r *realEngine) run() {
	ctx, cancel := context.WithCancel(context.Background())
	r.stop, r.done = cancel, make(chan struct{})
	spawn(r.report, "policy", func() {
		defer close(r.done)
		_ = r.ctl.Run(ctx)
	})
}

// publish installs a bundle in the engines (the controller's publisher).
// Durable audit is switched on before a policy that requires it runs, and
// off only after the last one that required it was replaced.
func (r *realEngine) publish(ctx context.Context, b *policyctl.CompiledBundle) error {
	before := r.engines.Bundle().Security.AuditRequired
	on := b.Security.AuditRequired
	if on && r.audit != nil {
		r.audit(true)
	}
	if err := r.engines.Publish(ctx, b); err != nil {
		if on && !before && r.audit != nil {
			r.audit(false)
		}
		r.report("policy_not_applied:" + faultCode(err))
		return err
	}
	if !on && r.audit != nil {
		r.audit(false)
	}
	r.report("policy_published")
	return nil
}

type reconfiguration struct {
	r                 *realEngine
	cfg               Config
	change            *policyctl.SettingsChange
	committed, closed bool
}

// Prepare compiles the current policy with the new host settings. The
// bootstrap settings and rule-sets of cfg only seed an empty policy.db, so
// they are not applied here: the console owns the running policy.
func (r *realEngine) Prepare(ctx context.Context, cfg Config) (Prepared, bool, error) {
	if resourceKey(cfg) != r.key {
		return nil, false, nil
	}
	change, err := r.ctl.PrepareSettings(ctx, hostSettings(cfg))
	if err != nil {
		return nil, true, err
	}
	return &reconfiguration{r: r, cfg: cfg, change: change}, true, nil
}

func (c *reconfiguration) Stage(context.Context) error { return nil }

func (c *reconfiguration) Commit() error {
	if err := c.change.Commit(context.Background()); err != nil {
		return err
	}
	c.r.mu.Lock()
	c.r.cfg = c.cfg
	c.r.mu.Unlock()
	c.committed = true
	return nil
}

func (c *reconfiguration) Close() { c.closed = true }

// Controller is the control plane of the portal.
func (r *realEngine) Controller() *policyctl.Controller { return r.ctl }

// ControlStatus reports the published default policy and the last
// publication problem.
func (r *realEngine) ControlStatus() (engine.Revision, string) {
	return r.ctl.Current().DefaultPolicy.Revision(), r.ctl.LastError()
}

func (r *realEngine) Begin(ctx context.Context, rc engine.RouteContext, req engine.BeginRequest) (Exchange, *engine.Fault) {
	adm, f := r.engines.Begin(ctx, rc, req)
	if f != nil || adm.Exchange == nil {
		return nil, faultOr(f, "begin_refused")
	}
	return realExchange{x: adm.Exchange, sources: adm.Bundle.RuleSources(), mode: adm.Policy.Mode(),
		style: maskStyleOf(adm)}, nil
}

func maskStyleOf(adm policyctl.Admission) string {
	if adm.Policy.Mode() != engine.MaskMode {
		return ""
	}
	return adm.Bundle.RouteMaskStyle(adm.RouteID)
}

func (r *realEngine) Status() engine.Status { return r.engines.Status() }

func (r *realEngine) Close(ctx context.Context) error {
	r.stop()
	<-r.done
	err := errors.Join(r.engines.Close(ctx), r.ctl.Close())
	if cerr := r.closeStore(); err == nil {
		err = cerr
	}
	return err
}

type realExchange struct {
	x       *engine.Exchange
	sources map[string]string
	mode    engine.Mode
	style   string
}

func (r realExchange) RuleSources() map[string]string { return r.sources }

// Mode is the mode of the policy the exchange pinned.
func (r realExchange) Mode() engine.Mode { return r.mode }

func (r realExchange) MaskStyle() string { return r.style }

func (r realExchange) BindBackend(ctx context.Context, b string) engine.BindingResult {
	return r.x.BindBackend(ctx, b)
}

func (r realExchange) BindAttempt(ctx context.Context, a string) engine.BindingResult {
	return r.x.BindAttempt(ctx, a)
}

func (r realExchange) Mask(ctx context.Context, d engine.Document) engine.RequestResult {
	return r.x.Mask(ctx, d)
}

func (r realExchange) Verify(ctx context.Context, d engine.Document) engine.VerificationResult {
	return r.x.Verify(ctx, d)
}

func (r realExchange) Restore(ctx context.Context, info engine.ResponseInfo, body []byte) engine.ResponseResult {
	return r.x.Restore(ctx, info, body)
}

func (r realExchange) StartStream(ctx context.Context, info engine.ResponseInfo) (Stream, *engine.Fault) {
	res := r.x.StartStream(ctx, info)
	if res.Fault != nil || res.Stream == nil {
		return nil, faultOr(res.Fault, "stream_refused")
	}
	return res.Stream, nil
}

func (r realExchange) Finish(ctx context.Context, d engine.Delivery) engine.Completion {
	return r.x.Finish(ctx, d)
}

// faultOr never lets a refusal travel without a code.
func faultOr(f *engine.Fault, code string) *engine.Fault {
	if f != nil {
		return f
	}
	return &engine.Fault{Code: code}
}

// faultCode extracts a safe code from an engine or configuration error.
func faultCode(err error) string {
	var f *engine.Fault
	if errors.As(err, &f) && f != nil && f.Code != "" {
		return f.Code
	}
	return "engine_unavailable"
}
