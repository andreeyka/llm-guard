package guard

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"path/filepath"
	"sync"
	"time"

	"github.com/andreeyka/llm-guard/console"
	"github.com/andreeyka/llm-guard/console/rulehistory"
	"github.com/andreeyka/llm-guard/console/rulesmgr"
	"github.com/andreeyka/llm-guard/engine"
	"github.com/andreeyka/llm-guard/engine/rules"
)

// Engine is the plugin-side view of engine.Engine. It is deliberately narrow:
// the plugin needs admission, status, close and reconfiguration. Tests
// substitute doubles; the production implementation is realEngine.
type Engine interface {
	Begin(context.Context, engine.BeginRequest) (Exchange, *engine.Fault)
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

// controlled is implemented by engines with a rules manager (realEngine).
type controlled interface {
	Rules() *rulesmgr.Manager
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

// ruleHistoryError marks infrastructure failures whose details contain no rule values.
type ruleHistoryError struct{ err error }

func (e *ruleHistoryError) Error() string { return "rule history: " + e.err.Error() }
func (e *ruleHistoryError) Unwrap() error { return e.err }

// NewEngine is the production Factory. It builds the process-local
// resources of an engine — marker key, continuity store, cache and the
// rules manager of data_dir/rules — and the first policy. Later
// configuration and rule changes are published with engine.Reload
// (Prepare, the control loop), so these resources survive them.
func NewEngine(ctx context.Context, cfg Config, res Resources) (Engine, error) {
	keys, err := loadKeyFile(cfg.DataDir)
	if err != nil {
		return nil, err
	}
	cfg = withStoredMaskStyle(cfg)
	report := res.Report
	if report == nil {
		report = func(string) {}
	}
	r := &realEngine{key: resourceKey(cfg), cfg: cfg, report: report}
	r.ruleHistory, err = rulehistory.Open(filepath.Join(cfg.DataDir, "rules-history.db"))
	if err != nil {
		return nil, &ruleHistoryError{err: err}
	}
	complete := false
	defer func() {
		if !complete {
			_ = r.ruleHistory.Close()
		}
	}()
	var tx *rulesmgr.ReloadTx
	r.rules, tx, err = rulesmgr.Prepare(rulesmgr.Sources{
		RuleDir: filepath.Join(cfg.DataDir, rulesDir), OptionalRules: true,
		EndpointDir: filepath.Join(cfg.DataDir, endpointsDir), OptionalEndpoints: true,
		Packs: cfg.Rules.Packs, Remote: cfg.Rules.Remote}, r.recordRules)
	if err != nil {
		return nil, fmt.Errorf("rules: %w", err)
	}
	defer tx.Close()
	policy, sources, err := compilePolicy(ctx, cfg, tx.Snapshot())
	if err != nil {
		return nil, err
	}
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
			if cfg.Failure.AuditRequired {
				_ = closeStore()
				return nil, err
			}
		}
	}
	e, err := engine.New(policy, engine.Options{Cache: engine.CacheOptions{
		MaxBytes: cfg.Cache.MaxBytes, MaxEntries: cfg.Cache.MaxEntries, TTL: cfg.Cache.TTL,
	}}, deps)
	if err != nil || e == nil {
		_ = closeStore()
		if err == nil {
			err = errors.New("engine: New returned no engine")
		}
		return nil, err
	}
	r.e, r.closeStore = e, closeStore
	r.policy, r.compiled, r.revision = policy, time.Now(), policy.Revision()
	r.recordSources(r.revision, sources)
	if err = tx.Stage(); err == nil {
		err = tx.Commit(nil)
	}
	if err != nil {
		_ = e.Close(context.WithoutCancel(ctx))
		_ = closeStore()
		return nil, err
	}
	tx.Close()
	r.rules.SetPublisher(r.onRules)
	r.runRules()
	complete = true
	return r, nil
}

// Rule directories under data_dir: project layers and the console layer of
// the portal live in rules/, an optional endpoint table in endpoints.d/.
const (
	rulesDir     = "rules"
	endpointsDir = "endpoints.d"
)

// compilePolicy builds the engine policy from the rules manager snapshot
// (built-in catalog, packs, data_dir/rules layers, console layer) plus the
// configured inline/file layers (before the console layer, which the
// portal owns and which therefore applies last) and the plugin settings.
func compilePolicy(ctx context.Context, cfg Config, snap *rulesmgr.Snapshot) (*engine.Policy, map[string]string, error) {
	extra, err := cfg.loadLayers()
	if err != nil {
		return nil, nil, err
	}
	spec := snap.Spec()
	layers := spec.Layers
	console := len(layers) > 0 && layers[len(layers)-1].Name == rulesmgr.RulesFile
	if console {
		last := layers[len(layers)-1]
		layers = append(append(layers[:len(layers)-1:len(layers)-1], extra...), last)
	} else {
		layers = append(layers, extra...)
	}
	spec.Layers = layers
	if b := cfg.builtins(); b != nil {
		spec.Builtins = b
	}
	spec.Mode = cfg.Mode
	spec.Style = engine.Style{Aliases: cfg.Style.Aliases, AliasDomain: cfg.Style.AliasDomain}
	spec.Failure = engine.FailurePolicy{ObserveStrict: cfg.Failure.ObserveStrict, AuditRequired: cfg.Failure.AuditRequired}
	spec.Budget = cfg.budget()
	spec.Capture = cfg.capture()
	spec.ProviderCredentials = cfg.ProviderCredentials
	p, err := engine.Compile(ctx, spec)
	if err != nil {
		return nil, nil, err
	}
	return p, ruleSources(snap, extra, spec.Builtins, layers, console), nil
}

func ruleSources(snap *rulesmgr.Snapshot, extra []engine.Layer, builtins fs.FS, layers []engine.Layer, console bool) map[string]string {
	if len(extra) == 0 && builtins == nil {
		sources := make(map[string]string, len(snap.RuleYAML))
		for id, src := range snap.RuleYAML {
			sources[string(id)] = src
		}
		return sources
	}
	in := rules.Input{Builtins: builtins}
	end := len(layers)
	if console {
		end--
		in.Console = &rules.LayerFile{Name: layers[end].Name, Data: layers[end].YAML}
	}
	for _, l := range layers[:end] {
		in.Layers = append(in.Layers, rules.LayerFile{Name: l.Name, Data: l.YAML})
	}
	set, err := rules.Compile(in)
	if err != nil {
		return nil
	}
	sources := make(map[string]string, len(set.RuleYAML))
	for id, src := range set.RuleYAML {
		sources[string(id)] = src
	}
	return sources
}

// resourceKey names the process-local resources of an engine. Settings
// outside it (mode, style, budget, capture, failure policy, rule layers)
// are policy and change with Reload; a different key builds a new engine.
func resourceKey(cfg Config) string {
	b, _ := json.Marshal(struct {
		DataDir string
		History HistoryConfig
		Cache   CacheConfig
		Journal [2]string
		Packs   any
		Remote  any
	}{cfg.DataDir, cfg.History, cfg.Cache, [2]string{cfg.Journal.Store, cfg.Journal.Dir}, cfg.Rules.Packs, cfg.Rules.Remote})
	return string(b)
}

// realEngine is an engine with its process-local resources and the
// control loop: every rules manager change and every reconfiguration
// compiles a policy and publishes it with engine.Reload. Exchanges keep the
// revision they began with (Begin pins it).
type realEngine struct {
	e           *engine.Engine
	closeStore  func() error
	rules       *rulesmgr.Manager
	ruleHistory *rulehistory.Store
	key         string
	report      func(string)
	stop        context.CancelFunc
	done        chan struct{}

	mu       sync.Mutex // serializes publications
	cfg      Config
	problem  string
	revision engine.Revision
	policy   *engine.Policy // the published policy, for rule costs
	compiled time.Time
	sources  []revisionSources
}

type revisionSources struct {
	rev     engine.Revision
	sources map[string]string
}

func (r *realEngine) recordSources(rev engine.Revision, sources map[string]string) {
	if rev == "" || len(sources) == 0 {
		return
	}
	for i := range r.sources {
		if r.sources[i].rev == rev {
			r.sources[i].sources = sources
			return
		}
	}
	const maxRetainedRevisions = 8
	if len(r.sources) >= maxRetainedRevisions {
		copy(r.sources, r.sources[1:])
		r.sources[len(r.sources)-1] = revisionSources{rev: rev, sources: sources}
		return
	}
	r.sources = append(r.sources, revisionSources{rev: rev, sources: sources})
}

func (r *realEngine) sourcesFor(rev engine.Revision) map[string]string {
	r.mu.Lock()
	defer r.mu.Unlock()
	for i := len(r.sources) - 1; i >= 0; i-- {
		if r.sources[i].rev == rev {
			return r.sources[i].sources
		}
	}
	return nil
}

// runRules starts the rules manager's background work: expiry of timed
// rule actions and pack/remote updates.
func (r *realEngine) runRules() {
	ctx, cancel := context.WithCancel(context.Background())
	r.stop, r.done = cancel, make(chan struct{})
	spawn(r.report, "rules", func() {
		defer close(r.done)
		var wg sync.WaitGroup
		wg.Add(2)
		spawn(r.report, "rules_expiry", func() {
			defer wg.Done()
			r.rules.RunExpiry(ctx.Done())
		})
		spawn(r.report, "rules_sources", func() {
			defer wg.Done()
			r.rules.RunSources(ctx)
		})
		wg.Wait()
	})
}

// onRules publishes a rules manager change (portal edit, pack update,
// expiry, promote) to the running engine.
func (r *realEngine) onRules(c rulesmgr.Change) (func() error, error) {
	r.mu.Lock()
	cfg := r.cfg
	r.mu.Unlock()
	policy, sources, err := compilePolicy(context.Background(), cfg, c.Next)
	if err != nil {
		r.mu.Lock()
		r.problem = faultCode(err)
		r.mu.Unlock()
		r.report("policy_not_applied:" + faultCode(err))
		return nil, err
	}
	return func() error {
		err := r.publish(context.Background(), cfg, policy, sources)
		if err != nil {
			r.mu.Lock()
			r.problem = faultCode(err)
			r.mu.Unlock()
			r.report("policy_not_applied:" + faultCode(err))
		} else {
			r.report("policy_published")
		}
		return err
	}, nil
}

// publish is an in-memory commit; the manager lock serializes all publishers.
func (r *realEngine) publish(ctx context.Context, cfg Config, policy *engine.Policy, sources map[string]string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if err := r.e.Reload(context.WithoutCancel(ctx), policy); err != nil {
		return err
	}
	r.cfg, r.problem, r.revision = cfg, "", policy.Revision()
	r.policy, r.compiled = policy, time.Now()
	r.recordSources(r.revision, sources)
	return nil
}

type reconfiguration struct {
	r                 *realEngine
	tx                *rulesmgr.ReloadTx
	ctx               context.Context
	cfg               Config
	policy            *engine.Policy
	sources           map[string]string
	committed, closed bool
}

func (r *realEngine) Prepare(ctx context.Context, cfg Config) (Prepared, bool, error) {
	if resourceKey(cfg) != r.key {
		return nil, false, nil
	}
	tx := r.rules.BeginReload(rulesmgr.TriggerSignal)
	transferred := false
	defer func() {
		// Preparation owns the lock until the caller receives its handle,
		// including when compilation panics and the plugin recovers it.
		if !transferred {
			tx.Close()
		}
	}()
	cfg = withStoredMaskStyle(cfg)
	policy, sources, err := compilePolicy(ctx, cfg, tx.Snapshot())
	if err != nil {
		return nil, true, err
	}
	transferred = true
	return &reconfiguration{r: r, tx: tx, ctx: ctx, cfg: cfg, policy: policy, sources: sources}, true, nil
}

func (c *reconfiguration) Stage(ctx context.Context) error {
	if err := c.tx.Stage(); err != nil {
		if fallbackErr := c.tx.Fallback(); fallbackErr != nil {
			return err
		}
		// A disk write failure must not prevent applying cfg to the running
		// catalog. Keep the manager lock across rollback and recompilation.
		policy, sources, err := compilePolicy(ctx, c.cfg, c.tx.Snapshot())
		if err != nil {
			return err
		}
		c.policy, c.sources = policy, sources
		return c.tx.Stage()
	}
	return nil
}
func (c *reconfiguration) Commit() error {
	err := c.tx.Commit(func() error { return c.r.publish(c.ctx, c.cfg, c.policy, c.sources) })
	c.committed = err == nil
	return err
}
func (c *reconfiguration) Close() {
	if c.closed {
		return
	}
	c.closed = true
	c.tx.Close()
	if c.committed {
		c.r.report("policy_published")
		if c.tx.DiskErr() != nil {
			c.r.report("rules_reload_failed")
		}
	}
}

// Rules is the control handle of the portal (S13): edits through it are
// published to this engine by the control loop.
func (r *realEngine) Rules() *rulesmgr.Manager { return r.rules }

// ControlStatus reports the last publication.
// RuleCosts is the sampled scanning cost of each rule of the published
// policy since it was compiled, for the portal.
func (r *realEngine) RuleCosts() rulesmgr.Costs {
	r.mu.Lock()
	p, since := r.policy, r.compiled
	r.mu.Unlock()
	return rulesmgr.CostsOf(p.Costs(), since)
}

func (r *realEngine) ControlStatus() (engine.Revision, string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.revision, r.problem
}

func (r *realEngine) maskStyle() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.cfg.maskStyle()
}

func (r *realEngine) setMaskStyle(ctx context.Context, expected, style string) error {
	return r.rules.WithCurrent(func(snapshot *rulesmgr.Snapshot) error {
		r.mu.Lock()
		cfg := r.cfg
		r.mu.Unlock()
		current := cfg.maskStyle()
		if current == "" {
			return console.Fail(console.ErrConflict, "mask style is only available in mask mode")
		}
		if current != expected {
			return console.Fail(console.ErrConflict, "mask style has changed")
		}
		if current == style {
			return nil
		}
		cfg.Style.Aliases = style == "enhanced"
		policy, sources, err := compilePolicy(ctx, cfg, snapshot)
		if err != nil {
			return err
		}
		if !r.e.Status().Ready {
			return console.ErrUnavailable
		}
		if err := storeMaskStyle(cfg.DataDir, style); err != nil {
			return console.Fail(console.ErrUnavailable, "cannot save mask style")
		}
		if err := r.publish(ctx, cfg, policy, sources); err != nil {
			return err
		}
		r.report("policy_published")
		return nil
	})
}

func (r *realEngine) Begin(ctx context.Context, req engine.BeginRequest) (Exchange, *engine.Fault) {
	res := r.e.Begin(ctx, req)
	if res.Fault != nil || res.Exchange == nil {
		return nil, faultOr(res.Fault, "begin_refused")
	}
	return realExchange{x: res.Exchange, sources: r.sourcesFor(res.Exchange.Revision())}, nil
}

func (r *realEngine) Status() engine.Status { return r.e.Status() }

func (r *realEngine) Close(ctx context.Context) error {
	r.stop()
	<-r.done
	err := errors.Join(r.e.Close(ctx), r.ruleHistory.Close())
	if cerr := r.closeStore(); err == nil {
		err = cerr
	}
	return err
}

type realExchange struct {
	x       *engine.Exchange
	sources map[string]string
}

func (r realExchange) RuleSources() map[string]string { return r.sources }

func (r realExchange) MaskStyle() string { return r.x.MaskStyle() }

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
