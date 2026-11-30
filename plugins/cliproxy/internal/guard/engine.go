package guard

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/andreeyka/llm-guard/engine"
)

// Engine is the plugin-side view of engine.Engine. It is deliberately narrow:
// the plugin needs admission, status and close. Tests substitute doubles; the
// production implementation is a thin adapter over the public engine API.
type Engine interface {
	Begin(context.Context, engine.BeginRequest) (Exchange, *engine.Fault)
	Status() engine.Status
	Close(context.Context) error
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
	Events        engine.EventSink
	Fingerprinter engine.Fingerprinter // journal value fingerprints (may be nil)
	Report        func(code string)    // secret-free problem counter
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
	s, err := engine.NewMemoryStore(engine.MemoryStoreOptions{TTL: c.TTL, Clock: c.Clock})
	if err != nil {
		return nil, nil, err
	}
	stop := make(chan struct{})
	go func() {
		defer func() { _ = recover() }()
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
	}()
	return s, sync.OnceValue(func() error { close(stop); return nil }), nil
}

// NewEngine is the production Factory: it compiles the built-in catalog with
// the configured rule layers, budget (engine.DefaultBudget plus overrides),
// capture and failure policy, and builds the engine with the marker key from
// data_dir, the configured continuity store and the plugin event fan-out.
func NewEngine(ctx context.Context, cfg Config, res Resources) (Engine, error) {
	layers, err := cfg.loadLayers()
	if err != nil {
		return nil, err
	}
	keys, err := loadKeyFile(cfg.DataDir)
	if err != nil {
		return nil, err
	}
	policy, err := engine.Compile(ctx, engine.PolicySpec{
		Layers:   layers,
		Builtins: cfg.builtins(),
		Mode:     cfg.Mode,
		Style:    engine.Style{Aliases: cfg.Style.Aliases, AliasDomain: cfg.Style.AliasDomain},
		Failure:  engine.FailurePolicy{ObserveStrict: cfg.Failure.ObserveStrict, AuditRequired: cfg.Failure.AuditRequired},
		Budget:   cfg.budget(),
		Capture:  cfg.capture(),
	})
	if err != nil {
		return nil, err
	}
	store, closeStore, err := stateStore(ctx, cfg, res.Report)
	if err != nil {
		return nil, err
	}
	deps := engine.Dependencies{Keys: keys, Events: res.Events, Fingerprinter: res.Fingerprinter}
	if store != nil {
		routed, err := newCredentialStore(store, cfg.DataDir, cfg.History.Backend)
		if err != nil {
			_ = closeStore()
			return nil, err
		}
		deps.State = routed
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
	return realEngine{e: e, closeStore: closeStore}, nil
}

type realEngine struct {
	e          *engine.Engine
	closeStore func() error
}

func (r realEngine) Begin(ctx context.Context, req engine.BeginRequest) (Exchange, *engine.Fault) {
	res := r.e.Begin(ctx, req)
	if res.Fault != nil || res.Exchange == nil {
		return nil, faultOr(res.Fault, "begin_refused")
	}
	return realExchange{res.Exchange}, nil
}

func (r realEngine) Status() engine.Status { return r.e.Status() }

func (r realEngine) Close(ctx context.Context) error {
	err := r.e.Close(ctx)
	if cerr := r.closeStore(); err == nil {
		err = cerr
	}
	return err
}

type realExchange struct{ x *engine.Exchange }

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
