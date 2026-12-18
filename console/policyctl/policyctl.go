// Package policyctl is the single control plane every host (the mitmproxy
// proxy, the CLIProxyAPI plugin and any future plugin) runs: it owns the
// versioned runtime policy (console/policystore, policy.db), the external
// rule-sets (console/ruleset, rulesets/) and compiles both into one
// CompiledBundle with a single active engine policy.
//
// Every change (a portal edit, an import, an applied rule-set update)
// compiles a complete bundle before anything is published, hands it to the
// host's Publisher and only then becomes the current bundle. A bundle that
// does not compile is never published.
//
// Cold start is strictly fail-closed: without at least one enabled rule-set
// that loads and verifies (from its verified cache or, on a cold start, from
// its source) Open returns an error. There is no embedded fallback catalog.
package policyctl

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/andreeyka/llm-guard/console"
	"github.com/andreeyka/llm-guard/console/policystore"
	"github.com/andreeyka/llm-guard/console/ruleset"
	"github.com/andreeyka/llm-guard/engine"
)

// HostCapabilities describe which settings the host enforces.
type HostCapabilities = console.HostCapabilities

// Host kinds.
const (
	HostMITMProxy = "mitmproxy"
	HostCLIProxy  = "cliproxy"
)

// File names under Config.DataDir.
const (
	PolicyFile  = "policy.db"
	RuleSetsDir = "rulesets"
)

// ErrNoRuleSets is the fail-closed refusal of a policy without any enabled
// rule-set.
var ErrNoRuleSets = errors.New("policyctl: no enabled rule-set (fail-closed: configure rulesets)")

// StorageError is a failure of the control plane's own files (data
// directory, policy.db, rule-set cache). It carries no rule content, so
// hosts may log it verbatim.
type StorageError struct{ Err error }

// Error returns the wrapped error prefixed with "policyctl: storage: ".
func (e *StorageError) Error() string { return "policyctl: storage: " + e.Err.Error() }

// Unwrap returns the underlying storage error.
func (e *StorageError) Unwrap() error { return e.Err }

// Publisher installs a compiled bundle in the host. It is called before the
// bundle becomes current; an error keeps the previous bundle.
type Publisher func(ctx context.Context, compiled *CompiledBundle) error

// Bootstrap seeds an empty policy.db. It never changes an existing policy.
type Bootstrap struct {
	RuleSets []ruleset.Subscription
	// GroupActions seeds the action overrides of groups, rule-sets or the
	// wildcard "*": {"*": "observe"} caps every rule downward to observe.
	GroupActions map[string]string
	// GroupMasks seeds the mask mode overrides of groups, rule-sets or the
	// wildcard "*": {"*": "alias"} masks with aliases every rule that has
	// an alias source.
	GroupMasks map[string]string
	Security   *policystore.SecurityPolicy
}

// Config configures Open.
type Config struct {
	// DataDir holds policy.db and the rule-set cache (rulesets/).
	DataDir string
	// Bootstrap seeds an empty store (rule-sets, initial overrides and security).
	Bootstrap Bootstrap
	// Host describes the host and what it enforces.
	Host HostCapabilities
	// Endpoints are the endpoints custom rules and exceptions may name.
	Endpoints []console.EndpointInfo
	// Budget, Capture and RevisionSalt are host compilation settings shared
	// by every policy of a bundle. A zero Budget is engine.DefaultBudget().
	Budget       engine.BudgetPolicy
	Capture      engine.CapturePolicy
	RevisionSalt []byte
	// Publisher installs every bundle after the first (Current returns the
	// first). It may be set later with SetPublisher.
	Publisher Publisher
	// HTTPClient and AllowPlainHTTP configure rule-set downloads.
	HTTPClient     *http.Client
	AllowPlainHTTP bool
	// SchedulerTick is how often rule-set subscriptions are checked for
	// updates (default 30s).
	SchedulerTick time.Duration
	// Now is the clock (default time.Now).
	Now func() time.Time
}

// Controller is the control plane of one host instance.
type Controller struct {
	cfg   Config
	store *policystore.Store
	sets  *ruleset.Manager

	// mu serializes every change: store writes, rule-set loads and
	// publication. Reads use the current bundle without locking.
	mu        sync.Mutex
	publisher Publisher
	current   atomic.Pointer[CompiledBundle]
	settings  atomic.Pointer[HostSettings]
	lastErr   atomic.Value // string
	eval      evaluator
}

// HostSettings are the host's compilation settings, shared by every policy
// of a bundle: the work budget and what events capture.
type HostSettings struct {
	Budget  engine.BudgetPolicy
	Capture engine.CapturePolicy
}

// Open opens (or creates) the store and the rule-set cache, seeds an empty
// store from cfg.Bootstrap, loads every enabled rule-set and compiles the
// first bundle. It fails closed: no enabled rule-set, a rule-set that cannot
// be verified, or a policy that does not compile is an error.
func Open(ctx context.Context, cfg Config) (*Controller, error) {
	if strings.TrimSpace(cfg.DataDir) == "" {
		return nil, errors.New("policyctl: data directory is required")
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.Budget == (engine.BudgetPolicy{}) {
		cfg.Budget = engine.DefaultBudget()
	}
	if cfg.Host.HostKind == "" {
		return nil, errors.New("policyctl: host kind is required")
	}
	if err := os.MkdirAll(cfg.DataDir, 0o700); err != nil {
		return nil, &StorageError{Err: fmt.Errorf("data directory: %w", err)}
	}
	seed, err := seedPolicy(cfg.Bootstrap)
	if err != nil {
		return nil, err
	}
	store, err := policystore.Open(filepath.Join(cfg.DataDir, PolicyFile), policystore.WithClock(cfg.Now), policystore.WithSeedPolicy(seed))
	if err != nil {
		return nil, &StorageError{Err: err}
	}
	sets, err := ruleset.NewManager(ruleset.Options{CacheDir: filepath.Join(cfg.DataDir, RuleSetsDir), HTTPClient: cfg.HTTPClient,
		AllowPlainHTTP: cfg.AllowPlainHTTP, Now: cfg.Now, SchedulerTick: cfg.SchedulerTick})
	if err != nil {
		store.Close()
		return nil, &StorageError{Err: err}
	}
	c := &Controller{cfg: cfg, store: store, sets: sets, publisher: cfg.Publisher}
	c.settings.Store(&HostSettings{Budget: cfg.Budget, Capture: cfg.Capture})
	c.lastErr.Store("")
	if err := c.start(ctx); err != nil {
		store.Close()
		return nil, err
	}
	return c, nil
}

// seedPolicy is version 1 of an empty store.
func seedPolicy(b Bootstrap) (policystore.RuntimePolicy, error) {
	p := policystore.DefaultPolicy()
	for k, v := range b.GroupActions {
		if p.GroupOverrides == nil {
			p.GroupOverrides = map[string]string{}
		}
		p.GroupOverrides[k] = v
	}
	for k, v := range b.GroupMasks {
		if p.GroupMasks == nil {
			p.GroupMasks = map[string]string{}
		}
		p.GroupMasks[k] = v
	}
	if b.Security != nil {
		p.Security = *b.Security
	}
	p.RuleSets = append([]ruleset.Subscription(nil), b.RuleSets...)
	if err := policystore.Validate(p); err != nil {
		return policystore.RuntimePolicy{}, fmt.Errorf("policyctl: bootstrap: %w", err)
	}
	return p, nil
}

// start subscribes the bootstrap rule-sets into a store that has none,
// loads the rule-sets and compiles the first bundle.
func (c *Controller) start(ctx context.Context) error {
	head, err := c.store.Current(ctx)
	if err != nil {
		return err
	}
	if len(head.Policy.RuleSets) == 0 && len(c.cfg.Bootstrap.RuleSets) > 0 {
		head, err = c.store.Update(ctx, head.Version, func(p *policystore.RuntimePolicy) error {
			p.RuleSets = append([]ruleset.Subscription(nil), c.cfg.Bootstrap.RuleSets...)
			return nil
		})
		if err != nil {
			return fmt.Errorf("policyctl: bootstrap rule-sets: %w", err)
		}
	}
	loaded, err := c.loadRuleSets(ctx, head.Policy.RuleSets, nil)
	if err != nil {
		return err
	}
	b, err := c.compile(ctx, head, loaded)
	if err != nil {
		return fmt.Errorf("policyctl: policy version %d does not compile: %w", head.Version, err)
	}
	c.current.Store(b)
	return nil
}

// loadRuleSets loads the enabled subscriptions, failing closed.
func (c *Controller) loadRuleSets(ctx context.Context, subs []ruleset.Subscription, resolved *ruleset.ResolvedSubscription) ([]ruleset.LoadedRuleSet, error) {
	enabled := 0
	for _, s := range subs {
		if s.Enabled {
			enabled++
		}
	}
	if enabled == 0 {
		return nil, ErrNoRuleSets
	}
	loaded, err := c.sets.LoadWithResolved(ctx, subs, resolved)
	if err != nil {
		return nil, fmt.Errorf("policyctl: %w", err)
	}
	return loaded, nil
}

// Close closes the store. The host stops Run first.
func (c *Controller) Close() error { return c.store.Close() }

// Current is the published bundle.
func (c *Controller) Current() *CompiledBundle { return c.current.Load() }

// Host describes the host.
func (c *Controller) Host() HostCapabilities { return c.cfg.Host }

// Store is the policy store (read access for tools and tests).
func (c *Controller) Store() *policystore.Store { return c.store }

// RuleSets is the rule-set manager.
func (c *Controller) RuleSets() *ruleset.Manager { return c.sets }

// LastError is the last failed publication or background change, "" when
// the last one succeeded.
func (c *Controller) LastError() string { return c.lastErr.Load().(string) }

// SetPublisher installs the host publisher for later bundles.
func (c *Controller) SetPublisher(p Publisher) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.publisher = p
}

// Run runs the rule-set update scheduler until ctx ends. Every change it
// makes is compiled and published like a portal edit.
func (c *Controller) Run(ctx context.Context) error {
	c.runScheduler(ctx)
	return ctx.Err()
}

func (c *Controller) runScheduler(ctx context.Context) {
	subs := func() []ruleset.Subscription {
		if b := c.Current(); b != nil {
			return b.Policy.RuleSets
		}
		return nil
	}
	_ = c.sets.RunScheduler(ctx, subs, func(res ruleset.CheckResult) {
		if !res.Applied {
			slog.Info("rule-set update available", "ruleset", res.ID, "version", res.Version)
			return
		}
		if err := c.Republish(ctx); err != nil {
			slog.Error("auto-applied rule-set not published", "ruleset", res.ID, "error", err)
		}
	})
}

// Republish recompiles the head policy with the currently loaded rule-sets
// (after a rule-set update was applied or rolled back) and publishes it.
func (c *Controller) Republish(ctx context.Context) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	head, err := c.store.Current(ctx)
	if err != nil {
		return err
	}
	b, err := c.compile(ctx, head, c.sets.Current())
	if err == nil {
		err = c.install(ctx, b)
	}
	if err != nil {
		c.lastErr.Store(err.Error())
		return err
	}
	return nil
}

// install hands b to the publisher and makes it current.
func (c *Controller) install(ctx context.Context, b *CompiledBundle) error {
	if c.publisher != nil {
		if err := c.publisher(context.WithoutCancel(ctx), b); err != nil {
			return fmt.Errorf("policyctl: publish: %w", err)
		}
	}
	c.current.Store(b)
	c.lastErr.Store("")
	return nil
}

// SettingsChange is a bundle compiled with new host settings, published by
// Commit.
type SettingsChange struct {
	c        *Controller
	settings HostSettings
	bundle   *CompiledBundle
}

// PrepareSettings compiles the current policy with new host settings
// without publishing anything: a host reconfiguration validates it first.
func (c *Controller) PrepareSettings(ctx context.Context, s HostSettings) (*SettingsChange, error) {
	if s.Budget == (engine.BudgetPolicy{}) {
		s.Budget = engine.DefaultBudget()
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	head, err := c.store.Current(ctx)
	if err != nil {
		return nil, err
	}
	b, err := c.compileWith(ctx, head, c.sets.Current(), s)
	if err != nil {
		return nil, err
	}
	return &SettingsChange{c: c, settings: s, bundle: b}, nil
}

// Commit publishes the prepared bundle and adopts the settings. A policy
// change made since PrepareSettings is compiled again with the new settings.
func (sc *SettingsChange) Commit(ctx context.Context) error {
	c := sc.c
	c.mu.Lock()
	defer c.mu.Unlock()
	b := sc.bundle
	head, err := c.store.Current(ctx)
	if err != nil {
		return err
	}
	if head.Version != b.Version || !sameRuleSets(b.ruleSets, c.sets.Current()) {
		if b, err = c.compileWith(ctx, head, c.sets.Current(), sc.settings); err != nil {
			return err
		}
	}
	if err := c.install(ctx, b); err != nil {
		c.lastErr.Store(err.Error())
		return err
	}
	settings := sc.settings
	c.settings.Store(&settings)
	return nil
}

func sameRuleSets(a, b []ruleset.LoadedRuleSet) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i].Subscription.ID != b[i].Subscription.ID || a[i].Digest != b[i].Digest {
			return false
		}
	}
	return true
}
