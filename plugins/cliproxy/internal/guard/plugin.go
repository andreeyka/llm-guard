// Package guard is the llm-guard CPA plugin: a route-to-self executor with
// the conservative fail-closed scheme of the research (06 §2, 07, 09).
//
//	model.route        → self for supported formats and operations
//	intercept_before   → Begin + Mask; Exchange and digest kept by request_id+caller_scope
//	executor.execute*  → claim Exchange, Verify (no second Mask), host.model.execute*,
//	                     Restore or Push/Finish, 0..N frames, stream_close always
//	response hooks     → fallback restore only for exchanges the executor never claimed
//	request.complete   → Exchange.Finish and cleanup
//
// With host route attestation (CPA patch (b)) the plugin switches to strict
// mode: intercept_before only admits, and Mask runs once in the executor.
package guard

import (
	"context"
	"errors"
	"github.com/andreeyka/llm-guard/console/policyctl"
	"log/slog"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/andreeyka/llm-guard/console"
	"github.com/andreeyka/llm-guard/engine"
	"github.com/andreeyka/llm-guard/engine/rules"
	"github.com/andreeyka/llm-guard/plugins/cliproxy/internal/abi"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginabi"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginapi"
)

// Plugin release metadata. CPA rejects registrations without Name, Version,
// Author and GitHubRepository (03 E2).
const (
	Name             = "llm-guard"
	Version          = "0.1.0"
	Author           = "Andreeyka"
	GitHubRepository = "https://github.com/andreeyka/llm-guard"
)

// Options configures a Plugin instance.
type Options struct {
	// Factory builds the engine; nil means NewEngine.
	Factory Factory
	// Clock is used for exchange expiry; nil means time.Now.
	Clock func() time.Time
	// SweepInterval controls expiry of exchanges without completion; zero means one minute.
	SweepInterval time.Duration
	// Annotate decorates the context of every engine call of an exchange
	// with host fields (the console journal reads them in EventSink.Emit).
	Annotate func(context.Context, ExchangeInfo) context.Context
	// Console supplies services bound to the production engine/control publisher.
	// It is called during registration, after old portal requests have drained.
	// Nil exposes the installed read/analytics services over the journal.
	Console func(Config, Engine, Journal) (console.UITransport, error)
}

// Plugin is one loaded plugin instance. All methods are safe for concurrent use.
type Plugin struct {
	factory Factory
	clock   func() time.Time
	sweep   time.Duration

	host atomic.Pointer[hostBox]
	rt   atomic.Pointer[runtime]
	// configErrors are the problems of the last configuration CPA sent; nil
	// when it parsed.
	configErrors atomic.Pointer[[]string]

	mu     sync.Mutex // serializes register/reconfigure/shutdown and endpoints
	schema atomic.Uint32
	reaper chan struct{}

	// gate makes admission and drain one decision (review B2): the draining
	// flag is checked and a slot taken under the same lock, so no exchange
	// can start after quiesce began waiting.
	gate     sync.Mutex
	draining bool
	retired  map[*runtime]struct{} // replaced runtimes still holding slots
	retireWG sync.WaitGroup        // tracks background retire goroutines

	table    *table
	counters *counters
	events   *eventHub
	annotate func(context.Context, ExchangeInfo) context.Context

	journalMu    sync.Mutex
	journal      Journal
	journalKey   string
	journalFault string
	attested     atomic.Bool
	hostPluginID atomic.Value // the plugin ID CPA routes with (string)
	// attestedCredential: the host reported a credential identity (S4c).
	attestedCredential atomic.Bool
	endpoints          []ManagementEndpoint
	dispatch           *abi.Dispatcher
	portalMu           sync.RWMutex
	portal             *portalMount
	portalFault        string
	consoleServices    func(Config, Engine, Journal) (console.UITransport, error)
}

type hostBox struct{ t abi.Transport }

// New returns an unregistered plugin. Until plugin.register succeeds the
// plugin has a non-ready runtime and refuses all traffic.
func New(o Options) *Plugin {
	p := &Plugin{factory: o.Factory, clock: o.Clock, sweep: o.SweepInterval, counters: newCounters(), events: &eventHub{}, retired: map[*runtime]struct{}{}, annotate: o.Annotate}
	p.consoleServices = o.Console
	if p.factory == nil {
		p.factory = NewEngine
	}
	if p.clock == nil {
		p.clock = time.Now
	}
	if p.sweep <= 0 {
		p.sweep = time.Minute
	}
	cfg, _ := ParseConfig(nil)
	p.rt.Store(newRuntime(cfg, nil, "not_registered"))
	p.table = newTable(func() (context.Context, context.CancelFunc) {
		return context.WithTimeout(context.Background(), p.runtime().cfg.Limits.CleanupTimeout)
	})
	p.table.onPanic = p.counters.inc
	p.endpoints = p.builtinEndpoints()
	p.dispatch = p.buildDispatcher()
	return p
}

// AddEventSink attaches an engine event consumer (the console journal of
// S8/S13). Ordinary sinks receive events through a bounded queue of
// journal.queue events; a full queue drops with a counter. With
// failure.audit_required delivery is synchronous.
func (p *Plugin) AddEventSink(name string, sink engine.EventSink) {
	p.events.add(name, sink, p.runtime().cfg.Journal.Queue)
}

// SetHost installs the host callback transport (from cliproxy_plugin_init).
func (p *Plugin) SetHost(t abi.Transport) { p.host.Store(&hostBox{t}) }

func (p *Plugin) transport() abi.Transport {
	if b := p.host.Load(); b != nil {
		return b.t
	}
	return nil
}

func (p *Plugin) runtime() *runtime { return p.rt.Load() }

// Call serves one RPC from the host. It never panics.
func (p *Plugin) Call(method string, request []byte) []byte {
	return p.dispatch.Call(context.Background(), method, request)
}

// LastResort is the precomputed refusal of method for the outermost ABI
// recover: Terminate for request hooks, an error envelope otherwise.
func (p *Plugin) LastResort(method string) []byte { return p.dispatch.LastResort(method) }

// buildDispatcher is the single method table. Each method states its
// fail-closed refusal: request hooks terminate, executors fail with a
// structured error, observational hooks leave the response untouched.
func (p *Plugin) buildDispatcher() *abi.Dispatcher {
	d := abi.NewDispatcher()
	d.OnPanic = func(m string) { p.counters.inc("panic:" + m) }
	d.OnRefusal = func(m, code string) { p.counters.inc("hook_refusal:" + m + ":" + code) }
	// Refusal builders are pure: the dispatcher renders them once at
	// registration as the method's last-resort reply.
	unchanged := func(abi.Cause) []byte { return abi.OK(struct{}{}) }
	terminateOnFailure := func(c abi.Cause) []byte {
		return abi.OK(terminate(genericRefusal, 500, refusalCode(c.Err), "llm-guard could not process the request"))
	}

	abi.Handle(d, pluginabi.MethodPluginRegister, nil, p.register)
	abi.Handle(d, pluginabi.MethodPluginReconfigure, nil, p.register)
	abi.Handle(d, pluginabi.MethodPluginQuiesce, nil, p.quiesce)
	abi.Handle(d, pluginabi.MethodPluginShutdown, nil, p.shutdownRPC)

	abi.Handle(d, pluginabi.MethodModelRoute, unchanged, p.route)
	abi.Handle(d, pluginabi.MethodRequestInterceptBefore, terminateOnFailure, p.interceptBefore)
	abi.Handle(d, pluginabi.MethodRequestInterceptAfter, terminateOnFailure, p.interceptAfter)
	abi.Handle(d, pluginabi.MethodRequestComplete, unchanged, p.requestComplete)

	abi.Handle(d, pluginabi.MethodResponseInterceptAfter, unchanged, p.responseAfter)
	abi.Handle(d, pluginabi.MethodResponseInterceptStreamChunk, unchanged, p.streamChunk)

	abi.Handle(d, pluginabi.MethodExecutorIdentifier, nil, p.executorIdentifier)
	abi.Handle(d, pluginabi.MethodExecutorExecute, nil, p.execute)
	abi.Handle(d, pluginabi.MethodExecutorExecuteStream, nil, p.executeStream)
	abi.Handle(d, pluginabi.MethodExecutorCountTokens, nil, p.countTokens)
	abi.Handle(d, pluginabi.MethodExecutorHTTPRequest, nil, p.httpRequest)

	abi.Handle(d, pluginabi.MethodManagementRegister, nil, p.managementRegister)
	abi.Handle(d, pluginabi.MethodManagementHandle, nil, p.managementHandle)
	abi.Handle(d, "management.registered", nil, p.managementRegistered)
	return d
}

type lifecycleRequest struct {
	ConfigYAML    []byte `json:"config_yaml"`
	SchemaVersion uint32 `json:"schema_version"`
}

type registration struct {
	SchemaVersion uint32             `json:"schema_version"`
	Metadata      pluginapi.Metadata `json:"metadata"`
	Capabilities  map[string]any     `json:"capabilities"`
}

// register handles plugin.register and plugin.reconfigure. It always
// registers: a configuration or engine failure produces a runtime that
// refuses all traffic, and reconfiguration failure keeps the previous ready
// runtime (06 §2.3).
func (p *Plugin) register(ctx context.Context, req lifecycleRequest) (registration, *pluginabi.Error) {
	p.mu.Lock()
	defer p.mu.Unlock()

	prev := p.runtime()
	previousPortal := p.currentPortal()
	cfg, configErr := ParseConfig(req.ConfigYAML)
	var plan *portalPlan
	var portalErr error
	var cand *candidate
	if configErr != nil {
		// ParseConfig names keys and fixed reasons, never configured values.
		slog.Error("configuration rejected", "fault", "config_invalid", "reason", configErr.Error())
		problems := strings.Split(configErr.Error(), "\n")
		p.configErrors.Store(&problems)
		cand = &candidate{rt: newRuntime(cfg, nil, "config_invalid")}
	} else {
		p.configErrors.Store(nil)
		plan, portalErr = planPortal(cfg)
		if portalErr != nil {
			slog.Warn("console configuration rejected", "reason", portalErr.Error())
		}
		if portalErr != nil && prev.ready() {
			cand = &candidate{rt: newRuntime(cfg, nil, "portal_invalid")}
		} else {
			cand = p.prepareCandidate(ctx, cfg, prev)
		}
	}
	defer cand.close(p)
	next := cand.rt
	// A ready factory result is always accepted: its startup transaction is final.
	accepted := next.ready() || !prev.ready()
	if accepted && next.ready() {
		if err := cand.stage(ctx); err != nil {
			cand.fail(err)
			next = cand.rt
			accepted = !prev.ready()
		}
	}
	func() {
		p.gate.Lock()
		defer p.gate.Unlock()
		if accepted && next.ready() {
			if err := cand.commit(p); err != nil {
				cand.fail(err)
				next = cand.rt
				accepted = !prev.ready()
			}
		}
		if accepted {
			p.schema.Store(min(req.SchemaVersion, pluginabi.SchemaVersion))
			p.rt.Store(next)
			if prev != next {
				p.retired[prev] = struct{}{}
			}
		} else {
			p.counters.inc("reconfigure_rejected:" + next.fault)
			next = prev
		}
		p.draining = false
	}()
	cand.close(p) // Release the rules lock before the portal drains its requests.
	// Settings with process-wide effect follow the accepted runtime only
	// (review: a rejected candidate must not switch audit or the journal).
	p.startReaper()
	var err error
	var detachedJournal Journal
	if accepted {
		p.applyAudit(next.cfg)
		err = portalErr
		if err == nil {
			pctx, pcancel := context.WithTimeout(ctx, next.cfg.Limits.DrainTimeout)
			err = p.configurePortal(pctx, next.cfg, plan)
			pcancel()
		}
		if err != nil && p.currentPortal() != nil {
			rctx, rcancel := context.WithTimeout(context.WithoutCancel(ctx), next.cfg.Limits.DrainTimeout)
			if rerr := p.replacePortal(rctx); rerr != nil {
				slog.Warn("console teardown after failed reconfigure", "error", rerr)
			}
			rcancel()
		}
		if next.cfg.Journal.Store == journalOff {
			detachedJournal = p.detachJournal()
		}
	}
	if accepted && prev != next {
		replaced := previousPortal != nil && previousPortal != p.currentPortal()
		var portalIdle chan struct{}
		portalBusy := false
		if replaced {
			previousPortal.mu.Lock()
			portalIdle = previousPortal.idle
			portalBusy = previousPortal.active > 0
			previousPortal.mu.Unlock()
		}
		var deferredJournal Journal
		if detachedJournal != nil {
			if portalBusy {
				deferredJournal = detachedJournal
			} else {
				closeJournalHandle(detachedJournal)
			}
			detachedJournal = nil
		}
		p.retireWG.Add(1)
		spawn(p.counters.inc, "retire", func() {
			defer p.retireWG.Done()
			if replaced && portalIdle != nil {
				<-portalIdle
			}
			if deferredJournal != nil {
				closeJournalHandle(deferredJournal)
			}
			p.retire(prev)
		})
	} else if detachedJournal != nil {
		closeJournalHandle(detachedJournal)
	}
	if accepted {
		p.portalMu.Lock()
		p.portalFault = ""
		if err != nil {
			p.portalFault = "portal_unavailable"
		} else if next.cfg.Portal.Enabled && p.schema.Load() < console.MinCPAPluginSchema {
			p.portalFault = "incompatible_plugin_schema"
		}
		p.portalMu.Unlock()
	}
	return registration{
		SchemaVersion: p.schema.Load(),
		Metadata:      metadata(),
		Capabilities:  capabilities(next.cfg),
	}, nil
}

// candidate owns preparation until commit and close. Lock order is
// rules manager m.mu -> p.gate -> realEngine.mu / journalMu / eventHub.mu.
// Never acquire the manager lock while holding any of the latter locks.
type candidate struct {
	rt                *runtime
	prep              Prepared
	journal           *journalCandidate
	built             Engine
	err               error
	committed, closed bool
}

func (p *Plugin) prepareCandidate(ctx context.Context, cfg Config, prev *runtime) *candidate {
	c := &candidate{}
	var eng Engine
	err := func() (err error) {
		defer func() {
			if recover() != nil {
				err = &engine.Fault{Code: "engine_panic"}
			}
		}()
		journalMissing := cfg.Journal.Store != journalOff && !p.hasJournal()
		if prev.ready() && !journalMissing {
			var reused bool
			c.prep, reused, err = prev.eng.Prepare(ctx, cfg)
			if err != nil {
				return err
			}
			if reused {
				eng = prev.eng
				return nil
			}
		}
		var once sync.Once
		var fp engine.Fingerprinter
		var journalErr error
		lazy := func(ctx context.Context) (engine.Fingerprinter, error) {
			once.Do(func() { c.journal, fp, journalErr = p.prepareJournal(ctx, cfg) })
			return fp, journalErr
		}
		eng, err = p.factory(ctx, cfg, Resources{Events: p.events, Fingerprinter: lazy, Report: p.counters.inc, Audit: p.events.setAuditOn})
		// A factory may return the shared engine with an error. It remains
		// owned by the running generation and must not be closed on abort.
		if eng != prev.eng {
			c.built = eng
		}
		return err
	}()
	c.rt = newRuntime(cfg, eng, "")
	if err != nil || eng == nil {
		c.fail(err)
	}
	return c
}

func (c *candidate) fail(err error) {
	c.err = err
	code := faultCode(err)
	c.rt = newRuntime(c.rt.cfg, nil, code)
	// Rule loading and compilation may carry rule values in nested diagnostics.
	// Only known filesystem errors and the fail-closed rule-set refusal are
	// logged verbatim; all other failures retain their safe fault code.
	reason := code
	var pathErr *os.PathError
	var storageErr *policyctl.StorageError
	switch {
	case errors.Is(err, policyctl.ErrNoRuleSets):
		reason = err.Error()
	case errors.As(err, &storageErr):
		reason = storageErr.Error()
	case errors.As(err, &pathErr):
		reason = pathErr.Error()
	}
	attrs := []any{"fault", code, "reason", reason}
	var layerErr *rules.LayerError
	var fault *engine.Fault
	if errors.As(err, &layerErr) {
		attrs = append(attrs, "layer", layerErr.File)
	} else if errors.As(err, &fault) && len(fault.Diagnostics) > 0 && fault.Diagnostics[0].File != "" {
		attrs = append(attrs, "layer", fault.Diagnostics[0].File)
	}
	slog.Error("engine unavailable", attrs...)
}
func (c *candidate) stage(ctx context.Context) (err error) {
	defer func() {
		if recover() != nil {
			err = &engine.Fault{Code: "engine_panic"}
		}
	}()
	if c.prep != nil {
		return c.prep.Stage(ctx)
	}
	return nil
}
func (c *candidate) commit(p *Plugin) (err error) {
	defer func() {
		if recover() != nil {
			err = &engine.Fault{Code: "engine_panic"}
		}
	}()
	if c.prep != nil {
		if err := c.prep.Commit(); err != nil {
			return err
		}
	}
	p.commitJournal(c.journal, c.rt.cfg)
	c.committed = true
	return nil
}
func (c *candidate) close(p *Plugin) {
	if c.closed {
		return
	}
	c.closed = true
	if c.prep != nil {
		c.prep.Close()
	}
	if c.committed {
		p.counters.inc(map[bool]string{true: "engine_built", false: "engine_reloaded"}[c.built != nil])
		if c.journal != nil && c.journal.ignored {
			p.counters.inc("journal_reconfigure_ignored")
		}
	} else {
		if c.built != nil {
			guarded(func() {
				ctx, cancel := context.WithTimeout(context.Background(), c.rt.cfg.Limits.DrainTimeout)
				defer cancel()
				_ = c.built.Close(ctx)
			})
		}
		c.journal.discard()
	}
}

// Controller is the policy control plane of the portal: every change is
// published to the running engines; exchanges keep the policy they began
// with. Nil when the engine is not ready.
func (p *Plugin) Controller() *policyctl.Controller {
	if c, ok := p.runtime().eng.(controlled); ok {
		return c.Controller()
	}
	return nil
}

func metadata() pluginapi.Metadata {
	return pluginapi.Metadata{
		Name:             Name,
		Version:          Version,
		Author:           Author,
		GitHubRepository: GitHubRepository,
		ConfigFields:     configFields(),
	}
}

// configFields lists the initial settings exposed to Management Center.
// Rule-sets, limits and budgets are edited in YAML; the policy (rules,
// exceptions) in the portal.
func configFields() []pluginapi.ConfigField {
	return []pluginapi.ConfigField{
		{Name: "data_dir", Type: pluginapi.ConfigFieldTypeString, Description: "Absolute directory for the marker key, policy.db and the rule-set cache. Required."},
		{Name: "strict", Type: pluginapi.ConfigFieldTypeEnum, Default: string(StrictAuto), EnumValues: []string{"auto", "off", "required"}, Description: "Use host route attestation: auto when present, off never, required refuses unattested requests (patched CPA only)."},
		{Name: "fallback", Type: pluginapi.ConfigFieldTypeBoolean, Default: true, Description: "Restore responses in interceptors when a request bypassed the llm-guard executor (partial stream guarantee)."},
		{Name: "tenant", Type: pluginapi.ConfigFieldTypeString, Default: defaultTenant, Description: "Trusted tenant name of this CPA instance."},
	}
}

// capabilities declares the conservative scheme. All four protocols are
// declared on the executor (03 E5.4). Our after-hook never needs the body
// (07 §3.1); the before-hook omits it only in strict-required mode.
func capabilities(cfg Config) map[string]any {
	fallback := cfg.FallbackEnabled()
	return map[string]any{
		"model_router":                         true,
		"executor":                             true,
		"executor_model_scope":                 string(pluginapi.ExecutorModelScopeStatic),
		"executor_input_formats":               sdkFormatNames(),
		"executor_output_formats":              sdkFormatNames(),
		"request_interceptor":                  true,
		"request_interceptor_omit_body_before": cfg.Strict == StrictRequired,
		"request_interceptor_omit_body_after":  true,
		"request_lifecycle_plugin":             true,
		"response_interceptor":                 fallback,
		"response_stream_interceptor":          fallback,
		"response_stream_interceptor_end":      fallback, // CPA patch (c); stock CPA ignores it
		"management_api":                       true,
		"management_registration_results":      true,
	}
}

// admit is the admission gate: it refuses while draining, without a ready
// engine or at the exchange limit, and otherwise takes a slot on the
// current runtime. The caller owns the slot.
func (p *Plugin) admit() (*runtime, string) {
	p.gate.Lock()
	defer p.gate.Unlock()
	rt := p.runtime()
	switch {
	case p.draining:
		return nil, codeDraining
	case !rt.ready():
		return rt, codeNotReady
	case !rt.acquire():
		return nil, codeOverloaded
	}
	return rt, ""
}

func (p *Plugin) isDraining() bool {
	p.gate.Lock()
	defer p.gate.Unlock()
	return p.draining
}

func (p *Plugin) stopAdmission() {
	p.gate.Lock()
	p.draining = true
	p.gate.Unlock()
}

// busy counts slots of the current and of retired runtimes.
func (p *Plugin) busy() int {
	p.gate.Lock()
	defer p.gate.Unlock()
	n := p.runtime().active()
	for rt := range p.retired {
		n += rt.active()
	}
	return n
}

// drain waits until no exchange, stream or late engine operation holds a
// slot on any runtime. It reports whether that really happened.
func (p *Plugin) drain(ctx context.Context) bool {
	t := time.NewTicker(5 * time.Millisecond)
	defer t.Stop()
	for p.busy() > 0 {
		select {
		case <-ctx.Done():
			return p.busy() == 0
		case <-t.C:
		}
	}
	return true
}

// quiesce stops admission and waits for live work within drain_timeout. It
// tells the host the truth: CPA treats a nil reply as "quiesced, safe to
// replace" (internal/pluginhost/host.go callQuiesceWithOutcome), so an
// unfinished drain is a structured error and the host does not proceed.
func (p *Plugin) quiesce(ctx context.Context, _ struct{}) (struct{}, *pluginabi.Error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.stopAdmission()
	dctx, cancel := context.WithTimeout(ctx, p.runtime().cfg.Limits.DrainTimeout)
	defer cancel()
	if err := p.drainPortal(dctx); err != nil {
		return struct{}{}, pluginabi.NewError("portal_undrained", "console operations are still active", 503)
	}
	if !p.drain(dctx) {
		p.counters.inc("quiesce_timeout")
		return struct{}{}, pluginabi.NewError("quiesce_timeout", "llm-guard still has live exchanges after drain_timeout", 503)
	}
	return struct{}{}, nil
}

func (p *Plugin) shutdownRPC(context.Context, struct{}) (struct{}, *pluginabi.Error) {
	if !p.Shutdown() {
		return struct{}{}, pluginabi.NewError("shutdown_undrained", "llm-guard could not drain live exchanges", 503)
	}
	return struct{}{}, nil
}

// Shutdown stops admission and drains within drain_timeout. Shutdown is
// final, so afterwards it ends the remaining exchanges (no completion events
// will come), cancels their streams and waits cleanup_timeout more. Engines
// are closed only when their work has really finished; otherwise they are
// left open and Shutdown reports false. It is idempotent and never panics.
func (p *Plugin) Shutdown() (drained bool) {
	defer func() {
		if recover() != nil {
			drained = false
		}
	}()
	p.mu.Lock()
	defer p.mu.Unlock()
	p.stopAdmission()
	limits := p.runtime().cfg.Limits
	ctx, cancel := context.WithTimeout(context.Background(), limits.DrainTimeout)
	if err := p.drainPortal(ctx); err != nil {
		cancel()
		return false
	}
	drained = p.drain(ctx)
	cancel()
	if !drained {
		p.table.terminateAll(engine.Delivery{Outcome: engine.DeliveryFailed})
		ctx, cancel = context.WithTimeout(context.Background(), limits.CleanupTimeout)
		drained = p.drain(ctx)
		cancel()
	}
	p.stopReaper()
	if !drained {
		p.counters.inc("shutdown_undrained")
		return false
	}
	p.gate.Lock()
	rt := p.runtime()
	p.rt.Store(newRuntime(rt.cfg, nil, "shut_down"))
	closeCurrent := rt.ready()
	if closeCurrent {
		for other := range p.retired {
			if other != nil && other.eng == rt.eng {
				closeCurrent = false
				break
			}
		}
	}
	p.gate.Unlock()
	if closeCurrent {
		rt.close(limits.CleanupTimeout)
	}
	retiredDone := make(chan struct{})
	spawn(p.counters.inc, "shutdown_wait", func() {
		p.retireWG.Wait()
		close(retiredDone)
	})
	timer := time.NewTimer(limits.CleanupTimeout)
	defer timer.Stop()
	select {
	case <-retiredDone:
	case <-timer.C:
		p.counters.inc("shutdown_undrained")
		return false
	}
	p.closeJournal()
	return true
}

// retire closes a replaced runtime's engine once no runtime uses it any
// more and every exchange pinned to it is gone. Reconfiguration shares one
// engine between runtimes; there is no deadline: closing an engine under
// live work is never safe, and quiesce reports such work as busy.
func (p *Plugin) retire(rt *runtime) {
	defer func() {
		p.gate.Lock()
		delete(p.retired, rt)
		p.gate.Unlock()
	}()
	t := time.NewTicker(5 * time.Millisecond)
	defer t.Stop()
	for rt.active() > 0 {
		<-t.C
	}
	inUse := func() bool {
		p.gate.Lock()
		defer p.gate.Unlock()
		// Remove under the same lock as the usage check so the last retiring
		// runtime closes a shared engine. The outer defer also covers panics.
		delete(p.retired, rt)
		used := rt.ready() && p.runtime().eng == rt.eng
		for other := range p.retired {
			used = used || other != nil && other.eng == rt.eng && rt.ready()
		}
		return used
	}()
	if !inUse {
		rt.close(rt.cfg.Limits.CleanupTimeout)
	}
}

func (p *Plugin) startReaper() {
	if p.reaper != nil {
		return
	}
	stop := make(chan struct{})
	p.reaper = stop
	spawn(p.counters.inc, "reaper", func() {
		t := time.NewTicker(p.sweep)
		defer t.Stop()
		for {
			select {
			case <-stop:
				return
			case <-t.C:
				if n := p.table.sweep(p.clock(), p.runtime().cfg.Limits.ExchangeTTL); n > 0 {
					p.counters.add("expired", uint64(n))
				}
			}
		}
	})
}

func (p *Plugin) stopReaper() {
	if p.reaper != nil {
		close(p.reaper)
		p.reaper = nil
	}
}
