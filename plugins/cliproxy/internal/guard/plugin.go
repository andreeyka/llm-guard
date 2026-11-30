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
	"sync"
	"sync/atomic"
	"time"

	"github.com/andreeyka/llm-guard/engine"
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
}

// Plugin is one loaded plugin instance. All methods are safe for concurrent use.
type Plugin struct {
	factory Factory
	clock   func() time.Time
	sweep   time.Duration

	host atomic.Pointer[hostBox]
	rt   atomic.Pointer[runtime]

	mu       sync.Mutex // serializes register/reconfigure/shutdown
	schema   atomic.Uint32
	draining atomic.Bool
	reaper   chan struct{}

	table     *table
	counters  *counters
	attested  atomic.Bool
	endpoints []ManagementEndpoint
	streams   sync.WaitGroup
	dispatch  *abi.Dispatcher
}

type hostBox struct{ t abi.Transport }

// New returns an unregistered plugin. Until plugin.register succeeds the
// plugin has a non-ready runtime and refuses all traffic.
func New(o Options) *Plugin {
	p := &Plugin{factory: o.Factory, clock: o.Clock, sweep: o.SweepInterval, counters: newCounters()}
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
	p.endpoints = p.builtinEndpoints()
	p.dispatch = p.buildDispatcher()
	return p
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

// buildDispatcher is the single method table. Each method states its
// fail-closed refusal: request hooks terminate, executors fail with a
// structured error, observational hooks leave the response untouched.
func (p *Plugin) buildDispatcher() *abi.Dispatcher {
	d := abi.NewDispatcher()
	d.OnPanic = func(m string) { p.counters.inc("panic:" + m) }
	unchanged := func(abi.Cause) []byte { return abi.OK(struct{}{}) }
	terminateOnFailure := func(c abi.Cause) []byte {
		p.counters.inc("refused:" + refusalCode(c.Err))
		return abi.OK(terminate(genericRefusal, 500, refusalCode(c.Err), "llm-guard could not process the request"))
	}
	countUnchanged := func(c abi.Cause) []byte {
		p.counters.inc("hook_failure:" + c.Method)
		return abi.OK(struct{}{})
	}

	abi.Handle(d, pluginabi.MethodPluginRegister, nil, p.register)
	abi.Handle(d, pluginabi.MethodPluginReconfigure, nil, p.register)
	abi.Handle(d, pluginabi.MethodPluginQuiesce, nil, p.quiesce)
	abi.Handle(d, pluginabi.MethodPluginShutdown, nil, p.shutdownRPC)

	abi.Handle(d, pluginabi.MethodModelRoute, unchanged, p.route)
	abi.Handle(d, pluginabi.MethodRequestInterceptBefore, terminateOnFailure, p.interceptBefore)
	abi.Handle(d, pluginabi.MethodRequestInterceptAfter, terminateOnFailure, p.interceptAfter)
	abi.Handle(d, pluginabi.MethodRequestComplete, unchanged, p.requestComplete)

	abi.Handle(d, pluginabi.MethodResponseInterceptAfter, countUnchanged, p.responseAfter)
	abi.Handle(d, pluginabi.MethodResponseInterceptStreamChunk, countUnchanged, p.streamChunk)

	abi.Handle(d, pluginabi.MethodExecutorIdentifier, nil, p.executorIdentifier)
	abi.Handle(d, pluginabi.MethodExecutorExecute, nil, p.execute)
	abi.Handle(d, pluginabi.MethodExecutorExecuteStream, nil, p.executeStream)
	abi.Handle(d, pluginabi.MethodExecutorCountTokens, nil, p.countTokens)
	abi.Handle(d, pluginabi.MethodExecutorHTTPRequest, nil, p.httpRequest)

	abi.Handle(d, pluginabi.MethodManagementRegister, nil, p.managementRegister)
	abi.Handle(d, pluginabi.MethodManagementHandle, nil, p.managementHandle)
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
	p.schema.Store(min(req.SchemaVersion, pluginabi.SchemaVersion))

	next := p.build(ctx, req.ConfigYAML)
	prev := p.runtime()
	if next.ready() || !prev.ready() {
		p.rt.Store(next)
		prev.retire(prev.cfg.Limits.DrainTimeout)
	} else {
		p.counters.inc("reconfigure_rejected:" + next.fault)
		next = prev
	}
	p.draining.Store(false)
	p.startReaper()
	return registration{
		SchemaVersion: p.schema.Load(),
		Metadata:      metadata(),
		Capabilities:  capabilities(next.cfg),
	}, nil
}

func (p *Plugin) build(ctx context.Context, raw []byte) *runtime {
	cfg, err := ParseConfig(raw)
	if err != nil {
		return newRuntime(cfg, nil, "config_invalid")
	}
	var eng Engine
	guardErr := func() (err error) {
		defer func() {
			if recover() != nil {
				err = &engine.Fault{Code: "engine_panic"}
			}
		}()
		eng, err = p.factory(ctx, cfg)
		return err
	}()
	if guardErr != nil || eng == nil {
		return newRuntime(cfg, nil, faultCode(guardErr))
	}
	return newRuntime(cfg, eng, "")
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
// Rule layers, limits and budgets are edited in YAML or the portal.
func configFields() []pluginapi.ConfigField {
	return []pluginapi.ConfigField{
		{Name: "data_dir", Type: pluginapi.ConfigFieldTypeString, Description: "Absolute directory for the marker key and relative rule layers. Required."},
		{Name: "mode", Type: pluginapi.ConfigFieldTypeEnum, Default: string(engine.MaskMode), EnumValues: []string{"mask", "redact", "observe"}, Description: "Engine mode. observe inspects but does not protect."},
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
		"response_stream_interceptor_end":      fallback, // CPA patch (в); stock CPA ignores it
		"management_api":                       true,
	}
}

// quiesce stops admission and drains live exchanges within drain_timeout.
func (p *Plugin) quiesce(ctx context.Context, _ struct{}) (struct{}, *pluginabi.Error) {
	p.draining.Store(true)
	p.drain(ctx)
	return struct{}{}, nil
}

func (p *Plugin) shutdownRPC(ctx context.Context, _ struct{}) (struct{}, *pluginabi.Error) {
	p.Shutdown()
	return struct{}{}, nil
}

// Shutdown stops admission, drains exchanges and streams with a deadline and
// closes the engine. It is idempotent and never panics.
func (p *Plugin) Shutdown() {
	defer func() { _ = recover() }()
	p.mu.Lock()
	defer p.mu.Unlock()
	p.draining.Store(true)
	p.drain(context.Background())
	p.stopReaper()
	rt := p.runtime()
	if rt.ready() {
		ctx, cancel := context.WithTimeout(context.Background(), rt.cfg.Limits.CleanupTimeout)
		defer cancel()
		_ = rt.eng.Close(ctx)
	}
	p.rt.Store(newRuntime(rt.cfg, nil, "shut_down"))
}

func (p *Plugin) drain(parent context.Context) bool {
	ctx, cancel := context.WithTimeout(parent, p.runtime().cfg.Limits.DrainTimeout)
	defer cancel()
	streams := make(chan struct{})
	go func() {
		defer close(streams)
		p.streams.Wait()
	}()
	select {
	case <-streams:
	case <-ctx.Done():
		return false
	}
	return p.runtime().drain(ctx)
}

func (p *Plugin) startReaper() {
	if p.reaper != nil {
		return
	}
	stop := make(chan struct{})
	p.reaper = stop
	go func() {
		defer func() { _ = recover() }()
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
	}()
}

func (p *Plugin) stopReaper() {
	if p.reaper != nil {
		close(p.reaper)
		p.reaper = nil
	}
}
