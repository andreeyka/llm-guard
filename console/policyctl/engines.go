package policyctl

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"

	"github.com/andreeyka/llm-guard/engine"
)

// Engines runs a single engine over shared options and host dependencies.
// The engine pins the active policy for every exchange it begins; Publish
// reloads it when a new bundle is published.
type Engines struct {
	opts engine.Options
	deps engine.Dependencies

	mu     sync.Mutex // serializes Publish and Close
	closed bool
	state  atomic.Pointer[engineSet]
}

type engineSet struct {
	bundle *CompiledBundle
	eng    *engine.Engine
}

// Admission is an admitted exchange with the policy it runs.
type Admission struct {
	Exchange *engine.Exchange
	// Policy is the policy the exchange pinned.
	Policy *engine.Policy
	// Bundle is the bundle the policy came from.
	Bundle *CompiledBundle
}

// NewEngines starts the engine of a bundle.
func NewEngines(b *CompiledBundle, o engine.Options, d engine.Dependencies) (*Engines, error) {
	eng, err := engine.New(b.DefaultPolicy, o, d)
	if err != nil {
		return nil, err
	}
	e := &Engines{opts: o, deps: d}
	e.state.Store(&engineSet{bundle: b, eng: eng})
	return e, nil
}

// Bundle is the published bundle.
func (e *Engines) Bundle() *CompiledBundle { return e.state.Load().bundle }

// Publish reloads the engine with the bundle's policy and installs the bundle.
// On failure nothing changes. It is a policyctl.Publisher.
func (e *Engines) Publish(ctx context.Context, b *CompiledBundle) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	old := e.state.Load()
	if e.closed || old == nil {
		return errors.New("policyctl: engines are closed")
	}
	if err := old.eng.Reload(ctx, b.DefaultPolicy); err != nil {
		return err
	}
	e.state.Store(&engineSet{bundle: b, eng: old.eng})
	return nil
}

// Begin begins an exchange on the engine and returns the pinned policy.
func (e *Engines) Begin(ctx context.Context, r engine.BeginRequest) (Admission, *engine.Fault) {
	s := e.state.Load()
	if s == nil || s.eng == nil {
		return Admission{}, &engine.Fault{Code: engine.CodeUnavailable, Stage: engine.StageBegin, Reason: "engines closed"}
	}
	res := s.eng.Begin(ctx, r)
	if res.Fault != nil || res.Exchange == nil {
		if res.Fault == nil {
			res.Fault = &engine.Fault{Code: engine.CodeUnavailable, Stage: engine.StageBegin}
		}
		return Admission{}, res.Fault
	}
	pol := s.bundle.DefaultPolicy
	// The engine may have reloaded between state.Load and Begin: report
	// the policy the exchange actually pinned.
	rev := res.Exchange.Revision()
	if pol.Revision() != rev {
		if cur := e.state.Load(); cur != nil && cur.bundle.DefaultPolicy.Revision() == rev {
			pol, s = cur.bundle.DefaultPolicy, cur
		}
	}
	return Admission{Exchange: res.Exchange, Policy: pol, Bundle: s.bundle}, nil
}

// Default is the engine, for status and isolated evaluations.
func (e *Engines) Default() *engine.Engine {
	s := e.state.Load()
	if s == nil {
		return nil
	}
	return s.eng
}

// Status reports the engine status.
func (e *Engines) Status() engine.Status {
	s := e.state.Load()
	if s == nil || s.eng == nil {
		return engine.Status{Fault: &engine.Fault{Code: engine.CodeUnavailable, Stage: engine.StageStatus}}
	}
	return s.eng.Status()
}

// Close stops the engine: it admits nothing more. The last bundle stays
// readable; Publish fails from now on.
func (e *Engines) Close(ctx context.Context) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.closed {
		return nil
	}
	e.closed = true
	s := e.state.Load()
	if s == nil || s.eng == nil {
		return nil
	}
	return s.eng.Close(ctx)
}
