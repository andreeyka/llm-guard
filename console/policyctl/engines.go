package policyctl

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"

	"github.com/andreeyka/llm-guard/engine"
)

// Engines runs one engine per compiled policy of a bundle (the default
// policy and every route) over shared options and host dependencies. The
// engine of a route pins the route's policy for every exchange it begins;
// Publish swaps all of them for a new bundle together.
type Engines struct {
	opts engine.Options
	deps engine.Dependencies

	mu     sync.Mutex // serializes Publish and Close
	closed bool
	state  atomic.Pointer[engineSet]
}

type engineSet struct {
	bundle  *CompiledBundle
	engines map[string]*engine.Engine // route ID ("" default) -> engine
}

// Admission is an admitted exchange with the policy it runs.
type Admission struct {
	Exchange *engine.Exchange
	// Policy is the policy the exchange pinned; Mode() is its mode.
	Policy *engine.Policy
	// RouteID is the route that selected it ("" the default policy).
	RouteID string
	// Bundle is the bundle the route was selected from.
	Bundle *CompiledBundle
}

// NewEngines starts the engines of a bundle.
func NewEngines(b *CompiledBundle, o engine.Options, d engine.Dependencies) (*Engines, error) {
	e := &Engines{opts: o, deps: d}
	set := &engineSet{bundle: b, engines: map[string]*engine.Engine{}}
	for id, p := range b.Policies() {
		eng, err := engine.New(p, o, d)
		if err != nil {
			set.close(context.Background())
			return nil, err
		}
		set.engines[id] = eng
	}
	e.state.Store(set)
	return e, nil
}

func (s *engineSet) close(ctx context.Context) error {
	var errs []error
	for _, eng := range s.engines {
		if err := eng.Close(ctx); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// Bundle is the published bundle.
func (e *Engines) Bundle() *CompiledBundle { return e.state.Load().bundle }

// Publish installs a new bundle: engines of kept routes reload their new
// policy, new routes get new engines, removed routes' engines stop
// admitting (exchanges they began keep their policy). On failure nothing
// changes. It is a policyctl.Publisher.
func (e *Engines) Publish(ctx context.Context, b *CompiledBundle) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	old := e.state.Load()
	if e.closed || old == nil {
		return errors.New("policyctl: engines are closed")
	}
	next := &engineSet{bundle: b, engines: map[string]*engine.Engine{}}
	var created []*engine.Engine
	type reloaded struct {
		eng  *engine.Engine
		prev *engine.Policy
	}
	var done []reloaded
	undo := func() {
		for _, eng := range created {
			_ = eng.Close(context.WithoutCancel(ctx))
		}
		for _, r := range done {
			_ = r.eng.Reload(context.WithoutCancel(ctx), r.prev)
		}
	}
	policies := b.Policies()
	for id, p := range policies {
		if eng, ok := old.engines[id]; ok {
			prev := old.bundle.Policies()[id]
			if err := eng.Reload(ctx, p); err != nil {
				undo()
				return err
			}
			done = append(done, reloaded{eng, prev})
			next.engines[id] = eng
			continue
		}
		eng, err := engine.New(p, e.opts, e.deps)
		if err != nil {
			undo()
			return err
		}
		created = append(created, eng)
		next.engines[id] = eng
	}
	e.state.Store(next)
	for id, eng := range old.engines {
		if _, kept := policies[id]; !kept {
			_ = eng.Close(context.WithoutCancel(ctx))
		}
	}
	return nil
}

// Begin selects the policy of an exchange by its route context and begins
// it on that policy's engine.
func (e *Engines) Begin(ctx context.Context, rc engine.RouteContext, r engine.BeginRequest) (Admission, *engine.Fault) {
	for attempt := 0; ; attempt++ {
		s := e.state.Load()
		if s == nil {
			return Admission{}, &engine.Fault{Code: engine.CodeUnavailable, Stage: engine.StageBegin, Reason: "engines closed"}
		}
		pol, id := s.bundle.Select(rc)
		eng := s.engines[id]
		if eng == nil {
			return Admission{}, &engine.Fault{Code: engine.CodeUnavailable, Stage: engine.StageBegin, Reason: "no engine for the route"}
		}
		res := eng.Begin(ctx, r)
		if res.Fault != nil || res.Exchange == nil {
			// A route removed while this exchange was admitted: retry on
			// the new bundle once.
			if attempt == 0 && e.state.Load() != s {
				continue
			}
			if res.Fault == nil {
				res.Fault = &engine.Fault{Code: engine.CodeUnavailable, Stage: engine.StageBegin}
			}
			return Admission{}, res.Fault
		}
		// The engine may have reloaded between selection and Begin: report
		// the policy the exchange actually pinned.
		rev := res.Exchange.Revision()
		if pol.Revision() != rev {
			if cur := e.state.Load(); cur != nil {
				if p := cur.bundle.Policies()[id]; p != nil && p.Revision() == rev {
					pol, s = p, cur
				}
			}
		}
		return Admission{Exchange: res.Exchange, Policy: pol, RouteID: id, Bundle: s.bundle}, nil
	}
}

// Default is the engine of the default policy, for status and isolated
// evaluations.
func (e *Engines) Default() *engine.Engine {
	s := e.state.Load()
	if s == nil {
		return nil
	}
	return s.engines[""]
}

// Status reports the default engine, with the exchanges active on every
// engine.
func (e *Engines) Status() engine.Status {
	s := e.state.Load()
	if s == nil {
		return engine.Status{Fault: &engine.Fault{Code: engine.CodeUnavailable, Stage: engine.StageStatus}}
	}
	st := s.engines[""].Status()
	for id, eng := range s.engines {
		if id != "" {
			st.ActiveExchanges += eng.Status().ActiveExchanges
		}
	}
	return st
}

// Close stops every engine: they admit nothing more. The last bundle stays
// readable; Publish fails from now on.
func (e *Engines) Close(ctx context.Context) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.closed {
		return nil
	}
	e.closed = true
	return e.state.Load().close(ctx)
}
