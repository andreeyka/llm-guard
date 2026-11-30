package guard

import (
	"context"
	"time"

	"github.com/andreeyka/llm-guard/engine"
)

// runtime is one configuration generation: a validated config, its engine
// (nil when not ready) and its admission slots. Exchanges pin the runtime
// they were admitted on; reconfiguration publishes a new runtime and retires
// the old one after its exchanges drain.
type runtime struct {
	cfg   Config
	eng   Engine
	fault string // safe reason when eng is nil
	slots chan struct{}
}

func newRuntime(cfg Config, eng Engine, fault string) *runtime {
	n := cfg.Limits.MaxExchanges
	if n <= 0 {
		n = defaultMaxExchanges
	}
	return &runtime{cfg: cfg, eng: eng, fault: fault, slots: make(chan struct{}, n)}
}

func (rt *runtime) ready() bool { return rt != nil && rt.eng != nil }

// acquire reserves an admission slot without blocking.
func (rt *runtime) acquire() bool {
	select {
	case rt.slots <- struct{}{}:
		return true
	default:
		return false
	}
}

func (rt *runtime) release() {
	select {
	case <-rt.slots:
	default:
	}
}

func (rt *runtime) active() int { return len(rt.slots) }

// drain waits until no exchange holds a slot or the deadline passes.
func (rt *runtime) drain(ctx context.Context) bool {
	t := time.NewTicker(10 * time.Millisecond)
	defer t.Stop()
	for rt.active() > 0 {
		select {
		case <-ctx.Done():
			return false
		case <-t.C:
		}
	}
	return true
}

// retire drains and closes the engine of a replaced runtime in the background.
func (rt *runtime) retire(timeout time.Duration) {
	if !rt.ready() {
		return
	}
	go func() {
		defer func() { _ = recover() }()
		ctx, cancel := context.WithTimeout(context.Background(), timeout)
		defer cancel()
		rt.drain(ctx)
		_ = rt.eng.Close(ctx)
	}()
}

func (rt *runtime) status() engine.Status {
	if !rt.ready() {
		return engine.Status{}
	}
	return safeStatus(rt.eng)
}

func safeStatus(e Engine) (s engine.Status) {
	defer func() {
		if recover() != nil {
			s = engine.Status{Fault: &engine.Fault{Code: "status_panic"}}
		}
	}()
	return e.Status()
}
