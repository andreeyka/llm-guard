package guard

import (
	"context"
	"time"

	"github.com/andreeyka/llm-guard/engine"
)

// runtime is one configuration generation: a validated config, its engine
// (nil when not ready) and its admission slots. A slot is held from Begin
// until the exchange is finalized (Exchange.Finish returned), including
// operations still running after a deadline refusal. Exchanges pin the
// runtime they were admitted on.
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

// acquire reserves an admission slot without blocking. Only the plugin
// admission gate calls it.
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

func (rt *runtime) status() engine.Status {
	if !rt.ready() {
		return engine.Status{}
	}
	return safeStatus(rt.eng)
}

func (rt *runtime) close(timeout time.Duration) {
	if !rt.ready() {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	guarded(func() { _ = rt.eng.Close(ctx) })
}

func safeStatus(e Engine) (s engine.Status) {
	defer func() {
		if recover() != nil {
			s = engine.Status{Fault: &engine.Fault{Code: "status_panic"}}
		}
	}()
	return e.Status()
}
