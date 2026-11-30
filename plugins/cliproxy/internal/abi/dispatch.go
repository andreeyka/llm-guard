package abi

import (
	"context"
	"encoding/json"
	"sync/atomic"

	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginabi"
)

// Cause explains why a method could not produce its normal reply. Reason is a
// stable, secret-free code; it never carries payload bytes or panic values.
type Cause struct {
	Method string
	Err    *pluginabi.Error
	Panic  bool
}

// Refusal builds the fail-closed reply of one method. Request hooks answer
// with a successful Terminate envelope (an RPC error would let CPA forward the
// original body), executors with a structured error envelope.
type Refusal func(Cause) []byte

// RefuseWithError is the refusal of methods whose RPC error is itself safe:
// executors, management and lifecycle calls.
func RefuseWithError(c Cause) []byte { return Fail(c.Err) }

type route struct {
	serve  func(context.Context, []byte) ([]byte, *pluginabi.Error)
	refuse Refusal
}

// Dispatcher maps RPC method names to typed handlers. It is built once and is
// read-only afterwards, so Call is safe for concurrent use.
type Dispatcher struct {
	routes map[string]route
	panics atomic.Uint64
	// OnPanic observes recovered panics (for counters); it must not panic.
	OnPanic func(method string)
}

// NewDispatcher returns an empty dispatcher.
func NewDispatcher() *Dispatcher { return &Dispatcher{routes: map[string]route{}} }

// Handle registers a typed handler. The request is decoded into Req; a nil
// error encodes Resp as a successful envelope, a non-nil error is passed to
// refuse. Registering the same method twice panics at construction time.
func Handle[Req, Resp any](d *Dispatcher, method string, refuse Refusal, fn func(context.Context, Req) (Resp, *pluginabi.Error)) {
	if _, dup := d.routes[method]; dup {
		panic("abi: duplicate method " + method)
	}
	if refuse == nil {
		refuse = RefuseWithError
	}
	d.routes[method] = route{refuse: refuse, serve: func(ctx context.Context, raw []byte) ([]byte, *pluginabi.Error) {
		var req Req
		if len(raw) > 0 {
			if err := json.Unmarshal(raw, &req); err != nil {
				return nil, pluginabi.NewError("llm_guard_bad_request", "llm-guard could not decode the host request", 500)
			}
		}
		resp, perr := fn(ctx, req)
		if perr != nil {
			return nil, perr
		}
		return OK(resp), nil
	}}
}

// Methods lists registered method names (for diagnostics and tests).
func (d *Dispatcher) Methods() []string {
	out := make([]string, 0, len(d.routes))
	for m := range d.routes {
		out = append(out, m)
	}
	return out
}

// Panics reports how many panics the dispatcher recovered.
func (d *Dispatcher) Panics() uint64 { return d.panics.Load() }

// Call serves one RPC. It never panics: a panic in the handler is recovered
// and converted into the method's refusal. Unknown methods return the
// unknown_method error code that CPA treats as "unsupported".
func (d *Dispatcher) Call(ctx context.Context, method string, raw []byte) (reply []byte) {
	r, ok := d.routes[method]
	if !ok {
		return Fail(pluginabi.NewError("unknown_method", "llm-guard does not implement "+method, 501))
	}
	defer func() {
		if rec := recover(); rec != nil {
			d.panics.Add(1)
			if d.OnPanic != nil {
				func() {
					defer func() { _ = recover() }()
					d.OnPanic(method)
				}()
			}
			reply = safeRefuse(r.refuse, Cause{Method: method, Panic: true,
				Err: pluginabi.NewError("llm_guard_panic", "llm-guard internal failure", 500)})
		}
	}()
	out, perr := r.serve(ctx, raw)
	if perr != nil {
		return safeRefuse(r.refuse, Cause{Method: method, Err: perr})
	}
	return out
}

// safeRefuse runs a refusal builder; if the builder itself panics the reply
// degrades to an error envelope, which every host path treats as a failure.
func safeRefuse(refuse Refusal, c Cause) (out []byte) {
	defer func() {
		if rec := recover(); rec != nil {
			out = Fail(c.Err)
		}
	}()
	return refuse(c)
}
