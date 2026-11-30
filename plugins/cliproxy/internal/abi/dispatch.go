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

// lastResortCause is the cause rendered once at registration for the
// precomputed last-resort reply of a method.
var lastResortCause = Cause{Panic: true, Err: pluginabi.NewError("llm_guard_internal", "llm-guard internal failure", 500)}

type route struct {
	serve  func(context.Context, []byte) ([]byte, *pluginabi.Error)
	refuse Refusal
	// lastResort is the method's refusal rendered at registration time. It is
	// returned when rendering a refusal fails at call time, so a request hook
	// still answers Terminate (an error envelope would make CPA forward the
	// original body, 03 F1). Refusal builders must therefore be pure.
	lastResort []byte
}

// Dispatcher maps RPC method names to typed handlers. It is built once and is
// read-only afterwards, so Call is safe for concurrent use.
type Dispatcher struct {
	routes map[string]route
	panics atomic.Uint64
	// OnPanic observes recovered panics (for counters).
	OnPanic func(method string)
	// OnRefusal observes every refusal with its code (for counters).
	OnRefusal func(method, code string)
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
	last := lastResortCause
	last.Method = method
	d.routes[method] = route{refuse: refuse, lastResort: renderOrFail(refuse, last), serve: func(ctx context.Context, raw []byte) ([]byte, *pluginabi.Error) {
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

// LastResort returns the precomputed refusal of method for the outermost ABI
// barrier. Unknown methods get an error envelope.
func (d *Dispatcher) LastResort(method string) []byte {
	if r, ok := d.routes[method]; ok {
		return r.lastResort
	}
	return Fail(lastResortCause.Err)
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
			observe(func() {
				if d.OnPanic != nil {
					d.OnPanic(method)
				}
			})
			reply = d.refusal(r, Cause{Method: method, Panic: true,
				Err: pluginabi.NewError("llm_guard_panic", "llm-guard internal failure", 500)})
		}
	}()
	out, perr := r.serve(ctx, raw)
	if perr != nil {
		return d.refusal(r, Cause{Method: method, Err: perr})
	}
	return out
}

// refusal renders the method refusal; if the builder fails, the reply is
// the precomputed last resort of the same method, never a generic error.
func (d *Dispatcher) refusal(r route, c Cause) []byte {
	observe(func() {
		if d.OnRefusal != nil {
			code := "internal"
			if c.Err != nil && c.Err.Code != "" {
				code = c.Err.Code
			}
			d.OnRefusal(c.Method, code)
		}
	})
	out, ok := tryRender(r.refuse, c)
	if !ok {
		return r.lastResort
	}
	return out
}

func tryRender(refuse Refusal, c Cause) (out []byte, ok bool) {
	defer func() {
		if recover() != nil {
			out, ok = nil, false
		}
	}()
	out = refuse(c)
	return out, len(out) > 0
}

// renderOrFail renders a refusal at registration; a builder that cannot
// render even then degrades to an error envelope.
func renderOrFail(refuse Refusal, c Cause) []byte {
	if out, ok := tryRender(refuse, c); ok {
		return out
	}
	return Fail(c.Err)
}

func observe(fn func()) {
	defer func() { _ = recover() }()
	fn()
}
