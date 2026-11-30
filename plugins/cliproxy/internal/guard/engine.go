package guard

import (
	"context"
	"errors"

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

// Factory builds an engine from a validated configuration. A failure leaves
// the plugin registered but refusing all traffic (fail closed): a failed
// registration would unload the plugin and let CPA forward unmasked traffic.
type Factory func(context.Context, Config) (Engine, error)

// NewEngine is the production Factory: it loads rule layers and the marker
// key from data_dir, compiles an immutable policy and constructs the engine.
//
// Continuity is disabled (nil StateStore): CPA selects the credential inside
// the nested host.model.execute call and does not attest it to the plugin, so
// the engine Backend cannot be bound (docs/engine/contract.md, "Backend").
func NewEngine(ctx context.Context, cfg Config) (Engine, error) {
	layers, err := cfg.loadLayers()
	if err != nil {
		return nil, err
	}
	keys, err := loadKeyFile(cfg.DataDir)
	if err != nil {
		return nil, err
	}
	policy, err := engine.Compile(ctx, engine.PolicySpec{
		Layers: layers,
		Mode:   cfg.Mode,
		Style:  engine.Style{Aliases: cfg.Style.Aliases, AliasDomain: cfg.Style.AliasDomain},
		Budget: cfg.budget(),
	})
	if err != nil {
		return nil, err
	}
	e, err := engine.New(policy, engine.Options{}, engine.Dependencies{Keys: keys})
	if err != nil {
		return nil, err
	}
	if e == nil {
		return nil, errors.New("engine: New returned no engine")
	}
	return realEngine{e}, nil
}

type realEngine struct{ e *engine.Engine }

func (r realEngine) Begin(ctx context.Context, req engine.BeginRequest) (Exchange, *engine.Fault) {
	res := r.e.Begin(ctx, req)
	if res.Fault != nil || res.Exchange == nil {
		return nil, faultOr(res.Fault, "begin_refused")
	}
	return realExchange{res.Exchange}, nil
}

func (r realEngine) Status() engine.Status           { return r.e.Status() }
func (r realEngine) Close(ctx context.Context) error { return r.e.Close(ctx) }

type realExchange struct{ x *engine.Exchange }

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
