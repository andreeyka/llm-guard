package guard

import (
	"context"
	"os"
	"testing"

	"github.com/andreeyka/llm-guard/engine"
)

// BenchmarkEngineMaskBenchBody measures the engine alone (Begin+Mask+Finish,
// default policy) on the stand's bench body, to split the end-to-end
// overhead into engine work and plugin/host work (S12 report, "Скорость").
//
//	BENCH_BODY=/path/bench-1600.json go test -run '^$' -bench EngineMaskBenchBody -benchtime 6x ./internal/guard
func BenchmarkEngineMaskBenchBody(b *testing.B) {
	path := os.Getenv("BENCH_BODY")
	if path == "" {
		b.Skip("BENCH_BODY not set")
	}
	body, err := os.ReadFile(path)
	if err != nil {
		b.Fatal(err)
	}
	cfg, err := ParseConfig([]byte("data_dir: " + b.TempDir()))
	if err != nil {
		b.Fatal(err)
	}
	e, err := NewEngine(context.Background(), cfg, Resources{})
	if err != nil {
		b.Fatal(err)
	}
	defer e.Close(context.Background())
	ctx := context.Background()
	b.SetBytes(int64(len(body)))
	b.ResetTimer()
	for b.Loop() {
		ex, f := e.Begin(ctx, engine.RouteContext{}, engine.BeginRequest{Scope: engine.Scope{Tenant: "t", Client: "c"}, Format: engine.OpenAIChat,
			Operation: engine.Generate, EndpointID: engine.DefaultEndpoint(engine.OpenAIChat, engine.Generate, false)})
		if f != nil {
			b.Fatal(f)
		}
		r := ex.Mask(ctx, engine.Document{Format: engine.OpenAIChat, Operation: engine.Generate, Body: body})
		if r.Action != engine.ForwardProtected {
			b.Fatalf("%+v", r.Fault)
		}
		ex.Finish(ctx, engine.Delivery{Outcome: engine.DeliveryRejected})
	}
}
