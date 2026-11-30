package engine_test

import (
	"context"
	"testing"

	"github.com/andreeyka/llm-guard/engine"
)

// TestContractStubsFailClosed verifies this scaffolding cannot accidentally
// authorize traffic, even when a host ignores constructor errors or uses nils.
// S9 replaces this stub-specific test when providing the real implementation.
func TestContractStubsFailClosed(t *testing.T) {
	ctx := context.Background()
	check := func(f *engine.Fault) {
		t.Helper()
		if f == nil || f.Code != "not_implemented" {
			t.Fatalf("expected not_implemented, got %#v", f)
		}
	}
	for _, e := range []*engine.Engine{nil, {}} {
		b := e.Begin(ctx, engine.BeginRequest{})
		check(b.Fault)
		if b.Exchange != nil {
			t.Fatal("stub admitted exchange")
		}
		v := e.Evaluate(ctx, nil, engine.EvaluationRequest{})
		check(v.Fault)
		if v.Accepted {
			t.Fatal("stub accepted evaluation")
		}
		check(e.Status().Fault)
	}
	for _, x := range []*engine.Exchange{nil, {}} {
		binding := x.BindBackend(ctx, "credential-scope")
		check(binding.Fault)
		if binding.Bound {
			t.Fatal("stub bound backend")
		}
		verification := x.Verify(ctx, engine.Document{})
		check(verification.Fault)
		if verification.Verified {
			t.Fatal("stub verified payload")
		}
		r := x.Mask(ctx, engine.Document{Body: []byte("sensitive")})
		check(r.Fault)
		if r.Action != engine.Reject || len(r.Body) != 0 || r.Coverage.Complete {
			t.Fatal("stub allowed request")
		}
		o := x.Restore(ctx, engine.ResponseInfo{}, []byte("sensitive"))
		check(o.Fault)
		if o.Action != engine.Abort || len(o.Body) != 0 {
			t.Fatal("stub allowed response")
		}
		s := x.StartStream(ctx, engine.ResponseInfo{})
		check(s.Fault)
		if s.Stream != nil {
			t.Fatal("stub started stream")
		}
		c := x.Finish(ctx, engine.Delivery{})
		check(c.Fault)
		if c.Done || x.Body() != nil || x.Digest() != [32]byte{} {
			t.Fatal("stub returned completed exchange data")
		}
	}
	for _, s := range []*engine.Stream{nil, {}} {
		for _, r := range []engine.StreamResult{s.Push(ctx, []byte("sensitive")), s.Finish(ctx, engine.StreamEnd{Kind: engine.CleanEOF})} {
			check(r.Fault)
			if r.Action != engine.Abort || len(r.Output) != 0 {
				t.Fatal("stub emitted stream")
			}
		}
	}
	if p, err := engine.Compile(ctx, engine.PolicySpec{}); p != nil || err == nil {
		t.Fatal("Compile succeeded")
	}
	if e, err := engine.New(nil, engine.Options{}, engine.Dependencies{}); e != nil || err == nil {
		t.Fatal("New succeeded")
	}
	if s, err := engine.NewMemoryStore(engine.MemoryStoreOptions{}); s != nil || err == nil {
		t.Fatal("NewMemoryStore succeeded")
	}
}

func TestNilFaultDiagnostic(t *testing.T) {
	var fault *engine.Fault
	if fault.Error() != "" {
		t.Fatal("nil fault diagnostic must be empty")
	}
}
