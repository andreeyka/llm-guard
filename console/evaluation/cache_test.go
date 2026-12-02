package evaluation

import (
	"context"
	"github.com/andreeyka/llm-guard/engine"
	"github.com/andreeyka/llm-guard/engine/rules"
	"testing"
)

func TestPolicyCacheSeparatesExceptions(t *testing.T) {
	count := 0
	s := New(nil, func(ctx context.Context, spec engine.PolicySpec) (*engine.Policy, error) {
		count++
		return engine.Compile(ctx, spec)
	})
	spec := engine.PolicySpec{Builtins: rules.FS, Mode: engine.ObserveMode, Layers: []engine.Layer{{Name: "exceptions", YAML: []byte("version: 2\nexceptions: [{value: ada@lab.test}]\n")}}}
	a, err := s.Policy(t.Context(), "snapshot", spec)
	if err != nil {
		t.Fatal(err)
	}
	spec.IgnoreExceptions = true
	b, err := s.Policy(t.Context(), "snapshot", spec)
	if err != nil {
		t.Fatal(err)
	}
	if a == b || a.Revision() == b.Revision() {
		t.Fatal("access modes share cached policy")
	}
	for _, ignore := range []bool{false, true, false, true} {
		spec.IgnoreExceptions = ignore
		p, err := s.Policy(t.Context(), "snapshot", spec)
		if err != nil {
			t.Fatal(err)
		}
		want := a
		if ignore {
			want = b
		}
		if p != want {
			t.Fatal("cache miss for existing access mode")
		}
	}
	if count != 2 {
		t.Fatalf("compiled %d policies", count)
	}
	e, err := engine.New(a, engine.Options{}, engine.Dependencies{})
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close(t.Context())
	for _, p := range []*engine.Policy{a, b} {
		r := e.Evaluate(t.Context(), p, engine.EvaluationRequest{Kind: engine.EvaluateExamples, Examples: &engine.ExamplesRequest{RuleID: "email", Cases: []engine.ExampleCase{{Name: "mail", Sample: &engine.FieldSample{Text: "ada@lab.test", Mode: engine.SelectorOnlySample}, WantMatch: true}}}})
		if r.Fault != nil || !r.Accepted || len(r.Examples) != 1 {
			t.Fatalf("%+v", r)
		}
		if r.Examples[0].Passed != (p == b) {
			t.Fatal("wrong exception semantics", r.Examples)
		}
	}
}
