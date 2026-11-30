// Package evaluationtest wires the real engine into console tests. A test
// that needs engine.Evaluate fails, rather than skips, when the engine cannot
// start: the console's analyses must run on the real engine.
package evaluationtest

import (
	"testing"

	"github.com/andreeyka/llm-guard/console/evaluation"
	"github.com/andreeyka/llm-guard/engine"
	"github.com/andreeyka/llm-guard/engine/rules"
)

// Service returns an evaluation service on a real engine.
func Service(t testing.TB) *evaluation.Service {
	t.Helper()
	policy, err := engine.Compile(t.Context(), engine.PolicySpec{Builtins: rules.FS, Mode: engine.ObserveMode, Budget: engine.DefaultBudget()})
	if err != nil {
		t.Fatalf("compile evaluation policy: %v", err)
	}
	e, err := engine.New(policy, engine.Options{}, engine.Dependencies{})
	if err != nil {
		t.Fatalf("start evaluation engine: %v", err)
	}
	t.Cleanup(func() { _ = e.Close(t.Context()) })
	return evaluation.New(e, engine.Compile)
}
