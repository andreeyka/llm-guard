// Package evaluationtest wires the real engine into console tests. Tests that
// need engine.Evaluate call Service and are skipped, with a visible reason,
// while the engine still refuses to compile (before S9 is merged). They run
// as soon as engine.Compile and engine.New work, without further edits.
package evaluationtest

import (
	"testing"

	"github.com/andreeyka/llm-guard/console/evaluation"
	"github.com/andreeyka/llm-guard/engine"
	"github.com/andreeyka/llm-guard/engine/rules"
)

// SkipReason marks tests waiting for the engine's public Evaluate.
const SkipReason = "needs engine.Evaluate (S9); runs automatically once engine.Compile/New work"

// Service returns an evaluation service on a real engine or skips the test.
func Service(t testing.TB) *evaluation.Service {
	t.Helper()
	policy, err := engine.Compile(t.Context(), engine.PolicySpec{Builtins: rules.FS, Mode: engine.ObserveMode, Budget: engine.DefaultBudget()})
	if err != nil {
		t.Skipf("%s: compile: %v", SkipReason, err)
	}
	e, err := engine.New(policy, engine.Options{}, engine.Dependencies{})
	if err != nil {
		t.Skipf("%s: new: %v", SkipReason, err)
	}
	t.Cleanup(func() { _ = e.Close(t.Context()) })
	return evaluation.New(e, engine.Compile)
}
