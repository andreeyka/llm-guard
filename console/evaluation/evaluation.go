// Package evaluation runs the portal's isolated rule analyses (editor,
// examples, snippets, drafts and replay) through the public engine API.
// It never touches engine internals: policies are compiled with engine.Compile
// from the control snapshot's layers and evaluated with Engine.Evaluate.
package evaluation

import (
	"context"
	"errors"
	"sync"

	"github.com/andreeyka/llm-guard/engine"
)

// Evaluator is the public evaluation entry point; *engine.Engine implements it.
type Evaluator interface {
	Evaluate(context.Context, *engine.Policy, engine.EvaluationRequest) engine.EvaluationResult
}

// Compiler builds an immutable policy; engine.Compile is the production one.
type Compiler func(context.Context, engine.PolicySpec) (*engine.Policy, error)

// Unavailable is the fault for a host that has no evaluation engine.
var Unavailable = &engine.Fault{Code: "not_implemented", Stage: "evaluate", Reason: "no evaluation engine"}

// Service compiles control snapshots and drafts into engine policies, caches
// the compiled policy per revision and evaluates against it.
type Service struct {
	eval    Evaluator
	compile Compiler

	mu       sync.Mutex
	revision string
	policies map[bool]*engine.Policy
}

// New returns a service. A nil evaluator makes every analysis report Unavailable.
func New(eval Evaluator, compile Compiler) *Service {
	if compile == nil {
		compile = engine.Compile
	}
	return &Service{eval: eval, compile: compile}
}

// Available reports whether the host wired an evaluation engine.
func (s *Service) Available() bool { return s != nil && s.eval != nil }

// withBudget gives an analysis the engine's default work budget unless the
// host chose one: Compile refuses an incomplete budget, and the console
// evaluates with the same ceilings the engine applies to live traffic.
func withBudget(spec engine.PolicySpec) engine.PolicySpec {
	if spec.Budget == (engine.BudgetPolicy{}) {
		spec.Budget = engine.DefaultBudget()
	}
	return spec
}

// Policy compiles spec once per snapshot revision and exception mode. The
// revision identifies all snapshot inputs; IgnoreExceptions is a preview-only
// override. Both modes of the latest revision are retained for scoped callers.
func (s *Service) Policy(ctx context.Context, revision string, spec engine.PolicySpec) (*engine.Policy, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.revision == revision {
		if p := s.policies[spec.IgnoreExceptions]; p != nil {
			return p, nil
		}
	}
	p, err := s.compile(ctx, withBudget(spec))
	if err != nil {
		return nil, err
	}
	if s.revision != revision || s.policies == nil {
		s.revision, s.policies = revision, make(map[bool]*engine.Policy, 2)
	}
	s.policies[spec.IgnoreExceptions] = p
	return p, nil
}

// Compile builds a one-off policy, such as a draft or a draft rule alone.
func (s *Service) Compile(ctx context.Context, spec engine.PolicySpec) (*engine.Policy, error) {
	return s.compile(ctx, withBudget(spec))
}

// Evaluate runs req against primary. A refused result becomes an error: a
// false Matched or Contains of a refused evaluation means nothing.
func (s *Service) Evaluate(ctx context.Context, primary *engine.Policy, req engine.EvaluationRequest) (engine.EvaluationResult, error) {
	if !s.Available() {
		return engine.EvaluationResult{}, Unavailable
	}
	res := s.eval.Evaluate(ctx, primary, req)
	if res.Fault != nil {
		return res, res.Fault
	}
	if !res.Accepted || res.Kind != req.Kind {
		return res, &engine.Fault{Code: "refused", Stage: "evaluate"}
	}
	return res, nil
}

// Fault extracts the engine fault from err, or nil.
func Fault(err error) *engine.Fault {
	var f *engine.Fault
	if errors.As(err, &f) {
		return f
	}
	return nil
}

// NotImplemented reports whether err means the engine cannot evaluate yet.
func NotImplemented(err error) bool {
	f := Fault(err)
	return f != nil && f.Code == "not_implemented"
}
