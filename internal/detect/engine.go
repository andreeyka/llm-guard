package detect

import (
	"context"
	"llm-guard/internal/catalog"
	"llm-guard/internal/domain"
	"llm-guard/internal/placeholder"
	"sync"
)

// Engine is a compiled catalog safe for concurrent Detect calls.
type Engine struct {
	anchorCount  int
	tokenPlans   [2][]anchorDispatch
	rules        []compiledRule
	disabled     int
	hasRuneLimit bool
	prefilter    prefilter
	pool         sync.Pool
	// observer runs the rules in observe mode on their own, so they never
	// change what the enforced rules find.
	observer *Engine
}

func New(source catalog.Catalog) (*Engine, error) {
	engine := &Engine{}
	var observed []catalog.Rule
	seen := make(map[domain.RuleID]struct{}, len(source.Rules))
	for order, rule := range source.Rules {
		if _, duplicate := seen[rule.ID]; duplicate {
			return nil, configError(catalog.ConfigErrorDuplicateRule, rule.ID)
		}
		seen[rule.ID] = struct{}{}
		if rule.Action == domain.Disabled {
			if err := rule.Validate(); err != nil {
				return nil, err
			}
			engine.disabled++
			continue
		}
		if rule.Action == domain.Observe {
			rule.Action = domain.Enforce
			observed = append(observed, rule)
			continue
		}
		compiled, err := compileRule(rule, order)
		if err != nil {
			return nil, err
		}
		engine.rules = append(engine.rules, compiled)
		engine.hasRuneLimit = engine.hasRuneLimit || rule.MaxInputRunes > 0
	}
	engine.compilePrepass()
	if len(observed) > 0 {
		var err error
		if engine.observer, err = New(catalog.Catalog{Rules: observed}); err != nil {
			return nil, err
		}
	}
	return engine, nil
}

func (e *Engine) RuleCount() (enforce, disabled int) {
	return len(e.rules), e.disabled
}

// Observer is the engine of the rules in observe mode; nil when there are none.
// Its findings report what those rules would mask. Nothing applies them.
func (e *Engine) Observer() *Engine {
	if e == nil {
		return nil
	}
	return e.observer
}

func (e *Engine) Detect(ctx context.Context, text string) (domain.ScanResult, error) {
	var budget domain.WorkBudget
	return e.DetectWithBudget(ctx, text, &budget)
}

func (e *Engine) DetectWithBudget(ctx context.Context, text string, budget *domain.WorkBudget) (domain.ScanResult, error) {
	if e == nil || ctx == nil {
		return domain.ScanResult{}, &domain.Error{Code: domain.ErrorCodeInvalidInput}
	}
	if err := ctx.Err(); err != nil {
		return domain.ScanResult{}, err
	}
	if err := budget.ChargeNewText(len(text)); err != nil {
		return domain.ScanResult{}, err
	}
	if err := budget.ChargeScans(len(text), 1); err != nil {
		return domain.ScanResult{}, err
	}
	if err := budget.ChargeVerification(len(text), 1); err != nil {
		return domain.ScanResult{}, err
	}
	remaining, err := budget.RemainingTokens()
	if err != nil {
		return domain.ScanResult{}, err
	}
	protected, err := placeholder.ScanBounded(text, remaining)
	if err != nil {
		return domain.ScanResult{}, budget.Reject()
	}
	if err := budget.ChargeTokens(len(protected)); err != nil {
		return domain.ScanResult{}, err
	}
	s, err := e.prepare(text, budget)
	if err != nil {
		return domain.ScanResult{}, err
	}
	defer e.pool.Put(s)
	if err := ctx.Err(); err != nil {
		return domain.ScanResult{}, err
	}
	needsURIContext := false
	for i := range e.rules {
		rule := &e.rules[i]
		opaque := rule.opaquePattern != nil && len(protected) > 0
		if rule.acceptsInput(s) && (opaque || rule.matcher.possible(text, s)) {
			s.selected = append(s.selected, i)
			needsURIContext = needsURIContext || rule.rule.Boundary == catalog.BoundaryUserHost
		}
	}
	ruleScans := len(s.selected)
	if needsURIContext {
		ruleScans++
		if err := budget.ChargeVerification(len(text), 1); err != nil {
			return domain.ScanResult{}, err
		}
	}
	if err := budget.ChargeScans(len(text), ruleScans); err != nil {
		return domain.ScanResult{}, err
	}
	boundaries := textBoundaries{text: text, protected: protected}
	var candidates []candidate
	for _, i := range s.selected {
		if err := ctx.Err(); err != nil {
			return domain.ScanResult{}, err
		}
		candidates, err = e.rules[i].scan(ctx, &boundaries, budget, candidates, s)
		if err != nil {
			return domain.ScanResult{}, err
		}
	}
	findings, err := resolveCandidates(candidates, budget)
	if err != nil {
		return domain.ScanResult{}, err
	}
	if err := ctx.Err(); err != nil {
		return domain.ScanResult{}, err
	}
	return domain.ScanResult{Findings: findings}, nil
}
