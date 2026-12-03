package detect

import (
	"context"
	"github.com/andreeyka/llm-guard/engine/internal/catalog"
	"github.com/andreeyka/llm-guard/engine/internal/domain"
	"github.com/andreeyka/llm-guard/engine/internal/placeholder"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// CostSample is the share of Detect calls timed per rule: one in CostSample.
// Timing every call would add a clock read per rule and field.
const CostSample = 32

type ruleCost struct{ scans, ns, candidates atomic.Int64 }

// RuleCost is what one rule cost over the timed Detect calls.
type RuleCost struct {
	Rule domain.RuleID
	// Scans counts timed calls in which the rule ran its expression.
	Scans int64
	// NS is the time those scans took; Candidates the matches they produced.
	NS, Candidates int64
}

// Engine is a compiled catalog safe for concurrent Detect calls.
type Engine struct {
	exceptions  *exceptions
	anchorCount int
	// sideExpressions shares compiled anchor side expressions while building.
	sideExpressions map[string]sideEntry
	tokenPlans      [2][]anchorDispatch
	rules           []compiledRule
	disabled        int
	hasScope        bool
	hasRuneLimit    bool
	prefilter       prefilter
	pool            sync.Pool
	// observer runs the rules in observe mode on their own, so they never
	// change what the enforced rules find.
	observer    *Engine
	observeOnly bool
	costs       []ruleCost
	calls       atomic.Int64
}

func New(source catalog.Catalog) (*Engine, error) {
	x, err := compileExceptions(source.Exceptions)
	if err != nil {
		return nil, err
	}
	// A loaded catalog is already expanded; one built in Go may still refer
	// to its wordlists.
	rules, cloned := source.Rules, false
	for i, r := range source.Rules {
		if !r.HasWordlistRefs() {
			continue
		}
		if !cloned {
			rules, cloned = slices.Clone(source.Rules), true
		}
		if rules[i], err = catalog.ExpandWordlists(r, source.Wordlists); err != nil {
			return nil, err
		}
	}
	return newEngine(rules, x)
}

func newEngine(rules []catalog.Rule, x *exceptions) (*Engine, error) {
	engine := &Engine{exceptions: x}
	var observed []catalog.Rule
	seen := make(map[domain.RuleID]struct{}, len(rules))
	for _, rule := range rules {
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
		compiled, err := compileRule(rule)
		if err != nil {
			return nil, err
		}
		engine.hasScope = engine.hasScope || compiled.scope != nil
		engine.rules = append(engine.rules, compiled)
		engine.hasRuneLimit = engine.hasRuneLimit || rule.MaxInputRunes > 0
	}
	engine.compilePrepass()
	engine.costs = make([]ruleCost, len(engine.rules))
	if len(observed) > 0 {
		var err error
		if engine.observer, err = newEngine(observed, x); err != nil {
			return nil, err
		}
		engine.observer.observeOnly = true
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

// Observing reports whether this is the engine of the rules in observe
// mode. Its findings are kept apart from the enforced rules' findings.
func (e *Engine) Observing() bool { return e != nil && e.observeOnly }

// HasScope reports whether scans in this engine depend on the request field.
// The observer has its own scope and cache policy.
func (e *Engine) HasScope() bool {
	return e != nil && (e.hasScope || e.exceptions != nil && e.exceptions.scoped)
}

func (e *Engine) Detect(ctx context.Context, text string) (domain.ScanResult, error) {
	var budget domain.WorkBudget
	return e.DetectWithBudget(ctx, text, &budget)
}

func (e *Engine) DetectWithBudget(ctx context.Context, text string, budget *domain.WorkBudget) (domain.ScanResult, error) {
	return e.detect(ctx, text, budget, nil)
}

// DetectField applies rule scopes for a request field. Context-free scans
// (examples and sandbox text) evaluate every rule.
func (e *Engine) DetectField(ctx context.Context, text string, budget *domain.WorkBudget, field FieldContext) (domain.ScanResult, error) {
	return e.detect(ctx, text, budget, &field)
}

// DetectSample reads a sample value as the field its selector names: the
// first key, or the structure. A nil selector reads it as text. Scopes are
// not applied, since a sample stands for any place the rule may read.
func (e *Engine) DetectSample(ctx context.Context, text string, selector *catalog.FieldSelector) (domain.ScanResult, error) {
	var budget domain.WorkBudget
	return e.DetectSampleWithBudget(ctx, text, selector, &budget)
}

// DetectSampleWithBudget is DetectSample spending the given budget.
func (e *Engine) DetectSampleWithBudget(ctx context.Context, text string, selector *catalog.FieldSelector, budget *domain.WorkBudget) (domain.ScanResult, error) {
	field := FieldContext{sample: true}
	if selector != nil {
		field.Structure = selector.Structure
		if len(selector.Keys) > 0 {
			field.Key = selector.Keys[0]
		}
	}
	return e.detect(ctx, text, budget, &field)
}

func (e *Engine) detect(ctx context.Context, text string, budget *domain.WorkBudget, field *FieldContext) (domain.ScanResult, error) {
	if e == nil || ctx == nil {
		return domain.ScanResult{}, &domain.Error{Code: domain.ErrorCodeInvalidInput}
	}
	if err := ctx.Err(); err != nil {
		return domain.ScanResult{}, err
	}
	if err := budget.ChargeNewText(len(text)); err != nil {
		return domain.ScanResult{}, err
	}
	remaining, err := budget.RemainingTokens()
	if err != nil {
		return domain.ScanResult{}, err
	}
	// The marker scan charges what it reads. Reject keeps a failure the scan
	// already recorded and otherwise reports one marker too many.
	protected, err := placeholder.ScanMetered(text, remaining, budget)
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
	key := ""
	if field != nil {
		key = strings.ToLower(field.Key)
	}
	for i := range e.rules {
		rule := &e.rules[i]
		opaque := rule.opaquePattern != nil && len(protected) > 0
		if rule.reads(field, key) && rule.acceptsInput(s) && (opaque || rule.possible(text, s)) {
			s.selected = append(s.selected, i)
			needsURIContext = needsURIContext || rule.rule.Boundary == catalog.BoundaryUserHost
		}
	}
	if e.hasScope && field != nil && !field.sample {
		selected := s.selected[:0]
		needsURIContext = false
		for _, i := range s.selected {
			rule := &e.rules[i]
			if rule.scope == nil || rule.scope.matches(*field) {
				selected = append(selected, i)
				needsURIContext = needsURIContext || rule.rule.Boundary == catalog.BoundaryUserHost
			}
		}
		s.selected = selected
	}
	if needsURIContext {
		if err := budget.ChargeVerification(len(text), 1); err != nil {
			return domain.ScanResult{}, err
		}
	}
	boundaries := textBoundaries{text: text, protected: protected}
	var candidates []candidate
	// The first call is timed too, so a quiet server shows costs early.
	timed := (e.calls.Add(1)-1)%CostSample == 0
	for _, i := range s.selected {
		if err := ctx.Err(); err != nil {
			return domain.ScanResult{}, err
		}
		var start time.Time
		found := len(candidates)
		if timed {
			start = time.Now()
		}
		candidates, err = e.rules[i].scan(ctx, &boundaries, budget, candidates, s, e.exceptions, field)
		if err != nil {
			return domain.ScanResult{}, err
		}
		if timed {
			c := &e.costs[i]
			c.scans.Add(1)
			c.ns.Add(int64(time.Since(start)))
			c.candidates.Add(int64(len(candidates) - found))
		}
	}
	result, err := resolveCandidates(candidates, budget, !e.observeOnly && len(s.selected) > 1)
	if err != nil {
		return domain.ScanResult{}, err
	}
	if err := ctx.Err(); err != nil {
		return domain.ScanResult{}, err
	}
	return result, nil
}

// Costs reports the Detect calls made and, per rule that ran in a timed
// call, its sampled cost. Multiply by CostSample for an estimate of the total.
func (e *Engine) Costs() (calls int64, costs []RuleCost) {
	if e == nil {
		return 0, nil
	}
	for i := range e.rules {
		c := &e.costs[i]
		if n := c.scans.Load(); n > 0 {
			costs = append(costs, RuleCost{Rule: e.rules[i].rule.ID, Scans: n, NS: c.ns.Load(), Candidates: c.candidates.Load()})
		}
	}
	return e.calls.Load(), costs
}
