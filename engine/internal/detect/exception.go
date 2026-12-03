package detect

import (
	"fmt"
	"regexp"
	"slices"

	"github.com/andreeyka/llm-guard/engine/internal/catalog"
	"github.com/andreeyka/llm-guard/engine/internal/domain"
)

type exceptionScope struct {
	rules []domain.RuleID
	types []domain.EntityType
	field *compiledScope
}

func (s exceptionScope) applies(id domain.RuleID, field *FieldContext) bool {
	return (len(s.rules) == 0 || slices.Contains(s.rules, id)) &&
		(s.field == nil || field != nil && !field.sample && s.field.matches(*field))
}

type exceptionPattern struct {
	re *regexp.Regexp
	exceptionScope
}

type exceptions struct {
	values   map[string][]exceptionScope
	patterns []exceptionPattern
	scoped   bool
}

func compileExceptions(entries []catalog.Exception) (*exceptions, error) {
	if len(entries) == 0 {
		return nil, nil
	}
	x := &exceptions{values: make(map[string][]exceptionScope)}
	for i, e := range entries {
		re, err := e.Compile(i)
		if err != nil {
			return nil, err
		}
		fieldScope, field := compileScope(catalog.Scope{Endpoints: e.Endpoints, Paths: e.Paths})
		if field != "" {
			return nil, &catalog.ConfigError{Kind: catalog.ConfigErrorInvalidScope, Field: fmt.Sprintf("exceptions[%d].%s", i, field)}
		}
		x.scoped = x.scoped || fieldScope != nil
		scope := exceptionScope{rules: slices.Clone(e.Rules), types: slices.Clone(e.Types), field: fieldScope}
		if re != nil {
			x.patterns = append(x.patterns, exceptionPattern{re, scope})
		} else {
			key := pythonLower(e.Value)
			x.values[key] = append(x.values[key], scope)
		}
	}
	return x, nil
}

// filter checks the original layout value once for all its emitted components.
func (x *exceptions) filter(value string, id domain.RuleID, batch []candidate, budget *domain.WorkBudget, field *FieldContext) ([]candidate, error) {
	var types []domain.EntityType
	if len(x.values) != 0 {
		lower, digits := banlistKeys(value)
		for _, key := range []string{lower, digits} {
			for _, scope := range x.values[key] {
				if scope.applies(id, field) {
					if len(scope.types) == 0 {
						return batch[:0], nil
					}
					types = append(types, scope.types...)
				}
			}
			if lower == digits {
				break
			}
		}
	}
	for _, p := range x.patterns {
		if !p.applies(id, field) || len(p.types) > 0 && !slices.ContainsFunc(batch, func(c candidate) bool {
			return slices.Contains(p.types, c.finding.Type)
		}) {
			continue
		}
		if err := budget.ChargeVerification(len(value), 1); err != nil {
			return nil, err
		}
		if p.re.MatchString(value) {
			if len(p.types) == 0 {
				return batch[:0], nil
			}
			types = append(types, p.types...)
		}
	}
	if len(types) == 0 {
		return batch, nil
	}
	kept := batch[:0]
	hadExemption, hasFinding := false, false
	for _, c := range batch {
		if slices.Contains(types, c.finding.Type) {
			hadExemption = true
			if c.group != nil {
				// Other rules may still cover the exempted component.
				c.group.open = append(c.group.open, c.finding.Span)
			}
			continue
		}
		hasFinding = hasFinding || c.finding.Action == domain.Enforce
		kept = append(kept, c)
	}
	if hadExemption && !hasFinding {
		// Drop structural ownership as well as the exempted findings.
		return kept[:0], nil
	}
	return kept, nil
}
