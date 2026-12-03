package alias

import (
	"github.com/andreeyka/llm-guard/engine/internal/catalog"
	"github.com/andreeyka/llm-guard/engine/internal/domain"
)

// Set holds the compiled mask plan of every rule of a catalog. It is
// immutable and safe for concurrent use; a nil Set masks with markers.
type Set struct {
	plans map[domain.RuleID]*plan
	// tokensOnly is set when every text rule masks with markers. Structures
	// always alias; the fragment cache leaves them to the whole document.
	tokensOnly bool
}

// plan is how one rule masks.
type plan struct {
	mode    catalog.MaskMode
	byType  map[domain.EntityType]source
	general *source
}

// source renders aliases from a generator or a pool.
type source struct {
	formatter Formatter
	params    map[string]string
	pool      *poolMasker
}

func (s source) generate(r request, before string) (Candidate, bool) {
	if s.pool != nil {
		return s.pool.generate(r, before)
	}
	r.params = s.params
	return s.formatter(r)
}

// Compile builds the plans of a catalog's rules. A rule resolves its datasets
// through its catalog (catalog.Rule.Dataset).
func Compile(rules []catalog.Rule) (*Set, error) {
	s := &Set{plans: make(map[domain.RuleID]*plan, len(rules)), tokensOnly: true}
	pools := map[[2]*catalog.Table]*poolMasker{}
	compile := func(r catalog.Rule, field string, a catalog.AliasSource, lexicon string) (source, error) {
		invalid := func(detail string) error {
			return &catalog.ConfigError{Kind: catalog.ConfigErrorInvalidMask, RuleID: r.ID, Field: field, Detail: detail}
		}
		if a.Generator != "" {
			f, ok := formatters[a.Generator]
			if !ok {
				return source{}, invalid("unknown generator")
			}
			return source{formatter: f, params: a.Params}, nil
		}
		pool := r.Dataset(a.Pool)
		if pool == nil {
			return source{}, &catalog.ConfigError{Kind: catalog.ConfigErrorUnknownDataset, RuleID: r.ID, Field: field + ".pool", Detail: "no dataset named " + a.Pool}
		}
		var from *catalog.Table
		if name := a.Source; name != "" {
			lexicon = name
		}
		if lexicon != "" {
			if from = r.Dataset(lexicon); from == nil {
				return source{}, &catalog.ConfigError{Kind: catalog.ConfigErrorUnknownDataset, RuleID: r.ID, Field: field + ".source", Detail: "no dataset named " + lexicon}
			}
			if from.Arity != pool.Arity {
				return source{}, invalid("the pool and its source have different arities")
			}
		}
		key := [2]*catalog.Table{pool, from}
		if pools[key] == nil {
			pools[key] = newPool(pool, from)
		}
		return source{pool: pools[key]}, nil
	}
	for _, r := range s.rules(rules) {
		p := &plan{mode: r.MaskMode()}
		if m := r.Mask; m != nil {
			if source, ok := m.General(); ok {
				general, err := compile(r, "mask", source, r.Lexicon)
				if err != nil {
					return nil, err
				}
				p.general = &general
			}
			for t, a := range m.Types {
				typed, err := compile(r, "mask.types."+string(t), a, r.Lexicon)
				if err != nil {
					return nil, err
				}
				if p.byType == nil {
					p.byType = map[domain.EntityType]source{}
				}
				p.byType[t] = typed
			}
		}
		if r.Field == nil || r.Field.Structure == "" {
			s.tokensOnly = s.tokensOnly && p.mode == catalog.MaskToken
		}
		s.plans[r.ID] = p
	}
	return s, nil
}

// rules skips the disabled rules: they find nothing to mask.
func (s *Set) rules(all []catalog.Rule) []catalog.Rule {
	out := make([]catalog.Rule, 0, len(all))
	for _, r := range all {
		if r.Action != domain.Disabled {
			out = append(out, r)
		}
	}
	return out
}

// Mode is the mask mode of a rule; markers for a rule the set does not know.
func (s *Set) Mode(rule domain.RuleID) catalog.MaskMode {
	if s == nil {
		return catalog.MaskToken
	}
	if p := s.plans[rule]; p != nil {
		return p.mode
	}
	return catalog.MaskToken
}

// TokensOnly reports whether every text rule masks with markers.
func (s *Set) TokensOnly() bool { return s == nil || s.tokensOnly }

// Generate renders candidate attempt for a value of the rule that found it.
// before is the text of the field up to the value. It reports false when the
// rule names no source for the value's type or the source has no rendering
// of the value; the caller then masks with a marker.
func (s *Set) Generate(key domain.SessionKey, v domain.Value, before string, attempt int) (Candidate, bool) {
	if s == nil {
		return Candidate{}, false
	}
	p := s.plans[v.Rule]
	if p == nil {
		return Candidate{}, false
	}
	src, ok := p.byType[v.Type]
	if !ok {
		if p.general == nil {
			return Candidate{}, false
		}
		src = *p.general
	}
	original := v.Original.Reveal()
	if original == "" {
		return Candidate{}, false
	}
	return src.generate(request{key: key, value: v, original: original, attempt: attempt}, before)
}
