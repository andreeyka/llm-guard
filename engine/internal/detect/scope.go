package detect

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/andreeyka/llm-guard/engine/internal/catalog"
	"github.com/andreeyka/llm-guard/engine/internal/domain"
)

// FieldContext describes the value a scan reads. Endpoint and Path are the
// ones shown in the journal; Key and Structure select field rules.
type FieldContext struct {
	Endpoint, Path string
	Immutable      bool
	// Key is the JSON member that holds the value; empty for protocol text.
	Key string
	// Structure is set for a value assembled from JSON numbers.
	Structure domain.Structure
	// sample reads a value written for a rule, wherever its scope points.
	sample bool
}

// fieldSelector is the compiled catalog.FieldSelector of a field rule.
type fieldSelector struct {
	keys      map[string]bool
	structure domain.Structure
}

func compileFieldSelector(f *catalog.FieldSelector) *fieldSelector {
	if f == nil {
		return nil
	}
	s := &fieldSelector{structure: f.Structure}
	if len(f.Keys) > 0 {
		s.keys = make(map[string]bool, len(f.Keys))
		for _, key := range f.Keys {
			s.keys[strings.ToLower(key)] = true
		}
	}
	return s
}

// reads reports whether a rule looks at this value. A text rule searches any
// text; a field rule reads only the values its selector names. A structure is
// not text: only the field rules for that structure read it.
func (r *compiledRule) reads(field *FieldContext, key string) bool {
	if field != nil && field.Immutable && !r.immutable {
		return false
	}
	switch {
	case r.field == nil:
		return field == nil || field.Structure == ""
	case field == nil:
		return false
	case r.field.structure != "":
		return r.field.structure == field.Structure
	default:
		return field.Structure == "" && r.field.keys[key]
	}
}

type compiledScope struct {
	endpoints, paths, excludePaths []*regexp.Regexp
}

func endpointPattern(pattern string) string {
	return "(?s)^" + strings.ReplaceAll(regexp.QuoteMeta(pattern), `\*`, ".*") + "$"
}

func pathPattern(pattern string) string {
	var b strings.Builder
	b.WriteByte('^')
	for segment := range strings.SplitSeq(pattern[1:], "/") {
		switch segment {
		case "**":
			b.WriteString("(?:/[^/]*)*")
		case "*":
			b.WriteString("/[^/]*")
		default:
			b.WriteByte('/')
			b.WriteString(regexp.QuoteMeta(segment))
		}
	}
	b.WriteByte('$')
	return b.String()
}

func compileScope(rule catalog.Rule) (*compiledScope, error) {
	if len(rule.Scope.Endpoints) == 0 && len(rule.Scope.Paths) == 0 && len(rule.Scope.ExcludePaths) == 0 {
		return nil, nil
	}
	var s compiledScope
	for _, list := range []struct {
		name       string
		patterns   []string
		expression func(string) string
		dest       *[]*regexp.Regexp
	}{
		{"endpoints", rule.Scope.Endpoints, endpointPattern, &s.endpoints},
		{"paths", rule.Scope.Paths, pathPattern, &s.paths},
		{"exclude_paths", rule.Scope.ExcludePaths, pathPattern, &s.excludePaths},
	} {
		for i, p := range list.patterns {
			re, err := regexp.Compile(list.expression(p))
			if err != nil {
				return nil, &catalog.ConfigError{Kind: catalog.ConfigErrorInvalidScope, RuleID: rule.ID, Field: fmt.Sprintf("scope.%s[%d]", list.name, i)}
			}
			*list.dest = append(*list.dest, re)
		}
	}
	return &s, nil
}

func matchesAny(patterns []*regexp.Regexp, value string) bool {
	for _, p := range patterns {
		if p.MatchString(value) {
			return true
		}
	}
	return false
}

func (s *compiledScope) matches(f FieldContext) bool {
	return (len(s.endpoints) == 0 || matchesAny(s.endpoints, f.Endpoint)) &&
		(len(s.paths) == 0 || matchesAny(s.paths, f.Path)) && !matchesAny(s.excludePaths, f.Path)
}
