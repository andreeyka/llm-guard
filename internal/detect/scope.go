package detect

import (
	"fmt"
	"regexp"
	"strings"

	"llm-guard/internal/catalog"
)

// FieldContext uses the endpoint ID and absolute field path shown in the journal.
type FieldContext struct {
	Endpoint, Path string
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
	if rule.Scope.IsZero() {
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
