package detect

import (
	"errors"
	"github.com/andreeyka/llm-guard/engine/internal/catalog"
	"github.com/andreeyka/llm-guard/engine/internal/domain"
	"regexp"
	"regexp/syntax"
	"slices"
	"unicode/utf8"
)

type compiledRule struct {
	scope                    *compiledScope
	immutable                bool
	field                    *fieldSelector
	anchorPlan, opaqueAnchor *anchorPlan
	rule                     catalog.Rule
	pattern                  *regexp.Regexp
	matcher                  regexMatcher
	opaquePattern            *regexp.Regexp
	layout                   compiledLayout
	context                  captureIndex
	allowlist                []*regexp.Regexp
	negative                 []catalog.Keyword
	keywords                 []int
	negativeIDs              []int
	validators               []validatorSpec
	behaviors                []catalog.CheckID
	assignment               *catalog.AssignmentValue
	quotedBase64             bool
	rank                     ruleRank
	slidePattern             *regexp.Regexp
	lexicon                  *lexiconMatcher
	notPreceded              *regexp.Regexp
}

func configError(kind catalog.ConfigErrorKind, id domain.RuleID) *catalog.ConfigError {
	return &catalog.ConfigError{Kind: kind, RuleID: id}
}

// regexDetail keeps the syntax diagnosis without echoing the whole pattern back.
func regexDetail(err error) string {
	var syntaxErr *syntax.Error
	if errors.As(err, &syntaxErr) {
		return syntaxErr.Code.String() + ": " + syntaxErr.Expr
	}
	return err.Error()
}

// CompilePattern expands the catalog's built-in patterns and applies the rule flags.
// The inspector uses the same expression for capture names and journal examples.
func CompilePattern(rule catalog.Rule) (*regexp.Regexp, error) {
	if rule.Lexicon != "" {
		return nil, errors.New("a lexicon rule searches for dataset forms, not a pattern")
	}
	prefix := ""
	if slices.Contains(rule.Flags, catalog.RegexFlagIgnoreCase) {
		prefix += "i"
	}
	if slices.Contains(rule.Flags, catalog.RegexFlagMultiline) {
		prefix += "m"
	}
	source, err := expandMacros(rule.Pattern)
	if err != nil {
		return nil, err
	}
	if rule.Field != nil {
		// A field rule reads the whole value, never a part of it.
		source = `\A(?:` + source + `)\z`
	}
	if prefix != "" {
		source = "(?" + prefix + ")" + source
	}
	return regexp.Compile(source)
}

func compileRule(rule catalog.Rule) (compiledRule, error) {
	if err := rule.Validate(); err != nil {
		return compiledRule{}, err
	}
	var lexicon *lexiconMatcher
	pattern := lexiconPattern
	if rule.Lexicon != "" {
		table := rule.Dataset(rule.Lexicon)
		if table == nil {
			e := configError(catalog.ConfigErrorUnknownDataset, rule.ID)
			e.Field, e.Detail = "lexicon", "no dataset named "+rule.Lexicon
			return compiledRule{}, e
		}
		if len(rule.Flags) > 0 || rule.Layout.OpaqueTokens || rule.Context != "" || rule.Layout.Format != "" || rule.Field != nil {
			e := configError(catalog.ConfigErrorInvalidRule, rule.ID)
			e.Field, e.Detail = "lexicon", "a lexicon rule takes no flags, context, field selector, format or opaque tokens"
			return compiledRule{}, e
		}
		lexicon = compileLexicon(table)
	} else {
		var err error
		if pattern, err = CompilePattern(rule); err != nil {
			e := configError(catalog.ConfigErrorInvalidRegex, rule.ID)
			e.Field, e.Detail = "pattern", regexDetail(err)
			return compiledRule{}, e
		}
	}
	layout, err := compileLayout(rule.ID, rule.Category, rule.Layout, pattern)
	if err != nil {
		return compiledRule{}, err
	}

	matcher, err := compileMatcher(pattern)
	if err != nil {
		e := configError(catalog.ConfigErrorInvalidRegex, rule.ID)
		e.Field, e.Detail = "pattern", "the pattern is too complex to prefilter"
		return compiledRule{}, e
	}
	c := compiledRule{rule: rule, pattern: pattern, matcher: matcher, layout: layout, rank: rankOf(rule), lexicon: lexicon}
	if rule.NotPrecededBy != "" {
		if c.notPreceded, err = regexp.Compile(`(?:` + rule.NotPrecededBy + `)\z`); err != nil {
			e := configError(catalog.ConfigErrorInvalidRegex, rule.ID)
			e.Field, e.Detail = "not_preceded_by", regexDetail(err)
			return compiledRule{}, e
		}
	}
	c.immutable = rule.Category == domain.CategorySecrets
	if rule.Scope.Immutable != nil {
		c.immutable = *rule.Scope.Immutable
	}
	scope, field := compileScope(rule.Scope)
	if field != "" {
		return compiledRule{}, &catalog.ConfigError{Kind: catalog.ConfigErrorInvalidScope, RuleID: rule.ID, Field: "scope." + field}
	}
	c.scope = scope
	c.rule.Scope = catalog.Scope{}
	c.field = compileFieldSelector(rule.Field)
	c.rule.Field = nil
	if c.field != nil {
		// The member name or structure is explicit context for the value.
		c.rule.Specificity = catalog.SpecificityExplicitContext
	}
	if rule.Context != "" {
		index, ok := regexpCaptures(pattern)[rule.Context]
		if !ok || index == ambiguousName {
			e := configError(catalog.ConfigErrorInvalidGroup, rule.ID)
			e.Field, e.Detail = "context", "capture group is missing from the pattern or named twice"
			return compiledRule{}, e
		}
		c.context = index
	}
	if rule.Layout.OpaqueTokens {
		c.opaquePattern, err = layout.compileOpaquePattern(rule.ID, pattern.String())
		if err != nil {
			return compiledRule{}, err
		}
	}
	c.allowlist, err = compileAllowlist(rule.ID, rule.Allowlist)
	if err != nil {
		return compiledRule{}, err
	}
	for _, check := range rule.Checks {
		switch v, found := validatorRegistry[check.ID]; {
		case found:
			c.validators = append(c.validators, v)
		case check.ID == catalog.CheckAssignmentValue:
			if c.assignment != nil || layout.targetCount != 1 || len(layout.parts) != 1 || len(layout.fallback) > 0 ||
				layout.parts[0].capture != normalizedValue || c.context != wholeMatch ||
				!supportsAssignmentMarker(pattern, layout.value) {
				e := configError(catalog.ConfigErrorInvalidRule, rule.ID)
				e.Field, e.Detail = "checks", "assignment_value needs a single part hiding $value"
				return compiledRule{}, e
			}
			c.assignment = new(*check.AssignmentValue)
		case check.ID == catalog.CheckQuotedBase64Continuation:
			if layout.targetCount != 1 || len(layout.parts) != 1 || layout.parts[0].capture != normalizedValue {
				e := configError(catalog.ConfigErrorInvalidRule, rule.ID)
				e.Field, e.Detail = "checks", "quoted_base64_continuation needs a single part hiding $value"
				return compiledRule{}, e
			}
			c.quotedBase64 = true
		default:
			c.behaviors = append(c.behaviors, check.ID)
		}
	}
	if c.lexicon != nil {
		// Its forms are the whole search; no expression slides.
	} else if err := c.compileSlide(); err != nil {
		e := configError(catalog.ConfigErrorInvalidRegex, rule.ID)
		e.Field, e.Detail = "pattern", regexDetail(err)
		return compiledRule{}, e
	}
	c.rule.Keywords = slices.Clone(rule.Keywords)
	for i := range c.rule.Keywords {
		c.rule.Keywords[i].Value = pythonLower(c.rule.Keywords[i].Value)
	}
	for _, k := range rule.NegativeKeywords {
		c.negative = append(c.negative, guardedKeyword(k))
	}
	c.rule.Banlist = make([]string, len(rule.Banlist))
	for i, entry := range rule.Banlist {
		c.rule.Banlist[i] = pythonLower(entry)
	}
	c.rule.ContextDampeners = slices.Clone(rule.ContextDampeners)
	c.rule.Stopwords = make([]string, len(rule.Stopwords))
	for i, word := range rule.Stopwords {
		c.rule.Stopwords[i] = pythonLower(word)
	}
	// The compiled snapshot retains no mutable authoring fields.
	c.rule.Layout = catalog.Layout{}
	c.rule.Checks, c.rule.Flags = nil, nil
	c.rule.Allowlist, c.rule.NegativeKeywords = nil, nil
	c.rule.Mask, c.rule.NotPrecededBy = nil, ""
	return c, nil
}

func guardedKeyword(value string) catalog.Keyword {
	value = pythonLower(value)
	first, _ := utf8.DecodeRuneInString(value)
	last, _ := utf8.DecodeLastRuneInString(value)
	k := catalog.Keyword{Value: value, Boundary: catalog.KeywordNone}
	switch lead, trail := isKeywordBoundaryRune(first), isKeywordBoundaryRune(last); {
	case lead && trail:
		k.Boundary = catalog.KeywordBoth
	case lead:
		k.Boundary = catalog.KeywordLeading
	case trail:
		k.Boundary = catalog.KeywordTrailing
	}
	return k
}
