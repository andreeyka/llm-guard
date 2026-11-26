package catalog

import (
	"errors"
	"fmt"
	"llm-guard/internal/domain"
	"math"
	"reflect"
	"strings"
	"unicode/utf8"

	"gopkg.in/yaml.v3"
)

// Rule declares a protection policy over the original bytes of a regex match.
type Rule struct {
	ID               domain.RuleID     `yaml:"id"`
	Origin           Origin            `yaml:"origin"`
	Category         domain.Category   `yaml:"category"`
	Action           domain.RuleAction `yaml:"action"`
	Pattern          string            `yaml:"pattern"`
	Flags            []RegexFlag       `yaml:"flags,omitempty"`
	Boundary         Boundary          `yaml:"boundary,omitempty"`
	Layout           Layout            `yaml:"layout"`
	Context          Capture           `yaml:"context,omitempty"`
	Specificity      Specificity       `yaml:"specificity,omitempty"`
	Keywords         []Keyword         `yaml:"keywords,omitempty"`
	NegativeKeywords []string          `yaml:"negative_keywords,omitempty"`
	MinLength        int               `yaml:"min_length,omitempty"`
	MinEntropy       float64           `yaml:"min_entropy,omitempty"`
	MaxInputRunes    int               `yaml:"max_input_runes,omitempty"`
	Banlist          []string          `yaml:"banlist,omitempty"`
	Stopwords        []string          `yaml:"stopwords,omitempty"`
	Allowlist        []string          `yaml:"allowlist,omitempty"`
	ContextDampeners []string          `yaml:"context_dampeners,omitempty"`
	Checks           []Check           `yaml:"checks,omitempty"`
}

// Validate checks semantics that do not require compiling the regular expression.
func (r Rule) Validate() error {
	invalid := func(field string) error {
		return (&ConfigError{Kind: ConfigErrorInvalidRule, RuleID: r.ID}).at(field)
	}
	switch {
	case r.ID == "":
		return invalid("id")
	case r.Origin.Description() == "":
		return invalid("origin")
	case r.Category != domain.CategoryPII && r.Category != domain.CategorySecrets:
		return invalid("category")
	case r.Action.Validate() != nil:
		return invalid("action")
	case r.Pattern == "":
		return invalid("pattern")
	case r.Boundary.Description() == "":
		return invalid("boundary")
	case r.Specificity.Description() == "":
		return invalid("specificity")
	case r.MinLength < 0:
		return invalid("min_length")
	case r.MaxInputRunes < 0:
		return invalid("max_input_runes")
	case r.MinEntropy < 0 || math.IsNaN(r.MinEntropy) || math.IsInf(r.MinEntropy, 0):
		return invalid("min_entropy")
	}
	if field := r.Layout.problem(r.Category); field != "" {
		return (&ConfigError{Kind: ConfigErrorInvalidLayout, RuleID: r.ID}).at(field)
	}
	if r.Context != "" && !r.Context.valid(false) {
		return (&ConfigError{Kind: ConfigErrorInvalidLayout, RuleID: r.ID}).at("context")
	}
	for i, flag := range r.Flags {
		if flag.Description() == "" {
			return (&ConfigError{Kind: ConfigErrorUnknownFlag, RuleID: r.ID}).at(fmt.Sprintf("flags[%d]", i))
		}
	}
	for i, keyword := range r.Keywords {
		if strings.TrimSpace(keyword.Value) == "" || !utf8.ValidString(keyword.Value) {
			return invalid(fmt.Sprintf("keywords[%d].value", i))
		}
		if keyword.Boundary.Description() == "" {
			return invalid(fmt.Sprintf("keywords[%d].boundary", i))
		}
	}
	lists := []struct {
		name    string
		entries []string
	}{{"negative_keywords", r.NegativeKeywords}, {"banlist", r.Banlist}, {"stopwords", r.Stopwords}, {"allowlist", r.Allowlist}, {"context_dampeners", r.ContextDampeners}}
	for _, list := range lists {
		for i, entry := range list.entries {
			if strings.TrimSpace(entry) == "" || !utf8.ValidString(entry) {
				return invalid(fmt.Sprintf("%s[%d]", list.name, i))
			}
		}
	}
	for i, check := range r.Checks {
		if !check.valid() {
			return (&ConfigError{Kind: ConfigErrorUnknownValidator, RuleID: r.ID}).at(fmt.Sprintf("checks[%d]", i))
		}
	}
	return nil
}

type AssignmentValue struct {
	MinWidth int `yaml:"min_width"`
	MaxWidth int `yaml:"max_width"`
}

type Check struct {
	ID              CheckID
	AssignmentValue *AssignmentValue
}

func (c Check) valid() bool {
	if c.ID == CheckAssignmentValue {
		return c.AssignmentValue != nil && c.AssignmentValue.MinWidth >= 32 &&
			c.AssignmentValue.MaxWidth <= 64 && c.AssignmentValue.MinWidth <= c.AssignmentValue.MaxWidth
	}
	return c.ID.Description() != "" && c.AssignmentValue == nil
}

type assignmentCheck struct {
	Value AssignmentValue `yaml:"assignment_value"`
}

func checkNodeID(node *yaml.Node) (CheckID, bool) {
	switch node.Kind {
	case yaml.ScalarNode:
		return CheckID(node.Value), node.ShortTag() == "!!str"
	case yaml.MappingNode:
		return CheckAssignmentValue, matchYAMLShape(node, reflect.TypeFor[assignmentCheck]()) && len(node.Content) == 2
	default:
		return "", false
	}
}

func (c *Check) UnmarshalYAML(node *yaml.Node) error {
	id, valid := checkNodeID(node)
	if !valid {
		return errors.New("invalid check")
	}
	*c = Check{ID: id}
	if node.Kind == yaml.MappingNode {
		var params assignmentCheck
		if err := node.Decode(&params); err != nil {
			return err
		}
		c.AssignmentValue = &params.Value
	}
	return nil
}

func (c Check) MarshalYAML() (any, error) {
	if !c.valid() {
		return nil, errors.New("invalid check")
	}
	if c.AssignmentValue != nil {
		return assignmentCheck{Value: *c.AssignmentValue}, nil
	}
	return c.ID, nil
}
