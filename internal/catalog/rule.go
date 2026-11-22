package catalog

import (
	"llm-guard/internal/domain"
	"errors"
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
	if r.ID == "" || r.Origin.Description() == "" || r.Pattern == "" ||
		(r.Category != domain.CategoryPII && r.Category != domain.CategorySecrets) ||
		r.Action.Validate() != nil || r.Boundary.Description() == "" || r.Specificity.Description() == "" ||
		r.MinLength < 0 || r.MaxInputRunes < 0 || r.MinEntropy < 0 || math.IsNaN(r.MinEntropy) || math.IsInf(r.MinEntropy, 0) {
		return &ConfigError{Kind: ConfigErrorInvalidRule, RuleID: r.ID}
	}
	if !r.Layout.valid(r.Category) || r.Context != "" && !r.Context.valid(false) {
		return &ConfigError{Kind: ConfigErrorInvalidLayout, RuleID: r.ID}
	}
	for _, flag := range r.Flags {
		if flag.Description() == "" {
			return &ConfigError{Kind: ConfigErrorUnknownFlag, RuleID: r.ID}
		}
	}
	for _, keyword := range r.Keywords {
		if strings.TrimSpace(keyword.Value) == "" || !utf8.ValidString(keyword.Value) || keyword.Boundary.Description() == "" {
			return &ConfigError{Kind: ConfigErrorInvalidRule, RuleID: r.ID}
		}
	}
	for _, list := range [][]string{r.NegativeKeywords, r.Banlist, r.Stopwords, r.Allowlist, r.ContextDampeners} {
		for _, entry := range list {
			if strings.TrimSpace(entry) == "" || !utf8.ValidString(entry) {
				return &ConfigError{Kind: ConfigErrorInvalidRule, RuleID: r.ID}
			}
		}
	}
	for _, check := range r.Checks {
		if !check.valid() {
			return &ConfigError{Kind: ConfigErrorUnknownValidator, RuleID: r.ID}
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
