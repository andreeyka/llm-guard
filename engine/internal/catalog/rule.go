package catalog

import (
	"errors"
	"fmt"
	"github.com/andreeyka/llm-guard/engine/internal/domain"
	"maps"
	"math"
	"reflect"
	"slices"
	"strings"
	"unicode/utf8"

	"gopkg.in/yaml.v3"
)

// Rule declares a protection policy over the original bytes of a regex match.
type Rule struct {
	ID domain.RuleID `yaml:"id"`
	// Title, Description and Tags describe the rule for people. Detection ignores them.
	Title       string            `yaml:"title,omitempty"`
	Description string            `yaml:"description,omitempty"`
	Tags        []string          `yaml:"tags,omitempty"`
	Category    domain.Category   `yaml:"category"`
	Action      domain.RuleAction `yaml:"action"`
	Scope       Scope             `yaml:"scope,omitempty"`
	// Field makes this a field rule: it checks one whole value, chosen by the
	// JSON member that holds it or by its structure, instead of searching text.
	Field            *FieldSelector `yaml:"field,omitempty"`
	Pattern          string         `yaml:"pattern"`
	Flags            []RegexFlag    `yaml:"flags,omitempty"`
	Boundary         Boundary       `yaml:"boundary,omitempty"`
	Layout           Layout         `yaml:"layout"`
	Context          Capture        `yaml:"context,omitempty"`
	Specificity      Specificity    `yaml:"specificity,omitempty"`
	Keywords         []Keyword      `yaml:"keywords,omitempty"`
	NegativeKeywords []string       `yaml:"negative_keywords,omitempty"`
	MinLength        int            `yaml:"min_length,omitempty"`
	MinEntropy       float64        `yaml:"min_entropy,omitempty"`
	MaxInputRunes    int            `yaml:"max_input_runes,omitempty"`
	Banlist          []string       `yaml:"banlist,omitempty"`
	Stopwords        []string       `yaml:"stopwords,omitempty"`
	Allowlist        []string       `yaml:"allowlist,omitempty"`
	ContextDampeners []string       `yaml:"context_dampeners,omitempty"`
	Checks           []Check        `yaml:"checks,omitempty"`
	// Examples are texts the rule must find or must leave alone. The catalog
	// does not load while one of them fails.
	Examples *Examples `yaml:"examples,omitempty"`
}

// Scope limits a rule to selected request endpoints and field paths.
type Scope struct {
	// Immutable overrides the category default for values that cannot be rewritten.
	Immutable    *bool    `yaml:"immutable,omitempty" json:"immutable,omitempty"`
	Endpoints    []string `yaml:"endpoints,omitempty" json:"endpoints,omitempty"`
	Paths        []string `yaml:"paths,omitempty" json:"paths,omitempty"`
	ExcludePaths []string `yaml:"exclude_paths,omitempty" json:"exclude_paths,omitempty"`
}

func (s Scope) IsZero() bool {
	return s.Immutable == nil && len(s.Endpoints) == 0 && len(s.Paths) == 0 && len(s.ExcludePaths) == 0
}

// FieldSelector chooses the values a field rule checks. Exactly one of Keys
// and Structure is set. The pattern must match the whole value.
type FieldSelector struct {
	// Keys are JSON member names, compared without case. A value inside an
	// array belongs to the member that holds the array.
	Keys []string `yaml:"keys,omitempty" json:"keys,omitempty"`
	// Structure selects values the protocol assembles from JSON numbers.
	Structure domain.Structure `yaml:"structure,omitempty" json:"structure,omitempty"`
}

// Examples pin the behaviour of a rule on its own, without the rest of the catalog.
type Examples struct {
	Match []string `yaml:"match,omitempty"`
	Skip  []string `yaml:"skip,omitempty"`
}

const (
	maxTitle       = 120
	maxDescription = 2000
	maxTags        = 16
	maxExamples    = 50
	maxExample     = 4 << 10
)

// validTag keeps tags short, lowercase and free of separators so they filter well.
func validTag(t string) bool {
	if t == "" || len(t) > 32 {
		return false
	}
	for i, c := range t {
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || i > 0 && (c == '-' || c == '_')) {
			return false
		}
	}
	return true
}

// Validate checks semantics that do not require compiling the regular expression.
func (r Rule) Validate() error {
	invalid := func(field string) error {
		return (&ConfigError{Kind: ConfigErrorInvalidRule, RuleID: r.ID}).at(field)
	}
	switch {
	case r.ID == "":
		return invalid("id")
	case strings.ContainsAny(r.Title, "\r\n") || utf8.RuneCountInString(r.Title) > maxTitle || !utf8.ValidString(r.Title):
		return invalid("title")
	case utf8.RuneCountInString(r.Description) > maxDescription || !utf8.ValidString(r.Description):
		return invalid("description")
	case len(r.Tags) > maxTags:
		return invalid("tags")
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
	for _, list := range []struct {
		name     string
		patterns []string
	}{{"endpoints", r.Scope.Endpoints}, {"paths", r.Scope.Paths}, {"exclude_paths", r.Scope.ExcludePaths}} {
		for i, pattern := range list.patterns {
			if strings.TrimSpace(pattern) == "" || !utf8.ValidString(pattern) || list.name != "endpoints" && !strings.HasPrefix(pattern, "/") {
				return (&ConfigError{Kind: ConfigErrorInvalidScope, RuleID: r.ID}).at(fmt.Sprintf("scope.%s[%d]", list.name, i))
			}
		}
	}
	if field := r.Field.problem(); field != "" {
		return invalid(field)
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
	seenTags := map[string]bool{}
	for i, tag := range r.Tags {
		if !validTag(tag) || seenTags[tag] {
			return invalid(fmt.Sprintf("tags[%d]", i))
		}
		seenTags[tag] = true
	}
	if e := r.Examples; e != nil {
		if len(e.Match)+len(e.Skip) > maxExamples {
			return invalid("examples")
		}
		for _, list := range []struct {
			name  string
			texts []string
		}{{"match", e.Match}, {"skip", e.Skip}} {
			for i, text := range list.texts {
				if text == "" || len(text) > maxExample || !utf8.ValidString(text) {
					return invalid(fmt.Sprintf("examples.%s[%d]", list.name, i))
				}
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

func (f *FieldSelector) problem() string {
	switch {
	case f == nil:
		return ""
	case (len(f.Keys) == 0) == (f.Structure == ""):
		return "field"
	case f.Structure != "" && f.Structure.Description() == "":
		return "field.structure"
	}
	for i, key := range f.Keys {
		if strings.TrimSpace(key) == "" || len(key) > 64 || !utf8.ValidString(key) {
			return fmt.Sprintf("field.keys[%d]", i)
		}
	}
	return ""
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

// EntityTypes lists the types the rule can mask, sorted and without repeats.
func (r Rule) EntityTypes() []domain.EntityType {
	seen := map[domain.EntityType]bool{}
	add := func(t domain.EntityType) {
		if t != "" {
			seen[t] = true
		}
	}
	for _, p := range r.Layout.Parts {
		if p.Hide != nil {
			add(p.Hide.Type)
		}
	}
	for _, f := range r.Layout.Fields {
		add(f.Type)
	}
	add(r.Layout.FallbackType)
	return slices.Sorted(maps.Keys(seen))
}
