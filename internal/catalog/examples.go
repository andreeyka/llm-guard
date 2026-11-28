package catalog

import (
	"strings"
	"unicode"
	"unicode/utf8"

	"gopkg.in/yaml.v3"
)

// yamlText preserves leading whitespace where yaml.v3 emits a lossy or
// incorrectly indented block scalar inside a sequence.
type yamlText string

func needsMultilineQuotes(s string) bool {
	first, _ := utf8.DecodeRuneInString(s)
	return unicode.IsSpace(first) && strings.Contains(s, "\n")
}

// PreserveMultilineText prepares parsed YAML nodes for a console rewrite.
func PreserveMultilineText(n *yaml.Node) {
	if n.Kind == yaml.ScalarNode && n.ShortTag() == "!!str" && needsMultilineQuotes(n.Value) {
		n.Style = yaml.DoubleQuotedStyle
	}
	for _, child := range n.Content {
		PreserveMultilineText(child)
	}
}

func (v yamlText) MarshalYAML() (any, error) {
	s := string(v)
	if needsMultilineQuotes(s) {
		return &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Style: yaml.DoubleQuotedStyle, Value: s}, nil
	}
	return s, nil
}

func yamlTexts[T ~string](texts []T) []yamlText {
	out := make([]yamlText, len(texts))
	for i, text := range texts {
		out[i] = yamlText(text)
	}
	return out
}

func (e Examples) MarshalYAML() (any, error) {
	return struct {
		Match []yamlText `yaml:"match,omitempty"`
		Skip  []yamlText `yaml:"skip,omitempty"`
	}{yamlTexts(e.Match), yamlTexts(e.Skip)}, nil
}
