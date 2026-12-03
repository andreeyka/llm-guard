package catalog

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"reflect"
	"regexp"
	"strings"
	"unicode/utf8"

	"github.com/andreeyka/llm-guard/engine/internal/domain"

	"gopkg.in/yaml.v3"
)

// Exception skips a validated value for the selected rules, types and fields.
type Exception struct {
	Value     string              `yaml:"value,omitempty" json:"value,omitempty"`
	Pattern   string              `yaml:"pattern,omitempty" json:"pattern,omitempty"`
	Types     []domain.EntityType `yaml:"types,omitempty" json:"types,omitempty"`
	Rules     []domain.RuleID     `yaml:"rules,omitempty" json:"rules,omitempty"`
	Endpoints []string            `yaml:"endpoints,omitempty" json:"endpoints,omitempty"`
	Paths     []string            `yaml:"paths,omitempty" json:"paths,omitempty"`
	Note      string              `yaml:"note,omitempty" json:"note,omitempty"`
}

func (e Exception) MarshalYAML() (any, error) {
	return struct {
		Value     yamlText            `yaml:"value,omitempty"`
		Pattern   yamlText            `yaml:"pattern,omitempty"`
		Types     []domain.EntityType `yaml:"types,omitempty"`
		Rules     []yamlText          `yaml:"rules,omitempty"`
		Endpoints []yamlText          `yaml:"endpoints,omitempty"`
		Paths     []yamlText          `yaml:"paths,omitempty"`
		Note      yamlText            `yaml:"note,omitempty"`
	}{yamlText(e.Value), yamlText(e.Pattern), e.Types, yamlTexts(e.Rules), yamlTexts(e.Endpoints), yamlTexts(e.Paths), yamlText(e.Note)}, nil
}

// Compile validates the entry and prepares its optional regular expression.
func (e Exception) Compile(index int) (*regexp.Regexp, error) {
	path := fmt.Sprintf("exceptions[%d]", index)
	invalid := func(field string) error {
		return &ConfigError{Kind: ConfigErrorInvalidRule, Field: path + field}
	}
	if (e.Value == "") == (e.Pattern == "") {
		return nil, &ConfigError{Kind: ConfigErrorInvalidRule, Field: path, Detail: "expected exactly one of value or pattern"}
	}
	for i, t := range e.Types {
		if t.Validate() != nil {
			return nil, invalid(fmt.Sprintf(".types[%d]", i))
		}
	}
	for i, id := range e.Rules {
		if strings.TrimSpace(string(id)) == "" || !utf8.ValidString(string(id)) {
			return nil, invalid(fmt.Sprintf(".rules[%d]", i))
		}
	}
	if field := (Scope{Endpoints: e.Endpoints, Paths: e.Paths}).invalidPattern(); field != "" {
		return nil, invalid("." + field)
	}
	if e.Value != "" {
		if strings.TrimSpace(e.Value) == "" || !utf8.ValidString(e.Value) {
			return nil, invalid(".value")
		}
		return nil, nil
	}
	if strings.TrimSpace(e.Pattern) == "" || !utf8.ValidString(e.Pattern) {
		return nil, invalid(".pattern")
	}
	re, err := regexp.Compile(e.Pattern)
	if err != nil {
		return nil, &ConfigError{Kind: ConfigErrorInvalidRegex, Field: path + ".pattern"}
	}
	return re, nil
}

// DecodeException reads one console entry with the same schema as a project layer.
func DecodeException(data []byte) (Exception, error) {
	decoder := yaml.NewDecoder(bytes.NewReader(data))
	decoder.KnownFields(true)
	var doc, trailing yaml.Node
	if err := decoder.Decode(&doc); err != nil || len(doc.Content) != 1 || !errors.Is(decoder.Decode(&trailing), io.EOF) {
		return Exception{}, &ConfigError{Kind: ConfigErrorInvalidYAML, Field: "exceptions[0]"}
	}
	return decodeException(doc.Content[0], 0)
}

func decodeExceptions(node *yaml.Node) ([]Exception, error) {
	if node.Kind != yaml.SequenceNode || node.ShortTag() != "!!seq" {
		return nil, &ConfigError{Kind: ConfigErrorInvalidRule, Field: "exceptions"}
	}
	entries := make([]Exception, 0, len(node.Content))
	for i, item := range node.Content {
		entry, err := decodeException(item, i)
		if err != nil {
			return nil, err
		}
		entries = append(entries, entry)
	}
	return entries, nil
}

func decodeException(node *yaml.Node, index int) (Exception, error) {
	path := fmt.Sprintf("exceptions[%d]", index)
	shape := reflect.TypeFor[Exception]()
	// Only schema names may enter a diagnostic path. Unknown keys can be secrets.
	if node.Kind == yaml.MappingNode {
		fields := reflect.VisibleFields(shape)
		for i := 0; i < len(node.Content); i += 2 {
			key := node.Content[i]
			known := false
			for _, field := range fields {
				name, _, _ := strings.Cut(field.Tag.Get("yaml"), ",")
				if field.IsExported() && name != "" && name != "-" && key.Value == name {
					known = true
					break
				}
			}
			if !known || key.Kind != yaml.ScalarNode || key.ShortTag() != "!!str" {
				return Exception{}, &ConfigError{Kind: ConfigErrorInvalidRule, Field: path, Detail: "unknown field or wrong value type"}
			}
		}
	}
	if field, ok := shapeMismatch(node, shape, path); !ok {
		return Exception{}, &ConfigError{Kind: ConfigErrorInvalidRule, Field: field, Detail: "unknown field or wrong value type"}
	}
	// Check keys while omitted and empty selectors are still distinguishable.
	var selector string
	for i := 0; i < len(node.Content); i += 2 {
		key := node.Content[i].Value
		if key != "value" && key != "pattern" {
			continue
		}
		if selector != "" {
			return Exception{}, &ConfigError{Kind: ConfigErrorInvalidRule, Field: path, Detail: "expected exactly one of value or pattern"}
		}
		selector = key
	}
	var entry Exception
	if err := node.Decode(&entry); err != nil {
		return Exception{}, &ConfigError{Kind: ConfigErrorInvalidRule, Field: path}
	}
	if selector != "" && entry.Value == "" && entry.Pattern == "" {
		return Exception{}, &ConfigError{Kind: ConfigErrorInvalidRule, Field: path + "." + selector, Detail: "empty selector"}
	}
	if _, err := entry.Compile(index); err != nil {
		var configErr *ConfigError
		if errors.As(err, &configErr) {
			return Exception{}, &ConfigError{Kind: configErr.Kind, Field: configErr.Field}
		}
		return Exception{}, &ConfigError{Kind: ConfigErrorInvalidRule, Field: path}
	}
	return entry, nil
}
