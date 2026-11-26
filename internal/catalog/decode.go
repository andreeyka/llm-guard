package catalog

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"llm-guard/internal/domain"
	"reflect"
	"strings"

	"gopkg.in/yaml.v3"
)

// Document is the versioned structure shared by all catalog files.
type Document struct {
	Version int    `yaml:"version"`
	Rules   []Rule `yaml:"rules"`
}

const Version = 2

func Decode(name string, data []byte) ([]Rule, error) {
	rules, err := decode(data)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", name, err)
	}
	return rules, nil
}

func decode(data []byte) ([]Rule, error) {
	decoder := yaml.NewDecoder(bytes.NewReader(data))
	var doc, trailing yaml.Node
	if err := decoder.Decode(&doc); err != nil || len(doc.Content) != 1 ||
		!matchYAMLShape(doc.Content[0], reflect.TypeFor[Document]()) ||
		!errors.Is(decoder.Decode(&trailing), io.EOF) {
		return nil, &ConfigError{Kind: ConfigErrorInvalidYAML}
	}
	var catalog Document
	if err := doc.Decode(&catalog); err != nil {
		return nil, &ConfigError{Kind: ConfigErrorInvalidYAML}
	}
	if catalog.Version != Version {
		return nil, &ConfigError{Kind: ConfigErrorInvalidVersion}
	}
	if catalog.Rules == nil {
		return nil, &ConfigError{Kind: ConfigErrorInvalidRule}
	}
	seen := make(map[domain.RuleID]struct{}, len(catalog.Rules))
	for _, r := range catalog.Rules {
		if err := r.Validate(); err != nil {
			return nil, err
		}
		if _, exists := seen[r.ID]; exists {
			return nil, &ConfigError{Kind: ConfigErrorDuplicateRule, RuleID: r.ID}
		}
		seen[r.ID] = struct{}{}
	}
	return catalog.Rules, nil
}

// yaml.v3's typed decoder coerces some scalar kinds and drops null slice
// elements. Check the parsed node shape before those distinctions are lost.
func matchYAMLShape(node *yaml.Node, shape reflect.Type) bool {
	_, ok := shapeMismatch(node, shape, "")
	return ok
}

// shapeMismatch reports the path of the first node that does not fit shape,
// such as "layout.parts[1].hide.type", so the editor can point at the field.
func shapeMismatch(node *yaml.Node, shape reflect.Type, path string) (string, bool) {
	if shape.Kind() == reflect.Pointer {
		shape = shape.Elem()
	}
	if shape == reflect.TypeFor[Check]() {
		_, valid := checkNodeID(node)
		return path, valid
	}
	switch shape.Kind() {
	case reflect.Struct:
		if node.Kind != yaml.MappingNode || node.ShortTag() != "!!map" {
			return path, false
		}
		fields := make(map[string]reflect.Type)
		for _, field := range reflect.VisibleFields(shape) {
			name, _, _ := strings.Cut(field.Tag.Get("yaml"), ",")
			if field.IsExported() && name != "" && name != "-" {
				fields[name] = field.Type
			}
		}
		for i := 0; i < len(node.Content); i += 2 {
			key, value := node.Content[i], node.Content[i+1]
			at := joinField(path, key.Value)
			field, exists := fields[key.Value]
			if !exists || key.Kind != yaml.ScalarNode || key.ShortTag() != "!!str" {
				return at, false
			}
			if p, ok := shapeMismatch(value, field, at); !ok {
				return p, false
			}
			delete(fields, key.Value)
		}
		return "", true
	case reflect.Map:
		if node.ShortTag() != "!!map" || shape.Key().Kind() != reflect.String {
			return path, false
		}
		seen := map[string]bool{}
		for i := 0; i < len(node.Content); i += 2 {
			k := node.Content[i]
			at := joinField(path, k.Value)
			if k.ShortTag() != "!!str" || seen[k.Value] {
				return at, false
			}
			if p, ok := shapeMismatch(node.Content[i+1], shape.Elem(), at); !ok {
				return p, false
			}
			seen[k.Value] = true
		}
		return "", true
	case reflect.Slice:
		if node.Kind != yaml.SequenceNode || node.ShortTag() != "!!seq" {
			return path, false
		}
		for i, item := range node.Content {
			if p, ok := shapeMismatch(item, shape.Elem(), fmt.Sprintf("%s[%d]", path, i)); !ok {
				return p, false
			}
		}
		return "", true
	case reflect.String:
		return path, node.Kind == yaml.ScalarNode && node.ShortTag() == "!!str"
	case reflect.Bool:
		return path, node.Kind == yaml.ScalarNode && node.ShortTag() == "!!bool"
	case reflect.Int:
		return path, node.Kind == yaml.ScalarNode && node.ShortTag() == "!!int"
	case reflect.Float32, reflect.Float64:
		return path, node.Kind == yaml.ScalarNode && (node.ShortTag() == "!!int" || node.ShortTag() == "!!float")
	default:
		return path, false
	}
}

func joinField(path, key string) string {
	if path == "" {
		return key
	}
	return path + "." + key
}

func applyOverlay(data []byte, base *Catalog, index map[domain.RuleID]int, changed map[domain.RuleID]string, file string) error {
	var doc, extra yaml.Node
	d := yaml.NewDecoder(bytes.NewReader(data))
	if err := d.Decode(&doc); err != nil || len(doc.Content) != 1 || !errors.Is(d.Decode(&extra), io.EOF) {
		return &ConfigError{Kind: ConfigErrorInvalidYAML}
	}
	root := doc.Content[0]
	if root.Kind != yaml.MappingNode || len(root.Content) != 4 {
		return &ConfigError{Kind: ConfigErrorInvalidYAML}
	}
	var rules *yaml.Node
	versionOK := false
	for i := 0; i < len(root.Content); i += 2 {
		v := root.Content[i+1]
		switch root.Content[i].Value {
		case "version":
			versionOK = v.ShortTag() == "!!int" && v.Value == "2"
		case "rules":
			rules = v
		}
	}
	if !versionOK || rules == nil || rules.ShortTag() != "!!seq" {
		return &ConfigError{Kind: ConfigErrorInvalidYAML}
	}
	for _, node := range rules.Content {
		if node.Kind != yaml.MappingNode {
			return &ConfigError{Kind: ConfigErrorInvalidRule}
		}
		clean := *node
		clean.Content = nil
		override := false
		for i := 0; i < len(node.Content); i += 2 {
			key, val := node.Content[i], node.Content[i+1]
			if key.Value == "override" {
				if override || val.ShortTag() != "!!bool" || val.Value != "true" {
					return &ConfigError{Kind: ConfigErrorInvalidRule}
				}
				override = true
			} else {
				clean.Content = append(clean.Content, key, val)
			}
		}
		var rule Rule
		if !matchYAMLShape(&clean, reflect.TypeFor[Rule]()) || clean.Decode(&rule) != nil || rule.ID == "" {
			return &ConfigError{Kind: ConfigErrorInvalidRule, RuleID: rule.ID}
		}
		at, exists := index[rule.ID]
		if changed[rule.ID] != "" || override != exists {
			return &ConfigError{Kind: ConfigErrorDuplicateRule, RuleID: rule.ID}
		}
		changed[rule.ID] = file
		if override && rule.Action == domain.Disabled && len(clean.Content) == 4 {
			base.Rules[at].Action = domain.Disabled
			continue
		}
		if err := rule.Validate(); err != nil {
			return err
		}
		if override {
			base.Rules[at] = rule
		} else {
			index[rule.ID] = len(base.Rules)
			base.Rules = append(base.Rules, rule)
		}
	}
	return nil
}

// DecodeRule reads one rule written as a YAML (or JSON) mapping, the way the
// console editor sends it. The overlay key "override" is not accepted here:
// whoever stores the rule decides it.
func DecodeRule(data []byte) (Rule, error) {
	decoder := yaml.NewDecoder(bytes.NewReader(data))
	var doc, trailing yaml.Node
	if err := decoder.Decode(&doc); err != nil {
		e := &ConfigError{Kind: ConfigErrorInvalidYAML}
		var typeErr *yaml.TypeError
		if !errors.As(err, &typeErr) {
			e.Detail = strings.TrimPrefix(err.Error(), "yaml: ")
		}
		return Rule{}, e
	}
	if len(doc.Content) != 1 || doc.Content[0].Kind != yaml.MappingNode || !errors.Is(decoder.Decode(&trailing), io.EOF) {
		return Rule{}, &ConfigError{Kind: ConfigErrorInvalidYAML, Detail: "expected a single rule mapping"}
	}
	node := doc.Content[0]
	var id string
	for i := 0; i+1 < len(node.Content); i += 2 {
		if node.Content[i].Value == "id" {
			id = node.Content[i+1].Value
		}
	}
	if path, ok := shapeMismatch(node, reflect.TypeFor[Rule](), ""); !ok {
		return Rule{}, &ConfigError{Kind: ConfigErrorInvalidRule, RuleID: domain.RuleID(id), Field: path, Detail: "unknown field or wrong value type"}
	}
	var rule Rule
	if err := node.Decode(&rule); err != nil {
		return Rule{}, &ConfigError{Kind: ConfigErrorInvalidRule, RuleID: domain.RuleID(id)}
	}
	if err := rule.Validate(); err != nil {
		return Rule{}, err
	}
	return rule, nil
}
