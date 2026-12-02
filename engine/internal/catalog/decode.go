package catalog

import (
	"bytes"
	"errors"
	"fmt"
	"github.com/andreeyka/llm-guard/engine/internal/domain"
	"io"
	"reflect"
	"regexp"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// Document holds a versioned set of complete rule definitions and the
// wordlists they refer to.
type Document struct {
	Version   int                 `yaml:"version" json:"version"`
	Wordlists map[string][]string `yaml:"wordlists,omitempty" json:"wordlists,omitempty"`
	Rules     []Rule              `yaml:"rules" json:"rules"`
}

// Version is the current schema version of a rule file. Version 2 files,
// written before tiers, priorities and wordlists, load unchanged.
const Version = 3

// supportedVersion reports whether a rule file of this version loads.
func supportedVersion(v int) bool { return v == 2 || v == Version }

// Decode reads one document and returns its rules with their wordlist
// references expanded from the document's own wordlists.
func Decode(name string, data []byte) ([]Rule, error) {
	doc, err := decode(data)
	if err == nil {
		for i, r := range doc.Rules {
			if doc.Rules[i], err = ExpandWordlists(r, doc.Wordlists); err != nil {
				break
			}
		}
	}
	if err != nil {
		return nil, &LayerError{File: name, Err: err}
	}
	return doc.Rules, nil
}

// DecodeStrictDocument reads one YAML document and preserves the distinction
// between scalar types before yaml.v3 can coerce them during assignment.
func DecodeStrictDocument[T any](data []byte, out *T) error {
	decoder := yaml.NewDecoder(bytes.NewReader(data))
	var doc, trailing yaml.Node
	if err := decoder.Decode(&doc); err != nil || len(doc.Content) != 1 || !errors.Is(decoder.Decode(&trailing), io.EOF) {
		return &ConfigError{Kind: ConfigErrorInvalidYAML}
	}
	if field, ok := shapeMismatch(doc.Content[0], reflect.TypeFor[T](), ""); !ok {
		return &ConfigError{Kind: ConfigErrorInvalidYAML, Field: field}
	}
	if err := doc.Decode(out); err != nil {
		return &ConfigError{Kind: ConfigErrorInvalidYAML}
	}
	return nil
}

func decode(data []byte) (Document, error) {
	var catalog Document
	if err := DecodeStrictDocument(data, &catalog); err != nil {
		return Document{}, err
	}
	if !supportedVersion(catalog.Version) {
		return Document{}, &ConfigError{Kind: ConfigErrorInvalidVersion}
	}
	if catalog.Rules == nil {
		return Document{}, &ConfigError{Kind: ConfigErrorInvalidRule}
	}
	if err := validateWordlists(catalog.Wordlists); err != nil {
		return Document{}, err
	}
	seen := make(map[domain.RuleID]struct{}, len(catalog.Rules))
	for _, r := range catalog.Rules {
		if err := r.Validate(); err != nil {
			return Document{}, err
		}
		if _, exists := seen[r.ID]; exists {
			return Document{}, &ConfigError{Kind: ConfigErrorDuplicateRule, RuleID: r.ID}
		}
		seen[r.ID] = struct{}{}
	}
	return catalog, nil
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

// legacyKeys are accepted in project files for compatibility and ignored.
var legacyKeys = map[string]bool{"origin": true}

type overlayEntry struct {
	ID       domain.RuleID
	Override bool
	Expires  *time.Time
	// Fields is the rule mapping without the overlay key and legacy keys.
	Fields *yaml.Node
}

// overlay is one decoded project layer.
type overlay struct {
	entries    []overlayEntry
	exceptions []Exception
	wordlists  map[string][]string
}

func decodeOverlay(data []byte, console bool) (overlay, error) {
	entries, exceptions, wordlists, err := decodeOverlayParts(data, console)
	return overlay{entries, exceptions, wordlists}, err
}

func decodeOverlayParts(data []byte, console bool) ([]overlayEntry, []Exception, map[string][]string, error) {
	var doc, extra yaml.Node
	d := yaml.NewDecoder(bytes.NewReader(data))
	if err := d.Decode(&doc); err != nil {
		if console && errors.Is(err, io.EOF) {
			return nil, nil, nil, nil
		}
		return nil, nil, nil, &ConfigError{Kind: ConfigErrorInvalidYAML, Detail: strings.TrimPrefix(err.Error(), "yaml: ")}
	}
	if len(doc.Content) != 1 || !errors.Is(d.Decode(&extra), io.EOF) {
		return nil, nil, nil, &ConfigError{Kind: ConfigErrorInvalidYAML, Detail: "expected one YAML document"}
	}
	root := doc.Content[0]
	if root.Kind != yaml.MappingNode || root.ShortTag() != "!!map" {
		return nil, nil, nil, &ConfigError{Kind: ConfigErrorInvalidYAML, Detail: "expected a project layer mapping"}
	}
	fields := map[string]*yaml.Node{}
	for i := 0; i < len(root.Content); i += 2 {
		k, v := root.Content[i], root.Content[i+1]
		if k.ShortTag() != "!!str" || fields[k.Value] != nil || (k.Value != "version" && k.Value != "rules" && k.Value != "exceptions" && k.Value != "wordlists") {
			return nil, nil, nil, &ConfigError{Kind: ConfigErrorInvalidYAML, Field: k.Value, Detail: "unknown or duplicate layer field"}
		}
		fields[k.Value] = v
	}
	if v := fields["version"]; v == nil || v.ShortTag() != "!!int" || v.Value != "2" && v.Value != "3" {
		return nil, nil, nil, &ConfigError{Kind: ConfigErrorInvalidVersion, Field: "version"}
	}
	var exceptions []Exception
	var err error
	if node := fields["exceptions"]; node != nil {
		if exceptions, err = decodeExceptions(node); err != nil {
			return nil, nil, nil, err
		}
	}
	var wordlists map[string][]string
	if node := fields["wordlists"]; node != nil {
		if path, ok := shapeMismatch(node, reflect.TypeFor[map[string][]string](), "wordlists"); !ok {
			return nil, nil, nil, &ConfigError{Kind: ConfigErrorInvalidYAML, Field: path, Detail: "expected lists of strings"}
		}
		if err := node.Decode(&wordlists); err != nil {
			return nil, nil, nil, &ConfigError{Kind: ConfigErrorInvalidYAML, Field: "wordlists"}
		}
		if err := validateWordlists(wordlists); err != nil {
			return nil, nil, nil, err
		}
	}
	rules := fields["rules"]
	if rules == nil && (fields["exceptions"] != nil || fields["wordlists"] != nil) {
		return nil, exceptions, wordlists, nil
	}
	if rules == nil || rules.Kind != yaml.SequenceNode || rules.ShortTag() != "!!seq" {
		return nil, nil, nil, &ConfigError{Kind: ConfigErrorInvalidYAML, Field: "rules"}
	}
	entries, err := decodeOverlayRules(rules, console)
	return entries, exceptions, wordlists, err
}

func decodeOverlayRules(rules *yaml.Node, console bool) ([]overlayEntry, error) {
	out := make([]overlayEntry, 0, len(rules.Content))
	for i, node := range rules.Content {
		if node.Kind != yaml.MappingNode {
			return nil, &ConfigError{Kind: ConfigErrorInvalidRule, Field: fmt.Sprintf("rules[%d]", i)}
		}
		e := overlayEntry{Fields: &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}}
		values := make(map[string]*yaml.Node, len(node.Content)/2)
		for j := 0; j+1 < len(node.Content); j += 2 {
			key, val := node.Content[j], node.Content[j+1]
			if key.ShortTag() != "!!str" || values[key.Value] != nil {
				return nil, &ConfigError{Kind: ConfigErrorInvalidRule, RuleID: entryID(node), Field: key.Value, Detail: "expected a unique string key"}
			}
			values[key.Value] = val
			switch {
			case key.Value == "expires" || key.Value == "restore_action":
				if !console {
					return nil, &ConfigError{Kind: ConfigErrorInvalidRule, RuleID: entryID(node), Field: key.Value, Detail: "only allowed in the console rules file"}
				}
			case key.Value == "override":
				if e.Override || val.ShortTag() != "!!bool" || val.Value != "true" {
					return nil, &ConfigError{Kind: ConfigErrorInvalidRule, RuleID: entryID(node), Field: "override"}
				}
				e.Override = true
			case legacyKeys[key.Value]:
			default:
				if key.Value == "id" {
					e.ID = domain.RuleID(val.Value)
				}
				e.Fields.Content = append(e.Fields.Content, key, val)
			}
		}
		if e.ID == "" {
			return nil, &ConfigError{Kind: ConfigErrorInvalidRule, Field: fmt.Sprintf("rules[%d].id", i)}
		}
		if console {
			var err error
			e.Expires, err = entryExpiry(e, values)
			if err != nil {
				return nil, err
			}
		}
		out = append(out, e)
	}
	return out, nil
}

// time.Parse also accepts single-digit hours, comma fractions, and zone
// offsets outside the RFC3339 range. Check the wire format before parsing.
var rfc3339Format = regexp.MustCompile(`^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]+)?(Z|[+-]([01][0-9]|2[0-3]):[0-5][0-9])$`)

func entryExpiry(e overlayEntry, values map[string]*yaml.Node) (*time.Time, error) {
	invalid := func(field, detail string) error {
		return &ConfigError{Kind: ConfigErrorInvalidRule, RuleID: e.ID, Field: field, Detail: detail}
	}
	expires, restore := values["expires"], values["restore_action"]
	if restore != nil && expires == nil {
		return nil, invalid("restore_action", "requires a temporary switch")
	}
	if expires == nil {
		return nil, nil
	}
	if expires.Kind != yaml.ScalarNode || (expires.ShortTag() != "!!str" && expires.ShortTag() != "!!timestamp") || !rfc3339Format.MatchString(expires.Value) {
		return nil, invalid("expires", "expected an RFC3339 timestamp")
	}
	deadline, err := time.Parse(time.RFC3339Nano, expires.Value)
	if err != nil {
		return nil, invalid("expires", "expected an RFC3339 timestamp")
	}
	action := values["action"]
	if action == nil || action.ShortTag() != "!!str" || (action.Value != string(domain.Disabled) && action.Value != string(domain.Observe)) {
		return nil, invalid("action", "expires requires disabled or observe")
	}
	if !e.Override && restore == nil {
		return nil, invalid("restore_action", "expected the saved action of the console-created rule")
	}
	if restore != nil && (restore.ShortTag() != "!!str" || domain.RuleAction(restore.Value).Validate() != nil) {
		return nil, invalid("restore_action", "expected the saved console action")
	}
	return &deadline, nil
}

func entryID(n *yaml.Node) domain.RuleID {
	for i := 0; i+1 < len(n.Content); i += 2 {
		if n.Content[i].Value == "id" {
			return domain.RuleID(n.Content[i+1].Value)
		}
	}
	return ""
}

// validateFields checks the types and names of the fields present in either
// a complete definition or a patch awaiting its lower-layer rule.
func validateFields(node *yaml.Node) error {
	if path, ok := shapeMismatch(node, reflect.TypeFor[Rule](), ""); !ok {
		return &ConfigError{Kind: ConfigErrorInvalidRule, RuleID: entryID(node), Field: path, Detail: "unknown field or wrong value type"}
	}
	return nil
}

// decodeRuleNode decodes a complete rule mapping strictly and validates it.
func decodeRuleNode(node *yaml.Node) (Rule, error) {
	id := entryID(node)
	if err := validateFields(node); err != nil {
		return Rule{}, err
	}
	var rule Rule
	if err := node.Decode(&rule); err != nil {
		return Rule{}, &ConfigError{Kind: ConfigErrorInvalidRule, RuleID: id}
	}
	if e := rule.Examples; e != nil && len(e.Match) == 0 && len(e.Skip) == 0 {
		rule.Examples = nil
	}
	if err := rule.Validate(); err != nil {
		return Rule{}, err
	}
	return rule, nil
}

// ruleNode encodes a rule as a YAML mapping.
func ruleNode(r Rule) (*yaml.Node, error) {
	var n yaml.Node
	if err := n.Encode(r); err != nil {
		return nil, err
	}
	if n.Kind != yaml.MappingNode {
		return nil, errors.New("rule did not encode as a mapping")
	}
	return &n, nil
}

// Patch replaces the top-level fields of base listed in fields. A field set
// to an empty value, such as flags: [], clears it.
func Patch(base Rule, fields *yaml.Node) (Rule, error) {
	merged, err := ruleNode(base)
	if err != nil {
		return Rule{}, err
	}
	for i := 0; i+1 < len(fields.Content); i += 2 {
		key, val := fields.Content[i], fields.Content[i+1]
		if key.Value == "id" {
			if val.Value != string(base.ID) {
				return Rule{}, &ConfigError{Kind: ConfigErrorInvalidRule, RuleID: base.ID, Field: "id"}
			}
			continue
		}
		replaced := false
		for j := 0; j+1 < len(merged.Content); j += 2 {
			if merged.Content[j].Value == key.Value {
				merged.Content[j+1], replaced = val, true
			}
		}
		if !replaced {
			merged.Content = append(merged.Content, key, val)
		}
	}
	return decodeRuleNode(merged)
}

// Diff lists the top-level fields in which next differs from base, as the
// patch Patch(base, patch) == next. A field base has and next lacks is
// written with an empty value. Diff returns an empty mapping for equal rules.
func Diff(base, next Rule) (*yaml.Node, error) {
	b, err := ruleNode(base)
	if err != nil {
		return nil, err
	}
	n, err := ruleNode(next)
	if err != nil {
		return nil, err
	}
	value := func(m *yaml.Node, key string) *yaml.Node {
		for i := 0; i+1 < len(m.Content); i += 2 {
			if m.Content[i].Value == key {
				return m.Content[i+1]
			}
		}
		return nil
	}
	same := func(x, y *yaml.Node) bool {
		bx, ex := yaml.Marshal(x)
		by, ey := yaml.Marshal(y)
		return ex == nil && ey == nil && bytes.Equal(bx, by)
	}
	out := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
	for i := 0; i+1 < len(n.Content); i += 2 {
		key := n.Content[i]
		if key.Value == "id" {
			continue
		}
		if old := value(b, key.Value); old == nil || !same(old, n.Content[i+1]) {
			out.Content = append(out.Content, key, n.Content[i+1])
		}
	}
	for i := 0; i+1 < len(b.Content); i += 2 {
		key, old := b.Content[i], b.Content[i+1]
		if value(n, key.Value) != nil {
			continue
		}
		var empty *yaml.Node
		switch {
		case old.Kind == yaml.SequenceNode:
			empty = &yaml.Node{Kind: yaml.SequenceNode, Tag: "!!seq", Style: yaml.FlowStyle}
		case old.Kind == yaml.ScalarNode && old.ShortTag() == "!!str":
			empty = &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: "", Style: yaml.DoubleQuotedStyle}
		case old.Kind == yaml.ScalarNode && (old.ShortTag() == "!!int" || old.ShortTag() == "!!float"):
			empty = &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!int", Value: "0"}
		default:
			// Mappings such as examples clear to an empty mapping.
			empty = &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map", Style: yaml.FlowStyle}
		}
		out.Content = append(out.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: key.Value}, empty)
	}
	return out, nil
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
	clean := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
	for i := 0; i+1 < len(node.Content); i += 2 {
		if !legacyKeys[node.Content[i].Value] {
			clean.Content = append(clean.Content, node.Content[i], node.Content[i+1])
		}
	}
	return decodeRuleNode(clean)
}
