// Package ruleset implements external rule-sets for the console control
// plane, in the style of sing-box rule-sets: a rule-set is a signed,
// self-contained `.lgr` artifact (canonical JSON) published at a URL or kept
// in a local file, described by an optional `manifest.json` catalog, cached
// on disk by content address and promoted explicitly (or automatically) from
// "available" to "current" with a one-step rollback.
//
// Loading is strictly fail-closed: a subscription that cannot produce a
// verified artifact (from the cache or, on a cold start, from its source)
// makes Load return an error. It never degrades to an empty rule list.
//
// Rule entries are kept as raw JSON objects so the package does not pin the
// engine's rule schema: ToEngineLayerYAML renders them unchanged into a
// `version: 3` rule layer that the engine validates when it compiles.
package ruleset

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"

	"gopkg.in/yaml.v3"
)

// FormatVersion is the only `.lgr` and manifest format this package reads.
const FormatVersion = 1

// Size limits of downloaded and local inputs.
const (
	MaxArtifactBytes  = 16 << 20 // 16 MiB
	MaxSignatureBytes = 1024
	MaxManifestBytes  = 4 << 20
)

// EngineRuleVersion is the rule-file schema version of rendered layers.
const EngineRuleVersion = 3

// Group categories and default actions.
const (
	CategorySecrets = "SECRETS"
	CategoryPII     = "PII"
	CategoryMixed   = "MIXED"

	ActionEnforce  = "enforce"
	ActionObserve  = "observe"
	ActionDisabled = "disabled"
)

var (
	idPattern       = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,63}$`)
	wordlistPattern = regexp.MustCompile(`^[a-z][a-z0-9_]{0,63}$`)
)

// ValidID reports whether id is a valid rule-set, group or subscription ID.
func ValidID(id string) bool { return idPattern.MatchString(id) }

// GroupMeta describes a rule group shipped by a rule-set.
type GroupMeta struct {
	ID            string `json:"id" yaml:"id"`
	Title         string `json:"title" yaml:"title"`
	Description   string `json:"description,omitempty" yaml:"description,omitempty"`
	Category      string `json:"category" yaml:"category"`                                 // "SECRETS" | "PII" | "MIXED"
	DefaultAction string `json:"default_action,omitempty" yaml:"default_action,omitempty"` // "enforce" | "observe" | "disabled"
}

// Artifact is the decoded `.lgr` rule-set.
type Artifact struct {
	Format           int                 `json:"format" yaml:"format"`
	ID               string              `json:"id" yaml:"id"`
	Name             string              `json:"name" yaml:"name"`
	Version          string              `json:"version" yaml:"version"`
	Description      string              `json:"description,omitempty" yaml:"description,omitempty"`
	MinEngineVersion string              `json:"min_engine_version,omitempty" yaml:"min_engine_version,omitempty"`
	Wordlists        map[string][]string `json:"wordlists,omitempty" yaml:"wordlists,omitempty"`
	Groups           []GroupMeta         `json:"groups,omitempty" yaml:"groups,omitempty"`
	Rules            []json.RawMessage   `json:"rules" yaml:"rules"`
	Exceptions       []json.RawMessage   `json:"exceptions,omitempty" yaml:"exceptions,omitempty"`
}

// RuleSummary is the display metadata of one rule entry.
type RuleSummary struct {
	ID          string   `json:"id"`
	Group       string   `json:"group,omitempty"`
	Title       string   `json:"title,omitempty"`
	Description string   `json:"description,omitempty"`
	Category    string   `json:"category,omitempty"`
	Action      string   `json:"action,omitempty"`
	Tier        string   `json:"tier,omitempty"`
	Tags        []string `json:"tags,omitempty"`
}

// ErrInvalidArtifact marks every artifact decoding or validation failure.
var ErrInvalidArtifact = errors.New("invalid rule-set artifact")

func invalidf(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrInvalidArtifact, fmt.Sprintf(format, args...))
}

// Digest returns the lowercase hex SHA-256 of data: the content address of
// an artifact in the cache and in manifest entries.
func Digest(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// Decode strictly reads one `.lgr` artifact: a single JSON object without
// unknown fields, within MaxArtifactBytes, that passes Validate.
func Decode(data []byte) (Artifact, error) {
	if len(data) > MaxArtifactBytes {
		return Artifact{}, invalidf("artifact exceeds %d bytes", MaxArtifactBytes)
	}
	if !utf8.Valid(data) {
		return Artifact{}, invalidf("artifact is not valid UTF-8")
	}
	var a Artifact
	if err := strictJSON(data, &a); err != nil {
		return Artifact{}, invalidf("%v", err)
	}
	if err := a.Validate(); err != nil {
		return Artifact{}, err
	}
	return a, nil
}

// strictJSON decodes exactly one JSON value without unknown fields.
func strictJSON(data []byte, out any) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	dec.UseNumber()
	if err := dec.Decode(out); err != nil {
		return err
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return errors.New("trailing data after JSON document")
	}
	return nil
}

// Encode validates a and renders its canonical form: compact JSON with
// sorted object keys inside every rule and exception, no HTML escaping and a
// trailing newline. Encoding a decoded artifact is stable, so publishers sign
// Encode's output and the digest of a re-encoded artifact does not drift.
func Encode(a Artifact) ([]byte, error) {
	if err := a.Validate(); err != nil {
		return nil, err
	}
	c := a
	c.Rules = make([]json.RawMessage, len(a.Rules))
	for i, raw := range a.Rules {
		canonical, err := canonicalJSON(raw)
		if err != nil {
			return nil, invalidf("rules[%d]: %v", i, err)
		}
		c.Rules[i] = canonical
	}
	if a.Exceptions != nil {
		c.Exceptions = make([]json.RawMessage, len(a.Exceptions))
		for i, raw := range a.Exceptions {
			canonical, err := canonicalJSON(raw)
			if err != nil {
				return nil, invalidf("exceptions[%d]: %v", i, err)
			}
			c.Exceptions[i] = canonical
		}
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(c); err != nil {
		return nil, invalidf("%v", err)
	}
	if buf.Len() > MaxArtifactBytes {
		return nil, invalidf("artifact exceeds %d bytes", MaxArtifactBytes)
	}
	return buf.Bytes(), nil
}

// canonicalJSON re-encodes one JSON value with sorted keys, preserving
// numbers exactly.
func canonicalJSON(raw json.RawMessage) (json.RawMessage, error) {
	var v any
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := dec.Decode(&v); err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return json.RawMessage(bytes.TrimRight(buf.Bytes(), "\n")), nil
}

// Validate checks the artifact envelope and the shape of its entries. The
// engine validates rule semantics when the rendered layer is compiled.
func (a Artifact) Validate() error {
	switch {
	case a.Format != FormatVersion:
		return invalidf("format %d is not supported (want %d)", a.Format, FormatVersion)
	case !idPattern.MatchString(a.ID):
		return invalidf("id %q must match %s", a.ID, idPattern)
	case strings.TrimSpace(a.Version) == "" || len(a.Version) > 64 || strings.ContainsAny(a.Version, "/\\@ \t\r\n"):
		return invalidf("version %q is empty or contains a reserved character", a.Version)
	case strings.TrimSpace(a.Name) == "" || len(a.Name) > 200:
		return invalidf("name is empty or longer than 200 bytes")
	case a.Rules == nil:
		return invalidf("rules is missing")
	}
	for name, words := range a.Wordlists {
		if !wordlistPattern.MatchString(name) {
			return invalidf("wordlist name %q must match %s", name, wordlistPattern)
		}
		if len(words) == 0 {
			return invalidf("wordlist %q is empty", name)
		}
		for i, w := range words {
			if strings.TrimSpace(w) == "" {
				return invalidf("wordlists.%s[%d] is blank", name, i)
			}
		}
	}
	groups := make(map[string]bool, len(a.Groups))
	for i, g := range a.Groups {
		switch {
		case !idPattern.MatchString(g.ID):
			return invalidf("groups[%d].id %q must match %s", i, g.ID, idPattern)
		case groups[g.ID]:
			return invalidf("groups[%d].id %q is duplicated", i, g.ID)
		case strings.TrimSpace(g.Title) == "":
			return invalidf("groups[%d].title is empty", i)
		case g.Category != CategorySecrets && g.Category != CategoryPII && g.Category != CategoryMixed:
			return invalidf("groups[%d].category %q is not SECRETS, PII or MIXED", i, g.Category)
		case g.DefaultAction != "" && !ValidAction(g.DefaultAction):
			return invalidf("groups[%d].default_action %q is not enforce, observe or disabled", i, g.DefaultAction)
		}
		groups[g.ID] = true
	}
	ids := make(map[string]bool, len(a.Rules))
	for i, raw := range a.Rules {
		meta, err := ExtractRuleMeta(raw)
		if err != nil {
			return invalidf("rules[%d]: %v", i, err)
		}
		if ids[meta.ID] {
			return invalidf("rules[%d].id %q is duplicated", i, meta.ID)
		}
		ids[meta.ID] = true
		if meta.Group != "" && len(a.Groups) > 0 && !groups[meta.Group] {
			return invalidf("rules[%d].group %q is not declared in groups", i, meta.Group)
		}
	}
	for i, raw := range a.Exceptions {
		if err := validateException(raw); err != nil {
			return invalidf("exceptions[%d]: %v", i, err)
		}
	}
	return nil
}

// ValidAction reports whether action is enforce, observe or disabled.
func ValidAction(action string) bool {
	return action == ActionEnforce || action == ActionObserve || action == ActionDisabled
}

func validateException(raw json.RawMessage) error {
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil || fields == nil {
		return errors.New("exception must be a JSON object")
	}
	value, err := optionalString(fields, "value")
	if err != nil {
		return err
	}
	pattern, err := optionalString(fields, "pattern")
	if err != nil {
		return err
	}
	if (value == "") == (pattern == "") {
		return errors.New("exactly one of value or pattern is required")
	}
	if pattern != "" {
		if _, err := regexp.Compile(pattern); err != nil {
			return fmt.Errorf("pattern: %v", err)
		}
	}
	return nil
}

func optionalString(fields map[string]json.RawMessage, key string) (string, error) {
	raw, ok := fields[key]
	if !ok {
		return "", nil
	}
	var s string
	if err := json.Unmarshal(raw, &s); err != nil {
		return "", fmt.Errorf("%s must be a string", key)
	}
	return s, nil
}

// ExtractRuleMeta reads the display metadata of one rule entry. The entry
// must be a JSON object with a non-empty string id; `tier` may be a string
// or a number.
func ExtractRuleMeta(raw json.RawMessage) (RuleSummary, error) {
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil || fields == nil {
		return RuleSummary{}, errors.New("rule must be a JSON object")
	}
	var s RuleSummary
	var err error
	for key, dst := range map[string]*string{
		"id": &s.ID, "group": &s.Group, "title": &s.Title, "description": &s.Description,
		"category": &s.Category, "action": &s.Action,
	} {
		if *dst, err = optionalString(fields, key); err != nil {
			return RuleSummary{}, err
		}
	}
	if strings.TrimSpace(s.ID) == "" {
		return RuleSummary{}, errors.New("rule id is missing")
	}
	if tier, ok := fields["tier"]; ok {
		var str string
		if json.Unmarshal(tier, &str) == nil {
			s.Tier = str
		} else {
			var n json.Number
			if err := json.Unmarshal(tier, &n); err != nil {
				return RuleSummary{}, errors.New("tier must be a string or a number")
			}
			s.Tier = n.String()
		}
	}
	if tags, ok := fields["tags"]; ok {
		if err := json.Unmarshal(tags, &s.Tags); err != nil {
			return RuleSummary{}, errors.New("tags must be a list of strings")
		}
	}
	return s, nil
}

// Summaries returns the metadata of every rule in artifact order.
func (a Artifact) Summaries() []RuleSummary {
	out := make([]RuleSummary, 0, len(a.Rules))
	for _, raw := range a.Rules {
		if s, err := ExtractRuleMeta(raw); err == nil {
			out = append(out, s)
		}
	}
	return out
}

// LayerName is the engine layer name of an artifact: "<id>@<version>.yaml".
func LayerName(a Artifact) string { return a.ID + "@" + a.Version + ".yaml" }

// ToEngineLayerYAML renders the artifact as a `version: 3` rule document
// (version, wordlists, rules, exceptions) for
// engine.Layer{Name: LayerName(a), YAML: ...}. Rule keys keep a stable order:
// id first, then the descriptive keys, then the remaining keys sorted.
func ToEngineLayerYAML(a Artifact) ([]byte, error) {
	if err := a.Validate(); err != nil {
		return nil, err
	}
	doc := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
	add := func(key string, value *yaml.Node) {
		doc.Content = append(doc.Content, scalarNode(key), value)
	}
	version := &yaml.Node{}
	if err := version.Encode(EngineRuleVersion); err != nil {
		return nil, err
	}
	add("version", version)
	if len(a.Wordlists) > 0 {
		names := make([]string, 0, len(a.Wordlists))
		for name := range a.Wordlists {
			names = append(names, name)
		}
		slices.Sort(names)
		lists := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
		for _, name := range names {
			words := &yaml.Node{}
			if err := words.Encode(a.Wordlists[name]); err != nil {
				return nil, err
			}
			lists.Content = append(lists.Content, scalarNode(name), words)
		}
		add("wordlists", lists)
	}
	rules, err := rawListNode(a.Rules)
	if err != nil {
		return nil, invalidf("rules: %v", err)
	}
	add("rules", rules)
	if len(a.Exceptions) > 0 {
		exceptions, err := rawListNode(a.Exceptions)
		if err != nil {
			return nil, invalidf("exceptions: %v", err)
		}
		add("exceptions", exceptions)
	}
	var buf bytes.Buffer
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	if err := enc.Encode(&yaml.Node{Kind: yaml.DocumentNode, Content: []*yaml.Node{doc}}); err != nil {
		return nil, err
	}
	if err := enc.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// leadingKeys are emitted first, in this order, in every rendered mapping.
var leadingKeys = []string{"id", "group", "title", "description", "category", "action", "tier", "priority", "tags"}

func rawListNode(items []json.RawMessage) (*yaml.Node, error) {
	list := &yaml.Node{Kind: yaml.SequenceNode, Tag: "!!seq"}
	for i, raw := range items {
		var v any
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.UseNumber()
		if err := dec.Decode(&v); err != nil {
			return nil, fmt.Errorf("[%d]: %v", i, err)
		}
		node, err := JSONValueToYAML(v)
		if err != nil {
			return nil, fmt.Errorf("[%d]: %v", i, err)
		}
		list.Content = append(list.Content, node)
	}
	return list, nil
}

// JSONValueToYAML converts a value decoded from JSON (with UseNumber) into a
// YAML node, preserving integers exactly and ordering mapping keys with
// leadingKeys first and the rest sorted.
func JSONValueToYAML(v any) (*yaml.Node, error) {
	switch t := v.(type) {
	case map[string]any:
		node := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
		keys := make([]string, 0, len(t))
		for k := range t {
			keys = append(keys, k)
		}
		slices.SortFunc(keys, func(a, b string) int {
			ia, ib := slices.Index(leadingKeys, a), slices.Index(leadingKeys, b)
			switch {
			case ia >= 0 && ib >= 0:
				return ia - ib
			case ia >= 0:
				return -1
			case ib >= 0:
				return 1
			}
			return strings.Compare(a, b)
		})
		for _, k := range keys {
			child, err := JSONValueToYAML(t[k])
			if err != nil {
				return nil, err
			}
			node.Content = append(node.Content, scalarNode(k), child)
		}
		return node, nil
	case []any:
		node := &yaml.Node{Kind: yaml.SequenceNode, Tag: "!!seq"}
		for _, item := range t {
			child, err := JSONValueToYAML(item)
			if err != nil {
				return nil, err
			}
			node.Content = append(node.Content, child)
		}
		return node, nil
	case json.Number:
		if i, err := t.Int64(); err == nil {
			return encodeNode(i)
		}
		f, err := t.Float64()
		if err != nil {
			return nil, err
		}
		return encodeNode(f)
	default:
		return encodeNode(t)
	}
}

func encodeNode(v any) (*yaml.Node, error) {
	node := &yaml.Node{}
	if err := node.Encode(v); err != nil {
		return nil, err
	}
	return node, nil
}

func scalarNode(s string) *yaml.Node {
	return &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: s}
}
