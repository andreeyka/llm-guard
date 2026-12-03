// Package ruleset implements external YAML rule-sets for the console control
// plane: a rule-set is a YAML document (or a local directory of YAML files)
// fetched from a remote HTTPS URL (optionally authenticated via TokenEnv for
// private git repositories) or read from disk, cached by content address and
// promoted explicitly (or automatically) from "available" to "current" with a
// one-step rollback.
//
// Loading is strictly fail-closed: a subscription that cannot produce a valid
// YAML rule-set (from the cache or, on a cold start, from its source) makes
// Load return an error. It never degrades to an empty rule list.
//
// Rule entries are kept internally as canonical JSON objects so the package
// does not pin the engine's rule schema: ToEngineLayerYAML renders them
// unchanged into a `version: 4` rule layer that the engine compiles into
// memory.
package ruleset

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"gopkg.in/yaml.v3"
)

// FormatVersion is the only rule-set envelope format this package reads.
const FormatVersion = 1

// Size limits of downloaded and local inputs.
const (
	MaxArtifactBytes = 16 << 20 // 16 MiB
	MaxManifestBytes = 4 << 20
)

// EngineRuleVersion is the rule-file schema version of rendered layers.
const EngineRuleVersion = 4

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
	datasetPattern  = regexp.MustCompile(`^[a-z0-9_-]{1,64}$`)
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

// Artifact is a decoded YAML rule-set ready to be rendered into an engine
// layer and compiled into memory.
type Artifact struct {
	Format           int                 `json:"format" yaml:"format"`
	ID               string              `json:"id" yaml:"id"`
	Name             string              `json:"name" yaml:"name"`
	Version          string              `json:"version" yaml:"version"`
	Description      string              `json:"description,omitempty" yaml:"description,omitempty"`
	MinEngineVersion string              `json:"min_engine_version,omitempty" yaml:"min_engine_version,omitempty"`
	Wordlists        map[string][]string `json:"wordlists,omitempty" yaml:"wordlists,omitempty"`
	// Datasets are the named tables of lexicon rules and alias pools
	// (engine/rules.Dataset), kept as JSON objects like rules.
	Datasets   map[string]json.RawMessage `json:"datasets,omitempty" yaml:"datasets,omitempty"`
	Groups     []GroupMeta                `json:"groups,omitempty" yaml:"groups,omitempty"`
	Rules      []json.RawMessage          `json:"rules" yaml:"rules"`
	Exceptions []json.RawMessage          `json:"exceptions,omitempty" yaml:"exceptions,omitempty"`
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
// a rule-set in the cache and in manifest entries.
func Digest(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// Decode strictly reads one YAML (or JSON) rule-set envelope (format: 1)
// without unknown fields, within MaxArtifactBytes, that passes Validate.
func Decode(data []byte) (Artifact, error) {
	root, err := parseYAMLMapping(data)
	if err != nil {
		return Artifact{}, err
	}
	return decodeEnvelopeNode(root)
}

// DecodeDocument reads either a rule-set YAML envelope (`format: 1`) or a
// plain engine rule YAML (`version: 4`, wrapping it under defaultID).
func DecodeDocument(defaultID string, data []byte) (Artifact, error) {
	root, err := parseYAMLMapping(data)
	if err != nil {
		return Artifact{}, err
	}
	if mappingHasKey(root, "format") {
		return decodeEnvelopeNode(root)
	}
	return decodePlainRuleNode(defaultID, root)
}

// LoadPath reads a local YAML file or directory of YAML files and returns the
// decoded Artifact together with the bytes hashed/cached for it.
//
// When path is a directory:
//   - If `ruleset.yaml` exists in path, its envelope (id, name, version,
//     description, min_engine_version, wordlists, datasets, groups, files) seeds the
//     rule-set, and rule entries are merged from the listed `files` (or all
//     other `*.yaml`/`*.yml` files in sorted order if `files` is omitted).
//   - Otherwise all `*.yaml`/`*.yml` files in path are merged in sorted order
//     under defaultID (version "local").
func LoadPath(defaultID, path string) (Artifact, []byte, error) {
	info, err := os.Stat(path)
	if err != nil {
		return Artifact{}, nil, err
	}
	if !info.IsDir() {
		data, err := readLimited(path, MaxArtifactBytes)
		if err != nil {
			return Artifact{}, nil, err
		}
		a, err := DecodeDocument(defaultID, data)
		if err != nil {
			return Artifact{}, nil, err
		}
		return a, data, nil
	}
	a, err := loadDir(defaultID, path)
	if err != nil {
		return Artifact{}, nil, err
	}
	data, err := Encode(a)
	if err != nil {
		return Artifact{}, nil, err
	}
	return a, data, nil
}

type dirManifest struct {
	Format           int                 `yaml:"format"`
	ID               string              `yaml:"id"`
	Name             string              `yaml:"name"`
	Version          string              `yaml:"version"`
	Description      string              `yaml:"description"`
	MinEngineVersion string              `yaml:"min_engine_version"`
	DefaultEnabled   bool                `yaml:"default_enabled"`
	Wordlists        map[string][]string `yaml:"wordlists"`
	Datasets         yaml.Node           `yaml:"datasets"`
	Groups           []GroupMeta         `yaml:"groups"`
	Files            []string            `yaml:"files"`
}

func loadDir(defaultID, dir string) (Artifact, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return Artifact{}, err
	}
	var yamlFiles []string
	hasManifest := false
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		name := e.Name()
		if name == "ruleset.yaml" {
			hasManifest = true
			continue
		}
		ext := strings.ToLower(filepath.Ext(name))
		if ext == ".yaml" || ext == ".yml" {
			yamlFiles = append(yamlFiles, name)
		}
	}
	slices.Sort(yamlFiles)

	a := Artifact{
		Format:    FormatVersion,
		ID:        defaultID,
		Name:      defaultID,
		Version:   "local",
		Wordlists: map[string][]string{},
		Rules:     []json.RawMessage{},
	}

	var orderedFiles []string
	if hasManifest {
		raw, err := readLimited(filepath.Join(dir, "ruleset.yaml"), MaxArtifactBytes)
		if err != nil {
			return Artifact{}, err
		}
		var meta dirManifest
		if err := strictYAML(raw, &meta); err != nil {
			return Artifact{}, invalidf("ruleset.yaml: %v", err)
		}
		if meta.Format != 0 && meta.Format != FormatVersion {
			return Artifact{}, invalidf("ruleset.yaml: format %d is not supported (want %d)", meta.Format, FormatVersion)
		}
		if meta.ID != "" {
			a.ID = meta.ID
			a.Name = meta.ID
		}
		if meta.Name != "" {
			a.Name = meta.Name
		}
		if meta.Version != "" {
			a.Version = meta.Version
		}
		a.Description = meta.Description
		a.MinEngineVersion = meta.MinEngineVersion
		for k, v := range meta.Wordlists {
			a.Wordlists[k] = append([]string(nil), v...)
		}
		if meta.Datasets.Kind != 0 {
			if a.Datasets, err = decodeRawMapping(&meta.Datasets); err != nil {
				return Artifact{}, invalidf("ruleset.yaml: datasets: %v", err)
			}
		}
		a.Groups = append(a.Groups, meta.Groups...)
		if len(meta.Files) > 0 {
			for _, f := range meta.Files {
				if filepath.Base(f) != f || strings.ContainsAny(f, `/\`) {
					return Artifact{}, invalidf("ruleset.yaml: files entry %q must be a plain filename", f)
				}
				orderedFiles = append(orderedFiles, f)
			}
		} else {
			orderedFiles = yamlFiles
		}
	} else {
		orderedFiles = yamlFiles
	}

	if len(orderedFiles) == 0 {
		return Artifact{}, invalidf("directory %q contains no YAML rule files", dir)
	}

	seenGroups := make(map[string]bool, len(a.Groups))
	for _, g := range a.Groups {
		seenGroups[g.ID] = true
	}

	var totalBytes int64
	for _, name := range orderedFiles {
		data, err := readLimited(filepath.Join(dir, name), MaxArtifactBytes)
		if err != nil {
			return Artifact{}, fmt.Errorf("%s: %w", name, err)
		}
		totalBytes += int64(len(data))
		if totalBytes > MaxArtifactBytes {
			return Artifact{}, invalidf("directory exceeds %d bytes", MaxArtifactBytes)
		}
		part, err := decodeFragment(a.ID, data)
		if err != nil {
			return Artifact{}, fmt.Errorf("%s: %w", name, err)
		}
		for k, v := range part.Wordlists {
			if _, exists := a.Wordlists[k]; exists {
				return Artifact{}, invalidf("%s: duplicate wordlist %q", name, k)
			}
			a.Wordlists[k] = append([]string(nil), v...)
		}
		for k, v := range part.Datasets {
			if _, exists := a.Datasets[k]; exists {
				return Artifact{}, invalidf("%s: duplicate dataset %q", name, k)
			}
			if a.Datasets == nil {
				a.Datasets = map[string]json.RawMessage{}
			}
			a.Datasets[k] = v
		}
		for _, g := range part.Groups {
			if !seenGroups[g.ID] {
				a.Groups = append(a.Groups, g)
				seenGroups[g.ID] = true
			}
		}
		a.Rules = append(a.Rules, part.Rules...)
		a.Exceptions = append(a.Exceptions, part.Exceptions...)
	}
	if len(a.Wordlists) == 0 {
		a.Wordlists = nil
	}
	if err := a.Validate(); err != nil {
		return Artifact{}, err
	}
	return a, nil
}

// decodeFragment decodes one YAML file inside a rule-set directory. It accepts
// a full rule-set envelope (format: 1), a versioned rule file (version: 4),
// or a rule fragment (rules/exceptions/wordlists/datasets/groups without version).
func decodeFragment(defaultID string, data []byte) (Artifact, error) {
	root, err := parseYAMLMapping(data)
	if err != nil {
		return Artifact{}, err
	}
	if mappingHasKey(root, "format") {
		return decodeEnvelopeNode(root)
	}
	return decodeLooseRuleNode(defaultID, root)
}

func parseYAMLMapping(data []byte) (*yaml.Node, error) {
	if len(data) > MaxArtifactBytes {
		return nil, invalidf("artifact exceeds %d bytes", MaxArtifactBytes)
	}
	if !utf8.Valid(data) {
		return nil, invalidf("artifact is not valid UTF-8")
	}
	dec := yaml.NewDecoder(bytes.NewReader(data))
	var doc yaml.Node
	if err := dec.Decode(&doc); err != nil {
		return nil, invalidf("%v", err)
	}
	var extra yaml.Node
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		if err == nil {
			return nil, invalidf("trailing YAML document")
		}
		return nil, invalidf("%v", err)
	}
	if doc.Kind != yaml.DocumentNode || len(doc.Content) != 1 || doc.Content[0].Kind != yaml.MappingNode {
		return nil, invalidf("document must be a YAML mapping")
	}
	return doc.Content[0], nil
}

func mappingHasKey(m *yaml.Node, key string) bool {
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Value == key {
			return true
		}
	}
	return false
}

func decodeEnvelopeNode(root *yaml.Node) (Artifact, error) {
	allowed := map[string]bool{
		"format": true, "id": true, "name": true, "version": true,
		"description": true, "min_engine_version": true,
		"wordlists": true, "datasets": true, "groups": true, "rules": true, "exceptions": true,
	}
	fields, err := mappingFields(root, allowed)
	if err != nil {
		return Artifact{}, err
	}
	var a Artifact
	if n := fields["format"]; n != nil {
		if err := n.Decode(&a.Format); err != nil {
			return Artifact{}, invalidf("format: %v", err)
		}
	}
	for key, dst := range map[string]*string{
		"id": &a.ID, "name": &a.Name, "version": &a.Version,
		"description": &a.Description, "min_engine_version": &a.MinEngineVersion,
	} {
		if n := fields[key]; n != nil {
			if err := decodeStringScalar(n, dst); err != nil {
				return Artifact{}, invalidf("%s: %v", key, err)
			}
		}
	}
	if n := fields["wordlists"]; n != nil {
		if err := n.Decode(&a.Wordlists); err != nil {
			return Artifact{}, invalidf("wordlists: %v", err)
		}
	}
	if n := fields["datasets"]; n != nil {
		if a.Datasets, err = decodeRawMapping(n); err != nil {
			return Artifact{}, invalidf("datasets: %v", err)
		}
	}
	if n := fields["groups"]; n != nil {
		if err := decodeStrictSubnode(n, &a.Groups); err != nil {
			return Artifact{}, invalidf("groups: %v", err)
		}
	}
	if n := fields["rules"]; n != nil {
		if a.Rules, err = decodeRawSequence(n); err != nil {
			return Artifact{}, invalidf("rules: %v", err)
		}
	}
	if n := fields["exceptions"]; n != nil {
		if a.Exceptions, err = decodeRawSequence(n); err != nil {
			return Artifact{}, invalidf("exceptions: %v", err)
		}
	}
	if err := a.Validate(); err != nil {
		return Artifact{}, err
	}
	return a, nil
}

func decodePlainRuleNode(defaultID string, root *yaml.Node) (Artifact, error) {
	allowed := map[string]bool{
		"version": true, "wordlists": true, "datasets": true, "rules": true, "exceptions": true,
	}
	fields, err := mappingFields(root, allowed)
	if err != nil {
		return Artifact{}, err
	}
	vNode := fields["version"]
	if vNode == nil {
		return Artifact{}, invalidf("format or version is required")
	}
	var ver int
	if err := vNode.Decode(&ver); err != nil || ver != EngineRuleVersion {
		return Artifact{}, invalidf("version must be %d for plain rule YAML", EngineRuleVersion)
	}
	a := Artifact{
		Format:  FormatVersion,
		ID:      defaultID,
		Name:    defaultID,
		Version: "local",
		Rules:   []json.RawMessage{},
	}
	if n := fields["wordlists"]; n != nil {
		if err := n.Decode(&a.Wordlists); err != nil {
			return Artifact{}, invalidf("wordlists: %v", err)
		}
	}
	if n := fields["datasets"]; n != nil {
		if a.Datasets, err = decodeRawMapping(n); err != nil {
			return Artifact{}, invalidf("datasets: %v", err)
		}
	}
	if n := fields["rules"]; n != nil {
		if a.Rules, err = decodeRawSequence(n); err != nil {
			return Artifact{}, invalidf("rules: %v", err)
		}
	}
	if n := fields["exceptions"]; n != nil {
		if a.Exceptions, err = decodeRawSequence(n); err != nil {
			return Artifact{}, invalidf("exceptions: %v", err)
		}
	}
	if err := a.Validate(); err != nil {
		return Artifact{}, err
	}
	return a, nil
}

func decodeLooseRuleNode(defaultID string, root *yaml.Node) (Artifact, error) {
	allowed := map[string]bool{
		"version": true, "wordlists": true, "datasets": true, "groups": true, "rules": true, "exceptions": true,
	}
	fields, err := mappingFields(root, allowed)
	if err != nil {
		return Artifact{}, err
	}
	if vNode := fields["version"]; vNode != nil {
		var ver int
		if err := vNode.Decode(&ver); err != nil || ver != EngineRuleVersion {
			return Artifact{}, invalidf("version must be %d", EngineRuleVersion)
		}
	}
	a := Artifact{
		Format:  FormatVersion,
		ID:      defaultID,
		Name:    defaultID,
		Version: "local",
		Rules:   []json.RawMessage{},
	}
	if n := fields["wordlists"]; n != nil {
		if err := n.Decode(&a.Wordlists); err != nil {
			return Artifact{}, invalidf("wordlists: %v", err)
		}
	}
	if n := fields["datasets"]; n != nil {
		if a.Datasets, err = decodeRawMapping(n); err != nil {
			return Artifact{}, invalidf("datasets: %v", err)
		}
	}
	if n := fields["groups"]; n != nil {
		if err := decodeStrictSubnode(n, &a.Groups); err != nil {
			return Artifact{}, invalidf("groups: %v", err)
		}
	}
	if n := fields["rules"]; n != nil {
		if a.Rules, err = decodeRawSequence(n); err != nil {
			return Artifact{}, invalidf("rules: %v", err)
		}
	}
	if n := fields["exceptions"]; n != nil {
		if a.Exceptions, err = decodeRawSequence(n); err != nil {
			return Artifact{}, invalidf("exceptions: %v", err)
		}
	}
	return a, nil
}

func mappingFields(m *yaml.Node, allowed map[string]bool) (map[string]*yaml.Node, error) {
	out := make(map[string]*yaml.Node, len(m.Content)/2)
	for i := 0; i+1 < len(m.Content); i += 2 {
		k, v := m.Content[i], m.Content[i+1]
		if k.Kind != yaml.ScalarNode || k.ShortTag() != "!!str" {
			return nil, invalidf("mapping key must be a string")
		}
		if _, dup := out[k.Value]; dup {
			return nil, invalidf("duplicate key %q", k.Value)
		}
		if !allowed[k.Value] {
			return nil, invalidf("unknown field %q", k.Value)
		}
		out[k.Value] = v
	}
	return out, nil
}

func decodeStringScalar(n *yaml.Node, dst *string) error {
	if n.Kind == yaml.AliasNode && n.Alias != nil {
		n = n.Alias
	}
	if n.Kind != yaml.ScalarNode {
		return errors.New("must be a string")
	}
	if n.ShortTag() == "!!null" {
		*dst = ""
		return nil
	}
	*dst = n.Value
	return nil
}

func decodeStrictSubnode(n *yaml.Node, out any) error {
	var buf bytes.Buffer
	enc := yaml.NewEncoder(&buf)
	if err := enc.Encode(n); err != nil {
		return err
	}
	if err := enc.Close(); err != nil {
		return err
	}
	return strictYAML(buf.Bytes(), out)
}

// decodeRawMapping reads a mapping of named JSON objects (datasets).
func decodeRawMapping(n *yaml.Node) (map[string]json.RawMessage, error) {
	if n.Kind == yaml.AliasNode && n.Alias != nil {
		n = n.Alias
	}
	if n.Kind == yaml.ScalarNode && n.ShortTag() == "!!null" {
		return nil, nil
	}
	if n.Kind != yaml.MappingNode {
		return nil, errors.New("must be a mapping")
	}
	out := make(map[string]json.RawMessage, len(n.Content)/2)
	for i := 0; i+1 < len(n.Content); i += 2 {
		k := n.Content[i]
		if k.Kind != yaml.ScalarNode {
			return nil, errors.New("mapping key must be a string")
		}
		if _, dup := out[k.Value]; dup {
			return nil, fmt.Errorf("duplicate key %q", k.Value)
		}
		v, err := yamlNodeToValue(n.Content[i+1], 0)
		if err != nil {
			return nil, fmt.Errorf("%s: %v", k.Value, err)
		}
		var buf bytes.Buffer
		enc := json.NewEncoder(&buf)
		enc.SetEscapeHTML(false)
		if err := enc.Encode(v); err != nil {
			return nil, fmt.Errorf("%s: %v", k.Value, err)
		}
		out[k.Value] = json.RawMessage(bytes.TrimRight(buf.Bytes(), "\n"))
	}
	return out, nil
}

func decodeRawSequence(n *yaml.Node) ([]json.RawMessage, error) {
	if n.Kind == yaml.AliasNode && n.Alias != nil {
		n = n.Alias
	}
	if n.Kind == yaml.ScalarNode && n.ShortTag() == "!!null" {
		return []json.RawMessage{}, nil
	}
	if n.Kind != yaml.SequenceNode {
		return nil, errors.New("must be a sequence")
	}
	out := make([]json.RawMessage, 0, len(n.Content))
	for i, item := range n.Content {
		v, err := yamlNodeToValue(item, 0)
		if err != nil {
			return nil, fmt.Errorf("[%d]: %v", i, err)
		}
		var buf bytes.Buffer
		enc := json.NewEncoder(&buf)
		enc.SetEscapeHTML(false)
		if err := enc.Encode(v); err != nil {
			return nil, fmt.Errorf("[%d]: %v", i, err)
		}
		out = append(out, json.RawMessage(bytes.TrimRight(buf.Bytes(), "\n")))
	}
	return out, nil
}

func yamlNodeToValue(n *yaml.Node, depth int) (any, error) {
	if depth > 64 {
		return nil, errors.New("YAML nesting too deep")
	}
	switch n.Kind {
	case yaml.DocumentNode:
		if len(n.Content) != 1 {
			return nil, errors.New("invalid YAML document")
		}
		return yamlNodeToValue(n.Content[0], depth+1)
	case yaml.AliasNode:
		if n.Alias == nil {
			return nil, errors.New("unresolved YAML alias")
		}
		return yamlNodeToValue(n.Alias, depth+1)
	case yaml.MappingNode:
		out := make(map[string]any, len(n.Content)/2)
		for i := 0; i+1 < len(n.Content); i += 2 {
			k, v := n.Content[i], n.Content[i+1]
			if k.Kind != yaml.ScalarNode {
				return nil, errors.New("mapping key must be scalar")
			}
			key := k.Value
			if _, dup := out[key]; dup {
				return nil, fmt.Errorf("duplicate key %q", key)
			}
			val, err := yamlNodeToValue(v, depth+1)
			if err != nil {
				return nil, fmt.Errorf("%s: %v", key, err)
			}
			out[key] = val
		}
		return out, nil
	case yaml.SequenceNode:
		out := make([]any, 0, len(n.Content))
		for i, item := range n.Content {
			val, err := yamlNodeToValue(item, depth+1)
			if err != nil {
				return nil, fmt.Errorf("[%d]: %v", i, err)
			}
			out = append(out, val)
		}
		return out, nil
	case yaml.ScalarNode:
		switch n.ShortTag() {
		case "!!null":
			return nil, nil
		case "!!bool":
			var b bool
			if err := n.Decode(&b); err != nil {
				return nil, err
			}
			return b, nil
		case "!!int":
			var iv int64
			if err := n.Decode(&iv); err == nil {
				return json.Number(strconv.FormatInt(iv, 10)), nil
			}
			var uv uint64
			if err := n.Decode(&uv); err == nil {
				return json.Number(strconv.FormatUint(uv, 10)), nil
			}
			return nil, fmt.Errorf("invalid integer %q", n.Value)
		case "!!float":
			var f float64
			if err := n.Decode(&f); err != nil {
				return nil, err
			}
			if math.IsNaN(f) || math.IsInf(f, 0) {
				return nil, fmt.Errorf("non-finite float %q", n.Value)
			}
			return f, nil
		default:
			return n.Value, nil
		}
	default:
		return nil, fmt.Errorf("unsupported YAML node kind %d", n.Kind)
	}
}

// Encode validates a and renders its canonical YAML form with stable key
// ordering and 2-space indentation.
func Encode(a Artifact) ([]byte, error) {
	if err := a.Validate(); err != nil {
		return nil, err
	}
	doc := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
	add := func(key string, value *yaml.Node) {
		doc.Content = append(doc.Content, scalarNode(key), value)
	}
	addInt := func(key string, v int) error {
		n, err := encodeNode(v)
		if err != nil {
			return err
		}
		add(key, n)
		return nil
	}
	if err := addInt("format", a.Format); err != nil {
		return nil, err
	}
	add("id", scalarNode(a.ID))
	add("name", scalarNode(a.Name))
	add("version", scalarNode(a.Version))
	if a.Description != "" {
		add("description", scalarNode(a.Description))
	}
	if a.MinEngineVersion != "" {
		add("min_engine_version", scalarNode(a.MinEngineVersion))
	}
	if len(a.Wordlists) > 0 {
		lists, err := wordlistsNode(a.Wordlists)
		if err != nil {
			return nil, err
		}
		add("wordlists", lists)
	}
	if len(a.Datasets) > 0 {
		datasets, err := rawMapNode(a.Datasets)
		if err != nil {
			return nil, invalidf("datasets: %v", err)
		}
		add("datasets", datasets)
	}
	if len(a.Groups) > 0 {
		groups, err := encodeNode(a.Groups)
		if err != nil {
			return nil, err
		}
		add("groups", groups)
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
	data, err := marshalYAMLDoc(doc)
	if err != nil {
		return nil, err
	}
	if len(data) > MaxArtifactBytes {
		return nil, invalidf("artifact exceeds %d bytes", MaxArtifactBytes)
	}
	return data, nil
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
	for name, raw := range a.Datasets {
		var fields map[string]json.RawMessage
		switch {
		case !datasetPattern.MatchString(name):
			return invalidf("dataset name %q must match %s", name, datasetPattern)
		case json.Unmarshal(raw, &fields) != nil || fields == nil:
			return invalidf("datasets.%s must be a mapping", name)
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

// ToEngineLayerYAML renders the artifact as a `version: 4` rule document
// (version, wordlists, datasets, rules, exceptions) for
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
	version, err := encodeNode(EngineRuleVersion)
	if err != nil {
		return nil, err
	}
	add("version", version)
	if len(a.Wordlists) > 0 {
		lists, err := wordlistsNode(a.Wordlists)
		if err != nil {
			return nil, err
		}
		add("wordlists", lists)
	}
	if len(a.Datasets) > 0 {
		datasets, err := rawMapNode(a.Datasets)
		if err != nil {
			return nil, invalidf("datasets: %v", err)
		}
		add("datasets", datasets)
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
	return marshalYAMLDoc(doc)
}

func wordlistsNode(wordlists map[string][]string) (*yaml.Node, error) {
	names := make([]string, 0, len(wordlists))
	for name := range wordlists {
		names = append(names, name)
	}
	slices.Sort(names)
	lists := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
	for _, name := range names {
		words, err := encodeNode(wordlists[name])
		if err != nil {
			return nil, err
		}
		lists.Content = append(lists.Content, scalarNode(name), words)
	}
	return lists, nil
}

func rawMapNode(items map[string]json.RawMessage) (*yaml.Node, error) {
	names := make([]string, 0, len(items))
	for name := range items {
		names = append(names, name)
	}
	slices.Sort(names)
	out := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
	for _, name := range names {
		list, err := rawListNode([]json.RawMessage{items[name]})
		if err != nil {
			return nil, fmt.Errorf("%s: %v", name, err)
		}
		out.Content = append(out.Content, scalarNode(name), list.Content[0])
	}
	return out, nil
}

func marshalYAMLDoc(doc *yaml.Node) ([]byte, error) {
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
