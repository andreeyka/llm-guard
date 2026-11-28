package catalog

import (
	"crypto/sha256"
	"encoding/hex"
	"io/fs"
	"llm-guard/internal/domain"
	catalogdata "llm-guard/rules"
	"maps"
	"slices"
	"strings"

	"gopkg.in/yaml.v3"
)

type Catalog struct {
	Rules []Rule
	// Sources tells where each rule comes from. LoadLayers fills it.
	Sources map[domain.RuleID]Source
}

// Source is the provenance of one rule after layering.
type Source struct {
	// Builtin is set for rules that ship with the binary, overridden or not.
	Builtin bool `json:"builtin"`
	// Set names the built-in file of a built-in rule, such as "secrets_gitleaks".
	Set string `json:"set,omitempty"`
	// File names the topmost project layer that defines or overrides the rule;
	// empty for an untouched built-in.
	File string `json:"file,omitempty"`
	// Layers lists every project layer that defines or overrides the rule, bottom to top.
	Layers []string `json:"layers,omitempty"`
}

// LayerFile is one project YAML layer, applied in slice order.
type LayerFile struct {
	Name string
	Data []byte
}

// Load reads the built-in catalog without provenance.
func Load() (Catalog, error) {
	return load(catalogdata.FS)
}

func load(data fs.FS) (Catalog, error) {
	names, err := fs.Glob(data, "*.yaml")
	if err != nil {
		return Catalog{}, err
	}
	seen := make(map[domain.RuleID]struct{})
	catalog := Catalog{Sources: map[domain.RuleID]Source{}}
	for _, name := range names {
		raw, err := fs.ReadFile(data, name)
		if err != nil {
			return Catalog{}, err
		}
		rules, err := Decode(name, raw)
		if err != nil {
			return Catalog{}, err
		}
		set := strings.TrimSuffix(name, ".yaml")
		for _, r := range rules {
			if _, exists := seen[r.ID]; exists {
				return Catalog{}, &LayerError{File: name, Err: &ConfigError{Kind: ConfigErrorDuplicateRule, RuleID: r.ID}}
			}
			seen[r.ID] = struct{}{}
			catalog.Sources[r.ID] = Source{Builtin: true, Set: set}
		}
		catalog.Rules = append(catalog.Rules, rules...)
	}
	if len(catalog.Rules) == 0 {
		return Catalog{}, &ConfigError{Kind: ConfigErrorInvalidRule}
	}
	return catalog, nil
}

// Clone copies the rule list and provenance so a layer can be applied to the
// copy. Rule values are never modified in place, so their slices are shared.
func (c Catalog) Clone() Catalog {
	return Catalog{Rules: slices.Clone(c.Rules), Sources: maps.Clone(c.Sources)}
}

// Index finds a rule by ID.
func (c Catalog) Index(id domain.RuleID) int {
	return slices.IndexFunc(c.Rules, func(r Rule) bool { return r.ID == id })
}

// LoadLayers applies a directory of project rules atomically to a fresh baseline.
func LoadLayers(builtin, extra fs.FS) (Catalog, error) {
	if extra == nil {
		return LoadLayerFiles(builtin, nil)
	}
	files, err := ReadLayers(extra)
	if err != nil {
		return Catalog{}, err
	}
	return LoadLayerFiles(builtin, files)
}

// ReadLayers lists the YAML layers of a directory in the order LoadLayers applies them.
func ReadLayers(extra fs.FS) ([]LayerFile, error) {
	entries, err := fs.ReadDir(extra, ".")
	if err != nil {
		return nil, err
	}
	var files []LayerFile
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".yaml") || strings.HasPrefix(entry.Name(), ".") {
			continue
		}
		data, err := fs.ReadFile(extra, entry.Name())
		if err != nil {
			return nil, err
		}
		files = append(files, LayerFile{Name: entry.Name(), Data: data})
	}
	return files, nil
}

// LoadLayerFiles applies project layers, already read, to a fresh baseline.
func LoadLayerFiles(builtin fs.FS, files []LayerFile) (Catalog, error) {
	base, err := load(builtin)
	if err != nil {
		return Catalog{}, err
	}
	for _, file := range files {
		if err := base.Apply(file); err != nil {
			return Catalog{}, err
		}
	}
	return base, nil
}

// Apply adds the rules of one layer and applies its overrides. An override
// is a patch: the fields it lists replace those of the rule below, the rest
// stay. On error the catalog may be partly changed, so callers apply layers
// to a Clone.
func (c *Catalog) Apply(file LayerFile) error {
	entries, err := overlayEntries(file.Data)
	if err != nil {
		return &LayerError{File: file.Name, Err: err}
	}
	if c.Sources == nil {
		c.Sources = map[domain.RuleID]Source{}
	}
	seen := map[domain.RuleID]bool{}
	for _, e := range entries {
		if seen[e.ID] {
			return &LayerError{File: file.Name, Err: &ConfigError{Kind: ConfigErrorDuplicateRule, RuleID: e.ID}}
		}
		seen[e.ID] = true
		at := c.Index(e.ID)
		var rule Rule
		switch {
		case e.Override && at < 0:
			return &LayerError{File: file.Name, Err: &ConfigError{Kind: ConfigErrorMissingRule, RuleID: e.ID, Field: "override"}}
		case !e.Override && at >= 0:
			return &LayerError{File: file.Name, Err: &ConfigError{Kind: ConfigErrorDuplicateRule, RuleID: e.ID,
				Detail: "add override: true to change an existing rule"}}
		case e.Override:
			rule, err = Patch(c.Rules[at], e.Fields)
		default:
			rule, err = decodeRuleNode(e.Fields)
		}
		if err != nil {
			return &LayerError{File: file.Name, Err: err}
		}
		if at >= 0 {
			c.Rules[at] = rule
		} else {
			c.Rules = append(c.Rules, rule)
		}
		s := c.Sources[e.ID]
		s.File = file.Name
		s.Layers = append(slices.Clone(s.Layers), file.Name)
		c.Sources[e.ID] = s
	}
	return nil
}

// EffectiveYAML describes each rule after all overrides, using the same schema as the loader.
func (c Catalog) EffectiveYAML() (map[domain.RuleID]string, error) {
	out := make(map[domain.RuleID]string, len(c.Rules))
	for _, r := range c.Rules {
		b, err := yaml.Marshal(r)
		if err != nil {
			return nil, err
		}
		out[r.ID] = string(b)
	}
	return out, nil
}

// RuleVersion is a short content hash of a rule's YAML. It changes only when the rule does.
func RuleVersion(source string) string {
	h := sha256.Sum256([]byte(source))
	return hex.EncodeToString(h[:6])
}
