package catalog

import (
	"fmt"
	"gopkg.in/yaml.v3"
	"io/fs"
	"llm-guard/internal/domain"
	catalogdata "llm-guard/rules"
	"strings"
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
	// File names the project layer that defines or overrides the rule; empty for an untouched built-in.
	File string `json:"file,omitempty"`
}

// LayerFile is one project YAML layer, applied in slice order.
type LayerFile struct {
	Name string
	Data []byte
}

func Load() (Catalog, error) {
	return load(catalogdata.FS)
}

func load(data fs.FS) (Catalog, error) {
	names, err := fs.Glob(data, "*.yaml")
	if err != nil {
		return Catalog{}, err
	}
	seen := make(map[domain.RuleID]struct{})
	var catalog Catalog
	for _, name := range names {
		raw, err := fs.ReadFile(data, name)
		if err != nil {
			return Catalog{}, err
		}
		rules, err := Decode(name, raw)
		if err != nil {
			return Catalog{}, err
		}
		for _, r := range rules {
			if _, exists := seen[r.ID]; exists {
				return Catalog{}, &ConfigError{Kind: ConfigErrorDuplicateRule, RuleID: r.ID}
			}
			seen[r.ID] = struct{}{}
		}
		catalog.Rules = append(catalog.Rules, rules...)
	}
	if len(catalog.Rules) == 0 {
		return Catalog{}, &ConfigError{Kind: ConfigErrorInvalidRule}
	}
	return catalog, nil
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
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".yaml") {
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
	base.Sources = make(map[domain.RuleID]Source, len(base.Rules))
	index := make(map[domain.RuleID]int)
	for i, r := range base.Rules {
		index[r.ID] = i
		base.Sources[r.ID] = Source{Builtin: true}
	}
	changed := make(map[domain.RuleID]string)
	for _, file := range files {
		if err := applyOverlay(file.Data, &base, index, changed, file.Name); err != nil {
			return Catalog{}, fmt.Errorf("%s: %w", file.Name, err)
		}
	}
	for id, name := range changed {
		s := base.Sources[id]
		s.File = name
		base.Sources[id] = s
	}
	return base, nil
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
