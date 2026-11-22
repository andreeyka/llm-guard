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
	base, err := load(builtin)
	if err != nil || extra == nil {
		return base, err
	}
	entries, err := fs.ReadDir(extra, ".")
	if err != nil {
		return Catalog{}, err
	}
	index := make(map[domain.RuleID]int)
	for i, r := range base.Rules {
		index[r.ID] = i
	}
	changed := make(map[domain.RuleID]bool)
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".yaml") {
			continue
		}
		data, err := fs.ReadFile(extra, entry.Name())
		if err != nil {
			return Catalog{}, err
		}
		err = applyOverlay(data, &base, index, changed)
		if err != nil {
			return Catalog{}, fmt.Errorf("%s: %w", entry.Name(), err)
		}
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
