package config

import (
	"errors"

	"gopkg.in/yaml.v3"
)

// Values of on_unsupported. block refuses a request that could not be
// masked; pass forwards it unmasked and is never the default.
const (
	UnsupportedBlock = "block"
	UnsupportedPass  = "pass"
)

// checkRemovedWork explains the work keys replaced by the measured,
// size-scaled budget instead of reporting them as unknown or mistyped.
func checkRemovedWork(source []byte) error {
	var doc struct {
		Work yaml.Node `yaml:"work"`
	}
	if yaml.Unmarshal(source, &doc) != nil || doc.Work.Kind != yaml.MappingNode {
		return nil
	}
	for i := 0; i+1 < len(doc.Work.Content); i += 2 {
		key, value := doc.Work.Content[i].Value, doc.Work.Content[i+1]
		switch {
		case key == "accounting":
			return errors.New("work.accounting was removed: work is always measured; delete the key (docs/configuration.md, work budget)")
		case (key == "max_scan_bytes" || key == "max_candidates") && value.Kind == yaml.ScalarNode:
			return errors.New("work." + key + " is now a size-scaled limit {base, per_kib, hard_cap}; the absolute number was removed (docs/configuration.md, work budget)")
		}
	}
	return nil
}
