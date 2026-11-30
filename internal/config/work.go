package config

import (
	"errors"
	"math"

	"github.com/andreeyka/llm-guard/engine"
	"gopkg.in/yaml.v3"
)

// Values of on_unsupported. block refuses a request that could not be
// masked; pass forwards it unmasked and is never the default.
const (
	UnsupportedBlock = "block"
	UnsupportedPass  = "pass"
)

// ScalingLimit is the YAML form of engine.ScalingLimit:
// min(hard_cap, base + per_kib * ceil(decoded body KiB)).
type ScalingLimit struct {
	Base    uint64 `yaml:"base"`
	PerKiB  uint64 `yaml:"per_kib"`
	HardCap uint64 `yaml:"hard_cap"`
}

// WorkConfig is the YAML form of the measured work counters of
// engine.BudgetPolicy. Its defaults come from engine.DefaultBudget; the body
// and stream limits of the budget are bound from max_body_bytes.
type WorkConfig struct {
	ScanBytes      ScalingLimit `yaml:"max_scan_bytes"`
	Candidates     ScalingLimit `yaml:"max_candidates"`
	InputMarkers   uint64       `yaml:"max_input_tokens"`
	ItemHashBytes  uint64       `yaml:"max_item_hash_bytes"`
	FieldHashBytes uint64       `yaml:"max_field_hash_bytes"`
	NewTextBytes   uint64       `yaml:"max_new_text_bytes"`
	Occurrences    uint64       `yaml:"max_occurrences"`
	OutputBytes    uint64       `yaml:"max_output_bytes"`
}

// defaultWork is the work part of engine.DefaultBudget, the single source of
// the calibrated values.
func defaultWork() WorkConfig {
	b := engine.DefaultBudget()
	scaling := func(s engine.ScalingLimit) ScalingLimit {
		return ScalingLimit{Base: s.Base, PerKiB: s.PerKiB, HardCap: s.HardCap}
	}
	return WorkConfig{ScanBytes: scaling(b.ScanBytes), Candidates: scaling(b.Candidates), InputMarkers: b.InputMarkers,
		ItemHashBytes: b.ItemHashBytes, FieldHashBytes: b.FieldHashBytes, NewTextBytes: b.NewTextBytes,
		Occurrences: b.Occurrences, OutputBytes: b.OutputBytes}
}

func (s ScalingLimit) valid() bool {
	return s.Base > 0 && s.HardCap >= s.Base && s.HardCap < math.MaxInt64
}

func (w WorkConfig) validate() error {
	ok := w.ScanBytes.valid() && w.Candidates.valid()
	for _, v := range []uint64{w.InputMarkers, w.ItemHashBytes, w.FieldHashBytes, w.NewTextBytes, w.Occurrences, w.OutputBytes} {
		ok = ok && v > 0 && v < math.MaxInt64
	}
	if !ok {
		return errors.New("invalid work limits: each max_scan_bytes and max_candidates needs base > 0, per_kib >= 0 and hard_cap >= base; other limits must be positive")
	}
	return nil
}

// maxPendingStream bounds what a restored stream may hold back.
const maxPendingStream = 4 << 20

// Budget binds the configuration to the engine budget: engine.DefaultBudget
// with the configured work counters, max_body_bytes as the decoded body limit
// and as the bound of held stream data, whichever is smaller.
func (c Config) Budget() engine.BudgetPolicy {
	b := engine.DefaultBudget()
	w := c.Work
	scaling := func(s ScalingLimit) engine.ScalingLimit {
		return engine.ScalingLimit{Base: s.Base, PerKiB: s.PerKiB, HardCap: s.HardCap}
	}
	b.ScanBytes, b.Candidates = scaling(w.ScanBytes), scaling(w.Candidates)
	b.InputMarkers, b.ItemHashBytes, b.FieldHashBytes = w.InputMarkers, w.ItemHashBytes, w.FieldHashBytes
	b.NewTextBytes, b.Occurrences, b.OutputBytes = w.NewTextBytes, w.Occurrences, w.OutputBytes
	b.MaxBodyBytes = uint64(c.MaxBodyBytes)
	b.MaxPendingStreamBytes = uint64(min(c.MaxBodyBytes, maxPendingStream))
	return b
}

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
