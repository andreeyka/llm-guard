// Package ruleset compiles rule layers into one immutable rule set: the
// detection engine and the metadata that describes it. It reads no files and
// fetches nothing; the host supplies every layer.
package ruleset

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io/fs"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/andreeyka/llm-guard/engine/internal/alias"
	"github.com/andreeyka/llm-guard/engine/internal/catalog"
	"github.com/andreeyka/llm-guard/engine/internal/detect"
	"github.com/andreeyka/llm-guard/engine/internal/domain"
)

// Input is everything a rule set is compiled from.
type Input struct {
	// IgnoreExceptions removes all catalog exceptions before examples and detection.
	IgnoreExceptions bool
	// Context cancels example validation; nil uses context.Background().
	Context context.Context
	// Builtins holds the built-in catalog the layers apply to.
	Builtins fs.FS
	// Layers apply over the built-ins in order: rule bundles, then the
	// hand-written project layers.
	Layers []catalog.LayerFile
	// Console is the console layer, applied last; nil when there is none.
	Console *catalog.LayerFile
	// Bound are host settings the revision covers too, JSON-encoded in order
	// after the rules, such as the endpoint routing table.
	Bound []any
}

// Set is a compiled rule set. It is immutable.
type Set struct {
	Engine *detect.Engine
	// Masks is how each rule replaces what it finds.
	Masks *alias.Set
	// Revision identifies the rules, their order, the exceptions and Bound.
	Revision string
	RuleYAML map[domain.RuleID]string
	// ExceptionsYAML is the effective exception list for revision history.
	ExceptionsYAML string
	// Versions is a short hash of each rule's YAML: it changes only when that rule does.
	Versions map[domain.RuleID]string
	// Configured holds the action defined below the console layer for each
	// rule whose action the console changed.
	Configured map[domain.RuleID]domain.RuleAction
	// ConfiguredMask holds the mask mode defined below the console layer for
	// each rule whose mode the console changed, by rule or by group.
	ConfiguredMask map[domain.RuleID]catalog.MaskMode
	// Expires holds active deadlines, including those on orphaned patches.
	Expires map[domain.RuleID]time.Time
	// Sources tells which layers define each rule.
	Sources map[domain.RuleID]catalog.Source
	// Orphans are console overrides of rules no longer in the catalog. They
	// stay in the console file and apply again once the rule returns.
	Orphans []domain.RuleID
	// Catalog is the compiled catalog.
	Catalog catalog.Catalog
	// Below is the catalog without the console layer: console patches are relative to it.
	Below catalog.Catalog
}

// Compile builds a rule set: the built-ins, the layers, then the console
// layer. Every rule that declares examples must pass them.
func Compile(in Input) (*Set, error) {
	ctx := in.Context
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	below, err := catalog.LoadLayerFiles(in.Builtins, in.Layers)
	if err != nil {
		return nil, err
	}
	full := below.Clone()
	configured := map[domain.RuleID]domain.RuleAction{}
	configuredMask := map[domain.RuleID]catalog.MaskMode{}
	if in.Console != nil {
		if err = full.Apply(*in.Console); err != nil {
			return nil, err
		}
		// Apply updates existing rules in place and appends new definitions.
		for i, rule := range below.Rules {
			if full.Rules[i].Action != rule.Action {
				configured[rule.ID] = rule.Action
			}
			if full.Rules[i].MaskMode() != rule.MaskMode() {
				configuredMask[rule.ID] = rule.MaskMode()
			}
		}
	}
	if in.IgnoreExceptions {
		full.Exceptions = nil
	}
	if err = checkExamples(ctx, full); err != nil {
		return nil, err
	}
	engine, err := detect.New(full)
	if err != nil {
		var ce *catalog.ConfigError
		if errors.As(err, &ce) {
			if file := full.Sources[ce.RuleID].File; file != "" {
				return nil, &catalog.LayerError{File: file, Err: err}
			}
		}
		return nil, err
	}
	masks, err := alias.Compile(full.Rules)
	if err != nil {
		var ce *catalog.ConfigError
		if errors.As(err, &ce) {
			if file := full.Sources[ce.RuleID].File; file != "" {
				return nil, &catalog.LayerError{File: file, Err: err}
			}
		}
		return nil, err
	}
	source, err := full.EffectiveYAML()
	if err != nil {
		return nil, err
	}
	versions := make(map[domain.RuleID]string, len(source))
	h := sha256.New()
	enc := json.NewEncoder(h)
	// The revision covers rule order too, though precedence no longer
	// depends on it (Rule.Tier, Priority).
	for _, r := range full.Rules {
		versions[r.ID] = catalog.RuleVersion(source[r.ID])
		if err = enc.Encode(source[r.ID]); err != nil {
			return nil, err
		}
	}
	var exceptionsYAML string
	if len(full.Exceptions) > 0 {
		data, err := yaml.Marshal(full.Exceptions)
		if err != nil {
			return nil, err
		}
		exceptionsYAML = string(data)
		if err := enc.Encode(exceptionsYAML); err != nil {
			return nil, err
		}
	}
	// Datasets change what lexicon rules find and what pools render.
	if len(full.Datasets) > 0 {
		data, err := yaml.Marshal(full.Datasets)
		if err != nil {
			return nil, err
		}
		if err := enc.Encode(string(data)); err != nil {
			return nil, err
		}
	}
	for _, b := range in.Bound {
		if err = enc.Encode(b); err != nil {
			return nil, err
		}
	}
	return &Set{Engine: engine, Masks: masks, ConfiguredMask: configuredMask, Revision: hex.EncodeToString(h.Sum(nil)), RuleYAML: source, ExceptionsYAML: exceptionsYAML,
		Versions: versions, Configured: configured, Expires: full.Expires, Sources: full.Sources, Orphans: full.Orphans,
		Catalog: full, Below: below}, nil
}

// Rule returns the rule as running, or false.
func (s *Set) Rule(id domain.RuleID) (catalog.Rule, bool) {
	if i := s.Catalog.Index(id); i >= 0 {
		return s.Catalog.Rules[i], true
	}
	return catalog.Rule{}, false
}

// Base returns the rule as the layers below the console define it.
func (s *Set) Base(id domain.RuleID) (catalog.Rule, bool) {
	if i := s.Below.Index(id); i >= 0 {
		return s.Below.Rules[i], true
	}
	return catalog.Rule{}, false
}
