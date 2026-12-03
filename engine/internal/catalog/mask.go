package catalog

import (
	"fmt"
	"maps"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/andreeyka/llm-guard/engine/internal/domain"
	"github.com/andreeyka/llm-guard/engine/internal/phoneplan"
)

// MaskMode is how a rule replaces what it finds in mask mode.
type MaskMode string

const (
	// MaskToken replaces a value with a reversible [dlp:...] marker. It is
	// the mode of a rule that declares none.
	MaskToken MaskMode = "token"
	// MaskAlias replaces a value with a reversible fictional value of the
	// same kind, from the rule's pool or generator.
	MaskAlias MaskMode = "alias"
	// MaskRedact replaces a value irreversibly with its type name and keeps
	// no pair: the response cannot restore it.
	MaskRedact MaskMode = "redact"
)

// MaskModes lists every mask mode, the default first.
func MaskModes() []MaskMode { return []MaskMode{MaskToken, MaskAlias, MaskRedact} }

func (m MaskMode) Description() string {
	switch m {
	case MaskToken:
		return "Reversible [dlp:...] marker"
	case MaskAlias:
		return "Reversible fictional value of the same kind"
	case MaskRedact:
		return "Irreversible type name; nothing to restore"
	default:
		return ""
	}
}

// GeneratorID names a registered alias formatter.
type GeneratorID string

const (
	GeneratorUsername    GeneratorID = "username"
	GeneratorDomain      GeneratorID = "domain"
	GeneratorEmail       GeneratorID = "email"
	GeneratorIPv4        GeneratorID = "ipv4"
	GeneratorIPv6        GeneratorID = "ipv6"
	GeneratorURI         GeneratorID = "uri"
	GeneratorPhone       GeneratorID = "phone"
	GeneratorTimezone    GeneratorID = "timezone"
	GeneratorCoordinates GeneratorID = "coordinates"
	GeneratorBBox        GeneratorID = "bbox"
)

// Generators lists every alias formatter.
func Generators() []GeneratorID {
	return []GeneratorID{GeneratorUsername, GeneratorDomain, GeneratorEmail, GeneratorIPv4, GeneratorIPv6, GeneratorURI,
		GeneratorPhone, GeneratorTimezone, GeneratorCoordinates, GeneratorBBox}
}

func (g GeneratorID) Description() string {
	switch g {
	case GeneratorUsername:
		return "Fictional login name"
	case GeneratorDomain:
		return "Fictional host name under params.domain_suffix (default example.invalid)"
	case GeneratorEmail:
		return "Fictional address: login name at a fictional domain"
	case GeneratorIPv4:
		return "Address from the 198.18.0.0/15 benchmarking range"
	case GeneratorIPv6:
		return "Address from the 2001:db8::/32 documentation range"
	case GeneratorURI:
		return "The URI with a fictional user and host"
	case GeneratorPhone:
		return "International number in a different calling plan"
	case GeneratorTimezone:
		return "Another offset, zone or abbreviation; a timestamp keeps its instant"
	case GeneratorCoordinates:
		return "Another position in the same notation and precision"
	case GeneratorBBox:
		return "Another bounding box with the same corner order"
	default:
		return ""
	}
}

// Params lists the parameters a generator accepts.
func (g GeneratorID) Params() []string {
	switch g {
	case GeneratorPhone:
		return []string{phoneplan.Countries, phoneplan.DomesticCode}
	case GeneratorDomain, GeneratorEmail, GeneratorURI:
		return []string{"domain_suffix"}
	default:
		return nil
	}
}

// AliasSource is where alias replacements come from: a pool dataset or a
// generator. Source is the lexicon a pool looks a value up in when the rule
// does not find it through a lexicon of its own.
type AliasSource struct {
	Pool      string            `yaml:"pool,omitempty" json:"pool,omitempty"`
	Source    string            `yaml:"source,omitempty" json:"source,omitempty"`
	Generator GeneratorID       `yaml:"generator,omitempty" json:"generator,omitempty"`
	Params    map[string]string `yaml:"params,omitempty" json:"params,omitempty"`
}

// empty reports a source without pool or generator.
func (s AliasSource) empty() bool { return s.Pool == "" && s.Generator == "" }

func (s AliasSource) problem() (string, string) {
	switch {
	case s.Pool != "" && s.Generator != "":
		return "pool", "use a pool or a generator, not both"
	case s.Pool != "" && !validGroup(s.Pool):
		return "pool", "a dataset name is [a-z0-9_-]{1,64}"
	case s.Source != "" && (s.Pool == "" || !validGroup(s.Source)):
		return "source", "source names the lexicon of a pool"
	case s.Generator != "" && s.Generator.Description() == "":
		return "generator", "unknown generator"
	case s.Pool != "" && len(s.Params) > 0:
		return "params", "a pool takes no parameters"
	}
	for _, key := range slices.Sorted(maps.Keys(s.Params)) {
		value := s.Params[key]
		if !slices.Contains(s.Generator.Params(), key) {
			return "params." + key, "unknown parameter"
		}
		if strings.TrimSpace(value) == "" || len(value) > 253 || !utf8.ValidString(value) {
			return "params." + key, "invalid value"
		}
	}
	if s.Generator == GeneratorPhone {
		if _, field, err := phoneplan.Parse(s.Params); err != nil {
			return "params." + field, err.Error()
		}
	}
	return "", ""
}

// MaskSpec is how a rule masks: its mode and, for aliases, where the
// replacements come from. The inline source applies to every type the rule
// hides; Types overrides it per type, for rules hiding several components.
type MaskSpec struct {
	Mode        MaskMode `yaml:"mode,omitempty" json:"mode,omitempty"`
	AliasSource `yaml:",inline"`
	Types       map[domain.EntityType]AliasSource `yaml:"types,omitempty" json:"types,omitempty"`
}

// AliasCapable reports whether the spec names an alias source.
func (m *MaskSpec) AliasCapable() bool {
	return m != nil && (!m.AliasSource.empty() || len(m.Types) > 0)
}

// General returns the source that applies to every type without its own.
func (m *MaskSpec) General() (AliasSource, bool) {
	if m == nil {
		return AliasSource{}, false
	}
	return m.AliasSource, !m.AliasSource.empty()
}

// SourceFor returns the alias source of one hidden type.
func (m *MaskSpec) SourceFor(t domain.EntityType) (AliasSource, bool) {
	if m == nil {
		return AliasSource{}, false
	}
	if s, ok := m.Types[t]; ok {
		return s, true
	}
	return m.AliasSource, !m.AliasSource.empty()
}

// MaskMode is the mode the rule masks with.
func (r Rule) MaskMode() MaskMode {
	if r.Mask == nil || r.Mask.Mode == "" {
		return MaskToken
	}
	return r.Mask.Mode
}

// WithMaskMode returns the rule with another mode, keeping its sources.
func (r Rule) WithMaskMode(mode MaskMode) Rule {
	spec := MaskSpec{}
	if r.Mask != nil {
		spec = *r.Mask
	}
	spec.Mode = mode
	r.Mask = &spec
	return r
}

// AcceptsMaskMode reports whether the rule can mask in a mode: an alias
// needs a source, and a structure cannot be a marker.
func (r Rule) AcceptsMaskMode(mode MaskMode) bool {
	switch mode {
	case MaskAlias:
		return r.Mask.AliasCapable()
	case MaskToken:
		return r.Field == nil || r.Field.Structure == ""
	case MaskRedact:
		return true
	default:
		return false
	}
}

func (r Rule) maskProblem() (string, string) {
	m := r.Mask
	if m == nil {
		if !r.AcceptsMaskMode(MaskToken) {
			return "mask.mode", "a structure is masked with an alias or redacted, never a marker"
		}
		return "", ""
	}
	if m.Mode != "" && m.Mode.Description() == "" {
		return "mask.mode", "expected token, alias or redact"
	}
	if field, detail := m.AliasSource.problem(); field != "" {
		return "mask." + field, detail
	}
	types := r.EntityTypes()
	for _, t := range slices.Sorted(maps.Keys(m.Types)) {
		s := m.Types[t]
		if !slices.Contains(types, t) {
			return fmt.Sprintf("mask.types.%s", t), "the rule hides no value of this type"
		}
		if s.empty() {
			return fmt.Sprintf("mask.types.%s", t), "expected a pool or a generator"
		}
		if field, detail := s.problem(); field != "" {
			return fmt.Sprintf("mask.types.%s.%s", t, field), detail
		}
	}
	if !r.AcceptsMaskMode(r.MaskMode()) {
		if r.MaskMode() == MaskAlias {
			return "mask.mode", "alias needs a pool, a generator or per-type sources"
		}
		return "mask.mode", "a structure is masked with an alias or redacted, never a marker"
	}
	return "", ""
}
