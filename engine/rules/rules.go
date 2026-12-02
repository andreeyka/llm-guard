// Package rules is the public rule model of the engine: the embedded
// built-in catalog, the YAML source model of rules and exceptions, and the
// control view of a compiled rule set.
//
// It is the only public subpackage of the engine. Control planes (the proxy's
// rule manager, the console, rule authoring tools) read, patch and validate
// rule sources with it. Detection itself is reachable only through the
// engine package: a Set carries the metadata of compiled rules and never the
// detector, so nothing here masks, scans or bypasses a budget.
//
// The source types are the engine's own, under public names (type aliases).
// They are data with a fixed, deliberately accepted method set (YAML
// encoding, validation, layer application): changing a decoded Rule or
// Catalog changes nothing that runs until its YAML is compiled again
// (engine.Compile or Compile). TestPublicSurface fails on any change of that
// surface, including a new exported method of an engine-internal type.
package rules

import (
	"io/fs"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/andreeyka/llm-guard/engine/internal/alias"
	"github.com/andreeyka/llm-guard/engine/internal/builtin"
	"github.com/andreeyka/llm-guard/engine/internal/catalog"
	"github.com/andreeyka/llm-guard/engine/internal/detect"
	"github.com/andreeyka/llm-guard/engine/internal/domain"
	"github.com/andreeyka/llm-guard/engine/internal/ruleset"
)

// FS is the built-in catalog compiled into the binary. engine.PolicySpec
// with nil Builtins uses the same files.
var FS fs.FS = builtin.FS

// Names shared by rules, findings and console state.
type (
	RuleID     = domain.RuleID
	RuleAction = domain.RuleAction
	Category   = domain.Category
	EntityType = domain.EntityType
)

// Rule actions.
const (
	Disabled = domain.Disabled
	Enforce  = domain.Enforce
	Observe  = domain.Observe
)

// Categories.
const (
	CategoryPII     = domain.CategoryPII
	CategorySecrets = domain.CategorySecrets
)

// Source model of a rule file. Every type a field or method of the model
// mentions has a name here, so a rule can be declared in Go as well as in
// YAML. The method set of these types is part of the public API and is
// pinned by TestPublicSurface (testdata/api.txt).
type (
	Document        = catalog.Document
	Catalog         = catalog.Catalog
	Rule            = catalog.Rule
	Exception       = catalog.Exception
	Source          = catalog.Source
	Scope           = catalog.Scope
	FieldSelector   = catalog.FieldSelector
	Structure       = domain.Structure
	RegexFlag       = catalog.RegexFlag
	Boundary        = catalog.Boundary
	Specificity     = catalog.Specificity
	Keyword         = catalog.Keyword
	KeywordBoundary = catalog.KeywordBoundary
	Check           = catalog.Check
	CheckID         = catalog.CheckID
	AssignmentValue = catalog.AssignmentValue
	Examples        = catalog.Examples
	Layout          = catalog.Layout
	LayoutPart      = catalog.LayoutPart
	FieldPolicy     = catalog.FieldPolicy
	KeepCapture     = catalog.KeepCapture
	Hide            = catalog.Hide
	Literal         = catalog.Literal
	Capture         = catalog.Capture
	LayerFile       = catalog.LayerFile
	PriorityTier    = catalog.PriorityTier
	MergePolicy     = catalog.MergePolicy
	MaskSpec        = catalog.MaskSpec
	MaskMode        = catalog.MaskMode
	AliasSource     = catalog.AliasSource
	GeneratorID     = catalog.GeneratorID
	Dataset         = catalog.Dataset
	DatasetEntry    = catalog.DatasetEntry
	DatasetTable    = catalog.Table
	Lexeme          = domain.Lexeme
	GroupOverride   = catalog.GroupOverride
)

// Version is the schema version of a rule file (Document.Version). Files of
// version 2 load too.
const Version = catalog.Version

// Mask modes of a rule.
const (
	MaskToken  = catalog.MaskToken
	MaskAlias  = catalog.MaskAlias
	MaskRedact = catalog.MaskRedact
)

// Alias generators a rule can name.
const (
	GeneratorUsername    = catalog.GeneratorUsername
	GeneratorDomain      = catalog.GeneratorDomain
	GeneratorEmail       = catalog.GeneratorEmail
	GeneratorIPv4        = catalog.GeneratorIPv4
	GeneratorIPv6        = catalog.GeneratorIPv6
	GeneratorURI         = catalog.GeneratorURI
	GeneratorPhone       = catalog.GeneratorPhone
	GeneratorTimezone    = catalog.GeneratorTimezone
	GeneratorCoordinates = catalog.GeneratorCoordinates
	GeneratorBBox        = catalog.GeneratorBBox
)

// MaskModes lists every mask mode, the default first.
func MaskModes() []MaskMode { return catalog.MaskModes() }

// Generators lists every alias generator.
func Generators() []GeneratorID { return catalog.Generators() }

// Priority tiers decide overlaps first (Rule.Tier). The inferred tier is
// structured for grammars and field rules, contextual for rules with
// keywords or explicit context, vendor otherwise.
const (
	TierInferred   = catalog.TierInferred
	TierStructured = catalog.TierStructured
	TierVendor     = catalog.TierVendor
	TierContextual = catalog.TierContextual
	TierGeneric    = catalog.TierGeneric
)

// Merge policies (Rule.Merge).
const (
	MergeDefault = catalog.MergeDefault
	MergeAuto    = catalog.MergeAuto
	MergeNone    = catalog.MergeNone
)

// Bounds of Rule.Priority, the tie-breaker within a tier.
const (
	MinPriority = catalog.MinPriority
	MaxPriority = catalog.MaxPriority
)

// Captures a layout can hide.
const (
	CaptureMatch = catalog.CaptureMatch
	CaptureValue = catalog.CaptureValue
)

// Regular-expression flags.
const (
	RegexFlagIgnoreCase = catalog.RegexFlagIgnoreCase
	RegexFlagMultiline  = catalog.RegexFlagMultiline
)

// Boundary checks around a match.
const (
	BoundaryNone       = catalog.BoundaryNone
	BoundaryWord       = catalog.BoundaryWord
	BoundaryDigits     = catalog.BoundaryDigits
	BoundaryAlnum      = catalog.BoundaryAlnum
	BoundaryPhone      = catalog.BoundaryPhone
	BoundaryAddress    = catalog.BoundaryAddress
	BoundaryIP         = catalog.BoundaryIP
	BoundaryIdentifier = catalog.BoundaryIdentifier
	BoundaryDNS        = catalog.BoundaryDNS
	BoundaryCoordinate = catalog.BoundaryCoordinate
	BoundaryUserHost   = catalog.BoundaryUserHost
	BoundaryAuthority  = catalog.BoundaryAuthority
)

// Specificities.
const (
	SpecificityDefault         = catalog.SpecificityDefault
	SpecificityExplicitContext = catalog.SpecificityExplicitContext
)

// Keyword guards.
const (
	KeywordBoth     = catalog.KeywordBoth
	KeywordLeading  = catalog.KeywordLeading
	KeywordTrailing = catalog.KeywordTrailing
	KeywordNone     = catalog.KeywordNone
)

// Structures a field rule can select.
const (
	GeoPoint = domain.GeoPoint
	GeoBox   = domain.GeoBox
)

// CheckAssignmentValue is the one check with parameters (Check.AssignmentValue).
// Other checks are named by their YAML id, such as CheckID("luhn"); the
// registry of checks with their groups is engine.Evaluate(EvaluateEditor).
const CheckAssignmentValue = catalog.CheckAssignmentValue

// ConsoleFile names the console-managed layer, applied last.
const ConsoleFile = catalog.ConsoleFile

// Errors locating invalid rule sources.
type (
	ConfigError     = catalog.ConfigError
	ConfigErrorKind = catalog.ConfigErrorKind
	LayerError      = catalog.LayerError
)

// Kinds of ConfigError.
const (
	ConfigErrorInvalidYAML      = catalog.ConfigErrorInvalidYAML
	ConfigErrorInvalidVersion   = catalog.ConfigErrorInvalidVersion
	ConfigErrorInvalidRule      = catalog.ConfigErrorInvalidRule
	ConfigErrorInvalidScope     = catalog.ConfigErrorInvalidScope
	ConfigErrorInvalidRegex     = catalog.ConfigErrorInvalidRegex
	ConfigErrorUnknownFlag      = catalog.ConfigErrorUnknownFlag
	ConfigErrorUnknownValidator = catalog.ConfigErrorUnknownValidator
	ConfigErrorInvalidGroup     = catalog.ConfigErrorInvalidGroup
	ConfigErrorInvalidLayout    = catalog.ConfigErrorInvalidLayout
	ConfigErrorDuplicateRule    = catalog.ConfigErrorDuplicateRule
	ConfigErrorMissingRule      = catalog.ConfigErrorMissingRule
	ConfigErrorExample          = catalog.ConfigErrorExample
	ConfigErrorUnknownWordlist  = catalog.ConfigErrorUnknownWordlist
	ConfigErrorInvalidDataset   = catalog.ConfigErrorInvalidDataset
	ConfigErrorUnknownDataset   = catalog.ConfigErrorUnknownDataset
	ConfigErrorInvalidMask      = catalog.ConfigErrorInvalidMask
)

// Load returns the built-in catalog.
func Load() (Catalog, error) { return catalog.Load() }

// LoadLayers returns the built-ins with every YAML file of extra applied in
// directory order.
func LoadLayers(builtin, extra fs.FS) (Catalog, error) { return catalog.LoadLayers(builtin, extra) }

// ReadLayers reads the YAML layers of extra in directory order, skipping the
// excluded names.
func ReadLayers(extra fs.FS, excluded ...string) ([]LayerFile, error) {
	return catalog.ReadLayers(extra, excluded...)
}

// ExpandWordlists replaces the "$name" entries of a rule's lists with the
// words of the named wordlists.
func ExpandWordlists(r Rule, lists map[string][]string) (Rule, error) {
	return catalog.ExpandWordlists(r, lists)
}

// DecodeRule decodes one rule definition strictly.
func DecodeRule(data []byte) (Rule, error) { return catalog.DecodeRule(data) }

// DecodeException decodes one exception entry strictly.
func DecodeException(data []byte) (Exception, error) { return catalog.DecodeException(data) }

// DecodeStrictDocument decodes YAML refusing unknown fields and trailing documents.
func DecodeStrictDocument[T any](data []byte, out *T) error {
	return catalog.DecodeStrictDocument(data, out)
}

// Diff returns the patch that turns base into next, as a YAML mapping.
func Diff(base, next Rule) (*yaml.Node, error) { return catalog.Diff(base, next) }

// RuleVersion is the short hash of a rule's effective YAML.
func RuleVersion(source string) string { return catalog.RuleVersion(source) }

// PreserveMultilineText renders multi-line strings of n as literal blocks.
func PreserveMultilineText(n *yaml.Node) { catalog.PreserveMultilineText(n) }

// Validate compiles a catalog the way a policy would, without keeping the
// result: it reports invalid patterns, flags, checks and layouts.
func Validate(c Catalog) error {
	if _, err := detect.New(c); err != nil {
		return err
	}
	_, err := alias.Compile(c.Rules)
	return err
}

// Input is everything a control Set is compiled from.
type Input struct {
	// Builtins is the built-in catalog the layers apply to; nil selects FS.
	Builtins fs.FS
	// Layers apply over the built-ins in order: bundles, then project layers.
	Layers []LayerFile
	// Console is the console layer, applied last; nil when there is none.
	Console *LayerFile
	// Bound are host settings the revision covers too, JSON-encoded in order
	// after the rules, such as the endpoint routing table.
	Bound []any
}

// Set describes a compiled rule set to a control plane: which rules run,
// where they come from and what the console changed. It holds no detector;
// a policy compiled from the same layers (engine.Compile) runs the rules.
// Every Compile returns fresh maps and catalogs, owned by the caller.
type Set struct {
	// Revision identifies the rules, their order, the exceptions and Bound.
	Revision string
	// RuleYAML is the effective YAML of each rule.
	RuleYAML map[RuleID]string
	// ExceptionsYAML is the effective exception list.
	ExceptionsYAML string
	// Versions is a short hash of each rule's YAML: it changes only when that rule does.
	Versions map[RuleID]string
	// Configured holds the action defined below the console layer for each
	// rule whose action the console changed.
	Configured map[RuleID]RuleAction
	// ConfiguredMask holds the mask mode defined below the console layer for
	// each rule whose mode the console changed, by rule or by group.
	ConfiguredMask map[RuleID]MaskMode
	// Expires holds active deadlines, including those on orphaned patches.
	Expires map[RuleID]time.Time
	// Sources tells which layers define each rule.
	Sources map[RuleID]Source
	// Orphans are console overrides of rules no longer in the catalog.
	Orphans []RuleID
	// Catalog is the effective catalog.
	Catalog Catalog
	// Below is the catalog without the console layer: console patches are relative to it.
	Below Catalog
}

// Compile validates the layers exactly as engine.Compile does (patterns,
// checks, examples) and describes the result.
func Compile(in Input) (*Set, error) {
	builtins := in.Builtins
	if builtins == nil {
		builtins = FS
	}
	s, err := ruleset.Compile(ruleset.Input{Builtins: builtins, Layers: in.Layers, Console: in.Console, Bound: in.Bound})
	if err != nil {
		return nil, err
	}
	return &Set{Revision: s.Revision, RuleYAML: s.RuleYAML, ExceptionsYAML: s.ExceptionsYAML, Versions: s.Versions,
		Configured: s.Configured, ConfiguredMask: s.ConfiguredMask, Expires: s.Expires, Sources: s.Sources, Orphans: s.Orphans, Catalog: s.Catalog, Below: s.Below}, nil
}

// Rule returns the rule as running, or false.
func (s *Set) Rule(id RuleID) (Rule, bool) {
	if i := s.Catalog.Index(id); i >= 0 {
		return s.Catalog.Rules[i], true
	}
	return Rule{}, false
}

// Base returns the rule as the layers below the console define it.
func (s *Set) Base(id RuleID) (Rule, bool) {
	if i := s.Below.Index(id); i >= 0 {
		return s.Below.Rules[i], true
	}
	return Rule{}, false
}
